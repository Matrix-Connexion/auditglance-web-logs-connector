package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"time"
)

const (
	dailyCheckpointName = "daily-traffic.json"
	dailyRetentionDays  = 7
	dailySendLimit      = 16
	dailyMaxStateBytes  = 8 << 20
	dailyTickInterval   = 20 * time.Second
	dailyNetworkLimit   = time.Second
	dailyScanTime       = 400 * time.Millisecond
	dailyScanBytes      = 4 << 20
	dailyCloseDelay     = time.Minute
)

type dailyPlan struct {
	ScopeID      string    `json:"scopeId"`
	CollectionID string    `json:"collectionId"`
	EnabledAt    time.Time `json:"enabledAt"`
	Timezone     string    `json:"timezone"`
	location     *time.Location
}

type dailyPeriod struct {
	From time.Time `json:"from"`
	To   time.Time `json:"to"`
}

type dailyCounts struct {
	Requests      int64            `json:"requests"`
	StatusCounts  map[string]int64 `json:"statusCounts"`
	CrawlerCounts map[string]int64 `json:"crawlerCounts"`
}

type dailySnapshot struct {
	CollectionID string `json:"collectionId"`
	ScopeID      string `json:"scopeId"`
	Sequence     int64  `json:"sequence"`
	dailyPeriod
	dailyCounts
	State  string `json:"state"`
	Reason string `json:"reason,omitempty"`
}

type dailyDay struct {
	dailyCounts
	Gap      string `json:"gap,omitempty"`
	Reason   string `json:"reason,omitempty"`
	Sequence int64  `json:"sequence"`
	Sent     bool   `json:"sent,omitempty"`
	dirty    bool
}

type dailyCollection struct {
	Plan     dailyPlan            `json:"plan"`
	Sequence int64                `json:"sequence"`
	Days     map[string]*dailyDay `json:"days"`
}

type dailyCheckpoint struct {
	CheckpointID string                      `json:"checkpointId"`
	Revision     string                      `json:"revision"`
	Collections  map[string]*dailyCollection `json:"collections"`
	Cursors      map[string]dailyCursor      `json:"cursors"`
	NextStream   int                         `json:"nextStream,omitempty"`
	LastSent     string                      `json:"lastSent,omitempty"`
	changed      bool
}

type dailyTarget struct {
	collection *dailyCollection
	periods    []dailyPeriod
	streams    []string
}

func dailyTrafficTick(ctx context.Context, config Config, client connectorClient, local *localState, revision string, now time.Time) error {
	groups := dailyLogGroups(config)
	if len(groups) == 0 {
		return clearDailyProgress(local)
	}
	checkpoint, err := loadDailyCheckpoint(local, revision)
	if err != nil {
		return err
	}
	if checkpoint.CheckpointID == "" {
		checkpoint.CheckpointID, err = newConfigUUID()
		if err != nil {
			return err
		}
		checkpoint.resetProgress(revision)
	}
	if checkpoint.changed {
		if err := local.save(dailyCheckpointName, checkpoint); err != nil {
			return errors.New("cannot establish daily traffic checkpoint")
		}
	}
	plans, err := client.dailyTrafficPlans(ctx, config.ConnectorBase, revision, checkpoint.CheckpointID)
	if err != nil {
		return err
	}
	hadProgress := len(checkpoint.Collections) > 0 || len(checkpoint.Cursors) > 0
	groups, targets := checkpoint.prepare(groups, plans, now.UTC())
	if len(groups) == 0 {
		if !hadProgress {
			return nil
		}
		checkpoint.resetProgress(revision)
		return local.save(dailyCheckpointName, checkpoint)
	}
	readCtx, cancel := context.WithTimeout(ctx, dailyScanTime)
	checkpoint.observe(readCtx, groups, now.UTC())
	cancel()
	checkpoint.finishDays(targets, now)
	if err := local.save(dailyCheckpointName, checkpoint); err != nil {
		return errors.New("cannot save daily traffic checkpoint")
	}
	pending := checkpoint.pending(targets)
	if len(pending) == 0 || ctx.Err() != nil {
		return nil
	}
	snapshots := make([]dailySnapshot, 0, len(pending))
	for _, item := range pending {
		snapshots = append(snapshots, item.snapshot)
	}
	if err := client.sendDailyTraffic(ctx, config.ConnectorBase, revision, snapshots); err != nil {
		return err
	}
	for _, item := range pending {
		item.day.Sent = true
		checkpoint.LastSent = item.key
	}
	if err := local.save(dailyCheckpointName, checkpoint); err != nil {
		return errors.New("cannot save daily traffic acknowledgement")
	}
	return nil
}

func (client connectorClient) dailyTrafficPlans(ctx context.Context, base, revision, checkpointID string) ([]dailyPlan, error) {
	payload, err := json.Marshal(struct {
		Version      int    `json:"version"`
		Revision     string `json:"revision"`
		CheckpointID string `json:"checkpointId"`
	}{scopedVersion, revision, checkpointID})
	if err != nil {
		return nil, err
	}
	var reply struct {
		Version int         `json:"version"`
		Plans   []dailyPlan `json:"plans"`
	}
	network, cancel := context.WithTimeout(ctx, dailyNetworkLimit)
	defer cancel()
	if err := client.post(network, base, "/v2/connector/traffic/settings", payload, &reply); err != nil {
		return nil, err
	}
	if reply.Version != scopedVersion || reply.Plans == nil || len(reply.Plans) > maxV2Scopes {
		return nil, errors.New("invalid daily traffic settings")
	}
	scopes, ids := make(map[string]bool), make(map[string]bool)
	for i := range reply.Plans {
		plan := &reply.Plans[i]
		if !idPattern.MatchString(plan.ScopeID) || !idPattern.MatchString(plan.CollectionID) || !validEventTime(plan.EnabledAt) ||
			plan.Timezone == "" || plan.Timezone == "Local" || len(plan.Timezone) > 100 || scopes[plan.ScopeID] || ids[plan.CollectionID] {
			return nil, errors.New("invalid daily traffic plan")
		}
		location, err := time.LoadLocation(plan.Timezone)
		if err != nil {
			return nil, errors.New("invalid daily traffic timezone")
		}
		plan.location = location
		scopes[plan.ScopeID], ids[plan.CollectionID] = true, true
	}
	return reply.Plans, nil
}

func (client connectorClient) sendDailyTraffic(ctx context.Context, base, revision string, snapshots []dailySnapshot) error {
	payload, err := json.Marshal(struct {
		Version   int             `json:"version"`
		Revision  string          `json:"revision"`
		Snapshots []dailySnapshot `json:"snapshots"`
	}{scopedVersion, revision, snapshots})
	if err != nil {
		return err
	}
	var reply struct {
		Version int `json:"version"`
	}
	network, cancel := context.WithTimeout(ctx, dailyNetworkLimit)
	defer cancel()
	if err := client.post(network, base, "/v2/connector/traffic/results", payload, &reply); err != nil {
		return err
	}
	if reply.Version != scopedVersion {
		return errors.New("invalid daily traffic acknowledgement")
	}
	return nil
}

func loadDailyCheckpoint(local *localState, revision string) (*dailyCheckpoint, error) {
	data, err := readPrivate(filepath.Join(local.dir, dailyCheckpointName), dailyMaxStateBytes)
	if errors.Is(err, os.ErrNotExist) {
		return &dailyCheckpoint{Revision: revision}, nil
	}
	if err != nil {
		return nil, errors.New("cannot read private daily traffic checkpoint")
	}
	var checkpoint dailyCheckpoint
	if strictJSON(data, &checkpoint) != nil || !idPattern.MatchString(checkpoint.Revision) || checkpoint.Collections == nil ||
		checkpoint.Cursors == nil || len(checkpoint.Collections) > maxV2Scopes || len(checkpoint.Cursors) > maxV2Streams || checkpoint.NextStream < 0 ||
		(checkpoint.CheckpointID != "" && !idPattern.MatchString(checkpoint.CheckpointID)) {
		return nil, errors.New("invalid private daily traffic checkpoint")
	}
	if revision != "" && checkpoint.Revision != revision {
		checkpoint.resetProgress(revision)
		return &checkpoint, nil
	}
	for scope, collection := range checkpoint.Collections {
		if collection == nil || collection.Plan.ScopeID != scope || collection.Days == nil || len(collection.Days) > dailyRetentionDays || collection.Sequence < 0 {
			return nil, errors.New("invalid private daily traffic collection")
		}
		for _, day := range collection.Days {
			if day == nil || day.StatusCounts == nil || day.CrawlerCounts == nil || day.Sequence <= 0 || day.Sequence > collection.Sequence {
				return nil, errors.New("invalid private daily traffic day")
			}
		}
	}
	for _, cursor := range checkpoint.Cursors {
		if cursor.Offset < cursor.Start || cursor.Size < cursor.Offset || cursor.Start < 0 {
			return nil, errors.New("invalid private daily traffic cursor")
		}
	}
	return &checkpoint, nil
}

func (checkpoint *dailyCheckpoint) resetProgress(revision string) {
	checkpoint.Revision = revision
	checkpoint.Collections = make(map[string]*dailyCollection)
	checkpoint.Cursors = make(map[string]dailyCursor)
	checkpoint.NextStream, checkpoint.LastSent = 0, ""
	checkpoint.changed = true
}

func clearDailyProgress(local *localState) error {
	checkpoint, err := loadDailyCheckpoint(local, "")
	if err != nil {
		return err
	}
	if len(checkpoint.Collections) == 0 && len(checkpoint.Cursors) == 0 {
		return nil
	}
	checkpoint.resetProgress(checkpoint.Revision)
	return local.save(dailyCheckpointName, checkpoint)
}

func pruneDailyCheckpoint(local *localState, revision string, now time.Time) error {
	checkpoint, err := loadDailyCheckpoint(local, revision)
	if err != nil {
		return err
	}
	changed := checkpoint.changed
	for _, collection := range checkpoint.Collections {
		location, err := time.LoadLocation(collection.Plan.Timezone)
		if err != nil {
			return errors.New("invalid private daily traffic timezone")
		}
		periods := dailyPeriods(now, location)
		changed = collection.pruneDays(periods) || changed
	}
	if changed {
		return local.save(dailyCheckpointName, checkpoint)
	}
	return nil
}

func (collection *dailyCollection) pruneDays(periods []dailyPeriod) bool {
	count := len(collection.Days)
	for key := range collection.Days {
		if !slices.ContainsFunc(periods, func(period dailyPeriod) bool { return period.key() == key }) {
			delete(collection.Days, key)
		}
	}
	return len(collection.Days) != count
}

func (checkpoint *dailyCheckpoint) prepare(groups []dailyLogGroup, plans []dailyPlan, now time.Time) ([]dailyLogGroup, map[string]*dailyTarget) {
	eligible := make(map[string]bool)
	for _, group := range groups {
		for scopeID := range group.scopes {
			eligible[scopeID] = true
		}
	}
	targets := make(map[string]*dailyTarget)
	collections := make(map[string]*dailyCollection)
	kept := make(map[string]bool)
	for _, plan := range plans {
		if !eligible[plan.ScopeID] || plan.EnabledAt.After(now) {
			continue
		}
		periods := dailyPeriods(now, plan.location)
		collection := checkpoint.Collections[plan.ScopeID]
		if collection != nil && collection.Plan.CollectionID == plan.CollectionID && collection.Plan.Timezone == plan.Timezone && collection.Plan.EnabledAt.Equal(plan.EnabledAt) {
			kept[plan.ScopeID] = true
		} else {
			collection = &dailyCollection{Plan: plan, Days: make(map[string]*dailyDay)}
		}
		target := &dailyTarget{collection: collection, periods: periods}
		collection.pruneDays(periods)
		if !kept[plan.ScopeID] {
			target.noteStart(now, false)
		}
		targets[plan.ScopeID], collections[plan.ScopeID] = target, collection
	}
	checkpoint.Collections = collections
	selected := make([]dailyLogGroup, 0, len(groups))
	cursors := make(map[string]dailyCursor)
	for _, group := range groups {
		group.targets = make(map[string]*dailyTarget)
		for scopeID := range group.scopes {
			if target := targets[scopeID]; target != nil {
				group.targets[scopeID] = target
				target.streams = append(target.streams, group.id)
				if kept[scopeID] {
					cursors[group.id] = checkpoint.Cursors[group.id]
				}
			}
		}
		if len(group.targets) > 0 {
			selected = append(selected, group)
		}
	}
	checkpoint.Cursors = cursors
	return selected, targets
}

func dailyPeriods(now time.Time, zone *time.Location) []dailyPeriod {
	year, month, day := now.In(zone).Date()
	date := time.Date(year, month, day, 0, 0, 0, 0, time.UTC)
	if now.Before(dailyMidnight(date, zone)) {
		date = date.AddDate(0, 0, -1)
	}
	periods := make([]dailyPeriod, 0, dailyRetentionDays)
	for age := dailyRetentionDays - 1; age >= 0; age-- {
		from := dailyMidnight(date.AddDate(0, 0, -age), zone)
		to := dailyMidnight(date.AddDate(0, 0, 1-age), zone)
		if from.Before(to) {
			periods = append(periods, dailyPeriod{from, to})
		}
	}
	return periods
}

// Resolve local midnight using the API's PostgreSQL timezone convention. An
// overlap uses the later instant, and a gap uses the pre-transition offset.
func dailyMidnight(date time.Time, zone *time.Location) time.Time {
	limit := date.Add(36 * time.Hour)
	var found, skipped time.Time
	for at := date.Add(-36 * time.Hour).In(zone); at.Before(limit); {
		_, offset := at.Zone()
		begin, end := at.ZoneBounds()
		wallOffset := time.Duration(offset) * time.Second
		candidate := date.Add(-wallOffset)
		if !candidate.Before(begin) && (end.IsZero() || candidate.Before(end)) {
			found = candidate
		}
		if end.IsZero() || !end.Before(limit) || !end.After(at) {
			break
		}
		_, nextOffset := end.In(zone).Zone()
		beforeWall := end.UTC().Add(wallOffset)
		afterWall := end.UTC().Add(time.Duration(nextOffset) * time.Second)
		if !date.Before(beforeWall) && date.Before(afterWall) {
			skipped = candidate
		}
		at = end
	}
	if !found.IsZero() {
		return found
	}
	return skipped
}

func (period dailyPeriod) key() string { return period.From.Format(time.RFC3339) }

func (target *dailyTarget) day(period dailyPeriod) *dailyDay {
	key := period.key()
	if day := target.collection.Days[key]; day != nil {
		return day
	}
	day := &dailyDay{dailyCounts: makeDailyCounts()}
	target.collection.Days[key] = day
	return day
}

func (target *dailyTarget) noteStart(now time.Time, hasExistingBytes bool) {
	for _, period := range target.periods {
		if period.To.After(target.collection.Plan.EnabledAt) &&
			(period.From.Before(now) || (hasExistingBytes && period.From.Equal(now))) {
			target.day(period).noteGap("collection_started")
		}
	}
}

func (target *dailyTarget) recordPeriod(at time.Time) (dailyPeriod, bool) {
	if !at.Before(target.collection.Plan.EnabledAt) {
		for i := len(target.periods) - 1; i >= 0; i-- {
			period := target.periods[i]
			if !at.Before(period.From) && at.Before(period.To) {
				return period, true
			}
		}
	}
	return dailyPeriod{}, false
}

func (target *dailyTarget) gapPeriods(start, end time.Time) []dailyPeriod {
	if start.Before(target.collection.Plan.EnabledAt) {
		start = target.collection.Plan.EnabledAt
	}
	var periods []dailyPeriod
	for _, period := range target.periods {
		if !period.From.After(end) && period.To.After(start) {
			periods = append(periods, period)
		}
	}
	return periods
}

func (day *dailyDay) complete() bool { return day.Sequence > 0 && day.Reason == "" }

var dailyGapOrder = []string{"rotation_gap", "unreadable", "invalid_record", "collection_started"}

func (day *dailyDay) noteGap(reason string) {
	if reason != "" && (day.Gap == "" || slices.Index(dailyGapOrder, reason) < slices.Index(dailyGapOrder, day.Gap)) {
		day.Gap = reason
		day.dirty = true
	}
}

func makeDailyCounts() dailyCounts {
	return dailyCounts{StatusCounts: make(map[string]int64), CrawlerCounts: make(map[string]int64)}
}

func (counts *dailyCounts) add(row Row) {
	status := "unknown"
	if httpStatus(row.Status) {
		status = strconv.Itoa(row.Status)
	}
	counts.Requests++
	counts.StatusCounts[status]++
	counts.CrawlerCounts[dailyCrawlerClass(row.Crawler)]++
}

func (counts *dailyCounts) merge(added dailyCounts) {
	counts.Requests += added.Requests
	for status, count := range added.StatusCounts {
		counts.StatusCounts[status] += count
	}
	for crawler, count := range added.CrawlerCounts {
		counts.CrawlerCounts[crawler] += count
	}
}

func dailyCrawlerClass(crawler string) string {
	switch crawler {
	case "gptbot", "oai-searchbot", "chatgpt-user", "claudebot", "claude-searchbot", "claude-user", "anthropic-ai",
		"perplexitybot", "perplexity-user", "bytespider", "cohere-ai", "amazonbot", "meta-externalagent":
		return "ai"
	case "googlebot", "bingbot", "applebot", "duckduckbot", "yandexbot":
		return "search"
	case "ahrefsbot", "semrushbot":
		return "other"
	default:
		return "unclassified"
	}
}

func (checkpoint *dailyCheckpoint) finishDays(targets map[string]*dailyTarget, now time.Time) {
	for _, target := range targets {
		for _, period := range target.periods {
			if !period.To.After(target.collection.Plan.EnabledAt) {
				continue
			}
			covered := len(target.streams) > 0 && !now.Before(period.To.Add(dailyCloseDelay))
			for _, id := range target.streams {
				covered = covered && !checkpoint.Cursors[id].Through.Before(period.To.Add(dailyCloseDelay))
			}
			day := target.collection.Days[period.key()]
			if day == nil && !covered {
				continue
			}
			day = target.day(period)
			if day.complete() && !day.dirty {
				continue
			}
			reason := day.Gap
			if !covered && reason == "" {
				reason = "not_final"
			}
			if day.Sequence == 0 || day.dirty || day.Reason != reason {
				target.collection.Sequence++
				day.Sequence, day.Reason, day.Sent = target.collection.Sequence, reason, false
			}
		}
	}
}

type pendingDailySnapshot struct {
	key      string
	day      *dailyDay
	snapshot dailySnapshot
}

func (checkpoint *dailyCheckpoint) pending(targets map[string]*dailyTarget) []pendingDailySnapshot {
	var pending []pendingDailySnapshot
	for scopeID, target := range targets {
		for _, period := range target.periods {
			key := period.key()
			day := target.collection.Days[key]
			if day == nil || day.Sent || day.Sequence == 0 {
				continue
			}
			snapshot := dailySnapshot{
				CollectionID: target.collection.Plan.CollectionID, ScopeID: scopeID, Sequence: day.Sequence,
				dailyPeriod: period, dailyCounts: day.dailyCounts, State: "complete", Reason: day.Reason,
			}
			if day.Reason != "" {
				snapshot.State = "partial"
			}
			pending = append(pending, pendingDailySnapshot{key + "/" + scopeID, day, snapshot})
		}
	}
	slices.SortFunc(pending, func(a, b pendingDailySnapshot) int {
		if first, second := a.key > checkpoint.LastSent, b.key > checkpoint.LastSent; first != second {
			if first {
				return -1
			}
			return 1
		}
		return cmp.Compare(a.key, b.key)
	})
	return pending[:min(len(pending), dailySendLimit)]
}
