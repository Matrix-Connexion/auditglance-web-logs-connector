package main

import (
	"bytes"
	"container/heap"
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"time"
)

const (
	clientIPGroup = "client_ip"
	trafficGroup  = "traffic"
)

type scanGroup string

func (group *scanGroup) UnmarshalJSON(data []byte) error {
	var value string
	if err := json.Unmarshal(data, &value); err != nil || (value != clientIPGroup && value != trafficGroup) {
		return errors.New("invalid scoped job group")
	}
	*group = scanGroup(value)
	return nil
}

type v2Job struct {
	Job
	Revision         string              `json:"revision"`
	ScopeIDs         []string            `json:"scopeIds"`
	GroupBy          scanGroup           `json:"groupBy,omitempty"`
	Analytics        manualAnalyticsMode `json:"analytics,omitempty"`
	CaseRouteDetails *caseRouteDetails   `json:"caseRouteDetails,omitempty"`
	InvestigateUntil *time.Time          `json:"investigateUntil,omitempty"`
	Page             *pageRequest        `json:"page,omitempty"`
}

func (job v2Job) ranksClientIPs() bool {
	return job.GroupBy == clientIPGroup && job.Filter.Kind == "access" && job.Page == nil
}

func (job v2Job) breaksDownTraffic() bool {
	return job.GroupBy == trafficGroup && job.Filter.Kind == "access" && job.Page == nil
}

func (job v2Job) includesKind(kind string) bool {
	if kind == "service" && job.InvestigateUntil == nil {
		return false
	}
	if job.Analytics == incidentAnalytics {
		return kind == "access" || kind == "error" || kind == "service"
	}
	return job.Filter.Kind == "" || job.Filter.Kind == kind
}

func (job v2Job) validate(config Config, revision string, source string, now time.Time) error {
	capabilities := filterCapabilities{serviceEvents: job.InvestigateUntil != nil, errorMessageSearch: true}
	if err := job.Job.validateVersion(source, now, capabilities); err != nil {
		return err
	}
	if !idPattern.MatchString(job.SourceID) || job.Revision != revision || !idPattern.MatchString(job.Revision) ||
		len(job.ScopeIDs) == 0 || len(job.ScopeIDs) > maxV2Scopes {
		return errors.New("invalid scoped job revision or scope selection")
	}
	if job.InvestigateUntil != nil && (job.InvestigateUntil.IsZero() || job.InvestigateUntil.After(now.Add(16*time.Minute))) {
		return errors.New("invalid investigation expiry")
	}
	if job.Page != nil && (job.InvestigateUntil == nil || !idPattern.MatchString(job.Page.ParentJobID) || job.Page.ParentJobID == job.ID || job.Page.Offset <= 0 || job.Page.Offset >= snapshotRowLimit) {
		return errors.New("invalid investigation page")
	}
	if job.GroupBy != "" && !(job.ranksClientIPs() || job.breaksDownTraffic()) {
		return errors.New("scoped aggregation requires a primary access search")
	}
	if job.CaseRouteDetails != nil && job.GroupBy != "" {
		return errors.New("case route details require an ungrouped site search")
	}
	if job.Analytics != "" {
		if len(job.ScopeIDs) != 1 || job.Page != nil || job.GroupBy != "" {
			return errors.New("manual analytics requires a primary search targeting one site")
		}
		switch job.Analytics {
		case incidentAnalytics:
			if job.Filter.Kind != "" || job.InvestigateUntil == nil || !job.InvestigateUntil.After(now) {
				return errors.New("incident analytics requires an active investigation search across site feeds")
			}
		case trafficAnalytics:
			if job.Filter.Kind != "access" {
				return errors.New("traffic analytics requires an access search")
			}
		default:
			return errors.New("invalid manual analytics mode")
		}
	}
	known := make(map[string]string, len(config.Scopes))
	for _, scope := range config.Scopes {
		known[scope.ID] = scope.Kind
	}
	for _, id := range job.ScopeIDs {
		kind, exists := known[id]
		if !exists {
			return errors.New("scoped job requests unknown or duplicate scope")
		}
		if job.Analytics != "" && kind != "site" {
			return errors.New("manual analytics requires a site scope")
		}
		if job.CaseRouteDetails != nil && kind != "site" {
			return errors.New("case route details require site scopes")
		}
		delete(known, id)
	}
	return nil
}

type scopedRow struct {
	ordinal          int
	rawUserAgent     string
	IPSource         string            `json:"ipSource,omitempty"`
	Service          *serviceEvent     `json:"service,omitempty"`
	CaseRouteExample *caseRouteExample `json:"caseRouteExample,omitempty"`
	Row
	ScopeID  string `json:"scopeId"`
	StreamID string `json:"streamId"`
}

func (row *scopedRow) redactUserAgent() {
	if row.rawUserAgent != "" {
		row.UserAgent = safeUserAgent(row.rawUserAgent)
		row.rawUserAgent = ""
	}
}

type scopedCoverage struct {
	Coverage
	ScopeID string `json:"scopeId"`
}

type v2Result struct {
	Page              *resultPage       `json:"page,omitempty"`
	Findings          []finding         `json:"findings,omitempty"`
	FindingsEvaluated bool              `json:"findingsEvaluated,omitempty"`
	FindingsLimited   bool              `json:"findingsLimited,omitempty"`
	ClientIPRanking   *clientIPRanking  `json:"clientIpRanking,omitempty"`
	TrafficBreakdown  *trafficBreakdown `json:"trafficBreakdown,omitempty"`
	Analytics         *manualAnalytics  `json:"analytics,omitempty"`
	Result
	Revision string           `json:"revision"`
	Rows     []scopedRow      `json:"rows"`
	Coverage []scopedCoverage `json:"coverage"`
}

func emptyV2Result(revision string) v2Result {
	base := emptyResult()
	base.Version = scopedVersion
	return v2Result{Result: base, Revision: revision, Rows: []scopedRow{}, Coverage: []scopedCoverage{}}
}

type selectedScope struct {
	pathPolicy       pathPolicy
	routeDetails     *caseRouteDetails
	visibleQueryKeys []string
	excluded         bool
	kinds            []string
	states           map[string]*scanState
}

func selectedV2Scopes(config Config, job v2Job) map[string]*selectedScope {
	selected := make(map[string]*selectedScope, len(job.ScopeIDs))
	for _, scope := range config.Scopes {
		if !slices.Contains(job.ScopeIDs, scope.ID) {
			continue
		}
		paths := scope.pathPolicy()
		pathExcluded := job.Filter.Path != "" && (safePath(job.Filter.Path) != job.Filter.Path || !paths.permits(job.Filter.Path))
		prefixExcluded := job.Filter.PathPrefix != "" && (safePath(job.Filter.PathPrefix) != job.Filter.PathPrefix || len(paths.visible) == 0)
		selected[scope.ID] = &selectedScope{pathPolicy: paths,
			excluded: pathExcluded || prefixExcluded,
			states:   make(map[string]*scanState)}
		if scope.Kind == "site" && len(paths.visible) != 0 && job.GroupBy == "" {
			selected[scope.ID].routeDetails = job.CaseRouteDetails
			selected[scope.ID].visibleQueryKeys = scope.VisibleQueryKeys
		}
		if job.Analytics == incidentAnalytics {
			selected[scope.ID].kinds = []string{"access", "error"}
		} else if job.Filter.Kind != "" {
			selected[scope.ID].kinds = []string{job.Filter.Kind}
		}
	}
	if job.Filter.Kind == "" {
		for _, stream := range config.Streams {
			if !stream.Enabled || !job.includesKind(stream.kind()) {
				continue
			}
			for _, scopeID := range stream.ScopeIDs {
				scope := selected[scopeID]
				if scope != nil && !slices.Contains(scope.kinds, stream.kind()) {
					scope.kinds = append(scope.kinds, stream.kind())
				}
			}
		}
		for scopeID, scope := range selected {
			if len(scope.kinds) != 0 {
				continue
			}
			for _, stream := range config.Streams {
				if job.includesKind(stream.kind()) && slices.Contains(stream.ScopeIDs, scopeID) && !slices.Contains(scope.kinds, stream.kind()) {
					scope.kinds = append(scope.kinds, stream.kind())
				}
			}
			if len(scope.kinds) == 0 {
				scope.kinds = []string{"access"}
			}
		}
	}
	for _, scope := range selected {
		slices.Sort(scope.kinds)
		for _, kind := range scope.kinds {
			scope.states[kind] = &scanState{}
		}
	}
	return selected
}

func unavailableV2Result(config Config, job v2Job, reason string) v2Result {
	result := emptyV2Result(job.Revision)
	if job.ranksClientIPs() {
		result.ClientIPRanking = unavailableClientIPRanking()
	}
	if job.breaksDownTraffic() {
		result.TrafficBreakdown = unavailableTrafficBreakdown()
	}
	if job.Analytics != "" && job.Page == nil {
		result.Analytics = emptyManualAnalytics()
	}
	selected := selectedV2Scopes(config, job)
	for _, scopeID := range job.ScopeIDs {
		if scope := selected[scopeID]; scope != nil {
			for _, kind := range scope.kinds {
				result.Coverage = append(result.Coverage, scopedCoverage{ScopeID: scopeID,
					Coverage: Coverage{Kind: kind, Status: "unavailable", Reason: reason}})
			}
		}
	}
	return result
}

type scopedScan struct {
	findings     *findingCollector
	filter       Filter
	errorMessage *regexp.Regexp
	limit        int
	budget       *scanBudget
	counts       rowCounts
	clientIPs    *clientIPCounts
	traffic      *trafficCollector
	analytics    *manualAnalyticsCollector
	newest       scopedRowHeap
	selected     map[string]*selectedScope
}

func scanV2(ctx context.Context, config Config, job v2Job, bytes int64) v2Result {
	search := scopedScan{filter: job.Filter, limit: job.rowsRequested(), counts: newRowCounts(),
		selected: selectedV2Scopes(config, job), budget: &scanBudget{ctx: ctx, remaining: bytes, seenFiles: make(map[fileIdentity]bool)}}
	if phrase := job.Filter.ErrorMessageContains; phrase != "" {
		search.errorMessage = regexp.MustCompile("(?i)" + regexp.QuoteMeta(string(phrase)))
	}
	if job.InvestigateUntil != nil {
		search.findings = newFindingCollector()
		search.limit = snapshotRowLimit
	}
	if job.ranksClientIPs() {
		search.clientIPs = &clientIPCounts{byAddress: make(map[string]int)}
	}
	if job.breaksDownTraffic() {
		search.traffic = newTrafficCollector()
	}
	if job.Analytics != "" {
		search.analytics = newManualAnalyticsCollector(job.Analytics, job.Filter)
	}
	approvedHosts := make(map[string][]string, len(config.Scopes))
	for _, scope := range config.Scopes {
		approvedHosts[scope.ID] = scope.Hosts
	}
	search.scanStreams(config.Streams, job, approvedHosts)
	result := emptyV2Result(job.Revision)
	available, complete := 0, 0
	pathsReadable := false
	for _, scopeID := range job.ScopeIDs {
		scope := search.selected[scopeID]
		if scope == nil {
			continue
		}
		for _, kind := range scope.kinds {
			state := scope.states[kind]
			if scope.excluded {
				state.note("excluded_path")
			} else if !state.started && state.reason == "" {
				state.note("not_configured")
			}
			coverage := state.coverage(kind, job.Filter.From)
			result.Coverage = append(result.Coverage, scopedCoverage{ScopeID: scopeID, Coverage: coverage})
			if coverage.Status == "complete" {
				complete++
			}
			if coverage.Status != "unavailable" {
				available++
				pathsReadable = pathsReadable || len(scope.pathPolicy.visible) > 0
			}
		}
	}
	switch {
	case available > 0 && complete == len(result.Coverage):
		result.Status = "complete"
	case available > 0:
		result.Status = "partial"
	}
	search.counts.apply(&result.Result)
	if search.clientIPs != nil {
		result.ClientIPRanking = search.clientIPs.result(result.Status)
	}
	if search.traffic != nil {
		result.TrafficBreakdown = search.traffic.result(result, job.Filter, pathsReadable)
	}
	if search.analytics != nil {
		result.Analytics = search.analytics.result()
	}
	result.ScannedBytes = bytes - search.budget.remaining
	for index := range search.newest {
		search.newest[index].redactUserAgent()
	}
	result.Rows = append(result.Rows, search.newest...)
	slices.SortFunc(result.Rows, compareScopedRows)
	if search.findings != nil {
		result.FindingsEvaluated = true
		result.Findings, result.FindingsLimited = search.findings.results()
		result.FindingsLimited = result.FindingsLimited || result.Status != "complete"
		result.Rows = fitSnapshotRows(result, job.CaseRouteDetails)
	}
	return result
}

type scopedStreamScan struct {
	stream       V2Stream
	observed     map[string]*scanState
	hosts        map[string]string
	location     *time.Location
	readQuery    bool
	unattributed bool
	content      scanState
}

func (search *scopedScan) scanStreams(streams []V2Stream, job v2Job, approvedHosts map[string][]string) {
	var groups [][]*scopedStreamScan
	dockerGroups := make(map[string]int)
	for _, stream := range streams {
		if !stream.Enabled || !job.includesKind(stream.kind()) {
			continue
		}
		plan := search.prepareStream(stream, approvedHosts)
		if plan == nil {
			continue
		}
		if stream.Envelope == "docker-json" {
			if index, found := dockerGroups[stream.Path]; found {
				groups[index] = append(groups[index], plan)
				continue
			}
			dockerGroups[stream.Path] = len(groups)
		}
		groups = append(groups, []*scopedStreamScan{plan})
	}
	for _, group := range groups {
		plan := group[0]
		if plan.stream.Envelope == "docker-json" {
			search.scanDockerStreams(group)
			continue
		}
		var serviceWindowEnd time.Time
		if plan.stream.Format == "service-jsonl" {
			serviceWindowEnd = search.filter.To
		}
		state := scanState{}
		scanSourceFiles(search.budget, plan.stream.Path, &state, search.filter, serviceWindowEnd, search.streamReader(plan))
		search.finishStream(plan, state, time.Time{})
	}
}

func (search *scopedScan) prepareStream(stream V2Stream, approvedHosts map[string][]string) *scopedStreamScan {
	plan := &scopedStreamScan{stream: stream, observed: make(map[string]*scanState, len(stream.ScopeIDs)),
		hosts: make(map[string]string), location: time.UTC}
	for _, scopeID := range stream.ScopeIDs {
		if stream.Mode == "host" {
			for _, host := range approvedHosts[scopeID] {
				plan.hosts[host] = scopeID
			}
		}
		if scope := search.selected[scopeID]; scope != nil && !scope.excluded {
			plan.observed[scopeID] = &scanState{}
			plan.readQuery = plan.readQuery || (scope.routeDetails != nil && scope.routeDetails.Query && len(scope.visibleQueryKeys) != 0)
		}
	}
	if len(plan.observed) == 0 {
		return nil
	}
	if stream.ParseTimezone != "" {
		location, err := time.LoadLocation(stream.ParseTimezone)
		if err != nil {
			for scopeID := range plan.observed {
				search.selected[scopeID].states[stream.kind()].note("file_unavailable")
			}
			return nil
		}
		plan.location = location
	}
	return plan
}

func (search *scopedScan) streamReader(plan *scopedStreamScan) recordReader {
	stream, location := plan.stream, plan.location
	return func(record []byte, truncated bool) recordObservation {
		if truncated {
			return skippedLogRecord(stream.Format, record, location, true)
		}
		var rawQuery string
		var capture *string
		if plan.readQuery {
			capture = &rawQuery
		}
		row, host, ok := parseV2RecordInWindow(stream.Format, record, location, capture, &search.filter)
		if !ok {
			return skippedLogRecord(stream.Format, record, location, false)
		}
		scopeID := stream.ScopeIDs[0]
		if stream.Mode == "host" {
			if host == "" {
				if search.filter.includesTime(row.At) {
					plan.unattributed = true
				}
				return recordObservation{}
			}
			scopeID = plan.hosts[host]
		}
		if state := plan.observed[scopeID]; state != nil {
			state.noteTime(row.At)
			if search.filter.includesTime(row.At) {
				row.ScopeID, row.StreamID = scopeID, stream.ID
				search.add(row, rawQuery)
			}
		}
		return readLogRecord(stream.Format, record, location)
	}
}

func (search *scopedScan) scanDockerStreams(group []*scopedStreamScan) {
	state := scanState{}
	var coveredFrom time.Time
	readers := make([]recordReader, len(group))
	for index, plan := range group {
		readers[index] = search.streamReader(plan)
	}
	scanSourceFilesWithObserver(search.budget, group[0].stream.Path, &state, time.Time{}, func() recordObserver {
		observers := make([]recordObserver, len(group))
		for index, plan := range group {
			observers[index] = observeLogRecords(&plan.content, search.filter, readers[index])
		}
		return func(record []byte, truncated bool) {
			if truncated {
				state.note("invalid_record")
				return
			}
			entry, valid := readDockerJSON(record)
			if !valid {
				state.note("invalid_record")
				return
			}
			// The Docker envelope can establish the start of the physical log. It
			// never becomes a display timestamp for an event in the other channel.
			if coveredFrom.IsZero() || coveredFrom.After(search.filter.From) {
				if at, err := time.Parse(time.RFC3339Nano, entry.Time); err == nil && validEventTime(at) &&
					at.Before(search.filter.To) && (coveredFrom.IsZero() || at.Before(coveredFrom)) {
					coveredFrom = at
				}
			}
			inner := bytes.TrimRight([]byte(entry.Log), "\r\n")
			if len(inner) == 0 {
				return
			}
			for index, plan := range group {
				if channel := plan.stream.DockerStream; channel == "" || channel == entry.Stream {
					observers[index](inner, false)
				}
			}
		}
	})
	for _, plan := range group {
		start := time.Time{}
		if plan.stream.Mode == "installation" && plan.stream.DockerStream != "" {
			start = coveredFrom
		}
		search.finishStream(plan, state, start)
	}
}

func (search *scopedScan) finishStream(plan *scopedStreamScan, fileState scanState, coveredFrom time.Time) {
	for id, streamState := range plan.observed {
		combined := search.selected[id].states[plan.stream.kind()]
		combined.started = combined.started || fileState.started
		if !streamState.first.IsZero() {
			combined.noteTime(streamState.first)
			combined.noteTime(streamState.last)
		}
		streamState.coveredFrom = coveredFrom
		if !coveredFrom.IsZero() {
			combined.coveredFrom = coveredFrom
		}
		combined.note(fileState.reason)
		combined.note(plan.content.reason)
		if plan.unattributed {
			combined.note("unattributed_records")
		}
		if !streamState.reaches(search.filter.From) {
			combined.note("retention_window")
		}
	}
}

func (search *scopedScan) add(row scopedRow, rawQuery string) {
	scope := search.selected[row.ScopeID]
	if !scope.pathPolicy.permits(row.Path) {
		row.Path = ""
	}
	if !search.filter.matches(row.Row) || (search.errorMessage != nil && (row.Kind != "error" || !search.errorMessage.MatchString(row.Message))) {
		return
	}
	search.counts.add(row.Row)
	if search.clientIPs != nil {
		search.clientIPs.add(row.IP)
	}
	if search.traffic != nil {
		search.traffic.add(row.Row)
	}
	row.ordinal = search.counts.matched
	if search.findings != nil {
		search.findings.add(row)
	} else {
		row.IPSource = ""
	}
	keepRow := len(search.newest) < search.limit || row.At.After(search.newest[0].At)
	if scope.routeDetails != nil && (keepRow || search.analytics != nil) && (row.Kind == "access" || row.Kind == "error") {
		row.CaseRouteExample = scope.routeDetails.example(row.Path, rawQuery, scope.visibleQueryKeys)
	}
	if search.analytics != nil {
		search.analytics.add(row)
	}
	if len(search.newest) < search.limit {
		heap.Push(&search.newest, row)
	} else if keepRow {
		search.newest[0] = row
		heap.Fix(&search.newest, 0)
	}
}

type dockerLogEntry struct {
	Log    string `json:"log"`
	Stream string `json:"stream"`
	Time   string `json:"time"`
}

func readDockerJSON(record []byte) (dockerLogEntry, bool) {
	var entry dockerLogEntry
	ok := json.Unmarshal(record, &entry) == nil && (entry.Stream == "stdout" || entry.Stream == "stderr")
	return entry, ok
}

func unwrapDockerJSON(record []byte, wantStream string) ([]byte, bool, bool) {
	entry, ok := readDockerJSON(record)
	if !ok {
		return nil, false, false
	}
	if wantStream != "" && entry.Stream != wantStream {
		return nil, false, true
	}
	return bytes.TrimRight([]byte(entry.Log), "\r\n"), true, true
}

type scopedRowHeap []scopedRow

func compareScopedRows(left, right scopedRow) int {
	if order := right.At.Compare(left.At); order != 0 {
		return order
	}
	return left.ordinal - right.ordinal
}
func (rows scopedRowHeap) Len() int           { return len(rows) }
func (rows scopedRowHeap) Less(i, j int) bool { return compareScopedRows(rows[i], rows[j]) > 0 }
func (rows scopedRowHeap) Swap(i, j int)      { rows[i], rows[j] = rows[j], rows[i] }
func (rows *scopedRowHeap) Push(value any)    { *rows = append(*rows, value.(scopedRow)) }
func (rows *scopedRowHeap) Pop() any {
	last := len(*rows) - 1
	row := (*rows)[last]
	*rows = (*rows)[:last]
	return row
}
