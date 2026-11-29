package main

import (
	"bytes"
	"container/heap"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"
)

type v2Job struct {
	Job
	Revision         string       `json:"revision"`
	ScopeIDs         []string     `json:"scopeIds"`
	InvestigateUntil *time.Time   `json:"investigateUntil,omitempty"`
	Page             *pageRequest `json:"page,omitempty"`
}

func (job v2Job) validate(config Config, revision string, source string, now time.Time) error {
	if err := job.Job.validateVersion(source, now, job.InvestigateUntil != nil); err != nil {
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
	known := make(map[string]bool, len(config.Scopes))
	for _, scope := range config.Scopes {
		known[scope.ID] = true
	}
	for _, id := range job.ScopeIDs {
		if !known[id] {
			return errors.New("scoped job requests unknown or duplicate scope")
		}
		delete(known, id)
	}
	return nil
}

type scopedRow struct {
	ordinal  int
	IPSource string        `json:"ipSource,omitempty"`
	Service  *serviceEvent `json:"service,omitempty"`
	Row
	ScopeID  string `json:"scopeId"`
	StreamID string `json:"streamId"`
}

type scopedCoverage struct {
	Coverage
	ScopeID string `json:"scopeId"`
}

type v2Result struct {
	Page              *resultPage `json:"page,omitempty"`
	Findings          []finding   `json:"findings,omitempty"`
	FindingsEvaluated bool        `json:"findingsEvaluated,omitempty"`
	FindingsLimited   bool        `json:"findingsLimited,omitempty"`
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
	pathPolicy pathPolicy
	excluded   bool
	kinds      []string
	states     map[string]*scanState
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
		if job.Filter.Kind != "" {
			selected[scope.ID].kinds = []string{job.Filter.Kind}
		}
	}
	if job.Filter.Kind == "" {
		for _, stream := range config.Streams {
			if !stream.Enabled || (stream.kind() == "service" && job.InvestigateUntil == nil) {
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
				if (stream.kind() != "service" || job.InvestigateUntil != nil) && slices.Contains(stream.ScopeIDs, scopeID) && !slices.Contains(scope.kinds, stream.kind()) {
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
	findings *findingCollector
	filter   Filter
	limit    int
	budget   *scanBudget
	counts   rowCounts
	newest   scopedRowHeap
	selected map[string]*selectedScope
}

func scanV2(ctx context.Context, config Config, job v2Job, bytes int64) v2Result {
	search := scopedScan{filter: job.Filter, limit: job.rowsRequested(), counts: newRowCounts(),
		selected: selectedV2Scopes(config, job), budget: &scanBudget{ctx: ctx, remaining: bytes, seenFiles: make(map[fileIdentity]bool)}}
	if job.InvestigateUntil != nil {
		search.findings = newFindingCollector()
		search.limit = snapshotRowLimit
	}
	approvedHosts := make(map[string][]string, len(config.Scopes))
	for _, scope := range config.Scopes {
		approvedHosts[scope.ID] = scope.Hosts
	}
	for _, stream := range config.Streams {
		if stream.Enabled && (stream.kind() != "service" || job.InvestigateUntil != nil) && (job.Filter.Kind == "" || stream.kind() == job.Filter.Kind) {
			search.scanStream(stream, approvedHosts)
		}
	}
	result := emptyV2Result(job.Revision)
	available, complete := 0, 0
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
	result.ScannedBytes = bytes - search.budget.remaining
	result.Rows = append(result.Rows, search.newest...)
	slices.SortFunc(result.Rows, compareScopedRows)
	if search.findings != nil {
		result.FindingsEvaluated = true
		result.Findings, result.FindingsLimited = search.findings.results()
		result.FindingsLimited = result.FindingsLimited || result.Status != "complete"
		result.Rows = fitSnapshotRows(result)
	}
	return result
}

func (search *scopedScan) scanStream(stream V2Stream, approvedHosts map[string][]string) {
	observed := make(map[string]*scanState, len(stream.ScopeIDs))
	hosts := make(map[string]string)
	for _, scopeID := range stream.ScopeIDs {
		if stream.Mode == "host" {
			for _, host := range approvedHosts[scopeID] {
				hosts[host] = scopeID
			}
		}
		if scope := search.selected[scopeID]; scope != nil && !scope.excluded {
			observed[scopeID] = &scanState{}
		}
	}
	if len(observed) == 0 {
		return
	}
	location := time.UTC
	if stream.ParseTimezone != "" {
		load, err := time.LoadLocation(stream.ParseTimezone)
		if err != nil {
			for scopeID := range observed {
				search.selected[scopeID].states[stream.kind()].note("file_unavailable")
			}
			return
		}
		location = load
	}
	unattributed := false
	fileState := scanState{}
	// Docker json-file logs can have two streams (stdout access + stderr error) pointing to the same physical file.
	budget := search.budget
	if stream.Envelope == "docker-json" {
		budget = &scanBudget{ctx: search.budget.ctx, remaining: search.budget.remaining, seenFiles: make(map[fileIdentity]bool)}
		defer func() { search.budget.remaining = budget.remaining }()
	}
	var serviceWindowEnd time.Time
	if stream.Format == "service-jsonl" {
		serviceWindowEnd = search.filter.To
	}
	scanSourceFiles(budget, stream.Path, &fileState, serviceWindowEnd, func(record []byte) bool {
		if stream.Envelope == "docker-json" {
			inner, matched, ok := unwrapDockerJSON(record, stream.DockerStream)
			if !ok {
				return false
			}
			if !matched || len(inner) == 0 {
				return true
			}
			record = inner
		}
		row, host, ok := parseV2Record(stream.Format, record, location)
		if !ok {
			return false
		}
		scopeID := stream.ScopeIDs[0]
		if stream.Mode == "host" {
			if host == "" {
				if !row.At.Before(search.filter.From) && row.At.Before(search.filter.To) {
					unattributed = true
				}
				return true
			}
			scopeID = hosts[host]
		}
		if state := observed[scopeID]; state != nil {
			state.noteTime(row.At)
			row.ScopeID, row.StreamID = scopeID, stream.ID
			search.add(row)
		}
		return true
	})
	for id, streamState := range observed {
		combined := search.selected[id].states[stream.kind()]
		combined.started = combined.started || fileState.started
		if !streamState.first.IsZero() {
			combined.noteTime(streamState.first)
			combined.noteTime(streamState.last)
		}
		combined.note(fileState.reason)
		if unattributed {
			combined.note("unattributed_records")
		}
		if streamState.first.IsZero() || streamState.first.After(search.filter.From) {
			combined.note("retention_window")
		}
	}
}

func (search *scopedScan) add(row scopedRow) {
	if !search.selected[row.ScopeID].pathPolicy.permits(row.Path) {
		row.Path = ""
	}
	if !search.filter.matches(row.Row) {
		return
	}
	search.counts.add(row.Row)
	row.ordinal = search.counts.matched
	if search.findings != nil {
		search.findings.add(row)
	} else {
		row.IPSource = ""
	}
	if len(search.newest) < search.limit {
		heap.Push(&search.newest, row)
	} else if row.At.After(search.newest[0].At) {
		search.newest[0] = row
		heap.Fix(&search.newest, 0)
	}
}

func unwrapDockerJSON(record []byte, wantStream string) ([]byte, bool, bool) {
	var entry struct {
		Log    string `json:"log"`
		Stream string `json:"stream"`
	}
	if json.Unmarshal(record, &entry) != nil || (entry.Stream != "stdout" && entry.Stream != "stderr") {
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
