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
	IPSource         string            `json:"ipSource,omitempty"`
	Service          *serviceEvent     `json:"service,omitempty"`
	CaseRouteExample *caseRouteExample `json:"caseRouteExample,omitempty"`
	Row
	ScopeID  string `json:"scopeId"`
	StreamID string `json:"streamId"`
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
	for _, stream := range config.Streams {
		if stream.Enabled && job.includesKind(stream.kind()) {
			search.scanStream(stream, approvedHosts)
		}
	}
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

func (search *scopedScan) scanStream(stream V2Stream, approvedHosts map[string][]string) {
	observed := make(map[string]*scanState, len(stream.ScopeIDs))
	hosts := make(map[string]string)
	readQuery := false
	for _, scopeID := range stream.ScopeIDs {
		if stream.Mode == "host" {
			for _, host := range approvedHosts[scopeID] {
				hosts[host] = scopeID
			}
		}
		if scope := search.selected[scopeID]; scope != nil && !scope.excluded {
			observed[scopeID] = &scanState{}
			readQuery = readQuery || (scope.routeDetails != nil && scope.routeDetails.Query && len(scope.visibleQueryKeys) != 0)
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
	scanSourceFiles(budget, stream.Path, &fileState, search.filter, serviceWindowEnd, func(record []byte, truncated bool) recordObservation {
		if truncated {
			if stream.Envelope == "docker-json" {
				return recordObservation{skipped: true}
			}
			return skippedLogRecord(stream.Format, record, location, true)
		}
		if stream.Envelope == "docker-json" {
			inner, matched, ok := unwrapDockerJSON(record, stream.DockerStream)
			if !ok {
				return recordObservation{skipped: true}
			}
			if !matched || len(inner) == 0 {
				return recordObservation{}
			}
			record = inner
		}
		var rawQuery string
		var capture *string
		if readQuery {
			capture = &rawQuery
		}
		row, host, ok := parseV2Record(stream.Format, record, location, capture)
		if !ok {
			return skippedLogRecord(stream.Format, record, location, false)
		}
		scopeID := stream.ScopeIDs[0]
		if stream.Mode == "host" {
			if host == "" {
				if search.filter.includesTime(row.At) {
					unattributed = true
				}
				return recordObservation{}
			}
			scopeID = hosts[host]
		}
		if state := observed[scopeID]; state != nil {
			state.noteTime(row.At)
			row.ScopeID, row.StreamID = scopeID, stream.ID
			search.add(row, rawQuery)
		}
		return readLogRecord(stream.Format, record, location)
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
