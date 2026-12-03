package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"container/heap"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	maxRecordBytes = 64 << 10
	maxDirEntries  = 4096
	maxRotations   = 128
)

var (
	rotationSuffix    = regexp.MustCompile(`^(?:\.[1-9][0-9]*|[.-][0-9]{8}|[.-][0-9]{4}-[0-9]{2}-[0-9]{2}(?:T[0-9]{2}-[0-9]{2}-[0-9]{2}(?:\.[0-9]+)?(?:-size|-time)?)?)$`)
	errScanLimit      = errors.New("scan limit reached")
	errLogUnavailable = errors.New("log unavailable")
)

type LogSource struct {
	Path   string `json:"path"`
	Format string `json:"format"`
}

func (source LogSource) kind() string {
	_, kind, _ := strings.Cut(source.Format, "-")
	if source.Format == "auth-jsonl" {
		return "auth"
	}
	return kind
}

type scanState struct {
	started     bool
	first       time.Time
	last        time.Time
	coveredFrom time.Time
	reason      string
}

func (state *scanState) note(reason string) {
	switch {
	case reason == "deadline" || reason == "scan_limit", state.reason == "":
		state.reason = reason
	}
}

func (state *scanState) noteTime(at time.Time) {
	if state.first.IsZero() || at.Before(state.first) {
		state.first = at
	}
	if state.last.IsZero() || at.After(state.last) {
		state.last = at
	}
}

func (state scanState) coverage(kind string, start time.Time) Coverage {
	entry := Coverage{Kind: kind, Status: "unavailable", Reason: state.reason}
	if !state.started {
		return entry
	}
	if state.first.IsZero() {
		if state.reason == "" && state.reaches(start) {
			entry.Status = "complete"
			return entry
		}
		if state.reason == "retention_window" && !state.coveredFrom.IsZero() {
			entry.Status = "partial"
		}
		if entry.Reason == "" {
			entry.Reason = "retention_window"
		}
		return entry
	}
	entry.From, entry.To = &state.first, &state.last
	switch {
	case state.reason != "":
		entry.Status = "partial"
	case !state.reaches(start):
		entry.Status, entry.Reason = "partial", "retention_window"
	default:
		entry.Status = "complete"
	}
	return entry
}

func (state scanState) reaches(start time.Time) bool {
	return (!state.first.IsZero() && !state.first.After(start)) ||
		(!state.coveredFrom.IsZero() && !state.coveredFrom.After(start))
}

func emptyResult() Result {
	return Result{Version: protocolVersion, Status: "unavailable", Rows: []Row{},
		Buckets: []Bucket{}, Coverage: []Coverage{}}
}

func searchKinds(filter Filter, logs []LogSource) []string {
	if filter.Kind != "" {
		return []string{filter.Kind}
	}
	kinds := []string{"access", "error"}
	for _, source := range logs {
		if source.kind() == "auth" {
			return append(kinds, "auth")
		}
	}
	return kinds
}

func unavailableResult(filter Filter, logs []LogSource, reason string) Result {
	result := emptyResult()
	for _, kind := range searchKinds(filter, logs) {
		result.Coverage = append(result.Coverage, Coverage{Kind: kind, Status: result.Status, Reason: reason})
	}
	return result
}

type searchScan struct {
	filter     Filter
	rowLimit   int
	budget     *scanBudget
	newest     rowHeap
	counts     rowCounts
	pathPolicy pathPolicy
}

func scan(ctx context.Context, config Config, location *time.Location, filter Filter, rowLimit int, byteLimit int64) Result {
	paths := pathPolicy{visible: config.VisiblePathPrefixes, sensitive: config.SensitivePathPrefixes}
	if filter.Path != "" && (safePath(filter.Path) != filter.Path || !paths.permits(filter.Path)) {
		return unavailableResult(filter, config.Logs, "excluded_path")
	}
	if filter.PathPrefix != "" && (safePath(filter.PathPrefix) != filter.PathPrefix || len(paths.visible) == 0) {
		return unavailableResult(filter, config.Logs, "excluded_path")
	}
	search := searchScan{filter: filter, rowLimit: rowLimit, pathPolicy: paths,
		budget: &scanBudget{ctx: ctx, remaining: byteLimit}, counts: newRowCounts()}
	result := emptyResult()
	complete, available := 0, 0
	for _, kind := range searchKinds(filter, config.Logs) {
		configured := false
		state := scanState{}
		for _, source := range config.Logs {
			if source.kind() == kind {
				configured = true
				stream := scanState{}
				search.scanSource(source, location, &stream)
				if !stream.first.IsZero() {
					state.noteTime(stream.first)
					state.noteTime(stream.last)
				}
				state.started = state.started || stream.started
				state.note(stream.reason)
				if stream.reason == "" && (stream.first.IsZero() || stream.first.After(filter.From)) {
					state.note("retention_window")
				}
			}
		}
		if !configured {
			state.note("not_configured")
		}
		coverage := state.coverage(kind, filter.From)
		result.Coverage = append(result.Coverage, coverage)
		if coverage.Status == "complete" {
			complete++
		}
		if coverage.Status != "unavailable" {
			available++
		}
	}
	switch {
	case complete == len(result.Coverage):
		result.Status = "complete"
	case available > 0:
		result.Status = "partial"
	}
	result.ScannedBytes = byteLimit - search.budget.remaining
	search.counts.apply(&result)
	for _, row := range search.newest {
		result.Rows = append(result.Rows, row)
	}
	slices.SortStableFunc(result.Rows, func(left, right Row) int { return right.At.Compare(left.At) })

	return result
}

func (search *searchScan) add(row Row) {
	if !search.pathPolicy.permits(row.Path) {
		row.Path = ""
	}
	if !search.filter.matches(row) {
		return
	}
	search.counts.add(row)
	if len(search.newest) < search.rowLimit {
		heap.Push(&search.newest, row)
	} else if row.At.After(search.newest[0].At) {
		search.newest[0] = row
		heap.Fix(&search.newest, 0)
	}
}

type rowCounts struct {
	matched  int
	buckets  map[time.Time]int
	statuses map[string]int
	outcomes map[string]int
}

func newRowCounts() rowCounts {
	return rowCounts{buckets: make(map[time.Time]int), statuses: make(map[string]int), outcomes: make(map[string]int)}
}

func (counts *rowCounts) add(row Row) {
	counts.matched++
	if row.Kind == "access" && row.Status != 0 {
		counts.statuses[strconv.Itoa(row.Status)]++
	}
	if row.Outcome != "" {
		counts.outcomes[row.Outcome]++
	}
	counts.buckets[row.At.Truncate(time.Hour)]++
}

func (counts *rowCounts) apply(result *Result) {
	result.Matched = counts.matched
	result.StatusCounts = counts.statuses
	result.OutcomeCounts = counts.outcomes
	for at, count := range counts.buckets {
		result.Buckets = append(result.Buckets, Bucket{At: at, Count: count})
	}
	slices.SortFunc(result.Buckets, func(left, right Bucket) int { return left.At.Compare(right.At) })
}

func (search *searchScan) scanSource(source LogSource, location *time.Location, state *scanState) {
	scanSourceFiles(search.budget, source.Path, state, search.filter, time.Time{}, search.consumeRecords(source.Format, location, state))
}

func scanSourceFiles(budget *scanBudget, sourcePath string, state *scanState, filter Filter, serviceWindowEnd time.Time, consume recordReader) {
	scanSourceFilesWithObserver(budget, sourcePath, state, serviceWindowEnd, func() recordObserver {
		return observeLogRecords(state, filter, consume)
	})
}

func scanSourceFilesWithObserver(budget *scanBudget, sourcePath string, state *scanState, serviceWindowEnd time.Time, observer func() recordObserver) {
	if err := budget.check(); err != nil {
		state.note(scanErrorReason(err))
		return
	}
	root, err := openLogRoot(filepath.Dir(sourcePath))
	if err != nil {
		state.note("file_unavailable")
		return
	}
	defer root.Close()
	base := filepath.Base(sourcePath)
	active := logCandidate{name: base}
	active.info, _ = root.Lstat(base)
	if !serviceWindowEnd.IsZero() {
		// Service exports replace the complete snapshot. The validated open inode
		// supplies both records and the cutoff even when a refresh renames a new file over it.
		if err := scanLogFileWithObserver(budget, root, active, state, observer()); err != nil {
			state.note(scanErrorReason(err))
		} else if serviceWindowEnd.After(active.modified()) {
			state.note("retention_window")
		}
		return
	}
	rotated, err := rotatedFiles(root, base)
	if err != nil {
		state.note(scanErrorReason(err))
	}
	candidates := append([]logCandidate{active}, rotated...)
	var visited []os.FileInfo
	for _, candidate := range candidates {
		if err := budget.check(); err != nil {
			state.note(scanErrorReason(err))
			break
		}
		if candidate.info != nil && slices.ContainsFunc(visited, func(info os.FileInfo) bool {
			return os.SameFile(candidate.info, info)
		}) {
			state.note("file_unavailable")
			continue
		}
		remaining := budget.remaining
		err := scanLogFileWithObserver(budget, root, candidate, state, observer())
		if err == nil || budget.remaining < remaining {
			visited = append(visited, candidate.info)
		}
		if err != nil {
			state.note(scanErrorReason(err))
		}
	}
	if active.info != nil {
		current, err := root.Lstat(base)
		if err != nil || !os.SameFile(active.info, current) || current.Size() < active.info.Size() {
			state.note("file_unavailable")
		}
	}
}

func scanErrorReason(err error) string {
	switch {
	case errors.Is(err, errScanLimit):
		return "scan_limit"
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return "deadline"
	default:
		return "file_unavailable"
	}
}

func openLogRoot(path string) (*os.Root, error) {
	root, err := os.OpenRoot(string(filepath.Separator))
	if err != nil {
		return nil, err
	}
	for _, part := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		if part == "" {
			continue
		}
		before, err := root.Lstat(part)
		if err != nil {
			root.Close()
			return nil, err
		}
		if !before.IsDir() {
			root.Close()
			return nil, errLogUnavailable
		}
		next, err := root.OpenRoot(part)
		root.Close()
		if err != nil {
			return nil, err
		}
		after, err := next.Stat(".")
		if err != nil || !os.SameFile(before, after) {
			next.Close()
			return nil, errLogUnavailable
		}
		root = next
	}
	return root, nil
}

type logCandidate struct {
	name string
	info os.FileInfo
}

func (file logCandidate) modified() time.Time {
	if file.info == nil {
		return time.Time{}
	}
	return file.info.ModTime()
}

func rotatedFiles(root *os.Root, base string) ([]logCandidate, error) {
	dir, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	entries, err := dir.ReadDir(maxDirEntries + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	candidates := make([]logCandidate, 0)
	numbered := make(map[int]bool)
	logicalNames := make(map[string]bool)
	var coverageErr error
	for _, entry := range entries {
		name := entry.Name()
		if !isRotation(base, name) {
			continue
		}
		logical := strings.TrimSuffix(name, ".gz")
		if logicalNames[logical] {
			coverageErr = errLogUnavailable
			continue
		}
		logicalNames[logical] = true
		if index := numericRotation(base, logical); index > 0 {
			numbered[index] = true
		}
		info, _ := root.Lstat(name)
		candidates = append(candidates, logCandidate{name: name, info: info})
	}
	for index := 1; index <= len(numbered); index++ {
		if !numbered[index] {
			coverageErr = errLogUnavailable
		}
	}
	slices.SortFunc(candidates, func(left, right logCandidate) int {
		if order := right.modified().Compare(left.modified()); order != 0 {
			return order
		}
		return strings.Compare(left.name, right.name)
	})
	if len(entries) > maxDirEntries || len(candidates) > maxRotations {
		coverageErr = errScanLimit
	}
	return candidates[:min(maxRotations, len(candidates))], coverageErr
}

func numericRotation(base, name string) int {
	suffix, ok := strings.CutPrefix(name, base+".")
	if !ok {
		return 0
	}
	if len(suffix) == 8 {
		if day, err := time.Parse("20060102", suffix); err == nil && day.Year() >= 1970 {
			return 0
		}
	}
	if index, err := strconv.Atoi(suffix); err == nil {
		return index
	}
	return 0
}

func isRotation(base string, name string) bool {
	name = strings.TrimSuffix(name, ".gz")
	if name == base {
		return false
	}
	if suffix, ok := strings.CutPrefix(name, base); ok && rotationSuffix.MatchString(suffix) {
		return true
	}
	extension := filepath.Ext(base)
	if extension != "" && strings.HasSuffix(name, extension) {
		stem := strings.TrimSuffix(base, extension)
		suffix, ok := strings.CutPrefix(strings.TrimSuffix(name, extension), stem)
		return ok && strings.HasPrefix(suffix, "-") && rotationSuffix.MatchString(suffix)
	}
	return false
}

func (search *searchScan) scanFile(root *os.Root, candidate logCandidate, format string, location *time.Location, state *scanState) error {
	return scanLogFile(search.budget, root, candidate, state, search.filter, search.consumeRecords(format, location, state))
}

func (search *searchScan) consumeRecords(format string, location *time.Location, state *scanState) recordReader {
	return func(record []byte, truncated bool) recordObservation {
		if truncated {
			return skippedLogRecord(format, record, location, true)
		}
		row, ok := parseRecord(format, record, location)
		if !ok {
			return skippedLogRecord(format, record, location, false)
		}
		state.noteTime(row.At)
		search.add(row)
		return readLogRecord(format, record, location)
	}
}

func openLogFile(root *os.Root, candidate logCandidate) (*os.File, os.FileInfo, error) {
	before := candidate.info
	if before == nil || !before.Mode().IsRegular() {
		return nil, nil, errLogUnavailable
	}
	file, err := root.OpenFile(candidate.name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	after, err := file.Stat()
	if err != nil || !after.Mode().IsRegular() || !os.SameFile(before, after) {
		file.Close()
		return nil, nil, errLogUnavailable
	}
	if stat, ok := after.Sys().(*syscall.Stat_t); ok && stat.Nlink != 1 {
		file.Close()
		return nil, nil, errLogUnavailable
	}
	return file, after, nil
}

func scanLogFile(budget *scanBudget, root *os.Root, candidate logCandidate, state *scanState, filter Filter, consume recordReader) error {
	return scanLogFileWithObserver(budget, root, candidate, state, observeLogRecords(state, filter, consume))
}

type recordObserver func([]byte, bool)

func observeLogRecords(state *scanState, filter Filter, consume recordReader) recordObserver {
	var traceAt time.Time
	traceStarted := false
	return func(record []byte, truncated bool) {
		entry := consume(record, truncated)
		switch entry.trace {
		case phpErrorEntry:
			traceAt, traceStarted = entry.at, false
		case phpTraceStart:
			entry.at, traceStarted = traceAt, !traceAt.IsZero()
		case phpTraceLine:
			if traceStarted {
				entry.at = traceAt
			} else {
				traceAt = time.Time{}
			}
		default:
			traceAt, traceStarted = time.Time{}, false
		}
		if entry.skipped && (entry.at.IsZero() || filter.includesTime(entry.at)) {
			state.note("invalid_record")
		}
	}
}

func scanLogFileWithObserver(budget *scanBudget, root *os.Root, candidate logCandidate, state *scanState, observe recordObserver) error {
	file, after, err := openLogFile(root, candidate)
	if err != nil {
		return err
	}
	defer file.Close()
	if budget.seenFiles != nil {
		if stat, ok := after.Sys().(*syscall.Stat_t); ok {
			id := fileIdentity{device: uint64(stat.Dev), inode: uint64(stat.Ino)}
			if budget.seenFiles[id] {
				return errLogUnavailable
			}
			budget.seenFiles[id] = true
		}
	}
	snapshot := &io.LimitedReader{R: file, N: after.Size()}
	var stream io.Reader = contextReader{ctx: budget.ctx, source: snapshot}
	if strings.HasSuffix(candidate.name, ".gz") {
		compressed, err := gzip.NewReader(stream)
		if err != nil {
			return err
		}
		defer compressed.Close()
		stream = compressed
	}
	state.started = true
	reader := bufio.NewReaderSize(budgetReader{budget: budget, source: stream}, maxRecordBytes)
	discarded := false
	for {
		record, err := reader.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			if !discarded {
				observe(record, true)
			}
			discarded = true
			continue
		}
		record = bytes.TrimRight(record, "\r\n")
		if !discarded && len(record) > 0 && (err == nil || errors.Is(err, io.EOF)) {
			observe(record, false)
		}
		discarded = false
		if errors.Is(err, io.EOF) {
			if snapshot.N != 0 {
				return errLogUnavailable
			}
			return nil
		}
		if err != nil {
			return err
		}
	}
}

type fileIdentity struct {
	device uint64
	inode  uint64
}

type scanBudget struct {
	ctx       context.Context
	remaining int64
	seenFiles map[fileIdentity]bool
}

func (budget *scanBudget) check() error {
	if err := budget.ctx.Err(); err != nil {
		return err
	}
	if budget.remaining == 0 {
		return errScanLimit
	}
	return nil
}

type budgetReader struct {
	budget *scanBudget
	source io.Reader
}

func (reader budgetReader) Read(data []byte) (int, error) {
	if err := reader.budget.check(); err != nil {
		return 0, err
	}
	count, err := reader.source.Read(data[:min(int64(len(data)), reader.budget.remaining)])
	reader.budget.remaining -= int64(count)
	return count, err
}

type contextReader struct {
	ctx    context.Context
	source io.Reader
}

func (reader contextReader) Read(data []byte) (int, error) {
	if err := reader.ctx.Err(); err != nil {
		return 0, err
	}
	return reader.source.Read(data)
}

type rowHeap []Row

func (rows rowHeap) Len() int                  { return len(rows) }
func (rows rowHeap) Less(left, right int) bool { return rows[left].At.Before(rows[right].At) }
func (rows rowHeap) Swap(left, right int)      { rows[left], rows[right] = rows[right], rows[left] }
func (rows *rowHeap) Push(value any)           { *rows = append(*rows, value.(Row)) }
func (rows *rowHeap) Pop() any {
	last := len(*rows) - 1
	value := (*rows)[last]
	*rows = (*rows)[:last]
	return value
}
