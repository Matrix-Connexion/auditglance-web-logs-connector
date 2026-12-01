package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func negotiationJob(kind string, limit int) v2Job {
	until := time.Now().UTC().Add(10 * time.Minute)
	return v2Job{Job: Job{ID: v2Revision, SourceID: v2InstallID, ExpiresAt: time.Now().Add(time.Minute), Filter: dayFilter(kind), RowLimit: &limit}, Revision: v2Revision, ScopeIDs: []string{v2SiteA}, InvestigateUntil: &until}
}

func TestInvestigationPagesStableAcrossRotationAndBindings(t *testing.T) {
	path := filepath.Join(logDir(t), "shared.log")
	var lines strings.Builder
	for i := 0; i < 9; i++ {
		fmt.Fprintf(&lines, "alpha.example 192.0.2.1 - - [01/Dec/2025:09:00:00 +0000] \"GET /public/%d?token=hidden HTTP/1.1\" 404 1 \"-\" \"-\"\n", i)
	}
	writeLog(t, path, lines.String())
	cfg := hostFixture(path)
	dir := t.TempDir()
	job := negotiationJob("access", 2)
	all := scanV2(context.Background(), cfg, job, maxScanBytes)
	first := firstInvestigationPage(dir, job, all, time.Now())
	if first.Page == nil || first.Page.Total != 9 || first.Page.NextOffset != 2 || len(first.Rows) != 2 || first.Matched != 9 || !first.FindingsEvaluated || len(first.Findings) != 1 || first.Findings[0].Distinct != 8 {
		t.Fatalf("first page %+v", first)
	}
	writeLog(t, path, "")
	child := job
	child.ID = v2StreamID
	child.Page = &pageRequest{ParentJobID: job.ID, Offset: 2}
	seen := map[string]bool{first.Rows[0].Path: true, first.Rows[1].Path: true}
	for child.Page.Offset > 0 {
		next := continuedInvestigationPage(dir, cfg, child, time.Now())
		if next.Page == nil || len(next.Rows) == 0 || next.Matched != 9 || next.ScannedBytes != first.ScannedBytes || len(next.Findings) != 0 || next.FindingsEvaluated {
			t.Fatalf("continuation %+v", next)
		}
		for _, row := range next.Rows {
			if seen[row.Path] || strings.Contains(row.Path, "hidden") {
				t.Fatalf("invalid page overlap %+v", row)
			}
			seen[row.Path] = true
		}
		child.Page.Offset = next.Page.NextOffset
	}
	if len(seen) != 9 {
		t.Fatalf("lost rows %v", seen)
	}
	child.Page.Offset = 2
	for _, change := range []func(*v2Job){func(j *v2Job) { j.ScopeIDs = []string{v2SiteB} }, func(j *v2Job) { j.Filter.Status = 404 }, func(j *v2Job) { j.Revision = v2InstallID }, func(j *v2Job) { v := j.InvestigateUntil.Add(time.Second); j.InvestigateUntil = &v }} {
		mismatch := child
		change(&mismatch)
		if got := continuedInvestigationPage(dir, cfg, mismatch, time.Now()); got.Coverage[0].Reason != "snapshot_unavailable" || len(got.Rows) != 0 {
			t.Fatalf("binding failure %+v", got)
		}
	}
	entries := mustReadDir(t, filepath.Join(dir, "investigations"))
	if len(entries) != 1 {
		t.Fatal("missing parent snapshot")
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, "investigations", entry.Name()))
		info, _ := entry.Info()
		if err != nil || strings.Contains(string(data), "hidden") || strings.Contains(string(data), "findings") || info.Mode().Perm() != 0600 {
			t.Fatalf("unsafe snapshot %q", entry.Name())
		}
	}
	if got := continuedInvestigationPage(dir, cfg, child, job.InvestigateUntil.Add(time.Second)); got.Coverage[0].Reason != "snapshot_unavailable" {
		t.Fatal("expired snapshot served")
	}
}

func mustReadDir(t *testing.T, dir string) []os.DirEntry {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	return entries
}

func TestInvestigationRulesUseVisibleRowsAndNegotiatedProvenance(t *testing.T) {
	path := filepath.Join(logDir(t), "caddy.log")
	var lines strings.Builder
	for i := 0; i < 10; i++ {
		fmt.Fprintf(&lines, "{\"ts\":1764579600,\"status\":429,\"request\":{\"host\":\"alpha.example\",\"method\":\"GET\",\"uri\":\"/public?private=yes\",\"client_ip\":\"192.0.2.%d\",\"remote_ip\":\"198.51.100.2\"}}\n", i%3+1)
	}
	writeLog(t, path, lines.String())
	cfg := hostFixture(path)
	cfg.Installations[0].Server = "caddy"
	cfg.Streams[0].Format = "caddy-access"
	job := negotiationJob("access", 1)
	scan := scanV2(context.Background(), cfg, job, maxScanBytes)
	result := firstInvestigationPage(t.TempDir(), job, scan, time.Now())
	if len(result.Rows) != 1 || result.Rows[0].IPSource != "caddy_client" || len(result.Findings) != 1 || result.Findings[0].Rule != "rate_limited_endpoint" || result.Findings[0].Count != 10 || len(result.Findings[0].Evidence) != 3 {
		t.Fatalf("rule results %+v", result)
	}
	cfg.Scopes[0].VisiblePathPrefixes = nil
	if got := scanV2(context.Background(), cfg, job, maxScanBytes); len(got.Findings) > 0 {
		t.Fatal("hidden path used for grouping")
	}
	job.InvestigateUntil = nil
	legacy, _ := json.Marshal(scanV2(context.Background(), cfg, job, maxScanBytes))
	for _, field := range []string{"findings", "ipSource", "page"} {
		if strings.Contains(string(legacy), field) {
			t.Fatalf("unexpected legacy wire %s", legacy)
		}
	}
}

func TestInvestigationServiceAllowlist(t *testing.T) {
	path := filepath.Join(logDir(t), "service.jsonl")
	writeLog(t, path, `{"timestamp":"2025-12-01T09:00:00Z","unit":"nginx.service","event":"reloaded","message":"private"}
{"timestamp":"2025-12-01T09:00:00Z","unit":"bad/path.service","event":"started"}
{"timestamp":"2025-12-01T09:00:00Z","unit":"foo.service","event":"private"}
`)
	cfg := hostFixture(path)
	cfg.Scopes[0].Kind = "installation"
	cfg.Scopes[0].Hosts = nil
	cfg.Streams[0].Format = "service-jsonl"
	cfg.Streams[0].Mode = "installation"
	cfg.Streams[0].ScopeIDs = []string{v2SiteA}
	if err := cfg.validateV2(); err != nil {
		t.Fatal(err)
	}
	job := negotiationJob("service", 2)
	if err := job.validate(cfg, v2Revision, v2InstallID, time.Now()); err != nil {
		t.Fatal(err)
	}
	got := scanV2(context.Background(), cfg, job, maxScanBytes)
	if got.Matched != 1 || got.Rows[0].Service == nil || got.Rows[0].Service.Event != "reloaded" {
		t.Fatalf("normalized service %+v", got)
	}
	encoded, _ := json.Marshal(got)
	if strings.Contains(string(encoded), "private") {
		t.Fatal("service fields leaked")
	}
	if job.Job.validate(v2InstallID, time.Now()) == nil {
		t.Fatal("v1 accepted service filter")
	}
}

func TestInvestigationUnavailableDoesNotAdvertisePages(t *testing.T) {
	cfg := hostFixture(filepath.Join(logDir(t), "missing.log"))
	job := negotiationJob("", 100)
	result := firstInvestigationPage(t.TempDir(), job, scanV2(context.Background(), cfg, job, maxScanBytes), time.Now())
	if result.Status != "unavailable" || result.Page != nil {
		t.Fatalf("unavailable page %+v", result)
	}
}

func TestInvestigationSnapshotAndPageHandleWorstCaseJSONSize(t *testing.T) {
	dir := t.TempDir()
	job := negotiationJob("", 500)
	full := emptyV2Result(job.Revision)
	full.Status = "complete"
	full.Matched = 3000
	for i := 0; i < full.Matched; i++ {
		full.Rows = append(full.Rows, scopedRow{ScopeID: v2SiteA, StreamID: v2StreamID, Row: Row{At: job.Filter.From.Add(time.Duration(-i) * time.Nanosecond), Kind: "error", Message: strings.Repeat("<", 300)}})
	}
	small := full
	small.Rows = slices.Clone(full.Rows)
	for i := range small.Rows {
		small.Rows[i].Message = ""
	}
	if got := len(fitSnapshotRows(small, nil)); got != snapshotRowLimit {
		t.Fatalf("small record snapshot kept %d", got)
	}
	full.Rows = fitSnapshotRows(full, nil)
	if n := len(full.Rows); n >= snapshotRowLimit || n <= 1 {
		t.Fatalf("snapshot rows %d", n)
	}
	full.FindingsEvaluated = true
	for range 24 {
		full.Findings = append(full.Findings, finding{ScopeID: v2SiteA, Rule: "test", Count: 5, Evidence: full.Rows[:3]})
	}
	result := firstInvestigationPage(dir, job, full, time.Now())
	bytes, err := json.Marshal(result)
	if err != nil || len(bytes) > investigationWireLimit || len(result.Rows) < 1 || result.Page.NextOffset != len(result.Rows) || result.Page.Total != len(full.Rows) || result.Page.Total >= result.Matched || len(result.Findings) != 24 {
		t.Fatalf("bad capped result bytes=%d rows=%d page=%+v", len(bytes), len(result.Rows), result.Page)
	}
	files := mustReadDir(t, filepath.Join(dir, "investigations"))
	info, err := files[0].Info()
	if err != nil || info.Size() > snapshotByteLimit {
		t.Fatalf("snapshot size=%d", info.Size())
	}
}

func TestInvestigationStoreRemovesExpiredTempsAndEvictsOldest(t *testing.T) {
	dir := t.TempDir()
	location, err := snapshotDirectory(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	writeLog(t, filepath.Join(location, ".write-interrupted"), "private")
	name := func(i int) string {
		return snapshotName(fmt.Sprintf("00000000-0000-4000-8000-%012d", i), now.Add(time.Duration(i)*time.Minute))
	}
	for i := 0; i <= 8; i++ {
		f, err := os.OpenFile(filepath.Join(location, name(i)), os.O_CREATE|os.O_RDWR, 0600)
		if err != nil {
			t.Fatal(err)
		}
		err = f.Truncate(snapshotByteLimit)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := cleanInvestigationStore(dir, now, snapshotByteLimit); err != nil {
		t.Fatal(err)
	}
	remaining := mustReadDir(t, location)
	if len(remaining) != 7 || remaining[0].Name() != name(2) {
		t.Fatalf("wrong eviction order %v", remaining)
	}
}

func TestInvestigationFindingThresholdsAndCollectorLimits(t *testing.T) {
	stamp := at("2025-12-01T09:00:00Z")
	collector := newFindingCollector()
	row := scopedRow{ScopeID: v2SiteA, Row: Row{Kind: "auth", IP: "192.0.2.1", Outcome: "failure", At: stamp}}
	for i := 0; i < 4; i++ {
		collector.add(row)
	}
	next := row
	next.At = stamp.Add(5 * time.Minute)
	collector.add(next)
	next = row
	next.ScopeID = v2SiteB
	collector.add(next)
	next = row
	next.Outcome = "success"
	collector.add(next)
	if found, _ := collector.results(); len(found) > 0 {
		t.Fatal("mixed windows, scopes or outcomes")
	}
	collector.add(row)
	if found, limited := collector.results(); limited || len(found) != 1 || found[0].Count != 5 || !found[0].From.Equal(stamp) || !found[0].To.Equal(stamp.Add(5*time.Minute)) {
		t.Fatalf("threshold %+v", found)
	}
	for i := 1; i < 12; i++ {
		row.At = stamp.Add(time.Duration(i) * 5 * time.Minute)
		for range 5 {
			collector.add(row)
		}
	}
	found, limited := collector.results()
	if !limited || len(found) != 8 || !found[0].From.Equal(row.At) || !found[7].From.Equal(stamp.Add(20*time.Minute)) {
		t.Fatalf("bounded recent findings %+v", found)
	}
	for i := 0; i <= maxFindingGroups; i++ {
		row.IP = fmt.Sprintf("192.0.%d.%d", i/256, i%256)
		collector.add(row)
	}
	if len(collector.rules["sign_in_failures"]) != maxFindingGroups || !collector.limited {
		t.Fatal("finding group cap missing")
	}
}

func TestInvestigationAuthAndRemoteProvenance(t *testing.T) {
	path := filepath.Join(logDir(t), "auth.jsonl")
	writeLog(t, path, strings.Repeat(`{"timestamp":"2025-12-01T09:00:00Z","ip":"192.0.2.1","outcome":"failure","email":"never-export@example.com"}`+"\n", 5))
	cfg := hostFixture(path)
	cfg.Streams[0].Format = "auth-jsonl"
	cfg.Streams[0].Mode = "dedicated"
	cfg.Streams[0].ScopeIDs = []string{v2SiteA}
	job := negotiationJob("auth", 1)
	found := scanV2(context.Background(), cfg, job, maxScanBytes)
	if len(found.Findings) != 1 || found.Findings[0].Evidence[0].IPSource != "auth_event" {
		t.Fatalf("auth evidence %+v", found)
	}
	data, _ := json.Marshal(found)
	if strings.Contains(string(data), "never-export") {
		t.Fatal("unapproved auth input returned")
	}
	writeLog(t, path, `{"ts":1764579600,"request":{"remote_ip":"198.51.100.9","client_ip":"invalid","host":"alpha.example"}}`+"\n")
	cfg.Streams[0].Format = "caddy-access"
	job.Filter.Kind = "access"
	found = scanV2(context.Background(), cfg, job, maxScanBytes)
	if len(found.Rows) != 1 || found.Rows[0].IPSource != "caddy_remote" || found.Rows[0].IP != "198.51.100.9" {
		t.Fatalf("remote address %+v", found)
	}
}

func TestOldProtocolResultsFitWireBudgetWithoutInvestigationFields(t *testing.T) {
	legacy := emptyResult()
	scoped := emptyV2Result(v2Revision)
	legacy.Status, scoped.Status = "complete", "complete"
	legacy.Matched, scoped.Matched = 500, 500
	row := Row{At: at("2025-12-01T09:00:00Z"), Kind: "error", Message: strings.Repeat("<", 300)}
	for range 500 {
		legacy.Rows = append(legacy.Rows, row)
		scoped.Rows = append(scoped.Rows, scopedRow{Row: row, ScopeID: v2SiteA, StreamID: v2StreamID})
	}
	for _, result := range []any{legacy, scoped} {
		data, err := encodeResult(result)
		var got struct {
			Matched int
			Rows    []json.RawMessage
		}
		if err != nil || len(data) > investigationWireLimit || json.Unmarshal(data, &got) != nil || got.Matched != 500 || len(got.Rows) == 0 || len(got.Rows) >= 500 || strings.Contains(string(data), "\"page\"") {
			t.Fatalf("legacy body length %d, output rows %d, error %v", len(data), len(got.Rows), err)
		}
	}
}

// The connector deliberately scans in a child process. Exercise the same private
// worker entry point when processV2Job launches this test binary.
func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == "-scan-worker-v2" {
		if err := runV2ScanWorker(os.Stdin, os.Stdout); err != nil {
			os.Exit(1)
		}
		return
	}
	os.Exit(m.Run())
}

func TestInvestigationPostsParentAndChildOverScopedResultEndpoint(t *testing.T) {
	reqs := make(chan v2Result, 2)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, investigationWireLimit+1))
		var v v2Result
		if err != nil || len(body) > investigationWireLimit || strictJSON(body, &v) != nil || !strings.HasPrefix(r.URL.Path, "/v2/connector/jobs/") {
			http.Error(w, "invalid", 400)
			return
		}
		reqs <- v
		_, _ = w.Write([]byte(`{"version":2}`))
	}))
	defer srv.Close()
	path := filepath.Join(logDir(t), "auth.jsonl")
	var lines strings.Builder
	for i := 0; i < 7; i++ {
		fmt.Fprintf(&lines, "{\"timestamp\":\"2025-12-01T09:00:0%dZ\",\"ip\":\"192.0.2.1\",\"outcome\":\"failure\"}\n", i)
	}
	writeLog(t, path, lines.String())
	cfg := hostFixture(path)
	cfg.Streams[0].Format = "auth-jsonl"
	cfg.Streams[0].Mode = "dedicated"
	cfg.Streams[0].ScopeIDs = []string{v2SiteA}
	cfg.StateDir = filepath.Join(t.TempDir(), "state")
	cfg.ConnectorBase = srv.URL
	state, err := openState(cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer state.close()
	client := connectorClient{http: srv.Client()}
	parent := negotiationJob("auth", 2)
	run := func(job v2Job) v2Result {
		t.Helper()
		if err := processV2Job(context.Background(), cfg, client, state, v2InstallID, v2Revision, job); err != nil {
			t.Fatal(err)
		}
		return <-reqs
	}
	result := run(parent)
	if result.Page == nil || result.Page.NextOffset != 2 || len(result.Rows) != 2 || result.Rows[0].At.Second() != 6 || result.Findings[0].Count != 7 {
		t.Fatalf("parent worker result %+v", result)
	}
	writeLog(t, path, "")
	child := parent
	child.ID = v2StreamID
	child.Page = &pageRequest{ParentJobID: parent.ID, Offset: 2}
	next := run(child)
	if next.Page == nil || next.Page.NextOffset != 4 || len(next.Rows) != 2 || next.Rows[0].At.Second() != 4 || next.Matched != 7 || next.ScannedBytes != result.ScannedBytes || next.FindingsEvaluated {
		t.Fatalf("child worker result %+v", next)
	}
}

func TestInvestigationCountsAll429sAndProvesDistinctIPs(t *testing.T) {
	collector := newFindingCollector()
	row := scopedRow{ScopeID: v2SiteA, Row: Row{At: at("2025-12-01T09:00:00Z"), Kind: "access", Status: 429, Path: "/public", Method: "GET"}}
	for range 7 {
		collector.add(row)
	}
	for i := 1; i <= 3; i++ {
		row.IP = fmt.Sprintf("192.0.2.%d", i)
		collector.add(row)
	}
	found, _ := collector.results()
	if len(found) != 1 || found[0].Count != 10 || found[0].Distinct != 3 || len(found[0].Evidence) != 3 {
		t.Fatalf("429 count and IP diversity %+v", found)
	}
	for _, evidence := range found[0].Evidence {
		if evidence.IP == "" {
			t.Fatal("missing IP cannot demonstrate diversity")
		}
	}
}

func TestServiceSnapshotCoverageStopsAtExportCutoff(t *testing.T) {
	dir := logDir(t)
	path := filepath.Join(dir, serviceJournalFilename)
	cfg := hostFixture(path)
	cfg.Scopes[0].Kind, cfg.Scopes[0].Hosts = "installation", nil
	cfg.Streams[0].Format, cfg.Streams[0].Mode, cfg.Streams[0].ScopeIDs = "service-jsonl", "installation", []string{v2SiteA}
	job := negotiationJob("service", 100)
	cutoff := job.Filter.From.Add(-time.Hour)
	publish := func(end time.Time, input string) {
		t.Helper()
		read := func(_ []string, consume func(io.Reader) error) error { return consume(strings.NewReader(input)) }
		if err := publishServiceJournal(dir, os.Getgid(), []string{"nginx.service"}, end, read); err != nil {
			t.Fatal(err)
		}
	}
	managerRecord := func(stamp time.Time) string {
		return fmt.Sprintf(`{"__REALTIME_TIMESTAMP":"%d","_PID":"1","UNIT":"nginx.service","MESSAGE_ID":"39f53479d3a045ac8e11786248231fbf"}`+"\n", stamp.UnixMicro())
	}
	oldRecord := managerRecord(cutoff.Add(-time.Hour))
	publish(cutoff, oldRecord)
	failure := func([]string, func(io.Reader) error) error { return fmt.Errorf("journal unavailable") }
	if err := publishServiceJournal(dir, os.Getgid(), []string{"nginx.service"}, job.Filter.To, failure); err == nil {
		t.Fatal("expected failed refresh")
	}
	scan := func() v2Result { return scanV2(context.Background(), cfg, job, maxScanBytes) }
	if stale := scan(); stale.Status != "partial" || stale.Matched != 0 || stale.Coverage[0].Reason != "retention_window" {
		t.Fatalf("stale export reported complete zero: %+v", stale)
	}
	publish(job.Filter.To, oldRecord+managerRecord(job.Filter.From))
	if fresh := scan(); fresh.Status != "complete" || fresh.Matched != 1 || fresh.Rows[0].Service.Event != "started" {
		t.Fatalf("atomically replaced export not read: %+v", fresh)
	}
	// An old renamed copy may remain in the directory. A complete export is a snapshot, so old copies cannot establish earlier coverage or repeat old events.
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	publish(job.Filter.To, "")
	if empty := scan(); empty.Status != "unavailable" || empty.Matched != 0 || empty.Coverage[0].Reason != "retention_window" {
		t.Fatalf("fresh empty export invented historical coverage: %+v", empty)
	}
}

func TestServiceSnapshotKeepsOpenedExportWhenReplacedDuringScan(t *testing.T) {
	dir := logDir(t)
	path := filepath.Join(dir, "events.jsonl")
	staged := filepath.Join(dir, ".events-next")
	before := at("2025-12-01T08:00:00Z")
	end := before.Add(time.Hour)
	writeLog(t, path, "old row one\nold row two\n")
	writeLog(t, staged, "new row\n")
	if err := os.Chtimes(path, before, before); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(staged, end, end); err != nil {
		t.Fatal(err)
	}
	var seen []string
	state := scanState{}
	budget := &scanBudget{ctx: context.Background(), remaining: maxScanBytes}
	scanSourceFiles(budget, path, &state, Filter{From: before, To: end}, end, func(row []byte, _ bool) recordObservation {
		if len(seen) == 0 {
			if err := os.Rename(staged, path); err != nil {
				t.Fatal(err)
			}
		}
		seen = append(seen, string(row))
		return recordObservation{}
	})
	if !slices.Equal(seen, []string{"old row one", "old row two"}) || state.reason != "retention_window" {
		t.Fatalf("mixed or invalidated open export %q with reason %q", seen, state.reason)
	}
}
