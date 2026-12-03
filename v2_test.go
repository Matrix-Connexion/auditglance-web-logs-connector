package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	v2InstallID = "d499a518-0b72-4c61-adfb-407e9fdd6201"
	v2SiteA     = "d499a518-0b72-4c61-adfb-407e9fdd6202"
	v2SiteB     = "d499a518-0b72-4c61-adfb-407e9fdd6203"
	v2StreamID  = "d499a518-0b72-4c61-adfb-407e9fdd6204"
	v2Revision  = "d499a518-0b72-4c61-adfb-407e9fdd6205"
)

func hostFixture(path string) Config {
	return Config{
		Version:       2,
		Installations: []V2Installation{{ID: v2InstallID, Label: "Edge", Server: "nginx", Origin: "manual"}},
		Scopes: []V2Scope{
			{ID: v2SiteA, InstallationID: v2InstallID, Label: "A", Kind: "site", Hosts: []string{"alpha.example"}, VisiblePathPrefixes: []string{"/public"}},
			{ID: v2SiteB, InstallationID: v2InstallID, Label: "B", Kind: "site", Hosts: []string{"beta.example"}},
		},
		Streams: []V2Stream{{ID: v2StreamID, Path: path, Label: "Shared access", Format: "nginx-vhost-access", Mode: "host", ScopeIDs: []string{v2SiteA, v2SiteB}, Enabled: true}},
	}
}

func TestV2ScansSharedFilesOnceWithoutCrossSiteRows(t *testing.T) {
	path := filepath.Join(logDir(t), "shared.log")
	combined := `192.0.2.20 - - [01/Dec/2025:09:00:00 +0000] "GET /public?credential=private HTTP/1.1" 200 1 "-" "GPTBot"`
	content := "alpha.example " + combined + "\nBETA.EXAMPLE:443 " + combined + "\nunknown.example " + combined + "\n"
	writeLog(t, path, content)
	config := hostFixture(path)
	if err := config.validateV2(); err != nil {
		t.Fatal(err)
	}
	job := v2Job{Job: Job{Filter: dayFilter("access")}, Revision: v2Revision, ScopeIDs: []string{v2SiteA, v2SiteB}}
	all := scanV2(context.Background(), config, job, maxScanBytes)
	if all.Status != "complete" || all.Matched != 2 || all.ScannedBytes != int64(len(content)) || len(all.Rows) != 2 {
		t.Fatalf("unexpected shared-file result: %+v", all)
	}
	for _, row := range all.Rows {
		if row.StreamID != v2StreamID || (row.ScopeID == v2SiteA && row.Path != "/public") || (row.ScopeID == v2SiteB && row.Path != "") {
			t.Fatalf("unexpected row or path policy: %+v", row)
		}
	}
	job.ScopeIDs = []string{v2SiteB}
	onlyB := scanV2(context.Background(), config, job, maxScanBytes)
	if onlyB.Status != "complete" || onlyB.Matched != 1 || onlyB.Rows[0].ScopeID != v2SiteB {
		t.Fatalf("cross-site event or false coverage gap: %+v", onlyB)
	}
	job.Filter.Path = "/public"
	hidden := scanV2(context.Background(), config, job, maxScanBytes)
	if hidden.Status != "unavailable" || hidden.ScannedBytes != 0 || hidden.Coverage[0].Reason != "excluded_path" {
		t.Fatalf("hidden path was searched: %+v", hidden)
	}
}

func TestV2UnattributedSharedRecordsAreNotRelabeled(t *testing.T) {
	path := filepath.Join(logDir(t), "shared.log")
	record := `192.0.2.20 - - [01/Dec/2025:09:00:00 +0000] "GET /public HTTP/1.1" 200 1 "-" "GPTBot"`
	writeLog(t, path, "alpha.example "+record+"\n- "+record+"\n")
	config := hostFixture(path)
	job := v2Job{Job: Job{Filter: dayFilter("access")}, Revision: v2Revision, ScopeIDs: []string{v2SiteA}}
	result := scanV2(context.Background(), config, job, maxScanBytes)
	if result.Matched != 1 || result.Status != "partial" || result.Coverage[0].Reason != "unattributed_records" {
		t.Fatalf("invalid host was attributed or gap was hidden: %+v", result)
	}
	config.Streams[0].Enabled = false
	result = scanV2(context.Background(), config, job, maxScanBytes)
	if result.Matched != 0 || result.ScannedBytes != 0 || result.Status != "unavailable" {
		t.Fatalf("disabled stream was read: %+v", result)
	}
}

func TestV2RevisionStateStableAndSummaryDoesNotDiscloseConfig(t *testing.T) {
	path := filepath.Join(logDir(t), "private-file-path.log")
	writeLog(t, path, "")
	config := hostFixture(path)
	state, err := openState(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer state.close()
	first, err := state.configurationRevision(config)
	if err != nil || !idPattern.MatchString(first) {
		t.Fatalf("invalid revision: %q %v", first, err)
	}
	same, err := state.configurationRevision(config)
	if err != nil || same != first {
		t.Fatalf("revision changed for the same configuration: %q %v", same, err)
	}
	config.Scopes[0].Hosts = []string{"changed.example"}
	next, err := state.configurationRevision(config)
	if err != nil || next == same {
		t.Fatalf("revision did not change: %q %v", next, err)
	}
	summary := configurationSummary(config, next)
	wire, err := json.Marshal(summary)
	if err != nil || summary.Streams[0].Readiness != "ready" || summary.Scopes[0].RequestPaths != "restricted" {
		t.Fatalf("bad summary: %s %v", wire, err)
	}
	for _, private := range []string{path, "changed.example", "beta.example", "/public", "digest"} {
		if strings.Contains(string(wire), private) {
			t.Fatalf("private configuration value appeared on the wire: %q", private)
		}
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if status := inspectLogPath(path); status != "missing" {
		t.Fatalf("missing active file classified as %s", status)
	}
}

func TestV2ErrorTimestampUsesStreamTimezone(t *testing.T) {
	path := filepath.Join(logDir(t), "error.log")
	writeLog(t, path, "2025/12/01 17:00:00 [error] 123#123: fixture error\n")
	config := hostFixture(path)
	config.Scopes[0].Kind, config.Scopes[0].Hosts = "installation", nil
	config.Streams[0] = V2Stream{ID: v2StreamID, Label: "Server errors", Path: path, Format: "nginx-error", Mode: "installation", ScopeIDs: []string{v2SiteA}, Enabled: true, ParseTimezone: "Asia/Kuala_Lumpur"}
	if err := config.validateV2(); err != nil {
		t.Fatal(err)
	}
	job := v2Job{Job: Job{Filter: dayFilter("error")}, Revision: v2Revision, ScopeIDs: []string{v2SiteA}}
	result := scanV2(context.Background(), config, job, maxScanBytes)
	if result.Matched != 1 || result.Rows[0].At != time.Date(2025, 12, 1, 9, 0, 0, 0, time.UTC) {
		t.Fatalf("unexpected timezone conversion: %+v", result)
	}
}

func TestV2PollResyncsWithoutLegacyFallback(t *testing.T) {
	var syncCalls, polls atomic.Int32
	service := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/connector/configuration":
			var body v2Configuration
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Version != 2 || body.Revision != v2Revision ||
				body.Installations == nil || body.Scopes == nil || body.Streams == nil {
				http.Error(w, "invalid summary", 400)
				return
			}
			syncCalls.Add(1)
			w.Write([]byte(`{"version":2}`))
		case "/v2/connector/poll":
			if r.Header.Get("X-AuditGlance-Features") != "investigations-v1, error-message-search-v1, client-ip-ranking-v1, traffic-breakdown-v1, manual-analytics-v1, case-route-details-v1" {
				t.Error("missing feature negotiation on v2 poll")
			}
			var body struct {
				Version  int    `json:"version"`
				Revision string `json:"revision"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Version != 2 || body.Revision != v2Revision || syncCalls.Load() == 0 {
				http.Error(w, "invalid poll", 400)
				return
			}
			if polls.Add(1) == 1 {
				w.WriteHeader(409)
				return
			}
			w.Write([]byte(`{"version":2,"job":null}`))
		default:
			t.Errorf("Unexpected route %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer service.Close()
	client := connectorClient{http: service.Client()}
	config := Config{Version: 2, ConnectorBase: service.URL}
	state := v2PollState{revision: v2Revision}
	for range 3 {
		if job, err := state.poll(context.Background(), config, client); err != nil || job != nil {
			t.Fatalf("unexpected poll %v, %v", job, err)
		}
	}
	if syncCalls.Load() != 2 || polls.Load() != 3 {
		t.Fatalf("expected startup and conflict resync, got %d synchronizations and %d polls", syncCalls.Load(), polls.Load())
	}
	state.nextSummary = time.Now().Add(-time.Second)
	if _, err := state.poll(context.Background(), config, client); err != nil || syncCalls.Load() != 3 {
		t.Fatalf("heartbeat summary was not sent: %v", err)
	}
}

func TestV2WorkerWritesScopedResultAndRejectsUnknownScopes(t *testing.T) {
	path := filepath.Join(logDir(t), "shared.log")
	writeLog(t, path, `alpha.example 192.0.2.20 - - [01/Dec/2025:09:00:00 +0000] "GET /public HTTP/1.1" 200 1 "-" "GPTBot"
`)
	config := hostFixture(path)
	job := v2Job{Job: Job{ID: v2Revision, SourceID: v2InstallID, ExpiresAt: time.Now().Add(time.Minute), Filter: dayFilter("access")},
		Revision: v2Revision, ScopeIDs: []string{v2SiteA}}
	run := func(job v2Job) (v2Result, error) {
		var wire bytes.Buffer
		var result v2Result
		request, err := json.Marshal(scopedScanRequest{Config: config, Job: job})
		if err != nil {
			return result, err
		}
		if err := runV2ScanWorker(bytes.NewReader(request), &wire); err != nil {
			return result, err
		}
		return result, strictJSON(wire.Bytes(), &result)
	}
	reply, err := run(job)
	if err != nil || reply.Version != 2 || reply.Revision != v2Revision || reply.Matched != 1 || len(reply.Rows) != 1 ||
		reply.Rows[0].ScopeID != v2SiteA || reply.Rows[0].StreamID != v2StreamID ||
		len(reply.Coverage) != 1 || reply.Coverage[0].ScopeID != v2SiteA {
		t.Fatalf("unexpected worker result %+v: %v", reply, err)
	}
	job.ScopeIDs = []string{v2InstallID}
	if _, err := run(job); err == nil {
		t.Fatal("worker accepted unknown scope")
	}
}

func TestV2DistinguishesAmbiguousAndNonexistentWallTimestamps(t *testing.T) {
	ny, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	for _, timestamp := range []string{"2025/11/02 01:30:00", "2025/03/09 02:30:00"} {
		if _, _, ok := parseV2Record("nginx-error", []byte(timestamp+" [error] 12#12: message"), ny, nil); ok {
			t.Fatalf("nonunique wall timestamp was mapped to a definite instant: %s", timestamp)
		}
	}
	instant, _, ok := parseV2Record("nginx-error", []byte("2025/11/02 02:30:00 [error] 12#12: message"), ny, nil)
	if !ok || instant.At != at("2025-11-02T07:30:00Z") {
		t.Fatalf("valid late local timestamp got %+v", instant)
	}
}

func TestV2RejectsOverlappingActiveAndRotationPaths(t *testing.T) {
	config := hostFixture(filepath.Join(logDir(t), "shared.log"))
	rotation := config.Streams[0]
	rotation.ID, rotation.Path = v2Revision, rotation.Path+".1.gz"
	config.Streams = append(config.Streams, rotation)
	if err := config.validateV2(); err == nil {
		t.Fatal("overlapping physical log and rotation schedules were approved")
	}
}

func TestV2CaddyErrorAttributesOnlyStructuredRequestHost(t *testing.T) {
	path := filepath.Join(logDir(t), "shared-error.log")
	writeLog(t, path, `{"ts":1764579600,"level":"error","request":{"host":"alpha.example","remote_ip":"192.0.2.1"}}
{"ts":1764579601,"level":"error","msg":"alpha.example","request":{"host":"beta.example","remote_ip":"192.0.2.2"}}
{"ts":1764579602,"level":"error","msg":"alpha.example","request":{"host":null,"remote_ip":"192.0.2.3"}}
`)
	config := hostFixture(path)
	config.Installations[0].Server = "caddy"
	config.Streams[0].Format = "caddy-error"
	job := v2Job{Job: Job{Filter: dayFilter("error")}, Revision: v2Revision, ScopeIDs: []string{v2SiteA}}
	result := scanV2(context.Background(), config, job, maxScanBytes)
	if result.Matched != 1 || result.Rows[0].IP != "192.0.2.1" || result.Coverage[0].Reason != "unattributed_records" {
		t.Fatalf("unexpected structured Caddy error attribution: %+v", result)
	}
}

func TestConnectorDrainPreservesOnlyInFlightWorkForBoundedTime(t *testing.T) {
	parent, stop := context.WithCancel(context.Background())
	active, done := inFlightContext(parent, 50*time.Millisecond)
	defer done()
	stop()
	select {
	case <-active.Done():
		t.Fatal("in-flight work immediately lost its context on stop")
	default:
	}
	select {
	case <-active.Done():
	case <-time.After(time.Second):
		t.Fatal("in-flight context did not stop after its drain window")
	}
	cancelled, release := inFlightContext(parent, time.Second)
	defer release()
	if cancelled.Err() == nil {
		t.Fatal("connector created a new job context after stop")
	}
}

func TestV2DockerJSONUnwrapsStdoutAndStderrWithRichFilters(t *testing.T) {
	path := filepath.Join(logDir(t), "container-json.log")
	writeLog(t, path,
		`{"log":"192.0.2.50 - - [01/Dec/2025:09:10:00 +0000] \"POST /api/orders/550e8400-e29b-41d4-a716-446655440000 HTTP/1.1\" 502 128 \"-\" \"Mozilla/5.0 (compatible; GPTBot/1.0) token=private-fixture-agent\"\n","stream":"stdout","time":"2025-12-01T09:10:00Z"}`+"\n"+
			`{"log":"192.0.2.51 - - [01/Dec/2025:09:11:00 +0000] \"GET /health HTTP/1.1\" 200 12 \"-\" \"curl/8.7.1\"\n","stream":"stdout","time":"2025-12-01T09:11:00Z"}`+"\n"+
			`{"log":"2025/12/01 09:10:00 [error] 10#10: *1 upstream timed out (110: Connection timed out), client: 192.0.2.50, request: \"POST /api/orders/550e8400-e29b-41d4-a716-446655440000 HTTP/1.1\"\n","stream":"stderr","time":"2025-12-01T09:10:00Z"}`+"\n")
	config := Config{
		Version:       2,
		Installations: []V2Installation{{ID: v2InstallID, Label: "Docker Nginx", Server: "nginx", Origin: "docker"}},
		Scopes: []V2Scope{
			{ID: v2SiteA, InstallationID: v2InstallID, Label: "Shop", Kind: "site", VisiblePathPrefixes: []string{"/"}},
		},
		Streams: []V2Stream{
			{ID: v2StreamID, Label: "Docker stdout", Path: path, Format: "nginx-access", Mode: "dedicated", ScopeIDs: []string{v2SiteA}, Enabled: true, Envelope: "docker-json", DockerStream: "stdout"},
			{ID: "d499a518-0b72-4c61-adfb-407e9fdd6209", Label: "Docker stderr", Path: path, Format: "nginx-error", Mode: "dedicated", ScopeIDs: []string{v2SiteA}, Enabled: true, ParseTimezone: "UTC", Envelope: "docker-json", DockerStream: "stderr"},
		},
	}
	if err := config.validateV2(); err != nil {
		t.Fatalf("docker-json config rejected: %v", err)
	}
	filter := dayFilter("")
	filter.PathPrefix = "/api/orders/"
	job := v2Job{Job: Job{Filter: filter}, Revision: v2Revision, ScopeIDs: []string{v2SiteA}}
	all := scanV2(context.Background(), config, job, maxScanBytes)
	if all.Matched != 2 || len(all.Rows) != 2 {
		t.Fatalf("expected 1 access + 1 error matching prefix, got %+v", all)
	}
	var gotAccess, gotError bool
	for _, row := range all.Rows {
		if row.Kind == "access" {
			gotAccess = true
			if row.Status != 502 || row.Crawler != "gptbot" || !strings.Contains(row.UserAgent, "GPTBot") || row.Path != "/api/orders/550e8400-e29b-41d4-a716-446655440000" {
				t.Fatalf("unexpected access row: %+v", row)
			}
			if row.rawUserAgent != "" || strings.Contains(row.UserAgent, "private-fixture-agent") || !strings.Contains(row.UserAgent, "[redacted]") {
				t.Fatal("the access result contained an unredacted user agent")
			}
		}
		if row.Kind == "error" {
			gotError = true
			if !strings.Contains(row.Message, "upstream timed out") {
				t.Fatalf("expected error message to be preserved: %+v", row)
			}
		}
	}
	if !gotAccess || !gotError {
		t.Fatalf("missing access or error row: %+v", all.Rows)
	}
	errFilter := dayFilter("access")
	errFilter.StatusClass = "5xx"
	errFilter.Method = "POST"
	errFilter.Crawler = "any"
	only5xx := scanV2(context.Background(), config, v2Job{Job: Job{Filter: errFilter}, Revision: v2Revision, ScopeIDs: []string{v2SiteA}}, maxScanBytes)
	if only5xx.Matched != 1 || only5xx.Rows[0].Status != 502 {
		t.Fatalf("statusClass/method/crawler filter failed: %+v", only5xx)
	}
}

func TestV2DockerSearchReadsBothChannelsWithinOneFileBudget(t *testing.T) {
	path := filepath.Join(logDir(t), "container-json.log")
	const old = `{"log":"192.0.2.50 - - [30/Nov/2025:23:00:00 +0000] \"GET /old HTTP/1.1\" 200 0 \"-\" \"curl/8.7.1\"\n","stream":"stdout","time":"2025-11-30T23:00:00Z"}` + "\n"
	const access = `{"log":"192.0.2.50 - - [01/Dec/2025:09:10:00 +0000] \"GET /test HTTP/1.1\" 200 0 \"-\" \"curl/8.7.1\"\n","stream":"stdout","time":"2025-12-01T09:10:00Z"}` + "\n"
	const problem = `{"log":"2025/12/01 09:11:00 [error] 10#10: *1 upstream timed out, client: 192.0.2.50\n","stream":"stderr","time":"2025-12-01T09:11:00Z"}` + "\n"
	config := Config{
		Version:       2,
		Installations: []V2Installation{{ID: v2InstallID, Label: "Docker Nginx", Server: "nginx", Origin: "docker"}},
		Scopes:        []V2Scope{{ID: v2SiteA, InstallationID: v2InstallID, Label: "Container logs", Kind: "installation", VisiblePathPrefixes: []string{"/"}}},
		Streams: []V2Stream{
			{ID: v2StreamID, Label: "Docker stdout", Path: path, Format: "nginx-access", Mode: "installation", ScopeIDs: []string{v2SiteA}, Enabled: true, Envelope: "docker-json", DockerStream: "stdout"},
			{ID: "d499a518-0b72-4c61-adfb-407e9fdd6209", Label: "Docker stderr", Path: path, Format: "nginx-error", Mode: "installation", ScopeIDs: []string{v2SiteA}, Enabled: true, ParseTimezone: "UTC", Envelope: "docker-json", DockerStream: "stderr"},
		},
	}
	job := v2Job{Job: Job{Filter: dayFilter("")}, Revision: v2Revision, ScopeIDs: []string{v2SiteA}}
	for _, test := range []struct {
		name, contents string
		matches        int
	}{
		{name: "both channels have events", contents: old + access + problem, matches: 2},
		{name: "stderr has no events", contents: old + access, matches: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			writeLog(t, path, test.contents)
			result := scanV2(context.Background(), config, job, int64(len(test.contents)+5))
			if result.Status != "complete" || result.Matched != test.matches || result.ScannedBytes != int64(len(test.contents)) {
				t.Fatalf("expected both channels checked with one read, got %+v", result)
			}
			if got := result.Coverage[1]; got.Kind != "error" || got.Status != "complete" || (got.From == nil) != (test.matches == 1) {
				t.Fatalf("unexpected error coverage: %+v", got)
			}
		})
	}
	for _, test := range []struct{ contents, status, reason string }{
		{access, "partial", "retention_window"},
		{old + access + "invalid envelope\n", "unavailable", "invalid_record"},
	} {
		writeLog(t, path, test.contents)
		result := scanV2(context.Background(), config, job, int64(len(test.contents)+5))
		if got := result.Coverage[1]; got.Kind != "error" || got.Status != test.status || got.Reason != test.reason || got.From != nil {
			t.Fatalf("unproven Docker stderr coverage: %+v", got)
		}
	}
}
