package main

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestScanExactIPAcrossRotationAndSanitizeMetadata(t *testing.T) {
	logs := logDir(t)
	mainPath := filepath.Join(logs, "access.log")
	writeLog(t, mainPath, `{"ts":1764585000,"request":{"remote_ip":"2001:db8::10","method":"GET","uri":"/unexpected","headers":{"User-Agent":["GPTBot"]}},"status":200}
{"ts":1764583800,"request":{"remote_ip":"2001:0db8:0000::1","method":"GET","uri":"/health?token=secret#fragment","headers":{"User-Agent":["Mozilla/5.0 (compatible; GPTBot/1.0)"],"Authorization":["Bearer secret"]}},"status":503,"duration":0.025}
`)
	writeGzip(t, mainPath+".1.gz", `{"ts":1764579300,"request":{"remote_ip":"2001:db8::1","method":"GET","uri":"/static"},"status":200}
{"ts":1764581100,"request":{"remote_ip":"2001:db8::1","method":"GET","uri":"/shop"},"status":200}
`)
	writeLog(t, mainPath+".not-a-rotation", "unparseable")
	result := scan(context.Background(), Config{Logs: []LogSource{{Path: mainPath, Format: "caddy-access"}}, VisiblePathPrefixes: []string{"/"}}, time.UTC, Filter{
		From: at("2025-12-01T09:00:00Z"), To: at("2025-12-01T12:00:00Z"), IP: "2001:db8::1", Kind: "access",
	}, 1, maxScanBytes)
	if result.Status != "complete" || result.Matched != 2 || len(result.Rows) != 1 || len(result.Buckets) != 2 || result.StatusCounts["503"] != 1 || result.StatusCounts["200"] != 1 {
		t.Fatalf("unexpected result %+v", result)
	}
	row := result.Rows[0]
	if row.IP != "2001:db8::1" || row.Path != "/health" || row.Crawler != "gptbot" || row.Status != 503 || row.DurationMs == nil || *row.DurationMs != 25 {
		t.Fatalf("unexpected row %+v", row)
	}
	wire, err := json.Marshal(result)
	if err != nil || strings.Contains(string(wire), "secret") || strings.Contains(string(wire), "fragment") {
		t.Fatalf("sensitive content on wire: %s (%v)", wire, err)
	}
}

func TestScanRejectsSymlinkAndNonRegularFiles(t *testing.T) {
	dir := logDir(t)
	path := filepath.Join(dir, "access.log")
	sibling := filepath.Join(dir, "other.log")
	writeLog(t, sibling, `{"ts":1764583800,"request":{"remote_ip":"2001:db8::1","method":"GET","uri":"/private"},"status":200}
`)
	if err := os.Symlink(sibling, path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path+".1", 0700); err != nil {
		t.Fatal(err)
	}
	result := scan(context.Background(), Config{Logs: []LogSource{{Path: path, Format: "caddy-access"}}}, time.UTC, dayFilter("access"), 200, maxScanBytes)
	if result.Status != "unavailable" || result.Matched != 0 || result.ScannedBytes != 0 {
		t.Fatalf("read a symlink or non-regular file: %+v", result)
	}
}

func TestScanReportsSharedDecompressedBudget(t *testing.T) {
	dir := logDir(t)
	path := filepath.Join(dir, "auth.log")
	writeLog(t, path, `{"at":"2025-12-01T09:00:00Z","ip":"192.0.2.1","outcome":"failure"}
`)
	writeGzip(t, path+".1.gz", strings.Repeat(`{"at":"2025-12-01T09:00:00Z","ip":"192.0.2.2","outcome":"success"}
`, 300))
	result := scan(context.Background(), Config{Logs: []LogSource{{Path: path, Format: "auth-jsonl"}}}, time.UTC, dayFilter("auth"), 200, 1024)
	if result.Status != "partial" || result.ScannedBytes != 1024 || result.Coverage[0].Reason != "scan_limit" {
		t.Fatalf("budget was not enforced in decompressed bytes: %+v", result)
	}
}

func TestScanReportsMissingCoverageAndRetainedWindow(t *testing.T) {
	path := filepath.Join(logDir(t), "auth.log")
	writeLog(t, path, `{"timestamp":"2025-12-01T10:00:00Z","ip":"192.0.2.1","outcome":"failure"}
`)
	result := scan(context.Background(), Config{Logs: []LogSource{{Path: path, Format: "auth-jsonl"}}}, time.UTC, dayFilter(""), 200, maxScanBytes)
	if result.Status != "partial" || len(result.Coverage) != 3 || result.Coverage[0].Status != "unavailable" || result.Coverage[2].Reason != "retention_window" || result.OutcomeCounts["failure"] != 1 {
		t.Fatalf("retention and unconfigured streams were not represented: %+v", result)
	}
}

func TestSkippedRecordsAffectCoverageOnlyWhenTheyCouldBeInTheSearch(t *testing.T) {
	const oldError = "2026/10/19 07:06:34 [error] 1#1: FastCGI sent in stderr: PHP message: PHP Fatal error: fixture\n"
	const current = "2026/11/29 18:33:33 [error] 1#1: example error\n"
	const trace = "Stack trace:\n#0 /fixture(3): example()\n#1 {main}\n"
	filter := Filter{Kind: "error", From: at("2026-11-29T03:34:00Z"), To: at("2026-11-30T03:34:00Z")}

	for _, test := range []struct {
		name     string
		file     string
		rotation string
		state    string
	}{
		{name: "older PHP trace", file: oldError + trace + current, state: "complete"},
		{name: "PHP trace at inclusive start", file: oldError + strings.Replace(oldError, "2026/10/19 07:06:34", "2026/11/29 03:34:00", 1) + trace, state: "partial"},
		{name: "older invalid severity", file: oldError + "2026/10/22 17:00:00 [invalid] 1#1: issue\n" + current, state: "complete"},
		{name: "invalid severity at exclusive end", file: oldError + current + "2026/11/30 03:34:00 [invalid] 1#1: issue\n", state: "complete"},
		{name: "invalid severity at inclusive start", file: oldError + "2026/11/29 03:34:00 [invalid] 1#1: issue\n" + current, state: "partial"},
		{name: "unknown line between older entries", file: oldError + "unknown line\n" + oldError + current, state: "partial"},
		{name: "trace after unrelated invalid line", file: oldError + "unknown line\n" + trace + current, state: "partial"},
		{name: "frame without a trace header", file: oldError + "#0 unknown\n" + current, state: "partial"},
		{name: "trace without a parent in the same file", file: current + oldError, rotation: trace, state: "partial"},
		{name: "dated oversized older entry", file: oldError + "2026/10/22 17:00:00 [error] 1#1: " + strings.Repeat("x", 2*maxRecordBytes) + "\n" + current, state: "complete"},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(logDir(t), "error.log")
			writeLog(t, path, test.file)
			if test.rotation != "" {
				writeGzip(t, path+".1.gz", test.rotation)
			}
			legacy := scan(context.Background(), Config{Logs: []LogSource{{Path: path, Format: "nginx-error"}}}, time.UTC, filter, 100, maxScanBytes)
			config := Config{
				Version: 2,
				Scopes:  []V2Scope{{ID: v2SiteA, Kind: "site"}},
				Streams: []V2Stream{{ID: v2StreamID, Path: path, Format: "nginx-error", ScopeIDs: []string{v2SiteA}, Enabled: true}},
			}
			job := v2Job{Job: Job{Filter: filter}, Revision: v2Revision, ScopeIDs: []string{v2SiteA}}
			scoped := scanV2(context.Background(), config, job, maxScanBytes)
			reason := ""
			if test.state == "partial" {
				reason = "invalid_record"
			}
			if legacy.Matched != 1 || legacy.Status != test.state || legacy.Coverage[0].Reason != reason {
				t.Errorf("legacy scanner got %s with %d matches and reason %q, want %s with one match and reason %q", legacy.Status, legacy.Matched, legacy.Coverage[0].Reason, test.state, reason)
			}
			if scoped.Matched != 1 || scoped.Status != test.state || scoped.Coverage[0].Reason != reason {
				t.Errorf("scoped scanner got %s with %d matches and reason %q, want %s with one match and reason %q", scoped.Status, scoped.Matched, scoped.Coverage[0].Reason, test.state, reason)
			}
			if scoped.Coverage[0].From == nil || !scoped.Coverage[0].From.Equal(at("2026-10-19T07:06:34Z")) {
				t.Errorf("the displayed file extent should still include the old readable entry: %+v", scoped.Coverage[0])
			}
		})
	}
}

func TestSkippedRecordTimeRequiresAnUnambiguousFormatTimestamp(t *testing.T) {
	newYork, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name      string
		format    string
		record    string
		zone      *time.Location
		truncated bool
		want      time.Time
	}{
		{"combined timezone", "apache-access", "192.0.2.1 - - [01/Dec/2025:17:00:00 +0800] incomplete", time.UTC, false, at("2025-12-01T09:00:00Z")},
		{"vhost timestamp", "nginx-vhost-access", "example.test 192.0.2.1 - - [01/Dec/2025:09:00:00 +0000] incomplete", time.UTC, false, at("2025-12-01T09:00:00Z")},
		{"Apache error timestamp", "apache-error", "[Mon Dec 01 09:00:00.305678 2025] [proxy:unknown] incomplete", time.UTC, false, at("2025-12-01T09:00:00.305678Z")},
		{"Caddy timestamp", "caddy-error", `{"ts":1764579600,"level":"unknown"}`, time.UTC, false, at("2025-12-01T09:00:00Z")},
		{"truncated JSON", "caddy-error", `{"ts":1764579600}`, time.UTC, true, time.Time{}},
		{"conflicting auth timestamps", "auth-jsonl", `{"at":"2025-12-01T09:00:00Z","timestamp":"2025-12-01T11:00:00Z"}`, time.UTC, false, time.Time{}},
		{"service timestamp", "service-jsonl", `{"timestamp":"2025-12-01T09:00:00Z","event":"unknown"}`, time.UTC, false, at("2025-12-01T09:00:00Z")},
		{"ambiguous wall time", "nginx-error", "2026/11/01 01:30:00 [unknown] 1#1: incomplete", newYork, false, time.Time{}},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := logRecordTime(test.format, []byte(test.record), test.zone, test.truncated)
			if !got.Equal(test.want) {
				t.Errorf("timestamp = %v, want %v", got, test.want)
			}
		})
	}
}

func TestParseSupportedLogFormats(t *testing.T) {
	tests := []struct {
		format string
		line   string
		kind   string
		ip     string
		path   string
		status int
		field  string
	}{
		{"nginx-access", `192.0.2.10 - - [01/Dec/2025:09:00:00 +0000] "HEAD /robots.txt?q=private HTTP/1.1" 200 5 "-" "Mozilla/5.0 (compatible; ClaudeBot/1.0)"`, "access", "192.0.2.10", "/robots.txt", 200, "claudebot"},
		{"apache-access", `::ffff:192.0.2.10 - alice [01/Dec/2025:09:00:00 +0000] "GET /shop#private HTTP/1.1" 304 - "-" "GPTBotFake/1.0"`, "access", "192.0.2.10", "/shop", 304, ""},
		{"nginx-error", `2025/12/01 09:00:00 [error] 123#123: *42 upstream timed out, client: 2001:db8::1, server: example.org, request: "GET /shop?secret=yes HTTP/1.1", upstream: "http://192.0.2.9/"`, "error", "2001:db8::1", "/shop", 0, "error"},
		{"apache-error", `[Mon Dec 01 09:00:00.305678 2025] [proxy:error] [pid 182:tid 140] [client 192.0.2.10:49010] AH01102: error reading status line from remote server account-private`, "error", "192.0.2.10", "", 0, "error"},
		{"caddy-error", `{"ts":1764579600,"level":"error","msg":"upstream credentials secret","status":502,"request":{"client_ip":"2001:0db8::1","method":"GET","uri":"/shop?secret=yes"}}`, "error", "2001:db8::1", "/shop", 502, "error"},
		{"caddy-access", `{"ts":1764579600,"user_agent":"OAI-SearchBot/1.0","status":200,"request":{"client_ip":"192.0.2.10","method":"GET","uri":"/robots.txt"}}`, "access", "192.0.2.10", "/robots.txt", 200, "oai-searchbot"},
		{"auth-jsonl", `{"at":"2025-12-01T09:00:00Z","ip":"192.0.2.10","outcome":"throttled","username":"alice","password":"private"}`, "auth", "192.0.2.10", "", 0, "throttled"},
	}
	for _, test := range tests {
		t.Run(test.format, func(t *testing.T) {
			row, ok := parseRecord(test.format, []byte(test.line), time.UTC)
			if !ok || row.Kind != test.kind || row.IP != test.ip || row.Path != test.path ||
				row.Status != test.status || row.Crawler+row.Severity+row.Outcome != test.field ||
				row.At.Truncate(time.Second) != at("2025-12-01T09:00:00Z") {
				t.Fatalf("unexpected record %+v, parsed %v", row, ok)
			}
		})
	}
}

func TestCaddyRotationWithCriterion(t *testing.T) {
	const active = "recqa-circle-access.log"
	for _, name := range []string{
		"recqa-circle-access-2026-11-29T12-34-56.123-size.log.gz",
		"recqa-circle-access-2026-11-29T00-00-00.123-time.log.gz",
	} {
		if !isRotation(active, name) {
			t.Errorf("did not recognize Caddy rotation %q", name)
		}
	}
	if isRotation(active, "recqa-circle-access-2026-11-29T12-34-56.123-other.log.gz") {
		t.Fatal("recognized an unrelated file as a Caddy rotation")
	}
}

func TestPathSanitizationOmitsSuspiciousRequestTargets(t *testing.T) {
	tests := map[string]string{
		"/login?a=secret#tag":                                "/login",
		"/folder%20name":                                     "/folder%20name",
		"/api/orders/550e8400-e29b-41d4-a716-446655440000":   "/api/orders/550e8400-e29b-41d4-a716-446655440000",
		"/blog/how-to-configure-nginx-reverse-proxy":         "/blog/how-to-configure-nginx-reverse-proxy",
		"//alice:secret@host":                                "",
		"/login%3ftoken=xyz":                                 "",
		"/a%2Fsecret":                                        "",
		"/reset-password/secret-credential":                  "",
		"/app/eyJhbGciOiJIUzI1NiJ9.e30.abcd":                 "",
		"/app/aB3dE6fG9hI2jK5lM8nO1pQ4rS7tU0vW":              "",
		"/a%2520secret":                                      "",
		"/alice:secret@host":                                 "",
		"/a/../private":                                      "",
		"www.example.com":                                    "",
	}
	for raw, want := range tests {
		if got := safePath(raw); got != want {
			t.Errorf("safePath(%q) = %q, want %q", raw, got, want)
		}
	}
}

func at(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return t.UTC()
}

func dayFilter(kind string) Filter {
	return Filter{From: at("2025-12-01T09:00:00Z"), To: at("2025-12-01T12:00:00Z"), Kind: kind}
}

func writeLog(t *testing.T, path, data string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
}

func writeGzip(t *testing.T, path, data string) {
	t.Helper()
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	compressed := gzip.NewWriter(file)
	if _, err := compressed.Write([]byte(data)); err != nil {
		t.Fatal(err)
	}
	if err := compressed.Close(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
}

func logDir(t *testing.T) string {
	t.Helper()
	resolved, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return resolved
}

func TestScanReportsMissingNumericRotation(t *testing.T) {
	path := filepath.Join(logDir(t), "auth.log")
	writeLog(t, path, `{"at":"2025-12-01T11:00:00Z","ip":"192.0.2.1","outcome":"failure"}
`)
	writeLog(t, path+".1", `{"at":"2025-12-01T10:00:00Z","ip":"192.0.2.1","outcome":"success"}
`)
	writeGzip(t, path+".3.gz", `{"at":"2025-12-01T09:00:00Z","ip":"192.0.2.1","outcome":"success"}
`)
	result := scan(context.Background(), Config{Logs: []LogSource{{Path: path, Format: "auth-jsonl"}}}, time.UTC, dayFilter("auth"), 200, maxScanBytes)
	if result.Status != "partial" || result.Matched != 3 || result.Coverage[0].Reason != "file_unavailable" {
		t.Fatalf("gap in rotation was not reported: %+v", result)
	}
}

func TestUnconfiguredOptionalAuthDoesNotDowngradeAccessAndError(t *testing.T) {
	dir := logDir(t)
	access := filepath.Join(dir, "access.log")
	failures := filepath.Join(dir, "error.log")
	writeLog(t, access, `{"ts":1764579600,"request":{"remote_ip":"192.0.2.10","method":"GET","uri":"/"},"status":200}
`)
	writeLog(t, failures, `{"ts":1764579600,"level":"error","msg":"scheduled fixture"}
`)
	sources := []LogSource{{Path: access, Format: "caddy-access"}, {Path: failures, Format: "caddy-error"}}
	all := scan(context.Background(), Config{Logs: sources}, time.UTC, dayFilter(""), 200, maxScanBytes)
	if all.Status != "complete" || len(all.Coverage) != 2 {
		t.Fatalf("optional auth affected web logs coverage: %+v", all)
	}
	auth := scan(context.Background(), Config{Logs: sources}, time.UTC, dayFilter("auth"), 200, maxScanBytes)
	if auth.Status != "unavailable" || len(auth.Coverage) != 1 || auth.Coverage[0].Reason != "not_configured" {
		t.Fatalf("explicit auth coverage is missing: %+v", auth)
	}
}

func TestLocalSensitivePathPrefixesExcludeDetailAndExplicitSearch(t *testing.T) {
	path := filepath.Join(logDir(t), "access.log")
	writeLog(t, path, `{"ts":1764579600,"request":{"remote_ip":"192.0.2.10","method":"GET","uri":"/portal/claim/shortsecret"},"status":200}
{"ts":1764579601,"request":{"remote_ip":"192.0.2.10","method":"GET","uri":"/portal/claimguide"},"status":200}
`)
	logs := []LogSource{{Path: path, Format: "caddy-access"}}
	config := Config{Logs: logs, Timezone: "UTC", VisiblePathPrefixes: []string{"/portal"}, SensitivePathPrefixes: []string{"/portal/claim"}}
	job := Job{Filter: dayFilter("access")}
	result := scan(context.Background(), config, time.UTC, job.Filter, 200, maxScanBytes)
	if result.Matched != 2 || len(result.Rows) != 2 || result.Rows[0].Path != "/portal/claimguide" || result.Rows[1].Path != "" {
		t.Fatalf("excluded path appeared or neighboring path was omitted: %+v", result)
	}
	job.Filter.Path = "/portal/%63laim/shortsecret"
	result = scan(context.Background(), config, time.UTC, job.Filter, 200, maxScanBytes)
	if result.Status != "unavailable" || result.Coverage[0].Reason != "excluded_path" || result.ScannedBytes != 0 {
		t.Fatalf("explicit excluded path search returned coverage: %+v", result)
	}
}

func TestCaddyErrorStatusDoesNotCountAsAnotherAccessResponse(t *testing.T) {
	dir := logDir(t)
	access := filepath.Join(dir, "access.log")
	failures := filepath.Join(dir, "error.log")
	writeLog(t, access, `{"ts":1764579600,"request":{"remote_ip":"192.0.2.10","method":"GET","uri":"/"},"status":502}
`)
	writeLog(t, failures, `{"ts":1764579600,"level":"error","status":502,"request":{"remote_ip":"192.0.2.10","method":"GET","uri":"/"}}
`)
	logs := []LogSource{{Path: access, Format: "caddy-access"}, {Path: failures, Format: "caddy-error"}}
	result := scan(context.Background(), Config{Logs: logs}, time.UTC, dayFilter(""), 200, maxScanBytes)
	if result.Matched != 2 || result.StatusCounts["502"] != 1 || result.Rows[1].Status != 502 {
		t.Fatalf("error record affected HTTP response counts or lost its status: %+v", result)
	}
}

func TestScanRefusesRotationReplacedAfterSnapshot(t *testing.T) {
	dir := logDir(t)
	path := filepath.Join(dir, "auth.log.1")
	writeLog(t, path, "old record")
	root, err := openLogRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	info, err := root.Lstat("auth.log.1")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	writeLog(t, path, `{"at":"2025-12-01T09:00:00Z","ip":"192.0.2.1","outcome":"success"}
`)
	search := searchScan{budget: &scanBudget{ctx: context.Background(), remaining: 1024}}
	err = search.scanFile(root, logCandidate{name: "auth.log.1", info: info}, "auth-jsonl", time.UTC, &scanState{})
	if err == nil || search.budget.remaining != 1024 {
		t.Fatalf("connector read replacement file: %v", err)
	}
}

func TestPathsStayLocalUntilApprovedByConnectorOwner(t *testing.T) {
	path := filepath.Join(logDir(t), "access.log")
	writeLog(t, path, `{"ts":1764579600,"request":{"remote_ip":"192.0.2.1","method":"GET","uri":"/account/documents/custom-private-value"},"status":200}
{"ts":1764579601,"request":{"remote_ip":"192.0.2.1","method":"GET","uri":"/login?code=private"},"status":401}
`)
	config := Config{Logs: []LogSource{{Path: path, Format: "caddy-access"}}}
	filter := dayFilter("access")
	result := scan(context.Background(), config, time.UTC, filter, 200, maxScanBytes)
	if result.Status != "complete" || result.Matched != 2 || len(result.Rows) != 2 ||
		result.Rows[0].Path != "" || result.Rows[1].Path != "" || result.StatusCounts["401"] != 1 {
		t.Fatalf("default did not withhold request paths while preserving counts: %+v", result)
	}
	filter.Path = "/login"
	result = scan(context.Background(), config, time.UTC, filter, 200, maxScanBytes)
	if result.Status != "unavailable" || result.Coverage[0].Reason != "excluded_path" || result.ScannedBytes != 0 {
		t.Fatalf("unapproved exact request path received coverage: %+v", result)
	}
	config.VisiblePathPrefixes = []string{"/login"}
	result = scan(context.Background(), config, time.UTC, filter, 200, maxScanBytes)
	if result.Status != "complete" || result.Matched != 1 || len(result.Rows) != 1 || result.Rows[0].Path != "/login" {
		t.Fatalf("approved path was not searchable: %+v", result)
	}
	filter.Path = ""
	result = scan(context.Background(), config, time.UTC, filter, 200, maxScanBytes)
	if len(result.Rows) != 2 || result.Rows[0].Path != "/login" || result.Rows[1].Path != "" {
		t.Fatalf("approval leaked a neighboring path: %+v", result)
	}
}
