package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

type testManualTotals struct {
	Requests, ClientErrors, ServerErrors, Errors int
}

type testManualBucket struct {
	At time.Time
	testManualTotals
}

type testManualAnalytics struct {
	testManualTotals
	Buckets                                 []testManualBucket
	Routes, IPs, Crawlers, Patterns         []trafficLabelCount
	RouteLimited, IPLimited, PatternLimited bool
	Latency                                 *struct {
		P95Ms   float64
		Samples int
	}
}

func decodeManualJob(t *testing.T, job v2Job, mode string) (v2Job, error) {
	t.Helper()
	wire, err := json.Marshal(job)
	if err != nil {
		t.Fatal(err)
	}
	var decoded v2Job
	err = strictJSON(append(bytes.TrimSuffix(wire, []byte("}")), []byte(`,"analytics":`+mode+"}")...), &decoded)
	return decoded, err
}

func manualJob(t *testing.T, job v2Job, mode string) v2Job {
	t.Helper()
	decoded, err := decodeManualJob(t, job, mode)
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}

func observeManual(t *testing.T, wire []byte) (v2Result, *testManualAnalytics) {
	t.Helper()
	var reply struct {
		v2Result
		Analytics *testManualAnalytics `json:"analytics"`
	}
	if len(wire) > investigationWireLimit {
		t.Fatalf("result size %d exceeds wire limit", len(wire))
	}
	if err := strictJSON(wire, &reply); err != nil {
		t.Fatal(err)
	}
	return reply.v2Result, reply.Analytics
}

func TestV2ManualIncidentCountsAllMatchesBeforePagination(t *testing.T) {
	dir := logDir(t)
	access, errorsLog, auth := filepath.Join(dir, "access.log"), filepath.Join(dir, "errors.log"), filepath.Join(dir, "auth.log")
	cfg := hostFixture(access)
	cfg.StateDir = t.TempDir()
	cfg.Scopes[0].SensitivePathPrefixes = []string{"/public/private"}
	cfg.Installations[0].Server = "caddy"
	cfg.Streams[0].Format = "caddy-access"
	cfg.Streams = append(cfg.Streams,
		V2Stream{ID: "a499a518-0b72-4c61-adfb-407e9fdd6201", Label: "Shared errors", Path: errorsLog, Format: "caddy-error", Mode: "host", ScopeIDs: []string{v2SiteA, v2SiteB}, Enabled: true},
		V2Stream{ID: "a499a518-0b72-4c61-adfb-407e9fdd6202", Label: "Site authentication", Path: auth, Format: "auth-jsonl", Mode: "dedicated", ScopeIDs: []string{v2SiteA}, Enabled: true},
	)
	base := negotiationJob("", 1)
	base.Filter.From = at("2025-12-01T09:02:00Z")
	base.Filter.To = at("2025-12-01T09:14:00Z")
	job := manualJob(t, base, `"incident"`)
	if err := cfg.validateV2(); err != nil {
		t.Fatal(err)
	}
	stamp := func(minute int) int64 {
		return at("2025-12-01T09:00:00Z").Add(time.Duration(minute) * time.Minute).Unix()
	}
	accessLine := func(minute, status int, host, ip, route, ua, duration string) string {
		return fmt.Sprintf(`{"ts":%d,"status":%d,"duration":%s,"request":{"host":%q,"client_ip":%q,"method":"GET","uri":%q},"user_agent":%q}`+"\n", stamp(minute), status, duration, host, ip, route, ua)
	}
	writeLog(t, access, strings.Join([]string{
		accessLine(1, 200, "alpha.example", "192.0.2.4", "/public", "", "null"),
		accessLine(2, 200, "alpha.example", "::ffff:192.0.2.7", "/public/healthy", "GPTBot", "0.010"),
		accessLine(3, 404, "alpha.example", "192.0.2.7", "/public/users/153?token=sentinel", "GPTBot", "0.030"),
		accessLine(8, 503, "alpha.example", "2001:0db8::a", "/public/users/550e8400-E29B-41D4-A716-446655440000", "", "0.090"),
		accessLine(9, 429, "alpha.example", "invalid", "/public/private/hidden", "Googlebot", "null"),
		accessLine(10, 503, "beta.example", "192.0.2.40", "/public/untargeted", "ClaudeBot", "9"),
		accessLine(13, 504, "alpha.example", "192.0.2.7", "/outside", "Normal agent token", "0.100"),
		accessLine(14, 504, "alpha.example", "192.0.2.41", "/public/end-exclusive", "", "9"),
	}, ""))
	errorLine := func(minute int, host, message string) string {
		return fmt.Sprintf(`{"ts":%d,"level":"error","msg":%q,"request":{"host":%q}}`+"\n", stamp(minute), message, host)
	}
	writeLog(t, errorsLog, strings.Join([]string{
		errorLine(1, "alpha.example", "before search"),
		errorLine(5, "alpha.example", `upstream timed out (110: Connection timed out) request=9913 for "/srv/customer/private"`),
		errorLine(7, "alpha.example", `upstream timed out for customer@example.net at 10.1.0.2:8080, id=9832405`),
		errorLine(8, "alpha.example", "dial tcp 10.1.0.11:8080: connect: connection refused"),
		errorLine(9, "beta.example", "connection refused"),
		errorLine(10, "alpha.example", "unknown text with private fields"),
	}, ""))
	writeLog(t, auth, `{"timestamp":"2025-12-01T09:08:00Z","ip":"192.0.2.42","outcome":"failure"}`+"\n")
	result, data := observeManual(t, scanV2WithDeadline(context.Background(), cfg, job))
	if result.Status != "complete" || result.Matched != 9 || len(result.Rows) != 1 || result.Page == nil || result.Page.Total != 9 || len(result.Coverage) != 2 {
		t.Fatalf("incident scan or pagination %+v", result)
	}
	if data == nil || data.testManualTotals != (testManualTotals{5, 2, 2, 4}) || data.RouteLimited || data.IPLimited || data.PatternLimited {
		t.Fatalf("incident totals or limits %+v", data)
	}
	if want := []testManualBucket{
		{at("2025-12-01T09:02:00Z"), testManualTotals{2, 1, 0, 1}},
		{at("2025-12-01T09:07:00Z"), testManualTotals{2, 1, 1, 3}},
		{at("2025-12-01T09:12:00Z"), testManualTotals{1, 0, 1, 0}},
	}; !reflect.DeepEqual(data.Buckets, want) {
		t.Fatalf("incident buckets %+v", data.Buckets)
	}
	if !reflect.DeepEqual(data.Routes, []trafficLabelCount{{"/public/users/:id", 2}}) ||
		!reflect.DeepEqual(data.IPs, []trafficLabelCount{{"192.0.2.7", 3}, {"2001:db8::a", 1}}) ||
		!reflect.DeepEqual(data.Crawlers, []trafficLabelCount{{"gptbot", 2}, {"unclassified", 2}, {"googlebot", 1}}) ||
		!reflect.DeepEqual(data.Patterns, []trafficLabelCount{{"upstream timed out", 2}, {"connection refused", 1}}) {
		t.Fatalf("incident rankings %+v", data)
	}
	if data.Latency == nil || data.Latency.Samples != 4 || math.Abs(data.Latency.P95Ms-100) > 0.1 {
		t.Fatalf("wrong approximate p95 %+v", data.Latency)
	}
	child := base
	child.ID = v2StreamID
	child.Page = &pageRequest{ParentJobID: job.ID, Offset: result.Page.NextOffset}
	continued, repeated := observeManual(t, scanV2WithDeadline(context.Background(), cfg, child))
	if continued.Page == nil || continued.Page.Offset != 1 || repeated != nil {
		t.Fatalf("continuation result %+v analytics=%+v", continued, repeated)
	}
	files := mustReadDir(t, filepath.Join(cfg.StateDir, "investigations"))
	stored, err := os.ReadFile(filepath.Join(cfg.StateDir, "investigations", files[0].Name()))
	if err != nil || bytes.Contains(stored, []byte(`"analytics"`)) {
		t.Fatal("incident analytics were copied into the continuation snapshot")
	}
}

func TestV2ManualAnalyticsRequiresExplicitSiteAndValidMode(t *testing.T) {
	cfg := hostFixture(filepath.Join(logDir(t), "access.log"))
	cfg.Scopes[1].Kind = "installation"
	base := negotiationJob("", 1)
	for _, test := range []struct {
		name, mode string
		change     func(*v2Job)
		valid      bool
	}{
		{"incident", `"incident"`, func(*v2Job) {}, true},
		{"traffic", `"traffic"`, func(job *v2Job) { job.Filter.Kind, job.InvestigateUntil = "access", nil }, true},
		{"multiple scopes", `"incident"`, func(job *v2Job) { job.ScopeIDs = []string{v2SiteA, v2SiteB} }, false},
		{"installation scope", `"incident"`, func(job *v2Job) { job.ScopeIDs = []string{v2SiteB} }, false},
		{"grouped", `"incident"`, func(job *v2Job) { job.GroupBy, job.Filter.Kind = trafficGroup, "access" }, false},
		{"continuation", `"incident"`, func(job *v2Job) { job.Page = &pageRequest{ParentJobID: v2StreamID, Offset: 1} }, false},
		{"incident access only", `"incident"`, func(job *v2Job) { job.Filter.Kind = "access" }, false},
		{"traffic without access", `"traffic"`, func(*v2Job) {}, false},
		{"investigation disabled", `"incident"`, func(job *v2Job) { job.InvestigateUntil = nil }, false},
		{"investigation expired", `"incident"`, func(job *v2Job) { until := time.Now().Add(-time.Second); job.InvestigateUntil = &until }, false},
		{"unknown mode", `"diagnostic"`, func(*v2Job) {}, false},
		{"empty mode", `""`, func(*v2Job) {}, false},
		{"null mode", `null`, func(*v2Job) {}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			job := base
			test.change(&job)
			decoded, err := decodeManualJob(t, job, test.mode)
			if err == nil {
				err = decoded.validate(cfg, v2Revision, base.SourceID, time.Now())
			}
			if (err == nil) != test.valid {
				t.Fatalf("validation error = %v, want valid = %t", err, test.valid)
			}
		})
	}
}

func TestV2ManualTrafficRanksObservedLabelsAndPreservesCrawlerTotals(t *testing.T) {
	path := filepath.Join(logDir(t), "access.log")
	cfg := hostFixture(path)
	base := negotiationJob("access", 1)
	base.InvestigateUntil = nil
	base.Filter.From = at("2025-12-01T09:02:00Z")
	base.Filter.To = at("2025-12-01T12:05:00Z")
	job := manualJob(t, base, `"traffic"`)
	var lines strings.Builder
	for i, ua := range []string{"GPTBot", "OAI-SearchBot", "ChatGPT-User", "ClaudeBot", "Claude-SearchBot", "Claude-User", "Anthropic-AI", "PerplexityBot", "Perplexity-User", "Googlebot", "bingbot", "Applebot", "Bytespider", "unrecognized-ua"} {
		fmt.Fprintf(&lines, "alpha.example 192.0.2.%d - - [01/Dec/2025:09:02:00 +0000] \"GET /public/page-%02d HTTP/1.1\" 200 1 \"-\" %q\n", i+10, i, ua)
	}
	lines.WriteString(trafficAccessLine("alpha.example", "192.0.2.23", 11, 2, "/public/page-13"))
	writeLog(t, path, lines.String())
	result, data := observeManual(t, scanV2WithDeadline(context.Background(), cfg, job))
	if result.Status != "complete" || result.Matched != 15 || len(result.Rows) != 1 || result.Page != nil || data == nil || data.Requests != 15 || data.Latency != nil {
		t.Fatalf("traffic result %+v analytics=%+v", result, data)
	}
	if !data.RouteLimited || !data.IPLimited || data.PatternLimited || len(data.Routes) != 12 || len(data.IPs) != 12 || len(data.Crawlers) != 14 {
		t.Fatalf("wrong ranking caps %+v", data)
	}
	if data.Routes[0] != (trafficLabelCount{"/public/page-13", 2}) || data.Routes[1] != (trafficLabelCount{"/public/page-00", 1}) ||
		data.IPs[0] != (trafficLabelCount{"192.0.2.23", 2}) || data.IPs[1] != (trafficLabelCount{"192.0.2.10", 1}) ||
		data.Crawlers[0] != (trafficLabelCount{"unclassified", 2}) || data.Crawlers[1] != (trafficLabelCount{"anthropic-ai", 1}) {
		t.Fatalf("wrong ranking order %+v", data)
	}
	if want := []testManualBucket{
		{at("2025-12-01T09:02:00Z"), testManualTotals{Requests: 14}},
		{at("2025-12-01T11:02:00Z"), testManualTotals{Requests: 1}},
	}; !reflect.DeepEqual(data.Buckets, want) {
		t.Fatalf("sparse hourly buckets %+v", data.Buckets)
	}
}

func TestV2ManualIncidentKeepsPartialAndUnavailableCoverage(t *testing.T) {
	path := filepath.Join(logDir(t), "access.log")
	cfg := hostFixture(path)
	base := negotiationJob("", 1)
	job := manualJob(t, base, `"incident"`)
	writeLog(t, path, trafficAccessLine("alpha.example", "192.0.2.8", 9, 0, "/public"))
	result, data := observeManual(t, scanV2WithDeadline(context.Background(), cfg, job))
	if result.Status != "partial" || len(result.Coverage) != 2 || result.Coverage[1].Kind != "error" || result.Coverage[1].Reason != "not_configured" || data == nil || data.Requests != 1 {
		t.Fatalf("missing partial feed or observed analytics %+v analytics=%+v", result, data)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	result, data = observeManual(t, scanV2WithDeadline(context.Background(), cfg, job))
	if result.Status != "unavailable" || result.Page != nil || data == nil || data.testManualTotals != (testManualTotals{}) ||
		data.Buckets == nil || data.Routes == nil || data.IPs == nil || data.Crawlers == nil || data.Patterns == nil || data.Latency != nil {
		t.Fatalf("missing empty unavailable analytics %+v analytics=%+v", result, data)
	}
	_, data = observeManual(t, scanV2WithDeadline(context.Background(), cfg, base))
	if data != nil {
		t.Fatalf("legacy v2 job returned manual analytics %+v", data)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	result, data = observeManual(t, scanV2WithDeadline(ctx, cfg, job))
	if result.Status != "unavailable" || data == nil || data.Buckets == nil || data.Requests != 0 {
		t.Fatalf("missing empty analytics after the worker could not run %+v analytics=%+v", result, data)
	}
}

func TestManualAnalyticsRankingKeepsExactCountsWhenKeysAreDropped(t *testing.T) {
	var labels analyticsLabels
	for i := range manualRankingKeys {
		labels.add(fmt.Sprintf("/public/page-%04d", i))
	}
	for range 12 {
		labels.add("/public/untracked")
	}
	labels.add("/public/page-0000")
	ranking, limited := labels.ranking(manualRankingKeys + 1)
	if !limited || len(ranking) != manualRankingKeys {
		t.Fatalf("limit=%t keys=%d", limited, len(ranking))
	}
	if ranking[0] != (trafficLabelCount{"/public/page-0000", 2}) {
		t.Fatalf("retained count changed %+v", ranking[0])
	}
}

func TestV2ManualAnalyticsSharesRetainedRowByteLimit(t *testing.T) {
	full := emptyV2Result(v2Revision)
	row := scopedRow{ScopeID: v2SiteA, StreamID: v2StreamID, Row: Row{
		At: at("2025-12-01T09:00:00Z"), Kind: "error", Message: strings.Repeat("<", 300),
	}}
	full.Rows = slices.Repeat([]scopedRow{row}, snapshotRowLimit)
	without := len(fitSnapshotRows(full, nil))
	full.Analytics = emptyManualAnalytics()
	for i := range 12 {
		full.Analytics.Routes = append(full.Analytics.Routes, trafficLabelCount{
			Label: fmt.Sprintf("/public/%s-%02d", strings.Repeat("a", 500), i), Count: 1,
		})
	}
	with := len(fitSnapshotRows(full, nil))
	if with >= without || with > snapshotRowLimit {
		t.Fatalf("snapshot retained %d rows with analytics and %d without", with, without)
	}
}
