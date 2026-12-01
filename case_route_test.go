package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestCaseRouteQueryFields(t *testing.T) {
	options := caseRouteDetails{Query: true}
	keys := []string{"page", "office", "status", "sort", "after"}
	raw := "status=open&office=Kuala+Lumpur&page=%32&page=3&sort=price%3Adesc&after=ignore&secret=never&Page=false#fragment"
	var query string
	if got := requestPath("/public/153?"+raw, &query); got != "/public/153" {
		t.Fatal(got)
	}
	want := []caseQueryPair{{"page", "2"}, {"office", "Kuala Lumpur"}, {"status", "open"}, {"sort", "price:desc"}}
	if got := options.queryPairs(query, keys); !slices.Equal(got, want) {
		t.Fatalf("approved ordered fields = %+v", got)
	}
	requestPath("/public/153#fragment?page=never", &query)
	if query != "" {
		t.Fatal("read a query from the fragment")
	}
	for _, key := range []string{"id", "IDs", "uid", "idFrom", "parentIdList", "user_id", "orderIds", "sourceUUID", "invoiceGuid", "record-id-list", "uid_identifier", "userid"} {
		if got := options.queryPairs(key+"=37", []string{key}); len(got) != 0 {
			t.Errorf("returned identifier field %s without ID permission", key)
		}
		if got := (caseRouteDetails{IDs: true, Query: true}).queryPairs(key+"=37", []string{key}); !slices.Equal(got, []caseQueryPair{{key, "37"}}) {
			t.Errorf("omitted approved ID field %s: %+v", key, got)
		}
	}
	long := strings.Repeat("界", 64)
	if !safeCaseQueryValue(long) || safeCaseQueryValue(long+"一") || safeCaseQueryValue(string([]byte{0xff})) {
		t.Fatal("decoded query value bounds were incorrect")
	}
	for _, unsafe := range []string{
		"", "a\nb", "bogus#fragment", "page=2&access_token=abc", "inner%23fragment", "demo@example.org",
		"Bearer short", "Basic dGVzdA", "session:private", "API-key: secret", "gho_abcd12345", "glpat-secretvalue",
		"AKIA1234567890ABCDEF", "eyJhZG1pbiI.e30.abcdef", strings.Repeat("fa", 16), "x" + strings.Repeat("aB-3", 10),
	} {
		if got := options.queryPairs("status="+url.QueryEscape(unsafe), []string{"status"}); len(got) != 0 {
			t.Errorf("accepted private or malformed value %q", unsafe)
		}
	}
	if got := options.queryPairs("page=%zz&status=open&wrong%zz=1", keys); !slices.Equal(got, []caseQueryPair{{"status", "open"}}) {
		t.Fatalf("malformed/unknown pairs altered the approved value: %+v", got)
	}
}

func TestCaseRouteConfigValidationAndRevision(t *testing.T) {
	cfg := hostFixture(filepath.Join(logDir(t), "private.log"))
	state, err := openState(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer state.close()
	revision := func() string {
		t.Helper()
		revision, err := state.configurationRevision(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return revision
	}
	original := revision()
	keys := []string{"page", "status", "orderId", strings.Repeat("a", 32)}
	cfg.Scopes[0].VisibleQueryKeys = keys
	cfg.Scopes[1].VisibleQueryKeys = []string{"hiddenKeyNameRejected"}
	if err := cfg.validateV2(); err == nil {
		t.Fatal("accepted key-like query field")
	}
	cfg.Scopes[1].VisibleQueryKeys = []string{"unpublished"}
	if err := cfg.validateV2(); err != nil {
		t.Fatal(err)
	}
	next := revision()
	published := configurationSummary(cfg, next)
	if next == original || next != revision() || !slices.Equal(published.Scopes[0].VisibleQueryKeys, keys) || published.Scopes[1].VisibleQueryKeys != nil {
		t.Fatalf("unexpected revisions or site query policy: %+v", published.Scopes)
	}
	wire, err := json.Marshal(published)
	if err != nil || strings.Contains(string(wire), "/public") || strings.Contains(string(wire), "unpublished") {
		t.Fatal("exposed private path prefixes or an inapplicable site policy")
	}
	cfg.Scopes[0].SensitivePathPrefixes = []string{"/public/newly-private"}
	changed := revision()
	cfg.Scopes[0].VisibleQueryKeys = nil
	if changed == next || changed == revision() {
		t.Fatal("prefix change or key revocation reused a revision")
	}
	bad := [][]string{{"a", "a"}, {""}, {"1st"}, {"param[]"}, {"client_Secret"}, {"accessTOKEN"}, {"auth"}, {"X-Amz-Signature"}, {"sid"}, {"jwt"}, {"PHPSESSID"}, {"passcode"}, {"code_verifier"}, {"x-amz-sig"}, {"apiSig"}, {strings.Repeat("a", 33)}}
	var tooMany []string
	for i := 0; i <= maxVisibleQueryKeys; i++ {
		tooMany = append(tooMany, fmt.Sprintf("page%d", i))
	}
	for _, fields := range append(bad, tooMany) {
		cfg.Scopes[0].VisibleQueryKeys = fields
		if err := cfg.validateV2(); err == nil {
			t.Errorf("accepted invalid visibleQueryKeys: %v", fields)
		}
	}
	installation := V2Scope{Kind: "installation", VisibleQueryKeys: []string{"page"}}
	if err := installation.validateVisibleQueryKeys(); err == nil {
		t.Fatal("accepted installation-wide query keys")
	}
}

func TestCaseRouteExamplesUseOnlyApprovedPathsAndSettings(t *testing.T) {
	path := filepath.Join(logDir(t), "shared.log")
	cfg := hostFixture(path)
	cfg.Scopes[0].VisibleQueryKeys = []string{"page", "orderId"}
	cfg.Scopes[0].SensitivePathPrefixes = []string{"/public/private"}
	cfg.Scopes[1].VisiblePathPrefixes = []string{"/public"}
	cfg.Scopes[1].VisibleQueryKeys = []string{"region"}
	const record = "%s 192.0.2.1 - - [01/Dec/2025:09:00:0%d +0000] \"GET %s HTTP/1.1\" 200 1 \"-\" \"-\"\n"
	var lines strings.Builder
	for i, target := range []string{
		"/public/tickets/45.json?page=search-page&orderId=55&token=private-sentinel#fragment-marker",
		"/public/%6Fpen?page=search-page",
		"/public/private/46?page=hiddensentinel",
		"/public/reset/46?page=resetsentinel",
		"/public/sk_demo123456.json?page=tokensentinel",
		"/outside/46?page=outsidesentinel",
	} {
		fmt.Fprintf(&lines, record, "alpha.example", i, target)
	}
	fmt.Fprintf(&lines, record, "beta.example", 6, "/public/shop/73?page=other-site-sentinel&region=south")
	writeLog(t, path, lines.String())
	job := negotiationJob("access", 50)
	job.InvestigateUntil = nil
	job.ScopeIDs = []string{v2SiteA, v2SiteB}
	for _, test := range []struct {
		name  string
		flags *caseRouteDetails
		path  bool
		query []caseQueryPair
	}{
		{"default", nil, false, nil},
		{"disabled", &caseRouteDetails{}, false, nil},
		{"identifiers", &caseRouteDetails{IDs: true}, true, nil},
		{"query", &caseRouteDetails{Query: true}, false, []caseQueryPair{{"page", "search-page"}}},
		{"both", &caseRouteDetails{IDs: true, Query: true}, true, []caseQueryPair{{"page", "search-page"}, {"orderId", "55"}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			job.CaseRouteDetails = test.flags
			wire := scanV2WithDeadline(context.Background(), cfg, job)
			var result v2Result
			if err := strictJSON(wire, &result); err != nil || len(result.Rows) != 7 {
				t.Fatalf("wrong scoped result: %v %s", err, wire)
			}
			for _, forbidden := range []string{"private-sentinel", "fragment-marker", "hiddensentinel", "resetsentinel", "tokensentinel", "outsidesentinel", "other-site-sentinel"} {
				if bytes.Contains(wire, []byte(forbidden)) {
					t.Fatalf("wire contains forbidden value %q", forbidden)
				}
			}
			if test.flags == nil || !test.flags.Query {
				if bytes.Contains(wire, []byte("search-page")) || bytes.Contains(wire, []byte("south")) {
					t.Fatal("returned query values without query permission")
				}
			}
			for _, row := range result.Rows {
				ex := row.CaseRouteExample
				switch row.Path {
				case "/public/tickets/45.json":
					if !test.path && len(test.query) == 0 {
						if ex != nil {
							t.Fatalf("unexpected example: %+v", ex)
						}
						continue
					}
					if ex == nil || ex.Template != "/public/tickets/:id.json" || (ex.Path == row.Path) != test.path || !slices.Equal(ex.Query, test.query) {
						t.Fatalf("unexpected ticket example: %+v", ex)
					}
				case "/public/%6Fpen":
					if test.flags != nil && test.flags.Query {
						if ex == nil || ex.Template != "/public/open" || ex.Path != "" || !slices.Equal(ex.Query, []caseQueryPair{{"page", "search-page"}}) {
							t.Fatalf("incorrect static template: %+v", ex)
						}
					} else if ex != nil {
						t.Fatal("treated percent encoding as an ID")
					}
				case "/public/shop/73":
					if test.flags != nil && test.flags.Query && (ex == nil || !slices.Equal(ex.Query, []caseQueryPair{{"region", "south"}})) {
						t.Fatalf("used another site's query policy: %+v", ex)
					}
				default:
					if ex != nil {
						t.Fatalf("unsafe example for %q: %+v", row.Path, ex)
					}
				}
			}
		})
	}
}

func TestCaseRouteConcreteIdentifiers(t *testing.T) {
	options := caseRouteDetails{IDs: true}
	for _, identifier := range []string{"55", "550e8400-e29b-41d4-a716-446655440000", "01ARZ3NDEKTSV4RRFFQ69G5FAV", strings.Repeat("a1", 16)} {
		target := "/public/tickets/" + identifier + ".json"
		example := options.example(safePath(target), "", nil)
		if example == nil || example.Template != "/public/tickets/:id.json" || example.Path != target {
			t.Fatalf("missing approved path ID: %s", identifier)
		}
	}
	for _, target := range []string{"/public/sk-abcdef123.json", "/public/ghp_abcdef123.json/37", "/public/sessions/37", "/public/%252F/37"} {
		if example := options.example(safePath(target), "", nil); example != nil {
			t.Fatalf("emitted a credential-like target: %+v", example)
		}
	}
}

func TestCaseRouteManualRankingsAndContinuation(t *testing.T) {
	path := filepath.Join(logDir(t), "shared.log")
	cfg := hostFixture(path)
	cfg.StateDir = t.TempDir()
	cfg.Scopes[0].VisibleQueryKeys = []string{"status", "orderId"}
	var lines strings.Builder
	for i := 0; i < 14; i++ {
		for _, observation := range []struct {
			status    int
			id, value string
		}{{200, "10", "healthy"}, {404, "20", "failed"}, {503, "30", "second"}} {
			query := "?status=" + observation.value + "&orderId=37&password=undisclosed"
			if i == 0 && observation.status == 200 {
				query = ""
			}
			fmt.Fprintf(&lines, "alpha.example 192.0.2.1 - - [01/Dec/2025:09:00:00 +0000] \"GET /public/page%02d/%s%s HTTP/1.1\" %d 1 \"-\" \"-\"\n", i, observation.id, query, observation.status)
		}
	}
	writeLog(t, path, lines.String())
	for _, mode := range []manualAnalyticsMode{incidentAnalytics, trafficAnalytics} {
		job := negotiationJob("", 1)
		job.Analytics = mode
		wantID, wantValue, count := "20", "failed", 2
		if mode == trafficAnalytics {
			job.Filter.Kind, job.InvestigateUntil = "access", nil
			wantID, wantValue, count = "10", "healthy", 3
		}
		baseline := scanV2(context.Background(), cfg, job, maxScanBytes)
		job.CaseRouteDetails = &caseRouteDetails{IDs: true, Query: true}
		wire := scanV2WithDeadline(context.Background(), cfg, job)
		var result v2Result
		if err := strictJSON(wire, &result); err != nil || bytes.Contains(wire, []byte("undisclosed")) {
			t.Fatalf("bad result for %s: %v", mode, err)
		}
		data := result.Analytics
		if result.Matched != 42 || len(result.Rows) != 1 || data == nil || len(data.RouteExamples) != 12 || !data.RouteLimited {
			t.Fatalf("wrong counts or sample bounds: %+v", data)
		}
		for i, ex := range data.RouteExamples {
			template := fmt.Sprintf("/public/page%02d/:id", i)
			id, value := wantID, wantValue
			if mode == trafficAnalytics && i == 0 {
				id, value = "20", "failed"
			}
			if data.Routes[i] != (trafficLabelCount{template, count}) || ex.Template != template || ex.Path != fmt.Sprintf("/public/page%02d/%s", i, id) || !slices.Equal(ex.Query, []caseQueryPair{{"status", value}, {"orderId", "37"}}) {
				t.Fatalf("wrong %s observation for rank %d: %+v", mode, i+1, ex)
			}
		}
		data.RouteExamples = nil
		if !reflect.DeepEqual(data, baseline.Analytics) {
			t.Fatal("enabling case details changed manual analytics counts or labels")
		}
		if mode == incidentAnalytics {
			findings, _ := json.Marshal(result.Findings)
			if len(result.Findings) == 0 || bytes.Contains(findings, []byte("caseRouteExample")) {
				t.Fatal("case detail was copied to finding evidence or expected finding was missing")
			}
			child := job
			child.Analytics = ""
			child.ID, child.Page = v2StreamID, &pageRequest{ParentJobID: job.ID, Offset: result.Page.NextOffset}
			page := continuedInvestigationPage(cfg.StateDir, cfg, child, time.Now())
			if page.Page == nil || len(page.Rows) != 1 || page.Rows[0].CaseRouteExample == nil || page.Analytics != nil {
				t.Fatalf("could not continue the original manual scan: %+v", page)
			}
			for _, flags := range []*caseRouteDetails{nil, {IDs: true}, {Query: true}} {
				child.CaseRouteDetails = flags
				page = continuedInvestigationPage(cfg.StateDir, cfg, child, time.Now())
				if page.Page == nil || len(page.Rows) != 1 {
					t.Fatal("lost ordinary results after disabling options")
				}
				ex := page.Rows[0].CaseRouteExample
				if flags == nil {
					if ex != nil {
						t.Fatal("returned details after both options were disabled")
					}
				} else if ex == nil || (ex.Path != "") != flags.IDs || (len(ex.Query) != 0) != flags.Query ||
					(flags.Query && (len(ex.Query) != 1 || ex.Query[0].Key != "status")) {
					t.Fatalf("returned withdrawn details: %+v", ex)
				}
			}
			// A snapshot created before enabling the feature cannot serve expanded permissions.
			job.CaseRouteDetails = nil
			firstInvestigationPage(cfg.StateDir, job, baseline, time.Now())
			child.CaseRouteDetails = &caseRouteDetails{IDs: true, Query: true}
			page = continuedInvestigationPage(cfg.StateDir, cfg, child, time.Now())
			if page.Status != "unavailable" || len(page.Rows) != 0 || page.Coverage[0].Reason != "snapshot_unavailable" {
				t.Fatal("accepted an option that was absent from the original snapshot")
			}
		}
	}
}

func TestCaseRouteFormatsAndJobValidation(t *testing.T) {
	target := "/public/tickets/12?status=approved#never"
	combined := `192.0.2.1 - - [01/Dec/2025:09:00:00 +0000] "GET ` + target + ` HTTP/1.1" 404 1 "-" "-"`
	caddy := `{"ts":1764579600,"level":"error","status":404,"request":{"host":"alpha.example","uri":"` + target + `"}}`
	for format, line := range map[string]string{
		"nginx-access": combined, "apache-access": combined, "nginx-vhost-access": "alpha.example " + combined,
		"apache-vhost-access": "alpha.example " + combined, "caddy-access": caddy, "caddy-error": caddy,
		"nginx-error": `2025/12/01 09:00:00 [error] 1#1: upstream timed out, client: 192.0.2.1, request: "GET ` + target + ` HTTP/1.1"`,
	} {
		var query string
		row, _, ok := parseV2Record(format, []byte(line), time.UTC, &query)
		if !ok || row.Path != "/public/tickets/12" || query != "status=approved" || row.CaseRouteExample != nil {
			t.Fatalf("%s raw parsing: ok=%v path=%q query=%q", format, ok, row.Path, query)
		}
		oldRow, _, _ := parseV2Record(format, []byte(line), time.UTC, nil)
		if !reflect.DeepEqual(oldRow, row) {
			t.Fatalf("%s added unapproved data to the parsed row", format)
		}
	}
	cfg := hostFixture(filepath.Join(logDir(t), "access.log"))
	job := negotiationJob("access", 1)
	job.CaseRouteDetails = &caseRouteDetails{IDs: true}
	if err := job.validate(cfg, v2Revision, job.SourceID, time.Now()); err != nil {
		t.Fatalf("ordinary site search rejected details: %v", err)
	}
	job.GroupBy = trafficGroup
	if err := job.validate(cfg, v2Revision, job.SourceID, time.Now()); err == nil {
		t.Fatal("accepted details for grouped investigation")
	}
	job.GroupBy, cfg.Scopes[0].Kind = "", "installation"
	if err := job.validate(cfg, v2Revision, job.SourceID, time.Now()); err == nil {
		t.Fatal("accepted installation-scoped details")
	}
	for _, invalid := range []string{`{"ids":true}`, `{"ids":true,"query":null}`, `{"ids":false,"query":"yes"}`, `{"ids":true,"query":true,"raw":true}`} {
		var flags caseRouteDetails
		if strictJSON([]byte(invalid), &flags) == nil {
			t.Fatalf("accepted invalid detail options %s", invalid)
		}
	}
	var legacy Job
	if strictJSON([]byte(`{"caseRouteDetails":{"ids":true,"query":true}}`), &legacy) == nil {
		t.Fatal("v1 accepted case route options")
	}
}
