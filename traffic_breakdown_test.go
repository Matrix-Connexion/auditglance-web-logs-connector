package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

type testTrafficItem struct {
	Label    string
	Count    int
	Category string
}

type testTrafficRanking struct {
	State    string
	Missing  int
	Distinct *int
	Top      []testTrafficItem
	TopPages []testTrafficItem
}

type testTrafficWindow struct {
	Matched   int
	ClientIPs testTrafficRanking
	URLPaths  testTrafficRanking
}

type testTrafficHour struct {
	At time.Time
	testTrafficWindow
}

type testTrafficDelta struct {
	Label    string
	Category string
	Before   int
	After    int
}

type testTrafficChange struct {
	From  time.Time
	To    time.Time
	Paths []testTrafficDelta
}

type testTrafficBreakdown struct {
	Overall testTrafficWindow
	Hours   []testTrafficHour
	Changes []testTrafficChange
}

func trafficJob(t *testing.T, base v2Job) v2Job {
	t.Helper()
	job, err := decodeGroupedV2Job(t, base, `"traffic"`)
	if err != nil {
		t.Fatal(err)
	}
	return job
}

func observeTraffic(t *testing.T, wire []byte) (v2Result, *testTrafficBreakdown) {
	t.Helper()
	var reply struct {
		v2Result
		TrafficBreakdown *testTrafficBreakdown `json:"trafficBreakdown"`
	}
	if len(wire) > investigationWireLimit {
		t.Fatalf("result size %d exceeds wire limit", len(wire))
	}
	if err := strictJSON(wire, &reply); err != nil {
		t.Fatal(err)
	}
	return reply.v2Result, reply.TrafficBreakdown
}

func scanTraffic(t *testing.T, cfg Config, job v2Job) (v2Result, testTrafficBreakdown) {
	t.Helper()
	result, traffic := observeTraffic(t, scanV2WithDeadline(context.Background(), cfg, job))
	if traffic == nil || traffic.Hours == nil || traffic.Changes == nil || traffic.Overall.ClientIPs.Top == nil ||
		traffic.Overall.URLPaths.Top == nil || traffic.Overall.URLPaths.TopPages == nil {
		t.Fatalf("missing traffic fields: %+v", traffic)
	}
	return result, *traffic
}

func trafficAccessLine(host, address string, hour, minute int, path string) string {
	return fmt.Sprintf("%s %s - - [01/Dec/2025:%02d:%02d:00 +0000] \"GET %s HTTP/1.1\" 200 1 \"-\" \"-\"\n", host, address, hour, minute, path)
}

func TestV2TrafficBreakdownShowsServiceContributorsToObservedRise(t *testing.T) {
	path := filepath.Join(logDir(t), "access.log")
	config := hostFixture(path)
	config.Scopes[0].VisiblePathPrefixes = []string{"/"}
	job := trafficJob(t, negotiationJob("access", 1))
	job.InvestigateUntil = nil
	var lines strings.Builder
	for _, item := range []struct {
		path          string
		first, second int
	}{
		{"/mcp", 10, 104},
		{"/.well-known/oauth-authorization-server", 6, 96},
		{"/.well-known/oauth-protected-resource/mcp", 6, 96},
		{"/api/custom-domain/verify", 119, 124},
	} {
		lines.WriteString(strings.Repeat(trafficAccessLine("alpha.example", "192.0.2.8", 9, 0, item.path), item.first))
		lines.WriteString(strings.Repeat(trafficAccessLine("alpha.example", "192.0.2.8", 10, 0, item.path), item.second))
	}
	lines.WriteString(strings.Repeat(trafficAccessLine("alpha.example", "192.0.2.10", 11, 0, "/login"), 32))
	lines.WriteString(strings.Repeat(trafficAccessLine("alpha.example", "192.0.2.2", 11, 0, "/"), 28))
	lines.WriteString(trafficAccessLine("alpha.example", "192.0.2.2", 12, 0, "/"))
	writeLog(t, path, lines.String())
	result, breakdown := scanTraffic(t, config, job)
	if result.Matched != 621 || len(result.Rows) != 1 || result.Status != "complete" || breakdown.Overall.Matched != 621 ||
		breakdown.Overall.URLPaths.State != "exact" || *breakdown.Overall.URLPaths.Distinct != 6 ||
		breakdown.Overall.ClientIPs.State != "exact" || *breakdown.Overall.ClientIPs.Distinct != 3 {
		t.Fatalf("unexpected totals: %+v", breakdown)
	}
	if got := breakdown.Overall.URLPaths.Top; !reflect.DeepEqual(got, []testTrafficItem{
		{"/api/custom-domain/verify", 243, "service"},
		{"/mcp", 114, "service"},
		{"/.well-known/oauth-authorization-server", 102, "service"},
		{"/.well-known/oauth-protected-resource/mcp", 102, "service"},
		{"/login", 32, "page"},
		{"/", 28, "page"},
	}) {
		t.Fatalf("unexpected overall paths %+v", got)
	}
	if got := breakdown.Overall.URLPaths.TopPages; !reflect.DeepEqual(got, []testTrafficItem{{"/login", 32, "page"}, {"/", 28, "page"}}) {
		t.Fatalf("unexpected pages %+v", got)
	}
	if len(breakdown.Hours) != 3 || breakdown.Hours[0].Matched != 141 || breakdown.Hours[1].Matched != 420 ||
		breakdown.Hours[2].Matched != 60 || len(breakdown.Changes) != 2 {
		t.Fatalf("unexpected hours or changes %+v", breakdown)
	}
	rise := breakdown.Changes[0]
	if !rise.From.Equal(at("2025-12-01T09:00:00Z")) || !rise.To.Equal(at("2025-12-01T10:00:00Z")) ||
		!reflect.DeepEqual(rise.Paths, []testTrafficDelta{
			{"/mcp", "service", 10, 104},
			{"/.well-known/oauth-authorization-server", "service", 6, 96},
			{"/.well-known/oauth-protected-resource/mcp", "service", 6, 96},
			{"/api/custom-domain/verify", "service", 119, 124},
		}) {
		t.Fatalf("unexpected rise %+v", rise)
	}
	fall := breakdown.Changes[1]
	if !fall.From.Equal(rise.To) || !fall.To.Equal(breakdown.Hours[2].At) ||
		len(fall.Paths) != 4 || fall.Paths[0] != (testTrafficDelta{"/api/custom-domain/verify", "service", 124, 0}) {
		t.Fatalf("unexpected fall %+v", fall)
	}
}

func TestV2TrafficBreakdownOnlyRanksApprovedNormalizedPaths(t *testing.T) {
	path := filepath.Join(logDir(t), "access.log")
	config := hostFixture(path)
	config.Scopes[0].SensitivePathPrefixes = []string{"/public/private"}
	job := trafficJob(t, negotiationJob("access", 1))
	job.InvestigateUntil = nil
	job.ScopeIDs = []string{v2SiteA, v2SiteB}
	writeLog(t, path, strings.Join([]string{
		trafficAccessLine("alpha.example", "::ffff:192.0.2.8", 9, 0, "/public/users/123?private=sentinel"),
		trafficAccessLine("alpha.example", "192.0.2.8", 9, 1, "/public/users/550e8400-E29B-41D4-A716-446655440000"),
		trafficAccessLine("alpha.example", "invalid", 9, 2, "/public/01ARZ3NDEKTSV4RRFFQ69G5FAV"),
		trafficAccessLine("alpha.example", "192.0.2.2", 9, 3, "/public/pre%20view"),
		trafficAccessLine("alpha.example", "192.0.2.10", 9, 4, "/public/%70re%20view"),
		trafficAccessLine("alpha.example", "192.0.2.8", 9, 5, "/public/images/374.png"),
		trafficAccessLine("alpha.example", "192.0.2.8", 9, 6, "/public/deadbeefcafebabe"),
		trafficAccessLine("alpha.example", "192.0.2.8", 9, 7, "/public/private/credentials"),
		trafficAccessLine("alpha.example", "192.0.2.8", 9, 8, "/public/token/credential"),
		trafficAccessLine("alpha.example", "-", 9, 9, "/public/README.txt"),
		trafficAccessLine("beta.example", "192.0.2.8", 9, 0, "/public/users/321"),
		trafficAccessLine("unknown.example", "192.0.2.9", 9, 0, "/public"),
	}, ""))
	result, data := scanTraffic(t, config, job)
	ips, paths := data.Overall.ClientIPs, data.Overall.URLPaths
	if result.Matched != 11 || len(result.Rows) != 1 || data.Overall.Matched != 11 || ips.Missing != 2 || paths.Missing != 3 ||
		!reflect.DeepEqual(ips.Top, []testTrafficItem{{"192.0.2.8", 7, ""}, {"192.0.2.10", 1, ""}, {"192.0.2.2", 1, ""}}) ||
		!reflect.DeepEqual(paths.Top, []testTrafficItem{
			{"/public/:id", 2, "page"}, {"/public/pre%20view", 2, "page"}, {"/public/users/:id", 2, "page"},
			{"/public/README.txt", 1, "other"}, {"/public/images/:id.png", 1, "asset"},
		}) || len(paths.TopPages) != 3 {
		t.Fatalf("unexpected normalized traffic %+v", data.Overall)
	}
	config.Scopes[0].VisiblePathPrefixes = nil
	_, data = scanTraffic(t, config, job)
	if rank := data.Overall.URLPaths; rank.State != "unavailable" || rank.Missing != 11 ||
		rank.Distinct != nil || len(rank.Top) != 0 || data.Overall.ClientIPs.State != "exact" {
		t.Fatalf("hidden paths affected available IP counts: %+v", data)
	}
}

func TestV2TrafficBreakdownRetainsSevenHoursAndSkipsUnobservedComparisons(t *testing.T) {
	path := filepath.Join(logDir(t), "access.log")
	config := hostFixture(path)
	job := trafficJob(t, negotiationJob("access", 1))
	job.InvestigateUntil = nil
	job.Filter.From = at("2025-12-01T09:15:00Z")
	job.Filter.To = at("2025-12-01T21:00:00Z")
	var lines strings.Builder
	for i, count := range []int{101, 40, 35, 70, 95, 80, 5, 0, 90, 96, 98, 100} {
		lines.WriteString(strings.Repeat(trafficAccessLine("alpha.example", "192.0.2.8", i+9, 20, "/public"), count))
	}
	writeLog(t, path, lines.String())
	result, data := scanTraffic(t, config, job)
	var hours []int
	for _, hour := range data.Hours {
		hours = append(hours, hour.At.Hour())
	}
	if result.Status != "partial" || !slices.Equal(hours, []int{9, 11, 12, 14, 15, 19, 20}) ||
		len(data.Changes) != 2 || data.Changes[0].From.Hour() != 11 || data.Changes[0].To.Hour() != 12 ||
		data.Changes[1].From.Hour() != 14 || data.Changes[1].To.Hour() != 15 {
		t.Fatalf("unexpected retained hours or changes: %v %+v", hours, data.Changes)
	}
}

func TestV2TrafficBreakdownComparesVerifiedZeroHoursOnlyWithCompleteCoverage(t *testing.T) {
	file := filepath.Join(logDir(t), "access.log")
	config := hostFixture(file)
	job := trafficJob(t, negotiationJob("access", 1))
	job.InvestigateUntil = nil
	job.Filter.To = at("2025-12-01T13:00:00Z")
	writeLog(t, file, strings.Repeat(trafficAccessLine("alpha.example", "192.0.2.8", 9, 0, "/public/home"), 100)+
		strings.Repeat(trafficAccessLine("alpha.example", "192.0.2.8", 11, 0, "/public/report"), 25)+
		strings.Repeat(trafficAccessLine("alpha.example", "192.0.2.8", 12, 0, "/public/report"), 30)+
		trafficAccessLine("alpha.example", "192.0.2.8", 13, 0, "/public"))

	result, data := scanTraffic(t, config, job)
	if result.Status != "complete" || result.Matched != 155 || len(result.Buckets) != 3 ||
		result.Buckets[0].Count != 100 || result.Buckets[1].At.Hour() != 11 ||
		result.Buckets[1].Count != 25 || result.Buckets[2].Count != 30 || data.Overall.Matched != 155 {
		t.Fatalf("unexpected matched totals or sparse buckets: %+v", result)
	}
	if len(data.Hours) != 4 || data.Hours[1].At.Hour() != 10 {
		t.Fatalf("expected the verified zero hour in the selected hours: %+v", data.Hours)
	}
	assertEmptyTrafficHour(t, data.Hours[1])
	if len(data.Changes) != 2 || data.Changes[0].From.Hour() != 9 || data.Changes[0].To.Hour() != 10 ||
		!reflect.DeepEqual(data.Changes[0].Paths, []testTrafficDelta{{"/public/home", "page", 100, 0}}) ||
		data.Changes[1].From.Hour() != 10 || data.Changes[1].To.Hour() != 11 ||
		!reflect.DeepEqual(data.Changes[1].Paths, []testTrafficDelta{{"/public/report", "page", 0, 25}}) {
		t.Fatalf("unexpected verified changes: %+v", data.Changes)
	}

	job.ScopeIDs = []string{v2SiteA, v2SiteB}
	result, data = scanTraffic(t, config, job)
	if result.Status != "partial" || result.Matched != 155 || len(data.Hours) != 3 ||
		data.Hours[1].At.Hour() != 11 || len(data.Changes) != 1 ||
		data.Changes[0].From.Hour() != 11 || data.Changes[0].To.Hour() != 12 {
		t.Fatalf("partial coverage bridged an unknown hour: %+v", data)
	}
}

func TestV2TrafficBreakdownKeepsClippedEdgesOutOfCompleteCoverageComparisons(t *testing.T) {
	file := filepath.Join(logDir(t), "access.log")
	config := hostFixture(file)
	job := trafficJob(t, negotiationJob("access", 1))
	job.InvestigateUntil = nil
	job.Filter.From = at("2025-12-01T09:15:00Z")
	job.Filter.To = at("2025-12-01T14:30:00Z")
	writeLog(t, file, trafficAccessLine("alpha.example", "192.0.2.8", 9, 0, "/public")+
		strings.Repeat(trafficAccessLine("alpha.example", "192.0.2.8", 9, 20, "/public"), 100)+
		strings.Repeat(trafficAccessLine("alpha.example", "192.0.2.8", 11, 0, "/public"), 25)+
		strings.Repeat(trafficAccessLine("alpha.example", "192.0.2.8", 12, 20, "/public"), 200))
	result, data := scanTraffic(t, config, job)
	if result.Status != "complete" || len(data.Changes) != 1 || data.Changes[0].From.Hour() != 10 ||
		data.Changes[0].To.Hour() != 11 || !reflect.DeepEqual(data.Changes[0].Paths, []testTrafficDelta{{"/public", "page", 0, 25}}) {
		t.Fatalf("unexpected comparisons at clipped edges: %+v", data.Changes)
	}
}

func assertEmptyTrafficHour(t *testing.T, hour testTrafficHour) {
	t.Helper()
	if hour.Matched != 0 || hour.URLPaths.TopPages == nil || len(hour.URLPaths.TopPages) != 0 {
		t.Fatalf("unexpected entries in verified zero hour: %+v", hour)
	}
	for _, rank := range []testTrafficRanking{hour.ClientIPs, hour.URLPaths} {
		if rank.State != "exact" || rank.Missing != 0 || rank.Distinct == nil || *rank.Distinct != 0 ||
			rank.Top == nil || len(rank.Top) != 0 {
			t.Fatalf("zero hour ranking is not exact and empty: %+v", rank)
		}
	}
}

func TestV2TrafficBreakdownCapsHourlyPathsIndependentlyOfOverallAndIPs(t *testing.T) {
	file := filepath.Join(logDir(t), "access.log")
	config := hostFixture(file)
	job := trafficJob(t, negotiationJob("access", 1))
	job.InvestigateUntil = nil
	var lines strings.Builder
	for hour := 9; hour <= 10; hour++ {
		for i := 1; i <= 16384; i++ {
			lines.WriteString(trafficAccessLine("alpha.example", "192.0.2.8", hour, 0, fmt.Sprintf("/public/page-%04x", i)))
		}
	}
	writeLog(t, file, lines.String())
	_, data := scanTraffic(t, config, job)
	if data.Overall.URLPaths.State != "exact" || *data.Overall.URLPaths.Distinct != 16384 ||
		len(data.Hours) != 2 || data.Hours[0].URLPaths.State != "exact" || *data.Hours[0].URLPaths.Distinct != 16384 ||
		len(data.Overall.URLPaths.Top) != 10 || len(data.Overall.URLPaths.TopPages) != 10 {
		t.Fatalf("unexpected caps before exceeding the hourly pair budget: %+v", data)
	}
	job.Filter.To = at("2025-12-01T13:00:00Z")
	lines.WriteString(trafficAccessLine("alpha.example", "192.0.2.8", 12, 0, "/public/page-0001"))
	lines.WriteString(trafficAccessLine("alpha.example", "-", 12, 1, "/public/token/credential"))
	lines.WriteString(trafficAccessLine("alpha.example", "192.0.2.8", 13, 0, "/public/page-0001"))
	writeLog(t, file, lines.String())
	result, data := scanTraffic(t, config, job)
	if result.Matched != 32770 || data.Overall.URLPaths.State != "exact" || data.Overall.URLPaths.Missing != 1 ||
		data.Overall.ClientIPs.State != "exact" || data.Overall.ClientIPs.Missing != 1 || *data.Overall.URLPaths.Distinct != 16384 ||
		len(data.Hours) != 4 || len(data.Changes) != 0 || data.Hours[2].At.Hour() != 11 ||
		data.Hours[3].Matched != 2 || data.Hours[3].URLPaths.Missing != 1 {
		t.Fatalf("hourly path cap affected unrelated totals: %+v", data)
	}
	assertEmptyTrafficHour(t, data.Hours[2])
	for _, hour := range data.Hours {
		if hour.Matched == 0 {
			continue
		}
		if hour.ClientIPs.State != "exact" || hour.URLPaths.State != "limit_reached" || hour.URLPaths.Distinct != nil ||
			len(hour.URLPaths.Top) != 0 || len(hour.URLPaths.TopPages) != 0 {
			t.Fatalf("unexpected limits: %+v", hour)
		}
	}
}

func TestV2TrafficBreakdownCapsDistinctAddressesIndependentlyOfPaths(t *testing.T) {
	file := filepath.Join(logDir(t), "access.log")
	config := hostFixture(file)
	job := trafficJob(t, negotiationJob("access", 1))
	job.InvestigateUntil = nil
	var lines strings.Builder
	for i := 1; i <= 32769; i++ {
		lines.WriteString(trafficAccessLine("alpha.example", fmt.Sprintf("2001:db8:1::%x", i), 9, 0, "/public"))
	}
	lines.WriteString(trafficAccessLine("alpha.example", "-", 9, 1, "/public"))
	writeLog(t, file, lines.String())
	result, data := scanTraffic(t, config, job)
	if result.Matched != 32770 || data.Overall.ClientIPs.State != "limit_reached" || data.Overall.ClientIPs.Missing != 1 ||
		data.Overall.ClientIPs.Distinct != nil || len(data.Overall.ClientIPs.Top) != 0 || len(data.Hours) != 1 ||
		data.Hours[0].ClientIPs.State != "limit_reached" || data.Hours[0].ClientIPs.Missing != 1 ||
		data.Overall.URLPaths.State != "exact" || *data.Overall.URLPaths.Distinct != 1 ||
		data.Overall.URLPaths.Top[0] != (testTrafficItem{"/public", 32770, "page"}) {
		t.Fatalf("unexpected totals or address caps: %+v", data)
	}
}

func TestV2TrafficBreakdownSurvivesWireClippingAndStaysOffContinuations(t *testing.T) {
	file := filepath.Join(logDir(t), "access.log")
	config := hostFixture(file)
	config.StateDir = t.TempDir()
	pathLabel := "/public/" + strings.Repeat("z", 504)
	line := trafficAccessLine("alpha.example", "192.0.2.8", 9, 0, pathLabel)
	writeLog(t, file, strings.Repeat(line, 1500))
	base := negotiationJob("access", 1500)
	job := trafficJob(t, base)
	result, data := scanTraffic(t, config, job)
	if result.Page == nil || result.Page.NextOffset == 0 || len(result.Rows) == 0 || len(result.Rows) >= 1500 ||
		data.Overall.Matched != 1500 || data.Overall.URLPaths.Top[0] != (testTrafficItem{pathLabel, 1500, "page"}) {
		t.Fatalf("unexpected clipping or aggregate count: rows=%d data=%+v", len(result.Rows), data)
	}
	snapshotPath := filepath.Join(config.StateDir, "investigations", snapshotName(job.ID, *job.InvestigateUntil))
	snapshot, err := os.ReadFile(snapshotPath)
	if err != nil || bytes.Contains(snapshot, []byte(`"trafficBreakdown"`)) {
		t.Fatalf("private snapshot retained the traffic aggregate or could not be read: %v", err)
	}
	child := base
	child.ID = v2StreamID
	child.Page = &pageRequest{ParentJobID: job.ID, Offset: result.Page.NextOffset}
	next, breakdown := observeTraffic(t, scanV2WithDeadline(context.Background(), config, child))
	if next.Page == nil || len(next.Rows) == 0 || next.Matched != 1500 || breakdown != nil {
		t.Fatalf("unexpected continuation: rows=%d page=%+v aggregate=%+v", len(next.Rows), next.Page, breakdown)
	}
}

func TestV2TrafficBreakdownRequiresPrimaryAccessAndReportsUnavailable(t *testing.T) {
	file := filepath.Join(logDir(t), "missing.log")
	config := hostFixture(file)
	job := trafficJob(t, negotiationJob("access", 1))
	if err := job.validate(config, v2Revision, v2InstallID, time.Now()); err != nil {
		t.Fatal(err)
	}
	if result, breakdown := scanTraffic(t, config, job); result.Status != "unavailable" ||
		breakdown.Overall.Matched != 0 || breakdown.Overall.ClientIPs.State != "unavailable" ||
		breakdown.Overall.URLPaths.State != "unavailable" || len(breakdown.Hours) != 0 || len(breakdown.Changes) != 0 {
		t.Fatalf("unavailable scan claimed traffic coverage: %+v", breakdown)
	}
	job.Filter.Kind = ""
	if err := job.validate(config, v2Revision, v2InstallID, time.Now()); err == nil {
		t.Fatal("mixed event kind search accepted a traffic group")
	}
	job.Filter.Kind = "access"
	job.ID = v2StreamID
	job.Page = &pageRequest{ParentJobID: v2Revision, Offset: 1}
	if err := job.validate(config, v2Revision, v2InstallID, time.Now()); err == nil {
		t.Fatal("continuation accepted a traffic group")
	}
	rank := unavailableV2Result(config, trafficJob(t, negotiationJob("access", 1)), "deadline")
	wire, err := json.Marshal(rank)
	if err != nil {
		t.Fatal(err)
	}
	_, breakdown := observeTraffic(t, wire)
	if breakdown == nil || breakdown.Overall.ClientIPs.State != "unavailable" || breakdown.Overall.URLPaths.State != "unavailable" {
		t.Fatalf("missing unavailable traffic aggregate on worker failure: %+v", breakdown)
	}
}
