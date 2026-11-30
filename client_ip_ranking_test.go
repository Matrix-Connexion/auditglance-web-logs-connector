package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func decodeClientIPGroup(t *testing.T, original v2Job, group string) (v2Job, error) {
	t.Helper()
	data, err := json.Marshal(struct {
		v2Job
		GroupBy json.RawMessage `json:"groupBy"`
	}{original, json.RawMessage(group)})
	if err != nil {
		t.Fatal(err)
	}
	var job v2Job
	err = strictJSON(data, &job)
	return job, err
}

func clientIPRankingJob(t *testing.T, requestedRows int) v2Job {
	t.Helper()
	job, err := decodeClientIPGroup(t, negotiationJob("access", requestedRows), `"client_ip"`)
	if err != nil {
		t.Fatal(err)
	}
	job.InvestigateUntil = nil
	return job
}

func readClientIPRanking(t *testing.T, wire []byte, expectedRanking string) v2Result {
	t.Helper()
	var reply struct {
		v2Result
		Ranking json.RawMessage `json:"clientIpRanking"`
	}
	if err := strictJSON(wire, &reply); err != nil {
		t.Fatal(err)
	}
	if expectedRanking == "" {
		if reply.Ranking != nil {
			t.Fatalf("unexpected client IP ranking: %s", reply.Ranking)
		}
		return reply.v2Result
	}
	var actual, expected any
	if len(reply.Ranking) == 0 || json.Unmarshal(reply.Ranking, &actual) != nil ||
		json.Unmarshal([]byte(expectedRanking), &expected) != nil || !reflect.DeepEqual(actual, expected) {
		t.Fatalf("client IP ranking = %s, want %s", reply.Ranking, expectedRanking)
	}
	if len(wire) > investigationWireLimit {
		t.Fatalf("wire result uses %d bytes, exceeds limit %d", len(wire), investigationWireLimit)
	}
	return reply.v2Result
}

func TestV2ClientIPRankingCountsAllScopedMatchesBeforeRowClipping(t *testing.T) {
	path := filepath.Join(logDir(t), "access.log")
	writeLog(t, path, `alpha.example ::ffff:192.0.2.8 - - [01/Dec/2025:09:00:00 +0000] "GET /public HTTP/1.1" 503 1 "-" "-"
beta.example 192.0.2.8 - - [01/Dec/2025:09:00:01 +0000] "GET /public HTTP/1.1" 503 1 "-" "-"
alpha.example 192.0.2.8 - - [01/Dec/2025:09:00:02 +0000] "GET /public HTTP/1.1" 503 1 "-" "-"
alpha.example 192.0.2.10 - - [01/Dec/2025:09:00:03 +0000] "GET /public HTTP/1.1" 503 1 "-" "-"
beta.example 192.0.2.10 - - [01/Dec/2025:09:00:04 +0000] "GET /public HTTP/1.1" 503 1 "-" "-"
alpha.example 192.0.2.2 - - [01/Dec/2025:09:00:05 +0000] "GET /public HTTP/1.1" 503 1 "-" "-"
beta.example 192.0.2.2 - - [01/Dec/2025:09:00:06 +0000] "GET /public HTTP/1.1" 503 1 "-" "-"
alpha.example 2001:0DB8:0000:0000:0000:0000:0000:0001 - - [01/Dec/2025:09:00:07 +0000] "GET /public HTTP/1.1" 503 1 "-" "-"
beta.example 2001:db8::1 - - [01/Dec/2025:09:00:08 +0000] "GET /public HTTP/1.1" 503 1 "-" "-"
alpha.example - - - [01/Dec/2025:09:00:09 +0000] "GET /public HTTP/1.1" 503 1 "-" "-"
beta.example invalid - - [01/Dec/2025:09:00:10 +0000] "GET /public HTTP/1.1" 503 1 "-" "-"
alpha.example 192.0.2.99 - - [01/Dec/2025:09:00:11 +0000] "GET /public HTTP/1.1" 200 1 "-" "-"
unknown.example 192.0.2.99 - - [01/Dec/2025:09:00:12 +0000] "GET /public HTTP/1.1" 503 1 "-" "-"
`)
	job := clientIPRankingJob(t, 1)
	job.ScopeIDs = []string{v2SiteA, v2SiteB}
	job.Filter.Status = 503
	wire := scanV2WithDeadline(context.Background(), hostFixture(path), job)
	result := readClientIPRanking(t, wire, `{"state":"exact","missing":2,"distinct":4,"top":[
		{"ip":"192.0.2.8","count":3},{"ip":"192.0.2.10","count":2},
		{"ip":"192.0.2.2","count":2},{"ip":"2001:db8::1","count":2}
	]}`)
	if result.Matched != 11 || len(result.Rows) != 1 || result.Rows[0].IP != "" || result.Status != "partial" ||
		len(result.Coverage) != 2 || result.Coverage[0].Status != "complete" || result.Coverage[1].Status != "partial" {
		t.Fatalf("unexpected matched rows or coverage: %+v", result)
	}
}

func TestV2ClientIPRankingLimitDiscardsTopButKeepsMissingCount(t *testing.T) {
	path := filepath.Join(logDir(t), "access.log")
	var lines strings.Builder
	const record = "alpha.example %s - - [01/Dec/2025:09:00:00 +0000] \"GET /public HTTP/1.1\" 200 1 \"-\" \"-\"\n"
	fmt.Fprintf(&lines, record, "-")
	for i := 1; i < maxDistinctClientIPs; i++ {
		fmt.Fprintf(&lines, record, fmt.Sprintf("2001:db8:1::%x", i))
	}
	fmt.Fprintf(&lines, record, "2001:db8:1::a")
	writeLog(t, path, lines.String())
	job := clientIPRankingJob(t, 1)
	wire := scanV2WithDeadline(context.Background(), hostFixture(path), job)
	result := readClientIPRanking(t, wire, `{"state":"exact","missing":1,"distinct":32767,"top":[
		{"ip":"2001:db8:1::a","count":2},{"ip":"2001:db8:1::1","count":1},{"ip":"2001:db8:1::10","count":1},
		{"ip":"2001:db8:1::100","count":1},{"ip":"2001:db8:1::1000","count":1},{"ip":"2001:db8:1::1001","count":1},
		{"ip":"2001:db8:1::1002","count":1},{"ip":"2001:db8:1::1003","count":1},{"ip":"2001:db8:1::1004","count":1},
		{"ip":"2001:db8:1::1005","count":1}
	]}`)
	if result.Matched != 32769 || result.Status != "complete" {
		t.Fatalf("unexpected match count or coverage below limit: %+v", result)
	}
	fmt.Fprintf(&lines, record, "2001:db8:2::1")
	fmt.Fprintf(&lines, record, "-")
	writeLog(t, path, lines.String())
	wire = scanV2WithDeadline(context.Background(), hostFixture(path), job)
	result = readClientIPRanking(t, wire, `{"state":"limit_reached","missing":2,"top":[]}`)
	if result.Matched != 32771 || result.Status != "complete" {
		t.Fatalf("unexpected match count or coverage at rank limit: %+v", result)
	}
}

func TestV2ClientIPRankingSurvivesWireClipping(t *testing.T) {
	path := filepath.Join(logDir(t), "access.log")
	requestPath := "/public/" + strings.Repeat("a", 380)
	line := fmt.Sprintf("alpha.example 192.0.2.8 - - [01/Dec/2025:09:00:00 +0000] \"GET %s HTTP/1.1\" 200 1 \"-\" \"-\"\n", requestPath)
	writeLog(t, path, strings.Repeat(line, 1500))
	job := clientIPRankingJob(t, 1500)
	wire := scanV2WithDeadline(context.Background(), hostFixture(path), job)
	result := readClientIPRanking(t, wire, `{"state":"exact","missing":0,"distinct":1,"top":[{"ip":"192.0.2.8","count":1500}]}`)
	if result.Matched != 1500 || len(result.Rows) == 0 || len(result.Rows) >= 1500 || result.Status != "complete" {
		t.Fatalf("unexpected counts, clipping, or coverage: matches %d, returned %d, status %s", result.Matched, len(result.Rows), result.Status)
	}
}

func TestV2ClientIPRankingDistinguishesMissingAddressesFromUnavailableCoverage(t *testing.T) {
	path := filepath.Join(logDir(t), "access.log")
	writeLog(t, path, `alpha.example - - - [01/Dec/2025:09:00:00 +0000] "GET /public HTTP/1.1" 200 1 "-" "-"
`)
	job := clientIPRankingJob(t, 1)
	config := hostFixture(path)
	wire := scanV2WithDeadline(context.Background(), config, job)
	result := readClientIPRanking(t, wire, `{"state":"exact","missing":1,"distinct":0,"top":[]}`)
	if result.Status != "complete" || result.Matched != 1 {
		t.Fatalf("unexpected coverage for a matched event with no IP: %+v", result)
	}

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	wire = scanV2WithDeadline(context.Background(), config, job)
	result = readClientIPRanking(t, wire, `{"state":"unavailable","missing":0,"top":[]}`)
	if result.Status != "unavailable" || result.Matched != 0 {
		t.Fatalf("unexpected coverage for a missing file: %+v", result)
	}

	expired, cancel := context.WithTimeout(context.Background(), 0)
	defer cancel()
	wire = scanV2WithDeadline(expired, config, job)
	result = readClientIPRanking(t, wire, `{"state":"unavailable","missing":0,"top":[]}`)
	if result.Status != "unavailable" || len(result.Coverage) != 1 || result.Coverage[0].Reason != "deadline" {
		t.Fatalf("unexpected coverage for an expired worker deadline: %+v", result)
	}
}

func TestV2ClientIPRankingIsOmittedFromSnapshotsAndContinuations(t *testing.T) {
	path := filepath.Join(logDir(t), "access.log")
	writeLog(t, path, `alpha.example 192.0.2.8 - - [01/Dec/2025:09:00:00 +0000] "GET /public HTTP/1.1" 200 1 "-" "-"
alpha.example 192.0.2.8 - - [01/Dec/2025:09:00:01 +0000] "GET /public HTTP/1.1" 200 1 "-" "-"
`)
	config := hostFixture(path)
	config.StateDir = t.TempDir()
	ordinary := negotiationJob("access", 1)
	ranked, err := decodeClientIPGroup(t, ordinary, `"client_ip"`)
	if err != nil {
		t.Fatal(err)
	}
	wire := scanV2WithDeadline(context.Background(), config, ranked)
	first := readClientIPRanking(t, wire, `{"state":"exact","missing":0,"distinct":1,"top":[{"ip":"192.0.2.8","count":2}]}`)
	if first.Page == nil || first.Page.NextOffset != 1 || len(first.Rows) != 1 {
		t.Fatalf("missing continuation after ranked parent: %+v", first)
	}

	snapshotPath := filepath.Join(config.StateDir, "investigations", snapshotName(ranked.ID, *ranked.InvestigateUntil))
	snapshot, err := os.ReadFile(snapshotPath)
	if err != nil || bytes.Contains(snapshot, []byte(`"clientIpRanking"`)) {
		t.Fatalf("private snapshot retained a ranking or could not be read: %v", err)
	}
	child := ordinary
	child.ID = v2StreamID
	child.Page = &pageRequest{ParentJobID: ranked.ID, Offset: first.Page.NextOffset}
	continued := readClientIPRanking(t, scanV2WithDeadline(context.Background(), config, child), "")
	if continued.Page == nil || continued.Page.Offset != 1 || len(continued.Rows) != 1 || continued.Matched != 2 {
		t.Fatalf("unexpected child result: %+v", continued)
	}
	unranked := readClientIPRanking(t, scanV2WithDeadline(context.Background(), config, ordinary), "")
	if unranked.Matched != 2 || unranked.Status != "complete" {
		t.Fatalf("unexpected unranked result: %+v", unranked)
	}
}

func TestV2ClientIPGroupingRequiresAValidScopedPrimaryAccessJob(t *testing.T) {
	valid := negotiationJob("access", 1)
	tests := []struct {
		name   string
		group  string
		change func(*v2Job)
		valid  bool
	}{
		{name: "scoped access", group: `"client_ip"`, valid: true},
		{name: "unknown group", group: `"status"`},
		{name: "empty group", group: `""`},
		{name: "null group", group: `null`},
		{name: "mixed event kinds", group: `"client_ip"`, change: func(job *v2Job) { job.Filter.Kind = "" }},
		{name: "error kind", group: `"client_ip"`, change: func(job *v2Job) { job.Filter.Kind = "error" }},
		{name: "unknown scope", group: `"client_ip"`, change: func(job *v2Job) { job.ScopeIDs = []string{v2StreamID} }},
		{name: "stale revision", group: `"client_ip"`, change: func(job *v2Job) { job.Revision = v2StreamID }},
		{name: "continuation", group: `"client_ip"`, change: func(job *v2Job) {
			job.ID = v2StreamID
			job.Page = &pageRequest{ParentJobID: valid.ID, Offset: 1}
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidate := valid
			if test.change != nil {
				test.change(&candidate)
			}
			job, err := decodeClientIPGroup(t, candidate, test.group)
			if err == nil {
				err = job.validate(hostFixture(""), v2Revision, v2InstallID, time.Now())
			}
			if (err == nil) != test.valid {
				t.Fatalf("job validation returned %v, want valid=%t", err, test.valid)
			}
		})
	}
}
