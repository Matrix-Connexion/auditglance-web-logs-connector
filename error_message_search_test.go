package main

import (
	"context"
	"encoding/json"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func decodeErrorMessageFilter(t *testing.T, kind string, phrase json.RawMessage) (Filter, error) {
	t.Helper()
	wire, err := json.Marshal(struct {
		Filter
		Phrase json.RawMessage `json:"errorMessageContains"`
	}{Filter: dayFilter(kind), Phrase: phrase})
	if err != nil {
		t.Fatal(err)
	}
	var filter Filter
	err = strictJSON(wire, &filter)
	return filter, err
}

func TestV2ErrorMessageSearchMatchesNormalizedRowsBeforeCountingAndRetention(t *testing.T) {
	path := filepath.Join(logDir(t), "error.log")
	writeLog(t, path, `2025/12/01 09:00:00 [error] 123#123: UPSTREAM timed out [retry], token=RawOnlySentinel
2025/12/01 10:00:00 [error] 123#123: upstream TIMED OUT [RETRY]
2025/12/01 11:00:00 [error] 123#123: upstream timed out retry
`)
	config := hostFixture(path)
	config.Scopes[0].Kind, config.Scopes[0].Hosts = "installation", nil
	config.Streams[0] = V2Stream{ID: v2StreamID, Label: "Server errors", Path: path, Format: "nginx-error", Mode: "installation", ScopeIDs: []string{v2SiteA}, Enabled: true}
	limit := 1
	job := v2Job{Job: Job{Filter: dayFilter("error"), RowLimit: &limit}, Revision: v2Revision, ScopeIDs: []string{v2SiteA}}
	baseline := scanV2(context.Background(), config, job, maxScanBytes)
	filter, err := decodeErrorMessageFilter(t, "error", json.RawMessage(`"  Upstream timed out [retry]  "`))
	if err != nil {
		t.Fatal(err)
	}
	job.Filter = filter
	result := scanV2(context.Background(), config, job, maxScanBytes)
	if baseline.Matched != 3 || result.Matched != 2 || len(result.Rows) != 1 || len(result.Buckets) != 2 ||
		result.Rows[0].Message != "upstream TIMED OUT [RETRY]" {
		t.Fatalf("unexpected phrase matches, counts or retained rows: %+v", result)
	}
	if !reflect.DeepEqual(result.Coverage, baseline.Coverage) || result.ScannedBytes != baseline.ScannedBytes {
		t.Fatal("phrase search changed coverage or byte accounting")
	}
	job.Filter, err = decodeErrorMessageFilter(t, "error", json.RawMessage(`"RawOnlySentinel"`))
	if err != nil {
		t.Fatal(err)
	}
	result = scanV2(context.Background(), config, job, maxScanBytes)
	if result.Matched != 0 || len(result.Rows) != 0 || len(result.Buckets) != 0 {
		t.Fatal("the phrase matched a secret removed during normalization")
	}
}

func TestErrorMessageSearchRequiresAValidScopedErrorFilter(t *testing.T) {
	for _, phrase := range []string{`null`, `false`, `""`, `"  "`, `" trailing\n "`, `"zero\u200bwidth"`, `"` + strings.Repeat("☁", 101) + `"`} {
		if _, err := decodeErrorMessageFilter(t, "error", json.RawMessage(phrase)); err == nil {
			t.Errorf("accepted malformed phrase %s", phrase)
		}
	}
	config := hostFixture("unused")
	now := time.Now()
	job := v2Job{Job: Job{ID: v2Revision, SourceID: v2InstallID, ExpiresAt: now.Add(time.Minute)}, Revision: v2Revision, ScopeIDs: []string{v2SiteA}}
	for _, kind := range []string{"error", "access", "service", ""} {
		var err error
		job.Filter, err = decodeErrorMessageFilter(t, kind, json.RawMessage(`"`+strings.Repeat("☁", 100)+`"`))
		if err != nil {
			t.Fatal(err)
		}
		if err := job.validate(config, v2Revision, v2InstallID, now); (err == nil) != (kind == "error") {
			t.Errorf("unexpected validation of phrase search for %q: %v", kind, err)
		}
		if kind == "error" && job.Job.validate(v2InstallID, now) == nil {
			t.Error("legacy job accepted a phrase search")
		}
	}
}
