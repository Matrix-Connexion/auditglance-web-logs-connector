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
	"reflect"
	"strings"
	"testing"
	"time"
)

const dailyTestCollection = "d499a518-0b72-4c61-adfb-407e9fdd6206"

func TestDailyTrafficOptInKeepsHistoryAndRawFieldsOnHost(t *testing.T) {
	day := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	path, cfg, state, broker := dailyFixture(t, day.Add(time.Hour), "Asia/Kuala_Lumpur")
	defer state.close()
	defer broker.Close()
	appendDailyRecords(t, path, dailyTestRecord("alpha.example", day.Add(time.Hour), 418, "GPTBot"))
	broker.tick(t, cfg, state, day.Add(2*time.Hour))
	if len(broker.batches) != 0 || broker.settingsCalls != 0 {
		t.Fatalf("daily collection contacted the broker before local opt-in: %+v", broker.batches)
	}

	cfg.Scopes[0].DailyTraffic = true
	if err := cfg.validateV2(); err != nil {
		t.Fatal(err)
	}
	broker.tick(t, cfg, state, day.Add(2*time.Hour))
	first := broker.snapshot(t, day.Add(-8*time.Hour))
	if first.Requests != 0 || first.Reason != "collection_started" || first.State != "partial" {
		t.Fatalf("the first snapshot counted old records or claimed whole-day coverage: %+v", first)
	}
	appendDailyRecords(t, path,
		dailyTestRecord("alpha.example", day.Add(30*time.Minute), 418, "GPTBot"),
		dailyTestRecord("ALPHA.EXAMPLE:443", day.Add(3*time.Hour), 200, "GPTBot"),
		dailyTestRecord("alpha.example", day.Add(3*time.Hour), 404, "Googlebot"),
		dailyTestRecord("alpha.example", day.Add(3*time.Hour), 503, "AhrefsBot"),
		dailyTestRecord("alpha.example", day.Add(3*time.Hour), 204, "private browser"),
		dailyTestRecord("beta.example", day.Add(3*time.Hour), 418, "GPTBot"),
		dailyTestRecord("unknown.example", day.Add(3*time.Hour), 418, "GPTBot"))
	broker.tick(t, cfg, state, day.Add(4*time.Hour))
	got := broker.snapshot(t, day.Add(-8*time.Hour))
	if got.Requests != 4 || got.Sequence <= first.Sequence || !got.To.Equal(day.Add(16*time.Hour)) ||
		!reflect.DeepEqual(got.StatusCounts, map[string]int64{"200": 1, "204": 1, "404": 1, "503": 1}) ||
		!reflect.DeepEqual(got.CrawlerCounts, map[string]int64{"ai": 1, "search": 1, "other": 1, "unclassified": 1}) {
		t.Fatalf("wrong cumulative daily totals: %+v", got)
	}
	checkpoint, err := os.ReadFile(filepath.Join(state.dir, dailyCheckpointName))
	if err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{path, "192.0.2.55", "/private-path", "private-query", "private browser", "alpha.example"} {
		if strings.Contains(broker.wire, private) || strings.Contains(string(checkpoint), private) {
			t.Fatalf("private value %q escaped aggregate processing", private)
		}
	}
	info, err := os.Stat(filepath.Join(state.dir, dailyCheckpointName))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("checkpoint was not private: %+v %v", info, err)
	}
}

func TestDailyTrafficRestartRetriesTheSameSnapshotWhileDrainingRotation(t *testing.T) {
	day := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	path, cfg, state, broker := dailyFixture(t, day, "UTC")
	defer broker.Close()
	cfg.Scopes[0].DailyTraffic = true
	broker.tick(t, cfg, state, day)
	appendDailyRecords(t, path, dailyTestRecord("alpha.example", day.Add(time.Hour), 200, "GPTBot"))
	broker.failedResults = 1
	if err := broker.run(cfg, state, day.Add(2*time.Hour)); err == nil {
		t.Fatal("a lost result acknowledgement was treated as success")
	}
	first := broker.snapshot(t, day)
	if first.Requests != 1 || first.State != "partial" || first.Reason != "not_final" {
		t.Fatalf("wrong pending snapshot: %+v", first)
	}
	state.close()
	state, err := openState(cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer state.close()
	broker.tick(t, cfg, state, day.Add(2*time.Hour+time.Second))
	if retry := broker.snapshot(t, day); !reflect.DeepEqual(retry, first) {
		t.Fatalf("restart changed a pending snapshot: got %+v, want %+v", retry, first)
	}

	appendDailyRecords(t, path, dailyTestRecord("alpha.example", day.Add(23*time.Hour+58*time.Minute), 201, "Googlebot"))
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	writeLog(t, path, dailyTestRecord("alpha.example", day.Add(24*time.Hour), 404, "AhrefsBot"))
	broker.tick(t, cfg, state, day.Add(24*time.Hour+2*time.Minute))
	prior := broker.snapshot(t, day)
	current := broker.snapshot(t, day.AddDate(0, 0, 1))
	if prior.Requests != 2 || prior.State != "complete" || prior.Reason != "" || prior.Sequence <= first.Sequence ||
		!reflect.DeepEqual(prior.StatusCounts, map[string]int64{"200": 1, "201": 1}) ||
		current.Requests != 1 || current.State != "partial" || current.Reason != "not_final" {
		t.Fatalf("rotation lost rows, double-counted rows, or finalized the wrong day: prior %+v current %+v", prior, current)
	}
	count := len(broker.batches)
	broker.tick(t, cfg, state, day.Add(24*time.Hour+3*time.Minute))
	if len(broker.batches) != count {
		t.Fatalf("acknowledged daily snapshots were sent again: %+v", broker.batches[count:])
	}
}

func TestDailyTrafficCopyTruncateMarksGapWithoutRecounting(t *testing.T) {
	day := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	path, cfg, state, broker := dailyFixture(t, day, "UTC")
	defer state.close()
	defer broker.Close()
	cfg.Scopes[0].DailyTraffic = true
	broker.tick(t, cfg, state, day)
	entry := dailyTestRecord("alpha.example", day.Add(time.Hour), 200, "GPTBot")
	appendDailyRecords(t, path, entry)
	broker.tick(t, cfg, state, day.Add(2*time.Hour))
	writeLog(t, path+".1", entry)
	// The new file data has already regrown beyond the old cursor offset.
	writeLog(t, path, strings.Repeat(dailyTestRecord("alpha.example", day.Add(3*time.Hour), 503, "Googlebot"), 3))
	broker.tick(t, cfg, state, day.Add(4*time.Hour))
	got := broker.snapshot(t, day)
	if got.Requests != 1 || got.State != "partial" || got.Reason != "rotation_gap" {
		t.Fatalf("copytruncate led to an invented total or unreported gap: %+v", got)
	}
	appendDailyRecords(t, path, dailyTestRecord("alpha.example", day.Add(5*time.Hour), 404, "Mozilla/5.0"))
	broker.tick(t, cfg, state, day.Add(6*time.Hour))
	got = broker.snapshot(t, day)
	if got.Requests != 2 || got.Reason != "rotation_gap" || got.StatusCounts["404"] != 1 {
		t.Fatalf("collector failed to resume from the new baseline: %+v", got)
	}
}

func TestDailyTrafficProvesAnEmptyDSTDayFromFileContinuity(t *testing.T) {
	start := time.Date(2026, 3, 8, 5, 0, 0, 0, time.UTC)
	end := time.Date(2026, 3, 9, 4, 0, 0, 0, time.UTC)
	_, cfg, state, broker := dailyFixture(t, start, "America/New_York")
	defer state.close()
	defer broker.Close()
	cfg.Scopes[0].DailyTraffic = true
	broker.tick(t, cfg, state, start)
	if len(broker.batches) != 0 {
		t.Fatalf("an unfinished day was reported as zero: %+v", broker.batches)
	}
	broker.tick(t, cfg, state, end.Add(2*time.Minute))
	got := broker.snapshot(t, start)
	if got.Requests != 0 || got.State != "complete" || !got.To.Equal(end) {
		t.Fatalf("wrong empty 23-hour calendar day: %+v", got)
	}
}

func TestDailyTrafficWithoutReadableStreamReportsPartial(t *testing.T) {
	day := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	path, cfg, state, broker := dailyFixture(t, day, "UTC")
	defer state.close()
	defer broker.Close()
	cfg.Scopes[0].DailyTraffic = true
	broker.tick(t, cfg, state, day)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	broker.tick(t, cfg, state, day.Add(2*time.Hour))
	got := broker.snapshot(t, day)
	if got.Requests != 0 || got.State != "partial" || got.Reason != "unreadable" {
		t.Fatalf("missing file became a complete zero day: %+v", got)
	}
}

func TestDailyTrafficCorrectsRetainedDaysWhenLateRecordsArrive(t *testing.T) {
	day := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	path, cfg, state, broker := dailyFixture(t, day, "UTC")
	defer state.close()
	defer broker.Close()
	cfg.Scopes[0].DailyTraffic = true
	broker.tick(t, cfg, state, day)
	nextDay := day.AddDate(0, 0, 1)
	broker.tick(t, cfg, state, nextDay.Add(2*time.Minute))
	first := broker.snapshot(t, day)
	if first.Requests != 0 || first.State != "complete" {
		t.Fatalf("wrong first version of the prior day: %+v", first)
	}
	appendDailyRecords(t, path, dailyTestRecord("alpha.example", nextDay.Add(-time.Second), 200, "GPTBot"))
	broker.tick(t, cfg, state, nextDay.Add(3*time.Minute))
	corrected := broker.snapshot(t, day)
	if corrected.Requests != 1 || corrected.State != "complete" || corrected.Sequence <= first.Sequence {
		t.Fatalf("late record did not correct the retained day: %+v", corrected)
	}
	appendDailyRecords(t, path, dailyTestRecord("alpha.example", nextDay.Add(-time.Second), 999, "Mozilla/5.0"))
	broker.tick(t, cfg, state, nextDay.Add(4*time.Minute))
	correctedAgain := broker.snapshot(t, day)
	if correctedAgain.Requests != 1 || correctedAgain.State != "partial" || correctedAgain.Reason != "invalid_record" || correctedAgain.Sequence <= corrected.Sequence {
		t.Fatalf("late malformed record did not correct coverage: %+v", correctedAgain)
	}
}

func TestDailyTrafficKeepsDatedRotationCountsWithPartialCoverage(t *testing.T) {
	day := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	path, cfg, state, broker := dailyFixture(t, day, "UTC")
	defer state.close()
	defer broker.Close()
	cfg.Scopes[0].DailyTraffic = true
	broker.tick(t, cfg, state, day)
	appendDailyRecords(t, path, dailyTestRecord("alpha.example", day.Add(time.Hour), 200, "GPTBot"))
	broker.tick(t, cfg, state, day.Add(2*time.Hour))
	appendDailyRecords(t, path, dailyTestRecord("alpha.example", day.Add(3*time.Hour), 201, "GPTBot"))
	if err := os.Rename(path, path+".20261201"); err != nil {
		t.Fatal(err)
	}
	thirdDay := day.AddDate(0, 0, 2)
	fourthDay := day.AddDate(0, 0, 3)
	writeLog(t, path+".20261203", dailyTestRecord("alpha.example", thirdDay.Add(time.Hour), 202, "Googlebot"))
	writeLog(t, path, dailyTestRecord("alpha.example", fourthDay.Add(time.Hour), 204, "Mozilla/5.0"))
	broker.tick(t, cfg, state, fourthDay.Add(2*time.Hour))
	first := broker.snapshot(t, day)
	if first.Requests != 2 || first.State != "partial" || first.Reason != "rotation_gap" {
		t.Fatalf("dated names established unsupported continuity or replayed rows: %+v", first)
	}
	if third := broker.snapshot(t, thirdDay); third.Requests != 1 || third.Reason != "rotation_gap" {
		t.Fatalf("readable dated rotation did not retain its observed count: %+v", third)
	}
}

func TestDailyTrafficTreatsChangedConsentAsANewCollection(t *testing.T) {
	day := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	path, cfg, state, broker := dailyFixture(t, day, "UTC")
	defer state.close()
	defer broker.Close()
	cfg.Scopes[0].DailyTraffic = true
	broker.tick(t, cfg, state, day)
	appendDailyRecords(t, path, dailyTestRecord("alpha.example", day.Add(time.Hour), 200, "GPTBot"))
	broker.tick(t, cfg, state, day.Add(2*time.Hour))
	previous := broker.snapshot(t, day)
	if previous.Requests != 1 {
		t.Fatalf("wrong snapshot before workspace opt-out: %+v", previous)
	}

	broker.plans = []dailyPlan{}
	broker.tick(t, cfg, state, day.Add(3*time.Hour))
	cleared, err := loadDailyCheckpoint(state, v2Revision)
	if err != nil || cleared.CheckpointID == "" || len(cleared.Collections) != 0 || len(cleared.Cursors) != 0 {
		t.Fatalf("workspace opt-out retained daily progress or discarded the checkpoint ID: %+v %v", cleared, err)
	}
	appendDailyRecords(t, path, dailyTestRecord("alpha.example", day.Add(3*time.Hour), 500, "Googlebot"))
	const newID = "d499a518-0b72-4c61-adfb-407e9fdd6208"
	broker.plans = []dailyPlan{{ScopeID: v2SiteA, CollectionID: newID, EnabledAt: day.Add(4 * time.Hour), Timezone: "Asia/Kuala_Lumpur"}}
	broker.tick(t, cfg, state, day.Add(4*time.Hour))
	appendDailyRecords(t, path, dailyTestRecord("alpha.example", day.Add(5*time.Hour), 404, "Mozilla/5.0"))
	broker.tick(t, cfg, state, day.Add(6*time.Hour))
	current := broker.snapshot(t, day.Add(-8*time.Hour))
	if current.CollectionID != newID || current.Requests != 1 || current.StatusCounts["404"] != 1 || current.Reason != "collection_started" {
		t.Fatalf("a consent generation carried previous counts or bounds: %+v", current)
	}
	for _, id := range broker.checkpointIDs {
		if id != cleared.CheckpointID {
			t.Fatalf("a consent change rotated the local checkpoint identity: %v", broker.checkpointIDs)
		}
	}
}

func TestDailyTrafficHonorsDockerChannelAndCountsUnknownStatus(t *testing.T) {
	day := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	path, cfg, state, broker := dailyFixture(t, day, "UTC")
	defer state.close()
	defer broker.Close()
	cfg.Installations[0].Server = "caddy"
	cfg.Scopes[0].DailyTraffic = true
	cfg.Streams[0].Format = "caddy-access"
	cfg.Streams[0].Envelope = "docker-json"
	cfg.Streams[0].DockerStream = "stdout"
	broker.tick(t, cfg, state, day)
	entry := fmt.Sprintf(`{"ts":%d,"request":{"host":"alpha.example","uri":"/private-path","client_ip":"192.0.2.55"}}`, day.Add(time.Hour).Unix())
	appendDailyRecords(t, path,
		fmt.Sprintf("{\"stream\":\"stderr\",\"log\":%q}\n", entry+"\n"),
		fmt.Sprintf("{\"stream\":\"stdout\",\"log\":%q}\n", entry+"\n"))
	broker.tick(t, cfg, state, day.Add(2*time.Hour))
	got := broker.snapshot(t, day)
	if got.Requests != 1 || !reflect.DeepEqual(got.StatusCounts, map[string]int64{"unknown": 1}) ||
		!reflect.DeepEqual(got.CrawlerCounts, map[string]int64{"unclassified": 1}) || got.Reason != "not_final" {
		t.Fatalf("Docker channel selection or Caddy unknown status did not reconcile: %+v", got)
	}
}

func TestDailyTrafficPrunesUnsentDaysWhileDisconnected(t *testing.T) {
	day := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	path, cfg, state, broker := dailyFixture(t, day, "UTC")
	defer state.close()
	defer broker.Close()
	cfg.Scopes[0].DailyTraffic = true
	broker.tick(t, cfg, state, day)
	appendDailyRecords(t, path, dailyTestRecord("alpha.example", day.Add(time.Hour), 200, "GPTBot"))
	broker.failedResults = 1
	if err := broker.run(cfg, state, day.Add(2*time.Hour)); err == nil {
		t.Fatal("expected an unsent result")
	}
	if err := pruneDailyCheckpoint(state, v2Revision, day.AddDate(0, 0, 7)); err != nil {
		t.Fatal(err)
	}
	checkpoint, err := loadDailyCheckpoint(state, v2Revision)
	if err != nil {
		t.Fatal(err)
	}
	if len(checkpoint.Collections[v2SiteA].Days) != 0 || checkpoint.Cursors[v2StreamID].Offset == 0 {
		t.Fatalf("expired unsent counts were retained or cursor was lost: %+v", checkpoint)
	}
	if checkpoint.CheckpointID != broker.checkpointIDs[0] {
		t.Fatalf("pruning reset the checkpoint ID: %+v", checkpoint)
	}
}

func TestDailyTrafficPublishesANewCheckpointIDAfterStateLoss(t *testing.T) {
	day := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	_, cfg, state, broker := dailyFixture(t, day, "UTC")
	defer state.close()
	defer broker.Close()
	cfg.Scopes[0].DailyTraffic = true
	broker.tick(t, cfg, state, day)
	broker.tick(t, cfg, state, day.Add(time.Hour))
	if first, second := broker.checkpointIDs[0], broker.checkpointIDs[1]; first == "" || second != first {
		t.Fatalf("stable ID was not sent: %v", broker.checkpointIDs)
	}
	if err := os.Remove(filepath.Join(state.dir, dailyCheckpointName)); err != nil {
		t.Fatal(err)
	}
	broker.tick(t, cfg, state, day.Add(2*time.Hour))
	if third := broker.checkpointIDs[2]; !idPattern.MatchString(third) || third == broker.checkpointIDs[0] {
		t.Fatalf("state loss reused the previous checkpoint ID: %v", broker.checkpointIDs)
	}
}

func TestDailyTrafficResumesARecordCutByTheReadBudget(t *testing.T) {
	path := filepath.Join(logDir(t), "record-boundary.log")
	writeLog(t, path, "first request\nsecond request\n")
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	cursor := dailyCursor{File: dailyIdentity(info), Size: info.Size(), Modified: info.ModTime()}
	var records []string
	consume := func(record []byte, truncated bool) {
		if truncated {
			t.Error("read budget marked a normal record invalid")
		}
		records = append(records, string(record))
	}
	firstBudget := &scanBudget{ctx: context.Background(), remaining: 17}
	first, done, err := readDailyFile(firstBudget, file, info, cursor, true, consume)
	if err != nil || done || first.Offset != 14 || firstBudget.remaining != 0 || !reflect.DeepEqual(records, []string{"first request"}) {
		t.Fatalf("partial read committed the wrong offset or records: %+v %v %v %v", first, done, err, records)
	}
	secondBudget := &scanBudget{ctx: context.Background(), remaining: 64}
	second, done, err := readDailyFile(secondBudget, file, info, first, true, consume)
	if err != nil || !done || second.Offset != info.Size() || !reflect.DeepEqual(records, []string{"first request", "second request"}) {
		t.Fatalf("resumed file missed or replayed a record: %+v %v %v %v", second, done, err, records)
	}
}

func TestDailyTrafficWaitsForAnIdlePoll(t *testing.T) {
	var polls int
	service := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v2/connector/configuration" {
			w.Write([]byte(`{"version":2}`))
			return
		}
		polls++
		switch polls {
		case 1:
			w.WriteHeader(http.StatusConflict)
		case 2:
			w.Write([]byte(`{"version":2,"job":null}`))
		case 3:
			w.Write([]byte(`{"version":2,"job":{"id":"` + v2Revision + `"}}`))
		case 4:
			w.Write([]byte(`{"version":2}`))
		}
	}))
	defer service.Close()
	state := v2PollState{revision: v2Revision}
	client := connectorClient{http: service.Client()}
	config := Config{Version: 2, ConnectorBase: service.URL}
	for _, test := range []struct{ idle, job, failed bool }{{false, false, false}, {true, false, false}, {false, true, false}, {false, false, true}} {
		job, err := state.poll(context.Background(), config, client)
		if (err != nil) != test.failed || state.idle != test.idle || (job != nil) != test.job {
			t.Fatalf("daily work eligibility after the poll was incorrect: idle %v job %+v error %v", state.idle, job, err)
		}
	}
}

type testDailyBroker struct {
	*httptest.Server
	plans         []dailyPlan
	settingsCalls int
	checkpointIDs []string
	batches       [][]dailySnapshot
	wire          string
	failedResults int
}

func dailyFixture(t *testing.T, enabledAt time.Time, timezone string) (string, Config, *localState, *testDailyBroker) {
	t.Helper()
	path := filepath.Join(logDir(t), "daily-access.log")
	writeLog(t, path, "")
	cfg := hostFixture(path)
	cfg.StateDir = filepath.Join(t.TempDir(), "state")
	state, err := openState(cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	broker := &testDailyBroker{plans: []dailyPlan{
		{ScopeID: v2SiteA, CollectionID: dailyTestCollection, EnabledAt: enabledAt, Timezone: timezone},
		{ScopeID: v2SiteB, CollectionID: "d499a518-0b72-4c61-adfb-407e9fdd6207", EnabledAt: enabledAt, Timezone: timezone},
	}}
	broker.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(r.Body)
		if err != nil || r.Method != http.MethodPost {
			t.Errorf("invalid connector request: %v", err)
			w.WriteHeader(400)
			return
		}
		var body struct {
			Version      int             `json:"version"`
			Revision     string          `json:"revision"`
			CheckpointID string          `json:"checkpointId,omitempty"`
			Snapshots    []dailySnapshot `json:"snapshots,omitempty"`
		}
		if err := strictJSON(data, &body); err != nil || body.Version != 2 || body.Revision != v2Revision {
			t.Errorf("invalid daily envelope: %+v %v", body, err)
			w.WriteHeader(400)
			return
		}
		switch r.URL.Path {
		case "/v2/connector/traffic/settings":
			broker.settingsCalls++
			broker.checkpointIDs = append(broker.checkpointIDs, body.CheckpointID)
			if body.Snapshots != nil {
				t.Error("settings request contained snapshots")
			}
			data, err := os.ReadFile(filepath.Join(cfg.StateDir, dailyCheckpointName))
			var checkpoint struct {
				CheckpointID string `json:"checkpointId"`
			}
			if err != nil || json.Unmarshal(data, &checkpoint) != nil || checkpoint.CheckpointID != body.CheckpointID || !idPattern.MatchString(body.CheckpointID) {
				t.Errorf("checkpoint ID was absent or was sent before being persisted: %q %v", body.CheckpointID, err)
			}
			_ = json.NewEncoder(w).Encode(struct {
				Version int         `json:"version"`
				Plans   []dailyPlan `json:"plans"`
			}{2, broker.plans})
		case "/v2/connector/traffic/results":
			if body.CheckpointID != "" {
				t.Error("result request included the local checkpoint ID")
			}
			for _, snapshot := range body.Snapshots {
				if snapshot.ScopeID != v2SiteA || len(broker.plans) == 0 || snapshot.CollectionID != broker.plans[0].CollectionID {
					t.Errorf("received data outside local opt-in: %+v", snapshot)
				}
			}
			broker.wire += string(data)
			broker.batches = append(broker.batches, body.Snapshots)
			if broker.failedResults > 0 {
				broker.failedResults--
				w.WriteHeader(503)
				return
			}
			w.Write([]byte(`{"version":2}`))
		default:
			t.Errorf("unexpected daily route: %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	cfg.ConnectorBase = broker.URL
	return path, cfg, state, broker
}

func (broker *testDailyBroker) run(cfg Config, state *localState, now time.Time) error {
	return dailyTrafficTick(context.Background(), cfg, connectorClient{http: broker.Client()}, state, v2Revision, now)
}

func (broker *testDailyBroker) tick(t *testing.T, cfg Config, state *localState, now time.Time) {
	t.Helper()
	if err := broker.run(cfg, state, now); err != nil {
		t.Fatal(err)
	}
}

func (broker *testDailyBroker) snapshot(t *testing.T, from time.Time) dailySnapshot {
	t.Helper()
	for batch := len(broker.batches) - 1; batch >= 0; batch-- {
		for _, snapshot := range broker.batches[batch] {
			if snapshot.From.Equal(from) {
				return snapshot
			}
		}
	}
	t.Fatalf("no snapshot for %s in %+v", from, broker.batches)
	return dailySnapshot{}
}

func dailyTestRecord(host string, at time.Time, status int, agent string) string {
	return fmt.Sprintf("%s 192.0.2.55 - - [%s] \"GET /private-path?private-query=yes HTTP/1.1\" %d 1 \"-\" %q\n",
		host, at.Format(combinedTimeLayout), status, agent)
}

func appendDailyRecords(t *testing.T, path string, records ...string) {
	t.Helper()
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, writeErr := file.WriteString(strings.Join(records, ""))
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if writeErr != nil {
		t.Fatal(writeErr)
	}
}
