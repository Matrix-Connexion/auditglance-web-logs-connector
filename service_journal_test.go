package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestServiceJournalPublishesOnlyApprovedManagerEvents(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	timestamp := now.Add(-time.Hour)
	line := func(at time.Time, pid, unit, id, jobResult string) string {
		return fmt.Sprintf(
			`{"__REALTIME_TIMESTAMP":%q,"_PID":%q,"UNIT":%q,"MESSAGE_ID":%q,"JOB_RESULT":%q,"MESSAGE":"credential=private"}`,
			strconv.FormatInt(at.UnixMicro(), 10), pid, unit, id, jobResult,
		)
	}
	input := strings.Join([]string{
		line(timestamp, "1", "nginx.service", "39f53479d3a045ac8e11786248231fbf", "done"),
		line(timestamp, "1", "nginx.service", "9d1aaa27d60140bd96365438aad20286", "done"),
		line(timestamp, "1", "nginx.service", "7b05ebc668384222baa8881179cfda54", "done"),
		line(timestamp, "1", "nginx.service", "be02cf6855d2428ba40df7e9d022f03d", "failed"),
		line(timestamp, "1", "nginx.service", "d9b373ed55a64feba8249c28b17a4c9", ""),
		line(timestamp, "1", "nginx.service", "7b05ebc668384222baa8881179cfda54", "timeout"),
		line(timestamp, "192", "nginx.service", "39f53479d3a045ac8e11786248231fbf", "done"),
		line(timestamp, "1", "unapproved.service", "39f53479d3a045ac8e11786248231fbf", "done"),
		line(timestamp, "1", "nginx.service", "7d4958e842da4a758f6c1cdc7b36dcc5", ""),
		line(now.Add(-8*24*time.Hour), "1", "nginx.service", "39f53479d3a045ac8e11786248231fbf", "done"),
		line(now.Add(time.Second), "1", "nginx.service", "39f53479d3a045ac8e11786248231fbf", "done"),
	}, "\n")

	read := func(args []string, consume func(io.Reader) error) error {
		for _, wanted := range []string{"--system", "--no-pager", "_PID=1", "UNIT=nginx.service", "--output-fields=_PID,UNIT,MESSAGE_ID,JOB_RESULT"} {
			if !slices.Contains(args, wanted) {
				t.Errorf("missing required journal argument %q in %v", wanted, args)
			}
		}
		return consume(strings.NewReader(input))
	}
	if err := publishServiceJournal(dir, os.Getgid(), []string{"nginx.service"}, now, read); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "events.jsonl")
	first := readServiceJournalTestFile(t, path)
	var expected strings.Builder
	for _, event := range []string{"started", "stopped", "reloaded", "failed", "failed", "failed"} {
		fmt.Fprintf(&expected, "{\"timestamp\":\"2026-11-30T11:00:00Z\",\"unit\":\"nginx.service\",\"event\":%q}\n", event)
	}
	if first != expected.String() {
		t.Fatalf("unexpected approved export: %s", first)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0640 || !info.ModTime().Equal(now) {
		t.Fatalf("invalid export mode or cutoff: %v, %v", info, err)
	}
	if err := publishServiceJournal(dir, os.Getgid(), []string{"nginx.service"}, now, read); err != nil {
		t.Fatal(err)
	}
	if retry := readServiceJournalTestFile(t, path); retry != first {
		t.Fatalf("retry changed export: %s", retry)
	}
	if err := publishServiceJournal(dir, os.Getgid(), []string{"nginx.service"}, now.Add(8*24*time.Hour), read); err != nil {
		t.Fatal(err)
	}
	if remaining := readServiceJournalTestFile(t, path); remaining != "" {
		t.Fatalf("expired events remained: %s", remaining)
	}
}

func TestServiceJournalPreservesPreviousSnapshotWhenReadFails(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "events.jsonl")
	if err := os.WriteFile(path, []byte("previous complete snapshot"), 0640); err != nil {
		t.Fatal(err)
	}
	read := func(_ []string, consume func(io.Reader) error) error {
		if err := consume(strings.NewReader("")); err != nil {
			return err
		}
		return errors.New("journal process failed")
	}
	if err := publishServiceJournal(dir, os.Getgid(), []string{"nginx.service"}, time.Now(), read); err == nil {
		t.Fatal("journal command failure was hidden")
	}
	if value := readServiceJournalTestFile(t, path); value != "previous complete snapshot" {
		t.Fatalf("prior snapshot was altered: %q", value)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("partial stage was left behind: %v %v", entries, err)
	}
}

func TestServiceJournalRejectsUnsafeUnitListBeforeReading(t *testing.T) {
	for _, units := range [][]string{nil, {"--user.service"}, {"nginx*.service"}, {"nginx.service", "nginx.service"}, {"jobs.timer"}, {"nginx@.service"}} {
		dir := t.TempDir()
		read := func([]string, func(io.Reader) error) error {
			t.Fatalf("attempted to query journal before validating units %v", units)
			return nil
		}
		if err := publishServiceJournal(dir, os.Getgid(), units, time.Now(), read); err == nil {
			t.Fatalf("accepted unsafe unit list %v", units)
		}
	}
}

func TestServiceJournalExcludesOverlappingRuns(t *testing.T) {
	dir := t.TempDir()
	entered := make(chan struct{})
	release := make(chan struct{})
	finished := make(chan error, 1)
	startedAt := time.Now()
	go func() {
		read := func(_ []string, consume func(io.Reader) error) error {
			close(entered)
			<-release
			return consume(strings.NewReader(""))
		}
		finished <- publishServiceJournal(dir, os.Getgid(), []string{"nginx.service"}, startedAt, read)
	}()
	select {
	case <-entered:
	case err := <-finished:
		t.Fatalf("first export failed: %v", err)
	}

	overlap := func([]string, func(io.Reader) error) error {
		t.Error("overlapping publisher read the journal")
		return nil
	}
	if err := publishServiceJournal(dir, os.Getgid(), []string{"nginx.service"}, startedAt, overlap); err == nil {
		t.Error("overlapping publisher was accepted")
	}

	close(release)
	if err := <-finished; err != nil {
		t.Fatal(err)
	}
}

func readServiceJournalTestFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}
