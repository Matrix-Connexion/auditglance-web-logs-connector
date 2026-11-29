package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	serviceJournalFilename = "events.jsonl"
	serviceJournalMaxRows  = 10000
	serviceJournalWindow   = 7 * 24 * time.Hour
)

var serviceJournalMessages = []struct {
	id    string
	event string
}{
	{"39f53479d3a045ac8e11786248231fbf", "started"},
	{"9d1aaa27d60140bd96365438aad20286", "stopped"},
	{"7b05ebc668384222baa8881179cfda54", "reloaded"},
	{"be02cf6855d2428ba40df7e9d022f03d", "failed"},
	{"d9b373ed55a64feba8249c28b17a4c9", "failed"},
}

type serviceJournalEntry struct {
	Timestamp string `json:"__REALTIME_TIMESTAMP"`
	PID       string `json:"_PID"`
	Unit      string `json:"UNIT"`
	MessageID string `json:"MESSAGE_ID"`
	JobResult string `json:"JOB_RESULT"`
}

type serviceJournalEvent struct {
	Timestamp time.Time `json:"timestamp"`
	Unit      string    `json:"unit"`
	Event     string    `json:"event"`
}

// The reader must report the journal command's exit status before a staged snapshot can be published.
type serviceJournalReader func(args []string, consume func(io.Reader) error) error

func publishServiceJournal(directory string, group int, units []string, now time.Time, read serviceJournalReader) error {
	if len(units) == 0 || len(units) > 32 {
		return errors.New("approve between 1 and 32 exact systemd service unit names")
	}
	start := now.Add(-serviceJournalWindow)
	args := []string{
		"--system", "--no-pager", "--quiet", "--output=json",
		"--output-fields=_PID,UNIT,MESSAGE_ID,JOB_RESULT",
		"--since=@" + strconv.FormatInt(start.Unix(), 10),
		"--lines=" + strconv.Itoa(serviceJournalMaxRows),
		"_PID=1",
	}
	approved := make(map[string]bool, len(units))
	for _, unit := range units {
		if !validServiceUnit(unit) || strings.HasSuffix(unit, "@.service") || approved[unit] {
			return errors.New("approve unique concrete systemd service unit names")
		}
		approved[unit] = true
		args = append(args, "UNIT="+unit)
	}
	for _, message := range serviceJournalMessages {
		args = append(args, "MESSAGE_ID="+message.id)
	}

	dir, err := os.Open(directory)
	if err != nil {
		return err
	}
	defer dir.Close()
	if err := syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return fmt.Errorf("cannot lock service journal export directory: %w", err)
	}

	// One staging path prevents buildup after a process is killed mid-export.
	stagePath := filepath.Join(directory, ".events-next")
	if err := os.Remove(stagePath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	stage, err := os.OpenFile(stagePath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer os.Remove(stagePath)
	defer stage.Close()
	if err := read(args, func(source io.Reader) error {
		return writeServiceJournalEvents(stage, source, approved, start, now)
	}); err != nil {
		return err
	}
	if err := stage.Chown(-1, group); err != nil {
		return err
	}
	if err := stage.Chmod(0640); err != nil {
		return err
	}
	// The scanner uses this watermark to identify an unrefreshed tail after an export failure.
	// journalctl may take time to finish, so stamp the actual upper bound of the accepted events.
	if err := os.Chtimes(stagePath, now, now.Truncate(time.Microsecond)); err != nil {
		return err
	}
	if err := stage.Sync(); err != nil {
		return err
	}
	if err := stage.Close(); err != nil {
		return err
	}
	if err := os.Rename(stagePath, filepath.Join(directory, serviceJournalFilename)); err != nil {
		return err
	}
	return dir.Sync()
}

func writeServiceJournalEvents(output io.Writer, source io.Reader, approved map[string]bool, start, end time.Time) error {
	scanner := bufio.NewScanner(source)
	scanner.Buffer(make([]byte, 4096), 16384)
	encoder := json.NewEncoder(output)
	for rows := 0; scanner.Scan(); rows++ {
		if rows >= serviceJournalMaxRows {
			return errors.New("journal command exceeded the service event row limit")
		}
		var entry serviceJournalEntry
		if err := json.Unmarshal(scanner.Bytes(), &entry); err != nil {
			return errors.New("journal command returned invalid service event JSON")
		}
		if entry.PID != "1" || !approved[entry.Unit] {
			continue
		}
		micros, err := strconv.ParseInt(entry.Timestamp, 10, 64)
		if err != nil || micros <= 0 {
			continue
		}
		timestamp := time.UnixMicro(micros).UTC()
		if timestamp.Before(start) || timestamp.After(end) {
			continue
		}
		event := entry.event()
		if event != "" {
			if err := encoder.Encode(serviceJournalEvent{Timestamp: timestamp, Unit: entry.Unit, Event: event}); err != nil {
				return err
			}
		}
	}
	if scanner.Err() != nil {
		return errors.New("cannot read bounded service event records from the journal")
	}
	return nil
}

func (entry serviceJournalEntry) event() string {
	for _, message := range serviceJournalMessages {
		if message.id != entry.MessageID {
			continue
		}
		// Systemd uses the same message ID for successful and failed stop/reload jobs.
		if message.event == "reloaded" || message.event == "stopped" {
			if entry.JobResult == "" {
				return ""
			}
			if entry.JobResult != "done" {
				return "failed"
			}
		}
		return message.event
	}
	return ""
}
