package main

import (
	"bytes"
	"encoding/json"
	"regexp"
	"time"
)

const (
	combinedTimeLayout    = "02/Jan/2006:15:04:05 -0700"
	nginxErrorTimeLayout  = "2006/01/02 15:04:05"
	apacheErrorTimeLayout = "Mon Jan _2 15:04:05 2006"
)

var (
	combinedTimePrefix    = regexp.MustCompile(`^[^ ]+ [^ ]+ [^ ]+ \[([^]]+)\] `)
	nginxErrorTimePrefix  = regexp.MustCompile(`^([0-9]{4}/[0-9]{2}/[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}) \[[a-z]+\] [0-9]+#[0-9]+: `)
	apacheErrorTimePrefix = regexp.MustCompile(`^\[([^]]+)\] \[(?:[^]:]+:)?[a-z]+\] `)
	phpTraceFrame         = regexp.MustCompile(`^[ \t]*(?:#[0-9]+[ \t]+|thrown in[ \t]+)`)
)

type tracePart uint8

const (
	noTrace tracePart = iota
	phpErrorEntry
	phpTraceStart
	phpTraceLine
)

type recordObservation struct {
	at      time.Time
	skipped bool
	trace   tracePart
}

type recordReader func(record []byte, truncated bool) recordObservation

func isTextError(format string) bool {
	return format == "nginx-error" || format == "apache-error"
}

func readLogRecord(format string, record []byte, location *time.Location) recordObservation {
	if isTextError(format) {
		message, _, _ := bytes.Cut(record, []byte(", client: "))
		if bytes.Contains(message, []byte("PHP Fatal error:")) {
			return recordObservation{at: logRecordTime(format, record, location, false), trace: phpErrorEntry}
		}
	}
	return recordObservation{}
}

func skippedLogRecord(format string, record []byte, location *time.Location, truncated bool) recordObservation {
	observation := recordObservation{skipped: true, at: logRecordTime(format, record, location, truncated)}
	if isTextError(format) {
		switch {
		case bytes.Equal(bytes.TrimSpace(record), []byte("Stack trace:")):
			observation.trace = phpTraceStart
		case phpTraceFrame.Match(record):
			observation.trace = phpTraceLine
		}
	}
	return observation
}

// Only read timestamps from each format's header or timestamp fields. The
// rest of a skipped record is never treated as a match or a coverage bound.
func logRecordTime(format string, record []byte, location *time.Location, truncated bool) time.Time {
	switch format {
	case "nginx-error":
		return wallTimeFromPrefix(nginxErrorTimePrefix, nginxErrorTimeLayout, record, location)
	case "apache-error":
		return wallTimeFromPrefix(apacheErrorTimePrefix, apacheErrorTimeLayout, record, location)
	case "nginx-access", "apache-access", "nginx-vhost-access", "apache-vhost-access":
		header := combinedTimePrefix.FindSubmatch(record)
		if len(header) == 0 && (format == "nginx-vhost-access" || format == "apache-vhost-access") {
			if split := bytes.IndexAny(record, " \t"); split > 0 {
				header = combinedTimePrefix.FindSubmatch(bytes.TrimLeft(record[split+1:], " \t"))
			}
		}
		if len(header) > 0 {
			return checkedRecordTime(time.Parse(combinedTimeLayout, string(header[1])))
		}
	case "caddy-access", "caddy-error":
		var entry struct {
			Timestamp *float64 `json:"ts"`
		}
		if !truncated && json.Unmarshal(record, &entry) == nil {
			return caddyRecordTime(entry.Timestamp)
		}
	case "auth-jsonl", "service-jsonl":
		var entry struct {
			Timestamp time.Time `json:"timestamp"`
			At        time.Time `json:"at"`
		}
		if !truncated && json.Unmarshal(record, &entry) == nil {
			if format == "auth-jsonl" && !entry.At.IsZero() {
				if !entry.Timestamp.IsZero() && !entry.Timestamp.Equal(entry.At) {
					return time.Time{}
				}
				return checkedRecordTime(entry.At, nil)
			}
			return checkedRecordTime(entry.Timestamp, nil)
		}
	}
	return time.Time{}
}

func wallTimeFromPrefix(prefix *regexp.Regexp, layout string, record []byte, location *time.Location) time.Time {
	if header := prefix.FindSubmatch(record); len(header) > 0 {
		return checkedRecordTime(parseWallTime(layout, string(header[1]), location, true))
	}
	return time.Time{}
}

func checkedRecordTime(at time.Time, err error) time.Time {
	if err != nil || !validEventTime(at) {
		return time.Time{}
	}
	return at
}
