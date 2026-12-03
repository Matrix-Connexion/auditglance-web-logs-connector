package main

import (
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"
)

type serviceEvent struct {
	Unit  string `json:"unit"`
	Event string `json:"event"`
}

var serviceUnitPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.@:-]{0,119}\.service$`)

func validServiceUnit(unit string) bool { return serviceUnitPattern.MatchString(unit) }

func parseV2Record(format string, record []byte, location *time.Location, rawQuery *string) (scopedRow, string, bool) {
	return parseV2RecordInWindow(format, record, location, rawQuery, nil)
}

func parseV2RecordInWindow(format string, record []byte, location *time.Location, rawQuery *string, window *Filter) (scopedRow, string, bool) {
	switch format {
	case "service-jsonl":
		var event struct {
			Timestamp time.Time `json:"timestamp"`
			serviceEvent
		}
		if json.Unmarshal(record, &event) != nil || !validEventTime(event.Timestamp) || !validServiceUnit(event.Unit) {
			return scopedRow{}, "", false
		}
		switch event.Event {
		case "started", "stopped", "reloaded", "failed":
			return scopedRow{Row: Row{At: event.Timestamp.UTC(), Kind: "service"}, Service: &event.serviceEvent}, "", true
		}
		return scopedRow{}, "", false
	case "caddy-access", "caddy-error":
		row, host, ok := parseCaddyWithHost(format, record, rawQuery)
		return row, normalizeV2Host(host), ok
	case "nginx-access", "apache-access":
		row, ok := parseScopedCombined(string(record), rawQuery, window)
		return row, "", ok
	case "nginx-vhost-access", "apache-vhost-access":
		line := string(record)
		if split := strings.IndexAny(line, " \t"); split > 0 {
			if row, ok := parseScopedCombined(strings.TrimLeft(line[split+1:], " \t"), rawQuery, window); ok {
				return row, normalizeV2Host(line[:split]), true
			}
		}
		// A combined entry can lack the host field while its timestamp remains usable.
		row, ok := parseScopedCombined(line, rawQuery, window)
		return row, "", ok
	case "nginx-error":
		row, ok := parseNginxErrorWithZone(string(record), location, true, rawQuery)
		return scopedRow{Row: row}, "", ok
	case "apache-error":
		row, ok := parseApacheErrorWithZone(string(record), location, true)
		return scopedRow{Row: row}, "", ok
	default:
		row, ok := parseRecord(format, record, location)
		scoped := scopedRow{Row: row}
		if row.Kind == "auth" {
			scoped.IPSource = "auth_event"
		}
		return scoped, "", ok
	}
}

func parseScopedCombined(line string, rawQuery *string, window *Filter) (scopedRow, bool) {
	row, agent, ok := parseCombinedFields(line, rawQuery, window)
	if window == nil || len(agent) > 512 {
		row.UserAgent = safeUserAgent(agent)
		return scopedRow{Row: row}, ok
	}
	// Keep only a bounded copy. A substring would retain the whole log line.
	return scopedRow{Row: row, rawUserAgent: strings.Clone(agent)}, ok
}

func parseWallTime(layout, value string, location *time.Location, requireUnique bool) (time.Time, error) {
	at, err := time.ParseInLocation(layout, value, location)
	if err != nil || !requireUnique {
		return at, err
	}
	wall, err := time.Parse(layout, value)
	if err != nil {
		return at, err
	}
	_, chosenOffset := at.Zone()
	if !at.Add(time.Duration(chosenOffset) * time.Second).Equal(wall) {
		return at, errors.New("nonexistent local log timestamp")
	}
	for _, neighbor := range []time.Time{at.Add(-36 * time.Hour), at.Add(36 * time.Hour)} {
		_, offset := neighbor.Zone()
		if offset == chosenOffset {
			continue
		}
		candidate := wall.Add(-time.Duration(offset) * time.Second)
		if _, actualOffset := candidate.In(location).Zone(); actualOffset == offset {
			return at, errors.New("ambiguous local log timestamp")
		}
	}
	return at, nil
}
