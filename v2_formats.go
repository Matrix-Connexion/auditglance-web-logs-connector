package main

import (
	"errors"
	"strings"
	"time"
)

func parseV2Record(format string, record []byte, location *time.Location) (Row, string, bool) {
	switch format {
	case "caddy-access", "caddy-error":
		row, host, ok := parseCaddyWithHost(format, record)
		return row, normalizeV2Host(host), ok
	case "nginx-vhost-access", "apache-vhost-access":
		line := string(record)
		if split := strings.IndexAny(line, " \t"); split > 0 {
			if row, ok := parseCombined(strings.TrimLeft(line[split+1:], " \t")); ok {
				return row, normalizeV2Host(line[:split]), true
			}
		}
		// A combined entry can lack the host field while its timestamp remains usable.
		row, ok := parseCombined(line)
		return row, "", ok
	case "nginx-error":
		row, ok := parseNginxErrorWithZone(string(record), location, true)
		return row, "", ok
	case "apache-error":
		row, ok := parseApacheErrorWithZone(string(record), location, true)
		return row, "", ok
	default:
		row, ok := parseRecord(format, record, location)
		return row, "", ok
	}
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
