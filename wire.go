package main

import (
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	protocolVersion            = 1
	maxScanBytes               = 64 << 20
	maxResultBytes             = 4 << 20
	standardRows               = 200
	maxRows                    = 5000
	scanDuration               = 15 * time.Second
	maxJobTTL                  = 2 * time.Minute
	maxErrorMessagePhraseRunes = 100
)

var idPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

type Filter struct {
	From                 time.Time          `json:"from"`
	To                   time.Time          `json:"to"`
	IP                   string             `json:"ip,omitempty"`
	Kind                 string             `json:"kind,omitempty"`
	Path                 string             `json:"path,omitempty"`
	PathPrefix           string             `json:"pathPrefix,omitempty"`
	Method               string             `json:"method,omitempty"`
	Status               int                `json:"status,omitempty"`
	StatusClass          string             `json:"statusClass,omitempty"`
	Severity             string             `json:"severity,omitempty"`
	Crawler              string             `json:"crawler,omitempty"`
	Outcome              string             `json:"outcome,omitempty"`
	ErrorMessageContains errorMessagePhrase `json:"errorMessageContains,omitempty"`
}

type errorMessagePhrase string

func (phrase *errorMessagePhrase) UnmarshalJSON(data []byte) error {
	var value string
	if !utf8.Valid(data) || json.Unmarshal(data, &value) != nil || strings.IndexFunc(value, func(r rune) bool { return !unicode.IsGraphic(r) }) >= 0 {
		return errors.New("invalid error message phrase")
	}
	value = strings.TrimSpace(value)
	if value == "" || utf8.RuneCountInString(value) > maxErrorMessagePhraseRunes {
		return errors.New("invalid error message phrase length")
	}
	*phrase = errorMessagePhrase(value)
	return nil
}

type filterCapabilities struct {
	serviceEvents      bool
	errorMessageSearch bool
}

func (filter Filter) validate() error {
	return filter.validateVersion(filterCapabilities{})
}

func (filter Filter) validateVersion(capabilities filterCapabilities) error {
	if filter.From.IsZero() || !filter.From.Before(filter.To) || filter.To.Sub(filter.From) > 7*24*time.Hour {
		return errors.New("invalid search window")
	}
	if filter.IP != "" && normalizedIP(filter.IP) != filter.IP {
		return errors.New("invalid exact IP filter")
	}
	if filter.Kind != "" && filter.Kind != "access" && filter.Kind != "error" && filter.Kind != "auth" && !(capabilities.serviceEvents && filter.Kind == "service") {
		return errors.New("invalid event kind filter")
	}
	if filter.ErrorMessageContains != "" && (!capabilities.errorMessageSearch || filter.Kind != "error") {
		return errors.New("error message phrase requires a scoped error search")
	}
	if filter.Path != "" && !validFilterPath(filter.Path) {
		return errors.New("invalid exact path filter")
	}
	if filter.PathPrefix != "" && !validFilterPath(filter.PathPrefix) {
		return errors.New("invalid path prefix filter")
	}
	if filter.Method != "" && safeMethod(filter.Method) != filter.Method {
		return errors.New("invalid HTTP method filter")
	}
	if filter.Status != 0 && !httpStatus(filter.Status) {
		return errors.New("invalid HTTP status filter")
	}
	if filter.StatusClass != "" && !validStatusClass(filter.StatusClass) {
		return errors.New("invalid HTTP status class filter")
	}
	if filter.Severity != "" && severity(filter.Severity) != filter.Severity {
		return errors.New("invalid severity filter")
	}
	if filter.Crawler != "" && filter.Crawler != "any" && !crawlers[filter.Crawler] {
		return errors.New("invalid crawler filter")
	}
	if filter.Outcome != "" && filter.Outcome != "success" && filter.Outcome != "failure" && filter.Outcome != "throttled" {
		return errors.New("invalid auth outcome filter")
	}
	return nil
}

func validStatusClass(value string) bool {
	switch value {
	case "2xx", "3xx", "4xx", "5xx", "errors":
		return true
	}
	return false
}

func matchesStatusClass(status int, class string) bool {
	switch class {
	case "":
		return true
	case "2xx":
		return status >= 200 && status <= 299
	case "3xx":
		return status >= 300 && status <= 399
	case "4xx":
		return status >= 400 && status <= 499
	case "5xx":
		return status >= 500 && status <= 599
	case "errors":
		return status >= 400 && status <= 599
	}
	return false
}

func validFilterPath(path string) bool {
	return len(path) <= 512 && strings.HasPrefix(path, "/") &&
		!strings.ContainsAny(path, "?#") &&
		strings.IndexFunc(path, func(character rune) bool {
			return unicode.IsControl(character) || unicode.IsSpace(character)
		}) < 0
}

func (filter Filter) includesTime(at time.Time) bool {
	return !at.Before(filter.From) && at.Before(filter.To)
}

func (filter Filter) matches(row Row) bool {
	return filter.includesTime(row.At) &&
		(filter.IP == "" || row.IP == filter.IP) &&
		(filter.Kind == "" || row.Kind == filter.Kind) &&
		(filter.Path == "" || row.Path == filter.Path) &&
		(filter.PathPrefix == "" || (row.Path != "" && strings.HasPrefix(row.Path, filter.PathPrefix))) &&
		(filter.Method == "" || row.Method == filter.Method) &&
		(filter.Status == 0 || row.Status == filter.Status) &&
		matchesStatusClass(row.Status, filter.StatusClass) &&
		(filter.Severity == "" || row.Severity == filter.Severity) &&
		(filter.Crawler == "" || (filter.Crawler == "any" && row.Crawler != "") || row.Crawler == filter.Crawler) &&
		(filter.Outcome == "" || row.Outcome == filter.Outcome)
}

type Job struct {
	ID        string    `json:"id"`
	SourceID  string    `json:"sourceId"`
	ExpiresAt time.Time `json:"expiresAt"`
	Filter    Filter    `json:"filter"`
	RowLimit  *int      `json:"rowLimit,omitempty"`
}

func (job Job) validate(sourceID string, now time.Time) error {
	return job.validateVersion(sourceID, now, filterCapabilities{})
}

func (job Job) validateVersion(sourceID string, now time.Time, capabilities filterCapabilities) error {
	if !idPattern.MatchString(job.ID) || job.SourceID != sourceID {
		return errors.New("invalid job identity")
	}
	if !job.ExpiresAt.After(now) || job.ExpiresAt.After(now.Add(maxJobTTL)) {
		return errors.New("job expiry is outside the accepted range")
	}
	if job.RowLimit != nil && (*job.RowLimit < 1 || *job.RowLimit > maxRows) {
		return errors.New("row limit is outside the accepted range")
	}
	return job.Filter.validateVersion(capabilities)
}

func (job Job) rowsRequested() int {
	if job.RowLimit == nil {
		return standardRows
	}
	return *job.RowLimit
}

type pollReply struct {
	Version int  `json:"version"`
	Job     *Job `json:"job"`
}

type registration struct {
	Version     int    `json:"version"`
	SourceID    string `json:"sourceId"`
	Certificate string `json:"certificate"`
}

type Row struct {
	At         time.Time `json:"at"`
	Kind       string    `json:"kind"`
	IP         string    `json:"ip,omitempty"`
	Path       string    `json:"path,omitempty"`
	Method     string    `json:"method,omitempty"`
	Status     int       `json:"status,omitempty"`
	Severity   string    `json:"severity,omitempty"`
	Code       string    `json:"code,omitempty"`
	Message    string    `json:"message,omitempty"`
	Crawler    string    `json:"crawler,omitempty"`
	UserAgent  string    `json:"userAgent,omitempty"`
	Outcome    string    `json:"outcome,omitempty"`
	DurationMs *float64  `json:"durationMs,omitempty"`
}

type Bucket struct {
	At    time.Time `json:"at"`
	Count int       `json:"count"`
}

type Coverage struct {
	Kind   string     `json:"kind"`
	Status string     `json:"status"`
	From   *time.Time `json:"from,omitempty"`
	To     *time.Time `json:"to,omitempty"`
	Reason string     `json:"reason,omitempty"`
}

type Result struct {
	Version       int            `json:"version"`
	Status        string         `json:"status"`
	Matched       int            `json:"matched"`
	ScannedBytes  int64          `json:"scannedBytes"`
	Rows          []Row          `json:"rows"`
	Buckets       []Bucket       `json:"buckets"`
	Coverage      []Coverage     `json:"coverage"`
	StatusCounts  map[string]int `json:"statusCounts,omitempty"`
	OutcomeCounts map[string]int `json:"outcomeCounts,omitempty"`
}
