package main

import (
	"encoding/json"
	"math"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
)

var (
	combinedLine      = regexp.MustCompile(`^([^ ]+) [^ ]+ [^ ]+ \[([^]]+)\] "((?:[^"\\]|\\.)*)" ([0-9]{3}) (?:[0-9]+|-) "(?:[^"\\]|\\.)*" "((?:[^"\\]|\\.)*)"$`)
	nginxError        = regexp.MustCompile(`^([0-9]{4}/[0-9]{2}/[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}) \[([a-z]+)\] [0-9]+#[0-9]+: (.+)$`)
	nginxClient       = regexp.MustCompile(`, client: ([^, ]+)`)
	nginxRequest      = regexp.MustCompile(`, request: "([^"]+)"`)
	apacheError       = regexp.MustCompile(`^\[([^]]+)\] \[(?:[^]:]+:)?([a-z]+)\] (.+)$`)
	apachePrefix      = regexp.MustCompile(`^(?:\[(?:pid|client|remote) [^]]+\] )*(AH[0-9]{5}): `)
	apacheClient      = regexp.MustCompile(`\[(?:client|remote) ([0-9a-fA-F.:]+|\[[0-9a-fA-F:]+\]:[0-9]+)\]`)
	crawlerToken      = regexp.MustCompile(`[A-Za-z][A-Za-z0-9_-]*`)
	safeSegment       = regexp.MustCompile(`^[A-Za-z0-9 _~.+-]*$`)
	rawSecretToken    = regexp.MustCompile(`^[A-Za-z0-9_]{32,}$`)
	credentialToken   = regexp.MustCompile(`(?i)^(?:eyj[a-z0-9_-]{5,}\.[a-z0-9_-]+\.[a-z0-9_-]*|(?:sk|rk|pk|ghp|github_pat|xox[baprs])[_-][a-z0-9_-]{6,})$`)
	inlineCredPattern = regexp.MustCompile(`(?i)\b(?:bearer\s+[a-z0-9._~+/=-]{8,}|(?:password|passwd|secret|token|api[_-]?key|authorization)\s*[:=]\s*[^\s,;"]+|eyj[a-z0-9_-]{5,}\.[a-z0-9_-]+\.[a-z0-9_-]*|(?:sk|rk|pk|ghp|github_pat|xox[baprs])[_-][a-z0-9_-]{6,})`)
	inlineQueryString = regexp.MustCompile(`\?[^\s",)]+`)
)

var crawlers = map[string]bool{
	"gptbot": true, "oai-searchbot": true, "chatgpt-user": true,
	"claudebot": true, "claude-searchbot": true, "claude-user": true,
	"anthropic-ai": true, "perplexitybot": true, "perplexity-user": true,
	"googlebot": true, "bingbot": true, "applebot": true,
	"bytespider": true, "cohere-ai": true, "amazonbot": true,
	"meta-externalagent": true, "duckduckbot": true, "yandexbot": true,
	"ahrefsbot": true, "semrushbot": true,
}

var credentialParts = map[string]bool{
	"password-reset": true, "reset-password": true, "reset": true,
	"oauth": true, "token": true, "tokens": true, "secret": true, "secrets": true,
	"invite": true, "invitation": true, "verify-email": true,
	"api-key": true, "apikey": true, "magic-link": true,
}

func parseRecord(format string, record []byte, location *time.Location) (Row, bool) {
	switch format {
	case "caddy-access", "caddy-error":
		return parseCaddy(format, record)
	case "nginx-access", "apache-access":
		return parseCombined(string(record), nil)
	case "nginx-error":
		return parseNginxError(string(record), location)
	case "apache-error":
		return parseApacheError(string(record), location)
	case "auth-jsonl":
		var auth struct {
			At        time.Time `json:"at"`
			Timestamp time.Time `json:"timestamp"`
			IP        string    `json:"ip"`
			Outcome   string    `json:"outcome"`
		}
		if json.Unmarshal(record, &auth) != nil ||
			(!auth.At.IsZero() && !auth.Timestamp.IsZero() && !auth.At.Equal(auth.Timestamp)) {
			return Row{}, false
		}
		if auth.At.IsZero() {
			auth.At = auth.Timestamp
		}
		if !validEventTime(auth.At) {
			return Row{}, false
		}
		ip := normalizedIP(auth.IP)
		if ip == "" || (auth.Outcome != "success" && auth.Outcome != "failure" && auth.Outcome != "throttled") {
			return Row{}, false
		}
		return Row{At: auth.At.UTC(), Kind: "auth", IP: ip, Outcome: auth.Outcome}, true
	default:
		return Row{}, false
	}
}

func parseCaddy(format string, record []byte) (Row, bool) {
	row, _, ok := parseCaddyWithHost(format, record, nil)
	return row.Row, ok
}

func parseCaddyWithHost(format string, record []byte, rawQuery *string) (scopedRow, string, bool) {
	var entry struct {
		Timestamp *float64 `json:"ts"`
		Level     string   `json:"level"`
		Msg       string   `json:"msg"`
		Error     string   `json:"error"`
		Status    int      `json:"status"`
		Duration  *float64 `json:"duration"`
		UserAgent string   `json:"user_agent"`
		Request   *struct {
			Host     json.RawMessage     `json:"host"`
			ClientIP string              `json:"client_ip"`
			RemoteIP string              `json:"remote_ip"`
			Method   string              `json:"method"`
			URI      string              `json:"uri"`
			Headers  map[string][]string `json:"headers"`
		} `json:"request"`
	}
	if json.Unmarshal(record, &entry) != nil {
		return scopedRow{}, "", false
	}
	at := caddyRecordTime(entry.Timestamp)
	if at.IsZero() {
		return scopedRow{}, "", false
	}
	row := scopedRow{Row: Row{At: at, Kind: "error", Severity: severity(entry.Level)}}
	if format == "caddy-access" {
		if entry.Request == nil {
			return scopedRow{}, "", false
		}
		row.Kind, row.Severity = "access", ""
	} else if row.Severity == "" {
		return scopedRow{}, "", false
	} else {
		detail := entry.Error
		if detail == "" {
			detail = entry.Msg
		} else if entry.Msg != "" && !strings.Contains(detail, entry.Msg) {
			detail = entry.Msg + ": " + detail
		}
		row.Message = safeErrorMessage(detail)
	}
	host := ""
	if entry.Request != nil {
		_ = json.Unmarshal(entry.Request.Host, &host)
		row.IP = normalizedIP(entry.Request.ClientIP)
		if row.IP != "" {
			row.IPSource = "caddy_client"
		} else if remote := normalizedIP(entry.Request.RemoteIP); remote != "" {
			row.IP, row.IPSource = remote, "caddy_remote"
		}
		row.Method = safeMethod(entry.Request.Method)
		row.Path = requestPath(entry.Request.URI, rawQuery)
		rawUA := ""
		for name, values := range entry.Request.Headers {
			if strings.EqualFold(name, "User-Agent") {
				for _, value := range values {
					if rawUA == "" && value != "" {
						rawUA = value
					}
					row.Crawler = classifyCrawler(value)
					if row.Crawler != "" {
						break
					}
				}
				break
			}
		}
		if rawUA == "" {
			rawUA = entry.UserAgent
		}
		if row.Crawler == "" {
			row.Crawler = classifyCrawler(entry.UserAgent)
		}
		if row.Kind == "access" {
			row.UserAgent = safeUserAgent(rawUA)
		}
	}
	if httpStatus(entry.Status) {
		row.Status = entry.Status
	}
	if entry.Duration != nil && *entry.Duration >= 0 && *entry.Duration <= 86400 {
		duration := math.Round(*entry.Duration*1e6) / 1000
		row.DurationMs = &duration
	}
	return row, host, true
}

func caddyRecordTime(timestamp *float64) time.Time {
	if timestamp == nil || *timestamp < 0 || *timestamp >= 253402300800 {
		return time.Time{}
	}
	seconds, fraction := math.Modf(*timestamp)
	return time.Unix(int64(seconds), int64(math.Round(fraction*1e9))).UTC()
}

func parseCombined(line string, rawQuery *string) (Row, bool) {
	row, agent, ok := parseCombinedFields(line, rawQuery, nil)
	row.UserAgent = safeUserAgent(agent)
	return row, ok
}

func parseCombinedFields(line string, rawQuery *string, window *Filter) (Row, string, bool) {
	fields := combinedLine.FindStringSubmatch(line)
	if fields == nil {
		return Row{}, "", false
	}
	at, err := time.Parse(combinedTimeLayout, fields[2])
	if err != nil || !validEventTime(at) {
		return Row{}, "", false
	}
	status, _ := strconv.Atoi(fields[4])
	if !httpStatus(status) {
		return Row{}, "", false
	}
	// Valid historical entries establish retention. Their request details cannot match this window.
	if window != nil && !window.includesTime(at) {
		return Row{At: at.UTC(), Kind: "access"}, "", true
	}
	method, path := requestParts(fields[3], rawQuery)
	return Row{
		At: at.UTC(), Kind: "access", IP: normalizedIP(fields[1]), Method: method,
		Path: path, Status: status, Crawler: classifyCrawler(fields[5]),
	}, fields[5], true
}

func parseNginxError(line string, location *time.Location) (Row, bool) {
	return parseNginxErrorWithZone(line, location, false, nil)
}

func parseNginxErrorWithZone(line string, location *time.Location, requireUnique bool, rawQuery *string) (Row, bool) {
	fields := nginxError.FindStringSubmatch(line)
	if fields == nil {
		return Row{}, false
	}
	at, err := parseWallTime(nginxErrorTimeLayout, fields[1], location, requireUnique)
	level := severity(fields[2])
	if err != nil || !validEventTime(at) || level == "" {
		return Row{}, false
	}
	row := Row{At: at.UTC(), Kind: "error", Severity: level}
	body := fields[3]
	if client := nginxClient.FindStringSubmatch(body); client != nil {
		row.IP = normalizedIP(client[1])
	}
	if request := nginxRequest.FindStringSubmatch(body); request != nil {
		row.Method, row.Path = requestParts(request[1], rawQuery)
	}
	// Trim trailing ", client: ..." context so the primary error message stays concise.
	summary := body
	if idx := strings.Index(summary, ", client: "); idx > 0 {
		summary = summary[:idx]
	}
	row.Message = safeErrorMessage(summary)
	return row, true
}

func parseApacheError(line string, location *time.Location) (Row, bool) {
	return parseApacheErrorWithZone(line, location, false)
}

func parseApacheErrorWithZone(line string, location *time.Location, requireUnique bool) (Row, bool) {
	fields := apacheError.FindStringSubmatch(line)
	if fields == nil {
		return Row{}, false
	}
	at, err := parseWallTime(apacheErrorTimeLayout, fields[1], location, requireUnique)
	level := severity(fields[2])
	if err != nil || !validEventTime(at) || level == "" {
		return Row{}, false
	}
	row := Row{At: at.UTC(), Kind: "error", Severity: level}
	body := fields[3]
	if client := apacheClient.FindStringSubmatch(body); client != nil {
		if address, err := netip.ParseAddrPort(client[1]); err == nil && address.Addr().Zone() == "" {
			row.IP = address.Addr().Unmap().String()
		} else {
			row.IP = normalizedIP(client[1])
		}
	}
	if code := apachePrefix.FindStringSubmatch(body); code != nil {
		row.Code = code[1]
		body = strings.TrimPrefix(body, code[0])
	} else {
		for strings.HasPrefix(body, "[") {
			if closeIdx := strings.Index(body, "] "); closeIdx > 0 {
				body = body[closeIdx+2:]
			} else {
				break
			}
		}
	}
	row.Message = safeErrorMessage(body)
	return row, true
}

func validEventTime(at time.Time) bool { return at.Year() >= 1970 && at.Year() <= 9999 }

func normalizedIP(value string) string {
	ip, err := netip.ParseAddr(value)
	if err != nil || ip.Zone() != "" {
		return ""
	}
	return ip.Unmap().String()
}

func requestParts(raw string, rawQuery *string) (method, path string) {
	fields := strings.Fields(raw)
	if len(fields) == 3 && strings.HasPrefix(fields[2], "HTTP/") {
		return safeMethod(fields[0]), requestPath(fields[1], rawQuery)
	}
	return "", ""
}

func requestPath(target string, rawQuery *string) string {
	path := safePath(target)
	if rawQuery != nil {
		*rawQuery = ""
		if path != "" {
			withoutFragment, _, _ := strings.Cut(target, "#")
			_, *rawQuery, _ = strings.Cut(withoutFragment, "?")
		}
	}
	return path
}

func safeMethod(value string) string {
	switch value {
	case "GET", "HEAD", "POST", "PUT", "DELETE", "CONNECT", "OPTIONS", "TRACE", "PATCH",
		"PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK", "REPORT":
		return value
	}
	return ""
}

func httpStatus(value int) bool { return value >= 100 && value <= 599 }

func severity(value string) string {
	switch strings.ToLower(value) {
	case "emerg", "emergency":
		return "emergency"
	case "crit", "critical":
		return "critical"
	case "warn", "warning":
		return "warning"
	case "err", "error":
		return "error"
	case "alert", "notice", "info", "debug", "trace":
		return strings.ToLower(value)
	case "trace1", "trace2", "trace3", "trace4", "trace5", "trace6", "trace7", "trace8":
		return "trace"
	}
	return ""
}

func classifyCrawler(agent string) string {
	for _, token := range crawlerToken.FindAllString(strings.ToLower(agent), -1) {
		if crawlers[token] {
			return token
		}
	}
	return ""
}

func looksLikeRawSecret(segment string) bool {
	if !rawSecretToken.MatchString(segment) {
		return false
	}
	var hasLower, hasUpper, hasDigit bool
	for _, r := range segment {
		switch {
		case r >= 'a' && r <= 'z':
			hasLower = true
		case r >= 'A' && r <= 'Z':
			hasUpper = true
		case r >= '0' && r <= '9':
			hasDigit = true
		}
	}
	return hasLower && hasUpper && hasDigit
}

func safePath(raw string) string {
	if offset := strings.IndexAny(raw, "?#"); offset >= 0 {
		raw = raw[:offset]
	}
	if len(raw) == 0 || len(raw) > 512 || raw[0] != '/' || strings.Contains(raw, "//") || strings.Contains(raw, " ") {
		return ""
	}
	segments := strings.Split(strings.TrimPrefix(raw, "/"), "/")
	for position, segment := range segments {
		decoded, err := url.PathUnescape(segment)
		if err != nil || !safeSegment.MatchString(decoded) || decoded == "." || decoded == ".." {
			return ""
		}
		if credentialToken.MatchString(decoded) || looksLikeRawSecret(decoded) {
			return ""
		}
		if credentialParts[strings.ToLower(decoded)] && position+1 < len(segments) && segments[position+1] != "" {
			return ""
		}
	}
	return raw
}

func sanitizeText(raw string, maxRunes int) string {
	raw = inlineCredPattern.ReplaceAllString(raw, "[redacted]")
	raw = inlineQueryString.ReplaceAllString(raw, "")
	var b strings.Builder
	b.Grow(min(len(raw), maxRunes))
	runes := 0
	prevSpace := true
	for _, r := range raw {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			if !prevSpace && runes < maxRunes {
				b.WriteByte(' ')
				runes++
				prevSpace = true
			}
			continue
		}
		if runes >= maxRunes {
			break
		}
		b.WriteRune(r)
		runes++
		prevSpace = false
	}
	return strings.TrimSpace(b.String())
}

func safeErrorMessage(raw string) string {
	if raw == "" {
		return ""
	}
	return sanitizeText(raw, 300)
}

func safeUserAgent(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "-" {
		return ""
	}
	return sanitizeText(trimmed, 200)
}
