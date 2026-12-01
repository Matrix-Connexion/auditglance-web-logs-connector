package main

import (
	"cmp"
	"encoding/json"
	"errors"
	"math"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/HdrHistogram/hdrhistogram-go"
)

const (
	incidentAnalytics manualAnalyticsMode = "incident"
	trafficAnalytics  manualAnalyticsMode = "traffic"
)

const (
	manualRankingLimit     = 12
	manualRankingKeys      = 8192
	maxLatencyMicroseconds = int64(24 * time.Hour / time.Microsecond)
)

type manualAnalyticsMode string

func (mode *manualAnalyticsMode) UnmarshalJSON(data []byte) error {
	var value string
	if err := json.Unmarshal(data, &value); err != nil || (value != string(incidentAnalytics) && value != string(trafficAnalytics)) {
		return errors.New("invalid manual analytics mode")
	}
	*mode = manualAnalyticsMode(value)
	return nil
}

type manualAnalyticsCounts struct {
	Requests     int `json:"requests"`
	ClientErrors int `json:"clientErrors"`
	ServerErrors int `json:"serverErrors"`
	Errors       int `json:"errors"`
}

func (counts *manualAnalyticsCounts) add(delta manualAnalyticsCounts) {
	counts.Requests += delta.Requests
	counts.ClientErrors += delta.ClientErrors
	counts.ServerErrors += delta.ServerErrors
	counts.Errors += delta.Errors
}

type manualAnalyticsBucket struct {
	At time.Time `json:"at"`
	manualAnalyticsCounts
}

type manualAnalyticsLatency struct {
	P95Ms   float64 `json:"p95Ms"`
	Samples int64   `json:"samples"`
}

type manualAnalytics struct {
	manualAnalyticsCounts
	Buckets        []manualAnalyticsBucket `json:"buckets"`
	Routes         []trafficLabelCount     `json:"routes"`
	RouteExamples  []caseRouteExample      `json:"routeExamples,omitempty"`
	IPs            []trafficLabelCount     `json:"ips"`
	Crawlers       []trafficLabelCount     `json:"crawlers"`
	Patterns       []trafficLabelCount     `json:"patterns"`
	RouteLimited   bool                    `json:"routeLimited"`
	IPLimited      bool                    `json:"ipLimited"`
	PatternLimited bool                    `json:"patternLimited"`
	Latency        *manualAnalyticsLatency `json:"latency,omitempty"`
}

func emptyManualAnalytics() *manualAnalytics {
	return &manualAnalytics{Buckets: []manualAnalyticsBucket{}, Routes: []trafficLabelCount{}, IPs: []trafficLabelCount{},
		Crawlers: []trafficLabelCount{}, Patterns: []trafficLabelCount{}}
}

type analyticsLabels struct {
	counts  map[string]int
	limited bool
}

func (labels *analyticsLabels) add(label string) {
	if label == "" {
		return
	}
	count := labels.counts[label]
	if count == 0 && len(labels.counts) >= manualRankingKeys {
		// Counts remain exact for labels already admitted to the ranking.
		labels.limited = true
		return
	}
	if labels.counts == nil {
		labels.counts = make(map[string]int)
	}
	labels.counts[label] = count + 1
}

func (labels analyticsLabels) ranking(limit int) ([]trafficLabelCount, bool) {
	sorted := make([]trafficLabelCount, 0, len(labels.counts))
	for label, count := range labels.counts {
		sorted = append(sorted, trafficLabelCount{Label: label, Count: count})
	}
	slices.SortFunc(sorted, func(left, right trafficLabelCount) int {
		return cmp.Or(cmp.Compare(right.Count, left.Count), cmp.Compare(left.Label, right.Label))
	})
	return sorted[:min(len(sorted), limit)], labels.limited || len(sorted) > limit
}

type manualAnalyticsCollector struct {
	mode                            manualAnalyticsMode
	from                            time.Time
	bucketWidth                     time.Duration
	totals                          manualAnalyticsCounts
	buckets                         map[time.Duration]manualAnalyticsCounts
	routes, ips, crawlers, patterns analyticsLabels
	routeExamples                   map[string]*caseRouteExample
	latency                         *hdrhistogram.Histogram
}

func newManualAnalyticsCollector(mode manualAnalyticsMode, filter Filter) *manualAnalyticsCollector {
	width := time.Hour
	if mode == incidentAnalytics && filter.To.Sub(filter.From) <= 6*time.Hour {
		width = 5 * time.Minute
	}
	return &manualAnalyticsCollector{mode: mode, from: filter.From.UTC(), bucketWidth: width,
		buckets: make(map[time.Duration]manualAnalyticsCounts)}
}

func (collector *manualAnalyticsCollector) add(row scopedRow) {
	var delta manualAnalyticsCounts
	switch row.Kind {
	case "access":
		delta.Requests = 1
		switch {
		case row.Status >= 400 && row.Status < 500:
			delta.ClientErrors = 1
		case row.Status >= 500 && row.Status < 600:
			delta.ServerErrors = 1
		}
		if collector.mode == trafficAnalytics || delta.ClientErrors+delta.ServerErrors > 0 {
			collector.addRoute(row)
		}
		collector.ips.add(row.IP)
		crawler := row.Crawler
		if !crawlers[crawler] {
			crawler = "unclassified"
		}
		collector.crawlers.add(crawler)
		collector.addLatency(row.DurationMs)
	case "error":
		delta.Errors = 1
		collector.patterns.add(manualErrorPattern(row.Row))
	default:
		return
	}
	offset := row.At.Sub(collector.from).Truncate(collector.bucketWidth)
	bucket := collector.buckets[offset]
	bucket.add(delta)
	collector.buckets[offset] = bucket
	collector.totals.add(delta)
}

func (collector *manualAnalyticsCollector) addRoute(row scopedRow) {
	label := trafficPathLabel(row.Path)
	collector.routes.add(label)
	example := row.CaseRouteExample
	if example == nil || collector.routes.counts[label] == 0 {
		return
	}
	// Prefer an observation with an approved query. Its path and parameters
	// must always come from the same request.
	previous := collector.routeExamples[label]
	if previous != nil && (len(previous.Query) != 0 || len(example.Query) == 0) {
		return
	}
	if collector.routeExamples == nil {
		collector.routeExamples = make(map[string]*caseRouteExample)
	}
	collector.routeExamples[label] = example
}

func (collector *manualAnalyticsCollector) addLatency(durationMs *float64) {
	if durationMs == nil || math.IsNaN(*durationMs) || *durationMs < 0 || *durationMs > float64(maxLatencyMicroseconds)/1000 {
		return
	}
	if collector.latency == nil {
		collector.latency = hdrhistogram.New(1, maxLatencyMicroseconds, 3)
	}
	_ = collector.latency.RecordValue(int64(math.Round(*durationMs * 1000)))
}

func (collector *manualAnalyticsCollector) result() *manualAnalytics {
	result := &manualAnalytics{manualAnalyticsCounts: collector.totals, Buckets: make([]manualAnalyticsBucket, 0, len(collector.buckets))}
	for offset, counts := range collector.buckets {
		result.Buckets = append(result.Buckets, manualAnalyticsBucket{At: collector.from.Add(offset), manualAnalyticsCounts: counts})
	}
	slices.SortFunc(result.Buckets, func(left, right manualAnalyticsBucket) int { return left.At.Compare(right.At) })
	result.Routes, result.RouteLimited = collector.routes.ranking(manualRankingLimit)
	for _, route := range result.Routes {
		if example := collector.routeExamples[route.Label]; example != nil {
			result.RouteExamples = append(result.RouteExamples, *example)
		}
	}
	result.IPs, result.IPLimited = collector.ips.ranking(manualRankingLimit)
	result.Patterns, result.PatternLimited = collector.patterns.ranking(manualRankingLimit)
	result.Crawlers, _ = collector.crawlers.ranking(len(crawlers) + 1)
	if collector.latency != nil && collector.latency.TotalCount() > 0 {
		p95 := min(collector.latency.ValueAtPercentile(95), maxLatencyMicroseconds)
		result.Latency = &manualAnalyticsLatency{P95Ms: float64(p95) / 1000, Samples: collector.latency.TotalCount()}
	}
	return result
}

var (
	manualApacheErrorCode = regexp.MustCompile(`^AH[0-9]{5}$`)
	manualErrorSignatures = []struct {
		label   string
		phrases []string
	}{
		{"upstream timed out", []string{"upstream timed out", "upstream timeout"}},
		{"upstream prematurely closed connection", []string{"upstream prematurely closed connection"}},
		{"upstream sent too big header", []string{"upstream sent too big header"}},
		{"no live upstreams", []string{"no live upstreams"}},
		{"connection refused", []string{"connection refused"}},
		{"connection reset by peer", []string{"connection reset by peer"}},
		{"connection aborted", []string{"connection aborted"}},
		{"connection timed out", []string{"connection timed out"}},
		{"context deadline exceeded", []string{"context deadline exceeded"}},
		{"i/o timeout", []string{"i/o timeout"}},
		{"broken pipe", []string{"broken pipe"}},
		{"no route to host", []string{"no route to host"}},
		{"permission denied", []string{"permission denied"}},
		{"no such file or directory", []string{"no such file or directory"}},
		{"too many open files", []string{"too many open files"}},
		{"rate limiting", []string{"rate limit exceeded", "limiting requests", "limiting connections"}},
		{"certificate expired", []string{"certificate expired", "certificate has expired"}},
		{"certificate verification failed", []string{"certificate verification failed", "failed to verify certificate"}},
		{"TLS handshake error", []string{"tls handshake error", "tls handshake failed", "ssl handshake failed"}},
		{"DNS lookup failed", []string{"no such host", "temporary failure in name resolution", "name or service not known", "host not found", "dns lookup failed"}},
	}
)

// Emit known signatures or a parsed Apache code without copying message fragments.
func manualErrorPattern(row Row) string {
	message := strings.ToLower(row.Message)
	for _, signature := range manualErrorSignatures {
		for _, phrase := range signature.phrases {
			if strings.Contains(message, phrase) {
				return signature.label
			}
		}
	}
	if row.Code != "" && manualApacheErrorCode.MatchString(row.Code) {
		return row.Code
	}
	return ""
}
