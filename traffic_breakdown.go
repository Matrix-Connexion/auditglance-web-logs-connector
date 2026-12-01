package main

import (
	"cmp"
	"slices"
	"time"
)

const (
	maxTrafficKeys  = 32768
	trafficTopLimit = 10
	trafficBusiest  = 3
)

type trafficBreakdown struct {
	Overall trafficWindow       `json:"overall"`
	Hours   []trafficHour       `json:"hours"`
	Changes []trafficHourChange `json:"changes"`
}

type trafficWindow struct {
	Matched   int                `json:"matched"`
	ClientIPs trafficIPRanking   `json:"clientIps"`
	URLPaths  trafficPathRanking `json:"urlPaths"`
}

type trafficHour struct {
	At time.Time `json:"at"`
	trafficWindow
}

type trafficLabelCount struct {
	Label string `json:"label"`
	Count int    `json:"count"`
}

type trafficPathCount struct {
	trafficLabelCount
	Category string `json:"category"`
}

type trafficRanking struct {
	State    string `json:"state"`
	Missing  int    `json:"missing"`
	Distinct *int   `json:"distinct,omitempty"`
}

type trafficIPRanking struct {
	trafficRanking
	Top []trafficLabelCount `json:"top"`
}

type trafficPathRanking struct {
	trafficRanking
	Top      []trafficPathCount `json:"top"`
	TopPages []trafficPathCount `json:"topPages"`
}

type trafficHourChange struct {
	From  time.Time          `json:"from"`
	To    time.Time          `json:"to"`
	Paths []trafficPathDelta `json:"paths"`
}

type trafficPathDelta struct {
	Label    string `json:"label"`
	Category string `json:"category"`
	Before   int    `json:"before"`
	After    int    `json:"after"`
}

func (change trafficPathDelta) magnitude() int {
	return max(change.Before, change.After) - min(change.Before, change.After)
}

type trafficTotals struct {
	matched, missingIPs, missingPaths int
}

func (totals *trafficTotals) add(ip, pathLabel string) {
	totals.matched++
	if ip == "" {
		totals.missingIPs++
	}
	if pathLabel == "" {
		totals.missingPaths++
	}
}

type trafficDimensionCounts struct {
	overall map[string]int
	hourly  map[time.Time]map[string]int
	pairs   int
}

func newTrafficDimensionCounts() trafficDimensionCounts {
	return trafficDimensionCounts{overall: make(map[string]int), hourly: make(map[time.Time]map[string]int)}
}

func (counts *trafficDimensionCounts) add(at time.Time, label string) {
	if label == "" {
		return
	}
	if counts.overall != nil {
		n := counts.overall[label]
		if n == 0 && len(counts.overall) == maxTrafficKeys {
			counts.overall = nil
		} else {
			counts.overall[label] = n + 1
		}
	}
	if counts.hourly == nil {
		return
	}
	keys := counts.hourly[at]
	if keys == nil {
		keys = make(map[string]int)
		counts.hourly[at] = keys
	}
	n := keys[label]
	if n == 0 {
		if counts.pairs == maxTrafficKeys {
			// Release all hourly keys once the pair budget prevents exact counts.
			counts.hourly = nil
			return
		}
		counts.pairs++
	}
	keys[label] = n + 1
}

type trafficCountSet struct {
	keys    map[string]int
	limited bool
}

func (counts trafficDimensionCounts) overallSet() trafficCountSet {
	return trafficCountSet{keys: counts.overall, limited: counts.overall == nil}
}

func (counts trafficDimensionCounts) hourSet(at time.Time) trafficCountSet {
	return trafficCountSet{keys: counts.hourly[at], limited: counts.hourly == nil}
}

func (set trafficCountSet) ranking(missing int, readable bool) (trafficRanking, []trafficLabelCount) {
	rank := trafficRanking{State: "unavailable", Missing: missing}
	if !readable {
		return rank, nil
	}
	if set.limited {
		rank.State = "limit_reached"
		return rank, nil
	}
	distinct := len(set.keys)
	rank.State, rank.Distinct = "exact", &distinct
	sorted := make([]trafficLabelCount, 0, distinct)
	for label, count := range set.keys {
		sorted = append(sorted, trafficLabelCount{Label: label, Count: count})
	}
	slices.SortFunc(sorted, func(left, right trafficLabelCount) int {
		return cmp.Or(cmp.Compare(right.Count, left.Count), cmp.Compare(left.Label, right.Label))
	})
	return rank, sorted
}

func makeTrafficWindow(totals trafficTotals, ipSet, pathSet trafficCountSet, ipsReadable, pathsReadable bool) trafficWindow {
	ipRank, ips := ipSet.ranking(totals.missingIPs, ipsReadable)
	pathRank, paths := pathSet.ranking(totals.missingPaths, pathsReadable)
	window := trafficWindow{
		Matched: totals.matched,
		ClientIPs: trafficIPRanking{
			trafficRanking: ipRank,
			Top:            append([]trafficLabelCount{}, ips[:min(len(ips), trafficTopLimit)]...),
		},
		URLPaths: trafficPathRanking{trafficRanking: pathRank, Top: []trafficPathCount{}, TopPages: []trafficPathCount{}},
	}
	for i, path := range paths {
		if i >= trafficTopLimit && len(window.URLPaths.TopPages) >= trafficTopLimit {
			break
		}
		entry := trafficPathCount{trafficLabelCount: path, Category: trafficPathCategory(path.Label)}
		if i < trafficTopLimit {
			window.URLPaths.Top = append(window.URLPaths.Top, entry)
		}
		if entry.Category == "page" && len(window.URLPaths.TopPages) < trafficTopLimit {
			window.URLPaths.TopPages = append(window.URLPaths.TopPages, entry)
		}
	}
	return window
}

type trafficCollector struct {
	totals    trafficTotals
	hours     map[time.Time]trafficTotals
	clientIPs trafficDimensionCounts
	urlPaths  trafficDimensionCounts
}

func newTrafficCollector() *trafficCollector {
	return &trafficCollector{
		hours:     make(map[time.Time]trafficTotals),
		clientIPs: newTrafficDimensionCounts(),
		urlPaths:  newTrafficDimensionCounts(),
	}
}

func (collector *trafficCollector) add(row Row) {
	hour := row.At.UTC().Truncate(time.Hour)
	label := trafficPathLabel(row.Path)
	collector.totals.add(row.IP, label)
	totals := collector.hours[hour]
	totals.add(row.IP, label)
	collector.hours[hour] = totals
	collector.clientIPs.add(hour, row.IP)
	collector.urlPaths.add(hour, label)
}

func unavailableTrafficBreakdown() *trafficBreakdown {
	return &trafficBreakdown{
		Overall: makeTrafficWindow(trafficTotals{}, trafficCountSet{}, trafficCountSet{}, false, false),
		Hours:   []trafficHour{},
		Changes: []trafficHourChange{},
	}
}

func (collector *trafficCollector) result(result v2Result, filter Filter, pathsReadable bool) *trafficBreakdown {
	if result.Status == "unavailable" {
		return unavailableTrafficBreakdown()
	}
	retained, pairs := collector.selectHours(filter, result.Coverage, result.Status == "complete")
	breakdown := &trafficBreakdown{
		Overall: makeTrafficWindow(collector.totals, collector.clientIPs.overallSet(), collector.urlPaths.overallSet(), true, pathsReadable),
		Hours:   make([]trafficHour, 0, len(retained)),
		Changes: []trafficHourChange{},
	}
	for _, at := range retained {
		totals, observed := collector.hours[at]
		var ipSet, pathSet trafficCountSet
		if observed {
			ipSet, pathSet = collector.clientIPs.hourSet(at), collector.urlPaths.hourSet(at)
		}
		window := makeTrafficWindow(totals, ipSet, pathSet, true, pathsReadable)
		breakdown.Hours = append(breakdown.Hours, trafficHour{At: at, trafficWindow: window})
	}
	if pathsReadable && collector.urlPaths.hourly != nil {
		for _, pair := range pairs {
			breakdown.Changes = append(breakdown.Changes, collector.pathChange(pair))
		}
	}
	return breakdown
}

type trafficPair struct {
	from, to time.Time
	delta    int
}

func (collector *trafficCollector) selectHours(filter Filter, coverage []scopedCoverage, complete bool) ([]time.Time, []trafficPair) {
	busiest := make([]time.Time, 0, len(collector.hours))
	for at := range collector.hours {
		busiest = append(busiest, at)
	}
	slices.SortFunc(busiest, func(left, right time.Time) int {
		return cmp.Or(cmp.Compare(collector.hours[right].matched, collector.hours[left].matched), left.Compare(right))
	})
	retain := make(map[time.Time]bool, trafficBusiest+4)
	for _, at := range busiest[:min(len(busiest), trafficBusiest)] {
		retain[at] = true
	}

	start, end := filter.From, filter.To
	for _, scope := range coverage {
		if scope.From != nil && scope.From.After(start) {
			start = *scope.From
		}
		if scope.To != nil && scope.To.Before(end) {
			end = *scope.To
		}
	}
	first := start.UTC().Truncate(time.Hour)
	if first.Before(start) {
		first = first.Add(time.Hour)
	}
	var rise, fall trafficPair
	for from := first; !from.Add(2 * time.Hour).After(end); from = from.Add(time.Hour) {
		to := from.Add(time.Hour)
		before, beforeObserved := collector.hours[from]
		after, afterObserved := collector.hours[to]
		if !complete && (!beforeObserved || !afterObserved) {
			continue
		}
		delta := after.matched - before.matched
		switch {
		case delta > rise.delta:
			rise = trafficPair{from: from, to: to, delta: delta}
		case delta < fall.delta:
			fall = trafficPair{from: from, to: to, delta: delta}
		}
	}

	var pairs []trafficPair
	for _, pair := range []trafficPair{rise, fall} {
		if pair.delta != 0 {
			retain[pair.from], retain[pair.to] = true, true
			pairs = append(pairs, pair)
		}
	}
	slices.SortFunc(pairs, func(left, right trafficPair) int { return left.from.Compare(right.from) })
	hours := make([]time.Time, 0, len(retain))
	for at := range retain {
		hours = append(hours, at)
	}
	slices.SortFunc(hours, time.Time.Compare)
	return hours, pairs
}

func (collector *trafficCollector) pathChange(pair trafficPair) trafficHourChange {
	before, after := collector.urlPaths.hourly[pair.from], collector.urlPaths.hourly[pair.to]
	keys := after
	if pair.delta < 0 {
		keys = before
	}
	var changes []trafficPathDelta
	for label := range keys {
		countBefore, countAfter := before[label], after[label]
		difference := countAfter - countBefore
		if (pair.delta > 0 && difference > 0) || (pair.delta < 0 && difference < 0) {
			changes = append(changes, trafficPathDelta{Label: label, Before: countBefore, After: countAfter})
		}
	}
	slices.SortFunc(changes, func(left, right trafficPathDelta) int {
		return cmp.Or(cmp.Compare(right.magnitude(), left.magnitude()), cmp.Compare(left.Label, right.Label))
	})
	paths := append([]trafficPathDelta{}, changes[:min(len(changes), trafficTopLimit)]...)
	for i := range paths {
		paths[i].Category = trafficPathCategory(paths[i].Label)
	}
	return trafficHourChange{From: pair.from, To: pair.to, Paths: paths}
}
