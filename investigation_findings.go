package main

import (
	"cmp"
	"slices"
	"time"
)

const (
	maxFindingGroups   = 1024
	maxFindingsPerRule = 8
	maxEvidence        = 3
)

type finding struct {
	Rule     string      `json:"rule"`
	ScopeID  string      `json:"scopeId"`
	From     time.Time   `json:"from"`
	To       time.Time   `json:"to"`
	Count    int         `json:"count"`
	IP       string      `json:"ip,omitempty"`
	Path     string      `json:"path,omitempty"`
	Method   string      `json:"method,omitempty"`
	Distinct int         `json:"distinct,omitempty"`
	Evidence []scopedRow `json:"evidence"`
}

type findingKey struct {
	window                  time.Time
	scope, ip, path, method string
}

type findingGroup struct {
	finding
	seen map[string]bool
}

type findingCollector struct {
	rules   map[string]map[findingKey]*findingGroup
	limited bool
}

func newFindingCollector() *findingCollector {
	return &findingCollector{rules: make(map[string]map[findingKey]*findingGroup)}
}

func (collector *findingCollector) add(row scopedRow) {
	key := findingKey{window: row.At.UTC().Truncate(5 * time.Minute), scope: row.ScopeID}
	var rule, distinctKey string
	distinctLimit := 0
	switch {
	case row.Kind == "auth" && row.Outcome == "failure" && row.IP != "":
		rule = "sign_in_failures"
		key.ip = row.IP
	case row.Kind == "access" && row.Status == 429 && row.Path != "" && row.Method != "":
		rule = "rate_limited_endpoint"
		key.path, key.method = row.Path, row.Method
		distinctKey, distinctLimit = row.IP, 3
	case row.Kind == "access" && row.Status == 404 && row.Path != "" && row.IP != "":
		rule = "possible_path_probing"
		key.ip = row.IP
		distinctKey, distinctLimit = row.Path, 8
	default:
		return
	}
	groups := collector.rules[rule]
	if groups == nil {
		groups = make(map[findingKey]*findingGroup)
		collector.rules[rule] = groups
	}
	group := groups[key]
	if group == nil {
		if len(groups) >= maxFindingGroups {
			collector.limited = true
			return
		}
		group = &findingGroup{finding: finding{Rule: rule, ScopeID: key.scope, From: key.window, To: key.window.Add(5 * time.Minute), IP: key.ip, Path: key.path, Method: key.method}}
		if distinctLimit > 0 {
			group.seen = make(map[string]bool)
		}
		groups[key] = group
	}
	group.Count++
	if distinctLimit > 0 && distinctKey == "" {
		return
	}
	if distinctLimit > 0 && len(group.seen) < distinctLimit && !group.seen[distinctKey] {
		group.seen[distinctKey] = true
		group.Distinct = len(group.seen)
	}
	// For distinct-key rules, prefer records that independently demonstrate the diversity.
	if len(group.Evidence) < maxEvidence && !slices.ContainsFunc(group.Evidence, func(sample scopedRow) bool {
		switch rule {
		case "rate_limited_endpoint":
			return sample.IP == row.IP
		case "possible_path_probing":
			return sample.Path == row.Path
		}
		return false
	}) {
		group.Evidence = append(group.Evidence, row)
	}
}

func compareFindings(a, b finding) int {
	return cmp.Or(b.From.Compare(a.From), cmp.Compare(a.ScopeID, b.ScopeID), cmp.Compare(a.Rule, b.Rule), cmp.Compare(a.IP, b.IP), cmp.Compare(a.Path, b.Path), cmp.Compare(a.Method, b.Method))
}

func (collector *findingCollector) results() ([]finding, bool) {
	var found []finding
	limited := collector.limited
	for _, groups := range collector.rules {
		var eligible []finding
		for _, group := range groups {
			switch group.Rule {
			case "sign_in_failures":
				if group.Count < 5 {
					continue
				}
			case "rate_limited_endpoint":
				if group.Count < 10 || group.Distinct < 3 {
					continue
				}
			case "possible_path_probing":
				if group.Distinct < 8 {
					continue
				}
			}
			eligible = append(eligible, group.finding)
		}
		slices.SortFunc(eligible, compareFindings)
		if len(eligible) > maxFindingsPerRule {
			eligible = eligible[:maxFindingsPerRule]
			limited = true
		}
		found = append(found, eligible...)
	}
	slices.SortFunc(found, compareFindings)
	for _, item := range found {
		for index := range item.Evidence {
			item.Evidence[index].redactUserAgent()
		}
	}
	return found, limited
}
