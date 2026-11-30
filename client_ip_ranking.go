package main

import (
	"cmp"
	"slices"
)

const (
	maxDistinctClientIPs = 32768
	topClientIPLimit     = 10
)

type clientIPCount struct {
	IP    string `json:"ip"`
	Count int    `json:"count"`
}

type clientIPRanking struct {
	State    string          `json:"state"`
	Missing  int             `json:"missing"`
	Distinct *int            `json:"distinct,omitempty"`
	Top      []clientIPCount `json:"top"`
}

type clientIPCounts struct {
	byAddress map[string]int
	missing   int
}

func (counts *clientIPCounts) add(ip string) {
	if ip == "" {
		counts.missing++
		return
	}
	if counts.byAddress == nil {
		return
	}
	count := counts.byAddress[ip]
	if count == 0 && len(counts.byAddress) == maxDistinctClientIPs-1 {
		// Release the address counts when the scan reaches the ranking limit.
		counts.byAddress = nil
		return
	}
	counts.byAddress[ip] = count + 1
}

func unavailableClientIPRanking() *clientIPRanking {
	return &clientIPRanking{State: "unavailable", Top: []clientIPCount{}}
}

func (counts *clientIPCounts) result(status string) *clientIPRanking {
	if status == "unavailable" {
		return unavailableClientIPRanking()
	}
	result := &clientIPRanking{State: "limit_reached", Missing: counts.missing, Top: []clientIPCount{}}
	if counts.byAddress == nil {
		return result
	}
	distinct := len(counts.byAddress)
	ranks := make([]clientIPCount, 0, distinct)
	for ip, count := range counts.byAddress {
		ranks = append(ranks, clientIPCount{IP: ip, Count: count})
	}
	slices.SortFunc(ranks, func(left, right clientIPCount) int {
		return cmp.Or(cmp.Compare(right.Count, left.Count), cmp.Compare(left.IP, right.IP))
	})
	result.State = "exact"
	result.Distinct = &distinct
	result.Top = append(result.Top, ranks[:min(topClientIPLimit, len(ranks))]...)
	return result
}
