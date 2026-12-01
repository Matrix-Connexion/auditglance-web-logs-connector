package main

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	snapshotRowLimit       = 2000
	snapshotByteLimit      = 2 << 20
	snapshotStoreLimit     = 16 << 20
	investigationWireLimit = 512 << 10
)

type pageRequest struct {
	ParentJobID string `json:"parentJobId"`
	Offset      int    `json:"offset"`
}

type resultPage struct {
	Offset     int `json:"offset"`
	Total      int `json:"total"`
	NextOffset int `json:"nextOffset,omitempty"`
}

type investigationSnapshot struct {
	Binding          string            `json:"binding"`
	CaseRouteDetails *caseRouteDetails `json:"caseRouteDetails,omitempty"`
	Result           v2Result          `json:"result"`
}

func snapshotBinding(job v2Job, original *caseRouteDetails) string {
	scopes := slices.Clone(job.ScopeIDs)
	slices.Sort(scopes)
	filter := job.Filter
	filter.From, filter.To = filter.From.UTC(), filter.To.UTC()
	identity, _ := json.Marshal(struct {
		Source, Revision string
		Scopes           []string
		Filter           Filter
		CaseRouteDetails *caseRouteDetails `json:"caseRouteDetails,omitempty"`
	}{job.SourceID, job.Revision, scopes, filter, original})
	digest := sha256.Sum256(identity)
	return hex.EncodeToString(digest[:])
}

// The worker sends the retained rows and analytics to its local parent.
// The continuation snapshot reserves room for its fixed-size binding.
func fitSnapshotRows(result v2Result, options *caseRouteDetails) []scopedRow {
	snapshot := investigationSnapshot{Binding: strings.Repeat("0", 64), CaseRouteDetails: options, Result: snapshotResult(result)}
	snapshot.Result.Analytics = result.Analytics
	n := largestPrefix(min(len(result.Rows), snapshotRowLimit), func(n int) bool {
		snapshot.Result.Rows = result.Rows[:n]
		return encodedWithin(snapshot, snapshotByteLimit)
	})
	return result.Rows[:n]
}

func withoutFindings(result v2Result) v2Result {
	result.Findings = nil
	result.FindingsEvaluated = false
	result.FindingsLimited = false
	return result
}

func snapshotResult(result v2Result) v2Result {
	result = withoutFindings(result)
	result.ClientIPRanking = nil
	result.TrafficBreakdown = nil
	result.Analytics = nil
	return result
}

func encodedWithin(value any, limit int) bool {
	data, err := json.Marshal(value)
	return err == nil && len(data) <= limit
}

func largestPrefix(maximum int, fits func(int) bool) int {
	if fits(maximum) {
		return maximum
	}
	low, high := 0, maximum
	for low < high {
		middle := (low + high + 1) / 2
		if fits(middle) {
			low = middle
		} else {
			high = middle - 1
		}
	}
	return low
}

func buildPage(full v2Result, offset, limit int) v2Result {
	result := full
	rows := full.Rows[offset:]
	result.Page = &resultPage{Offset: offset, Total: len(full.Rows)}
	setRows := func(count int) {
		result.Rows = rows[:count]
		result.Page.NextOffset = 0
		if end := offset + count; end < result.Page.Total {
			result.Page.NextOffset = end
		}
	}
	// Reserve room for at least one event before retaining the lowest-ranked findings.
	setRows(min(1, len(rows)))
	for len(result.Findings) > 0 && !encodedWithin(result, investigationWireLimit) {
		result.Findings = result.Findings[:len(result.Findings)-1]
		result.FindingsLimited = true
	}
	n := largestPrefix(min(len(rows), limit), func(n int) bool {
		setRows(n)
		return encodedWithin(result, investigationWireLimit)
	})
	setRows(n)
	return result
}

func firstInvestigationPage(dir string, job v2Job, full v2Result, now time.Time) v2Result {
	if full.Status == "unavailable" {
		return withoutFindings(full)
	}
	result := buildPage(full, 0, job.rowsRequested())
	if result.Page.NextOffset != 0 {
		snapshot := investigationSnapshot{Binding: snapshotBinding(job, job.CaseRouteDetails), CaseRouteDetails: job.CaseRouteDetails, Result: snapshotResult(full)}
		if !job.InvestigateUntil.After(now) || saveSnapshot(dir, job.ID, *job.InvestigateUntil, snapshot, now) != nil {
			result.Page.Total = len(result.Rows)
			result.Page.NextOffset = 0
		}
	}
	return result
}

func continuedInvestigationPage(dir string, config Config, job v2Job, now time.Time) v2Result {
	unavailable := func() v2Result { return unavailableV2Result(config, job, "snapshot_unavailable") }
	if !job.InvestigateUntil.After(now) {
		_ = cleanInvestigationStore(dir, now, 0)
		return unavailable()
	}
	if !idPattern.MatchString(job.Page.ParentJobID) || job.Page.Offset <= 0 {
		return unavailable()
	}
	location, err := snapshotDirectory(dir, false)
	if err != nil {
		return unavailable()
	}
	name := snapshotName(job.Page.ParentJobID, *job.InvestigateUntil)
	data, err := readPrivate(filepath.Join(location, name), snapshotByteLimit)
	var saved investigationSnapshot
	if err != nil || strictJSON(data, &saved) != nil || saved.Binding != snapshotBinding(job, saved.CaseRouteDetails) || job.Page.Offset >= len(saved.Result.Rows) {
		return unavailable()
	}
	original, requested := saved.CaseRouteDetails.flags(), job.CaseRouteDetails.flags()
	if requested.IDs && !original.IDs || requested.Query && !original.Query {
		return unavailable()
	}
	if requested != original {
		for i := range saved.Result.Rows {
			row := &saved.Result.Rows[i]
			row.CaseRouteExample = requested.restrict(row.CaseRouteExample)
		}
	}
	return buildPage(snapshotResult(saved.Result), job.Page.Offset, job.rowsRequested())
}

func snapshotDirectory(dir string, create bool) (string, error) {
	if dir == "" {
		return "", errors.New("missing connector state directory")
	}
	path := filepath.Join(dir, "investigations")
	if create {
		if err := os.Mkdir(path, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return "", err
		}
	}
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !info.IsDir() || info.Mode().Perm() != 0700 || !owned(info) {
		return "", errors.New("unsafe snapshot directory")
	}
	return path, nil
}

func snapshotName(id string, until time.Time) string {
	return id + "_" + strconv.FormatInt(until.UnixNano(), 10) + ".json"
}

func saveSnapshot(dir, id string, until time.Time, snapshot investigationSnapshot, now time.Time) error {
	if !idPattern.MatchString(id) {
		return errors.New("invalid snapshot identity")
	}
	data, err := json.Marshal(snapshot)
	if err != nil || len(data) > snapshotByteLimit {
		return errors.New("snapshot exceeds its storage limit")
	}
	location, err := snapshotDirectory(dir, true)
	if err != nil {
		return err
	}
	if err := cleanInvestigationStore(dir, now, len(data)); err != nil {
		return err
	}
	return (&localState{dir: location}).saveBytes(snapshotName(id, until), data)
}

// The connector's state lock serializes local writers. Evict the earliest-expiring
// records first and delete interrupted temporary writes before admitting another file.
func cleanInvestigationStore(dir string, now time.Time, reserve int) error {
	location, err := snapshotDirectory(dir, false)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	entries, err := os.ReadDir(location)
	if err != nil {
		return err
	}
	type retainedFile struct {
		name          string
		expires, size int64
	}
	var files []retainedFile
	total := int64(reserve)
	for _, entry := range entries {
		name := entry.Name()
		id, stamp, ok := strings.Cut(strings.TrimSuffix(name, ".json"), "_")
		expires, parseErr := strconv.ParseInt(stamp, 10, 64)
		if strings.HasPrefix(name, ".write-") || (strings.HasSuffix(name, ".json") && ok && idPattern.MatchString(id) && parseErr == nil && expires <= now.UnixNano()) {
			if err := os.Remove(filepath.Join(location, name)); err != nil {
				return err
			}
			continue
		}
		if !strings.HasSuffix(name, ".json") || !ok || !idPattern.MatchString(id) || parseErr != nil {
			return errors.New("unexpected file in snapshot store")
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		files = append(files, retainedFile{name, expires, info.Size()})
		total += info.Size()
	}
	slices.SortFunc(files, func(a, b retainedFile) int {
		return cmp.Or(cmp.Compare(a.expires, b.expires), cmp.Compare(a.name, b.name))
	})
	for _, file := range files {
		if total <= snapshotStoreLimit {
			break
		}
		if err := os.Remove(filepath.Join(location, file.name)); err != nil {
			return err
		}
		total -= file.size
	}
	return nil
}
