package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
)

const dailyWitnessBytes = 256

var errDailyRotation = errors.New("daily traffic log continuity is unproven")

type dailyFileIdentity struct {
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
}

type dailyCursor struct {
	File     dailyFileIdentity `json:"file"`
	Archive  dailyFileIdentity `json:"archive"`
	Offset   int64             `json:"offset"`
	Start    int64             `json:"start"`
	Size     int64             `json:"size"`
	Modified time.Time         `json:"modified"`
	Through  time.Time         `json:"through"`
	Witness  string            `json:"witness,omitempty"`
	Skipping bool              `json:"skipping,omitempty"`
}

type dailyLogInput struct {
	V2Stream
	hosts map[string]string
}

type dailyLogGroup struct {
	id, path string
	inputs   []dailyLogInput
	scopes   map[string]bool
	targets  map[string]*dailyTarget
}

func dailyLogGroups(config Config) []dailyLogGroup {
	if config.Version != scopedVersion {
		return nil
	}
	eligible := make(map[string]V2Scope)
	for _, scope := range config.Scopes {
		if scope.Kind == "site" && scope.DailyTraffic {
			eligible[scope.ID] = scope
		}
	}
	var groups []dailyLogGroup
	positions := make(map[string]int)
	for _, stream := range config.Streams {
		if !stream.Enabled || stream.kind() != "access" || stream.Mode == "installation" {
			continue
		}
		input := dailyLogInput{V2Stream: stream, hosts: make(map[string]string)}
		var selected []string
		for _, id := range stream.ScopeIDs {
			if scope, found := eligible[id]; found {
				selected = append(selected, id)
				for _, host := range scope.Hosts {
					input.hosts[host] = id
				}
			}
		}
		if len(selected) == 0 {
			continue
		}
		index, exists := positions[stream.Path]
		if !exists {
			index = len(groups)
			positions[stream.Path] = index
			groups = append(groups, dailyLogGroup{id: stream.ID, path: stream.Path, scopes: make(map[string]bool)})
		}
		group := &groups[index]
		group.inputs = append(group.inputs, input)
		for _, id := range selected {
			group.scopes[id] = true
		}
	}
	return groups
}

func (checkpoint *dailyCheckpoint) observe(ctx context.Context, groups []dailyLogGroup, now time.Time) {
	budget := &scanBudget{ctx: ctx, remaining: dailyScanBytes}
	owners := make(map[dailyFileIdentity]string, len(checkpoint.Cursors))
	for id, cursor := range checkpoint.Cursors {
		if cursor.File.Inode != 0 {
			owners[cursor.File] = id
		}
	}
	start := checkpoint.NextStream % len(groups)
	checkpoint.NextStream = (start + 1) % len(groups)
	for i := range groups {
		index := (start + i) % len(groups)
		if err := budget.check(); err != nil {
			if i > 0 {
				checkpoint.NextStream = index
			}
			break
		}
		group := groups[index]
		checkpoint.Cursors[group.id] = group.observe(budget, owners, checkpoint.Cursors[group.id], now)
	}
}

func dailyIdentity(info os.FileInfo) dailyFileIdentity {
	if info != nil {
		if stat, ok := info.Sys().(*syscall.Stat_t); ok {
			return dailyFileIdentity{Device: uint64(stat.Dev), Inode: uint64(stat.Ino)}
		}
	}
	return dailyFileIdentity{}
}

func dailyArchive(root *os.Root, base string) dailyFileIdentity {
	archive, _ := root.Lstat(base + ".1")
	if archive != nil && archive.Mode().IsRegular() {
		return dailyIdentity(archive)
	}
	return dailyFileIdentity{}
}

func (group dailyLogGroup) gap(start, end time.Time, reason string) {
	for _, target := range group.targets {
		for _, period := range target.gapPeriods(start, end) {
			target.day(period).noteGap(reason)
		}
	}
}

func (group dailyLogGroup) ambiguousInputs() bool {
	if len(group.inputs) < 2 {
		return false
	}
	channels := make(map[string]bool)
	for _, input := range group.inputs {
		if input.Envelope != "docker-json" || input.DockerStream == "" || channels[input.DockerStream] {
			return true
		}
		channels[input.DockerStream] = true
	}
	return false
}

func (group dailyLogGroup) observe(budget *scanBudget, owners map[dailyFileIdentity]string, cursor dailyCursor, now time.Time) dailyCursor {
	if group.ambiguousInputs() {
		group.gap(cursor.Through, now, "unreadable")
		return cursor
	}
	root, err := openLogRoot(filepath.Dir(group.path))
	if err != nil {
		group.gap(cursor.Through, now, "unreadable")
		return cursor
	}
	defer root.Close()
	base := filepath.Base(group.path)
	before, _ := root.Lstat(base)
	active, activeInfo, err := openLogFile(root, logCandidate{name: base, info: before})
	if err != nil {
		group.gap(cursor.Through, now, "unreadable")
		return cursor
	}
	defer active.Close()
	activeID := dailyIdentity(activeInfo)
	if owner := owners[activeID]; activeID.Inode == 0 || (owner != "" && owner != group.id) {
		group.gap(cursor.Through, now, "unreadable")
		return cursor
	}
	owners[activeID] = group.id
	archive := dailyArchive(root, base)
	baseline := func() dailyCursor {
		info, err := active.Stat()
		if err != nil {
			info = activeInfo
		}
		size := info.Size()
		return dailyCursor{File: activeID, Archive: dailyArchive(root, base), Offset: size, Start: size, Size: size,
			Modified: info.ModTime(), Through: now}
	}
	if cursor.File.Inode == 0 {
		initial := baseline()
		for _, target := range group.targets {
			target.noteStart(now, initial.Size > 0)
		}
		return initial
	}
	reset := func() dailyCursor {
		group.gap(cursor.Through, now, "rotation_gap")
		return baseline()
	}
	if cursor.File == activeID && archive.Inode != 0 && cursor.Archive != archive {
		// A new adjacent rotation with the same active inode is consistent
		// with copytruncate. There is no safe point from which to replay it.
		current, _ := root.Lstat(base)
		if dailyIdentity(current) == activeID {
			return reset()
		}
	}
	chain := []logCandidate{{name: base, info: activeInfo}}
	adjacent := true
	if cursor.File != activeID {
		previous, contiguous, ok := dailyRotationChain(root, base, cursor.File)
		if !ok {
			return reset()
		}
		adjacent = contiguous
		if !adjacent {
			// Date names order the files still present. They cannot show
			// whether a date-named generation disappeared in between.
			group.gap(cursor.Through, now, "rotation_gap")
		}
		chain = append(previous, chain...)
	}
	visited := make(map[dailyFileIdentity]bool, len(chain))
	for _, item := range chain {
		if err := budget.check(); err != nil {
			return cursor
		}
		id := dailyIdentity(item.info)
		if owner := owners[id]; strings.HasSuffix(item.name, ".gz") || id.Inode == 0 || visited[id] || (owner != "" && owner != group.id) {
			return reset()
		}
		visited[id] = true
		owners[id] = group.id
		isActive := item.name == base
		file, info := active, activeInfo
		if !isActive {
			file, info, err = openLogFile(root, item)
			if err != nil {
				group.gap(cursor.Through, now, "unreadable")
				return cursor
			}
		}
		readerCursor := cursor
		if id != cursor.File {
			readerCursor = dailyCursor{File: id, Size: info.Size(), Modified: info.ModTime(), Through: cursor.Through}
		}
		changes := make(dailyFileChanges)
		progress, done, err := readDailyFile(budget, file, info, readerCursor, isActive,
			func(record []byte, truncated bool) { group.consume(changes, record, truncated, cursor.Through, now) })
		if !isActive {
			file.Close()
		}
		if errors.Is(err, errDailyRotation) {
			return reset()
		}
		if err != nil {
			group.gap(cursor.Through, now, "unreadable")
			return cursor
		}
		if isActive {
			current, _ := root.Lstat(base)
			if dailyIdentity(current) == activeID {
				currentArchive := dailyArchive(root, base)
				if currentArchive.Inode != 0 && currentArchive != archive {
					// Check that the name did not rotate during inspection.
					named, _ := root.Lstat(base)
					if dailyIdentity(named) == activeID {
						return reset()
					}
				} else {
					progress.Archive = currentArchive
					if done && now.After(progress.Through) {
						progress.Through = now
					}
				}
			}
		}
		changes.commit(adjacent)
		cursor = progress
		if !done {
			break
		}
	}
	return cursor
}

func dailyRotationChain(root *os.Root, base string, from dailyFileIdentity) (chain []logCandidate, contiguous bool, found bool) {
	candidates, err := rotatedFiles(root, base)
	if err != nil {
		return nil, false, false
	}
	var first string
	for _, candidate := range candidates {
		if dailyIdentity(candidate.info) == from {
			if first != "" {
				return nil, false, false
			}
			first = strings.TrimSuffix(candidate.name, ".gz")
		}
	}
	if first == "" {
		return nil, false, false
	}
	if count := numericRotation(base, first); count > 0 {
		if count > len(candidates) {
			return nil, false, false
		}
		chain := make([]logCandidate, count)
		for _, candidate := range candidates {
			index := numericRotation(base, strings.TrimSuffix(candidate.name, ".gz"))
			if index == 0 {
				return nil, false, false
			}
			if index <= count {
				chain[count-index] = candidate
			}
		}
		return chain, true, true
	}
	oldest := dailyDatedRotation(base, first)
	if oldest == "" {
		return nil, false, false
	}
	seen := make(map[string]bool)
	for _, candidate := range candidates {
		key := dailyDatedRotation(base, candidate.name)
		if key == "" || seen[key] {
			return nil, false, false
		}
		seen[key] = true
		if key >= oldest {
			chain = append(chain, candidate)
		}
	}
	slices.SortFunc(chain, func(a, b logCandidate) int {
		return strings.Compare(dailyDatedRotation(base, a.name), dailyDatedRotation(base, b.name))
	})
	return chain, false, true
}

func dailyDatedRotation(base, name string) string {
	name = strings.TrimSuffix(name, ".gz")
	suffix, ok := strings.CutPrefix(name, base)
	if !ok {
		ext := filepath.Ext(base)
		if ext == "" || !strings.HasSuffix(name, ext) {
			return ""
		}
		suffix, _ = strings.CutPrefix(strings.TrimSuffix(name, ext), strings.TrimSuffix(base, ext))
	}
	suffix = strings.TrimLeft(suffix, ".-")
	if day, err := time.Parse("20060102", suffix); err == nil {
		return day.Format(time.DateOnly)
	}
	if len(suffix) >= len(time.DateOnly) {
		if _, err := time.Parse(time.DateOnly, suffix[:len(time.DateOnly)]); err == nil {
			return strings.TrimSuffix(strings.TrimSuffix(suffix, "-time"), "-size")
		}
	}
	return ""
}

func readDailyFile(budget *scanBudget, file *os.File, info os.FileInfo, cursor dailyCursor, active bool,
	consume func([]byte, bool)) (dailyCursor, bool, error) {
	if info.Size() < cursor.Size || (info.Size() == cursor.Size && !info.ModTime().Equal(cursor.Modified)) {
		return cursor, false, errDailyRotation
	}
	previous, err := readDailyTail(file, cursor)
	if err != nil || dailyWitness(previous) != cursor.Witness {
		return cursor, false, errDailyRotation
	}
	tail := append(make([]byte, 0, dailyWitnessBytes), previous...)
	section := io.NewSectionReader(file, cursor.Offset, info.Size()-cursor.Offset)
	reader := bufio.NewReaderSize(budgetReader{budget: budget, source: section}, maxRecordBytes)
	progress := cursor
	advance := func(record []byte) {
		progress.Offset += int64(len(record))
		tail = appendDailyTail(tail, record)
	}
	for progress.Offset < info.Size() && budget.ctx.Err() == nil {
		if reader.Buffered() == 0 && budget.remaining == 0 {
			break
		}
		record, err := reader.ReadSlice('\n')
		switch {
		case err == nil:
			if !progress.Skipping {
				if line := bytes.TrimRight(record, "\r\n"); len(line) > 0 {
					consume(line, false)
				}
			}
			advance(record)
			progress.Skipping = false
		case errors.Is(err, bufio.ErrBufferFull):
			if !progress.Skipping {
				consume(record, true)
			}
			advance(record)
			progress.Skipping = true
		case errors.Is(err, io.EOF):
			if int64(len(record))+progress.Offset < info.Size() {
				return cursor, false, errDailyRotation
			}
			if len(record) > 0 && (progress.Skipping || !active) {
				if !progress.Skipping {
					consume(record, true)
				}
				advance(record)
			}
		default:
			if budget.check() == nil {
				return cursor, false, err
			}
		}
		if err != nil && !errors.Is(err, bufio.ErrBufferFull) {
			break
		}
	}
	current, err := file.Stat()
	if err != nil {
		return cursor, false, err
	}
	if current.Size() < info.Size() || (current.Size() == info.Size() && !current.ModTime().Equal(info.ModTime())) {
		return cursor, false, errDailyRotation
	}
	if original, err := readDailyTail(file, cursor); err != nil || !bytes.Equal(original, previous) {
		return cursor, false, errDailyRotation
	}
	progress.Size, progress.Modified = info.Size(), info.ModTime()
	if committed, err := readDailyTail(file, progress); err != nil || !bytes.Equal(committed, tail) {
		return cursor, false, errDailyRotation
	}
	progress.Witness = dailyWitness(tail)
	return progress, progress.Offset == info.Size() && (active || current.Size() == info.Size()), nil
}

func readDailyTail(file *os.File, cursor dailyCursor) ([]byte, error) {
	length := min(dailyWitnessBytes, cursor.Offset-cursor.Start)
	if length == 0 {
		return nil, nil
	}
	tail := make([]byte, length)
	if _, err := file.ReadAt(tail, cursor.Offset-length); err != nil {
		return nil, err
	}
	return tail, nil
}

func appendDailyTail(tail, record []byte) []byte {
	if len(record) >= dailyWitnessBytes {
		return append(tail[:0], record[len(record)-dailyWitnessBytes:]...)
	}
	keep := min(len(tail), dailyWitnessBytes-len(record))
	tail = append(tail[:0], tail[len(tail)-keep:]...)
	return append(tail, record...)
}

func dailyWitness(tail []byte) string {
	if len(tail) == 0 {
		return ""
	}
	hash := sha256.Sum256(tail)
	return hex.EncodeToString(hash[:])
}

type dailyFileChanges map[*dailyTarget]map[string]*dailyDay

func (changes dailyFileChanges) day(target *dailyTarget, period dailyPeriod) *dailyDay {
	if days := changes[target]; days == nil {
		changes[target] = make(map[string]*dailyDay)
	}
	key := period.key()
	if day := changes[target][key]; day != nil {
		return day
	}
	day := &dailyDay{dailyCounts: makeDailyCounts()}
	changes[target][key] = day
	return day
}

func (changes dailyFileChanges) commit(adjacent bool) {
	for target, changesByDay := range changes {
		for _, period := range target.periods {
			changed := changesByDay[period.key()]
			if changed == nil {
				continue
			}
			day := target.day(period)
			if !adjacent {
				day.noteGap("rotation_gap")
			}
			day.noteGap(changed.Gap)
			if added := changed.dailyCounts; added.Requests > 0 {
				day.dailyCounts.merge(added)
				day.dirty = true
			}
		}
	}
}

func (group dailyLogGroup) consume(changes dailyFileChanges, record []byte, truncated bool, from, now time.Time) {
	for _, input := range group.inputs {
		inner := record
		if input.Envelope == "docker-json" && !truncated {
			var matched, ok bool
			inner, matched, ok = unwrapDockerJSON(record, input.DockerStream)
			if !ok {
				group.invalid(changes, input, time.Time{}, from, now)
				continue
			}
			if !matched || len(inner) == 0 {
				continue
			}
		}
		if truncated {
			group.invalid(changes, input, logRecordTime(input.Format, inner, time.UTC, true), from, now)
			continue
		}
		row, host, ok := parseV2Record(input.Format, inner, time.UTC, nil)
		if !ok {
			group.invalid(changes, input, logRecordTime(input.Format, inner, time.UTC, false), from, now)
			continue
		}
		scopeID := input.ScopeIDs[0]
		if input.Mode == "host" {
			if host == "" {
				group.invalid(changes, input, row.At, from, now)
				continue
			}
			scopeID = input.hosts[host]
		}
		if target := group.targets[scopeID]; target != nil {
			if period, ok := target.recordPeriod(row.At); ok {
				changes.day(target, period).dailyCounts.add(row.Row)
			}
		}
	}
}

func (group dailyLogGroup) invalid(changes dailyFileChanges, input dailyLogInput, at, from, now time.Time) {
	for _, id := range input.ScopeIDs {
		target := group.targets[id]
		if target == nil {
			continue
		}
		if at.IsZero() {
			for _, period := range target.gapPeriods(from, now) {
				changes.day(target, period).noteGap("invalid_record")
			}
		} else if period, ok := target.recordPeriod(at); ok {
			changes.day(target, period).noteGap("invalid_record")
		}
	}
}
