package main

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"time"
)

const (
	identityFilename = "identity.json"
	renewalFilename  = "pending-renewal.json"
	replayFilename   = "processed-jobs.json"
	maxReplaySize    = 256 << 10
	maxReplayEntries = 2048
)

var errJobReplay = errors.New("job has already been processed")

type identity struct {
	SourceID    string `json:"sourceId"`
	Certificate string `json:"certificate"`
	PrivateKey  string `json:"privateKey"`
}

func (value identity) keyPair() (tls.Certificate, error) {
	pair, err := tls.X509KeyPair([]byte(value.Certificate), []byte(value.PrivateKey))
	if err != nil || len(pair.Certificate) != 1 {
		return tls.Certificate{}, errors.New("invalid connector key pair")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || leaf.IsCA || !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth) {
		return tls.Certificate{}, errors.New("invalid connector client certificate")
	}
	pair.Leaf = leaf
	return pair, nil
}

type localState struct {
	dir    string
	lock   *os.File
	replay map[string]time.Time
}

func openState(dir string) (*localState, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, errors.New("cannot create connector state directory")
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 || !owned(info) {
		return nil, errors.New("state directory must be owned by the connector user with mode 0700")
	}
	lock, err := openPrivate(filepath.Join(dir, "connector.lock"), os.O_CREATE|os.O_RDWR)
	if err != nil {
		return nil, errors.New("cannot open connector state lock")
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		return nil, errors.New("connector state is in use")
	}
	state := &localState{dir: dir, lock: lock, replay: make(map[string]time.Time)}
	data, err := readPrivate(filepath.Join(dir, replayFilename), maxReplaySize)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		state.close()
		return nil, errors.New("cannot load the replay guard")
	}
	if err == nil && (strictJSON(data, &state.replay) != nil || state.replay == nil || len(state.replay) > maxReplayEntries) {
		state.close()
		return nil, errors.New("invalid persisted replay guard")
	}
	return state, nil
}

func (state *localState) close() { state.lock.Close() }

func (state *localState) loadIdentity() (identity, error) {
	var result identity
	data, err := readPrivate(filepath.Join(state.dir, identityFilename), maxReplyBytes)
	if err != nil {
		return result, err
	}
	if strictJSON(data, &result) != nil || !idPattern.MatchString(result.SourceID) {
		return identity{}, errors.New("invalid persisted connector identity")
	}
	return result, nil
}

func (state *localState) saveIdentity(value identity) error {
	return state.save(identityFilename, value)
}

type pendingRenewal struct {
	Fingerprint string               `json:"fingerprint"`
	Material    registrationMaterial `json:"material"`
}

func (state *localState) renewalMaterial(leaf []byte) (registrationMaterial, error) {
	hash := sha256.Sum256(leaf)
	fingerprint := hex.EncodeToString(hash[:])
	file := filepath.Join(state.dir, renewalFilename)
	data, err := readPrivate(file, maxReplyBytes)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return registrationMaterial{}, errors.New("cannot load pending certificate renewal")
	}
	if err == nil {
		var pending pendingRenewal
		if strictJSON(data, &pending) != nil || pending.Material.CSR == "" || pending.Material.PrivateKey == "" {
			return registrationMaterial{}, errors.New("invalid pending certificate renewal")
		}
		if pending.Fingerprint == fingerprint {
			return pending.Material, nil
		}
	}
	material, err := generateRegistrationMaterial()
	if err != nil {
		return registrationMaterial{}, err
	}
	if err := state.save(renewalFilename, pendingRenewal{Fingerprint: fingerprint, Material: material}); err != nil {
		return registrationMaterial{}, errors.New("cannot persist pending certificate renewal")
	}
	return material, nil
}

func (state *localState) clearRenewalMaterial() {
	_ = os.Remove(filepath.Join(state.dir, renewalFilename))
}

func (state *localState) claimJob(job Job, now time.Time) error {
	if expires, exists := state.replay[job.ID]; exists && expires.After(now) {
		return errJobReplay
	}
	// Keep IDs beyond the accepted wire lifetime so a replay cannot extend the lease.
	next := make(map[string]time.Time, len(state.replay)+1)
	for id, expires := range state.replay {
		if expires.After(now) {
			next[id] = expires
		}
	}
	if len(next) >= maxReplayEntries {
		return errors.New("replay guard is full")
	}
	next[job.ID] = job.ExpiresAt.Add(maxJobTTL)
	if err := state.save(replayFilename, next); err != nil {
		return err
	}
	state.replay = next
	return nil
}

func (state *localState) save(name string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return state.saveBytes(name, data)
}

func (state *localState) saveBytes(name string, data []byte) error {
	file, err := os.CreateTemp(state.dir, ".write-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if _, err := file.Write(data); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(file.Name(), filepath.Join(state.dir, name)); err != nil {
		return err
	}
	dir, err := os.Open(state.dir)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func owned(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(stat.Uid) == os.Geteuid()
}

func openPrivate(path string, flags int) (*os.File, error) {
	file, err := os.OpenFile(path, flags|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || !owned(info) {
		file.Close()
		return nil, errors.New("connector credential file must be private and owned by the connector user")
	}
	return file, nil
}

func readPrivate(path string, limit int64) ([]byte, error) {
	file, err := openPrivate(path, os.O_RDONLY)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, errors.New("cannot read private file within its size limit")
	}
	return data, nil
}
