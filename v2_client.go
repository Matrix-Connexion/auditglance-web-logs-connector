package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

const (
	revisionFilename = "configuration-revision.json"
	summaryInterval  = time.Minute
)

type configurationState struct {
	Digest   string `json:"digest"`
	Revision string `json:"revision"`
}

func (state *localState) configurationRevision(config Config) (string, error) {
	canonical, err := json.Marshal(config)
	if err != nil {
		return "", err
	}
	hash := sha256.Sum256(canonical)
	digest := hex.EncodeToString(hash[:])
	var saved configurationState
	data, err := readPrivate(filepath.Join(state.dir, revisionFilename), 1024)
	if err == nil {
		if strictJSON(data, &saved) != nil || !idPattern.MatchString(saved.Revision) || len(saved.Digest) != sha256.Size*2 {
			return "", errors.New("invalid persisted configuration revision")
		}
		if saved.Digest == digest {
			return saved.Revision, nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", errors.New("cannot read configuration revision")
	}
	revision, err := newConfigUUID()
	if err != nil {
		return "", err
	}
	if err := state.save(revisionFilename, configurationState{Digest: digest, Revision: revision}); err != nil {
		return "", errors.New("cannot persist configuration revision")
	}
	return revision, nil
}

type scopeSummary struct {
	ID               string   `json:"id"`
	InstallationID   string   `json:"installationId"`
	Label            string   `json:"label"`
	Kind             string   `json:"kind"`
	RequestPaths     string   `json:"requestPaths"`
	VisibleQueryKeys []string `json:"visibleQueryKeys,omitempty"`
	DailyTraffic     bool     `json:"dailyTraffic,omitempty"`
}

type streamSummary struct {
	ID            string   `json:"id"`
	Label         string   `json:"label"`
	ScopeIDs      []string `json:"scopeIds"`
	Kind          string   `json:"kind"`
	Format        string   `json:"format"`
	Enabled       bool     `json:"enabled"`
	Readiness     string   `json:"readiness"`
	ParseTimezone string   `json:"parseTimezone,omitempty"`
}

type v2Configuration struct {
	Version          int              `json:"version"`
	Revision         string           `json:"revision"`
	ConnectorVersion string           `json:"connectorVersion"`
	Architecture     string           `json:"architecture"`
	Installations    []V2Installation `json:"installations"`
	Scopes           []scopeSummary   `json:"scopes"`
	Streams          []streamSummary  `json:"streams"`
}

func configurationSummary(config Config, revision string) v2Configuration {
	summary := v2Configuration{
		Version: scopedVersion, Revision: revision, ConnectorVersion: connectorVersion, Architecture: runtime.GOARCH,
		Installations: append([]V2Installation{}, config.Installations...),
		Scopes:        make([]scopeSummary, 0, len(config.Scopes)),
		Streams:       make([]streamSummary, 0, len(config.Streams)),
	}
	for _, scope := range config.Scopes {
		requestPaths := "hidden"
		if len(scope.VisiblePathPrefixes) > 0 {
			requestPaths = "restricted"
		}
		public := scopeSummary{ID: scope.ID, InstallationID: scope.InstallationID,
			Label: scope.Label, Kind: scope.Kind, RequestPaths: requestPaths, DailyTraffic: scope.DailyTraffic}
		if scope.Kind == "site" && requestPaths == "restricted" {
			public.VisibleQueryKeys = scope.VisibleQueryKeys
		}
		summary.Scopes = append(summary.Scopes, public)
	}
	for _, stream := range config.Streams {
		readiness := "disabled"
		if stream.Enabled {
			readiness = inspectLogPath(stream.Path)
		}
		summary.Streams = append(summary.Streams, streamSummary{ID: stream.ID, Label: stream.Label, ScopeIDs: stream.ScopeIDs,
			Kind: stream.kind(), Format: stream.Format, Enabled: stream.Enabled, Readiness: readiness, ParseTimezone: stream.ParseTimezone})
	}
	return summary
}

type v2PollState struct {
	revision    string
	nextSummary time.Time
	idle        bool
}

func (state *v2PollState) poll(ctx context.Context, cfg Config, client connectorClient) (*v2Job, error) {
	state.idle = false
	if !time.Now().Before(state.nextSummary) {
		if cfg.StateDir != "" {
			if err := cleanInvestigationStore(cfg.StateDir, time.Now(), 0); err != nil {
				log.Print("Cannot maintain the private investigation snapshot store")
			}
		}
		payload, err := json.Marshal(configurationSummary(cfg, state.revision))
		if err != nil {
			return nil, err
		}
		var ack struct {
			Version int `json:"version"`
		}
		if err := client.post(ctx, cfg.ConnectorBase, "/v2/connector/configuration", payload, &ack); err != nil {
			return nil, err
		}
		if ack.Version != scopedVersion {
			return nil, errors.New("invalid configuration acknowledgement")
		}
		state.nextSummary = time.Now().Add(summaryInterval)
	}
	payload, err := json.Marshal(struct {
		Version  int    `json:"version"`
		Revision string `json:"revision"`
	}{Version: scopedVersion, Revision: state.revision})
	if err != nil {
		return nil, err
	}
	var reply struct {
		Version int             `json:"version"`
		Job     json.RawMessage `json:"job"`
	}
	pollCtx, cancel := context.WithDeadline(ctx, state.nextSummary)
	defer cancel()
	err = client.post(pollCtx, cfg.ConnectorBase, "/v2/connector/poll", payload, &reply)
	if err != nil {
		var status statusError
		if errors.As(err, &status) && status == 409 {
			state.nextSummary = time.Time{}
			return nil, nil
		}
		if ctx.Err() == nil && errors.Is(pollCtx.Err(), context.DeadlineExceeded) {
			return nil, nil
		}
		return nil, err
	}
	if reply.Version != scopedVersion {
		return nil, errors.New("unsupported scoped connector protocol version")
	}
	var job *v2Job
	if strictJSON(reply.Job, &job) != nil {
		return nil, errors.New("invalid scoped connector job reply")
	}
	state.idle = job == nil
	return job, nil
}

func processV2Job(ctx context.Context, config Config, client connectorClient, state *localState, source string, revision string, job v2Job) error {
	now := time.Now()
	if err := job.validate(config, revision, source, now); err != nil {
		return err
	}
	if err := claimConnectorJob(state, job.Job, now); err != nil {
		return err
	}
	jobCtx, cancel := context.WithDeadline(ctx, job.ExpiresAt)
	defer cancel()
	result := scanV2WithDeadline(jobCtx, config, job)
	return postJobResult(jobCtx, client, config.ConnectorBase, "/v2/connector/jobs/"+job.ID+"/result", scopedVersion, result)
}
