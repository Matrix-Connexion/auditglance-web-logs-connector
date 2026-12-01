package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

var connectorVersion = "dev"

const connectorDrainPeriod = 18 * time.Second

func main() {
	if err := run(); err != nil {
		log.Print(err)
		os.Exit(1)
	}
}

func run() error {
	if handled, err := runHostCommand(os.Args[1:], os.Stdin, os.Stdout, os.Stderr); handled {
		return err
	}
	configPath := flag.String("config", "/etc/auditglance-web-logs/connector.json", "local JSON configuration")
	tokenPath := flag.String("enroll-token-file", "", "private one-use token file")
	enrollOnly := flag.Bool("enroll-only", false, "enroll and exit without polling")
	worker := flag.Bool("scan-worker", false, "run the local scan worker")
	workerV2 := flag.Bool("scan-worker-v2", false, "run the scoped local scan worker")
	flag.Parse()
	if os.Geteuid() == 0 {
		return errors.New("run the connector as a dedicated non-root user")
	}
	if *worker {
		return runScanWorker(os.Stdin, os.Stdout)
	}
	if *workerV2 {
		return runV2ScanWorker(os.Stdin, os.Stdout)
	}
	config, err := loadConfig(*configPath)
	if err != nil {
		return err
	}
	roots, err := trustedRoots(config.CAFile)
	if err != nil {
		return err
	}
	state, err := openState(config.StateDir)
	if err != nil {
		return err
	}
	defer state.close()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	registered, err := state.loadIdentity()
	if errors.Is(err, os.ErrNotExist) {
		registered, err = enroll(ctx, config, roots, state, *tokenPath)
	}
	if err != nil {
		return err
	}
	if *enrollOnly {
		return nil
	}
	certificate, err := registered.keyPair()
	if err != nil {
		return err
	}
	return runConnector(ctx, config, roots, state, registered.SourceID, certificate)
}

func enroll(ctx context.Context, config Config, roots *x509.CertPool, state *localState, tokenPath string) (identity, error) {
	if tokenPath == "" {
		if credentialDir := os.Getenv("CREDENTIALS_DIRECTORY"); credentialDir != "" {
			tokenPath = filepath.Join(credentialDir, "enrollment-token")
		}
	}
	if tokenPath == "" {
		return identity{}, errors.New("connector requires an enrollment token file for its first run")
	}
	bytes, err := readPrivate(tokenPath, 1024)
	if err != nil {
		return identity{}, errors.New("cannot read private enrollment token file")
	}
	token := strings.TrimSpace(string(bytes))
	if token == "" || strings.ContainsAny(token, "\r\n\t ") {
		return identity{}, errors.New("invalid enrollment token format")
	}
	client := newClient(roots, nil)
	defer client.http.CloseIdleConnections()
	material, err := generateRegistrationMaterial()
	if err != nil {
		return identity{}, err
	}
	identity, err := client.register(ctx, config.APIBase, token, "", material)
	if err != nil {
		return identity, fmt.Errorf("connector enrollment failed: %w", err)
	}
	if err := state.saveIdentity(identity); err != nil {
		return identity, errors.New("cannot persist new connector identity")
	}
	log.Print("Connector enrolled")
	return identity, nil
}

func runConnector(ctx context.Context, config Config, roots *x509.CertPool, state *localState, source string, certificate tls.Certificate) error {
	var scoped *v2PollState
	var nextDaily, nextDailyPrune time.Time
	collectDaily := false
	if config.Version == scopedVersion {
		revision, err := state.configurationRevision(config)
		if err != nil {
			return err
		}
		scoped = &v2PollState{revision: revision}
		collectDaily = len(dailyLogGroups(config)) > 0
	}
	if !collectDaily {
		if err := clearDailyProgress(state); err != nil {
			log.Print("Cannot clear private daily traffic progress")
		}
	}
	client := newClient(roots, &certificate)
	defer func() { client.http.CloseIdleConnections() }()
	var nextRenew time.Time
	backoff := time.Second
	for ctx.Err() == nil {
		now := time.Now()
		if collectDaily && !now.Before(nextDailyPrune) {
			nextDailyPrune = now.Add(time.Hour)
			if err := pruneDailyCheckpoint(state, scoped.revision, now); err != nil {
				log.Print("Cannot prune the private daily traffic checkpoint")
			}
		}
		lifetime := certificate.Leaf.NotAfter.Sub(certificate.Leaf.NotBefore)
		if now.After(nextRenew) && now.After(certificate.Leaf.NotAfter.Add(-min(lifetime/5, 12*time.Hour))) {
			nextRenew = now.Add(time.Minute)
			material, err := state.renewalMaterial(certificate.Leaf.Raw)
			if err != nil {
				return err
			}
			renewed, err := client.register(ctx, config.ConnectorBase, "", source, material)
			if err == nil {
				certificate, err = renewed.keyPair()
				if err != nil {
					return err
				}
				if err := state.saveIdentity(renewed); err != nil {
					return errors.New("cannot persist renewed connector identity")
				}
				state.clearRenewalMaterial()
				client.http.CloseIdleConnections()
				client = newClient(roots, &certificate)
				log.Print("Connector certificate renewed")
			} else if !now.Before(certificate.Leaf.NotAfter) {
				return fmt.Errorf("connector identity expired and renewal failed: %w", err)
			} else if ctx.Err() == nil {
				log.Print("Connector certificate renewal failed. It will be retried.")
			}
		}
		var legacy pollReply
		var scopedJob *v2Job
		var pollErr error
		if scoped != nil {
			scopedJob, pollErr = scoped.poll(ctx, config, client)
		} else {
			pollErr = client.post(ctx, config.ConnectorBase, "/v1/connector/poll", versionBody, &legacy)
		}
		if pollErr != nil {
			if ctx.Err() != nil {
				break
			}
			log.Printf("Connector poll failed: %v", pollErr)
			sleepContext(ctx, backoff)
			backoff = min(backoff*2, time.Minute)
			continue
		}
		backoff = time.Second
		if scoped == nil && legacy.Version != protocolVersion {
			return errors.New("unsupported connector protocol version")
		}
		if scopedJob != nil || legacy.Job != nil {
			active, done := inFlightContext(ctx, connectorDrainPeriod)
			if active.Err() != nil {
				done()
				break
			}
			var jobErr error
			if scopedJob != nil {
				jobErr = processV2Job(active, config, client, state, source, scoped.revision, *scopedJob)
			} else {
				jobErr = processJob(active, config, client, state, source, *legacy.Job)
			}
			done()
			if jobErr != nil && ctx.Err() == nil {
				log.Printf("Connector job could not be completed: %v", jobErr)
			}
		} else if scoped != nil && scoped.idle && collectDaily && !time.Now().Before(nextDaily) {
			err := dailyTrafficTick(ctx, config, client, state, scoped.revision, time.Now())
			nextDaily = time.Now().Add(dailyTickInterval)
			if err != nil && ctx.Err() == nil {
				log.Print("Daily traffic collection could not complete this check. It will retry while idle.")
				nextDaily = time.Now().Add(time.Minute)
			}
		}
		sleepContext(ctx, 500*time.Millisecond)
	}
	return nil
}

func processJob(ctx context.Context, config Config, client connectorClient, state *localState, source string, job Job) error {
	now := time.Now()
	if err := job.validate(source, now); err != nil {
		return err
	}
	if err := claimConnectorJob(state, job, now); err != nil {
		return err
	}
	jobCtx, cancel := context.WithDeadline(ctx, job.ExpiresAt)
	defer cancel()
	result := scanWithDeadline(jobCtx, config, job)
	return postJobResult(jobCtx, client, config.ConnectorBase, "/v1/connector/jobs/"+job.ID+"/result", protocolVersion, result)
}

func claimConnectorJob(state *localState, job Job, now time.Time) error {
	if err := state.claimJob(job, now); err != nil {
		if errors.Is(err, errJobReplay) {
			return err
		}
		return errors.New("cannot persist job replay guard")
	}
	return nil
}

func postJobResult(jobCtx context.Context, client connectorClient, base string, endpoint string, version int, result []byte) error {
	for delay := time.Second; jobCtx.Err() == nil; delay = min(delay*2, 5*time.Second) {
		var reply struct {
			Version int `json:"version"`
		}
		err := client.post(jobCtx, base, endpoint, result, &reply)
		if err == nil {
			if reply.Version != version {
				return errors.New("invalid connector result acknowledgement")
			}
			return nil
		}
		var status statusError
		if errors.As(err, &status) && status < 500 && status != 408 && status != 429 {
			return err
		}
		sleepContext(jobCtx, delay)
	}
	return errors.New("job expired before result acknowledgement")
}

func inFlightContext(parent context.Context, grace time.Duration) (context.Context, context.CancelFunc) {
	active, cancel := context.WithCancel(context.WithoutCancel(parent))
	if parent.Err() != nil {
		cancel()
		return active, cancel
	}
	go func() {
		select {
		case <-parent.Done():
			sleepContext(active, grace)
			cancel()
		case <-active.Done():
		}
	}()
	return active, cancel
}

func sleepContext(ctx context.Context, duration time.Duration) {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}
