package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"time"
)

type scopedScanRequest struct {
	Config Config `json:"config"`
	Job    v2Job  `json:"job"`
}

func scanV2WithDeadline(parent context.Context, config Config, job v2Job) []byte {
	if job.Page != nil {
		wire, _ := json.Marshal(continuedInvestigationPage(config.StateDir, config, job, time.Now()))
		return wire
	}
	local := Config{Version: scopedVersion, Installations: config.Installations, Scopes: config.Scopes, Streams: config.Streams}
	data, reason := runScanProcess(parent, "-scan-worker-v2", scopedScanRequest{Config: local, Job: job})
	if data != nil {
		if job.InvestigateUntil == nil {
			return data
		}
		var full v2Result
		if strictJSON(data, &full) == nil {
			page := firstInvestigationPage(config.StateDir, job, full, time.Now())
			wire, _ := json.Marshal(page)
			return wire
		}
		reason = "worker_unavailable"
	}
	result, _ := encodeResult(unavailableV2Result(config, job, reason))
	return result
}

func runV2ScanWorker(input io.Reader, output io.Writer) error {
	data, err := io.ReadAll(io.LimitReader(input, maxScanRequestBytes+1))
	var request scopedScanRequest
	if err != nil || len(data) > maxScanRequestBytes || strictJSON(data, &request) != nil ||
		request.Job.Page != nil || request.Config.validateV2() != nil ||
		request.Job.validate(request.Config, request.Job.Revision, request.Job.SourceID, time.Now()) != nil {
		return errors.New("invalid scoped local scan request")
	}
	ctx, cancel := context.WithTimeout(context.Background(), scanDuration-time.Second)
	defer cancel()
	result := scanV2(ctx, request.Config, request.Job, maxScanBytes)
	var wire []byte
	if request.Job.InvestigateUntil != nil {
		// This is the private worker pipe. Its parent retains the snapshot and
		// builds the smaller page for the public result endpoint.
		wire, err = json.Marshal(result)
	} else {
		wire, err = encodeResult(result)
	}
	if err != nil {
		return err
	}
	_, err = output.Write(wire)
	return err
}
