package main

import (
	"context"
	"errors"
	"io"
	"time"
)

type scopedScanRequest struct {
	Config Config `json:"config"`
	Job    v2Job  `json:"job"`
}

func scanV2WithDeadline(parent context.Context, config Config, job v2Job) []byte {
	local := Config{Version: scopedVersion, Installations: config.Installations, Scopes: config.Scopes, Streams: config.Streams}
	data, reason := runScanProcess(parent, "-scan-worker-v2", scopedScanRequest{Config: local, Job: job})
	if data != nil {
		return data
	}
	result, _ := encodeResult(unavailableV2Result(config, job, reason))
	return result
}

func runV2ScanWorker(input io.Reader, output io.Writer) error {
	data, err := io.ReadAll(io.LimitReader(input, maxScanRequestBytes+1))
	var request scopedScanRequest
	if err != nil || len(data) > maxScanRequestBytes || strictJSON(data, &request) != nil ||
		request.Config.validateV2() != nil ||
		request.Job.validate(request.Config, request.Job.Revision, request.Job.SourceID, time.Now()) != nil {
		return errors.New("invalid scoped local scan request")
	}
	ctx, cancel := context.WithTimeout(context.Background(), scanDuration-time.Second)
	defer cancel()
	result := scanV2(ctx, request.Config, request.Job, maxScanBytes)
	wire, err := encodeResult(result)
	if err != nil {
		return err
	}
	_, err = output.Write(wire)
	return err
}
