package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"time"
)

const maxScanRequestBytes = maxConfigBytes + 8192

type scanRequest struct {
	Logs                  []LogSource `json:"logs"`
	Timezone              string      `json:"timezone"`
	Filter                Filter      `json:"filter"`
	RowLimit              int         `json:"rowLimit"`
	VisiblePathPrefixes   []string    `json:"visiblePathPrefixes,omitempty"`
	SensitivePathPrefixes []string    `json:"sensitivePathPrefixes,omitempty"`
}

func scanWithDeadline(parent context.Context, config Config, job Job) []byte {
	request := scanRequest{Logs: config.Logs, Timezone: config.Timezone, Filter: job.Filter, RowLimit: job.rowsRequested(),
		VisiblePathPrefixes: config.VisiblePathPrefixes, SensitivePathPrefixes: config.SensitivePathPrefixes}
	data, reason := runScanProcess(parent, "-scan-worker", request)
	if data != nil {
		return data
	}
	result, _ := encodeResult(unavailableResult(job.Filter, config.Logs, reason))
	return result
}

func runScanProcess(parent context.Context, mode string, request any) ([]byte, string) {
	ctx, cancel := context.WithTimeout(parent, scanDuration)
	defer cancel()
	executable, err := os.Executable()
	if err != nil {
		return nil, "worker_unavailable"
	}
	payload, err := json.Marshal(request)
	if err != nil {
		return nil, "worker_unavailable"
	}
	// A separate process makes the deadline enforceable even if a filesystem read stalls.
	worker := exec.CommandContext(ctx, executable, mode)
	worker.Stdin = bytes.NewReader(payload)
	var output cappedOutput
	worker.Stdout = &output
	if err := worker.Run(); err == nil && output.Len() > 0 {
		return output.Bytes(), ""
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return nil, "deadline"
	}
	return nil, "worker_unavailable"
}

func runScanWorker(input io.Reader, output io.Writer) error {
	data, err := io.ReadAll(io.LimitReader(input, maxScanRequestBytes+1))
	var request scanRequest
	if err != nil || len(data) > maxScanRequestBytes || strictJSON(data, &request) != nil ||
		request.Filter.validate() != nil || request.RowLimit < 1 || request.RowLimit > maxRows {
		return errors.New("invalid local scan request")
	}
	location, err := logsLocation(request.Logs, request.Timezone)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), scanDuration-time.Second)
	defer cancel()
	config := Config{Logs: request.Logs, VisiblePathPrefixes: request.VisiblePathPrefixes, SensitivePathPrefixes: request.SensitivePathPrefixes}
	if err := config.validatePathPrefixes(); err != nil {
		return err
	}
	result := scan(ctx, config, location, request.Filter, request.RowLimit, maxScanBytes)
	wire, err := encodeResult(result)
	if err != nil {
		return err
	}
	_, err = output.Write(wire)
	return err
}

type cappedOutput struct {
	bytes.Buffer
}

func (out *cappedOutput) Write(data []byte) (int, error) {
	if out.Len()+len(data) > maxResultBytes {
		return 0, errors.New("scan worker output exceeds its wire budget")
	}
	return out.Buffer.Write(data)
}
