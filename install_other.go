//go:build !linux

package main

import (
	"errors"
	"io"
)

func runHostCommand(args []string, input io.Reader, output, diagnostic io.Writer) (bool, error) {
	if hostCommonCommand(args, output) {
		return true, nil
	}
	if len(args) != 0 {
		switch args[0] {
		case "install", "configure", "doctor", "export-service-journal", "_inspect-config", "_verify-runtime":
			return true, errors.New("connector host setup requires Linux with systemd")
		}
	}
	return false, nil
}
