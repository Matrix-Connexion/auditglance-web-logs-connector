package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
)

func inspectLogPath(path string) string {
	if !cleanAbsolutePath(path) {
		return "unsupported"
	}
	root, err := openLogRoot(filepath.Dir(path))
	if err != nil {
		return readinessError(err)
	}
	defer root.Close()
	base := filepath.Base(path)
	info, err := root.Lstat(base)
	if err != nil {
		return readinessError(err)
	}
	file, _, err := openLogFile(root, logCandidate{name: base, info: info})
	if err != nil {
		return readinessError(err)
	}
	file.Close()
	dir, err := root.Open(".")
	if err != nil {
		return readinessError(err)
	}
	defer dir.Close()
	if _, err := dir.ReadDir(1); err != nil && !errors.Is(err, io.EOF) {
		return readinessError(err)
	}
	return "ready"
}

func readinessError(err error) string {
	switch {
	case errors.Is(err, os.ErrNotExist):
		return "missing"
	case errors.Is(err, os.ErrPermission):
		return "permission_denied"
	default:
		return "unsupported"
	}
}
