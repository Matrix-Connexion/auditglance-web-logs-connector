package main

import (
	"crypto/x509"
	"errors"
	"io"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var safePrefixPattern = regexp.MustCompile(`^/[A-Za-z0-9 _~.+/-]*$`)

const maxConfigBytes = 64 << 10

type Config struct {
	Version               int              `json:"version,omitempty"`
	Installations         []V2Installation `json:"installations,omitempty"`
	Scopes                []V2Scope        `json:"scopes,omitempty"`
	Streams               []V2Stream       `json:"streams,omitempty"`
	APIBase               string           `json:"apiBase"`
	ConnectorBase         string           `json:"connectorBase"`
	StateDir              string           `json:"stateDir"`
	CAFile                string           `json:"caFile,omitempty"`
	Timezone              string           `json:"timezone,omitempty"`
	Logs                  []LogSource      `json:"logs,omitempty"`
	VisiblePathPrefixes   []string         `json:"visiblePathPrefixes,omitempty"`
	SensitivePathPrefixes []string         `json:"sensitivePathPrefixes,omitempty"`
}

func loadConfig(configPath string) (Config, error) {
	var config Config
	file, err := os.Open(configPath)
	if err != nil {
		return config, errors.New("cannot open connector config")
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxConfigBytes+1))
	if err != nil || len(data) > maxConfigBytes || strictJSON(data, &config) != nil {
		return config, errors.New("invalid connector JSON config")
	}
	for _, base := range []*string{&config.APIBase, &config.ConnectorBase} {
		parsed, err := url.Parse(*base)
		if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil ||
			parsed.ForceQuery || parsed.RawQuery != "" || strings.Contains(*base, "#") ||
			(parsed.EscapedPath() != "" && parsed.EscapedPath() != "/") {
			return config, errors.New("connector endpoints must be HTTPS origins")
		}
		*base = strings.TrimSuffix(*base, "/")
	}
	if !cleanAbsolutePath(config.StateDir) || (config.CAFile != "" && !cleanAbsolutePath(config.CAFile)) {
		return config, errors.New("state directory and optional CA file must use clean absolute paths")
	}
	if config.Version == scopedVersion {
		return config, config.validateV2()
	}
	if (config.Version != 0 && config.Version != protocolVersion) ||
		config.Installations != nil || config.Scopes != nil || config.Streams != nil {
		return config, errors.New("unsupported connector config version")
	}
	if config.Timezone == "" {
		config.Timezone = "UTC"
	}
	_, err = logsLocation(config.Logs, config.Timezone)
	if err == nil {
		err = config.validatePathPrefixes()
	}
	return config, err
}

func cleanAbsolutePath(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && path != "/" &&
		!strings.ContainsAny(path, "\x00\r\n")
}

func logsLocation(logs []LogSource, timezone string) (*time.Location, error) {
	if len(logs) == 0 || len(logs) > 32 {
		return nil, errors.New("configure between 1 and 32 log files")
	}
	paths := make(map[string]bool, len(logs))
	for _, source := range logs {
		if !cleanAbsolutePath(source.Path) || paths[source.Path] {
			return nil, errors.New("log paths must be unique, clean, and absolute")
		}
		paths[source.Path] = true
		switch source.Format {
		case "caddy-access", "caddy-error", "nginx-access", "nginx-error", "apache-access", "apache-error", "auth-jsonl":
		default:
			return nil, errors.New("unsupported log format")
		}
	}
	location, err := time.LoadLocation(timezone)
	if err != nil {
		return nil, errors.New("invalid log timezone")
	}
	return location, nil
}

func (config Config) validatePathPrefixes() error {
	for _, prefixes := range [][]string{config.VisiblePathPrefixes, config.SensitivePathPrefixes} {
		if len(prefixes) > 128 {
			return errors.New("too many configured request path prefixes")
		}
		for _, prefix := range prefixes {
			if len(prefix) > 512 || !safePrefixPattern.MatchString(prefix) || path.Clean(prefix) != prefix {
				return errors.New("configured path prefixes must be clean, decoded request paths")
			}
		}
	}
	return nil
}

type pathPolicy struct {
	visible   []string
	sensitive []string
}

func (policy pathPolicy) permits(value string) bool {
	if value == "" || len(policy.visible) == 0 {
		return false
	}
	decoded, err := url.PathUnescape(value)
	if err != nil {
		return false
	}
	folded := strings.ToLower(decoded)
	for _, prefix := range policy.sensitive {
		if matchesPathPrefix(folded, strings.ToLower(prefix)) {
			return false
		}
	}
	for _, prefix := range policy.visible {
		if matchesPathPrefix(decoded, prefix) {
			return true
		}
	}
	return false
}

func matchesPathPrefix(value string, prefix string) bool {
	return prefix == "/" || value == prefix || strings.HasPrefix(value, prefix+"/")
}

func trustedRoots(path string) (*x509.CertPool, error) {
	if path == "" {
		return nil, nil
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, errors.New("cannot read configured TLS CA")
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, (1<<20)+1))
	roots := x509.NewCertPool()
	if err != nil || len(data) > 1<<20 || !roots.AppendCertsFromPEM(data) {
		return nil, errors.New("invalid configured TLS CA")
	}
	return roots, nil
}
