package main

import (
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata"
	"unicode"
	"unicode/utf16"
)

const (
	scopedVersion   = 2
	maxV2Installs   = 32
	maxV2Scopes     = 64
	maxV2Streams    = 32
	maxHostsPerSite = 32
)

var dnsLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

type V2Installation struct {
	ID     string `json:"id"`
	Label  string `json:"label"`
	Server string `json:"server"`
	Origin string `json:"origin"`
}

type V2Scope struct {
	ID                    string   `json:"id"`
	InstallationID        string   `json:"installationId"`
	Label                 string   `json:"label"`
	Kind                  string   `json:"kind"`
	Hosts                 []string `json:"hosts,omitempty"`
	VisiblePathPrefixes   []string `json:"visiblePathPrefixes,omitempty"`
	SensitivePathPrefixes []string `json:"sensitivePathPrefixes,omitempty"`
	VisibleQueryKeys      []string `json:"visibleQueryKeys,omitempty"`
	DailyTraffic          bool     `json:"dailyTraffic,omitempty"`
}

func (scope V2Scope) pathPolicy() pathPolicy {
	return pathPolicy{visible: scope.VisiblePathPrefixes, sensitive: scope.SensitivePathPrefixes}
}

type V2Stream struct {
	ID            string   `json:"id"`
	Label         string   `json:"label"`
	Path          string   `json:"path"`
	Format        string   `json:"format"`
	Mode          string   `json:"mode"`
	ScopeIDs      []string `json:"scopeIds"`
	Enabled       bool     `json:"enabled"`
	ParseTimezone string   `json:"parseTimezone,omitempty"`
	Envelope      string   `json:"envelope,omitempty"`
	DockerStream  string   `json:"dockerStream,omitempty"`
}

func (stream V2Stream) kind() string {
	if stream.Format == "service-jsonl" {
		return "service"
	}
	if stream.Format == "auth-jsonl" {
		return "auth"
	}
	if strings.HasSuffix(stream.Format, "-error") {
		return "error"
	}
	return "access"
}

func (config Config) validateV2() error {
	if config.Version != scopedVersion || len(config.Logs) != 0 || config.Timezone != "" ||
		len(config.VisiblePathPrefixes) != 0 || len(config.SensitivePathPrefixes) != 0 {
		return errors.New("scoped config requires version 2 and per-scope path policies")
	}
	if len(config.Installations) > maxV2Installs || len(config.Scopes) > maxV2Scopes || len(config.Streams) > maxV2Streams {
		return errors.New("scoped config exceeds installation, scope, or physical stream limits")
	}
	installations := make(map[string]V2Installation, len(config.Installations))
	for _, install := range config.Installations {
		if !idPattern.MatchString(install.ID) || installations[install.ID].ID != "" || !validLabel(install.Label) {
			return errors.New("invalid or duplicate installation identity")
		}
		if install.Server != "caddy" && install.Server != "nginx" && install.Server != "apache" {
			return errors.New("invalid installation server")
		}
		if install.Origin != "systemd" && install.Origin != "compose" && install.Origin != "docker" && install.Origin != "manual" {
			return errors.New("invalid installation origin")
		}
		installations[install.ID] = install
	}
	scopes := make(map[string]V2Scope, len(config.Scopes))
	for _, scope := range config.Scopes {
		if !idPattern.MatchString(scope.ID) || scopes[scope.ID].ID != "" ||
			installations[scope.InstallationID].ID == "" || !validLabel(scope.Label) {
			return errors.New("invalid or duplicate scope identity")
		}
		if scope.Kind != "site" && scope.Kind != "installation" {
			return errors.New("invalid scope kind")
		}
		if scope.DailyTraffic && scope.Kind != "site" {
			return errors.New("daily traffic requires a site scope")
		}
		if len(scope.Hosts) > maxHostsPerSite || (scope.Kind == "installation" && len(scope.Hosts) != 0) {
			return errors.New("invalid scope host list")
		}
		hosts := make(map[string]bool, len(scope.Hosts))
		for _, host := range scope.Hosts {
			if host == "" || normalizeV2Host(host) != host || hosts[host] {
				return errors.New("configured hosts must be unique canonical exact hostnames or addresses")
			}
			hosts[host] = true
		}
		policy := Config{VisiblePathPrefixes: scope.VisiblePathPrefixes, SensitivePathPrefixes: scope.SensitivePathPrefixes}
		if err := policy.validatePathPrefixes(); err != nil {
			return err
		}
		if err := scope.validateVisibleQueryKeys(); err != nil {
			return err
		}
		scopes[scope.ID] = scope
	}
	ids := make(map[string]bool, len(config.Streams))
	paths := make(map[string]string, len(config.Streams))
	pathStreams := make(map[string]bool, len(config.Streams))
	for _, stream := range config.Streams {
		if stream.Envelope != "" && stream.Envelope != "docker-json" {
			return errors.New("unsupported stream log envelope")
		}
		if stream.Envelope == "docker-json" {
			if stream.DockerStream != "" && stream.DockerStream != "stdout" && stream.DockerStream != "stderr" {
				return errors.New("docker-json stream filter must be stdout, stderr, or empty")
			}
		} else if stream.DockerStream != "" {
			return errors.New("dockerStream requires envelope docker-json")
		}
		streamKey := stream.Path + "\x00" + stream.Envelope + "\x00" + stream.DockerStream
		if !idPattern.MatchString(stream.ID) || ids[stream.ID] || !validLabel(stream.Label) ||
			!cleanAbsolutePath(stream.Path) || pathStreams[streamKey] {
			return errors.New("invalid or duplicate stream identity or physical path")
		}
		if priorEnv, exists := paths[stream.Path]; exists {
			if priorEnv != "docker-json" || stream.Envelope != "docker-json" || stream.DockerStream == "" {
				return errors.New("invalid or duplicate stream identity or physical path")
			}
		}
		for otherPath := range paths {
			if otherPath == stream.Path {
				continue
			}
			if filepath.Dir(otherPath) == filepath.Dir(stream.Path) {
				left, right := filepath.Base(otherPath), filepath.Base(stream.Path)
				if isRotation(left, right) || isRotation(right, left) {
					return errors.New("configured stream paths overlap a rotation schedule")
				}
			}
		}
		if err := stream.validate(scopes, installations); err != nil {
			return err
		}
		ids[stream.ID], paths[stream.Path], pathStreams[streamKey] = true, stream.Envelope, true
	}
	return nil
}

func (stream V2Stream) validate(scopes map[string]V2Scope, installs map[string]V2Installation) error {
	if len(stream.ScopeIDs) == 0 || len(stream.ScopeIDs) > maxV2Scopes {
		return errors.New("stream requires at least one and no more than 64 scopes")
	}
	seen, hosts := make(map[string]bool), make(map[string]bool)
	installation := ""
	for _, id := range stream.ScopeIDs {
		scope, exists := scopes[id]
		if !exists || seen[id] || (installation != "" && installation != scope.InstallationID) {
			return errors.New("stream scopes must be unique and belong to the same installation")
		}
		seen[id], installation = true, scope.InstallationID
		switch stream.Mode {
		case "dedicated":
			if scope.Kind != "site" || len(stream.ScopeIDs) != 1 {
				return errors.New("dedicated stream requires exactly one site scope")
			}
		case "host":
			if scope.Kind != "site" || len(scope.Hosts) == 0 {
				return errors.New("host stream requires site scopes with exact approved hosts")
			}
			for _, hostname := range scope.Hosts {
				if hosts[hostname] {
					return errors.New("shared stream has conflicting host assignments")
				}
				hosts[hostname] = true
			}
		case "installation":
			if scope.Kind != "installation" || len(stream.ScopeIDs) != 1 {
				return errors.New("installation stream requires exactly one installation scope")
			}
		default:
			return errors.New("invalid stream attribution mode")
		}
	}
	switch stream.Format {
	case "caddy-access", "caddy-error", "nginx-access", "nginx-error", "nginx-vhost-access",
		"apache-access", "apache-error", "apache-vhost-access", "auth-jsonl", "service-jsonl":
	default:
		return errors.New("unsupported scoped stream log format")
	}
	if stream.Format == "service-jsonl" && (stream.Mode != "installation" || stream.Envelope != "") {
		return errors.New("service events require a dedicated installation-scoped JSONL file")
	}
	if prefix, _, _ := strings.Cut(stream.Format, "-"); prefix != "auth" && prefix != "service" && prefix != installs[installation].Server {
		return errors.New("stream format conflicts with its installation server")
	}
	if stream.Mode == "host" {
		switch stream.Format {
		case "caddy-access", "caddy-error", "nginx-vhost-access", "apache-vhost-access":
		default:
			return errors.New("stream format has no structured host attribution")
		}
	}
	if stream.Format == "nginx-error" || stream.Format == "apache-error" {
		if stream.ParseTimezone == "" || stream.ParseTimezone == "Local" {
			return errors.New("time-zone-less error streams require an explicit IANA parse timezone")
		}
		if _, err := time.LoadLocation(stream.ParseTimezone); err != nil {
			return errors.New("invalid stream parse timezone")
		}
	} else if stream.ParseTimezone != "" {
		return errors.New("parse timezone applies only to time-zone-less error streams")
	}
	return nil
}

func normalizeV2Host(value string) string {
	if value == "" || len(value) > 260 || strings.ContainsAny(value, "\x00\r\n\t /\\@?#%") {
		return ""
	}
	if host, port, err := net.SplitHostPort(value); err == nil {
		if port == "" || len(port) > 5 {
			return ""
		}
		if number, err := strconv.ParseUint(port, 10, 16); err != nil || number == 0 {
			return ""
		}
		value = host
	} else if strings.HasPrefix(value, "[") && strings.HasSuffix(value, "]") {
		value = value[1 : len(value)-1]
	}
	if ip, err := netip.ParseAddr(value); err == nil && ip.Zone() == "" {
		return ip.Unmap().String()
	}
	hostname := strings.ToLower(strings.TrimSuffix(value, "."))
	if len(hostname) == 0 || len(hostname) > 253 {
		return ""
	}
	for _, label := range strings.Split(hostname, ".") {
		if !dnsLabel.MatchString(label) {
			return ""
		}
	}
	return hostname
}

func validLabel(label string) bool {
	return label != "" && len(utf16.Encode([]rune(label))) <= 100 && label == strings.TrimSpace(label) &&
		!strings.ContainsAny(label, "/\\") &&
		strings.IndexFunc(label, func(character rune) bool { return unicode.Is(unicode.C, character) }) < 0
}

func newConfigUUID() (string, error) {
	var bytes [16]byte
	if _, err := rand.Read(bytes[:]); err != nil {
		return "", err
	}
	bytes[6] = (bytes[6] & 0x0f) | 0x40
	bytes[8] = (bytes[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", bytes[:4], bytes[4:6], bytes[6:8], bytes[8:10], bytes[10:]), nil
}
