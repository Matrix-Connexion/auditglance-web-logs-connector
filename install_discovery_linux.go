package main

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

type wizardLogChoice struct {
	log               DiscoveredLog
	label, kind, mode string
	hosts             []string
}

func (wizard hostWizard) reviewDiscovery(config *Config, report DiscoveryReport) error {
	for _, warning := range report.Diagnostics {
		fmt.Fprintln(wizard.out, warning)
	}
	if len(config.Streams) > 0 && len(report.Installations) > 0 {
		fmt.Fprintln(wizard.out, "Skipping a discovered service keeps its existing log approvals in place.")
	}
	for _, installation := range report.Installations {
		origin, name := installation.Runtime, installation.Unit
		switch origin {
		case "docker-compose", "compose":
			origin = "compose"
			name = installation.ComposeProject + ", service " + installation.ComposeService
		case "docker":
			origin = "docker"
			if installation.Unit != "" {
				name = installation.Unit
			} else if len(installation.ContainerID) >= 12 {
				name = installation.ContainerID[:12]
			}
		}
		displayLabel := fmt.Sprintf("%s (%s)", strings.ToUpper(installation.Server), name)
		label := displayLabel
		stableDockerName := validLabel(displayLabel) && (origin == "compose" && installation.ComposeProject != "" && installation.ComposeService != "" ||
			origin == "docker" && installation.Unit != "")
		if !validLabel(displayLabel) {
			label = strings.ToUpper(installation.Server)
		}
		fmt.Fprintf(wizard.out, "\n%s\n", displayLabel)
		for _, warning := range installation.Diagnostics {
			fmt.Fprintln(wizard.out, warning)
		}
		choices := wizard.discoveredLogChoices(installation.Sites)
		if len(choices) == 0 {
			continue
		}
		review, err := wizard.yes("Choose logs from " + displayLabel + "?")
		if err != nil {
			return err
		}
		if !review {
			continue
		}
		selected, err := wizard.selectDiscoveredLogs(choices)
		if err != nil {
			return err
		}
		for _, choice := range selected {
			found := choice.log
			existing := streamIndexWithEnvelope(config, found.Path, found.Envelope, found.DockerStream)
			approvedLabel := label
			if origin == "compose" && existing >= 0 && hasLegacyComposeApproval(config, config.Streams[existing], installation.Server) {
				approvedLabel = strings.ToUpper(installation.Server)
			}
			installationCount, scopeCount := len(config.Installations), len(config.Scopes)
			installID, err := ensureWizardInstallation(config, approvedLabel, installation.Server, origin)
			if err != nil {
				return err
			}
			scopeID, err := ensureWizardScope(config, installID, choice.label, choice.kind, choice.hosts)
			if err != nil {
				return err
			}
			if existing < 0 && stableDockerName && choice.mode == "installation" && found.Envelope == "docker-json" {
				if previous := missingDockerStream(config, installation, scopeID, found); previous != nil {
					replace, err := wizard.yes("The old Docker log is gone. Update the existing stream to this container's log?")
					if err != nil {
						return err
					}
					if replace {
						previous.Path = found.Path
						previous.Enabled = true
					}
					continue
				}
			}
			zone := ""
			if logNeedsParseZone(found.Format) {
				if existing >= 0 {
					zone = config.Streams[existing].ParseTimezone
				} else {
					zone, err = wizard.parseTimezone()
				}
				if err != nil {
					return err
				}
			}
			if err := addWizardStreamWithEnvelope(config, scopeID, found.Path, found.Format, choice.mode, zone, found.Envelope, found.DockerStream); err != nil {
				config.Installations = config.Installations[:installationCount]
				config.Scopes = config.Scopes[:scopeCount]
				fmt.Fprintln(wizard.out, err)
			}
		}
	}
	return nil
}

func (wizard hostWizard) discoveredLogChoices(sites []DiscoveredSite) []wizardLogChoice {
	var choices []wizardLogChoice
	for _, site := range sites {
		for _, warning := range site.Diagnostics {
			fmt.Fprintln(wizard.out, warning)
		}
		for _, log := range site.Logs {
			if log.Diagnostic != "" {
				fmt.Fprintln(wizard.out, log.Diagnostic)
				continue
			}
			if log.Path == "" {
				continue
			}
			choice := wizardLogChoice{log: log, label: site.Name, kind: "site"}
			var hosts []string
			switch log.Scope {
			case "dedicated":
				choice.mode, hosts = "dedicated", site.Hosts
			case "host-aware":
				choice.mode, hosts = "host", log.Hostnames
			case "server-wide":
				choice.mode, choice.kind, choice.label = "installation", "installation", "Installation logs"
			default:
				continue
			}
			if choice.kind == "site" {
				choice.hosts = canonicalWizardHosts(hosts)
				if len(choice.hosts) == 0 || len(choice.hosts) != len(hosts) || len(choice.hosts) > maxHostsPerSite {
					fmt.Fprintln(wizard.out, "Automatic site approval requires a supported log and exact site hostnames.")
					continue
				}
				if !validLabel(choice.label) {
					choice.label = "Site logs"
				}
			}
			choices = append(choices, choice)
		}
	}
	return choices
}

func (wizard hostWizard) selectDiscoveredLogs(choices []wizardLogChoice) ([]wizardLogChoice, error) {
	for index, choice := range choices {
		label := choice.label
		if choice.mode == "installation" {
			label += " (all sites writing to this log)"
		} else if len(choice.hosts) > 1 || choice.hosts[0] != choice.label {
			label += " (" + strings.Join(choice.hosts, ", ") + ")"
		}
		log := choice.log
		location := log.Path
		if log.Envelope == "docker-json" {
			location = fmt.Sprintf("Docker %s (%s)", log.DockerStream, log.Path)
		}
		fmt.Fprintf(wizard.out, "  %d. %s / %s from %s\n", index+1, label, log.Format, location)
	}
	for {
		answer, err := wizard.ask("Enter the numbers of the logs to approve, separated by commas, or press Enter to skip: ")
		if err != nil || answer == "" {
			return nil, err
		}
		selection, err := parseDiscoveredLogSelection(answer, choices)
		if err == nil {
			return selection, nil
		}
		fmt.Fprintln(wizard.out, err)
	}
}

func parseDiscoveredLogSelection(answer string, choices []wizardLogChoice) ([]wizardLogChoice, error) {
	var selected []wizardLogChoice
	seen := make(map[int]bool)
	modes := make(map[[3]string]string)
	for _, part := range strings.Split(answer, ",") {
		number, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil || number < 1 || number > len(choices) || seen[number] {
			return nil, errors.New("Enter distinct numbers shown in the list.")
		}
		choice := choices[number-1]
		key := [3]string{choice.log.Path, choice.log.Envelope, choice.log.DockerStream}
		if mode, ok := modes[key]; ok && mode != choice.mode {
			return nil, errors.New("For a shared log, choose specific sites or Installation logs.")
		}
		seen[number], modes[key] = true, choice.mode
		selected = append(selected, choice)
	}
	return selected, nil
}

func hasLegacyComposeApproval(config *Config, stream V2Stream, server string) bool {
	for _, installation := range config.Installations {
		if installation.Origin != "compose" || installation.Server != server || installation.Label != strings.ToUpper(server) {
			continue
		}
		if slices.ContainsFunc(config.Scopes, func(scope V2Scope) bool {
			return scope.InstallationID == installation.ID && slices.Contains(stream.ScopeIDs, scope.ID)
		}) {
			return true
		}
	}
	return false
}

func missingDockerStream(config *Config, installation DiscoveredInstallation, scopeID string, found DiscoveredLog) *V2Stream {
	for _, site := range installation.Sites {
		for _, other := range site.Logs {
			if other.Scope == found.Scope && other.Format == found.Format && other.Envelope == found.Envelope &&
				other.DockerStream == found.DockerStream && other.Path != found.Path {
				return nil // More than one container could be replacing the old one.
			}
		}
	}
	var previous *V2Stream
	for index := range config.Streams {
		stream := &config.Streams[index]
		if stream.Mode != "installation" || stream.Format != found.Format || stream.Envelope != found.Envelope ||
			stream.DockerStream != found.DockerStream || !slices.Contains(stream.ScopeIDs, scopeID) || inspectLogPath(stream.Path) != "missing" {
			continue
		}
		if previous != nil {
			return nil
		}
		previous = stream
	}
	return previous
}

func (wizard hostWizard) addManualLog(config *Config) error {
	path, err := wizard.ask("Absolute path of the local regular log file: ")
	if err != nil {
		return err
	}
	if !cleanAbsolutePath(path) || inspectLogPath(path) != "ready" {
		fmt.Fprintln(wizard.out, "Enter an existing regular local file using its real absolute path.")
		return nil
	}
	envelope, dockerStream := "", ""
	docker, err := wizard.yes("Is this a Docker json-file log (typically ends in -json.log)?")
	if err != nil {
		return err
	}
	if docker {
		envelope = "docker-json"
		for dockerStream != "stdout" && dockerStream != "stderr" {
			dockerStream, err = wizard.ask("Docker output to read (stdout for access, stderr for errors): ")
			if err != nil {
				return err
			}
			if dockerStream != "stdout" && dockerStream != "stderr" {
				fmt.Fprintln(wizard.out, "Enter stdout or stderr.")
			}
		}
	}
	if slices.ContainsFunc(config.Streams, func(stream V2Stream) bool {
		return stream.Path == path && (stream.Envelope != envelope || stream.DockerStream == "" || stream.DockerStream == dockerStream)
	}) {
		fmt.Fprintln(wizard.out, "This log is already configured. Review its settings under Existing log streams.")
		return nil
	}
	format, err := wizard.ask("Log format (caddy-access, caddy-error, nginx-access, nginx-error, nginx-vhost-access, apache-access, apache-error, apache-vhost-access, auth-jsonl): ")
	if err != nil {
		return err
	}
	var server string
	switch format {
	case "caddy-access", "caddy-error":
		server = "caddy"
	case "nginx-access", "nginx-error", "nginx-vhost-access":
		server = "nginx"
	case "apache-access", "apache-error", "apache-vhost-access":
		server = "apache"
	case "auth-jsonl":
		server, err = wizard.ask("Web server for this sign-in stream (caddy, nginx, apache): ")
		if err != nil {
			return err
		}
	default:
		fmt.Fprintln(wizard.out, "Choose one of the supported log formats.")
		return nil
	}
	if server != "caddy" && server != "nginx" && server != "apache" {
		fmt.Fprintln(wizard.out, "Choose caddy, nginx, or apache.")
		return nil
	}
	installLabel, err := wizard.ask("Installation display name to show in AuditGlance: ")
	if err != nil {
		return err
	}
	if !validLabel(installLabel) {
		fmt.Fprintln(wizard.out, "Enter a display name of 1–100 characters.")
		return nil
	}
	site, err := wizard.yes("Does this file contain only one approved site's records?")
	if err != nil {
		return err
	}
	mode, kind, label, hosts := "installation", "installation", "Installation logs", []string(nil)
	if site {
		mode, kind = "dedicated", "site"
		label, err = wizard.ask("Site display name to show in AuditGlance: ")
		if err != nil {
			return err
		}
		if !validLabel(label) {
			fmt.Fprintln(wizard.out, "Enter a site display name of 1–100 characters.")
			return nil
		}
		names, err := wizard.ask("Optional exact site hostnames, separated by commas: ")
		if err != nil {
			return err
		}
		values := commaWords(names)
		hosts = canonicalWizardHosts(values)
		if len(hosts) != len(values) {
			fmt.Fprintln(wizard.out, "Each site hostname must be unique and exact.")
			return nil
		}
	}
	zone := ""
	if logNeedsParseZone(format) {
		zone, err = wizard.parseTimezone()
		if err != nil {
			return err
		}
	}
	installID, err := ensureWizardInstallation(config, installLabel, server, "manual")
	if err != nil {
		return err
	}
	scopeID, err := ensureWizardScope(config, installID, label, kind, hosts)
	if err != nil {
		return err
	}
	return addWizardStreamWithEnvelope(config, scopeID, path, format, mode, zone, envelope, dockerStream)
}

func canonicalWizardHosts(hosts []string) []string {
	var result []string
	for _, value := range hosts {
		if host := normalizeV2Host(value); host != "" && !slices.Contains(result, host) {
			result = append(result, host)
		}
	}
	slices.Sort(result)
	return result
}

func ensureWizardInstallation(config *Config, label, server, origin string) (string, error) {
	for _, installed := range config.Installations {
		if installed.Label == label && installed.Server == server && installed.Origin == origin {
			return installed.ID, nil
		}
	}
	id, err := newConfigUUID()
	if err != nil {
		return "", err
	}
	config.Installations = append(config.Installations, V2Installation{ID: id, Label: label, Server: server, Origin: origin})
	return id, nil
}

func ensureWizardScope(config *Config, installID, label, kind string, hosts []string) (string, error) {
	for _, scope := range config.Scopes {
		if scope.InstallationID == installID && scope.Label == label && scope.Kind == kind && slices.Equal(canonicalWizardHosts(scope.Hosts), hosts) {
			return scope.ID, nil
		}
	}
	id, err := newConfigUUID()
	if err != nil {
		return "", err
	}
	config.Scopes = append(config.Scopes, V2Scope{
		ID:                  id,
		InstallationID:      installID,
		Label:               label,
		Kind:                kind,
		Hosts:               hosts,
		VisiblePathPrefixes: []string{"/"},
	})
	return id, nil
}

func streamIndexWithEnvelope(config *Config, path, envelope, dockerStream string) int {
	for index, stream := range config.Streams {
		if stream.Path == path && stream.Envelope == envelope && stream.DockerStream == dockerStream {
			return index
		}
	}
	return -1
}

func addWizardStreamWithEnvelope(config *Config, scopeID, path, format, mode, zone, envelope, dockerStream string) error {
	if index := streamIndexWithEnvelope(config, path, envelope, dockerStream); index >= 0 {
		stream := &config.Streams[index]
		if stream.Format != format || stream.Mode != mode {
			return errors.New("This physical file is already approved using different attribution. Keep one stream per physical log.")
		}
		if slices.Contains(stream.ScopeIDs, scopeID) && (stream.Enabled || mode != "host") {
			stream.Enabled = true
			return nil
		}
		if mode != "host" {
			return errors.New("This physical file is already associated with a different scope. Keep it installation-wide unless the log has structured site attribution.")
		}
		scopeMap := make(map[string]V2Scope, len(config.Scopes))
		installMap := make(map[string]V2Installation, len(config.Installations))
		for _, scope := range config.Scopes {
			scopeMap[scope.ID] = scope
		}
		for _, install := range config.Installations {
			installMap[install.ID] = install
		}
		proposed := *stream
		if stream.Enabled {
			proposed.ScopeIDs = append(slices.Clone(stream.ScopeIDs), scopeID)
		} else {
			proposed.ScopeIDs = []string{scopeID}
		}
		if err := proposed.validate(scopeMap, installMap); err != nil {
			return err
		}
		proposed.Enabled = true
		*stream = proposed
		return nil
	}
	id, err := newConfigUUID()
	if err != nil {
		return err
	}
	config.Streams = append(config.Streams, V2Stream{
		ID: id, Label: format, Path: path, Format: format,
		Mode: mode, ScopeIDs: []string{scopeID}, Enabled: true,
		ParseTimezone: zone, Envelope: envelope, DockerStream: dockerStream,
	})
	return nil
}
