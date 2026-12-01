package main

import (
	"bufio"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const hostCAPath = hostConfigDir + "/ca.pem"

type hostWizard struct {
	input *bufio.Reader
	out   io.Writer
}

func (wizard hostWizard) ask(prompt string) (string, error) {
	fmt.Fprint(wizard.out, prompt)
	answer, err := wizard.input.ReadSlice('\n')
	if err != nil {
		return "", errors.New("connector setup needs a complete interactive response")
	}
	return strings.TrimSpace(string(answer)), nil
}

func (wizard hostWizard) yes(prompt string) (bool, error) {
	for {
		answer, err := wizard.ask(prompt + " [y/N] ")
		if err != nil {
			return false, err
		}
		switch strings.ToLower(answer) {
		case "y", "yes":
			return true, nil
		case "n", "no", "":
			return false, nil
		}
		fmt.Fprintln(wizard.out, "Enter y or n.")
	}
}

func (wizard hostWizard) yesDefault(prompt string) (bool, error) {
	for {
		answer, err := wizard.ask(prompt + " [Y/n] ")
		if err != nil {
			return false, err
		}
		switch strings.ToLower(answer) {
		case "y", "yes", "":
			return true, nil
		case "n", "no":
			return false, nil
		}
		fmt.Fprintln(wizard.out, "Enter y or n.")
	}
}

func installInteractive(input io.Reader, output, diagnostic io.Writer, apiBase, connectorBase, caPath string) error {
	lock, err := installerLock()
	if err != nil {
		return err
	}
	defer lock.Close()
	if _, err := os.Lstat(hostConfigPath); err == nil {
		return errors.New("connector is already configured. Run sudo auditglance-connector configure")
	} else if !errors.Is(err, os.ErrNotExist) {
		return errors.New("cannot inspect connector config")
	}
	for _, origin := range []string{apiBase, connectorBase} {
		parsed, err := url.Parse(origin)
		if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil ||
			parsed.ForceQuery || parsed.RawQuery != "" || strings.Contains(origin, "#") ||
			(parsed.EscapedPath() != "" && parsed.EscapedPath() != "/") {
			return errors.New("connector endpoints must be HTTPS origins")
		}
	}
	config := Config{Version: 2, APIBase: strings.TrimSuffix(apiBase, "/"), ConnectorBase: strings.TrimSuffix(connectorBase, "/"), StateDir: hostStateDir}
	additions := []hostFile{{path: hostUnitPath, data: hostServiceUnit, mode: 0644}}
	if caPath != "" {
		if !cleanAbsolutePath(caPath) {
			return errors.New("CA certificate must be an absolute regular file path")
		}
		data, _, err := readHostFile(caPath, 1<<20)
		if err != nil || !x509.NewCertPool().AppendCertsFromPEM(data) {
			return errors.New("cannot read the configured PEM CA certificate")
		}
		config.CAFile = hostCAPath
		additions = append(additions, hostFile{path: hostCAPath, data: data, mode: 0644})
	}
	executable, err := os.Executable()
	if err != nil {
		return errors.New("cannot locate the current connector binary")
	}
	executable, err = filepath.EvalSymlinks(executable)
	if err != nil {
		return errors.New("cannot resolve the current connector binary")
	}
	binary, _, err := readHostFile(executable, 64<<20)
	if err != nil {
		return errors.New("cannot read the current connector binary")
	}
	additions = append(additions, hostFile{path: hostBinary, data: binary, mode: 0755})
	wizard := hostWizard{input: bufio.NewReaderSize(input, 4096), out: output}
	if err := wizard.edit(&config); err != nil {
		return err
	}
	return applyHostConfiguration(config, additions, true, func() ([]byte, error) { return readHostEnrollmentToken(output) }, wizard.yesDefault, output, diagnostic)
}

func configureHost(input io.Reader, output, diagnostic io.Writer, approvedFile string) error {
	lock, err := installerLock()
	if err != nil {
		return err
	}
	defer lock.Close()
	current, err := loadConfig(hostConfigPath)
	if err != nil {
		return errors.New("no usable installed connector config. Run the connector install command first")
	}
	var next Config
	var confirmACL func(string) (bool, error)
	if approvedFile != "" {
		if !cleanAbsolutePath(approvedFile) {
			return errors.New("configure --file requires an absolute local JSON path")
		}
		data, _, err := readHostFile(approvedFile, maxConfigBytes)
		if err != nil || strictJSON(data, &next) != nil {
			return errors.New("cannot read the approved v2 JSON file")
		}
		next.APIBase = strings.TrimSuffix(next.APIBase, "/")
		next.ConnectorBase = strings.TrimSuffix(next.ConnectorBase, "/")
		if next.Version != 2 || next.StateDir != hostStateDir ||
			next.APIBase != current.APIBase || next.ConnectorBase != current.ConnectorBase || next.CAFile != current.CAFile {
			return errors.New("approved v2 configuration must preserve the installed origins, CA and state location")
		}
	} else {
		next = current
		wizard := hostWizard{input: bufio.NewReaderSize(input, 4096), out: output}
		if err := wizard.edit(&next); err != nil {
			return err
		}
		confirmACL = wizard.yesDefault
	}
	return applyHostConfiguration(next, nil, false, nil, confirmACL, output, diagnostic)
}

func doctorHost(output io.Writer) error {
	if _, _, err := hostServiceAccount(false); err != nil {
		return err
	}
	config, err := loadConfig(hostConfigPath)
	if err != nil {
		return err
	}
	_, mounts, err := projectApprovedConfig(config)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	fmt.Fprintln(output, "Checking log readiness as", hostUser, "in the connector sandbox.")
	if err := runHostProbe(ctx, mounts, hostRuntimeConfig, true, output); err != nil {
		printReadRemediation(config, output)
		fmt.Fprintln(output, "Connector journal:", hostJournal)
		return errors.New("one or more connector checks failed")
	}
	if hostCommand(ctx, "systemctl", "is-active", "--quiet", hostUnit) != nil {
		fmt.Fprintln(output, "Connector journal:", hostJournal)
		return errors.New("connector service is not active")
	}
	fmt.Fprintln(output, "Connector service is active.")
	fmt.Fprintln(output, "Connector journal:", hostJournal)
	return nil
}

func (wizard hostWizard) edit(config *Config) error {
	config.Version = 2
	if len(config.Streams) != 0 {
		fmt.Fprintln(wizard.out, "Existing log streams")
		for index := range config.Streams {
			stream := &config.Streams[index]
			state := "disabled"
			if stream.Enabled {
				state = "enabled"
			}
			fmt.Fprintf(wizard.out, "%d. %s (%s)\n", index+1, stream.Label, state)
			change, err := wizard.yes("Change this stream's enable state?")
			if err != nil {
				return err
			}
			if change {
				stream.Enabled = !stream.Enabled
			}
			if stream.Enabled && stream.Mode == "host" {
				if err := wizard.selectSharedSites(config, stream); err != nil {
					return err
				}
			}
			if stream.Enabled && logNeedsParseZone(stream.Format) {
				change, err := wizard.yes("Change how this file's timestamps are interpreted?")
				if err != nil {
					return err
				}
				if change {
					stream.ParseTimezone, err = wizard.parseTimezone()
					if err != nil {
						return err
					}
				}
			}
		}
	}
	discover, err := wizard.yesDefault("Discover Caddy, Nginx, and Apache logs (systemd & Docker)?")
	if err != nil {
		return err
	}
	if discover {
		ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
		report, err := discoverHost(ctx)
		cancel()
		if err != nil {
			fmt.Fprintln(wizard.out, "Automatic discovery could not finish. You can still add local files manually.")
		}
		if err := wizard.reviewDiscovery(config, report); err != nil {
			return err
		}
	}
	for {
		add, err := wizard.yes("Add a local log file manually?")
		if err != nil {
			return err
		}
		if !add {
			break
		}
		if err := wizard.addManualLog(config); err != nil {
			return err
		}
	}
	for index := range config.Scopes {
		scope := &config.Scopes[index]
		currentPolicy := "hidden"
		if len(scope.VisiblePathPrefixes) != 0 {
			currentPolicy = strings.Join(scope.VisiblePathPrefixes, ", ")
		}
		fmt.Fprintf(wizard.out, "Path visibility for %s (%s): %s\n", scope.Label, scope.Kind, currentPolicy)
		if len(scope.VisibleQueryKeys) != 0 {
			fmt.Fprintf(wizard.out, "Approved query keys for manual case evidence: %s\n", strings.Join(scope.VisibleQueryKeys, ", "))
		}
		change, err := wizard.yes("Customize path visibility policy?")
		if err != nil {
			return err
		}
		if change {
			visible, err := wizard.ask("Approved public path prefixes, separated by commas (default / shares safe paths; empty hides paths): ")
			if err != nil {
				return err
			}
			sensitive, err := wizard.ask("Sensitive path prefixes to withhold, separated by commas: ")
			if err != nil {
				return err
			}
			scope.VisiblePathPrefixes = commaWords(visible)
			scope.SensitivePathPrefixes = commaWords(sensitive)
		}
	}
	fmt.Fprintf(wizard.out, "%d installations, %d scopes, %d approved streams.\n", len(config.Installations), len(config.Scopes), len(config.Streams))
	confirm, err := wizard.yesDefault("Apply this configuration?")
	if err != nil {
		return err
	}
	if !confirm {
		return errors.New("connector setup canceled before changing the service")
	}
	return nil
}

func logNeedsParseZone(format string) bool {
	return format == "nginx-error" || format == "apache-error"
}

func (wizard hostWizard) parseTimezone() (string, error) {
	for {
		zone, err := wizard.ask("IANA timezone used in this file (for example UTC or Asia/Kuala_Lumpur): ")
		if err != nil {
			return "", err
		}
		if _, err := time.LoadLocation(zone); err == nil && zone != "" && zone != "Local" {
			return zone, nil
		}
		fmt.Fprintln(wizard.out, "Enter the named timezone that the web server uses for this log.")
	}
}

func commaWords(value string) []string {
	var words []string
	for _, element := range strings.Split(value, ",") {
		if word := strings.TrimSpace(element); word != "" {
			words = append(words, word)
		}
	}
	return words
}

func (wizard hostWizard) selectSharedSites(config *Config, stream *V2Stream) error {
	var selected []string
	known := make(map[string]bool, len(stream.ScopeIDs))
	installationID := ""
	for _, id := range stream.ScopeIDs {
		known[id] = true
		for _, scope := range config.Scopes {
			if scope.ID == id {
				installationID = scope.InstallationID
				break
			}
		}
	}
	for _, scope := range config.Scopes {
		if scope.InstallationID != installationID || scope.Kind != "site" || len(scope.Hosts) == 0 {
			continue
		}
		attached := known[scope.ID]
		action := "Attach approved site "
		if attached {
			action = "Pause approved site "
		}
		change, err := wizard.yes(action + scope.Label + " on this shared file?")
		if err != nil {
			return err
		}
		if attached != change {
			selected = append(selected, scope.ID)
		}
	}
	if len(selected) == 0 {
		stream.Enabled = false
	} else {
		stream.ScopeIDs = selected
	}
	return nil
}
