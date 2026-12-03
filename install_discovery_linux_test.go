package main

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestManualSetupAcceptsBothChannelsOfOneDockerLog(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "proxy-json.log")
	if err := os.WriteFile(logPath, nil, 0600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	config := Config{Version: 2}
	wizard := hostWizard{out: &output}
	for _, answer := range []string{
		"y\nstdout\nnginx-access\nMy proxy\nn\n",
		"y\nstderr\nnginx-error\nMy proxy\nn\nUTC\n",
	} {
		wizard.input = bufio.NewReader(strings.NewReader(logPath + "\n" + answer))
		if err := wizard.addManualLog(&config); err != nil {
			t.Fatalf("manual setup failed: %v\n%s", err, &output)
		}
	}
	if err := config.validateV2(); err != nil {
		t.Fatal(err)
	}
	if len(config.Installations) != 1 || len(config.Scopes) != 1 || len(config.Streams) != 2 {
		t.Fatalf("expected two streams in one installation scope, got %+v\n%s", config, &output)
	}
	for index, expected := range []string{"stdout", "stderr"} {
		stream := config.Streams[index]
		if stream.Path != logPath || stream.Envelope != "docker-json" || stream.DockerStream != expected {
			t.Fatalf("unexpected stream %+v", stream)
		}
	}
}

func TestSetupCanRepairLogPathAfterDockerComposeRecreatesContainer(t *testing.T) {
	logs := t.TempDir()
	previous, current := filepath.Join(logs, "previous-json.log"), filepath.Join(logs, "current-json.log")
	if err := os.WriteFile(current, nil, 0600); err != nil {
		t.Fatal(err)
	}
	report := func(path string) DiscoveryReport {
		return DiscoveryReport{Installations: []DiscoveredInstallation{{
			Server: "nginx", Runtime: "docker-compose", ComposeProject: "app", ComposeService: "proxy",
			Sites: []DiscoveredSite{{Name: "Installation logs", Logs: []DiscoveredLog{{
				Path: path, Format: "nginx-access", Scope: "server-wide", Envelope: "docker-json", DockerStream: "stdout",
			}}}},
		}}}
	}
	var output bytes.Buffer
	wizard := hostWizard{input: bufio.NewReader(strings.NewReader("y\n")), out: &output}
	config := Config{Version: 2}
	if err := wizard.reviewDiscovery(&config, report(previous)); err != nil {
		t.Fatal(err)
	}
	old := config.Streams[0]
	wizard.input = bufio.NewReader(strings.NewReader("y\nn\n"))
	if err := wizard.reviewDiscovery(&config, report(current)); err != nil {
		t.Fatal(err)
	}
	if len(config.Streams) != 1 || config.Streams[0].Path != previous {
		t.Fatalf("changed approval after the server admin declined: %+v", config.Streams)
	}
	wizard.input = bufio.NewReader(strings.NewReader("y\ny\n"))
	if err := wizard.reviewDiscovery(&config, report(current)); err != nil {
		t.Fatal(err)
	}
	if len(config.Streams) != 1 || config.Streams[0].ID != old.ID || config.Streams[0].Path != current {
		t.Fatalf("setup did not repair the existing stream: %+v\n%s", config.Streams, &output)
	}
}

func TestDockerLogRepairRequiresAnUnambiguousMissingStream(t *testing.T) {
	logs := t.TempDir()
	oldPath, nextPath, otherPath := filepath.Join(logs, "old.log"), filepath.Join(logs, "new.log"), filepath.Join(logs, "other.log")
	stream := DiscoveredLog{Path: nextPath, Format: "nginx-access", Scope: "server-wide", Envelope: "docker-json", DockerStream: "stdout"}
	replica := stream
	replica.Path = otherPath
	config := Config{Streams: []V2Stream{{
		Path: oldPath, Format: stream.Format, Mode: "installation", ScopeIDs: []string{"approved"},
		Envelope: stream.Envelope, DockerStream: stream.DockerStream,
	}}}
	installation := DiscoveredInstallation{Sites: []DiscoveredSite{{Logs: []DiscoveredLog{stream, replica}}}}
	if previous := missingDockerStream(&config, installation, "approved", stream); previous != nil {
		t.Fatal("one of several discovered replicas was offered as a replacement")
	}
	installation.Sites[0].Logs = []DiscoveredLog{stream}
	if previous := missingDockerStream(&config, installation, "different", stream); previous != nil {
		t.Fatal("a missing stream from another scope was offered as a replacement")
	}
	if err := os.WriteFile(oldPath, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if previous := missingDockerStream(&config, installation, "approved", stream); previous != nil {
		t.Fatal("a live log was offered for replacement")
	}
}

func TestDockerDiscoveryKeepsAnExistingLegacyApproval(t *testing.T) {
	const logPath = "/var/lib/docker/containers/example/example-json.log"
	config := Config{Version: 2}
	installation, err := ensureWizardInstallation(&config, "NGINX", "nginx", "compose")
	if err != nil {
		t.Fatal(err)
	}
	scope, err := ensureWizardScope(&config, installation, "Installation logs", "installation", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := addWizardStreamWithEnvelope(&config, scope, logPath, "nginx-access", "installation", "", "docker-json", "stdout"); err != nil {
		t.Fatal(err)
	}
	wizard := hostWizard{input: bufio.NewReader(strings.NewReader("y\n")), out: &bytes.Buffer{}}
	report := DiscoveryReport{Installations: []DiscoveredInstallation{{
		Server: "nginx", Runtime: "docker-compose", ComposeProject: "app", ComposeService: "proxy",
		Sites: []DiscoveredSite{{Name: "Installation logs", Logs: []DiscoveredLog{{
			Path: logPath, Format: "nginx-access", Scope: "server-wide", Envelope: "docker-json", DockerStream: "stdout",
		}}}},
	}}}
	if err := wizard.reviewDiscovery(&config, report); err != nil {
		t.Fatal(err)
	}
	if len(config.Installations) != 1 || len(config.Scopes) != 1 || len(config.Streams) != 1 || config.Installations[0].ID != installation || config.Streams[0].ScopeIDs[0] != scope {
		t.Fatalf("discovery changed the legacy approval: %+v", config)
	}
}
