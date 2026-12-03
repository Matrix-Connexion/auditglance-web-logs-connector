package main

import (
	"bufio"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInstallerDeduplicatesSharedComposeLogAndAllowsSiteReattachment(t *testing.T) {
	const logPath = "/var/lib/docker/volumes/proxy/_data/access.log"
	wizard := hostWizard{input: bufio.NewReader(strings.NewReader("y\ny\n")), out: io.Discard}
	config := Config{Version: 2}
	report := DiscoveryReport{Installations: []DiscoveredInstallation{{
		ID: "compose:proxy/nginx", Server: "nginx", Runtime: "docker-compose",
		ComposeProject: "proxy", ComposeService: "nginx", Sites: []DiscoveredSite{
			{Name: "First site", Hosts: []string{"first.example.test"}, Logs: []DiscoveredLog{
				{Path: logPath, Format: "nginx-vhost-access", Scope: "host-aware", Hostnames: []string{"first.example.test"}},
			}},
			{Name: "Second site", Hosts: []string{"second.example.test"}, Logs: []DiscoveredLog{
				{Path: logPath, Format: "nginx-vhost-access", Scope: "host-aware", Hostnames: []string{"second.example.test"}},
			}},
		},
	}}}
	if err := wizard.reviewDiscovery(&config, report); err != nil {
		t.Fatal(err)
	}
	if err := config.validateV2(); err != nil {
		t.Fatal(err)
	}
	if len(config.Installations) != 1 || config.Installations[0].Origin != "compose" || len(config.Streams) != 1 || len(config.Streams[0].ScopeIDs) != 2 {
		t.Fatalf("expected one Compose installation and one shared stream, got %+v", config)
	}
	stream := &config.Streams[0]
	wizard.input = bufio.NewReader(strings.NewReader("n\ny\n"))
	if err := wizard.selectSharedSites(&config, stream); err != nil || len(stream.ScopeIDs) != 1 {
		t.Fatalf("could not pause the second site: %+v (%v)", stream, err)
	}
	wizard.input = bufio.NewReader(strings.NewReader("n\ny\n"))
	if err := wizard.selectSharedSites(&config, stream); err != nil || len(stream.ScopeIDs) != 2 {
		t.Fatalf("could not reattach the second site: %+v (%v)", stream, err)
	}
}

func TestInstallerProjectsOnlyApprovedDirectories(t *testing.T) {
	approved := Config{Version: 2, Streams: []V2Stream{
		{ID: "1", Path: "/var/log/nginx/access.log", Enabled: true},
		{ID: "2", Path: "/var/log/nginx/error.log", Enabled: true},
		{ID: "3", Path: "/var/lib/docker/volumes/proxy/_data/proxy.log", Enabled: true},
		{ID: "4", Path: "/srv/paused/access.log", Enabled: false},
	}}
	projected, mounts, err := projectApprovedConfig(approved)
	if err != nil {
		t.Fatal(err)
	}
	if len(mounts) != 2 || projected.Streams[0].Path != hostRunDir+"/approved-logs/1/access.log" ||
		projected.Streams[1].Path != hostRunDir+"/approved-logs/1/error.log" ||
		projected.Streams[2].Path != hostRunDir+"/approved-logs/2/proxy.log" ||
		projected.Streams[3].Path != approved.Streams[3].Path ||
		approved.Streams[0].Path != "/var/log/nginx/access.log" {
		t.Fatalf("unexpected projection: %+v, mounts %+v", projected.Streams, mounts)
	}
	dropIn := renderApprovedMounts(mounts, "runtime-digest")
	if !strings.Contains(dropIn, hostRunDir+"/approved-logs/2") || strings.Contains(dropIn, "/srv/paused") {
		t.Fatalf("unexpected mount policy %q", dropIn)
	}
	if !strings.Contains(dropIn, "_verify-runtime runtime-digest") {
		t.Fatal("unit will not reject a configuration that differs from the mount policy")
	}
	approved.Streams[0].Path = "/forbidden.log"
	if _, _, err := projectApprovedConfig(approved); err == nil {
		t.Fatal("accepted a root-directory bind")
	}
}

func TestInstallerRestoresPriorFilesWhenApplyFails(t *testing.T) {
	root := t.TempDir()
	configPath := filepath.Join(root, "connector.json")
	unitPath := filepath.Join(root, "test.service")
	if err := os.WriteFile(configPath, []byte("prior"), 0640); err != nil {
		t.Fatal(err)
	}
	err := installFiles([]hostFile{
		{path: configPath, data: []byte("candidate"), mode: 0640, uid: os.Geteuid(), gid: os.Getegid()},
		{path: unitPath, data: []byte("[Service]"), mode: 0644, uid: os.Geteuid(), gid: os.Getegid()},
	}, func() error { return errors.New("rejected") })
	if err == nil {
		t.Fatal("failed apply returned success")
	}
	data, err := os.ReadFile(configPath)
	if err != nil || string(data) != "prior" {
		t.Fatalf("prior config was not restored: %q, %v", data, err)
	}
	if _, err := os.Stat(unitPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("fresh unit survived rollback: %v", err)
	}
}

func TestInstallerTargetsACLsOnlyAtDeniedApprovedStreams(t *testing.T) {
	approved := Config{Streams: []V2Stream{
		{ID: "readable", Enabled: true},
		{ID: "denied", Enabled: true},
		{ID: "disabled"},
		{ID: "missing", Enabled: true},
	}}
	probe := []byte("Stream 1: readable inside the connector sandbox\nStream 2: permission_denied\n" +
		"Stream 3: permission_denied\nStream 4: missing\n")
	denied := permissionDeniedStreams(approved, probe)
	if len(denied.Streams) != 1 || denied.Streams[0].ID != "denied" {
		t.Fatalf("ACL remediation included streams that did not need new read permissions: %+v", denied.Streams)
	}
}

func TestInstallerDockerRotationRequiresCanonicalUnmixedLogDirectory(t *testing.T) {
	id := strings.Repeat("a", 64)
	dir := "/var/lib/docker/containers/" + id
	stdout := V2Stream{Path: dir + "/" + id + "-json.log", Envelope: "docker-json", DockerStream: "stdout", Enabled: true}
	stderr := stdout
	stderr.DockerStream = "stderr"
	if got := dockerRotationDirectory(stdout, []V2Stream{stdout, stderr}); got != dir {
		t.Fatalf("Docker channels sharing one log do not qualify for rotation access: %q", got)
	}
	for _, test := range []struct {
		name string
		log  V2Stream
		more []V2Stream
	}{
		{"different ID", V2Stream{Path: dir + "/" + strings.Repeat("b", 64) + "-json.log", Envelope: "docker-json"}, nil},
		{"ordinary directory", V2Stream{Path: "/srv/containers/" + id + "/" + id + "-json.log", Envelope: "docker-json"}, nil},
		{"different envelope", V2Stream{Path: stdout.Path}, nil},
		{"mixed directory", stdout, []V2Stream{{Path: dir + "/ordinary.log"}}},
		{"noncanonical path", V2Stream{Path: dir + "/./" + id + "-json.log", Envelope: "docker-json"}, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := dockerRotationDirectory(test.log, append([]V2Stream{test.log}, test.more...)); got != "" {
				t.Fatalf("unverified path was eligible for inherited ACLs: %s", got)
			}
		})
	}
}
