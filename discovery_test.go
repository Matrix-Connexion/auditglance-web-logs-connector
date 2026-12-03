package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

func TestDiscoverySeparatesNativeInstancesAndManualStreams(t *testing.T) {
	first := systemdService{ID: "nginx-first.service", MainPID: 501, ExecStart: `{ path=/usr/sbin/nginx ; argv[]=/usr/sbin/nginx -p /srv/first -c /etc/nginx/first.conf -g daemon on; ; ignore_errors=no ; }`}
	second := systemdService{ID: "nginx-second.service", MainPID: 502, ExecStart: `{ path=/usr/sbin/nginx ; argv[]=/usr/sbin/nginx -c /etc/nginx/second.conf ; ignore_errors=no ; }`}
	fs := fstest.MapFS{
		"etc/nginx/first.conf":      {Data: []byte(`http { include /etc/nginx/first/*.conf; }`)},
		"etc/nginx/first/site.conf": {Data: []byte(`server { server_name first.example.test; access_log /var/log/nginx/first.log; error_log stderr; }`)},
		"etc/nginx/second.conf":     {Data: []byte(`http { server { server_name second.example.test; access_log /var/log/nginx/second.log; } }`)},
	}
	parse := func(service systemdService) DiscoveredInstallation {
		server, config, root, _ := discoveryConfigArguments(discoveryCommand(service.ExecStart), "", false)
		return discoverConfig(DiscoveredInstallation{ID: service.ID, Server: server, Runtime: "systemd"}, fs, config, root, sameDiscoveryPath)
	}
	a, b := parse(first), parse(second)
	if a.ID == b.ID || len(a.Sites) == 0 || len(b.Sites) == 0 || !slices.Equal(a.Sites[0].Hosts, []string{"first.example.test"}) || !slices.Equal(b.Sites[0].Hosts, []string{"second.example.test"}) {
		t.Fatalf("separate sites were not discovered: %+v %+v", a, b)
	}
	if !hasDiscoveryLog(a, "/var/log/nginx/first.log", "dedicated", "nginx-access") || !hasDiscoveryLog(b, "/var/log/nginx/second.log", "dedicated", "nginx-access") || !hasDiscoveryLog(a, "", "manual", "") {
		t.Fatalf("site evidence or manual diagnostic is missing: %+v %+v", a, b)
	}
}

func TestDiscoveryMapsOnlyVerifiedDockerPaths(t *testing.T) {
	root := t.TempDir()
	bind := filepath.Join(root, "bind")
	volume := filepath.Join(root, "volume")
	for _, dir := range []string{bind, volume} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "access.log"), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(volume, "access.log"), filepath.Join(bind, "escape.log")); err != nil {
		t.Fatal(err)
	}
	mounts := []discoveryMount{
		{Type: "bind", Source: bind, Destination: "/logs"},
		{Type: "volume", Name: "project_logs", Driver: "local", Source: volume, Destination: "/logs/nested"},
		{Type: "tmpfs", Destination: "/logs/nested/hidden"},
	}
	mapper := dockerLogMapper(mounts, map[string]string{"project_logs": volume})
	for container, host := range map[string]string{"/logs/access.log": filepath.Join(bind, "access.log"), "/logs/nested/access.log": filepath.Join(volume, "access.log")} {
		got, err := mapper(container)
		want, e := filepath.EvalSymlinks(host)
		if err != nil || e != nil || got != want {
			t.Fatalf("safe mount did not resolve: %v %v", got, err)
		}
	}
	for _, path := range []string{"/logs/nested/hidden/access.log", "/logs/escape.log", "/etc/image.log", "/logs/../access.log"} {
		if path, err := mapper(path); err == nil {
			t.Fatalf("unsafe Docker mapping accepted %q", path)
		}
	}
	if _, err := dockerLogMapper(mounts, nil)("/logs/nested/access.log"); err == nil {
		t.Fatal("unverified volume accepted")
	}
}

func TestDiscoveryComposeMetadataConfinement(t *testing.T) {
	id := strings.Repeat("a", 64)
	other := strings.Repeat("b", 64)
	fields := []any{id, true, 841, "team-blue", "proxy", "/docker-entrypoint.sh", []string{"nginx", "-g", "daemon off;"}, "", []discoveryMount{}}
	marshal := func(fields []any) string {
		var encoded []string
		for _, value := range fields {
			data, err := json.Marshal(value)
			if err != nil {
				t.Fatal(err)
			}
			encoded = append(encoded, string(data))
		}
		return strings.Join(encoded, "\t")
	}
	container, ok := parseDiscoveryContainer(marshal(fields), map[string]bool{id: true})
	if !ok || container.project != "team-blue" || container.service != "proxy" || container.pid != 841 {
		t.Fatalf("invalid development fixture: %+v", container)
	}
	server, config, _, known := discoveryConfigArguments(append([]string{container.executable}, container.args...), "", true)
	if !known || server != "nginx" || config != "/etc/nginx/nginx.conf" {
		t.Fatal("official nginx entrypoint was not detected")
	}
	if _, ok := parseDiscoveryContainer(marshal(fields), map[string]bool{other: true}); ok {
		t.Fatal("container outside requested IDs was accepted")
	}
	fields[1] = false
	if _, ok := parseDiscoveryContainer(marshal(fields), map[string]bool{id: true}); ok {
		t.Fatal("stopped container was accepted")
	}

	mounts := []discoveryMount{{Type: "volume", Driver: "local", Name: "safe"}, {Type: "volume", Driver: "local", Name: "custom"}, {Type: "volume", Driver: "thirdparty", Name: "external"}}
	volumes := verifiedDockerVolumes(context.Background(), func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name != "docker" || !slices.Equal(args, []string{"--host", discoveryDockerSocket, "volume", "inspect", "--format", discoveryVolumeFields, "safe", "custom"}) {
			t.Fatalf("unexpected metadata command: %s %v", name, args)
		}
		return []byte(fmt.Sprintf("%s\n%s\n%s\n", marshal([]any{"safe", "local", "local", "/var/lib/docker/volumes/safe/_data", false}), marshal([]any{"custom", "local", "local", "/var/lib/docker/volumes/custom/_data", true}), marshal([]any{"external", "local", "local", "/var/lib/docker/volumes/external/_data", false}))), nil
	}, mounts)
	if len(volumes) != 1 || volumes["safe"] != "/var/lib/docker/volumes/safe/_data" {
		t.Fatalf("nonlocal metadata was accepted: %v", volumes)
	}
}

func TestDiscoverySuppressesLogsSharedAcrossInstallations(t *testing.T) {
	root := t.TempDir()
	first, second := filepath.Join(root, "first.log"), filepath.Join(root, "second.log")
	if err := os.WriteFile(first, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(first, second); err != nil {
		t.Fatal(err)
	}
	makeInstall := func(id, hostname, logPath string) DiscoveredInstallation {
		fs := fstest.MapFS{"nginx.conf": {Data: []byte(fmt.Sprintf(`http { server { server_name %s; access_log "%s"; } }`, hostname, logPath))}}
		return discoverConfig(DiscoveredInstallation{ID: id, Server: "nginx"}, fs, "/nginx.conf", "/", nativeLogMapper)
	}
	first, err := filepath.EvalSymlinks(first)
	if err != nil {
		t.Fatal(err)
	}
	all := []DiscoveredInstallation{makeInstall("systemd:first", "first.example.test", first), makeInstall("compose:project/second", "second.example.test", second)}
	if !hasDiscoveryLog(all[0], first, "dedicated", "nginx-access") {
		t.Fatalf("invalid fixture setup: %+v", all[0])
	}
	suppressCrossInstallationLogs(all)
	if !hasDiscoveryLog(all[0], "", "manual", "") || !hasDiscoveryLog(all[1], "", "manual", "") {
		t.Fatalf("one physical file escaped installation boundary checks: %+v", all)
	}
}

func hasDiscoveryLog(installation DiscoveredInstallation, path, scope, format string) bool {
	for _, site := range installation.Sites {
		for _, log := range site.Logs {
			if log.Path == path && log.Scope == scope && log.Format == format {
				return true
			}
		}
	}
	return false
}

func sameDiscoveryPath(path string) (string, error) { return path, nil }

func TestDiscoveryNginxSharedScopeAndUnknownWriter(t *testing.T) {
	const shared = `http {
  log_format scoped '$server_name ' '$remote_addr - $remote_user [$time_local] ' '"$request" $status $body_bytes_sent ' '"$http_referer" "$http_user_agent"';
  access_log /var/log/shared.log scoped;
  error_log /var/log/errors.log;
  server { server_name one.example.test www.one.example.test; }
  server { server_name two.example.test; }
}`
	parse := func(content string) DiscoveredInstallation {
		fs := fstest.MapFS{"nginx.conf": {Data: []byte(content)}}
		return discoverConfig(DiscoveredInstallation{Server: "nginx"}, fs, "/nginx.conf", "/", sameDiscoveryPath)
	}
	result := parse(shared)
	if !hasDiscoveryLog(result, "/var/log/shared.log", "host-aware", "nginx-vhost-access") || !hasDiscoveryLog(result, "/var/log/shared.log", "server-wide", "nginx-vhost-access") || !hasDiscoveryLog(result, "/var/log/errors.log", "server-wide", "nginx-error") {
		t.Fatalf("shared streams were misclassified: %+v", result)
	}
	for _, site := range result.Sites {
		for _, log := range site.Logs {
			if log.Scope == "host-aware" && !slices.Equal(log.Hostnames, []string{site.Hosts[0]}) {
				t.Fatalf("gateway $server_name should use the canonical host: %+v", log)
			}
		}
	}
	ambiguous := parse(`http { log_format custom '$host $request'; server {server_name one.example.test; access_log /var/log/shared.log combined;} server {server_name two.example.test; access_log /var/log/shared.log custom;} }`)
	if hasDiscoveryLog(ambiguous, "/var/log/shared.log", "dedicated", "nginx-access") || !hasDiscoveryLog(ambiguous, "", "manual", "") {
		t.Fatalf("ambiguous shared file was offered: %+v", ambiguous)
	}
}

func TestDiscoveryNginxDockerDefaults(t *testing.T) {
	const logPath = "/var/lib/docker/containers/nginx/nginx-json.log"
	parse := func(runtime, config, accessStream string) DiscoveredInstallation {
		files := fstest.MapFS{"nginx.conf": {Data: []byte(config)}}
		mapper := func(file string) (string, error) {
			switch file {
			case "/var/log/nginx/access.log":
				return encodeDockerJSONTarget(accessStream, logPath), nil
			case "/var/log/nginx/error.log":
				return encodeDockerJSONTarget("stderr", logPath), nil
			case "/logs/custom.log":
				return file, nil
			default:
				return "", errDiscoveryPath
			}
		}
		return discoverConfig(DiscoveredInstallation{Server: "nginx", Runtime: runtime}, files, "/nginx.conf", "/", mapper)
	}
	const implicit = `events {} http {
		server { listen 80; server_name example.test *.example.test; }
		server { listen 443 ssl; server_name example.test *.example.test; }
	}`
	docker := parse("docker-compose", implicit, "stdout")
	var streams []string
	for _, site := range docker.Sites {
		for _, log := range site.Logs {
			if log.Scope == "server-wide" && log.Path == logPath && log.Envelope == "docker-json" {
				streams = append(streams, log.Format+":"+log.DockerStream)
			}
		}
	}
	slices.Sort(streams)
	if !slices.Equal(streams, []string{"nginx-access:stdout", "nginx-error:stderr"}) {
		t.Fatalf("expected one installation-wide stream per Docker channel, got %v", streams)
	}
	for _, result := range []DiscoveredInstallation{
		parse("systemd", implicit, "stdout"),
		parse("docker", implicit, "stderr"),
		parse("docker", `http { access_log off; server { server_name example.test; } }`, "stdout"),
		parse("docker", `http { server { server_name example.test; access_log off; } }`, "stdout"),
		parse("docker", `http { server { server_name example.test; access_log /logs/custom.log combined; } }`, "stdout"),
	} {
		if hasDiscoveryLog(result, logPath, "server-wide", "nginx-access") {
			t.Fatalf("unexpected default access log: %+v", result)
		}
	}
	custom := parse("docker", `error_log /logs/custom.log; http { server { server_name example.test; } }`, "stdout")
	if hasDiscoveryLog(custom, logPath, "server-wide", "nginx-error") || !hasDiscoveryLog(custom, "/logs/custom.log", "server-wide", "nginx-error") {
		t.Fatalf("explicit error log was replaced with the Docker default: %+v", custom)
	}
}

func TestDiscoveryCaddyImportsAndApacheVirtualHosts(t *testing.T) {
	files := fstest.MapFS{
		"etc/caddy/Caddyfile": {Data: []byte(`{
 log {
  output file /var/log/caddy/error.json
  format json
 }
}
(access) {
 log {
  output file /var/log/caddy/sites.json
  format json
 }
}
import sites/*.caddy
`)},
		"etc/caddy/sites/web.caddy": {Data: []byte(`https://web.example.test,
www.web.example.test {
 import access
 reverse_proxy 127.0.0.1:8090
}
other.example.test {
 import access
}
`)},
		"etc/apache2/apache2.conf": {Data: []byte(`LogFormat "%v:%p %h %l %u %t \"%r\" %>s %b \"%{Referer}i\" \"%{User-Agent}i\"" vhost_combined
LogFormat "%h %l %u %t \"%r\" %>s %b \"%{Referer}i\" \"%{User-Agent}i\"" combined
CustomLog ${APACHE_LOG_DIR}/vhosts.log vhost_combined
ErrorLog ${APACHE_LOG_DIR}/all-errors.log
IncludeOptional sites-enabled/*.conf
`)},
		"etc/apache2/envvars": {Data: []byte(`export APACHE_LOG_DIR=/var/log/apache2`)},
		"etc/apache2/sites-enabled/site.conf": {Data: []byte(`<VirtualHost *:80>
 ServerName apache.example.test
 ServerAlias www.apache.example.test
</VirtualHost>
<VirtualHost *:80>
 ServerName independent.example.test
 CustomLog ${APACHE_LOG_DIR}/dedicated.log combined
 ErrorLog "|rotatelogs /var/log/apache2/old.log 60"
</VirtualHost>
`)},
	}
	caddy := discoverConfig(DiscoveredInstallation{Server: "caddy"}, files, "/etc/caddy/Caddyfile", "/", sameDiscoveryPath)
	if !hasDiscoveryLog(caddy, "/var/log/caddy/sites.json", "host-aware", "caddy-access") || !hasDiscoveryLog(caddy, "/var/log/caddy/error.json", "server-wide", "caddy-error") {
		t.Fatalf("Caddy file logs were not recognized: %+v", caddy)
	}
	found := false
	for _, site := range caddy.Sites {
		for _, log := range site.Logs {
			if slices.Equal(log.Hostnames, []string{"web.example.test", "www.web.example.test"}) {
				found = true
			}
		}
	}
	if !found {
		t.Fatalf("exact Caddy addresses were not retained: %+v", caddy)
	}
	apache := discoverConfig(DiscoveredInstallation{Server: "apache"}, files, "/etc/apache2/apache2.conf", "/etc/apache2", sameDiscoveryPath)
	if !hasDiscoveryLog(apache, "/var/log/apache2/vhosts.log", "host-aware", "apache-vhost-access") || !hasDiscoveryLog(apache, "/var/log/apache2/dedicated.log", "dedicated", "apache-access") || !hasDiscoveryLog(apache, "/var/log/apache2/all-errors.log", "server-wide", "apache-error") || !hasDiscoveryLog(apache, "", "manual", "") {
		t.Fatalf("Apache mixed log scopes were not recognized: %+v", apache)
	}
}
