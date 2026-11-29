package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	discoveryCommandBytes  = 512 << 10
	discoveryMaxUnits      = 360
	discoveryMaxContainers = 80
)

var discoveryID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.@-]{0,127}$`)
var discoveryContainerID = regexp.MustCompile(`^[0-9a-f]{64}$`)
var errDiscoveryPath = errors.New("the destination is not a verified regular local log file")

type DiscoveryReport struct {
	Installations []DiscoveredInstallation
	Diagnostics   []string
}

type DiscoveredInstallation struct {
	ID, Server, Runtime, Unit, ComposeProject, ComposeService, ContainerID string
	Sites                                                                  []DiscoveredSite
	Diagnostics                                                            []string
}

type DiscoveredSite struct {
	Name        string
	Hosts       []string
	Logs        []DiscoveredLog
	Diagnostics []string
}

type DiscoveredLog struct {
	Path, Format, Scope, Diagnostic, Hostname string
	Hostnames                                 []string
	Envelope, DockerStream                    string
	fileKey                                   string
}

type discoveryRunner func(context.Context, string, ...string) ([]byte, error)
type discoveryMapper func(string) (string, error)

type discoveryRoot struct{ *os.Root }

func (root discoveryRoot) Open(name string) (fs.File, error) {
	return root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}

func discoverHost(ctx context.Context) (DiscoveryReport, error) {
	var report DiscoveryReport
	if runtime.GOOS != "linux" {
		report.Diagnostics = append(report.Diagnostics, "Automatic service and Compose discovery is available on Linux. Use manual setup on this host.")
		return report, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	host, err := os.OpenRoot("/")
	if err != nil {
		return report, errors.New("could not open the local host filesystem")
	}
	defer host.Close()
	native, nativeDiag := discoverSystemd(ctx, runDiscoveryCommand, discoveryRoot{host})
	containers, composeDiag := discoverCompose(ctx, runDiscoveryCommand)
	report.Installations = append(native, containers...)
	report.Diagnostics = append(nativeDiag, composeDiag...)
	suppressCrossInstallationLogs(report.Installations)
	if len(report.Installations) == 0 {
		report.Diagnostics = append(report.Diagnostics, "No running supported web server was identified. Manual setup is available.")
	}
	return report, nil
}

type discoveryBuffer struct{ buffer bytes.Buffer }

func (w *discoveryBuffer) Write(data []byte) (int, error) {
	if w.buffer.Len()+len(data) > discoveryCommandBytes {
		return 0, errors.New("discovery metadata exceeds the output limit")
	}
	return w.buffer.Write(data)
}

func runDiscoveryCommand(ctx context.Context, name string, args ...string) ([]byte, error) {
	if name != "systemctl" && name != "docker" {
		return nil, errors.New("unsupported discovery command")
	}
	var binary string
	for _, dir := range []string{"/usr/bin", "/bin", "/usr/local/bin"} {
		candidate := filepath.Join(dir, name)
		if info, err := os.Stat(candidate); err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0111 != 0 {
			binary = candidate
			break
		}
	}
	if binary == "" {
		return nil, errors.New("discovery command unavailable")
	}
	limit := 3 * time.Second
	if name == "docker" {
		limit = 5 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C", "DOCKER_CONFIG=/nonexistent", "SYSTEMD_COLORS=0", "SYSTEMD_PAGER=cat"}
	cmd.WaitDelay = 200 * time.Millisecond
	var buffer discoveryBuffer
	cmd.Stdout = &buffer
	err := cmd.Run()
	return buffer.buffer.Bytes(), err
}

type systemdService struct {
	ID, ExecStart, WorkingDirectory, RootDirectory, RootImage, ActiveState, SubState string
	BindPaths, BindReadOnlyPaths                                                     string
	MainPID                                                                          int
}

func parseSystemdShow(data []byte) []systemdService {
	var services []systemdService
	for _, group := range strings.Split(strings.TrimSpace(string(data)), "\n\n") {
		var service systemdService
		for _, line := range strings.Split(group, "\n") {
			key, value, _ := strings.Cut(line, "=")
			switch key {
			case "Id":
				service.ID = value
			case "ExecStart":
				service.ExecStart = value
			case "WorkingDirectory":
				service.WorkingDirectory = value
			case "RootDirectory":
				service.RootDirectory = value
			case "RootImage":
				service.RootImage = value
			case "BindPaths":
				service.BindPaths = value
			case "BindReadOnlyPaths":
				service.BindReadOnlyPaths = value
			case "ActiveState":
				service.ActiveState = value
			case "SubState":
				service.SubState = value
			case "MainPID":
				service.MainPID, _ = strconv.Atoi(value)
			}
		}
		if discoveryID.MatchString(service.ID) && service.MainPID > 0 && service.ActiveState == "active" && service.SubState == "running" {
			services = append(services, service)
		}
	}
	return services
}

func discoveryCommand(raw string) []string {
	_, rest, ok := strings.Cut(raw, " ; argv[]=")
	if !ok {
		return nil
	}
	argv, _, ok := strings.Cut(rest, " ; ignore_errors=")
	if !ok {
		return nil
	}
	return discoveryWords(argv)
}

func discoverSystemd(ctx context.Context, run discoveryRunner, filesystem fs.FS) ([]DiscoveredInstallation, []string) {
	data, err := run(ctx, "systemctl", "list-units", "--type=service", "--state=running", "--no-legend", "--no-pager", "--plain", "--full")
	if err != nil {
		return nil, []string{"The systemd service list is unavailable. Manual setup is available for host services."}
	}
	var units []string
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 && strings.HasSuffix(fields[0], ".service") && discoveryID.MatchString(fields[0]) {
			units = append(units, fields[0])
		}
	}
	var notes []string
	if len(units) > discoveryMaxUnits {
		units = units[:discoveryMaxUnits]
		notes = append(notes, "The systemd service limit was reached. Use manual setup for additional services.")
	}
	var found []DiscoveredInstallation
	seen := make(map[int]bool)
	for offset := 0; offset < len(units); offset += 30 {
		args := []string{"show", "--no-pager", "--property=Id,ExecStart,WorkingDirectory,RootDirectory,RootImage,BindPaths,BindReadOnlyPaths,ActiveState,SubState,MainPID", "--"}
		data, err := run(ctx, "systemctl", append(args, units[offset:min(offset+30, len(units))]...)...)
		if err != nil {
			notes = append(notes, "Some running service metadata could not be read.")
			break
		}
		for _, service := range parseSystemdShow(data) {
			if seen[service.MainPID] {
				continue
			}
			command := discoveryCommand(service.ExecStart)
			var work = service.WorkingDirectory
			if work == "" {
				work, _ = os.Readlink(fmt.Sprintf("/proc/%d/cwd", service.MainPID))
			}
			server, config, base, known := discoveryConfigArguments(command, work, false)
			if server == "" {
				executable, _ := os.Readlink(fmt.Sprintf("/proc/%d/exe", service.MainPID))
				server = discoveryServer(executable)
				if server == "" {
					serviceName := strings.TrimSuffix(service.ID, ".service")
					serviceName, _, _ = strings.Cut(serviceName, "@")
					server = discoveryServer(serviceName)
				}
				known = false
			}
			if server == "" {
				continue
			}
			seen[service.MainPID] = true
			if server == "apache" && service.ID == "apache2.service" && config == "/etc/httpd/conf/httpd.conf" && !discoveryApachePathOverride(command) {
				config, base = "/etc/apache2/apache2.conf", "/etc/apache2"
			}
			install := DiscoveredInstallation{ID: "systemd:" + service.ID, Server: server, Runtime: "systemd", Unit: service.ID}
			switch {
			case !known || (service.RootDirectory != "" && service.RootDirectory != "/") || service.RootImage != "" || service.BindPaths != "" || service.BindReadOnlyPaths != "":
				install.Diagnostics = []string{"The running service uses an unresolved command or separate filesystem. Enter its log path manually."}
			default:
				install = discoverConfig(install, filesystem, config, base, nativeLogMapper)
			}
			found = append(found, install)
		}
	}
	return found, notes
}

func discoveryApachePathOverride(argv []string) bool {
	return slices.ContainsFunc(argv, func(value string) bool {
		return strings.HasPrefix(value, "-f") || strings.HasPrefix(value, "-d")
	})
}

func discoveryServer(command string) string {
	switch path.Base(command) {
	case "caddy":
		return "caddy"
	case "nginx":
		return "nginx"
	case "apache2", "apache2ctl", "httpd", "apachectl", "httpd-foreground", "apache2-foreground":
		return "apache"
	}
	return ""
}

func discoveryConfigArguments(argv []string, workingDir string, docker bool) (server, config, base string, known bool) {
	if len(argv) == 0 {
		return
	}
	if docker && (path.Base(argv[0]) == "docker-entrypoint.sh" || path.Base(argv[0]) == "docker-php-entrypoint") {
		argv = argv[1:]
	}
	if len(argv) == 0 {
		return
	}
	server = discoveryServer(argv[0])
	if server == "" {
		return
	}
	known = true
	switch server {
	case "caddy":
		base = workingDir
		if len(argv) < 2 || (argv[1] != "run" && argv[1] != "start") {
			known = false
			return
		}
		adapter := ""
		for i := 2; i < len(argv); i++ {
			key, value, inline := strings.Cut(argv[i], "=")
			switch key {
			case "--config", "--adapter", "--pidfile":
				if !inline {
					i++
					if i >= len(argv) {
						known = false
						return
					}
					value = argv[i]
				}
				if key == "--config" {
					config = value
				}
				if key == "--adapter" {
					adapter = value
				}
			case "--watch", "--environ":
			default:
				known = false
			}
		}
		if adapter != "" && adapter != "caddyfile" {
			known = false
		}
		if config == "" {
			config = "Caddyfile"
			if docker && base == "" {
				base = "/etc/caddy"
			}
		}
	case "nginx", "apache":
		if server == "nginx" {
			base = "/usr/share/nginx"
			config = "/etc/nginx/nginx.conf"
			if strings.HasPrefix(argv[0], "/usr/local/nginx/") {
				base = "/usr/local/nginx"
				config = "conf/nginx.conf"
			}
		} else if strings.HasPrefix(path.Base(argv[0]), "apache2") {
			base = "/etc/apache2"
			config = "apache2.conf"
		} else if docker || strings.HasPrefix(argv[0], "/usr/local/apache2/") {
			base = "/usr/local/apache2"
			config = "conf/httpd.conf"
		} else {
			base = "/etc/httpd"
			config = "conf/httpd.conf"
		}
		for i := 1; i < len(argv); i++ {
			arg := argv[i]
			if arg == "start" || arg == "-DFOREGROUND" {
				continue
			}
			if len(arg) < 2 || arg[0] != '-' {
				continue
			}
			key, value := arg[:2], arg[2:]
			if (server == "nginx" && (key == "-c" || key == "-p")) || (server == "apache" && (key == "-f" || key == "-d")) {
				if value == "" {
					i++
					if i >= len(argv) {
						known = false
						return
					}
					value = argv[i]
				}
				if key == "-p" || key == "-d" {
					base = value
				} else {
					config = value
				}
			} else if key == "-D" && server == "apache" {
				if value == "" {
					i++
					if i < len(argv) {
						value = argv[i]
					}
				}
				if value != "FOREGROUND" {
					known = false
				}
			} else if key == "-C" || key == "-c" && server == "apache" {
				known = false
			} else if key == "-e" || key == "-E" {
				known = false
			} else if key == "-g" && server == "nginx" {
				for i+1 < len(argv) && !strings.HasPrefix(argv[i+1], "-") {
					i++
					value += " " + argv[i]
				}
				for _, statement := range strings.Split(value, ";") {
					fields := strings.Fields(statement)
					if len(fields) == 0 {
						continue
					}
					if len(fields) != 2 || ((fields[0] != "daemon" && fields[0] != "master_process") || (fields[1] != "on" && fields[1] != "off")) && (fields[0] != "pid" || !cleanAbsolutePath(fields[1])) {
						known = false
					}
				}
			}
		}
	}
	config = discoveryAbsolute(base, config)
	if config == "" {
		known = false
	}
	return
}

func discoveryAbsolute(base, value string) string {
	if len(value) > 4096 || value == "" || strings.ContainsAny(value, "$%{}\x00\r\n\t") {
		return ""
	}
	if !path.IsAbs(value) {
		if !path.IsAbs(base) {
			return ""
		}
		value = path.Join(base, value)
	}
	if !cleanAbsolutePath(value) {
		return ""
	}
	return value
}

func nativeLogMapper(name string) (string, error) {
	if !cleanAbsolutePath(name) || strings.HasPrefix(name, "/dev/") || strings.HasPrefix(name, "/proc/") || strings.HasPrefix(name, "/sys/") {
		return "", errDiscoveryPath
	}
	return realDiscoveryFile(name)
}

func realDiscoveryFile(name string) (string, error) {
	real, err := filepath.EvalSymlinks(name)
	if err != nil || !cleanAbsolutePath(real) || strings.HasPrefix(real, "/dev/") || strings.HasPrefix(real, "/proc/") || strings.HasPrefix(real, "/sys/") {
		return "", errDiscoveryPath
	}
	info, err := os.Stat(real)
	if err != nil || !info.Mode().IsRegular() {
		return "", errDiscoveryPath
	}
	return real, nil
}

func discoveryFileKey(name string) string {
	if info, err := os.Stat(name); err == nil {
		if identity, ok := info.Sys().(*syscall.Stat_t); ok {
			return fmt.Sprintf("file:%d:%d", identity.Dev, identity.Ino)
		}
	}
	return "path:" + name
}

type discoveryMount struct{ Type, Name, Source, Destination, Driver string }
type discoveryContainer struct {
	id, project, service, executable, working string
	name, logDriver, logPath                  string
	pid                                       int
	args                                      []string
	mounts                                    []discoveryMount
}

const discoveryDockerSocket = "unix:///var/run/docker.sock"
const discoveryContainerFields = `{{json .Id}}{{printf "\t"}}{{json .State.Running}}{{printf "\t"}}{{json .State.Pid}}{{printf "\t"}}{{json (index .Config.Labels "com.docker.compose.project")}}{{printf "\t"}}{{json (index .Config.Labels "com.docker.compose.service")}}{{printf "\t"}}{{json .Path}}{{printf "\t"}}{{json .Args}}{{printf "\t"}}{{json .Config.WorkingDir}}{{printf "\t"}}{{json .Mounts}}{{printf "\t"}}{{json .Name}}{{printf "\t"}}{{json .HostConfig.LogConfig.Type}}{{printf "\t"}}{{json .LogPath}}`
const discoveryVolumeFields = `{{json .Name}}{{printf "\t"}}{{json .Driver}}{{printf "\t"}}{{json .Scope}}{{printf "\t"}}{{json .Mountpoint}}{{printf "\t"}}{{if .Options}}true{{else}}false{{end}}`

func parseDiscoveryContainer(data string, allowed map[string]bool) (discoveryContainer, bool) {
	fields := strings.Split(data, "\t")
	var decoded discoveryContainer
	var running bool
	baseOutputs := []any{&decoded.id, &running, &decoded.pid, &decoded.project, &decoded.service, &decoded.executable, &decoded.args, &decoded.working, &decoded.mounts}
	if len(fields) != len(baseOutputs) && len(fields) != len(baseOutputs)+3 {
		return decoded, false
	}
	outputs := baseOutputs
	if len(fields) == len(baseOutputs)+3 {
		outputs = append(outputs, &decoded.name, &decoded.logDriver, &decoded.logPath)
	}
	for i, target := range outputs {
		if json.Unmarshal([]byte(fields[i]), target) != nil {
			return decoded, false
		}
	}
	decoded.name = strings.TrimPrefix(decoded.name, "/")
	validIdentity := (discoveryID.MatchString(decoded.project) && discoveryID.MatchString(decoded.service)) ||
		(decoded.project == "" && decoded.service == "" && discoveryID.MatchString(decoded.name))
	return decoded, allowed[decoded.id] && running && decoded.pid > 0 && validIdentity && len(decoded.mounts) <= 64
}

func discoverCompose(ctx context.Context, run discoveryRunner) ([]DiscoveredInstallation, []string) {
	data, err := run(ctx, "docker", "--host", discoveryDockerSocket, "ps", "--no-trunc", "--quiet")
	if err != nil {
		return nil, []string{"The local Docker socket is unavailable. Manual setup is available for container logs."}
	}
	var ids []string
	allowed := make(map[string]bool)
	for _, id := range strings.Fields(string(data)) {
		if discoveryContainerID.MatchString(id) && !allowed[id] {
			ids = append(ids, id)
			allowed[id] = true
		}
	}
	var notes []string
	if len(ids) > discoveryMaxContainers {
		ids = ids[:discoveryMaxContainers]
		notes = append(notes, "The Docker inspection limit was reached. Use manual setup for additional containers.")
	}
	var installations []DiscoveredInstallation
	for offset := 0; offset < len(ids); offset += 8 {
		args := []string{"--host", discoveryDockerSocket, "container", "inspect", "--format", discoveryContainerFields}
		batch := ids[offset:min(offset+8, len(ids))]
		requested := make(map[string]bool, len(batch))
		for _, id := range batch {
			requested[id] = true
		}
		data, err = run(ctx, "docker", append(args, batch...)...)
		if err != nil {
			notes = append(notes, "Some running Docker containers could not be inspected.")
		}
		for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
			container, ok := parseDiscoveryContainer(line, requested)
			if !ok {
				continue
			}
			server, config, base, known := discoveryConfigArguments(append([]string{container.executable}, container.args...), container.working, true)
			if server == "" {
				executable, _ := os.Readlink(fmt.Sprintf("/proc/%d/exe", container.pid))
				server = discoveryServer(executable)
				known = false
			}
			if server == "" {
				continue
			}
			install := DiscoveredInstallation{Server: server, ContainerID: container.id}
			if container.project != "" && container.service != "" {
				install.ID = "compose:" + container.project + "/" + container.service
				install.Runtime = "docker-compose"
				install.ComposeProject = container.project
				install.ComposeService = container.service
			} else {
				install.ID = "docker:" + container.name
				install.Runtime = "docker"
				install.Unit = container.name
			}
			if !known {
				install.Diagnostics = append(install.Diagnostics, "The running container uses an unresolved web server command. Enter its log path manually.")
			} else {
				root, err := os.OpenRoot(fmt.Sprintf("/proc/%d/root", container.pid))
				if err != nil {
					install.Diagnostics = append(install.Diagnostics, "The running container configuration is not readable from the Linux host.")
				} else {
					volumes := verifiedDockerVolumes(ctx, run, container.mounts)
					mapper := dockerContainerLogMapper(container, volumes)
					install = discoverConfig(install, discoveryRoot{root}, config, base, mapper)
					root.Close()
				}
			}
			installations = mergeComposeInstallation(installations, install)
		}
	}
	return installations, notes
}

func verifiedDockerVolumes(ctx context.Context, run discoveryRunner, mounts []discoveryMount) map[string]string {
	var names []string
	for _, mount := range mounts {
		if mount.Type == "volume" && mount.Driver == "local" && discoveryID.MatchString(mount.Name) && !slices.Contains(names, mount.Name) {
			names = append(names, mount.Name)
		}
	}
	verified := make(map[string]string)
	if len(names) == 0 {
		return verified
	}
	args := append([]string{"--host", discoveryDockerSocket, "volume", "inspect", "--format", discoveryVolumeFields}, names...)
	data, _ := run(ctx, "docker", args...)
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		fields := strings.Split(line, "\t")
		if len(fields) != 5 {
			continue
		}
		var name, driver, scope, location string
		var customOptions bool
		if json.Unmarshal([]byte(fields[0]), &name) != nil || json.Unmarshal([]byte(fields[1]), &driver) != nil || json.Unmarshal([]byte(fields[2]), &scope) != nil || json.Unmarshal([]byte(fields[3]), &location) != nil || json.Unmarshal([]byte(fields[4]), &customOptions) != nil {
			continue
		}
		if slices.Contains(names, name) && driver == "local" && scope == "local" && fields[4] == "false" && !customOptions && cleanAbsolutePath(location) {
			verified[name] = location
		}
	}
	return verified
}

func dockerLogMapper(mounts []discoveryMount, volumes map[string]string) discoveryMapper {
	return func(name string) (string, error) {
		if !cleanAbsolutePath(name) {
			return "", errDiscoveryPath
		}
		var selected discoveryMount
		for _, mount := range mounts {
			if cleanAbsolutePath(mount.Destination) && (name == mount.Destination || strings.HasPrefix(name, mount.Destination+"/")) && len(mount.Destination) > len(selected.Destination) {
				selected = mount
			}
		}
		if selected.Type != "bind" && (selected.Type != "volume" || selected.Driver != "local" || volumes[selected.Name] != selected.Source) {
			return "", errDiscoveryPath
		}
		if !cleanAbsolutePath(selected.Source) {
			return "", errDiscoveryPath
		}
		base, err := filepath.EvalSymlinks(selected.Source)
		if err != nil {
			return "", errDiscoveryPath
		}
		relative := strings.TrimPrefix(strings.TrimPrefix(name, selected.Destination), "/")
		canonical, err := realDiscoveryFile(filepath.Join(base, filepath.FromSlash(relative)))
		if err != nil || (relative != "" && !strings.HasPrefix(canonical, base+string(filepath.Separator))) {
			return "", errDiscoveryPath
		}
		return canonical, nil
	}
}

func dockerContainerLogMapper(container discoveryContainer, volumes map[string]string) discoveryMapper {
	baseMapper := dockerLogMapper(container.mounts, volumes)
	var hostJSONLog string
	if container.logDriver == "json-file" && cleanAbsolutePath(container.logPath) {
		if resolved, err := realDiscoveryFile(container.logPath); err == nil {
			hostJSONLog = resolved
		}
	}
	return func(name string) (string, error) {
		if stream := stdStreamName(name); stream != "" {
			if hostJSONLog != "" {
				return encodeDockerJSONTarget(stream, hostJSONLog), nil
			}
			return "", errDiscoveryPath
		}
		if resolved, err := baseMapper(name); err == nil {
			return resolved, nil
		}
		// Official nginx/httpd container images symlink /var/log/.../{access,error}.log to /dev/stdout or /dev/stderr.
		if hostJSONLog != "" && container.pid > 0 && cleanAbsolutePath(name) {
			if linkTarget, err := os.Readlink(filepath.Join(fmt.Sprintf("/proc/%d/root", container.pid), strings.TrimPrefix(name, "/"))); err == nil {
				if stream := stdStreamName(linkTarget); stream != "" {
					return encodeDockerJSONTarget(stream, hostJSONLog), nil
				}
			}
		}
		return "", errDiscoveryPath
	}
}

func encodeDockerJSONTarget(stream, hostPath string) string {
	return "docker-json:" + stream + ":" + hostPath
}

func decodeDockerJSONTarget(mapped string) (path, envelope, stream string) {
	if rest, ok := strings.CutPrefix(mapped, "docker-json:stdout:"); ok {
		return rest, "docker-json", "stdout"
	}
	if rest, ok := strings.CutPrefix(mapped, "docker-json:stderr:"); ok {
		return rest, "docker-json", "stderr"
	}
	return mapped, "", ""
}

func mergeComposeInstallation(all []DiscoveredInstallation, next DiscoveredInstallation) []DiscoveredInstallation {
	for i := range all {
		if all[i].ID != next.ID {
			continue
		}
		if all[i].Server != next.Server {
			all[i].Sites = nil
			all[i].Diagnostics = append(all[i].Diagnostics, "Replicas report different web server types. Review their logs manually.")
			return all
		}
		for _, site := range next.Sites {
			same := slices.IndexFunc(all[i].Sites, func(candidate DiscoveredSite) bool {
				return candidate.Name == site.Name && slices.Equal(candidate.Hosts, site.Hosts)
			})
			if same < 0 {
				all[i].Sites = append(all[i].Sites, site)
				continue
			}
			for _, log := range site.Logs {
				if !slices.ContainsFunc(all[i].Sites[same].Logs, func(prior DiscoveredLog) bool {
					return prior.Path == log.Path && prior.Scope == log.Scope && prior.Format == log.Format
				}) {
					all[i].Sites[same].Logs = append(all[i].Sites[same].Logs, log)
				}
			}
			all[i].Sites[same].Diagnostics = append(all[i].Sites[same].Diagnostics, site.Diagnostics...)
		}
		all[i].Diagnostics = append(all[i].Diagnostics, next.Diagnostics...)
		return all
	}
	return append(all, next)
}

func suppressCrossInstallationLogs(all []DiscoveredInstallation) {
	owners := make(map[string]string)
	shared := make(map[string]bool)
	for _, install := range all {
		for _, site := range install.Sites {
			for _, log := range site.Logs {
				if log.fileKey == "" {
					continue
				}
				if owner, seen := owners[log.fileKey]; seen && owner != install.ID {
					shared[log.fileKey] = true
				}
				owners[log.fileKey] = install.ID
			}
		}
	}
	for i := range all {
		for j := range all[i].Sites {
			for k, log := range all[i].Sites[j].Logs {
				if shared[log.fileKey] && log.Path != "" {
					all[i].Sites[j].Logs[k] = DiscoveredLog{Scope: "manual", Diagnostic: "This file is used by more than one installation. Verify its scope manually."}
				}
			}
		}
	}
}
