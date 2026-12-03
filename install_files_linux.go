package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
)

type hostFile struct {
	path string
	data []byte
	mode os.FileMode
	uid  int
	gid  int
}

func hostFileOwner(info os.FileInfo, uid, gid int, mode os.FileMode) bool {
	stat := info.Sys().(*syscall.Stat_t)
	return stat.Uid == uint32(uid) && stat.Gid == uint32(gid) && info.Mode().Perm() == mode
}

func currentHostBinary() (hostFile, error) {
	executable, err := os.Executable()
	if err != nil {
		return hostFile{}, errors.New("cannot locate the current connector binary")
	}
	executable, err = filepath.EvalSymlinks(executable)
	if err != nil {
		return hostFile{}, errors.New("cannot resolve the current connector binary")
	}
	binary, _, err := readHostFile(executable, 64<<20)
	if err != nil {
		return hostFile{}, errors.New("cannot read the current connector binary")
	}
	return hostFile{path: hostBinary, data: binary, mode: 0755}, nil
}

func readHostFile(path string, limit int64) ([]byte, os.FileInfo, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, nil, errors.New("expected a bounded regular file")
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, nil, errors.New("cannot read bounded file")
	}
	return data, info, nil
}

func (value hostFile) replace() error {
	file, err := os.CreateTemp(filepath.Dir(value.path), ".connector-setup-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if _, err := file.Write(value.data); err != nil {
		return err
	}
	if err := file.Chown(value.uid, value.gid); err != nil {
		return err
	}
	if err := file.Chmod(value.mode); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(file.Name(), value.path); err != nil {
		return err
	}
	return syncHostDir(filepath.Dir(value.path))
}

func syncHostDir(path string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	return file.Sync()
}

func installFiles(files []hostFile, apply func() error) (err error) {
	prior := make([]hostFile, len(files))
	for index, file := range files {
		data, info, readErr := readHostFile(file.path, 64<<20)
		if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
			return errors.New("cannot back up existing connector setup files")
		}
		if readErr == nil {
			stat := info.Sys().(*syscall.Stat_t)
			prior[index] = hostFile{path: file.path, data: data, mode: info.Mode().Perm(), uid: int(stat.Uid), gid: int(stat.Gid)}
		}
	}
	applied := 0
	defer func() {
		if err == nil {
			return
		}
		for index := applied - 1; index >= 0; index-- {
			var rollbackErr error
			if prior[index].path != "" {
				rollbackErr = prior[index].replace()
			} else if removeErr := os.Remove(files[index].path); removeErr == nil {
				rollbackErr = syncHostDir(filepath.Dir(files[index].path))
			} else if !errors.Is(removeErr, os.ErrNotExist) {
				rollbackErr = removeErr
			}
			if rollbackErr != nil {
				err = errors.Join(err, errors.New("cannot restore a previous connector setup file"))
			}
		}
	}()
	for index, file := range files {
		applied = index + 1
		if err = file.replace(); err != nil {
			return errors.New("cannot install a connector setup file")
		}
	}
	return apply()
}

func ensureHostDir(path string, mode os.FileMode, uid int, gid int) error {
	if err := os.Mkdir(path, 0700); err == nil {
		if err := os.Chown(path, uid, gid); err != nil {
			return err
		}
		return os.Chmod(path, mode)
	} else if !errors.Is(err, os.ErrExist) {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() {
		return errors.New("connector requires a real managed directory")
	}
	stat := info.Sys().(*syscall.Stat_t)
	if stat.Uid != uint32(uid) || stat.Gid != uint32(gid) || info.Mode().Perm() != mode {
		return errors.New("existing managed directory has an unexpected owner or mode")
	}
	return nil
}

func graphFiles(config Config, gid int) ([]hostFile, []hostMount, error) {
	if err := config.validateV2(); err != nil {
		return nil, nil, err
	}
	runtime, mounts, err := projectApprovedConfig(config)
	if err != nil {
		return nil, nil, err
	}
	configData, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return nil, nil, err
	}
	runtimeData, err := json.MarshalIndent(runtime, "", "  ")
	if err != nil {
		return nil, nil, err
	}
	if len(configData) >= maxConfigBytes || len(runtimeData) >= maxConfigBytes {
		return nil, nil, errors.New("approved configuration exceeds the connector size limit")
	}
	runtimeData = append(runtimeData, '\n')
	return []hostFile{
		{path: hostConfigPath, data: append(configData, '\n'), mode: 0640, uid: 0, gid: gid},
		{path: hostRuntimeConfig, data: runtimeData, mode: 0640, uid: 0, gid: gid},
		{path: hostMountsPath, data: []byte(renderApprovedMounts(mounts, hostConfigDigest(runtimeData))), mode: 0644, uid: 0, gid: 0},
	}, mounts, nil
}

func hostConfigDigest(runtime []byte) string {
	sum := sha256.Sum256(runtime)
	return hex.EncodeToString(sum[:])
}

func verifyRuntimeConfig(expected string) error {
	data, _, err := readHostFile(hostRuntimeConfig, maxConfigBytes)
	if err != nil || hostConfigDigest(data) != expected {
		return errors.New("connector runtime configuration does not match the approved mount policy")
	}
	return nil
}

func setupDirectories(uid, gid int) error {
	if err := ensureHostDir(hostConfigDir, 0750, 0, gid); err != nil {
		return fmt.Errorf("expected root:%s mode 0750 on %s", hostUser, hostConfigDir)
	}
	if err := ensureHostDir(filepath.Dir(hostMountsPath), 0755, 0, 0); err != nil {
		return errors.New("connector systemd drop-in directory must be root owned with mode 0755")
	}
	if err := ensureHostDir(hostStateDir, 0700, uid, gid); err != nil {
		return errors.New("existing connector state must belong to the service account with mode 0700")
	}
	return nil
}

func applyHostConfiguration(config Config, additions []hostFile, initial bool, promptToken func() ([]byte, error), confirmACL func(string) (bool, error), output, diagnostic io.Writer) error {
	for index, stream := range config.Streams {
		if !stream.Enabled {
			continue
		}
		if reason := inspectLogPath(stream.Path); reason != "ready" {
			return fmt.Errorf("approved stream %d must use a real local file and directory: %s", index+1, reason)
		}
	}
	uid, gid, err := hostServiceAccount(initial)
	if err != nil {
		return err
	}
	files, mounts, err := graphFiles(config, gid)
	if err != nil {
		return err
	}
	if err := setupDirectories(uid, gid); err != nil {
		return err
	}
	if initial {
		var enrollErr error
		additions = append(additions, pendingHostFile())
		err := installFiles(append(additions, files...), func() error {
			if err := preflightHostConfig(config, mounts, hostRuntimeConfig, confirmACL, diagnostic); err != nil {
				return err
			}
			enrollErr = enrollServiceAccount(uid, gid, promptToken, diagnostic)
			if enrollErr != nil {
				if enrolled, _ := hostEnrollmentIdentity(uid, gid); enrolled {
					return nil // Keep the configuration if enrollment persisted an identity before failing.
				}
			}
			return enrollErr
		})
		if err != nil {
			return err
		}
		if enrollErr != nil {
			return setupStillPending(enrollErr)
		}
		return activateHostSetup(output, diagnostic)
	}
	path, err := stageRuntimeConfig(files[1])
	if err != nil {
		return err
	}
	defer os.Remove(path)
	if err := preflightHostConfig(config, mounts, path, confirmACL, diagnostic); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	beforeActive := hostCommand(ctx, "systemctl", "is-active", "--quiet", hostUnit) == nil
	if beforeActive && hostCommand(ctx, "systemctl", "stop", hostUnit) != nil {
		err = errors.New("cannot stop the previous connector service before applying configuration")
	}
	cancel()
	if err == nil {
		err = installFiles(files, func() error { return startHostService(false) })
	}
	if err == nil {
		printHostSetupComplete(output)
		return nil
	}
	restore, restoreCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer restoreCancel()
	restoreErr := hostCommand(restore, "systemctl", "daemon-reload")
	if beforeActive {
		restoreErr = errors.Join(restoreErr, hostCommand(restore, "systemctl", "restart", hostUnit))
	} else {
		_ = hostCommand(restore, "systemctl", "stop", hostUnit)
	}
	if restoreErr != nil {
		err = errors.Join(err, errors.New("could not restore the prior connector service state"))
	}
	fmt.Fprintln(diagnostic, "Connector journal:", hostJournal)
	return err
}

func pendingHostFile() hostFile {
	return hostFile{path: hostPendingSetup, data: []byte("pending\n"), mode: 0600}
}

func legacySetupStopped() (bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	binary := hostToolPath("systemctl")
	if binary == "" {
		return false, errors.New("systemctl is unavailable")
	}
	command := exec.CommandContext(ctx, binary, "show", "--property=ActiveState", "--property=UnitFileState", hostUnit)
	command.Env = hostCommandEnvironment()
	data, err := command.Output()
	if err != nil {
		return false, errors.New("cannot inspect the previous connector service state")
	}
	states := strings.Split(string(data), "\n")
	var stopped, disabled bool
	for _, state := range states {
		stopped = stopped || state == "ActiveState=inactive" || state == "ActiveState=failed"
		disabled = disabled || state == "UnitFileState=disabled"
	}
	return stopped && disabled, nil
}

func finishHostSetup(config Config, pending bool, wizard hostWizard, diagnostic io.Writer) error {
	uid, gid, err := hostServiceAccount(false)
	if err != nil {
		return err
	}
	if err := setupDirectories(uid, gid); err != nil {
		return err
	}
	files, mounts, err := graphFiles(config, gid)
	if err != nil {
		return err
	}
	var missing []hostFile
	for index, file := range files {
		data, info, err := readHostFile(file.path, maxConfigBytes)
		if index != 0 && errors.Is(err, os.ErrNotExist) {
			missing = append(missing, file)
			continue
		}
		if err != nil || !hostFileOwner(info, file.uid, file.gid, file.mode) || (index != 0 && !bytes.Equal(data, file.data)) {
			return fmt.Errorf("cannot resume setup because %s differs from the approved configuration", file.path)
		}
	}
	if config.CAFile != "" {
		_, info, err := readHostFile(config.CAFile, 1<<20)
		if err != nil || !hostFileOwner(info, 0, 0, 0644) {
			return errors.New("cannot resume setup because the installed CA is unavailable or unmanaged")
		}
	}
	fmt.Fprintln(wizard.out, "Resuming setup with the approved log configuration.")
	if !pending {
		binary, err := currentHostBinary()
		if err != nil {
			return err
		}
		missing = append(missing, binary, pendingHostFile())
	}
	if err := installFiles(missing, func() error {
		return preflightHostConfig(config, mounts, hostRuntimeConfig, wizard.yesDefault, diagnostic)
	}); err != nil {
		return err
	}
	if err := enrollServiceAccount(uid, gid, func() ([]byte, error) { return readHostEnrollmentToken(wizard.out) }, diagnostic); err != nil {
		return setupStillPending(err)
	}
	return activateHostSetup(wizard.out, diagnostic)
}

func setupStillPending(err error) error {
	return fmt.Errorf("%w. Run sudo auditglance-connector configure to resume setup", err)
}

func activateHostSetup(output, diagnostic io.Writer) error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	wasActive := hostCommand(ctx, "systemctl", "is-active", "--quiet", hostUnit) == nil
	wasEnabled := hostCommand(ctx, "systemctl", "is-enabled", "--quiet", hostUnit) == nil
	cancel()
	if err := startHostService(true); err != nil {
		restore, stop := context.WithTimeout(context.Background(), 30*time.Second)
		defer stop()
		if !wasActive {
			_ = hostCommand(restore, "systemctl", "stop", hostUnit)
		}
		if !wasEnabled {
			_ = hostCommand(restore, "systemctl", "disable", hostUnit)
		}
		fmt.Fprintln(diagnostic, "Connector journal:", hostJournal)
		return setupStillPending(err)
	}
	if err := os.Remove(hostPendingSetup); err != nil {
		return setupStillPending(errors.New("connector started but the setup marker could not be removed"))
	}
	printHostSetupComplete(output)
	return nil
}

func startHostService(enable bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	if err := hostCommand(ctx, "systemctl", "daemon-reload"); err != nil {
		return errors.New("cannot reload the connector unit")
	}
	if err := hostCommand(ctx, "systemctl", "start", hostUnit); err != nil {
		return errors.New("connector service did not start")
	}
	for range 3 {
		if err := hostCommand(ctx, "systemctl", "is-active", "--quiet", hostUnit); err != nil {
			return errors.New("connector service exited during startup")
		}
		time.Sleep(400 * time.Millisecond)
	}
	if enable && hostCommand(ctx, "systemctl", "enable", hostUnit) != nil {
		return errors.New("cannot enable connector startup")
	}
	return nil
}

func printHostSetupComplete(output io.Writer) {
	fmt.Fprintln(output, "Connector configuration applied.")
	fmt.Fprintln(output, "Check file readiness with sudo auditglance-connector doctor.")
	fmt.Fprintln(output, "Connector journal:", hostJournal)
}

func preflightHostConfig(config Config, mounts []hostMount, path string, confirmACL func(string) (bool, error), diagnostic io.Writer) error {
	if _, err := loadConfig(path); err != nil {
		return fmt.Errorf("invalid staged connector config: %w", err)
	}
	var result bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	probeErr := runHostProbe(ctx, mounts, path, false, io.MultiWriter(diagnostic, &result))
	cancel()
	if probeErr == nil {
		return nil
	}
	denied := permissionDeniedStreams(config, result.Bytes())
	if len(denied.Streams) == 0 {
		return fmt.Errorf("connector log readiness check failed. Review the diagnostics above and retry: %w", probeErr)
	}
	rotationDirs := dockerRotationDirectories(config.Streams, denied.Streams)
	aclAvailable := hostTool("setfacl")
	if confirmACL != nil && aclAvailable {
		for _, dir := range rotationDirs {
			fmt.Fprintln(diagnostic, "Granting access also sets an inherited read ACL for Docker log rotation in", dir)
		}
		apply, err := confirmACL("Grant " + hostUser + " read-only access to the approved logs that need it?")
		if err != nil {
			return err
		}
		if apply {
			ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
			aclErr := applyReadACLs(ctx, denied, rotationDirs, diagnostic)
			cancel()
			if aclErr == nil {
				ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
				retryErr := runHostProbe(ctx, mounts, path, false, diagnostic)
				cancel()
				if retryErr == nil {
					fmt.Fprintln(diagnostic, "Read-only access verified inside the connector sandbox.")
					return nil
				}
			} else {
				fmt.Fprintf(diagnostic, "Could not grant all approved log permissions: %v\n", aclErr)
			}
		}
	}
	printReadRemediation(denied, rotationDirs, diagnostic)
	return errors.New("approved logs need read permissions. Apply the access steps above and rerun the same setup command")
}

func dockerRotationDirectory(stream V2Stream, approved []V2Stream) string {
	if stream.Envelope != "docker-json" || !cleanAbsolutePath(stream.Path) {
		return ""
	}
	dir := filepath.Dir(stream.Path)
	id := filepath.Base(dir)
	if filepath.Dir(dir) != "/var/lib/docker/containers" || !discoveryContainerID.MatchString(id) || filepath.Base(stream.Path) != id+"-json.log" {
		return ""
	}
	for _, other := range approved {
		if filepath.Dir(other.Path) == dir && (other.Path != stream.Path || other.Envelope != stream.Envelope) {
			return ""
		}
	}
	return dir
}

func dockerRotationDirectories(approved, denied []V2Stream) []string {
	var dirs []string
	for _, stream := range denied {
		dir := dockerRotationDirectory(stream, approved)
		if dir != "" && !slices.Contains(dirs, dir) && rootControlledDockerLog(stream.Path) {
			dirs = append(dirs, dir)
		}
	}
	return dirs
}

func rootControlledDockerLog(path string) bool {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || !rootControlled(info) {
		return false
	}
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		info, err := os.Lstat(dir)
		if err != nil || !info.IsDir() || !rootControlled(info) {
			return false
		}
		if dir == "/" {
			return true
		}
	}
}

func rootControlled(info os.FileInfo) bool {
	return info.Sys().(*syscall.Stat_t).Uid == 0 && info.Mode().Perm()&0022 == 0
}

func permissionDeniedStreams(config Config, diagnostics []byte) Config {
	lines := strings.Split(string(diagnostics), "\n")
	denied := Config{}
	for index, stream := range config.Streams {
		if !stream.Enabled {
			continue
		}
		expected := fmt.Sprintf("Stream %d: permission_denied", index+1)
		for _, line := range lines {
			if line == expected {
				denied.Streams = append(denied.Streams, stream)
				break
			}
		}
	}
	return denied
}

func stageRuntimeConfig(runtime hostFile) (string, error) {
	file, err := os.CreateTemp(filepath.Dir(runtime.path), ".connector-probe-*.json")
	if err != nil {
		return "", errors.New("cannot stage the candidate runtime configuration")
	}
	path := file.Name()
	_, writeErr := file.Write(runtime.data)
	chownErr := file.Chown(runtime.uid, runtime.gid)
	chmodErr := file.Chmod(runtime.mode)
	if err := errors.Join(writeErr, chownErr, chmodErr, file.Close()); err != nil {
		os.Remove(path)
		return "", errors.New("cannot stage the candidate runtime configuration")
	}
	return path, nil
}

func runHostProbe(ctx context.Context, mounts []hostMount, configPath string, probeTransport bool, output io.Writer) error {
	args := []string{"--quiet", "--wait", "--pipe", "--collect",
		"--property=User=" + hostUser, "--property=Group=" + hostUser,
		"--property=ProtectSystem=strict", "--property=ProtectHome=yes",
		"--property=PrivateTmp=yes", "--property=PrivateDevices=yes",
		"--property=InaccessiblePaths=-/run/docker.sock -/run/podman/podman.sock",
		"--property=NoNewPrivileges=yes", "--property=RuntimeMaxSec=15s"}
	binds := make([]string, 0, len(mounts))
	for _, mount := range mounts {
		binds = append(binds, mount.bindValue(false))
	}
	if len(binds) != 0 {
		args = append(args, "--property=BindReadOnlyPaths="+strings.Join(binds, " "))
	}
	args = append(args, hostBinary, "_inspect-config", configPath)
	if probeTransport {
		args = append(args, "--transport")
	}
	executable := hostToolPath("systemd-run")
	if executable == "" {
		return errors.New("systemd-run is unavailable")
	}
	command := exec.CommandContext(ctx, executable, args...)
	command.Env, command.Stdout, command.Stderr = hostCommandEnvironment(), output, output
	return command.Run()
}

func inspectApprovedConfig(path string, probeTransport bool, output io.Writer) error {
	config, err := loadConfig(path)
	if err != nil {
		return err
	}
	roots, err := trustedRoots(config.CAFile)
	if err != nil {
		return err
	}
	failed, active := false, 0
	for index, stream := range config.Streams {
		if !stream.Enabled {
			fmt.Fprintf(output, "Stream %d: disabled\n", index+1)
			continue
		}
		active++
		reason := inspectLogPath(stream.Path)
		if reason != "ready" {
			fmt.Fprintf(output, "Stream %d: %s\n", index+1, reason)
			failed = true
		} else {
			fmt.Fprintf(output, "Stream %d: readable inside the connector sandbox\n", index+1)
			if probeTransport {
				count, complete := inspectRetainedLogs(stream.Path)
				fmt.Fprintf(output, "Stream %d: %d retained log files readable\n", index+1, count)
				if !complete {
					fmt.Fprintf(output, "Stream %d: retained coverage is incomplete\n", index+1)
					failed = true
				}
			}
		}
	}
	if active == 0 {
		fmt.Fprintln(output, "No log streams are enabled. The connector will not scan logs.")
	}
	if probeTransport {
		err = probeHostedTransport(config, roots, output)
	}
	if failed {
		err = errors.Join(err, errors.New("an enabled log stream could not be read inside the connector sandbox"))
	}
	return err
}

func inspectRetainedLogs(path string) (int, bool) {
	root, err := openLogRoot(filepath.Dir(path))
	if err != nil {
		return 0, false
	}
	defer root.Close()
	candidates, err := rotatedFiles(root, filepath.Base(path))
	count, complete := 0, err == nil
	for _, candidate := range candidates {
		file, _, err := openLogFile(root, candidate)
		if err != nil {
			complete = false
			continue
		}
		file.Close()
		count++
	}
	return count, complete
}

func printReadRemediation(config Config, rotationDirs []string, output io.Writer) {
	if !hostTool("setfacl") {
		fmt.Fprintln(output, "The setfacl command is missing. Install the acl package for your distribution, then rerun setup to grant access interactively.")
		fmt.Fprintln(output, "  Debian or Ubuntu: sudo apt-get install acl")
		fmt.Fprintln(output, "  Fedora or RHEL: sudo dnf install acl")
		fmt.Fprintln(output, "  openSUSE: sudo zypper install acl")
	}
	fmt.Fprintln(output, "Grant the dedicated connector account directory listing and read access only for approved log files.")
	for _, stream := range config.Streams {
		if stream.Enabled {
			fmt.Fprintln(output, stream.Label)
			fmt.Fprintf(output, "  sudo setfacl -P -m u:%s:r-x -- %s\n", hostUser, shellWord(filepath.Dir(stream.Path)))
			fmt.Fprintf(output, "  sudo setfacl -P -m u:%s:r-- -- %s\n", hostUser, shellWord(stream.Path))
			printRetainedRemediation(stream.Path, output)
		}
	}
	for _, dir := range rotationDirs {
		fmt.Fprintln(output, "Set inherited read access for Docker-created rotations in this container directory.")
		fmt.Fprintf(output, "  sudo setfacl -P -d -m u:%s:r-- -- %s\n", hostUser, shellWord(dir))
	}
	fmt.Fprintln(output, "Keep the same named-user read ACL on approved rotations and on new log files through the web server or logrotate configuration.")
}

func printRetainedRemediation(path string, output io.Writer) {
	dir := filepath.Dir(path)
	root, err := openLogRoot(dir)
	if err != nil {
		return
	}
	defer root.Close()
	candidates, _ := rotatedFiles(root, filepath.Base(path))
	for _, candidate := range candidates {
		file, _, err := openLogFile(root, candidate)
		if err != nil {
			continue
		}
		file.Close()
		fmt.Fprintf(output, "  sudo setfacl -P -m u:%s:r-- -- %s\n", hostUser, shellWord(filepath.Join(dir, candidate.name)))
	}
}

func shellWord(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'"
}

func applyReadACLs(ctx context.Context, config Config, rotationDirs []string, output io.Writer) error {
	for _, dir := range rotationDirs {
		if err := hostCommand(ctx, "setfacl", "-P", "-d", "-m", "u:"+hostUser+":r--", "--", dir); err != nil {
			return fmt.Errorf("Docker rotation directory %s: %w", dir, err)
		}
	}
	seenDirs := make(map[string]bool)
	var allErr error
	for _, stream := range config.Streams {
		if !stream.Enabled {
			continue
		}
		dir := filepath.Dir(stream.Path)
		if !seenDirs[dir] {
			seenDirs[dir] = true
			if err := hostCommand(ctx, "setfacl", "-P", "-m", "u:"+hostUser+":r-x", "--", dir); err != nil {
				allErr = errors.Join(allErr, fmt.Errorf("directory %s: %w", dir, err))
			}
		}
		if err := hostCommand(ctx, "setfacl", "-P", "-m", "u:"+hostUser+":r--", "--", stream.Path); err != nil {
			allErr = errors.Join(allErr, fmt.Errorf("file %s: %w", stream.Path, err))
		}
		if root, err := openLogRoot(dir); err == nil {
			candidates, _ := rotatedFiles(root, filepath.Base(stream.Path))
			root.Close()
			for _, candidate := range candidates {
				rotatedPath := filepath.Join(dir, candidate.name)
				if err := hostCommand(ctx, "setfacl", "-P", "-m", "u:"+hostUser+":r--", "--", rotatedPath); err != nil {
					fmt.Fprintf(output, "Warning: could not set ACL on rotated log %s\n", rotatedPath)
				}
			}
		}
	}
	return allErr
}

func upgradeHost(output, diagnostic io.Writer) error {
	lock, err := installerLock()
	if err != nil {
		return err
	}
	defer lock.Close()
	if _, err := loadConfig(hostConfigPath); err != nil {
		return errors.New("no installed connector configuration found. Run install first")
	}
	binary, err := currentHostBinary()
	if err != nil {
		return err
	}
	files := []hostFile{binary}
	// An existing unit can carry the host administrator's approved access and hardening settings.
	if _, err := os.Lstat(hostUnitPath); errors.Is(err, os.ErrNotExist) {
		files = append(files, hostFile{path: hostUnitPath, data: hostServiceUnit, mode: 0644})
	} else if err != nil {
		return fmt.Errorf("cannot inspect the installed connector systemd unit: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	wasActive := hostCommand(ctx, "systemctl", "is-active", "--quiet", hostUnit) == nil
	if wasActive {
		if err := hostCommand(ctx, "systemctl", "stop", hostUnit); err != nil {
			return errors.New("cannot stop the connector service before upgrade")
		}
	}
	err = installFiles(files, func() error {
		if err := hostCommand(ctx, "systemctl", "daemon-reload"); err != nil {
			return errors.New("cannot reload systemd after upgrade")
		}
		if err := hostCommand(ctx, "systemctl", "start", hostUnit); err != nil {
			return errors.New("upgraded connector service did not start")
		}
		for range 3 {
			if err := hostCommand(ctx, "systemctl", "is-active", "--quiet", hostUnit); err != nil {
				return errors.New("upgraded connector service exited during startup")
			}
			time.Sleep(400 * time.Millisecond)
		}
		return nil
	})
	if err != nil {
		_ = hostCommand(ctx, "systemctl", "daemon-reload")
		if wasActive {
			_ = hostCommand(ctx, "systemctl", "restart", hostUnit)
		}
		fmt.Fprintln(diagnostic, "Connector journal:", hostJournal)
		return err
	}
	fmt.Fprintf(output, "Connector upgraded to %s and running.\n", connectorVersion)
	return nil
}

func uninstallHost(input io.Reader, output io.Writer, assumeYes bool) error {
	lock, err := installerLock()
	if err != nil {
		return err
	}
	defer lock.Close()
	if !assumeYes {
		wizard := hostWizard{input: bufio.NewReaderSize(input, 4096), out: output}
		confirmed, err := wizard.yes("Stop and remove the AuditGlance connector service, configuration, and credentials? (Your web server logs are never modified)")
		if err != nil {
			return err
		}
		if !confirmed {
			return errors.New("uninstall canceled")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	_ = hostCommand(ctx, "systemctl", "disable", "--now", hostUnit)
	for _, target := range []string{hostUnitPath, filepath.Dir(hostMountsPath), hostConfigDir, hostStateDir, hostBinary} {
		if err := os.RemoveAll(target); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("could not remove %s: %w", target, err)
		}
	}
	_ = hostCommand(ctx, "systemctl", "daemon-reload")
	fmt.Fprintln(output, "AuditGlance connector removed. Your web server configuration and log files were not modified.")
	return nil
}
