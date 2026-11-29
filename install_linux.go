package main

import (
	"context"
	_ "embed"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	hostUser          = "auditglance-weblogs"
	hostUnit          = "auditglance-web-logs-connector.service"
	hostBinary        = "/usr/local/bin/auditglance-connector"
	hostConfigDir     = "/etc/auditglance-web-logs"
	hostConfigPath    = hostConfigDir + "/connector.json"
	hostRuntimeConfig = hostConfigDir + "/runtime.json"
	hostStateDir      = "/var/lib/auditglance-web-logs"
	hostRunDir        = "/run/auditglance-web-logs"
	hostUnitPath      = "/etc/systemd/system/" + hostUnit
	hostMountsPath    = hostUnitPath + ".d/20-approved-logs.conf"
	hostJournal       = "sudo journalctl -u " + hostUnit + " -n 80 --no-pager"
)

//go:embed auditglance-web-logs-connector.service
var hostServiceUnit []byte

func runHostCommand(args []string, input io.Reader, output, diagnostic io.Writer) (bool, error) {
	if hostCommonCommand(args, output) {
		return true, nil
	}
	if len(args) == 0 {
		return false, nil
	}
	if args[0] == "export-service-journal" {
		return true, runServiceJournalCommand(args[1:], output)
	}
	if args[0] == "_verify-runtime" {
		if len(args) != 2 || os.Geteuid() == 0 {
			return true, errors.New("runtime verification requires the unprivileged connector account")
		}
		return true, verifyRuntimeConfig(args[1])
	}
	if args[0] == "_inspect-config" {
		probeTransport := len(args) == 3 && args[2] == "--transport"
		if (len(args) != 2 && !probeTransport) || os.Geteuid() == 0 {
			return true, errors.New("file inspection requires an unprivileged account and local config")
		}
		return true, inspectApprovedConfig(args[1], probeTransport, output)
	}
	switch args[0] {
	case "install", "configure", "doctor", "upgrade", "uninstall":
	default:
		return false, nil
	}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	flags.SetOutput(output)
	var file, apiBase, connectorBase, caFile *string
	var assumeYes *bool
	switch args[0] {
	case "install":
		apiBase = flags.String("api-base", "", "AuditGlance enrollment HTTPS origin")
		connectorBase = flags.String("connector-base", "", "AuditGlance mTLS HTTPS origin")
		caFile = flags.String("ca-file", "", "optional locally trusted CA certificate")
	case "configure":
		file = flags.String("file", "", "approved local v2 JSON configuration")
	case "uninstall":
		assumeYes = flags.Bool("yes", false, "skip confirmation prompt")
	}
	if err := flags.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return true, nil
		}
		return true, errors.New("invalid connector setup options")
	}
	if flags.NArg() != 0 {
		return true, errors.New("unexpected connector setup arguments")
	}
	if os.Geteuid() != 0 {
		return true, errors.New("run connector host setup with sudo")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	if err := hostCommand(ctx, "systemctl", "show", "--property=Version"); err != nil {
		return true, errors.New("connector host setup requires an active systemd service manager")
	}

	switch args[0] {
	case "install":
		if *apiBase == "" || *connectorBase == "" {
			return true, errors.New("install requires --api-base and --connector-base")
		}
		return true, installInteractive(input, output, diagnostic, *apiBase, *connectorBase, *caFile)
	case "configure":
		return true, configureHost(input, output, diagnostic, *file)
	case "upgrade":
		return true, upgradeHost(output, diagnostic)
	case "uninstall":
		return true, uninstallHost(input, output, *assumeYes)
	default:
		return true, doctorHost(output)
	}
}

func hostCommand(ctx context.Context, name string, args ...string) error {
	path := hostToolPath(name)
	if path == "" {
		return errors.New("a required host tool is unavailable")
	}
	command := exec.CommandContext(ctx, path, args...)
	command.Env = hostCommandEnvironment()
	return command.Run()
}

func hostCommandEnvironment() []string {
	return []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C", "SYSTEMD_COLORS=0"}
}

func hostTool(name string) bool {
	return hostToolPath(name) != ""
}

func hostToolPath(name string) string {
	for _, dir := range []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin"} {
		path := filepath.Join(dir, name)
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0111 != 0 {
			return path
		}
	}
	return ""
}

func hostServiceAccount(create bool) (int, int, error) {
	account, err := user.Lookup(hostUser)
	if err != nil && create {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		shell := "/usr/sbin/nologin"
		if _, err := os.Stat(shell); err != nil {
			shell = "/sbin/nologin"
		}
		if hostCommand(ctx, "useradd", "--system", "--user-group", "--no-create-home", "--home-dir", hostStateDir, "--shell", shell, hostUser) != nil {
			return 0, 0, errors.New("cannot create the dedicated connector service account")
		}
		account, err = user.Lookup(hostUser)
	}
	if err != nil {
		return 0, 0, errors.New("connector service account is missing")
	}
	uid, uidErr := strconv.Atoi(account.Uid)
	gid, gidErr := strconv.Atoi(account.Gid)
	group, groupErr := user.LookupGroup(hostUser)
	if uidErr != nil || gidErr != nil || uid <= 0 || gid <= 0 || groupErr != nil || group.Gid != account.Gid {
		return 0, 0, errors.New("connector service account must have its own non-root primary group")
	}
	groups, err := account.GroupIds()
	if err != nil || len(groups) != 1 || groups[0] != account.Gid {
		return 0, 0, errors.New("remove supplementary groups from the dedicated connector account and grant named file access instead")
	}
	return uid, gid, nil
}

type hostMount struct {
	source string
	target string
}

func projectApprovedConfig(approved Config) (Config, []hostMount, error) {
	runtime := approved
	runtime.Streams = append([]V2Stream(nil), approved.Streams...)
	var mounts []hostMount
	targets := make(map[string]string)
	for index, stream := range runtime.Streams {
		if !stream.Enabled {
			continue
		}
		dir, name := filepath.Dir(stream.Path), filepath.Base(stream.Path)
		if dir == "/" || !cleanAbsolutePath(stream.Path) || strings.ContainsAny(dir, ":\\\"\t") || strings.ContainsAny(name, ":\\\"\t") {
			return Config{}, nil, fmt.Errorf("stream %d requires a dedicated directory and a mountable absolute log path", index+1)
		}
		target := targets[dir]
		if target == "" {
			target = filepath.Join(hostRunDir, "approved-logs", strconv.Itoa(len(mounts)+1))
			targets[dir] = target
			mounts = append(mounts, hostMount{source: dir, target: target})
		}
		runtime.Streams[index].Path = filepath.Join(target, name)
	}
	return runtime, mounts, nil
}

func (mount hostMount) bindValue(unitFile bool) string {
	source := mount.source
	if unitFile {
		source = strings.ReplaceAll(source, "%", "%%")
	}
	return strconv.Quote(source) + ":" + mount.target + ":norbind"
}

func renderApprovedMounts(mounts []hostMount, configDigest string) string {
	var config strings.Builder
	config.WriteString("[Service]\nBindReadOnlyPaths=\n")
	for _, mount := range mounts {
		fmt.Fprintf(&config, "BindReadOnlyPaths=%s\n", mount.bindValue(true))
	}
	if configDigest != "" {
		fmt.Fprintf(&config, "ExecStartPre=%s _verify-runtime %s\n", hostBinary, configDigest)
	}
	return config.String()
}

func installerLock() (*os.File, error) {
	file, err := os.OpenFile("/run/lock/auditglance-web-logs-install.lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, errors.New("cannot open the connector setup lock")
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		file.Close()
		return nil, errors.New("another connector setup is in progress")
	}
	return file, nil
}
