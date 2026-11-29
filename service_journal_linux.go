package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

const serviceJournalRoot = "/var/lib/auditglance-service-events"

func runServiceJournalCommand(args []string, output io.Writer) error {
	flags := flag.NewFlagSet("export-service-journal", flag.ContinueOnError)
	flags.SetOutput(output)
	directory := flags.String("output-dir", "", "dedicated root-owned export directory for this installation")
	units := make([]string, 0, 1)
	flags.Func("unit", "exact approved systemd .service unit (repeat for each unit)", func(unit string) error {
		units = append(units, unit)
		return nil
	})
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return errors.New("invalid service journal export options")
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected service journal export arguments")
	}
	if os.Geteuid() != 0 {
		return errors.New("service journal export requires root")
	}
	if !cleanAbsolutePath(*directory) || filepath.Dir(*directory) != serviceJournalRoot || !idPattern.MatchString(filepath.Base(*directory)) {
		return errors.New("use a dedicated output directory under " + serviceJournalRoot + " named with the approved installation UUID")
	}
	_, group, err := hostServiceAccount(false)
	if err != nil {
		return err
	}
	for path := *directory; path != "/"; path = filepath.Dir(path) {
		info, err := os.Lstat(path)
		if err != nil || !info.IsDir() || info.Mode().Perm()&0022 != 0 || info.Sys().(*syscall.Stat_t).Uid != 0 {
			return errors.New("service journal export requires real root-owned directories with no group or world write access")
		}
		if path == *directory && (info.Mode().Perm() != 0750 || info.Sys().(*syscall.Stat_t).Gid != uint32(group)) {
			return errors.New("service journal output directory requires mode 0750 and the dedicated connector group")
		}
	}
	tool := hostToolPath("journalctl")
	if tool == "" {
		return errors.New("journalctl is required for service lifecycle export")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	return publishServiceJournal(*directory, group, units, time.Now(), func(argv []string, consume func(io.Reader) error) error {
		command := exec.CommandContext(ctx, tool, argv...)
		command.Env = hostCommandEnvironment()
		stream, err := command.StdoutPipe()
		if err != nil {
			return err
		}
		defer stream.Close()
		if err := command.Start(); err != nil {
			return err
		}
		readErr := consume(stream)
		if readErr != nil {
			_ = command.Process.Kill()
		}
		waitErr := command.Wait()
		if readErr != nil {
			return readErr
		}
		if waitErr != nil {
			return errors.New("journalctl could not read local system service events")
		}
		return nil
	})
}
