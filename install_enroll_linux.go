package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
	"unsafe"
)

func readHostEnrollmentToken(output io.Writer) ([]byte, error) {
	terminal, err := os.OpenFile("/dev/tty", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, errors.New("enrollment requires an interactive terminal so token input can be hidden")
	}
	defer terminal.Close()
	var original syscall.Termios
	if _, _, err := syscall.Syscall(syscall.SYS_IOCTL, terminal.Fd(), syscall.TCGETS, uintptr(unsafe.Pointer(&original))); err != 0 {
		return nil, errors.New("cannot read terminal settings")
	}
	hidden := original
	hidden.Lflag &^= syscall.ECHO | syscall.ECHONL

	interrupts := make(chan os.Signal, 1)
	signal.Notify(interrupts, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(interrupts)
	if _, _, err := syscall.Syscall(syscall.SYS_IOCTL, terminal.Fd(), syscall.TCSETS, uintptr(unsafe.Pointer(&hidden))); err != 0 {
		return nil, errors.New("cannot disable token echo")
	}
	defer func() {
		syscall.Syscall(syscall.SYS_IOCTL, terminal.Fd(), syscall.TCSETS, uintptr(unsafe.Pointer(&original)))
		fmt.Fprintln(output)
	}()
	fmt.Fprintln(output, "Copy the one-time enrollment token from AuditGlance. Your input will be hidden.")
	fmt.Fprint(output, "Paste the token, then press Enter: ")
	type inputResult struct {
		data []byte
		err  error
	}
	result := make(chan inputResult, 1)
	go func() {
		reader := bufio.NewReaderSize(terminal, 1026)
		data, err := reader.ReadSlice('\n')
		result <- inputResult{data: data, err: err}
	}()
	select {
	case <-interrupts:
		return nil, errors.New("enrollment was interrupted")
	case token := <-result:
		if token.err != nil {
			clear(token.data)
			return nil, errors.New("cannot read the enrollment token")
		}
		trimmed := bytes.TrimSpace(token.data)
		if len(trimmed) == 0 || len(trimmed) > 1024 || bytes.IndexAny(trimmed, "\r\n\t ") >= 0 {
			clear(token.data)
			return nil, errors.New("invalid enrollment token format")
		}
		secret := bytes.Clone(trimmed)
		clear(token.data)
		return secret, nil
	}
}

func hostEnrollmentIdentity(uid, gid int) (bool, error) {
	info, err := os.Lstat(filepath.Join(hostStateDir, identityFilename))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil || !info.Mode().IsRegular() || !hostFileOwner(info, uid, gid, 0600) {
		return false, errors.New("cannot use the existing connector identity. Check that it belongs to the connector account and has mode 0600")
	}
	return true, nil
}

func enrollServiceAccount(uid, gid int, prompt func() ([]byte, error), diagnostic io.Writer) error {
	if enrolled, err := hostEnrollmentIdentity(uid, gid); err != nil {
		return err
	} else if enrolled {
		fmt.Fprintln(diagnostic, "Reusing the existing connector identity.")
		return nil
	}
	if prompt == nil {
		return errors.New("initial setup needs an interactive enrollment token")
	}
	executable := hostToolPath("runuser")
	if executable == "" {
		return errors.New("runuser is required for unprivileged enrollment")
	}
	token, err := prompt()
	if err != nil {
		return err
	}
	defer clear(token)
	directory, err := os.MkdirTemp("/run", "auditglance-enroll-*")
	if err != nil {
		return errors.New("cannot create a private enrollment directory under /run")
	}
	defer os.Remove(directory)
	if err := os.Chown(directory, 0, gid); err != nil {
		return errors.New("cannot set enrollment directory ownership")
	}
	if err := os.Chmod(directory, 0710); err != nil {
		return errors.New("cannot restrict enrollment directory access")
	}
	path := filepath.Join(directory, "token")
	defer os.Remove(path)
	if err := (hostFile{path: path, data: token, mode: 0600, uid: uid, gid: gid}).replace(); err != nil {
		return errors.New("cannot write the private temporary enrollment token")
	}
	clear(token)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, executable, "-u", hostUser, "--", hostBinary,
		"-config", hostConfigPath, "-enroll-token-file", path, "-enroll-only")
	command.Env = hostCommandEnvironment()
	if err := command.Run(); err != nil {
		return errors.New("enrollment failed. Confirm the HTTPS origins and CA, and issue a fresh token if it was already used")
	}
	if enrolled, err := hostEnrollmentIdentity(uid, gid); err != nil {
		return err
	} else if !enrolled {
		return errors.New("enrollment did not persist a connector identity")
	}
	return nil
}
