// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//go:build unix

package hostd

import (
	"errors"
	"os/exec"
	"syscall"
)

// ownGroup makes cmd the leader of a new process group.
func ownGroup(cmd *exec.Cmd) { cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} }

// signalGroup sends TERM, or KILL, to every process of cmd's group.
func signalGroup(cmd *exec.Cmd, kill bool) error {
	sig := syscall.SIGTERM
	if kill {
		sig = syscall.SIGKILL
	}
	return syscall.Kill(-cmd.Process.Pid, sig)
}

var errSpoolFileLocked = errors.New("locked by another process")

// lockSpoolFile takes dir/name's lock without waiting. The lock ends with the
// process; children do not inherit it (the descriptor is close-on-exec).
func lockSpoolFile(dir, name string) (func(), error) {
	d, err := openSpoolDir(dir)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	f, err := d.openLock(name)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, errSpoolFileLocked
		}
		return nil, err
	}
	return func() { _ = f.Close() }, nil
}
