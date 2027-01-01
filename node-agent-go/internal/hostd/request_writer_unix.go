// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//go:build unix

package hostd

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"golang.org/x/sys/unix"
)

// requestFileUID is the owner of an open file. A variable so that tests can
// give a file another owner without being root.
var requestFileUID = func(st *unix.Stat_t) uint32 { return st.Uid }

// judgeRequestFile is the rule for one regular file: one of the writers owns
// it, it has one name, and its mode has none of the bits of noWrite.
func judgeRequestFile(uid uint32, links uint64, mode uint32, writers []uint32, noWrite uint32) error {
	switch {
	case !slices.Contains(writers, uid):
		return fmt.Errorf("%w (it belongs to uid %d)", errOtherWriter, uid)
	case links != 1:
		return fmt.Errorf("%w (it has %d names)", errOtherWriter, links)
	case mode&noWrite&unix.S_IWOTH != 0:
		return fmt.Errorf("%w (every account can write it: mode %04o)", errOtherWriter, mode&0o7777)
	case mode&noWrite != 0:
		return fmt.Errorf("%w (its group can write it: mode %04o)", errOtherWriter, mode&0o7777)
	}
	return nil
}

// readRequest is readFile for a file whose content the helper acts on: the
// open file must also pass judgeRequestFile, before any of it is read.
func (d *spoolDir) readRequest(name, mode string, rule fileRule, max int64) ([]byte, error) {
	var dir unix.Stat_t
	if err := unix.Fstat(d.fd, &dir); err != nil {
		return nil, d.perr("fstat", ".", err)
	}
	b, _, err := d.readJudged(name, max, func(fd int) error {
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			return err
		}
		return judgeRequestFile(requestFileUID(&st), uint64(st.Nlink), uint32(st.Mode), rule.writers(mode, dir.Uid), rule.noWrite)
	})
	return b, err
}

// judgeLogFile is the rule for a log that is there already: a regular file with
// one name that belongs to one of owners.
func judgeLogFile(st *unix.Stat_t, owners []uint32) error {
	switch uid := requestFileUID(st); {
	case st.Mode&unix.S_IFMT != unix.S_IFREG:
		return errNotRegular
	case !slices.Contains(owners, uid):
		return fmt.Errorf("it belongs to uid %d", uid)
	case st.Nlink != 1:
		return fmt.Errorf("it has %d names", st.Nlink)
	}
	return nil
}

// openLog opens name for appending. A missing one is made exclusively. One
// that is there is opened without following a link and must pass judgeLogFile;
// it is never changed to pass.
func (d *spoolDir) openLog(name, mode string) (*os.File, error) {
	path := filepath.Join(d.path, name)
	fd, err := unix.Openat(d.fd, name,
		unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY|unix.O_APPEND|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o644)
	if err == nil {
		return os.NewFile(uintptr(fd), path), nil
	}
	if !errors.Is(err, unix.EEXIST) {
		return nil, d.perr("create", name, err)
	}
	var dir, st unix.Stat_t
	if err := unix.Fstat(d.fd, &dir); err != nil {
		return nil, d.perr("fstat", ".", err)
	}
	// O_NONBLOCK so that a FIFO cannot hang the open.
	fd, err = unix.Openat(d.fd, name, unix.O_WRONLY|unix.O_APPEND|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, d.perr("open", name, err)
	}
	err = unix.Fstat(fd, &st)
	if err == nil {
		err = judgeLogFile(&st, logOwners(mode, dir.Uid))
	}
	if err != nil {
		_ = unix.Close(fd)
		return nil, d.perr("open", name, err)
	}
	return os.NewFile(uintptr(fd), path), nil
}
