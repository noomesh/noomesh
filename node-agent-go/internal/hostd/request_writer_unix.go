// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//go:build unix

package hostd

import (
	"fmt"
	"slices"

	"golang.org/x/sys/unix"
)

// requestFileUID is the owner of an open file. A variable so that tests can
// give a file another owner without being root.
var requestFileUID = func(st *unix.Stat_t) uint32 { return st.Uid }

// judgeRequestFile is the rule for one regular file: one of the writers owns
// it, it has one name, and it is not writable by every account.
func judgeRequestFile(uid uint32, links uint64, mode uint32, writers []uint32) error {
	switch {
	case !slices.Contains(writers, uid):
		return fmt.Errorf("%w (it belongs to uid %d)", errOtherWriter, uid)
	case links != 1:
		return fmt.Errorf("%w (it has %d names)", errOtherWriter, links)
	case mode&unix.S_IWOTH != 0:
		return fmt.Errorf("%w (every account can write it: mode %04o)", errOtherWriter, mode&0o7777)
	}
	return nil
}

// readRequest is readFile for a file whose content the helper acts on: the
// open file must also pass judgeRequestFile, before any of it is read.
func (d *spoolDir) readRequest(name, mode string, writers writerSet, max int64) ([]byte, error) {
	var dir unix.Stat_t
	if err := unix.Fstat(d.fd, &dir); err != nil {
		return nil, d.perr("fstat", ".", err)
	}
	b, _, err := d.readJudged(name, max, func(fd int) error {
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			return err
		}
		return judgeRequestFile(requestFileUID(&st), uint64(st.Nlink), uint32(st.Mode), writers(mode, dir.Uid))
	})
	return b, err
}
