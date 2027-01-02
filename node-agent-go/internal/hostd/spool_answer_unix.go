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
	"time"

	"golang.org/x/sys/unix"
)

var errIsLink = errors.New("it is a link, which is not followed")

// judgeAnswerFile is the rule for an open regular file (spool_answer.go).
func judgeAnswerFile(uid uint32, links uint64, mode uint32, writers []uint32) error {
	switch {
	case !slices.Contains(writers, uid):
		return fmt.Errorf("it belongs to uid %d, which is not the owner of the directory the spool is in, root or this account", uid)
	case links != 1:
		return fmt.Errorf("it has %d names", links)
	case mode&0o022 != 0:
		return fmt.Errorf("it can be written by other accounts than its owner (mode %04o)", mode&0o7777)
	}
	return nil
}

// answerWriters is the accounts whose files are read from the spool.
func (d *spoolDir) answerWriters() ([]uint32, error) {
	root := filepath.Dir(filepath.Clean(d.path))
	var st unix.Stat_t
	if err := unix.Stat(root, &st); err != nil {
		return nil, &os.PathError{Op: "stat", Path: root, Err: err}
	}
	return []uint32{installDirUID(&st), 0, uint32(os.Geteuid())}, nil
}

// openAnswer opens name, a file the helper wrote.
func (d *spoolDir) openAnswer(name string) (*os.File, error) {
	writers, err := d.answerWriters()
	if err != nil {
		return nil, err
	}
	f, _, err := d.openJudged(name, func(fd int) error {
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			return err
		}
		return judgeAnswerFile(requestFileUID(&st), uint64(st.Nlink), uint32(st.Mode), writers)
	})
	if errors.Is(err, unix.ELOOP) {
		return nil, d.perr("read", name, errIsLink)
	}
	return f, err
}

// readAnswer reads name, a file the helper wrote, of at most max bytes.
func (d *spoolDir) readAnswer(name string, max int64) ([]byte, error) {
	f, err := d.openAnswer(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return d.readAtMost(f, name, max)
}

// modTime is when name itself was written, never what a link there names.
func (d *spoolDir) modTime(name string) (time.Time, error) {
	var st unix.Stat_t
	if err := unix.Fstatat(d.fd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return time.Time{}, d.perr("stat", name, err)
	}
	return time.Unix(st.Mtim.Unix()), nil
}
