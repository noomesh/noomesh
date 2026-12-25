// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//go:build unix

package hostd

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"

	"golang.org/x/sys/unix"
)

// gatewayGID is the gateway container's own group.
const gatewayGID = 65532

// EnsureControllerSpool creates the controller's spool when it is missing:
// owned by the owner of the install directory root, with that account's
// primary group (which compose gives the gateway as NOO_HOST_GID) and mode
// 2775. noo-cli/src/host_spool.rs holds the same rule.
//
// A spool that exists is never changed here, whoever runs this: the launcher
// does that, as its owner. When the gateway's group cannot write it, or the
// new one could not be given its group, note says so.
func EnsureControllerSpool(root, spool string) (note string, err error) {
	if runtime.GOOS == "darwin" {
		// Docker's file sharing on a Mac does not go by the host's group.
		return "", os.MkdirAll(spool, 0o755)
	}
	if err := os.MkdirAll(filepath.Dir(spool), 0o755); err != nil {
		return "", err
	}
	if err := os.Mkdir(spool, 0o755); err != nil {
		if !errors.Is(err, fs.ErrExist) {
			return "", err
		}
		// An existing path keeps MkdirAll's answer (a file is an error).
		if err := os.MkdirAll(spool, 0o755); err != nil {
			return "", err
		}
		var st unix.Stat_t
		if unix.Stat(spool, &st) == nil && st.Mode&0o030 != 0o030 {
			return spoolNote(spool, fmt.Sprintf("mode %04o", st.Mode&0o7777)), nil
		}
		return "", nil
	}
	uid, gid, err := spoolOwner(root)
	if err != nil {
		return "", err
	}
	d, err := openSpoolDir(spool)
	if err != nil {
		return "", err
	}
	defer d.Close()
	// Only what was made just now: this user's, and empty.
	var st unix.Stat_t
	if err := unix.Fstat(d.fd, &st); err != nil {
		return "", d.perr("fstat", ".", err)
	}
	names, err := d.names()
	if err != nil {
		return "", err
	}
	if int(st.Uid) != os.Geteuid() || len(names) != 0 {
		return "", fmt.Errorf("spool %s refused: it was replaced while it was being created", spool)
	}
	if os.Geteuid() != 0 {
		uid = -1 // it is this user's already
	}
	// The mode after the owner: a change of owner can drop setgid.
	chownErr := unix.Fchown(d.fd, uid, gid)
	if err := unix.Fchmod(d.fd, 0o2775); err != nil {
		return "", d.perr("chmod", ".", err)
	}
	if chownErr != nil {
		return spoolNote(spool, fmt.Sprintf("not given group %d: %v", gid, chownErr)), nil
	}
	return "", nil
}

func spoolNote(spool, what string) string {
	return fmt.Sprintf("spool %s: the gateway may not be able to write it (%s); `noo stack start` or `noo upgrade`, run as the install's owner, sets its group and mode", spool, what)
}

// spoolOwner is the owner of the install directory and that account's primary
// group. For a root-owned install it is the gateway's own group, so that the
// gateway is never given group 0.
func spoolOwner(root string) (uid, gid int, err error) {
	var st unix.Stat_t
	if err := unix.Stat(root, &st); err != nil {
		return 0, 0, &os.PathError{Op: "stat", Path: root, Err: err}
	}
	uid, gid = int(st.Uid), int(st.Gid)
	if u, err := user.LookupId(strconv.Itoa(uid)); err == nil {
		if n, err := strconv.Atoi(u.Gid); err == nil {
			gid = n
		}
	}
	if gid == 0 {
		gid = gatewayGID
	}
	return uid, gid, nil
}

// OpenSpoolLog opens name in the spool for appending, as every other file
// there: a regular file, never through a symlink.
func OpenSpoolLog(spool, name string) (*os.File, error) { return spoolOpenAppend(spool, name) }
