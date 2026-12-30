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
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	// gatewayGID is the gateway container's own group.
	gatewayGID = 65532
	// composeGID is the group compose gives the gateway when NOO_HOST_GID is
	// not set.
	composeGID = 1000
)

// EnsureControllerSpool creates the controller's spool when it is missing:
// owned by the owner of the install directory root, with the group the gateway
// is given (NOO_HOST_GID in the install's .env, else that account's primary
// group) and the mode spoolMode gives. noo-cli/src/host_spool.rs holds the
// same rule.
//
// A primary group that others are in is not given write: the spool is then its
// owner's alone, and note says what to set.
//
// A spool that exists is never changed here, whoever runs this: the launcher
// does that, as its owner. When its group or mode is not the gateway's, or the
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
		return existingSpoolNote(root, spool), nil
	}
	uid, gid, chosen, err := spoolOwner(root)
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
	shared := !chosen && sharedHere(gid, uid)
	// A group the owner named is given as the owner, who must be in it.
	left := chosen && os.Geteuid() == 0 && uid != 0
	mode := spoolMode(uid, uid)
	if os.Geteuid() != 0 {
		mode = spoolMode(os.Geteuid(), uid)
		uid = -1 // it is this user's already
	}
	if left {
		if err := unix.Fchown(d.fd, uid, -1); err != nil {
			return "", d.perr("chown", ".", err)
		}
		return spoolNote(spool, fmt.Sprintf("not given group %d yet", gid)), nil
	}
	if shared {
		if err := unix.Fchown(d.fd, uid, -1); err != nil {
			return "", d.perr("chown", ".", err)
		}
		return fmt.Sprintf("spool %s: group %d is not known to be the install owner's alone, so the spool is not opened to it and the gateway cannot write it; set NOO_HOST_GID in %s to the number of a group only the install's owner is in, or to %d to accept this one, then run `noo stack start`",
			spool, gid, filepath.Join(root, ".env"), gid), nil
	}
	// The mode after the owner, as a change of owner can drop setgid; and only
	// then, so that no other group is given write.
	if err := unix.Fchown(d.fd, uid, gid); err != nil {
		return spoolNote(spool, fmt.Sprintf("not given group %d: %v", gid, err)), nil
	}
	if err := unix.Fchmod(d.fd, mode); err != nil {
		return "", d.perr("chmod", ".", err)
	}
	return "", nil
}

// spoolMode is the mode of a spool that belongs to spoolUID, in an install
// that belongs to installUID, whose account the helper runs as. The sticky bit
// leaves a file to the account that wrote it and to the spool's owner. The
// helper renames every writer's request to claim it, so the bit is there only
// when the spool is the helper's own.
func spoolMode(spoolUID, installUID int) uint32 {
	if spoolUID != installUID {
		return 0o2775
	}
	return 0o3775
}

// existingSpoolNote says what is not as it should be about the group and the
// mode of a spool that exists, or nothing.
func existingSpoolNote(root, spool string) string {
	var st unix.Stat_t
	if unix.Stat(spool, &st) != nil {
		return ""
	}
	uid, gid, chosen, err := spoolOwner(root)
	if err != nil {
		return ""
	}
	groups := []int{gid, gatewayGID}
	if !chosen {
		groups = append(groups, composeGID)
	}
	mode := st.Mode & 0o7777
	switch {
	case !slices.Contains(groups, int(st.Gid)):
		return spoolNote(spool, fmt.Sprintf("group %d, not %d", st.Gid, gid))
	case mode&0o030 != 0o030:
		return spoolNote(spool, fmt.Sprintf("mode %04o", mode))
	case mode&0o002 != 0:
		return fmt.Sprintf("spool %s: every account on this machine can write it (mode %04o); `noo stack start`, run as the install's owner, sets its mode", spool, mode)
	case !chosen && sharedHere(int(st.Gid), uid):
		return fmt.Sprintf("spool %s: it is writable by group %d, which other accounts are in or may be in; `noo stack start`, run as the install's owner, gives it the owner's own group, or says what to set", spool, st.Gid)
	}
	return ""
}

func spoolNote(spool, what string) string {
	return fmt.Sprintf("spool %s: the gateway may not be able to write it (%s); `noo stack start` or `noo upgrade`, run as the install's owner, sets its group and mode, or says what to set", spool, what)
}

// installDirUID is the owner of the install directory. A variable so that tests
// can give it another owner without being root.
var installDirUID = func(st *unix.Stat_t) uint32 { return st.Uid }

// spoolOwner is the owner of the install directory and the spool's group:
// NOO_HOST_GID in the install's .env (chosen), else that account's primary
// group. For a root-owned install it is the gateway's own group, so that the
// gateway is never given group 0. A NOO_HOST_GID that is 0 or not a number
// does not count, nor is one set only in noomesh.yaml seen here.
func spoolOwner(root string) (uid, gid int, chosen bool, err error) {
	var st unix.Stat_t
	if err := unix.Stat(root, &st); err != nil {
		return 0, 0, false, &os.PathError{Op: "stat", Path: root, Err: err}
	}
	uid, gid = int(installDirUID(&st)), int(st.Gid)
	set, _, _ := strings.Cut(envFileValue(filepath.Join(root, ".env"), "NOO_HOST_GID"), " #")
	if n, err := strconv.ParseUint(strings.Trim(set, " \t\"'"), 10, 31); err == nil && n != 0 {
		return uid, int(n), true, nil
	}
	if u, err := user.LookupId(strconv.Itoa(uid)); err == nil {
		if n, err := strconv.Atoi(u.Gid); err == nil {
			gid = n
		}
	}
	if gid == 0 {
		gid = gatewayGID
	}
	return uid, gid, false, nil
}

// accountFiles are the machine's group and passwd files. Tests replace them.
var accountFiles = [2]string{"/etc/group", "/etc/passwd"}

// sharedHere is sharedGroup on this machine. Files that cannot be read leave
// the question open, and the group then counts as shared.
func sharedHere(gid, owner int) bool {
	group, err := os.ReadFile(accountFiles[0])
	if err != nil {
		return true
	}
	passwd, err := os.ReadFile(accountFiles[1])
	if err != nil {
		return true
	}
	return sharedGroup(gid, owner, string(group), string(passwd))
}

// sharedGroup reports whether an account other than owner is in the group
// gid, from the text of /etc/group and /etc/passwd: a listed member that is
// not the owner, or another account that has it as its primary group. A group
// with no line in /etc/group counts as shared too (a directory service has it,
// and its members cannot be seen here), except the gateway's own.
func sharedGroup(gid, owner int, group, passwd string) bool {
	listed := gid == gatewayGID
	var owners []string
	for line := range strings.Lines(passwd) {
		f := strings.Split(strings.TrimSpace(line), ":")
		if len(f) < 4 {
			continue
		}
		uid, uidErr := strconv.Atoi(f[2])
		primary, gidErr := strconv.Atoi(f[3])
		if uidErr != nil || gidErr != nil {
			continue
		}
		if uid == owner {
			owners = append(owners, f[0])
		} else if primary == gid {
			return true
		}
	}
	for line := range strings.Lines(group) {
		f := strings.Split(strings.TrimSpace(line), ":")
		if len(f) < 4 || f[2] != strconv.Itoa(gid) {
			continue
		}
		listed = true
		for _, m := range strings.Split(f[3], ",") {
			if m = strings.TrimSpace(m); m != "" && !slices.Contains(owners, m) {
				return true
			}
		}
	}
	return !listed
}

// OpenSpoolLog opens name in the spool for appending, as every other file
// there: a regular file, never through a symlink.
func OpenSpoolLog(spool, name string) (*os.File, error) { return spoolOpenAppend(spool, name) }
