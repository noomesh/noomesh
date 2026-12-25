// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package hostd

import (
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func statOf(t *testing.T, path string) unix.Stat_t {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		t.Fatal(err)
	}
	return st
}

// The mode does not depend on the umask, and the owner and group are the
// install directory's owner and that account's primary group.
func TestAMissingControllerSpoolIsMadeForTheGatewaysGroup(t *testing.T) {
	old := unix.Umask(0o077)
	defer unix.Umask(old)
	root := t.TempDir()
	uid := os.Geteuid()
	want := 65532 // a root-owned install
	if uid != 0 {
		u, err := user.LookupId(strconv.Itoa(uid))
		if err != nil {
			t.Skipf("this user has no account: %v", err)
		}
		if want, err = strconv.Atoi(u.Gid); err != nil {
			t.Fatal(err)
		}
	}
	spool := filepath.Join(root, ".noo-host-spool")
	note, err := EnsureControllerSpool(root, spool)
	if err != nil || note != "" {
		t.Fatalf("note %q, err %v", note, err)
	}
	st := statOf(t, spool)
	if st.Mode&0o7777 != 0o2775 {
		t.Errorf("mode %04o, want 2775", st.Mode&0o7777)
	}
	if int(st.Uid) != uid || int(st.Gid) != want {
		t.Errorf("owner %d:%d, want %d:%d", st.Uid, st.Gid, uid, want)
	}
}

// Run as root, the spool goes to the owner of the install directory.
func TestRootMakesTheSpoolForTheInstallsOwner(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("only root can give a directory away")
	}
	root := t.TempDir()
	const id = 54321 // no such account: the directory's own group counts
	if err := os.Chown(root, id, id); err != nil {
		t.Fatal(err)
	}
	spool := filepath.Join(root, ".noo-host-spool")
	if _, err := EnsureControllerSpool(root, spool); err != nil {
		t.Fatal(err)
	}
	if st := statOf(t, spool); st.Uid != id || st.Gid != id || st.Mode&0o7777 != 0o2775 {
		t.Errorf("got %d:%d mode %04o", st.Uid, st.Gid, st.Mode&0o7777)
	}
}

func TestAnExistingSpoolIsReportedAndNotChanged(t *testing.T) {
	root := t.TempDir()
	spool := filepath.Join(root, ".noo-host-spool")
	if err := os.Mkdir(spool, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		mode uint32
		said bool
	}{{0o755, true}, {0o700, true}, {0o775, false}, {0o2775, false}} {
		if err := unix.Chmod(spool, c.mode); err != nil {
			t.Fatal(err)
		}
		note, err := EnsureControllerSpool(root, spool)
		if err != nil {
			t.Fatal(err)
		}
		if said := strings.Contains(note, "noo stack start"); said != c.said {
			t.Errorf("mode %04o: note %q", c.mode, note)
		}
		if got := statOf(t, spool).Mode & 0o7777; got != c.mode {
			t.Errorf("mode %04o became %04o", c.mode, got)
		}
	}
}

func TestAFileWhereTheSpoolBelongsIsRefused(t *testing.T) {
	root := t.TempDir()
	spool := filepath.Join(root, ".noo-host-spool")
	if err := os.WriteFile(spool, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := EnsureControllerSpool(root, spool); err == nil {
		t.Fatal("accepted a file as the spool")
	}
}

func TestTheSpoolLogIsNotWrittenThroughALink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("kept"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "hostd.log")); err != nil {
		t.Fatal(err)
	}
	if f, err := OpenSpoolLog(dir, "hostd.log"); err == nil {
		_ = f.Close()
		t.Fatal("opened a symlink")
	}
}
