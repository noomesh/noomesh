// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package hostd

import (
	"fmt"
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

// accounts puts these texts in the place of the machine's group and passwd
// files.
func accounts(t *testing.T, group, passwd string) {
	t.Helper()
	dir, old := t.TempDir(), accountFiles
	accountFiles = [2]string{filepath.Join(dir, "group"), filepath.Join(dir, "passwd")}
	t.Cleanup(func() { accountFiles = old })
	for i, text := range []string{group, passwd} {
		if err := os.WriteFile(accountFiles[i], []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// setHostGID names the group in the install's .env, as the operator does.
func setHostGID(t *testing.T, root, value string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(root, ".env"), []byte("NOO_HOST_GID="+value+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestAGroupIsSharedWhenAnotherAccountIsInIt(t *testing.T) {
	const passwd = "root:x:0:0:root:/root:/bin/bash\nalice:x:1001:1001::/home/alice:/bin/bash\nbob:x:1002:1002::/home/bob:/bin/bash\n"
	for _, c := range []struct {
		name, group, passwd string
		want                bool
	}{
		{"a personal group", "alice:x:1001:\nstaff:x:50:bob\n", passwd, false},
		{"the owner listed alone", "alice:x:1001:alice\n", passwd, false},
		{"a second listed member", "alice:x:1001:alice,bob\n", passwd, true},
		{"another account's primary group", "alice:x:1001:\n", passwd + "carol:x:1003:1001::/home/carol:/bin/sh\n", true},
		{"a second name of the same account", "alice:x:1001:\n", passwd + "alice2:x:1001:1001::/home/alice:/bin/sh\n", false},
		{"no line in /etc/group", "staff:x:50:bob\n", passwd, true},
	} {
		if got := sharedGroup(1001, 1001, c.group, c.passwd); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
	if sharedGroup(gatewayGID, 0, "", passwd) {
		t.Error("the gateway's own group needs no line")
	}
	accounts(t, "alice:x:1001:\n", passwd)
	if sharedHere(1001, 1001) {
		t.Error("nobody else is in the group")
	}
	accountFiles[1] += ".absent"
	if !sharedHere(1001, 1001) {
		t.Error("files that cannot be read leave the question open")
	}
}

// A group that others are in is given write only when NOO_HOST_GID names it.
func TestASharedGroupIsNotOpenedUntilItIsNamed(t *testing.T) {
	root := t.TempDir()
	_, gid, _, err := spoolOwner(root)
	if err != nil {
		t.Fatal(err)
	}
	accounts(t, "staff:x:"+strconv.Itoa(gid)+":bob\n", "bob:x:54322:54322::/home/bob:/bin/sh\n")
	spool := filepath.Join(root, ".noo-host-spool")
	note, err := EnsureControllerSpool(root, spool)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(note, "NOO_HOST_GID") || !strings.Contains(note, "or to "+strconv.Itoa(gid)+" to accept") {
		t.Errorf("note %q", note)
	}
	if st := statOf(t, spool); st.Mode&0o022 != 0 || st.Mode&0o700 != 0o700 {
		t.Errorf("mode %04o, want its owner's alone", st.Mode&0o7777)
	}
	if err := os.Remove(spool); err != nil {
		t.Fatal(err)
	}
	setHostGID(t, root, strconv.Itoa(gid))
	if note, err = EnsureControllerSpool(root, spool); err != nil || note != "" {
		t.Fatalf("note %q, err %v", note, err)
	}
	if st := statOf(t, spool); int(st.Gid) != gid || st.Mode&0o7777 != 0o3775 {
		t.Errorf("group %d mode %04o, want %d 3775", st.Gid, st.Mode&0o7777, gid)
	}
}

func TestAHostGIDOfZeroOrANameDoesNotCount(t *testing.T) {
	root := t.TempDir()
	_, want, _, err := spoolOwner(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"0", "staff", "-1", ""} {
		setHostGID(t, root, v)
		if _, gid, chosen, err := spoolOwner(root); err != nil || chosen || gid != want {
			t.Errorf("%q: group %d, chosen %v, err %v", v, gid, chosen, err)
		}
	}
	setHostGID(t, root, "\"1001\" # mine")
	if _, gid, chosen, err := spoolOwner(root); err != nil || !chosen || gid != 1001 {
		t.Errorf("group %d, chosen %v, err %v", gid, chosen, err)
	}
}

// Without the group there is no group write either.
func TestASpoolThatIsNotGivenItsGroupIsNotOpened(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root may give any group")
	}
	root := t.TempDir()
	setHostGID(t, root, "54321") // not a group of this user
	spool := filepath.Join(root, ".noo-host-spool")
	note, err := EnsureControllerSpool(root, spool)
	if err != nil || !strings.Contains(note, "not given group 54321") {
		t.Fatalf("note %q, err %v", note, err)
	}
	if st := statOf(t, spool); st.Mode&0o022 != 0 {
		t.Errorf("mode %04o", st.Mode&0o7777)
	}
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
	accounts(t, fmt.Sprintf("own:x:%d:\n", want), "")
	spool := filepath.Join(root, ".noo-host-spool")
	note, err := EnsureControllerSpool(root, spool)
	if err != nil || note != "" {
		t.Fatalf("note %q, err %v", note, err)
	}
	st := statOf(t, spool)
	if st.Mode&0o7777 != 0o3775 {
		t.Errorf("mode %04o, want 3775", st.Mode&0o7777)
	}
	if int(st.Uid) != uid || int(st.Gid) != want {
		t.Errorf("owner %d:%d, want %d:%d", st.Uid, st.Gid, uid, want)
	}
}

// The helper claims every writer's request, which the sticky bit allows only to
// the spool's owner: a spool of another account than the install's has none.
func TestASpoolThatIsNotTheInstallOwnersIsNotSticky(t *testing.T) {
	if got := spoolMode(1001, 1001); got != 0o3775 {
		t.Errorf("the install owner's: %04o", got)
	}
	if got := spoolMode(0, 1001); got != 0o2775 {
		t.Errorf("root's, in another account's install: %04o", got)
	}
	if got := spoolMode(0, 0); got != 0o3775 {
		t.Errorf("root's own install: %04o", got)
	}
	if os.Geteuid() == 0 {
		t.Skip("root gives the spool to the install's owner")
	}
	old := installDirUID
	installDirUID = func(*unix.Stat_t) uint32 { return uint32(os.Geteuid()) + 1 }
	t.Cleanup(func() { installDirUID = old })
	root := t.TempDir()
	gid := int(statOf(t, root).Gid)
	setHostGID(t, root, strconv.Itoa(gid))
	spool := filepath.Join(root, ".noo-host-spool")
	if note, err := EnsureControllerSpool(root, spool); err != nil || note != "" {
		t.Fatalf("note %q, err %v", note, err)
	}
	if st := statOf(t, spool); int(st.Uid) != os.Geteuid() || int(st.Gid) != gid || st.Mode&0o7777 != 0o2775 {
		t.Errorf("got %d:%d mode %04o, want 2775", st.Uid, st.Gid, st.Mode&0o7777)
	}
}

// Run as root, the spool goes to the owner of the install directory.
func TestRootMakesTheSpoolForTheInstallsOwner(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("only root can give a directory away")
	}
	root := t.TempDir()
	const id = 54321 // no such account: the directory's own group counts
	accounts(t, fmt.Sprintf("own:x:%d:\n", id), "")
	if err := os.Chown(root, id, id); err != nil {
		t.Fatal(err)
	}
	spool := filepath.Join(root, ".noo-host-spool")
	if _, err := EnsureControllerSpool(root, spool); err != nil {
		t.Fatal(err)
	}
	if st := statOf(t, spool); st.Uid != id || st.Gid != id || st.Mode&0o7777 != 0o3775 {
		t.Errorf("got %d:%d mode %04o", st.Uid, st.Gid, st.Mode&0o7777)
	}
	// A group the owner named is theirs to give.
	if err := os.Remove(spool); err != nil {
		t.Fatal(err)
	}
	setHostGID(t, root, "54322")
	note, err := EnsureControllerSpool(root, spool)
	if err != nil || !strings.Contains(note, "not given group 54322 yet") {
		t.Fatalf("note %q, err %v", note, err)
	}
	if st := statOf(t, spool); st.Uid != id || st.Gid == 54322 || st.Mode&0o022 != 0 {
		t.Errorf("got %d:%d mode %04o", st.Uid, st.Gid, st.Mode&0o7777)
	}
}

func TestAnExistingSpoolIsReportedAndNotChanged(t *testing.T) {
	root := t.TempDir()
	spool := filepath.Join(root, ".noo-host-spool")
	if err := os.Mkdir(spool, 0o755); err != nil {
		t.Fatal(err)
	}
	gid := int(statOf(t, spool).Gid)
	if gid == 0 { // run as root: 0 is never the spool's group
		gid = 54321
		if err := os.Chown(spool, -1, gid); err != nil {
			t.Fatal(err)
		}
	}
	setHostGID(t, root, strconv.Itoa(gid))
	for _, c := range []struct {
		mode uint32
		said bool
	}{{0o755, true}, {0o700, true}, {0o777, true}, {0o775, false}, {0o2775, false}, {0o3775, false}} {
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
	// The mode is right now, and the group is another than the one named.
	setHostGID(t, root, strconv.Itoa(gid+1))
	note, err := EnsureControllerSpool(root, spool)
	if err != nil || !strings.Contains(note, fmt.Sprintf("group %d, not %d", gid, gid+1)) {
		t.Errorf("note %q, err %v", note, err)
	}
	if got := int(statOf(t, spool).Gid); got != gid {
		t.Errorf("group %d became %d", gid, got)
	}
}

// The spool is as it should be but for who is in its group: said until the
// operator names the group.
func TestAnExistingSpoolOpenToASharedGroupIsReported(t *testing.T) {
	root := t.TempDir()
	uid, gid, _, err := spoolOwner(root)
	if err != nil {
		t.Fatal(err)
	}
	spool := filepath.Join(root, ".noo-host-spool")
	if err := os.Mkdir(spool, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(spool, uid, gid); err != nil {
		t.Fatal(err)
	}
	if err := unix.Chmod(spool, 0o2775); err != nil {
		t.Fatal(err)
	}
	group := "own:x:" + strconv.Itoa(gid) + ":"
	for _, c := range []struct {
		members string
		said    bool
	}{{"", false}, {"bob", true}} {
		accounts(t, group+c.members+"\n", "bob:x:54322:54322::/home/bob:/bin/sh\n")
		note, err := EnsureControllerSpool(root, spool)
		if err != nil {
			t.Fatal(err)
		}
		if said := strings.Contains(note, fmt.Sprintf("writable by group %d", gid)); said != c.said {
			t.Errorf("members %q: note %q", c.members, note)
		}
	}
	setHostGID(t, root, strconv.Itoa(gid))
	if note, err := EnsureControllerSpool(root, spool); err != nil || note != "" {
		t.Errorf("named: note %q, err %v", note, err)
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
	if f, err := OpenSpoolLog(dir, "hostd.log", ModeWorker); err == nil {
		_ = f.Close()
		t.Fatal("opened a symlink")
	}
}
