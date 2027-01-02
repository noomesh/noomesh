// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//go:build unix

package hostd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const (
	testOwnerUID = 1001 // the install's owner, or the agent's account on a node
	testAgentUID = 990
	testOtherUID = 54321
)

// writtenBy makes every file in the spool look as if uid wrote it.
func writtenBy(t *testing.T, uid uint32) {
	t.Helper()
	old := requestFileUID
	requestFileUID = func(*unix.Stat_t) uint32 { return uid }
	t.Cleanup(func() { requestFileUID = old })
}

func agentAccountIs(t *testing.T, uid uint32, known bool) {
	t.Helper()
	old := agentUID
	agentUID = func() (uint32, bool) { return uid, known }
	t.Cleanup(func() { agentUID = old })
}

func TestARequestIsTakenFromTheInstallsOwnWriters(t *testing.T) {
	agentAccountIs(t, testAgentUID, true)
	for _, c := range []struct {
		mode string
		uid  uint32
		want bool
	}{
		{ModeController, testOwnerUID, true},
		{ModeController, gatewayUID, true},
		{ModeController, 0, true},
		{ModeController, uint32(os.Geteuid()), true},
		{ModeController, testOtherUID, false},
		{ModeController, testAgentUID, false},
		{"", gatewayUID, true}, // no mode is the controller's
		{"", testOtherUID, false},
		{ModeWorker, testOwnerUID, true},
		{ModeWorker, testAgentUID, true},
		{ModeWorker, 0, true},
		{ModeWorker, gatewayUID, false},
		{ModeWorker, testOtherUID, false},
	} {
		err := judgeRequestFile(c.uid, 1, 0o100644, requestWriters(c.mode, testOwnerUID), requestRule.noWrite)
		if (err == nil) != c.want || err != nil && !errors.Is(err, errOtherWriter) {
			t.Errorf("mode %q uid %d: %v, want taken %v", c.mode, c.uid, err, c.want)
		}
	}
	agentAccountIs(t, testAgentUID, false)
	if judgeRequestFile(testAgentUID, 1, 0o100644, requestWriters(ModeWorker, 0), requestRule.noWrite) == nil {
		t.Error("a machine without the agent's account has no such writer")
	}
}

func TestARequestFileHasOneNameAndOneWriter(t *testing.T) {
	writers := []uint32{testOwnerUID}
	for _, c := range []struct {
		links uint64
		mode  uint32
		want  bool
	}{
		{1, 0o100644, true},
		{1, 0o100640, true},
		{1, 0o100664, true},
		{2, 0o100644, false},
		{0, 0o100644, false},
		{1, 0o100646, false},
		{1, 0o100666, false},
		{1, 0o100602, false},
	} {
		if err := judgeRequestFile(testOwnerUID, c.links, c.mode, writers, requestRule.noWrite); (err == nil) != c.want {
			t.Errorf("%d name(s), mode %o: %v, want taken %v", c.links, c.mode, err, c.want)
		}
	}
	// The keep file is also not its group's to write.
	for mode, want := range map[uint32]bool{0o100644: true, 0o100640: true, 0o100664: false, 0o100620: false, 0o100646: false} {
		if err := judgeRequestFile(testOwnerUID, 1, mode, writers, keepRule.noWrite); (err == nil) != want {
			t.Errorf("keep file, mode %o: %v, want taken %v", mode, err, want)
		}
	}
}

// A log that is there already is appended to only when the helper's own
// accounts wrote it: on a node that is root, and never the spool's owner.
func TestALogIsAppendedToOnlyWhenItIsTheHelpersOwn(t *testing.T) {
	self := uint32(os.Geteuid())
	if got := logOwners(ModeWorker, testOwnerUID); !slices.Equal(got, []uint32{0, self}) {
		t.Errorf("worker: %v", got)
	}
	for _, mode := range []string{ModeController, ""} {
		if got := logOwners(mode, testOwnerUID); !slices.Equal(got, []uint32{testOwnerUID, 0, self}) {
			t.Errorf("mode %q: %v", mode, got)
		}
	}
	for name, place := range map[string]func(t *testing.T, p string){
		"another owner": func(t *testing.T, _ string) { writtenBy(t, testOtherUID) },
		"a second name": linkBeside,
		"a pipe": func(t *testing.T, p string) {
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
			if err := unix.Mkfifo(p, 0o644); err != nil {
				t.Fatal(err)
			}
			// A reader, so that the open itself succeeds.
			fd, err := unix.Open(p, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = unix.Close(fd) })
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			p := filepath.Join(dir, "hostd.log")
			for _, line := range []string{"one\n", "two\n"} { // made, then gone on with
				f, err := OpenSpoolLog(dir, "hostd.log", ModeWorker)
				if err != nil {
					t.Fatal(err)
				}
				_, err = f.WriteString(line)
				_ = f.Close()
				if err != nil {
					t.Fatal(err)
				}
			}
			if b, err := os.ReadFile(p); err != nil || string(b) != "one\ntwo\n" {
				t.Fatalf("%q %v", b, err)
			}
			place(t, p)
			if f, err := OpenSpoolLog(dir, "hostd.log", ModeWorker); err == nil {
				_ = f.Close()
				t.Error("opened")
			}
		})
	}
}

// A pipe at the log's name that nobody reads is refused at once: the open does
// not wait for a reader.
func TestALogThatIsAPipeWithoutAReaderIsRefusedAtOnce(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "hostd.log")
	if err := unix.Mkfifo(p, 0o644); err != nil {
		t.Fatal(err)
	}
	opened := make(chan error, 1)
	go func() {
		f, err := OpenSpoolLog(dir, "hostd.log", ModeWorker)
		if err == nil {
			_ = f.Close()
		}
		opened <- err
	}()
	select {
	case err := <-opened:
		if err == nil {
			t.Error("opened")
		}
	case <-time.After(10 * time.Second):
		// A reader lets the open go on, so that the goroutine ends.
		if fd, err := unix.Open(p, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0); err == nil {
			<-opened
			_ = unix.Close(fd)
		}
		t.Fatal("the open waits for a reader")
	}
}

// A result says which request it answers, whether that ran or was refused, and
// a result under a request's name runs nothing.
func TestAResultNamesItsRequestAndIsNoRequestItself(t *testing.T) {
	e, fr := testEngine(t)
	ownContainers(fr)
	var said []string
	e.Logf = func(f string, a ...any) { said = append(said, fmt.Sprintf(f, a...)) }
	p := putRequest(t, e)
	e.ScanOnce(context.Background())
	if r := readResult(t, e.Spool, "c"); !r.OK || r.Request != "c" || len(acted(fr)) != 1 {
		t.Fatalf("%+v, ran %v", r, fr.joined())
	}
	if err := os.Rename(filepath.Join(e.Spool, "c"+resultSuffix), filepath.Join(e.Spool, "d"+cmdSuffix)); err != nil {
		t.Fatal(err)
	}
	fr.calls, said = nil, nil
	e.ScanOnce(context.Background())
	if r := readResult(t, e.Spool, "d"); r.OK || r.RC == 0 || r.Request != "d" || r.Stderr != isResultText || len(fr.calls) != 0 {
		t.Errorf("%+v, ran %v", r, fr.joined())
	}
	if !slices.Contains(said, "REJECT d: it is a result, not a request") {
		t.Errorf("logged %q", said)
	}
	if _, err := os.Lstat(p); !os.IsNotExist(err) {
		t.Errorf("the request is still there: %v", err)
	}
}

// assertNotTaken scans the spool and wants the request "c" refused for its
// writer, with nothing run and nothing left to claim.
func assertNotTaken(t *testing.T, e *Engine, fr *fakeRunner) {
	t.Helper()
	e.ScanOnce(context.Background())
	if r := readResult(t, e.Spool, "c"); r.OK || r.RC == 0 || r.Stderr != otherWriterText {
		t.Errorf("want a refusal for the writer, got %+v", r)
	}
	if len(fr.calls) != 0 {
		t.Errorf("ran %v", fr.joined())
	}
	for _, n := range []string{"c" + cmdSuffix, "c" + cmdSuffix + processingSuffix} {
		if _, err := os.Lstat(filepath.Join(e.Spool, n)); !os.IsNotExist(err) {
			t.Errorf("%s is still there: %v", n, err)
		}
	}
}

func putRequest(t *testing.T, e *Engine) string {
	t.Helper()
	p := filepath.Join(e.Spool, "c"+cmdSuffix)
	if err := os.WriteFile(p, validCommandJSON(t), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestARequestOfAnotherAccountRunsNothing(t *testing.T) {
	e, fr := testEngine(t)
	writtenBy(t, testOtherUID)
	putRequest(t, e)
	assertNotTaken(t, e, fr)
}

func TestTheGatewaysRequestRunsOnTheControllerOnly(t *testing.T) {
	agentAccountIs(t, 0, false)
	writtenBy(t, gatewayUID)
	e, fr := testEngine(t)
	ownContainers(fr)
	putRequest(t, e)
	e.ScanOnce(context.Background())
	if r := readResult(t, e.Spool, "c"); !r.OK || len(acted(fr)) != 1 {
		t.Errorf("%+v, ran %v", r, fr.joined())
	}
	if os.Geteuid() == gatewayUID {
		return // this user is the worker spool's owner then
	}
	e, fr = testEngine(t)
	e.Mode = ModeWorker
	putRequest(t, e)
	assertNotTaken(t, e, fr)
}

func TestARequestWithASecondNameRunsNothing(t *testing.T) {
	e, fr := testEngine(t)
	other := filepath.Join(e.Root, "elsewhere")
	if err := os.WriteFile(other, validCommandJSON(t), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(other, filepath.Join(e.Spool, "c"+cmdSuffix)); err != nil {
		t.Fatal(err)
	}
	assertNotTaken(t, e, fr)
	if b, err := os.ReadFile(other); err != nil || string(b) != string(validCommandJSON(t)) {
		t.Errorf("the other name's content: %q %v", b, err)
	}
}

func TestARequestEveryAccountCanWriteRunsNothing(t *testing.T) {
	e, fr := testEngine(t)
	if err := os.Chmod(putRequest(t, e), 0o666); err != nil {
		t.Fatal(err)
	}
	assertNotTaken(t, e, fr)
}

// The keep file goes through the same check as a request.
func TestAKeepFileOfAnotherAccountIsNotRead(t *testing.T) {
	for _, mode := range []string{ModeController, ModeWorker} {
		for name, place := range map[string]func(t *testing.T, keep string){
			"another owner": func(t *testing.T, _ string) { writtenBy(t, testOtherUID) },
			"a second name": linkBeside,
			"write for all": chmodAll,
			"write for the group": func(t *testing.T, keep string) {
				if err := os.Chmod(keep, 0o664); err != nil {
					t.Fatal(err)
				}
			},
		} {
			t.Run(mode+"/"+name, func(t *testing.T) {
				e, fr := testEngine(t)
				e.Mode = mode
				oneSuperseded(fr)
				keep := writeKeep(t, e.Spool, currentKeep())
				if line, _ := e.supersededImages(context.Background(), "c", keep, true); strings.Contains(line, "SKIPPED") {
					t.Fatalf("the owner's own: %s", line)
				}
				fr.calls = nil
				place(t, keep)
				line, _ := e.supersededImages(context.Background(), "c", keep, false)
				if !strings.Contains(line, "SKIPPED") || !strings.Contains(line, errOtherWriter.Error()) || len(fr.calls) != 0 {
					t.Errorf("%s; ran %v", line, fr.joined())
				}
			})
		}
	}
}

// On a controller the noo CLI writes the keep file, as the spool's owner or as
// root; the helper's own account is taken too. The gateway writes requests, not
// this file.
func TestAControllersKeepFileIsTheSpoolOwnersOrRoots(t *testing.T) {
	agentAccountIs(t, testAgentUID, true)
	if got := keepWriters(ModeController, testOwnerUID); !slices.Equal(got, []uint32{testOwnerUID, 0, uint32(os.Geteuid())}) {
		t.Errorf("controller: %v", got)
	}
	if got := keepWriters(ModeWorker, testOwnerUID); !slices.Contains(got, testAgentUID) || !slices.Contains(got, testOwnerUID) {
		t.Errorf("node: %v", got)
	}
	if os.Geteuid() == gatewayUID {
		t.Skip("this user is the spool's owner")
	}
	for _, c := range []struct {
		uid  uint32
		want bool
	}{{uint32(os.Geteuid()), true}, {0, true}, {gatewayUID, false}} {
		e, fr := testEngine(t)
		oneSuperseded(fr)
		keep := writeKeep(t, e.Spool, currentKeep())
		writtenBy(t, c.uid)
		line, _ := e.supersededImages(context.Background(), "c", keep, true)
		if taken := !strings.Contains(line, errOtherWriter.Error()); taken != c.want || taken == strings.Contains(line, "SKIPPED") {
			t.Errorf("uid %d: %s", c.uid, line)
		}
	}
}

// A request that cannot be claimed is logged once with the reason, not at each
// scan, and runs when it can be claimed.
func TestARequestThatCannotBeClaimedIsLoggedOnce(t *testing.T) {
	e, fr := testEngine(t)
	ownContainers(fr)
	var said []string
	e.Logf = func(f string, a ...any) {
		if line := fmt.Sprintf(f, a...); strings.Contains(line, "cannot claim") {
			said = append(said, line)
		}
	}
	putRequest(t, e)
	// A directory where the claimed file goes: the rename is refused.
	inTheWay := filepath.Join(e.Spool, "c"+cmdSuffix+processingSuffix)
	if err := os.Mkdir(inTheWay, 0o755); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		e.ScanOnce(context.Background())
	}
	if len(said) != 1 || !strings.Contains(said[0], "c"+cmdSuffix) || !strings.Contains(said[0], unix.EISDIR.Error()) || len(fr.calls) != 0 {
		t.Fatalf("logged %q, ran %v", said, fr.joined())
	}
	if err := os.Remove(inTheWay); err != nil {
		t.Fatal(err)
	}
	e.ScanOnce(context.Background())
	if r := readResult(t, e.Spool, "c"); !r.OK {
		t.Errorf("%+v", r)
	}
	// One that is gone says nothing, and does not count any more.
	e.ScanOnce(context.Background())
	e.sayUnclaimed("gone"+cmdSuffix, &os.PathError{Op: "rename", Path: "gone", Err: unix.ENOENT})
	if len(said) != 1 || len(e.claimSaid) != 0 {
		t.Errorf("logged %q, kept %v", said, e.claimSaid)
	}
	for i := range 2 * maxClaimSaid {
		e.sayUnclaimed(fmt.Sprintf("%d%s", i, cmdSuffix), unix.EPERM)
	}
	if len(e.claimSaid) != maxClaimSaid || len(said) != 1+maxClaimSaid {
		t.Errorf("kept %d, logged %d", len(e.claimSaid), len(said))
	}
}

func linkBeside(t *testing.T, p string) {
	t.Helper()
	if err := os.Link(p, p+".other"); err != nil {
		t.Fatal(err)
	}
}

func chmodAll(t *testing.T, p string) {
	t.Helper()
	if err := os.Chmod(p, 0o666); err != nil {
		t.Fatal(err)
	}
}
