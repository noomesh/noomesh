// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//go:build unix

package hostd

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// answerReaders is every way to read a file the helper wrote: the file it
// reads in a spool, and the read.
var answerReaders = map[string]struct {
	file string
	read func(spool string) error
}{
	"heartbeat": {HeartbeatFile, func(spool string) error { _, err := ReadHeartbeat(spool); return err }},
	"result":    {"a" + resultSuffix, func(spool string) error { _, err := ReadResult(spool, "a"); return err }},
	"payload":   {"a" + LogOutSuffix, func(spool string) error { _, err := ReadLogOut(spool, "a"); return err }},
	"follower": {JournalFollowFile, func(spool string) error {
		f, err := OpenAnswer(filepath.Join(spool, JournalFollowFile))
		if err == nil {
			_ = f.Close()
		}
		return err
	}},
}

// putAnswer writes p with mode 0644, whatever the umask of the test run.
func putAnswer(t *testing.T, p, text string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestEveryReaderOfAHelperFileReadsItByOneRule(t *testing.T) {
	places := map[string]struct {
		place func(t *testing.T, p string)
		want  string
	}{
		"a link": {func(t *testing.T, p string) {
			if err := os.Rename(p, p+".elsewhere"); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(p+".elsewhere", p); err != nil {
				t.Fatal(err)
			}
		}, "it is a link, which is not followed"},
		"a directory": {func(t *testing.T, p string) {
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(p, 0o755); err != nil {
				t.Fatal(err)
			}
		}, "not a regular file"},
		"a pipe": {func(t *testing.T, p string) {
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
			if err := unix.Mkfifo(p, 0o644); err != nil {
				t.Fatal(err)
			}
		}, "not a regular file"},
		"a second name": {func(t *testing.T, p string) {
			if err := os.Link(p, p+".other"); err != nil {
				t.Fatal(err)
			}
		}, "it has 2 names"},
		"its group's to write": {func(t *testing.T, p string) {
			if err := os.Chmod(p, 0o664); err != nil {
				t.Fatal(err)
			}
		}, "(mode 0664)"},
		"everyone's to write": {func(t *testing.T, p string) {
			if err := os.Chmod(p, 0o646); err != nil {
				t.Fatal(err)
			}
		}, "(mode 0646)"},
		"another owner": {func(t *testing.T, _ string) { writtenBy(t, testOtherUID) }, "it belongs to uid 54321"},
	}
	for reader, r := range answerReaders {
		t.Run(reader+"/as the helper writes it", func(t *testing.T) {
			spool := t.TempDir()
			if err := r.read(spool); !os.IsNotExist(err) {
				t.Fatalf("a missing file reads as missing, got %v", err)
			}
			putAnswer(t, filepath.Join(spool, r.file), "{}")
			if err := r.read(spool); err != nil {
				t.Fatal(err)
			}
		})
		for name, c := range places {
			t.Run(reader+"/"+name, func(t *testing.T) {
				spool := t.TempDir()
				p := filepath.Join(spool, r.file)
				putAnswer(t, p, "{}")
				c.place(t, p)
				err := r.read(spool)
				if err == nil || os.IsNotExist(err) || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), p) {
					t.Fatalf("got %v, want an error that names the file and says %q", err, c.want)
				}
			})
		}
		t.Run(reader+"/a linked spool", func(t *testing.T) {
			spool := t.TempDir()
			putAnswer(t, filepath.Join(spool, r.file), "{}")
			link := filepath.Join(t.TempDir(), "spool")
			if err := os.Symlink(spool, link); err != nil {
				t.Fatal(err)
			}
			if err := r.read(link); err == nil || os.IsNotExist(err) {
				t.Fatalf("read through a linked spool: %v", err)
			}
		})
	}
}

func TestAHelperFileHasASizeLimit(t *testing.T) {
	spool := t.TempDir()
	putAnswer(t, filepath.Join(spool, "a"), "1234")
	if b, err := readAnswerAtMost(spool, "a", 4); err != nil || string(b) != "1234" {
		t.Fatalf("at the limit: %q, %v", b, err)
	}
	if b, err := readAnswerAtMost(spool, "a", 3); err == nil {
		t.Fatalf("over the limit: %q", b)
	}
}

// The accounts are the owner of the directory the spool is in, root and the one
// that reads: the gateway writes requests and none of these files.
func TestTheWritersOfAHelperFile(t *testing.T) {
	old := installDirUID
	installDirUID = func(*unix.Stat_t) uint32 { return testOwnerUID }
	t.Cleanup(func() { installDirUID = old })
	spool := t.TempDir()
	d, err := openSpoolDir(spool)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	writers, err := d.answerWriters()
	if err != nil || !slices.Equal(writers, []uint32{testOwnerUID, 0, uint32(os.Geteuid())}) {
		t.Fatalf("writers = %v, %v", writers, err)
	}
	for _, uid := range writers {
		if err := judgeAnswerFile(uid, 1, 0o100644, writers); err != nil {
			t.Errorf("uid %d: %v", uid, err)
		}
	}
	for _, uid := range []uint32{gatewayUID, testOtherUID} {
		if judgeAnswerFile(uid, 1, 0o100644, writers) == nil {
			t.Errorf("uid %d is taken", uid)
		}
	}
}

func TestAResultIsTakenForItsOwnRequestOnly(t *testing.T) {
	spool := t.TempDir()
	p := filepath.Join(spool, "2-b"+resultSuffix)
	// The second is from a daemon of an earlier release.
	for _, mine := range []string{`{"request": "2-b", "ok": true}`, `{"ok": true}`} {
		putAnswer(t, p, mine)
		if r, err := ReadResult(spool, "2-b"); err != nil || !r.OK {
			t.Errorf("%s: %+v, %v", mine, r, err)
		}
	}
	for _, other := range []string{`{"request": "1-a", "ok": true}`, `{"request": null, "ok": true}`, `{"request": 2, "ok": true}`} {
		putAnswer(t, p, other)
		if r, err := ReadResult(spool, "2-b"); err == nil || !strings.Contains(err.Error(), "is the result of another request") {
			t.Errorf("%s: %+v, %v", other, r, err)
		}
	}
	if err := WriteResult(spool, "2-b", Result{OK: true}); err != nil {
		t.Fatal(err)
	}
	if r, err := ReadResult(spool, "2-b"); err != nil || r.Request != "2-b" {
		t.Errorf("as the daemon writes it: %+v, %v", r, err)
	}
}

func TestOldResultsLeaveTheControllersSpool(t *testing.T) {
	for _, c := range []struct {
		mode string
		gone bool
	}{{ModeController, true}, {"", true}, {ModeWorker, false}} {
		e, _ := testEngine(t)
		e.Mode = c.mode
		now := time.Now()
		ages := map[string]time.Duration{
			"old" + resultSuffix: resultLife + time.Hour,
			"new" + resultSuffix: resultLife - time.Hour,
			"old.rebuild.log":    resultLife + time.Hour,
			HeartbeatFile:        resultLife + time.Hour,
		}
		for name, age := range ages {
			p := filepath.Join(e.Spool, name)
			putAnswer(t, p, "{}")
			if err := os.Chtimes(p, now.Add(-age), now.Add(-age)); err != nil {
				t.Fatal(err)
			}
		}
		e.dropOldResults()
		for name := range ages {
			_, err := os.Lstat(filepath.Join(e.Spool, name))
			if gone := os.IsNotExist(err); gone != (c.gone && name == "old"+resultSuffix) {
				t.Errorf("mode %q: %s gone = %v (%v)", c.mode, name, gone, err)
			}
		}
	}
}

// A helper that runs on drops them too. The clock here moves ten days at each
// look, so the result is young at the start and old soon after.
func TestARunningHelperDropsOldResults(t *testing.T) {
	e, _ := testEngine(t)
	p := filepath.Join(e.Spool, "new"+resultSuffix)
	putAnswer(t, p, "{}")
	real, at := nowUTC, time.Now().UTC()
	nowUTC = func() time.Time {
		at = at.Add(10 * 24 * time.Hour)
		return at
	}
	defer func() { nowUTC = real }()
	e.dropOldResults()
	if _, err := os.Lstat(p); err != nil {
		t.Fatalf("a young result: %v", err)
	}
	at = time.Now().UTC()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_ = e.Run(ctx, 20*time.Millisecond, 20*time.Millisecond)
	if _, err := os.Lstat(p); !os.IsNotExist(err) {
		t.Errorf("an old result is there while the helper runs: %v", err)
	}
}

func TestStartupDropsOldResults(t *testing.T) {
	e, _ := testEngine(t)
	p := filepath.Join(e.Spool, "old"+resultSuffix)
	putAnswer(t, p, "{}")
	at := time.Now().Add(-resultLife - time.Hour)
	if err := os.Chtimes(p, at, at); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	_ = e.Run(ctx, 50*time.Millisecond, 50*time.Millisecond)
	if _, err := os.Lstat(p); !os.IsNotExist(err) {
		t.Errorf("an old result is there after a start: %v", err)
	}
}
