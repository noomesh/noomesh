// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//go:build unix

package hostd

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// rc.1 rehearsal: a lock file this process cannot WRITE (created 0644 by
// another user; modelled here as 0444) must still be locked, not skipped.
// Before, the write-open failed and the recreate ran unlocked.
func TestComposeLockHoldsAFileItCannotWrite(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes a 0444 file anyway; the case is a non-root owner")
	}
	p := filepath.Join(t.TempDir(), "noo-compose.lock")
	if err := os.WriteFile(p, nil, 0o444); err != nil {
		t.Fatal(err)
	}
	t.Setenv("COMPOSE_LOCK_FILE", p)
	release, err := acquireComposeLock(context.Background())
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	defer release()
	other, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if err := syscall.Flock(int(other.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err == nil {
		t.Fatal("the lock was not held: a 0444 lock file ran unlocked")
	}
}

// A taker writes its record beside the lock (never into it), at 0600, and a
// second caller made to give up is told who holds the lock and since when.
func TestComposeLockNamesItsHolderOnTimeout(t *testing.T) {
	p := filepath.Join(t.TempDir(), "noo-compose.lock")
	t.Setenv("COMPOSE_LOCK_FILE", p)
	release, err := acquireComposeLock(context.Background())
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	if fi, err := os.Stat(p); err != nil || fi.Size() != 0 {
		t.Fatalf("the lock file must stay empty: %v %v", fi, err)
	}
	rec := composeHolderPath(p)
	fi, err := os.Stat(rec)
	if err != nil {
		t.Fatalf("no holder record: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("record mode = %v, want 0600", fi.Mode().Perm())
	}
	_, err = acquireComposeLockWithin(context.Background(), 600*time.Millisecond)
	if err == nil {
		t.Fatal("a held lock was taken twice")
	}
	want := fmt.Sprintf("(pid %d, running ", os.Getpid())
	if !strings.Contains(err.Error(), "held by ") || !strings.Contains(err.Error(), want) {
		t.Fatalf("the timeout does not name the holder: %v", err)
	}
	release()
	if _, err := os.Stat(rec); !os.IsNotExist(err) {
		t.Fatalf("the record outlived the lock: %v", err)
	}
}

// A record whose pid is gone, or that sits beside a free lock, is ignored:
// the timeout keeps its plain text and the next take replaces the record.
func TestComposeLockIgnoresAStaleRecord(t *testing.T) {
	p := filepath.Join(t.TempDir(), "noo-compose.lock")
	t.Setenv("COMPOSE_LOCK_FILE", p)
	rec := composeHolderPath(p)
	dead := composeHolder{pid: 2000000000, start: time.Now().Unix() - 60, cmd: "gone"}
	writeComposeHolder(rec, dead)
	if _, ok := readComposeHolder(rec); ok {
		t.Fatal("a record of a dead process was believed")
	}
	// A live pid beside a FREE lock: the take succeeds and replaces it.
	writeComposeHolder(rec, composeHolder{pid: os.Getpid(), start: 1, cmd: "stale"})
	release, err := acquireComposeLock(context.Background())
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	b, _ := os.ReadFile(rec)
	if strings.Contains(string(b), "stale") {
		t.Fatalf("the stale record was kept: %s", b)
	}
	release()
}

func TestComposeHolderRecordAndSpans(t *testing.T) {
	h := composeHolder{pid: 4121, start: 100, cmd: "noo-hostd\nextra"}
	got, ok := parseComposeHolder(h.render())
	if !ok || got.pid != 4121 || got.start != 100 || got.cmd != "noo-hostd extra" {
		t.Fatalf("round trip: %+v %v", got, ok)
	}
	if _, ok := parseComposeHolder("pid=1\nstart=1\n"); ok {
		t.Fatal("a record without a command was believed")
	}
	if g := got.describe(time.Unix(138, 0)); g != "noo-hostd extra (pid 4121, running 38 s)" {
		t.Fatalf("describe: %q", g)
	}
	for secs, want := range map[int64]string{14: "14 s", 60: "1 min", 200: "3 min 20 s", 3900: "1 h 5 min", 3600: "1 h"} {
		if g := fmtSpan(secs); g != want {
			t.Fatalf("fmtSpan(%d) = %q, want %q", secs, g, want)
		}
	}
}

// A link pre-placed at the record path (a shared temp directory) is replaced,
// never written through: the decoy it points at is untouched.
func TestComposeLockReplacesAPreplacedLinkAtTheRecord(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "noo-compose.lock")
	t.Setenv("COMPOSE_LOCK_FILE", p)
	decoy := filepath.Join(dir, "decoy")
	if err := os.WriteFile(decoy, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	rec := composeHolderPath(p)
	if err := os.Symlink(decoy, rec); err != nil {
		t.Fatal(err)
	}
	if _, ok := readComposeHolder(rec); ok {
		t.Fatal("a link was read as a record")
	}
	release, err := acquireComposeLock(context.Background())
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	defer release()
	if b, _ := os.ReadFile(decoy); string(b) != "untouched" {
		t.Fatalf("the decoy was written through: %q", b)
	}
	fi, err := os.Lstat(rec)
	if err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("the record is not a regular file now: %v %v", fi, err)
	}
	if _, ok := readComposeHolder(rec); !ok {
		t.Fatal("the replaced record was not readable")
	}
}

// A record with control characters or a huge body prints one short, clean line.
func TestComposeHolderLineIsCleanAndShort(t *testing.T) {
	rec := filepath.Join(t.TempDir(), "x.holder")
	pid := os.Getpid()
	body := fmt.Sprintf("pid=%d\nstart=100\ncmd=evil\x1b[31mred\x07\ncmd=second\n", pid)
	if err := os.WriteFile(rec, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	h, ok := readComposeHolder(rec)
	if !ok {
		t.Fatal("not read")
	}
	if g, want := h.describe(time.Unix(138, 0)), fmt.Sprintf("evil[31mred (pid %d, running 38 s)", pid); g != want {
		t.Fatalf("line = %q, want %q", g, want)
	}
	big := fmt.Sprintf("pid=%d\nstart=100\ncmd=%s\n", pid, strings.Repeat("a", 100000))
	if err := os.WriteFile(rec, []byte(big), 0o600); err != nil {
		t.Fatal(err)
	}
	h, ok = readComposeHolder(rec)
	if !ok {
		t.Fatal("an oversized record with a readable head was not read")
	}
	if g, want := h.describe(time.Unix(138, 0)), fmt.Sprintf("%s (pid %d, running 38 s)", strings.Repeat("a", 64), pid); g != want {
		t.Fatalf("line = %q, want %q", g, want)
	}
}
