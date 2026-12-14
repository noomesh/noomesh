// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//go:build unix

package hostd

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
)

// composeLockPath must match scripts/lib-compose-lock.sh EXACTLY. The whole
// point of the lock is that this daemon and the launcher scripts contend for
// the same one; a different path means two owners who each believe they hold
// single-flight, which is precisely the failure that took a fleet down.
func composeLockPath() string {
	tmp := os.Getenv("TMPDIR")
	if tmp == "" {
		tmp = "/tmp"
	}
	if p := os.Getenv("COMPOSE_LOCK_FILE"); p != "" {
		return p
	}
	return filepath.Join(tmp, "noo-compose.lock")
}

func composeLockWait() time.Duration {
	return 600 * time.Second
}

// acquireComposeLock blocks until the shared compose lock is held, the wait
// budget expires, or ctx is cancelled. Returns a release func.
//
// Blocking rather than refusing, matching the bash library: an operator's
// instinct during an incident is to re-run the command, and queueing that
// harmlessly beats either racing (the outage) or erroring (which invites a
// third, angrier attempt).
//
// A lock file that cannot be OPENED degrades to running unlocked, also
// matching bash. That is the lesser evil: refusing every recreate because
// /tmp is odd would make the guard itself the outage.
func acquireComposeLock(ctx context.Context) (func(), error) {
	return acquireComposeLockWithin(ctx, composeLockWait())
}

// composeHolder is the record a holder leaves beside the lock (never in it):
// who holds it and since when. The flock stays the only authority; a record
// whose pid is gone, or that sits beside a free lock, is ignored and replaced.
// The format is shared with scripts/lib-compose-lock.sh (key=value lines).
type composeHolder struct {
	pid   int
	start int64
	cmd   string
}

func composeHolderPath(lock string) string { return lock + ".holder" }

func (h composeHolder) render() string {
	cmd := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, h.cmd)
	return fmt.Sprintf("pid=%d\nstart=%d\ncmd=%s\n", h.pid, h.start, cmd)
}

// composeHolderMaxBytes bounds how much of a record is read.
const composeHolderMaxBytes = 512

// cleanHolderText keeps printable characters only (no control characters, no
// escape sequences' ESC byte) and at most limit runes: one short line.
func cleanHolderText(v string, limit int) string {
	var b strings.Builder
	n := 0
	for _, r := range v {
		if n >= limit {
			break
		}
		if unicode.IsPrint(r) {
			b.WriteRune(r)
			n++
		}
	}
	return strings.TrimSpace(b.String())
}

func parseComposeHolder(text string) (composeHolder, bool) {
	var h composeHolder
	var seenCmd bool
	for _, line := range strings.Split(text, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch k {
		case "pid":
			if h.pid == 0 {
				h.pid, _ = strconv.Atoi(cleanHolderText(v, 10))
			}
		case "start":
			if h.start == 0 {
				h.start, _ = strconv.ParseInt(cleanHolderText(v, 12), 10, 64)
			}
		case "cmd":
			if !seenCmd {
				seenCmd = true
				h.cmd = cleanHolderText(v, 64)
			}
		}
	}
	return h, h.pid > 0 && h.start > 0 && h.cmd != ""
}

// writeComposeHolder records this process as the holder. The lock lives in a
// shared directory, so the record is never written through a name another
// user could have pre-placed: a new file (CreateTemp, O_EXCL) in the lock's
// directory at 0600, renamed over the record. A link already at the record
// path is replaced, not followed. The lock file itself is never written.
// Best effort.
func writeComposeHolder(path string, h composeHolder) {
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*.tmp")
	if err != nil {
		return
	}
	tmp := f.Name()
	_, werr := f.WriteString(h.render())
	cerr := f.Close()
	if werr != nil || cerr != nil || os.Chmod(tmp, 0o600) != nil || os.Rename(tmp, path) != nil {
		_ = os.Remove(tmp)
	}
}

func composePidAlive(pid int) bool {
	err := syscall.Kill(pid, 0)
	return err == nil || err == syscall.EPERM
}

// readComposeHolder returns the record at path when its pid is still running.
func readComposeHolder(path string) (composeHolder, bool) {
	// A regular file only (a link or a device is not a record), and only its
	// first bytes.
	if fi, err := os.Lstat(path); err != nil || !fi.Mode().IsRegular() {
		return composeHolder{}, false
	}
	f, err := os.Open(path)
	if err != nil {
		return composeHolder{}, false
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, composeHolderMaxBytes))
	if err != nil {
		return composeHolder{}, false
	}
	h, ok := parseComposeHolder(string(b))
	if !ok || !composePidAlive(h.pid) {
		return composeHolder{}, false
	}
	return h, true
}

// fmtSpan renders a length of time in plain units: 14 s, 3 min 20 s, 1 h 5 min.
func fmtSpan(secs int64) string {
	if secs < 0 {
		secs = 0
	}
	switch {
	case secs >= 3600:
		if m := (secs % 3600) / 60; m != 0 {
			return fmt.Sprintf("%d h %d min", secs/3600, m)
		}
		return fmt.Sprintf("%d h", secs/3600)
	case secs >= 60:
		if s := secs % 60; s != 0 {
			return fmt.Sprintf("%d min %d s", secs/60, s)
		}
		return fmt.Sprintf("%d min", secs/60)
	}
	return fmt.Sprintf("%d s", secs)
}

// describe: "noo-hostd (pid 4121, running 38 s)".
func (h composeHolder) describe(now time.Time) string {
	return fmt.Sprintf("%s (pid %d, running %s)", h.cmd, h.pid, fmtSpan(now.Unix()-h.start))
}

func acquireComposeLockWithin(ctx context.Context, wait time.Duration) (func(), error) {
	path := composeLockPath()
	record := composeHolderPath(path)
	// Read-only (flock needs no write access), created if absent: a file
	// another user created 0644 (root's after-boot run vs the owner's, rc.1
	// rehearsal) is still lockable, where a write-open was refused and the
	// recreate ran unlocked. Same path and inode as the scripts.
	if c, cerr := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644); cerr == nil {
		_ = c.Close()
	}
	f, err := os.Open(path)
	if err != nil {
		return func() {}, nil
	}

	deadline := time.Now().Add(wait)
	told := false
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			me := composeHolder{pid: os.Getpid(), start: time.Now().Unix(), cmd: filepath.Base(os.Args[0])}
			writeComposeHolder(record, me)
			return func() {
				// The record goes before the lock does, and only while it is ours.
				if h, ok := readComposeHolder(record); ok && h.pid == me.pid {
					_ = os.Remove(record)
				}
				_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
				_ = f.Close()
			}, nil
		}
		if !told {
			if h, ok := readComposeHolder(record); ok {
				told = true
				fmt.Fprintf(os.Stderr, "waiting for the compose lock held by %s\n", h.describe(time.Now()))
			}
		}
		if time.Now().After(deadline) {
			_ = f.Close()
			if h, ok := readComposeHolder(record); ok {
				return nil, fmt.Errorf("gave up waiting for the compose lock after %s; held by %s", wait, h.describe(time.Now()))
			}
			return nil, fmt.Errorf("gave up waiting for the compose lock after %s", wait)
		}
		if !sleepCtx(ctx, 500*time.Millisecond) {
			_ = f.Close()
			return nil, ctx.Err()
		}
	}
}
