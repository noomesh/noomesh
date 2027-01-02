// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package hostd

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"time"

	"github.com/noomesh/noomesh/node-agent-go/internal/version"
)

// DefaultPollInterval is the spool scan cadence.
//
// A plain poll, with no inotify. The bash watcher used inotifywait "for
// responsiveness" with a poll fallback, which meant two code paths and an
// extra package to install for a saving measured against a 2-second ceiling —
// on operations that take between 5 seconds and 20 minutes. The poll is the
// whole mechanism here, and there is no inotifywait to be missing.
const DefaultPollInterval = 2 * time.Second

// Run is the daemon: publish a heartbeat, drain the spool, repeat.
//
// Returns when ctx is cancelled. Ops execute inline (one at a time) except
// detached ones, deliberately: two concurrent recreates of the same service is
// the interleave the compose lock exists to prevent, and serialising here
// means the lock is a backstop rather than the primary defence.
func (e *Engine) Run(ctx context.Context, poll, heartbeat time.Duration) error {
	if poll <= 0 {
		poll = DefaultPollInterval
	}
	if heartbeat <= 0 {
		heartbeat = DefaultHeartbeatInterval
	}

	// Any *.rebuild.running marker present at startup is stale: a detached
	// rebuild dies with the daemon (same process tree), so nothing it marked
	// is still running. Left behind, they reject every future rebuild as
	// "already running" — a permanent wedge from a single unclean restart.
	if n := spoolRemoveSuffix(e.Spool, ".rebuild.running"); n > 0 {
		e.logf("cleared %d stale rebuild marker(s) from a previous run", n)
	}
	swept := nowUTC()
	e.dropOldResults()

	started := stamp()
	e.logf("noo-hostd %s started; project_root=%s spool=%s port=%s ops=%v",
		version.String(), e.Root, e.Spool, e.GatewayPort, SupportedOpsFor(e.Mode))

	e.writeHeartbeat(started, heartbeat)
	// Reboot path for the RAM-backed secret files (boot.go).
	// An embedder left between two containers is started after it.
	go func() {
		if e.RestoreOnBoot {
			e.BootRestore(ctx)
		}
		e.gpuReplayLoop(ctx)
	}()
	hbTicker := time.NewTicker(heartbeat)
	defer hbTicker.Stop()
	pollTicker := time.NewTicker(poll)
	defer pollTicker.Stop()

	for {
		e.ScanOnce(ctx)
		e.fetchJobCheck(ctx, false)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-hbTicker.C:
			e.writeHeartbeat(started, heartbeat)
			if nowUTC().Sub(swept) >= resultSweep {
				swept = nowUTC()
				e.dropOldResults()
			}
		case <-pollTicker.C:
		}
	}
}

// writeHeartbeat publishes liveness and, crucially, the op list THIS BINARY
// implements — see the Heartbeat doc comment for why the running binary's list
// rather than the source tree's is the load-bearing part.
func (e *Engine) writeHeartbeat(started string, interval time.Duration) {
	hb := Heartbeat{
		PID:       os.Getpid(),
		Version:   version.String(),
		StartedAt: started,
		TS:        stamp(),
		Interval:  int(interval.Seconds()),
		Ops:       SupportedOpsFor(e.Mode),
		Spool:     e.Spool,
		Root:      e.Root,
		Features:  FeaturesFor(e.Mode),
		Host:      e.currentHostFacts(context.Background()),
		// Live, per beat: a follower that died with its child must read
		// as not running on the very next heartbeat.
		JournalFollow: e.journalState(),
	}
	hb.FetchJob = e.fetchJobFact()
	if e.Mode != ModeWorker {
		hb.Backup = CollectBackupFacts(BackupDir())
		hb.GPUDegraded = e.gpuDegraded()
		hb.GPURecoverPending = e.gpuPending()
	}
	if err := writeJSONAtomic(filepath.Join(e.Spool, HeartbeatFile), hb); err != nil {
		// Log, do not exit. A spool that briefly cannot be written (the bind
		// mount remounting during a compose operation) should not take the
		// daemon down — the staleness check on the reader side already
		// reports this correctly as "not alive".
		e.logf("WARN cannot write heartbeat: %v", err)
	}
}

// ScanOnce claims and processes every pending command. Exported for tests and
// for a `noo-hostd drain` one-shot.
func (e *Engine) ScanOnce(ctx context.Context) {
	candidates, err := spoolNamesWithSuffix(e.Spool, cmdSuffix)
	if err != nil {
		// A symlinked or missing spool is refused, not followed (i515).
		e.logf("WARN cannot scan spool %s: %v", e.Spool, err)
		return
	}
	// Names come from a listing of the NOFOLLOW directory descriptor and must
	// match the producers' name pattern; anything else is ignored.
	var matches []string
	for _, n := range candidates {
		if cmdFileRe.MatchString(n) {
			matches = append(matches, n)
		}
	}
	// Sorted so the time-ordered filenames the producers mint (<nanos>-<hex>)
	// execute in the order they were requested. A directory listing's order is
	// unspecified; a restart-then-recreate pair running backwards leaves the
	// container down.
	sort.Strings(matches)
	maps.DeleteFunc(e.claimSaid, func(name string, _ bool) bool { return !slices.Contains(matches, name) })
	for _, f := range matches {
		select {
		case <-ctx.Done():
			return
		default:
		}
		claimed, err := claim(e.Spool, f)
		if err != nil {
			e.sayUnclaimed(f, err)
			continue
		}
		e.processCommand(ctx, claimed)
	}
}

// maxClaimSaid bounds claimSaid: with more requests waiting than this, the
// rest are not named.
const maxClaimSaid = 64

// sayUnclaimed logs a request that could not be claimed and stays queued, once
// while it is there. One that is gone was withdrawn or claimed elsewhere.
func (e *Engine) sayUnclaimed(name string, err error) {
	if errors.Is(err, fs.ErrNotExist) || e.claimSaid[name] || len(e.claimSaid) >= maxClaimSaid {
		return
	}
	if e.claimSaid == nil {
		e.claimSaid = map[string]bool{}
	}
	e.claimSaid[name] = true
	e.logf("WARN cannot claim %s, it stays queued: %v", name, err)
}

// otherWriterText is the result of a request that is not from one of the
// install's own writers.
const otherWriterText = "the request's writer is not one this helper takes requests from; nothing was run"

// isResultText is the result of a request file that holds a result.
const isResultText = "the file is a result, not a request; nothing was run"

// processCommand executes one claimed command file (a bare name inside the
// spool) and writes its result.
func (e *Engine) processCommand(ctx context.Context, claimedName string) {
	name := commandName(claimedName)
	defer func() {
		if d, err := openSpoolDir(e.Spool); err == nil {
			_ = d.remove(claimedName)
			d.Close()
		}
	}()

	// The file is user-written: NOFOLLOW, regular file only, size-capped. A
	// symlink, FIFO, directory or oversize file is never followed or read; it
	// is logged, rejected like any unreadable command, and removed.
	// Its writer must be one of the install's own (request_writer.go).
	raw, err := spoolReadRequest(e.Spool, claimedName, e.Mode, requestRule, maxSpoolCommandBytes)
	if errors.Is(err, errOtherWriter) {
		e.logf("REJECT %s: not taken: %v", name, err)
		e.writeResult(name, Result{Op: "unknown", RC: 1, Stderr: otherWriterText})
		return
	}
	if err != nil {
		e.logf("REJECT %s: cannot read claimed command (skipped, not followed): %v", name, err)
		e.writeResult(name, Result{Op: "unknown", RC: 1, Stderr: "unreadable"})
		return
	}

	cmd, err := ParseCommand(raw)
	if errors.Is(err, errIsResult) {
		e.logf("REJECT %s: %v", name, err)
		e.writeResult(name, Result{Op: "unknown", RC: 1, Stderr: isResultText})
		return
	}
	if err != nil {
		// Historically this also fired when the gateway (uid 65532) wrote a
		// file the watcher (uid 1000) could not read — "not valid JSON" was
		// the symptom of a PERMISSION problem, which sent more than one
		// investigation the wrong way. Reading and parsing are separate steps
		// above so the two now report differently.
		e.logf("REJECT %s: not valid JSON", name)
		e.writeResult(name, Result{Op: "unknown", RC: 1, Stderr: "invalid json"})
		return
	}

	op, known := LookupOpFor(e.Mode, cmd.Op)
	if !known {
		e.logf("REJECT %s: invalid op %q", name, cmd.Op)
		e.writeResult(name, Result{Op: cmd.Op, Service: cmd.Service, RC: 1, Stderr: "invalid op"})
		return
	}
	if err := ValidateService(cmd.Service); err != nil {
		e.logf("REJECT %s: invalid service %q", name, cmd.Service)
		e.writeResult(name, Result{Op: cmd.Op, Service: cmd.Service, RC: 1, Stderr: "invalid service"})
		return
	}
	if cmd.Rollback != nil && cmd.Rollback.SHA != "" {
		if err := ValidateSHA(cmd.Rollback.SHA); err != nil {
			e.logf("REJECT %s: invalid rollback sha %q", name, cmd.Rollback.SHA)
			e.writeResult(name, Result{Op: cmd.Op, Service: cmd.Service, RC: 1, Stderr: "invalid rollback sha"})
			return
		}
	}

	e.logf("EXEC %s op=%s service=%s health_check=%t", name, cmd.Op, cmd.Service, cmd.HealthCheck)
	began := time.Now()
	rc, stderr := op.Run(ctx, e, name, cmd)
	took := time.Since(began).Milliseconds()

	if op.Detached && rc == 0 {
		// The detached job owns this op's result lifecycle from here.
		return
	}
	if rc == 0 {
		e.logf("OK   %s op=%s service=%s rc=0", name, cmd.Op, cmd.Service)
	} else {
		e.logf("FAIL %s op=%s service=%s rc=%d stderr=%s", name, cmd.Op, cmd.Service, rc, truncateLog(stderr))
	}
	res := Result{
		OK: rc == 0, Op: cmd.Op, Service: cmd.Service, RC: rc, Stderr: stderr,
		DurationMS: took,
	}
	if cmd.Op == "backup" {
		res = annotateBackup(res)
	}
	e.writeResult(name, res)
}

func truncateLog(s string) string {
	if len(s) <= 300 {
		return s
	}
	return s[:300]
}

// runStreaming runs a command with stdout+stderr teed to w, returning its exit
// code. Used for the detached rebuild, whose log IS the operator's view.
func runStreaming(ctx context.Context, dir string, w io.Writer, name string, args ...string) int {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	cmd.Stdout = w
	cmd.Stderr = w
	return exitCode(cmd.Run())
}
