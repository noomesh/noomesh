// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package reconcile

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	dockerpkg "github.com/noomesh/noomesh/node-agent-go/internal/docker"
	"github.com/noomesh/noomesh/node-agent-go/internal/modelpresence"
	"github.com/noomesh/noomesh/node-agent-go/internal/nodelocal"
	"github.com/noomesh/noomesh/node-agent-go/internal/refusals"
)

// Verifying the bytes of every placed Ollama model against the controller's
// store (docker/ollama_verify.go), off the reconcile tick.
//
// The first check after an upgrade hashes every blob once (GBs, niced); the
// VerifiedRecord turns each later check into a stat. Either way it runs off
// the tick, in goroutines, the way ollama pulls do (ollamaPulls): a tick only
// decides which models are due and reads the last results.
//
// Models are checked one at a time, in order, EXCEPT that a check which has
// run longer than slowAfter gives up its place in line (it keeps
// running): the next model starts beside it. So one slow or wedged model
// never holds another's check (i1408); on a healthy node, where a check is a
// stat, the checks are exactly as serial as before. A model is never checked
// twice at once. Each check has its own deadline (ollamaVerifyBudget).
//
// A deadline that cuts a REPAIR short (repairOllamaModel: remove the wrong
// blobs, then pull the model again) is never a refusal and never a clean
// bill: the model's result becomes "verify-err" ("could not be checked: the
// check did not finish...") and it is checked again on the next tick, which
// finds the removed blobs missing and repairs again (the pull skips what is
// already there). The store is then where a crash mid-repair would have left
// it, and says so; until a later check verifies it, the model is reported
// absent (unroutable) exactly as a refused one is, since its blobs may be
// gone. That holds only when the repair had begun (RepairStarted): a cut
// during the hash alone is a plain verify-err, the model stays present, and
// it counts toward nothing. After ollamaVerifyMaxCuts consecutive cuts of the same model it is
// REFUSED, naming `noo models pull <model>`, so the loop is bounded. A model
// that was already REFUSED stays refused.
//
// A REFUSED model (a mismatch whose repair from the controller failed) is
// recorded as a `backend_start` refusal on the ollama backend, the shape the
// controller already reads for a backend this node will not serve, and its
// presence is reported false so it is not routed here. The daemon is NOT
// stopped: it serves the node's other models, and the remedy
// (`noo models pull <model>`) needs it running. The refusal is recorded once
// per state change and kept across ticks; a tick that sees the container
// converged does not clear it (clearBackendStart).

// ollamaVerifyEvery is how often a placed model is re-checked unless the
// node's NOO_OLLAMA_VERIFY_EVERY_S (the local declarations file) says
// otherwise. A check of unchanged blobs is a stat plus one controller lookup;
// a mismatch is repaired at most this often.
const ollamaVerifyEvery = 10 * time.Minute

// ollamaVerifyEveryFromEnv is the cadence the node asks for: the setting in
// whole seconds when it lies within the limits (nodelocal.OllamaVerifyLowestSecs
// to OllamaVerifyHighestSecs), otherwise ollamaVerifyEvery. A value that is
// set and out of range or not a number is named in the log and the default
// stands; it is never fatal. (nodelocal.Apply already refuses such a value
// and names it in the node-local report; this also holds for a value that
// reaches the process some other way.)
func ollamaVerifyEveryFromEnv(getenv func(string) string) time.Duration {
	raw := strings.TrimSpace(getenv(nodelocal.OllamaVerifyKey))
	if raw == "" {
		return ollamaVerifyEvery
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < nodelocal.OllamaVerifyLowestSecs || n > nodelocal.OllamaVerifyHighestSecs {
		slog.Warn("reconcile.ollama_verify_setting_refused: the value is not a whole number of seconds within the limits; the default stands",
			"key", nodelocal.OllamaVerifyKey, "value", raw,
			"lowest", nodelocal.OllamaVerifyLowestSecs, "highest", nodelocal.OllamaVerifyHighestSecs,
			"default_secs", int(ollamaVerifyEvery/time.Second))
		return ollamaVerifyEvery
	}
	return time.Duration(n) * time.Second
}

// tickInterval is how often the reconcile pass runs: defaultInterval, or half
// the verify cadence when that is shorter, so a model is checked within 1.5
// times its cadence however the setting is set. At the default cadence this is
// defaultInterval exactly. A nil loop gives defaultInterval.
func (l *ollamaVerifyLoop) tickInterval() time.Duration {
	if l == nil {
		return defaultInterval
	}
	return min(defaultInterval, l.every/2)
}

// ollamaVerifyBudget is one model's whole check, hash and repair. A 40 GB
// model hashed at 10 MB/s (a disk under full I/O pressure) takes about 70
// minutes; a repair then pulls it again. The deadline only frees what a
// wedged check holds: it does not gate other models (slowAfter).
const ollamaVerifyBudget = 90 * time.Minute

// (The loop's slowAfter, how long a check may run before the next model's
// check may start beside it, starts at the loop's every: past its own cadence
// a check has missed it, so the threshold follows the setting.)

// ollamaVerifyMaxSlow caps the checks running past slowAfter: a
// further slow check keeps the slot and tries again each slowAfter, handing
// it on as soon as a seat frees, so the load stays bounded. A check that
// ignores its context (a hung docker exec) holds its seat until it returns
// (its deadline does not free it); the busy Warn saying the cap is reached
// is the signal.
const ollamaVerifyMaxSlow = 3

// ollamaVerifyMaxCuts is how many consecutive deadline cuts DURING A REPAIR of
// one model turn into a refusal. A cut during the hash alone (a slow disk)
// does not count: it leaves the blobs intact, so the model stays routable and
// is warned about, never refused for being slow.
const ollamaVerifyMaxCuts = 3

type ollamaVerifyLoop struct {
	// verify checks one model on the given lane (dockerpkg.OllamaLane*:
	// the adopted lanes, native and stack, are report only).
	verify func(ctx context.Context, model string, lane string) dockerpkg.OllamaVerifyResult
	now    func() time.Time
	// nudge asks reconcile for a pass now (Reconciler.Nudge); nil = none.
	nudge func()

	// every is how often a model is re-checked (the node's setting, or
	// ollamaVerifyEvery). budget is one model's check deadline, slowAfter
	// when a running check lets the next model start; slowAfter starts at
	// every (tests shrink budget and slowAfter).
	every     time.Duration
	budget    time.Duration
	slowAfter time.Duration
	// slot is the one place in line: held by the model being checked,
	// released when its check ends or has run slowAfter.
	slot chan struct{}
	// maxSlow caps checks that have handed their place on (see
	// ollamaVerifyMaxSlow).
	maxSlow int

	mu      sync.Mutex
	results map[string]dockerpkg.OllamaVerifyResult
	lastRun map[string]time.Time
	// listed is the report's model set (model -> lane): every model the
	// node holds, or may hold, whether or not its check has run. report()
	// gives one row per model here (and per stored result), so the set
	// does not depend on which checks have finished since the agent
	// started (i1067).
	listed map[string]string
	// unread counts each listed model's consecutive passes whose presence
	// read failed (unknown, not absent), and readErr keeps the last
	// failure's text, bounded. Pending is for "not yet", never "cannot":
	// at ollamaPresenceFailLimit the pending row becomes a WARN (i1067).
	unread  map[string]int
	readErr map[string]string
	// inflight: model -> when its check was scheduled (running or waiting
	// for its place). busy is len(inflight) > 0.
	inflight map[string]time.Time
	// running: model -> when its check actually began (it has its place).
	running map[string]time.Time
	// slow counts checks that handed their place on after slowAfter.
	slow int
	// gone: a model that left the listed set while its check ran; that
	// check stores nothing.
	gone map[string]bool
	// rerun: markAllDue ran while the model's check was in flight; it stays
	// due when that check ends.
	rerun map[string]bool
	// cuts counts each model's consecutive deadline cuts; > 0 = unroutable.
	cuts map[string]int
	busy bool
	// lastBusyLog is when "skipped, busy" was last logged (rate limit).
	lastBusyLog time.Time
	// refusal is the standing backend_start reason ("" = none).
	refusal string
	// refusalsLogged counts transitions into a (new) refusal: what the
	// operator is told, once per state.
	refusalsLogged int
	// missed: a schedule found due models whose check was still running.
	// The check that ends clears it and nudges ONCE, so they are looked at
	// on the next tick, not the next interval.
	missed bool
}

func newOllamaVerifyLoop(verify func(context.Context, string, string) dockerpkg.OllamaVerifyResult, nudge func()) *ollamaVerifyLoop {
	every := ollamaVerifyEveryFromEnv(os.Getenv)
	return &ollamaVerifyLoop{
		verify:    verify,
		nudge:     nudge,
		now:       time.Now,
		every:     every,
		budget:    ollamaVerifyBudget,
		slowAfter: every,
		slot:      make(chan struct{}, 1),
		maxSlow:   ollamaVerifyMaxSlow,
		inflight:  map[string]time.Time{},
		running:   map[string]time.Time{},
		gone:      map[string]bool{},
		rerun:     map[string]bool{},
		cuts:      map[string]int{},
		results:   map[string]dockerpkg.OllamaVerifyResult{},
		lastRun:   map[string]time.Time{},
		listed:    map[string]string{},
		unread:    map[string]int{},
		readErr:   map[string]string{},
	}
}

// ollamaPresenceFailLimit is how many consecutive failed presence reads
// turn a not-yet-checked model into a "could not be checked" WARN.
const ollamaPresenceFailLimit = 3

// ollamaReadErrMax bounds the last presence-read error kept for the row.
const ollamaReadErrMax = 200

// notePresenceErr keeps model's last presence-read error (ensureOllamaModel's
// "could not ask"), bounded to ollamaReadErrMax runes.
func (l *ollamaVerifyLoop) notePresenceErr(model string, err error) {
	if l == nil || err == nil {
		return
	}
	msg := []rune(err.Error())
	if len(msg) > ollamaReadErrMax {
		msg = msg[:ollamaReadErrMax]
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.readErr[model] = string(msg)
}

// countReads records one pass's presence reads: a model read (held or
// absent) resets its count, a model unread adds one.
func (l *ollamaVerifyLoop) countReads(read, unread []string) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, m := range read {
		delete(l.unread, m)
		delete(l.readErr, m)
	}
	for _, m := range unread {
		l.unread[m]++
	}
}

// list replaces the report's model set: models (checked or not) on lane.
func (l *ollamaVerifyLoop) list(models []string, lane string) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.listed = make(map[string]string, len(models))
	for _, m := range models {
		l.listed[m] = lane
	}
	for m := range l.inflight {
		if _, ok := l.listed[m]; !ok {
			l.gone[m] = true
		}
	}
}

// due lists the models whose last check is older than the loop's every.
func (l *ollamaVerifyLoop) dueLocked(models []string) []string {
	var out []string
	now := l.now()
	for _, m := range models {
		if t, ok := l.lastRun[m]; !ok || now.Sub(t) >= l.every {
			out = append(out, m)
		}
	}
	return out
}

// schedule starts a check of every due model that is not already being
// checked, in its own goroutine. A due model whose check is still running is
// remembered as missed (the check that ends nudges reconcile) and, once it
// has run past its own interval, said so in the log, at most once per
// interval. ctx is the Run context: the checks outlive the tick.
func (l *ollamaVerifyLoop) schedule(ctx context.Context, models []string, lane string) {
	if l == nil || l.verify == nil {
		return
	}
	l.mu.Lock()
	// A model scheduled is a model the node holds: reported from now on,
	// pending until its check has run, whether or not a check starts now.
	for _, m := range models {
		l.listed[m] = lane
		delete(l.gone, m)
	}
	var start, running []string
	for _, m := range l.dueLocked(models) {
		if _, ok := l.inflight[m]; ok {
			running = append(running, m)
			continue
		}
		l.inflight[m] = l.now()
		start = append(start, m)
	}
	var busyFor time.Duration
	logBusy := false
	if len(running) > 0 {
		l.missed = true
		now := l.now()
		for _, m := range running {
			if d := now.Sub(l.inflight[m]); d > busyFor {
				busyFor = d
			}
		}
		if busyFor >= l.every && (l.lastBusyLog.IsZero() || now.Sub(l.lastBusyLog) >= l.every) {
			l.lastBusyLog = now
			logBusy = true
		}
	}
	l.busy = len(l.inflight) > 0
	slow := l.slow
	l.mu.Unlock()
	detail := "a check is still running past its interval; the other models are checked beside it"
	if slow >= l.maxSlow {
		detail = "a check is still running past its interval, and the cap of slow checks is reached: the other models wait for a place"
	}
	if logBusy {
		slog.Warn("reconcile.ollama_verify_busy", "models", running, "busy_for", busyFor.Round(time.Second).String(),
			"slow_checks", slow, "detail", detail)
	}
	if len(start) == 0 {
		return
	}
	go l.runPass(ctx, start, lane)
}

// runPass checks each model, in order, and publishes the results and the
// refusal. It returns when every check it started has ended; a check that
// runs past slowAfter lets the next one start meanwhile.
func (l *ollamaVerifyLoop) runPass(ctx context.Context, models []string, lane string) {
	var wg sync.WaitGroup
	for i, m := range models {
		select {
		case l.slot <- struct{}{}:
		case <-ctx.Done():
			// Never started: not in flight.
			for _, rest := range models[i:] {
				l.finish(rest)
			}
			wg.Wait()
			return
		}
		var once sync.Once
		release := func() { once.Do(func() { <-l.slot }) }
		// handed/ended are guarded by l.mu: the timer hands the place on
		// only while the check runs and the cap allows it.
		handed, ended := false, false
		var timer *time.Timer
		l.mu.Lock()
		timer = time.AfterFunc(l.slowAfter, func() {
			l.mu.Lock()
			if ended {
				l.mu.Unlock()
				return
			}
			ok := l.slow < l.maxSlow
			if ok {
				l.slow++
				handed = true
			} else {
				// Capped: look again when a seat may have freed.
				timer.Reset(l.slowAfter)
			}
			l.mu.Unlock()
			if ok {
				release()
			}
		})
		l.mu.Unlock()
		wg.Add(1)
		go func(m string) {
			defer wg.Done()
			defer release()
			defer func() {
				timer.Stop()
				l.mu.Lock()
				ended = true
				if handed {
					l.slow--
				}
				l.mu.Unlock()
			}()
			l.checkModel(ctx, m, lane)
		}(m)
	}
	wg.Wait()
}

// finish takes model out of flight and, when a schedule skipped a due model
// meanwhile, nudges reconcile once.
func (l *ollamaVerifyLoop) finish(model string) {
	l.mu.Lock()
	delete(l.inflight, model)
	delete(l.running, model)
	delete(l.gone, model)
	delete(l.rerun, model)
	l.busy = len(l.inflight) > 0
	missed := l.missed
	l.missed = false
	l.mu.Unlock()
	if missed && l.nudge != nil {
		l.nudge()
	}
}

// checkModel checks one model under its own deadline and stores the result.
func (l *ollamaVerifyLoop) checkModel(ctx context.Context, m, lane string) {
	defer l.finish(m)
	l.mu.Lock()
	l.running[m] = l.now()
	l.mu.Unlock()
	vctx, cancel := context.WithTimeout(ctx, l.budget)
	res := l.verify(vctx, m, lane)
	// The deadline cut it (not the agent's shutdown).
	cut := errors.Is(vctx.Err(), context.DeadlineExceeded) && ctx.Err() == nil
	cancel()
	l.mu.Lock()
	removed := l.gone[m]
	l.mu.Unlock()
	if removed {
		// The model left the report's set while this ran: nothing stored.
		return
	}
	if res.State == dockerpkg.OllamaDeferred {
		// The repair needs a container that is not up yet (a recreate
		// is under way). No result, no lastRun, no refusal: the model
		// stays due, and backendStarted's markAllDue plus the ready
		// nudge check it the moment the backend answers. Presence is
		// left as ensureOllamaModels read it.
		slog.Info("reconcile.ollama_verify_deferred", "model", m,
			"detail", "the backend is not running; will verify once the backend is up")
		return
	}
	if cut && !res.RepairStarted && (res.State == dockerpkg.OllamaRefused || res.State == dockerpkg.OllamaVerifyErr) {
		// Cut while hashing: nothing was removed, so the model stays
		// routable and this counts toward no refusal. A warning row, and
		// the check is retried next tick.
		slog.Warn("reconcile.ollama_verify_deadline", "model", m, "budget", l.budget.String(),
			"detail", "the hash did not finish in time (a slow disk?); the model is left routable and checked again on the next tick")
		l.mu.Lock()
		prev, had := l.results[m]
		if !(had && prev.State == dockerpkg.OllamaRefused) {
			l.results[m] = stampChecked(dockerpkg.OllamaVerifyResult{Model: m, State: dockerpkg.OllamaVerifyErr, Anchor: res.Anchor,
				ModelLayer: res.ModelLayer, Lane: res.Lane,
				Reason: fmt.Sprintf("could not be checked: the hash did not finish within %s (checked again on the next tick)", l.budget)}, l.now())
		}
		l.mu.Unlock()
		l.publishRefusal()
		return
	}
	if cut && (res.State == dockerpkg.OllamaRefused || res.State == dockerpkg.OllamaVerifyErr) {
		// A check or repair the deadline stopped: neither a refusal nor a
		// verdict on the bytes (see the file comment). Retried next tick.
		l.mu.Lock()
		prev, had := l.results[m]
		l.cuts[m]++
		cuts := l.cuts[m]
		l.mu.Unlock()
		slog.Warn("reconcile.ollama_verify_deadline", "model", m, "budget", l.budget.String(),
			"detail", "the check did not finish in time; it is retried on the next tick")
		if had && prev.State == dockerpkg.OllamaRefused {
			return
		}
		res = dockerpkg.OllamaVerifyResult{Model: m, State: dockerpkg.OllamaVerifyErr, Anchor: res.Anchor,
			ModelLayer: res.ModelLayer, Lane: res.Lane,
			Reason: fmt.Sprintf("could not be checked: the check did not finish within %s (a repair cut short is retried on the next tick)", l.budget)}
		if cuts >= ollamaVerifyMaxCuts {
			// Bounded: the same model cut again and again is refused, with
			// the remedy that rebuilds it from the controller.
			res.State = dockerpkg.OllamaRefused
			res.Remedy = "noo models pull " + m
			res.Reason = fmt.Sprintf("%s: the check did not finish within %s, %d times running, and its blobs may have been removed by a repair cut short — run `%s`",
				m, l.budget, cuts, res.Remedy)
		}
		l.mu.Lock()
		l.results[m] = stampChecked(res, l.now())
		l.mu.Unlock()
		l.publishRefusal()
		return
	}
	l.mu.Lock()
	prev, had := l.results[m]
	l.results[m] = stampChecked(res, l.now())
	delete(l.cuts, m)
	if l.rerun[m] {
		// A backend start asked for a re-check while this one ran: the
		// model stays due.
		delete(l.lastRun, m)
	} else {
		l.lastRun[m] = l.now()
	}
	l.mu.Unlock()
	if !had || prev.State != res.State || prev.Blob != res.Blob {
		logVerifyResult(res)
	}
	l.publishRefusal()
}

// stampChecked is res with CheckedAt set to now (UTC, RFC 3339): the time the
// result was stored, the age the CLI judges.
func stampChecked(res dockerpkg.OllamaVerifyResult, now time.Time) dockerpkg.OllamaVerifyResult {
	res.CheckedAt = now.UTC().Format(time.RFC3339)
	return res
}

func logVerifyResult(res dockerpkg.OllamaVerifyResult) {
	attrs := []any{"model", res.Model, "state", res.State, "anchor", res.Anchor, "model_layer", res.ModelLayer, "reason", res.Reason}
	switch res.State {
	case dockerpkg.OllamaVerified:
		slog.Info("reconcile.ollama_verify", attrs...)
	case dockerpkg.OllamaRefused:
		slog.Error("reconcile.ollama_verify", attrs...)
	default:
		slog.Warn("reconcile.ollama_verify", attrs...)
	}
}

// markAllDue forgets when each model was last checked, so the next schedule
// treats every one as due. A backend start calls it: a check deferred, or
// run against the old container, is repeated as soon as the ready nudge ticks.
func (l *ollamaVerifyLoop) markAllDue() {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lastRun = map[string]time.Time{}
	for m := range l.inflight {
		l.rerun[m] = true
	}
}

// publishRefusal records or clears the backend_start refusal when the set of
// refused models changes, and only then.
func (l *ollamaVerifyLoop) publishRefusal() {
	l.mu.Lock()
	var parts []string
	for _, m := range sortedResultKeys(l.results) {
		if r := l.results[m]; r.State == dockerpkg.OllamaRefused {
			parts = append(parts, r.Reason)
		}
	}
	msg := strings.Join(parts, "; ")
	changed := msg != l.refusal
	l.refusal = msg
	if changed && msg != "" {
		l.refusalsLogged++
	}
	l.mu.Unlock()
	if !changed {
		return
	}
	if msg == "" {
		refusals.Clear("backend_start", "ollama")
		slog.Info("reconcile.ollama_verify_refusal_cleared")
		return
	}
	refusals.Record("backend_start", "ollama", msg)
	slog.Error("reconcile.ollama_verify_refused", "reason", msg)
}

func sortedResultKeys(m map[string]dockerpkg.OllamaVerifyResult) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// retain forgets models no longer placed, and the refusal with them.
func (l *ollamaVerifyLoop) retain(models []string) {
	if l == nil {
		return
	}
	keep := map[string]bool{}
	for _, m := range models {
		keep[m] = true
	}
	l.mu.Lock()
	for m := range l.listed {
		if !keep[m] {
			delete(l.listed, m)
		}
	}
	for m := range l.inflight {
		if !keep[m] {
			l.gone[m] = true
		}
	}
	for m := range l.cuts {
		if !keep[m] {
			delete(l.cuts, m)
		}
	}
	for m := range l.unread {
		if !keep[m] {
			delete(l.unread, m)
			delete(l.readErr, m)
		}
	}
	dropped := false
	for m := range l.results {
		if !keep[m] {
			delete(l.results, m)
			delete(l.lastRun, m)
			dropped = true
		}
	}
	l.mu.Unlock()
	if dropped {
		l.publishRefusal()
	}
}

// standingRefusal is the backend_start reason the loop holds ("" = none).
func (l *ollamaVerifyLoop) standingRefusal() string {
	if l == nil {
		return ""
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.refusal
}

func (l *ollamaVerifyLoop) refused(model string) bool {
	if l == nil {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.results[model].State == dockerpkg.OllamaRefused
}

// unroutable: refused, or cut by the deadline since its last completed check
// (a repair may have removed its blobs): reported absent until a check
// verifies it.
func (l *ollamaVerifyLoop) unroutable(model string) bool {
	if l == nil {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.results[model].State == dockerpkg.OllamaRefused || l.cuts[model] > 0
}

// report is the heartbeat's `ollama_verify`: one row per listed model and
// per stored result, sorted. A listed model whose check has not run (after an
// agent restart, or before its first pass) is a pending row, never left out:
// the row's model set must not change with nothing changing on the box
// (i1067). nil (key omitted) when nothing is listed or checked.
func (l *ollamaVerifyLoop) report() any {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	names := map[string]bool{}
	for m := range l.results {
		names[m] = true
	}
	for m := range l.listed {
		names[m] = true
	}
	if len(names) == 0 {
		return nil
	}
	keys := make([]string, 0, len(names))
	for m := range names {
		keys = append(keys, m)
	}
	sort.Strings(keys)
	out := make([]dockerpkg.OllamaVerifyResult, 0, len(keys))
	for _, m := range keys {
		if res, ok := l.results[m]; ok {
			if t, running := l.running[m]; running {
				res.CheckingSince = t.UTC().Format(time.RFC3339)
			}
			out = append(out, res)
			continue
		}
		if n := l.unread[m]; n >= ollamaPresenceFailLimit {
			// "Cannot", not "not yet": the CLI's could-not-be-checked WARN.
			out = append(out, dockerpkg.OllamaVerifyResult{
				Model:  m,
				State:  dockerpkg.OllamaVerifyErr,
				Reason: fmt.Sprintf("could not be checked: its presence could not be read %d times: %s", n, l.readErr[m]),
				Lane:   l.listed[m],
			})
			continue
		}
		out = append(out, dockerpkg.OllamaVerifyResult{
			Model:  m,
			State:  dockerpkg.OllamaPending,
			Reason: dockerpkg.OllamaPendingReason,
			Lane:   l.listed[m],
		})
	}
	return out
}

// OllamaVerifyReport is the heartbeat's `ollama_verify` provider.
func (r *Reconciler) OllamaVerifyReport() any { return r.ollamaVerify.report() }

// clearBackendStart clears a backend_start refusal on the success path,
// except the ollama verification refusal, which only the verification loop
// clears: a container that runs says nothing about the bytes it loads; and
// a missing gguf's refusal, which stands until ggufPresent sees the file.
func (r *Reconciler) clearBackendStart(backend string) {
	if msg := r.ggufMissing[backend]; msg != "" {
		refusals.Record("backend_start", backend, msg)
		return
	}
	if backend == "ollama" {
		if msg := r.ollamaVerify.standingRefusal(); msg != "" {
			refusals.Record("backend_start", backend, msg)
			return
		}
	}
	refusals.Clear("backend_start", backend)
}

// verifyOllamaModels runs after ensureOllamaModels: schedules a check of
// every placed model the server holds, and reports a refused one absent.
// lane is the Ollama checked (dockerpkg.OllamaLane*): the agent's container,
// or the adopted lane's Runtime() ("native", "stack"), whose store differs.
//
// The report's model set is every placed model NOT known absent: held, or
// unknown this tick. Unknown is ensureOllamaModel's "could not ask" (each
// model is its own /api/tags read, on the adopted lane with a 2 s probe
// timeout, and a failed read clears that model's presence): such a model is
// not checked this tick, but it stays in the report (its last result, or
// pending). Before i1067 the set was "models with a result", and a model
// whose read failed on the tick after a restart was missing from the report
// until a later tick read it: the row moved with nothing changed on the box.
func (r *Reconciler) verifyOllamaModels(ctx context.Context, rows []placement, lane string) {
	if r.ollamaVerify == nil {
		return
	}
	ordered := orderPlacements(rows)
	if len(ordered) == 0 {
		r.ollamaVerify.retain(nil)
		return
	}
	primary := ordered[0]
	presence := modelpresence.Report()
	var placed, held, listed, read, unread []string
	seen := map[string]bool{}
	for _, p := range ordered {
		model := strings.TrimSpace(p.Model)
		if model == "" || seen[model] {
			continue
		}
		seen[model] = true
		placed = append(placed, model)
		e, known := presence[presenceKey(p.Backend, p, primary, ordered)]
		if known && e.Present {
			held = append(held, model)
		}
		if !known || e.Present {
			listed = append(listed, model)
		}
		if known {
			read = append(read, model)
		} else {
			unread = append(unread, model)
		}
	}
	r.ollamaVerify.retain(placed)
	r.ollamaVerify.list(listed, lane)
	r.ollamaVerify.countReads(read, unread)
	r.ollamaVerify.schedule(ctx, held, lane)
	for _, p := range ordered {
		model := strings.TrimSpace(p.Model)
		if !r.ollamaVerify.unroutable(model) {
			continue
		}
		key := presenceKey(p.Backend, p, primary, ordered)
		role := p.Role
		if role == "" {
			role = "chat"
		}
		modelpresence.Set(key, modelpresence.Entry{Model: model, Role: role, Present: false})
	}
}
