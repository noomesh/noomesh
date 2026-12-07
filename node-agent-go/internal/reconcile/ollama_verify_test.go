// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package reconcile

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	dockerpkg "github.com/noomesh/noomesh/node-agent-go/internal/docker"
	"github.com/noomesh/noomesh/node-agent-go/internal/modelpresence"
	"github.com/noomesh/noomesh/node-agent-go/internal/refusals"
)

func backendStartRefusals() []refusals.Refusal {
	var out []refusals.Refusal
	for _, r := range refusals.List() {
		if r.Scope == "backend_start" && r.Target == "ollama" {
			out = append(out, r)
		}
	}
	return out
}

// A refused model is reported ONCE per state: re-checks that find the same
// refusal neither re-announce it nor restart its clock, and a tick that sees
// the container converged does not clear it.
func TestOllamaVerifyRefusalReportedOncePerState(t *testing.T) {
	refusals.Reset()
	t.Cleanup(refusals.Reset)
	state := dockerpkg.OllamaRefused
	l := newOllamaVerifyLoop(func(_ context.Context, model string, _ string) dockerpkg.OllamaVerifyResult {
		return dockerpkg.OllamaVerifyResult{Model: model, State: state, Anchor: dockerpkg.OllamaAnchorMirror,
			Blob: "sha256:aa", Reason: model + ": blob sha256:aa ... run `noo models pull " + model + "`"}
	}, nil)
	r := &Reconciler{ollamaVerify: l}

	l.runPass(context.Background(), []string{"llama3.2:1b"}, dockerpkg.OllamaLaneContainer)
	first := backendStartRefusals()
	if len(first) != 1 {
		t.Fatalf("want one backend_start refusal, got %+v", refusals.List())
	}
	for i := 0; i < 3; i++ {
		// A converged tick, then another check with the same verdict.
		r.clearBackendStart("ollama")
		l.runPass(context.Background(), []string{"llama3.2:1b"}, dockerpkg.OllamaLaneContainer)
	}
	again := backendStartRefusals()
	if len(again) != 1 || again[0].Since != first[0].Since {
		t.Fatalf("the refusal flapped or restarted: %+v then %+v", first, again)
	}
	if l.refusalsLogged != 1 {
		t.Fatalf("refusal announced %d times, want once", l.refusalsLogged)
	}

	// Fixed: the loop clears it, and the converged tick then clears too.
	state = dockerpkg.OllamaVerified
	l.runPass(context.Background(), []string{"llama3.2:1b"}, dockerpkg.OllamaLaneContainer)
	if got := backendStartRefusals(); len(got) != 0 {
		t.Fatalf("a verified model left the refusal standing: %+v", got)
	}
}

// A refused model is reported absent so the controller routes it elsewhere;
// the daemon (and the node's other models) keep running.
func TestOllamaVerifyRefusedModelReportedAbsent(t *testing.T) {
	refusals.Reset()
	modelpresence.Reset()
	t.Cleanup(func() { refusals.Reset(); modelpresence.Reset() })
	l := newOllamaVerifyLoop(func(_ context.Context, model string, _ string) dockerpkg.OllamaVerifyResult {
		st := dockerpkg.OllamaVerified
		if model == "bad:1b" {
			st = dockerpkg.OllamaRefused
		}
		return dockerpkg.OllamaVerifyResult{Model: model, State: st}
	}, nil)
	r := &Reconciler{ollamaVerify: l}
	rows := []placement{
		{Backend: "ollama", Model: "good:1b", Role: "chat", DesiredState: "running"},
		{Backend: "ollama", Model: "bad:1b", Role: "embed", DesiredState: "running"},
	}
	modelpresence.Set("ollama", modelpresence.Entry{Model: "good:1b", Role: "chat", Present: true})
	modelpresence.Set("ollama#embed", modelpresence.Entry{Model: "bad:1b", Role: "embed", Present: true})
	l.runPass(context.Background(), []string{"good:1b", "bad:1b"}, dockerpkg.OllamaLaneContainer)
	r.verifyOllamaModels(context.Background(), rows, dockerpkg.OllamaLaneContainer)
	p := modelpresence.Report()
	if !p["ollama"].Present {
		t.Errorf("the verified model was reported absent: %+v", p)
	}
	if p["ollama#embed"].Present {
		t.Errorf("the refused model is still reported present: %+v", p)
	}
}

// The tick only schedules: the pass runs in its own goroutine, and a slow
// one never blocks the tick or runs twice at once.
func TestOllamaVerifyRunsOffTick(t *testing.T) {
	release := make(chan struct{})
	calls := make(chan string, 4)
	l := newOllamaVerifyLoop(func(_ context.Context, model string, _ string) dockerpkg.OllamaVerifyResult {
		calls <- model
		<-release
		return dockerpkg.OllamaVerifyResult{Model: model, State: dockerpkg.OllamaVerified}
	}, nil)
	done := make(chan struct{})
	go func() {
		l.schedule(context.Background(), []string{"m:1b"}, dockerpkg.OllamaLaneContainer)
		l.schedule(context.Background(), []string{"m:1b"}, dockerpkg.OllamaLaneContainer)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("schedule blocked on the verification")
	}
	<-calls
	close(release)
	select {
	case m := <-calls:
		t.Fatalf("a second pass ran while one was in flight: %s", m)
	case <-time.After(50 * time.Millisecond):
	}
}

// The adopted lane's runtime reaches the verifier: the controller's own node
// ("stack") checks the stack's store, a Mac ("native") its host Ollama's, and
// an adopted lane is never checked as the agent's container (which repairs).
func TestOllamaVerifyAdoptedLaneIsTheRuntimes(t *testing.T) {
	for rt, want := range map[string]string{
		"stack":  dockerpkg.OllamaLaneStack,
		"native": dockerpkg.OllamaLaneNative,
		"":       dockerpkg.OllamaLaneNative,
	} {
		if got := adoptedLane(rt); got != want {
			t.Errorf("adoptedLane(%q) = %q, want %q", rt, got, want)
		}
	}
}

// reportedModels is the report's model names, in order.
func reportedModels(t *testing.T, l *ollamaVerifyLoop) []string {
	t.Helper()
	rows, _ := l.report().([]dockerpkg.OllamaVerifyResult)
	out := make([]string, 0, len(rows))
	for _, r := range rows {
		out = append(out, r.Model)
	}
	return out
}

func reportedRow(t *testing.T, l *ollamaVerifyLoop, model string) dockerpkg.OllamaVerifyResult {
	t.Helper()
	rows, _ := l.report().([]dockerpkg.OllamaVerifyResult)
	for _, r := range rows {
		if r.Model == model {
			return r
		}
	}
	t.Fatalf("%s is not in the report: %+v", model, rows)
	return dockerpkg.OllamaVerifyResult{}
}

// blockedLoop is a loop whose checks never finish during the test: after an
// agent restart, nothing has a result yet.
func blockedLoop(t *testing.T) *ollamaVerifyLoop {
	t.Helper()
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	return newOllamaVerifyLoop(func(_ context.Context, model string, _ string) dockerpkg.OllamaVerifyResult {
		<-release
		return dockerpkg.OllamaVerifyResult{Model: model, State: dockerpkg.OllamaVerified}
	}, nil)
}

// i1067: after a restart (no results), every scheduled model is in the
// report, before its check has run.
func TestOllamaVerifyScheduledModelsAreReportedBeforeTheirCheck(t *testing.T) {
	l := blockedLoop(t)
	l.schedule(context.Background(), []string{"qwen2.5:0.5b", "harrier"}, dockerpkg.OllamaLaneStack)
	got := reportedModels(t, l)
	if len(got) != 2 || got[0] != "harrier" || got[1] != "qwen2.5:0.5b" {
		t.Fatalf("report = %v, want both scheduled models", got)
	}
}

// i1067: a model not checked yet is a pending row: its state, the reason,
// its lane, and no anchor or remedy.
func TestOllamaVerifyUncheckedModelIsAPendingRow(t *testing.T) {
	l := newOllamaVerifyLoop(nil, nil)
	l.list([]string{"harrier"}, dockerpkg.OllamaLaneStack)
	r := reportedRow(t, l, "harrier")
	if r.State != dockerpkg.OllamaPending || r.Reason != "not yet checked (the agent checks it on its next pass)" ||
		r.Lane != dockerpkg.OllamaLaneStack || r.Remedy != "" || r.Anchor != "" || r.CheckedAt != "" {
		t.Fatalf("pending row = %+v", r)
	}
}

// i1067: a model with a result shows the result, not a pending row.
func TestOllamaVerifyCheckedModelShowsItsResult(t *testing.T) {
	l := newOllamaVerifyLoop(func(_ context.Context, model string, _ string) dockerpkg.OllamaVerifyResult {
		return dockerpkg.OllamaVerifyResult{Model: model, State: dockerpkg.OllamaUnverified, Anchor: dockerpkg.OllamaAnchorNone, Reason: "no controller record"}
	}, nil)
	l.list([]string{"harrier", "qwen2.5:0.5b"}, dockerpkg.OllamaLaneStack)
	l.runPass(context.Background(), []string{"harrier"}, dockerpkg.OllamaLaneStack)
	if r := reportedRow(t, l, "harrier"); r.State != dockerpkg.OllamaUnverified || r.Reason != "no controller record" {
		t.Fatalf("harrier = %+v, want its result", r)
	}
}

// i1067: retain drops a model no longer placed from the report, checked
// or not.
func TestOllamaVerifyRetainDropsAnUnplacedModelFromTheReport(t *testing.T) {
	l := newOllamaVerifyLoop(nil, nil)
	l.list([]string{"harrier", "qwen2.5:0.5b"}, dockerpkg.OllamaLaneStack)
	l.retain([]string{"qwen2.5:0.5b"})
	if got := reportedModels(t, l); len(got) != 1 || got[0] != "qwen2.5:0.5b" {
		t.Fatalf("report = %v, want harrier dropped", got)
	}
}

// selfNodeRows is the controller's own node with an agent-run embedder: a
// chat model and harrier on the stack's Ollama.
var selfNodeRows = []placement{
	{Backend: "ollama", Model: "qwen2.5:0.5b", Role: "chat", DesiredState: "running"},
	{Backend: "ollama", Model: "harrier", Role: "embed", DesiredState: "running"},
}

// i1067, the source of the flap: each model's presence is its own
// /api/tags read, and a failed read clears it (unknown). A model unknown on
// a tick is not checked then, but stays in the report: the model set is the
// same on every pass, whichever reads failed.
func TestOllamaVerifyModelSetIsStableAcrossPasses(t *testing.T) {
	modelpresence.Reset()
	t.Cleanup(modelpresence.Reset)
	l := blockedLoop(t)
	r := &Reconciler{ollamaVerify: l}
	want := "harrier,qwen2.5:0.5b"
	for i, harrierKnown := range []bool{false, true, false} {
		modelpresence.Set("ollama", modelpresence.Entry{Model: "qwen2.5:0.5b", Role: "chat", Present: true})
		if harrierKnown {
			modelpresence.Set("ollama#embed", modelpresence.Entry{Model: "harrier", Role: "embed", Present: true})
		} else {
			modelpresence.Clear("ollama#embed")
		}
		r.verifyOllamaModels(context.Background(), selfNodeRows, dockerpkg.OllamaLaneStack)
		if got := strings.Join(reportedModels(t, l), ","); got != want {
			t.Fatalf("pass %d (harrier read ok=%v): report = %s, want %s", i, harrierKnown, got, want)
		}
	}
	// The tick counts the failed reads: unread on 5 passes running, harrier
	// is still in the report, as could-not-be-checked.
	for i := 0; i < 5; i++ {
		modelpresence.Clear("ollama#embed")
		r.verifyOllamaModels(context.Background(), selfNodeRows, dockerpkg.OllamaLaneStack)
	}
	if row := reportedRow(t, l, "harrier"); row.State != dockerpkg.OllamaVerifyErr {
		t.Fatalf("harrier after 5 unread passes = %+v, want could not be checked", row)
	}
}

// i1067: a placed model the server answered it does NOT hold (and never
// checked) is not reported: only what the node holds, or may hold.
func TestOllamaVerifyKnownAbsentModelIsNotReported(t *testing.T) {
	modelpresence.Reset()
	t.Cleanup(modelpresence.Reset)
	l := blockedLoop(t)
	r := &Reconciler{ollamaVerify: l}
	modelpresence.Set("ollama", modelpresence.Entry{Model: "qwen2.5:0.5b", Role: "chat", Present: true})
	modelpresence.Set("ollama#embed", modelpresence.Entry{Model: "harrier", Role: "embed", Present: false})
	r.verifyOllamaModels(context.Background(), selfNodeRows, dockerpkg.OllamaLaneStack)
	if got := reportedModels(t, l); len(got) != 1 || got[0] != "qwen2.5:0.5b" {
		t.Fatalf("report = %v, want only the held model", got)
	}
}

// harrierPasses records one pass's reads per entry, harrier never checked:
// qwen always read, harrier read when the entry is "", else its read fails
// with that error. (The tick's wiring is TestOllamaVerifyModelSetIsStable-
// AcrossPasses'.)
func harrierPasses(t *testing.T, passes ...string) *ollamaVerifyLoop {
	t.Helper()
	l := newOllamaVerifyLoop(nil, nil)
	l.list([]string{"qwen2.5:0.5b", "harrier"}, dockerpkg.OllamaLaneStack)
	for _, fail := range passes {
		if fail == "" {
			l.countReads([]string{"qwen2.5:0.5b", "harrier"}, nil)
			continue
		}
		l.notePresenceErr("harrier", errors.New(fail))
		l.countReads([]string{"qwen2.5:0.5b"}, []string{"harrier"})
	}
	return l
}

// notCannot: the row is still "not yet" (the pending reason), not the
// could-not-be-checked WARN.
func notCannot(t *testing.T, r dockerpkg.OllamaVerifyResult) {
	t.Helper()
	if r.State == dockerpkg.OllamaVerifyErr || r.Reason != dockerpkg.OllamaPendingReason {
		t.Fatalf("harrier = %+v, want not yet checked", r)
	}
}

// i1067: under the limit a model whose presence read failed is still
// "not yet": pending.
func TestOllamaVerifyTwoFailedReadsArePending(t *testing.T) {
	l := harrierPasses(t, "timeout", "timeout")
	notCannot(t, reportedRow(t, l, "harrier"))
}

// i1067: pending is for "not yet", never "cannot": the third consecutive
// failed read is a could-not-be-checked row with the count and the last
// error.
func TestOllamaVerifyThreeFailedReadsAreCouldNotBeChecked(t *testing.T) {
	l := harrierPasses(t, "e1", "e2", "boom")
	r := reportedRow(t, l, "harrier")
	if r.State != dockerpkg.OllamaVerifyErr ||
		r.Reason != "could not be checked: its presence could not be read 3 times: boom" ||
		r.Lane != dockerpkg.OllamaLaneStack || r.Remedy != "" {
		t.Fatalf("harrier after 3 failed reads = %+v", r)
	}
}

// i1067: a successful read resets the count: only consecutive failures
// count.
func TestOllamaVerifyAReadResetsTheFailureCount(t *testing.T) {
	l := harrierPasses(t, "e1", "e2", "", "e3")
	notCannot(t, reportedRow(t, l, "harrier"))
}

// i1067: the last error is kept bounded.
func TestOllamaVerifyTheReadErrorIsBounded(t *testing.T) {
	long := strings.Repeat("x", 300)
	l := harrierPasses(t, long, long, long, long)
	r := reportedRow(t, l, "harrier")
	want := "could not be checked: its presence could not be read 4 times: " + strings.Repeat("x", 200)
	if r.Reason != want {
		t.Fatalf("reason is %d bytes, want %d: %q", len(r.Reason), len(want), r.Reason)
	}
}

// A model whose repair needs a container that is not up yet (a recreate) is
// deferred: no result, no lastRun, no refusal, no ERROR, presence untouched.
func TestOllamaVerifyContainerDownRecordsNothing(t *testing.T) {
	refusals.Reset()
	modelpresence.Reset()
	t.Cleanup(func() { refusals.Reset(); modelpresence.Reset() })
	logs := captureLog(t)
	l := newOllamaVerifyLoop(func(_ context.Context, model string, _ string) dockerpkg.OllamaVerifyResult {
		return dockerpkg.OllamaVerifyResult{Model: model, State: dockerpkg.OllamaDeferred}
	}, nil)
	r := &Reconciler{ollamaVerify: l}
	rows := []placement{{Backend: "ollama", Model: "harrier", Role: "chat", DesiredState: "running"}}
	modelpresence.Set("ollama", modelpresence.Entry{Model: "harrier", Role: "chat", Present: true})

	l.runPass(context.Background(), []string{"harrier"}, dockerpkg.OllamaLaneContainer)
	r.verifyOllamaModels(context.Background(), rows, dockerpkg.OllamaLaneContainer)
	// verifyOllamaModels scheduled a pass of its own; wait for it to end.
	waitIdle(t, l)

	l.mu.Lock()
	_, hasResult := l.results["harrier"]
	_, hasLastRun := l.lastRun["harrier"]
	l.mu.Unlock()
	if hasResult || hasLastRun {
		t.Errorf("a deferred model stored result=%v lastRun=%v", hasResult, hasLastRun)
	}
	if got := backendStartRefusals(); len(got) != 0 || l.standingRefusal() != "" {
		t.Errorf("a deferred model was refused: %+v", got)
	}
	if !modelpresence.Report()["ollama"].Present {
		t.Errorf("presence flipped false on a deferred model")
	}
	out := logs.String()
	if strings.Contains(out, "level=ERROR") {
		t.Errorf("an ERROR was logged: %s", out)
	}
	if !strings.Contains(out, "reconcile.ollama_verify_deferred") {
		t.Errorf("no deferred INFO line: %s", out)
	}
	if len(l.dueLocked([]string{"harrier"})) != 1 {
		t.Errorf("the deferred model is not due")
	}
}

// After the backend start the model is due at once (even right after a
// stored result), and a successful verify then sets presence true.
func TestOllamaVerifyBackendStartMakesModelsDueAtOnce(t *testing.T) {
	refusals.Reset()
	modelpresence.Reset()
	t.Cleanup(func() { refusals.Reset(); modelpresence.Reset() })
	state := dockerpkg.OllamaRefused
	l := newOllamaVerifyLoop(func(_ context.Context, model string, _ string) dockerpkg.OllamaVerifyResult {
		return dockerpkg.OllamaVerifyResult{Model: model, State: state, Reason: "refused"}
	}, nil)
	r := &Reconciler{ollamaVerify: l, hashWaits: map[string]int{}}
	rows := []placement{{Backend: "ollama", Model: "harrier", Role: "chat", DesiredState: "running"}}

	// A check ran a moment ago (and refused): not due, and presence false.
	modelpresence.Set("ollama", modelpresence.Entry{Model: "harrier", Role: "chat", Present: true})
	l.runPass(context.Background(), []string{"harrier"}, dockerpkg.OllamaLaneContainer)
	r.verifyOllamaModels(context.Background(), rows, dockerpkg.OllamaLaneContainer)
	waitIdle(t, l)
	if modelpresence.Report()["ollama"].Present {
		t.Fatalf("setup: the refused model is still present")
	}
	if len(l.dueLocked([]string{"harrier"})) != 0 {
		t.Fatalf("setup: a model checked just now is due")
	}

	r.backendStarted(context.Background(), "ollama", "harrier")
	if len(l.dueLocked([]string{"harrier"})) != 1 {
		t.Fatalf("a backend start did not make the model due")
	}

	// The ready nudge's tick: ensure reads it present, verify now passes.
	state = dockerpkg.OllamaVerified
	modelpresence.Set("ollama", modelpresence.Entry{Model: "harrier", Role: "chat", Present: true})
	r.verifyOllamaModels(context.Background(), rows, dockerpkg.OllamaLaneContainer)
	waitIdle(t, l)
	l.mu.Lock()
	got := l.results["harrier"].State
	l.mu.Unlock()
	if got != dockerpkg.OllamaVerified {
		t.Fatalf("the model was not re-verified at once: %q", got)
	}
	// The next tick: ensure reads the model present again, and with a
	// verified result standing verify no longer flips it false.
	modelpresence.Set("ollama", modelpresence.Entry{Model: "harrier", Role: "chat", Present: true})
	r.verifyOllamaModels(context.Background(), rows, dockerpkg.OllamaLaneContainer)
	if !modelpresence.Report()["ollama"].Present {
		t.Errorf("presence is not true after a successful verify")
	}
}

// Regression guard: a real mismatch (a refused result, not a deferral) is
// stored, recorded as a backend_start refusal, logged ERROR and not due again.
func TestOllamaVerifyRealRefusalStillRecorded(t *testing.T) {
	refusals.Reset()
	t.Cleanup(refusals.Reset)
	logs := captureLog(t)
	l := newOllamaVerifyLoop(func(_ context.Context, model string, _ string) dockerpkg.OllamaVerifyResult {
		return dockerpkg.OllamaVerifyResult{Model: model, State: dockerpkg.OllamaRefused, Reason: "blob mismatch"}
	}, nil)
	l.runPass(context.Background(), []string{"harrier"}, dockerpkg.OllamaLaneContainer)
	l.mu.Lock()
	_, hasResult := l.results["harrier"]
	_, hasLastRun := l.lastRun["harrier"]
	l.mu.Unlock()
	if !hasResult || !hasLastRun {
		t.Errorf("a real refusal was not stored: result=%v lastRun=%v", hasResult, hasLastRun)
	}
	if len(backendStartRefusals()) != 1 || l.standingRefusal() == "" {
		t.Errorf("no backend_start refusal for a real mismatch")
	}
	if !strings.Contains(logs.String(), "level=ERROR") {
		t.Errorf("no ERROR for a real mismatch: %s", logs.String())
	}
	if len(l.dueLocked([]string{"harrier"})) != 0 {
		t.Errorf("a refused model is due at once")
	}
}

// waitIdle waits for the loop's in-flight pass (if any) to end.
func waitIdle(t *testing.T, l *ollamaVerifyLoop) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		l.mu.Lock()
		busy := l.busy
		l.mu.Unlock()
		if !busy {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("the verify pass did not end")
}

// waitFor polls cond for up to 2 s.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func storedResult(l *ollamaVerifyLoop, model string) (dockerpkg.OllamaVerifyResult, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	r, ok := l.results[model]
	return r, ok
}

// i1408: a check that never returns for one model does not hold another
// model's check, nor its log line. The wedged check ignores its context, as a
// hung docker exec does.
func TestOllamaVerifyAStuckModelDoesNotHoldAnother(t *testing.T) {
	logs := captureLog(t)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	l := newOllamaVerifyLoop(func(_ context.Context, model string, _ string) dockerpkg.OllamaVerifyResult {
		if model == "stuck:1b" {
			<-release
		}
		return dockerpkg.OllamaVerifyResult{Model: model, State: dockerpkg.OllamaVerified}
	}, nil)
	l.slowAfter = 20 * time.Millisecond
	l.schedule(context.Background(), []string{"stuck:1b", "other:1b"}, dockerpkg.OllamaLaneContainer)
	waitFor(t, "the other model's result", func() bool { _, ok := storedResult(l, "other:1b"); return ok })
	if _, ok := storedResult(l, "stuck:1b"); ok {
		t.Fatal("the stuck model has a result")
	}
	if !strings.Contains(logs.String(), "model=other:1b") {
		t.Fatalf("no log line for the other model: %s", logs.String())
	}
	// The stuck one is not checked twice at once, and the other is not due.
	l.schedule(context.Background(), []string{"stuck:1b", "other:1b"}, dockerpkg.OllamaLaneContainer)
	if r := reportedRow(t, l, "stuck:1b"); r.State != dockerpkg.OllamaPending {
		t.Fatalf("stuck row = %+v, want pending", r)
	}
}

// i1408: every stored result carries checked_at (RFC 3339, UTC, the loop's
// clock); a model never checked is pending with no time, absent on the wire.
func TestOllamaVerifyResultsCarryCheckedAtAndPendingDoesNot(t *testing.T) {
	l := newOllamaVerifyLoop(func(_ context.Context, model string, _ string) dockerpkg.OllamaVerifyResult {
		return dockerpkg.OllamaVerifyResult{Model: model, State: dockerpkg.OllamaVerified, CheckedAt: "from-the-verifier"}
	}, nil)
	l.now = func() time.Time { return time.Date(2026, 11, 28, 13, 0, 0, 0, time.FixedZone("x", 3600)) }
	l.list([]string{"done:1b", "waiting:1b"}, dockerpkg.OllamaLaneContainer)
	l.runPass(context.Background(), []string{"done:1b"}, dockerpkg.OllamaLaneContainer)
	if r := reportedRow(t, l, "done:1b"); r.CheckedAt != "2026-11-28T12:00:00Z" {
		t.Fatalf("checked_at = %q, want the loop's clock in UTC", r.CheckedAt)
	}
	p := reportedRow(t, l, "waiting:1b")
	if p.State != dockerpkg.OllamaPending || p.CheckedAt != "" {
		t.Fatalf("pending row = %+v", p)
	}
	b, err := json.Marshal(l.report())
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(b), `"checked_at"`); n != 1 {
		t.Fatalf("checked_at on the wire %d times, want once (not on the pending row): %s", n, b)
	}
}

// i1408: a schedule that finds a due model still being checked past its own
// interval says so once per interval, with how long it has been running.
func TestOllamaVerifySkippedScheduleLogsOncePerInterval(t *testing.T) {
	logs := captureLog(t)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	l := newOllamaVerifyLoop(func(_ context.Context, model string, _ string) dockerpkg.OllamaVerifyResult {
		<-release
		return dockerpkg.OllamaVerifyResult{Model: model, State: dockerpkg.OllamaVerified}
	}, nil)
	at := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	l.now = func() time.Time { return at }
	sched := func(after time.Duration) {
		at = time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC).Add(after)
		l.schedule(context.Background(), []string{"m:1b"}, dockerpkg.OllamaLaneContainer)
	}
	count := func() int { return strings.Count(logs.String(), "reconcile.ollama_verify_busy") }
	sched(0)
	sched(5 * time.Minute)
	if count() != 0 {
		t.Fatalf("logged before the check outlived its interval: %s", logs.String())
	}
	sched(11 * time.Minute)
	sched(12 * time.Minute)
	sched(15 * time.Minute)
	if count() != 1 || !strings.Contains(logs.String(), "busy_for=11m0s") {
		t.Fatalf("want one line saying 11m0s, got %d: %s", count(), logs.String())
	}
	sched(22 * time.Minute)
	if count() != 2 || !strings.Contains(logs.String(), "busy_for=22m0s") {
		t.Fatalf("want a second line a full interval later, got %d: %s", count(), logs.String())
	}
}

// i1408: a deadline that cuts a repair short is not a refusal: the model is
// "verify-err", due again on the next tick, and a model already refused stays
// refused.
func TestOllamaVerifyDeadlineDuringARepairLeavesTheDocumentedState(t *testing.T) {
	refusals.Reset()
	t.Cleanup(refusals.Reset)
	captureLog(t)
	calls := map[string]int{}
	var mu sync.Mutex
	l := newOllamaVerifyLoop(func(ctx context.Context, model string, _ string) dockerpkg.OllamaVerifyResult {
		mu.Lock()
		calls[model]++
		n := calls[model]
		mu.Unlock()
		switch {
		case model == "was-refused:1b" && n == 1:
			return dockerpkg.OllamaVerifyResult{Model: model, State: dockerpkg.OllamaRefused, Reason: "blob mismatch"}
		case model == "repair:1b" && n == 2:
			return dockerpkg.OllamaVerifyResult{Model: model, State: dockerpkg.OllamaRebuilt}
		}
		// The repair is under way when the deadline falls: the pull's
		// context error becomes a refusal in the verifier.
		<-ctx.Done()
		return dockerpkg.OllamaVerifyResult{Model: model, State: dockerpkg.OllamaRefused, RepairStarted: true, Reason: "the rebuild: " + ctx.Err().Error()}
	}, nil)
	l.budget = 30 * time.Millisecond
	lane := dockerpkg.OllamaLaneContainer

	l.runPass(context.Background(), []string{"was-refused:1b"}, lane)
	l.markAllDue()
	l.runPass(context.Background(), []string{"repair:1b", "was-refused:1b"}, lane)

	r, _ := storedResult(l, "repair:1b")
	if r.State != dockerpkg.OllamaVerifyErr || !strings.Contains(r.Reason, "did not finish within 30ms") || r.CheckedAt == "" {
		t.Fatalf("repair cut short = %+v, want verify-err saying so", r)
	}
	if got := backendStartRefusals(); len(got) != 1 || strings.Contains(got[0].Reason, "repair:1b") {
		t.Fatalf("the cut repair was refused, or the earlier refusal lost: %+v", got)
	}
	if w, _ := storedResult(l, "was-refused:1b"); w.State != dockerpkg.OllamaRefused {
		t.Fatalf("an already refused model became %q", w.State)
	}
	if len(l.dueLocked([]string{"repair:1b"})) != 1 {
		t.Fatal("the cut model is not due on the next tick")
	}
	// The next check finds it repairable again and repairs it.
	l.runPass(context.Background(), []string{"repair:1b"}, lane)
	if r, _ := storedResult(l, "repair:1b"); r.State != dockerpkg.OllamaRebuilt {
		t.Fatalf("the retry = %+v", r)
	}
}

func cutLoop(budget time.Duration) *ollamaVerifyLoop {
	l := newOllamaVerifyLoop(func(ctx context.Context, model string, _ string) dockerpkg.OllamaVerifyResult {
		<-ctx.Done()
		return dockerpkg.OllamaVerifyResult{Model: model, State: dockerpkg.OllamaRefused, RepairStarted: true, Reason: "the rebuild: " + ctx.Err().Error()}
	}, nil)
	l.budget = budget
	return l
}

// i1408: a model whose check the deadline cut is reported absent (as a
// refused one is) until a later check verifies it.
func TestOllamaVerifyDeadlineCutModelIsReportedAbsent(t *testing.T) {
	refusals.Reset()
	modelpresence.Reset()
	t.Cleanup(func() { refusals.Reset(); modelpresence.Reset() })
	captureLog(t)
	l := cutLoop(20 * time.Millisecond)
	r := &Reconciler{ollamaVerify: l, hashWaits: map[string]int{}}
	rows := []placement{{Backend: "ollama", Model: "harrier", Role: "chat", DesiredState: "running"}}
	modelpresence.Set("ollama", modelpresence.Entry{Model: "harrier", Role: "chat", Present: true})
	r.verifyOllamaModels(context.Background(), rows, dockerpkg.OllamaLaneContainer)
	waitIdle(t, l)
	if !l.unroutable("harrier") {
		t.Fatal("a cut model is routable")
	}
	modelpresence.Set("ollama", modelpresence.Entry{Model: "harrier", Role: "chat", Present: true})
	r.verifyOllamaModels(context.Background(), rows, dockerpkg.OllamaLaneContainer)
	if modelpresence.Report()["ollama"].Present {
		t.Fatal("a deadline-cut model is still reported present")
	}
	waitIdle(t, l)
	// A later check that verifies it makes it routable again.
	l.verify = func(_ context.Context, model string, _ string) dockerpkg.OllamaVerifyResult {
		return dockerpkg.OllamaVerifyResult{Model: model, State: dockerpkg.OllamaVerified}
	}
	l.markAllDue()
	l.runPass(context.Background(), []string{"harrier"}, dockerpkg.OllamaLaneContainer)
	if l.unroutable("harrier") {
		t.Fatal("a verified model is still unroutable")
	}
}

// i1408: the same model cut three times running is refused, naming the model
// and `noo models pull <model>`: the loop is bounded.
func TestOllamaVerifyThreeDeadlineCutsRefuseTheModel(t *testing.T) {
	refusals.Reset()
	t.Cleanup(refusals.Reset)
	captureLog(t)
	l := cutLoop(10 * time.Millisecond)
	for i := 1; i <= 3; i++ {
		if got := backendStartRefusals(); len(got) != 0 {
			t.Fatalf("refused after %d cuts: %+v", i-1, got)
		}
		l.runPass(context.Background(), []string{"repair:1b"}, dockerpkg.OllamaLaneContainer)
	}
	got := backendStartRefusals()
	if len(got) != 1 || !strings.Contains(got[0].Reason, "repair:1b") || !strings.Contains(got[0].Reason, "noo models pull repair:1b") {
		t.Fatalf("refusal after three cuts = %+v", got)
	}
}

// i1408: a check that ends for a model that left the report's set stores
// nothing.
func TestOllamaVerifyAModelRemovedMidCheckStoresNothing(t *testing.T) {
	captureLog(t)
	started := make(chan struct{})
	release := make(chan struct{})
	l := newOllamaVerifyLoop(func(_ context.Context, model string, _ string) dockerpkg.OllamaVerifyResult {
		close(started)
		<-release
		return dockerpkg.OllamaVerifyResult{Model: model, State: dockerpkg.OllamaVerified}
	}, nil)
	l.schedule(context.Background(), []string{"gone:1b"}, dockerpkg.OllamaLaneContainer)
	<-started
	l.retain(nil)
	close(release)
	waitIdle(t, l)
	l.mu.Lock()
	_, hasResult := l.results["gone:1b"]
	_, hasLastRun := l.lastRun["gone:1b"]
	l.mu.Unlock()
	if hasResult || hasLastRun {
		t.Fatalf("a removed model's check stored: result=%v lastRun=%v", hasResult, hasLastRun)
	}
}

// i1408: at most maxSlow checks hand their place on; beyond that the slot
// stays held and the busy line says so.
func TestOllamaVerifySlowChecksAreCapped(t *testing.T) {
	logs := captureLog(t)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	l := newOllamaVerifyLoop(func(_ context.Context, model string, _ string) dockerpkg.OllamaVerifyResult {
		if model != "c:1b" {
			<-release
		}
		return dockerpkg.OllamaVerifyResult{Model: model, State: dockerpkg.OllamaVerified}
	}, nil)
	l.slowAfter = 10 * time.Millisecond
	l.maxSlow = 1
	var off atomic.Int64
	base := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	l.now = func() time.Time { return base.Add(time.Duration(off.Load())) }
	models := []string{"a:1b", "b:1b", "c:1b"}
	l.schedule(context.Background(), models, dockerpkg.OllamaLaneContainer)
	// a hands its place to b; b may not hand it on, so c never starts.
	waitFor(t, "b to start", func() bool {
		l.mu.Lock()
		defer l.mu.Unlock()
		_, ok := l.running["b:1b"]
		return ok
	})
	time.Sleep(100 * time.Millisecond)
	if _, ok := storedResult(l, "c:1b"); ok {
		t.Fatal("a third slow check was handed a place past the cap")
	}
	off.Store(int64(11 * time.Minute))
	l.schedule(context.Background(), models, dockerpkg.OllamaLaneContainer)
	if !strings.Contains(logs.String(), "cap of slow checks") {
		t.Fatalf("the busy line does not mention the cap: %s", logs.String())
	}
}

// i1408: a backend start (markAllDue) during a check is not undone when the
// check stores its result; and the report says a check is running.
func TestOllamaVerifyMarkAllDueDuringACheckLeavesTheModelDue(t *testing.T) {
	captureLog(t)
	var calls atomic.Int32
	started := make(chan struct{})
	release := make(chan struct{})
	l := newOllamaVerifyLoop(func(_ context.Context, model string, _ string) dockerpkg.OllamaVerifyResult {
		if calls.Add(1) == 2 {
			close(started)
			<-release
		}
		return dockerpkg.OllamaVerifyResult{Model: model, State: dockerpkg.OllamaVerified}
	}, nil)
	l.runPass(context.Background(), []string{"m:1b"}, dockerpkg.OllamaLaneContainer)
	if r := reportedRow(t, l, "m:1b"); r.CheckingSince != "" {
		t.Fatalf("checking_since on an idle model: %+v", r)
	}
	l.markAllDue()
	l.schedule(context.Background(), []string{"m:1b"}, dockerpkg.OllamaLaneContainer)
	<-started
	if r := reportedRow(t, l, "m:1b"); r.CheckingSince == "" {
		t.Fatalf("no checking_since while a check runs: %+v", r)
	}
	l.markAllDue() // the backend started while the check ran
	close(release)
	waitIdle(t, l)
	if len(l.dueLocked([]string{"m:1b"})) != 1 {
		t.Fatal("the check's lastRun undid the backend start's re-check request")
	}
}

// i1408: a deadline that cuts only the HASH (no repair began, blobs intact)
// leaves the model present and counts toward no refusal, however often.
func TestOllamaVerifyAHashOnlyCutLeavesTheModelRoutable(t *testing.T) {
	refusals.Reset()
	modelpresence.Reset()
	t.Cleanup(func() { refusals.Reset(); modelpresence.Reset() })
	captureLog(t)
	l := newOllamaVerifyLoop(func(ctx context.Context, model string, _ string) dockerpkg.OllamaVerifyResult {
		<-ctx.Done()
		return dockerpkg.OllamaVerifyResult{Model: model, State: dockerpkg.OllamaVerifyErr, Reason: "hash blob: " + ctx.Err().Error()}
	}, nil)
	l.budget = 10 * time.Millisecond
	r := &Reconciler{ollamaVerify: l, hashWaits: map[string]int{}}
	rows := []placement{{Backend: "ollama", Model: "slowdisk:1b", Role: "chat", DesiredState: "running"}}
	for i := 0; i < 5; i++ {
		modelpresence.Set("ollama", modelpresence.Entry{Model: "slowdisk:1b", Role: "chat", Present: true})
		r.verifyOllamaModels(context.Background(), rows, dockerpkg.OllamaLaneContainer)
		waitIdle(t, l)
	}
	modelpresence.Set("ollama", modelpresence.Entry{Model: "slowdisk:1b", Role: "chat", Present: true})
	r.verifyOllamaModels(context.Background(), rows, dockerpkg.OllamaLaneContainer)
	if !modelpresence.Report()["ollama"].Present || l.unroutable("slowdisk:1b") {
		t.Fatal("a hash-only cut made a healthy model unroutable")
	}
	waitIdle(t, l)
	if got := backendStartRefusals(); len(got) != 0 {
		t.Fatalf("a slow disk refused a model: %+v", got)
	}
	row := reportedRow(t, l, "slowdisk:1b")
	if row.State != dockerpkg.OllamaVerifyErr || !strings.Contains(row.Reason, "hash did not finish") {
		t.Fatalf("row = %+v, want a verify-err saying the hash did not finish", row)
	}
	if len(l.dueLocked([]string{"slowdisk:1b"})) != 1 {
		t.Fatal("the cut model is not due on the next tick")
	}
}

// i1408: a capped slow check hands its place on as soon as a seat frees, and
// never more than maxSlow checks run past slowAfter.
func TestOllamaVerifyACappedCheckHandsOffWhenASeatFrees(t *testing.T) {
	captureLog(t)
	rel := map[string]chan struct{}{"a:1b": make(chan struct{}), "b:1b": make(chan struct{}), "c:1b": make(chan struct{})}
	t.Cleanup(func() {
		for _, c := range rel {
			select {
			case <-c:
			default:
				close(c)
			}
		}
	})
	l := newOllamaVerifyLoop(func(_ context.Context, model string, _ string) dockerpkg.OllamaVerifyResult {
		if c, ok := rel[model]; ok {
			<-c
		}
		return dockerpkg.OllamaVerifyResult{Model: model, State: dockerpkg.OllamaVerified}
	}, nil)
	l.slowAfter = 10 * time.Millisecond
	l.maxSlow = 1
	var over atomic.Bool
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			l.mu.Lock()
			if l.slow > l.maxSlow {
				over.Store(true)
			}
			l.mu.Unlock()
			time.Sleep(time.Millisecond)
		}
	}()
	isRunning := func(m string) bool {
		l.mu.Lock()
		defer l.mu.Unlock()
		_, ok := l.running[m]
		return ok
	}
	l.schedule(context.Background(), []string{"a:1b", "b:1b", "c:1b", "d:1b"}, dockerpkg.OllamaLaneContainer)
	waitFor(t, "b to start", func() bool { return isRunning("b:1b") })
	time.Sleep(60 * time.Millisecond)
	if isRunning("c:1b") {
		t.Fatal("c started with the cap full")
	}
	close(rel["a:1b"]) // a seat frees: b (capped) hands off, c starts
	waitFor(t, "c to start after a seat freed", func() bool { return isRunning("c:1b") })
	time.Sleep(60 * time.Millisecond)
	if _, ok := storedResult(l, "d:1b"); ok {
		t.Fatal("d ran with the cap full")
	}
	close(rel["b:1b"]) // another seat: c hands off, d starts and finishes
	waitFor(t, "d's result", func() bool { _, ok := storedResult(l, "d:1b"); return ok })
	if over.Load() {
		t.Fatal("more checks ran past slowAfter than the cap")
	}
}
