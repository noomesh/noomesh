// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package reconcile

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

// The node agent reports a backend change at once: a pass that started or
// stopped a backend (or recorded a new start refusal) kicks the heartbeat
// once, at the end of the pass; an ollama start kicks when its door answers.
// The reporter's kick floor (heartbeat: TestKickedBeatWaitsForTheFloorAfterThePreviousBeat)
// is what coalesces two such kicks inside 2 s, so it is not re-tested here.

// kickFixture is the gguf fixture (file present, start stubbed) with a kick
// counter and a stubbed stop.
func kickFixture(t *testing.T) (*Reconciler, *atomic.Int32) {
	t.Helper()
	present, startErr, starts := true, error(nil), 0
	r := ggufConvergeFixture(t, &present, &startErr, &starts)
	var kicks atomic.Int32
	r.SetBackendsChanged(func() { kicks.Add(1) })
	r.stopBackendFn = func(context.Context, string) error { return nil }
	return r, &kicks
}

// endPass is what Once does after the phases.
func endPass(r *Reconciler, tk *tick, before map[string]string) {
	r.kickIfBackendsChanged(tk, before)
}

func TestBackendKick_StartKicksOnceAtPassEnd(t *testing.T) {
	r, kicks := kickFixture(t)
	tk := ggufTick(false)
	before := standingStartRefusals()
	r.convergeContainer(context.Background(), tk, ggufPlacement)
	if n := kicks.Load(); n != 0 {
		t.Fatalf("kicks = %d before the pass ended, want 0", n)
	}
	endPass(r, tk, before)
	if n := kicks.Load(); n != 1 {
		t.Fatalf("kicks = %d after a pass that started a backend, want 1", n)
	}
}

func TestBackendKick_StopKicksOnce(t *testing.T) {
	r, kicks := kickFixture(t)
	tk := ggufTick(true)
	before := standingStartRefusals()
	stopped := ggufPlacement
	stopped.DesiredState = "stopped"
	r.convergeContainer(context.Background(), tk, stopped)
	endPass(r, tk, before)
	if n := kicks.Load(); n != 1 {
		t.Fatalf("kicks = %d after a pass that stopped a backend, want 1", n)
	}
}

func TestBackendKick_AFailedStopDoesNotKick(t *testing.T) {
	r, kicks := kickFixture(t)
	r.stopBackendFn = func(context.Context, string) error { return errors.New("daemon busy") }
	tk := ggufTick(true)
	before := standingStartRefusals()
	stopped := ggufPlacement
	stopped.DesiredState = "stopped"
	r.convergeContainer(context.Background(), tk, stopped)
	endPass(r, tk, before)
	if n := kicks.Load(); n != 0 {
		t.Fatalf("kicks = %d after a stop that failed, want 0", n)
	}
}

func TestBackendKick_NoChangeNoKick(t *testing.T) {
	r, kicks := kickFixture(t)
	tk := ggufTick(true)
	stampLabel(tk)
	before := standingStartRefusals()
	r.convergeContainer(context.Background(), tk, ggufPlacement)
	endPass(r, tk, before)
	if n := kicks.Load(); n != 0 {
		t.Fatalf("kicks = %d after a pass that changed nothing, want 0", n)
	}
}

func TestBackendKick_SeveralChangesKickOnce(t *testing.T) {
	r, kicks := kickFixture(t)
	tk := ggufTick(false)
	tk.running["reranker"] = "r.gguf"
	before := standingStartRefusals()
	r.convergeContainer(context.Background(), tk, ggufPlacement)
	stopped := placement{Backend: "reranker", Model: "r.gguf", DesiredState: "stopped"}
	r.convergeContainer(context.Background(), tk, stopped)
	endPass(r, tk, before)
	if n := kicks.Load(); n != 1 {
		t.Fatalf("kicks = %d after a pass with a start and a stop, want 1", n)
	}
}

// A start that fails with a new refusal kicks once; the same standing
// refusal on the next pass does not kick again.
func TestBackendKick_NewStartRefusalKicksOnce(t *testing.T) {
	present, startErr, starts := false, error(unavailable), 0
	r := ggufConvergeFixture(t, &present, &startErr, &starts)
	var kicks atomic.Int32
	r.SetBackendsChanged(func() { kicks.Add(1) })
	for pass, want := range []int32{1, 1} {
		tk := ggufTick(false)
		before := standingStartRefusals()
		r.convergeContainer(context.Background(), tk, ggufPlacement)
		endPass(r, tk, before)
		if n := kicks.Load(); n != want {
			t.Fatalf("pass %d: kicks = %d, want %d (a standing refusal is not a change)", pass+1, n, want)
		}
	}
}

// An ollama start is not kicked at the end of its pass: the kick waits for
// the engine to answer (nudgeWhenReady), and an engine that never answers in
// time never kicks (the 30 s beat is the fallback).
func TestBackendKick_OllamaStartKicksOnlyWhenReady(t *testing.T) {
	var kicks atomic.Int32
	var ready atomic.Bool
	r := &Reconciler{backendReady: func(context.Context, string, string) bool { return ready.Load() }}
	r.SetBackendsChanged(func() { kicks.Add(1) })

	done := make(chan struct{})
	go func() {
		r.nudgeWhenReady(context.Background(), "ollama", "qwen2.5:0.5b", 2*time.Second, 5*time.Millisecond)
		close(done)
	}()
	time.Sleep(50 * time.Millisecond)
	if n := kicks.Load(); n != 0 {
		t.Fatalf("kicks = %d before the engine answered, want 0", n)
	}
	ready.Store(true)
	<-done
	if n := kicks.Load(); n != 1 {
		t.Fatalf("kicks = %d once the engine answered, want 1", n)
	}

	never := &Reconciler{backendReady: func(context.Context, string, string) bool { return false }}
	var neverKicks atomic.Int32
	never.SetBackendsChanged(func() { neverKicks.Add(1) })
	never.nudgeWhenReady(context.Background(), "ollama", "qwen2.5:0.5b", 50*time.Millisecond, 5*time.Millisecond)
	if n := neverKicks.Load(); n != 0 {
		t.Fatalf("kicks = %d for an engine that never answered, want 0", n)
	}
}

// Once ends every pass through kickIfBackendsChanged, whichever phase ended it.
func TestBackendKick_OnceKicksAtTheEndOfAChangingPass(t *testing.T) {
	r, kicks := kickFixture(t)
	old := reconcilePhases
	t.Cleanup(func() { reconcilePhases = old })
	reconcilePhases = []phase{{"change", func(_ *Reconciler, _ context.Context, tk *tick) bool {
		tk.noteBackendChange()
		return false // ends the pass early
	}}}
	r.Once(context.Background())
	if n := kicks.Load(); n != 1 {
		t.Fatalf("kicks = %d after Once ran a changing pass, want 1", n)
	}
	reconcilePhases = []phase{{"quiet", func(*Reconciler, context.Context, *tick) bool { return true }}}
	r.Once(context.Background())
	if n := kicks.Load(); n != 1 {
		t.Fatalf("kicks = %d after a quiet Once, want still 1", n)
	}
}
