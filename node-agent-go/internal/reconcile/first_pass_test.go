package reconcile

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/noomesh/noomesh/node-agent-go/internal/config"
)

// setFirstPass overrides the first-pass bounds for one test.
func setFirstPass(t *testing.T, ceiling, spread time.Duration) {
	t.Helper()
	c, s, b := firstPassCeiling, firstPassSpread, hostBootedAt
	firstPassCeiling, firstPassSpread = ceiling, spread
	// An old boot unless a test says otherwise.
	hostBootedAt = func() (time.Time, bool) { return time.Now().Add(-24 * time.Hour), true }
	t.Cleanup(func() { firstPassCeiling, firstPassSpread, hostBootedAt = c, s, b })
}

func TestFirstPassWaitsForTheGate(t *testing.T) {
	setFirstPass(t, time.Hour, 0)
	gate := make(chan struct{})
	r := &Reconciler{}
	r.SetFirstPassGate(gate)
	ctx, cancel := context.WithCancel(context.Background())
	got := make(chan bool, 1)
	go func() { got <- r.awaitFirstPass(ctx) }()
	// Not ready: nothing is answered. The cancel is what ends the wait, and
	// it reports that the pass must not run.
	cancel()
	if ok := <-got; ok {
		t.Fatal("first pass allowed before the gate closed")
	}
}

func TestFirstPassRunsWhenTheGateCloses(t *testing.T) {
	setFirstPass(t, time.Hour, 0)
	gate := make(chan struct{})
	r := &Reconciler{}
	r.SetFirstPassGate(gate)
	close(gate)
	if !r.awaitFirstPass(context.Background()) {
		t.Fatal("first pass not allowed after the gate closed")
	}
}

func TestFirstPassSpreadIsBounded(t *testing.T) {
	setFirstPass(t, time.Hour, 20*time.Millisecond)
	gate := make(chan struct{})
	close(gate)
	r := &Reconciler{}
	r.SetFirstPassGate(gate)
	start := time.Now()
	if !r.awaitFirstPass(context.Background()) {
		t.Fatal("first pass not allowed")
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("spread took %v, want under the 20ms bound plus scheduling", d)
	}
}

func TestFirstPassCeilingWithoutAGate(t *testing.T) {
	setFirstPass(t, 10*time.Millisecond, 0)
	r := &Reconciler{}
	if !r.awaitFirstPass(context.Background()) {
		t.Fatal("no gate: the ceiling must release the first pass")
	}
}

func TestFirstPassDefaultsAndInterval(t *testing.T) {
	if firstPassCeiling != 30*time.Second {
		t.Fatalf("ceiling = %v, want 30s", firstPassCeiling)
	}
	if firstPassSpread <= 0 || firstPassSpread > 5*time.Second {
		t.Fatalf("spread = %v, want a few seconds at most", firstPassSpread)
	}
	if defaultInterval != 5*time.Minute {
		t.Fatalf("periodic interval = %v, want 5m", defaultInterval)
	}
}

// Run makes its first pass as soon as the gate closes, with the ceiling an
// hour away.
func TestRunFirstPassFollowsTheGate(t *testing.T) {
	setFirstPass(t, time.Hour, 0)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	gate := make(chan struct{})
	passed := make(chan struct{}, 1)
	r := &Reconciler{
		cfg:    &config.Config{ControllerURL: srv.URL, NodeID: "node-a"},
		client: srv.Client(),
		onPass: func(context.Context) { passed <- struct{}{} },
	}
	r.SetFirstPassGate(gate)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.Run(ctx)
	close(gate)
	select {
	case <-passed:
	case <-time.After(10 * time.Second):
		t.Fatal("no first pass after the gate closed")
	}
}

// A backend that is still loading carries the spec label its container was
// created with, so a pass that meets it early sees it converged and leaves it
// alone: the early pass never restarts it. Readiness plays no part.
func TestEarlyPassLeavesALabelledStartingBackendAlone(t *testing.T) {
	if d := decideBackendDrift(true, "h1", "h1", "", ""); d != driftConverged {
		t.Fatalf("decision = %v, want converged", d)
	}
}

func TestSettleTimerOnlyWhenThePassCameBeforeTheCeiling(t *testing.T) {
	setFirstPass(t, time.Hour, 0)
	now := time.Now()
	if c, stop := settleTimer(now.Add(-2*time.Hour), now); c != nil {
		stop()
		t.Fatal("a pass at the ceiling needs no settle pass")
	}
	c, stop := settleTimer(now, now)
	defer stop()
	if c == nil {
		t.Fatal("an early pass must be followed by a pass at the ceiling")
	}
}

// An early first pass is followed by a second at the ceiling.
func TestRunPassesAgainAtTheCeiling(t *testing.T) {
	setFirstPass(t, 50*time.Millisecond, 0)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	gate := make(chan struct{})
	close(gate)
	passed := make(chan struct{}, 4)
	r := &Reconciler{
		cfg:    &config.Config{ControllerURL: srv.URL, NodeID: "node-a"},
		client: srv.Client(),
		onPass: func(context.Context) { passed <- struct{}{} },
	}
	r.SetFirstPassGate(gate)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.Run(ctx)
	for i := 0; i < 2; i++ {
		select {
		case <-passed:
		case <-time.After(10 * time.Second):
			t.Fatalf("pass %d did not happen", i+1)
		}
	}
}

// After a host boot the first pass waits the ceiling even with the gate
// closed; so does a host whose boot time is unknown.
func TestFirstPassAfterARecentOrUnknownBootWaitsTheCeiling(t *testing.T) {
	for name, boot := range map[string]func() (time.Time, bool){
		"recent":  func() (time.Time, bool) { return time.Now().Add(-10 * time.Second), true },
		"unknown": func() (time.Time, bool) { return time.Time{}, false },
	} {
		t.Run(name, func(t *testing.T) {
			setFirstPass(t, time.Hour, 0)
			hostBootedAt = boot
			gate := make(chan struct{})
			close(gate)
			r := &Reconciler{}
			r.SetFirstPassGate(gate)
			ctx, cancel := context.WithCancel(context.Background())
			got := make(chan bool, 1)
			go func() { got <- r.awaitFirstPass(ctx) }()
			// The ceiling is an hour away and the gate is closed: only the
			// cancel ends the wait, so the pass did not take the early path.
			cancel()
			if ok := <-got; ok {
				t.Fatal("first pass ran early after a recent or unknown boot")
			}
		})
	}
}

func TestRecentBootReleasesAtTheCeiling(t *testing.T) {
	setFirstPass(t, 10*time.Millisecond, 0)
	hostBootedAt = func() (time.Time, bool) { return time.Now(), true }
	gate := make(chan struct{})
	close(gate)
	r := &Reconciler{}
	r.SetFirstPassGate(gate)
	if !r.awaitFirstPass(context.Background()) {
		t.Fatal("the ceiling must release the first pass after a recent boot")
	}
}

func TestRecentlyBootedBoundary(t *testing.T) {
	setFirstPass(t, time.Hour, 0)
	now := time.Now()
	hostBootedAt = func() (time.Time, bool) { return now.Add(-recentBootWindow - time.Second), true }
	if recentlyBooted(now) {
		t.Fatal("a boot older than the window is not recent")
	}
}
