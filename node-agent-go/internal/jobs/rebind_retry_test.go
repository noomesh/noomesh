package jobs

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
)

// heldBinding binds a node's dispatch durable, then detaches that
// subscription from the executor so it keeps the server-side binding while
// the executor's next rebind is refused: the state a reconnect leaves behind
// until the server drops the old interest. Returns the executor and the
// holder; Unsubscribe on the holder is the server releasing the binding.
func heldBinding(t *testing.T, nodeID string) (*Executor, *nats.Subscription) {
	t.Helper()
	c := bindTestBus(t, nodeID)
	exec := NewExecutor(c, nil, http.DefaultClient, "https", "https://127.0.0.1:1", nodeID)
	if err := exec.bindSubscriptions(); err != nil {
		t.Fatalf("first bind: %v", err)
	}
	holder := exec.dispatchSub
	exec.dispatchSub = nil
	t.Cleanup(func() { holder.Unsubscribe() })
	return exec, holder
}

func shrinkRebindBounds(t *testing.T, start, max, budget time.Duration) {
	t.Helper()
	os, om, ob := rebindBackoffStart, rebindBackoffMax, rebindBudget
	rebindBackoffStart, rebindBackoffMax, rebindBudget = start, max, budget
	t.Cleanup(func() { rebindBackoffStart, rebindBackoffMax, rebindBudget = os, om, ob })
}

func TestRebindWaitsForTheOldBindingToRelease(t *testing.T) {
	shrinkRebindBounds(t, 10*time.Millisecond, 50*time.Millisecond, 5*time.Second)
	exec, holder := heldBinding(t, "held-then-released")

	var released atomic.Bool
	go func() {
		time.Sleep(200 * time.Millisecond)
		released.Store(true) // before the unsubscribe: the rebind cannot succeed earlier
		holder.Unsubscribe()
	}()

	start := time.Now()
	if err := exec.bindSubscriptions(); err != nil {
		t.Fatalf("a rebind refused only while the old binding was held must succeed once it releases: %v", err)
	}
	if !released.Load() {
		t.Fatal("the rebind succeeded before the old binding was released")
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("took %v, far beyond the release", d)
	}
	if exec.dispatchSub == nil {
		t.Fatal("rebind reported success without a dispatch subscription")
	}
}

func TestRebindGivesUpAndNamesTheHeldBinding(t *testing.T) {
	shrinkRebindBounds(t, 10*time.Millisecond, 50*time.Millisecond, 400*time.Millisecond)
	exec, _ := heldBinding(t, "held-forever")

	start := time.Now()
	err := exec.bindSubscriptions()
	d := time.Since(start)
	if err == nil {
		t.Fatal("bound although the old binding is still held")
	}
	if d < 300*time.Millisecond {
		t.Fatalf("gave up after %v, before the %v budget", d, 400*time.Millisecond)
	}
	if d > 3*time.Second {
		t.Fatalf("took %v, far beyond the %v budget", d, 400*time.Millisecond)
	}
	if !errors.Is(err, errBindingHeld) || !strings.Contains(err.Error(), "still held by the server") {
		t.Fatalf("the error does not name the held binding: %v", err)
	}
	if strings.Contains(err.Error(), "GATEWAY") || strings.Contains(err.Error(), "CONSUMER.DELETE") {
		t.Fatalf("the error blames a deliver-subject mismatch: %v", err)
	}
	if exec.dispatchSub != nil {
		t.Fatal("a dispatch subscription was kept although the bind failed")
	}
}

func TestRebindRetryStopsWhenTheContextIsCancelled(t *testing.T) {
	shrinkRebindBounds(t, 10*time.Millisecond, 50*time.Millisecond, 30*time.Second)
	exec, _ := heldBinding(t, "held-cancelled")

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(150 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	err := exec.bindSubscriptionsCtx(ctx)
	if err == nil {
		t.Fatal("bound although the old binding is still held")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("a cancelled context took %v to stop the retry", d)
	}
	if !errors.Is(err, errBindingHeld) {
		t.Fatalf("error does not name the held binding: %v", err)
	}
}

func TestRealDeliverMismatchIsNotRetried(t *testing.T) {
	shrinkRebindBounds(t, 10*time.Millisecond, 50*time.Millisecond, 5*time.Second)
	nodeID := "mismatch-node"
	c := bindTestBus(t, nodeID)
	durable := "node_" + nodeID + "_dispatch"
	if _, err := c.JS().AddConsumer("TASKS", &nats.ConsumerConfig{
		Durable:        durable,
		DeliverSubject: "_INBOX.someone-else.dispatch",
		FilterSubject:  "tasks.dispatch." + nodeID,
		AckPolicy:      nats.AckExplicitPolicy,
	}); err != nil {
		t.Fatalf("pre-create: %v", err)
	}
	exec := NewExecutor(c, nil, http.DefaultClient, "https", "https://127.0.0.1:1", nodeID)

	var attempts int
	_, err := bindWithRetry(context.Background(), func() (*nats.Subscription, error) {
		attempts++
		return bindDurable(c.JS(), "TASKS", "tasks.dispatch."+nodeID, durable, deliverSubject(nodeID, "dispatch"), func(*natsMsg) {})
	})
	if attempts != 1 || !errors.Is(err, errDeliverMismatch) {
		t.Fatalf("a real mismatch was attempted %d times (err %v); it must fail at once", attempts, err)
	}

	start := time.Now()
	err = exec.bindSubscriptions()
	if err == nil {
		t.Fatal("bound a durable that delivers elsewhere")
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("a mismatch took %v, far under the budget it must not use", d)
	}
	if !strings.Contains(err.Error(), "GATEWAY") || !strings.Contains(err.Error(), "CONSUMER.DELETE") {
		t.Fatalf("the mismatch error lost the gateway advice: %v", err)
	}
	if isBindingHeld(err) {
		t.Fatalf("a mismatch was classified as a held binding: %v", err)
	}
}

func TestTextFallbackClassifiesAHeldBinding(t *testing.T) {
	shrinkRebindBounds(t, time.Millisecond, 5*time.Millisecond, 5*time.Second)
	raw := errors.New("consumer is already bound to a subscription")
	if !isBindingHeld(raw) || !isBindingHeld(errors.Join(errors.New("x"), raw)) {
		t.Fatal("nats.go's already-bound text is not classified as held")
	}
	if isBindingHeld(errors.New("something else")) || isBindingHeld(nil) {
		t.Fatal("an unrelated error was classified as held")
	}
	var n int
	sub, err := bindWithRetry(context.Background(), func() (*nats.Subscription, error) {
		n++
		if n < 3 {
			return nil, raw
		}
		return nil, errors.New("boom")
	})
	if sub != nil || n != 3 || err == nil || err.Error() != "boom" {
		t.Fatalf("text-only refusals were not retried until a different error: n=%d err=%v", n, err)
	}
}

func TestBoundStaysPromptWhileARebindWaits(t *testing.T) {
	shrinkRebindBounds(t, 10*time.Millisecond, 50*time.Millisecond, 30*time.Second)
	exec, _ := heldBinding(t, "held-health")

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- exec.bindSubscriptionsCtx(ctx) }()
	time.Sleep(150 * time.Millisecond) // the rebind is now in its retry wait

	boundCh := make(chan bool, 1)
	go func() { boundCh <- exec.Bound() }()
	select {
	case b := <-boundCh:
		if b {
			t.Fatal("reported bound while the rebind is refused")
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("Bound() stalled while a rebind waited; /health must not block")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the rebind did not stop on cancel")
	}
}

func TestCancelDurableRebindIsRetriedToo(t *testing.T) {
	shrinkRebindBounds(t, 10*time.Millisecond, 50*time.Millisecond, 5*time.Second)
	nodeID := "cancel-held"
	c := bindTestBus(t, nodeID)
	exec := NewExecutor(c, nil, http.DefaultClient, "https", "https://127.0.0.1:1", nodeID)
	if err := exec.bindSubscriptions(); err != nil {
		t.Fatalf("first bind: %v", err)
	}
	holder := exec.cancelSub
	exec.cancelSub = nil // the executor no longer owns it; the server still counts it
	t.Cleanup(func() { holder.Unsubscribe() })

	var released atomic.Bool
	go func() {
		time.Sleep(200 * time.Millisecond)
		released.Store(true)
		holder.Unsubscribe()
	}()
	if err := exec.bindSubscriptions(); err != nil {
		t.Fatalf("rebind: %v", err)
	}
	if exec.cancelSub == nil || !released.Load() {
		t.Fatal("the cancel durable was not retried until the old binding released")
	}
}

func TestWatchdogRebindsAMissingCancelDurable(t *testing.T) {
	shrinkRebindBounds(t, 10*time.Millisecond, 50*time.Millisecond, 400*time.Millisecond)
	nodeID := "cancel-missing"
	c := bindTestBus(t, nodeID)
	exec := NewExecutor(c, nil, http.DefaultClient, "https", "https://127.0.0.1:1", nodeID)
	if err := exec.bindSubscriptions(); err != nil {
		t.Fatalf("first bind: %v", err)
	}
	exec.cancelSub.Unsubscribe()
	exec.cancelSub = nil
	exec.ensureCancelBound(context.Background())
	if exec.cancelSub == nil {
		t.Fatal("ensureCancelBound left the cancel durable unbound")
	}
	if !exec.Bound() {
		t.Fatal("repairing the cancel durable disturbed the dispatch binding")
	}
}

func TestQueuedRebinderDoesNotTearDownAFreshBinding(t *testing.T) {
	shrinkRebindBounds(t, 10*time.Millisecond, 50*time.Millisecond, 5*time.Second)
	exec, holder := heldBinding(t, "queued")

	first := make(chan error, 1)
	go func() { first <- exec.bindSubscriptions() }()
	time.Sleep(100 * time.Millisecond) // first is waiting in its retry loop
	second := make(chan error, 1)
	go func() { second <- exec.bindSubscriptions() }()
	time.Sleep(50 * time.Millisecond)
	holder.Unsubscribe()

	if err := <-first; err != nil {
		t.Fatalf("first: %v", err)
	}
	if err := <-second; err != nil {
		t.Fatalf("second: %v", err)
	}
	exec.subMu.Lock()
	gen := exec.bindGen
	exec.subMu.Unlock()
	if gen != 2 { // the heldBinding setup bind, then exactly one rebind
		t.Fatalf("the queued rebinder rebound again over a fresh binding (generation %d, want 2)", gen)
	}
}

func TestReconnectDuringARebindIsNotSkippedByAQueuedRebinder(t *testing.T) {
	shrinkRebindBounds(t, 10*time.Millisecond, 50*time.Millisecond, 5*time.Second)
	exec, holder := heldBinding(t, "epoch")

	bump := func() {
		exec.subMu.Lock()
		exec.epoch++
		exec.subMu.Unlock()
	}
	bump() // reconnect-1
	a := make(chan error, 1)
	go func() { a <- exec.bindSubscriptions() }() // A serves epoch 1, held
	time.Sleep(100 * time.Millisecond)
	bump() // reconnect-2, after A started
	b := make(chan error, 1)
	go func() { b <- exec.bindSubscriptions() }() // B queues serving epoch 2
	time.Sleep(50 * time.Millisecond)
	holder.Unsubscribe()

	if err := <-a; err != nil {
		t.Fatalf("A: %v", err)
	}
	if err := <-b; err != nil {
		t.Fatalf("B: %v", err)
	}
	exec.subMu.Lock()
	gen, bound := exec.bindGen, exec.boundEpoch
	exec.subMu.Unlock()
	if gen != 3 || bound != 2 { // setup bind, A, then B rebinding for reconnect-2
		t.Fatalf("B skipped over a binding made before reconnect-2 (generation %d, bound epoch %d; want 3, 2)", gen, bound)
	}
}

func TestPushWatchActsOnlyOnTwoQuietFalseTicks(t *testing.T) {
	var w pushWatch
	if w.observe(false, 5) {
		t.Fatal("one false sample must not rebind")
	}
	if w.observe(false, 6) {
		t.Fatal("false twice but messages were delivered in between: still flowing")
	}
	if !w.observe(false, 6) {
		t.Fatal("two consecutive false ticks with nothing delivered must rebind")
	}
	var h pushWatch
	h.observe(false, 1)
	h.observe(true, 1)
	if h.observe(false, 1) {
		t.Fatal("a true sample must reset the streak")
	}
}

func TestHealthyBindingReportsPushBound(t *testing.T) {
	exec := NewExecutor(bindTestBus(t, "pb"), nil, http.DefaultClient, "https", "https://127.0.0.1:1", "pb")
	if err := exec.bindSubscriptions(); err != nil {
		t.Fatalf("bind: %v", err)
	}
	ci, err := exec.dispatchSub.ConsumerInfo()
	if err != nil || !ci.PushBound {
		t.Fatalf("a legitimately bound sub reads push_bound=%v (err %v): the watchdog would loop", ci != nil && ci.PushBound, err)
	}
}

func TestCancelledLifetimeTouchesNothing(t *testing.T) {
	shrinkRebindBounds(t, 10*time.Millisecond, 50*time.Millisecond, 5*time.Second)
	nodeID := "shutdown"
	c := bindTestBus(t, nodeID)
	exec := NewExecutor(c, nil, http.DefaultClient, "https", "https://127.0.0.1:1", nodeID)
	if err := exec.bindSubscriptions(); err != nil {
		t.Fatalf("bind: %v", err)
	}
	d, cn := exec.dispatchSub, exec.cancelSub
	ctx, cancel := context.WithCancel(context.Background())
	exec.SetLifetime(ctx)
	cancel()

	var attempts int
	if _, err := bindWithRetry(ctx, func() (*nats.Subscription, error) { attempts++; return nil, nil }); !errors.Is(err, context.Canceled) || attempts != 0 {
		t.Fatalf("bindWithRetry attempted %d times on a cancelled context (err %v)", attempts, err)
	}
	// What the reconnect hook runs.
	if err := exec.bindSubscriptionsCtx(exec.lifetime()); !errors.Is(err, context.Canceled) {
		t.Fatalf("rebind on a cancelled lifetime returned %v", err)
	}
	if exec.dispatchSub != d || exec.cancelSub != cn || !d.IsValid() || !cn.IsValid() {
		t.Fatal("a rebind after shutdown tore down the existing subscriptions")
	}
	exec.cancelSub = nil
	exec.ensureCancelBound(ctx)
	if exec.cancelSub != nil {
		t.Fatal("ensureCancelBound bound after shutdown")
	}
}

func TestWatchdogSkipsATickWhileARebindIsInFlight(t *testing.T) {
	old := rebindInterval
	rebindInterval = 20 * time.Millisecond
	defer func() { rebindInterval = old }()
	nodeID := "wd-inflight"
	c := bindTestBus(t, nodeID)
	exec := NewExecutor(c, nil, http.DefaultClient, "https", "https://127.0.0.1:1", nodeID)

	exec.bindMu.Lock() // a rebind in flight
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { exec.EnsureBound(ctx); close(done) }()
	time.Sleep(120 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		exec.bindMu.Unlock()
		t.Fatal("the watchdog blocked behind an in-flight rebind")
	}
	exec.bindMu.Unlock()
}
