package jobs

import (
	"context"
	"errors"
	"net/http"
	"strings"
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

	released := make(chan struct{})
	go func() {
		time.Sleep(200 * time.Millisecond)
		holder.Unsubscribe()
		close(released)
	}()

	start := time.Now()
	if err := exec.bindSubscriptions(); err != nil {
		t.Fatalf("a rebind refused only while the old binding was held must succeed once it releases: %v", err)
	}
	select {
	case <-released:
	default:
		t.Fatal("the rebind returned before the old binding was released")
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
