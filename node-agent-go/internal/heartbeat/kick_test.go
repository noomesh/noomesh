package heartbeat

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/noomesh/noomesh/node-agent-go/internal/config"
	"github.com/noomesh/noomesh/node-agent-go/internal/hardware"
	"github.com/noomesh/noomesh/node-agent-go/internal/metrics"
)

// A Kick sends a heartbeat now, not at the next tick: a node workload's row
// that changed after its door leaf landed reaches the controller at once
// (0.6.25-rc.1 rehearsal, A-nodewl.reserve).
func TestKickSendsAHeartbeatBeforeTheTick(t *testing.T) {
	srv, cap := captureServer(t)
	cfg := &config.Config{NodeID: "n1", Tier: 2, ControllerURL: srv.URL, HeartbeatInterval: 3600}
	r := NewReporter(cfg, &http.Client{Timeout: 5 * time.Second}, metrics.NewCollector(hardware.NewGPUDetector()),
		&scriptedGPU{}, func() (map[string]string, error) { return map[string]string{}, nil }, func() int { return 0 })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.Run(ctx)
	r.Kick()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		cap.mu.Lock()
		n := len(cap.beats)
		cap.mu.Unlock()
		if n > 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("a Kick sent no heartbeat within 5 s (the tick is an hour away)")
}

// Kicks never block and coalesce: a burst of converges is one extra beat.
func TestKicksCoalesceAndNeverBlock(t *testing.T) {
	r := &Reporter{}
	for i := 0; i < 5; i++ {
		r.Kick()
	}
	if got := len(r.kickCh()); got != 1 {
		t.Fatalf("pending kicks = %d, want 1", got)
	}
}

// A successful registration is followed by a beat at once, not an interval
// later: a registration carries no lanes, so until the first beat the
// controller cannot route to the node (every agent restart's ~30 s of 503s).
// The boot registration happens before Run starts; the kick must survive it.
func TestRegisterKicksABeatBeforeTheTick(t *testing.T) {
	srv, cap := captureServer(t)
	cfg := &config.Config{NodeID: "n1", Tier: 2, ControllerURL: srv.URL, HeartbeatInterval: 3600}
	r := NewReporter(cfg, &http.Client{Timeout: 5 * time.Second}, metrics.NewCollector(hardware.NewGPUDetector()),
		&scriptedGPU{}, func() (map[string]string, error) { return map[string]string{}, nil }, func() int { return 0 })
	if !r.Register(hardware.Capabilities{CPUCores: 4, RAMGB: 8, Tier: 2}, "100.64.0.2") {
		t.Fatal("registration failed")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.Run(ctx)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		cap.mu.Lock()
		n := len(cap.beats)
		cap.mu.Unlock()
		if n > 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("no heartbeat within 5 s of a successful registration (the tick is an hour away)")
}

// A beat's 404 re-registers WITHOUT a kick: a controller that keeps
// answering the beat 404 must not get a tight register/beat loop.
func TestHeartbeat404ReRegisterDoesNotKick(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/cluster/nodes/register" {
			w.WriteHeader(200)
			return
		}
		w.WriteHeader(404)
	}))
	defer server.Close()
	cfg := &config.Config{NodeID: "n1", Tier: 2, ControllerURL: server.URL, HeartbeatInterval: 3600}
	r := NewReporter(cfg, &http.Client{Timeout: 5 * time.Second}, metrics.NewCollector(hardware.NewGPUDetector()),
		&scriptedGPU{}, func() (map[string]string, error) { return map[string]string{}, nil }, func() int { return 0 })
	r.SendHeartbeat()
	if got := len(r.kickCh()); got != 0 {
		t.Fatalf("pending kicks after a 404 re-register = %d, want 0", got)
	}
}

// A kicked beat comes no sooner than kickFloor after the previous beat: a
// flapping tunnel must not become a beat storm.
func TestKickedBeatWaitsForTheFloorAfterThePreviousBeat(t *testing.T) {
	old := kickFloor
	kickFloor = 400 * time.Millisecond
	t.Cleanup(func() { kickFloor = old })
	srv, cap := captureServer(t)
	cfg := &config.Config{NodeID: "n1", Tier: 2, ControllerURL: srv.URL, HeartbeatInterval: 3600}
	r := NewReporter(cfg, &http.Client{Timeout: 5 * time.Second}, metrics.NewCollector(hardware.NewGPUDetector()),
		&scriptedGPU{}, func() (map[string]string, error) { return map[string]string{}, nil }, func() int { return 0 })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.Run(ctx)
	beats := func() int { cap.mu.Lock(); defer cap.mu.Unlock(); return len(cap.beats) }
	r.Kick()
	for deadline := time.Now().Add(5 * time.Second); beats() < 1 && time.Now().Before(deadline); {
		time.Sleep(5 * time.Millisecond)
	}
	if beats() < 1 {
		t.Fatal("the first kick sent no beat")
	}
	first := time.Now()
	r.Kick()
	time.Sleep(150 * time.Millisecond)
	if beats() != 1 {
		t.Fatalf("a second kick beat inside the floor (beats=%d)", beats())
	}
	for deadline := time.Now().Add(5 * time.Second); beats() < 2 && time.Now().Before(deadline); {
		time.Sleep(5 * time.Millisecond)
	}
	if beats() != 2 || time.Since(first) < 300*time.Millisecond {
		t.Fatalf("second beat missing or too early: beats=%d after %v", beats(), time.Since(first))
	}
}

// Acked closes on the first beat the controller answers 200, and not before.
func TestAckedClosesOnTheFirstAnsweredBeat(t *testing.T) {
	srv, _ := captureServer(t)
	cfg := &config.Config{NodeID: "n1", Tier: 2, ControllerURL: srv.URL, HeartbeatInterval: 3600}
	r := NewReporter(cfg, &http.Client{Timeout: 5 * time.Second}, metrics.NewCollector(hardware.NewGPUDetector()),
		&scriptedGPU{}, func() (map[string]string, error) { return map[string]string{}, nil }, func() int { return 0 })
	select {
	case <-r.Acked():
		t.Fatal("Acked closed before any beat")
	default:
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.Run(ctx)
	r.Kick()
	select {
	case <-r.Acked():
	case <-time.After(10 * time.Second):
		t.Fatal("Acked not closed after an answered beat")
	}
}
