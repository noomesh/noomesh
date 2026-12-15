// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package heartbeat

import (
	"errors"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/noomesh/noomesh/node-agent-go/internal/hardware"
)

type identityGPU struct {
	scriptedGPU
	cards []hardware.GPUCard
}

func (g *identityGPU) DetectGPUCards() ([]hardware.GPUCard, error) { return g.cards, nil }

func TestHeartbeatCarriesGPUsAndOmitsThemWhenAbsent(t *testing.T) {
	srv, cap := captureServer(t)
	gpu := &identityGPU{
		scriptedGPU: scriptedGPU{model: "Tesla P40", vram: 24, count: 1},
		cards:       []hardware.GPUCard{{Index: 0, UUID: "GPU-00000000-0000-0000-0000-00000000000a", Name: "Tesla P40", VRAMGB: 24}},
	}
	r := newReporterWith(srv.URL, gpu, func() (map[string]string, error) { return map[string]string{}, nil })
	clock := time.Unix(1000, 0)
	r.gpuCards.now = func() time.Time { return clock }

	r.SendHeartbeat()
	beat := cap.last(&cap.beats)
	want := []any{map[string]any{"index": float64(0), "uuid": "GPU-00000000-0000-0000-0000-00000000000a", "name": "Tesla P40", "vram_gb": float64(24)}}
	if got := beat["gpus"]; !reflect.DeepEqual(got, want) {
		t.Fatalf("gpus = %#v, want %#v", got, want)
	}
	if beat["vram_gb"] != float64(24) || beat["gpu_model"] != "Tesla P40" {
		t.Fatalf("existing GPU fields changed: %v", beat)
	}

	gpu.cards = nil
	clock = clock.Add(2 * gpuCardsRefresh)
	r.SendHeartbeat()
	beat = cap.last(&cap.beats)
	if _, ok := beat["gpus"]; ok {
		t.Fatalf("no list must omit gpus: %v", beat["gpus"])
	}

	// A probe that offers no identity list (older fakes) sends none either.
	plain := &scriptedGPU{model: "Tesla P40", vram: 24, count: 1}
	r2 := newReporterWith(srv.URL, plain, func() (map[string]string, error) { return map[string]string{}, nil })
	r2.SendHeartbeat()
	if _, ok := cap.last(&cap.beats)["gpus"]; ok {
		t.Fatal("a probe without identity must omit gpus")
	}
}

type clockedCards struct {
	scriptedGPU
	cards []hardware.GPUCard
	err   error
	calls int
}

func (g *clockedCards) DetectGPUCards() ([]hardware.GPUCard, error) {
	g.calls++
	return g.cards, g.err
}

func TestGPUCardsCacheProbesOncePerMinuteAndHoldsThroughErrors(t *testing.T) {
	a := hardware.GPUCard{Index: 0, UUID: "GPU-00000000-0000-0000-0000-00000000000a", Name: "A", VRAMGB: 24}
	b := hardware.GPUCard{Index: 1, UUID: "GPU-00000000-0000-0000-0000-00000000000b", Name: "B", VRAMGB: 24}
	now := time.Unix(1000, 0)
	c := &gpuCardsCache{now: func() time.Time { return now }}
	g := &clockedCards{cards: []hardware.GPUCard{a, b}}

	// First beat probes at once; beats inside 60 s reuse it.
	for i := 0; i < 4; i++ {
		if got := c.get(g); len(got) != 2 {
			t.Fatalf("beat %d: %v", i, got)
		}
		now = now.Add(10 * time.Second)
	}
	if g.calls != 1 {
		t.Fatalf("probed %d times inside 60s, want 1", g.calls)
	}

	// After 60 s it probes again; a removed card is reported.
	now = now.Add(30 * time.Second)
	g.cards = []hardware.GPUCard{a}
	if got := c.get(g); g.calls != 2 || len(got) != 1 {
		t.Fatalf("calls=%d got=%v", g.calls, got)
	}

	// An erroring probe keeps the list, up to 5 minutes since the last success.
	g.err = errors.New("nvidia-smi: context deadline exceeded")
	now = now.Add(61 * time.Second)
	if got := c.get(g); g.calls != 3 || len(got) != 1 {
		t.Fatalf("an error must keep the list: calls=%d got=%v", g.calls, got)
	}
	now = now.Add(3 * time.Minute)
	if got := c.get(g); len(got) != 1 {
		t.Fatalf("still inside 5 minutes of the last success: %v", got)
	}
	now = now.Add(61 * time.Second)
	if got := c.get(g); got != nil {
		t.Fatalf("past 5 minutes the list is absent: %v", got)
	}

	// A success restores it; a successful but invalid answer drops it at once.
	g.err = nil
	g.cards = []hardware.GPUCard{a, b}
	now = now.Add(61 * time.Second)
	if got := c.get(g); len(got) != 2 {
		t.Fatalf("recovered probe: %v", got)
	}
	g.cards = nil
	now = now.Add(61 * time.Second)
	if got := c.get(g); got != nil {
		t.Fatalf("a definite empty answer replaces the cache: %v", got)
	}
}

// The yield reads the card list from the beat's cache without probing and
// without waiting on a probe in flight: a wedged card query can never stall
// the yield's tick.
func TestPeekNeverProbesAndNeverWaitsOnAProbe(t *testing.T) {
	var c gpuCardsCache
	clock := time.Unix(1000, 0)
	c.now = func() time.Time { return clock }
	gpu := &blockingCards{cards: []hardware.GPUCard{{Index: 0, UUID: "GPU-a"}}, release: make(chan struct{}), entered: make(chan struct{}, 4)}
	if got := c.peek(); got != nil || gpu.n.Load() != 0 {
		t.Fatalf("peek before any beat = %v, probes %d", got, gpu.n.Load())
	}
	close(gpu.release)
	c.get(gpu) // the first beat probes
	if got := c.peek(); len(got) != 1 || gpu.n.Load() != 1 {
		t.Fatalf("peek after a beat = %v, probes %d", got, gpu.n.Load())
	}
	// A second probe wedges inside the query; peek still answers at once with
	// the last list and starts no probe of its own.
	gpu.release = make(chan struct{})
	clock = clock.Add(2 * gpuCardsRefresh)
	done := make(chan struct{})
	go func() { c.get(gpu); close(done) }()
	<-gpu.entered
	<-gpu.entered
	answered := make(chan []hardware.GPUCard, 1)
	go func() { answered <- c.peek() }()
	select {
	case got := <-answered:
		if len(got) != 1 {
			t.Fatalf("peek during a probe = %v", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("peek waited on the probe in flight")
	}
	if gpu.n.Load() != 2 {
		t.Fatalf("peek started a probe: %d", gpu.n.Load())
	}
	close(gpu.release)
	<-done
	// Past the hold with no good answer the list is gone.
	clock = clock.Add(2 * gpuCardsHold)
	if got := c.peek(); got != nil {
		t.Fatalf("a list older than the hold = %v", got)
	}
}

type blockingCards struct {
	scriptedGPU
	n       atomic.Int32
	release chan struct{}
	entered chan struct{}
	cards   []hardware.GPUCard
}

func (g *blockingCards) DetectGPUCards() ([]hardware.GPUCard, error) {
	g.n.Add(1)
	g.entered <- struct{}{}
	<-g.release
	return g.cards, nil
}

// A failed model/VRAM probe drops gpu_model and vram_gb (the controller keeps
// its last value) but not the cards: the beat still sends the cached list, so
// one failed probe never makes a node look like it lost its cards.
func TestHeartbeatKeepsGPUsWhenTheModelProbeFails(t *testing.T) {
	srv, cap := captureServer(t)
	gpu := &identityGPU{
		scriptedGPU: scriptedGPU{model: "Tesla P40", vram: 24, count: 1},
		cards:       []hardware.GPUCard{{Index: 0, UUID: "GPU-00000000-0000-0000-0000-00000000000a", Name: "Tesla P40", VRAMGB: 24}},
	}
	r := newReporterWith(srv.URL, gpu, func() (map[string]string, error) { return map[string]string{}, nil })
	clock := time.Unix(1000, 0)
	r.gpuCards.now = func() time.Time { return clock }
	r.SendHeartbeat()
	if _, ok := cap.last(&cap.beats)["gpus"]; !ok {
		t.Fatal("the first beat sends the cards")
	}
	gpu.set("", 0, 0, errors.New("nvidia-smi: timeout"))
	clock = clock.Add(time.Second)
	r.SendHeartbeat()
	beat := cap.last(&cap.beats)
	if _, ok := beat["gpus"]; !ok {
		t.Fatalf("a failed model probe dropped the cards: %v", beat)
	}
	if _, ok := beat["gpu_model"]; ok {
		t.Fatalf("gpu_model must stay omitted on a failed probe: %v", beat)
	}
}
