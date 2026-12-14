// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package heartbeat

import (
	"errors"
	"reflect"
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
