// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package heartbeat

import (
	"reflect"
	"testing"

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
