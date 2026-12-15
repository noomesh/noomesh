// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package agent

import (
	"testing"

	"github.com/noomesh/noomesh/node-agent-go/internal/gpuyield"
	"github.com/noomesh/noomesh/node-agent-go/internal/hardware"
)

// A card is held while a per-card hold names it, or while the whole node is held.
func TestGPUCardMetricsHeldMarker(t *testing.T) {
	cards := []hardware.GPUCard{{Index: 0, UUID: "GPU-a", Name: "T4", VRAMGB: 16}, {Index: 1, UUID: "GPU-b", Name: "T4", VRAMGB: 16}}
	free := gpuCardMetrics(cards, gpuyield.Contention{State: gpuyield.StateFree})
	if free[0].Held || free[1].Held {
		t.Fatalf("no hold, got %+v", free)
	}
	perCard := gpuCardMetrics(cards, gpuyield.Contention{State: gpuyield.StateFree, HeldCards: []gpuyield.HeldCard{{UUID: "GPU-b"}}})
	if perCard[0].Held || !perCard[1].Held {
		t.Fatalf("card b is lent, got %+v", perCard)
	}
	for _, st := range []string{gpuyield.StateHeld, gpuyield.StateDraining} {
		all := gpuCardMetrics(cards, gpuyield.Contention{State: st})
		if !all[0].Held || !all[1].Held {
			t.Fatalf("state %s holds the node: %+v", st, all)
		}
	}
	if got := gpuCardMetrics(cards, gpuyield.Contention{State: gpuyield.StateFree}); got[1].Index != 1 || got[1].VRAMGB != 16 || got[1].Name != "T4" {
		t.Fatalf("fields carried: %+v", got[1])
	}
}
