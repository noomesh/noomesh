// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package agent

import (
	"os"
	"strings"
	"testing"
)

// The shared-GPU yield takes its card list from the heartbeat's own cache and
// from nowhere else: one nvidia-smi caller for the card list, and a wedged
// query can never make the yield's memory probe time out.
func TestTheYieldTakesItsCardsFromTheBeatsCacheOnly(t *testing.T) {
	b, err := os.ReadFile("agent.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	i := strings.Index(src, "gy.SetCards(")
	if i < 0 {
		t.Fatal("the yield has a card source")
	}
	end := strings.Index(src[i:], "\n\t})")
	call := src[i : i+end]
	if !strings.Contains(call, "a.hb.CachedGPUCards()") || strings.Contains(call, "LiveGPUCards") || strings.Contains(call, "DetectGPUCards") {
		t.Fatalf("the card source is the beat's cached list:\n%s", call)
	}
}
