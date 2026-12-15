// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package api

import (
	"strings"
	"testing"
)

// A single-card node exports no per-card series: its page is what it was.
func TestWriteGPUCardsExportsNothingForOneCardOrNone(t *testing.T) {
	for _, cards := range [][]GPUCardMetric{nil, {}, {{Index: 0, UUID: "GPU-1a2b3c4d-0000", Name: "T4", VRAMGB: 16}}} {
		var b strings.Builder
		writeGPUCards(&b, "node-a", cards)
		if b.Len() != 0 {
			t.Fatalf("%d card(s) wrote %q", len(cards), b.String())
		}
	}
}

// Two cards: one info series each, in index order, the uuid shortened, held
// 0 or 1. The label set is node_id, index, uuid, name, vram_gb, held: the
// series count is the card count and no more.
func TestWriteGPUCardsOneSeriesPerCard(t *testing.T) {
	var b strings.Builder
	writeGPUCards(&b, "node-a", []GPUCardMetric{
		{Index: 1, UUID: "GPU-5e6f7a8b-0000-0000-0000-00000000000b", Name: "T4", VRAMGB: 16, Held: true},
		{Index: 0, UUID: "GPU-1a2b3c4d-0000-0000-0000-00000000000a", Name: "T4", VRAMGB: 16},
	})
	want := "# HELP noo_gpu_card_info One series per GPU card of a multi-GPU node; held is 1 while the card is lent\n" +
		"# TYPE noo_gpu_card_info gauge\n" +
		"noo_gpu_card_info{node_id=\"node-a\",index=\"0\",uuid=\"GPU-1a2b3c4d\",name=\"T4\",vram_gb=\"16.0\",held=\"0\"} 1\n" +
		"noo_gpu_card_info{node_id=\"node-a\",index=\"1\",uuid=\"GPU-5e6f7a8b\",name=\"T4\",vram_gb=\"16.0\",held=\"1\"} 1\n"
	if got := b.String(); got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}
