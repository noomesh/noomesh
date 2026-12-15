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

// Two cards: identity in the info series' labels (constant value 1), the hold
// and the memory as their own gauges, in index order, the uuid shortened. A hold
// changes a value, never a series.
func TestWriteGPUCardsIdentityInLabelsHoldInAGauge(t *testing.T) {
	cards := func(held bool) []GPUCardMetric {
		return []GPUCardMetric{
			{Index: 1, UUID: "GPU-5e6f7a8b-0000-0000-0000-00000000000b", Name: "T4", VRAMGB: 16, Held: held},
			{Index: 0, UUID: "GPU-1a2b3c4d-0000-0000-0000-00000000000a", Name: "T4", VRAMGB: 16},
		}
	}
	var b strings.Builder
	writeGPUCards(&b, "node-a", cards(true))
	want := "# HELP noo_gpu_card_info One series per GPU card of a multi-GPU node; the labels name the card, the value is 1\n" +
		"# TYPE noo_gpu_card_info gauge\n" +
		"noo_gpu_card_info{node_id=\"node-a\",index=\"0\",uuid=\"GPU-1a2b3c4d\",name=\"T4\"} 1\n" +
		"noo_gpu_card_info{node_id=\"node-a\",index=\"1\",uuid=\"GPU-5e6f7a8b\",name=\"T4\"} 1\n" +
		"# HELP noo_gpu_card_held 1 while the GPU card is lent (a per-card hold, or the whole node's)\n" +
		"# TYPE noo_gpu_card_held gauge\n" +
		"noo_gpu_card_held{node_id=\"node-a\",index=\"0\",uuid=\"GPU-1a2b3c4d\"} 0\n" +
		"noo_gpu_card_held{node_id=\"node-a\",index=\"1\",uuid=\"GPU-5e6f7a8b\"} 1\n" +
		"# HELP noo_gpu_card_memory_total_gb Memory of one GPU card, GB\n" +
		"# TYPE noo_gpu_card_memory_total_gb gauge\n" +
		"noo_gpu_card_memory_total_gb{node_id=\"node-a\",index=\"0\",uuid=\"GPU-1a2b3c4d\"} 16.0\n" +
		"noo_gpu_card_memory_total_gb{node_id=\"node-a\",index=\"1\",uuid=\"GPU-5e6f7a8b\"} 16.0\n"
	if got := b.String(); got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
	// A hold changes the held gauge's value and nothing else: the info series
	// (and every series' label set) is identical.
	var free strings.Builder
	writeGPUCards(&free, "node-a", cards(false))
	series := func(s string) []string {
		var out []string
		for _, l := range strings.Split(s, "\n") {
			if i := strings.LastIndex(l, " "); l != "" && !strings.HasPrefix(l, "#") && i > 0 {
				out = append(out, l[:i])
			}
		}
		return out
	}
	if strings.Join(series(b.String()), "\n") != strings.Join(series(free.String()), "\n") {
		t.Fatalf("a hold changed a series, not a value:\n%s\nvs\n%s", b.String(), free.String())
	}
}

// The name label is printable ASCII, at most 64 characters: a hostile or
// odd driver string cannot break the page or grow a label.
func TestCardNameIsPrintableAsciiAtMost64(t *testing.T) {
	if got := cardName("NVIDIA Tesla T4"); got != "NVIDIA Tesla T4" {
		t.Fatalf("plain name changed: %q", got)
	}
	if got := cardName("T4\n\"x\" \u00e9\x00"); got != "T4_\"x\" ___" && got != "T4_\"x\" __" {
		t.Fatalf("got %q", got)
	}
	long := strings.Repeat("a", 200)
	if got := cardName(long); len(got) != 64 {
		t.Fatalf("len %d", len(got))
	}
	var b strings.Builder
	writeGPUCards(&b, "n", []GPUCardMetric{{Index: 0, UUID: "GPU-1a2b3c4d-0", Name: "T4\n}{\"", VRAMGB: 8}, {Index: 1, UUID: "GPU-5e6f7a8b-1", Name: long, VRAMGB: 8}})
	for _, l := range strings.Split(b.String(), "\n") {
		for _, r := range l {
			if r < 0x20 || r > 0x7e {
				t.Fatalf("a non-printable rune in a line of the page: %q", l)
			}
		}
	}
	if strings.Contains(b.String(), "name=\"T4\n") {
		t.Fatal("a newline reached a label")
	}
}
