// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package hardware

import (
	"reflect"
	"testing"
)

const (
	uuidA = "GPU-00000000-0000-0000-0000-00000000000a"
	uuidB = "GPU-00000000-0000-0000-0000-00000000000b"
)

func TestParseGPUCards(t *testing.T) {
	cases := []struct {
		name string
		out  string
		want []GPUCard
	}{
		{"two cards", "0, " + uuidA + ", Tesla P40, 24576\n1, " + uuidB + ", Tesla P40, 24576\n",
			[]GPUCard{{0, uuidA, "Tesla P40", 24}, {1, uuidB, "Tesla P40", 24}}},
		{"one card", "0, " + uuidA + ", NVIDIA GeForce RTX 3090, 24576\n",
			[]GPUCard{{0, uuidA, "NVIDIA GeForce RTX 3090", 24}}},
		{"out of index order is sorted", "1, " + uuidB + ", B, 12288\n0, " + uuidA + ", A, 24576\n",
			[]GPUCard{{0, uuidA, "A", 24}, {1, uuidB, "B", 12}}},
		{"memory N/A drops the list", "0, " + uuidA + ", A, [N/A]\n", nil},
		{"uuid N/A drops the list", "0, [N/A], A, 24576\n", nil},
		{"empty uuid drops the list", "0, , A, 24576\n", nil},
		{"uuid of the wrong form drops the list", "0, MIG-abc, A, 24576\n", nil},
		{"one bad card drops all", "0, " + uuidA + ", A, 24576\n1, [N/A], B, 24576\n", nil},
		{"unparseable line drops the list", "0, " + uuidA + ", A, 24576\nnot a card\n", nil},
		{"repeated index drops the list", "0, " + uuidA + ", A, 24576\n0, " + uuidB + ", B, 24576\n", nil},
		{"empty output", "", nil},
	}
	for _, c := range cases {
		if got := parseGPUCards(c.out); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %#v, want %#v", c.name, got, c.want)
		}
	}
}

func TestDetectGPUCardsReadsOneQuery(t *testing.T) {
	fakeSmi(t, `case "$1" in
--query-gpu=index,uuid,name,memory.total) printf '1, `+uuidB+`, Tesla P40, 24576\n0, `+uuidA+`, Tesla P40, 24576\n';;
esac`)
	cards, err := NewGPUDetector().DetectGPUCards()
	if err != nil || len(cards) != 2 || cards[0].UUID != uuidA || cards[1].UUID != uuidB {
		t.Fatalf("got (%#v, %v)", cards, err)
	}
}

func TestDetectGPUCardsWithoutTheTool(t *testing.T) {
	noSmi(t)
	cards, err := NewGPUDetector().DetectGPUCards()
	if cards != nil || err != nil {
		t.Fatalf("no nvidia-smi is no list and no error: got (%v, %v)", cards, err)
	}
}

func TestDetectGPUCardsFailedProbeIsAnError(t *testing.T) {
	fakeSmi(t, `exit 9`)
	cards, err := NewGPUDetector().DetectGPUCards()
	if cards != nil || err == nil {
		t.Fatalf("a failed probe is unknown: got (%v, %v)", cards, err)
	}
	if ProbeGPUCards(NewGPUDetector()) != nil {
		t.Fatal("a failed probe must report no list")
	}
}
