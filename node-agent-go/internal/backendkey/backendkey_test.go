// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package backendkey

import (
	"errors"
	"testing"
)

// parseCases is kept textually parallel to PARSE_CASES in
// gateway-rust/src/backend_key.rs.
var parseCases = []struct {
	key  string
	kind string
	lane string
	err  error
}{
	{"vllm", "vllm", "", nil},
	{"vllm-secondary", "vllm-secondary", "", nil},
	{"ollama", "ollama", "", nil},
	{"vllm:b", "vllm", "b", nil},
	{"llamacpp:gpu2", "llamacpp", "gpu2", nil},
	{"vllm:abcdefghijkl", "vllm", "abcdefghijkl", nil},
	{"", "", "", ErrEmpty},
	{"vllm:", "", "", ErrEmptyLane},
	{":b", "", "", ErrEmptyKind},
	{":", "", "", ErrEmptyKind},
	{"vllm:b:c", "", "", ErrTooManySeparators},
	{"vllm::b", "", "", ErrTooManySeparators},
	{"vllm:B", "", "", ErrInvalidLane},
	{"vllm:b-c", "", "", ErrInvalidLane},
	{"vllm:b c", "", "", ErrInvalidLane},
	{"vllm:secondary", "", "", ErrInvalidLane},
	{"vllm:thirteenchars1", "", "", ErrInvalidLane},
	{"vllm:abcdefghijklm", "", "", ErrInvalidLane},
}

func TestParseCases(t *testing.T) {
	for _, c := range parseCases {
		kind, lane, err := Parse(c.key)
		if !errors.Is(err, c.err) || kind != c.kind || lane != c.lane {
			t.Errorf("Parse(%q) = (%q, %q, %v), want (%q, %q, %v)", c.key, kind, lane, err, c.kind, c.lane, c.err)
		}
	}
}

func TestKindOfAMalformedKeyIsTheWholeString(t *testing.T) {
	for _, c := range parseCases {
		want := c.kind
		if c.err != nil {
			want = c.key
		}
		if got := KindOf(c.key); got != want {
			t.Errorf("KindOf(%q) = %q, want %q", c.key, got, want)
		}
	}
	for _, bad := range []string{"vllm:", ":b", "vllm:b:c", "vllm:B", "vllm:secondary", "vllm:thirteenchars1"} {
		if IsKind(bad, "vllm") || IsVLLM(bad) {
			t.Errorf("%q matches an engine", bad)
		}
		if LaneOf(bad) != "" {
			t.Errorf("%q has a lane", bad)
		}
	}
}

func TestLaneOfAndIsKind(t *testing.T) {
	if LaneOf("vllm") != "" || LaneOf("vllm:b") != "b" {
		t.Error("LaneOf")
	}
	if !IsKind("vllm", "vllm") || !IsKind("vllm:b", "vllm") || IsKind("vllm:b", "ollama") {
		t.Error("IsKind")
	}
	if IsKind("vllm-secondary", "vllm") {
		t.Error("vllm-secondary is a kind of its own")
	}
	if !IsVLLM("vllm") || !IsVLLM("vllm:b") || !IsVLLM("vllm-secondary") {
		t.Error("IsVLLM true cases")
	}
	if IsVLLM("ollama") || IsVLLM("ollama:b") || IsVLLM("") {
		t.Error("IsVLLM false cases")
	}
}

func TestJoinRoundTrips(t *testing.T) {
	if Join("vllm", "") != "vllm" || Join("vllm", "b") != "vllm:b" {
		t.Error("Join")
	}
	for _, c := range parseCases {
		if c.err == nil && Join(c.kind, c.lane) != c.key {
			t.Errorf("Join(%q, %q) != %q", c.kind, c.lane, c.key)
		}
	}
}

func TestValidLane(t *testing.T) {
	for _, ok := range []string{"a", "b", "gpu2", "0", "abcdefghijkl"} {
		if !ValidLane(ok) {
			t.Errorf("ValidLane(%q) = false", ok)
		}
	}
	for _, bad := range []string{"", "secondary", "B", "a-b", "a_b", "a b", "abcdefghijklm", "é"} {
		if ValidLane(bad) {
			t.Errorf("ValidLane(%q) = true", bad)
		}
	}
}
