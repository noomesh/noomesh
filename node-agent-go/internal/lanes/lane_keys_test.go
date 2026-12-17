// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package lanes

import "testing"

// Each vLLM lane is reported under its full key, with its own state; the
// default lane's entry is what it was.
func TestEachVLLMLaneIsReportedUnderItsFullKey(t *testing.T) {
	healthy := map[string]any{"running": true, "health": "healthy"}
	got, unnamed := Build(Inputs{
		Placed: []Placed{
			{Backend: "vllm", Model: "org/default"},
			{Backend: "vllm:b", Model: "org/lane-b"},
			{Backend: "vllm:c", Model: "org/lane-c"},
		},
		Running:    map[string]string{"vllm": "org/default", "vllm:b": "org/lane-b"},
		Runtimes:   map[string]string{"vllm": "docker", "vllm:b": "docker"},
		Containers: map[string]any{"vllm": healthy, "vllm:b": healthy},
	})
	if len(unnamed) != 0 || len(got) != 3 {
		t.Fatalf("lanes %+v unnamed %v", got, unnamed)
	}
	want := map[string]string{"vllm": StateServing, "vllm:b": StateServing, "vllm:c": StateDown}
	for _, l := range got {
		if want[l.Backend] != l.State {
			t.Errorf("lane %s is %s (%s), want %s", l.Backend, l.State, l.Reason, want[l.Backend])
		}
	}
	// A lane's model is never read from the default key's entry.
	got, _ = Build(Inputs{
		Placed:     []Placed{{Backend: "vllm:b", Model: "org/lane-b"}},
		Running:    map[string]string{"vllm": "org/default"},
		Runtimes:   map[string]string{"vllm": "docker"},
		Containers: map[string]any{"vllm": healthy},
	})
	if len(got) != 2 || got[0].Backend != "vllm:b" || got[0].State != StateDown || got[0].Reason != ReasonNotRunning {
		t.Fatalf("lanes %+v: a lane that is not running reads as down, whatever the default lane runs", got)
	}
}
