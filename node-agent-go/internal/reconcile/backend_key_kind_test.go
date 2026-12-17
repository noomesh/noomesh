// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package reconcile

import "testing"

// A lane key of a kind takes that kind's branch: the vLLM compute floor
// applies to "vllm:b" as it does to "vllm", and not to another engine's lane.
func TestVllmFloorAppliesToALaneOfVllm(t *testing.T) {
	low := func() (string, error) { return "6.1", nil }
	if vllmComputeRefusal("vllm:b", low) == "" {
		t.Fatal("a vllm lane runs the same image: refused below the floor")
	}
	for _, key := range []string{"ollama:b", "llamacpp:b", "vllm:", "vllm:B"} {
		if why := vllmComputeRefusal(key, low); why != "" {
			t.Fatalf("%q is no vLLM: refused: %s", key, why)
		}
	}
}
