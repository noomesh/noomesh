// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package gpuyield

import "testing"

// A lane key of a kind takes that kind's branch in the yield's GPU-user test.
func TestALaneKeyIsAGPUUserAsItsKindIs(t *testing.T) {
	prev := llamacppOnGPUHere
	t.Cleanup(func() { llamacppOnGPUHere = prev })

	llamacppOnGPUHere = func() bool { return true }
	if !placedOnGPU(Placed{Backend: "vllm:b"}) {
		t.Fatal("a vllm lane is placed on the GPU as vllm is")
	}
	if !placedOnGPU(Placed{Backend: "llamacpp:b"}) || placedOnGPU(Placed{Backend: "llamacpp:b", Target: "cpu"}) {
		t.Fatal("a llamacpp lane follows the node's GPU build, and never on cpu")
	}
	if placedOnGPU(Placed{Backend: "llamacpp:b", Env: map[string]string{"N_GPU_LAYERS": "0"}}) {
		t.Fatal("a llamacpp lane with no GPU layers runs on the CPU")
	}
	llamacppOnGPUHere = func() bool { return false }
	if placedOnGPU(Placed{Backend: "llamacpp:b"}) {
		t.Fatal("a llamacpp lane on a node that cannot use the GPU build is not a GPU user")
	}
	// An unrelated or malformed key is not that kind.
	if placedOnGPU(Placed{Backend: "ollama:b"}) || placedOnGPU(Placed{Backend: "vllm:B"}) {
		t.Fatal("neither is a vLLM or a GPU-targeted engine")
	}
}
