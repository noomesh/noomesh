// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package reconcile

import (
	"runtime"
	"testing"
)

// goldenDefaultLaneHashes pin the spec hash of a default-lane vLLM placement
// that carries no gpu_devices. The hash is what a running container is
// compared against, so any change to these values recreates every placed
// vLLM on every node on the next pass. The values were computed from the
// function as it stood before lanes existed and must never be edited to make
// a test pass.
var goldenDefaultLaneHashes = map[string]string{
	"plain":    "a3f017469ae800575a62e874dd5bd68b816542d4f726a2c7a652e66e7caab807",
	"withenv":  "4be9dfda96cd75e31e9676e7fe77b28ba34a4aecd216fe788501d2e4b6ad9415",
	"targeted": "8837a563c79bfe5fd5bbb549e3d74fe0fbc11097ab5f471341208ff50b8d641c",
	// noimage: the placement names no image and the node has a release pin
	// (NOO_IMAGE_PREFIX/TAG) and no STUNNEL_IMAGE, so the release-image
	// and door-pin branches are the ones read. Computed from origin/dev's
	// unmodified specHashWith (24ba486c) the same way as the three above.
	"noimage": "ab68943d6f09fc611f6cf50d3817ec138b36d3f726c9e3abde9b4554e9324be0",
}

func goldenPlacements() map[string]placement {
	return map[string]placement{
		"plain": {
			Backend: "vllm", Model: "org/model-a", Image: "registry.example/vllm:v1",
			Port: 8000, TLS: true, DesiredState: "running",
		},
		"withenv": {
			Backend: "vllm", Model: "org/model-a", Image: "registry.example/vllm:v1",
			Port: 8000, TLS: true, DesiredState: "running",
			Env: map[string]string{"GPU_MEMORY_UTILIZATION": "0.8", "VLLM_MAX_MODEL_LEN": "8192", "GPU_COUNT": "2"},
		},
		"targeted": {
			Backend: "vllm", Model: "org/model-b", Image: "registry.example/vllm:v1",
			Port: 8000, Target: "gpu", MemoryLimitBytes: 1 << 30, DesiredState: "running",
		},
		"noimage": {Backend: "vllm", Model: "org/model-a", Port: 8000, TLS: true, DesiredState: "running"},
	}
}

func TestDefaultLaneSpecHashIsGolden(t *testing.T) {
	if runtime.GOOS == "darwin" {
		t.Skip("the macOS door publish is folded into the hash there by design")
	}
	identity := func(ref string) (string, bool) { return ref, true }
	for name, p := range goldenPlacements() {
		if name == "noimage" {
			t.Setenv("STUNNEL_IMAGE", "")
			t.Setenv("NOO_IMAGE_PREFIX", "registry.example/noomesh")
			t.Setenv("NOO_IMAGE_TAG", "v9.9.9")
		} else {
			t.Setenv("STUNNEL_IMAGE", "registry.example/stunnel:test")
			t.Setenv("NOO_IMAGE_PREFIX", "")
			t.Setenv("NOO_IMAGE_TAG", "")
		}
		got, ok := specHashWith(p, identity)
		if !ok {
			t.Fatalf("%s: hash unknown", name)
		}
		if want := goldenDefaultLaneHashes[name]; got != want {
			t.Errorf("%s: spec hash = %s, want %s", name, got, want)
		}
	}
}
