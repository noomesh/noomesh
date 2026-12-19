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
// vLLM on every node on the next pass. The lane work added nothing to the
// hash; the only change since is BackendEnvGeneration 1 -> 2 (the vLLM engine
// is started with --enable-prompt-tokens-details), which recreates each placed
// vLLM engine once on purpose and moves all four values with nothing else. A
// value must never be edited to make a test pass for any other change.
var goldenDefaultLaneHashes = map[string]string{
	"plain":    "dba8f49e36d9a1295add560564458bcc04cf4bd06f80fbe3f230aa458f369920",
	"withenv":  "20fff351da6772162ff6809ebd2eaf068d7ac1a6022b6c388812a183d0da0eae",
	"targeted": "183643c04b07d9edd7a00f4680db08e92a439dc13586049a7949fb8959b4d1e7",
	// noimage: the placement names no image and the node has a release pin
	// (NOO_IMAGE_PREFIX/TAG) and no STUNNEL_IMAGE, so the release-image
	// and door-pin branches are the ones read. Computed from origin/dev's
	// unmodified specHashWith (24ba486c) the same way as the three above.
	"noimage": "18317ae7df1b86662780d790986a42711a21f2aa18d4eba96b8805968fc19d3b",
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
