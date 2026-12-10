// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package docker

import (
	"errors"
	"strings"
	"testing"
)

func withCards(t *testing.T, n int, err error) {
	t.Helper()
	prev := nvidiaCardCountFn
	nvidiaCardCountFn = func() (int, error) { return n, err }
	t.Cleanup(func() { nvidiaCardCountFn = prev })
}

func TestAVllmPlacementThatAsksForTwoGPUsGetsTwoInTheDeviceRequestAndTensorParallelTwo(t *testing.T) {
	withCards(t, 2, nil)
	env := map[string]string{}
	reserve, err := applyVLLMGPUAsk(map[string]string{"GPU_COUNT": "2"}, env, "1")
	if err != nil {
		t.Fatal(err)
	}
	if reserve != "2" {
		t.Fatalf("reserve = %q, want 2", reserve)
	}
	if got := gpuDeviceRequests(reserve)[0].Count; got != 2 {
		t.Fatalf("device request count = %d, want 2", got)
	}
	if env["TENSOR_PARALLEL_SIZE"] != "2" {
		t.Fatalf("TENSOR_PARALLEL_SIZE = %q, want 2", env["TENSOR_PARALLEL_SIZE"])
	}
}

func TestAVllmPlacementThatDoesNotAskKeepsTheDeviceRequestAndEnvAsTheyWere(t *testing.T) {
	withCards(t, 1, nil)
	for _, pe := range []map[string]string{nil, {}, {"GPU_COUNT": ""}, {"TENSOR_PARALLEL_SIZE": "2"}} {
		env := map[string]string{}
		reserve, err := applyVLLMGPUAsk(pe, env, "1")
		if err != nil || reserve != "1" || len(env) != 0 {
			t.Errorf("placement env %v: reserve %q env %v err %v; want 1, untouched, nil", pe, reserve, env, err)
		}
	}
}

func TestAnExplicitTensorParallelSizeEqualToTheCountIsKept(t *testing.T) {
	withCards(t, 2, nil)
	env := map[string]string{}
	if _, err := applyVLLMGPUAsk(map[string]string{"GPU_COUNT": "2", "TENSOR_PARALLEL_SIZE": "2"}, env, "1"); err != nil {
		t.Fatal(err)
	}
	if env["TENSOR_PARALLEL_SIZE"] != "2" {
		t.Fatalf("TENSOR_PARALLEL_SIZE = %q, want 2", env["TENSOR_PARALLEL_SIZE"])
	}
}

func TestAnExplicitTensorParallelSizeThatDiffersFromTheCountIsRefused(t *testing.T) {
	withCards(t, 4, nil)
	_, err := applyVLLMGPUAsk(map[string]string{"GPU_COUNT": "2", "TENSOR_PARALLEL_SIZE": "4"}, map[string]string{}, "1")
	var ce *vllmGPUCountError
	if !errors.As(err, &ce) || !strings.HasPrefix(err.Error(), "gpu_count_refused:") || !strings.Contains(err.Error(), "TENSOR_PARALLEL_SIZE=4") {
		t.Fatalf("err = %v, want a gpu_count_refused naming TENSOR_PARALLEL_SIZE=4", err)
	}
}

func TestAGPUCountThatIsNotAWholeNumberOfOneOrMoreIsRefused(t *testing.T) {
	withCards(t, 2, nil)
	for _, bad := range []string{"0", "-1", "two", "1.5", "all"} {
		_, err := applyVLLMGPUAsk(map[string]string{"GPU_COUNT": bad}, map[string]string{}, "1")
		if err == nil || !strings.HasPrefix(err.Error(), "gpu_count_refused:") {
			t.Errorf("GPU_COUNT=%q: err = %v, want gpu_count_refused", bad, err)
		}
	}
}

func TestAVllmPlacementAskingForMoreCardsThanTheNodeHasDoesNotStartAndIsNotLowered(t *testing.T) {
	withCards(t, 1, nil)
	env := map[string]string{}
	reserve, err := applyVLLMGPUAsk(map[string]string{"GPU_COUNT": "2"}, env, "1")
	if err == nil || !strings.HasPrefix(err.Error(), "gpu_count_refused:") || !strings.Contains(err.Error(), "has 1 NVIDIA card") {
		t.Fatalf("err = %v, want gpu_count_refused naming the 1 card", err)
	}
	if reserve != "1" || len(env) != 0 {
		t.Fatalf("a refused ask changed reserve %q / env %v", reserve, env)
	}
}

func TestANodeWithNoNvidiaCardRefusesAMultiGPUVllmPlacement(t *testing.T) {
	withCards(t, 0, nil)
	if _, err := applyVLLMGPUAsk(map[string]string{"GPU_COUNT": "2"}, map[string]string{}, "1"); err == nil {
		t.Fatal("two GPUs asked of a node with none started")
	}
}

func TestACardCountThatCannotBeReadDoesNotRefuseTheStart(t *testing.T) {
	withCards(t, 0, errors.New("nvidia-smi timed out"))
	reserve, err := applyVLLMGPUAsk(map[string]string{"GPU_COUNT": "2"}, map[string]string{}, "1")
	if err != nil || reserve != "2" {
		t.Fatalf("reserve %q err %v; want 2, nil (unknown is not none)", reserve, err)
	}
}

func TestAnExplicitOneGPUNeverReadsTheNodesCards(t *testing.T) {
	prev := nvidiaCardCountFn
	nvidiaCardCountFn = func() (int, error) { t.Fatal("one GPU needs no card count"); return 0, nil }
	t.Cleanup(func() { nvidiaCardCountFn = prev })
	env := map[string]string{}
	reserve, err := applyVLLMGPUAsk(map[string]string{"GPU_COUNT": "1"}, env, "1")
	if err != nil || reserve != "1" || env["TENSOR_PARALLEL_SIZE"] != "1" {
		t.Fatalf("reserve %q env %v err %v", reserve, env, err)
	}
}
