// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package docker

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/noomesh/noomesh/node-agent-go/internal/hardware"
)

// A vLLM placement may ask for more than one GPU: `noo cluster place <node>
// vllm <model> --gpus 2` stores GPU_COUNT=2 in the placement env (already on
// the placement allow-list). The agent turns that into the Docker device
// request's count and into --tensor-parallel-size, so one model spreads over
// that many cards. Which cards is not the placement's to choose (device
// visibility is the node's decision): with a count equal to the node's
// cards it does not matter.
//
// A placement that carries no GPU_COUNT is untouched: the device request
// stays whatever the spec resolved from the agent's own environment.

// vllmGPUAsk is what a placement asks of the node's cards.
type vllmGPUAsk struct {
	// Count is the requested number of cards; 0 when the placement does not
	// ask (the device request and tensor parallelism stay as they were).
	Count int
	// Parallel is the TENSOR_PARALLEL_SIZE to run with: the placement's own
	// when it set one, else Count. "" when the placement does not ask.
	Parallel string
}

// vllmGPUCountError is a refused ask: a value that is not a count, a
// tensor-parallel size that disagrees with the count, or more cards than the
// node has. Returned from the backend start, so the reconciler records it as
// any other start refusal (`gpu_count_refused:` leads the text).
type vllmGPUCountError struct{ Detail string }

func (e *vllmGPUCountError) Error() string { return "gpu_count_refused: " + e.Detail }

// parseVLLMGPUAsk reads GPU_COUNT and TENSOR_PARALLEL_SIZE from the
// placement's env. Pure.
func parseVLLMGPUAsk(env map[string]string) (vllmGPUAsk, error) {
	raw := strings.TrimSpace(env["GPU_COUNT"])
	if raw == "" {
		return vllmGPUAsk{}, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 {
		return vllmGPUAsk{}, &vllmGPUCountError{Detail: fmt.Sprintf(
			"GPU_COUNT must be a whole number of GPUs, 1 or more, not %q (`noo cluster place <node> vllm <model> --gpus 2`)", raw)}
	}
	tp := strings.TrimSpace(env["TENSOR_PARALLEL_SIZE"])
	if tp == "" {
		return vllmGPUAsk{Count: n, Parallel: strconv.Itoa(n)}, nil
	}
	if t, terr := strconv.Atoi(tp); terr != nil || t != n {
		return vllmGPUAsk{}, &vllmGPUCountError{Detail: fmt.Sprintf(
			"TENSOR_PARALLEL_SIZE=%s disagrees with GPU_COUNT=%d: a placement that spreads over %d GPUs runs tensor-parallel %d; drop TENSOR_PARALLEL_SIZE and the node sets it", tp, n, n, n)}
	}
	return vllmGPUAsk{Count: n, Parallel: tp}, nil
}

// nvidiaCardCountFn reads how many NVIDIA cards this node has (nvidia-smi);
// tests replace it. An error is "unknown", never "none".
var nvidiaCardCountFn = (&hardware.GPUDetector{}).DetectCount

// checkVLLMGPUCards refuses a count above the node's NVIDIA cards. It is
// never lowered to fit. A node whose cards cannot be counted right now
// (probe failed) is not refused here: the Docker device request is.
func checkVLLMGPUCards(ask vllmGPUAsk) error {
	if ask.Count <= 1 {
		return nil
	}
	have, err := nvidiaCardCountFn()
	if err != nil || have >= ask.Count {
		return nil
	}
	return &vllmGPUCountError{Detail: fmt.Sprintf(
		"vllm was placed on %d GPUs and this node has %d NVIDIA card(s); it is not started on fewer. Place it with --gpus %d (or fewer cards' worth of model), or on a node with %d cards",
		ask.Count, have, max(have, 1), ask.Count)}
}

// applyVLLMGPUAsk applies a placement's GPU ask to a vLLM start: the device
// request's count (returned) and TENSOR_PARALLEL_SIZE in env. With no ask it
// returns reserve unchanged.
func applyVLLMGPUAsk(placementEnv, env map[string]string, reserve string) (string, error) {
	ask, err := parseVLLMGPUAsk(placementEnv)
	if err != nil || ask.Count == 0 {
		return reserve, err
	}
	if err := checkVLLMGPUCards(ask); err != nil {
		return reserve, err
	}
	env["TENSOR_PARALLEL_SIZE"] = ask.Parallel
	return strconv.Itoa(ask.Count), nil
}
