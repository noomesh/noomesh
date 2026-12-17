// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package docker

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/moby/moby/api/types/container"

	"github.com/noomesh/noomesh/node-agent-go/internal/backendkey"
	"github.com/noomesh/noomesh/node-agent-go/internal/hardware"
)

// A vLLM placement may name the cards it runs on: `gpu_devices`, a list of GPU
// UUIDs as nvidia-smi prints them. The agent never takes the list on the
// gateway's word: every UUID must be on THIS node's own live card list, and
// the list the container's device request carries is the validated one.
//
//   - the Docker device request names the cards (DeviceIDs) instead of a
//     count;
//   - tensor parallelism and the GPU count derive from the list's length: a
//     GPU_COUNT or TENSOR_PARALLEL_SIZE in the placement env that disagrees
//     is refused like a mismatch with GPU_COUNT is (gpu_count_refused);
//   - NVIDIA_VISIBLE_DEVICES is set by the agent, after every override, to
//     the same UUIDs; CUDA_VISIBLE_DEVICES is never set. Neither key is on
//     the placement env allow-list.
//
// A node that cannot honour the list refuses (`gpu_device_refused:` leads the
// text) and starts nothing: it never starts the engine on other cards, on
// every card, or on the CPU.

// vllmDeviceError is a refused device list.
type vllmDeviceError struct{ Detail string }

func (e *vllmDeviceError) Error() string { return "gpu_device_refused: " + e.Detail }

// liveCardsRefresh is the least gap between two probes of the card list; card
// identity does not change while the agent runs (the heartbeat's own cache
// holds the same interval).
const liveCardsRefresh = 60 * time.Second

var (
	liveCardsMu    sync.Mutex
	liveCardsAt    time.Time
	liveCardsList  []hardware.GPUCard
	liveCardsKnown bool
)

// probeGPUCards reads the card list from nvidia-smi; tests replace it.
var probeGPUCards = func() ([]hardware.GPUCard, error) {
	return (&hardware.GPUDetector{}).DetectGPUCards()
}

// LiveGPUCards is this node's own card list, probed at most once a minute. An
// error (or a list that is empty) is "cannot say", which callers read as a
// refusal, never as "any UUID is fine".
func LiveGPUCards() ([]hardware.GPUCard, error) {
	liveCardsMu.Lock()
	defer liveCardsMu.Unlock()
	if liveCardsKnown && time.Since(liveCardsAt) < liveCardsRefresh {
		return liveCardsList, nil
	}
	cards, err := probeGPUCards()
	if err != nil {
		return nil, err
	}
	liveCardsAt, liveCardsList, liveCardsKnown = time.Now(), cards, true
	return cards, nil
}

// ValidateGPUDevices judges a device list against the node's live cards. Pure.
// live == nil is a list that could not be read.
func ValidateGPUDevices(uuids []string, live []hardware.GPUCard) error {
	if len(uuids) == 0 {
		return nil
	}
	seen := map[string]bool{}
	for _, u := range uuids {
		if strings.TrimSpace(u) == "" {
			return &vllmDeviceError{Detail: "gpu_devices holds an empty entry"}
		}
		if seen[u] {
			return &vllmDeviceError{Detail: fmt.Sprintf("gpu_devices names %s twice", u)}
		}
		seen[u] = true
	}
	if len(live) == 0 {
		return &vllmDeviceError{Detail: "this node's GPU cards cannot be listed (no NVIDIA card answered), so no card can be named"}
	}
	have := map[string]bool{}
	for _, c := range live {
		have[c.UUID] = true
	}
	for _, u := range uuids {
		if !have[u] {
			ids := make([]string, 0, len(live))
			for _, c := range live {
				ids = append(ids, c.UUID)
			}
			return &vllmDeviceError{Detail: fmt.Sprintf("%s is not a card on this node (cards: %s); nothing was started", u, strings.Join(ids, ", "))}
		}
	}
	return nil
}

// checkVLLMDeviceCounts refuses a GPU_COUNT or TENSOR_PARALLEL_SIZE in the
// placement env that disagrees with the length of the device list.
func checkVLLMDeviceCounts(n int, placementEnv map[string]string) error {
	if raw := strings.TrimSpace(placementEnv["GPU_COUNT"]); raw != "" {
		if c, err := strconv.Atoi(raw); err != nil || c != n {
			return &vllmGPUCountError{Detail: fmt.Sprintf(
				"GPU_COUNT=%s disagrees with gpu_devices, which names %d card(s); drop GPU_COUNT and the node derives it from the list", raw, n)}
		}
	}
	if raw := strings.TrimSpace(placementEnv["TENSOR_PARALLEL_SIZE"]); raw != "" {
		if t, err := strconv.Atoi(raw); err != nil || t != n {
			return &vllmGPUCountError{Detail: fmt.Sprintf(
				"TENSOR_PARALLEL_SIZE=%s disagrees with gpu_devices, which names %d card(s); drop TENSOR_PARALLEL_SIZE and the node derives it from the list", raw, n)}
		}
	}
	return nil
}

// vllmDeviceEnv is what the agent sets for a pinned engine, after every
// override: tensor parallelism and count from the list, and the card
// visibility the runtime reads. CUDA_VISIBLE_DEVICES is deliberately absent:
// inside the container the cards are renumbered from 0 already.
func vllmDeviceEnv(uuids []string) map[string]string {
	n := strconv.Itoa(len(uuids))
	return map[string]string{
		"TENSOR_PARALLEL_SIZE":   n,
		"GPU_COUNT":              n,
		"NVIDIA_VISIBLE_DEVICES": strings.Join(uuids, ","),
	}
}

// assertVLLMDeviceEnv applies vllmDeviceEnv over env and drops any
// CUDA_VISIBLE_DEVICES, so no earlier override survives.
func assertVLLMDeviceEnv(env map[string]string, uuids []string) {
	for k, v := range vllmDeviceEnv(uuids) {
		env[k] = v
	}
	delete(env, "CUDA_VISIBLE_DEVICES")
}

// gpuDeviceRequestsFor is the NVIDIA device request that names cards by UUID
// (DeviceIDs, no Count).
func gpuDeviceRequestsFor(uuids []string) []container.DeviceRequest {
	return []container.DeviceRequest{{
		Driver:       "nvidia",
		Capabilities: [][]string{{"gpu"}},
		DeviceIDs:    append([]string(nil), uuids...),
	}}
}

// checkPinnedDevices is every refusal a pinned start can have before the
// image is resolved: the engine is not vLLM, the target is cpu, the list
// disagrees with the placement's own counts, a UUID is not on this node's
// live card list, or this node has no NVIDIA runtime to hand cards out. A
// pinned start never falls back to the CPU or to other cards.
func (c *Client) checkPinnedDevices(ctx context.Context, backend string, o StartOverrides) error {
	if !backendkey.IsKind(backend, "vllm") {
		return &vllmDeviceError{Detail: fmt.Sprintf("gpu_devices apply to vllm only, not %s", backend)}
	}
	if o.Target == "cpu" {
		return &vllmDeviceError{Detail: "gpu_devices cannot be combined with target cpu: a cpu placement has no device"}
	}
	if err := checkVLLMDeviceCounts(len(o.GPUDevices), o.ExtraEnv); err != nil {
		return err
	}
	live, err := LiveGPUCards()
	if err != nil {
		return &vllmDeviceError{Detail: fmt.Sprintf("this node's GPU cards could not be listed (%v); no card can be named", err)}
	}
	if err := ValidateGPUDevices(o.GPUDevices, live); err != nil {
		return err
	}
	if !hasNvidiaGPU() || !c.nvidiaRuntimeRegistered(ctx) {
		return &vllmDeviceError{Detail: "the NVIDIA container runtime is not registered with Docker, so no card can be handed to a container; install the NVIDIA container toolkit"}
	}
	return nil
}
