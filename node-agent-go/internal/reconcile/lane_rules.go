// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package reconcile

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/noomesh/noomesh/node-agent-go/internal/backendkey"
	dockerpkg "github.com/noomesh/noomesh/node-agent-go/internal/docker"
	"github.com/noomesh/noomesh/node-agent-go/internal/hardware"
	"github.com/noomesh/noomesh/node-agent-go/internal/nodewl"
)

// Several vLLM engines on one node (lanes) share the node's cards, and
// nothing at the Docker layer stops two of them being asked for the same one.
// These are the rules that do, judged each pass over the placements that
// want to run, before anything is started:
//
//   - a lane key is only for vllm, is well formed, and is not on a host that
//     cannot give a lane its own door (docker.CheckBackendKey);
//   - every UUID in a placement's gpu_devices is on this node's own live card
//     list (never the gateway's word), names a card once, and is not a card a
//     node workload is pinned to;
//   - two placements share a card only when both set GPU_MEMORY_UTILIZATION
//     and the values sum to at most 1.0 (vLLM preallocates that share of the
//     card; an unset value counts as the engine's 0.9 and so never shares);
//   - a placement with no gpu_devices that asks for more than one GPU, while
//     a pinned one exists, is refused: its cards are implicit.
//
// Precedence is deterministic: the default lane first, then the named lanes
// by lane name. The first placement to take a card keeps it; the later one is
// refused. A refused placement takes nothing, so it does not block a third.
// The refusals are recorded as start refusals (backend_start), with a leading
// machine-readable token: backend_lane_refused, gpu_device_refused,
// gpu_device_busy.

const (
	// defaultVLLMMemUtil is the share of a card vLLM preallocates when the
	// placement sets none (the vllm spec's ${GPU_MEM_UTIL:-0.9}).
	defaultVLLMMemUtil = 0.9
	// memUtilSlack absorbs float noise in a sum such as 0.5 + 0.5.
	memUtilSlack = 1e-9
)

// laneFacts is what the rules read besides the placements.
type laneFacts struct {
	// cards is this node's live card list; cardsErr is why there is none.
	cards    []hardware.GPUCard
	cardsErr error
	// pinned maps a card INDEX a node workload is pinned to, to that workload.
	pinned map[int]string
}

// wantsDevices reports whether any running vLLM placement names cards: the
// only time the rules need this node's card list.
func wantsDevices(ps []placement) bool {
	for _, p := range ps {
		if p.DesiredState == "running" && backendkey.IsKind(p.Backend, "vllm") && len(p.GPUDevices) > 0 {
			return true
		}
	}
	return false
}

// laneOrder sorts running vLLM placements: the default lane, then lanes by name.
func laneOrder(ps []placement) []placement {
	var out []placement
	for _, p := range ps {
		if p.DesiredState == "running" && backendkey.IsKind(p.Backend, "vllm") {
			out = append(out, p)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		li, lj := backendkey.LaneOf(out[i].Backend), backendkey.LaneOf(out[j].Backend)
		if (li == "") != (lj == "") {
			return li == ""
		}
		return li < lj
	})
	return out
}

// memUtil is a placement's explicit GPU_MEMORY_UTILIZATION.
func memUtil(p placement) (float64, bool) {
	raw := strings.TrimSpace(p.Env["GPU_MEMORY_UTILIZATION"])
	if raw == "" {
		return defaultVLLMMemUtil, false
	}
	v, err := strconv.ParseFloat(raw, 64)
	if err != nil || v <= 0 {
		return defaultVLLMMemUtil, false
	}
	return v, true
}

// asksMultiGPU: the placement's own env asks for more than one GPU.
func asksMultiGPU(p placement) bool {
	for _, k := range []string{"GPU_COUNT", "TENSOR_PARALLEL_SIZE"} {
		if n, err := strconv.Atoi(strings.TrimSpace(p.Env[k])); err == nil && n > 1 {
			return true
		}
	}
	return false
}

// laneRefusals maps a backend key to why this node will not start it now.
// Pure. Placements that are not wanted running are not judged.
func laneRefusals(ps []placement, f laneFacts) map[string]string {
	out := map[string]string{}
	// Keys the node refuses outright, whatever the kind.
	for _, p := range ps {
		if p.DesiredState != "running" || !strings.Contains(p.Backend, backendkey.Sep) {
			continue
		}
		if err := dockerpkg.CheckBackendKey(p.Backend); err != nil {
			out[p.Backend] = err.Error()
		}
	}
	anyPinned := false
	for _, p := range laneOrder(ps) {
		if out[p.Backend] == "" && len(p.GPUDevices) > 0 {
			anyPinned = true
		}
	}
	held := map[string][]placement{} // card UUID -> placements that took it
	index := map[string]int{}
	for _, c := range f.cards {
		index[c.UUID] = c.Index
	}
	for _, p := range laneOrder(ps) {
		if out[p.Backend] != "" {
			continue
		}
		if len(p.GPUDevices) == 0 {
			if anyPinned && asksMultiGPU(p) {
				out[p.Backend] = fmt.Sprintf("gpu_device_busy: %s asks for more than one GPU with no gpu_devices while another vLLM placement is pinned to named cards; "+
					"its cards would be implicit and could overlap the pinned ones. Name its cards with gpu_devices", p.Backend)
			}
			continue
		}
		if f.cardsErr != nil {
			out[p.Backend] = fmt.Sprintf("gpu_device_refused: this node's GPU cards could not be listed (%v); no card can be named", f.cardsErr)
			continue
		}
		if err := dockerpkg.ValidateGPUDevices(p.GPUDevices, f.cards); err != nil {
			out[p.Backend] = err.Error()
			continue
		}
		if why := pinnedByWorkload(p, index, f.pinned); why != "" {
			out[p.Backend] = why
			continue
		}
		if why := cardBusy(p, held); why != "" {
			out[p.Backend] = why
			continue
		}
		for _, u := range p.GPUDevices {
			held[u] = append(held[u], p)
		}
	}
	return out
}

// pinnedByWorkload refuses a placement naming a card a node workload is
// pinned to (a workload with accel.gpu N holds card indices 0..N-1).
func pinnedByWorkload(p placement, index map[string]int, pinned map[int]string) string {
	for _, u := range p.GPUDevices {
		if who, ok := pinned[index[u]]; ok {
			return fmt.Sprintf("gpu_device_busy: card %s (index %d) is pinned to node workload %s; %s is not started on it", u, index[u], who, p.Backend)
		}
	}
	return ""
}

// cardBusy refuses a placement that shares a card with one that already took
// it, unless both set GPU_MEMORY_UTILIZATION and the values sum to at most 1.0.
func cardBusy(p placement, held map[string][]placement) string {
	mine, mineSet := memUtil(p)
	for _, u := range p.GPUDevices {
		for _, q := range held[u] {
			theirs, theirsSet := memUtil(q)
			if mineSet && theirsSet && mine+theirs <= 1.0+memUtilSlack {
				continue
			}
			return fmt.Sprintf("gpu_device_busy: card %s is already bound to %s; %s shares it only when both set GPU_MEMORY_UTILIZATION and the two sum to at most 1.0 "+
				"(vLLM preallocates its share; unset counts as %.1f)", u, q.Backend, p.Backend, defaultVLLMMemUtil)
		}
	}
	return ""
}

// workloadGPUPins maps each card index a node workload is pinned to, to
// addon/workload. A workload with accel.gpu N, in any state but absent, holds
// indices 0..N-1 (nodewl_provision.go's pin until a lease supplies others).
func workloadGPUPins(rows []nodewl.DesiredRow) map[int]string {
	pins := map[int]string{}
	for _, row := range rows {
		if row.Err != nil || row.Entry.State == nodewl.StateAbsent || row.Entry.Decl.Accel.GPU <= 0 {
			continue
		}
		for i := 0; i < int(row.Entry.Decl.Accel.GPU); i++ {
			if _, taken := pins[i]; !taken {
				pins[i] = row.Addon + "/" + row.Name
			}
		}
	}
	return pins
}

// withoutRefused is ps minus the placements a lane rule refused.
func withoutRefused(ps []placement, refused map[string]string) []placement {
	if len(refused) == 0 {
		return ps
	}
	var out []placement
	for _, p := range ps {
		if p.DesiredState == "running" && refused[p.Backend] != "" {
			continue
		}
		out = append(out, p)
	}
	return out
}

// planLaneRefusals judges this pass's effective placements. It reads the
// node's cards and workload pins only when a placement names cards.
func (r *Reconciler) planLaneRefusals(ctx context.Context, t *tick) map[string]string {
	var f laneFacts
	if wantsDevices(t.effective) {
		cards := r.gpuCards
		if cards == nil {
			cards = dockerpkg.LiveGPUCards
		}
		f.cards, f.cardsErr = cards()
		if f.cardsErr == nil && len(f.cards) == 0 {
			f.cardsErr = fmt.Errorf("no NVIDIA card answered")
		}
		if len(t.desired.NodeWorkloads) > 0 {
			if rows, err := parseNodeWorkloadRows(t.desired.NodeWorkloads, r.cfg.NodeID); err == nil {
				f.pinned = workloadGPUPins(rows)
			}
		}
	}
	return laneRefusals(t.effective, f)
}
