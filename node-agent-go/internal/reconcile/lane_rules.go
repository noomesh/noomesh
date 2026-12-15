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
	"github.com/noomesh/noomesh/node-agent-go/internal/modelname"
	"github.com/noomesh/noomesh/node-agent-go/internal/nodewl"
)

// Several vLLM engines on one node (lanes) share the node's cards, and
// nothing at the Docker layer stops two of them being asked for the same one.
// These are the rules that do, judged each pass over the placements that
// want to run, before anything is started:
//
//   - a lane key is only for vllm, is well formed, and is not on a host that
//     cannot give a lane its own door (docker.CheckBackendKey);
//   - a NAMED lane names its cards: a lane key with an empty gpu_devices is
//     refused, never started unpinned (the default lane without devices is
//     unchanged). The refusal never stops a container already running: what
//     runs keeps running on the cards it started with (its spec no longer
//     matches the row, so it is no incumbent for card sharing, and nothing
//     restarts it unpinned);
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
	// incumbent: backend keys whose container runs now with this placement's
	// spec. They are never refused for cards.
	incumbent map[string]bool
	// runningCards maps a backend key to the card UUIDs its RUNNING container
	// was started on (the noo.gpu.devices label). Read only for a named lane
	// whose row has lost its devices.
	runningCards map[string][]string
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

// implicitCards is the number of cards an unpinned vLLM placement is asked to
// use: GPU_COUNT when it is a whole number of 1 or more, else the one card of
// the vllm spec's ${GPU_COUNT:-1}.
func implicitCards(p placement) int {
	if n, err := strconv.Atoi(strings.TrimSpace(p.Env["GPU_COUNT"])); err == nil && n > 1 {
		return n
	}
	return 1
}

// laneRefusals maps a backend key to why this node will not start it now.
// Pure. Placements that are not wanted running are not judged.
//
// A placement whose container already runs with the same spec (f.incumbent)
// is never refused for cards: what runs keeps its cards, and the NEW arrival
// is the one refused, whatever the order (a transient card-list error does
// not stop a running engine either; it only refuses starts).
//
// ASSUMPTION: a placement with no gpu_devices runs with a Docker device
// request of Count N (GPU_COUNT, default 1), and this treats that as holding
// card indices 0..N-1, the same assumption workloadGPUPins makes for node
// workloads. Docker/the NVIDIA runtime picks the cards for a Count request;
// the node does not verify which, so this is the rule's model of it, not a
// guarantee.
func laneRefusals(ps []placement, f laneFacts) map[string]string {
	out := map[string]string{}
	// Keys the node refuses outright, whatever the kind.
	for _, p := range ps {
		if p.DesiredState != "running" || !strings.Contains(p.Backend, backendkey.Sep) {
			continue
		}
		if err := dockerpkg.CheckBackendKey(p.Backend); err != nil {
			out[p.Backend] = err.Error()
			continue
		}
		if backendkey.LaneOf(p.Backend) != "" && len(p.GPUDevices) == 0 {
			out[p.Backend] = (&dockerpkg.LaneRefusedError{Detail: "a named lane names its cards"}).Error()
		}
	}
	ordered := laneOrder(ps)
	anyPinned := false
	for _, p := range ordered {
		if out[p.Backend] == "" && len(p.GPUDevices) > 0 {
			anyPinned = true
		}
		// A refused lane that still runs holds the cards it started on.
		if out[p.Backend] != "" && len(f.runningCards[p.Backend]) > 0 {
			anyPinned = true
		}
	}
	held := map[string][]placement{} // card UUID -> placements that took it
	index := map[string]int{}
	byIndex := map[int]string{}
	for _, c := range f.cards {
		index[c.UUID] = c.Index
		byIndex[c.Index] = c.UUID
	}
	take := func(p placement) {
		if len(p.GPUDevices) > 0 {
			for _, u := range p.GPUDevices {
				held[u] = append(held[u], p)
			}
			return
		}
		for i := 0; i < implicitCards(p); i++ {
			if u, ok := byIndex[i]; ok {
				held[u] = append(held[u], p)
			}
		}
	}
	// What runs keeps its cards: a refused lane that still runs (its row lost
	// its devices) holds the ones its container was started on, then the
	// incumbents take theirs.
	for _, p := range ordered {
		if out[p.Backend] != "" {
			for _, u := range f.runningCards[p.Backend] {
				held[u] = append(held[u], p)
			}
		}
	}
	incumbentImplicitMulti := false
	for _, p := range ordered {
		if out[p.Backend] == "" && f.incumbent[p.Backend] {
			take(p)
			if len(p.GPUDevices) == 0 && implicitCards(p) > 1 {
				incumbentImplicitMulti = true
			}
		}
	}
	for _, p := range ordered {
		if out[p.Backend] != "" || f.incumbent[p.Backend] {
			continue
		}
		if len(p.GPUDevices) == 0 {
			if anyPinned && asksMultiGPU(p) {
				out[p.Backend] = fmt.Sprintf("gpu_device_busy: %s asks for more than one GPU with no gpu_devices while another vLLM placement is pinned to named cards; "+
					"its cards would be implicit and could overlap the pinned ones. Name its cards with gpu_devices", p.Backend)
				continue
			}
			if why := cardBusy(p, implicitUUIDs(p, byIndex), held); why != "" {
				out[p.Backend] = why
				continue
			}
			take(p)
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
		if incumbentImplicitMulti {
			out[p.Backend] = fmt.Sprintf("gpu_device_busy: a running vLLM placement with no gpu_devices uses more than one GPU, so its cards are implicit and %s is not started on named cards beside it", p.Backend)
			continue
		}
		if why := cardBusy(p, p.GPUDevices, held); why != "" {
			out[p.Backend] = why
			continue
		}
		take(p)
	}
	return out
}

// implicitUUIDs are the cards an unpinned placement is taken to hold.
func implicitUUIDs(p placement, byIndex map[int]string) []string {
	var out []string
	for i := 0; i < implicitCards(p); i++ {
		if u, ok := byIndex[i]; ok {
			out = append(out, u)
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
func cardBusy(p placement, cards []string, held map[string][]placement) string {
	mine, mineSet := memUtil(p)
	for _, u := range cards {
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

// withoutRefusedUnlessRunning is ps minus the refused placements whose
// container is not running: a refused placement that still runs keeps its
// yield and admission state (declared slots, resume after a hold).
func withoutRefusedUnlessRunning(ps []placement, refused map[string]string, running map[string]string) []placement {
	if len(refused) == 0 {
		return ps
	}
	var out []placement
	for _, p := range ps {
		if _, up := running[p.Backend]; p.DesiredState == "running" && refused[p.Backend] != "" && !up {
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
	f.incumbent = r.incumbents(ctx, t)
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
	f.runningCards = r.runningLaneCards(ctx, t)
	t.runningCards = f.runningCards
	return laneRefusals(t.effective, f)
}

// runningLaneCards reads the cards a running named lane without devices in
// its row was started on: the container label (docker.GPUDevicesLabel),
// listed only when such a lane exists, so an ordinary tick adds no read.
func (r *Reconciler) runningLaneCards(ctx context.Context, t *tick) map[string][]string {
	need := false
	for _, p := range t.effective {
		if _, up := t.running[p.Backend]; up && p.DesiredState == "running" && backendkey.LaneOf(p.Backend) != "" &&
			backendkey.IsKind(p.Backend, "vllm") && len(p.GPUDevices) == 0 {
			need = true
		}
	}
	if !need {
		return nil
	}
	var labels map[string]string
	var err error
	switch {
	case r.deviceLabelsFn != nil:
		labels, err = r.deviceLabelsFn(ctx)
	case r.docker != nil:
		labels, err = r.docker.BackendLabels(ctx, dockerpkg.GPUDevicesLabel)
	default:
		return nil
	}
	if err != nil {
		return nil
	}
	out := map[string][]string{}
	for key, v := range labels {
		for _, u := range strings.Split(v, ",") {
			if u = strings.TrimSpace(u); u != "" {
				out[key] = append(out[key], u)
			}
		}
	}
	return out
}

// withHeldCards is ps with the GPU count of every refused lane that still
// runs set to the cards its container holds, so the shared-GPU yield sizes it
// by those cards, not by the one card a row with no devices implies.
func withHeldCards(ps []placement, refused map[string]string, cards map[string][]string) []placement {
	if len(cards) == 0 {
		return ps
	}
	out := make([]placement, 0, len(ps))
	for _, p := range ps {
		if n := len(cards[p.Backend]); n > 0 && refused[p.Backend] != "" && p.DesiredState == "running" {
			env := make(map[string]string, len(p.Env)+1)
			for k, v := range p.Env {
				env[k] = v
			}
			env["GPU_COUNT"] = strconv.Itoa(n)
			p.Env = env
		}
		out = append(out, p)
	}
	return out
}

// incumbents are the vLLM keys whose container runs now, with the model and
// spec hash this placement asks for (what convergeContainer calls converged).
func (r *Reconciler) incumbents(ctx context.Context, t *tick) map[string]bool {
	out := map[string]bool{}
	for _, p := range t.effective {
		if p.DesiredState != "running" || !backendkey.IsKind(p.Backend, "vllm") {
			continue
		}
		cur, up := t.running[p.Backend]
		if !up || !modelname.Matches(cur, p.Model) {
			continue
		}
		h, known := specHashWith(p, func(ref string) (string, bool) { return dockerpkg.ContentKey(ctx, ref) })
		if !known || t.specLabels[p.Backend] == h || t.specLabels[p.Backend] == specHash(p) {
			out[p.Backend] = true
		}
	}
	return out
}
