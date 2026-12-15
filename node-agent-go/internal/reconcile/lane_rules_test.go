// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package reconcile

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/noomesh/noomesh/node-agent-go/internal/config"
	dockerpkg "github.com/noomesh/noomesh/node-agent-go/internal/docker"
	"github.com/noomesh/noomesh/node-agent-go/internal/gpuyield"
	"github.com/noomesh/noomesh/node-agent-go/internal/hardware"
	"github.com/noomesh/noomesh/node-agent-go/internal/nodewl"
	"github.com/noomesh/noomesh/node-agent-go/internal/occupancy"
	"github.com/noomesh/noomesh/node-agent-go/internal/refusals"
)

const (
	cardA = "GPU-00000000-0000-0000-0000-00000000000a"
	cardB = "GPU-00000000-0000-0000-0000-00000000000b"
	cardC = "GPU-00000000-0000-0000-0000-00000000000c"
)

func twoCards() []hardware.GPUCard {
	return []hardware.GPUCard{{Index: 0, UUID: cardA, Name: "Test Card", VRAMGB: 24}, {Index: 1, UUID: cardB, Name: "Test Card", VRAMGB: 24}}
}

func vllmP(backend string, devs []string, util string) placement {
	p := placement{Backend: backend, Model: "org/model-" + backend, DesiredState: "running", GPUDevices: devs}
	if util != "" {
		p.Env = map[string]string{"GPU_MEMORY_UTILIZATION": util}
	}
	return p
}

func hasToken(why, token string) bool { return strings.HasPrefix(why, token+": ") }

func TestPlacementCarriesGPUDevicesFromJSON(t *testing.T) {
	var p placement
	if err := json.Unmarshal([]byte(`{"backend":"vllm:b","model":"m","desired_state":"running","gpu_devices":["`+cardA+`","`+cardB+`"]}`), &p); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(p.GPUDevices, []string{cardA, cardB}) {
		t.Fatalf("gpu_devices = %v", p.GPUDevices)
	}
	var old placement
	if err := json.Unmarshal([]byte(`{"backend":"vllm","model":"m","desired_state":"running"}`), &old); err != nil || len(old.GPUDevices) != 0 {
		t.Fatalf("a row with no gpu_devices = %v, %v", old.GPUDevices, err)
	}
}

// Lane and devices fold into the hash only when set.
func TestSpecHashFoldsLaneAndDevicesOnlyWhenSet(t *testing.T) {
	t.Setenv("STUNNEL_IMAGE", "registry.example/stunnel:test")
	t.Setenv("NOO_IMAGE_PREFIX", "")
	t.Setenv("NOO_IMAGE_TAG", "")
	id := func(ref string) (string, bool) { return ref, true }
	h := func(p placement) string { s, _ := specHashWith(p, id); return s }
	base := placement{Backend: "vllm", Model: "m", Image: "registry.example/vllm:v1", Port: 8000, DesiredState: "running"}
	empty := base
	empty.GPUDevices = []string{}
	if h(base) != h(empty) {
		t.Error("an empty device list moved the hash")
	}
	pinned := base
	pinned.GPUDevices = []string{cardA}
	other := base
	other.GPUDevices = []string{cardB}
	both := base
	both.GPUDevices = []string{cardA, cardB}
	lane := base
	lane.Backend = "vllm:b"
	lanePinned := lane
	lanePinned.GPUDevices = []string{cardA}
	seen := map[string]string{}
	for name, p := range map[string]placement{"default": base, "pinned": pinned, "other": other, "both": both, "lane": lane, "lanePinned": lanePinned} {
		sum := h(p)
		if prev, dup := seen[sum]; dup {
			t.Errorf("%s and %s hash alike", name, prev)
		}
		seen[sum] = name
	}
}

func TestLaneRefusalMatrix(t *testing.T) {
	two := laneFacts{cards: twoCards()}
	cases := []struct {
		name  string
		ps    []placement
		facts laneFacts
		want  map[string]string // backend -> token; absent = not refused
	}{
		{"default alone, no devices", []placement{vllmP("vllm", nil, "")}, laneFacts{}, nil},
		{"lane on its own card", []placement{vllmP("vllm", []string{cardA}, ""), vllmP("vllm:b", []string{cardB}, "")}, two, nil},
		{"unknown uuid", []placement{vllmP("vllm:b", []string{cardC}, "")}, two, map[string]string{"vllm:b": "gpu_device_refused"}},
		{"duplicate uuid", []placement{vllmP("vllm:b", []string{cardA, cardA}, "")}, two, map[string]string{"vllm:b": "gpu_device_refused"}},
		{"cards cannot be listed", []placement{vllmP("vllm:b", []string{cardA}, "")}, laneFacts{cardsErr: errors.New("timeout")}, map[string]string{"vllm:b": "gpu_device_refused"}},
		{"no cards on the node", []placement{vllmP("vllm:b", []string{cardA}, "")}, laneFacts{}, map[string]string{"vllm:b": "gpu_device_refused"}},
		{"shared card, default first keeps it", []placement{vllmP("vllm:b", []string{cardA}, ""), vllmP("vllm", []string{cardA}, "")}, two, map[string]string{"vllm:b": "gpu_device_busy"}},
		{"shared card, both set, sum 1.0", []placement{vllmP("vllm", []string{cardA}, "0.5"), vllmP("vllm:b", []string{cardA}, "0.5")}, two, nil},
		{"shared card, both set, sum 0.8", []placement{vllmP("vllm", []string{cardA}, "0.3"), vllmP("vllm:b", []string{cardA}, "0.5")}, two, nil},
		{"shared card, sum over 1.0", []placement{vllmP("vllm", []string{cardA}, "0.6"), vllmP("vllm:b", []string{cardA}, "0.5")}, two, map[string]string{"vllm:b": "gpu_device_busy"}},
		{"shared card, one unset counts 0.9", []placement{vllmP("vllm", []string{cardA}, ""), vllmP("vllm:b", []string{cardA}, "0.05")}, two, map[string]string{"vllm:b": "gpu_device_busy"}},
		{"shared card, a value that is not a number", []placement{vllmP("vllm", []string{cardA}, "0.1"), vllmP("vllm:b", []string{cardA}, "lots")}, two, map[string]string{"vllm:b": "gpu_device_busy"}},
		{"partial overlap of two-card lists", []placement{vllmP("vllm", []string{cardA, cardB}, ""), vllmP("vllm:b", []string{cardB}, "")}, two, map[string]string{"vllm:b": "gpu_device_busy"}},
		{"a refused lane takes no card", []placement{vllmP("vllm:a", []string{cardC}, ""), vllmP("vllm:b", []string{cardA}, "")}, two, map[string]string{"vllm:a": "gpu_device_refused"}},
		{"node workload on index 0", []placement{vllmP("vllm:b", []string{cardA}, "")}, laneFacts{cards: twoCards(), pinned: map[int]string{0: "addon/work"}}, map[string]string{"vllm:b": "gpu_device_busy"}},
		{"node workload on another index", []placement{vllmP("vllm:b", []string{cardB}, "")}, laneFacts{cards: twoCards(), pinned: map[int]string{0: "addon/work"}}, nil},
		{"unpinned multi-GPU beside a pinned lane", []placement{withEnv(vllmP("vllm", nil, ""), "GPU_COUNT", "2"), vllmP("vllm:b", []string{cardA}, "")}, two, map[string]string{"vllm": "gpu_device_busy"}},
		{"unpinned tensor-parallel beside a pinned lane", []placement{withEnv(vllmP("vllm", nil, ""), "TENSOR_PARALLEL_SIZE", "2"), vllmP("vllm:b", []string{cardA}, "")}, two, map[string]string{"vllm": "gpu_device_busy"}},
		{"unpinned multi-GPU with no pinned lane", []placement{withEnv(vllmP("vllm", nil, ""), "GPU_COUNT", "2")}, two, nil},
		// An unpinned engine runs with Count 1, taken to hold card index 0 (ASSUMPTION in laneRefusals).
		{"pinned on the unpinned engine's card", []placement{vllmP("vllm", nil, ""), vllmP("vllm:b", []string{cardA}, "")}, two, map[string]string{"vllm:b": "gpu_device_busy"}},
		{"pinned on another card than the unpinned engine's", []placement{vllmP("vllm", nil, ""), vllmP("vllm:b", []string{cardB}, "")}, two, nil},
		{"pinned on the unpinned engine's card, memory sums fit", []placement{vllmP("vllm", nil, "0.4"), vllmP("vllm:b", []string{cardA}, "0.5")}, two, nil},
		{"unpinned GPU_COUNT=2 holds both indices", []placement{withEnv(vllmP("vllm", nil, ""), "GPU_COUNT", "2")}, two, nil},
		{"a named lane with no cards is refused", []placement{vllmP("vllm:a", nil, "")}, two, map[string]string{"vllm:a": "backend_lane_refused"}},
		{"a named lane with an empty list is refused", []placement{vllmP("vllm:a", []string{}, "")}, two, map[string]string{"vllm:a": "backend_lane_refused"}},
		{"a named lane that loses its cards is refused beside a pinned default", []placement{vllmP("vllm", []string{cardA}, ""), vllmP("vllm:b", nil, "")}, two, map[string]string{"vllm:b": "backend_lane_refused"}},
		{"a running named lane without cards is still refused", []placement{vllmP("vllm:b", nil, "")}, laneFacts{cards: twoCards(), incumbent: running("vllm:b")}, map[string]string{"vllm:b": "backend_lane_refused"}},
		{"the default lane without cards is not", []placement{vllmP("vllm", nil, "")}, two, nil},
		{"non-vllm lane", []placement{{Backend: "ollama:b", DesiredState: "running"}}, two, map[string]string{"ollama:b": "backend_lane_refused"}},
		{"malformed key", []placement{{Backend: "vllm:", DesiredState: "running"}, {Backend: "vllm:secondary", DesiredState: "running"}}, two, map[string]string{"vllm:": "backend_lane_refused", "vllm:secondary": "backend_lane_refused"}},
		{"a stopped placement is not judged", []placement{{Backend: "ollama:b", DesiredState: "stopped"}, {Backend: "vllm:b", DesiredState: "stopped", GPUDevices: []string{cardC}}}, two, nil},
		{"a stopped placement holds no card", []placement{{Backend: "vllm", DesiredState: "stopped", GPUDevices: []string{cardA}}, vllmP("vllm:b", []string{cardA}, "")}, two, nil},
	}
	for _, c := range cases {
		got := laneRefusals(c.ps, c.facts)
		for backend, token := range c.want {
			if !hasToken(got[backend], token) {
				t.Errorf("%s: %s refusal = %q, want leading %s", c.name, backend, got[backend], token)
			}
		}
		for backend, why := range got {
			if why != "" && c.want[backend] == "" {
				t.Errorf("%s: %s was refused: %q", c.name, backend, why)
			}
		}
	}
}

func running(keys ...string) map[string]bool {
	m := map[string]bool{}
	for _, k := range keys {
		m[k] = true
	}
	return m
}

func withEnv(p placement, k, v string) placement {
	env := map[string]string{}
	for a, b := range p.Env {
		env[a] = b
	}
	env[k] = v
	p.Env = env
	return p
}

// The default lane is judged first, then lanes by name, whatever order the
// gateway listed them in.
func TestLanePrecedenceIsDeterministic(t *testing.T) {
	a := vllmP("vllm:aa", []string{cardA}, "")
	b := vllmP("vllm:bb", []string{cardA}, "")
	def := vllmP("vllm", []string{cardA}, "")
	for _, order := range [][]placement{{def, a, b}, {b, a, def}, {a, def, b}, {b, def, a}} {
		got := laneRefusals(order, laneFacts{cards: twoCards()})
		if got["vllm"] != "" || !hasToken(got["vllm:aa"], "gpu_device_busy") || !hasToken(got["vllm:bb"], "gpu_device_busy") {
			t.Errorf("order %v: refusals %v, want only the default lane to keep the card", names(order), got)
		}
	}
	for _, order := range [][]placement{{a, b}, {b, a}} {
		got := laneRefusals(order, laneFacts{cards: twoCards()})
		if got["vllm:aa"] != "" || !hasToken(got["vllm:bb"], "gpu_device_busy") {
			t.Errorf("order %v: refusals %v, want lane aa to keep the card over bb", names(order), got)
		}
	}
	if got := laneOrder([]placement{b, def, a}); got[0].Backend != "vllm" || got[1].Backend != "vllm:aa" || got[2].Backend != "vllm:bb" {
		t.Errorf("laneOrder = %v", names(got))
	}
}

func names(ps []placement) []string {
	var out []string
	for _, p := range ps {
		out = append(out, p.Backend)
	}
	return out
}

func TestWorkloadGPUPinsAreIndicesFromZero(t *testing.T) {
	row := func(addon, name string, gpu int64, state string) nodewl.DesiredRow {
		var e nodewl.Entry
		e.Addon, e.Name, e.State = addon, name, state
		e.Decl.Accel.GPU = gpu
		return nodewl.DesiredRow{Addon: addon, Name: name, Entry: e}
	}
	pins := workloadGPUPins([]nodewl.DesiredRow{
		row("a", "one", 2, nodewl.StateRunning),
		row("b", "none", 0, nodewl.StateRunning),
		row("c", "gone", 4, nodewl.StateAbsent),
		{Addon: "d", Name: "bad", Err: errors.New("refused")},
	})
	if len(pins) != 2 || pins[0] != "a/one" || pins[1] != "a/one" {
		t.Fatalf("pins = %v, want indices 0 and 1 held by a/one", pins)
	}
}

// --- the reconciler ----------------------------------------------------

type laneRec struct {
	starts []string
	opts   map[string]dockerpkg.StartOverrides
	stops  []string
}

func laneFixture(t *testing.T, rec *laneRec) *Reconciler {
	t.Helper()
	refusals.Reset()
	t.Cleanup(refusals.Reset)
	t.Setenv("MODELS_DIR", t.TempDir())
	t.Setenv("STUNNEL_IMAGE", "")
	t.Setenv("NOO_IMAGE_PREFIX", "")
	t.Setenv("NOO_IMAGE_TAG", "")
	rec.opts = map[string]dockerpkg.StartOverrides{}
	return &Reconciler{
		cfg:         &config.Config{NodeID: "node-a"},
		ggufMissing: map[string]string{},
		gpuCards:    func() ([]hardware.GPUCard, error) { return twoCards(), nil },
		startBackendFn: func(_ context.Context, backend, _ string, _ int, o dockerpkg.StartOverrides) error {
			rec.starts = append(rec.starts, backend)
			rec.opts[backend] = o
			return nil
		},
		stopBackendFn:  func(_ context.Context, backend string) error { rec.stops = append(rec.stops, backend); return nil },
		driftRecreated: map[string]string{},
	}
}

// laneTick is a pass over desired placements with some running and converged.
func laneTick(r *Reconciler, ctx context.Context, ps []placement, converged ...placement) *tick {
	tk := &tick{
		desired:    &desiredConfig{Placements: ps},
		running:    map[string]string{},
		native:     map[string]string{},
		specLabels: map[string]string{},
		floating:   map[string]string{},
	}
	tk.effective, _ = effectivePlacements(ps)
	for _, p := range converged {
		tk.running[p.Backend] = p.Model
		tk.specLabels[p.Backend] = specHash(p)
	}
	tk.laneRefused = r.planLaneRefusals(ctx, tk)
	return tk
}

func TestEffectiveKeepsEachKeyOfAKindIndependent(t *testing.T) {
	def, b := vllmP("vllm", nil, ""), vllmP("vllm:b", []string{cardA}, "")
	got, _ := effectivePlacements([]placement{b, def})
	if len(got) != 2 || got[0].Backend != "vllm:b" || got[1].Backend != "vllm" {
		t.Fatalf("effective = %v, want both keys, in the gateway's order", names(got))
	}
	if !reflect.DeepEqual(got[0].GPUDevices, []string{cardA}) {
		t.Errorf("effective lost the device list: %v", got[0].GPUDevices)
	}
}

func converge(r *Reconciler, tk *tick, ps ...placement) {
	for _, p := range ps {
		r.convergeContainer(context.Background(), tk, p)
	}
}

func TestConvergedLanesStartNothing(t *testing.T) {
	var rec laneRec
	r := laneFixture(t, &rec)
	def, b := vllmP("vllm", []string{cardA}, ""), vllmP("vllm:b", []string{cardB}, "")
	tk := laneTick(r, context.Background(), []placement{def, b}, def, b)
	converge(r, tk, def, b)
	if len(rec.starts) != 0 || len(rec.stops) != 0 {
		t.Fatalf("starts %v stops %v for a converged node", rec.starts, rec.stops)
	}
}

// Replacing lane b recreates lane b only, and stopping one lane stops that one.
func TestLanesAreReplacedAndStoppedIndependently(t *testing.T) {
	var rec laneRec
	r := laneFixture(t, &rec)
	def, b := vllmP("vllm", []string{cardA}, ""), vllmP("vllm:b", []string{cardB}, "")
	// Lane b's desired spec changes (its model); both are running.
	newB := b
	newB.Model = "org/another"
	tk := laneTick(r, context.Background(), []placement{def, newB}, def, b)
	converge(r, tk, def, newB)
	if !reflect.DeepEqual(rec.starts, []string{"vllm:b"}) || len(rec.stops) != 0 {
		t.Fatalf("starts %v stops %v: replacing lane b must start lane b alone", rec.starts, rec.stops)
	}
	if got := rec.opts["vllm:b"].GPUDevices; !reflect.DeepEqual(got, []string{cardB}) {
		t.Errorf("lane b started with devices %v, want its own card", got)
	}
	if rec.opts["vllm:b"].SpecHash != specHash(newB) {
		t.Error("lane b is not stamped with its own spec hash")
	}

	// The default lane is replaced: lane b is untouched.
	rec.starts, rec.stops = nil, nil
	newDef := def
	newDef.Env = map[string]string{"VLLM_MAX_MODEL_LEN": "4096"}
	tk = laneTick(r, context.Background(), []placement{newDef, b}, def, b)
	converge(r, tk, newDef, b)
	if !reflect.DeepEqual(rec.starts, []string{"vllm"}) || len(rec.stops) != 0 {
		t.Fatalf("starts %v stops %v: replacing the default lane must start it alone", rec.starts, rec.stops)
	}

	// Stopping lane b stops lane b; stopping the default stops the default.
	rec.starts, rec.stops = nil, nil
	stopB := b
	stopB.DesiredState = "stopped"
	tk = laneTick(r, context.Background(), []placement{def, stopB}, def, b)
	converge(r, tk, def, stopB)
	if !reflect.DeepEqual(rec.stops, []string{"vllm:b"}) || len(rec.starts) != 0 {
		t.Fatalf("starts %v stops %v: stopping lane b must stop lane b alone", rec.starts, rec.stops)
	}
	rec.starts, rec.stops = nil, nil
	stopDef := def
	stopDef.DesiredState = "stopped"
	tk = laneTick(r, context.Background(), []placement{stopDef, b}, def, b)
	converge(r, tk, stopDef, b)
	if !reflect.DeepEqual(rec.stops, []string{"vllm"}) || len(rec.starts) != 0 {
		t.Fatalf("starts %v stops %v: stopping the default lane must stop it alone", rec.starts, rec.stops)
	}
}

// A refused placement is recorded with its token, starts nothing and leaves
// whatever runs alone.
func TestARefusedLaneIsRecordedAndNothingStarts(t *testing.T) {
	var rec laneRec
	r := laneFixture(t, &rec)
	def := vllmP("vllm", []string{cardA}, "")
	bad := vllmP("vllm:b", []string{cardC}, "") // not a card on this node
	dup := vllmP("vllm:c", []string{cardA}, "") // the default holds it
	oll := placement{Backend: "ollama:x", Model: "m", DesiredState: "running"}
	tk := laneTick(r, context.Background(), []placement{def, bad, dup, oll}, def)
	converge(r, tk, def, bad, dup, oll)
	if len(rec.starts) != 0 || len(rec.stops) != 0 {
		t.Fatalf("starts %v stops %v, want none", rec.starts, rec.stops)
	}
	got := map[string]string{}
	for _, ref := range refusals.List() {
		if ref.Scope == "backend_start" {
			got[ref.Target] = ref.Reason
		}
	}
	for backend, token := range map[string]string{"vllm:b": "gpu_device_refused", "vllm:c": "gpu_device_busy", "ollama:x": "backend_lane_refused"} {
		if !hasToken(got[backend], token) {
			t.Errorf("%s refusal = %q, want leading %s", backend, got[backend], token)
		}
	}
	if got["vllm"] != "" {
		t.Errorf("the default lane was refused: %q", got["vllm"])
	}
	// Once lane b is unplaced its refusal goes.
	clearUnplacedVllmRefusals([]placement{def})
	for _, ref := range refusals.List() {
		if ref.Scope == "backend_start" && strings.HasPrefix(ref.Target, "vllm:") {
			t.Errorf("the refusal of unplaced %s stands", ref.Target)
		}
	}
}

// Nothing probes the node's cards unless a placement names them.
func TestTheCardListIsReadOnlyWhenAPlacementNamesCards(t *testing.T) {
	var rec laneRec
	r := laneFixture(t, &rec)
	asked := 0
	r.gpuCards = func() ([]hardware.GPUCard, error) { asked++; return twoCards(), nil }
	tk := laneTick(r, context.Background(), []placement{vllmP("vllm", nil, ""), {Backend: "ollama", Model: "m", DesiredState: "running"}})
	if asked != 0 || len(tk.laneRefused) != 0 {
		t.Fatalf("cards probed %d times for placements that name none (refused %v)", asked, tk.laneRefused)
	}
	laneTick(r, context.Background(), []placement{vllmP("vllm:b", []string{cardA}, "")})
	if asked != 1 {
		t.Fatalf("cards probed %d times, want 1", asked)
	}
}

// The visibility keys are the node's: never on the placement env allow-list.
func TestDeviceVisibilityKeysAreNotOnTheAllowList(t *testing.T) {
	for _, k := range []string{"CUDA_VISIBLE_DEVICES", "NVIDIA_VISIBLE_DEVICES", "NVIDIA_DRIVER_CAPABILITIES", "NVIDIA_REQUIRE_CUDA", "CUDA_DEVICE_ORDER", "GPU_DEVICES", "GPU_DEVICE_IDS"} {
		if placementEnvAllowed(k) {
			t.Errorf("%s is on the placement env allow-list", k)
		}
	}
	p := placement{Backend: "vllm:b", Env: map[string]string{
		"CUDA_VISIBLE_DEVICES": "0", "NVIDIA_VISIBLE_DEVICES": "all", "GPU_MEMORY_UTILIZATION": "0.4",
	}}
	got := buildPlacementEnv(p)
	if _, ok := got["CUDA_VISIBLE_DEVICES"]; ok {
		t.Error("buildPlacementEnv passed CUDA_VISIBLE_DEVICES")
	}
	if _, ok := got["NVIDIA_VISIBLE_DEVICES"]; ok {
		t.Error("buildPlacementEnv passed NVIDIA_VISIBLE_DEVICES")
	}
	if got["GPU_MEMORY_UTILIZATION"] != "0.4" {
		t.Error("GPU_MEMORY_UTILIZATION is not passed")
	}
}

// Slots, GPU placements and the prefetch carry each lane under its full key.
func TestSlotsAndPlacementsCarryTheFullKey(t *testing.T) {
	def := withEnv(vllmP("vllm", nil, ""), "VLLM_MAX_NUM_SEQS", "4")
	b := withEnv(vllmP("vllm:b", []string{cardA}, ""), "VLLM_MAX_NUM_SEQS", "8")
	got := backendSlots([]placement{def, b})
	if !reflect.DeepEqual(got, map[string]int{"vllm": 4, "vllm:b": 8}) {
		t.Fatalf("slots = %v", got)
	}
	var keys []string
	for _, g := range gpuPlacements([]placement{def, b}) {
		keys = append(keys, g.Backend)
	}
	if !reflect.DeepEqual(keys, []string{"vllm", "vllm:b"}) {
		t.Fatalf("gpu placements = %v", keys)
	}
	if got := withoutRefused([]placement{def, b}, map[string]string{"vllm:b": "x"}); len(got) != 1 || got[0].Backend != "vllm" {
		t.Fatalf("withoutRefused = %v", names(got))
	}
}

// A lane tombstone names a backend KEY; ownership is the exact derived
// container name plus the agent's labels, never a prefix, and the default
// lane's container is never the one reaped for a lane (or the reverse).
func TestReapingALaneByItsExactName(t *testing.T) {
	def, lane := owned("vllm", beforeUnix), owned("vllm:b", beforeUnix)
	if def.Name != "noo-vllm" || lane.Name != "noo-vllm-b" {
		t.Fatalf("names %q %q", def.Name, lane.Name)
	}
	tb := tomb("vllm:b", "chat")
	acts, orphans := plan(goodDesired(tb), []unplacedTombstone{tb}, def, lane)
	if len(acts) != 1 || acts[0].backend != "vllm:b" || acts[0].container != "noo-vllm-b" {
		t.Fatalf("acts %+v, want the lane alone", acts)
	}
	// The lane is tombstoned, so it is no orphan; the default lane has no
	// placement and no tombstone, so it is reported and never reaped.
	if len(orphans) != 1 || orphans[0].Backend != "vllm" {
		t.Fatalf("orphans %+v, want only the default lane reported", orphans)
	}
	// The default lane's tombstone leaves the lane running.
	td := tomb("vllm", "chat")
	acts, _ = plan(goodDesired(td), []unplacedTombstone{td}, def, lane)
	if len(acts) != 1 || acts[0].backend != "vllm" || acts[0].container != "noo-vllm" {
		t.Fatalf("acts %+v, want the default lane alone", acts)
	}
	// A look-alike: right name, no labels / another key's labels; wrong name, right labels.
	bare := dockerpkg.ManagedContainer{Name: "noo-vllm-b", Created: beforeUnix, Labels: map[string]string{"noo.managed-by": "node-agent-go"}}
	other := owned("vllm:b", beforeUnix)
	other.Labels["noo.backend"] = "vllm:c"
	renamed := owned("vllm:b", beforeUnix)
	renamed.Name = "noo-vllm-b-extra"
	for name, c := range map[string]dockerpkg.ManagedContainer{"unlabelled": bare, "another key's label": other, "renamed": renamed} {
		if acts, _ := plan(goodDesired(tb), []unplacedTombstone{tb}, c); len(acts) != 0 {
			t.Errorf("%s look-alike reaped: %+v", name, acts)
		}
	}
	// A placement of the lane keeps it.
	d := goodDesired(tb)
	d.Placements = []placement{{Backend: "vllm:b", DesiredState: "stopped"}}
	if acts, _ := plan(d, []unplacedTombstone{tb}, lane); len(acts) != 0 {
		t.Errorf("a placed lane was reaped: %+v", acts)
	}
}

// What runs keeps its cards: the NEW arrival is refused, whichever way round.
func TestARunningEngineKeepsItsCardsAndTheNewArrivalIsRefused(t *testing.T) {
	// A default vllm with GPU_COUNT=2 runs (a refusal would apply to it today
	// under the unpinned-multi-GPU rule); a pinned lane arrives later.
	def := withEnv(vllmP("vllm", nil, ""), "GPU_COUNT", "2")
	lane := vllmP("vllm:b", []string{cardB}, "")
	got := laneRefusals([]placement{def, lane}, laneFacts{cards: twoCards(), incumbent: running("vllm")})
	if got["vllm"] != "" || !hasToken(got["vllm:b"], "gpu_device_busy") {
		t.Fatalf("refusals %v: want the running default kept and the new lane refused", got)
	}
	// The same rows with nothing running: the unpinned multi-GPU placement is the one refused.
	got = laneRefusals([]placement{def, lane}, laneFacts{cards: twoCards()})
	if !hasToken(got["vllm"], "gpu_device_busy") || got["vllm:b"] != "" {
		t.Fatalf("refusals %v: want the cold-start rule unchanged", got)
	}
	// A running pinned lane keeps its card against a default that now shares it.
	b := vllmP("vllm:b", []string{cardA}, "")
	got = laneRefusals([]placement{vllmP("vllm", nil, ""), b}, laneFacts{cards: twoCards(), incumbent: running("vllm:b")})
	if got["vllm:b"] != "" || !hasToken(got["vllm"], "gpu_device_busy") {
		t.Fatalf("refusals %v: want the running lane kept and the new default refused", got)
	}
	// A transient card-list error refuses starts, never what runs.
	got = laneRefusals([]placement{b, vllmP("vllm:c", []string{cardB}, "")}, laneFacts{cardsErr: errors.New("timeout"), incumbent: running("vllm:b")})
	if got["vllm:b"] != "" || !hasToken(got["vllm:c"], "gpu_device_refused") {
		t.Fatalf("refusals %v: want only the start refused during a probe error", got)
	}
}

// A refused placement that still runs keeps its declared slots and its place
// in the yield's placement list; a refused one that does not run loses both.
func TestARefusedPlacementThatStillRunsKeepsYieldAndSlots(t *testing.T) {
	def, b := withEnv(vllmP("vllm", nil, ""), "VLLM_MAX_NUM_SEQS", "4"), withEnv(vllmP("vllm:b", []string{cardC}, ""), "VLLM_MAX_NUM_SEQS", "8")
	refused := map[string]string{"vllm": "x", "vllm:b": "y"}
	got := withoutRefusedUnlessRunning([]placement{def, b}, refused, map[string]string{"vllm": "m"})
	if len(got) != 1 || got[0].Backend != "vllm" {
		t.Fatalf("kept %v, want only the one that runs", names(got))
	}
}

// Both states end to end: a hold then a release resumes the running engine
// with its slots.
func TestAHeldRunningEngineIsKeptAcrossARefusalPass(t *testing.T) {
	// default GPU_COUNT=2 runs; a pinned lane arrives: the lane is refused,
	// the default still publishes its placement and slots.
	var rec laneRec
	r := laneFixture(t, &rec)
	def := withEnv(withEnv(vllmP("vllm", nil, ""), "GPU_COUNT", "2"), "VLLM_MAX_NUM_SEQS", "6")
	lane := vllmP("vllm:b", []string{cardB}, "")
	tk := laneTick(r, context.Background(), []placement{def, lane}, def)
	if tk.laneRefused["vllm"] != "" || !hasToken(tk.laneRefused["vllm:b"], "gpu_device_busy") {
		t.Fatalf("refused %v", tk.laneRefused)
	}
	kept := withoutRefusedUnlessRunning(tk.effective, tk.laneRefused, tk.running)
	if got := backendSlots(kept); got["vllm"] != 6 {
		t.Fatalf("slots %v: the running default lost its declared slots", got)
	}
	if got := gpuPlacements(kept); len(got) != 1 || got[0].Backend != "vllm" {
		t.Fatalf("yield placements %v", got)
	}
	// A pinned engine runs and the card probe errors for one pass.
	pin := withEnv(vllmP("vllm:b", []string{cardA}, ""), "VLLM_MAX_NUM_SEQS", "3")
	r.gpuCards = func() ([]hardware.GPUCard, error) { return nil, errors.New("timeout") }
	tk = laneTick(r, context.Background(), []placement{pin}, pin)
	if tk.laneRefused["vllm:b"] != "" {
		t.Fatalf("a running pinned engine was refused on a probe error: %v", tk.laneRefused)
	}
	converge(r, tk, pin)
	if len(rec.starts) != 0 || len(rec.stops) != 0 {
		t.Fatalf("starts %v stops %v", rec.starts, rec.stops)
	}
	if got := backendSlots(withoutRefusedUnlessRunning(tk.effective, tk.laneRefused, tk.running)); got["vllm:b"] != 3 {
		t.Fatalf("slots %v", got)
	}
}

type yieldProbe struct{}

func (yieldProbe) Read(context.Context) gpuyield.Reading {
	return gpuyield.Reading{Measured: true, TotalMB: 16384, UsedMB: 0}
}

type yieldDocker struct {
	ctrs   []dockerpkg.GPUBackend
	starts []string
}

func (d *yieldDocker) GPUBackendContainers(context.Context) ([]dockerpkg.GPUBackend, error) {
	return append([]dockerpkg.GPUBackend(nil), d.ctrs...), nil
}
func (d *yieldDocker) NoomeshContainers(context.Context) ([]dockerpkg.NoomeshContainer, error) {
	var out []dockerpkg.NoomeshContainer
	for _, c := range d.ctrs {
		out = append(out, dockerpkg.NoomeshContainer{ID: c.ID, Name: c.Name, Running: c.Running, GPU: true})
	}
	return out, nil
}
func (d *yieldDocker) StopContainerGraceful(_ context.Context, id string, _ int) error {
	for i := range d.ctrs {
		if d.ctrs[i].ID == id {
			d.ctrs[i].Running = false
		}
	}
	return nil
}
func (d *yieldDocker) StartContainer(_ context.Context, id string) error {
	d.starts = append(d.starts, id)
	for i := range d.ctrs {
		if d.ctrs[i].ID == id {
			d.ctrs[i].Running = true
		}
	}
	return nil
}

// A hold then a release, over the placements the reconciler publishes while a
// refusal stands: the running engine is stopped by the hold and comes back.
func TestARunningEngineUnderARefusalResumesAfterAHoldAndKeepsItsSlots(t *testing.T) {
	cases := map[string]struct {
		ps        []placement
		running   []placement
		cards     func() ([]hardware.GPUCard, error)
		key       string
		wantSlots int
		refused   bool // the placement is refused this pass (its container runs the previous spec)
	}{
		"default GPU_COUNT=2 runs, a pinned lane arrives": {
			ps:      []placement{withEnv(withEnv(vllmP("vllm", nil, ""), "GPU_COUNT", "2"), "VLLM_MAX_NUM_SEQS", "6"), vllmP("vllm:b", []string{cardB}, "")},
			running: []placement{withEnv(withEnv(vllmP("vllm", nil, ""), "GPU_COUNT", "2"), "VLLM_MAX_NUM_SEQS", "6")},
			cards:   func() ([]hardware.GPUCard, error) { return twoCards(), nil }, key: "vllm", wantSlots: 6,
		},
		"a running engine whose edited placement is now refused": {
			ps:      []placement{withEnv(vllmP("vllm:b", []string{cardC}, ""), "VLLM_MAX_NUM_SEQS", "5")},
			running: []placement{withEnv(vllmP("vllm:b", []string{cardA}, ""), "VLLM_MAX_NUM_SEQS", "5")},
			cards:   func() ([]hardware.GPUCard, error) { return twoCards(), nil }, key: "vllm:b", wantSlots: 5, refused: true,
		},
		"a pinned engine runs and the card probe errors": {
			ps:      []placement{withEnv(vllmP("vllm:b", []string{cardA}, ""), "VLLM_MAX_NUM_SEQS", "3")},
			running: []placement{withEnv(vllmP("vllm:b", []string{cardA}, ""), "VLLM_MAX_NUM_SEQS", "3")},
			cards:   func() ([]hardware.GPUCard, error) { return nil, errors.New("timeout") }, key: "vllm:b", wantSlots: 3,
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			var rec laneRec
			r := laneFixture(t, &rec)
			r.gpuCards = c.cards
			d := &yieldDocker{ctrs: []dockerpkg.GPUBackend{{Backend: c.key, ID: "id-" + c.key, Name: dockerpkg.ContainerNameFor(c.key), Running: true}}}
			ctl := gpuyield.New(gpuyield.ConfigFromEnv(func(k string) string {
				if k == "NOO_GPU_RESUME_AFTER_S" {
					return "0"
				}
				return ""
			}), yieldProbe{}, d, "")
			gpuyield.SetDefault(ctl)
			t.Cleanup(func() { gpuyield.SetDefault(nil); occupancy.SetSlots(nil) })
			tk := laneTick(r, context.Background(), c.ps, c.running...)
			if (tk.laneRefused[c.key] != "") != c.refused {
				t.Fatalf("refused = %v for %s, want refused=%v", tk.laneRefused, c.key, c.refused)
			}
			r.sizeGpuYield(context.Background(), tk)
			if _, err := ctl.Hold(context.Background(), gpuyield.HoldRequest{Reason: "lend", OperationID: "op"}); err != nil {
				t.Fatal(err)
			}
			if d.ctrs[0].Running {
				t.Fatal("the hold did not stop the engine")
			}
			// A pass while held publishes again, with the refusal still standing.
			r.sizeGpuYield(context.Background(), tk)
			ctl.Release(context.Background(), gpuyield.ReleaseRequest{OperationID: "op", Generation: 1})
			for i := 0; i < 20 && len(d.starts) == 0; i++ {
				ctl.Tick(context.Background())
			}
			if len(d.starts) != 1 || d.starts[0] != "id-"+c.key {
				t.Fatalf("starts %v: the running engine did not come back", d.starts)
			}
			if got := backendSlots(withoutRefusedUnlessRunning(tk.effective, tk.laneRefused, tk.running))[c.key]; got != c.wantSlots {
				t.Fatalf("slots for %s = %d, want %d", c.key, got, c.wantSlots)
			}
		})
	}
}

// The refusal text is exact, and a refused named lane without cards is
// recorded and never started, whatever else runs beside it.
func TestANamedLaneWithoutCardsIsRecordedAndNeverStarted(t *testing.T) {
	want := "backend_lane_refused: a named lane names its cards"
	got := laneRefusals([]placement{vllmP("vllm:b", nil, "")}, laneFacts{cards: twoCards()})
	if got["vllm:b"] != want {
		t.Fatalf("refusal = %q, want %q", got["vllm:b"], want)
	}
	var rec laneRec
	r := laneFixture(t, &rec)
	def := vllmP("vllm", []string{cardA}, "")
	bare := vllmP("vllm:b", nil, "")
	tk := laneTick(r, context.Background(), []placement{def, bare}, def)
	converge(r, tk, def, bare)
	for _, s := range rec.starts {
		if strings.Contains(s, "vllm:b") || strings.Contains(s, "vllm-b") {
			t.Fatalf("the lane without cards was started: %v", rec.starts)
		}
	}
	found := ""
	for _, ref := range refusals.List() {
		if ref.Scope == "backend_start" && ref.Target == "vllm:b" {
			found = ref.Reason
		}
	}
	if found != want {
		t.Fatalf("recorded refusal = %q, want %q", found, want)
	}
}

// A named lane whose row lost its cards and whose engine keeps running still
// holds the cards the container was started on: a new lane pinned to one of
// them is refused, one pinned to a free card is not.
func TestARefusedButRunningLaneStillHoldsItsCards(t *testing.T) {
	lost := vllmP("vllm:b", nil, "")
	onB := vllmP("vllm:c", []string{cardB}, "")
	onA := vllmP("vllm:c", []string{cardA}, "")
	facts := laneFacts{cards: twoCards(), incumbent: map[string]bool{}, runningCards: map[string][]string{"vllm:b": {cardB}}}
	got := laneRefusals([]placement{lost, onB}, facts)
	if !strings.HasPrefix(got["vllm:c"], "gpu_device_busy:") || !strings.Contains(got["vllm:c"], "vllm:b") {
		t.Fatalf("lane on the held card = %q, want gpu_device_busy naming vllm:b", got["vllm:c"])
	}
	if got["vllm:b"] == "" {
		t.Fatalf("the lane without cards must stay refused: %v", got)
	}
	if got := laneRefusals([]placement{lost, onA}, facts); got["vllm:c"] != "" {
		t.Fatalf("lane on a free card refused: %q", got["vllm:c"])
	}
	// No record of its cards: nothing is held (the pre-label behaviour).
	facts.runningCards = nil
	if got := laneRefusals([]placement{lost, onB}, facts); got["vllm:c"] != "" {
		t.Fatalf("unrecorded lane held a card: %q", got["vllm:c"])
	}
}

// The yield sizes a refused, still-running lane by the cards its container
// holds, and the label is read only when such a lane exists.
func TestARefusedRunningLaneIsSizedByItsHeldCards(t *testing.T) {
	var rec laneRec
	r := laneFixture(t, &rec)
	reads := 0
	r.deviceLabelsFn = func(context.Context) (map[string]string, error) {
		reads++
		return map[string]string{"vllm:b": cardA + "," + cardB}, nil
	}
	lost := vllmP("vllm:b", nil, "")
	tk := laneTick(r, context.Background(), []placement{lost}, lost)
	if reads != 1 || len(tk.runningCards["vllm:b"]) != 2 {
		t.Fatalf("reads=%d cards=%v", reads, tk.runningCards)
	}
	sized := withHeldCards(withoutRefusedUnlessRunning(tk.effective, tk.laneRefused, tk.running), tk.laneRefused, tk.runningCards)
	if len(sized) != 1 || sized[0].Env["GPU_COUNT"] != "2" {
		t.Fatalf("sized = %+v", sized)
	}
	// A tick with no such lane reads nothing.
	reads = 0
	def := vllmP("vllm", nil, "")
	laneTick(r, context.Background(), []placement{def}, def)
	if reads != 0 {
		t.Fatalf("label read %d times with no lane to size", reads)
	}
}
