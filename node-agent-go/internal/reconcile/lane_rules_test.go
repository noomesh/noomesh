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
	"github.com/noomesh/noomesh/node-agent-go/internal/hardware"
	"github.com/noomesh/noomesh/node-agent-go/internal/nodewl"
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
		{"unpinned single GPU beside a pinned lane", []placement{vllmP("vllm", nil, ""), vllmP("vllm:b", []string{cardA}, "")}, two, nil},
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
	tk.laneRefused = r.planLaneRefusals(ctx, tk)
	for _, p := range converged {
		tk.running[p.Backend] = p.Model
		tk.specLabels[p.Backend] = specHash(p)
	}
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
