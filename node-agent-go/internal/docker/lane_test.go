// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package docker

import (
	"context"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/moby/moby/api/types/container"

	"github.com/noomesh/noomesh/node-agent-go/internal/hardware"
)

const (
	cardA = "GPU-00000000-0000-0000-0000-00000000000a"
	cardB = "GPU-00000000-0000-0000-0000-00000000000b"
	cardC = "GPU-00000000-0000-0000-0000-00000000000c"
)

func liveCards() []hardware.GPUCard {
	return []hardware.GPUCard{
		{Index: 0, UUID: cardA, Name: "Test Card", VRAMGB: 24},
		{Index: 1, UUID: cardB, Name: "Test Card", VRAMGB: 24},
	}
}

// The default lane is what it always was: the same spec, container, door,
// alias and volume.
func TestDefaultLaneIsUnchanged(t *testing.T) {
	spec, ok := specFor("vllm")
	if !ok || !reflect.DeepEqual(spec, backendSpecs["vllm"]) {
		t.Fatal("specFor(vllm) is not backendSpecs[vllm]")
	}
	if spec.ContainerName != "noo-vllm" || ContainerNameFor("vllm") != "noo-vllm" {
		t.Errorf("default engine container = %q", spec.ContainerName)
	}
	var vols []string
	for _, v := range spec.Volumes {
		if v.Volume {
			vols = append(vols, v.Source)
		}
	}
	if !reflect.DeepEqual(vols, []string{"noo-vllm-compile-cache"}) {
		t.Errorf("default compile cache volumes = %v", vols)
	}
	door, ok := doorFor("vllm")
	if !ok || door != backendDoors["vllm"] || door.Alias != "noo-vllm" {
		t.Errorf("default door = %+v", door)
	}
	if SidecarContainerFor("vllm") != "noo-stunnel-vllm" || doorDialHost("vllm") != "noo-vllm" || DoorNetworkMode("vllm") != "container:noo-stunnel-vllm" {
		t.Errorf("default door names changed: %q %q %q", SidecarContainerFor("vllm"), doorDialHost("vllm"), DoorNetworkMode("vllm"))
	}
	if DoorTLSName("noo-vllm") != "" || DoorTLSName("noo-stunnel-vllm") != "" {
		t.Error("the default door is verified by the name it is dialled by")
	}
}

// A named lane derives every name from its lane; the default lane's are untouched.
func TestLaneNames(t *testing.T) {
	spec, ok := specFor("vllm:b")
	if !ok {
		t.Fatal("no spec for vllm:b")
	}
	if spec.ContainerName != "noo-vllm-b" || ContainerNameFor("vllm:b") != "noo-vllm-b" {
		t.Errorf("lane engine = %q", spec.ContainerName)
	}
	vols := map[string]string{}
	for _, v := range spec.Volumes {
		vols[v.Target] = v.Source
	}
	if vols[VLLMCompileCacheTarget] != "noo-vllm-compile-cache-b" {
		t.Errorf("lane compile cache = %q, want a per-lane volume", vols[VLLMCompileCacheTarget])
	}
	if vols[HFCacheTarget] != hfCacheSource {
		t.Errorf("lane HF cache = %q, want the shared one %q", vols[HFCacheTarget], hfCacheSource)
	}
	if backendSpecs["vllm"].Volumes[1].Source != VLLMCompileCacheVolume {
		t.Error("building a lane spec changed the default spec's volume")
	}
	if spec.GPUCount != backendSpecs["vllm"].GPUCount || !reflect.DeepEqual(spec.Env, backendSpecs["vllm"].Env) || !reflect.DeepEqual(spec.Command, backendSpecs["vllm"].Command) {
		t.Error("a lane runs the vllm spec: same env, command and GPU reserve")
	}
	if got := SidecarContainerFor("vllm:b"); got != "noo-door-vllm-b" {
		t.Errorf("lane door container = %q", got)
	}
	if got := DoorNetworkMode("vllm:b"); got != "container:noo-door-vllm-b" {
		t.Errorf("lane engine network mode = %q", got)
	}
	door, ok := doorFor("vllm:b")
	if !ok || door.Alias != "" || door.Sidecar != "vllm" || door.Port != 8000 || door.PlainPort != 8000 {
		t.Errorf("lane door = %+v: the vllm door without its alias", door)
	}
	if SidecarFor("vllm:b") != "vllm" || DoorPort("vllm:b") != 8000 || doorLeafService("vllm:b") != "vllm" {
		t.Error("a lane door serves the vllm service leaf on 8000")
	}
	if got := doorDialHost("vllm:b"); got != "noo-door-vllm-b" {
		t.Errorf("lane dial host = %q, want its own door name, not the alias noo-vllm", got)
	}
	if got := backendDialURL("vllm:b", nil); got != "https://noo-door-vllm-b:8000" {
		t.Errorf("lane dial URL = %q", got)
	}
	if got := backendDialURL("vllm", nil); got != "https://noo-vllm:8000" {
		t.Errorf("default dial URL = %q", got)
	}
	if DoorTLSName("noo-door-vllm-b") != "noo-vllm" || DoorTLSName("noo-door-vllm-secondary") != "" || DoorTLSName("noo-door-vllm-") != "" {
		t.Error("only a valid lane's door is verified as noo-vllm")
	}
	if BackendPort("vllm:b") != 8000 || BackendPort("ollama:b") != 11434 || BackendPort("nope") != 0 {
		t.Error("BackendPort follows the kind")
	}
	if ServingProbeKey("noo-vllm-b") != "vllm:b" || ServingProbeKey("noo-vllm") != "vllm" || ServingProbeKey("noo-llamacpp") != "llamacpp" {
		t.Error("ServingProbeKey")
	}
}

// A door name no node workload door can take, for any add-on and workload name.
func TestLaneDoorNameCannotCollideWithAWorkloadDoor(t *testing.T) {
	names := []string{"vllm", "b", "a", "door", "vllm-b", "noo", "stunnel", "x1", "", "0", "secondary", "abcdefghijkl", "noo-door-vllm-b", "door-vllm-b"}
	lanes := []string{"a", "b", "x1", "abcdefghijkl", "0", "stunnel", "vllm"}
	for _, lane := range lanes {
		door := LaneDoorName(lane)
		if strings.HasPrefix(door, StunnelContainerPrefix) {
			t.Fatalf("lane door %q starts with %q, the prefix of every workload door", door, StunnelContainerPrefix)
		}
		for _, addon := range names {
			for _, wl := range names {
				if WorkloadDoorName(addon, wl) == door {
					t.Errorf("workload door %q equals lane door %q", WorkloadDoorName(addon, wl), door)
				}
				if !strings.HasPrefix(WorkloadDoorName(addon, wl), StunnelContainerPrefix) {
					t.Errorf("workload door %q does not start with %q", WorkloadDoorName(addon, wl), StunnelContainerPrefix)
				}
				for _, other := range []string{WorkloadContainerName(addon, wl), WorkloadNetworkName(addon, wl), LaneEngineName(lane)} {
					if other == door {
						t.Errorf("%q equals lane door %q", other, door)
					}
				}
				if WorkloadContainerName(addon, wl) == LaneEngineName(lane) {
					t.Errorf("workload container %q equals lane engine %q", WorkloadContainerName(addon, wl), LaneEngineName(lane))
				}
			}
		}
	}
}

func TestCheckBackendKey(t *testing.T) {
	for _, ok := range []string{"vllm", "vllm:b", "vllm:a1", "ollama", "llamacpp", "whatever"} {
		if err := CheckBackendKey(ok); err != nil {
			t.Errorf("CheckBackendKey(%q) = %v, want nil", ok, err)
		}
	}
	for _, bad := range []string{"ollama:b", "llamacpp:b", "reranker:x", "vllm-secondary:b", "vllm:", ":b", "vllm:B", "vllm:secondary", "vllm:b:c", "vllm:abcdefghijklm", "vllm:a-b"} {
		err := CheckBackendKey(bad)
		var lr *LaneRefusedError
		if err == nil || !strings.HasPrefix(err.Error(), "backend_lane_refused: ") || !asLaneRefused(err, &lr) {
			t.Errorf("CheckBackendKey(%q) = %v, want a backend_lane_refused refusal", bad, err)
		}
	}
	prev := lanesUnavailableHere
	t.Cleanup(func() { lanesUnavailableHere = prev })
	lanesUnavailableHere = func() bool { return true }
	err := CheckBackendKey("vllm:b")
	if err == nil || !strings.Contains(err.Error(), "macOS") || !strings.HasPrefix(err.Error(), "backend_lane_refused: ") {
		t.Errorf("a lane on macOS = %v, want a clear macOS refusal", err)
	}
	if CheckBackendKey("vllm") != nil {
		t.Error("the default lane is available on macOS as before")
	}
	// The start itself refuses, before docker is touched.
	if err := (&Client{}).StartBackendSDK(context.Background(), "ollama:b", "m", 0, StartOverrides{}); err == nil || !strings.HasPrefix(err.Error(), "backend_lane_refused: ") {
		t.Errorf("StartBackendSDK(ollama:b) = %v", err)
	}
	lanesUnavailableHere = func() bool { return false }
	if err := (&Client{}).StartBackendSDK(context.Background(), "vllm:", "m", 0, StartOverrides{}); err == nil || !strings.HasPrefix(err.Error(), "backend_lane_refused: ") {
		t.Errorf("StartBackendSDK(vllm:) = %v", err)
	}
}

func asLaneRefused(err error, target **LaneRefusedError) bool {
	lr, ok := err.(*LaneRefusedError)
	*target = lr
	return ok
}

func summary(name string, labels map[string]string) container.Summary {
	return container.Summary{ID: name + "-id", Names: []string{"/" + name}, Labels: labels}
}

var ownLabels = func(key string) map[string]string {
	return map[string]string{"noo.managed-by": "node-agent-go", "noo.backend": key}
}

// A lane engine is recognised by its exact derived name AND the agent's
// labels, never by a name prefix.
func TestRecognitionNeedsTheNameAndTheLabels(t *testing.T) {
	cases := []struct {
		name string
		ctr  container.Summary
		want string
	}{
		{"default by exact name", summary("noo-vllm", nil), "vllm"},
		{"secondary by exact name", summary("noo-vllm-secondary", nil), "vllm-secondary"},
		{"lane with labels", summary("noo-vllm-b", ownLabels("vllm:b")), "vllm:b"},
		{"look-alike with no labels", summary("noo-vllm-x", nil), ""},
		{"look-alike with another's managed-by", summary("noo-vllm-b", map[string]string{"noo.managed-by": "agent", "noo.backend": "vllm:b"}), ""},
		{"label names another key", summary("noo-vllm-b", ownLabels("vllm:c")), ""},
		{"label names the default key", summary("noo-vllm-b", ownLabels("vllm")), ""},
		{"a compose service", summary("noo-vllm-b", map[string]string{"noo.managed-by": "node-agent-go", "noo.backend": "vllm:b", "com.docker.compose.service": "vllm"}), ""},
		{"a name that is not a lane", summary("noo-vllm-B", ownLabels("vllm:B")), ""},
		{"too long a lane", summary("noo-vllm-abcdefghijklm", ownLabels("vllm:abcdefghijklm")), ""},
		{"a prefix match", summary("noo-vllm-b-extra", ownLabels("vllm:b")), ""},
		{"the lane's door is no engine", summary("noo-door-vllm-b", ownLabels("vllm:b")), ""},
		{"no names", container.Summary{ID: "x"}, ""},
	}
	for _, c := range cases {
		if got := backendKeyOf(c.ctr); got != c.want {
			t.Errorf("%s: backendKeyOf = %q, want %q", c.name, got, c.want)
		}
	}
	doorLabels := func(key string) map[string]string {
		return map[string]string{"noo.managed-by": "node-agent-go", SidecarLabel: key}
	}
	doors := []struct {
		name string
		ctr  container.Summary
		want string
	}{
		{"default door", summary("noo-stunnel-vllm", nil), "vllm"},
		{"lane door", summary("noo-door-vllm-b", doorLabels("vllm:b")), "vllm:b"},
		{"look-alike door", summary("noo-door-vllm-x", nil), ""},
		{"door for another key", summary("noo-door-vllm-b", doorLabels("vllm:c")), ""},
		{"a workload door", summary("noo-stunnel-vllm-b", doorLabels("vllm:b")), ""},
	}
	for _, c := range doors {
		if got := sidecarBackendOf(c.ctr); got != c.want {
			t.Errorf("%s: sidecarBackendOf = %q, want %q", c.name, got, c.want)
		}
	}
}

// RunningBackends, the labels and the floating-image read carry each lane
// under its full key; a look-alike is neither adopted nor reported, and the
// lane's model is never written under the default key.
func TestReportingKeysEachLaneByItsFullKey(t *testing.T) {
	d := &listFakeDaemon{
		listStatus: 200,
		listBody: `[
 {"Id":"aaa","Names":["/noo-vllm"],"Image":"vllm/vllm-openai:v0.25.0","Labels":{"noo.spec.hash":"h-default"}},
 {"Id":"bbb","Names":["/noo-vllm-b"],"Image":"vllm/vllm-openai:v0.25.0","Labels":{"noo.managed-by":"node-agent-go","noo.backend":"vllm:b","noo.spec.hash":"h-b"}},
 {"Id":"ccc","Names":["/noo-vllm-x"],"Image":"vllm/vllm-openai:v0.25.0","Labels":{}},
 {"Id":"ddd","Names":["/noo-door-vllm-b"],"Image":"noomesh/stunnel:v1","Labels":{"noo.managed-by":"node-agent-go","noo.sidecar-for":"vllm:b"}}
]`,
		inspectBody: map[string]string{
			"aaa": `{"Id":"aaa","Config":{"Env":["MODEL_NAME=org/default-model"]}}`,
			"bbb": `{"Id":"bbb","Config":{"Env":["MODEL_NAME=org/lane-model"]}}`,
			"ccc": `{"Id":"ccc","Config":{"Env":["MODEL_NAME=org/look-alike"]}}`,
		},
	}
	c := newFakeDaemon(t, d)
	got, err := c.RunningBackends(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"vllm": "org/default-model", "vllm:b": "org/lane-model"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("RunningBackends = %v, want %v", got, want)
	}
	for _, call := range d.seen() {
		if strings.Contains(call, "/ccc/") || strings.Contains(call, "/ddd/") {
			t.Errorf("a look-alike or a door was inspected: %s", call)
		}
	}
	labels, err := c.BackendLabels(t.Context(), SpecHashLabel)
	if err != nil || !reflect.DeepEqual(labels, map[string]string{"vllm": "h-default", "vllm:b": "h-b"}) {
		t.Fatalf("BackendLabels = %v, %v", labels, err)
	}
	floating, err := c.FloatingBackendImages(t.Context())
	if err != nil || len(floating) != 0 {
		t.Fatalf("FloatingBackendImages = %v, %v (the pinned tag does not float)", floating, err)
	}
}

// A lane's door has the shape of the default door: the same service leaf, verify
// = 2 and pinned callers, the engine on loopback in the door's namespace, no
// bridge alias and no published port on Linux.
func TestTheLaneDoorHasTheDefaultDoorsShapeWithoutItsAlias(t *testing.T) {
	if LoopbackDoorPublish() {
		t.Skip("macOS refuses lanes")
	}
	prev := doorSelfName
	doorSelfName = func() (string, error) { return "node-a", nil }
	t.Cleanup(func() { doorSelfName = prev })
	t.Setenv("NOO_PKI_DIR", t.TempDir())

	f := &fakeDaemon{containers: map[string]map[string]any{}}
	c := f.client(t)
	if err := c.startSidecar(context.Background(), "vllm:b", "noomesh/stunnel:latest", "noo-cluster", 8000); err != nil {
		t.Fatal(err)
	}
	if err := c.startSidecar(context.Background(), "vllm", "noomesh/stunnel:latest", "noo-cluster", 8000); err != nil {
		t.Fatal(err)
	}
	lane, def := f.created[0], f.created[1]
	if lane["Name"] != "noo-door-vllm-b" {
		t.Fatalf("lane door name = %v", lane["Name"])
	}
	body := func(req map[string]any) (conf string, labels map[string]any, aliases []any, hostCfg map[string]any) {
		env, _ := req["Env"].([]any)
		for _, e := range env {
			if s, _ := e.(string); strings.HasPrefix(s, "STUNNEL_CONF=") {
				conf = s
			}
		}
		labels, _ = req["Labels"].(map[string]any)
		nc, _ := req["NetworkingConfig"].(map[string]any)
		eps, _ := nc["EndpointsConfig"].(map[string]any)
		ep, _ := eps["noo-cluster"].(map[string]any)
		aliases, _ = ep["Aliases"].([]any)
		hostCfg, _ = req["HostConfig"].(map[string]any)
		return
	}
	laneConf, laneLabels, laneAliases, laneHost := body(lane)
	defConf, _, defAliases, _ := body(def)
	if len(laneAliases) != 0 {
		t.Errorf("the lane door took aliases %v: Docker DNS would spread callers of noo-vllm across doors", laneAliases)
	}
	if len(defAliases) != 1 || defAliases[0] != "noo-vllm" {
		t.Errorf("the default door's aliases = %v", defAliases)
	}
	for _, needle := range []string{"accept = noo-door-vllm-b:8000", "connect = 127.0.0.1:8000", "cert = /tls/services/vllm/service.crt", "verify = 2", "checkHost = node-a", "checkHost = gateway", "checkHost = worker"} {
		if !strings.Contains(laneConf, needle) {
			t.Errorf("lane door conf lacks %q:\n%s", needle, laneConf)
		}
	}
	// Same pinned callers as the default door, line for line.
	pins := func(conf string) []string {
		var out []string
		for _, l := range strings.Split(conf, "\n") {
			if strings.HasPrefix(l, "checkHost") || strings.HasPrefix(l, "verify") || strings.HasPrefix(l, "CAfile") {
				out = append(out, l)
			}
		}
		return out
	}
	if !reflect.DeepEqual(pins(laneConf), pins(defConf)) {
		t.Errorf("lane door pins %v differ from the default door's %v", pins(laneConf), pins(defConf))
	}
	if laneLabels["noo.sidecar-for"] != "vllm:b" || laneLabels["noo.managed-by"] != "node-agent-go" {
		t.Errorf("lane door labels = %v", laneLabels)
	}
	if pb, _ := laneHost["PortBindings"].(map[string]any); len(pb) != 0 {
		t.Errorf("the lane door publishes ports on Linux: %v", pb)
	}
}

// --- devices ---------------------------------------------------------

func TestValidateGPUDevices(t *testing.T) {
	live := liveCards()
	if err := ValidateGPUDevices(nil, nil); err != nil {
		t.Errorf("no list is no refusal: %v", err)
	}
	if err := ValidateGPUDevices([]string{cardA, cardB}, live); err != nil {
		t.Errorf("known cards refused: %v", err)
	}
	cases := map[string][]string{
		"unknown":    {cardC},
		"one of two": {cardA, cardC},
		"duplicate":  {cardA, cardA},
		"empty":      {cardA, " "},
	}
	for name, ids := range cases {
		err := ValidateGPUDevices(ids, live)
		if err == nil || !strings.HasPrefix(err.Error(), "gpu_device_refused: ") {
			t.Errorf("%s: %v, want a gpu_device_refused refusal", name, err)
		}
	}
	// Never the gateway's word: with no live list nothing can be named.
	if err := ValidateGPUDevices([]string{cardA}, nil); err == nil || !strings.HasPrefix(err.Error(), "gpu_device_refused: ") {
		t.Errorf("a node that cannot list its cards accepted a UUID: %v", err)
	}
}

func TestDeviceRequestNamesTheCardsByUUID(t *testing.T) {
	reqs := gpuDeviceRequestsFor([]string{cardB, cardA})
	if len(reqs) != 1 || reqs[0].Driver != "nvidia" || reqs[0].Count != 0 || !reflect.DeepEqual(reqs[0].DeviceIDs, []string{cardB, cardA}) {
		t.Fatalf("device request = %+v, want DeviceIDs [b a] and no Count", reqs)
	}
	if reqs[0].Capabilities[0][0] != "gpu" {
		t.Errorf("capabilities = %v", reqs[0].Capabilities)
	}
	// Without a list it is today's count request.
	if r := gpuDeviceRequests("2"); r[0].Count != 2 || len(r[0].DeviceIDs) != 0 {
		t.Errorf("count request = %+v", r)
	}
}

// Tensor parallelism and the GPU count follow the list; a placement env that
// disagrees is refused the way a GPU_COUNT mismatch is.
func TestDeviceCountsFollowTheList(t *testing.T) {
	if err := checkVLLMDeviceCounts(2, nil); err != nil {
		t.Errorf("no env, no mismatch: %v", err)
	}
	if err := checkVLLMDeviceCounts(2, map[string]string{"GPU_COUNT": "2", "TENSOR_PARALLEL_SIZE": "2"}); err != nil {
		t.Errorf("agreeing env refused: %v", err)
	}
	for name, env := range map[string]map[string]string{
		"gpu count":       {"GPU_COUNT": "1"},
		"tensor parallel": {"TENSOR_PARALLEL_SIZE": "4"},
		"not a number":    {"GPU_COUNT": "two"},
	} {
		err := checkVLLMDeviceCounts(2, env)
		var ce *vllmGPUCountError
		if err == nil || !strings.HasPrefix(err.Error(), "gpu_count_refused: ") || !asCountErr(err, &ce) {
			t.Errorf("%s: %v, want a gpu_count_refused refusal", name, err)
		}
	}
	env := map[string]string{"TENSOR_PARALLEL_SIZE": "9", "GPU_COUNT": "9", "CUDA_VISIBLE_DEVICES": "3", "NVIDIA_VISIBLE_DEVICES": "all"}
	assertVLLMDeviceEnv(env, []string{cardA, cardB})
	if env["TENSOR_PARALLEL_SIZE"] != "2" || env["GPU_COUNT"] != "2" || env["NVIDIA_VISIBLE_DEVICES"] != cardA+","+cardB {
		t.Errorf("env after the assert = %v", env)
	}
	if _, set := env["CUDA_VISIBLE_DEVICES"]; set {
		t.Error("CUDA_VISIBLE_DEVICES survived the assert")
	}
}

func asCountErr(err error, target **vllmGPUCountError) bool {
	ce, ok := err.(*vllmGPUCountError)
	*target = ce
	return ok
}

// Every refusal a pinned start has before docker is asked, with its token.
func TestPinnedStartRefusals(t *testing.T) {
	prev := probeGPUCards
	t.Cleanup(func() {
		probeGPUCards = prev
		liveCardsKnown = false
	})
	liveCardsKnown = false
	probeGPUCards = func() ([]hardware.GPUCard, error) { return liveCards(), nil }
	c := &Client{}
	ctx := context.Background()
	for name, tc := range map[string]struct {
		backend string
		o       StartOverrides
	}{
		"not vllm":     {"llamacpp", StartOverrides{GPUDevices: []string{cardA}}},
		"cpu target":   {"vllm:b", StartOverrides{GPUDevices: []string{cardA}, Target: "cpu"}},
		"count":        {"vllm:b", StartOverrides{GPUDevices: []string{cardA}, ExtraEnv: map[string]string{"GPU_COUNT": "2"}}},
		"unknown card": {"vllm:b", StartOverrides{GPUDevices: []string{cardC}}},
		"duplicate":    {"vllm:b", StartOverrides{GPUDevices: []string{cardA, cardA}}},
		"tp mismatch":  {"vllm", StartOverrides{GPUDevices: []string{cardA, cardB}, ExtraEnv: map[string]string{"TENSOR_PARALLEL_SIZE": "1"}}},
	} {
		err := c.checkPinnedDevices(ctx, tc.backend, tc.o)
		if err == nil || !(strings.HasPrefix(err.Error(), "gpu_device_refused: ") || strings.HasPrefix(err.Error(), "gpu_count_refused: ")) {
			t.Errorf("%s: %v, want a leading gpu_device_refused or gpu_count_refused token", name, err)
		}
	}
	// A card list that cannot be read refuses; it never lets a UUID through.
	liveCardsKnown = false
	probeGPUCards = func() ([]hardware.GPUCard, error) { return nil, context.DeadlineExceeded }
	if err := c.checkPinnedDevices(ctx, "vllm:b", StartOverrides{GPUDevices: []string{cardA}}); err == nil || !strings.HasPrefix(err.Error(), "gpu_device_refused: ") {
		t.Errorf("unreadable card list: %v", err)
	}
}

// StartBackendSDK asks for the pinned cards by name, asserts their visibility
// after every env override, and never reaches the container for a refusal.
func TestStartBackendWiresTheDevices(t *testing.T) {
	src := readSource(t, "backends.go")
	start := strings.Index(src, "func (c *Client) StartBackendSDK(")
	end := strings.Index(src, "func (c *Client) StopBackendSDK(")
	if start < 0 || end < start {
		t.Fatal("StartBackendSDK not found")
	}
	fn := src[start:end]
	order := []string{
		"CheckBackendKey(backend)",
		"c.checkPinnedDevices(ctx, backend, overrides)",
		"ensureImageFn(ctx, c, img)",
		"envOverrides[k] = v",
		"applyTarget(backend",
		"assertVLLMDeviceEnv(envOverrides, overrides.GPUDevices)",
		"buildEnvList(spec.Env, envOverrides)",
		"gpuDeviceRequestsFor(overrides.GPUDevices)",
		"c.docker.ContainerStop(ctx, spec.ContainerName",
	}
	last := -1
	for _, needle := range order {
		i := strings.Index(fn, needle)
		if i < 0 {
			t.Fatalf("StartBackendSDK lacks %q", needle)
		}
		if i < last {
			t.Errorf("%q comes before an earlier step of the order %v", needle, order)
		}
		last = i
	}
	if !strings.Contains(fn, "len(overrides.GPUDevices) == 0 {\n\t\tr, err := applyVLLMGPUAsk") {
		t.Error("a pinned start still reads GPU_COUNT through applyVLLMGPUAsk")
	}
}

// The placement env allow-list is not where device visibility comes from. (The
// reconcile package pins the list itself; this one pins what the agent asserts.)
func TestVisibilityEnvIsNotAPlacementKnob(t *testing.T) {
	for _, k := range []string{"NVIDIA_VISIBLE_DEVICES", "CUDA_VISIBLE_DEVICES"} {
		if IsTelemetrySwitch(k) {
			t.Errorf("%s is a telemetry switch?", k)
		}
	}
	if _, ok := vllmDeviceEnv([]string{cardA})["CUDA_VISIBLE_DEVICES"]; ok {
		t.Error("the agent sets CUDA_VISIBLE_DEVICES")
	}
}

func readSource(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The GPU yield's container list names each lane by its full key, so a
// node-wide hold reaches every lane's container and no look-alike.
func TestGPUBackendContainersListsEachLaneByItsKey(t *testing.T) {
	gpu := `"HostConfig":{"DeviceRequests":[{"Driver":"nvidia","Capabilities":[["gpu"]],"DeviceIDs":["` + cardA + `"]}]},"State":{"Running":true}`
	d := &listFakeDaemon{
		listStatus: 200,
		listBody: `[
 {"Id":"aaa","Names":["/noo-vllm"],"Labels":{}},
 {"Id":"bbb","Names":["/noo-vllm-b"],"Labels":{"noo.managed-by":"node-agent-go","noo.backend":"vllm:b"}},
 {"Id":"ccc","Names":["/noo-vllm-x"],"Labels":{}},
 {"Id":"ddd","Names":["/noo-door-vllm-b"],"Labels":{"noo.managed-by":"node-agent-go","noo.sidecar-for":"vllm:b"}}
]`,
		inspectBody: map[string]string{
			"aaa": `{"Id":"aaa","Config":{},` + gpu + `}`,
			"bbb": `{"Id":"bbb","Config":{},` + gpu + `}`,
			"ccc": `{"Id":"ccc","Config":{},` + gpu + `}`,
			"ddd": `{"Id":"ddd","Config":{},"HostConfig":{},"State":{"Running":true}}`,
		},
	}
	c := newFakeDaemon(t, d)
	got, err := c.GPUBackendContainers(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]string{}
	for _, b := range got {
		keys[b.Backend] = b.Name
	}
	if !reflect.DeepEqual(keys, map[string]string{"vllm": "noo-vllm", "vllm:b": "noo-vllm-b"}) {
		t.Fatalf("GPUBackendContainers = %v", keys)
	}
}

// The declared-door read sees a lane's door beside its engine and dials it,
// and judges the engine in the door's namespace like the default lane's.
func TestDeclaredDoorsIncludeANamedLane(t *testing.T) {
	d := &listFakeDaemon{
		listStatus: 200,
		listBody: `[
 {"Id":"bbb","Names":["/noo-vllm-b"],"Labels":{"noo.managed-by":"node-agent-go","noo.backend":"vllm:b"},"HostConfig":{"NetworkMode":"container:ddd"}},
 {"Id":"ddd","Names":["/noo-door-vllm-b"],"Labels":{"noo.managed-by":"node-agent-go","noo.sidecar-for":"vllm:b"},"HostConfig":{"NetworkMode":"noo-cluster"}}
]`,
		inspectBody: map[string]string{
			"bbb": `{"Id":"bbb","Config":{"Entrypoint":["sh","-c"],"Cmd":["serve"]},"State":{"StartedAt":"2026-12-14T10:00:05Z"}}`,
			"ddd": `{"Id":"ddd","Config":{},"State":{"StartedAt":"2026-12-14T10:00:00Z"}}`,
		},
	}
	c := newFakeDaemon(t, d)
	got := c.readDeclaredTLS(t.Context())
	if got == nil || !got.known["vllm:b"] || !got.sidecars["vllm:b"] || got.known["vllm"] || len(got.stranded) != 0 {
		t.Fatalf("declared = %+v", got)
	}
	if url := backendDialURL("vllm:b", got); url != "https://noo-door-vllm-b:8000" {
		t.Errorf("a lane with a running door dials %q", url)
	}
	// A door restarted after its engine strands the lane's engine, and the
	// heal names that engine.
	d.inspectBody["ddd"] = `{"Id":"ddd","Config":{},"State":{"StartedAt":"2026-12-14T10:05:00Z"}}`
	got = c.readDeclaredTLS(t.Context())
	if got.stranded["vllm:b"] != "bbb" {
		t.Fatalf("stranded = %v, want the lane's engine", got.stranded)
	}
}
