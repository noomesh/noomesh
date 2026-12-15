// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package docker

import (
	"fmt"
	"strings"

	"github.com/moby/moby/api/types/container"

	"github.com/noomesh/noomesh/node-agent-go/internal/backendkey"
)

// vLLM lanes: several vLLM engines on one node, each in its own container
// behind its own client-certificate door, each bound to named GPU cards.
//
// A backend key is "vllm" for the default lane (every placement there is
// today) and "vllm:<lane>" for a named one (backendkey). Everything a lane
// owns derives from its lane name, by exact name, and nothing is matched by
// prefix:
//
//	engine container   noo-vllm-<lane>
//	door container     noo-door-vllm-<lane>
//	compile cache      noo-vllm-compile-cache-<lane>   (a named volume)
//
// The default lane keeps noo-vllm, noo-stunnel-vllm (alias noo-vllm) and
// noo-vllm-compile-cache exactly.
//
// The door name does not start with noo-stunnel-, the prefix of every
// compose door and of every node-workload door (WorkloadDoorName is
// noo-stunnel-<addon>-<workload>), so no add-on or workload name can make a
// workload door collide with a lane's. A lane name has no hyphen, so a lane
// engine name never equals another derived name either.
//
// The lane door serves the vllm service leaf and callers verify the name
// noo-vllm (laneDoorTLSName): no certificate is issued for a lane. The door
// does NOT take the bridge alias noo-vllm, which Docker DNS would answer with
// every door that carries it; a caller dials a lane door by its own container
// name and verifies noo-vllm.
const (
	// LaneEnginePrefix and LaneDoorPrefix start a lane's engine and door
	// container names.
	LaneEnginePrefix = "noo-vllm-"
	LaneDoorPrefix   = "noo-door-vllm-"
	// LaneCompileCachePrefix starts a lane's compile-cache volume name.
	LaneCompileCachePrefix = VLLMCompileCacheVolume + "-"
	// laneDoorTLSName is the certificate name every vLLM door is verified by.
	laneDoorTLSName = "noo-vllm"
)

// LaneRefusedError is a backend key this agent will not run: a lane of a
// kind that has none, a malformed key, or a lane on a host that cannot give
// it a door. Returned from the start so the reconciler records it like any
// other start refusal (`backend_lane_refused:` leads the text).
type LaneRefusedError struct{ Detail string }

func (e *LaneRefusedError) Error() string { return "backend_lane_refused: " + e.Detail }

// lanesUnavailableHere is true where a lane cannot have its own door: on
// macOS every door is published on the host's loopback (LoopbackDoorPublish)
// and two lanes would publish the same port. A var so tests pose as a Mac.
var lanesUnavailableHere = LoopbackDoorPublish

// CheckBackendKey refuses a backend key that names a lane this agent cannot
// run. A key with no lane is not judged here (an unknown backend is refused
// by the start as it always was).
func CheckBackendKey(key string) error {
	kind, lane, err := backendkey.Parse(key)
	if err != nil {
		return &LaneRefusedError{Detail: fmt.Sprintf("backend key %q is not <kind> or <kind>:<lane> (%v)", key, err)}
	}
	if lane == "" {
		return nil
	}
	if kind != "vllm" {
		return &LaneRefusedError{Detail: fmt.Sprintf("%q: only vllm runs in named lanes; %s has none", key, kind)}
	}
	if lanesUnavailableHere() {
		return &LaneRefusedError{Detail: fmt.Sprintf("%q: named vllm lanes are not available on macOS (every door is published on the host's loopback and two lanes would take the same port)", key)}
	}
	return nil
}

// vllmLane returns the lane of a well-formed named vllm lane key.
func vllmLane(key string) (string, bool) {
	kind, lane, err := backendkey.Parse(key)
	if err != nil || kind != "vllm" || lane == "" {
		return "", false
	}
	return lane, true
}

// LaneKey is the backend key of a named vllm lane.
func LaneKey(lane string) string { return "vllm" + backendkey.Sep + lane }

// LaneEngineName is a named lane's engine container.
func LaneEngineName(lane string) string { return LaneEnginePrefix + lane }

// LaneDoorName is a named lane's door container.
func LaneDoorName(lane string) string { return LaneDoorPrefix + lane }

// LaneCompileCacheVolume is a named lane's compile-cache volume. Concurrent
// first compiles into one volume are unverified, so a lane never shares the
// default lane's.
func LaneCompileCacheVolume(lane string) string { return LaneCompileCachePrefix + lane }

// DoorTLSName is the certificate name to verify when dialling host, when it
// is not host itself: a lane door is dialled by its container name and
// verified as noo-vllm. "" for any other host.
func DoorTLSName(host string) string {
	if lane, ok := strings.CutPrefix(host, LaneDoorPrefix); ok && backendkey.ValidLane(lane) {
		return laneDoorTLSName
	}
	return ""
}

// laneOfEngineName is the lane an engine container name derives to.
func laneOfEngineName(name string) (string, bool) {
	lane, ok := strings.CutPrefix(name, LaneEnginePrefix)
	return lane, ok && backendkey.ValidLane(lane)
}

// specFor is the container spec of a backend key: backendSpecs for a default
// key, the vllm spec with the lane's names for a named vllm lane.
func specFor(backend string) (BackendSpec, bool) {
	if lane, ok := vllmLane(backend); ok {
		return laneSpec(lane), true
	}
	s, ok := backendSpecs[backend]
	return s, ok
}

func laneSpec(lane string) BackendSpec {
	s := backendSpecs["vllm"]
	s.ContainerName = LaneEngineName(lane)
	s.Volumes = append([]VolumeMount(nil), s.Volumes...)
	for i := range s.Volumes {
		if s.Volumes[i].Volume && s.Volumes[i].Source == VLLMCompileCacheVolume {
			s.Volumes[i].Source = LaneCompileCacheVolume(lane)
		}
	}
	return s
}

// doorFor is the door table entry of a backend key. A lane's is vllm's
// without its bridge alias.
func doorFor(backend string) (backendDoor, bool) {
	if _, ok := vllmLane(backend); ok {
		d := backendDoors["vllm"]
		d.Alias = ""
		return d, true
	}
	d, ok := backendDoors[backend]
	return d, ok
}

// doorKey is the key a per-kind table (door pins) is looked up by.
func doorKey(backend string) string {
	if _, ok := vllmLane(backend); ok {
		return "vllm"
	}
	return backend
}

// BackendPort is the default port of a backend key's kind (0 when the kind
// has none): a lane serves on its kind's port inside its own door.
func BackendPort(backend string) int { return BackendPorts[backendkey.KindOf(backend)] }

// ServingProbeKey is the backend key a GPU container name is probed as: the
// name `noo-<backend>` of a default engine, the lane key of a lane engine.
func ServingProbeKey(containerName string) string {
	if lane, ok := laneOfEngineName(containerName); ok {
		return LaneKey(lane)
	}
	return strings.TrimPrefix(containerName, "noo-")
}

// backendKeyOf is the backend key a listed container runs as, "" for any
// that is not one of this agent's. A default backend is recognised by its
// exact name (backendKeyFromName). A lane engine only by BOTH its exact
// derived name AND the agent's own labels (noo.managed-by and noo.backend
// carrying the full key): a container that merely looks like one
// (`noo-vllm-x` without the labels) is not adopted, stopped or reported.
func backendKeyOf(ctr container.Summary) string {
	if len(ctr.Names) == 0 {
		return ""
	}
	name := strings.TrimPrefix(ctr.Names[0], "/")
	if key := backendKeyFromName(name); key != "" {
		return key
	}
	lane, ok := laneOfEngineName(name)
	if !ok {
		return ""
	}
	key := LaneKey(lane)
	if ctr.Labels[LabelManagedBy] != managedByAgent || ctr.Labels[BackendLabel] != key || ctr.Labels[composeServiceLabel] != "" {
		return ""
	}
	return key
}

// sidecarBackendOf is the backend key the door container ctr fronts: a
// default door by its exact name (sidecarBackend), a lane door by its exact
// derived name and the agent's labels.
func sidecarBackendOf(ctr container.Summary) string {
	if len(ctr.Names) == 0 {
		return ""
	}
	name := strings.TrimPrefix(ctr.Names[0], "/")
	if b := sidecarBackend(name); b != "" {
		return b
	}
	lane, ok := strings.CutPrefix(name, LaneDoorPrefix)
	if !ok || !backendkey.ValidLane(lane) {
		return ""
	}
	key := LaneKey(lane)
	if ctr.Labels[LabelManagedBy] != managedByAgent || ctr.Labels[SidecarLabel] != key {
		return ""
	}
	return key
}
