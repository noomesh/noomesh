// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package heartbeat

import (
	"runtime"
	"time"

	"github.com/noomesh/noomesh/node-agent-go/internal/auth"
	"github.com/noomesh/noomesh/node-agent-go/internal/backendleaves"
	"github.com/noomesh/noomesh/node-agent-go/internal/backendreap"
	"github.com/noomesh/noomesh/node-agent-go/internal/hardware"
	"github.com/noomesh/noomesh/node-agent-go/internal/imagesource"
	"github.com/noomesh/noomesh/node-agent-go/internal/modelpresence"
	"github.com/noomesh/noomesh/node-agent-go/internal/refusals"
	"github.com/noomesh/noomesh/node-agent-go/internal/version"
)

// payloadSection adds one named group of fields to a heartbeat or
// registration payload. A section decides for itself between the three
// shapes the gateway tells apart: omitted (an agent that does not report it),
// present-and-empty (reported: nothing), and present. That decision lives
// beside the field it describes, in one place, instead of in a 300-line
// function.
type payloadSection struct {
	name string
	// stage, when set, closes that stage on the heartbeat's stageClock after
	// the section runs, so a slow beat can name the probe that was slow.
	// Registration ignores it.
	stage string
	add   func(r *Reporter, p map[string]any)
}

// wrongNodeReport reads the agent's latest wrong_node refusal (a seam for
// the payload tests).
var wrongNodeReport = auth.LastWrongNode

// misaddressedReport reads the peers whose misaddressed calls this agent
// refused (a seam for the payload tests).
var misaddressedReport = auth.MisaddressedFrom

// The sections both a registration and a heartbeat carry. Each field is
// assembled here and nowhere else.
// McpForwardIdentityField is the payload key listing the identity-forwarding
// modes this agent supports for bridged MCP servers.
const McpForwardIdentityField = "mcp_forward_identity"

var (
	secAppVersion = payloadSection{name: "appVersion", add: func(r *Reporter, p map[string]any) {
		// Which node-agent binary this node is running, so the controller can
		// tell rebuilt nodes from stale ones ("dev" = un-stamped build).
		// Refreshed every beat so a mid-session redeploy shows without
		// waiting for re-registration.
		p["app_version"] = version.String()
	}}

	secCapabilities = payloadSection{name: "capabilities", add: func(r *Reporter, p map[string]any) {
		// Static per boot (remembered by Register), so re-sending it every
		// beat is a cheap copy, not a re-probe; it lets the controller heal a
		// KV/DB record that lost them.
		p["capabilities"] = r.caps
	}}

	// The previous stop's drain (stopdrain), once: what finished, what was
	// cut and whether the bound was hit, for the roll's node report. Absent
	// on every other beat.
	secLastStop = payloadSection{name: "last_stop", add: func(r *Reporter, p map[string]any) {
		if raw := r.pendingLastStop(); raw != nil {
			p["last_stop"] = raw
			r.lastStopSent = true
		}
	}}

	secPosture = payloadSection{name: "posture", add: func(r *Reporter, p map[string]any) {
		// Posture, on every beat and at registration: a running agent
		// requires a client certificate on its control API, and `noo cluster
		// verify` judges the node on this field.
		p["peer_identity_enforced"] = auth.PeerIdentityEnforced(r.cfg)
		// This agent admits the controller's leaf with no bearer
		// (auth.ControllerLeafOrToken), so the gateway drops
		// NOO_NODE_AGENT_TOKEN for this node. An agent that omits it keeps
		// receiving the bearer — both roll orders stay safe.
		p["controller_leaf_only"] = auth.ControllerLeafOnly(r.cfg)
		p["control_transports"] = r.controlTransports()
		// This agent forwards a gateway-signed caller assertion to a bridged
		// MCP server on its tools/call. An agent without the field reads as
		// "cannot", so the gateway refuses a signed call to it.
		p[McpForwardIdentityField] = []string{"signed"}
		// This agent refuses a call addressed to another node (X-Noo-Node),
		// and whether it currently refuses a header-less controller call
		// (the desired-config flag the controller sends once it read the
		// first field). i1174.
		p[auth.ChecksTargetNodeField] = true
		p[auth.RequiresTargetNodeField] = auth.RequiresTargetNode()
		// The latest call this agent refused as addressed elsewhere, for ten
		// minutes after it (verify's `target-node check` row). Absent when
		// there was none.
		if w := wrongNodeReport(); w != nil {
			p[auth.WrongNodeRefusedField] = w
		}
		// The peers (never the controller) whose calls named another node
		// in the last ten minutes: this node's report on each caller, for an
		// operator alert on the caller. Absent when there were none.
		if m := misaddressedReport(); len(m) > 0 {
			p[auth.MisaddressedFromField] = m
		}
	}}

	secBackendLeaves = payloadSection{name: "backendLeaves", stage: "backend_leaves", add: func(r *Reporter, p map[string]any) {
		// The door leaves this node HOLDS, with each leaf's DNS SANs and
		// NotAfter. ALWAYS sent, including empty — `{}` is "holds none", and
		// absence is what an agent too old to report looks like, which
		// `noo cluster verify` reads as WARN, not as proof. The key beside
		// each leaf is never opened.
		p["backend_leaves"] = backendleaves.Report()
	}}

	secDataRoots = payloadSection{name: "dataRoots", stage: "data_roots", add: func(r *Reporter, p map[string]any) {
		// The data roots this node resolves and the host paths its managed
		// backend containers mount, so a provision bundle can refuse to
		// relocate a node off the root it runs on. Always sent.
		p["data_roots"] = r.dataRoots()
	}}

	secLegacyLanes = payloadSection{name: "legacyLanes", add: func(r *Reporter, p map[string]any) {
		// Legacy credential lanes admitted since start: {since_unix,
		// static_token, cluster_hmac_v1_refused}. Every lane is always present,
		// zeros included — absence reads as an agent too old to report, not
		// as "0 uses".
		p["legacy_lanes"] = auth.LegacyLaneSnapshot()
	}}

	secImageProvenance = payloadSection{name: "imageProvenance", add: func(r *Reporter, p map[string]any) {
		// Where each image this process started a container from came from:
		// "rail" | "local" | "registry". Omitted until a start.
		if is := imagesource.Report(); is != nil {
			p["image_sources"] = is
		}
		// Always "rail": the rail is the only image source. Kept so an older
		// controller or CLI that reads the key still sees a rail node.
		p["image_source_mode"] = "rail"
	}}

	secBackendContainers = payloadSection{name: "backendContainers", stage: "backend_containers", add: func(r *Reporter, p map[string]any) {
		// Per running backend container: start time and health. `{}` is sent
		// (nothing running); omitted only when docker could not be listed or
		// the provider is not installed, which the CLI reads as "not
		// reported".
		if bc := r.backendContainersReport(); bc != nil {
			p["backend_containers"] = bc
		}
	}}

	secModelPresence = payloadSection{name: "modelPresence", add: func(r *Reporter, p map[string]any) {
		// Per placed backend: does its model server HOLD the placement's
		// model. ALWAYS sent, `{}` included: absence of the key is what an
		// older agent looks like, and the gateway reads that as unknown.
		p["model_presence"] = modelpresence.Report()
		if ms := r.modelStats(); len(ms) > 0 {
			p["model_stats"] = ms
		}
	}}

	// Runs after backend_containers and model_presence: it reads what they
	// put in the payload instead of asking docker and ollama a second time.
	secLanes = payloadSection{name: "lanes", add: func(r *Reporter, p map[string]any) {
		// One lane per (backend, placed model) with a state (proposal i403,
		// Phase 1). ALWAYS sent: `[]` is "no lanes", an absent key is an
		// agent too old to report. running_backends is unchanged.
		p["lanes"] = r.lanesReport(p)
	}}

	secGPUContention = payloadSection{name: "gpuContention", add: func(r *Reporter, p map[string]any) {
		// Shared-GPU contention (internal/gpuyield): is something outside
		// noomesh using the GPU, and are our GPU backends paused for it.
		// Omitted only when the yield is not wired.
		if gc := r.gpuContentionReport(); gc != nil {
			p["gpu_contention"] = gc
		}
	}}
)

// registerSections is what a registration carries beyond its identity keys
// (node_id, hostname, ip_address, dialable address). All shared with the beat.
var registerSections = []payloadSection{
	secAppVersion, secCapabilities, secPosture, secBackendLeaves, secDataRoots,
	secLegacyLanes, secImageProvenance, secBackendContainers, secModelPresence,
	secGPUContention,
}

// heartbeatSections is everything a beat adds after its base (metrics, GPU
// identity, address, sensors, companion telemetry). Order matters only for
// the stage clock: a stage is closed after the section that carries its name.
var heartbeatSections = []payloadSection{
	secAppVersion,
	secCapabilities,
	secBusStatus,
	secPullEmbed,
	secBackendRuntimes,
	secLoadedModels,
	secCertExpiry,
	secRefusals,
	secHostServices,
	secModelBench,
	secHostd,
	secLogShip,
	secPosture,
	secBackendLeaves,
	secDataRoots,
	secLegacyLanes,
	secImageProvenance,
	secBackendContainers,
	secModelPresence,
	secLanes,
	secGPUContention,
	secModelSets,
	secImageStore,
	secOllamaVerify,
	secGGUFUnverified,
	secNodeLocal,
	secNodeTiming,
	secBackendCaps,
	secLlamacppOffload,
	secNodeFacts,
	secLastStop,
	secBackendReap,
}

// Heartbeat-only sections.
var (
	secBusStatus = payloadSection{name: "busStatus", stage: "bus", add: func(r *Reporter, p map[string]any) {
		// This node's own view of its NATS bus. OMITTED, not nulled, when
		// this agent has no messaging subsystem — so the gateway can tell
		// "this build does not report it" from "reported as down".
		if bus := r.natsStatus(); bus != nil {
			p["nats_status"] = bus
		}
	}}

	secModelSets = payloadSection{name: "modelSets", add: func(r *Reporter, p map[string]any) {
		// The model sets this node holds or is fetching (i300 F4):
		// [{id, revision, state, reason?, delivery fields}]. OMITTED when the state cannot be
		// read: an empty list would say "holds none", which is a claim.
		if ms := r.modelSetsReport(); ms != nil {
			p["model_sets"] = ms
		}
		// i607b: the free bytes of the filesystem the agent's own disk check
		// reads, so the controller's preflight measures the same disk.
		// OMITTED when unknown, never 0.
		if free, ok := r.modelSetsFreeBytes(); ok {
			p["model_sets_free_bytes"] = free
		}
	}}

	secImageStore = payloadSection{name: "imageStore", add: func(r *Reporter, p map[string]any) {
		// i1036: the least free bytes over Docker's data root, containerd's
		// root and the agent's staging dir, so the controller's GPU llama.cpp
		// placement check measures where the CUDA image would land. OMITTED
		// when unknown, never 0; 0 is a full disk.
		if free, ok := r.imageStoreFreeBytes(); ok {
			p["image_store_free_bytes"] = free
		}
		// i1036: {ref: held} for the release's own backend images, so the
		// check knows whether the CUDA image is a pull. OMITTED when Docker
		// could not answer for any of them; a ref it could not judge is left
		// out, never sent as false.
		if held := r.heldImagesReport(); len(held) > 0 {
			p["held_images"] = held
		}
	}}

	secOllamaVerify = payloadSection{name: "ollamaVerify", add: func(r *Reporter, p map[string]any) {
		// Each placed Ollama model checked against the controller's store
		// (reconcile/ollama_verify.go): state, anchor and the model layer's
		// digest, so the controller sees every node's weight digest. Every
		// model the node holds is a row, a "pending" one until its check has
		// run (i1067). OMITTED while nothing is listed: an empty list would
		// claim "none placed".
		if ov := r.ollamaVerifyReport(); ov != nil {
			p["ollama_verify"] = ov
		}
	}}

	secGGUFUnverified = payloadSection{name: "ggufUnverified", add: func(r *Reporter, p map[string]any) {
		// The GGUF backends that started on a local file the controller has
		// not vouched for: [{backend, model, reason, since}], until the node
		// re-verifies the file against the controller's manifest. OMITTED
		// when there are none.
		if gu := r.ggufUnverifiedReport(); gu != nil {
			p["gguf_unverified"] = gu
		}
	}}

	secBackendCaps = payloadSection{name: "backendCaps", add: func(r *Reporter, p map[string]any) {
		// The backend containers' capability set (docker/backends.go): a
		// name NOO_BACKEND_CAP_ADD asked for outside the allow-list is
		// dropped, and this is how the controller learns it. OMITTED where
		// no Docker backends run (not wired).
		if bc := r.backendCapsReport(); bc != nil {
			p["backend_caps"] = bc
		}
	}}

	secLlamacppOffload = payloadSection{name: "llamacppOffload", add: func(r *Reporter, p map[string]any) {
		// Per llamacpp started on the GPU: the layers llama-server offloaded
		// and the CUDA device it found, read from its own startup lines
		// (docker/llamacpp_offload.go). `noo cluster verify` WARNs on a GPU
		// start that offloaded none. OMITTED when there is no GPU start.
		if lo := r.llamacppOffloadReport(); lo != nil {
			p["llamacpp_offload"] = lo
		}
	}}

	secNodeLocal = payloadSection{name: "nodeLocal", add: func(r *Reporter, p map[string]any) {
		// The node's own declarations (nodelocal): what it declares and what
		// it refused, so a declaration is seen to survive a roll.
		if nl := r.nodeLocalReport(); nl != nil {
			p["node_local"] = nl
		}
	}}

	secNodeTiming = payloadSection{name: "nodeTiming", add: func(r *Reporter, p map[string]any) {
		// The timing settings in force here, so the operator sees that what
		// the controller delivers was applied (`noo cluster show`).
		if nt := r.nodeTimingReport(); nt != nil {
			p["node_timing"] = nt
		}
	}}

	secNodeFacts = payloadSection{name: "nodeFacts", add: func(r *Reporter, p map[string]any) {
		// i300 F5b. `os` is what this binary was built for, always known.
		// Every other key comes from the provider and is OMITTED when its
		// probe failed: an error must not become a fact (the i495 rule).
		p["os"] = runtime.GOOS
		for k, v := range r.nodeFactsReport() {
			p[k] = v
		}
	}}

	secPullEmbed = payloadSection{name: "pullEmbed", add: func(r *Reporter, p map[string]any) {
		if r.pullEmbed != nil {
			if pe := r.pullEmbed(); pe != nil {
				p["pull_embed"] = pe
			}
		}
	}}

	secBackendRuntimes = payloadSection{name: "backendRuntimes", add: func(r *Reporter, p map[string]any) {
		// Omitted, never empty: an older agent reports nothing here, and the
		// controller must not read that as "every backend is
		// container-managed".
		if r.getRuntimes != nil {
			if rt := r.getRuntimes(); len(rt) > 0 {
				p["backend_runtimes"] = rt
			}
		}
	}}

	secLoadedModels = payloadSection{name: "loadedModels", stage: "runtimes", add: func(r *Reporter, p map[string]any) {
		// What an adopted server has loaded, beside — never instead of — what
		// it is placed to serve. Omitted when nothing is loaded or the agent
		// has no adopted lane.
		if r.getLoaded != nil {
			if lm := r.getLoaded(); len(lm) > 0 {
				p["loaded_models"] = lm
			}
		}
	}}

	secCertExpiry = payloadSection{name: "certExpiry", add: func(r *Reporter, p map[string]any) {
		// NotAfter of the cert this agent is PRESENTING: positive proof a
		// rotated cert is live, which "the node came back online" is not.
		// Omitted (not nulled) when unreadable — an older agent or a TLS-less
		// config, both honest answers.
		if na := servedCertNotAfter(r.cfg.TLSCert); na > 0 {
			p["cert_not_after"] = na
		}
	}}

	secRefusals = payloadSection{name: "refusalsAlwaysSent", add: func(r *Reporter, p map[string]any) {
		// Desired-state instructions this node DECLINED (internal/refusals).
		//
		// ALWAYS sent, INCLUDING empty — and that is the fix, not an oversight
		// reversed. The gateway documents the three-way reading ("ABSENT is
		// not EMPTY ... an agent that sends an empty list IS saying 'nothing
		// refused', and that does clear it", routes/cluster.rs); omitting the
		// empty case made the clearing branch unreachable and a refusal that
		// RESOLVED stayed on the node record forever (found 2026-09-19: host3's
		// harness refusal would have outlived its own fix). Absence still
		// means "an agent too old to have this code", which the gateway must
		// not clear on.
		p["reconcile_refusals"] = refusals.List()
	}}

	secHostServices = payloadSection{name: "hostServices", stage: "host_services", add: func(r *Reporter, p map[string]any) {
		// Host services this node runs beside its containers (the harness).
		// Omitted when unreported, never faked as stopped.
		if r.hostState != nil {
			if hs := r.hostState(); len(hs) > 0 {
				p["host_services"] = hs
			}
		}
	}}

	secModelBench = payloadSection{name: "modelBench", add: func(r *Reporter, p map[string]any) {
		// The last measured model speed (POST /bench); the controller
		// resolves a measured first_byte_secs from it. Omitted until a bench
		// has run on this agent (kept in memory only).
		if r.modelBench != nil {
			if mb := r.modelBench(); mb != nil {
				p["model_bench"] = mb
			}
		}
	}}

	secHostd = payloadSection{name: "hostd", stage: "hostd", add: func(r *Reporter, p map[string]any) {
		// The confined-root daemon that performs privileged ops for this
		// unprivileged agent. Omitted when unreported.
		if r.hostdState != nil {
			if hd := r.hostdState(); len(hd) > 0 {
				p["hostd"] = hd
			}
		}
	}}

	secBackendReap = payloadSection{name: "backendReap", add: func(r *Reporter, p map[string]any) {
		// The unplace reaper's account (internal/backendreap):
		// `orphan_backends` once the reconciler has judged them (`[]` is
		// "none"; omitted before its first judgement), and the
		// `reaped_backends` of the last 24 h when there are any. The
		// controller deletes the unplace record each reaped entry names.
		rs, os, judged := backendreap.Report(time.Now())
		if judged {
			p["orphan_backends"] = os
		}
		if len(rs) > 0 {
			p["reaped_backends"] = rs
		}
		// The leftover sweep's account (reconcile/agent_leftovers.go):
		// `leftover_backends` once judged (`[]` is "none"), and the
		// `removed_leftovers` of the last 24 h when there are any.
		ls, ljudged, lrs := backendreap.ReportLeftovers(time.Now())
		if ljudged {
			p["leftover_backends"] = ls
		}
		if len(lrs) > 0 {
			p["removed_leftovers"] = lrs
		}
	}}

	secLogShip = payloadSection{name: "logShip", stage: "log_ship", add: func(r *Reporter, p map[string]any) {
		// The log shipper's own account (queued / shipped / last accepted /
		// last error). Omitted only by an agent build without one.
		if r.logShipState != nil {
			if ls := r.logShipState(); len(ls) > 0 {
				p["log_ship"] = ls
			}
		}
	}}
)

// companionTelemetry adds the battery/thermal/network fields. The gateway
// persists them (routes/cluster.rs) and CompanionPolicy gates on them;
// reporting them every beat makes the sensor list self-maintaining (plug in
// a webcam and the next beat advertises it). Sent by every tier.
func (r *Reporter) companionTelemetry(p map[string]any, power hardware.PowerStatus) {
	p["battery_pct"] = power.BatteryPct // null on mains-powered hosts
	p["is_charging"] = power.IsCharging
	p["power_source"] = power.PowerSource
	p["network_type"] = power.NetworkType
	p["thermal_state"] = power.ThermalState
}
