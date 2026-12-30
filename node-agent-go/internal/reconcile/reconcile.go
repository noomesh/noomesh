// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

// Package reconcile converges the node toward its DB-backed desired state.
//
// Postgres (via the gateway) holds DESIRED state: the node's models_dir and
// which backends should run with which model/port/tls. The agent pulls it
// at startup and on an interval, then:
//
//  1. ensures models_dir exists and is owned by the operator user — via a
//     helper container (Docker is root; no SSH/sudo on the node, ever);
//  2. diffs desired placements against RunningBackends() and starts /
//     restarts / stops backends through StartBackendSDK with placement
//     overrides (model, image, port, tls, env, models_dir).
//
// One pass is a list of phases (reconcilePhases) sharing a tick: fetchDesired,
// publishProfileAndEmbedTarget, settleEmptyState, convergeMcpServers,
// ensureModelsDir, discoverNative, readFloatingRefs, planEffective,
// sizeGpuYield, prefetch, convergePlacements (convergeHarness or
// convergeContainer per placement), reportAndCleanup. A phase returns false
// to end the pass early.
//
// Placements whose model FILE is absent are skipped with a loud log
// (`reconcile.model_missing`) and a backend_start refusal instead of
// starting a crash-looping container — the exact 2026-07-03 host8 failure mode.
package reconcile

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/noomesh/noomesh/node-agent-go/internal/addonwl"
	"github.com/noomesh/noomesh/node-agent-go/internal/backendkey"
	"github.com/noomesh/noomesh/node-agent-go/internal/ctrlreach"
	"github.com/noomesh/noomesh/node-agent-go/internal/diskreclaim"
	"github.com/noomesh/noomesh/node-agent-go/internal/hardware"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/noomesh/noomesh/node-agent-go/internal/auth"
	"github.com/noomesh/noomesh/node-agent-go/internal/backendrt"
	"github.com/noomesh/noomesh/node-agent-go/internal/config"
	dockerpkg "github.com/noomesh/noomesh/node-agent-go/internal/docker"
	"github.com/noomesh/noomesh/node-agent-go/internal/embedtarget"
	"github.com/noomesh/noomesh/node-agent-go/internal/gpuyield"
	"github.com/noomesh/noomesh/node-agent-go/internal/harnessprofile"
	"github.com/noomesh/noomesh/node-agent-go/internal/hostd"
	"github.com/noomesh/noomesh/node-agent-go/internal/hostsvc"
	"github.com/noomesh/noomesh/node-agent-go/internal/mcpsrv"
	"github.com/noomesh/noomesh/node-agent-go/internal/modelname"
	"github.com/noomesh/noomesh/node-agent-go/internal/modelpresence"
	"github.com/noomesh/noomesh/node-agent-go/internal/modelsets"
	"github.com/noomesh/noomesh/node-agent-go/internal/nodepolicy"
	"github.com/noomesh/noomesh/node-agent-go/internal/occupancy"
	"github.com/noomesh/noomesh/node-agent-go/internal/refusals"
)

// defaultInterval is the reconcile tick unless the controller delivers another
// (`node_timing.reconcile_every_secs`; node_timing.go).
const defaultInterval = 5 * time.Minute

type placement struct {
	Backend      string            `json:"backend"`
	Model        string            `json:"model"`
	Image        string            `json:"image"`
	Port         int               `json:"port"`
	TLS          bool              `json:"tls"`
	Env          map[string]string `json:"env"`
	DesiredState string            `json:"desired_state"`
	// Role is what this backend SERVES: chat (default) | embed | rerank.
	// Pre-role gateways omit the field; empty means chat, so a node pointed
	// at an older gateway behaves exactly as it did before.
	Role string `json:"role"`
	// Target is the hardware the placement runs on: "cpu" | "gpu" | ""
	// (undeclared — the agent decides as it always has). `noo cluster place
	// --on cpu` sets "cpu": the container then gets no GPU device at all
	// (dockerpkg.StartOverrides.Target). It is a field, not an env key: the
	// env allow-list is the backend's tuning vocabulary, and device
	// visibility is the agent's decision, never a container env value.
	Target string `json:"target"`
	// MemoryLimitBytes is the llama.cpp container's memory limit, derived by
	// the gateway at place time from the fit estimate (weights + KV +
	// overhead) and capped by the node's usage profile. 0 = the spec default.
	MemoryLimitBytes int64 `json:"memory_limit_bytes"`
	// KeepWarm: `noo cluster place … --keep-warm` (ollama chat and decision placements).
	// The agent keeps THIS model loaded on whichever ollama serves it (agent
	// run, brew, the adopted stack lane): it adds keep_alive -1 to the
	// model's requests and preloads it (internal/keepwarm). Not part of the
	// spec hash: it changes no container. A pre-keep-warm gateway omits it,
	// which is false.
	KeepWarm bool `json:"keep_warm"`
	// GPUDevices names the cards a vLLM placement runs on, by GPU UUID. Absent
	// or empty is today's behaviour: the engine asks Docker for a count of
	// cards. The node checks every UUID against its OWN live card list and
	// never starts the engine on cards it was not asked for (lane_rules.go,
	// docker/vllm_devices.go). Part of the spec hash only when set.
	GPUDevices []string `json:"gpu_devices"`
}

type nodeConfig struct {
	NodeID    string `json:"node_id"`
	SSHUser   string `json:"ssh_user"`
	DataRoot  string `json:"data_root"`
	ModelsDir string `json:"models_dir"`
}

type desiredConfig struct {
	Node       *nodeConfig `json:"node"`
	Placements []placement `json:"placements"`
	// External MCP servers placed on this node. A
	// pre-registry gateway omits the field; nil means "none", and the
	// supervisor then stops anything it had running.
	MCPServers []mcpsrv.Placement `json:"mcp_servers"`
	// The controller's node reclaim policy (disk_watermark location). A
	// pre-policy gateway omits it; nil means "do not act".
	DiskReclaim *diskreclaim.Policy `json:"disk_reclaim"`
	// What the controller understands from this agent (stopdrain): absent on
	// an older gateway, which then never gets the node_restarting refusal.
	GatewayFeatures []string `json:"gateway_features"`
	// i1174: refuse a controller call that names no target node
	// (auth.TargetNode). Absent (an older controller) is false: tolerant.
	RequireTargetNode bool `json:"require_target_node"`
	// The node's resolved harness profile (tier default, override,
	// measured). A pre-profile gateway omits it; absent means "no
	// profile", which is exactly the behaviour before profiles existed.
	HarnessProfile json.RawMessage `json:"harness_profile"`
	// Add-on workloads this node may start and stop (the verified bundles'
	// declarations; internal/addonwl, i163 part B). A pre-workload gateway
	// omits the field: nothing is declared, the actuator refuses everything.
	AddonWorkloads []addonwl.Decl `json:"addon_workloads"`
	// Node workloads placed here (i300). Kept raw: internal/nodewl validates
	// the fragment itself (convergeModelSets). Absent on a gateway that
	// predates it, which is not the same as an empty list.
	NodeWorkloads json.RawMessage `json:"node_workloads"`
	// The controller's signed workload approval set for this node (i596):
	// {doc, sig}, opaque to the gateway, verified here. Absent on a gateway
	// that predates it; absent or null keeps the set this node holds.
	WorkloadApprovals json.RawMessage `json:"workload_approvals"`
	// `retry now` for refused model sets (i607b B3): {epoch, sets}. A
	// TOP-LEVEL key on purpose: this struct decodes leniently (an old agent
	// ignores the key), while the node_workloads fragment is decoded strictly.
	// Absent (or epoch 0) = nothing to retry. See applyModelSetRetry.
	ModelSetRetry *modelSetRetry `json:"model_set_retry"`
	// The context the controller decided for each Ollama chat model here
	// (i802): {"<model>": tokens}. The gateway sends every chat body to this
	// Ollama with it as options.num_ctx; the agent's own Ollama callers (the
	// job executor) send the same value, so nothing reloads the model at
	// another context. Absent on an older gateway or when nothing is decided.
	ChatContexts map[string]int `json:"chat_contexts"`
	// The engine window the controller works out for each vLLM and
	// llama.cpp chat model here (i1411): {"<model>": tokens}. Only the
	// node's harness reads it (GET /harness/placement `chat_windows`), to fit
	// a turn to the engine's real window; the agent sends nothing with it.
	// Absent on an older gateway or when no such placement is readable.
	ChatWindows map[string]int `json:"chat_windows"`
	// This node's explicit unplaces (reap_unplaced.go): the ONLY thing the
	// agent removes a backend container on. Absent on a controller that
	// predates it, which then never has a container removed.
	Unplaced []unplacedTombstone `json:"unplaced"`
	// The node timing settings of the controller's noomesh.yaml. Raw, so a
	// value of the wrong type is refused alone (applyNodeTiming) and never
	// fails the whole fetch. Absent on a controller that predates it: the
	// defaults.
	NodeTiming json.RawMessage `json:"node_timing"`
}

// Reconciler pulls desired config and converges the node toward it.
type Reconciler struct {
	nudge     chan struct{}
	nudgeOnce sync.Once
	cfg       *config.Config
	docker    *dockerpkg.Client
	// deviceLabelsFn replaces the container-label read of the cards a running
	// lane holds (tests).
	deviceLabelsFn func(context.Context) (map[string]string, error)
	client         *http.Client
	// onReclaimPolicy receives desired-config's disk_reclaim on every
	// successful fetch (nil when the gateway sends none).
	onReclaimPolicy func(*diskreclaim.Policy)
	// onGatewayFeatures receives desired-config's gateway_features on every
	// pass (the stop drain's permission to refuse new calls).
	onGatewayFeatures func([]string)
	// mcp supervises the external MCP servers placed here. nil when the
	// agent was built without one (tests); Apply is then skipped.
	mcp *mcpsrv.Supervisor
	// sets holds the model sets desired-config names (i300 F4). nil in tests
	// that build a Reconciler by hand; convergeModelSets is then skipped.
	sets *modelsets.Store
	// retryEpoch is the highest model_set_retry epoch applied. In memory
	// only: it starts at 0 on every agent start, so a stored epoch > 0 clears
	// refused sets once after a restart. A restart already empties the
	// refused backoff (it is in memory too), so that clear finds nothing.
	retryEpoch atomic.Uint64
	// nodeWL drives the add-on node workloads (i300 F5b) and facts reports the
	// node's consent policy and placement facts. nil in tests that build a
	// Reconciler by hand; convergeNodeWorkloads is then skipped. nwBusy, nwMu
	// and nwWG hold one converge goroutine per workload.
	nodeWL nodeWorkloads
	facts  *nodepolicy.Facts
	nwMu   sync.Mutex
	nwBusy map[string]bool
	nwWG   sync.WaitGroup
	// nwChanged runs after each node workload converge (the heartbeat Kick);
	// nil = nothing (tests).
	nwChanged func()
	// backendsChanged runs once at the end of a pass that changed the set or
	// state of the running backends, and once when a started backend first
	// answers (the agent's heartbeat Kick). nil = no kick.
	backendsChanged func()
	// leafFired: the workloads the leaf watch already nudged for, per arrival.
	leafMu    sync.Mutex
	leafFired map[string]bool
	// ctlApprovals keeps the controller's signed approval set (i596); nil in
	// tests that build a Reconciler by hand, and the offer is then skipped.
	ctlApprovals *nodepolicy.ControllerApprovals
	// native probes backends served outside Docker on this host. nil off
	// darwin, where there is no native lane at all — nil rather than an
	// inert value so "no lane here" stays distinct from "lane found nothing".
	native *backendrt.Native
	// harnessRestarts is systemd's restart counter as of the last tick,
	// and whether we have seen one yet. A climbing value is how a crash
	// loop is detected without a timing window (crashLooping).
	harnessRestarts     uint64
	harnessRestartsSeen bool
	// harnessStartedKind is the kind the harness was last started with (or
	// first seen running with, after an agent restart); "" = unknown/not
	// running. A change in the desired kind restarts it (harnessKindDecision).
	// Written under harnessMu (setHarnessStartedKind), read by the
	// heartbeat through HarnessRunningKind.
	harnessStartedKind string
	// harnessDesired is the last desired harness placement the controller
	// answered with, for GET /harness/placement. Guarded by harnessMu.
	harnessMu      sync.RWMutex
	harnessDesired *placement
	// harnessKnown: a desired-config has been applied at least once, so
	// harnessDesired == nil means "no harness placed", not "not known yet".
	harnessKnown bool
	// chatDesired is the last desired chat placement (POST /bench benches
	// it). Guarded by harnessMu.
	chatDesired *placement
	// chatModels is every running chat placement (ChatModels).
	chatModels []ChatModel
	// chatOllamaEnv is the env of the ollama daemon serving chat (the
	// chat row's, merged with the other running ollama roles as the
	// daemon gets it), nil when chat is not on ollama; for
	// ChatContextWindow. Guarded by harnessMu.
	chatOllamaEnv map[string]string
	// chatContexts is desired-config's `chat_contexts` (ChatContext), keyed
	// by chatContextKey. Guarded by harnessMu.
	chatContexts map[string]int
	// chatWindows is desired-config's `chat_windows` (ChatWindows), keyed by
	// the model name as placed. Guarded by harnessMu.
	chatWindows map[string]int
	// harness is the ONE host service this node regulates:
	// started and stopped per placement through the applier's sudoers
	// grant, never a container and never a child of this process.
	harness hostsvc.Service
	// runnerInstalled says whether a harness kind's runner executable is
	// on this node (runnerOnDisk in production, set by New). nil skips the
	// check: tests that build a bare Reconciler around a fake service.
	runnerInstalled func(runner string) bool
	// cliInstalled says whether a foreign kind's vendor CLI is on this
	// node's PATH (cliOnPath in production). nil skips the check.
	cliInstalled func(cli string) bool
	// harnessEgress reads the harness unit's egress hold-off (see
	// hostsvc.EgressReader). nil skips the egress gate.
	harnessEgress func(ctx context.Context) hostsvc.Egress

	// driftRecreated records, per backend, the desired spec hash we last
	// recreated the container for on a spec-drift detection. It bounds the
	// absent/mismatched-label recreate to one attempt per (backend, hash):
	// a healthy recreate stamps the matching label and next tick converges
	// (the entry is cleared); a recreate that somehow fails to produce the
	// matching label is NOT retried forever — we log and wait for the
	// desired hash to change. Single-goroutine (ticker) access; no lock.
	driftRecreated map[string]string

	// firstPassGate: see SetFirstPassGate. onPass: a test seam for Once.
	firstPassGate <-chan struct{}
	onPass        func(context.Context)

	// hashWaits counts, per backend, the quick retries spent on a start the
	// controller could not vouch for yet because it was still hashing the
	// image tar (docker.ImageHashingError). Tick goroutine only.
	hashWaits map[string]int

	// ggufMissing: backend -> the standing refusal for a placed .gguf that
	// is missing from the effective models dir (ggufPresent). Kept until
	// the file is back so nothing clears the refusal meanwhile. Tick
	// goroutine only. ggufExists checks the file; nil = r.docker's.
	ggufMissing map[string]string
	ggufExists  func(ctx context.Context, dir, file string) (bool, error)
	// gpuCards: nil = dockerpkg.LiveGPUCards. A seam for tests only.
	gpuCards func() ([]hardware.GPUCard, error)
	// startBackendFn: nil = r.docker.StartBackend. A seam for tests only.
	startBackendFn func(ctx context.Context, backend, model string, gpuCount int, o dockerpkg.StartOverrides) error
	// reverifyFn: nil = dockerpkg.ReverifyUnvouchedGGUF. A seam for tests only
	// (stopBackendFn, declared below with the reaper's seams, is shared).
	reverifyFn func(ctx context.Context, backend, model string) *dockerpkg.GGUFReverifyMismatchError
	// removeRetiredTEIFn: nil = r.docker.RemoveRetiredTEI. A seam for tests only.
	removeRetiredTEIFn func(ctx context.Context) ([]dockerpkg.RetiredTEI, error)
	// retiredTEIDone: the leftover-TEI check has run clean this agent run.
	retiredTEIDone bool

	// ollamaPulls tracks the registry pull an ollama placement needs, per
	// model: one in flight at a time, and a failed pull waits before it is
	// retried (a tag that does not exist would otherwise be re-attempted
	// every tick). Written from the tick goroutine and the pull goroutine.
	pullMu      sync.Mutex
	ollamaPulls map[string]*ollamaPullState

	// ollamaStartedAt is when this agent last started (or began to replace)
	// the ollama container and its door; read by the import goroutine to tell
	// a push reset by a just-replaced door (doorReplaced). Guarded by pullMu.
	ollamaStartedAt time.Time
	// ollamaEnsureFn: nil = ensureOllamaModels + verifyOllamaModels. A seam
	// for tests only.
	ollamaEnsureFn func(ctx context.Context, t *tick)

	// ollamaVerify checks every placed ollama model's bytes against the
	// controller's store, off the tick (ollama_verify.go). nil = not wired.
	ollamaVerify *ollamaVerifyLoop

	// storeHas says whether the controller's store publishes the model's
	// Modelfile, i.e. whether it reaches nodes only via `noo cluster
	// import-model`. (false, err) is "could not ask".
	// Injected so the decision is testable.
	storeHas func(context.Context, string) (bool, error)

	// importModel runs the import-model path (fetch the Modelfile and its
	// weight from the store, verify both, `ollama create`) for a placed
	// import-only model this node does not hold. Injected for tests.
	importModel func(context.Context, string) (string, error)

	// knownImportOnly remembers models the store has answered for, so a
	// later tick whose store check times out does not fall back to a
	// registry pull for a model already known to be import-only.
	// Guarded by pullMu.
	knownImportOnly map[string]bool

	// pullSleep is the wait between in-pull retries of a registry pull;
	// nil means sleepCtx. Tests set it so they do not wait.
	pullSleep func(context.Context, time.Duration) error

	// nudges counts Nudge calls (taken or coalesced), for tests.
	nudges atomic.Uint64
	// backendReady says whether a backend this agent just started answers
	// what the next tick will ask of it (nudgeWhenReady). nil = no
	// readiness nudge; the ticker alone brings the next pass.
	backendReady func(ctx context.Context, backend, model string) bool
	// afterFunc schedules a quick import retry's nudge (r.after); nil =
	// time.AfterFunc. Injected for tests.
	afterFunc func(time.Duration, func())

	// envConflicts are the placement_env_conflict refusal targets recorded
	// last pass, so ones that resolved are cleared.
	envConflicts map[string]bool

	// The unplace reaper (reap_unplaced.go). goodReads counts good reads
	// since the agent started; unplacedPrev is the previous good read's
	// tombstones (nil after a read that was not good). Tick goroutine only.
	goodReads    int
	unplacedPrev map[unplacedTombstone]bool
	// listManagedFn: nil = r.docker.ManagedContainers; stopBackendFn: nil =
	// r.docker.StopBackend; reapNow: nil = time.Now. Seams for tests only.
	listManagedFn func(ctx context.Context) ([]dockerpkg.ManagedContainer, error)
	stopBackendFn func(ctx context.Context, backend string) error
	reapNow       func() time.Time

	// The leftover sweep (agent_leftovers.go). passSeq numbers the passes
	// (Once); leftoverSeen is each leftover's streak, by container id. Tick
	// goroutine only. removeLeftoverFn: nil = r.docker.RemoveLeftoverBackend,
	// a seam for tests only.
	passSeq          uint64
	leftoverSeen     map[string]*leftoverStreak
	removeLeftoverFn func(ctx context.Context, g dockerpkg.HostGuard, l dockerpkg.LeftoverBackend) ([]string, error)
	// nativeNowFn: nil = r.nativeBackends, the lane read again right
	// before a removal. A seam for tests only.
	nativeNowFn func(ctx context.Context) map[string]string
	// adoptedIDFn: nil = the docker read (adoptedID), the container id of the adopted
	// runtime. A seam for tests only.
	adoptedIDFn func(ctx context.Context) (string, error)
	// leftoverHold and passEvery are the leftover grace and the reconcile
	// tick the controller delivered (node_timing.go).
	leftoverHold secsSetting
	passEvery    secsSetting
}

type ollamaPullState struct {
	inFlight   bool
	lastFailed time.Time
	failures   int
	// doorRetries counts the quick retries spent on dial-level import
	// failures (importDoorRetryAfter); reset by a success or by any failure
	// the door answered. Past the last one, a dial failure takes the normal
	// backoff.
	doorRetries int
}

// ollamaPullRetryAfter is how long a failed pull is left alone.
const ollamaPullRetryAfter = 10 * time.Minute

// shouldStartOllamaPull is the decision behind ensureOllamaModel: not while
// one is running, not inside the backoff after a failure.
func shouldStartOllamaPull(st *ollamaPullState, now time.Time) bool {
	if st == nil {
		return true
	}
	if st.inFlight {
		return false
	}
	return st.lastFailed.IsZero() || now.Sub(st.lastFailed) >= ollamaPullRetryAfter
}

func New(cfg *config.Config, docker *dockerpkg.Client, client *http.Client, harness hostsvc.Service) *Reconciler {
	sets := modelsets.New(dockerpkg.ModelsDir(), cfg)
	nw, facts := newNodeWorkloads(cfg, docker, sets)
	r := &Reconciler{
		cfg:             cfg,
		docker:          docker,
		ollamaPulls:     map[string]*ollamaPullState{},
		storeHas:        dockerpkg.ModelInStore,
		importModel:     docker.ImportOllamaModel,
		backendReady:    dockerBackendReady(docker),
		client:          client,
		mcp:             mcpsrv.New(cfg, client, docker),
		sets:            sets,
		nodeWL:          nw,
		facts:           facts,
		ctlApprovals:    facts.Controller,
		native:          backendrt.NewAdopted(),
		harness:         harness,
		runnerInstalled: runnerOnDisk,
		cliInstalled:    cliOnPath,
		harnessEgress:   egressReaderFor(harness),
		driftRecreated:  map[string]string{},
		hashWaits:       map[string]int{},
		ggufMissing:     map[string]string{},
		ggufExists:      docker.HostFileExists,
	}
	r.ollamaVerify = newOllamaVerifyLoop(ollamaVerifier(docker), r.Nudge)
	return r
}

// SetDiskReclaimSink installs the receiver for the controller's node reclaim
// policy (diskreclaim.Reclaimer.SetPolicy).
func (r *Reconciler) SetDiskReclaimSink(f func(*diskreclaim.Policy)) { r.onReclaimPolicy = f }

// SetGatewayFeaturesSink installs the receiver for the controller's
// gateway_features (stopdrain.Gate.SetFeatures).
func (r *Reconciler) SetGatewayFeaturesSink(f func([]string)) { r.onGatewayFeatures = f }

// MCP returns the external-MCP supervisor so the API server can route
// tool calls (phase C) and /health can show what is live.
func (r *Reconciler) MCP() *mcpsrv.Supervisor { return r.mcp }

// nativeBackends is the set this node serves outside Docker, backend -> model.
// Empty (never nil-panicking) on every platform without a native lane.
func (r *Reconciler) nativeBackends(ctx context.Context) map[string]string {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	return r.native.Running(ctx)
}

// nativeOnly reports whether backend runs on this node only through the
// native lane (a Mac's Ollama): no container start, stop or image for it.
func (r *Reconciler) nativeOnly(backend string) bool {
	return r.native.NativeOnly(backend)
}

// nativeDownError is the refusal for a native-only backend this tick found
// not serving (the caller has already checked it is not), nil for any other.
func (r *Reconciler) nativeDownError(backend string) *backendrt.NativeDownError {
	if !r.nativeOnly(backend) {
		return nil
	}
	return r.native.DownError(backend)
}

// The first pass runs once the controller has acknowledged this node's first
// heartbeat (SetFirstPassGate), so it never meets a node the controller does
// not yet route to; firstPassCeiling bounds that wait when no ack arrives
// (controller away, or no gate installed), and firstPassSpread is a random
// extra of up to that much so a fleet that restarts together does not fetch
// desired state in the same instant. The interval after it is unchanged.
//
// Right after a host boot the early pass is not taken: Docker is still
// restoring its restart-policy containers and a stack may still be coming
// up, and a pass then would cut off a model load or record a refusal for a
// backend that is about to answer. A host that booted less than
// recentBootWindow ago, or whose boot time is unknown (macOS, Windows), waits
// the full ceiling exactly as before. Docker restores its containers within
// a few seconds of the daemon starting and the agent unit starts after it,
// so two minutes covers the restore and the stack's own start with margin.
var (
	firstPassCeiling = 30 * time.Second
	firstPassSpread  = 2 * time.Second
	recentBootWindow = 120 * time.Second
	// hostBootedAt is replaced in tests.
	hostBootedAt = hostd.HostBootedAt
)

// recentlyBooted reports whether the first pass must wait the ceiling: the
// host booted within recentBootWindow, or its boot time is unknown.
func recentlyBooted(now time.Time) bool {
	at, ok := hostBootedAt()
	return !ok || now.Sub(at) < recentBootWindow
}

// SetFirstPassGate installs the channel whose close means the controller has
// acknowledged this node's first heartbeat. Without one the first pass waits
// out firstPassCeiling.
func (r *Reconciler) SetFirstPassGate(ready <-chan struct{}) { r.firstPassGate = ready }

// awaitFirstPass blocks until the first pass may run: the gate closed (plus
// the spread) or the ceiling passed. false when ctx ended first.
func (r *Reconciler) awaitFirstPass(ctx context.Context) bool {
	ceiling := time.NewTimer(firstPassCeiling)
	defer ceiling.Stop()
	gate := r.firstPassGate
	path := "ceiling: no ack"
	if recentlyBooted(time.Now()) {
		gate, path = nil, "ceiling: recent boot"
	}
	select {
	case <-ctx.Done():
		return false
	case <-gate: // nil blocks: only the ceiling applies
	case <-ceiling.C:
		slog.Info("reconcile.first_pass", "path", path)
		return true
	}
	slog.Info("reconcile.first_pass", "path", "early after ack")
	if firstPassSpread <= 0 {
		return true
	}
	spread := time.NewTimer(rand.N(firstPassSpread))
	defer spread.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-spread.C:
		return true
	}
}

// Run blocks until ctx cancels. First pass once the controller has
// acknowledged the first heartbeat (or after firstPassCeiling), then every
// interval.
func (r *Reconciler) Run(ctx context.Context) {
	// The actuator routes answer from registration on, so the add-on
	// workload declarations load now, not at the first pass: a
	// reserve right after an agent restart would meet 404 not_declared.
	r.loadAddonWorkloads(ctx)
	go r.watchLeaves(ctx, leafWatchInterval)
	started := time.Now()
	if !r.awaitFirstPass(ctx) {
		return
	}
	r.pass(ctx)

	// A pass that ran before the ceiling is followed by one at the ceiling:
	// what a node still settling after a boot (Docker restoring containers,
	// the controller's stack coming up, a GPU runtime registering) refused
	// or skipped in the early pass is met again at the time the fixed wait
	// used to bring the only first pass, not five minutes later.
	settle, stopSettle := settleTimer(started, time.Now())
	defer stopSettle()

	every := r.tickInterval()
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		// A pass may have applied another tick (node_timing).
		if now := r.tickInterval(); now != every {
			every = now
			t.Reset(every)
		}
		select {
		case <-ctx.Done():
			return
		case <-settle:
			settle = nil
			r.pass(ctx)
		case <-t.C:
			r.pass(ctx)
		case <-r.nudgeCh():
			r.pass(ctx)
		}
	}
}

// settleTimer fires once when firstPassCeiling has passed since started; nil
// (never fires) when it already has.
func settleTimer(started, now time.Time) (<-chan time.Time, func()) {
	left := firstPassCeiling - now.Sub(started)
	if left <= 0 {
		return nil, func() {}
	}
	tm := time.NewTimer(left)
	return tm.C, func() { tm.Stop() }
}

// pass is one reconcile pass; onPass replaces it in tests.
func (r *Reconciler) pass(ctx context.Context) {
	if r.onPass != nil {
		r.onPass(ctx)
		return
	}
	r.Once(ctx)
}

// Nudge asks for a reconcile pass now instead of at the next tick (the GPU
// yield, after resuming, so a placed backend it never started comes up).
// Non-blocking; nudges coalesce.
func (r *Reconciler) Nudge() {
	r.nudges.Add(1)
	select {
	case r.nudgeCh() <- struct{}{}:
	default:
	}
}

func (r *Reconciler) nudgeCh() chan struct{} {
	r.nudgeOnce.Do(func() { r.nudge = make(chan struct{}, 1) })
	return r.nudge
}

// A start tick only starts the container: the work that follows (ensure
// the placed model is held, import it, verify its bytes) runs on the NEXT
// tick, which the ticker alone brings defaultInterval later. Measured on a
// hosted node (0.6.28-rc.2): placing an ollama model took ~11 min to read
// verified for ~3 s of import, one full interval per step. So these events
// nudge, once each:
//
//   - an ollama container this agent just started answers through the
//     door the import dials (nudgeWhenReady, importDoorReady), so the next
//     tick's ensure and import find it up;
//   - an import of a placed model finishes successfully (startOllamaImport),
//     so the next tick sees it held and schedules its verification;
//   - a verify pass ends that was busy while a tick found other models due
//     (ollamaVerifyLoop.missed), so they are checked on the next tick; a
//     pass that skipped nothing never nudges;
//   - an import failed because its door could not be dialled (doorNotUp),
//     or because its push was cut off by a door this agent replaced a
//     moment ago (doorReplaced): a few quick retries, one spaced nudge each
//     (importDoorRetryAfter).
//
// A pass that recreates ollama does not start the import or pull at all
// (the models are ensured only when the spec is not drifting): the started
// container's readiness nudge brings the pass that does, through the new door.
//
// Any other FAILED import or pull never nudges: its backoff
// (ollamaPullRetryAfter) decides when it is tried again. Nudges coalesce (a
// buffer of one), so any number of them while a pass runs or one is pending
// is one extra pass.
const (
	startReadyWithin = 60 * time.Second
	startReadyEvery  = 2 * time.Second
)

// nudgeWhenReady polls a just-started backend every `every`, for at most
// `within`, and nudges ONCE when it is ready, then stops. Not ready in time:
// no nudge (the ticker brings the next pass). Run in its own goroutine.
func (r *Reconciler) nudgeWhenReady(ctx context.Context, backend, model string, within, every time.Duration) {
	if r.backendReady == nil {
		return
	}
	deadline := time.Now().Add(within)
	for {
		pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		ready := r.backendReady(pctx, backend, model)
		cancel()
		if ready {
			slog.Info("reconcile.backend_ready_nudge", "backend", backend, "model", model,
				"detail", "a backend this agent started answers; reconciling now instead of at the next tick")
			r.Nudge()
			// The engine answers now: the controller's view follows.
			r.kickBackends()
			return
		}
		if !time.Now().Add(every).Before(deadline) {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}

// backendStarted is the success path of a start: the earlier start refusal
// no longer applies, and an ollama container gets its readiness nudge (the
// only backend whose next tick has work left: ensure, import, verify).
func (r *Reconciler) backendStarted(ctx context.Context, backend, model string) {
	r.clearBackendStart(backend)
	delete(r.hashWaits, backend)
	if backend == "ollama" {
		r.noteOllamaStart(time.Now())
		r.ollamaVerify.markAllDue()
		go r.nudgeWhenReady(ctx, backend, model, startReadyWithin, startReadyEvery)
	}
}

// dockerBackendReady is the production readiness: the Ollama API the
// import dials answers through its door (importDoorReady). Not `ollama
// list` inside noo-ollama: that answers before the noo-stunnel-ollama
// sidecar the import goes through is up (0.6.28-rc.3).
func dockerBackendReady(c *dockerpkg.Client) func(context.Context, string, string) bool {
	if c == nil {
		return importDoorReady(nil)
	}
	return importDoorReady(c.OllamaImportDoorAnswers)
}

// tick is the state of one reconcile pass, built up phase by phase.
type tick struct {
	desired *desiredConfig
	// modelsDir is the models dir this node agreed to mount: "" when the
	// controller named none or this node refused it (ensureModelsDir).
	modelsDir string
	owner     string
	// running: backend -> model of the containers up now. native: backends
	// served by a process the operator runs (not ours to manage). specLabels:
	// the spec hash stamped on each running container. floating: backends on
	// an unpinned image ref.
	running    map[string]string
	native     map[string]string
	specLabels map[string]string
	// runningCards: the cards a refused, still-running named lane was
	// started on (lane_rules.go).
	runningCards map[string][]string
	floating     map[string]string
	// effective: ONE placement per backend after multi-role merging.
	effective []placement
	// laneRefused: backend key -> why this pass will not start it (lane_rules.go).
	laneRefused map[string]string
	// ollamaRows: every still-wanted ollama placement (all roles).
	ollamaRows []placement
	// reapConfirmed: the unplace tombstones this read may act on
	// (observeUnplaced: two consecutive good reads, not the first).
	reapConfirmed []unplacedTombstone
	// changed: this pass stopped a backend or started one that has no
	// readiness probe (see noteBackendChange). An ollama start is not marked:
	// it kicks when its door answers (nudgeWhenReady).
	changed bool
}

// phase is one step of a reconcile pass. It returns false to end the pass
// early (the state it found makes the rest meaningless), true to go on.
type phase struct {
	name string
	run  func(r *Reconciler, ctx context.Context, t *tick) bool
}

// reconcilePhases is the order of a pass: fetch desired state; offer the
// controller's signed workload approvals to the verifier; publish what
// the node advertises from it; stop early when nothing is desired; MCP
// servers (before backends — a discovery report is small, a pull is not);
// the models dir; what is running here; multi-role merge; the shared-GPU
// yield's sizing; image prefetch; stop and remove the TEI containers an older
// agent left; converge each placement; restart an
// engine its door's restart left stranded; then reap what was removed (the
// harness; a backend container only on an explicit unplace, never on an
// absent placement: reap_unplaced.go); then the containers this agent made
// that an adopted lane has replaced (agent_leftovers.go).
var reconcilePhases = []phase{
	{"fetchDesired", (*Reconciler).fetchDesired},
	{"offerWorkloadApprovals", (*Reconciler).offerWorkloadApprovals},
	{"publishProfileAndEmbedTarget", (*Reconciler).publishProfileAndEmbedTarget},
	{"convergeModelSets", (*Reconciler).convergeModelSets},
	{"convergeNodeWorkloads", (*Reconciler).convergeNodeWorkloads},
	{"settleEmptyState", (*Reconciler).settleEmptyState},
	{"convergeMcpServers", (*Reconciler).convergeMcpServers},
	{"ensureModelsDir", (*Reconciler).ensureModelsDir},
	{"discoverNative", (*Reconciler).discoverNative},
	{"readFloatingRefs", (*Reconciler).readFloatingRefs},
	{"planEffective", (*Reconciler).planEffective},
	{"sizeGpuYield", (*Reconciler).sizeGpuYield},
	{"prefetch", (*Reconciler).prefetch},
	{"removeRetiredTEI", (*Reconciler).removeRetiredTEI},
	{"convergePlacements", (*Reconciler).convergePlacements},
	{"healDoorNamespaces", (*Reconciler).healDoorNamespaces},
	{"reportAndCleanup", (*Reconciler).reportAndCleanup},
	{"reapUnplacedBackends", (*Reconciler).reapUnplacedBackends},
	{"sweepAgentLeftovers", (*Reconciler).sweepAgentLeftovers},
	{"writeImageKeep", (*Reconciler).writeImageKeep},
}

// Once performs a single reconcile pass. Errors are logged, never fatal —
// the next tick retries.
func (r *Reconciler) Once(ctx context.Context) {
	r.passSeq++
	t := &tick{}
	refusedBefore := standingStartRefusals()
	defer func() { r.kickIfBackendsChanged(t, refusedBefore) }()
	for _, ph := range reconcilePhases {
		if !ph.run(r, ctx, t) {
			return
		}
	}
}

// SetBackendsChanged installs what runs when a pass changed the running
// backends: the agent's heartbeat Kick, so the controller's view
// (running_backends, a start refusal) follows in about a second, not up to a
// beat interval later. The reporter's kick floor coalesces bursts.
func (r *Reconciler) SetBackendsChanged(f func()) { r.backendsChanged = f }

// kickBackends asks for a heartbeat now (non-blocking, coalescing).
func (r *Reconciler) kickBackends() {
	if f := r.backendsChanged; f != nil {
		f()
	}
}

// noteBackendChange records that this pass stopped a backend or started one.
func (t *tick) noteBackendChange() { t.changed = true }

// kickIfBackendsChanged is the end of a pass: one kick when the pass stopped
// or started a backend, or recorded a backend start refusal that is new or
// has a new reason. A pass that changed nothing never kicks.
func (r *Reconciler) kickIfBackendsChanged(t *tick, refusedBefore map[string]string) {
	changed := t.changed
	if !changed {
		for target, why := range standingStartRefusals() {
			if was, ok := refusedBefore[target]; !ok || was != why {
				changed = true
				break
			}
		}
	}
	if changed {
		r.kickBackends()
	}
}

// standingStartRefusals is the standing backend_start refusals, target to reason.
func standingStartRefusals() map[string]string {
	out := map[string]string{}
	for _, f := range refusals.List() {
		if f.Scope == "backend_start" {
			out[f.Target] = f.Reason
		}
	}
	return out
}

func (r *Reconciler) fetchDesired(ctx context.Context, t *tick) bool {
	desired, err := r.fetch(ctx)
	if err != nil {
		// A failed read breaks the unplace reaper's two consecutive reads.
		r.forgetUnplaced()
		// No controller, no pass: nothing is started, stopped or changed
		// until it answers. Said ONCE per outage (ctrlreach, shared with the
		// heartbeat); each tick's failure at debug. An answer that is an
		// error is not an outage and keeps its WARN.
		if ctrlreach.Unreachable(err) {
			ctrlreach.Failed("reconcile", r.cfg.ControllerURL, err, time.Now())
			slog.Debug("reconcile.fetch_failed", "error", err)
			return false
		}
		slog.Warn("reconcile.fetch_failed", "error", err)
		return false
	}
	ctrlreach.Answered("reconcile", time.Now())
	t.desired = desired
	t.reapConfirmed = r.observeUnplaced(desired)
	return true
}

// declareAddonWorkloads is the one place desired-config's addon_workloads
// reach the actuator's table (the first fetch at registration and every tick).
func declareAddonWorkloads(d *desiredConfig) { addonwl.SetDeclared(d.AddonWorkloads) }

// loadAddonWorkloads fetches desired-config once and declares only the
// add-on workloads. A failed fetch is left to the tick.
func (r *Reconciler) loadAddonWorkloads(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	d, err := r.fetch(ctx)
	if err != nil {
		slog.Warn("reconcile.addon_workloads_early_load_failed", "error", err)
		return
	}
	declareAddonWorkloads(d)
}

func (r *Reconciler) publishProfileAndEmbedTarget(ctx context.Context, t *tick) bool {
	// Before the empty-state return below: the profile is the node's, not a
	// placement's (the inference proxy reads first_byte_secs from it).
	applyHarnessProfile(t.desired.HarnessProfile)
	r.applyNodeTiming(t.desired.NodeTiming)
	declareAddonWorkloads(t.desired)
	r.recordChatPlacement(t.desired.Placements)
	r.recordChatContexts(t.desired.ChatContexts)
	r.recordChatWindows(t.desired.ChatWindows)
	publishLanePlacements(t.desired.Placements)
	publishKeepWarm(t.desired.Placements)
	// Before the empty-state return below: a node with nothing placed still
	// has a disk to keep.
	if r.onReclaimPolicy != nil {
		r.onReclaimPolicy(t.desired.DiskReclaim)
	}
	if r.onGatewayFeatures != nil {
		r.onGatewayFeatures(t.desired.GatewayFeatures)
	}
	// Publish the embed target as soon as desired state is known - before any
	// early return, so removing the last embed placement (or every placement)
	// stops the node advertising `embed`.
	r.publishEmbedTarget(t.desired.Placements)
	return true
}

// settleEmptyState ends the pass when nothing is desired.
func (r *Reconciler) settleEmptyState(ctx context.Context, t *tick) bool {
	if t.desired.Node == nil && len(t.desired.Placements) == 0 && len(t.desired.MCPServers) == 0 {
		slog.Debug("reconcile.no_desired_state")
		// Nothing is placed: nothing is held, tuned, or in conflict.
		modelpresence.Retain(map[string]bool{})
		gpuyield.PublishPlacements(nil)
		occupancy.SetSlots(nil)
		backendrt.SetOllamaTuning(nil)
		r.surfaceEnvConflicts(nil)
		if r.mcp != nil {
			r.mcp.Apply(ctx, nil)
		}
		return false
	}

	return true
}

func (r *Reconciler) convergeMcpServers(ctx context.Context, t *tick) bool {
	// External MCP servers: start/stop/rediscover.
	// Before backends on purpose — a discovery report is small and the
	// controller may be waiting on it; a backend pull can take minutes.
	if r.mcp != nil {
		r.mcp.Apply(ctx, t.desired.MCPServers)
	}

	return true
}

func (r *Reconciler) ensureModelsDir(ctx context.Context, t *tick) bool {
	if t.desired.Node != nil {
		t.modelsDir = t.desired.Node.ModelsDir
		t.owner = t.desired.Node.SSHUser
	}

	// 1. Self-provision the models dir (root-owned parents are fine —
	// the helper container runs as root). This is what removes the
	// "ssh in and sudo install -d" manual step.
	//
	// A FAILURE HERE REFUSES THE MOUNT. It used to warn and keep going,
	// then hand the same unchecked string to StartBackend as the /models
	// bind source — so a models_dir the node had just refused to create
	// (because it named /etc, or a path outside this node's declared data
	// roots) was mounted into a controller-chosen image anyway. "Warn and
	// continue" on a security decision is how a guard becomes decorative.
	//
	// Refusing means: modelsDir goes back to "", the node falls through to
	// its OWN env-resolved /models source (MODELS_DIR / NOO_DATA_ROOT), and
	// GGUF placements that need the directory are skipped with a reason the
	// gateway is told about. Backends that do not need it still converge.
	if t.modelsDir != "" {
		if err := r.docker.EnsureHostDir(ctx, t.modelsDir, t.owner); err != nil {
			// Two very different failures reach here, and blaming the path
			// for the second one sent an operator hunting a permissions
			// problem that did not exist (host3, R50). A refused PATH is
			// this node declining the controller's instruction; a missing
			// HELPER IMAGE is this node not being finished being set up.
			// The refusal names whichever it is, with its own fix.
			if dockerpkg.IsHelperImageUnavailable(err) {
				slog.Error("reconcile.helper_image_missing",
					"dir", t.modelsDir, "error", err,
					"effect", "no host operation can run on this node: no models dir, no weight preseed")
				refusals.Record("helper_image", dockerpkg.HelperImageRef(),
					dockerpkg.HelperImageFix(r.cfg.NodeID))
			} else {
				slog.Error("reconcile.models_dir_refused",
					"dir", t.modelsDir, "owner", t.owner, "error", err,
					"effect", "this node will not mount the controller's models_dir; "+
						"gguf placements that depend on it are skipped")
				refusals.Record("models_dir", t.modelsDir, err.Error())
			}
			t.modelsDir = ""
		} else {
			refusals.Clear("models_dir", t.modelsDir)
			refusals.Clear("helper_image", dockerpkg.HelperImageRef())
		}
	}

	return true
}

// discoverNative reads what is running on this node now, and what is served
// by a process this agent does not own.
func (r *Reconciler) discoverNative(ctx context.Context, t *tick) bool {
	// 2. Converge placements.
	running, err := r.docker.RunningBackends(ctx)
	if err != nil {
		// Could not ask docker is not "nothing is running": acting on {}
		// would stop, remove and recreate healthy backends. Skip the pass.
		slog.Warn("reconcile.docker_list_failed", "error", err,
			"effect", "tick skipped: no start, recreate or stop this pass")
		return false
	}
	t.running = running
	// Backends served NATIVELY on this node (darwin: an ollama the operator
	// runs for Metal access, which Docker on a Mac cannot reach). They are
	// reported to the controller and routed to like any other backend, but
	// this loop must not try to manage them:
	//
	// a native backend has no container, so BackendLabels returns no spec
	// hash for it, decideSpecDrift sees hasLabel=false and answers
	// driftRecreate, and the reconciler would call StartBackend ->
	// ContainerCreate -> dial error on EVERY tick, forever. The existing
	// drift-stuck guard happens to bound that to one attempt per spec, but
	// that is incidental protection, not a decision — so the skip is
	// explicit, and it is logged rather than silent, because "the controller
	// asked for this and the node did not do it" is exactly the kind of
	// divergence that must never be inferred from an absence of output.
	t.native = r.nativeBackends(ctx)
	return true
}

// readFloatingRefs reads the drift signals: the spec hash stamped on each
// container, and the backends still on a floating image ref.
func (r *Reconciler) readFloatingRefs(ctx context.Context, t *tick) bool {
	// Spec-drift signal: the fingerprint we stamped on each running
	// backend's container (SpecHashLabel), so a changed placement env /
	// image / port / tls (not just model) triggers a recreate.
	specLabels, err := r.docker.BackendLabels(ctx, dockerpkg.SpecHashLabel)
	if err != nil {
		slog.Warn("reconcile.docker_list_failed", "error", err,
			"effect", "tick skipped: no start, recreate or stop this pass")
		return false
	}
	t.specLabels = specLabels
	// Backends still running on a floating ref (`:latest`, no tag) that an
	// older agent created. The spec hash cannot see it — a placement with
	// no image of its own hashes the same whichever ref the agent picked —
	// so it is its own drift signal: recreated once from the pinned ref.
	floating, err := r.docker.FloatingBackendImages(ctx)
	if err != nil {
		slog.Warn("reconcile.docker_list_failed", "error", err,
			"effect", "tick skipped: no start, recreate or stop this pass")
		return false
	}
	t.floating = floating
	return true
}

func (r *Reconciler) planEffective(ctx context.Context, t *tick) bool {
	// Multi-role placements: ONE effective placement per backend (a lone
	// placement is passed through untouched; several running ollama rows
	// merge into one daemon spec - see multirole.go).
	r.recordHarnessPlacement(t.desired.Placements)
	var envWarnings []string
	t.effective, envWarnings = effectivePlacements(t.desired.Placements)
	// The profile's ollama context default joins the ollama placement's env
	// BEFORE its spec hash is taken, so a changed default recreates the
	// container like any placement env edit.
	t.effective = withProfileContext(t.effective, harnessprofile.Current())
	r.surfaceEnvConflicts(envWarnings)
	t.ollamaRows = runningOllama(t.desired.Placements)
	t.laneRefused = r.planLaneRefusals(ctx, t)
	return true
}

func (r *Reconciler) sizeGpuYield(ctx context.Context, t *tick) bool {
	// This node's GPU facts (NVIDIA GPU, nvidia runtime, compute capability),
	// read once a tick BEFORE anything below decides where llamacpp runs:
	// gpuyield's GPU set, the prefetch, the spec hash and the start all read
	// them (dockerpkg.LlamacppGPUUsable: the CUDA image only on a node that
	// can use it).
	if r.docker != nil {
		r.docker.RefreshGPUFacts(ctx)
	}
	// The shared-GPU yield sizes what the GPU backends need from these.
	// A placement this node refuses (a lane rule) and that is not running
	// claims no GPU or slots; one that still runs keeps both.
	startable := withHeldCards(withoutRefusedUnlessRunning(t.effective, t.laneRefused, t.running), t.laneRefused, t.runningCards)
	gpuyield.PublishPlacements(gpuPlacements(startable))
	// The proxy's admission counts requests against these (occupancy).
	occupancy.SetSlots(backendSlots(startable))
	return true
}

func (r *Reconciler) prefetch(ctx context.Context, t *tick) bool {
	// Fetch the images this tick will start, concurrently, before the
	// ordered start loop (which then finds them local).
	r.prefetchImages(ctx, withoutRefused(t.effective, t.laneRefused), t.running, t.specLabels, t.floating, t.native, r.nativeOnly)
	return true
}

func (r *Reconciler) convergePlacements(ctx context.Context, t *tick) bool {
	for _, p := range t.effective {
		if p.Backend == "harness" {
			// Not a container: the host service, converged
			// through hostsvc — placed = running — and reported from
			// `is-active`, never from `docker ps`.
			r.convergeHarness(ctx, p, t.desired.Placements)
			continue
		}
		r.convergeContainer(ctx, t, p)
	}
	return true
}

// stopBackend stops one backend key's container and its door; stopBackendFn
// replaces it in tests.
func (r *Reconciler) stopBackend(ctx context.Context, backend string) error {
	if r.stopBackendFn != nil {
		return r.stopBackendFn(ctx, backend)
	}
	return r.docker.StopBackend(ctx, backend)
}

// convergeContainer converges one non-harness placement: stop it, leave a
// native backend alone, hold it for the GPU, or bring it to the placement.
func (r *Reconciler) convergeContainer(ctx context.Context, t *tick, p placement) {
	switch p.DesiredState {
	case "stopped":
		if _, ok := t.native[p.Backend]; ok {
			slog.Warn("reconcile.native_backend_not_stopped",
				"backend", p.Backend,
				"detail", "the controller asked for it to stop, but this node did not start it and will not stop a process it does not own")
			return
		}
		if r.nativeOnly(p.Backend) {
			// The native lane is this node's only lane for it: there is
			// no container to stop, and Docker is not asked.
			return
		}
		if _, ok := t.running[p.Backend]; ok {
			slog.Info("reconcile.stopping_backend", "backend", p.Backend)
			if err := r.stopBackend(ctx, p.Backend); err != nil {
				slog.Warn("reconcile.stop_failed", "backend", p.Backend, "error", err)
			} else {
				t.noteBackendChange()
			}
		}
	case "running":
		// A placement of a removed engine is refused with its replacement,
		// not skipped: `noo cluster show` says why nothing runs.
		if why := retiredBackendRefusal(p.Backend, r.cfg.NodeID); why != "" {
			slog.Error("reconcile.backend_refused", "backend", p.Backend, "reason", why)
			refusals.Record("backend_start", p.Backend, why)
			return
		}
		// A lane or device list this node will not run (lane_rules.go): the
		// refusal is recorded with its machine-readable token and nothing
		// is started or touched. A container already running keeps running.
		if why := t.laneRefused[p.Backend]; why != "" {
			slog.Error("reconcile.backend_refused", "backend", p.Backend, "reason", why)
			refusals.Record("backend_start", p.Backend, why)
			return
		}
		if model, ok := t.native[p.Backend]; ok {
			slog.Info("reconcile.native_backend_unmanaged",
				"backend", p.Backend, "running_model", model,
				"desired_model", p.Model,
				"detail", "served natively on this host; the agent reports it but does not start, stop or converge it")
			if p.Backend == "ollama" && r.native != nil {
				// Not lifecycle: the server is the operator's, the
				// MODEL is the placement's. Pull it over the same
				// loopback API the probe uses.
				// Every role's model, not just the primary.
				r.ensureOllamaModels(ctx, r.cfg.NodeID, t.ollamaRows, r.native.HasModel, r.native.Pull)
				// Report only on an adopted ollama: never repaired, never
				// refused (the server is the operator's, or the stack's).
				// The lane's runtime picks the store the check reads: the
				// stack's is ${NOO_DATA_ROOT}/ollama, not this agent's HOME.
				r.verifyOllamaModels(ctx, t.ollamaRows, adoptedLane(r.native.Runtime()))
				// Advertise what the server holds, not only what it
				// has loaded: an idle ollama has nothing loaded, and a
				// heartbeat with no model is never routed to.
				var held []string
				for _, row := range t.ollamaRows {
					hctx, hcancel := context.WithTimeout(ctx, 5*time.Second)
					if has, err := r.native.HasModel(hctx, row.Model); err == nil && has {
						held = append(held, row.Model)
					}
					hcancel()
				}
				r.native.SetHeldModels(held...)
				// Persist it so the next agent start can report this
				// model on its first heartbeat (followup i418).
				if err := r.native.SaveHeld(r.cfg.StateDir); err != nil {
					slog.Warn("reconcile.held_state_save_failed", "error", err)
				}
				// A launchd-managed ollama gets the placement env
				// through its plist (OllamaGuard.Tuning): the merged
				// env when several roles share the daemon, a lone
				// placement's own allow-listed env otherwise. A native
				// ollama is not a container, so this is the only way
				// `--env OLLAMA_FLASH_ATTENTION=1` reaches it.
				backendrt.SetOllamaTuning(nativeOllamaTuning(t.ollamaRows, harnessprofile.Current()))
			}
			// Serving again: a native-down refusal from an earlier tick
			// no longer holds.
			if r.native.NativeOnly(p.Backend) {
				r.clearBackendStart(p.Backend)
			}
			return
		}
		// A Mac (followup i1156): the native lane is the ONLY lane for a
		// backend it can serve. Nothing answers on its port, so the
		// backend is down; never fall through to a container start, which
		// dials a Docker a Mac may not have and reports a docker.sock error
		// instead of the cause. Refused every tick until it serves.
		if derr := r.nativeDownError(p.Backend); derr != nil {
			slog.Warn("reconcile.native_backend_down", "backend", p.Backend,
				"binary_present", derr.BinaryPresent, "detail", derr.Error())
			refusals.Record("backend_start", p.Backend, derr.Error())
			return
		}
		// Paused for other work on the GPU (internal/gpuyield): the
		// container is stopped ON PURPOSE. Starting it here would fight
		// the yield every tick; the yield resumes it itself.
		if gpuHeld(p) {
			if why := heldCardRefusal(p); why != "" {
				// Not the node's pause but a lent card: said as a start
				// refusal, in the style of gpu_device_busy.
				refusals.Record("backend_start", p.Backend, why)
			}
			slog.Info("reconcile.backend_paused",
				"backend", p.Backend, "paused", gpuyield.PauseReason,
				"detail", "GPU in use by other work; not starting until the GPU frees (or `noo cluster gpu release`)")
			return
		}
		curModel, isRunning := t.running[p.Backend]
		desiredHash, hashKnown := specHashWith(p, func(ref string) (string, bool) { return dockerpkg.ContentKey(ctx, ref) })
		if !hashKnown {
			if isRunning && modelname.Matches(curModel, p.Model) {
				// An image's content key could not be learned (the
				// controller's manifest route did not answer): no drift
				// decision on a guess. The running backend stays; the next
				// tick asks again.
				slog.Info("reconcile.spec_hash_unknown", "backend", p.Backend,
					"detail", "an image's content digest could not be asked of the controller; leaving the running backend")
				return
			}
			// Not running: start it, stamped with the offline key (a later
			// tick that learns the digest recreates it at most once).
			desiredHash = specHash(p)
		}
		// Converged when running with the placement's model (compare
		// basenames — detection may report a bare filename) AND the
		// stamped spec hash matches the desired one.
		// A .gguf placement is converged only while its FILE is on the node:
		// "running" includes a container Docker's restart policy keeps
		// cycling without its weights (a first placement whose preseed was
		// refused, 2026-11: Running for 17 h). A vanished file is not
		// converged, so it falls through to the start path below: that
		// re-asks the controller's store (ggufPresent, then StartBackend's
		// preseed), records the backend_start refusal when the file still
		// cannot be had, and leaves the running container alone (no stop
		// is added here: the ggufMissing path never stopped one either).
		if isRunning && modelname.Matches(curModel, p.Model) && r.ggufFileOnNode(ctx, t, p) {
			// Running as asked: an earlier start failure no longer
			// applies, unless its gguf is still missing (a container
			// left running on a refused start): re-check that one.
			if r.ggufMissing[p.Backend] != "" {
				r.ggufPresent(ctx, t, p)
			}
			if r.reverifyUnvouched(ctx, p) {
				return
			}
			r.clearBackendStart(p.Backend)
			curHash, hasLabel := t.specLabels[p.Backend]
			// Decide drift BEFORE ensuring the models: a pass that is about
			// to recreate ollama (and its door) must not start an import
			// that pushes a blob through the door being replaced. The
			// started container's readiness nudge brings the next pass,
			// which imports through the new door.
			drift := decideBackendDrift(hasLabel, curHash, desiredHash, r.driftRecreated[p.Backend], t.floating[p.Backend])
			if p.Backend == "ollama" && drift != driftRecreate {
				r.ensureHeldOllama(ctx, t)
			}
			switch drift {
			case driftConverged:
				// Fully converged — clear any prior drift bookkeeping.
				delete(r.driftRecreated, p.Backend)
				return
			case driftStuck:
				// Recreated once for this exact spec, yet the label still
				// doesn't match — don't restart-loop; wait for the desired
				// hash to change (a fresh edit) before trying again.
				slog.Warn("reconcile.spec_drift_stuck",
					"backend", p.Backend,
					"hash", shortHash(desiredHash),
					"note", "recreated once for this spec but label still absent/mismatched; not looping")
				return
			case driftRecreate:
				// Model matches but spec drifted (env/image/port/tls edit),
				// the container predates the label, or it runs on a
				// floating ref. Recreate to converge.
				slog.Info("reconcile.spec_drift",
					"backend", p.Backend,
					"old_hash", shortHash(curHash),
					"new_hash", shortHash(desiredHash),
					"label_absent", !hasLabel,
					"floating_image", t.floating[p.Backend])
				r.driftRecreated[p.Backend] = desiredHash
				// fall through to the shared start path (StartBackend
				// removes the old container and recreates it labeled).
			}
		}

		// Guard: a gguf-only engine given a NON-gguf model can never
		// start. This is the case the check below misses, because it
		// keys on the model ENDING in .gguf — so a HuggingFace repo id
		// (which is what an operator naturally types) slips straight through to a
		// permanent restart loop:
		//
		//   gguf_init_from_file: failed to open GGUF file
		//     '/models/BAAI/bge-reranker-base'
		//
		// host8's reranker looped like this for hours. Fail loudly and
		// leave the backend stopped rather than burning restarts.
		if p.Model != "" && dockerpkg.ExpectsGGUFModel(p.Backend) &&
			!strings.HasSuffix(p.Model, ".gguf") {
			slog.Error("reconcile.model_not_gguf",
				"backend", p.Backend, "model", p.Model,
				"detail", "this engine loads a gguf FILE from the models dir, not a HuggingFace repo id",
				"fix", "set the placement model to a .gguf filename (noo cluster place "+
					r.cfg.NodeID+" "+p.Backend+" <file>.gguf)")
			if p.Backend == "reranker" {
				// The upgrade case: a reranker placed with a repo id ran on
				// TEI, which is gone. Say so in the refusal `noo cluster
				// show` prints, not only in this log.
				refusals.Record("backend_start", p.Backend, retiredRerankerRefusal(r.cfg.NodeID, p.Model))
			}
			// Skipping the start is not enough. If the container already
			// exists it carries a restart policy and Docker keeps cycling
			// it independently of this loop — which is exactly what
			// happened on host8: the guard logged correctly on every
			// tick while noo-reranker went right on restarting. Detection
			// without remediation just makes the loop legible.
			// Unconditional. Gating this on RunningBackends() did not
			// work: that lists RUNNING containers, and a crash-looping
			// one flickers in and out of that view, so the check raced
			// and the stop never fired — verified on host8, where
			// model_not_gguf logged on every tick and
			// stopping_misconfigured_backend logged zero times while the
			// container kept restarting.
			//
			// Stopping a backend that is not there is harmless and
			// already logged, so there is nothing to gain from asking
			// first and a race to lose.
			slog.Warn("reconcile.stopping_misconfigured_backend",
				"backend", p.Backend,
				"reason", "model is not a gguf file")
			if err := r.stopBackend(ctx, p.Backend); err != nil {
				slog.Warn("reconcile.stop_failed",
					"backend", p.Backend, "error", err)
			} else {
				t.noteBackendChange()
			}
			return
		}

		// Guard: don't start a gguf backend whose model file is
		// missing — that's a guaranteed crash-loop. Surface it and
		// let the operator ship the file (noo cluster
		// sync-model-files) or Phase 2 auto-pull handle it.
		if t.modelsDir == "" && strings.HasSuffix(p.Model, ".gguf") && t.desired.Node != nil &&
			t.desired.Node.ModelsDir != "" {
			// The controller named a models_dir and this node refused
			// it (above). Starting anyway would mount the node's own
			// default models dir under a placement that was written
			// against a different one — a silently wrong model path.
			slog.Error("reconcile.placement_refused",
				"backend", p.Backend, "model", p.Model,
				"reason", "this node refused the controller's models_dir; see reconcile.models_dir_refused")
			refusals.Record("placement", p.Backend,
				"this node refused the controller's models_dir "+t.desired.Node.ModelsDir+
					", and this placement's model lives in it")
			return
		}
		// In the EFFECTIVE models dir (the one StartBackend mounts), not
		// only a controller-declared one, and recorded as a refusal: a
		// gguf quarantined by the preseed (docker.ggufFetchOutcome) is
		// missing here on the next pass, and starting anyway crash-loops.
		if !r.ggufPresent(ctx, t, p) {
			return
		}
		// The vLLM image's compute floor: a GPU its CUDA cannot drive would
		// crash-loop the engine. Refused, and recorded for the `backend
		// starts` verify row; the gateway refuses such a placement too.
		if why := vllmComputeRefusal(p.Backend, r.minComputeCap()); why != "" {
			slog.Error("reconcile.backend_refused", "backend", p.Backend, "reason", why)
			refusals.Record("backend_start", p.Backend, why)
			return
		}

		extraEnv := buildPlacementEnv(p)
		slog.Info("reconcile.starting_backend",
			"backend", p.Backend, "model", p.Model,
			"was_running", isRunning, "was_model", curModel)
		overrides := dockerpkg.StartOverrides{
			Image:       p.Image,
			ModelsDir:   t.modelsDir,
			ExtraEnv:    extraEnv,
			SpecHash:    desiredHash,
			Target:      dockerpkg.StartTarget(p.Backend, p.Target, p.Env),
			MemoryLimit: p.MemoryLimitBytes,
			GPUDevices:  p.GPUDevices,
		}
		if p.Backend == "ollama" {
			// Before the start: an import already pushing through the door
			// sees its reset as soon as the old container goes.
			r.noteOllamaStart(time.Now())
		}
		startErr := error(nil)
		if r.startBackendFn != nil {
			startErr = r.startBackendFn(ctx, p.Backend, p.Model, 0, overrides)
		} else {
			startErr = r.docker.StartBackend(ctx, p.Backend, p.Model, 0, overrides)
		}
		if err := startErr; err != nil {
			slog.Error("reconcile.start_failed",
				"backend", p.Backend, "error", err)
			// A drift recreate that never happened must be retried:
			// the stuck guard exists for a recreate that SUCCEEDED and
			// still reads as drift, not for one the node refused
			// (2026-09-29: a door check refused before touching the
			// container — the old one keeps running plain, and the
			// next tick must try again once the leaf has arrived).
			delete(r.driftRecreated, p.Backend)
			// A start that fails is a desired-state instruction this
			// node could not honour, and until 2026-09-14 the only
			// record of it was the log line above: `noo cluster desired`
			// went on saying Running, `noo cluster status` simply
			// omitted the backend, and the operator read half an hour
			// of `unauthorized` pulls as "not reconciled yet"
			// Record it with the error verbatim so the
			// heartbeat carries it; cleared when the backend is next
			// seen running (above) or starts (below).
			r.recordBackendStartFailure(p.Backend, err)
			return
		}
		r.backendStarted(ctx, p.Backend, p.Model)
		if p.Backend != "ollama" {
			// No readiness probe for this engine: the container is up, which
			// is what the controller's view shows. Ollama kicks when it answers.
			t.noteBackendChange()
		}
	}
}

// ensureHeldOllama is the running ollama container's model work: the
// container is up with OLLAMA_MODEL set, which says nothing about whether
// the weights are there. Pull or import what it lacks (off-tick; see
// ollamaPulls), then check the bytes it holds against the controller's
// store (off-tick; see ollama_verify.go). ollamaEnsureFn replaces it in
// tests.
func (r *Reconciler) ensureHeldOllama(ctx context.Context, t *tick) {
	if r.ollamaEnsureFn != nil {
		r.ollamaEnsureFn(ctx, t)
		return
	}
	r.ensureOllamaModels(ctx, r.cfg.NodeID, t.ollamaRows, r.docker.OllamaHasModel, r.docker.OllamaPull)
	r.verifyOllamaModels(ctx, t.ollamaRows, dockerpkg.OllamaLaneContainer)
}

// healDoorNamespaces restarts a fronted engine whose stunnel sidecar
// restarted after it (docker.HealStrandedEngines): the engine lives in the
// sidecar's network namespace (door generation 3), and a sidecar restart
// leaves it in the old one, alive and unreachable.
func (r *Reconciler) healDoorNamespaces(ctx context.Context, t *tick) bool {
	if r.docker != nil {
		r.docker.HealStrandedEngines(ctx)
	}
	return true
}

func (r *Reconciler) reportAndCleanup(ctx context.Context, t *tick) bool {
	// A harness whose placement was REMOVED is never visited by the loop
	// above, which only walks placements that exist. Stop it here.
	r.reapUnplacedHarness(ctx, t.desired.Placements)
	// Nor does a vLLM backend no longer placed keep its start refusal: the
	// compute-floor refusal's remedy IS the unplace.
	clearUnplacedVllmRefusals(t.desired.Placements)
	clearUnplacedRetiredRefusals(t.desired.Placements)
	// A placement that was removed or stopped must stop reporting a model
	// presence; only still-wanted ollama placements keep one.
	// Keys of every still-wanted ollama placement survive, including the
	// "ollama#<role>" ones; the primary keeps "ollama".
	keep := map[string]bool{}
	if len(t.ollamaRows) > 0 {
		primary := t.ollamaRows[0]
		for _, p := range t.ollamaRows {
			keep[presenceKey(p.Backend, p, primary, t.ollamaRows)] = true
		}
	}
	modelpresence.Retain(keep)
	if len(t.ollamaRows) == 0 {
		// No ollama placed: no verification result or refusal outlives it.
		r.ollamaVerify.retain(nil)
	}
	return true
}

// gpuHeld: the shared-GPU yield has this backend paused (or is about to),
// so the reconciler must not start it.
func gpuHeld(p placement) bool { return gpuyield.HoldsStart(p.Backend) }

// heldCardRefusal is the start refusal of a placement a lent card keeps down
// ("" when none of its cards is lent): `gpu_device_held: <uuid>` leads it, as
// gpu_device_busy leads the lane rules' refusals. Pure but for the yield's
// own table of lent cards.
func heldCardRefusal(p placement) string {
	u := gpuyield.HeldCardOf(p.Backend, p.GPUDevices)
	if u == "" {
		return ""
	}
	return fmt.Sprintf("gpu_device_held: card %s is lent (noo cluster gpu hold --gpu); %s is not started on it until the hold ends", u, p.Backend)
}

// gpuPlacements is what the shared-GPU yield needs to know of the
// placements: the running ones, and how big they are.
func gpuPlacements(ps []placement) []gpuyield.Placed {
	var out []gpuyield.Placed
	for _, p := range ps {
		if p.DesiredState != "running" || p.Backend == "harness" {
			continue
		}
		out = append(out, gpuyield.Placed{Backend: p.Backend, Target: p.Target, Env: p.Env, MemoryLimitBytes: p.MemoryLimitBytes, GPUDevices: p.GPUDevices})
	}
	return out
}

// ensureOllamaModel makes the ollama container hold the placement's model.
// `ollama list` is cheap and runs on the tick; the pull itself can take many
// minutes and runs in its own goroutine, one per model at a time, with a
// backoff after failure. A model the container already has (harrier from
// import-model, a tag pulled earlier) costs one exec per tick and no pull.
//
// `has` and `pull` are the lane: the container's (`docker.OllamaHasModel` /
// `OllamaPull`, exec in noo-ollama) or the native one's (`backendrt.Native`,
// loopback API). The bookkeeping is shared — a model is one pull however it
// is served.
func (r *Reconciler) ensureOllamaModel(
	ctx context.Context,
	node string,
	key string,
	p placement,
	has func(context.Context, string) (bool, error),
	pull func(context.Context, string) (string, error),
) {
	model := strings.TrimSpace(p.Model)
	if model == "" || has == nil || pull == nil {
		return
	}
	role := p.Role
	if role == "" {
		role = "chat"
	}
	hctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	hasIt, err := has(hctx, model)
	cancel()
	if err != nil {
		// Could not ask: unknown, not absent.
		modelpresence.Clear(key)
		// The verify row says why after repeated failures (i1067).
		r.ollamaVerify.notePresenceErr(model, err)
		slog.Warn("reconcile.ollama_model_check_failed", "model", model, "error", err)
		return
	}
	if hasIt {
		modelpresence.Set(key, modelpresence.Entry{Model: model, Role: role, Present: true})
		refusals.Clear("placement_model", key)
		return
	}
	// The container is up and the model is not in it. Report that, whatever
	// happens next: ACTUAL must not read Running for a node that 404s.
	importOnly := r.resolveImportOnly(ctx, model)
	modelpresence.Set(key, modelpresence.Entry{Model: model, Role: role, Present: false, ImportOnly: importOnly})
	if importOnly {
		// Published through the controller's store (harrier), not the public
		// registry: `ollama pull` would 404 forever, so it is never tried.
		// Import it from the store instead — the same fetch-verify-create
		// `noo cluster import-model` runs. Until 2026-10-10 reconcile only
		// logged the remedy every tick and left the placement stuck.
		r.startOllamaImport(ctx, node, key, model, role)
		return
	}
	r.pullMu.Lock()
	st := r.ollamaPulls[model]
	if !shouldStartOllamaPull(st, time.Now()) {
		r.pullMu.Unlock()
		return
	}
	if st == nil {
		st = &ollamaPullState{}
		r.ollamaPulls[model] = st
	}
	st.inFlight = true
	r.pullMu.Unlock()

	slog.Info("reconcile.ollama_pull_start", "model", model,
		"detail", "placement names a registry tag the container does not hold yet")
	go func() {
		// ctx is the Run context (agent lifetime), not the tick: the pull
		// outlives the pass but still stops at shutdown.
		// A short in-pull retry for a registry blip first (both lanes, docker
		// and native, pass through here); only what still fails takes the
		// ollamaPullRetryAfter backoff below.
		sleep := r.pullSleep
		if sleep == nil {
			sleep = sleepCtx
		}
		out, err := pullWithRetry(ctx, model, pull, sleep)
		r.pullMu.Lock()
		defer r.pullMu.Unlock()
		st.inFlight = false
		if err != nil {
			st.failures++
			st.lastFailed = time.Now()
			slog.Error("reconcile.ollama_pull_failed", "model", model, "error", err,
				"failures", st.failures, "retry_after", ollamaPullRetryAfter.String())
			return
		}
		st.failures = 0
		st.lastFailed = time.Time{}
		slog.Info("reconcile.ollama_pull_done", "model", model, "detail", plainLastLine(out))
	}()
}

// resolveImportOnly asks the store whether `model` is import-only. A store
// that could not be asked (timeout, transport) falls back to what an
// earlier answer said, and otherwise to "not import-only" — the registry
// pull this node did before the store existed.
func (r *Reconciler) resolveImportOnly(ctx context.Context, model string) bool {
	if r.storeHas == nil {
		return false
	}
	sctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	in, err := r.storeHas(sctx, model)
	cancel()
	r.pullMu.Lock()
	defer r.pullMu.Unlock()
	if r.knownImportOnly == nil {
		r.knownImportOnly = map[string]bool{}
	}
	if err != nil {
		known := r.knownImportOnly[model]
		slog.Warn("reconcile.ollama_model_store_check_failed", "model", model, "error", err,
			"assumed_import_only", known,
			"detail", "could not ask the controller store whether it publishes this model; this is not an answer that it does not")
		return known
	}
	r.knownImportOnly[model] = in
	return in
}

// importRemedy is the operator's manual path for a model reconcile could
// not import.
func importRemedy(node, model, role string) string {
	return "noo cluster import-model " + node + " " + model + " --place --role " + role
}

// startOllamaImport imports a placed import-only model from the controller
// store, off the tick, with the same one-in-flight + backoff bookkeeping as
// a registry pull. A failure is recorded as a placement_model refusal with
// the reason and the manual remedy, and logged loudly every time it fails.
func (r *Reconciler) startOllamaImport(ctx context.Context, node, key, model, role string) {
	fix := importRemedy(node, model, role)
	if r.importModel == nil {
		slog.Error("reconcile.ollama_model_import_only_missing",
			"model", model, "backend", key, "fix", fix,
			"detail", "import-only model is absent and this agent has no import path; not pulling it from the public registry")
		refusals.Record("placement_model", key,
			model+" is import-only (not on the public registry) and this node's ollama does not hold it; run `"+fix+"`")
		return
	}
	r.pullMu.Lock()
	st := r.ollamaPulls[model]
	if !shouldStartOllamaPull(st, time.Now()) {
		r.pullMu.Unlock()
		return
	}
	if st == nil {
		st = &ollamaPullState{}
		r.ollamaPulls[model] = st
	}
	st.inFlight = true
	r.pullMu.Unlock()

	slog.Info("reconcile.ollama_import_start", "model", model, "backend", key,
		"detail", "placed import-only model is absent; importing it from the controller store (never the public registry)")
	go func() {
		// Bounded: the import's own fetch allows 60 min per file and the
		// create 30 min; this caps the whole thing so a wedged import
		// cannot hold the in-flight slot forever.
		// ctx is the Run context, so the import outlives the pass but stops
		// at shutdown.
		ictx, cancel := context.WithTimeout(ctx, 2*time.Hour)
		defer cancel()
		out, err := r.importModel(ictx, model)
		r.pullMu.Lock()
		defer r.pullMu.Unlock()
		st.inFlight = false
		if err != nil {
			// Never a substring of err's text: doorNotUp reads its type.
			notUp := doorNotUp(err)
			replaced := !notUp && doorReplaced(err, r.ollamaStartedAt, time.Now())
			if (notUp || replaced) && st.doorRetries < len(importDoorRetryAfter) {
				wait := importDoorRetryAfter[st.doorRetries]
				st.doorRetries++
				detail := "the import could not dial ollama's door (not up yet); retrying shortly, without the " + ollamaPullRetryAfter.String() + " backoff"
				if replaced {
					detail = "the import's push was cut off by an ollama door this agent just replaced; retrying shortly, without the " + ollamaPullRetryAfter.String() + " backoff"
				}
				slog.Warn("reconcile.ollama_import_door_not_up", "model", model, "backend", key,
					"error", err, "quick_retry", st.doorRetries, "of", len(importDoorRetryAfter), "retry_in", wait.String(),
					"door_replaced", replaced, "detail", detail)
				r.after(wait, r.Nudge)
				return
			}
			if !notUp && !replaced {
				st.doorRetries = 0
			} else if st.doorRetries == len(importDoorRetryAfter) {
				st.doorRetries++ // logged once until a success or an answered failure
				slog.Warn("reconcile.ollama_import_door_retries_spent", "model", model, "backend", key,
					"quick_retries", len(importDoorRetryAfter),
					"detail", "ollama's door never answered the quick retries; the normal backoff applies")
			}
			st.failures++
			st.lastFailed = time.Now()
			slog.Error("reconcile.ollama_import_failed", "model", model, "backend", key,
				"error", err, "failures", st.failures, "retry_after", ollamaPullRetryAfter.String(), "fix", fix)
			refusals.Record("placement_model", key,
				model+" is import-only and importing it from the controller store failed: "+err.Error()+
					"; reconcile retries every "+ollamaPullRetryAfter.String()+", or run `"+fix+"`")
			return
		}
		st.failures = 0
		st.doorRetries = 0
		st.lastFailed = time.Time{}
		// The next tick sees the model held and clears presence + refusal;
		// clearing the refusal now just keeps the window honest.
		refusals.Clear("placement_model", key)
		slog.Info("reconcile.ollama_import_done", "model", model, "backend", key, "detail", out)
		// Now, not a full interval later: the next pass sees the model
		// held and schedules its verification in that same pass. Only on
		// success; a failure waits out its backoff (the rule above
		// startReadyWithin).
		r.Nudge()
	}()
}

// ansiEscapeRe matches the two escape-sequence shapes a TTY-aware CLI
// emits at the start of a session: OSC (`\x1b]...` terminated by BEL or
// ST/`\x1b\`), used for terminal queries like "what's your background
// color?", and CSI (`\x1b[...<letter>`), used for cursor moves and mode
// toggles. `ollama pull`'s progress bar also rewrites a line in place with
// bare `\r`, which is not an escape sequence and is handled separately in
// plainLastLine by splitting on it.
var ansiEscapeRe = regexp.MustCompile(`\x1b(?:\][^\x07]*(?:\x07|\x1b\\)|\[[0-9;?]*[a-zA-Z])`)

// plainLastLine is lastLine for output that may carry a TTY's escape
// sequences and carriage-return progress updates — the shape `ollama pull`
// produced when its exec ran with a TTY (fixed to run without one, but this
// stays defensive for anything upstream that still attaches one). It strips
// CSI/OSC escapes, treats both \r and \n as line breaks (a `\r`-updated
// progress bar is many "lines" sharing one terminal row), and returns the
// last non-empty one — e.g. "success" for a completed pull.
func plainLastLine(s string) string {
	clean := ansiEscapeRe.ReplaceAllString(s, "")
	clean = strings.ReplaceAll(clean, "\r", "\n")
	lines := strings.Split(clean, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if line := strings.TrimSpace(lines[i]); line != "" {
			return line
		}
	}
	return ""
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// placementEnvAllowed decides whether a CONTROLLER-supplied placement env
// key may reach a backend container.
//
// Placement `env` is a raw jsonb blob the gateway ships verbatim
// (routes/cluster.rs desired_config_get). It was merged into the container
// environment with no filter at all, which made it a general-purpose
// injection point into a root container: LD_PRELOAD, PATH,
// NVIDIA_VISIBLE_DEVICES, a backend's own credential variables. The
// placement's job is to TUNE a backend, so the allow-list is the tuning
// vocabulary and nothing else.
//
// The rule, in one line: a placement may set model/runtime tuning keys the
// backend specs already declare. It may never set a credential, a loader
// path, or anything the process environment interprets before main().
//
// Documented in docs/security/node-agent.md. Widening it is a code change
// in the agent — not a DB row, and not an env var, because "the controller
// can add keys to the allow-list" is not an allow-list.
func placementEnvAllowed(key string) bool {
	if _, ok := placementEnvExact[key]; ok {
		return true
	}
	for _, pfx := range placementEnvPrefixes {
		if strings.HasPrefix(key, pfx) {
			return true
		}
	}
	return false
}

// placementEnvExact are the single keys a placement may set.
var placementEnvExact = map[string]struct{}{
	// Model selection / paths inside the container's own mounts.
	"MODEL_PATH": {}, "MODEL_ID": {}, "MODEL_NAME": {},
	// Ports and bind address (also derived from placement.port).
	"PORT": {}, "HOST": {},
	// llama.cpp / GGUF runtime sizing.
	"N_GPU_LAYERS": {}, "N_CTX": {}, "N_THREADS": {}, "N_BATCH": {}, "N_PARALLEL": {},
	// GPU sizing shared by vLLM and friends.
	"GPU_MEMORY_UTILIZATION": {}, "TENSOR_PARALLEL_SIZE": {}, "GPU_COUNT": {},
	// ollama.
	"OLLAMA_MODEL": {}, "OLLAMA_HOST": {}, "OLLAMA_NUM_PARALLEL": {},
	"OLLAMA_KEEP_ALIVE": {}, "OLLAMA_MAX_LOADED_MODELS": {},
	// The daemon-wide default context window for chat models. Embed
	// requests send their own options.num_ctx, so raising it leaves an
	// embedder sharing the same ollama alone. A vendor CLI harness needs it:
	// Claude Code's system prompt overflows ollama's 4096 default and the
	// model answers a truncated prompt (node-mac probe, 2026-10-19).
	"OLLAMA_CONTEXT_LENGTH": {},
	// Attention kernel and KV-cache quantisation. On a unified-memory Mac
	// these are the difference between a 32k context that fits and one
	// that swaps (node-mac, 2026-10-21: flash attention + q8_0 cache).
	"OLLAMA_FLASH_ATTENTION": {}, "OLLAMA_KV_CACHE_TYPE": {},
	// Log level of the served process. Not a secret, frequently needed.
	"LOG_LEVEL": {}, "RUST_LOG": {},
}

// placementEnvPrefixes are the families a placement may set. Each is a
// backend's own tuning namespace, and none of them is read by the dynamic
// loader or the C runtime.
//
// Deliberately NOT here: LD_*, PATH, HOME, PYTHON* (PYTHONPATH and
// PYTHONSTARTUP both execute attacker-chosen code at interpreter start),
// NVIDIA_* (device visibility is the node's decision), HF_TOKEN /
// HUGGING_FACE_HUB_TOKEN and every other credential, NOO_* (the agent's own
// namespace), NATS_* and DOCKER_HOST.
var placementEnvPrefixes = []string{
	"VLLM_",      // vLLM tuning (parsers, max-model-len, quantization, V2 runner…)
	"LLAMA_ARG_", // llama-server's own argument environment
	"RERANK_",    // reranker engine/model/ctx/threads
}

// buildPlacementEnv translates placement port/tls/env into container env.
//
// Only allow-listed keys survive; a refused key is LOGGED, never silently
// dropped, because a placement whose env did not take effect is otherwise
// indistinguishable from one that did.
func buildPlacementEnv(p placement) map[string]string {
	env := map[string]string{}
	for k, v := range p.Env {
		if !placementEnvAllowed(k) {
			slog.Warn("reconcile.placement_env_refused",
				"backend", p.Backend, "key", k,
				"detail", "placement env may only carry model/runtime tuning keys; "+
					"credentials and loader variables are the node's, not the controller's",
				"fix", "set node-local values in /etc/noo-node-agent.env, or extend the "+
					"allow-list in reconcile.placementEnvExact/placementEnvPrefixes")
			refusals.Record("placement_env", p.Backend+"/"+k,
				"placement env key is not on this node's tuning allow-list")
			continue
		}
		env[k] = v
	}
	if p.Port > 0 {
		port := fmt.Sprintf("%d", p.Port)
		env["PORT"] = port
		env["LLAMA_ARG_PORT"] = port
	}
	// TLS flag is consumed by SchemeFor() on the *client* side; backends
	// that serve TLS natively read their own env (left to p.Env).
	return env
}

// volatileEnvKeys are env keys EXCLUDED from the spec hash because the agent
// injects or resolves them nondeterministically at start time — hashing them
// would report false drift on a placement that never changed:
//
//   - HF_HUB_OFFLINE  — set to "1" on a placed node once stageHFModel() verified weights from
//     the controller store; depends on cache state, not on the placement.
//   - N_GPU_LAYERS    — the "auto" sentinel resolves to 999 (GPU) or 0 (CPU)
//     per node in buildEnvList, so the effective value is node-dependent.
//   - PORT / LLAMA_ARG_PORT / LLAMA_ARG_HOST / HOST — derived by
//     buildPlacementEnv / StartBackendSDK from the placement's Port (which is
//     hashed as its own field) and fixed host bindings, not free-form config.
//
// These are agent-side additions; the controller normally doesn't put them in
// placement.Env, but excluding them here is defense-in-depth so a hand-set one
// can't churn the hash.
var volatileEnvKeys = map[string]bool{
	"HF_HUB_OFFLINE": true,
	"N_GPU_LAYERS":   true,
	"PORT":           true,
	"LLAMA_ARG_PORT": true,
	"LLAMA_ARG_HOST": true,
	"HOST":           true,
}

// specHash is a stable fingerprint of a placement's effective, operator-facing
// spec: model + image + port + tls + the non-volatile env (sorted KEY=VALUE).
// It is stamped on the container (SpecHashLabel) at start and re-computed each
// reconcile pass; a difference means the desired spec changed (an env/image/
// port/tls edit that the model-name check alone misses) and the container must
// be recreated. MUST be deterministic across ticks for an unchanged placement.
func specHash(p placement) string {
	sum, _ := specHashWith(p, offlineContentKey)
	return sum
}

// contentKeyFn is an image ref's content identity for the hash, and whether
// it is known (dockerpkg.ContentKey in production).
type contentKeyFn func(ref string) (string, bool)

// offlineContentKey keys a digest-pinned ref by repo@digest and any other
// ref by itself: ContentKey without the controller lookup.
func offlineContentKey(ref string) (string, bool) {
	if strings.Contains(ref, "@sha256:") {
		return dockerpkg.ContentKey(context.Background(), ref)
	}
	return ref, true
}

// specHashWith is specHash with each image keyed by its CONTENT (proposal
// i935): a digest-pinned ref by repo@digest, a tag-only one by the
// controller manifest's lock digest when the controller vouches one. A roll
// that only re-tags an image then changes no hash and recreates nothing
// (the 0.6.26 roll recreated node-b's and node-pi's Ollama twice each for
// identical digests). known=false: a key could not be learned this tick;
// the caller makes no drift decision on it.
func specHashWith(p placement, key contentKeyFn) (string, bool) {
	h := sha256.New()
	// Field-tagged, newline-delimited canonical form — tags prevent a value
	// from one field colliding with another (e.g. model="a\nimage=b").
	fmt.Fprintf(h, "model=%s\n", p.Model)
	img, ok := key(p.Image)
	if !ok {
		return "", false
	}
	fmt.Fprintf(h, "image=%s\n", img)
	fmt.Fprintf(h, "port=%d\n", p.Port)
	fmt.Fprintf(h, "tls=%t\n", p.TLS)
	// The DOOR the agent creates a backend with is part of its spec: a
	// container created by an older agent (vLLM without --ssl-cert-reqs,
	// no stunnel sidecar) must be recreated once the binary rolls, with no
	// placement edit — the placement did not change, the agent did.
	fmt.Fprintf(h, "door=%d\n", dockerpkg.BackendDoorGeneration)
	// Likewise the env the agent stamps on every backend regardless of the
	// placement (the vendor telemetry switches, dockerpkg/telemetry.go): a
	// container created without them is recreated once when the agent rolls.
	fmt.Fprintf(h, "envgen=%d\n", dockerpkg.BackendEnvGeneration)
	// macOS publishes the door on host loopback (dockerpkg.LoopbackDoorPublish)
	// — a container created without that binding must be recreated once.
	// Folded in ONLY there, so a Linux node's hash (and its running
	// backends) is unchanged by this line.
	if dockerpkg.LoopbackDoorPublish() {
		fmt.Fprintf(h, "doorpublish=loopback\n")
	}
	// The hardware target decides the container's GPU device, so a change
	// must recreate it. Folded in ONLY when declared, so every placement
	// from before targets existed keeps the hash it had.
	if p.Target != "" {
		fmt.Fprintf(h, "target=%s\n", p.Target)
	}
	// The images the node derives from its OWN release, which the
	// placement does not carry: the release-built backend image (only when
	// the placement names none) and the door sidecar's. A stack roll moves
	// NOO_IMAGE_TAG and nothing else, so without these a backend kept the
	// previous release's image until something unrelated recreated it
	// (node-a 2026-10-28: noo-llamacpp and noo-stunnel-llamacpp on v0.6.12
	// after the 0.6.13 roll). Folded in only when set, so a node with no
	// release pin, and a backend on an upstream image, keep their hash.
	if p.Image == "" {
		if img := dockerpkg.ReleaseBackendImage(p.Backend, dockerpkg.StartTarget(p.Backend, p.Target, p.Env)); img != "" {
			k, ok := key(img)
			if !ok {
				return "", false
			}
			fmt.Fprintf(h, "releaseimage=%s\n", k)
		}
	}
	if img := dockerpkg.ReleaseSidecarImage(p.Backend); img != "" {
		k, ok := key(img)
		if !ok {
			return "", false
		}
		fmt.Fprintf(h, "sidecarimage=%s\n", k)
	}
	// Likewise the derived memory limit: a new limit needs a new container.
	if p.MemoryLimitBytes > 0 {
		fmt.Fprintf(h, "memlimit=%d\n", p.MemoryLimitBytes)
	}
	// The lane and the cards are part of a container's spec, folded in ONLY
	// when set: a default-lane placement with no device list keeps the hash
	// it had before lanes existed (spec_hash_golden_test.go).
	if lane := backendkey.LaneOf(p.Backend); lane != "" {
		fmt.Fprintf(h, "lane=%s\n", lane)
	}
	if len(p.GPUDevices) > 0 {
		fmt.Fprintf(h, "gpu_devices=%s\n", strings.Join(p.GPUDevices, ","))
	}

	keys := make([]string, 0, len(p.Env))
	for k := range p.Env {
		if volatileEnvKeys[k] {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(h, "env.%s=%s\n", k, p.Env[k])
	}
	return hex.EncodeToString(h.Sum(nil)), true
}

// driftDecision is what to do for a running backend whose model already
// matches the placement, based on the stamped spec label and our per-backend
// recreate bookkeeping.
type driftDecision int

const (
	driftConverged driftDecision = iota // label present and matches desired
	driftRecreate                       // drift or absent label; recreate now
	driftStuck                          // already recreated for this hash; skip
)

// decideSpecDrift is the pure core of the drift check. curHash is the spec
// label read off the running container ("" when the label is absent — a
// container that predates this feature); lastRecreated is the desired hash we
// most recently recreated this backend for (empty when we never have).
//
// An absent-or-mismatched label is drift and triggers ONE recreate; if the
// next pass still shows a non-matching label for the SAME desired hash, we
// return driftStuck instead of looping. desiredHash is always a non-empty
// sha256 hex, so the lastRecreated=="" default never spuriously matches.
func decideSpecDrift(hasLabel bool, curHash, desiredHash, lastRecreated string) driftDecision {
	if hasLabel && curHash == desiredHash {
		return driftConverged
	}
	if lastRecreated == desiredHash {
		return driftStuck
	}
	return driftRecreate
}

// decideBackendDrift is decideSpecDrift plus the floating-image signal:
// floatingImage is the ref a running container was created from when it can
// move under it ("" when pinned). A converged spec on a floating ref is still
// drift, recreated ONCE for the desired hash like any other — a refusal at
// start (the controller itself naming :latest) leaves the old container
// running, and the stuck guard keeps it from looping.
func decideBackendDrift(hasLabel bool, curHash, desiredHash, lastRecreated, floatingImage string) driftDecision {
	d := decideSpecDrift(hasLabel, curHash, desiredHash, lastRecreated)
	if d != driftConverged || floatingImage == "" {
		return d
	}
	if lastRecreated == desiredHash {
		return driftStuck
	}
	return driftRecreate
}

// shortHash returns a log-friendly prefix of a hex hash ("" stays "").
func shortHash(h string) string {
	if len(h) > 8 {
		return h[:8]
	}
	return h
}

func (r *Reconciler) fetch(ctx context.Context) (*desiredConfig, error) {
	url := fmt.Sprintf("%s/api/cluster/nodes/%s/desired-config",
		r.cfg.ControllerURL, r.cfg.NodeID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	if r.cfg.ClusterSecret != "" {
		if err := auth.SetClusterAuth(req, r.cfg.NodeID, r.cfg.ClusterSecret); err != nil {
			return nil, err
		}
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
		return nil, fmt.Errorf("desired-config HTTP %d: %s", resp.StatusCode, body)
	}
	var out desiredConfig
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	// The controller decides strictness, per node, on every read.
	auth.SetRequireTargetNode(out.RequireTargetNode)
	return &out, nil
}

// embedBackends are the backends that can serve this node's embeddings.
// Their door (container name, port, scheme) is the docker package's
// backendDoors table — one declaration, the same one the inference proxy
// dials; the /embed proxy resolves the URL from Target.Backend at request
// time (dockerpkg.BackendDialURL) so a pre-door container and a sidecar-
// fronted one are both reached as they run.
var embedBackends = map[string]bool{
	"ollama":   true, // ollama's OpenAI-compatible /v1/embeddings
	"llamacpp": true, // llama-server --embedding
}

// resolveEmbedTarget picks the backend this node is DECLARED to serve
// embeddings from, using the placement role rather than guessing from
// container names. BaseURL is the backend's door as an agent-started
// backend is created with it (informational; the proxy re-resolves).
//
// Returns the zero Target when no placement carries role=embed. Callers
// must treat that as unknown and fall back deliberately — an empty result
// is the honest answer for a node that has no declared embedder, and is
// also what a pre-role gateway produces (it omits `role`, so everything
// reads as chat).
func resolveEmbedTarget(placements []placement) embedtarget.Target {
	for _, p := range placements {
		if p.Role != "embed" || p.DesiredState == "stopped" {
			continue
		}
		if p.Backend == retiredBackendEmbedding {
			// Refused in convergeContainer, with the replacement; it is not
			// an unmapped backend to add to the table.
			continue
		}
		if !embedBackends[p.Backend] {
			slog.Warn("reconcile.embed_backend_unmapped",
				"backend", p.Backend,
				"hint", "add it to embedBackends (and its door to the docker package's backendDoors)")
			continue
		}
		return embedtarget.Target{
			BaseURL: dockerpkg.BackendURL(p.Backend, ""),
			Backend: p.Backend,
			Model:   p.Model,
		}
	}
	return embedtarget.Target{}
}

// resolveEmbedTargets is every embedder this node is DECLARED to serve, one
// per running role=embed row (a node may serve several embedding spaces),
// ordered by model so the primary is stable. resolveEmbedTarget's rules apply
// to each row.
func resolveEmbedTargets(placements []placement) []embedtarget.Target {
	var embeds []placement
	for _, p := range placements {
		if p.Role == "embed" {
			embeds = append(embeds, p)
		}
	}
	sort.SliceStable(embeds, func(i, j int) bool { return embeds[i].Model < embeds[j].Model })
	var out []embedtarget.Target
	for _, p := range embeds {
		if t := resolveEmbedTarget([]placement{p}); t != (embedtarget.Target{}) {
			out = append(out, t)
		}
	}
	return out
}

// publishEmbedTarget records the node's declared embedders and logs when
// they change. (No on-demand gossip hook exists: the announcer re-derives
// capabilities from embedtarget each of its own intervals.)
func (r *Reconciler) publishEmbedTarget(placements []placement) {
	prev := embedtarget.All()
	next := resolveEmbedTargets(placements)
	embedtarget.SetAll(next)
	if !slices.Equal(prev, next) {
		old, cur := embedtarget.Target{}, embedtarget.Target{}
		if len(prev) > 0 {
			old = prev[0]
		}
		if len(next) > 0 {
			cur = next[0]
		}
		slog.Info("reconcile.embed_target_changed",
			"from_backend", old.Backend, "from_model", old.Model,
			"to_backend", cur.Backend, "to_model", cur.Model,
			"targets", len(next))
	}
}

// surfaceEnvConflicts logs and records each ollama env conflict
// (refusal placement_env_conflict, target "ollama/<KEY>") and clears the
// ones that no longer conflict.
func (r *Reconciler) surfaceEnvConflicts(warnings []string) {
	now := map[string]bool{}
	for _, w := range warnings {
		key := w
		if i := strings.Index(w, ":"); i > 0 {
			key = w[:i]
		}
		target := "ollama/" + key
		now[target] = true
		slog.Warn("reconcile.placement_env_conflict", "detail", w)
		refusals.Record("placement_env_conflict", target, w)
	}
	for target := range r.envConflicts {
		if !now[target] {
			refusals.Clear("placement_env_conflict", target)
		}
	}
	r.envConflicts = now
}

// egressReaderFor is the production egress reader: systemd hosts only (the
// hold-off is a systemd drop-in; elsewhere nothing is read and nothing is
// gated).
func egressReaderFor(h hostsvc.Service) func(ctx context.Context) hostsvc.Egress {
	if h == nil || h.Runtime() != "systemd" {
		return nil
	}
	rd := hostsvc.DefaultEgressReader()
	return rd.Read
}

// adoptedLane is the verifier lane of an adopted ollama with runtime rt: the
// stack's on the controller's own node, else a native one. Never the
// container lane, which repairs.
func adoptedLane(rt string) string {
	if rt == dockerpkg.OllamaLaneStack {
		return dockerpkg.OllamaLaneStack
	}
	return dockerpkg.OllamaLaneNative
}

// ollamaVerifier is the production check: one verifier per lane (the
// container's store, a native ollama's, or the stack's), built once.
func ollamaVerifier(c *dockerpkg.Client) func(context.Context, string, string) dockerpkg.OllamaVerifyResult {
	lanes := [3]string{dockerpkg.OllamaLaneContainer, dockerpkg.OllamaLaneNative, dockerpkg.OllamaLaneStack}
	var once [3]sync.Once
	var vs [3]*dockerpkg.OllamaVerifier
	return func(ctx context.Context, model string, lane string) dockerpkg.OllamaVerifyResult {
		i := 0
		for j, l := range lanes {
			if l == lane {
				i = j
			}
		}
		once[i].Do(func() { vs[i] = c.NewOllamaVerifier(lanes[i]) })
		return vs[i].Verify(ctx, model)
	}
}
