// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

// Package gpuyield shares a node's GPU with work that is not noomesh's.
//
// Nodes are multipurpose: the same box plays VR, trains models and runs a
// realtime voice stack. When something OUTSIDE noomesh needs the GPU the
// agent stays up, gives the GPU back (stops — never removes — its own GPU
// backend containers), says so on every heartbeat (`gpu_contention`), and
// starts them again on its own once the GPU has stayed free. Before this,
// the only way to free host3's GPU was to stop the agent, and the node
// vanished from the mesh (2026-10-16).
//
// Attribution. A GPU process is OURS when it runs in ANY noomesh container on
// the host (the agent's backends, the compose-managed controller stack such
// as noo-ollama-embed, name-only orphans; matched by the container id in the
// process's cgroup, see attribute); a process that cannot be attributed is
// UNKNOWN and never yields; everything else is foreign and is only ever measured — never
// signalled, stopped or reconfigured. Where nvidia-smi cannot name PIDs
// (WSL2: "[Not Found]"), ours is the expected footprint of the GPU backends
// running and foreign is the rest of memory.used ("memory-accounting").
//
// Policy (automatic): pressure is foreign usage above NOO_GPU_YIELD_FOREIGN_MB,
// or too little GPU left for what the placed GPU backends need. Pressure
// held for NOO_GPU_YIELD_AFTER_S (60 s) yields; the GPU staying clear for
// NOO_GPU_RESUME_AFTER_S (120 s) resumes. NOO_GPU_YIELD=off never yields.
// A probe timeout does not count as pressure for NOO_GPU_TIMEOUT_GRACE_S
// (300 s) after one of OUR GPU backends starts or is resumed: on WSL2 a vLLM
// loading its weights stalls nvidia-smi itself, and reading that as a
// Windows program made node-a yield to its own backend every few minutes
// (2026-11-07). Measured foreign use is never graced.
// A probe that answered before and now misses its deadline (nvidia-smi
// stalls while a Windows program loads the GPU on WSL2) counts as pressure
// too; only measured clear readings resume. A node whose probe never
// answered, and no-nvidia / unified-memory / driver-lost, never yield.
//
// Hold (operator): `noo cluster gpu hold <node>` pauses now and never
// auto-resumes; `release` hands the node back to the automatic policy. That
// is how the operator hands the GPU to a stack that refuses to start while
// the GPU is occupied (pai-voice): hold, start it, later stop it, release.
// A hold is an owned lease (operation id, owner, generation) and, by
// default, drains the GPU backends before it stops them: see lease.go.
package gpuyield

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/noomesh/noomesh/node-agent-go/internal/backendkey"
	"github.com/noomesh/noomesh/node-agent-go/internal/docker"
	"github.com/noomesh/noomesh/node-agent-go/internal/hardware"
)

// States reported in gpu_contention.state.
const (
	StateFree    = "free"    // no foreign GPU use worth naming
	StateShared  = "shared"  // foreign use present, our backends still fit and run
	StateYielded = "yielded" // automatic: our GPU backends are paused for foreign work
	StateHeld    = "held"    // operator hold: paused, no auto-resume until release
	// StateDraining: a hold in mode drain is waiting for the GPU backends'
	// requests in flight to finish; nothing new is admitted, nothing is
	// stopped yet. Ends in held, or the hold is aborted (needs_attention).
	StateDraining = "draining"
)

// Methods reported in gpu_contention.method.
const (
	MethodNVML       = "nvml" // reserved: a cgo build with NVML
	MethodSMI        = "nvidia-smi"
	MethodAccounting = "memory-accounting"
	// The *Unattributed methods: some GPU memory could not be assigned to
	// noomesh or to someone else (no docker access, PID gone, PIDs hidden and
	// a noomesh GPU container of unknown size). That memory is reported as
	// unknown_mb and NEVER counted as foreign: the node does not yield on it.
	MethodSMIUnattributed        = "nvidia-smi-unattributed"
	MethodAccountingUnattributed = "memory-accounting-unattributed"
	MethodNotMeasured            = "not-measured"
)

// PauseReason is what a paused backend is marked with.
const PauseReason = "gpu_in_use_by_other"

// sharedFloorMB is the foreign GPU use at or below which the GPU is NOT
// "shared": max(sharedFloorMinMB, sharedFloorPercent% of the card). Residue
// is not a competing workload: pai-voice drained to idle still holds
// ~113 MiB, a bare-metal driver/Xorg a few hundred, and the WSL/Windows
// desktop compositor ~316 MiB (node-a, 2026-11-11). "shared" demotes the
// node's GPU backends at routing (classes.rs gpu_shared), so a 256 MiB
// floor sent every default-class chat from node-a's vLLM to a slower node
// because of the desktop (since 0.6.7). An unknown total uses the minimum.
const (
	sharedFloorMinMB   = 1024
	sharedFloorPercent = 5
)

func sharedFloorMB(totalMB int) int {
	if f := totalMB * sharedFloorPercent / 100; f > sharedFloorMinMB {
		return f
	}
	return sharedFloorMinMB
}

// Docker is the container surface the yield needs (internal/docker.Client).
type Docker interface {
	GPUBackendContainers(ctx context.Context) ([]docker.GPUBackend, error)
	StopContainerGraceful(ctx context.Context, id string, timeoutS int) error
	StartContainer(ctx context.Context, id string) error
	// NoomeshContainers is every container that is noomesh's on this host
	// (stack, agent backends, orphans), for GPU attribution.
	NoomeshContainers(ctx context.Context) ([]docker.NoomeshContainer, error)
}

// Config is the operator's knobs (env, read once at start).
type Config struct {
	Enabled     bool          // NOO_GPU_YIELD != off
	ForeignMB   int           // NOO_GPU_YIELD_FOREIGN_MB, default 2048
	YieldAfter  time.Duration // NOO_GPU_YIELD_AFTER_S, default 60s
	ResumeAfter time.Duration // NOO_GPU_RESUME_AFTER_S, default 120s
	Interval    time.Duration // poll period, 15s
	StopTimeout int           // seconds of SIGTERM grace on a pause, 30
	// TimeoutGrace: NOO_GPU_TIMEOUT_GRACE_S, default 300s. A probe timeout
	// within this long of one of our GPU backends starting is that backend
	// warming up, not pressure.
	TimeoutGrace time.Duration
}

// ConfigFromEnv reads the knobs; bad values fall back to the defaults.
func ConfigFromEnv(getenv func(string) string) Config {
	c := Config{Enabled: true, ForeignMB: 2048, YieldAfter: 60 * time.Second,
		ResumeAfter: 120 * time.Second, Interval: 15 * time.Second, StopTimeout: 30,
		TimeoutGrace: 300 * time.Second}
	switch strings.ToLower(strings.TrimSpace(getenv("NOO_GPU_YIELD"))) {
	case "off", "0", "false", "no", "disabled":
		c.Enabled = false
	}
	if n, err := strconv.Atoi(strings.TrimSpace(getenv("NOO_GPU_YIELD_FOREIGN_MB"))); err == nil && n >= 0 {
		c.ForeignMB = n
	}
	if n, err := strconv.Atoi(strings.TrimSpace(getenv("NOO_GPU_YIELD_AFTER_S"))); err == nil && n >= 0 {
		c.YieldAfter = time.Duration(n) * time.Second
	}
	if n, err := strconv.Atoi(strings.TrimSpace(getenv("NOO_GPU_RESUME_AFTER_S"))); err == nil && n >= 0 {
		c.ResumeAfter = time.Duration(n) * time.Second
	}
	if n, err := strconv.Atoi(strings.TrimSpace(getenv("NOO_GPU_TIMEOUT_GRACE_S"))); err == nil && n >= 0 {
		c.TimeoutGrace = time.Duration(n) * time.Second
	}
	return c
}

// Placed is a placement the reconciler holds for this node, as far as GPU
// sizing goes.
type Placed struct {
	Backend          string
	Target           string // "gpu" | "cpu" | ""
	Env              map[string]string
	MemoryLimitBytes int64
	// GPUDevices are the card UUIDs the placement is pinned to (empty: its
	// cards are implicit, see cardhold.go).
	GPUDevices []string
}

// Contention is the heartbeat's `gpu_contention`. Field names are a
// contract with the gateway, the CLI and the router — keep them stable.
type Contention struct {
	State     string `json:"state"`
	ForeignMB int    `json:"foreign_mb"`
	// NoomeshMB: GPU memory held by noomesh's own containers (stack,
	// backends, orphans). Never contention.
	NoomeshMB int `json:"noomesh_mb"`
	// UnknownMB: GPU memory whose owner could not be determined. Never
	// counted as foreign, never yields.
	UnknownMB int `json:"unknown_mb"`
	// Orphan: noomesh containers holding the GPU that nothing current owns
	// (no stack/agent label; recognised by name) — clean these up.
	Orphan         []string `json:"orphan,omitempty"`
	TotalMB        int      `json:"total_mb"`
	FreeMB         int      `json:"free_mb"`
	Method         string   `json:"method"`
	Since          string   `json:"since"`
	PausedBackends []string `json:"paused_backends"`
	// NeedMB is what the placed GPU backends need (0 = unknown/none).
	NeedMB int `json:"need_mb"`
	// Reason: the hold's reason, or why the automatic policy yielded.
	Reason string `json:"reason,omitempty"`
	// Unmeasured: why the GPU is not measured (method "not-measured"):
	// unified-memory | no-nvidia | probe-timeout | driver-lost.
	Unmeasured string `json:"unmeasured,omitempty"`
	// UnmeasuredDetail: short first-line nvidia-smi error, for driver-lost.
	UnmeasuredDetail string `json:"unmeasured_detail,omitempty"`
	// UnmeasuredForS: how long (whole seconds) the GPU has been unmeasured
	// for the cause above; absent while measured or from an older agent.
	// `noo cluster verify` warns on a probe-timeout older than a minute.
	UnmeasuredForS int `json:"unmeasured_for_s,omitempty"`
	// Policy: "auto" | "off" (NOO_GPU_YIELD=off).
	Policy string `json:"policy"`
	// Generation counts accepted holds on this node (persisted; never
	// reset). A release must quote the generation its hold was given.
	Generation uint64 `json:"generation"`
	// Lease is the current hold's owner and ids while held or draining.
	Lease *Lease `json:"lease,omitempty"`
	// GPUBackends are the backends that use the GPU (running, or placed on
	// it): what a hold pauses. The gateway takes exactly these lanes out of
	// routing while a hold drains, leaving the node's CPU lanes serving.
	GPUBackends []string `json:"gpu_backends"`
	// CardHoldCapable: this agent takes a hold on named cards (cardhold.go).
	// Omitted by an agent that does not, and by one with no card list (macOS).
	CardHoldCapable bool `json:"card_hold_capable,omitempty"`
	// HeldCards are the cards lent one by one, each with its lease and the
	// backends it keeps paused. Omitted while none is.
	HeldCards []HeldCard `json:"held_cards,omitempty"`
	// BackendCards maps each GPU backend to the card UUIDs it holds (named,
	// or the implicit ones). Omitted when the cards are unknown.
	BackendCards map[string][]string `json:"backend_cards,omitempty"`
}

// persisted is what survives an agent restart, so a restarted agent does
// not race its own reconciler into starting a backend it had paused.
type persisted struct {
	State      string            `json:"state"`
	Since      time.Time         `json:"since"`
	Reason     string            `json:"reason"`
	Stopped    map[string]string `json:"stopped"` // backend -> container id we stopped
	Paused     []string          `json:"paused"`
	Generation uint64            `json:"generation"`
	Lease      *Lease            `json:"lease,omitempty"`
	// CardLeases and CardStopped are the per-card holds (cardhold.go); an
	// older agent reading this file ignores them.
	CardLeases  map[string]*Lease `json:"card_leases,omitempty"`
	CardStopped map[string]string `json:"card_stopped,omitempty"`
	// CardWait are the engines a released card handed back to the automatic
	// policy, still waiting for their own cards to stay clear; CardBackends is
	// each GPU engine's cards at save time, so a restarted agent knows which
	// engines a held card keeps down before its first look at docker.
	CardWait     map[string]string   `json:"card_wait,omitempty"`
	CardBackends map[string][]string `json:"card_backends,omitempty"`
}

// Controller runs the policy.
type Controller struct {
	cfg      Config
	probe    Probe
	docker   Docker
	now      func() time.Time
	cgroupOf func(pid int) string
	path     string // persistence file; "" = none

	mu          sync.Mutex
	state       string
	since       time.Time
	reason      string
	method      string
	last        Reading
	foreignMB   int
	noomeshMB   int
	unknownMB   int
	orphans     []string
	unknownNote string
	needMB      int
	pressureAt  time.Time // first tick of the current pressure run
	// warmUntil: until when a probe timeout is our own backend warming up
	// (TimeoutGrace after one of our GPU backends started or was resumed).
	warmUntil time.Time
	// runningIDs: our running GPU backends last tick (backend -> container
	// id), so a start is seen as a change; baselined once the first tick
	// has filled it (an agent restart is not a start).
	runningIDs  map[string]string
	baselined   bool
	warmNoted   bool      // the grace's log line was written for this grace
	clearAt     time.Time // first tick of the current clear run
	stopped     map[string]string
	paused      map[string]bool // backends held down (reconcile must not start)
	gpuSet      map[string]bool // backends that use the GPU, last tick
	placed      []Placed
	measured    map[string]int // backend -> last measured MiB (PID method)
	onResume    func()
	onPause     func(ctx context.Context, why string) // see OnPause
	lastNoMeter bool
	// unmeasured / unmeasuredDetail: the cause of the last unmeasured
	// reading; cleared on a measured one.
	unmeasured       string
	unmeasuredDetail string
	// unmeasuredAt: when the current unmeasured cause began (zero while
	// measured).
	unmeasuredAt time.Time
	// everMeasured: a probe has answered with a measured reading since this
	// agent started. A probe timeout counts as pressure only then, so a node
	// with no working nvidia-smi never yields.
	everMeasured bool
	// inflight is the probe still running past its deadline (nil = none).
	// Only Tick touches it.
	inflight      chan Reading
	probeDeadline time.Duration
	owned         []docker.NoomeshContainer // this tick's noomesh containers
	ownedErr      error                     // non-nil: docker could not list them
	// The two docker listings' last failures, so a host with no docker (a
	// Mac running a native ollama: node-mac, every 15 s) warns once per
	// cause, not once per tick.
	gpuList   listLog
	ownedList listLog

	// The hold lease (lease.go).
	generation uint64
	lease      *Lease
	// transition: a hold or release is in progress; a second one is
	// refused (ErrTransition) rather than interleaved.
	transition bool
	// drainer closes admission and waits for in-flight requests on a drain
	// hold; nil = no proxy on this agent, a drain is idle at once.
	drainer Drainer
	// drainTimeout bounds a drain whose request named none.
	drainTimeout time.Duration

	// Per-card holds (cardhold.go).
	cards       func() ([]hardware.GPUCard, error) // nil: no card list, no card holds
	cardList    []hardware.GPUCard                 // the last list the card source gave
	cardLeases  map[string]*Lease                  // card UUID -> its hold
	cardStopped map[string]string                  // backend -> container stopped for a card hold
	labelCards  map[string][]string                // backend -> cards its container was started on
	// cardWait: engines a released or expired card handed back, waiting (as a
	// yielded node waits) for the GPU to stay clear on their own cards
	// (backend -> container id); cardClear is when each clear run began.
	cardWait  map[string]string
	cardClear map[string]time.Time
	// restored is each engine's cards as the last run saved them, used only
	// until the first tick has read the live ones.
	restored map[string][]string
	// judgeCards, when above zero, is how many cards the reading being judged
	// spans (the cards the card-scoped policy looks at).
	judgeCards int
}

// New builds a controller. stateDir may be "" (no persistence).
func New(cfg Config, probe Probe, d Docker, stateDir string) *Controller {
	c := &Controller{
		cfg: cfg, probe: probe, docker: d, now: time.Now, cgroupOf: procCgroup,
		state: StateFree, method: MethodNotMeasured,
		stopped: map[string]string{}, paused: map[string]bool{},
		cardLeases: map[string]*Lease{}, cardStopped: map[string]string{}, labelCards: map[string][]string{},
		cardWait: map[string]string{}, cardClear: map[string]time.Time{},
		gpuSet: map[string]bool{}, measured: map[string]int{},
		drainTimeout: DefaultDrainTimeout, probeDeadline: ProbeDeadline,
		gpuList:   listLog{what: "GPU backend containers"},
		ownedList: listLog{what: "noomesh containers", also: "; GPU attribution unknown"},
	}
	c.since = c.now()
	if stateDir != "" {
		c.path = filepath.Join(stateDir, "gpu-yield.json")
		c.load()
	}
	return c
}

// OnResume installs a hook run after a resume (the reconciler's nudge, so a
// placed backend that was never started comes up without waiting a tick).
func (c *Controller) OnResume(f func()) { c.onResume = f }

// OnPause installs a hook run on every pause (yield or hold), BEFORE the GPU
// backends are stopped: the warm keeper's unload (api.UnloadWarm), which
// sends keep_alive 0 for each declared-warm ollama model. A container stop
// does not reach a lane the agent never stops (the controller's adopted stack
// ollama).
func (c *Controller) OnPause(f func(ctx context.Context, why string)) { c.onPause = f }

// GPUFreed reports whether the GPU is being given back: yielded, held, or a
// hold draining. Nothing may pin a model on the GPU then.
func (c *Controller) GPUFreed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.state == StateYielded || c.state == StateHeld || c.state == StateDraining
}

// SetPlacements records the node's placements (reconcile, every tick).
func (c *Controller) SetPlacements(p []Placed) {
	c.mu.Lock()
	c.placed = append([]Placed(nil), p...)
	c.mu.Unlock()
}

// Holds reports whether reconcile must NOT start backend now: it is paused
// (yielded or held), or the GPU is under pressure that is about to yield it.
// Not fighting the yield is the whole contract.
func (c *Controller) Holds(backend string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.paused[backend] {
		return true
	}
	if c.cardWait[backend] != "" || c.cardHeldLocked(backend) != "" {
		return true
	}
	if !c.isGPUBackendLocked(backend) {
		return false
	}
	if c.state == StateYielded || c.state == StateHeld || c.state == StateDraining {
		return true
	}
	return c.cfg.Enabled && !c.pressureAt.IsZero()
}

func (c *Controller) isGPUBackendLocked(backend string) bool {
	if c.gpuSet[backend] {
		return true
	}
	for _, p := range c.placed {
		if p.Backend == backend && placedOnGPU(p) {
			return true
		}
	}
	return false
}

// noteStartsLocked opens the warm-up grace when one of our GPU backends is
// running now and was not (or was a different container) last tick. The
// first tick only records what runs: an agent restart is not a start.
func (c *Controller) noteStartsLocked(now time.Time, backends []docker.GPUBackend) {
	running := map[string]string{}
	for _, b := range backends {
		if b.Running {
			running[b.Backend] = b.ID
		}
	}
	if c.baselined {
		for name, id := range running {
			if c.runningIDs[name] != id {
				c.startWarmLocked(now)
			}
		}
	}
	c.runningIDs, c.baselined = running, true
}

// startWarmLocked opens (or extends) the warm-up grace from now.
func (c *Controller) startWarmLocked(now time.Time) {
	if until := now.Add(c.cfg.TimeoutGrace); until.After(c.warmUntil) {
		c.warmUntil = until
		c.warmNoted = false
	}
}

// refreshGPUSetLocked rebuilds the set of GPU backends from this tick's
// containers and placements (an unplaced backend drops out of the need).
func (c *Controller) refreshGPUSetLocked(backends []docker.GPUBackend) {
	c.gpuSet = map[string]bool{}
	c.labelCards = map[string][]string{}
	for _, b := range backends {
		c.gpuSet[b.Backend] = true
		if len(b.Cards) > 0 {
			c.labelCards[b.Backend] = b.Cards
		}
	}
	for _, p := range c.placed {
		if placedOnGPU(p) {
			c.gpuSet[p.Backend] = true
		}
	}
}

// llamacppOnGPUHere is the node agent's rule for this node
// (docker.LlamacppGPUUsableHere); a var so tests can pose as a node.
var llamacppOnGPUHere = docker.LlamacppGPUUsableHere

func placedOnGPU(p Placed) bool {
	if docker.StartTarget(p.Backend, p.Target, p.Env) == "cpu" {
		return false
	}
	// llamacpp holds the GPU exactly when the agent starts it on the GPU:
	// the CUDA image on a node that can use it (gpu or no target), else the
	// CPU image with no GPU device (docker.LlamacppGPUUsable).
	if backendkey.IsKind(p.Backend, "llamacpp") {
		return llamacppOnGPUHere()
	}
	return backendkey.IsKind(p.Backend, "vllm") || p.Target == "gpu"
}

// Report is the heartbeat value.
func (c *Controller) Report() Contention {
	c.mu.Lock()
	defer c.mu.Unlock()
	r := Contention{
		State: c.state, ForeignMB: c.foreignMB, NoomeshMB: c.noomeshMB, UnknownMB: c.unknownMB,
		Orphan: append([]string(nil), c.orphans...), TotalMB: c.last.TotalMB,
		Method: c.method, Since: c.since.UTC().Format(time.RFC3339),
		PausedBackends: c.pausedWithCardsLocked(), NeedMB: c.needMB, Reason: c.reason, Policy: "auto",
		Generation: c.generation, Lease: c.lease.clone(), GPUBackends: sortedKeys(c.gpuSet),
		Unmeasured: c.unmeasured, UnmeasuredDetail: c.unmeasuredDetail,
	}
	r.CardHoldCapable, r.HeldCards, r.BackendCards = c.cardReportLocked()
	if c.unmeasured != "" && !c.unmeasuredAt.IsZero() {
		if d := c.now().Sub(c.unmeasuredAt); d > 0 {
			r.UnmeasuredForS = int(d / time.Second)
		}
	}
	if c.last.Measured {
		r.FreeMB = c.last.TotalMB - c.last.UsedMB
		if r.FreeMB < 0 {
			r.FreeMB = 0
		}
	}
	if !c.cfg.Enabled {
		r.Policy = "off"
	}
	if r.Reason == "" && c.unknownMB > 0 {
		r.Reason = c.unknownNote
	}
	return r
}

// Run polls until ctx ends.
func (c *Controller) Run(ctx context.Context) {
	t := time.NewTicker(c.cfg.Interval)
	defer t.Stop()
	c.Tick(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c.Tick(ctx)
		}
	}
}

// listLog says a docker listing's failure when it starts or changes, and
// its recovery once; the same failure every tick is logged at debug.
type listLog struct {
	what string // the listing's name in the log line
	also string // what the failure costs, after the name
	last string // the last failure, "" while it works
}

func (l *listLog) note(err error) {
	if err == nil {
		if l.last != "" {
			slog.Info("gpuyield: listing " + l.what + " works again")
		}
		l.last = ""
		return
	}
	if err.Error() == l.last {
		slog.Debug("gpuyield: listing "+l.what+" still failing", "error", err)
		return
	}
	l.last = err.Error()
	slog.Warn("gpuyield: listing "+l.what+" failed"+l.also+" (logged once per cause)", "error", err)
}

// noteListErrs logs this tick's two listing results, each once per cause.
func (c *Controller) noteListErrs(gpuErr, ownedErr error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gpuList.note(gpuErr)
	c.ownedList.note(ownedErr)
}

// Tick is one sample + decision.
func (c *Controller) Tick(ctx context.Context) {
	r := c.sample(ctx)
	lctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	backends, err := c.docker.GPUBackendContainers(lctx)
	cancel()
	if err != nil {
		backends = nil
	}

	octx, ocancel := context.WithTimeout(ctx, 20*time.Second)
	owned, oerr := c.docker.NoomeshContainers(octx)
	ocancel()
	c.noteListErrs(err, oerr)

	c.refreshCards()
	c.mu.Lock()
	c.owned, c.ownedErr = owned, oerr
	act := c.decideLocked(r, backends)
	c.enforceCardsLocked(&act, backends)
	c.mu.Unlock()
	c.execute(ctx, act)
}

// ProbeDeadline bounds one probe in the controller loop. SMIProbe makes two
// nvidia-smi calls of at most 5 s each (hardware.NvidiaSMI): 10 s at worst
// with no card lent. While a card is lent it asks the compute-apps query for
// the card column; a missed deadline there is not retried, and a driver that
// rejects the column is asked again once (only when 5 s of this deadline
// remain, so 12 s at worst) and then remembered for the life of the process.
const ProbeDeadline = 12 * time.Second

// sample reads the probe without ever letting it block the loop for longer
// than the probe deadline. A probe that misses its deadline keeps running in
// its goroutine (nvidia-smi stuck in the kernel cannot be killed); while it
// does, no second probe starts and every tick reports a probe-timeout. When
// the stuck probe finally answers, that answer is the next tick's reading.
func (c *Controller) sample(ctx context.Context) Reading {
	timeout := Reading{Unmeasured: UnmeasuredProbeTimeout}
	if c.inflight != nil {
		select {
		case r := <-c.inflight:
			c.inflight = nil
			return r
		default:
			return timeout
		}
	}
	ch := make(chan Reading, 1)
	c.inflight = ch
	if pc, ok := c.probe.(interface{ SetPerCard(bool) }); ok {
		c.mu.Lock()
		pc.SetPerCard(len(c.cardLeases) > 0 || len(c.cardWait) > 0)
		c.mu.Unlock()
	}
	pctx, cancel := context.WithTimeout(ctx, c.probeDeadline)
	go func() {
		defer cancel()
		ch <- c.probe.Read(pctx)
	}()
	timer := time.NewTimer(c.probeDeadline)
	defer timer.Stop()
	select {
	case r := <-ch:
		c.inflight = nil
		return r
	case <-timer.C:
		return timeout
	case <-ctx.Done():
		return timeout
	}
}

// actions are the docker calls a decision needs, run OUTSIDE the lock: a
// graceful stop can take half a minute, and the heartbeat's Report must not
// wait on it.
type actions struct {
	stop    []docker.GPUBackend
	start   map[string]string // backend -> container id
	resumed bool
	paused  bool // a pause (pauseLocked): onPause runs before the stops
	why     string
}

func (c *Controller) decideLocked(r Reading, backends []docker.GPUBackend) actions {
	act := c.decideNodeLocked(r, backends)
	return c.cardWaitLocked(act, r, backends)
}

func (c *Controller) decideNodeLocked(r Reading, backends []docker.GPUBackend) (act actions) {
	now := c.now()
	c.last = r
	c.judgeCards = 0
	c.refreshGPUSetLocked(backends)
	if len(c.cardList) > 0 {
		c.restored = nil // the live cards are known now
	}
	c.noteStartsLocked(now, backends)
	c.expireLeaseLocked() // a timed user hold ends here, measured or not
	c.expireCardLeasesLocked()
	c.pruneCardsLocked()

	if !r.Measured {
		// Nothing to judge by, with one exception below. Never pause on no
		// data; a node already paused stays paused (freeness cannot be
		// confirmed either).
		c.method = MethodNotMeasured
		if r.Unmeasured == UnmeasuredDriverLost && c.unmeasured != UnmeasuredDriverLost {
			slog.Warn("gpuyield: the NVIDIA driver lost the GPU; GPU backends cannot start",
				"detail", r.UnmeasuredDetail)
		}
		if r.Unmeasured != c.unmeasured || c.unmeasuredAt.IsZero() {
			c.unmeasuredAt = now
		}
		c.unmeasured, c.unmeasuredDetail = r.Unmeasured, r.UnmeasuredDetail
		c.foreignMB, c.noomeshMB, c.unknownMB, c.orphans = 0, 0, 0, nil
		c.clearAt = time.Time{} // a timeout is never "clear"
		if r.Unmeasured == UnmeasuredProbeTimeout && c.everMeasured && c.cfg.Enabled {
			// A probe that answered before and now stops answering: on WSL2
			// that is a Windows program loading the GPU (i396). It is
			// pressure, judged by the same window as foreign use. While a
			// card is lent it is not counted: a stalled probe cannot say
			// which card the work is on, so engines on the cards that are
			// not lent are never paused by it.
			if c.excludedCardsLocked() != nil {
				return c.cardSuspendLocked(backends)
			}
			return c.timeoutPressureLocked(now, backends)
		}
		c.pressureAt = time.Time{}
		if !c.lastNoMeter {
			slog.Info("gpuyield: GPU memory not measurable on this node; yield inactive")
			c.lastNoMeter = true
		}
		if !c.cfg.Enabled && c.state == StateYielded {
			return c.resumeLocked("NOO_GPU_YIELD=off")
		}
		return c.enforceLocked(backends)
	}
	c.everMeasured = true
	c.unmeasuredAt = time.Time{}
	c.lastNoMeter = false
	c.unmeasured, c.unmeasuredDetail = "", ""

	// While a card is lent (or its engine waits to resume), the automatic
	// policy judges the other cards only: a borrower on the lent card must not
	// stop an engine on another one, and the engines stopped for the hold are
	// not part of the need. Without per-card figures it does not judge at all.
	if ex := c.excludedCardsLocked(); ex != nil {
		v, in, ok := c.cardViewLocked(r, func(u string) bool { return !ex[u] })
		if !ok || v.Cards == 0 {
			return c.cardSuspendLocked(backends)
		}
		r, backends = v, c.viewBackendsLocked(backends, in)
		c.judgeCards = v.Cards
	}
	att := c.attribute(r, backends)
	c.foreignMB, c.method = att.foreignMB, att.method
	c.noomeshMB, c.unknownMB, c.orphans, c.unknownNote = att.noomeshMB, att.unknownMB, att.orphans, att.note
	c.needMB = c.needLocked(r.TotalMB)
	available := r.TotalMB - c.foreignMB
	pressure, why := false, ""
	switch {
	case c.foreignMB > c.cfg.ForeignMB:
		pressure = true
		why = fmt.Sprintf("foreign GPU use %s > %s threshold", gb(c.foreignMB), gb(c.cfg.ForeignMB))
	case c.needMB > 0 && available < c.needMB:
		pressure = true
		why = fmt.Sprintf("%s left for noomesh < %s the GPU backends need", gb(available), gb(c.needMB))
	}

	switch c.state {
	case StateHeld:
		// Operator hold: report, never auto-resume.
		return c.enforceLocked(backends)
	case StateDraining:
		// A hold waiting for the backends to go idle: the tick only
		// reports; Hold stops them once they are.
		return act
	case StateYielded:
		if !c.cfg.Enabled {
			return c.resumeLocked("NOO_GPU_YIELD=off")
		}
		if pressure {
			c.clearAt = time.Time{}
			c.reason = why
			return c.enforceLocked(backends)
		}
		if c.unknownMB > 0 {
			// Freeness cannot be confirmed while some GPU memory has no
			// owner: stay paused rather than resume into a possible clash.
			c.clearAt = time.Time{}
			return c.enforceLocked(backends)
		}
		if c.clearAt.IsZero() {
			c.clearAt = now
		}
		if now.Sub(c.clearAt) >= c.cfg.ResumeAfter {
			return c.resumeLocked(fmt.Sprintf("GPU clear for %s", c.cfg.ResumeAfter))
		}
		return c.enforceLocked(backends)
	}

	// free / shared
	next := StateFree
	if c.foreignMB > sharedFloorMB(c.last.TotalMB) {
		next = StateShared
	}
	if !c.cfg.Enabled || !pressure {
		c.pressureAt = time.Time{}
		c.setStateLocked(next, "")
		return act
	}
	if c.pressureAt.IsZero() {
		c.pressureAt = now
		slog.Info("gpuyield: GPU contention observed; yielding if it persists",
			"why", why, "after", c.cfg.YieldAfter)
	}
	c.setStateLocked(next, why)
	if now.Sub(c.pressureAt) >= c.cfg.YieldAfter {
		return c.pauseLocked(backends, StateYielded, why)
	}
	return act
}

// timeoutPressureLocked is the probe-timeout case of decideLocked: the
// probe is not answering, which counts as pressure. YieldAfter of
// consecutive timeouts yields; nothing here ever resumes (only measured
// clear readings do).
func (c *Controller) timeoutPressureLocked(now time.Time, backends []docker.GPUBackend) (act actions) {
	why := "GPU probe (nvidia-smi) not answering: a program outside noomesh is likely using the GPU"
	switch c.state {
	case StateDraining:
		return act
	case StateHeld:
		return c.enforceLocked(backends)
	case StateYielded:
		c.reason = why
		return c.enforceLocked(backends)
	}
	if now.Before(c.warmUntil) {
		// One of our GPU backends started moments ago: its own load is
		// what stalls nvidia-smi (WSL2), so this is not someone else's
		// work, and yielding to it would loop (stop, resume, stall, stop).
		if !c.pressureAt.IsZero() || !c.warmNoted {
			slog.Info("gpuyield: GPU probe not answering while a noomesh GPU backend warms up; not counting it",
				"grace_until", c.warmUntil.Format(time.RFC3339))
			c.warmNoted = true
		}
		c.pressureAt = time.Time{}
		return act
	}
	if c.pressureAt.IsZero() {
		c.pressureAt = now
		slog.Info("gpuyield: GPU probe not answering; yielding if it persists", "after", c.cfg.YieldAfter)
	}
	if now.Sub(c.pressureAt) >= c.cfg.YieldAfter {
		return c.pauseLocked(backends, StateYielded, why)
	}
	return act
}

// enforceLocked keeps a pause a pause: a paused backend found running again
// (a failed stop, a manual start, a restart policy) is stopped again.
func (c *Controller) enforceLocked(backends []docker.GPUBackend) (act actions) {
	if c.state != StateYielded && c.state != StateHeld {
		return act
	}
	for _, b := range backends {
		if b.Running && c.paused[b.Backend] {
			act.stop = append(act.stop, b)
			c.stopped[b.Backend] = b.ID
		}
	}
	act.why = c.reason
	return act
}

// execute performs a decision's docker calls.
func (c *Controller) execute(ctx context.Context, act actions) {
	if act.paused && c.onPause != nil {
		// Bounded: an unreachable ollama must not hold the pause up.
		pctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		c.onPause(pctx, act.why)
		cancel()
	}
	for _, b := range act.stop {
		sctx, cancel := context.WithTimeout(ctx, time.Duration(c.cfg.StopTimeout+15)*time.Second)
		err := c.docker.StopContainerGraceful(sctx, b.ID, c.cfg.StopTimeout)
		cancel()
		if err != nil {
			slog.Error("gpuyield: stopping backend failed; retrying next tick", "backend", b.Backend, "error", err)
			continue
		}
		slog.Warn("gpuyield: backend paused: GPU in use by other work",
			"backend", b.Backend, "container", b.Name, "paused", PauseReason, "reason", act.why)
	}
	for backend, id := range act.start {
		sctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		err := c.docker.StartContainer(sctx, id)
		cancel()
		if err != nil {
			// Gone or broken: the reconciler recreates it from the placement.
			slog.Warn("gpuyield: restarting paused backend failed; reconcile will recreate it",
				"backend", backend, "error", err)
		} else {
			slog.Info("gpuyield: backend resumed", "backend", backend, "why", act.why)
		}
	}
	if act.resumed && c.onResume != nil {
		go c.onResume()
	}
}

// attribution is one tick's split of memory.used.
type attribution struct {
	foreignMB, noomeshMB, unknownMB int
	method                          string
	orphans                         []string
	note                            string
}

// containerIDRe finds a container id in a cgroup path ("docker-<64 hex>.scope"
// on systemd hosts, "/docker/<64 hex>" on cgroupfs, "cri-containerd-" etc.).
var containerIDRe = regexp.MustCompile(`[0-9a-f]{64}`)

// attribute splits memory.used into noomesh's, foreign and unknown.
//
// Chosen design: PID -> cgroup -> container id -> "is that container
// noomesh's" (labels first, `noo-` name as fallback; see
// docker.ClassifyNoomesh). The cgroup file is world-readable, so the
// unprivileged agent needs only the docker socket it already has. It covers
// every noomesh container on the host, not just the backends this agent
// starts: the compose-managed noo-ollama-embed / ... and
// older-image orphans hold GPU memory too, and counting them as foreign made
// a controller yield its own chat backend to its own embedder (ctrl,
// 2026-10-21).
//
// Fail-safe: a process that cannot be attributed (cgroup unreadable or PID
// gone, a container id with docker unable to say whose it is) is UNKNOWN,
// not foreign. Unknown memory never feeds the yield decision. The cost: if a
// foreign app starts while attribution is broken, the node does not yield to
// it until attribution works again (the operator can still `noo cluster gpu
// hold`). The alternative cost, pausing a healthy node on a guess, is a
// self-inflicted outage on the very nodes with the least visibility.
func (c *Controller) attribute(r Reading, backends []docker.GPUBackend) attribution {
	running := map[string]docker.GPUBackend{}
	for _, b := range backends {
		if b.Running {
			running[b.Backend] = b
		}
	}
	// Owned container lookup by full id. Backends are noomesh's by
	// definition even if the wider listing failed.
	ownedByID := map[string]docker.NoomeshContainer{}
	for _, o := range c.owned {
		ownedByID[o.ID] = o
	}
	for _, b := range backends {
		if _, ok := ownedByID[b.ID]; !ok {
			ownedByID[b.ID] = docker.NoomeshContainer{ID: b.ID, Name: b.Name, Running: b.Running}
		}
	}
	listOK := c.ownedErr == nil

	if r.AppsResolved {
		var att attribution
		oursByBackend := map[string]int{}
		orphan := map[string]bool{}
		var unknownPIDs []int
		for _, a := range r.Apps {
			cg := c.cgroupOf(a.PID)
			if cg == "" {
				att.unknownMB += a.UsedMB
				unknownPIDs = append(unknownPIDs, a.PID)
				continue
			}
			id := containerIDRe.FindString(cg)
			if id == "" {
				// Readable cgroup with no container in it: a host process.
				att.foreignMB += a.UsedMB
				continue
			}
			if o, ok := ownedByID[id]; ok {
				att.noomeshMB += a.UsedMB
				if o.Orphan {
					orphan[o.Name] = true
				}
				for name, b := range running {
					if b.ID == id {
						oursByBackend[name] += a.UsedMB
					}
				}
				continue
			}
			if !listOK {
				// A container, and docker cannot say whose.
				att.unknownMB += a.UsedMB
				unknownPIDs = append(unknownPIDs, a.PID)
				continue
			}
			att.foreignMB += a.UsedMB // someone else's container (pai-voice, ...)
		}
		// PIDs are trusted only if they can see our own processes: a running
		// GPU backend with no attributed process means this driver does not
		// list container PIDs, and treating its memory as foreign would make
		// the node yield to itself.
		believable := true
		for name := range running {
			if oursByBackend[name] == 0 {
				believable = false
			}
		}
		if believable {
			for k, v := range oursByBackend {
				c.measured[k] = v
			}
			att.method = MethodSMI
			att.orphans = sortedKeys(orphan)
			if att.unknownMB > 0 {
				att.method = MethodSMIUnattributed
				att.note = fmt.Sprintf("GPU attribution unknown for %s (pids %v, docker listing ok=%t): not counted as foreign, not yielding on it",
					gb(att.unknownMB), unknownPIDs, listOK)
			}
			return att
		}
	}
	// PIDs are not usable (WSL2 "[Not Found]", or a driver that hides
	// container PIDs): ours is the expected footprint of the GPU backends
	// running, the rest is foreign. That arithmetic is only sound if the
	// backends are all the noomesh GPU use there is.
	expected := 0
	for name := range running {
		expected += c.expectedLocked(name, r.TotalMB)
	}
	rest := clampMB(r.UsedMB - expected)
	att := attribution{method: MethodAccounting, noomeshMB: min(expected, r.UsedMB), foreignMB: rest}
	var extra []string
	for _, o := range c.owned {
		if !o.Running || !o.GPU {
			continue
		}
		known := false
		for _, b := range running {
			if b.ID == o.ID {
				known = true
			}
		}
		if !known {
			extra = append(extra, o.Name)
			if o.Orphan {
				att.orphans = append(att.orphans, o.Name)
			}
		}
	}
	sort.Strings(att.orphans)
	if !listOK || len(extra) > 0 {
		// The remainder may be a noomesh container whose size we cannot
		// know without PIDs (or docker could not even list them).
		att.method = MethodAccountingUnattributed
		att.unknownMB, att.foreignMB = rest, 0
		why := "docker listing failed"
		if listOK {
			why = fmt.Sprintf("noomesh GPU container(s) %s hold GPU memory and per-process figures are unavailable", strings.Join(extra, ", "))
		}
		att.note = fmt.Sprintf("GPU attribution unknown for %s (%s): not counted as foreign, not yielding on it", gb(rest), why)
	}
	return att
}

// expectedLocked is a running backend's GPU footprint when it cannot be
// measured: vLLM preallocates gpu_memory_utilization × total; a llama.cpp
// placement carries its fit estimate; else the last measured figure.
func (c *Controller) expectedLocked(backend string, totalMB int) int {
	if n := c.needForLocked(backend, totalMB); n > 0 {
		return n
	}
	return c.measured[backend]
}

// needLocked is the GPU memory the node's GPU backends need to run.
func (c *Controller) needLocked(totalMB int) int {
	need := 0
	for b := range c.gpuSet {
		if c.cardHeldLocked(b) != "" || c.cardWait[b] != "" {
			continue // not running, and not asking for room, while its card is lent
		}
		n := c.needForLocked(b, totalMB)
		if n == 0 {
			n = c.measured[b]
		}
		need += n
	}
	return need
}

func (c *Controller) needForLocked(backend string, totalMB int) int {
	for _, p := range c.placed {
		if p.Backend != backend {
			continue
		}
		if backendkey.IsKind(backend, "vllm") {
			util := 0.9
			if v, err := strconv.ParseFloat(strings.TrimSpace(p.Env["GPU_MEMORY_UTILIZATION"]), 64); err == nil && v > 0 && v <= 1 {
				util = v
			}
			return int(util * float64(totalMB) * c.vllmCardShareLocked(p.Env))
		}
		if p.MemoryLimitBytes > 0 {
			return int(p.MemoryLimitBytes / (1 << 20))
		}
	}
	if backendkey.IsKind(backend, "vllm") {
		return int(0.9 * float64(totalMB))
	}
	return 0
}

// vllmCardShareLocked is the fraction of the node's summed GPU memory a vLLM
// placement holds: its GPU_COUNT cards of the cards the last reading counted.
// A placement that asks for no count, a reading that did not count the cards,
// or a count at or above them is the whole (1): util x total already spans
// every card, so a vLLM spread over all of them is not left with a card the
// agent would read as foreign use.
func (c *Controller) vllmCardShareLocked(env map[string]string) float64 {
	cards := c.last.Cards
	if c.judgeCards > 0 {
		cards = c.judgeCards
	}
	n, err := strconv.Atoi(strings.TrimSpace(env["GPU_COUNT"]))
	if err != nil || n < 1 || cards < 1 || n >= cards {
		return 1
	}
	return float64(n) / float64(cards)
}

func (c *Controller) setStateLocked(s, reason string) {
	if c.state != s {
		c.state = s
		c.since = c.now()
	}
	c.reason = reason
}

// pauseLocked marks every GPU backend paused and returns the running ones
// to stop (graceful, never removed).
func (c *Controller) pauseLocked(backends []docker.GPUBackend, state, reason string) (act actions) {
	for _, b := range backends {
		c.paused[b.Backend] = true
		if b.Running {
			act.stop = append(act.stop, b)
			c.stopped[b.Backend] = b.ID
		}
	}
	for b := range c.gpuSet {
		c.paused[b] = true
	}
	c.pressureAt, c.clearAt = time.Time{}, time.Time{}
	c.state = state
	c.since = c.now()
	c.reason = reason
	c.saveLocked()
	act.why = reason
	act.paused = true
	return act
}

// resumeLocked clears the pause and returns what to start again: the
// containers the yield stopped, if they are still placed.
func (c *Controller) resumeLocked(why string) (act actions) {
	act.start = map[string]string{}
	for backend, id := range c.stopped {
		if c.cardHeldLocked(backend) != "" {
			// A card this backend sits on is still lent: it starts when
			// that hold ends, not with the node's.
			c.cardStopped[backend] = id
			continue
		}
		if !c.stillPlacedLocked(backend) {
			// Unplaced (or set to stopped) while paused: leave it down.
			slog.Info("gpuyield: paused backend no longer placed; not restarting", "backend", backend)
			continue
		}
		act.start[backend] = id
	}
	c.stopped = map[string]string{}
	c.paused = map[string]bool{}
	c.pressureAt, c.clearAt = time.Time{}, time.Time{}
	c.startWarmLocked(c.now())
	next := StateFree
	if c.foreignMB > sharedFloorMB(c.last.TotalMB) {
		next = StateShared
	}
	c.state = next
	c.since = c.now()
	c.reason = ""
	c.saveLocked()
	act.resumed = true
	act.why = why
	return act
}

func (c *Controller) stillPlacedLocked(backend string) bool {
	for _, p := range c.placed {
		if p.Backend == backend {
			return true
		}
	}
	return false
}

func (c *Controller) saveLocked() {
	if c.path == "" {
		return
	}
	p := persisted{State: c.state, Since: c.since, Reason: c.reason, Stopped: c.stopped, Paused: sortedKeys(c.paused),
		Generation: c.generation, Lease: c.lease}
	p.CardLeases, p.CardStopped = c.persistableCardsLocked()
	p.CardWait, p.CardBackends = c.persistableCardWaitLocked()
	b, _ := json.Marshal(p)
	tmp := c.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		slog.Warn("gpuyield: state not persisted", "error", err)
		return
	}
	_ = os.Rename(tmp, c.path)
}

func (c *Controller) load() {
	b, err := os.ReadFile(c.path)
	if err != nil {
		return
	}
	var p persisted
	if json.Unmarshal(b, &p) != nil {
		return
	}
	// The generation outlives every state: a release quoting a hold from
	// before the restart must still be told apart from a fresh one.
	c.generation = p.Generation
	c.restoreCardsLocked(p)
	if p.State == StateDraining {
		// A drain that the restart cut short: nothing was stopped, so
		// nothing is restored; the caller saw its hold fail or time out.
		slog.Warn("gpuyield: a draining hold did not survive the agent restart; not held", "lease", p.Lease)
		return
	}
	if p.State != StateYielded && p.State != StateHeld {
		return
	}
	c.state, c.since, c.reason = p.State, p.Since, p.Reason
	if p.State == StateHeld {
		c.lease = p.Lease
	}
	for k, v := range p.Stopped {
		c.stopped[k] = v
	}
	for _, k := range p.Paused {
		c.paused[k] = true
	}
	slog.Info("gpuyield: restored pause across agent restart", "state", c.state, "paused", p.Paused)
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k, v := range m {
		if v {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func clampMB(n int) int {
	if n < 0 {
		return 0
	}
	return n
}

func gb(mb int) string { return fmt.Sprintf("%.1f GB", float64(mb)/1024) }

// ── package default, for the reconciler and heartbeat (wired in agent) ──

var (
	defMu sync.RWMutex
	def   *Controller
)

// SetDefault installs the node's controller.
func SetDefault(c *Controller) { defMu.Lock(); def = c; defMu.Unlock() }

// Default is the installed controller, or nil.
func Default() *Controller { defMu.RLock(); defer defMu.RUnlock(); return def }

// HoldsStart is Holds on the default controller; false when none is wired.
func HoldsStart(backend string) bool {
	if c := Default(); c != nil {
		return c.Holds(backend)
	}
	return false
}

// GPUFreed is GPUFreed on the default controller; false when none is wired.
func GPUFreed() bool {
	if c := Default(); c != nil {
		return c.GPUFreed()
	}
	return false
}

// PublishPlacements forwards placements to the default controller.
func PublishPlacements(p []Placed) {
	if c := Default(); c != nil {
		c.SetPlacements(p)
	}
}
