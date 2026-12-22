// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

// Package heartbeat handles node registration and periodic heartbeat reporting
// to the gateway controller.
package heartbeat

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"github.com/noomesh/noomesh/node-agent-go/internal/ctrlreach"
	"github.com/noomesh/noomesh/node-agent-go/internal/modelstats"
	"github.com/noomesh/noomesh/node-agent-go/internal/stopdrain"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/noomesh/noomesh/node-agent-go/internal/auth"
	"github.com/noomesh/noomesh/node-agent-go/internal/config"
	"github.com/noomesh/noomesh/node-agent-go/internal/dataroots"
	"github.com/noomesh/noomesh/node-agent-go/internal/hardware"
	"github.com/noomesh/noomesh/node-agent-go/internal/lanes"
	"github.com/noomesh/noomesh/node-agent-go/internal/metrics"
	"github.com/noomesh/noomesh/node-agent-go/internal/modelpresence"
)

// Reporter sends registration and heartbeat messages to the gateway controller.
type Reporter struct {
	cfg         *config.Config
	client      *http.Client
	collector   *metrics.Collector
	gpu         hardware.GPUProbe
	getBackends func() (map[string]string, error)
	// dataMounts: managed backend containers' host mount sources (1253).
	dataMounts func() (map[string][]string, error)
	// getRuntimes reports WHICH runtime serves each running backend —
	// "docker" or "native". nil until the agent installs it, and the key is
	// then OMITTED rather than sent empty: absence means "this agent build
	// does not report it", which a controller must not read as "everything
	// is docker".
	getRuntimes func() map[string]string
	// getLoaded reports what an adopted backend has in memory right now
	// (backend -> model), as distinct from the model it is placed to serve.
	// nil until installed; the key is then omitted.
	getLoaded  func() map[string]string
	getHeld    func() []string
	activeJobs func() int
	// ollamaDoor resolves the dockerised ollama's door for the model
	// inventory (docker.BackendDialURL("ollama")); nil until installed.
	ollamaDoor func() string
	// getModelStats is the adopted lane's measured per-model sizes; the
	// container lane is read through ollamaDoor when it returns nothing.
	getModelStats func() []ModelStat
	// ceilings remembers each dockerised-ollama model's context ceiling
	// (/api/show), so it is asked once per model, not per beat.
	ceilings modelstats.Ceilings
	// getChatModelStats is the vLLM / llama-server chat model's entry.
	getChatModelStats func() []ModelStat
	// adoptedModels lists what the agent's adopted ollama lane holds
	// (backendrt.Native.Models), dialled with the transport the lane's base
	// needs. nil = no lane on this host, and the plaintext loopback probe
	// below stands in for it (a Linux native install).
	adoptedModels func() []string

	// hostState reports what this node's HOST SERVICES are actually doing —
	// today the harness. The controller has the placement
	// (intent) and, since 219, a refusal when a start FAILS; it has never
	// had the plain answer to "is it running now". Absence of a refusal is
	// not evidence of running: a unit stopped by hand refuses nothing.
	// nil = this agent build does not report it, and the key is omitted.
	hostState func() map[string]any

	// modelBench is the last POST /bench result (api.Server.LastBench),
	// sent as `model_bench` beside host_services. nil provider, or a nil
	// answer (no bench has run), omits the key: absent until a bench runs.
	modelBench func() any

	// hostdState reports the confined-root daemon's liveness and the op
	// names it advertises. `noo-apply` already reads that heartbeat FILE on
	// the node to decide whether a swap took; nothing carried it up, so the
	// controller cannot tell a node whose privileged helper is dead from
	// one whose helper is merely idle — and every op the agent delegates
	// goes through it. nil = not reported; omitted, never faked.
	hostdState func() map[string]any

	// logShipState reports the log shipper (fleet logging phase 3):
	// enabled, queued, shipped_total, last_accepted_unix, last_error —
	// what `noo cluster verify` judges a node's log shipping by. nil =
	// this agent build has no shipper and the key is omitted; a shipper
	// that is OFF still reports {enabled:false, last_error:<why>}, so
	// "off by choice" and "too old to ship" never look alike.
	logShipState func() map[string]any

	// backendContainers reports each running backend container's start
	// time and health, so `noo
	// cluster verify` can tell a door still warming up from a broken one.
	// nil = not installed, and the key is omitted; a provider that returns
	// nil (docker unlistable) omits it too — never faked as "none starting".
	backendContainers func() map[string]any

	// busStatus reports this node's own view of its NATS connection, echoed
	// on every heartbeat so the gateway can distinguish a node that is
	// HTTP-alive but bus-deaf from one that is simply quiet. Without it the
	// gateway can only INFER deafness from missing gossip, which is
	// indistinguishable from the gateway's own gossip subscriber being
	// broken. nil = this agent has no messaging at all.
	busStatus func() any

	// pullEmbed reports the bulk-embedding pull worker's models and whether
	// its consumers are bound. Nil = this node does not run the worker; the
	// key is then omitted.
	pullEmbed func() any

	// natsRPC reports whether control over the bus is live on this node
	// (subscription accepted by the server, no later refusal). nil = false.
	natsRPC func() bool
	// tunnel reports whether the node-held tunnel to the controller is up
	// right now (internal/tunnel). nil = this build has none.
	tunnel func() bool

	// gpuContention is the shared-GPU yield's report (internal/gpuyield),
	// sent as `gpu_contention`. nil = not wired; the key is then omitted.
	gpuContention func() any

	// modelSets reports the model sets this node holds or is fetching (i300
	// F4), sent as `model_sets`. nil = not wired, and a provider that answers
	// nil (the state cannot be read) omits the key too: never a default or an
	// empty list standing in for "unknown". Installed after the loop starts,
	// hence the atomic.
	modelSets atomic.Pointer[func() any]

	// modelSetsFree reports the free bytes of the filesystem the model-set
	// disk check measures (i607b), sent as `model_sets_free_bytes`. nil = not
	// wired; ok=false (unreadable, or no models dir) omits the key.
	modelSetsFree atomic.Pointer[func() (int64, bool)]

	// imageStoreFree reports the least free bytes over the filesystems an
	// image pull writes to (Docker's data root, containerd's root, the
	// staging dir; docker/image_space.go), sent as `image_store_free_bytes`
	// (i1036). nil = not wired (no Docker); ok=false omits the key.
	imageStoreFree atomic.Pointer[func() (int64, bool)]

	// heldImages reports, for this release's own backend images, whether
	// Docker holds each one (docker/held_images.go), sent as `held_images`
	// (i1036). nil = not wired; an empty or nil answer omits the key.
	heldImages atomic.Pointer[func() map[string]bool]

	// ollamaVerify reports each placed Ollama model's verification against
	// the controller's store, sent as `ollama_verify`. nil = not wired, and a
	// provider answering nil (nothing checked yet) omits the key.
	ollamaVerify atomic.Pointer[func() any]

	// ggufUnverified reports the GGUF backends started on a local file
	// without the controller's manifest (docker/gguf_unvouched.go), sent as
	// `gguf_unverified`: [{backend, model, reason, since}]. nil = not wired;
	// a provider answering nil (none) omits the key.
	ggufUnverified atomic.Pointer[func() any]

	// nodeLocal reports the node's own declarations file (nodelocal): which
	// keys it declares, which it refused and why, sent as `node_local`.
	nodeLocal atomic.Pointer[func() any]

	// nodeTiming reports the controller-delivered timing settings in force
	// here (reconcile.NodeTimingReport), sent as `node_timing`:
	// {leftover_grace_secs, reconcile_every_secs}. nil = not wired.
	nodeTiming atomic.Pointer[func() any]

	// backendCaps reports the backend containers' capability set and what
	// the node's environment asked for that is not grantable, sent as
	// `backend_caps`. nil = not wired (no Docker backends here).
	backendCaps atomic.Pointer[func() any]

	// llamacppOffload reports, per llamacpp started on the GPU, how many
	// layers llama-server offloaded and the CUDA device it found, sent as
	// `llamacpp_offload`. nil = not wired; a provider answering nil (no GPU
	// llamacpp start) omits the key.
	llamacppOffload atomic.Pointer[func() any]

	// nodeFacts supplies the i300 F5b keys: the node facts, the consent policy
	// and approvals, and `node_workloads`. It returns only the keys it knows;
	// everything absent is omitted. nil = not wired. Installed after the loop
	// starts, hence the atomic.
	nodeFacts atomic.Pointer[func() map[string]any]

	// kick carries Kick's requests to Run (made on first use).
	kick     chan struct{}
	kickOnce sync.Once

	// acked is closed by the first beat the controller answers 200 (Acked).
	acked    chan struct{}
	ackOnce  sync.Once
	ackClose sync.Once

	// Capabilities as reported at registration, echoed on EVERY heartbeat.
	//
	// These used to be sent once, at Register, and the controller kept them
	// only in the NATS KV record. A node whose KV entry was later rebuilt by
	// plain heartbeats — which happens after a controller outage — lost its
	// capabilities permanently, and `Node.can_run_backend()` then evaluated
	// `backend in []` and silently excluded it from every backend-filtered
	// job while it kept heartbeating and looking healthy. Observed on host8
	// 2026-07-31. Echoing them makes the value self-healing.
	caps *hardware.Capabilities

	// Delivery bookkeeping for noteOutcome. Touched only from the Run
	// loop's goroutine (SendHeartbeat is not called concurrently).
	failStreak  int
	silentSince time.Time
	// The previous stop's drain record (stopdrain.RecordFile), reported once:
	// read on the first beat, sent until a beat carrying it is delivered,
	// then removed. lastStopRead stops a second read when there is none.
	lastStop     json.RawMessage
	lastStopRead bool
	lastStopSent bool

	// encoding is the gzip state (beatgzip.go). Same goroutine as
	// failStreak.
	encoding beatEncoding

	// gpuProbeErr is the last GPU-probe error that was logged, so a probe
	// that keeps failing the same way warns once per change, not every beat.
	gpuProbeErr string

	// gpuCards holds the card list the beat reports (gpu_cards_cache.go).
	gpuCards gpuCardsCache
}

// NewReporter creates a heartbeat reporter.
func NewReporter(
	cfg *config.Config,
	client *http.Client,
	collector *metrics.Collector,
	gpu hardware.GPUProbe,
	getBackends func() (map[string]string, error),
	activeJobs func() int,
) *Reporter {
	return &Reporter{
		cfg:         cfg,
		client:      client,
		collector:   collector,
		gpu:         gpu,
		getBackends: getBackends,
		activeJobs:  activeJobs,
	}
}

// SetBackendRuntimes installs the per-backend runtime provider, echoed on
// every heartbeat as `backend_runtimes`.
func (r *Reporter) SetBackendRuntimes(f func() map[string]string) { r.getRuntimes = f }

// SetBackendContainers installs the backend container life reporter,
// echoed on registration and every heartbeat as `backend_containers`.
func (r *Reporter) SetBackendContainers(f func() map[string]any) { r.backendContainers = f }

// backendContainersReport is the value to send, or nil to omit the key.
func (r *Reporter) backendContainersReport() map[string]any {
	if r.backendContainers == nil {
		return nil
	}
	return r.backendContainers()
}

// SetHeldModels installs the adopted ollama's held set (backendrt.Native.
// HeldModels), one input to a lane's on_demand state. Optional.
func (r *Reporter) SetHeldModels(f func() []string) { r.getHeld = f }

// lanesReport builds the payload's `lanes` from the sections already in p
// (running_backends, backend_runtimes, backend_containers, model_stats), the
// model presence registry and the reconciler's placements. Never nil.
func (r *Reporter) lanesReport(p map[string]any) []lanes.Lane {
	in := lanes.Inputs{
		Placed:   lanes.PlacedNow(),
		Presence: modelpresence.Report(),
	}
	in.Running, _ = p["running_backends"].(map[string]string)
	in.Runtimes, _ = p["backend_runtimes"].(map[string]string)
	in.Containers, _ = p["backend_containers"].(map[string]any)
	if ms, ok := p["model_stats"].([]ModelStat); ok && len(ms) > 0 {
		in.Ollama = lanes.Ollama{Known: true, OnDisk: map[string]bool{}, Loaded: map[string]bool{}}
		for _, m := range ms {
			in.Ollama.OnDisk[m.Name] = true
			// A model whose loaded state is unknown (/api/ps failed) is not
			// marked Loaded, so it falls to on_demand/"not loaded" via the
			// on-disk set: routable, and the first call pays a load at
			// worst. It is never `serving` on a guess, and never `missing`.
			if m.Loaded && !m.LoadedUnknown {
				in.Ollama.Loaded[m.Name] = true
			}
		}
	}
	if r.getHeld != nil {
		in.Ollama.Held = map[string]bool{}
		for _, m := range r.getHeld() {
			in.Ollama.Held[m] = true
		}
	}
	out, unnamed := lanes.Build(in)
	lanes.NoteUnnamed(unnamed)
	return out
}

// SetLoadedModels installs the loaded-model reporter, echoed on every
// heartbeat as `loaded_models` when non-empty.
func (r *Reporter) SetLoadedModels(f func() map[string]string) { r.getLoaded = f }

// SetOllamaDoor installs the resolver for the dockerised ollama's door,
// used by the model inventory (availableModels).
func (r *Reporter) SetOllamaDoor(f func() string) { r.ollamaDoor = f }

// ModelStat is the heartbeat's measured per-model size entry.
type ModelStat = modelstats.ModelStat

// SetModelStats installs the adopted-lane model-stats source (`model_stats`).
func (r *Reporter) SetModelStats(f func() []ModelStat) { r.getModelStats = f }

// SetChatModelStats installs the chat backend's model-stats source: the
// model a vLLM or llama-server serves, with its context ceiling (i285).
func (r *Reporter) SetChatModelStats(f func() []ModelStat) { r.getChatModelStats = f }

// modelStats is the measured truth for the controller's memory-fit check
// (ollamaModelStats), with the vLLM or llama-server chat model merged in.
func (r *Reporter) modelStats() []ModelStat {
	stats := r.ollamaModelStats()
	if r.getChatModelStats != nil {
		stats = modelstats.Merge(stats, r.getChatModelStats())
	}
	return stats
}

// ollamaModelStats: the adopted lane's, else the dockerised ollama's door
// (same transport as availableModels). Nil when neither answers.
func (r *Reporter) ollamaModelStats() []ModelStat {
	if r.getModelStats != nil {
		if st := r.getModelStats(); len(st) > 0 {
			return st
		}
	}
	if r.ollamaDoor == nil {
		return nil
	}
	base := strings.TrimRight(r.ollamaDoor(), "/")
	if base == "" {
		return nil
	}
	client := &http.Client{Timeout: 2 * time.Second}
	if strings.HasPrefix(base, "https://") && r.client != nil {
		client.Transport = r.client.Transport
	}
	get := func(path string) ([]byte, bool) {
		resp, err := client.Get(base + path)
		if err != nil {
			return nil, false
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, false
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return b, err == nil
	}
	tags, tagsOK := get("/api/tags")
	if !tagsOK {
		return nil
	}
	// /api/ps failing leaves tags answered: every model is listed (it is on
	// disk) with "loaded" unknown, never reported as not loaded (i495).
	ps, psOK := get("/api/ps")
	stats := modelstats.ParseChecked(tags, ps, psOK)
	r.ceilings.Fill(stats, func(name string) ([]byte, error) {
		body, _ := json.Marshal(map[string]string{"model": name})
		resp, err := client.Post(base+"/api/show", "application/json", bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("/api/show %s: HTTP %d", name, resp.StatusCode)
		}
		return io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	})
	return stats
}

// SetAdoptedModels installs the adopted-lane inventory (the self-node's
// stack ollama behind its mTLS door, or a Mac's native ollama). When set,
// it replaces the bare `http://localhost:11434` probe in availableModels.
func (r *Reporter) SetAdoptedModels(f func() []string) { r.adoptedModels = f }

// SetDataMounts installs the provider of each managed backend container's
// host bind-mount sources. Without one, data_roots is still
// reported, with running_mounts_error set.
func (r *Reporter) SetDataMounts(f func() (map[string][]string, error)) { r.dataMounts = f }

// dataRoots is the heartbeat's `data_roots`.
func (r *Reporter) dataRoots() map[string]any {
	return dataroots.Report(dataroots.Resolve(os.Getenv), r.dataMounts)
}

// SetHostState installs the host-service reporter (harness state, runtime).
func (r *Reporter) SetHostState(f func() map[string]any) { r.hostState = f }

// SetModelBench installs the last-bench reporter, sent as `model_bench`.
func (r *Reporter) SetModelBench(f func() any) { r.modelBench = f }

// SetHostdState installs the confined-root daemon reporter.
func (r *Reporter) SetHostdState(f func() map[string]any) { r.hostdState = f }

// SetLogShipState installs the log shipper reporter, echoed on every
// heartbeat as `log_ship`.
func (r *Reporter) SetLogShipState(f func() map[string]any) { r.logShipState = f }

// SetGPUContention installs the shared-GPU yield reporter, echoed on
// registration and every heartbeat as `gpu_contention`.
func (r *Reporter) SetGPUContention(f func() any) { r.gpuContention = f }

// CachedGPUCards is the card list the beat last reported, read without
// probing: nil until a beat has probed it, and after it has failed for longer
// than the cache holds a list. The shared-GPU yield takes its cards from here,
// so there is one card query on the node and nothing in the yield spawns one.
func (r *Reporter) CachedGPUCards() []hardware.GPUCard { return r.gpuCards.peek() }

func (r *Reporter) gpuContentionReport() any {
	if r.gpuContention == nil {
		return nil
	}
	return r.gpuContention()
}

// SetModelSets installs the model-set reporter, echoed on every heartbeat as
// `model_sets` ([{id, revision, state, reason?, ...delivery fields}]). It returns nil when the
// state cannot be read.
func (r *Reporter) SetModelSets(f func() any) { r.modelSets.Store(&f) }

// SetOllamaVerify installs the provider of `ollama_verify`: [{model, state,
// anchor, model_layer, reason, remedy?, checked_at}].
func (r *Reporter) SetOllamaVerify(f func() any) { r.ollamaVerify.Store(&f) }

// SetNodeLocal installs the provider of `node_local`.
func (r *Reporter) SetNodeLocal(f func() any) { r.nodeLocal.Store(&f) }

// SetNodeTiming installs the provider of `node_timing`.
func (r *Reporter) SetNodeTiming(f func() any) { r.nodeTiming.Store(&f) }

func (r *Reporter) nodeTimingReport() any {
	f := r.nodeTiming.Load()
	if f == nil || *f == nil {
		return nil
	}
	return (*f)()
}

func (r *Reporter) nodeLocalReport() any {
	f := r.nodeLocal.Load()
	if f == nil || *f == nil {
		return nil
	}
	return (*f)()
}

// SetBackendCaps installs the provider of `backend_caps`: {source, granted,
// refused, allowed}.
func (r *Reporter) SetBackendCaps(f func() any) { r.backendCaps.Store(&f) }

func (r *Reporter) backendCapsReport() any {
	f := r.backendCaps.Load()
	if f == nil || *f == nil {
		return nil
	}
	return (*f)()
}

// SetLlamacppOffload installs the provider of `llamacpp_offload`: [{backend,
// model, target, state, offloaded, total, cuda_devices, device, compute_cap,
// failure, cause, checked_at}].
func (r *Reporter) SetLlamacppOffload(f func() any) { r.llamacppOffload.Store(&f) }

func (r *Reporter) llamacppOffloadReport() any {
	f := r.llamacppOffload.Load()
	if f == nil || *f == nil {
		return nil
	}
	return (*f)()
}

// SetGGUFUnverified installs the provider of `gguf_unverified`: [{backend,
// model, reason, since}].
func (r *Reporter) SetGGUFUnverified(f func() any) { r.ggufUnverified.Store(&f) }

func (r *Reporter) ggufUnverifiedReport() any {
	f := r.ggufUnverified.Load()
	if f == nil || *f == nil {
		return nil
	}
	return (*f)()
}

func (r *Reporter) ollamaVerifyReport() any {
	f := r.ollamaVerify.Load()
	if f == nil || *f == nil {
		return nil
	}
	return (*f)()
}

// SetModelSetsFreeBytes installs the provider of `model_sets_free_bytes`.
func (r *Reporter) SetModelSetsFreeBytes(f func() (int64, bool)) { r.modelSetsFree.Store(&f) }

func (r *Reporter) modelSetsFreeBytes() (int64, bool) {
	f := r.modelSetsFree.Load()
	if f == nil || *f == nil {
		return 0, false
	}
	return (*f)()
}

// SetImageStoreFreeBytes installs the provider of `image_store_free_bytes`.
func (r *Reporter) SetImageStoreFreeBytes(f func() (int64, bool)) { r.imageStoreFree.Store(&f) }

// SetHeldImages installs the provider of `held_images`.
func (r *Reporter) SetHeldImages(f func() map[string]bool) { r.heldImages.Store(&f) }

func (r *Reporter) heldImagesReport() map[string]bool {
	f := r.heldImages.Load()
	if f == nil || *f == nil {
		return nil
	}
	return (*f)()
}

func (r *Reporter) imageStoreFreeBytes() (int64, bool) {
	f := r.imageStoreFree.Load()
	if f == nil || *f == nil {
		return 0, false
	}
	return (*f)()
}

func (r *Reporter) modelSetsReport() any {
	f := r.modelSets.Load()
	if f == nil || *f == nil {
		return nil
	}
	return (*f)()
}

// SetNodeFacts installs the provider of the node-workload heartbeat keys
// (gpu_compute_cap, nvidia_runtime, controller_host, data_root_free_gb,
// addon_workloads_policy, addon_workloads_approvals, node_workloads). A key the
// provider does not return is omitted, never defaulted.
func (r *Reporter) SetNodeFacts(f func() map[string]any) { r.nodeFacts.Store(&f) }

func (r *Reporter) nodeFactsReport() map[string]any {
	f := r.nodeFacts.Load()
	if f == nil || *f == nil {
		return nil
	}
	return (*f)()
}

// SetBusStatus installs the NATS status provider whose value is echoed on
// every heartbeat as `nats_status`.
func (r *Reporter) SetBusStatus(f func() any) { r.busStatus = f }

// SetPullEmbed installs the provider of the heartbeat's pull_embed field,
// {"models": [...], "bound": bool}. For humans and the console; the gateway
// routes on the consumer's own state, not on this claim.
func (r *Reporter) SetPullEmbed(f func() any) { r.pullEmbed = f }

// SetNatsRPC installs the probe behind control_transports.nats_rpc. The
// agent passes ctrlrpc.Service.Ready, so the field is true only while the
// node can actually answer a control call on the bus.
func (r *Reporter) SetNatsRPC(f func() bool) { r.natsRPC = f }

// SetTunnel installs the probe behind control_transports.tunnel. The agent
// passes tunnel.Client.Connected, so the field is true only while the tunnel
// is up and the controller can send streaming calls down it.
func (r *Reporter) SetTunnel(f func() bool) { r.tunnel = f }

// natsStatus returns the value to send. nil when no provider is installed —
// a heartbeat that omits the field means "this agent build does not report
// it", which the gateway must not read as either connected or disconnected.
func (r *Reporter) natsStatus() any {
	if r.busStatus == nil {
		return nil
	}
	return r.busStatus()
}

// Register sends a registration request to the controller and, when it is
// accepted, asks for a heartbeat at once: a registration carries no lanes,
// so the controller cannot route to this node until its first beat. The
// kick channel is buffered, so the boot registration's kick (made before
// Run starts) is taken by Run's first select.
func (r *Reporter) Register(caps hardware.Capabilities, hostIP string) bool {
	if !r.register(caps, hostIP) {
		return false
	}
	r.Kick()
	return true
}

// register is Register without the kick. A heartbeat's 404 re-registers
// through it: a kick there would beat again at once, and a controller that
// keeps answering the beat 404 would turn that into a tight loop.
func (r *Reporter) register(caps hardware.Capabilities, hostIP string) bool {
	// Remember for the heartbeat echo (see Reporter.caps).
	r.caps = &caps
	selfURL := agentURL(r.cfg)
	payload := map[string]any{
		"node_id":    r.cfg.NodeID,
		"hostname":   r.cfg.NodeID,
		"ip_address": hostIP,
	}
	// The fields a registration shares with every beat are assembled by the
	// same sections the heartbeat runs, so each is built in exactly one place.
	for _, sec := range registerSections {
		sec.add(r, payload)
	}
	setDialableAddress(payload, hostIP, selfURL)

	body, err := json.Marshal(payload)
	if err != nil {
		slog.Error("registration marshal failed", "error", err)
		return false
	}

	endpoint := fmt.Sprintf("%s/api/cluster/nodes/register", r.cfg.ControllerURL)
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		slog.Error("registration request failed", "error", err)
		return false
	}
	req.Header.Set("Content-Type", "application/json")
	if err := r.setAuthHeader(req); err != nil {
		slog.Error("registration not sent: cannot sign", "error", err)
		return false
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req = req.WithContext(ctx)

	resp, err := r.client.Do(req)
	if err != nil {
		if ctrlreach.Unreachable(err) {
			// The controller is away: ctrlreach says so once for the whole
			// node (the same line the heartbeat and reconcile share), and
			// each retry is debug. An agent that starts during an outage
			// logs it once and again when the controller answers.
			ctrlreach.Failed("register", r.cfg.ControllerURL, err, time.Now())
			slog.Debug("registration: the controller cannot be reached", "error", err)
			return false
		}
		slog.Error("registration error", "error", err)
		return false
	}
	defer resp.Body.Close()
	// Any answer, even a refusal, means the controller is there.
	ctrlreach.Answered("register", time.Now())

	if resp.StatusCode == 200 {
		slog.Info("registered with controller")
		return true
	}
	slog.Error("registration failed", "status", resp.StatusCode)
	return false
}

// stageClock times the stages of one heartbeat so a slow beat can name
// what was slow. The controller only ever sees the gap; the agent is the
// one place that can say which probe caused it.
type stageClock struct {
	start, last time.Time
	slowest     string
	slowestTook time.Duration
}

func newStageClock() *stageClock {
	now := time.Now()
	return &stageClock{start: now, last: now}
}

// mark closes the stage that just ran.
func (c *stageClock) mark(stage string) {
	now := time.Now()
	if took := now.Sub(c.last); took > c.slowestTook {
		c.slowest, c.slowestTook = stage, took
	}
	c.last = now
}

func (c *stageClock) total() time.Duration { return time.Since(c.start) }

// SendHeartbeat sends a heartbeat with current metrics.
//
// It is the only body the Run loop executes, so everything it waits on is
// time the controller sees as silence: a Go ticker drops the ticks a slow
// receiver misses, and a Reporter that spends four minutes in here has sent
// nothing for four minutes. Each stage is timed; a beat that outlives its
// own interval says so, naming the stage, at WARN — the outage this
// diagnoses is invisible from the controller and used to be invisible here
// too (the only log line on the failure path was DEBUG).
func (r *Reporter) SendHeartbeat() {
	clk := newStageClock()

	m := r.collector.Collect()
	clk.mark("metrics")

	gpuModel, vramGB, gpuCards, gpuErr := r.gpuIdentity()
	r.redetectCaps(gpuErr)
	clk.mark("gpu_identity")
	power := hardware.ReadPowerStatus()
	clk.mark("power")
	backends, backendsErr := r.getBackends()
	clk.mark("backends")
	jobs := r.activeJobs()
	clk.mark("jobs")
	hostIP := DetectHostIP(r.cfg)
	selfURL := agentURL(r.cfg)
	clk.mark("host_ip")
	models := r.availableModels()
	clk.mark("models")
	sensors := hardware.DetectSensors()
	clk.mark("sensors")

	payload := map[string]any{
		"self_node":    r.cfg.SelfNode,
		"active_jobs":  jobs,
		"mem_used_gb":  m.MemUsedGB,
		"vram_used_gb": m.VRAMUsedGB,
		"cpu_cores":    hardware.CPUCores(),
		"ram_gb":       hardware.TotalMemoryGB(),
		"tier":         r.cfg.Tier,
		"ip_address":   hostIP,
		// Interface this node published its control API on. Empty
		// or 0.0.0.0 = all interfaces; a tailnet IP = confined to the overlay.
		// Broadcast so the controller/dashboard can verify each node's binding.
		"bind_addr": os.Getenv("NOO_BIND_ADDR"),
		// Geographic/site label for this node (NODE_LOCATION). Resolved on the
		// host launcher (explicit env or Tailscale DERP region) so the eval
		// report and dashboard show real locations instead of a placeholder.
		"location": os.Getenv("NODE_LOCATION"),
		// Models this node has locally (Ollama tags + GGUFs in MODELS_DIR), so
		// the controller can place models by availability, not just capability.
		"available_models": models,
		// Report our own control-API URL (see agentURL).
		"agent_url":      selfURL,
		"active_sensors": sensors,
	}
	// running_backends: omitted when docker could not be asked. The gateway
	// stores an omitted key as {}, so routing fails closed for this beat,
	// which is wanted; sending {} would say "nothing runs" as a fact.
	if backendsErr != nil {
		slog.Warn("heartbeat omits running_backends: docker could not be asked", "error", backendsErr)
	} else {
		payload["running_backends"] = backends
	}
	// gpu_model / vram_gb: omitted when the GPU probe failed, so the gateway
	// keeps the last value instead of recording a GPU node as CPU-only.
	if gpuErr == nil {
		payload["gpu_model"] = gpuModel
		payload["vram_gb"] = vramGB
		// vram_gb is ONE card; these are every card and their sum, from the
		// same query. Sent only with a list: without one the gateway budgets
		// one card, as before.
		if len(gpuCards) > 0 {
			payload["gpu_vram_gb"] = gpuCards
			payload["vram_total_gb"] = hardware.SumVRAM(gpuCards)
		}
	}
	// gpus: each card's index, uuid, name and vram_gb, from the card cache
	// (last good list kept while a probe fails). Sent whether or not the
	// model/VRAM probe above answered, so one failed probe does not drop the
	// cards. Omitted when the list is absent (no nvidia-smi, a line that did
	// not parse, an older agent); the gateway then shows no cards.
	if cards := r.gpuCards.get(r.gpu); len(cards) > 0 {
		payload["gpus"] = cards
	}
	addLoad(payload, m)
	if m.MemUsedGB == nil {
		// Memory unmeasured: omit the key rather than send null or a number.
		delete(payload, "mem_used_gb")
	}
	r.companionTelemetry(payload, power)
	setDialableAddress(payload, hostIP, selfURL)

	for _, sec := range heartbeatSections {
		sec.add(r, payload)
		if sec.stage != "" {
			clk.mark(sec.stage)
		}
	}

	body, err := marshalPayload(payload)
	if err != nil {
		r.noteOutcome(clk, fmt.Errorf("heartbeat marshal failed: %w", err))
		return
	}

	// Gzip only once the gateway advertised it (beatgzip.go); a refused gzip
	// beat is re-sent plain at once and gzip stays off for this process.
	gz := r.encoding.useGzip()
	status, rep, err := r.postBeat(body, gz)
	if err == nil && gz && encodingRefused(status) {
		slog.Warn("gateway refused a gzip heartbeat; sending plain JSON from now on",
			"status", status, "controller", r.cfg.ControllerURL)
		r.encoding.refused = true
		status, rep, err = r.postBeat(body, false)
	}
	if err == nil && status == 200 {
		r.encoding.advertised = rep.acceptsGzip()
	}

	switch {
	case err != nil:
		r.noteOutcome(clk, err)
	case status == 404:
		slog.Warn("heartbeat 404, re-registering")
		caps, capsErr := hardware.Detect(r.cfg, r.gpu, r.caps)
		if capsErr != nil {
			slog.Warn("gpu probe failed while re-registering; keeping the previous GPU capability", "error", capsErr)
		}
		hostIP := DetectHostIP(r.cfg)
		r.register(caps, hostIP)
		r.noteOutcome(clk, nil)
	case status != 200:
		r.noteOutcome(clk, fmt.Errorf("controller answered HTTP %d", status))
	default:
		r.noteOutcome(clk, nil)
		r.ackedCh()
		r.ackClose.Do(func() { close(r.acked) })
	}
}

// Acked is closed once the controller has answered a heartbeat with 200: from
// then it knows this node's lanes and can route to it. It stays closed.
func (r *Reporter) Acked() <-chan struct{} { return r.ackedCh() }

func (r *Reporter) ackedCh() chan struct{} {
	r.ackOnce.Do(func() { r.acked = make(chan struct{}) })
	return r.acked
}

// postBeat sends one marshalled beat, gzip-compressed when gz, and returns
// the HTTP status and, on a 200, the reply. The v2 token is signed over the
// bytes on the wire, compressed or not.
func (r *Reporter) postBeat(body []byte, gz bool) (int, beatReply, error) {
	if gz {
		zb, err := gzipBytes(body)
		if err != nil {
			return 0, beatReply{}, fmt.Errorf("heartbeat gzip failed: %w", err)
		}
		body = zb
	}
	endpoint := fmt.Sprintf("%s/api/cluster/nodes/%s/heartbeat", r.cfg.ControllerURL, r.cfg.NodeID)
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return 0, beatReply{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	if gz {
		req.Header.Set("Content-Encoding", "gzip")
	}
	if err := r.setAuthHeader(req); err != nil {
		return 0, beatReply{}, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req = req.WithContext(ctx)

	resp, err := r.client.Do(req)
	if err != nil {
		return 0, beatReply{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return resp.StatusCode, beatReply{}, nil
	}
	return resp.StatusCode, readBeatReply(resp.Body), nil
}

// noteOutcome closes the beat: it records delivery or its failure, and it
// says so at a level someone will see.
//
// Failures log at WARN on the first miss and every tenth after, with the
// streak, so a controller that is down for an hour costs twelve lines, not
// a hundred and twenty; recovery logs once at INFO with how long the node
// was silent from the controller's point of view. A beat that took longer
// than the heartbeat interval logs at WARN whether or not it was delivered,
// because the controller saw silence for that long either way — and names
// the stage that spent the time, which is the fact nothing upstream can
// recover.
func (r *Reporter) noteOutcome(clk *stageClock, err error) {
	clk.mark("post")
	interval := time.Duration(r.cfg.HeartbeatInterval) * time.Second
	if took := clk.total(); interval > 0 && took > interval {
		slog.Warn("heartbeat took longer than its interval",
			"took", took.Round(time.Millisecond),
			"interval", interval,
			"slowest_stage", clk.slowest,
			"slowest_took", clk.slowestTook.Round(time.Millisecond),
			"effect", "the controller saw no heartbeat from this node for that long; "+
				"it reads as offline while the control API keeps answering")
	}

	if err != nil {
		if r.failStreak == 0 {
			r.silentSince = clk.start
		}
		r.failStreak++
		// The controller could not be reached at all: ONE outage line for
		// the whole node (ctrlreach, shared with the reconcile), the beats
		// at debug. An ANSWER that is an error is a different story (the
		// controller is there and refusing): it keeps its own WARN.
		if ctrlreach.Unreachable(err) {
			ctrlreach.Failed("heartbeat", r.cfg.ControllerURL, err, time.Now())
			slog.Debug("heartbeat not delivered",
				"error", err,
				"streak", r.failStreak,
				"silent_for", time.Since(r.silentSince).Round(time.Second),
				"controller", r.cfg.ControllerURL)
			return
		}
		if r.failStreak == 1 || r.failStreak%10 == 0 {
			slog.Warn("heartbeat not delivered",
				"error", err,
				"streak", r.failStreak,
				"silent_for", time.Since(r.silentSince).Round(time.Second),
				"controller", r.cfg.ControllerURL)
		}
		return
	}
	r.lastStopDelivered()
	ctrlreach.Answered("heartbeat", time.Now())
	if r.failStreak > 0 {
		slog.Debug("heartbeat delivery resumed",
			"after_failures", r.failStreak,
			"silent_for", time.Since(r.silentSince).Round(time.Second))
		r.failStreak = 0
		r.silentSince = time.Time{}
	}
}

// Run starts the heartbeat loop. Blocks until ctx is cancelled.
func (r *Reporter) Run(ctx context.Context) {
	ticker := time.NewTicker(time.Duration(r.cfg.HeartbeatInterval) * time.Second)
	defer ticker.Stop()

	var last time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.SendHeartbeat()
			last = time.Now()
		case <-r.kickCh():
			// A kicked beat comes no sooner than the floor after the last
			// one: each beat gathers GPU stats and sections, and a flapping
			// tunnel must not turn into a beat storm.
			if wait := kickFloor - time.Since(last); !last.IsZero() && wait > 0 {
				select {
				case <-ctx.Done():
					return
				case <-time.After(wait):
				}
			}
			r.SendHeartbeat()
			last = time.Now()
		}
	}
}

// kickFloor is the least gap between a beat and the next kicked beat.
var kickFloor = 2 * time.Second

// Kick asks for a heartbeat now instead of at the next tick: a change the
// controller decides on (a node workload's row after its door leaf landed)
// then reaches it in about a second, not up to an interval later. Non-
// blocking; kicks coalesce.
func (r *Reporter) Kick() {
	select {
	case r.kickCh() <- struct{}{}:
	default:
	}
}

// KickPending is how many kicks wait for Run (0 or 1: kicks coalesce). A
// test hook for the callers that wire a Kick.
func (r *Reporter) KickPending() int { return len(r.kickCh()) }

func (r *Reporter) kickCh() chan struct{} {
	r.kickOnce.Do(func() { r.kick = make(chan struct{}, 1) })
	return r.kick
}

func (r *Reporter) setAuthHeader(req *http.Request) error {
	if r.cfg.ClusterSecret != "" {
		return auth.SetClusterAuth(req, r.cfg.NodeID, r.cfg.ClusterSecret)
	}
	return nil
}

// agentURL builds this agent's control-API URL for registration.
//
// Always https — the cluster does not support plaintext between nodes.
func agentURL(cfg *config.Config) string {
	port := cfg.AgentPort
	if port == 0 {
		port = 8081
	}
	ip := DetectHostIP(cfg)
	if ip == "" {
		return ""
	}
	return fmt.Sprintf("https://%s", net.JoinHostPort(ip, strconv.Itoa(port)))
}

// DialableAgentURL is the agent_url the heartbeat registers, or "" when this
// node has no address another host could dial (setDialableAddress registers
// none either). Mesh discovery offers this same value so the node names one
// address, not two.
func DialableAgentURL(cfg *config.Config) string {
	if usableHostIP([]string{DetectHostIP(cfg)}) == "" {
		return ""
	}
	return agentURL(cfg)
}

// DetectHostIP determines the host IP address for registration.
// Priority: NODE_IP env > UDP socket detection > hostname fallback.
func DetectHostIP(cfg *config.Config) string {
	if cfg.NodeIP != "" {
		return cfg.NodeIP
	}

	// Parse controller host:port for source IP detection
	udp := ""
	parsed, err := url.Parse(cfg.ControllerURL)
	if err == nil {
		host := parsed.Hostname()
		port := parsed.Port()
		if port == "" {
			port = "80"
		}
		addr := net.JoinHostPort(host, port)
		// UDP dial doesn't send packets — it just resolves the route
		conn, err := net.DialTimeout("udp", addr, 2*time.Second)
		if err == nil {
			defer conn.Close()
			if localAddr, ok := conn.LocalAddr().(*net.UDPAddr); ok {
				udp = localAddr.IP.String()
			}
		}
	}
	return pickHostIP(udp, hostnameAddrs)
}

// hostnameAddrs is the hostname's addresses, or nil when they cannot be read.
func hostnameAddrs() []string {
	hostname, err := os.Hostname()
	if err != nil {
		return nil
	}
	addrs, err := net.LookupHost(hostname)
	if err != nil {
		return nil
	}
	return addrs
}

// pickHostIP chooses the address to register: the UDP route's local address
// when another host could dial it, else the hostname's addresses — but ONLY
// one the controller can dial. A controller on loopback (a standalone box's
// own agent) routes to 127.0.0.1; returning that left the controller's own
// node with no address at all (i276). On Debian-family hosts the hostname
// resolves to 127.0.1.1 and to nothing else; returning that (or a bare
// hostname, or 127.0.0.1) told the controller to route this node's inference
// to itself. host3 did exactly that on 2026-09-22: ~200 chat completions a
// minute came back 502. Empty means "no dialable address known" and the
// caller OMITS the field, so the controller keeps the last good one.
func pickHostIP(udp string, hostAddrs func() []string) string {
	if ip := usableHostIP([]string{udp}); ip != "" {
		return ip
	}
	return usableHostIP(hostAddrs())
}

// setDialableAddress records where the controller may reach this node — or
// records NOTHING when no such address is known.
//
// Absent beats wrong. The controller seeds each heartbeat from the node's
// existing entry, so an omitted field keeps the last good address; a loopback
// or a bare hostname replaces it with one the controller then dials as if it
// were remote. host3's hostname resolves to 127.0.1.1 and nothing else, and on
// 2026-09-22 every heartbeat that fell back to it had the controller route
// this node's chat completions to itself: ~200 a minute answered 502.
func setDialableAddress(payload map[string]any, hostIP, selfURL string) {
	if hostIP == "" || usableHostIP([]string{hostIP}) == "" {
		delete(payload, "ip_address")
		delete(payload, "agent_url")
		return
	}
	payload["ip_address"] = hostIP
	if selfURL != "" {
		payload["agent_url"] = selfURL
	}
}

// usableHostIP picks the first address another host could dial, or "".
// Loopback, unspecified and link-local never name this machine to anyone
// else; a value that does not parse as an IP is not an address at all.
func usableHostIP(addrs []string) string {
	for _, a := range addrs {
		ip := net.ParseIP(strings.TrimSpace(a))
		if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
			continue
		}
		return ip.String()
	}
	return ""
}

// availableModels lists model names this node has locally — Ollama tags plus
// GGUF files in MODELS_DIR — so the controller can place models by availability
// (cached-model reporting, the self-managing-fleet inventory). Best-effort and
// bounded; returns nil on failure.
func (r *Reporter) availableModels() []string {
	seen := map[string]bool{}
	out := []string{}
	add := func(s string) {
		if s == "" || seen[s] || len(out) >= 200 {
			return
		}
		seen[s] = true
		out = append(out, s)
	}

	// 1. Ollama /api/tags — the container's door first (the stunnel sidecar,
	// a client certificate required: r.client's transport presents the node
	// leaf; the door resolver reads the running containers' declaration),
	// then the HOST-NATIVE ollama on loopback.
	//
	// localhost:11434 is the one plaintext backend door on a node, by
	// design: it is the operator's own ollama outside Docker (macOS Metal,
	// or a Linux native install the agent adopts — backendrt), bound to the
	// host's loopback, so the bytes never leave the host and no container
	// on the bridge can reach it. The agent does not own that process and
	// runs no listener in front of it.
	//
	// When the agent has an ADOPTED lane (the self-node's stack ollama, a
	// Mac's native one) the lane answers instead of the bare probe: on the
	// controller's own node localhost:11434 is the stunnel-ollama-embed
	// door (verify = 2), which a bare client cannot pass —
	// the lane dials it with the node leaf.
	bases := []string{"http://localhost:11434"}
	if r.adoptedModels != nil {
		bases = nil
	}
	if r.ollamaDoor != nil {
		if door := strings.TrimRight(r.ollamaDoor(), "/"); door != "" {
			bases = append([]string{door}, bases...)
		}
	}
	for _, base := range bases {
		client := &http.Client{Timeout: 2 * time.Second}
		if strings.HasPrefix(base, "https://") && r.client != nil {
			client.Transport = r.client.Transport
		}
		resp, err := client.Get(base + "/api/tags")
		if err != nil {
			continue
		}
		var body struct {
			Models []struct {
				Name string `json:"name"`
			} `json:"models"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&body)
		resp.Body.Close()
		for _, m := range body.Models {
			add(m.Name)
		}
		if len(body.Models) > 0 {
			break
		}
	}

	if r.adoptedModels != nil {
		for _, m := range r.adoptedModels() {
			add(m)
		}
	}

	// 2. GGUF files at the top level of MODELS_DIR. Bounded: a hung mount
	// must not hold the beat (dataroots.ReadDirBounded); on timeout this
	// beat lists none, and data_roots says the root is not answering.
	if dir := os.Getenv("MODELS_DIR"); dir != "" {
		if entries, err := dataroots.ReadDirBounded(dir); err == nil {
			for _, e := range entries {
				if !e.IsDir() && strings.HasSuffix(strings.ToLower(e.Name()), ".gguf") {
					add(strings.TrimSuffix(e.Name(), ".gguf"))
				}
			}
		}
	}
	return out
}

// servedCertNotAfter reports the NotAfter (unix seconds) of the node cert
// this PROCESS is serving. Captured once at first use: the TLS listener
// loads the keypair at startup, so re-reading the file every beat would
// report a swapped-on-disk cert the running process is not actually
// presenting — the exact lie this field exists to prevent. 0 = unknown.
var servedCertOnce sync.Once
var servedCertExpiry int64

func servedCertNotAfter(certPath string) int64 {
	servedCertOnce.Do(func() {
		if certPath == "" {
			return
		}
		data, err := os.ReadFile(certPath)
		if err != nil {
			return
		}
		block, _ := pem.Decode(data)
		if block == nil {
			return
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return
		}
		servedCertExpiry = cert.NotAfter.Unix()
	})
	return servedCertExpiry
}

// UsableHostIP returns ip when it is an address the controller could dial
// (not loopback, unspecified, link-local or multicast), else "". The API
// listener uses it to decide whether it knows where to bind.
func UsableHostIP(ip string) string { return usableHostIP([]string{ip}) }

// controlTransports reports how the controller can reach this agent. The
// HTTPS listener is always offered; "nats_rpc" is true only while control
// over the bus is live (the subscription was accepted by the server and no
// permission refusal has been seen since); "tunnel" is true only while the
// node-held tunnel to the controller is connected, so a gateway never routes
// a stream into a tunnel that is not there.
func (r *Reporter) controlTransports() map[string]bool {
	rpc := r.natsRPC != nil && r.natsRPC()
	tun := r.tunnel != nil && r.tunnel()
	return map[string]bool{"https_listener": true, "nats_rpc": rpc, "tunnel": tun}
}

// gpuIdentity is the beat's gpu_model and vram_gb: the configured value, else
// the probe's. A failed probe returns an error and the caller omits both keys
// (the gateway keeps the stored value of an omitted key), instead of
// reporting "" and 0 for a GPU node. Warns once per change of the error.
// cards is each GPU's memory from the same nvidia-smi query; nil with a
// configured VRAM_GB (one card) or a probe that offers no list.
func (r *Reporter) gpuIdentity() (model string, vramGB float64, cards []float64, err error) {
	model = r.cfg.GPUModel
	if model == "" {
		m, merr := r.gpu.DetectModel()
		model, err = m, merr
	}
	vramGB = r.cfg.VRAMGB
	if vramGB == 0 {
		v, c, verr := hardware.ProbeVRAMCards(r.gpu)
		vramGB, cards, err = v, c, errors.Join(err, verr)
	}
	if err != nil {
		if msg := err.Error(); msg != r.gpuProbeErr {
			r.gpuProbeErr = msg
			slog.Warn("gpu probe failed; heartbeat omits gpu_model and vram_gb so the controller keeps the last value",
				"error", err)
		}
		return "", 0, nil, err
	}
	if r.gpuProbeErr != "" {
		r.gpuProbeErr = ""
		slog.Info("gpu probe recovered")
	}
	return model, vramGB, cards, nil
}

// redetectCaps re-runs hardware.Detect on a beat while the registered
// capabilities came from a failed probe, once the probe answers again. When
// the capabilities changed it re-registers with them: Register is the same
// call the 404 path makes, and it refreshes the echo every beat carries.
func (r *Reporter) redetectCaps(probeErr error) {
	if r.caps == nil || !r.caps.ProbeIncomplete || probeErr != nil {
		return
	}
	caps, err := hardware.Detect(r.cfg, r.gpu, r.caps)
	if err != nil {
		return
	}
	// The boot probe failed: this is the first complete one, so it is what
	// the next restart registers if its probe is slow too.
	_ = hardware.SaveLastGPU(r.cfg.StateDir, caps)
	old := *r.caps
	old.ProbeIncomplete = false
	if reflect.DeepEqual(old, caps) {
		r.caps = &caps
		return
	}
	slog.Info("gpu probe recovered; re-registering with the detected capabilities",
		"gpu_model", caps.GPUModel, "vram_gb", caps.VRAMGB, "backends", caps.Backends)
	r.Register(caps, DetectHostIP(r.cfg))
}

// addLoad puts the load figures in a heartbeat body. An unknown load is
// OMITTED, never 0: the gateway ranks an absent load after every reported
// one, whereas a false 0 wins routing tiebreaks.
func addLoad(payload map[string]any, m metrics.SystemMetrics) {
	if m.Load != nil {
		payload["load"] = *m.Load
	}
	if m.CPULoad != nil {
		payload["cpu_load"] = *m.CPULoad
	}
}

// pendingLastStop is the previous stop's drain record while it is still to
// be reported, else nil. Read once from the state dir; a missing or
// unreadable record is simply nothing to report.
func (r *Reporter) pendingLastStop() json.RawMessage {
	if !r.lastStopRead {
		r.lastStopRead = true
		if r.cfg != nil && r.cfg.StateDir != "" {
			if b, err := os.ReadFile(filepath.Join(r.cfg.StateDir, stopdrain.RecordFile)); err == nil && json.Valid(b) {
				r.lastStop = b
			}
		}
	}
	return r.lastStop
}

// lastStopDelivered closes the report once a beat that carried it arrived.
func (r *Reporter) lastStopDelivered() {
	if !r.lastStopSent {
		return
	}
	r.lastStopSent = false
	r.lastStop = nil
	if r.cfg != nil && r.cfg.StateDir != "" {
		_ = os.Remove(filepath.Join(r.cfg.StateDir, stopdrain.RecordFile))
	}
}
