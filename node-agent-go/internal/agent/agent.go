// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

// Package agent wires all node-agent subsystems together and runs the main loop.
//
// This is the top-level orchestrator, equivalent to Python's NodeAgent.run().
// It starts the HTTP API server, NATS messaging, heartbeat loop, mesh responder,
// and gossip announcer as concurrent goroutines.
package agent

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/noomesh/noomesh/node-agent-go/internal/diskreclaim"
	"github.com/noomesh/noomesh/node-agent-go/internal/stopdrain"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/noomesh/noomesh/node-agent-go/internal/api"
	"github.com/noomesh/noomesh/node-agent-go/internal/auth"
	"github.com/noomesh/noomesh/node-agent-go/internal/backendrt"
	"github.com/noomesh/noomesh/node-agent-go/internal/config"
	"github.com/noomesh/noomesh/node-agent-go/internal/containerdial"
	"github.com/noomesh/noomesh/node-agent-go/internal/ctrlreach"
	"github.com/noomesh/noomesh/node-agent-go/internal/ctrlrpc"
	dockerpkg "github.com/noomesh/noomesh/node-agent-go/internal/docker"
	"github.com/noomesh/noomesh/node-agent-go/internal/gpuwatch"
	"github.com/noomesh/noomesh/node-agent-go/internal/gpuyield"
	"github.com/noomesh/noomesh/node-agent-go/internal/hardware"
	"github.com/noomesh/noomesh/node-agent-go/internal/harnessprofile"
	"github.com/noomesh/noomesh/node-agent-go/internal/heartbeat"
	"github.com/noomesh/noomesh/node-agent-go/internal/hostd"
	"github.com/noomesh/noomesh/node-agent-go/internal/hostsvc"
	"github.com/noomesh/noomesh/node-agent-go/internal/jobs"
	"github.com/noomesh/noomesh/node-agent-go/internal/logship"
	"github.com/noomesh/noomesh/node-agent-go/internal/messaging"
	"github.com/noomesh/noomesh/node-agent-go/internal/metrics"
	"github.com/noomesh/noomesh/node-agent-go/internal/nodelocal"
	"github.com/noomesh/noomesh/node-agent-go/internal/occupancy"
	"github.com/noomesh/noomesh/node-agent-go/internal/reconcile"
	"github.com/noomesh/noomesh/node-agent-go/internal/tracing"
	"github.com/noomesh/noomesh/node-agent-go/internal/tunnel"
)

// Agent is the top-level node agent orchestrator.
type Agent struct {
	// runCtx is the context Run was started with (agent lifetime). The
	// heartbeat, mesh and gossip providers are ctx-less seams (their
	// signatures are pinned by the heartbeat payload golden test), so the
	// docker calls behind them hang off this: shutdown cancels them. Set once
	// at the top of Run, before any goroutine that reads it starts.
	runCtx context.Context
	// drain: the stop drain on the inference routes (stopdrain); serving
	// is set once the agent is past registration, after which a signal no
	// longer cancels the run at once (the drain runs first).
	drain   *stopdrain.Gate
	serving atomic.Bool
	cfg     *config.Config
	docker  *dockerpkg.Client
	gpu     *hardware.GPUDetector
	coll    *metrics.Collector
	http    *http.Client

	nats *messaging.Client
	jobs *jobs.Executor
	// embedPull claims bulk embedding jobs (nil when NOO_EMBED_PULL=0).
	embedPull *jobs.EmbedPuller
	hb        *heartbeat.Reporter
	server    *api.Server
	mesh      *messaging.MeshResponder
	ctrl      *ctrlrpc.Service
	tun       *tunnel.Client
	gossip    *messaging.GossipAnnouncer

	// native probes backends served outside Docker (darwin/Metal). nil off
	// darwin, where there is no native lane.
	native *backendrt.Native
	// ollama guards the Mac's brew-run native ollama against vendor
	// telemetry (backendrt/ollama_telemetry.go). nil off darwin.
	ollama *backendrt.OllamaGuard
	// harness is the host service this node regulates; the
	// reconciler drives it and the heartbeat reports it.
	harness hostsvc.Service
	// harnessKind is the reconciler's HarnessRunningKind, set once the
	// reconciler exists; nil before (the heartbeat then reports no kind).
	harnessKind func() string
}

// runningBackends is what this node is ACTUALLY serving, from both runtimes.
//
// One function, used by the heartbeat, the mesh responder and gossip alike,
// so those three can never disagree about what is running — they previously
// each called docker.RunningBackends directly, and a second runtime would
// otherwise have had to be remembered at every one of them.
//
// Docker wins a key collision: a real container under that name is the thing
// the reconciler manages and the spec hash describes.
// lifeCtx is the agent-lifetime context for ctx-less provider callbacks.
// Background only when Run has not started (unit tests that call a provider
// directly).
func (a *Agent) lifeCtx() context.Context {
	if a.runCtx != nil {
		return a.runCtx
	}
	return context.Background()
}

func (a *Agent) runningBackends() map[string]string {
	out, _, _ := a.runningBackendsWithRuntime()
	return out
}

// runningBackendsChecked is runningBackends for the heartbeat: a docker list
// error is returned, not folded into the map, so the beat can omit
// `running_backends` ("could not ask docker") instead of reporting what
// remained (native + harness) as everything that runs.
func (a *Agent) runningBackendsChecked() (map[string]string, error) {
	out, _, err := a.runningBackendsWithRuntime()
	if err != nil {
		return nil, err
	}
	return out, nil
}

// runningBackendsWithRuntime is the same map plus WHICH runtime serves each
// key: "docker" (this agent starts and stops it) or "native" (a host process
// this agent found and reports but does not manage).
//
// Both look identical in `running_backends` — one word, two relationships —
// and the difference decides whether a placement can ever converge. On a Mac
// `noo cluster place <node> ollama <model>` is accepted, recorded, skipped by
// the reconciler, and shows in `cluster desired` as a placement that will
// never happen. The only way to learn why was to try to start it and read a
// 501, or read the agent's log.
//
// So the runtime travels beside the map rather than being inferred from the
// platform: once a native llama-server exists, "managed" becomes a
// per-BACKEND fact on the same node, and a platform assumption would be
// wrong again.
//
// err is the docker list error (the map is then only the native and harness
// part, and incomplete): the mesh and gossip callers still use it, the
// heartbeat does not.
func (a *Agent) runningBackendsWithRuntime() (map[string]string, map[string]string, error) {
	out, err := a.docker.RunningBackends(a.lifeCtx())
	if err != nil {
		slog.Warn("docker.running_backends_failed", "error", err,
			"effect", "heartbeat omits running_backends this beat; mesh and gossip list native backends only")
		out = map[string]string{}
	}
	rt := make(map[string]string, len(out))
	for b := range out {
		rt[b] = "docker"
	}
	ctx, cancel := context.WithTimeout(a.lifeCtx(), 3*time.Second)
	defer cancel()
	for b, m := range a.native.Running(ctx) {
		if _, taken := out[b]; !taken {
			out[b] = m
			rt[b] = a.native.Runtime()
		}
	}
	// The harness is a host service, reported from the init
	// system — never from `docker ps`, which is where it used to be
	// invisible for two days while crash-looping.
	if a.harness != nil && a.harness.State(ctx) == hostsvc.Running {
		out["harness"] = "auto"
		rt["harness"] = a.harness.Runtime()
	}
	return out, rt, err
}

// backendRuntimes is the runtime map alone, for the heartbeat.
func (a *Agent) backendRuntimes() map[string]string {
	_, rt, _ := a.runningBackendsWithRuntime()
	return rt
}

// New creates and wires a new Agent from configuration.
func New(cfg *config.Config) (*Agent, error) {
	// Auto-detect node ID
	if cfg.NodeID == "auto" {
		hostname, err := os.Hostname()
		if err != nil {
			cfg.NodeID = "unknown"
		} else {
			cfg.NodeID = hostname
		}
	}

	// A secret the env points at but that cannot be read, or one set both
	// as NAME and NAME_FILE, is a broken delivery: refuse to start naming
	// it, rather than come up unauthenticated. The whole
	// manifest is checked, not only what Load read, so the NATS pair fails
	// here too and not later from the connect loop.
	if err := config.CheckSecrets(os.Getenv); err != nil {
		return nil, fmt.Errorf("secrets: %w", err)
	}
	slog.Info("secret reader", "capability", config.SecretFilesCapability)

	// The control API is mTLS-only: refuse here, before anything is wired,
	// rather than from a goroutine the caller cannot see. The error names
	// the missing material and `noo cluster provision <node>`.
	if _, err := cfg.TLSServerConfig(); err != nil {
		return nil, fmt.Errorf("control API: %w", err)
	}

	// Build HTTP transport with TLS
	transport, err := cfg.HTTPTransport()
	if err != nil {
		return nil, fmt.Errorf("http transport: %w", err)
	}
	httpClient := &http.Client{
		Timeout:   10 * time.Second,
		Transport: transport,
	}

	// Docker client. Tier 5 = sensor proxy: no backend management, its
	// container has no docker.sock by design — the client degrades to
	// warn-and-fail-per-call instead of refusing to start.
	docker, err := dockerpkg.NewClient(httpClient, cfg.Scheme(), cfg.ComposeProject, cfg.Tier == 5)
	if err != nil {
		return nil, fmt.Errorf("docker client: %w", err)
	}

	// Host-mode backend dialing: as a host process the
	// docker-DNS backend names resolve nowhere, so swap them for container
	// bridge IPs at the socket layer. Install is a no-op in a container
	// (returns nil), which keeps the containerised path byte-identical. It
	// also wraps http.DefaultTransport, covering the bare clients in the
	// tree; the shared transport and the api proxies adopt the same dialer.
	// Every other backend-dialing transport reads the same dialer through
	// containerdial.ApplyDial.
	if dial := containerdial.Install(docker); dial != nil {
		containerdial.ApplyDial(transport)
		slog.Info("host-mode container dialer installed — backend names resolve via docker inspect")
	}

	// Hardware detection
	gpu := hardware.NewGPUDetector()
	coll := metrics.NewCollector(gpu)

	// The Agent is referenced by the heartbeat's backend provider below, so
	// declare it before the closure and fill it in at the end. Passing
	// docker.RunningBackends directly is what kept a native backend out of
	// the heartbeat — the one report the controller actually routes from.
	var a *Agent

	// Heartbeat reporter
	hb := heartbeat.NewReporter(
		cfg, httpClient, coll, gpu,
		func() (map[string]string, error) { return a.runningBackendsChecked() },
		func() int { return 0 }, // updated after jobs executor is wired
	)
	if bc := backendContainersOf(docker, cfg.Tier); bc != nil {
		hb.SetBackendContainers(func() map[string]any { return bc(a.lifeCtx()) })
	}

	// API server
	server := api.NewServer(cfg, docker, gpu, coll)
	drain := stopdrain.New(api.IsController)
	server.SetDrain(drain)
	server.DetectBindIP = func() string {
		ip := heartbeat.DetectHostIP(cfg)
		if heartbeat.UsableHostIP(ip) == "" {
			return ""
		}
		return ip
	}

	a = &Agent{
		cfg:     cfg,
		docker:  docker,
		gpu:     gpu,
		coll:    coll,
		http:    httpClient,
		hb:      hb,
		server:  server,
		drain:   drain,
		native:  backendrt.NewAdopted(),
		ollama:  nativeOllamaGuard(),
		harness: hostsvc.New(),
	}

	slog.Info("node agent initialized",
		"node_id", cfg.NodeID,
		"controller", cfg.ControllerURL,
		"tier", cfg.Tier,
		"cluster_auth", cfg.ClusterSecret != "",
	)

	return a, nil
}

// Run starts all subsystems and blocks until interrupted.
func (a *Agent) Run() error {
	// Process root: Run is the top of the agent, there is no caller ctx.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a.runCtx = ctx

	// Handle OS signals for graceful shutdown. A signal cancels ctx at once,
	// wherever Run is: everything before step 5 waits on ctx. A stop that
	// arrived while the controller refused registration (a 401 loop) used to
	// sit unread in sigCh until systemd's SIGKILL 30 s later.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	stopSig := make(chan os.Signal, 1)
	go func() {
		select {
		case sig := <-sigCh:
			stopSig <- sig
			// Serving: step 5 drains first and cancels after (the tunnel and
			// heartbeat run on ctx; cancelling here would cut what the drain
			// keeps). Before that, nothing is served yet: cancel at once.
			if !a.serving.Load() {
				cancel()
			}
		case <-ctx.Done():
		}
	}()

	// 1. Start HTTP API server (in background so node is reachable during
	//    registration). A listener that fails to come up is FATAL for the
	//    agent: it used to log and carry on, registering a node the
	//    controller could never dial.
	srvErr := make(chan error, 1)
	go func() {
		if err := a.server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			slog.Error("control API failed", "error", err)
			srvErr <- err
		}
	}()
	slog.Info("control API started", "port", a.cfg.AgentPort)

	if a.ollama != nil {
		go a.convergeOllama(ctx)
	}

	// 2. Start NATS messaging
	a.startMessaging(ctx)
	time.Sleep(2 * time.Second) // give messaging time to connect

	// 2b. Seed the adopted ollama's held model from the last reconcile, so the
	// first heartbeat names it. Without this it reports no model until the
	// first reconcile pass (once the first heartbeat is acknowledged, then the class-table refresh)
	// and chat to the node 404s meanwhile (followup i418). The reconciler
	// stays the authority; a missing or corrupt file means start empty.
	if a.native != nil {
		if held, err := a.native.SeedHeld(a.cfg.StateDir); err != nil {
			slog.Warn("held model seed unreadable; starting empty", "error", err)
		} else if len(held) > 0 {
			slog.Info("held model seeded from last reconcile", "models", held)
		}
	}

	// 3. Register with controller (retry until available)
	caps, capsErr := hardware.DetectAtBoot(a.cfg, a.gpu)
	if capsErr != nil {
		slog.Warn("gpu probe failed at registration; registering the configured or last detected GPU and re-detecting on later heartbeats",
			"gpu_model", caps.GPUModel, "vram_gb", caps.VRAMGB, "error", capsErr)
	}
	hostIP := heartbeat.DetectHostIP(a.cfg)
	slog.Info("registering with controller", "ip", hostIP)

	if !registerUntil(ctx, func() bool { return a.hb.Register(caps, hostIP) }, 10*time.Second) {
		slog.Info("shutting down before registration completed", "signal", <-stopSig)
		a.shutdown()
		return nil
	}

	// Publish registration event
	if a.nats != nil {
		a.nats.PublishNodeEvent("node.registered", map[string]any{
			"hostname":     a.cfg.NodeID,
			"tier":         a.cfg.Tier,
			"capabilities": caps,
		})
	}

	// 4. Start heartbeat loop. The shared-GPU yield (4b'') is built first so
	// its reporter is installed before the loop reads it.
	gy := gpuyield.New(gpuyield.ConfigFromEnv(os.Getenv), gpuyield.NewSMIProbe(), a.docker, a.cfg.StateDir)
	gpuyield.SetDefault(gy)
	a.hb.SetGPUContention(func() any { return gy.Report() })
	gy.SetDrainer(occupancyDrainer{})
	// The yield's card list is the heartbeat's own cached one: no second
	// nvidia-smi caller, and nothing in the yield waits on a card query.
	gy.SetCards(func() ([]hardware.GPUCard, error) {
		if cards := a.hb.CachedGPUCards(); len(cards) > 0 {
			return cards, nil
		}
		return nil, errors.New("the card list has not been reported yet")
	})
	a.server.SetGPUHold(gy.Hold, gy.Release)
	a.server.SetGPUCards(func() []api.GPUCardMetric { return gpuCardMetrics(a.hb.CachedGPUCards(), gy.Report()) })
	// The node-held tunnel (followup i131 phase 2): dial the controller
	// outbound so streaming and bulk calls need no inbound connection.
	// Never fatal; the heartbeat advertises it only while it is up.
	a.startTunnel(ctx)
	go a.hb.Run(ctx)

	// 4a. GPU watchdog — only where a GPU is actually detected.
	// Derives its watch list from container configs each cycle; verdicts
	// ride the /gpu payload for the controller's gpu_health evaluator.
	if caps.GPUCount > 0 {
		wd := gpuwatch.New(a.docker, func() bool { m, _ := a.gpu.DetectModel(); return m != "" })
		// A backend that ANSWERS is never restarted on a GPU probe alone.
		// The container name is `noo-<backend>`, which is the same mapping
		// the inference proxy uses to address it.
		wd.SetServingProbe(func(ctx context.Context, container string) bool {
			backend := a.docker.ServingProbeKey(ctx, container)
			base := a.docker.BackendDialURL(ctx, backend)
			if base == "" {
				return false
			}
			return backendAnswers(ctx, clientForDoor(a.http, base), base)
		})
		a.server.SetGPUWatch(func() any { return wd.State() })
		go wd.Run(ctx)
		slog.Info("GPU watchdog started", "interval", "5m")
	}

	// 4b. Desired-state reconcile loop — pulls DB-backed node config +
	// backend placements from the controller and converges (dirs via
	// helper containers, backends via StartBackendSDK). See
	// DESIRED_STATE_CONFIG.md.
	rec := reconcile.New(a.cfg, a.docker, a.http, a.harness)
	a.harnessKind = rec.HarnessRunningKind
	// A native Ollama job runs the model at the controller's decided chat
	// context (i802), so it never reloads the chat runner.
	if a.jobs != nil {
		a.jobs.SetChatContext(rec.ChatContext)
	}
	// ...and so does a chat the gateway could not stamp (a node harness).
	if a.server != nil {
		a.server.SetChatContext(rec.ChatContext)
	}
	a.hb.SetModelSets(rec.ModelSetsReport)
	a.hb.SetModelSetsFreeBytes(rec.ModelSetsFreeBytes)
	a.hb.SetOllamaVerify(rec.OllamaVerifyReport)
	a.hb.SetNodeLocal(nodelocal.Current)
	a.hb.SetNodeTiming(rec.NodeTimingReport)
	if a.docker != nil {
		a.hb.SetImageStoreFreeBytes(func() (int64, bool) { return a.docker.ImageStoreFreeBytes(a.lifeCtx()) })
		a.hb.SetHeldImages(func() map[string]bool { return a.docker.HeldImages(a.lifeCtx()) })
		a.hb.SetBackendCaps(dockerpkg.BackendCapsReport)
		a.hb.SetGGUFUnverified(dockerpkg.UnvouchedGGUFReport)
		a.hb.SetLlamacppOffload(dockerpkg.LlamacppOffloadReport)
	}
	a.hb.SetNodeFacts(rec.NodeFacts)
	if mc := rec.NodeWorkloadControl(); mc != nil {
		a.server.SetManagedWorkloads(mc)
	}
	a.server.SetReconcileNudge(rec.Nudge)
	rec.SetNodeWorkloadsChanged(a.hb.Kick)
	rec.SetBackendsChanged(a.hb.Kick)
	a.server.SetMCP(rec.MCP())
	a.server.SetChatPlacement(func() (api.ChatPlacement, bool) {
		b, m, ok := rec.ChatPlacement()
		return api.ChatPlacement{Backend: b, Model: m}, ok
	})
	a.server.SetChatPlacements(func() []api.ChatPlacement {
		var out []api.ChatPlacement
		for _, m := range rec.ChatModels() {
			out = append(out, api.ChatPlacement{Backend: m.Backend, Model: m.Model})
		}
		return out
	})
	a.server.SetHarnessPlacement(func() api.HarnessPlacement {
		kind, env, ds, placed := rec.HarnessPlacementView()
		hp := api.HarnessPlacement{Kind: kind, Env: env, DesiredState: ds, Placed: placed, Unknown: !rec.HarnessPlacementKnown()}
		prof := harnessprofile.Current()
		if prof != nil {
			hp.Profile = prof.Raw
		}
		hp.ModelContext = rec.ChatContextWindow(prof)
		hp.ChatContexts = rec.ChatContexts()
		hp.ChatWindows = rec.ChatWindows()
		return hp
	})

	// 4b'. Node disk reclaim: the controller's ladder cannot reach this
	// disk, so the agent queues the same ladder into its local hostd when
	// a disk crosses the watermark, under the controller's policy.
	// 4b''. Shared GPU: yield the GPU to work outside noomesh and report
	// it (`gpu_contention`). Runs on every node — where the GPU cannot be
	// measured (macOS, no NVIDIA) it reports "not-measured" and never acts.
	// (Constructed before the heartbeat loop starts — see 4.)
	gy.OnResume(rec.Nudge)
	// A yield or hold unloads the declared-warm ollama models first (the
	// adopted stack lane is never stopped, so a stop would not free them);
	// the keeper preloads and re-pins them otherwise (api/keep_warm.go).
	gy.OnPause(a.server.UnloadWarm)
	go a.server.RunKeepWarm(ctx)
	go gy.Run(ctx)

	reclaimer := diskreclaim.New(hostd.WorkerSpoolDir)
	rec.SetDiskReclaimSink(reclaimer.SetPolicy)
	rec.SetGatewayFeaturesSink(a.drain.SetFeatures)
	a.server.SetDiskReclaim(func() any { return reclaimer.State() })
	go reclaimer.Run(ctx)
	rec.SetFirstPassGate(a.hb.Acked())
	go rec.Run(ctx)

	// 4c. Log shipping (fleet logging phase 3): container stdout/stderr
	// and, via hostd's journal-follow, the host units — pushed to the
	// controller's ingest route with the node leaf. Starts only once the
	// controller answers the route, so an agent rolled before its gateway
	// idles harmlessly. The heartbeat carries its state either way.
	a.startLogShip(ctx)
	a.startSpanExport(ctx)

	// 5. Wait for shutdown signal
	a.serving.Store(true)
	select {
	case err := <-srvErr:
		cancel()
		a.shutdown()
		return fmt.Errorf("control API: %w", err)
	case sig := <-stopSig:
		slog.Info("shutting down", "signal", sig)
		a.drainOnStop()
	}
	cancel()

	// Cleanup
	a.shutdown()
	return nil
}

// registerUntil calls register every retry until it succeeds (true) or ctx
// is cancelled (false). The wait between tries is the only place it blocks,
// and it gives way to ctx, so a stop is answered within one register call.
func registerUntil(ctx context.Context, register func() bool, retry time.Duration) bool {
	for !register() {
		if down, _ := ctrlreach.Down(); down {
			// The onset line already said it once.
			slog.Debug("waiting for controller")
		} else {
			slog.Warn("waiting for controller")
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(retry):
		}
	}
	return true
}

// startControlBus wires the control-over-the-bus service. Never fatal.
func (a *Agent) startControlBus(ctx context.Context) {
	caPEM, err := os.ReadFile(a.cfg.TLSCA)
	if a.cfg.TLSCA == "" || err != nil {
		slog.Warn("control over the bus not enabled: the cluster CA (NOO_TLS_CA) is unreadable, so control envelopes cannot be verified; control stays on HTTPS",
			"path", a.cfg.TLSCA, "error", err)
		return
	}
	v, err := ctrlrpc.NewVerifier(a.cfg.NodeID, caPEM)
	if err != nil {
		slog.Warn("control over the bus not enabled; control stays on HTTPS", "error", err)
		return
	}
	a.ctrl = ctrlrpc.NewService(a.nats, a.cfg.NodeID, v, a.server)
	a.hb.SetNatsRPC(a.ctrl.Ready)
	a.ctrl.Start(ctx)
}

// startTunnel dials the controller's tunnel endpoint and keeps it up.
// NOO_AGENT_TUNNEL=off (or 0/false/no) keeps the node on HTTPS and the bus.
// Anything that stops it from starting (no https controller URL, no ECDSA
// leaf, no cluster CA to verify the controller with) is logged with the
// reason and leaves control on HTTPS; the node never fails to start over it.
func (a *Agent) startTunnel(ctx context.Context) {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("NOO_AGENT_TUNNEL"))) {
	case "off", "0", "false", "no":
		slog.Info("node tunnel switched off (NOO_AGENT_TUNNEL); streaming calls stay on the HTTPS listener")
		return
	}
	tr, _ := a.http.Transport.(*http.Transport)
	if tr == nil || tr.TLSClientConfig == nil {
		slog.Warn("node tunnel not started: no TLS client configuration; control stays on HTTPS")
		return
	}
	caPEM, rerr := os.ReadFile(a.cfg.TLSCA)
	if a.cfg.TLSCA == "" || rerr != nil {
		slog.Warn("node tunnel not started: the cluster CA (NOO_TLS_CA) is unreadable, so the controller cannot be verified; control stays on HTTPS",
			"path", a.cfg.TLSCA, "error", rerr)
		return
	}
	v, verr := ctrlrpc.NewVerifier(a.cfg.NodeID, caPEM)
	if verr != nil {
		slog.Warn("node tunnel not started; control stays on HTTPS", "error", verr)
		return
	}
	c, cerr := tunnel.New(a.tunnelOptions(tr.TLSClientConfig, v, a.server.Handler()))
	if cerr != nil {
		slog.Warn("node tunnel not started; control stays on HTTPS", "error", cerr)
		return
	}
	a.tun = c
	a.hb.SetTunnel(c.Connected)
	go c.Run(ctx)
}

// tunnelOptions is the tunnel's configuration. OnChange kicks a heartbeat on
// every connect and every loss, so control_transports.tunnel on the
// controller's record follows the tunnel at once: after a gateway restart the
// node reads tunnel=false for seconds, not for up to a beat interval, and a
// dropped tunnel is not advertised as up until the next tick.
func (a *Agent) tunnelOptions(tlsCfg *tls.Config, v *ctrlrpc.Verifier, h http.Handler) tunnel.Options {
	return tunnel.Options{
		NodeID:        a.cfg.NodeID,
		ControllerURL: a.cfg.ControllerURL,
		TLS:           tlsCfg,
		Sign:          func(r *http.Request) error { return auth.SetClusterAuth(r, a.cfg.NodeID, a.cfg.ClusterSecret) },
		Handler:       h,
		Verifier:      v,
		OnChange:      func(bool) { a.hb.Kick() },
	}
}

func (a *Agent) startMessaging(ctx context.Context) {
	// Connect no longer fails just because the bus is down: it returns a
	// client that keeps retrying in the background and fires the reconnect
	// hooks once it lands. An error here means the configuration itself is
	// unusable.
	natsClient, err := messaging.Connect(a.cfg.NATSURL, a.cfg.NodeID)
	if err != nil {
		slog.Error("NATS client could not be created — running without messaging",
			"error", err, "url", logship.ScrubURLUserinfo(a.cfg.NATSURL))
		return
	}
	a.nats = natsClient

	// Give the initial connect a moment to land so the common case binds its
	// subscriptions synchronously. If it doesn't, we carry on regardless —
	// the reconnect hooks bind whenever the bus comes back.
	if natsClient.WaitForConnection(ctx, 5*time.Second) {
		slog.Info("NATS connected", "url", logship.ScrubURLUserinfo(a.cfg.NATSURL))
	} else {
		slog.Warn("NATS not connected yet — subscriptions will bind on connect",
			"url", logship.ScrubURLUserinfo(a.cfg.NATSURL))
	}

	// Publish the bus state on /health as soon as the client exists, so a
	// node that never manages to connect is visible immediately.
	a.server.SetBusStatus(a.busStatus)

	// Wire up job executor with real active count
	a.jobs = jobs.NewExecutor(
		a.nats, a.docker, a.http, a.cfg.Scheme(),
		a.cfg.ControllerURL, a.cfg.NodeID,
	)

	// Re-wire heartbeat with job count + bus status
	a.hb = heartbeat.NewReporter(
		a.cfg, a.http, a.coll, a.gpu,
		a.runningBackendsChecked,
		a.jobs.ActiveCount,
	)
	a.hb.SetBusStatus(func() any { return a.busStatus() })
	// Bulk-embedding pull worker (proposal i179). Independent of the
	// dispatch executor: a bind failure here never reaches tasks.dispatch.
	if a.cfg.EmbedPull {
		a.embedPull = jobs.NewEmbedPuller(a.nats, a.cfg.NodeID, a.server.EmbedLocal)
		a.hb.SetPullEmbed(func() any { return a.embedPull.Status() })
	}
	a.hb.SetBackendRuntimes(a.backendRuntimes)
	a.hb.SetLoadedModels(func() map[string]string {
		ctx, cancel := context.WithTimeout(a.lifeCtx(), 3*time.Second)
		defer cancel()
		return a.native.Loaded(ctx)
	})
	a.hb.SetHeldModels(func() []string { return a.native.HeldModels() })
	a.hb.SetDataMounts(func() (map[string][]string, error) { return a.docker.ManagedDataMounts(a.lifeCtx()) })
	a.hb.SetHostState(a.hostServices)
	a.hb.SetModelBench(func() any {
		// A nil *ModelBench must reach the heartbeat as a nil interface.
		if b := a.server.LastBench(); b != nil {
			return b
		}
		return nil
	})
	a.hb.SetHostdState(a.hostdStatus)
	a.hb.SetBackendContainers(a.backendContainers)
	a.hb.SetOllamaDoor(func() string { return a.docker.BackendDialURL(a.lifeCtx(), "ollama") })
	if a.ollama != nil {
		// A Mac's native ollama reads its models from the brew plist's
		// OLLAMA_MODELS (which the guard pins), not the agent's environment:
		// a mirror import writes its manifest there.
		dockerpkg.SetNativeOllamaModelsDir(a.ollama.ModelsDirInUse)
	}
	a.hb.SetChatModelStats(func() []heartbeat.ModelStat { return a.server.ChatModelStats(a.lifeCtx()) })
	if a.native != nil {
		a.hb.SetModelStats(func() []heartbeat.ModelStat {
			ctx, cancel := context.WithTimeout(a.lifeCtx(), 3*time.Second)
			defer cancel()
			return a.native.ModelStats(ctx)
		})
		a.hb.SetAdoptedModels(func() []string {
			ctx, cancel := context.WithTimeout(a.lifeCtx(), 3*time.Second)
			defer cancel()
			return a.native.Models(ctx)
		})
	}

	// Subscribe to job dispatches, then keep the binding repaired.
	a.jobs.SetLifetime(a.lifeCtx())
	if err := a.jobs.Subscribe(); err != nil {
		slog.Error("job subscription failed", "error", err)
	}
	go a.jobs.EnsureBound(ctx)
	if a.embedPull != nil {
		go a.embedPull.Run(ctx)
	}

	// Control over the bus (followup i131 phase 1): answer the controller's
	// small control calls on node.<id>.rpc.> through the same handlers the
	// HTTPS API uses. Advertised (control_transports.nats_rpc) only while the
	// server has accepted the subscription; with no CA to verify envelopes
	// against, or an older controller NATS file that denies the subject, the
	// node stays on HTTPS and says why in the log.
	a.startControlBus(ctx)

	// Start mesh responder
	scheme := a.cfg.Scheme()
	a.mesh = messaging.NewMeshResponder(
		a.nats, a.cfg.NodeID,
		func() map[string]messaging.BackendInfo {
			return meshBackendInfos(a.runningBackends(), heartbeat.DialableAgentURL(a.cfg), scheme)
		},
		func() *float64 {
			return a.coll.Collect().Load
		},
	)
	if err := a.mesh.Start(); err != nil {
		slog.Warn("mesh responder failed to start", "error", err)
	}

	// Start gossip announcer
	interval := time.Duration(a.cfg.HeartbeatInterval) * time.Second
	rtCaps := &hardware.RuntimeCapabilityDetector{
		GetRunningBackends: a.runningBackends,
		ListContainers:     func() []string { return a.docker.ContainerNames(a.lifeCtx()) },
	}

	a.gossip = messaging.NewGossipAnnouncer(
		a.nats, a.cfg.NodeID,
		func() map[string]any {
			backends := a.runningBackends()
			backendInfo := make(map[string]any)
			for bt, model := range backends {
				port := dockerpkg.BackendPorts[bt]
				if port > 0 {
					backendInfo[bt] = map[string]string{
						"model": model,
						"url":   dockerpkg.BackendURL(bt, scheme),
					}
				}
			}
			return gossipAnnouncement(map[string]any{
				"hostname":     a.cfg.NodeID,
				"backends":     backendInfo,
				"tier":         a.cfg.Tier,
				"vram_gb":      a.cfg.VRAMGB,
				"capabilities": rtCaps.Detect(),
			}, a.coll.Collect().Load)
		},
		interval,
	)
	a.gossip.Start()
}

// gossipAnnouncement adds the node's load to a gossip body. An unknown load
// (nil) is left OUT: the reader treats an absent load as fully loaded
// (pessimistic), and announcing 0 would advertise an idle node.
func gossipAnnouncement(body map[string]any, load *float64) map[string]any {
	if load != nil {
		body["load"] = *load
	}
	return body
}

// busStatus builds the node's own view of its NATS bus for /health and the
// heartbeat. It combines the connection state with whether the job-dispatch
// durable is actually bound — connected-but-unbound is a distinct failure
// (the 2026-07-03 stranded-jobs shape) and must not read as healthy.
func (a *Agent) busStatus() api.BusStatus {
	st := a.nats.Status() // nil-safe: reports "unavailable"

	bound := false
	if a.jobs != nil {
		bound = a.jobs.Bound()
	}

	detail := ""
	switch {
	case st.State == messaging.StateUnavailable:
		detail = "no NATS client on this agent — messaging never initialised"
	case st.Connected && bound:
		detail = "connected; tasks.dispatch durable is bound"
	case st.Connected && !bound:
		detail = "connected but the tasks.dispatch durable is NOT bound — dispatched jobs will strand"
	case st.State == messaging.StateClosed:
		detail = "connection closed by the client library; the watchdog is rebuilding it"
	case st.State == messaging.StateConnecting:
		detail = "never connected since agent start — retrying"
	default:
		detail = "disconnected; nats.go is retrying. Jobs dispatched to this node will strand until it returns"
	}

	return api.BusStatus{
		State:              st.State,
		Connected:          st.Connected,
		LastConnectedAt:    st.LastConnectedAt,
		LastDisconnectedAt: st.LastDisconnectedAt,
		DisconnectedForSec: st.DisconnectedForSec,
		Connects:           st.Connects,
		URL:                st.URL,
		JobDispatchBound:   bound,
		Detail:             detail,
		User:               st.User,
		Role:               st.Role,
	}
}

func (a *Agent) shutdown() {
	if a.gossip != nil {
		a.gossip.Stop()
	}
	if a.mesh != nil {
		a.mesh.Stop()
	}
	if a.nats != nil {
		a.nats.Close()
	}
	if a.docker != nil {
		a.docker.Close()
	}
}

// backendAnswers reports whether a backend is serving, by asking it the
// cheapest question an OpenAI-shaped server can answer.
//
// Used by the GPU watchdog before it restarts anything: a container that is
// answering requests must not be recycled because a side-channel probe
// disagrees. The bar is deliberately low — any HTTP response at all, including
// a 404, proves a server is listening and handling requests. Only a transport
// failure counts as "not serving".
// clientForDoor is c, or a copy of it that verifies the certificate name a
// lane door carries when base is one (a lane door is dialled by its container
// name and verified as noo-vllm; dockerpkg.DoorTLSName).
func clientForDoor(c *http.Client, base string) *http.Client {
	u, err := url.Parse(base)
	if err != nil || c == nil {
		return c
	}
	name := dockerpkg.DoorTLSName(u.Hostname())
	if name == "" {
		return c
	}
	t, ok := c.Transport.(*http.Transport)
	if !ok {
		return c
	}
	t = t.Clone()
	if t.TLSClientConfig == nil {
		t.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	} else {
		t.TLSClientConfig = t.TLSClientConfig.Clone()
	}
	t.TLSClientConfig.ServerName = name
	cc := *c
	cc.Transport = t
	return &cc
}

func backendAnswers(ctx context.Context, client *http.Client, base string) bool {
	for _, path := range []string{"/v1/models", "/health"} {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(base, "/")+path, nil)
		if err != nil {
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		_ = resp.Body.Close()
		return true
	}
	return false
}

// startSpanExport sends this node's spans (the requests its inference proxy
// served, continuing the gateway's traces) to the gateway's node span route
// (i359 C2), with the same client and credential as log shipping. A
// plaintext controller URL refuses it, said once.
func (a *Agent) startSpanExport(ctx context.Context) {
	e, err := tracing.NewExporter(a.cfg.ControllerURL, a.cfg.NodeID, a.http, func(req *http.Request) error {
		if a.cfg.ClusterSecret != "" {
			return auth.SetClusterAuth(req, a.cfg.NodeID, a.cfg.ClusterSecret)
		}
		return nil
	})
	if err != nil {
		slog.Warn("span export not started", "error", err)
		return
	}
	tracing.SetDefault(e)
	go e.Run(ctx)
}

// startLogShip wires the shipper's sources for this platform and starts
// it, or records why it is off. The heartbeat field is installed in both
// cases — see heartbeat.SetLogShipState for why "off" is still reported.
func (a *Agent) startLogShip(ctx context.Context) {
	if ok, why := a.cfg.LogShipEnabled(); !ok {
		slog.Info("log shipping off", "reason", why)
		a.hb.SetLogShipState(func() map[string]any { return logship.DisabledState(why) })
		return
	}
	s, err := logship.New(logship.Config{
		NodeID:        a.cfg.NodeID,
		ControllerURL: a.cfg.ControllerURL,
		Client:        a.http,
		Auth: func(req *http.Request) error {
			if a.cfg.ClusterSecret != "" {
				return auth.SetClusterAuth(req, a.cfg.NodeID, a.cfg.ClusterSecret)
			}
			return nil
		},
		StateDir: a.cfg.StateDir,
	})
	if err != nil {
		slog.Error("log shipping not started", "error", err)
		msg := err.Error()
		a.hb.SetLogShipState(func() map[string]any { return logship.DisabledState(msg) })
		return
	}
	// Containers: every node with a docker socket (a tier-5 sensor proxy
	// has none and lists nothing — harmless).
	s.AddSource(logship.NewDockerSource(a.docker))

	var journal *logship.JournalSource
	if runtime.GOOS == "darwin" {
		// launchd jobs write files; tail those. Whatever is unreadable or
		// absent on this Mac simply never yields a line.
		//
		// The agent's own log first: provision.rs's plist sends its stdout
		// and stderr to /tmp/noomesh-agent.log. Without it a healthy, quiet
		// Mac shipped nothing — hostd and the harness are silent between
		// events — and `noo cluster verify` failed "logs last seen" on
		// host6 while every Linux node shipped its agent's
		// journal unit.
		s.AddSource(logship.NewFileSource("/tmp/noomesh-agent.log", "noo-agent", a.cfg.StateDir))
		s.AddSource(logship.NewFileSource("/var/log/noo-hostd.log", "noo-hostd", a.cfg.StateDir))
		s.AddSource(logship.NewFileSource("/tmp/noomesh-harness.log", "noo-harness", a.cfg.StateDir))
		// Tailscale's own log stays on the node now that its upload is off
		// (docs/security/telemetry.md): the brew formula's service writes it
		// here (Apple silicon, then Intel prefix); Loki name=tailscaled, the
		// same as the Linux journal unit. A path that does not exist yields nothing.
		s.AddSource(logship.NewFileSource("/opt/homebrew/var/log/tailscaled.log", "tailscaled", a.cfg.StateDir))
		s.AddSource(logship.NewFileSource("/usr/local/var/log/tailscaled.log", "tailscaled", a.cfg.StateDir))
	} else {
		// Empty = follow hostd's own allowlist (see JournalSource.check):
		// only an operator's explicit NOO_LOG_SHIP_UNITS narrows it.
		units := a.cfg.LogShipUnits
		journal = logship.NewJournalSource(hostd.WorkerSpoolDir, a.cfg.StateDir, units)
		s.AddSource(journal)
	}
	a.hb.SetLogShipState(func() map[string]any {
		st := s.State()
		if journal != nil {
			st["journal"] = journal.Status()
		}
		return st
	})
	go s.Run(ctx)
}

// hostServices is what this node's HOST services are actually doing, as
// opposed to what the controller placed. Today that is the harness
// Reported on every heartbeat so `noo cluster status` can
// print ACTUAL beside DESIRED instead of an operator
// inferring "running" from the absence of a refusal — which a unit stopped
// by hand, or never installed, also satisfies.
func (a *Agent) hostServices() map[string]any {
	if a.harness == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(a.lifeCtx(), 8*time.Second)
	defer cancel()
	kind := ""
	if a.harnessKind != nil {
		kind = a.harnessKind()
	}
	state := a.harness.State(ctx)
	rep := hostServicesReport(state, a.harness.Runtime(), kind)
	// The egress hold-off is reported only where the unit is installed on a
	// systemd host; its absence elsewhere is not a claim.
	if state != hostsvc.Absent && a.harness.Runtime() == "systemd" {
		rep["harness"].(map[string]any)["egress"] = hostsvc.DefaultEgressReader().Read(ctx).Map()
	}
	return rep
}

// hostServicesReport is the heartbeat's host_services: the harness's state
// and runtime and, while it runs, the KIND it was started with — so the
// controller sees which loop is live, not only that one is. A harness that
// is not running reports no kind (it runs none), and an unknown kind is
// omitted rather than guessed.
func hostServicesReport(state hostsvc.State, runtime, kind string) map[string]any {
	h := map[string]any{
		"state":   string(state),
		"runtime": runtime,
	}
	if state == hostsvc.Running && kind != "" {
		h["kind"] = kind
	}
	return map[string]any{"harness": h}
}

// hostdStatus is the confined-root daemon's own heartbeat, relayed up.
//
// `noo-apply` already reads this FILE on the node to decide whether a
// binary swap took, and the agent delegates every privileged op through
// the same daemon — but nothing carried any of it to the controller, so a
// node whose privileged helper is DEAD looked exactly like one whose
// helper was idle. `ops` travels too: it is how a caller learns whether
// this daemon is new enough for an op before trying it.
//
// `alive` is judged from the heartbeat's own timestamp against the
// interval it advertises, not from the file existing — a stale file from a
// daemon that died is the case worth catching, and it is the one a
// presence check would miss.
func (a *Agent) hostdStatus() map[string]any {
	hb, err := hostd.ReadHeartbeat(hostd.WorkerSpoolDir)
	if err != nil && !os.IsNotExist(err) {
		// There is one, and it is not read: that does not say whether hostd runs.
		return map[string]any{"alive": false, "detail": "hostd heartbeat not read: " + err.Error()}
	}
	if err != nil {
		// No file at all: either hostd was never installed here or it has
		// never run. Both are worth saying out loud, and neither is a
		// reason to withhold the rest of the heartbeat.
		return map[string]any{"alive": false, "detail": "no hostd heartbeat at " + hostd.WorkerSpoolDir}
	}
	out := map[string]any{"version": hb.Version, "ops": hb.Ops, "pid": hb.PID, "ts": hb.TS}
	if len(hb.Features) > 0 {
		out["features"] = hb.Features
	}
	// What the node's next boot will do. Forwarded
	// as written; `noo cluster verify` judges it.
	if hb.Host != nil {
		out["host"] = hb.Host
	}
	ts, perr := time.Parse(time.RFC3339, hb.TS)
	if perr != nil {
		out["alive"] = false
		out["detail"] = "hostd heartbeat has an unparseable timestamp: " + hb.TS
		return out
	}
	// Two missed beats is dead. One is a slow tick.
	grace := time.Duration(hb.Interval) * time.Second * 2
	if hb.Interval <= 0 {
		grace = 2 * hostd.DefaultHeartbeatInterval
	}
	age := time.Since(ts)
	out["age_secs"] = int(age.Seconds())
	if age > grace {
		out["alive"] = false
		out["detail"] = "hostd heartbeat is stale (" + age.Truncate(time.Second).String() + " old)"
		return out
	}
	out["alive"] = true
	return out
}

func nativeOllamaGuard() *backendrt.OllamaGuard {
	if runtime.GOOS != "darwin" {
		return nil
	}
	return backendrt.NewOllamaGuard()
}

// backendContainers is the heartbeat's `backend_containers`: backendContainersOf
// plus the adopted lane's keys, so a docker container beside an adopted
// backend is reported as an orphan, plus, on a Mac, the native ollama's entry
// carrying its `telemetry_missing` (docs/security/telemetry.md). A Mac with no
// usable docker still sends the native entry; elsewhere nothing changes (a nil
// docker report stays nil, i.e. "not reported"). An orphan entry already under
// "ollama" wins the key: it is a FAIL the operator must see first.
func (a *Agent) backendContainers() map[string]any {
	ctx, cancel := context.WithTimeout(a.lifeCtx(), 3*time.Second)
	defer cancel()
	adoptedRunning := a.native.Running(ctx)
	var m map[string]any
	if f := backendContainersOf(a.docker, a.cfg.Tier); f != nil {
		adopted := map[string]bool{}
		for b := range adoptedRunning {
			adopted[b] = true
		}
		m = a.docker.BackendContainersBeside(a.lifeCtx(), adopted)
		// One warm request per vLLM start before it reads ready (i305).
		a.server.GateBackendWarmup(a.lifeCtx(), m)
		// Is each engine answering (185b): after the warmup, which it reads.
		a.server.GateBackendServing(a.lifeCtx(), m)
	}
	if a.ollama == nil {
		occupancy.Annotate(m)
		return m
	}
	if m == nil {
		m = map[string]any{}
	}
	if _, taken := m["ollama"]; !taken {
		_, running := adoptedRunning["ollama"]
		m["ollama"] = a.ollama.Report(running)
	}
	// in_flight / slots / queued per backend (the proxy's admission).
	occupancy.Annotate(m)
	return m
}

// convergeOllama re-applies the switch every minute: a `brew services
// restart` or a formula upgrade regenerates the plist without it.
func (a *Agent) convergeOllama(ctx context.Context) {
	for {
		if _, restarted, err := a.ollama.Converge(); err != nil {
			slog.Error("ollama telemetry switch not applied", "error", err)
		} else if restarted {
			slog.Info("ollama restarted with OLLAMA_NO_CLOUD=1")
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Minute):
		}
	}
}

// backendContainersOf is the `backend_containers` provider:
// nil for a tier-5 sensor proxy, whose container has no docker.sock by
// design — the key is then omitted, not reported empty.
func backendContainersOf(d *dockerpkg.Client, tier int) func(context.Context) map[string]any {
	if tier == 5 || d == nil {
		return nil
	}
	return d.BackendContainers
}

// meshBackendInfos builds what the node offers in answer to mesh discovery.
//
// The offered URL is the node agent's OWN dialable address (the same
// agent_url the heartbeat registers), because that is the only address of
// this node the controller can reach: every backend is dispatched through
// the agent's proxy, the gateway picks the backend by X-Noo-Backend. The
// backend's container-internal URL (noo-vllm:8000, noo-stunnel-ollama:11434)
// names a docker service on THIS host's network; offering it made the
// gateway warn ~740 times in 18 h and fall back to the registered address
// anyway. selfURL == "" (no dialable host IP: the heartbeat then registers
// none either) falls back to the container URL, which the gateway treats as
// advisory.
func meshBackendInfos(backends map[string]string, selfURL, scheme string) map[string]messaging.BackendInfo {
	result := make(map[string]messaging.BackendInfo)
	for bt, model := range backends {
		if dockerpkg.BackendPorts[bt] <= 0 {
			continue
		}
		url := dockerpkg.BackendURL(bt, scheme)
		if selfURL != "" {
			url = selfURL
		}
		result[bt] = messaging.BackendInfo{Model: model, URL: url, APIFormat: "openai"}
	}
	return result
}

// occupancyDrainer is the GPU hold's admission hook: a drain closes the
// inference proxy's admission on the GPU backends and waits for what is
// in flight to finish (internal/occupancy).
type occupancyDrainer struct{}

func (occupancyDrainer) SetDraining(backends []string, on bool) { occupancy.SetDraining(backends, on) }
func (occupancyDrainer) WaitIdle(ctx context.Context, backends []string) (bool, map[string]int) {
	return occupancy.WaitIdle(ctx, backends)
}

// drainOnStop lets the inference streams a caller is reading finish before
// the agent exits (stopdrain), cuts the ones the controller re-sends whole,
// and leaves a record the next start reports once in its heartbeat.
func (a *Agent) drainOnStop() {
	if a.drain == nil {
		return
	}
	res := a.drain.Drain(stopdrain.Bound, 100*time.Millisecond)
	level := slog.LevelInfo
	if res.BoundHit {
		level = slog.LevelWarn
	}
	slog.Log(context.Background(), level, "agent_stop_drain",
		"drained", res.Drained, "cut_marked", res.CutMarked, "cut_at_bound", res.CutAtBound,
		"oldest_age_secs", res.OldestAgeSecs, "bound_hit", res.BoundHit, "drain_secs", res.DrainSecs)
	if a.cfg.StateDir == "" {
		return
	}
	if b, err := json.Marshal(res); err == nil {
		if err := os.WriteFile(filepath.Join(a.cfg.StateDir, stopdrain.RecordFile), b, 0o600); err != nil {
			slog.Warn("agent_stop_drain record not written", "error", err)
		}
	}
}

// gpuCardMetrics is the card list the metrics page reports: each cached card,
// held while a per-card hold names it or the whole node is held.
func gpuCardMetrics(cards []hardware.GPUCard, gc gpuyield.Contention) []api.GPUCardMetric {
	nodeWide := gc.State == gpuyield.StateHeld || gc.State == gpuyield.StateDraining
	held := map[string]bool{}
	for _, h := range gc.HeldCards {
		held[h.UUID] = true
	}
	out := make([]api.GPUCardMetric, 0, len(cards))
	for _, c := range cards {
		out = append(out, api.GPUCardMetric{Index: c.Index, UUID: c.UUID, Name: c.Name, VRAMGB: c.VRAMGB, Held: nodeWide || held[c.UUID]})
	}
	return out
}
