// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package reconcile

import (
	"context"
	"log/slog"
	"slices"
	"time"

	"github.com/noomesh/noomesh/node-agent-go/internal/backendreap"
	"github.com/noomesh/noomesh/node-agent-go/internal/ctrlreach"
	dockerpkg "github.com/noomesh/noomesh/node-agent-go/internal/docker"
)

// Leftover backend containers from an earlier placement.
//
// When a node's backend of some kind is served by an ADOPTED lane (the
// self-node's stack Ollama, a Mac's native Ollama), the container this
// agent made for that kind before (and its door) is nobody's: the converge
// loop leaves an adopted backend alone, so it never stops that container,
// and nothing routes to it. The sweep removes it. It removes a container
// ONLY when every one of these holds:
//
//  1. ownership: `noo.managed-by=node-agent-go` and `noo.backend=<b>` on a
//     container named exactly b's container (its door: the same ownership
//     label, `noo.sidecar-for=<b>`, exactly b's door name); never one with
//     a compose service, add-on or node workload label;
//  2. superseded: the adopted lane serves b on this pass, so the container
//     is not the one any placement of this node runs;
//  3. a good read: desired-config named the node, the controller is not
//     away, and it lists `remove_agent_leftovers` in gateway_features (so a
//     sweep starts only once controller and agent both run this release);
//  4. not mid-change: not in the agent's first two good reads since it
//     started (an apply that replaces the agent restarts it, and the streak
//     below lives in memory, so it starts again from zero), and the
//     container is not being created or removed (Docker state `created` or
//     `removing`);
//  5. the grace: rules 1-4 held on leftoverPasses consecutive passes AND for
//     at least the grace (leftoverPeriod: the controller's
//     node_timing.leftover_grace_secs, 10 minutes by default, never under
//     2) since this agent run first saw it. A shorter grace counts the time
//     already seen, so it can be over on the next pass. A pass that ended
//     early (a failed read, Docker not answering), a lane that went down, a
//     stack runtime recreated since the last pass (another container id,
//     however quickly it came back), or a different container id of the
//     leftover starts the count again;
//  6. the host guard: desired-config's node id is this agent's node id;
//  7. the adopted lane is read again right before the removal and still
//     serves the backend (a failed read keeps it, and its grace starts
//     again).
//
// A door this agent made whose backend container is gone (a removal that
// took the backend and not the door) is a leftover in its own right, by the
// door's ownership label, exact name and `noo.sidecar-for` naming a backend
// the adopted lane serves, under the same rules.
//
// A container whose backend this agent does not run at all (a retired
// backend key: `noo.backend` names no backend this agent knows) is
// REPORTED, never removed: on an agent rolled back one release, a newer
// agent's backend reads exactly like a retired one. A container no
// placement wants and no lane replaced is the unplace reaper's
// (reap_unplaced.go): reported, removed only on an explicit unplace.
//
// Removal stops with a timeout and removes by id (no force); volumes,
// bind-mounted model data, the PKI dir and images are never touched. Each
// removal is logged with the container id, its labels and why, and is on the
// heartbeat for 24 h (`removed_leftovers`); each leftover is on it while it
// runs (`leftover_backends`, until the removal), read by the `leftover
// backends` row of `noo cluster verify`.

// leftoverFeature is the gateway_features entry that lets the sweep act.
const leftoverFeature = "remove_agent_leftovers"

// leftoverGrace is the grace unless the controller delivers another
// (`node_timing.leftover_grace_secs`; node_timing.go); leftoverPasses is not
// a setting. By default: two passes after the first sighting at the default
// interval (defaultInterval, 5 min), and never less than 10 minutes however
// often nudges run a pass. Long enough that a container being created or
// handed over is never caught mid-way (a handover finishes within one pass);
// short enough that a GPU reservation is not held for an afternoon.
const (
	leftoverGrace  = 10 * time.Minute
	leftoverPasses = 3
)

// Reasons a container is a leftover.
const (
	leftoverAdopted = "adopted"
	leftoverRetired = "retired"
)

// leftoverStreak is one container's run of consecutive leftover judgements.
type leftoverStreak struct {
	// runtime is the adopted runtime's container id the streak began beside.
	runtime  string
	first    time.Time
	passes   int
	lastPass uint64
}

// leftoverFound is one leftover this pass judged, with why.
type leftoverFound struct {
	lf     dockerpkg.LeftoverBackend
	reason string
}

// findLeftovers is rules 1 and 2, pure: the containers this agent made for a
// backend an adopted lane serves now (removable), and those whose backend
// it does not run at all (reported only).
func findLeftovers(native map[string]string, cs []dockerpkg.ManagedContainer) []leftoverFound {
	var out []leftoverFound
	done := map[string]bool{}
	for _, c := range cs {
		b := c.Labels[dockerpkg.BackendLabel]
		if b == "" && dockerpkg.OwnedBackendDoor(c, c.Labels[dockerpkg.SidecarLabel]) {
			// A door: judged under the backend it fronts, and only when it
			// is alone (its backend container went, the door's removal did
			// not): a leftover in its own right.
			b = c.Labels[dockerpkg.SidecarLabel]
			if _, adopted := native[b]; !adopted || done[b] {
				continue
			}
			if lf, ok := dockerpkg.AgentDoorsAlone(cs, b); ok {
				done[b] = true
				out = append(out, leftoverFound{lf: lf, reason: leftoverAdopted})
			}
			continue
		}
		if b == "" || c.Labels[dockerpkg.ManagedByLabel] != dockerpkg.ManagedByNodeAgent || dockerpkg.ForeignOwned(c.Labels) {
			continue
		}
		if dockerpkg.ContainerNameFor(b) == "" {
			out = append(out, leftoverFound{lf: dockerpkg.LeftoverBackend{Backend: b, Container: c}, reason: leftoverRetired})
			continue
		}
		if _, adopted := native[b]; !adopted || done[b] {
			continue
		}
		done[b] = true
		if lf, ok := dockerpkg.AgentContainerFor(cs, b); ok {
			out = append(out, leftoverFound{lf: lf, reason: leftoverAdopted})
		}
	}
	return out
}

// leftoverInput is what judgeLeftovers reads, gathered by the phase.
type leftoverInput struct {
	desired        *desiredConfig
	self           string
	controllerAway bool
	native         map[string]string
	containers     []dockerpkg.ManagedContainer
	now            time.Time
	// runtimeID is the adopted runtime's container id ("" when it has none:
	// a native one); runtimeUnread: it could not be read this pass.
	runtimeID     string
	runtimeUnread bool
}

// goodLeftoverRead is rule 3 and the host guard: a removal may follow this
// read at all.
func goodLeftoverRead(in leftoverInput) bool {
	d := in.desired
	if d == nil || d.Node == nil || in.controllerAway || in.runtimeUnread || !slices.Contains(d.GatewayFeatures, leftoverFeature) {
		return false
	}
	return dockerpkg.HostGuard{About: d.Node.NodeID, Self: in.self}.Check() == nil
}

// inFlight: Docker is creating or removing the container.
func inFlight(c dockerpkg.ManagedContainer) bool {
	return c.State == "created" || c.State == "removing"
}

// judgeLeftovers applies rules 3-5 over this pass's leftovers, keeping the
// streaks, and returns the ones to remove now and the heartbeat report.
func (r *Reconciler) judgeLeftovers(in leftoverInput) ([]leftoverFound, []backendreap.Leftover) {
	good := goodLeftoverRead(in)
	grace := r.leftoverPeriod()
	// When the sweep acts at the earliest on the ticker alone: the grace, or
	// the passes it also needs when those take longer.
	due := max(grace, (leftoverPasses-1)*r.tickInterval())
	next := map[string]*leftoverStreak{}
	var acts []leftoverFound
	report := []backendreap.Leftover{}
	for _, f := range findLeftovers(in.native, in.containers) {
		c := f.lf.Container
		if f.lf.DoorOnly() {
			c = f.lf.Sidecars[0]
		}
		key := f.lf.Key()
		st := r.leftoverSeen[key]
		if st == nil || st.lastPass+1 != r.passSeq || (f.reason == leftoverAdopted && st.runtime != in.runtimeID) {
			st = &leftoverStreak{first: in.now, runtime: in.runtimeID}
		}
		st.passes++
		st.lastPass = r.passSeq
		removable := f.reason == leftoverAdopted && good && (f.lf.DoorOnly() || !inFlight(c))
		for _, s := range f.lf.Sidecars {
			removable = removable && !inFlight(s)
		}
		if removable || f.reason == leftoverRetired {
			// Only a removable judgement continues a removal streak: a bad
			// read, a missing feature or a container in flight starts it
			// again. A retired one is never removed; its streak only dates
			// the report.
			next[key] = st
		}
		entry := backendreap.Leftover{
			Backend:     f.lf.Backend,
			Container:   c.Name,
			ContainerID: key,
			Created:     time.Unix(c.Created, 0).UTC().Format(time.RFC3339),
			SeenSince:   st.first.UTC().Format(time.RFC3339),
			Reason:      f.reason,
		}
		if !f.lf.DoorOnly() {
			entry.Sidecars = f.lf.DoorNames()
		}
		if removable {
			entry.RemovesAt = st.first.Add(due).UTC().Format(time.RFC3339)
			entry.GraceSecs = int(grace / time.Second)
		}
		report = append(report, entry)
		if removable && r.goodReads >= 2 && st.passes >= leftoverPasses && !in.now.Before(st.first.Add(grace)) {
			acts = append(acts, f)
		}
	}
	r.leftoverSeen = next
	return acts, report
}

// sweepAgentLeftovers is the reconcile phase: report the leftovers, and
// remove each judgeLeftovers allows.
func (r *Reconciler) sweepAgentLeftovers(ctx context.Context, t *tick) bool {
	list := r.listManagedFn
	remove := r.removeLeftoverFn
	if r.docker != nil {
		if list == nil {
			list = r.docker.ManagedContainers
		}
		if remove == nil {
			remove = r.docker.RemoveLeftoverBackend
		}
	}
	if list == nil || remove == nil {
		return true
	}
	containers, err := list(ctx)
	if err != nil {
		// Could not ask docker is not "nothing is left over": no report,
		// no removal, and the streaks start again.
		r.leftoverSeen = nil
		slog.Warn("reconcile.docker_list_failed", "error", err, "effect", "no leftover sweep this pass")
		return true
	}
	runtimeID, err := r.adoptedID(ctx)
	if err != nil {
		slog.Warn("reconcile.adopted_runtime_unread", "error", err, "effect", "no leftover is removed this pass; the grace starts again")
	}
	away, _ := ctrlreach.Down()
	now := r.reapClock()
	acts, report := r.judgeLeftovers(leftoverInput{
		desired:        t.desired,
		self:           r.cfg.NodeID,
		controllerAway: away,
		native:         t.native,
		containers:     containers,
		now:            now,
		runtimeID:      runtimeID,
		runtimeUnread:  err != nil,
	})
	backendreap.SetLeftovers(report)
	if len(acts) == 0 {
		return true
	}
	// The lane was read at the start of the pass; prefetch, converge and the
	// reaper ran since. Read it again right before removing: a lane that went
	// down meanwhile (a stack upgrade recreating it) sends requests to the
	// agent's own container, which then stays, and its streak starts again.
	fresh := r.nativeNow(ctx)
	for _, f := range acts {
		if _, served := fresh[f.lf.Backend]; !served {
			delete(r.leftoverSeen, f.lf.Key())
			slog.Info("reconcile.leftover_backend_kept", "backend", f.lf.Backend, "containers", f.lf.Names(),
				"why", "the adopted lane did not answer when read again right before the removal; the grace starts again")
			continue
		}
		r.removeLeftover(ctx, t, f, remove, now)
	}
	return true
}

// adoptedID is the adopted runtime's container id (adoptedIDFn in tests).
// Only the stack's runtime is a container; a native one has none, and its
// restart is seen only by a pass that finds it down.
func (r *Reconciler) adoptedID(ctx context.Context) (string, error) {
	if r.adoptedIDFn != nil {
		return r.adoptedIDFn(ctx)
	}
	if r.docker == nil || r.native.Runtime() != dockerpkg.OllamaLaneStack {
		return "", nil
	}
	return r.docker.StackOllamaID(ctx)
}

// nativeNow reads the adopted lane now (nativeNowFn in tests). A read that
// fails answers no backend, which keeps everything.
func (r *Reconciler) nativeNow(ctx context.Context) map[string]string {
	if r.nativeNowFn != nil {
		return r.nativeNowFn(ctx)
	}
	if r.native == nil {
		return map[string]string{}
	}
	return r.nativeBackends(ctx)
}

// removeLeftover removes one leftover through the docker path, after the
// host guard, and records it.
func (r *Reconciler) removeLeftover(ctx context.Context, t *tick, f leftoverFound,
	remove func(context.Context, dockerpkg.HostGuard, dockerpkg.LeftoverBackend) ([]string, error), now time.Time) {
	about := ""
	if t.desired != nil && t.desired.Node != nil {
		about = t.desired.Node.NodeID
	}
	g := dockerpkg.HostGuard{About: about, Self: r.cfg.NodeID}
	if err := g.Check(); err != nil {
		slog.Error("reconcile.leftover_backend_refused", "backend", f.lf.Backend, "container", f.lf.Container.Name, "error", err)
		return
	}
	c := f.lf.Container
	if f.lf.DoorOnly() {
		c = f.lf.Sidecars[0]
	}
	slog.Info("reconcile.removing_leftover_backend", "backend", f.lf.Backend, "node", r.cfg.NodeID,
		"container", c.Name, "id", c.ID, "labels", c.Labels, "sidecars", f.lf.DoorNames(), "door_only", f.lf.DoorOnly(), "reason", f.reason,
		"why", "left over from an earlier placement: the adopted "+f.lf.Backend+" lane serves this backend; the container is not any placement's")
	removed, err := remove(ctx, g, f.lf)
	if err != nil {
		slog.Warn("reconcile.remove_leftover_backend_failed", "backend", f.lf.Backend, "container", c.Name, "id", c.ID,
			"removed", removed, "error", err)
	}
	if len(removed) == 0 {
		return
	}
	backendreap.RecordRemovedLeftover(f.lf.Backend, f.lf.Key(), removed, f.reason, "sweep", now)
	delete(r.leftoverSeen, f.lf.Key())
	t.noteBackendChange()
}
