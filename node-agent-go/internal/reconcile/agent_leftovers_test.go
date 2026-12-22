// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package reconcile

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/noomesh/noomesh/node-agent-go/internal/backendreap"
	"github.com/noomesh/noomesh/node-agent-go/internal/config"
	dockerpkg "github.com/noomesh/noomesh/node-agent-go/internal/docker"
)

// The leftover sweep (agent_leftovers.go): a container this agent made for a
// backend an adopted lane now serves is removed, with its door, only when
// every rule holds; one test per rule, each failing if that rule is dropped
// or loosened.

var sweepStart = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

// leftoverOllama is the agent-made ollama and its door, as the agent labels
// them.
func leftoverOllama() []dockerpkg.ManagedContainer {
	return []dockerpkg.ManagedContainer{
		{ID: "id-ollama", Name: "noo-ollama", Created: beforeUnix, State: "running",
			Labels: map[string]string{"noo.managed-by": "node-agent-go", "noo.backend": "ollama", "com.docker.compose.project": "pai-assistant"}},
		{ID: "id-door", Name: "noo-stunnel-ollama", Created: beforeUnix, State: "running",
			Labels: map[string]string{"noo.managed-by": "node-agent-go", "noo.sidecar-for": "ollama", "com.docker.compose.project": "pai-assistant"}},
	}
}

func leftoverDesired() *desiredConfig {
	return &desiredConfig{
		Node:            &nodeConfig{NodeID: "node-a"},
		Placements:      []placement{{Backend: "ollama", Role: "embed", Model: "m", DesiredState: "running"}},
		GatewayFeatures: []string{"node_restarting", reapFeature, leftoverFeature},
	}
}

// sweeper is a Reconciler past its first passes, with fake docker seams that
// record each removal.
func sweeper(t *testing.T) (*Reconciler, *[]dockerpkg.LeftoverBackend) {
	t.Helper()
	backendreap.Reset()
	t.Cleanup(backendreap.Reset)
	var removed []dockerpkg.LeftoverBackend
	r := &Reconciler{cfg: &config.Config{NodeID: "node-a"}, goodReads: 5}
	r.reapNow = func() time.Time { return sweepStart }
	r.nativeNowFn = func(context.Context) map[string]string { return adoptedOllama }
	r.removeLeftoverFn = func(_ context.Context, g dockerpkg.HostGuard, l dockerpkg.LeftoverBackend) ([]string, error) {
		if err := g.Check(); err != nil {
			return nil, err
		}
		removed = append(removed, l)
		return l.Names(), nil
	}
	return r, &removed
}

// sweepPasses runs n passes of the phase, step apart, over cs with an adopted
// lane serving native, and returns the backends removed.
func sweepPasses(t *testing.T, r *Reconciler, removed *[]dockerpkg.LeftoverBackend, d *desiredConfig, native map[string]string, cs []dockerpkg.ManagedContainer, n int, step time.Duration) []dockerpkg.LeftoverBackend {
	t.Helper()
	r.listManagedFn = func(context.Context) ([]dockerpkg.ManagedContainer, error) { return cs, nil }
	at := sweepStart
	for i := 0; i < n; i++ {
		cur := at
		r.reapNow = func() time.Time { return cur }
		r.nativeNowFn = func(context.Context) map[string]string { return native }
		r.passSeq++
		r.sweepAgentLeftovers(context.Background(), &tick{desired: d, native: native})
		at = at.Add(step)
	}
	return *removed
}

var adoptedOllama = map[string]string{"ollama": "m"}

// All rules hold: after three passes over ten minutes the backend container
// and its door are removed, together, and nothing else.
func TestALeftoverBesideAnAdoptedLaneIsRemovedWithItsDoorAndNothingElse(t *testing.T) {
	r, removed := sweeper(t)
	other := dockerpkg.ManagedContainer{ID: "id-vllm", Name: "noo-vllm", Created: beforeUnix, State: "running",
		Labels: map[string]string{"noo.managed-by": "node-agent-go", "noo.backend": "vllm"}}
	cs := append(leftoverOllama(), other)
	got := sweepPasses(t, r, removed, leftoverDesired(), adoptedOllama, cs, 3, 5*time.Minute)
	if len(got) != 1 {
		t.Fatalf("removed %+v, want exactly the ollama leftover", got)
	}
	names := got[0].Names()
	if got[0].Backend != "ollama" || len(names) != 2 || names[0] != "noo-ollama" || names[1] != "noo-stunnel-ollama" ||
		got[0].Container.ID != "id-ollama" || got[0].Sidecars[0].ID != "id-door" {
		t.Fatalf("removed %+v", got[0])
	}
	_, _, rs := backendreap.ReportLeftovers(sweepStart.Add(11 * time.Minute))
	if len(rs) != 1 || rs[0].Backend != "ollama" || rs[0].By != "sweep" || rs[0].Reason != "adopted" || len(rs[0].Containers) != 2 {
		t.Fatalf("removal report %+v", rs)
	}
}

// Under the grace period nothing is removed: three quick passes (nudges)
// inside ten minutes keep it, and so do two passes past ten minutes.
func TestUnderTheGracePeriodALeftoverIsKept(t *testing.T) {
	r, removed := sweeper(t)
	if got := sweepPasses(t, r, removed, leftoverDesired(), adoptedOllama, leftoverOllama(), 6, time.Minute); len(got) != 0 {
		t.Fatalf("removed inside the grace: %+v", got)
	}
	r, removed = sweeper(t)
	if got := sweepPasses(t, r, removed, leftoverDesired(), adoptedOllama, leftoverOllama(), 2, 11*time.Minute); len(got) != 0 {
		t.Fatalf("removed after two passes: %+v", got)
	}
	ls, judged, _ := backendreap.ReportLeftovers(sweepStart)
	if !judged || len(ls) != 1 || ls[0].Container != "noo-ollama" || ls[0].Reason != "adopted" ||
		ls[0].RemovesAt != "2026-12-01T10:10:00Z" || len(ls[0].Sidecars) != 1 {
		t.Fatalf("leftover report %+v judged %v", ls, judged)
	}
}

// The passes must be consecutive: a pass that ended before the sweep (a
// failed read) starts the count again.
func TestAGapInThePassesStartsTheGraceAgain(t *testing.T) {
	r, removed := sweeper(t)
	cs := leftoverOllama()
	r.listManagedFn = func(context.Context) ([]dockerpkg.ManagedContainer, error) { return cs, nil }
	at := sweepStart
	for i := 0; i < 4; i++ {
		cur := at
		r.reapNow = func() time.Time { return cur }
		r.passSeq++
		if i != 2 { // pass 3 ended early: the phase never ran
			r.sweepAgentLeftovers(context.Background(), &tick{desired: leftoverDesired(), native: adoptedOllama})
		}
		at = at.Add(5 * time.Minute)
	}
	if len(*removed) != 0 {
		t.Fatalf("removed across a gap: %+v", *removed)
	}
}

// No ownership label: kept, and not reported.
func TestAContainerWithoutTheOwnershipLabelIsKept(t *testing.T) {
	r, removed := sweeper(t)
	cs := leftoverOllama()
	cs[0].Labels = map[string]string{"noo.backend": "ollama"}
	if got := sweepPasses(t, r, removed, leftoverDesired(), adoptedOllama, cs, 4, 5*time.Minute); len(got) != 0 {
		t.Fatalf("removed an unlabelled container: %+v", got)
	}
	cs[0].Labels = map[string]string{"noo.managed-by": "someone-else", "noo.backend": "ollama"}
	if got := sweepPasses(t, r, removed, leftoverDesired(), adoptedOllama, cs, 4, 5*time.Minute); len(got) != 0 {
		t.Fatalf("removed another owner's container: %+v", got)
	}
}

// Compose-owned (the stack's own ollama is named the same on a controller
// that ran the ollama profile): kept, even with the agent's labels.
func TestAComposeOwnedContainerIsKept(t *testing.T) {
	r, removed := sweeper(t)
	cs := leftoverOllama()
	cs[0].Labels["com.docker.compose.service"] = "ollama"
	if got := sweepPasses(t, r, removed, leftoverDesired(), adoptedOllama, cs, 4, 5*time.Minute); len(got) != 0 {
		t.Fatalf("removed a compose service: %+v", got)
	}
}

// An add-on's or a node workload's container: kept.
func TestAnAddonOrWorkloadContainerIsKept(t *testing.T) {
	for _, label := range []string{"noo.addon", "noo.workload"} {
		r, removed := sweeper(t)
		cs := leftoverOllama()
		cs[0].Labels[label] = "rhaddon"
		if got := sweepPasses(t, r, removed, leftoverDesired(), adoptedOllama, cs, 4, 5*time.Minute); len(got) != 0 {
			t.Fatalf("%s: removed %+v", label, got)
		}
	}
}

// The current placement's container: with no adopted lane serving ollama the
// agent's own container IS the placement's, and is kept.
func TestTheCurrentPlacementsContainerIsKept(t *testing.T) {
	r, removed := sweeper(t)
	if got := sweepPasses(t, r, removed, leftoverDesired(), map[string]string{}, leftoverOllama(), 5, 5*time.Minute); len(got) != 0 {
		t.Fatalf("removed the placement's own container: %+v", got)
	}
	if ls, _, _ := backendreap.ReportLeftovers(sweepStart); len(ls) != 0 {
		t.Fatalf("the placement's container reported as a leftover: %+v", ls)
	}
	// The lane went down on one pass (a stack upgrade recreating it): the
	// grace starts again when it is back.
	r, removed = sweeper(t)
	cs := leftoverOllama()
	r.listManagedFn = func(context.Context) ([]dockerpkg.ManagedContainer, error) { return cs, nil }
	for i, native := range []map[string]string{adoptedOllama, adoptedOllama, {}, adoptedOllama, adoptedOllama} {
		cur := sweepStart.Add(time.Duration(i) * 5 * time.Minute)
		r.reapNow = func() time.Time { return cur }
		r.passSeq++
		r.sweepAgentLeftovers(context.Background(), &tick{desired: leftoverDesired(), native: native})
	}
	if len(*removed) != 0 {
		t.Fatalf("removed although the lane was down inside the grace: %+v", *removed)
	}
}

// The adopted stack backend itself is never a container this agent judges:
// the stack's door (compose labels, no agent ownership) beside the leftover
// stays, and only the agent's door goes.
func TestTheAdoptedStackBackendIsKept(t *testing.T) {
	r, removed := sweeper(t)
	stack := []dockerpkg.ManagedContainer{
		{ID: "id-embed", Name: "noo-ollama-embed", Created: beforeUnix, State: "running",
			Labels: map[string]string{"com.docker.compose.service": "ollama-embed", "com.docker.compose.project": "noomesh"}},
		{ID: "id-embed-door", Name: "noo-stunnel-ollama-embed", Created: beforeUnix, State: "running",
			Labels: map[string]string{"com.docker.compose.service": "stunnel-ollama-embed", "noo.managed-by": "node-agent-go", "noo.sidecar-for": "ollama"}},
	}
	got := sweepPasses(t, r, removed, leftoverDesired(), adoptedOllama, append(leftoverOllama(), stack...), 3, 5*time.Minute)
	if len(got) != 1 {
		t.Fatalf("removed %+v", got)
	}
	for _, n := range got[0].Names() {
		if n == "noo-ollama-embed" || n == "noo-stunnel-ollama-embed" {
			t.Fatalf("removed the stack's own %s", n)
		}
	}
	// Only the stack's containers: nothing is a leftover.
	r, removed = sweeper(t)
	if got := sweepPasses(t, r, removed, leftoverDesired(), adoptedOllama, stack, 4, 5*time.Minute); len(got) != 0 {
		t.Fatalf("removed the adopted backend: %+v", got)
	}
}

// Only the name matches (a container named noo-ollama the agent did not
// label as ollama's): kept. A labelled container under another name: kept.
func TestOnlyANameMatchIsKept(t *testing.T) {
	r, removed := sweeper(t)
	cs := leftoverOllama()
	cs[0].Labels = map[string]string{"noo.managed-by": "node-agent-go"}
	if got := sweepPasses(t, r, removed, leftoverDesired(), adoptedOllama, cs, 4, 5*time.Minute); len(got) != 0 {
		t.Fatalf("removed by name alone: %+v", got)
	}
	r, removed = sweeper(t)
	cs = leftoverOllama()
	cs[0].Name = "noo-ollama-old"
	if got := sweepPasses(t, r, removed, leftoverDesired(), adoptedOllama, cs, 4, 5*time.Minute); len(got) != 0 {
		t.Fatalf("removed under another name: %+v", got)
	}
	// The door beside a container named as the backend's (labels or not)
	// is never taken as a door left alone.
	for _, c := range []dockerpkg.ManagedContainer{
		{ID: "x", Name: "noo-ollama", State: "running", Labels: map[string]string{"noo.managed-by": "node-agent-go"}},
		{ID: "y", Name: "noo-ollama-old", State: "running", Labels: map[string]string{"noo.managed-by": "node-agent-go", "noo.backend": "ollama"}},
	} {
		r, removed = sweeper(t)
		if got := sweepPasses(t, r, removed, leftoverDesired(), adoptedOllama, []dockerpkg.ManagedContainer{c, leftoverOllama()[1]}, 4, 5*time.Minute); len(got) != 0 {
			t.Fatalf("%s: removed %+v", c.Name, got)
		}
	}
}

// A door is taken only by its relationship label: a door-named container
// without `noo.sidecar-for=ollama` stays when the backend goes.
func TestADoorWithoutTheRelationshipLabelIsKept(t *testing.T) {
	r, removed := sweeper(t)
	cs := leftoverOllama()
	cs[1].Labels = map[string]string{"noo.managed-by": "node-agent-go"}
	got := sweepPasses(t, r, removed, leftoverDesired(), adoptedOllama, cs, 3, 5*time.Minute)
	if len(got) != 1 || len(got[0].Sidecars) != 0 {
		t.Fatalf("removed %+v, want the backend container alone", got)
	}
}

// Mid-change: the agent's first two good reads since it started never
// remove (an apply that replaces the agent restarts it), and a container
// Docker is still creating or removing is never removed.
func TestMidApplyAndInFlightContainersAreKept(t *testing.T) {
	r, removed := sweeper(t)
	r.goodReads = 1
	if got := sweepPasses(t, r, removed, leftoverDesired(), adoptedOllama, leftoverOllama(), 4, 5*time.Minute); len(got) != 0 {
		t.Fatalf("removed in the agent's first passes: %+v", got)
	}
	for _, state := range []string{"created", "removing"} {
		r, removed := sweeper(t)
		cs := leftoverOllama()
		cs[0].State = state
		if got := sweepPasses(t, r, removed, leftoverDesired(), adoptedOllama, cs, 4, 5*time.Minute); len(got) != 0 {
			t.Fatalf("%s: removed %+v", state, got)
		}
		r, removed = sweeper(t)
		cs = leftoverOllama()
		cs[1].State = state
		if got := sweepPasses(t, r, removed, leftoverDesired(), adoptedOllama, cs, 4, 5*time.Minute); len(got) != 0 {
			t.Fatalf("door %s: removed %+v", state, got)
		}
	}
}

// A controller that does not list the feature (an older one, or a roll half
// done), a null node, or the controller away: kept.
func TestNoFeatureOrNoGoodReadKeepsALeftover(t *testing.T) {
	r, removed := sweeper(t)
	d := leftoverDesired()
	d.GatewayFeatures = []string{"node_restarting", reapFeature}
	if got := sweepPasses(t, r, removed, d, adoptedOllama, leftoverOllama(), 4, 5*time.Minute); len(got) != 0 {
		t.Fatalf("removed without the feature: %+v", got)
	}
	r, removed = sweeper(t)
	d = leftoverDesired()
	d.Node = nil
	if got := sweepPasses(t, r, removed, d, adoptedOllama, leftoverOllama(), 4, 5*time.Minute); len(got) != 0 {
		t.Fatalf("removed on a null node: %+v", got)
	}
	acts, _ := (&Reconciler{goodReads: 5, passSeq: 9, leftoverSeen: map[string]*leftoverStreak{"id-ollama": {first: sweepStart, passes: 8, lastPass: 8}}}).
		judgeLeftovers(leftoverInput{desired: leftoverDesired(), self: "node-a", controllerAway: true, native: adoptedOllama,
			containers: leftoverOllama(), now: sweepStart.Add(time.Hour)})
	if len(acts) != 0 {
		t.Fatalf("removed with the controller away: %+v", acts)
	}
}

// The host guard: desired-config about another node removes nothing, and the
// removal path itself refuses a mismatch before the docker seam is called.
func TestTheHostGuardRefusesAMismatch(t *testing.T) {
	r, removed := sweeper(t)
	d := leftoverDesired()
	d.Node.NodeID = "node-b"
	if got := sweepPasses(t, r, removed, d, adoptedOllama, leftoverOllama(), 4, 5*time.Minute); len(got) != 0 {
		t.Fatalf("removed on another node's desired-config: %+v", got)
	}
	called := false
	r.removeLeftoverFn = func(context.Context, dockerpkg.HostGuard, dockerpkg.LeftoverBackend) ([]string, error) {
		called = true
		return nil, nil
	}
	lf, _ := dockerpkg.AgentContainerFor(leftoverOllama(), "ollama")
	r.removeLeftover(context.Background(), &tick{desired: d}, leftoverFound{lf: lf, reason: leftoverAdopted}, r.removeLeftoverFn, sweepStart)
	if called {
		t.Fatal("the removal ran past a host guard mismatch")
	}
	r.removeLeftover(context.Background(), &tick{desired: &desiredConfig{}}, leftoverFound{lf: lf, reason: leftoverAdopted}, r.removeLeftoverFn, sweepStart)
	if called {
		t.Fatal("the removal ran with no node named")
	}
	if !errors.Is(dockerpkg.HostGuard{About: "node-b", Self: "node-a"}.Check(), dockerpkg.ErrWrongHost) {
		t.Fatal("the guard accepted a mismatch")
	}
}

// Data paths are untouched: the removal is handed the containers and their
// ids only, never a volume, a mount or a path.
func TestARemovalNamesOnlyContainers(t *testing.T) {
	r, removed := sweeper(t)
	got := sweepPasses(t, r, removed, leftoverDesired(), adoptedOllama, leftoverOllama(), 3, 5*time.Minute)
	if len(got) != 1 {
		t.Fatalf("removed %+v", got)
	}
	for _, n := range got[0].Names() {
		if n != "noo-ollama" && n != "noo-stunnel-ollama" {
			t.Fatalf("the removal names %q", n)
		}
	}
}

// A container whose backend this agent does not run at all (a retired key)
// is reported, never removed, however long it runs.
func TestARetiredBackendContainerIsReportedNotRemoved(t *testing.T) {
	r, removed := sweeper(t)
	cs := []dockerpkg.ManagedContainer{{ID: "id-h", Name: "noo-harness", Created: beforeUnix, State: "running",
		Labels: map[string]string{"noo.managed-by": "node-agent-go", "noo.backend": "harness"}}}
	if got := sweepPasses(t, r, removed, leftoverDesired(), adoptedOllama, cs, 10, 10*time.Minute); len(got) != 0 {
		t.Fatalf("removed a retired backend's container: %+v", got)
	}
	ls, judged, _ := backendreap.ReportLeftovers(sweepStart)
	if !judged || len(ls) != 1 || ls[0].Reason != "retired" || ls[0].RemovesAt != "" || ls[0].SeenSince != "2026-12-01T10:00:00Z" {
		t.Fatalf("report %+v", ls)
	}
}

// The sweep runs after the unplace reaper, in the same pass.
func TestTheSweepRunsAfterTheReaper(t *testing.T) {
	at := map[string]int{}
	for i, ph := range reconcilePhases {
		at[ph.name] = i
	}
	s, ok := at["sweepAgentLeftovers"]
	if !ok || !(at["discoverNative"] < s && at["reapUnplacedBackends"] < s) {
		t.Fatalf("sweep at %d (%v)", s, at)
	}
}

// The lane is read again right before a removal: up at the start of the
// pass, down at the re-read, nothing is removed and the grace starts again.
func TestALaneDownAtTheReReadRemovesNothingAndRestartsTheGrace(t *testing.T) {
	r, removed := sweeper(t)
	cs := leftoverOllama()
	r.listManagedFn = func(context.Context) ([]dockerpkg.ManagedContainer, error) { return cs, nil }
	pass := func(i int, lane map[string]string) {
		cur := sweepStart.Add(time.Duration(i) * 5 * time.Minute)
		r.reapNow = func() time.Time { return cur }
		r.nativeNowFn = func(context.Context) map[string]string { return lane }
		r.passSeq++
		r.sweepAgentLeftovers(context.Background(), &tick{desired: leftoverDesired(), native: adoptedOllama})
	}
	pass(0, adoptedOllama)
	pass(1, adoptedOllama)
	pass(2, map[string]string{}) // due now; the lane is down at the re-read
	if len(*removed) != 0 {
		t.Fatalf("removed with the lane down at the re-read: %+v", *removed)
	}
	if _, kept := r.leftoverSeen["id-ollama"]; kept {
		t.Fatal("the streak survived a failed re-read")
	}
	pass(3, adoptedOllama)
	pass(4, adoptedOllama)
	if len(*removed) != 0 {
		t.Fatalf("removed before a fresh grace: %+v", *removed)
	}
	pass(5, adoptedOllama)
	if len(*removed) != 1 {
		t.Fatalf("not removed after a fresh grace: %+v", *removed)
	}
}

// Only a removable judgement continues a streak: passes past the grace
// with the feature missing, or with the controller away, count for nothing;
// the first good pass starts the grace.
func TestOnlyARemovableJudgementContinuesAStreak(t *testing.T) {
	for _, name := range []string{"no feature", "controller away"} {
		r, _ := sweeper(t)
		var acts int
		pass := func(i int, good bool) {
			d := leftoverDesired()
			if !good && name == "no feature" {
				d.GatewayFeatures = []string{"node_restarting", reapFeature}
			}
			r.passSeq++
			a, _ := r.judgeLeftovers(leftoverInput{desired: d, self: "node-a", controllerAway: !good && name == "controller away",
				native: adoptedOllama, containers: leftoverOllama(), now: sweepStart.Add(time.Duration(i) * 5 * time.Minute)})
			acts += len(a)
		}
		for i := 0; i < 4; i++ {
			pass(i, false)
		}
		pass(4, true)
		pass(5, true)
		if acts != 0 {
			t.Fatalf("%s: removed before a fresh grace (%d)", name, acts)
		}
		pass(6, true)
		if acts != 1 {
			t.Fatalf("%s: not removed after a fresh grace (%d)", name, acts)
		}
	}
}

// A door left alone beside the adopted lane is reported, and removed after
// the grace by itself.
func TestADoorLeftAloneIsReportedAndRemovedAfterTheGrace(t *testing.T) {
	r, removed := sweeper(t)
	door := leftoverOllama()[1:]
	if got := sweepPasses(t, r, removed, leftoverDesired(), adoptedOllama, door, 2, 5*time.Minute); len(got) != 0 {
		t.Fatalf("removed inside the grace: %+v", got)
	}
	ls, judged, _ := backendreap.ReportLeftovers(sweepStart)
	if !judged || len(ls) != 1 || ls[0].Container != "noo-stunnel-ollama" || ls[0].Reason != "adopted" || ls[0].RemovesAt == "" {
		t.Fatalf("report %+v", ls)
	}
	r, removed = sweeper(t)
	got := sweepPasses(t, r, removed, leftoverDesired(), adoptedOllama, door, 3, 5*time.Minute)
	if len(got) != 1 || !got[0].DoorOnly() || len(got[0].Names()) != 1 || got[0].Names()[0] != "noo-stunnel-ollama" {
		t.Fatalf("removed %+v", got)
	}
}

// A door whose backend container exists and is the current placement's (no
// adopted lane): kept, and not reported.
func TestADoorBesideThePlacementsContainerIsKept(t *testing.T) {
	r, removed := sweeper(t)
	if got := sweepPasses(t, r, removed, leftoverDesired(), map[string]string{}, leftoverOllama(), 5, 5*time.Minute); len(got) != 0 {
		t.Fatalf("removed %+v", got)
	}
	if ls, _, _ := backendreap.ReportLeftovers(sweepStart); len(ls) != 0 {
		t.Fatalf("reported %+v", ls)
	}
}

// The host guard in goodLeftoverRead alone: the same read with the node id
// matching is good, with it not matching is not.
func TestGoodLeftoverReadCarriesTheHostGuard(t *testing.T) {
	in := leftoverInput{desired: leftoverDesired(), self: "node-a", native: adoptedOllama}
	if !goodLeftoverRead(in) {
		t.Fatal("a good read was refused")
	}
	in.self = "node-b"
	if goodLeftoverRead(in) {
		t.Fatal("a read about another node was good")
	}
}

// A door left alone is judged only when an adopted lane serves its
// backend: with no lane serving it, the door is not one a lane replaced, and
// it is neither reported nor removed.
func TestALoneDoorWithNoAdoptedLaneIsKeptAndNotReported(t *testing.T) {
	r, removed := sweeper(t)
	if got := sweepPasses(t, r, removed, leftoverDesired(), map[string]string{}, leftoverOllama()[1:], 5, 5*time.Minute); len(got) != 0 {
		t.Fatalf("removed %+v", got)
	}
	if ls, _, _ := backendreap.ReportLeftovers(sweepStart); len(ls) != 0 {
		t.Fatalf("reported %+v", ls)
	}
}

// Only the agent's own containers are reported under a retired backend key:
// one without the agent's ownership label, or one carrying a compose,
// add-on or workload label, is not this agent's, and is neither reported
// nor removed.
func TestARetiredKeyOnAContainerTheAgentDoesNotOwnIsNotReported(t *testing.T) {
	for name, labels := range map[string]map[string]string{
		"no ownership label": {"noo.backend": "harness"},
		"another owner":      {"noo.managed-by": "agent", "noo.backend": "harness"},
		"compose service":    {"noo.managed-by": "node-agent-go", "noo.backend": "harness", "com.docker.compose.service": "harness"},
		"add-on":             {"noo.managed-by": "node-agent-go", "noo.backend": "harness", "noo.addon": "rhaddon"},
		"node workload":      {"noo.managed-by": "node-agent-go", "noo.backend": "harness", "noo.workload": "w"},
	} {
		r, removed := sweeper(t)
		cs := []dockerpkg.ManagedContainer{{ID: "id-h", Name: "noo-harness", Created: beforeUnix, State: "running", Labels: labels}}
		if got := sweepPasses(t, r, removed, leftoverDesired(), adoptedOllama, cs, 3, 5*time.Minute); len(got) != 0 {
			t.Fatalf("%s: removed %+v", name, got)
		}
		if ls, _, _ := backendreap.ReportLeftovers(sweepStart); len(ls) != 0 {
			t.Fatalf("%s: reported %+v", name, ls)
		}
	}
}
