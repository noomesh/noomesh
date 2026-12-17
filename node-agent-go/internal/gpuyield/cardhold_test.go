// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package gpuyield

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/noomesh/noomesh/node-agent-go/internal/docker"
	"github.com/noomesh/noomesh/node-agent-go/internal/hardware"
)

const (
	cardA  = "GPU-00000000-0000-0000-0000-00000000000a"
	cardB  = "GPU-00000000-0000-0000-0000-00000000000b"
	laneID = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func twoCards() ([]hardware.GPUCard, error) {
	return []hardware.GPUCard{{Index: 0, UUID: cardA, Name: "T"}, {Index: 1, UUID: cardB, Name: "T"}}, nil
}

// cardRig: two cards; `vllm` is unpinned (implicit card 0, running) and
// `vllm:b` is pinned to card B (running, the label says so).
func cardRig(t *testing.T) (*Controller, *fakeDocker, *clock, *fakeDrainer) {
	t.Helper()
	c, _, d, clk := rig(t, nil)
	sp := &scopeProbe{d: d, cards: 2, foreign: map[int]int{}}
	c.probe = sp
	c.cgroupOf = sp.cgroup
	d.ctrs = append(d.ctrs, docker.GPUBackend{Backend: "vllm:b", ID: laneID, Name: "noo-vllm-b", Running: true, Cards: []string{cardB}})
	c.SetPlacements([]Placed{
		{Backend: "vllm", Env: map[string]string{"GPU_MEMORY_UTILIZATION": "0.5"}},
		{Backend: "vllm:b", GPUDevices: []string{cardB}, Env: map[string]string{"GPU_MEMORY_UTILIZATION": "0.5"}},
	})
	c.SetCards(twoCards)
	dr := &fakeDrainer{inFlight: map[string]int{}}
	c.SetDrainer(dr)
	c.Tick(context.Background())
	return c, d, clk, dr
}

func hold(t *testing.T, c *Controller, op string, cards ...string) Contention {
	t.Helper()
	r, err := c.Hold(context.Background(), HoldRequest{OperationID: op, Owner: "o", Cards: cards})
	if err != nil {
		t.Fatalf("hold %v: %v", cards, err)
	}
	return r
}

func TestEngineCardsAreLabelThenPlacementThenImplicit(t *testing.T) {
	c, _, _, _ := cardRig(t)
	c.mu.Lock()
	defer c.mu.Unlock()
	if got := c.engineCardsLocked("vllm"); !reflect.DeepEqual(got, []string{cardA}) {
		t.Fatalf("an unpinned engine of count 1 holds card 0: %v", got)
	}
	if got := c.engineCardsLocked("vllm:b"); !reflect.DeepEqual(got, []string{cardB}) {
		t.Fatalf("the container label names the cards: %v", got)
	}
	// No label: the placement's own devices, else GPU_COUNT cards from 0.
	c.labelCards = map[string][]string{}
	if got := c.engineCardsLocked("vllm:b"); !reflect.DeepEqual(got, []string{cardB}) {
		t.Fatalf("placement gpu_devices: %v", got)
	}
	c.placed = []Placed{{Backend: "vllm", Env: map[string]string{"GPU_COUNT": "2"}}}
	if got := c.engineCardsLocked("vllm"); !reflect.DeepEqual(got, []string{cardA, cardB}) {
		t.Fatalf("an unpinned engine of count 2 holds cards 0 and 1: %v", got)
	}
}

func TestHoldingOneCardYieldsOnlyTheEnginesOnIt(t *testing.T) {
	c, d, _, dr := cardRig(t)
	r := hold(t, c, "op-1", cardB)
	if !reflect.DeepEqual(d.stops, []string{laneID}) {
		t.Fatalf("only the engine on card B stops: %v", d.stops)
	}
	if !c.Holds("vllm:b") || c.Holds("vllm") {
		t.Fatal("vllm:b is held, vllm keeps serving")
	}
	if r.State == StateHeld || r.Lease != nil {
		t.Fatalf("a per-card hold is not the node-wide hold: %+v", r)
	}
	if !reflect.DeepEqual(r.PausedBackends, []string{"vllm:b"}) {
		t.Fatalf("paused backends name exactly the yielded key: %v", r.PausedBackends)
	}
	if len(r.HeldCards) != 1 || r.HeldCards[0].UUID != cardB || !reflect.DeepEqual(r.HeldCards[0].Backends, []string{"vllm:b"}) ||
		r.HeldCards[0].OperationID != "op-1" || r.HeldCards[0].Generation != 1 || r.HeldCards[0].Index == nil || *r.HeldCards[0].Index != 1 {
		t.Fatalf("held card: %+v", r.HeldCards)
	}
	if !r.CardHoldCapable || !reflect.DeepEqual(r.BackendCards["vllm"], []string{cardA}) {
		t.Fatalf("capability and backend cards: %+v", r)
	}
	// The drain closed admission on the yielded engine only.
	if !reflect.DeepEqual(dr.closed, []string{"on:vllm:b", "off:vllm:b"}) {
		t.Fatalf("drain: %v", dr.closed)
	}
	// A tick keeps it down and does not touch the other engine.
	c.Tick(context.Background())
	if len(d.stops) != 1 {
		t.Fatalf("a tick stops nothing more: %v", d.stops)
	}
}

func TestAnUnpinnedEngineHoldsItsImplicitCards(t *testing.T) {
	c, d, _, _ := cardRig(t)
	hold(t, c, "op-1", cardA)
	if !reflect.DeepEqual(d.stops, []string{vllmID}) || !c.Holds("vllm") || c.Holds("vllm:b") {
		t.Fatalf("holding card 0 yields the unpinned engine: stops=%v", d.stops)
	}
}

func TestHoldingACardNoEngineSitsOnSucceedsAndMarksIt(t *testing.T) {
	c, p, d, _ := rig(t, nil)
	p.r = pidReading(8000, 0)
	c.SetCards(twoCards)
	c.Tick(context.Background())
	r := hold(t, c, "op-1", cardB)
	if len(d.stops) != 0 || c.Holds("vllm") {
		t.Fatalf("the only engine is on card 0: stops=%v", d.stops)
	}
	if len(r.HeldCards) != 1 || len(r.HeldCards[0].Backends) != 0 || len(r.PausedBackends) != 0 {
		t.Fatalf("the card is held with no engine on it: %+v", r)
	}
	c.SetPlacements([]Placed{{Backend: "vllm", Env: map[string]string{"GPU_MEMORY_UTILIZATION": "0.5"}}, {Backend: "vllm:c", GPUDevices: []string{cardB}}})
	if got := c.HeldCardOf("vllm:c", []string{cardB}); got != cardB {
		t.Fatalf("a new lane naming the card sees it held: %q", got)
	}
	if got := c.HeldCardOf("vllm", []string{cardA}); got != "" {
		t.Fatalf("a free card is free: %q", got)
	}
}

func TestACardHoldIsRefusedToStartANewLaneWithItsToken(t *testing.T) {
	// The reconciler's refusal text leads with gpu_device_held (reconcile).
	c, _, _, _ := cardRig(t)
	c.SetPlacements([]Placed{{Backend: "vllm:c", GPUDevices: []string{cardB}}})
	hold(t, c, "op-1", cardB)
	SetDefault(c)
	defer SetDefault(nil)
	if HeldCardOf("vllm:c", []string{cardB}) != cardB {
		t.Fatal("the default controller answers for the reconciler")
	}
}

func TestReleasingOneCardLeavesTheOthersHoldAndResumesEachEngineWhenFree(t *testing.T) {
	c, d, _, _ := cardRig(t)
	hold(t, c, "op-a", cardA)
	hold(t, c, "op-b", cardB)
	if len(d.stops) != 2 {
		t.Fatalf("both engines are down: %v", d.stops)
	}
	r, err := c.Release(context.Background(), ReleaseRequest{Cards: []string{cardA}, Force: true, ResumeNow: true})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(d.starts, []string{vllmID}) {
		t.Fatalf("only the engine whose card is free starts: %v", d.starts)
	}
	if len(r.HeldCards) != 1 || r.HeldCards[0].UUID != cardB || !c.Holds("vllm:b") || c.Holds("vllm") {
		t.Fatalf("card B stays held: %+v", r.HeldCards)
	}
	if !reflect.DeepEqual(r.PausedBackends, []string{"vllm:b"}) {
		t.Fatalf("the report keeps the other card's key: %v", r.PausedBackends)
	}
}

func TestAnEngineOnTwoCardsResumesOnlyWhenNoneOfThemIsHeld(t *testing.T) {
	c, d, _, _ := cardRig(t)
	c.mu.Lock()
	c.placed = []Placed{{Backend: "vllm", Env: map[string]string{"GPU_COUNT": "2"}}}
	c.mu.Unlock()
	hold(t, c, "op-a", cardA)
	hold(t, c, "op-b", cardB)
	if _, err := c.Release(context.Background(), ReleaseRequest{Cards: []string{cardA}, Force: true, ResumeNow: true}); err != nil {
		t.Fatal(err)
	}
	for _, id := range d.starts {
		if id == vllmID {
			t.Fatalf("a card of it is still held: %v", d.starts)
		}
	}
	if _, err := c.Release(context.Background(), ReleaseRequest{Cards: []string{cardB}, Force: true, ResumeNow: true}); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, id := range d.starts {
		found = found || id == vllmID
	}
	if !found || c.Holds("vllm") {
		t.Fatalf("the last held card released resumes it: %v", d.starts)
	}
}

func TestAReleasedCardHandsBackToTheAutomaticPolicy(t *testing.T) {
	c, d, clk, _ := cardRig(t)
	hold(t, c, "op-b", cardB)
	r, err := c.Release(context.Background(), ReleaseRequest{Cards: []string{cardB}, OperationID: "op-b", Generation: 1})
	if err != nil {
		t.Fatal(err)
	}
	if r.State != StateFree || len(d.starts) != 0 || !c.Holds("vllm:b") {
		t.Fatalf("not resumed at once, and the node is not yielded by a card: %+v starts=%v", r, d.starts)
	}
	// The card stays clear for the resume window, then the engine starts.
	tickFor(c, clk, 3*time.Minute)
	if !reflect.DeepEqual(d.starts, []string{laneID}) || c.Holds("vllm:b") || c.Report().State != StateFree {
		t.Fatalf("resumed by the card's own wait: %v", d.starts)
	}
}

func TestPerCardLeasesAreCompareAndSet(t *testing.T) {
	c, _, _, _ := cardRig(t)
	hold(t, c, "op-1", cardB)
	var held *ErrHeld
	if _, err := c.Hold(context.Background(), HoldRequest{OperationID: "op-2", Cards: []string{cardB}}); !errors.As(err, &held) || held.Current.OperationID != "op-1" {
		t.Fatalf("another operation is refused with the lease: %v", err)
	}
	for _, req := range []ReleaseRequest{{OperationID: "op-2", Generation: 1}, {OperationID: "op-1", Generation: 9}} {
		req.Cards = []string{cardB}
		if _, err := c.Release(context.Background(), req); !errors.As(err, &held) {
			t.Fatalf("release %+v must be refused: %v", req, err)
		}
	}
	if _, err := c.Release(context.Background(), ReleaseRequest{OperationID: "op-1", Generation: 1, Cards: []string{cardA}}); !errors.Is(err, ErrNotHeld) {
		t.Fatalf("a free card is not held: %v", err)
	}
	// The same operation again keeps the hold at its generation; force takes over.
	r := hold(t, c, "op-1", cardB)
	if r.HeldCards[0].Generation != 1 {
		t.Fatalf("repeat hold keeps the lease: %+v", r.HeldCards)
	}
	r, err := c.Hold(context.Background(), HoldRequest{OperationID: "op-2", Owner: "z", Force: true, Cards: []string{cardB}})
	if err != nil || r.HeldCards[0].OperationID != "op-2" || r.HeldCards[0].Generation != 2 {
		t.Fatalf("force takes the card over: %+v %v", r.HeldCards, err)
	}
}

func TestARepeatUserHoldMovesTheExpiryOfThatCard(t *testing.T) {
	c, _, clk, _ := cardRig(t)
	req := HoldRequest{OperationID: "op-1", Purpose: PurposeUser, For: time.Hour, Cards: []string{cardB}}
	if _, err := c.Hold(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	clk.advance(30 * time.Minute)
	req.For = 2 * time.Hour
	r, err := c.Hold(context.Background(), req)
	if err != nil || r.HeldCards[0].ExpiresAt != clk.now().Add(2*time.Hour).UTC().Format(time.RFC3339) {
		t.Fatalf("expiry moved: %+v %v", r.HeldCards, err)
	}
}

func TestACardHoldExpiresPerCard(t *testing.T) {
	c, d, clk, _ := cardRig(t)
	if _, err := c.Hold(context.Background(), HoldRequest{OperationID: "op-1", Purpose: PurposeUser, For: time.Minute, Cards: []string{cardB}}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Hold(context.Background(), HoldRequest{OperationID: "op-2", Cards: []string{cardA}}); err != nil {
		t.Fatal(err)
	}
	clk.advance(2 * time.Minute)
	c.Tick(context.Background())
	r := c.Report()
	if len(r.HeldCards) != 1 || r.HeldCards[0].UUID != cardA {
		t.Fatalf("card B expired, card A stays: %+v", r.HeldCards)
	}
	if r.State != StateFree || !c.Holds("vllm:b") || len(d.starts) != 0 {
		t.Fatalf("the expired card's engine goes to the automatic policy, never resumed at once: %+v", r)
	}
}

func TestADrainThatTimesOutAbortsACardHold(t *testing.T) {
	c, d, _, dr := cardRig(t)
	dr.set("vllm:b", 2)
	_, err := c.Hold(context.Background(), HoldRequest{OperationID: "op-1", Timeout: 20 * time.Millisecond, Cards: []string{cardB}})
	var dt *ErrDrainTimeout
	if !errors.As(err, &dt) || dt.Remaining["vllm:b"] != 2 {
		t.Fatalf("drain timeout: %v", err)
	}
	if len(d.stops) != 0 || len(c.Report().HeldCards) != 0 || c.Holds("vllm:b") {
		t.Fatal("an aborted hold leaves no trace")
	}
	if got := dr.closed; got[len(got)-1] != "off:vllm:b" {
		t.Fatalf("admission reopened: %v", got)
	}
}

func TestAHeldCardComposesWithTheNodeWideHold(t *testing.T) {
	c, d, _, _ := cardRig(t)
	hold(t, c, "op-card", cardB)
	r, err := c.Hold(context.Background(), HoldRequest{OperationID: "op-node", Owner: "o"})
	if err != nil || r.State != StateHeld {
		t.Fatalf("node-wide hold: %+v %v", r, err)
	}
	// Release of the node-wide lease (CAS) leaves the card held.
	r, err = c.Release(context.Background(), ReleaseRequest{OperationID: "op-node", Generation: r.Lease.Generation, ResumeNow: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range d.starts {
		if id == laneID {
			t.Fatalf("the engine on the still-held card must not start: %v", d.starts)
		}
	}
	if !c.Holds("vllm:b") || c.Holds("vllm") || len(r.HeldCards) != 1 {
		t.Fatalf("card B held, vllm back: %+v", r)
	}
	// A force release of the node ends the per-card hold too.
	if _, err := c.Release(context.Background(), ReleaseRequest{Force: true, ResumeNow: true}); err != nil {
		t.Fatal(err)
	}
	if len(c.Report().HeldCards) != 0 || c.Holds("vllm:b") {
		t.Fatalf("force release ends everything: %+v", c.Report().HeldCards)
	}
	started := false
	for _, id := range d.starts {
		started = started || id == laneID
	}
	if !started {
		t.Fatalf("vllm:b resumed: %v", d.starts)
	}
}

func TestAForceReleaseOfAFreeNodeEndsPerCardHolds(t *testing.T) {
	c, d, _, _ := cardRig(t)
	hold(t, c, "op-1", cardB)
	if _, err := c.Release(context.Background(), ReleaseRequest{Force: true, ResumeNow: true}); err != nil {
		t.Fatal(err)
	}
	if len(c.Report().HeldCards) != 0 || !reflect.DeepEqual(d.starts, []string{laneID}) {
		t.Fatalf("released and resumed: %v %+v", d.starts, c.Report().HeldCards)
	}
	// Without force and with no node-wide hold it is still "not held".
	hold(t, c, "op-2", cardB)
	if _, err := c.Release(context.Background(), ReleaseRequest{OperationID: "op-2", Generation: 2}); !errors.Is(err, ErrNotHeld) {
		t.Fatalf("a node-wide release names the node-wide lease: %v", err)
	}
}

func TestCardsNotOnTheNodeAndMacsAreRefused(t *testing.T) {
	c, _, _, _ := cardRig(t)
	if _, err := c.Hold(context.Background(), HoldRequest{OperationID: "op-1", Cards: []string{"GPU-nope"}}); err == nil || !strings.Contains(err.Error(), "not a card on this node") {
		t.Fatalf("unknown card: %v", err)
	}
	if _, err := c.Hold(context.Background(), HoldRequest{OperationID: "op-1", Cards: []string{cardA, cardA}}); err == nil || !strings.Contains(err.Error(), "twice") {
		t.Fatalf("duplicate card: %v", err)
	}
	goos = "darwin"
	defer func() { goos = "linux" }()
	if c.Report().CardHoldCapable {
		t.Fatal("a Mac never advertises per-card holds")
	}
	if _, err := c.Hold(context.Background(), HoldRequest{OperationID: "op-1", Cards: []string{cardA}}); err == nil {
		t.Fatal("a Mac refuses a card hold")
	}
}

func TestCardHoldsSurviveARestartAndANodeWideReportOmitsThem(t *testing.T) {
	dir := t.TempDir()
	c, p, d, _ := rig(t, nil)
	c.path = dir + "/gpu-yield.json"
	p.r = pidReading(8000, 0)
	d.ctrs = append(d.ctrs, docker.GPUBackend{Backend: "vllm:b", ID: laneID, Name: "noo-vllm-b", Running: true, Cards: []string{cardB}})
	c.SetPlacements([]Placed{{Backend: "vllm:b", GPUDevices: []string{cardB}}})
	c.SetCards(twoCards)
	c.Tick(context.Background())
	hold(t, c, "op-1", cardB)
	n := New(ConfigFromEnv(env(nil)), p, d, dir)
	n.SetCards(twoCards)
	n.mu.Lock()
	held := n.cardLeases[cardB] != nil && n.cardStopped["vllm:b"] == laneID
	n.mu.Unlock()
	if !held {
		t.Fatal("the lease and the stopped container were restored")
	}
	if n.generation != 1 {
		t.Fatalf("generation: %d", n.generation)
	}
	// A node with no card holds reports none of the card keys beyond the capability.
	f, _, _, _ := rig(t, nil)
	b, _ := json.Marshal(f.Report())
	for _, k := range []string{"held_cards", "backend_cards", "card_hold_capable"} {
		if strings.Contains(string(b), k) {
			t.Fatalf("an agent with no card source reports %s: %s", k, b)
		}
	}
}

func TestNodeWideHoldAndReleaseAreUnchangedByCardSupport(t *testing.T) {
	c, d, _, _ := cardRig(t)
	r, err := c.Hold(context.Background(), HoldRequest{OperationID: "op-1", Owner: "o"})
	if err != nil || r.State != StateHeld || len(d.stops) != 2 || len(r.HeldCards) != 0 {
		t.Fatalf("node-wide hold: %+v %v %v", r, err, d.stops)
	}
	if _, err := c.Release(context.Background(), ReleaseRequest{OperationID: "op-1", Generation: 1, ResumeNow: true}); err != nil || len(d.starts) != 2 {
		t.Fatalf("node-wide release: %v %v", err, d.starts)
	}
}

// scopeProbe reads like nvidia-smi on a node with `cards` cards: the engines
// the fake docker runs hold 8000 MiB each on their own card (vllm card 0,
// vllm:b card 1, vllm:c card 2), and `foreign` is another program's use per
// card index.
type scopeProbe struct {
	d         *fakeDocker
	cards     int
	foreign   map[int]int
	noPerCard bool
}

const laneC = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
const cardC = "GPU-00000000-0000-0000-0000-00000000000c"

var scopeUUIDs = []string{cardA, cardB, cardC}

func (p *scopeProbe) cgroup(pid int) string {
	switch pid {
	case 100:
		return "0::/system.slice/docker-" + vllmID + ".scope\n"
	case 101:
		return "0::/system.slice/docker-" + laneID + ".scope\n"
	case 102:
		return "0::/system.slice/docker-" + laneC + ".scope\n"
	}
	return "0::/user.slice\n"
}

func (p *scopeProbe) Read(context.Context) Reading {
	used := make([]int, p.cards)
	var apps []ComputeApp
	for _, b := range p.d.ctrs {
		if !b.Running {
			continue
		}
		pid, card := 100, 0
		switch b.ID {
		case laneID:
			pid = 101
		case laneC:
			pid = 102
		}
		for i, u := range scopeUUIDs { // the engine runs on the card its container was started on
			if len(b.Cards) > 0 && b.Cards[0] == u {
				card = i
			}
		}
		apps = append(apps, ComputeApp{PID: pid, UsedMB: 8000, UUID: scopeUUIDs[card]})
		used[card] += 8000
	}
	for i, mb := range p.foreign {
		if mb > 0 {
			apps = append(apps, ComputeApp{PID: 200 + i, UsedMB: mb, UUID: scopeUUIDs[i]})
			used[i] += mb
		}
	}
	r := Reading{Measured: true, TotalMB: p.cards * 16384, Cards: p.cards, Apps: apps, AppsResolved: true}
	for i, u := range used {
		r.UsedMB += u
		if !p.noPerCard {
			r.PerCard = append(r.PerCard, CardMem{Index: i, UsedMB: u, TotalMB: 16384})
		}
	}
	return r
}

func cardsOf(n int) func() ([]hardware.GPUCard, error) {
	return func() ([]hardware.GPUCard, error) {
		var out []hardware.GPUCard
		for i := 0; i < n; i++ {
			out = append(out, hardware.GPUCard{Index: i, UUID: scopeUUIDs[i], Name: "T"})
		}
		return out, nil
	}
}
