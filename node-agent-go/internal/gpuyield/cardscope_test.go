// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package gpuyield

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/noomesh/noomesh/node-agent-go/internal/docker"
)

// scopeRig: n cards (2 or 3); `vllm` is unpinned (card 0), `vllm:b` is on
// card 1 and `vllm:c` on card 2, all running at 8000 MiB on their own card.
func scopeRig(t *testing.T, n int) (*Controller, *fakeDocker, *clock, *scopeProbe) {
	t.Helper()
	c, _, d, clk := rig(t, nil)
	sp := &scopeProbe{d: d, cards: n, foreign: map[int]int{}}
	c.probe = sp
	c.cgroupOf = sp.cgroup
	placed := []Placed{
		{Backend: "vllm", Env: map[string]string{"GPU_MEMORY_UTILIZATION": "0.5"}},
		{Backend: "vllm:b", GPUDevices: []string{cardB}, Env: map[string]string{"GPU_MEMORY_UTILIZATION": "0.5"}},
	}
	d.ctrs = append(d.ctrs, docker.GPUBackend{Backend: "vllm:b", ID: laneID, Name: "noo-vllm-b", Running: true, Cards: []string{cardB}})
	if n > 2 {
		placed = append(placed, Placed{Backend: "vllm:c", GPUDevices: []string{cardC}, Env: map[string]string{"GPU_MEMORY_UTILIZATION": "0.5"}})
		d.ctrs = append(d.ctrs, docker.GPUBackend{Backend: "vllm:c", ID: laneC, Name: "noo-vllm-c", Running: true, Cards: []string{cardC}})
	}
	c.SetPlacements(placed)
	c.SetCards(cardsOf(n))
	c.SetDrainer(&fakeDrainer{inFlight: map[string]int{}})
	c.Tick(context.Background())
	return c, d, clk, sp
}

// ticks runs the loop for d and fails if the node ever left free/shared.
func ticksNeverYielding(t *testing.T, c *Controller, clk *clock, d time.Duration) {
	t.Helper()
	for el := time.Duration(0); el <= d; el += 15 * time.Second {
		c.Tick(context.Background())
		if s := c.Report().State; s != StateFree && s != StateShared {
			t.Fatalf("node state became %s from card operations alone", s)
		}
		clk.advance(15 * time.Second)
	}
}

func TestABorrowerOnALentCardNeverStopsTheEngineOnAnotherCard(t *testing.T) {
	c, d, clk, sp := scopeRig(t, 2)
	hold(t, c, "op-1", cardB)
	sp.foreign[1] = 10000 // the borrower loads the lent card
	ticksNeverYielding(t, c, clk, 5*time.Minute)
	if !reflect.DeepEqual(d.stops, []string{laneID}) {
		t.Fatalf("only the engine stopped for the hold is down: %v", d.stops)
	}
	if c.Holds("vllm") || !c.Holds("vllm:b") {
		t.Fatal("vllm on card 0 is never held; vllm:b stays down")
	}
	if r := c.Report(); r.ForeignMB != 0 || !reflect.DeepEqual(r.PausedBackends, []string{"vllm:b"}) {
		t.Fatalf("foreign use on the lent card is not counted: %+v", r)
	}
}

func TestForeignUseOnAFreeCardStillYieldsWhileAnotherCardIsLent(t *testing.T) {
	c, d, clk, sp := scopeRig(t, 2)
	hold(t, c, "op-1", cardB)
	sp.foreign[0] = 10000
	tickFor(c, clk, 2*time.Minute)
	if c.Report().State != StateYielded || !reflect.DeepEqual(d.stops, []string{laneID, vllmID}) {
		t.Fatalf("pressure on a free card is judged as ever: %v %s", d.stops, c.Report().State)
	}
}

func TestWithoutPerCardFiguresTheAutomaticPolicyIsSuspendedWhileACardIsLent(t *testing.T) {
	c, d, clk, sp := scopeRig(t, 2)
	sp.noPerCard = true
	hold(t, c, "op-1", cardB)
	sp.foreign[1] = 10000
	ticksNeverYielding(t, c, clk, 5*time.Minute)
	if !reflect.DeepEqual(d.stops, []string{laneID}) || c.Holds("vllm") {
		t.Fatalf("the node-wide sum is never judged while a card is lent: %v", d.stops)
	}
}

func TestACardReleasedWithoutNowWaitsOnItsOwnForeignMemory(t *testing.T) {
	c, d, clk, sp := scopeRig(t, 2)
	hold(t, c, "op-1", cardB)
	sp.foreign[1] = 10000
	if _, err := c.Release(context.Background(), ReleaseRequest{Cards: []string{cardB}, OperationID: "op-1", Generation: 1}); err != nil {
		t.Fatal(err)
	}
	ticksNeverYielding(t, c, clk, 5*time.Minute)
	if len(d.starts) != 0 || !c.Holds("vllm:b") || c.Holds("vllm") {
		t.Fatalf("the borrower is still on the card: starts=%v", d.starts)
	}
	if !reflect.DeepEqual(d.stops, []string{laneID}) {
		t.Fatalf("the engine on card 0 was never stopped: %v", d.stops)
	}
	sp.foreign[1] = 0
	ticksNeverYielding(t, c, clk, 3*time.Minute)
	if !reflect.DeepEqual(d.starts, []string{laneID}) || c.Holds("vllm:b") {
		t.Fatalf("the card stayed clear for the window: %v", d.starts)
	}
}

func TestReleasingOneCardWhileAnotherIsLentAndBusyResumesTheFirst(t *testing.T) {
	c, d, clk, sp := scopeRig(t, 3)
	hold(t, c, "op-b", cardB)
	hold(t, c, "op-c", cardC)
	sp.foreign[2] = 10000 // card 2 is lent and busy
	if _, err := c.Release(context.Background(), ReleaseRequest{Cards: []string{cardB}, OperationID: "op-b", Generation: 1}); err != nil {
		t.Fatal(err)
	}
	ticksNeverYielding(t, c, clk, 3*time.Minute)
	if !reflect.DeepEqual(d.starts, []string{laneID}) {
		t.Fatalf("card 1's engine resumes, card 2's does not: %v", d.starts)
	}
	if !c.Holds("vllm:c") || c.Holds("vllm:b") || c.Holds("vllm") {
		t.Fatal("only the engine on the lent card stays down")
	}
}

func TestAnEngineThatUsesNoGPUIsNeverHeldByACardHold(t *testing.T) {
	c, _, _, _ := scopeRig(t, 2)
	c.SetPlacements(append(append([]Placed(nil), c.placed...),
		Placed{Backend: "ollama", Target: "cpu"}, Placed{Backend: "llamacpp", Target: "cpu"}))
	hold(t, c, "op-a", cardA)
	hold(t, c, "op-b", cardB)
	for _, b := range []string{"ollama", "llamacpp"} {
		if c.Holds(b) || c.HeldCardOf(b, nil) != "" || c.HeldCardOf(b, []string{cardA}) != "" {
			t.Fatalf("%s uses no GPU: never held, gated or refused", b)
		}
	}
	r := c.Report()
	if _, ok := r.BackendCards["ollama"]; ok || reflect.DeepEqual(r.PausedBackends, nil) {
		t.Fatalf("the report names GPU engines only: %+v", r)
	}
	for _, b := range r.PausedBackends {
		if b == "ollama" || b == "llamacpp" {
			t.Fatalf("a CPU engine is paused: %v", r.PausedBackends)
		}
	}
}

func TestEnginesWithAllAndCountOneGPUsSitOnTheirCards(t *testing.T) {
	old := llamacppOnGPUHere
	llamacppOnGPUHere = func() bool { return true }
	defer func() { llamacppOnGPUHere = old }()
	c, _, _, _ := scopeRig(t, 2)
	c.SetPlacements([]Placed{
		{Backend: "vllm", Env: map[string]string{}},                       // count 1
		{Backend: "vllm:b", Env: map[string]string{"GPU_COUNT": "2"}},     // count 2
		{Backend: "llamacpp", Target: "gpu"},                              // all
		{Backend: "ollama", Target: "gpu"},                                // all unless the node says a count
		{Backend: "ollama:x", Target: "gpu", GPUDevices: []string{cardB}}, // pinned
		{Backend: "airllm", Target: "cpu"},                                // no GPU
	})
	c.mu.Lock()
	c.labelCards = map[string][]string{}
	c.mu.Unlock()
	cards := func(b string) []string {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.engineCardsLocked(b)
	}
	both := []string{cardA, cardB}
	if !reflect.DeepEqual(cards("vllm"), []string{cardA}) || !reflect.DeepEqual(cards("vllm:b"), both) ||
		!reflect.DeepEqual(cards("llamacpp"), both) || !reflect.DeepEqual(cards("ollama"), both) ||
		!reflect.DeepEqual(cards("ollama:x"), []string{cardB}) || cards("airllm") != nil {
		t.Fatalf("implicit cards: vllm=%v b=%v llamacpp=%v ollama=%v x=%v air=%v", cards("vllm"), cards("vllm:b"), cards("llamacpp"), cards("ollama"), cards("ollama:x"), cards("airllm"))
	}
	t.Setenv("NOO_OLLAMA_GPU_COUNT", "1")
	if !reflect.DeepEqual(cards("ollama"), []string{cardA}) {
		t.Fatalf("a count of 1 is card 0: %v", cards("ollama"))
	}
	// Holding any one card yields the engine on all of them.
	hold(t, c, "op-1", cardB)
	if !c.Holds("llamacpp") || c.Holds("vllm") || c.Holds("ollama") {
		t.Fatal("llamacpp sits on every card; vllm (count 1) and ollama (count 1) on card 0 only")
	}
}

func TestReleasingACardOfAnEngineNoLongerPlacedForgetsItsPause(t *testing.T) {
	c, d, _, _ := scopeRig(t, 2)
	hold(t, c, "op-1", cardB)
	c.SetPlacements([]Placed{{Backend: "vllm", Env: map[string]string{"GPU_MEMORY_UTILIZATION": "0.5"}}}) // vllm:b unplaced
	if _, err := c.Release(context.Background(), ReleaseRequest{Cards: []string{cardB}, OperationID: "op-1", Generation: 1}); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	left := len(c.paused) + len(c.stopped) + len(c.cardStopped) + len(c.cardWait)
	c.mu.Unlock()
	r := c.Report()
	if left != 0 || len(r.PausedBackends) != 0 || len(d.starts) != 0 {
		t.Fatalf("no record of the unplaced engine's pause remains: left=%d %+v", left, r.PausedBackends)
	}
	// Placed again, it starts: nothing holds it.
	c.SetPlacements([]Placed{{Backend: "vllm:b", GPUDevices: []string{cardB}}})
	if c.Holds("vllm:b") {
		t.Fatal("placing it again starts it")
	}
}

func TestAnEngineRePlacedOnAnotherCardIsNotStoppedByALaterRelease(t *testing.T) {
	c, d, _, _ := scopeRig(t, 2)
	hold(t, c, "op-1", cardB)
	// Re-placed pinned to card 0 and running again (a new container).
	d.ctrs[1] = docker.GPUBackend{Backend: "vllm:b", ID: laneID, Name: "noo-vllm-b", Running: true, Cards: []string{cardA}}
	c.SetPlacements([]Placed{{Backend: "vllm", Env: map[string]string{"GPU_MEMORY_UTILIZATION": "0.5"}}, {Backend: "vllm:b", GPUDevices: []string{cardA}, Env: map[string]string{"GPU_MEMORY_UTILIZATION": "0.5"}}})
	c.Tick(context.Background())
	if len(d.stops) != 1 || c.Holds("vllm:b") {
		t.Fatalf("not on a lent card any more, so not stopped again: %v", d.stops)
	}
	if _, err := c.Release(context.Background(), ReleaseRequest{Cards: []string{cardB}, OperationID: "op-1", Generation: 1}); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	waiting := len(c.cardWait) + len(c.cardStopped) + len(c.paused)
	c.mu.Unlock()
	if waiting != 0 || len(d.stops) != 1 || len(d.starts) != 0 || len(c.Report().PausedBackends) != 0 {
		t.Fatalf("the release neither stops nor pauses it: stops=%v starts=%v", d.stops, d.starts)
	}
}

func TestARestartMidHoldKeepsTheHeldEnginesHeldBeforeTheFirstTick(t *testing.T) {
	dir := t.TempDir()
	c, d, clk, _ := scopeRig(t, 2)
	c.path = filepath.Join(dir, "gpu-yield.json")
	hold(t, c, "op-1", cardB)

	// A new agent: nothing but the state file. No card list, no placements, no docker listing yet.
	n := New(ConfigFromEnv(env(nil)), &scopeProbe{d: d, cards: 2, foreign: map[int]int{}}, d, dir)
	n.now = clk.now
	n.cgroupOf = (&scopeProbe{}).cgroup
	if !n.Holds("vllm:b") {
		t.Fatal("the held engine is held before the first reconcile can start it")
	}
	if n.Holds("vllm") {
		t.Fatal("the engine on the free card is not")
	}
	// Then the live lists arrive, and a release resumes it.
	n.SetCards(cardsOf(2))
	n.SetPlacements(c.placed)
	n.Tick(context.Background())
	if !n.Holds("vllm:b") {
		t.Fatal("still held on the live lists")
	}
	if _, err := n.Release(context.Background(), ReleaseRequest{Cards: []string{cardB}, OperationID: "op-1", Generation: 1, ResumeNow: true}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(d.starts, []string{laneID}) || n.Holds("vllm:b") {
		t.Fatalf("a clean resume after the release: %v", d.starts)
	}
}

func TestAStateFileAsTheCurrentAgentWritesItLoads(t *testing.T) {
	dir := t.TempDir()
	// Bytes as dev's saveLocked writes a yielded node: no card keys.
	old := `{"state":"yielded","since":"2026-10-17T12:00:00Z","reason":"foreign GPU use","stopped":{"vllm":"` + vllmID + `"},"paused":["vllm"],"generation":3}`
	if err := os.WriteFile(filepath.Join(dir, "gpu-yield.json"), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	c := New(ConfigFromEnv(env(nil)), &fakeProbe{}, &fakeDocker{}, dir)
	c.SetCards(cardsOf(2))
	if c.state != StateYielded || !c.Holds("vllm") || c.generation != 3 || len(c.cardLeases) != 0 || len(c.cardWait) != 0 {
		t.Fatalf("loaded: %s %d", c.state, c.generation)
	}
	c.mu.Lock()
	c.saveLocked()
	c.mu.Unlock()
	b, _ := os.ReadFile(filepath.Join(dir, "gpu-yield.json"))
	if strings.Contains(string(b), "card_") {
		t.Fatalf("with no card in play the file has no card keys: %s", b)
	}
}

func keysOf(v any) []string {
	b, _ := json.Marshal(v)
	m := map[string]json.RawMessage{}
	_ = json.Unmarshal(b, &m)
	var ks []string
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

func TestALinuxAgentWithACardSourceAndNoHoldsSendsExactlyTwoAdditiveKeys(t *testing.T) {
	plain, _, _, _ := rig(t, nil)
	plain.Tick(context.Background())
	shipped, _, _, _ := scopeRig(t, 2)
	have, base := map[string]bool{}, map[string]bool{}
	for _, k := range keysOf(plain.Report()) {
		base[k] = true
	}
	var extra []string
	for _, k := range keysOf(shipped.Report()) {
		have[k] = true
		if !base[k] {
			extra = append(extra, k)
		}
	}
	for k := range base {
		if !have[k] {
			t.Fatalf("a key an older gateway reads is gone: %s", k)
		}
	}
	if !reflect.DeepEqual(extra, []string{"backend_cards", "card_hold_capable"}) {
		t.Fatalf("the additive keys with no holds: %v", extra)
	}
	r := shipped.Report()
	if len(r.HeldCards) != 0 || len(r.PausedBackends) != 0 || r.State != StateFree {
		t.Fatalf("no hold is reported: %+v", r)
	}
}

func TestAHeldCardThatLeftTheNodeCanStillBeReleasedByItsUUID(t *testing.T) {
	c, d, _, _ := scopeRig(t, 2)
	hold(t, c, "op-1", cardB)
	c.SetCards(cardsOf(1)) // card B is gone from the node's list
	if _, err := c.Hold(context.Background(), HoldRequest{OperationID: "op-2", Cards: []string{cardB}}); err == nil {
		t.Fatal("a hold still names cards on the node")
	}
	r, err := c.Release(context.Background(), ReleaseRequest{Cards: []string{cardB}, OperationID: "op-1", Generation: 1, ResumeNow: true})
	if err != nil || len(r.HeldCards) != 0 || !reflect.DeepEqual(d.starts, []string{laneID}) {
		t.Fatalf("released by UUID: %+v %v %v", r.HeldCards, err, d.starts)
	}
}
