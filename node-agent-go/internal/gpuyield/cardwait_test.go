// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package gpuyield

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/noomesh/noomesh/node-agent-go/internal/docker"
)

// releaseB hands card B back without --now: its engine goes into the wait.
func releaseB(t *testing.T, c *Controller, op string, gen uint64) {
	t.Helper()
	if _, err := c.Release(context.Background(), ReleaseRequest{Cards: []string{cardB}, OperationID: op, Generation: gen}); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cardWait["vllm:b"] == "" {
		t.Fatalf("the released card's engine waits: %v", c.cardWait)
	}
}

func nothingInPlay(t *testing.T, c *Controller) {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.cardWait) != 0 || len(c.cardLeases) != 0 || c.excludedCardsLocked() != nil {
		t.Fatalf("no card lease and no wait must be left: wait=%v leases=%d", c.cardWait, len(c.cardLeases))
	}
}

func TestAWaitingEngineThatIsNoLongerPlacedIsForgotten(t *testing.T) {
	dir := t.TempDir()
	c, d, clk, _ := scopeRig(t, 2)
	c.path = filepath.Join(dir, "gpu-yield.json")
	hold(t, c, "op-1", cardB)
	releaseB(t, c, "op-1", 1)
	// Unplaced (or set to stopped) while it waited.
	c.SetPlacements([]Placed{{Backend: "vllm", Env: map[string]string{"GPU_MEMORY_UTILIZATION": "0.5"}}})
	ticksNeverYielding(t, c, clk, 20*time.Second)
	nothingInPlay(t, c)
	c.mu.Lock()
	left := len(c.paused) + len(c.stopped) + len(c.cardStopped)
	c.mu.Unlock()
	if len(d.starts) != 0 || left != 0 {
		t.Fatalf("an unplaced engine is not started and leaves no pause behind: %v %d", d.starts, left)
	}
	b, _ := os.ReadFile(c.path)
	if strings.Contains(string(b), "card_") {
		t.Fatalf("nothing stays in the state file: %s", b)
	}
}

func TestAnEngineWaitingOnACardLentAgainGoesBackUnderThatHold(t *testing.T) {
	c, d, clk, _ := scopeRig(t, 2)
	hold(t, c, "op-1", cardB)
	releaseB(t, c, "op-1", 1)
	r := hold(t, c, "op-2", cardB)
	gen := r.HeldCards[0].Generation
	ticksNeverYielding(t, c, clk, 5*time.Minute)
	if len(d.starts) != 0 || !c.Holds("vllm:b") {
		t.Fatalf("a lent card's engine is never started by the wait: %v", d.starts)
	}
	c.mu.Lock()
	waiting, under := len(c.cardWait), c.cardStopped["vllm:b"]
	c.mu.Unlock()
	if waiting != 0 || under == "" {
		t.Fatalf("it is back under the hold: wait=%d under=%q", waiting, under)
	}
	if _, err := c.Release(context.Background(), ReleaseRequest{Cards: []string{cardB}, OperationID: "op-2", Generation: gen, ResumeNow: true}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(d.starts, []string{laneID}) {
		t.Fatalf("it resumes when that hold ends: %v", d.starts)
	}
	nothingInPlay(t, c)
}

func TestAWaitResumesOnTheNodeReadingWhenTheCardsCannotBeReadOneByOne(t *testing.T) {
	c, d, clk, sp := scopeRig(t, 2)
	hold(t, c, "op-1", cardB)
	releaseB(t, c, "op-1", 1)
	sp.noPerCard = true
	ticksNeverYielding(t, c, clk, 5*time.Minute)
	if !reflect.DeepEqual(d.starts, []string{laneID}) {
		t.Fatalf("the ordinary resume window on the whole node: %v", d.starts)
	}
	nothingInPlay(t, c)
	// With foreign use on the node the wait holds, as a node without card support does.
	hold(t, c, "op-3", cardB)
	r := c.Report()
	releaseB(t, c, "op-3", r.HeldCards[0].Generation)
	sp.foreign[1] = 10000
	n := len(d.starts)
	ticksNeverYielding(t, c, clk, 3*time.Minute)
	if len(d.starts) != n {
		t.Fatalf("foreign use on the node keeps it waiting: %v", d.starts)
	}
	sp.foreign[1] = 0
	ticksNeverYielding(t, c, clk, 5*time.Minute)
	if len(d.starts) != n+1 {
		t.Fatalf("then it resumes: %v", d.starts)
	}
	nothingInPlay(t, c)
}

func TestAWaitSurvivesARestartAndStillEnds(t *testing.T) {
	dir := t.TempDir()
	c, d, clk, _ := scopeRig(t, 2)
	c.path = filepath.Join(dir, "gpu-yield.json")
	hold(t, c, "op-1", cardB)
	releaseB(t, c, "op-1", 1)

	n := New(ConfigFromEnv(env(nil)), &scopeProbe{d: d, cards: 2, foreign: map[int]int{}}, d, dir)
	n.now = clk.now
	n.cgroupOf = (&scopeProbe{}).cgroup
	if !n.Holds("vllm:b") || n.Holds("vllm") {
		t.Fatal("the waiting engine is held before the first tick, the other is not")
	}
	n.SetCards(cardsOf(2))
	n.SetPlacements(c.placed)
	n.SetDrainer(&fakeDrainer{inFlight: map[string]int{}})
	n.probe = &scopeProbe{d: d, cards: 2, foreign: map[int]int{}}
	ticksNeverYielding(t, n, clk, 5*time.Minute)
	if !reflect.DeepEqual(d.starts, []string{laneID}) {
		t.Fatalf("it resumed after the restart: %v", d.starts)
	}
	nothingInPlay(t, n)
}

// timeoutProbe answers like scopeProbe until down is set, then misses its deadline.
type timeoutProbe struct {
	*scopeProbe
	down bool
}

func (p *timeoutProbe) Read(ctx context.Context) Reading {
	if p.down {
		return Reading{Unmeasured: UnmeasuredProbeTimeout}
	}
	return p.scopeProbe.Read(ctx)
}

func TestAProbeTimeoutDoesNotPauseEnginesOffTheLentCard(t *testing.T) {
	c, d, clk, sp := scopeRig(t, 2)
	tp := &timeoutProbe{scopeProbe: sp}
	c.probe = tp
	hold(t, c, "op-1", cardB)
	tp.down = true
	ticksNeverYielding(t, c, clk, 10*time.Minute)
	if !reflect.DeepEqual(d.stops, []string{laneID}) || c.Holds("vllm") {
		t.Fatalf("only the engine stopped for the hold is down: %v", d.stops)
	}
}

func TestAProbeTimeoutWithNoCardLentYieldsAsEver(t *testing.T) {
	c, d, clk, sp := scopeRig(t, 2)
	tp := &timeoutProbe{scopeProbe: sp}
	c.probe = tp
	tp.down = true
	tickFor(c, clk, 10*time.Minute)
	if c.Report().State != StateYielded || len(d.stops) != 2 {
		t.Fatalf("a stalled probe with no card lent is pressure: %s %v", c.Report().State, d.stops)
	}
}

// ── the probe's commands ──

type smiScript struct {
	mu   sync.Mutex
	argv []string
	apps func(args []string) (string, error)
}

func (s *smiScript) run(args ...string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	q := ""
	if len(args) > 0 {
		q = strings.TrimPrefix(args[0], "--query-")
	}
	s.argv = append(s.argv, q)
	if strings.HasPrefix(q, "gpu=") {
		return "9000, 16384\n8000, 16384\n", nil
	}
	return s.apps(args)
}

func (s *smiScript) take() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.argv
	s.argv = nil
	return a
}

const (
	qGPU  = "gpu=memory.used,memory.total"
	qApps = "compute-apps=pid,used_memory"
	qUUID = "compute-apps=pid,used_memory,gpu_uuid"
)

func TestTheProbeOfANodeWithNoCardLentRunsExactlyTheNodeWideCommands(t *testing.T) {
	s := &smiScript{apps: func([]string) (string, error) { return "100, 8000\n", nil }}
	p := &SMIProbe{run: s.run, goos: "linux"}
	for i := 0; i < 3; i++ {
		r := p.Read(context.Background())
		if !r.Measured || len(r.Apps) != 1 || r.Apps[0].UUID != "" {
			t.Fatalf("reading: %+v", r)
		}
		if got := s.take(); !reflect.DeepEqual(got, []string{qGPU, qApps}) {
			t.Fatalf("a node with no card lent runs the node-wide commands only: %v", got)
		}
	}
}

func TestAPerCardProbeNeverRetriesAfterATimeout(t *testing.T) {
	s := &smiScript{apps: func([]string) (string, error) {
		return "", fmt.Errorf("nvidia-smi: %w", context.DeadlineExceeded)
	}}
	p := &SMIProbe{run: s.run, goos: "linux"}
	p.SetPerCard(true)
	r := p.Read(context.Background())
	if got := s.take(); !reflect.DeepEqual(got, []string{qGPU, qUUID}) {
		t.Fatalf("no fallback after a deadline miss: %v", got)
	}
	if !r.Measured || r.Apps != nil || r.AppsResolved {
		t.Fatalf("what the node-wide probe returns for an apps timeout: %+v", r)
	}
	if p.noUUID.Load() {
		t.Fatal("a timeout is not a rejection of the column")
	}
	s.take()
	p.Read(context.Background())
	if got := s.take(); !reflect.DeepEqual(got, []string{qGPU, qUUID}) {
		t.Fatalf("the column is still asked for: %v", got)
	}
}

func TestARejectedCardColumnIsRememberedForTheProcess(t *testing.T) {
	for name, apps := range map[string]func(args []string) (string, error){
		"non-zero exit": func(args []string) (string, error) {
			if strings.Contains(args[0], "gpu_uuid") {
				return "", errors.New("exit status 2")
			}
			return "100, 8000\n", nil
		},
		"zero exit, wrong columns": func(args []string) (string, error) { return "100, 8000\n", nil },
	} {
		t.Run(name, func(t *testing.T) {
			s := &smiScript{apps: apps}
			p := &SMIProbe{run: s.run, goos: "linux"}
			p.SetPerCard(true)
			r := p.Read(context.Background())
			if got := s.take(); !reflect.DeepEqual(got, []string{qGPU, qUUID, qApps}) {
				t.Fatalf("asked again without the column, once: %v", got)
			}
			if len(r.Apps) != 1 {
				t.Fatalf("the old form's answer is used: %+v", r)
			}
			p.Read(context.Background())
			if got := s.take(); !reflect.DeepEqual(got, []string{qGPU, qApps}) {
				t.Fatalf("remembered: no third process per tick: %v", got)
			}
		})
	}
}

func TestARejectedCardColumnIsNotRetriedWhenNoQueryFitsTheDeadline(t *testing.T) {
	s := &smiScript{apps: func([]string) (string, error) { return "", errors.New("exit status 2") }}
	p := &SMIProbe{run: s.run, goos: "linux"}
	p.SetPerCard(true)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	r := p.Read(ctx)
	if got := s.take(); !reflect.DeepEqual(got, []string{qGPU, qUUID}) {
		t.Fatalf("the probe stays inside its deadline: %v", got)
	}
	if !r.Measured || r.Apps != nil {
		t.Fatalf("%+v", r)
	}
	if !p.noUUID.Load() {
		t.Fatal("still remembered for the next tick")
	}
}

// A node with no card lent: the same commands, decisions and state writes as
// without card support, tick by tick, through a yield and a resume.
func TestANodeWithNoCardLentRunsTheNodeWideCommandsThroughAYieldAndResume(t *testing.T) {
	dir := t.TempDir()
	foreign := 0
	s := &smiScript{}
	s.apps = func([]string) (string, error) {
		out := "100, 8000\n"
		if foreign > 0 {
			out += fmt.Sprintf("200, %d\n", foreign)
		}
		return out, nil
	}
	smi := &SMIProbe{run: func(args ...string) (string, error) {
		if strings.HasPrefix(strings.TrimPrefix(args[0], "--query-"), "gpu=") {
			s.mu.Lock()
			s.argv = append(s.argv, qGPU)
			s.mu.Unlock()
			return fmt.Sprintf("%d, 16384\n", 8000+foreign), nil
		}
		return s.run(args...)
	}, goos: "linux"}
	c, _, d, clk := rig(t, nil)
	c.path = filepath.Join(dir, "gpu-yield.json")
	c.probe = smi
	// The shipped configuration: a card source is installed (the beat's cache,
	// which never spawns a process).
	c.SetCards(cardsOf(2))
	want := []string{qGPU, qApps}
	tick := func(label string) {
		t.Helper()
		c.Tick(context.Background())
		if got := s.take(); !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: the commands of one tick = %v, want %v", label, got, want)
		}
		clk.advance(15 * time.Second)
	}
	for i := 0; i < 3; i++ {
		tick("free")
	}
	foreign = 6000
	for i := 0; i < 8 && c.Report().State != StateYielded; i++ {
		tick("foreign use")
	}
	if c.Report().State != StateYielded || !reflect.DeepEqual(d.stops, []string{vllmID}) {
		t.Fatalf("yielded as ever: %s %v", c.Report().State, d.stops)
	}
	b, _ := os.ReadFile(c.path)
	if strings.Contains(string(b), "card_") || !strings.Contains(string(b), `"state":"yielded"`) {
		t.Fatalf("the state file is the node-wide one: %s", b)
	}
	foreign = 0
	for i := 0; i < 20 && c.Report().State == StateYielded; i++ {
		tick("clearing")
	}
	if c.Report().State == StateYielded || !reflect.DeepEqual(d.starts, []string{vllmID}) {
		t.Fatalf("resumed as ever: %s %v", c.Report().State, d.starts)
	}
	b, _ = os.ReadFile(c.path)
	if strings.Contains(string(b), "card_") {
		t.Fatalf("%s", b)
	}
	_ = docker.GPUBackend{}
}
