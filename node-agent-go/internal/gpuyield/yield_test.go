// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package gpuyield

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/noomesh/noomesh/node-agent-go/internal/docker"
)

// ── fakes ──

type fakeProbe struct{ r Reading }

func (f *fakeProbe) Read(context.Context) Reading { return f.r }

type fakeDocker struct {
	owned    []docker.NoomeshContainer // extra noomesh containers (stack, orphans)
	ownedErr error
	ctrs     []docker.GPUBackend
	stops    []string
	starts   []string
	listErr  error
}

func (f *fakeDocker) GPUBackendContainers(context.Context) ([]docker.GPUBackend, error) {
	return append([]docker.GPUBackend(nil), f.ctrs...), f.listErr
}

func (f *fakeDocker) NoomeshContainers(context.Context) ([]docker.NoomeshContainer, error) {
	if f.ownedErr != nil {
		return nil, f.ownedErr
	}
	out := append([]docker.NoomeshContainer(nil), f.owned...)
	have := map[string]bool{}
	for _, o := range out {
		have[o.ID] = true
	}
	for _, b := range f.ctrs {
		if have[b.ID] {
			continue
		}
		out = append(out, docker.NoomeshContainer{ID: b.ID, Name: b.Name, Running: b.Running, GPU: true})
	}
	return out, nil
}

func (f *fakeDocker) StopContainerGraceful(_ context.Context, id string, _ int) error {
	f.stops = append(f.stops, id)
	for i := range f.ctrs {
		if f.ctrs[i].ID == id {
			f.ctrs[i].Running = false
		}
	}
	return nil
}

func (f *fakeDocker) StartContainer(_ context.Context, id string) error {
	f.starts = append(f.starts, id)
	for i := range f.ctrs {
		if f.ctrs[i].ID == id {
			f.ctrs[i].Running = true
			return nil
		}
	}
	return errors.New("no such container")
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time          { return c.t }
func (c *clock) advance(d time.Duration) { c.t = c.t.Add(d) }
func env(kv map[string]string) func(string) string {
	return func(k string) string { return kv[k] }
}

const vllmID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

// rig: a 16 GiB GPU, vLLM placed at 0.5 (8 GiB) and running.
func rig(t *testing.T, cfgEnv map[string]string) (*Controller, *fakeProbe, *fakeDocker, *clock) {
	t.Helper()
	p := &fakeProbe{}
	d := &fakeDocker{ctrs: []docker.GPUBackend{{Backend: "vllm", ID: vllmID, Name: "noo-vllm", Running: true}}}
	clk := &clock{t: time.Date(2026, 10, 17, 12, 0, 0, 0, time.UTC)}
	c := New(ConfigFromEnv(env(cfgEnv)), p, d, "")
	c.now = clk.now
	c.since = clk.now()
	c.cgroupOf = func(pid int) string {
		if pid == 100 {
			return "0::/system.slice/docker-" + vllmID + ".scope\n"
		}
		return "0::/user.slice\n"
	}
	c.SetPlacements([]Placed{{Backend: "vllm", Env: map[string]string{"GPU_MEMORY_UTILIZATION": "0.5"}}})
	return c, p, d, clk
}

// PID-resolvable reading: vLLM (pid 100) holds ourMB, a foreign pid holds foreignMB.
func pidReading(ourMB, foreignMB int) Reading {
	apps := []ComputeApp{}
	if ourMB > 0 {
		apps = append(apps, ComputeApp{PID: 100, UsedMB: ourMB})
	}
	if foreignMB > 0 {
		apps = append(apps, ComputeApp{PID: 200, UsedMB: foreignMB})
	}
	return Reading{Measured: true, TotalMB: 16384, UsedMB: ourMB + foreignMB, Apps: apps, AppsResolved: true}
}

func tickFor(c *Controller, clk *clock, d time.Duration) {
	for el := time.Duration(0); el <= d; el += 15 * time.Second {
		c.Tick(context.Background())
		clk.advance(15 * time.Second)
	}
}

// ── tests ──

func TestForeignOverThresholdPausesAfterSixtySeconds(t *testing.T) {
	c, p, d, clk := rig(t, nil)
	p.r = pidReading(8000, 3000) // foreign 3000 MB > 2048 default
	c.Tick(context.Background())
	if got := c.Report(); got.State != StateShared || got.Method != MethodSMI || got.ForeignMB != 3000 {
		t.Fatalf("first tick: want shared/nvidia-smi/3000, got %+v", got)
	}
	if !c.Holds("vllm") {
		t.Fatal("pressure pending: reconcile must already hold off starting vllm")
	}
	clk.advance(45 * time.Second)
	c.Tick(context.Background())
	if len(d.stops) != 0 {
		t.Fatalf("paused before 60 s: %v", d.stops)
	}
	clk.advance(15 * time.Second)
	c.Tick(context.Background())
	if len(d.stops) != 1 || d.stops[0] != vllmID {
		t.Fatalf("want vllm stopped at 60 s, stops=%v", d.stops)
	}
	r := c.Report()
	if r.State != StateYielded || len(r.PausedBackends) != 1 || r.PausedBackends[0] != "vllm" {
		t.Fatalf("want yielded with vllm paused, got %+v", r)
	}
	if !strings.Contains(r.Reason, "foreign") {
		t.Fatalf("reason should name the foreign use: %q", r.Reason)
	}
}

func TestShortSpikeDoesNotPause(t *testing.T) {
	c, p, d, clk := rig(t, nil)
	p.r = pidReading(8000, 3000)
	tickFor(c, clk, 30*time.Second)
	p.r = pidReading(8000, 100)
	tickFor(c, clk, 120*time.Second)
	if len(d.stops) != 0 {
		t.Fatalf("a 30 s spike must not pause: %v", d.stops)
	}
	if c.Holds("vllm") {
		t.Fatal("pressure over: no hold")
	}
}

func TestPausedBackendIsNotRestartedWhileForeignWorkRuns(t *testing.T) {
	c, p, d, clk := rig(t, nil)
	p.r = pidReading(8000, 11000)
	tickFor(c, clk, 60*time.Second)
	if c.Report().State != StateYielded {
		t.Fatal("setup: expected yielded")
	}
	// vLLM is down; the foreign 11 GB stays.
	p.r = pidReading(0, 11000)
	tickFor(c, clk, 10*time.Minute)
	if len(d.starts) != 0 {
		t.Fatalf("restarted a paused backend while the GPU is busy: %v", d.starts)
	}
	if !c.Holds("vllm") {
		t.Fatal("reconcile must respect the pause")
	}
	if c.Holds("ollama") {
		t.Fatal("a non-GPU backend is never held")
	}
}

func TestResumesAfterGPUFreeForResumeWindow(t *testing.T) {
	c, p, d, clk := rig(t, nil)
	p.r = pidReading(8000, 11000)
	tickFor(c, clk, 60*time.Second)
	nudged := make(chan struct{}, 1)
	c.OnResume(func() { nudged <- struct{}{} })
	// pai-voice disabled: drains to ~113 MiB residue — counts as free.
	p.r = pidReading(0, 113)
	c.Tick(context.Background())
	clk.advance(105 * time.Second)
	c.Tick(context.Background())
	if len(d.starts) != 0 {
		t.Fatalf("resumed before 120 s: %v", d.starts)
	}
	clk.advance(15 * time.Second)
	c.Tick(context.Background())
	if len(d.starts) != 1 || d.starts[0] != vllmID {
		t.Fatalf("want vllm restarted after 120 s clear, starts=%v", d.starts)
	}
	r := c.Report()
	if r.State != StateFree || len(r.PausedBackends) != 0 || c.Holds("vllm") {
		t.Fatalf("want free and unpaused, got %+v", r)
	}
	select {
	case <-nudged:
	case <-time.After(time.Second):
		t.Fatal("resume must nudge the reconciler")
	}
}

func TestClearWindowResetsOnRelapse(t *testing.T) {
	c, p, d, clk := rig(t, nil)
	p.r = pidReading(8000, 11000)
	tickFor(c, clk, 60*time.Second)
	p.r = pidReading(0, 100)
	tickFor(c, clk, 90*time.Second)
	p.r = pidReading(0, 11000) // back
	c.Tick(context.Background())
	p.r = pidReading(0, 100)
	tickFor(c, clk, 90*time.Second)
	if len(d.starts) != 0 {
		t.Fatalf("hysteresis must restart its window on relapse: %v", d.starts)
	}
}

func TestNeedExceedsAvailablePauses(t *testing.T) {
	// Foreign 1.5 GB is under the threshold, but vLLM at 0.95 needs
	// 15.2 GB of a 16 GB card: it cannot fit beside it.
	c, p, d, clk := rig(t, nil)
	c.SetPlacements([]Placed{{Backend: "vllm", Env: map[string]string{"GPU_MEMORY_UTILIZATION": "0.95"}}})
	p.r = pidReading(0, 1500)
	d.ctrs[0].Running = false
	tickFor(c, clk, 60*time.Second)
	r := c.Report()
	if r.State != StateYielded || !strings.Contains(r.Reason, "need") {
		t.Fatalf("want yielded for need > available, got %+v", r)
	}
}

func TestYieldOffNeverPauses(t *testing.T) {
	c, p, d, clk := rig(t, map[string]string{"NOO_GPU_YIELD": "off"})
	p.r = pidReading(8000, 12000)
	tickFor(c, clk, 10*time.Minute)
	if len(d.stops) != 0 || c.Holds("vllm") {
		t.Fatalf("NOO_GPU_YIELD=off must never pause: stops=%v", d.stops)
	}
	if r := c.Report(); r.Policy != "off" || r.State != StateShared {
		t.Fatalf("want policy off, state shared: %+v", r)
	}
}

func TestWSLNotFoundPIDsFallBackToMemoryAccounting(t *testing.T) {
	apps, resolved := parseComputeApps("[Not Found], [N/A]\n[Not Found], [N/A]\n")
	if resolved || len(apps) != 0 {
		t.Fatalf("[Not Found] rows must not resolve: %v %v", apps, resolved)
	}
	c, p, d, clk := rig(t, nil)
	// vLLM placed at 0.5 → expected 8192 MB; used 8192+11000.
	p.r = Reading{Measured: true, TotalMB: 16384, UsedMB: 8192 + 11000, AppsResolved: false}
	c.Tick(context.Background())
	r := c.Report()
	if r.Method != MethodAccounting || r.ForeignMB != 11000 {
		t.Fatalf("want memory-accounting with foreign 11000, got %+v", r)
	}
	tickFor(c, clk, 60*time.Second)
	if len(d.stops) != 1 {
		t.Fatalf("accounting must still yield: %v", d.stops)
	}
	// Yielded: nothing of ours runs, so all used memory is foreign.
	p.r = Reading{Measured: true, TotalMB: 16384, UsedMB: 11000}
	c.Tick(context.Background())
	if r := c.Report(); r.ForeignMB != 11000 || r.Method != MethodAccounting {
		t.Fatalf("yielded accounting: %+v", r)
	}
}

func TestEmptyPIDListWhileOurBackendRunsIsNotBelieved(t *testing.T) {
	// A driver that lists no compute apps although vLLM is running cannot
	// see container PIDs; believing it would call vLLM's own memory foreign.
	c, p, _, _ := rig(t, nil)
	p.r = Reading{Measured: true, TotalMB: 16384, UsedMB: 8192, AppsResolved: true}
	c.Tick(context.Background())
	if r := c.Report(); r.Method != MethodAccounting || r.ForeignMB != 0 {
		t.Fatalf("want accounting, foreign 0: %+v", r)
	}
}

func TestMacIsNotMeasuredAndNeverPauses(t *testing.T) {
	probe := &SMIProbe{goos: "darwin", run: func(...string) (string, error) {
		t.Fatal("nvidia-smi must not run on darwin")
		return "", nil
	}}
	if probe.Read(context.Background()).Measured {
		t.Fatal("darwin must be not-measured")
	}
	d := &fakeDocker{}
	c := New(ConfigFromEnv(env(nil)), probe, d, "")
	for i := 0; i < 20; i++ {
		c.Tick(context.Background())
	}
	r := c.Report()
	if r.Method != MethodNotMeasured || r.State != StateFree || len(d.stops) != 0 {
		t.Fatalf("mac: %+v stops=%v", r, d.stops)
	}
}

func TestNoNvidiaSMIIsNotMeasured(t *testing.T) {
	probe := &SMIProbe{goos: "linux", run: func(...string) (string, error) { return "", errors.New("exec: not found") }}
	if probe.Read(context.Background()).Measured {
		t.Fatal("missing nvidia-smi must be not-measured")
	}
}

func TestSMIProbeParses(t *testing.T) {
	probe := &SMIProbe{goos: "linux", run: func(args ...string) (string, error) {
		if strings.HasPrefix(args[0], "--query-gpu") {
			return "11520, 16376\n", nil
		}
		return "4242, 11264\n", nil
	}}
	r := probe.Read(context.Background())
	if !r.Measured || r.UsedMB != 11520 || r.TotalMB != 16376 || !r.AppsResolved || len(r.Apps) != 1 || r.Apps[0].PID != 4242 {
		t.Fatalf("parse: %+v", r)
	}
}

func TestOperatorHoldPausesNowAndNeverAutoResumes(t *testing.T) {
	c, p, d, clk := rig(t, nil)
	p.r = pidReading(8000, 0)
	c.Tick(context.Background())
	r, _ := c.Hold(context.Background(), HoldRequest{Reason: "voice", OperationID: "op-1"})
	if r.State != StateHeld || r.Reason != "voice" || len(d.stops) != 1 {
		t.Fatalf("hold must pause at once: %+v stops=%v", r, d.stops)
	}
	// GPU entirely free for an hour: still held.
	p.r = pidReading(0, 0)
	tickFor(c, clk, time.Hour)
	if len(d.starts) != 0 || c.Report().State != StateHeld || !c.Holds("vllm") {
		t.Fatalf("a hold must never auto-resume: starts=%v state=%s", d.starts, c.Report().State)
	}
}

func TestReleaseThenResumeWhenFree(t *testing.T) {
	c, p, d, clk := rig(t, nil)
	p.r = pidReading(8000, 0)
	c.Tick(context.Background())
	c.Hold(context.Background(), HoldRequest{Reason: "voice", OperationID: "op-1"})
	// pai-voice enabled: 11 GiB foreign.
	p.r = pidReading(0, 11264)
	tickFor(c, clk, 5*time.Minute)
	if r, _ := c.Release(context.Background(), ReleaseRequest{OperationID: "op-1", Generation: 1}); r.State != StateYielded {
		t.Fatalf("release with the GPU busy → yielded (automatic policy): %+v", r)
	}
	tickFor(c, clk, 5*time.Minute)
	if len(d.starts) != 0 {
		t.Fatalf("released but GPU still busy: must not resume: %v", d.starts)
	}
	// pai-voice disabled → 113 MiB residue.
	p.r = pidReading(0, 113)
	tickFor(c, clk, 2*time.Minute)
	if len(d.starts) != 1 || c.Report().State != StateFree {
		t.Fatalf("want resume after release + 120 s free: starts=%v %+v", d.starts, c.Report())
	}
}

func TestHoldSurvivesAgentRestart(t *testing.T) {
	dir := t.TempDir()
	p := &fakeProbe{r: pidReading(8000, 0)}
	d := &fakeDocker{ctrs: []docker.GPUBackend{{Backend: "vllm", ID: vllmID, Running: true}}}
	c := New(ConfigFromEnv(env(nil)), p, d, dir)
	c.Hold(context.Background(), HoldRequest{Reason: "voice", OperationID: "op-1"})
	c2 := New(ConfigFromEnv(env(nil)), p, d, dir)
	if r := c2.Report(); r.State != StateHeld || r.Reason != "voice" || !c2.Holds("vllm") {
		t.Fatalf("hold lost across restart: %+v", r)
	}
}

func TestResumeSkipsBackendNoLongerPlaced(t *testing.T) {
	c, p, d, clk := rig(t, nil)
	p.r = pidReading(8000, 11000)
	tickFor(c, clk, 60*time.Second)
	c.SetPlacements(nil) // unplaced while paused
	p.r = pidReading(0, 0)
	tickFor(c, clk, 3*time.Minute)
	if len(d.starts) != 0 {
		t.Fatalf("an unplaced backend must stay down: %v", d.starts)
	}
}

func TestReportJSONShape(t *testing.T) {
	c, p, _, _ := rig(t, nil)
	p.r = pidReading(8000, 3000)
	c.Tick(context.Background())
	b, _ := json.Marshal(c.Report())
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	for _, k := range []string{"state", "foreign_mb", "total_mb", "free_mb", "method", "since", "paused_backends"} {
		if _, ok := m[k]; !ok {
			t.Errorf("gpu_contention lacks %q: %s", k, b)
		}
	}
	if fmt.Sprint(m["paused_backends"]) != "[]" {
		t.Errorf("paused_backends must be [] (never null) when nothing is paused: %s", b)
	}
}

func TestConfigFromEnv(t *testing.T) {
	c := ConfigFromEnv(env(map[string]string{"NOO_GPU_YIELD_FOREIGN_MB": "4096", "NOO_GPU_RESUME_AFTER_S": "300"}))
	if !c.Enabled || c.ForeignMB != 4096 || c.ResumeAfter != 300*time.Second || c.YieldAfter != 60*time.Second {
		t.Fatalf("%+v", c)
	}
}

func TestPausedBackendFoundRunningIsStoppedAgain(t *testing.T) {
	c, p, d, clk := rig(t, nil)
	p.r = pidReading(8000, 0)
	c.Tick(context.Background())
	c.Hold(context.Background(), HoldRequest{Reason: "voice", OperationID: "op-1"})
	d.ctrs[0].Running = true // a manual start, or a stop that did not take
	clk.advance(15 * time.Second)
	c.Tick(context.Background())
	if len(d.stops) != 2 || d.ctrs[0].Running {
		t.Fatalf("a paused backend running again must be stopped again: stops=%v", d.stops)
	}
}

func TestUnmeasuredCauses(t *testing.T) {
	notFound := &exec.Error{Name: "nvidia-smi", Err: exec.ErrNotFound}
	pathErr := &fs.PathError{Op: "fork/exec", Path: "/usr/bin/nvidia-smi", Err: fs.ErrNotExist}
	long := strings.Repeat("x", 300)
	cases := []struct {
		name, goos, out string
		err             error
		want            string
		detail          string
	}{
		{"darwin", "darwin", "", nil, UnmeasuredUnifiedMemory, ""},
		{"not found", "linux", "", notFound, UnmeasuredNoNvidia, ""},
		{"path not exist", "linux", "", pathErr, UnmeasuredNoNvidia, ""},
		{"timeout", "linux", "", fmt.Errorf("nvidia-smi: %w", context.DeadlineExceeded), UnmeasuredProbeTimeout, ""},
		{"stuck", "linux", "", fmt.Errorf("x: %w: %w", errors.New("stuck"), context.DeadlineExceeded), UnmeasuredProbeTimeout, ""},
		{"exit error", "linux", "", errors.New("exit status 9"), UnmeasuredDriverLost, "exit status 9"},
		{"exit error stderr", "linux", "", &exec.ExitError{Stderr: []byte("GPU has fallen off the bus.\nsecond")}, UnmeasuredDriverLost, "GPU has fallen off the bus."},
		{"unparseable", "linux", "garbage", nil, UnmeasuredDriverLost, "garbage"},
		{"empty output", "linux", "", nil, UnmeasuredDriverLost, "no output"},
		{"unknown error at exit 0", "linux", "Unable to determine the device handle for GPU0: Unknown Error\n", nil, UnmeasuredDriverLost, "Unable to determine the device handle for GPU0: Unknown Error"},
		{"unknown error with numbers", "linux", "UNKNOWN ERROR, 100\n", nil, UnmeasuredDriverLost, "UNKNOWN ERROR, 100"},
		{"long detail capped", "linux", long, nil, UnmeasuredDriverLost, long[:120]},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			probe := &SMIProbe{goos: tc.goos, run: func(...string) (string, error) { return tc.out, tc.err }}
			r := probe.Read(context.Background())
			if r.Measured || r.Unmeasured != tc.want || r.UnmeasuredDetail != tc.detail {
				t.Fatalf("got %+v want %s/%q", r, tc.want, tc.detail)
			}
		})
	}
}

func TestUnmeasuredReportedAndClearedOnMeasured(t *testing.T) {
	c, p, _, _ := rig(t, nil)
	p.r = Reading{Unmeasured: UnmeasuredDriverLost, UnmeasuredDetail: "Unknown Error"}
	c.Tick(context.Background())
	r := c.Report()
	if r.Method != MethodNotMeasured || r.Unmeasured != UnmeasuredDriverLost || r.UnmeasuredDetail != "Unknown Error" {
		t.Fatalf("driver-lost not reported: %+v", r)
	}
	b, _ := json.Marshal(r)
	if !strings.Contains(string(b), `"unmeasured":"driver-lost"`) {
		t.Fatalf("json: %s", b)
	}
	p.r = pidReading(0, 0)
	c.Tick(context.Background())
	r = c.Report()
	if r.Unmeasured != "" || r.UnmeasuredDetail != "" {
		t.Fatalf("cause must clear on a measured reading: %+v", r)
	}
	b, _ = json.Marshal(r)
	if strings.Contains(string(b), "unmeasured") {
		t.Fatalf("omitempty: %s", b)
	}
}

// ── the "shared" floor (speed review 2026-11-11) ──

// node-a's live heartbeat on 2026-11-11: the WSL/Windows desktop compositor
// holds 316 MiB of a 16 GiB card beside noomesh's 14745 MiB. That is
// residue, not a competing workload: the node must read FREE, with the yield
// on or off, or routing demotes its vLLM behind a slower node.
func TestADesktopCompositorIsNotShared(t *testing.T) {
	for _, env := range []map[string]string{nil, {"NOO_GPU_YIELD": "off"}} {
		c, p, d, clk := rig(t, env)
		p.r = pidReading(14745, 316)
		tickFor(c, clk, 5*time.Minute)
		if r := c.Report(); r.State != StateFree || r.ForeignMB != 316 || r.TotalMB != 16384 {
			t.Fatalf("env %v: want free with foreign 316 of 16384, got %+v", env, r)
		}
		if len(d.stops) != 0 {
			t.Fatalf("env %v: residue must never pause: stops=%v", env, d.stops)
		}
	}
}

// A workload that really competes for the card is still shared.
func TestACompetingForeignWorkloadIsShared(t *testing.T) {
	c, p, _, _ := rig(t, map[string]string{"NOO_GPU_YIELD": "off"})
	p.r = pidReading(8000, 6000)
	c.Tick(context.Background())
	if r := c.Report(); r.State != StateShared || r.ForeignMB != 6000 {
		t.Fatalf("want shared with foreign 6000, got %+v", r)
	}
}

// The floor is max(1 GiB, 5% of the card), the same on both sides of it.
func TestTheSharedFloorScalesWithTheCard(t *testing.T) {
	for total, want := range map[int]int{0: 1024, 8192: 1024, 16384: 1024, 24576: 1228, 81920: 4096} {
		if got := sharedFloorMB(total); got != want {
			t.Fatalf("sharedFloorMB(%d) = %d, want %d", total, got, want)
		}
	}
	for foreign, want := range map[int]string{1024: StateFree, 1025: StateShared} {
		c, p, _, _ := rig(t, map[string]string{"NOO_GPU_YIELD": "off"})
		p.r = pidReading(8000, foreign)
		c.Tick(context.Background())
		if r := c.Report(); r.State != want {
			t.Fatalf("foreign %d of 16384: want %s, got %+v", foreign, want, r)
		}
	}
}

// After a real yield, the resume judges the residue left behind by the same
// floor: a desktop's 316 MiB after the competing job ended reads FREE.
func TestAfterAYieldResidueResumesAsFree(t *testing.T) {
	c, p, d, clk := rig(t, nil)
	p.r = pidReading(8000, 6000)
	tickFor(c, clk, 90*time.Second)
	if r := c.Report(); r.State != StateYielded {
		t.Fatalf("want yielded under foreign 6000, got %+v", r)
	}
	d.ctrs[0].Running = false
	p.r = pidReading(0, 316)
	// Tick one at a time and judge the state ON the tick that resumes: the
	// resume sets it, and a heartbeat can carry it before the next tick.
	for i := 0; i < 40; i++ {
		c.Tick(context.Background())
		if r := c.Report(); r.State != StateYielded {
			if r.State != StateFree {
				t.Fatalf("the resume left %s with 316 MiB residue, want free: %+v", r.State, r)
			}
			return
		}
		clk.advance(15 * time.Second)
	}
	t.Fatalf("never resumed: %+v", c.Report())
}

// llamacpp on a node that can use the CUDA image IS a GPU user (gpu or no
// target), so the yield counts it; on a node that cannot, it runs the CPU
// image with no device and is not. cpu never is; vllm, and ollama on gpu,
// always are.
func TestLlamacppIsAGPUUserExactlyWhenTheNodeCanUseTheGPUBuild(t *testing.T) {
	prev := llamacppOnGPUHere
	t.Cleanup(func() { llamacppOnGPUHere = prev })

	llamacppOnGPUHere = func() bool { return true }
	if !placedOnGPU(Placed{Backend: "llamacpp", Target: "gpu"}) || !placedOnGPU(Placed{Backend: "llamacpp"}) {
		t.Fatal("llamacpp on a usable GPU node runs the CUDA image on the GPU: placed on the GPU")
	}
	if placedOnGPU(Placed{Backend: "llamacpp", Target: "cpu"}) {
		t.Fatal("llamacpp placed on cpu is never a GPU user")
	}

	llamacppOnGPUHere = func() bool { return false }
	if placedOnGPU(Placed{Backend: "llamacpp", Target: "gpu"}) || placedOnGPU(Placed{Backend: "llamacpp"}) {
		t.Fatal("llamacpp on a node that cannot use the GPU build runs on the CPU: not placed on the GPU")
	}
	if !placedOnGPU(Placed{Backend: "vllm"}) || !placedOnGPU(Placed{Backend: "ollama", Target: "gpu"}) {
		t.Fatal("vllm, and ollama on gpu, are placed on the GPU")
	}
}

func TestAVllmSpreadOverBothCardsIsExpectedToHoldBothCardsAndNothingOfItsIsForeign(t *testing.T) {
	c, p, _, _ := rig(t, nil)
	c.SetPlacements([]Placed{{Backend: "vllm", Env: map[string]string{"GPU_MEMORY_UTILIZATION": "0.5", "GPU_COUNT": "2"}}})
	// Two 16 GB cards summed: 0.5 x 32768 = 16384 MB held by vLLM across both.
	p.r = Reading{Measured: true, TotalMB: 32768, UsedMB: 16384, Cards: 2, AppsResolved: false}
	c.Tick(context.Background())
	if r := c.Report(); r.Method != MethodAccounting || r.ForeignMB != 0 || r.NoomeshMB != 16384 {
		t.Fatalf("want accounting, foreign 0, ours 16384: %+v", r)
	}
}

func TestAVllmOnTwoOfFourCardsIsExpectedToHoldHalfTheSummedMemory(t *testing.T) {
	c, p, _, _ := rig(t, nil)
	c.SetPlacements([]Placed{{Backend: "vllm", Env: map[string]string{"GPU_MEMORY_UTILIZATION": "0.5", "GPU_COUNT": "2"}}})
	// Four 16 GB cards: vLLM holds 2 x 8192 = 16384 MB; 11000 MB is someone else's.
	p.r = Reading{Measured: true, TotalMB: 65536, UsedMB: 16384 + 11000, Cards: 4, AppsResolved: false}
	c.Tick(context.Background())
	if r := c.Report(); r.ForeignMB != 11000 || r.NoomeshMB != 16384 {
		t.Fatalf("want foreign 11000, ours 16384: %+v", r)
	}
}

func TestAVllmPlacementWithNoGPUCountKeepsTheWholeSummedFootprintAsBefore(t *testing.T) {
	c, p, _, _ := rig(t, nil)
	p.r = Reading{Measured: true, TotalMB: 65536, UsedMB: 32768, Cards: 4, AppsResolved: false}
	c.Tick(context.Background())
	if r := c.Report(); r.ForeignMB != 0 || r.NoomeshMB != 32768 {
		t.Fatalf("no count asked: want expected 0.5 x 65536, got %+v", r)
	}
}

func TestTheProbeCountsOneCardPerRowOfNvidiaSmi(t *testing.T) {
	if n := countGPURows("100, 16384\n200, 16384\n"); n != 2 {
		t.Fatalf("countGPURows = %d, want 2", n)
	}
	p := &SMIProbe{goos: "linux", run: func(args ...string) (string, error) {
		if strings.Contains(args[0], "memory") {
			return "100, 16384\n200, 16384\n", nil
		}
		return "", nil
	}}
	if r := p.Read(context.Background()); r.Cards != 2 || r.TotalMB != 32768 {
		t.Fatalf("Read = cards %d total %d, want 2 and 32768", r.Cards, r.TotalMB)
	}
}
