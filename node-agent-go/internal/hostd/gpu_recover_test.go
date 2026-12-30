// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//go:build unix

package hostd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode"
)

const (
	embedLost    = "ollama-embed lost 1700000000\n"
	exporterLost = "nvidia-exporter lost 1700000000\n"
)

// gpuHost is a controller as this op sees it: a card, the two containers and
// a launcher that behaves as noomesh-restart.sh --force <service> does. The
// tests at the end of this file run the real launcher.
type gpuHost struct {
	e         *Engine
	card      string // the probe's answer; empty = it fails
	setting   string // NOO_COMPOSE_GPU
	embedder  string // the container's inspect answer; empty = no container
	exporter  string
	stackDown bool
	// silent is how many of the next questions about a container Docker does
	// not answer; silentAfter starts that after so many restarts, silentOn
	// keeps it to one form of the question (`ps -q`: is the stack up).
	silent      int
	silentOn    string
	silentAfter int
	onCPUStart  func() // runs under the launcher's lock, before the start on CPU
	// gpuFails names services that do not start with the GPU; cpuFails is how
	// many starts of the embedder on CPU fail.
	gpuFails   map[string]bool
	cpuFails   int
	lockBusy   bool // a compose run takes the lock between the op's check and the launcher
	restarts   []string
	bounds     []time.Duration // what each restart was given
	everything []string
}

const (
	onCPU  = "running\n0\n\nPATH=/bin\nNVIDIA_VISIBLE_DEVICES=void"
	onGPU  = "running\n0\n\nPATH=/bin\nNVIDIA_VISIBLE_DEVICES=all"
	failed = "created\n128\nerror getting device handle for index '0'\nNVIDIA_VISIBLE_DEVICES=all"
)

func (h *gpuHost) Capture(_ context.Context, _ string, name string, args ...string) (int, string) {
	joined := name + " " + strings.Join(args, " ")
	h.everything = append(h.everything, joined)
	state := h.embedder
	if strings.Contains(joined, gpuExporter) {
		state = h.exporter
	}
	switch {
	case name == "bash":
		if h.card == "" {
			return 1, ""
		}
		return 0, fmt.Sprintf("card=%s\nsetting=%s\nproject=noomesh", h.card, h.setting)
	case h.silent > 0 && len(h.restarts) >= h.silentAfter && (h.silentOn == "" || h.silentOn == args[1]):
		h.silent--
		return -1, ""
	case args[0] == "ps" && args[1] == "-q":
		if h.stackDown {
			return 0, ""
		}
		return 0, "id-gateway"
	case args[0] == "ps":
		if state == "" {
			return 0, ""
		}
		return 0, fmt.Sprintf("id%d-%s", len(h.restarts), strings.TrimPrefix(args[len(args)-1], "label=com.docker.compose.service="))
	case args[0] == "inspect":
		return 0, state
	}
	return 1, ""
}

func (h *gpuHost) Run(ctx context.Context, _ string, env []string, name string, args ...string) (int, string) {
	joined := strings.Join(append(append([]string{}, env...), append([]string{name}, args...)...), " ")
	h.everything = append(h.everything, joined)
	svc := args[len(args)-1]
	cpu := strings.Contains(joined, "NOO_COMPOSE_GPU=0")
	h.restarts = append(h.restarts, map[bool]string{false: "gpu ", true: "cpu "}[cpu]+svc)
	if end, ok := ctx.Deadline(); ok {
		h.bounds = append(h.bounds, time.Until(end))
	}
	if h.lockBusy {
		return 1, "ERROR: gave up waiting for the compose lock after 0s."
	}
	state, bad := onGPU, h.gpuFails[svc]
	if cpu {
		if h.onCPUStart != nil {
			h.onCPUStart()
		}
		if strings.Contains(joined, "--unless-on-gpu") && h.embedder == onGPU {
			return 0, ""
		}
		state, bad = onCPU, h.cpuFails > 0
		h.cpuFails--
	}
	if bad {
		state = failed
	}
	if svc == gpuEmbedder {
		h.embedder = state
	} else {
		h.exporter = state
	}
	if bad {
		return 1, "Error response from daemon: no GPU\n       valid services: a b"
	}
	h.launcherClears(svc)
	return 0, ""
}

// launcherClears drops the service's line, as compose_record_gpu does after an
// `up` that worked, the one on CPU by choice included.
func (h *gpuHost) launcherClears(svc string) {
	p := filepath.Join(h.e.Root, gpuRecordFile)
	b, _ := os.ReadFile(p)
	var kept []string
	for _, l := range strings.SplitAfter(string(b), "\n") {
		if l != "" && !strings.HasPrefix(l, svc+" ") {
			kept = append(kept, l)
		}
	}
	if len(kept) == 0 {
		_ = os.Remove(p)
		return
	}
	_ = os.WriteFile(p, []byte(strings.Join(kept, "")), 0o644)
}

func gpuEngine(t *testing.T, record string) (*Engine, *gpuHost) {
	t.Helper()
	e, _ := testEngine(t)
	t.Setenv("COMPOSE_LOCK_FILE", filepath.Join(t.TempDir(), "lock"))
	h := &gpuHost{e: e, card: "ok", embedder: onCPU, gpuFails: map[string]bool{}}
	e.Runner = h
	shorten(t, &gpuAskPause, time.Millisecond)
	if record != "" {
		writeRecord(t, e, record)
	}
	return e, h
}

func shorten(t *testing.T, bound *time.Duration, to time.Duration) {
	t.Helper()
	old := *bound
	*bound = to
	t.Cleanup(func() { *bound = old })
}

func writeMarker(t *testing.T, e *Engine, line string) string {
	t.Helper()
	p := filepath.Join(e.Spool, gpuEmbedMarker)
	if err := os.WriteFile(p, []byte(line), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func hasMarker(e *Engine) bool {
	_, err := os.Stat(filepath.Join(e.Spool, gpuEmbedMarker))
	return err == nil
}

func writeRecord(t *testing.T, e *Engine, record string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(e.Root, gpuRecordFile), []byte(record), 0o644); err != nil {
		t.Fatal(err)
	}
}

func recordOf(t *testing.T, e *Engine) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(e.Root, gpuRecordFile))
	if os.IsNotExist(err) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// recoverGPU queues the op as a producer does and returns its final result.
func recoverGPU(t *testing.T, e *Engine) (Result, GPURecoverResult) {
	t.Helper()
	queue(t, e, "g", Command{Op: "gpu-recover", Service: "stack"})
	e.WaitGPURecover()
	r := readResult(t, e.Spool, "g")
	if r.GPURecover == nil {
		t.Fatalf("the result says nothing about the GPU: %+v", r)
	}
	if r.Status == "running" || r.OK != (r.RC == 0) {
		t.Fatalf("not a final result: %+v", r)
	}
	return r, *r.GPURecover
}

func wantOutcomes(t *testing.T, g GPURecoverResult, outcome string, services ...string) {
	t.Helper()
	got := []string{}
	for _, s := range g.Services {
		got = append(got, s.Service+" "+s.Outcome)
	}
	if g.Outcome != outcome || !reflect.DeepEqual(got, append([]string{}, services...)) {
		t.Fatalf("outcome %q %v, want %q %v\n  %+v", g.Outcome, got, outcome, services, g)
	}
}

func wantRestarts(t *testing.T, h *gpuHost, want ...string) {
	t.Helper()
	if strings.Join(h.restarts, ",") != strings.Join(want, ",") {
		t.Fatalf("restarts %v, want %v", h.restarts, want)
	}
}

func wantRecord(t *testing.T, e *Engine, want string) {
	t.Helper()
	if got := recordOf(t, e); got != want {
		t.Fatalf("record %q, want %q", got, want)
	}
}

func TestGPURecoverWithoutARecordDoesNothing(t *testing.T) {
	for _, record := range []string{"", "\n"} {
		e, h := gpuEngine(t, record)
		r, g := recoverGPU(t, e)
		wantOutcomes(t, g, GPUNothing)
		if !r.OK || len(h.everything) != 0 {
			t.Fatalf("record %q: ok=%v, ran %v", record, r.OK, h.everything)
		}
	}
}

func TestGPURecoverChangesNothingWhileTheCardDoesNotAnswer(t *testing.T) {
	for _, card := range []string{"lost", "busy", "none"} {
		e, h := gpuEngine(t, embedLost+exporterLost)
		h.card = card
		r, g := recoverGPU(t, e)
		wantOutcomes(t, g, GPUStillLost, "nvidia-exporter still_lost", "ollama-embed still_lost")
		wantRestarts(t, h)
		wantRecord(t, e, embedLost+exporterLost)
		if !r.OK || g.Card != card || g.Services[0].Reason == "" {
			t.Fatalf("%s: %+v", card, r)
		}
	}
	e, h := gpuEngine(t, embedLost)
	h.card = ""
	r, g := recoverGPU(t, e)
	wantOutcomes(t, g, GPUFailed)
	wantRestarts(t, h)
	if r.OK || g.Reason == "" {
		t.Fatalf("a card that could not be asked about: %+v", r)
	}
}

func TestGPURecoverMovesTheExporterThenTheEmbedderAndASecondCallIsANoOp(t *testing.T) {
	e, h := gpuEngine(t, embedLost+exporterLost+"vllm held 1700000001\n")
	r, g := recoverGPU(t, e)
	wantOutcomes(t, g, GPURecovered, "vllm skipped", "nvidia-exporter recovered", "ollama-embed recovered")
	wantRestarts(t, h, "gpu nvidia-exporter", "gpu ollama-embed")
	wantRecord(t, e, "vllm held 1700000001\n")
	if !r.OK || h.embedder != onGPU {
		t.Fatalf("%+v, embedder %q", r, h.embedder)
	}
	for _, c := range h.everything {
		if strings.Contains(c, "noomesh-restart.sh") && !strings.Contains(c, "COMPOSE_LOCK_WAIT=0 ") {
			t.Errorf("the move waits for the compose lock: %s", c)
		}
	}
	h.restarts = nil
	r, g = recoverGPU(t, e)
	wantOutcomes(t, g, GPUSkipped, "vllm skipped")
	wantRestarts(t, h)
	if !r.OK {
		t.Fatalf("%+v", r)
	}
}

func TestGPURecoverPutsTheEmbedderBackOnCPUWhenTheGPUDoesNotTakeIt(t *testing.T) {
	for _, tc := range []struct {
		name, record, want string
		cpuFails           int
		restarts           []string
	}{
		{"lost", embedLost, embedLost, 0, []string{"gpu ollama-embed", "cpu ollama-embed"}},
		{"second-try", embedLost, embedLost, 1, []string{"gpu ollama-embed", "cpu ollama-embed", "cpu ollama-embed"}},
		{"held", "ollama-embed held 1700000000\n", "ollama-embed lost 1800000000\n", 0, []string{"gpu ollama-embed", "cpu ollama-embed"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, h := gpuEngine(t, tc.record)
			real := nowUTC
			nowUTC = func() time.Time { return time.Unix(1800000000, 0).UTC() }
			defer func() { nowUTC = real }()
			h.gpuFails[gpuEmbedder], h.cpuFails = true, tc.cpuFails
			r, g := recoverGPU(t, e)
			wantOutcomes(t, g, GPUFellBack, "ollama-embed fell_back")
			wantRestarts(t, h, tc.restarts...)
			wantRecord(t, e, tc.want)
			// The start on CPU may use up its wait for the lock and still has the
			// whole time of a restart.
			for i, bound := range h.bounds {
				want := gpuRestartBound
				if i > 0 {
					want += gpuCPULockWait
				}
				if len(h.bounds) != len(tc.restarts) || bound > want || bound < want-10*time.Second {
					t.Fatalf("restart %d was given %s, want %s", i, bound, want)
				}
			}
			if r.OK || h.embedder != onCPU || !strings.Contains(g.Services[0].Reason, "no GPU") {
				t.Fatalf("%+v, embedder %q", r, h.embedder)
			}
			if _, err := os.Stat(filepath.Join(e.Spool, gpuEmbedMarker)); !os.IsNotExist(err) {
				t.Fatalf("the marker outlived the move: %v", err)
			}
		})
	}
}

func TestGPURecoverSaysWhenTheEmbedderRunsNowhere(t *testing.T) {
	e, h := gpuEngine(t, embedLost)
	h.gpuFails[gpuEmbedder], h.cpuFails = true, 99
	r, g := recoverGPU(t, e)
	wantOutcomes(t, g, GPUFailed, "ollama-embed failed")
	wantRestarts(t, h, "gpu ollama-embed", "cpu ollama-embed", "cpu ollama-embed")
	wantRecord(t, e, embedLost)
	if r.OK || !strings.Contains(g.Services[0].Reason, "neither with the GPU nor on CPU") {
		t.Fatalf("%+v", r)
	}
	// The next start of the daemon tries again.
	h.cpuFails = 0
	e.gpuFinishInterrupted(context.Background())
	if h.embedder != onCPU {
		t.Fatalf("embedder %q", h.embedder)
	}
	wantRecord(t, e, embedLost)
}

func TestGPURecoverLeavesTheEmbedderAloneWhenTheExporterDoesNotGetTheGPU(t *testing.T) {
	e, h := gpuEngine(t, embedLost+exporterLost)
	h.gpuFails[gpuExporter] = true
	r, g := recoverGPU(t, e)
	wantOutcomes(t, g, GPUFailed, "nvidia-exporter failed", "ollama-embed skipped")
	wantRestarts(t, h, "gpu nvidia-exporter")
	wantRecord(t, e, embedLost+exporterLost)
	if r.OK || h.embedder != onCPU {
		t.Fatalf("%+v, embedder %q", r, h.embedder)
	}
}

func TestGPURecoverRunsNothingForALineOutsideItsList(t *testing.T) {
	record := "gateway lost 1700000000\n" +
		"ollama-embed;reboot lost 1700000000\n" +
		"$(reboot) lost 1700000000\n" +
		"--force lost 1700000000\n" +
		"ollama-embed lost 1700000000;reboot\n" +
		"ollama-embed `reboot` 1700000000\n" +
		"ollama-embed lost 1700000000 reboot\n"
	e, h := gpuEngine(t, record)
	r, g := recoverGPU(t, e)
	wantOutcomes(t, g, GPUSkipped, "gateway skipped", "? skipped", "? skipped", "? skipped", "? skipped", "? skipped", "? skipped")
	if !r.OK || len(h.everything) != 0 {
		t.Fatalf("ok=%v, ran %v", r.OK, h.everything)
	}
	wantRecord(t, e, record)

	// Beside a good line, no text of the bad ones reaches a command.
	e, h = gpuEngine(t, record+embedLost)
	recoverGPU(t, e)
	wantRestarts(t, h, "gpu ollama-embed")
	if all := strings.Join(h.everything, "\n"); strings.Contains(all, "reboot") || strings.Contains(all, "gateway") {
		t.Fatalf("the record's text reached a command: %s", all)
	}
}

func TestGPURecoverRefusesARecordThatIsALink(t *testing.T) {
	e, h := gpuEngine(t, "")
	target := filepath.Join(t.TempDir(), "x")
	if err := os.WriteFile(target, []byte(embedLost), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(e.Root, gpuRecordFile)); err != nil {
		t.Fatal(err)
	}
	_, g := recoverGPU(t, e)
	wantOutcomes(t, g, GPUFailed)
	if len(h.everything) != 0 {
		t.Fatalf("ran %v", h.everything)
	}
}

func TestGPURecoverLeavesAnEmbedderOnCPUByChoice(t *testing.T) {
	e, h := gpuEngine(t, embedLost+exporterLost)
	h.setting = "0"
	r, g := recoverGPU(t, e)
	wantOutcomes(t, g, GPURecovered, "nvidia-exporter recovered", "ollama-embed skipped")
	wantRestarts(t, h, "gpu nvidia-exporter")
	wantRecord(t, e, embedLost)
	if !r.OK || !strings.Contains(g.Services[1].Reason, "NOO_COMPOSE_GPU=0") {
		t.Fatalf("%+v", r)
	}
}

func TestGPURecoverChecksTheContainerBeforeItActs(t *testing.T) {
	// Already on the GPU: not restarted, and the line goes.
	e, h := gpuEngine(t, embedLost)
	h.embedder = onGPU
	_, g := recoverGPU(t, e)
	wantOutcomes(t, g, GPURecovered, "ollama-embed recovered")
	wantRestarts(t, h)
	wantRecord(t, e, "")

	// Stopped by a person: not started. `noo stack stop ollama-embed` removes
	// the container; `docker stop` leaves it exited, 137 when it had to kill.
	for _, state := range []string{"", "exited\n0\n\nX=y", "exited\n143\n\nX=y", "exited\n137\n\nX=y"} {
		e, h = gpuEngine(t, embedLost)
		h.embedder = state
		r, g := recoverGPU(t, e)
		wantOutcomes(t, g, GPUSkipped, "ollama-embed skipped")
		wantRestarts(t, h)
		wantRecord(t, e, embedLost)
		if !r.OK || hasMarker(e) {
			t.Fatalf("%q: %+v", state, r)
		}
	}
	// Ended by a fault: moved.
	e, h = gpuEngine(t, embedLost)
	h.embedder = "exited\n1\n\nX=y"
	_, g = recoverGPU(t, e)
	wantOutcomes(t, g, GPURecovered, "ollama-embed recovered")

	// Env that does not say void was made for the GPU, as the launcher reads it.
	for env, gpu := range map[string]bool{"NVIDIA_VISIBLE_DEVICES=void": false, "NVIDIA_VISIBLE_DEVICES=none": true, "PATH=/bin": true, "NVIDIA_VISIBLE_DEVICES=": true} {
		h.embedder = "running\n0\n\n" + env
		if c := e.gpuContainer(context.Background(), "noomesh", gpuEmbedder); c.gpu != gpu {
			t.Errorf("%s: gpu=%v", env, c.gpu)
		}
	}
}

func TestGPURecoverLeavesAStoppedStackAlone(t *testing.T) {
	e, h := gpuEngine(t, embedLost+exporterLost)
	h.stackDown, h.embedder = true, ""
	r, g := recoverGPU(t, e)
	wantOutcomes(t, g, GPUSkipped, "nvidia-exporter skipped", "ollama-embed skipped")
	wantRestarts(t, h)
	wantRecord(t, e, embedLost+exporterLost)
	if !r.OK {
		t.Fatalf("%+v", r)
	}
}

// The launcher's list of the last whole start names no embedder: it is not
// started. The exporter is moved all the same, because a start without the GPU
// leaves it off that list.
func TestGPURecoverSkipsAnEmbedderTheStackDoesNotHave(t *testing.T) {
	e, h := gpuEngine(t, embedLost+exporterLost)
	if err := os.WriteFile(filepath.Join(e.Root, ".noo-stack-services"), []byte("# project noomesh\ngateway\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r, g := recoverGPU(t, e)
	wantOutcomes(t, g, GPURecovered, "nvidia-exporter recovered", "ollama-embed skipped")
	wantRestarts(t, h, "gpu nvidia-exporter")
	wantRecord(t, e, embedLost)
	if !r.OK || h.embedder != onCPU || g.Services[1].Reason != "not a service of this stack" {
		t.Fatalf("%+v, embedder %q", r, h.embedder)
	}
}

const otherEmbedder = "id-other-embedder"

// sharedDocker is a gpuHost whose Docker also runs the compose project "other",
// with an embedder of its own. As in Docker, a container is listed when it has
// every label that was asked for, the newest first.
type sharedDocker struct {
	*gpuHost
	other string // the inspect answer of the other project's embedder
	asked int    // how often it was inspected
}

func (d *sharedDocker) Capture(ctx context.Context, dir string, name string, args ...string) (int, string) {
	if name == "docker" && args[0] == "inspect" && args[len(args)-1] == otherEmbedder {
		d.asked++
		return 0, d.other
	}
	rc, out := d.gpuHost.Capture(ctx, dir, name, args...)
	if name != "docker" || args[0] != "ps" || rc != 0 {
		return rc, out
	}
	for _, a := range args {
		if strings.HasPrefix(a, "label=") && a != "label=com.docker.compose.project=other" &&
			a != "label=com.docker.compose.service="+gpuEmbedder {
			return rc, out
		}
	}
	return rc, strings.TrimSpace(otherEmbedder + "\n" + out)
}

// Another compose project on the same Docker has a service of the same name.
func TestGPURecoverLooksAtItsOwnComposeProjectOnly(t *testing.T) {
	// Its embedder runs with the GPU. That says nothing about this one.
	e, h := gpuEngine(t, embedLost)
	d := &sharedDocker{gpuHost: h, other: onGPU}
	e.Runner = d
	_, g := recoverGPU(t, e)
	wantRestarts(t, h, "gpu ollama-embed")
	wantOutcomes(t, g, GPURecovered, "ollama-embed recovered")
	if h.embedder != onGPU || d.asked != 0 {
		t.Fatalf("embedder %q, the other project's was inspected %d times", h.embedder, d.asked)
	}

	// Its embedder runs on CPU and this stack has none: there is none to move.
	e, h = gpuEngine(t, embedLost)
	h.embedder = ""
	d = &sharedDocker{gpuHost: h, other: onCPU}
	e.Runner = d
	_, g = recoverGPU(t, e)
	wantRestarts(t, h)
	wantOutcomes(t, g, GPUSkipped, "ollama-embed skipped")
	wantRecord(t, e, embedLost)
	if d.asked != 0 {
		t.Fatalf("the other project's embedder was inspected %d times", d.asked)
	}
}

func TestGPURecoverLeavesAStoppedStackAloneWhileAnotherProjectRuns(t *testing.T) {
	e, h := gpuEngine(t, embedLost+exporterLost)
	h.stackDown, h.embedder = true, ""
	e.Runner = &sharedDocker{gpuHost: h, other: onGPU}
	_, g := recoverGPU(t, e)
	wantRestarts(t, h)
	wantOutcomes(t, g, GPUSkipped, "nvidia-exporter skipped", "ollama-embed skipped")
	wantRecord(t, e, embedLost+exporterLost)
	for _, s := range g.Services {
		if !strings.Contains(s.Reason, "the stack is not running") {
			t.Fatalf("%+v", s)
		}
	}
}

// The last line the operation reads counts; one more is said and not acted on.
func TestGPURecoverReadsABoundedNumberOfLines(t *testing.T) {
	var others strings.Builder
	var skipped []string
	for i := range maxGPURecordLines - 1 {
		fmt.Fprintf(&others, "svc-%d lost 1700000000\n", i)
		skipped = append(skipped, fmt.Sprintf("svc-%d skipped", i))
	}
	e, h := gpuEngine(t, others.String()+embedLost)
	_, g := recoverGPU(t, e)
	wantOutcomes(t, g, GPURecovered, append(skipped, "ollama-embed recovered")...)
	wantRestarts(t, h, "gpu ollama-embed")

	record := others.String() + "svc-last lost 1700000000\n" + embedLost
	e, h = gpuEngine(t, record)
	_, g = recoverGPU(t, e)
	wantOutcomes(t, g, GPUSkipped, append(skipped, "svc-last skipped", "? skipped")...)
	if len(h.everything) != 0 || !strings.Contains(g.Services[maxGPURecordLines].Reason, "more lines than") {
		t.Fatalf("ran %v, %+v", h.everything, g.Services[maxGPURecordLines])
	}
	wantRecord(t, e, record)
}

// loudLauncher is a gpuHost whose launcher says this when a start fails.
type loudLauncher struct {
	*gpuHost
	says string
}

func (l *loudLauncher) Run(ctx context.Context, dir string, env []string, name string, args ...string) (int, string) {
	rc, stderr := l.gpuHost.Run(ctx, dir, env, name, args...)
	if rc != 0 {
		stderr = l.says
	}
	return rc, stderr
}

// The result and the log go to a terminal: what the launcher printed reaches
// them without its control characters.
func TestGPURecoverReportsPrintableTextOnly(t *testing.T) {
	e, h := gpuEngine(t, embedLost)
	h.gpuFails[gpuEmbedder] = true
	e.Runner = &loudLauncher{gpuHost: h, says: "\x1b[31mError:\x07 no device\r found\x1b[0m\n"}
	r, g := recoverGPU(t, e)
	wantOutcomes(t, g, GPUFellBack, "ollama-embed fell_back")
	if got, want := g.Services[0].Reason, "the launcher exited 1: [31mError: no device found[0m"; got != want {
		t.Fatalf("reason %q, want %q", got, want)
	}
	if strings.ContainsFunc(r.Stderr, unicode.IsControl) {
		t.Fatalf("control characters in %q", r.Stderr)
	}
}

// Docker's silence is not "it does not run".
func TestGPURecoverChangesNothingWhileDockerDoesNotAnswer(t *testing.T) {
	// A short silence after the move is waited out.
	e, h := gpuEngine(t, embedLost)
	h.silent, h.silentAfter = 3, 1
	_, g := recoverGPU(t, e)
	wantOutcomes(t, g, GPURecovered, "ollama-embed recovered")
	wantRestarts(t, h, "gpu ollama-embed")

	// A long one: nothing more is done, and the marker stays.
	e, h = gpuEngine(t, embedLost)
	h.silent, h.silentAfter = 1000, 1
	r, g := recoverGPU(t, e)
	wantOutcomes(t, g, GPUFailed, "ollama-embed failed")
	wantRestarts(t, h, "gpu ollama-embed")
	if r.OK || h.embedder != onGPU || !hasMarker(e) || !strings.Contains(g.Services[0].Reason, gpuDockerSilent) {
		t.Fatalf("%+v, embedder %q", r, h.embedder)
	}
	// So at the next start, and in the next recovery.
	e.gpuFinishInterrupted(context.Background())
	_, g = recoverGPU(t, e)
	wantOutcomes(t, g, GPUFailed, "ollama-embed failed")
	wantRestarts(t, h, "gpu ollama-embed")
	if !hasMarker(e) {
		t.Fatal("the marker is gone, and nobody knows how the move ended")
	}
	h.silent = 0
	e.gpuFinishInterrupted(context.Background())
	wantRestarts(t, h, "gpu ollama-embed")
	if hasMarker(e) || h.embedder != onGPU {
		t.Fatalf("embedder %q", h.embedder)
	}
	wantRecord(t, e, "")

	// Before the move: nothing at all, whichever question has no answer.
	for on, services := range map[string][]string{"-q": nil, "-aq": {"ollama-embed failed"}} {
		e, h = gpuEngine(t, embedLost)
		h.silent, h.silentOn = 1000, on
		r, g = recoverGPU(t, e)
		wantOutcomes(t, g, GPUFailed, services...)
		wantRestarts(t, h)
		if r.OK || hasMarker(e) || !strings.Contains(r.Stderr, gpuDockerSilent) {
			t.Fatalf("%s: %+v", on, r)
		}
		wantRecord(t, e, embedLost)

		// The replay: the same, and the marker stays.
		h.embedder = ""
		writeMarker(t, e, embedLost)
		e.gpuFinishInterrupted(context.Background())
		wantRestarts(t, h)
		if !hasMarker(e) {
			t.Fatalf("%s: the marker is gone", on)
		}
		h.silent = 0
		e.gpuFinishInterrupted(context.Background())
		wantRestarts(t, h, "cpu ollama-embed")
	}
}

func TestAMarkerIsKeptUnlessItIsNotOurs(t *testing.T) {
	marker := func(e *Engine) string { return filepath.Join(e.Spool, gpuEmbedMarker) }
	for name, tc := range map[string]struct {
		plant func(e *Engine) error
		kept  bool
	}{
		"link":       {func(e *Engine) error { return os.Symlink("/nowhere", marker(e)) }, false},
		"large":      {func(e *Engine) error { return os.WriteFile(marker(e), make([]byte, maxSpoolSmallReadBytes+1), 0o644) }, false},
		"bad":        {func(e *Engine) error { return os.WriteFile(marker(e), []byte("gateway lost 1\n"), 0o644) }, false},
		"unreadable": {func(e *Engine) error { return os.WriteFile(marker(e), []byte(embedLost), 0) }, true},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.kept && os.Getuid() == 0 {
				t.Skip("root reads everything")
			}
			e, h := gpuEngine(t, embedLost)
			h.embedder = ""
			if err := tc.plant(e); err != nil {
				t.Fatal(err)
			}
			if p := e.gpuPending(); p == nil || p.Service != gpuEmbedder {
				t.Fatalf("pending: %+v", p)
			}
			e.gpuFinishInterrupted(context.Background())
			wantRestarts(t, h)
			if _, err := os.Lstat(marker(e)); (err == nil) != tc.kept {
				t.Fatalf("marker: %v", err)
			}
			if tc.kept {
				_, g := recoverGPU(t, e)
				wantOutcomes(t, g, GPUFailed, "ollama-embed failed")
				wantRestarts(t, h)
			}
		})
	}
}

// A lock file that another user made is one this process cannot write.
func TestTheRecoveryLockNeedsNoWriteAccess(t *testing.T) {
	e, _ := gpuEngine(t, "")
	p := filepath.Join(e.Spool, gpuLockFile)
	if err := os.WriteFile(p, nil, 0o444); err != nil {
		t.Fatal(err)
	}
	if f, err := os.OpenFile(p, os.O_WRONLY, 0); err == nil {
		f.Close()
		t.Skip("root writes everything")
	}
	release, err := e.gpuClaim()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lockSpoolFile(e.Spool, gpuLockFile); err != errSpoolFileLocked {
		t.Fatalf("a second claim: %v", err)
	}
	release()
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(t.TempDir(), "x"), p); err != nil {
		t.Fatal(err)
	}
	if _, err := e.gpuClaim(); err == nil {
		t.Fatal("a link was followed")
	}
}

// Whatever else is at the lock's name is refused, at once and for root too.
func TestTheRecoveryLockIsARegularFileOfTheSpool(t *testing.T) {
	for name, tc := range map[string]struct {
		plant func(p string) error
		want  error
	}{
		"a link to a regular file": {func(p string) error {
			target := filepath.Join(filepath.Dir(p), "another-file")
			if err := os.WriteFile(target, nil, 0o644); err != nil {
				return err
			}
			return os.Symlink(target, p)
		}, syscall.ELOOP},
		"a directory": {func(p string) error { return os.Mkdir(p, 0o755) }, errNotRegular},
		"a fifo":      {func(p string) error { return syscall.Mkfifo(p, 0o644) }, errNotRegular},
	} {
		t.Run(name, func(t *testing.T) {
			e, _ := gpuEngine(t, "")
			if err := tc.plant(filepath.Join(e.Spool, gpuLockFile)); err != nil {
				t.Fatal(err)
			}
			claimed := make(chan error, 1)
			go func() {
				release, err := e.gpuClaim()
				if err == nil {
					release()
				}
				claimed <- err
			}()
			select {
			case err := <-claimed:
				if !errors.Is(err, tc.want) {
					t.Fatalf("the claim answered %v, want %v", err, tc.want)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("the claim did not end")
			}
		})
	}
}

func TestANewMoveRenewsTheMarkersTime(t *testing.T) {
	e, h := gpuEngine(t, embedLost)
	h.embedder, h.lockBusy = failed, true // the marker outlives a busy answer
	m := writeMarker(t, e, embedLost)
	h.cpuFails = 99 // the earlier move cannot be ended either
	old := time.Now().Add(-20 * time.Hour)
	if err := os.Chtimes(m, old, old); err != nil {
		t.Fatal(err)
	}
	recoverGPU(t, e)
	if h.restarts[len(h.restarts)-1] != "gpu ollama-embed" {
		t.Fatalf("no new move: %v", h.restarts)
	}
	if p := e.gpuPending(); p == nil || time.Since(time.Unix(p.Since, 0)) > time.Hour {
		t.Fatalf("%+v", p)
	}
}

// Docker is silent for the whole of the first try.
func TestTheDaemonTriesAgainToEndAMove(t *testing.T) {
	e, h := gpuEngine(t, "")
	h.embedder, h.silent = "", gpuAskTries+1
	shorten(t, &gpuReplayEvery, 10*time.Millisecond)
	writeMarker(t, e, embedLost)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); e.gpuReplayLoop(ctx) }()
	for end := time.Now().Add(10 * time.Second); hasMarker(e) && time.Now().Before(end); {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	wantRestarts(t, h, "cpu ollama-embed")
	wantRecord(t, e, embedLost)
	if hasMarker(e) || h.embedder != onCPU {
		t.Fatalf("embedder %q", h.embedder)
	}
}

func TestAStoppingDaemonStartsNoReplay(t *testing.T) {
	e, h := gpuEngine(t, "")
	h.embedder = ""
	writeMarker(t, e, embedLost)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	e.gpuFinishInterrupted(ctx)
	if len(h.everything) != 0 || !hasMarker(e) {
		t.Fatalf("ran %v", h.everything)
	}
}

func TestAReplayWaitsForAnotherComposeRun(t *testing.T) {
	e, h := gpuEngine(t, "")
	h.embedder = ""
	writeMarker(t, e, embedLost)
	unlock, err := acquireComposeLock(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	e.gpuFinishInterrupted(context.Background())
	unlock()
	if len(h.everything) != 0 || !hasMarker(e) {
		t.Fatalf("ran %v", h.everything)
	}
}

// The move ends well after the op has seen the embedder down: the start on CPU
// looks again under the lock.
func TestGPURecoverKeepsAnEmbedderThatGotTheGPUAfterAll(t *testing.T) {
	e, h := gpuEngine(t, embedLost)
	h.gpuFails[gpuEmbedder] = true
	h.onCPUStart = func() { h.embedder = onGPU }
	_, g := recoverGPU(t, e)
	wantOutcomes(t, g, GPURecovered, "ollama-embed recovered")
	if h.embedder != onGPU || hasMarker(e) {
		t.Fatalf("embedder %q", h.embedder)
	}
	wantRecord(t, e, "")
}

func TestGPURecoverSaysHowLongTheEmbedderWasDown(t *testing.T) {
	e, h := gpuEngine(t, embedLost)
	if _, g := recoverGPU(t, e); g.Services[0].DownS < 1 {
		t.Fatalf("%+v", g)
	}
	writeRecord(t, e, embedLost)
	if _, g := recoverGPU(t, e); g.Services[0].DownS != 0 { // it already runs with the GPU
		t.Fatalf("%+v, %v", g, h.restarts)
	}
}

func TestGPURecoverIsBusyWhileAComposeRunIsGoingOn(t *testing.T) {
	e, h := gpuEngine(t, embedLost)
	unlock, err := acquireComposeLock(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	r, g := recoverGPU(t, e)
	unlock()
	wantOutcomes(t, g, GPUBusy)
	if r.OK || !strings.Contains(g.Reason, "compose lock") || len(h.everything) != 0 {
		t.Fatalf("%+v, ran %v", r, h.everything)
	}

	// The lock taken after the op's own check: the launcher says so.
	h.lockBusy = true
	_, g = recoverGPU(t, e)
	wantOutcomes(t, g, GPUBusy, "ollama-embed busy")
	wantRestarts(t, h, "gpu ollama-embed")
	wantRecord(t, e, embedLost)
	if hasMarker(e) {
		t.Fatal("the marker of a move that never began")
	}
	// An embedder that was down before keeps its marker, old or new.
	for _, ours := range []bool{false, true} {
		h.restarts, h.embedder = nil, failed
		if ours {
			writeMarker(t, e, embedLost)
			h.embedder, h.cpuFails = "", 0
		}
		_, g = recoverGPU(t, e)
		if !hasMarker(e) {
			t.Fatalf("ours=%v: the marker is gone: %+v", ours, g)
		}
	}
	e.gpuDropMarker()

	// A recovery that is already running: in this process, or in another one
	// on the same spool.
	other := &Engine{Root: e.Root, Spool: e.Spool, Runner: h, Logf: t.Logf}
	for _, holder := range []*Engine{e, other} {
		h.restarts = nil
		release, err := holder.gpuClaim()
		if err != nil {
			t.Fatal(err)
		}
		queue(t, e, "g", Command{Op: "gpu-recover", Service: "stack"})
		r = readResult(t, e.Spool, "g")
		release()
		wantOutcomes(t, *r.GPURecover, GPUBusy)
		wantRestarts(t, h)
	}
}

// What was chosen after the move began counts: no line, and nothing started
// that is not wanted.
func TestAnOldMarkerDoesNotOverruleALaterChoice(t *testing.T) {
	for _, tc := range []struct {
		name     string
		set      func(e *Engine, h *gpuHost, marker string)
		restarts []string
	}{
		{"cpu-by-choice-running", func(_ *Engine, h *gpuHost, _ string) { h.setting, h.embedder = "0", onCPU }, nil},
		// The move took the embedder away; by choice it is on CPU, not absent.
		{"cpu-by-choice-down", func(_ *Engine, h *gpuHost, _ string) { h.setting = "0" }, []string{"cpu ollama-embed"}},
		{"stack-down", func(_ *Engine, h *gpuHost, _ string) { h.stackDown = true }, nil},
		{"not-in-the-stack", func(e *Engine, _ *gpuHost, _ string) {
			_ = os.WriteFile(filepath.Join(e.Root, ".noo-stack-services"), []byte("# project noomesh\ngateway\n"), 0o644)
		}, nil},
		{"old", func(_ *Engine, _ *gpuHost, m string) {
			_ = os.Chtimes(m, time.Now(), time.Now().Add(-gpuMarkerMaxAge-time.Minute))
		}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, h := gpuEngine(t, "")
			h.embedder = ""
			tc.set(e, h, writeMarker(t, e, embedLost))
			e.gpuFinishInterrupted(context.Background())
			wantRestarts(t, h, tc.restarts...)
			wantRecord(t, e, "")
			if hasMarker(e) {
				t.Fatal("the marker is still there")
			}
		})
	}
}

func TestAResultLeftAtRunningIsEndedAtTheNextStart(t *testing.T) {
	e, _ := gpuEngine(t, "")
	writeMarker(t, e, embedLost)
	e.writeResult("old", Result{OK: true, Op: "gpu-recover", Service: "stack", Status: "running"})
	e.writeResult("other", Result{OK: true, Op: "rebuild", Service: "gateway", Status: "running"})
	// Not while the recovery it belongs to may still run in another process.
	other := &Engine{Root: e.Root, Spool: e.Spool, Logf: t.Logf}
	release, err := other.gpuClaim()
	if err != nil {
		t.Fatal(err)
	}
	e.gpuFinishInterrupted(context.Background())
	if r := readResult(t, e.Spool, "old"); r.Status != "running" {
		t.Fatalf("%+v", r)
	}
	release()
	e.gpuFinishInterrupted(context.Background())
	r := readResult(t, e.Spool, "old")
	if r.OK || r.Status != "failed" || r.GPURecover == nil || !strings.Contains(r.GPURecover.Reason, "stopped while") {
		t.Fatalf("%+v", r)
	}
	wantOutcomes(t, *r.GPURecover, GPUFailed, "ollama-embed fell_back")
	if r := readResult(t, e.Spool, "other"); r.Status != "running" {
		t.Fatalf("%+v", r)
	}
}

func TestGPURecoverTakesNoArguments(t *testing.T) {
	e, h := gpuEngine(t, embedLost)
	r := queue(t, e, "g", Command{Op: "gpu-recover", Service: "stack", Args: []string{"gateway"}})
	if r.OK || !strings.Contains(r.Stderr, "takes no arguments") || len(h.everything) != 0 {
		t.Fatalf("%+v, ran %v", r, h.everything)
	}
}

// The daemon stopped between two containers: the marker is there, the line and
// the container may not be. Its next start puts both back.
func TestAnInterruptedMoveIsFinishedAtTheNextStart(t *testing.T) {
	e, h := gpuEngine(t, "")
	h.embedder = ""
	if err := os.WriteFile(filepath.Join(e.Spool, gpuEmbedMarker), []byte(embedLost), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = e.Run(ctx, 10*time.Millisecond, time.Second) }()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if _, err := os.Stat(filepath.Join(e.Spool, gpuEmbedMarker)); os.IsNotExist(err) {
			break
		}
	}
	cancel()
	<-done
	e.WaitGPURecover()
	wantRestarts(t, h, "cpu ollama-embed")
	wantRecord(t, e, embedLost)
	if h.embedder != onCPU {
		t.Fatalf("embedder %q", h.embedder)
	}
}

// The same, when a recovery is asked for before the start got to it.
func TestARecoveryFinishesAnInterruptedMoveFirst(t *testing.T) {
	e, h := gpuEngine(t, "")
	h.embedder, h.card = "", "lost"
	if err := os.WriteFile(filepath.Join(e.Spool, gpuEmbedMarker), []byte(embedLost), 0o644); err != nil {
		t.Fatal(err)
	}
	_, g := recoverGPU(t, e)
	wantOutcomes(t, g, GPUStillLost, "ollama-embed still_lost")
	wantRestarts(t, h, "cpu ollama-embed")
	wantRecord(t, e, embedLost)
}

func TestTheHeartbeatCarriesTheRecord(t *testing.T) {
	e, _ := gpuEngine(t, embedLost+"$(reboot) lost 1\n")
	beat := func() []GPUDegraded {
		e.writeHeartbeat(stamp(), DefaultHeartbeatInterval)
		hb, err := ReadHeartbeat(e.Spool)
		if err != nil {
			t.Fatal(err)
		}
		if !hb.Supports("gpu-recover") {
			t.Fatalf("ops: %v", hb.Ops)
		}
		return hb.GPUDegraded
	}
	if got := beat(); !reflect.DeepEqual(got, []GPUDegraded{{"ollama-embed", "lost", 1700000000}}) {
		t.Fatalf("got %v", got)
	}
	if err := os.Remove(filepath.Join(e.Root, gpuRecordFile)); err != nil {
		t.Fatal(err)
	}
	if got := beat(); got != nil {
		t.Fatalf("no record, but %v", got)
	}

	raw := func() string {
		beat()
		b, err := os.ReadFile(filepath.Join(e.Spool, HeartbeatFile))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if strings.Contains(raw(), "gpu_recover_pending") {
		t.Fatal("no move, but a pending one")
	}
	at := time.Unix(1700000005, 0)
	if err := os.Chtimes(writeMarker(t, e, embedLost), at, at); err != nil {
		t.Fatal(err)
	}
	var hb struct {
		P map[string]any `json:"gpu_recover_pending"`
	}
	if err := json.Unmarshal([]byte(raw()), &hb); err != nil {
		t.Fatal(err)
	}
	if want := (map[string]any{"service": "ollama-embed", "since": 1700000005.0}); !reflect.DeepEqual(hb.P, want) {
		t.Fatalf("pending %v", hb.P)
	}
}

// A recovery may be asked for before the daemon's start got to the old result.
func TestARecoveryEndsTheResultsOfDeadOnes(t *testing.T) {
	e, _ := gpuEngine(t, embedLost)
	for _, n := range []string{"old", "g"} {
		e.writeResult(n, Result{OK: true, Op: "gpu-recover", Service: "stack", Status: "running"})
	}
	n := 0
	e.Logf = func(f string, a ...any) {
		if strings.Contains(fmt.Sprintf(f, a...), "stopped while") {
			n++
		}
	}
	_, g := recoverGPU(t, e)
	wantOutcomes(t, g, GPURecovered, "ollama-embed recovered")
	r := readResult(t, e.Spool, "old")
	if r.OK || r.Status != "failed" || r.GPURecover == nil || !strings.Contains(r.GPURecover.Reason, "stopped while") {
		t.Fatalf("%+v", r)
	}
	if n != 1 {
		t.Fatalf("ended %d results, its own among them", n)
	}
}

func TestAnUnreadableRecordIsLoggedOnce(t *testing.T) {
	e, _ := gpuEngine(t, "")
	n := 0
	e.Logf = func(f string, a ...any) {
		if strings.Contains(fmt.Sprintf(f, a...), gpuRecordFile) {
			n++
		}
	}
	link := filepath.Join(e.Root, gpuRecordFile)
	for round := 1; round <= 2; round++ {
		if err := os.Symlink("/nowhere", link); err != nil {
			t.Fatal(err)
		}
		for range 3 {
			e.gpuDegraded()
		}
		if n != round {
			t.Fatalf("round %d: logged %d times", round, n)
		}
		if err := os.Remove(link); err != nil {
			t.Fatal(err)
		}
		e.gpuDegraded()
	}
}

// ── the runner ─────────────────────────────────────────────────────────────

func TestCaptureKeepsASuccessWhoseChildHoldsThePipe(t *testing.T) {
	rc, out := ExecRunner{}.Capture(context.Background(), t.TempDir(), "sh", "-c", "echo yes; sleep 20 & exit 0")
	if rc != 0 || out != "yes" {
		t.Fatalf("rc=%d out=%q", rc, out)
	}
	if rc, _ := (ExecRunner{}).Capture(context.Background(), t.TempDir(), "sh", "-c", "sleep 20 & exit 3"); rc != 3 {
		t.Fatalf("rc=%d", rc)
	}
}

// ── the real launcher ──────────────────────────────────────────────────────

// launcherInstall is a scratch install with the repository's own scripts and
// compose files, and the stand-in `docker` of the launcher tests
// (tests/fake_docker_held.py). Docker itself is out of reach.
type launcherInstall struct {
	e     *Engine
	dir   string
	state string
}

func newLauncherInstall(t *testing.T, record string, smi string) *launcherInstall {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("the launcher's lock needs flock(1)")
	}
	for _, bin := range []string{"bash", "python3", "flock", "awk"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Fatalf("this test runs the launcher and needs %s", bin)
		}
	}
	repo, dir := repoRoot(t), t.TempDir()
	root, bin := filepath.Join(dir, "w"), filepath.Join(dir, "bin")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	write := func(path, body string, mode os.FileMode) {
		t.Helper()
		must(os.MkdirAll(filepath.Dir(path), 0o755))
		must(os.WriteFile(path, []byte(body), mode))
	}
	must(os.CopyFS(filepath.Join(root, "scripts"), os.DirFS(filepath.Join(repo, "scripts"))))
	files, err := filepath.Glob(filepath.Join(repo, "docker-compose*.yml"))
	must(err)
	for _, f := range append(files, filepath.Join(repo, "tests", "fake_docker_held.py")) {
		b, err := os.ReadFile(f)
		must(err)
		if strings.HasSuffix(f, ".py") {
			write(filepath.Join(bin, "docker"), string(b), 0o755)
			continue
		}
		write(filepath.Join(root, filepath.Base(f)), string(b), 0o644)
	}
	write(filepath.Join(bin, "nvidia-smi"), "#!/bin/bash\n"+smi+"\n", 0o755)
	write(filepath.Join(bin, "noo"), "#!/bin/sh\ncase \"$*\" in *compose-env*) cat \"$0.compose-env\" 2>/dev/null ;; *) cat >/dev/null 2>&1 ;; esac\nexit 0\n", 0o755)
	write(filepath.Join(bin, "ss"), "#!/bin/sh\nexit 1\n", 0o755)
	write(filepath.Join(bin, "sops"), `#!/bin/sh
for k in POSTGRES_PASSWORD NOO_JWT_SECRET NOO_CLUSTER_SECRET NOO_BUS_KEY_WORKER NOO_BUS_KEY_TRELLION \
         NOO_BROWSER_KEY GRAFANA_PASSWORD REDIS_PASSWORD NOO_AUDIT_HMAC_KEY; do
  echo "$k=x$k"
done
`, 0o755)
	write(filepath.Join(root, "noomesh.yaml"), "compose_env: {}\n", 0o644)
	write(filepath.Join(root, "secrets", "env.sops"), "x\n", 0o644)
	must(os.MkdirAll(filepath.Join(dir, "data"), 0o755))
	write(filepath.Join(root, ".env"), "NOO_DATA_ROOT="+filepath.Join(dir, "data")+
		"\nNOO_BIND_MODE=local\nNOO_SECRETS_BACKEND=sops\nNOO_DEFAULT_PROFILE=standalone\n", 0o644)
	container := func(id, svc, visible string) map[string]string {
		return map[string]string{"id": id, "name": "noo-" + svc, "service": svc, "project": "noomesh", "status": "running", "visible": visible}
	}
	st, err := json.Marshal(map[string]any{
		"containers": []any{container("gw0000000001", "gateway", "all"),
			container("st0000000005", "stunnel-ollama-embed", "all"), container("em0000000006", gpuEmbedder, "void")},
		"hung": nil, "touch_hang": []string{},
		"services": []string{"gateway", "stunnel-ollama-embed", gpuEmbedder, gpuExporter},
		"cfg":      `{"services":{"gateway":{},"stunnel-ollama-embed":{},"ollama-embed":{},"nvidia-exporter":{}}}`,
	})
	must(err)
	// The launcher writes the store's secrets as files on tmpfs. Its default
	// directory belongs to this user's own install, if there is one here.
	shm, err := os.MkdirTemp("/dev/shm", "noo-hostd-test-")
	must(err)
	t.Cleanup(func() { _ = os.RemoveAll(shm) })
	in := &launcherInstall{dir: dir, state: filepath.Join(dir, "state.json")}
	write(in.state, string(st), 0o644)
	for k, v := range map[string]string{
		"PATH": bin + ":" + os.Getenv("PATH"), "HOME": dir, "DOCKER_HOST": "unix://" + filepath.Join(dir, "no-docker"),
		"FAKE_STATE": in.state, "FAKE_LOG": filepath.Join(dir, "docker.log"), "FAKE_RUNTIMES": `{"nvidia":{}}`,
		"NOO_CLI_BIN": filepath.Join(bin, "noo"), "COMPOSE_LOCK_FILE": filepath.Join(dir, "lock"), "TMPDIR": dir, "NOO_SECRET_RUNDIR": shm,
		"NOO_CREATED_GUARD_WAIT": "1", "NO_COLOR": "1", "NOO_COMPOSE_GPU": "", "COMPOSE_PROJECT_NAME": "", "NOO_INSTANCE": "",
	} {
		t.Setenv(k, v)
	}
	shorten(t, &gpuAskPause, 10*time.Millisecond)
	in.e = &Engine{Root: root, Spool: filepath.Join(root, ".noo-host-spool"), Runner: ExecRunner{}, Logf: t.Logf}
	must(os.MkdirAll(in.e.Spool, 0o755))
	if record != "" {
		writeRecord(t, in.e, record)
	}
	return in
}

// container is "<status> <visible>" of a service, empty when it has none.
func (in *launcherInstall) container(t *testing.T, svc string) string {
	t.Helper()
	b, err := os.ReadFile(in.state)
	if err != nil {
		t.Fatal(err)
	}
	var st struct{ Containers []map[string]string }
	if err := json.Unmarshal(b, &st); err != nil {
		t.Fatal(err)
	}
	for _, c := range st.Containers {
		if c["service"] == svc {
			return strings.TrimSpace(c["status"] + " " + c["visible"])
		}
	}
	return ""
}

// edit changes the stand-in Docker's containers.
func (in *launcherInstall) edit(t *testing.T, change func([]map[string]string) []map[string]string) {
	t.Helper()
	read := func() (st map[string]any, cs []map[string]string) {
		b, err := os.ReadFile(in.state)
		if err != nil {
			t.Fatal(err)
		}
		var typed struct{ Containers []map[string]string }
		if json.Unmarshal(b, &st) != nil || json.Unmarshal(b, &typed) != nil {
			t.Fatalf("state: %s", b)
		}
		return st, typed.Containers
	}
	_, cs := read()
	cs = change(cs)
	st, _ := read()
	st["containers"] = cs
	b, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(in.state, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func (in *launcherInstall) ups(t *testing.T) []string {
	t.Helper()
	b, _ := os.ReadFile(filepath.Join(in.dir, "docker.log"))
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if _, svcs, ok := strings.Cut(l, " --force-recreate "); ok {
			out = append(out, svcs)
		}
	}
	return out
}

const (
	smiOK   = "exit 0"
	smiLost = `case "$*" in -L) echo "GPU 0: x"; exit 0 ;; esac; echo "Unable to determine the device handle for GPU0: Unknown Error"; exit 0`
)

func TestTheLauncherPutsBothServicesBackOnTheGPU(t *testing.T) {
	in := newLauncherInstall(t, embedLost+exporterLost, smiOK)
	_, g := recoverGPU(t, in.e)
	wantOutcomes(t, g, GPURecovered, "nvidia-exporter recovered", "ollama-embed recovered")
	if got := in.container(t, gpuEmbedder); got != "running all" {
		t.Fatalf("embedder: %q", got)
	}
	if got := in.container(t, gpuExporter); got != "running" {
		t.Fatalf("exporter: %q", got)
	}
	if got := in.ups(t); !reflect.DeepEqual(got, []string{gpuExporter, gpuEmbedder}) {
		t.Fatalf("recreated %v: each alone, and nothing else", got)
	}
	wantRecord(t, in.e, "")
	if wrote, err := os.ReadDir(os.Getenv("NOO_SECRET_RUNDIR")); err != nil || len(wrote) == 0 {
		t.Fatalf("the secret files are not in this test's own directory: %v", err)
	}
	_, g = recoverGPU(t, in.e)
	wantOutcomes(t, g, GPUNothing)
	if got := in.ups(t); len(got) != 2 {
		t.Fatalf("the second call recreated something: %v", got)
	}
}

func TestTheLauncherPutsTheEmbedderBackOnCPU(t *testing.T) {
	in := newLauncherInstall(t, embedLost, smiOK)
	t.Setenv("FAKE_GPU_BAD", gpuEmbedder)
	_, g := recoverGPU(t, in.e)
	wantOutcomes(t, g, GPUFellBack, "ollama-embed fell_back")
	if got := in.container(t, gpuEmbedder); got != "running void" {
		t.Fatalf("embedder: %q", got)
	}
	if got := in.ups(t); !reflect.DeepEqual(got, []string{gpuEmbedder, gpuEmbedder}) {
		t.Fatalf("recreated %v", got)
	}
	wantRecord(t, in.e, embedLost)
}

func TestTheLaunchersProbeAndSettingDecide(t *testing.T) {
	in := newLauncherInstall(t, embedLost, smiLost)
	_, g := recoverGPU(t, in.e)
	wantOutcomes(t, g, GPUStillLost, "ollama-embed still_lost")
	if g.Card != "lost" {
		t.Fatalf("%+v", g)
	}
	// `compose_env: {NOO_COMPOSE_GPU: 0}` in noomesh.yaml, as `noo config
	// launch-render compose-env` prints it.
	if err := os.WriteFile(filepath.Join(in.dir, "bin", "noo.compose-env"), []byte("NOO_COMPOSE_GPU=0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, g = recoverGPU(t, in.e)
	wantOutcomes(t, g, GPUSkipped, "ollama-embed skipped")
	if got := in.ups(t); len(got) != 0 {
		t.Fatalf("recreated %v", got)
	}
	wantRecord(t, in.e, embedLost)
}

// What the op reads as "busy" is what the launcher prints, and at once.
func TestTheLauncherGivesUpOnAHeldLockAtOnce(t *testing.T) {
	in := newLauncherInstall(t, embedLost, smiOK)
	f, err := os.Create(filepath.Join(in.dir, "lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	rc, stderr := in.e.gpuRestart(context.Background(), gpuEmbedder, false)
	if rc != 1 || !strings.Contains(stderr, composeLockGaveUp) || time.Since(began) > 30*time.Second {
		t.Fatalf("rc=%d after %s: %s", rc, time.Since(began), stderr)
	}
	if got := in.ups(t); len(got) != 0 {
		t.Fatalf("recreated %v", got)
	}
}

// `noo stack stop` leaves no container and no secret files; a recovery must not
// bring either back.
func TestTheLauncherIsNotRunForWhatWasStopped(t *testing.T) {
	in := newLauncherInstall(t, embedLost+exporterLost, smiOK)
	stop := func(args ...string) {
		t.Helper()
		cmd := exec.Command("bash", append([]string{"scripts/noomesh-stop.sh"}, args...)...)
		cmd.Dir = in.e.Root
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	stop(gpuEmbedder)
	// The stand-in's `compose rm` leaves the container; the real one does not.
	in.edit(t, func(cs []map[string]string) []map[string]string {
		return slices.DeleteFunc(cs, func(c map[string]string) bool { return c["service"] == gpuEmbedder })
	})
	writeRecord(t, in.e, embedLost)
	_, g := recoverGPU(t, in.e)
	wantOutcomes(t, g, GPUSkipped, "ollama-embed skipped")

	in.edit(t, func([]map[string]string) []map[string]string { return []map[string]string{} })
	writeRecord(t, in.e, embedLost+exporterLost)
	_, g = recoverGPU(t, in.e)
	wantOutcomes(t, g, GPUSkipped, "nvidia-exporter skipped", "ollama-embed skipped")
	if got := in.ups(t); len(got) != 0 {
		t.Fatalf("recreated %v", got)
	}
	if left, err := os.ReadDir(os.Getenv("NOO_SECRET_RUNDIR")); err != nil || len(left) != 0 {
		t.Fatalf("secret files were written: %v %v", left, err)
	}
}

func TestTheLauncherLooksAgainBeforeItStartsOnCPU(t *testing.T) {
	in := newLauncherInstall(t, "", smiOK)
	in.edit(t, func(cs []map[string]string) []map[string]string {
		for _, c := range cs {
			if c["service"] == gpuEmbedder {
				c["visible"] = "all"
			}
		}
		return cs
	})
	if rc, stderr := in.e.gpuRestart(context.Background(), gpuEmbedder, true); rc != 0 || len(in.ups(t)) != 0 {
		t.Fatalf("rc=%d ups=%v: %s", rc, in.ups(t), stderr)
	}
	if got := in.container(t, gpuEmbedder); got != "running all" {
		t.Fatalf("embedder: %q", got)
	}
}

// A launcher whose child ignores the deadline's TERM and holds the compose lock:
// the child ends too, and the start on CPU gets the lock.
func TestTheDeadlineEndsTheLauncherWithItsChildren(t *testing.T) {
	shorten(t, &gpuCPULockWait, 60*time.Second)
	shorten(t, &groupGrace, 500*time.Millisecond)
	// On a loaded host the deadline may come before the launcher got to its
	// child: then with a longer one.
	for _, bound := range []time.Duration{2 * time.Second, 10 * time.Second, 60 * time.Second} {
		shorten(t, &gpuRestartBound, bound)
		in := newLauncherInstall(t, embedLost, smiOK)
		scripts := filepath.Join(in.e.Root, "scripts")
		if err := os.Rename(filepath.Join(scripts, "noomesh-restart.sh"), filepath.Join(scripts, "real-restart.sh")); err != nil {
			t.Fatal(err)
		}
		standIn := `#!/bin/bash
[ "${NOO_COMPOSE_GPU:-}" != 0 ] || exec bash scripts/real-restart.sh "$@"
. scripts/lib-compose-lock.sh
acquire_compose_lock || exit 1
docker stop em0000000006
export PGID_OF=$$
bash -c 'trap "" TERM; echo "$PGID_OF" > launcher.pid; while :; do sleep 0.2; done'
`
		if err := os.WriteFile(filepath.Join(scripts, "noomesh-restart.sh"), []byte(standIn), 0o755); err != nil {
			t.Fatal(err)
		}
		_, g := recoverGPU(t, in.e)
		pid, err := os.ReadFile(filepath.Join(in.e.Root, "launcher.pid"))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		// With the child alive the start on CPU never gets the lock: "failed".
		wantOutcomes(t, g, GPUFellBack, "ollama-embed fell_back")
		if got := in.container(t, gpuEmbedder); got != "running void" {
			t.Fatalf("embedder: %q", got)
		}
		if !strings.Contains(g.Services[0].Reason, "did not finish in time") {
			t.Fatalf("%+v", g)
		}
		wantRecord(t, in.e, embedLost)
		pgid := strings.TrimSpace(string(pid))
		for end := time.Now().Add(20 * time.Second); len(aliveInGroup(t, pgid)) != 0; time.Sleep(20 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("still in the launcher's group: %v", aliveInGroup(t, pgid))
			}
		}
		return
	}
	t.Fatal("the launcher never got as far as its child")
}

// The launch check's refusal of a NOO_HOST_GID
// (noo-cli/src/commands/bind_sources.rs, gateway_refusal) is the cause that is
// kept, whatever the launcher printed before it.
func TestARefusedHostGIDIsTheCauseThatIsKept(t *testing.T) {
	said := "WARNING: NOO_HOST_GID=0 cannot be used\nan error in another step\n" +
		"REFUSED, configuration error: NOO_HOST_GID=0 cannot be used: the value must be a number\n"
	if why := gpuWhy(1, said); !strings.Contains(why, "REFUSED") || !strings.Contains(why, "NOO_HOST_GID=0") {
		t.Errorf("got %q", why)
	}
}

// aliveInGroup lists a process group's processes. One that has ended and waits
// for its parent (state Z) is not alive, whoever that parent is.
func aliveInGroup(t *testing.T, pgid string) (out []string) {
	t.Helper()
	stats, err := filepath.Glob("/proc/[0-9]*/stat")
	if err != nil || len(stats) == 0 {
		t.Fatalf("/proc: %v", err)
	}
	for _, p := range stats {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		s := string(b)
		// pid (comm) state ppid pgrp
		if f := strings.Fields(s[strings.LastIndex(s, ")")+1:]); len(f) > 2 && f[2] == pgid && f[0] != "Z" {
			out = append(out, s)
		}
	}
	return out
}
