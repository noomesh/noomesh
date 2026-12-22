// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package reconcile

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/noomesh/noomesh/node-agent-go/internal/backendreap"
	"github.com/noomesh/noomesh/node-agent-go/internal/backendrt"
	"github.com/noomesh/noomesh/node-agent-go/internal/config"
	dockerpkg "github.com/noomesh/noomesh/node-agent-go/internal/docker"
	"github.com/noomesh/noomesh/node-agent-go/internal/nodelocal"
)

// timed is a reconciler that applied one desired-config document, the way a
// pass does (publishProfileAndEmbedTarget).
func timed(t *testing.T, docs ...string) *Reconciler {
	t.Helper()
	r := &Reconciler{}
	for _, doc := range docs {
		fetchTiming(t, r, doc)
	}
	return r
}

func fetchTiming(t *testing.T, r *Reconciler, doc string) {
	t.Helper()
	var d desiredConfig
	if err := json.Unmarshal([]byte(doc), &d); err != nil {
		t.Fatalf("%s: %v", doc, err)
	}
	r.publishProfileAndEmbedTarget(context.Background(), &tick{desired: &d})
}

func inForce(r *Reconciler) [2]time.Duration {
	return [2]time.Duration{r.leftoverPeriod(), r.tickInterval()}
}

var shippedTiming = [2]time.Duration{10 * time.Minute, 5 * time.Minute}

// What the controller delivers is in force after the pass that fetched it, and
// is what the heartbeat reports, under the same names. The document is the
// one gateway-rust/src/node_timing.rs asserts it delivers.
func TestADeliveredTimingIsInForceAndReported(t *testing.T) {
	r := timed(t, `{"node_timing":{"leftover_grace_secs":120,"reconcile_every_secs":30}}`)
	if got := inForce(r); got != [2]time.Duration{2 * time.Minute, 30 * time.Second} {
		t.Fatalf("in force %v", got)
	}
	b, err := json.Marshal(r.NodeTimingReport())
	if err != nil || string(b) != `{"leftover_grace_secs":120,"reconcile_every_secs":30}` {
		t.Fatalf("reported %s %v", b, err)
	}
	// The next fetch without the settings (the operator removed them, or an
	// older controller answers) is the defaults again.
	fetchTiming(t, r, `{}`)
	if got := inForce(r); got != shippedTiming {
		t.Fatalf("after an answer without node_timing: %v", got)
	}
}

// Nothing delivered yet, an older controller's answer, an empty object, a null
// and a name this agent does not know are all the shipped defaults.
func TestNothingDeliveredIsTheDefaults(t *testing.T) {
	for _, docs := range [][]string{nil, {`{"placements":[]}`}, {`{"node_timing":{}}`}, {`{"node_timing":null}`},
		{`{"node_timing":{"leftover_grace_secs":null}}`}, {`{"node_timing":{"a_newer_setting_secs":7}}`}} {
		if got := inForce(timed(t, docs...)); got != shippedTiming {
			t.Errorf("%v: %v", docs, got)
		}
	}
}

// The limits, ends included. A value outside them or not a whole number is
// refused alone: the one in force stays, whether that is the default or an
// earlier delivery, and the other setting is applied.
func TestADeliveredValueOutsideTheLimitsKeepsTheOneInForce(t *testing.T) {
	const before = `{"node_timing":{"leftover_grace_secs":180,"reconcile_every_secs":60}}`
	for _, v := range []string{"120", "600", "86400"} {
		if got := timed(t, `{"node_timing":{"leftover_grace_secs":`+v+`}}`).leftoverPeriod(); fmt.Sprint(int(got/time.Second)) != v {
			t.Errorf("grace %s: %v", v, got)
		}
	}
	for _, v := range []string{"30", "299", "300"} {
		if got := timed(t, `{"node_timing":{"reconcile_every_secs":`+v+`}}`).tickInterval(); fmt.Sprint(int(got/time.Second)) != v {
			t.Errorf("tick %s: %v", v, got)
		}
	}
	for _, v := range []string{"119", "86401", "0", "-1", "150.5", `"180"`, "true", "[]", "99999999999999999999"} {
		doc := `{"node_timing":{"leftover_grace_secs":` + v + `,"reconcile_every_secs":45}}`
		if got := inForce(timed(t, doc)); got != [2]time.Duration{10 * time.Minute, 45 * time.Second} {
			t.Errorf("grace %s on a fresh agent: %v", v, got)
		}
		if got := inForce(timed(t, before, doc)); got != [2]time.Duration{3 * time.Minute, 45 * time.Second} {
			t.Errorf("grace %s after 180: %v", v, got)
		}
	}
	for _, v := range []string{"29", "301", "0", "-1", "30.5", `"60"`} {
		doc := `{"node_timing":{"leftover_grace_secs":240,"reconcile_every_secs":` + v + `}}`
		if got := inForce(timed(t, before, doc)); got != [2]time.Duration{4 * time.Minute, time.Minute} {
			t.Errorf("tick %s after 60: %v", v, got)
		}
	}
	for _, v := range []string{"5", `"x"`, "[]"} {
		if got := inForce(timed(t, before, `{"node_timing":`+v+`}`)); got != [2]time.Duration{3 * time.Minute, time.Minute} {
			t.Errorf("node_timing %s: %v", v, got)
		}
	}
}

// A refused value is in the log once, by name with its range, not once a
// pass; a good value in between makes it news again.
func TestARefusedTimingIsLoggedOnce(t *testing.T) {
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	const bad, good = `{"node_timing":{"leftover_grace_secs":5}}`, `{"node_timing":{"leftover_grace_secs":120}}`
	r := timed(t, bad, bad, bad)
	count := func() int { return strings.Count(buf.String(), "reconcile.node_timing_refused") }
	if count() != 1 || !strings.Contains(buf.String(), "node_timing.leftover_grace_secs") || !strings.Contains(buf.String(), "allowed 120 to 86400") {
		t.Fatalf("log:\n%s", buf.String())
	}
	fetchTiming(t, r, good)
	fetchTiming(t, r, bad)
	if count() != 2 {
		t.Fatalf("logged %d times:\n%s", count(), buf.String())
	}
}

// A desiredConfig without a `node_timing` field decodes the rest of a document
// that carries the key. oldDesiredConfig is a copy kept in this package: it has
// the decoding rule an earlier agent has (json.Unmarshal into a struct, unknown
// keys not refused) and a subset of its fields, and is not that agent's code.
func TestADesiredConfigWithoutTheFieldDecodesBesideNodeTiming(t *testing.T) {
	var old oldDesiredConfig
	if err := json.Unmarshal([]byte(`{"node":{"node_id":"node-a"},"node_timing":{"leftover_grace_secs":120,"reconcile_every_secs":30}}`), &old); err != nil || old.Node == nil || old.Node.NodeID != "node-a" {
		t.Fatalf("%+v %v", old, err)
	}
}

// The tick is the shorter of the setting and what the Ollama re-verify needs.
func TestTheReconcileTickKeepsTheVerifyCadence(t *testing.T) {
	r := timed(t, `{"node_timing":{"reconcile_every_secs":60}}`)
	r.ollamaVerify = &ollamaVerifyLoop{every: 30 * time.Second}
	if got := r.tickInterval(); got != 15*time.Second {
		t.Fatalf("tick %v, want 15s", got)
	}
	r.ollamaVerify.every = 10 * time.Minute
	if got := r.tickInterval(); got != time.Minute {
		t.Fatalf("tick %v, want 1m", got)
	}
}

// A tick that a pass changed is in force from that pass on, with no restart:
// the ticker started at five minutes, and the next pass still comes soon.
func TestATickAppliedByAPassNeedsNoRestart(t *testing.T) {
	setFirstPass(t, time.Millisecond, 0)
	r := &Reconciler{client: http.DefaultClient, cfg: &config.Config{ControllerURL: "http://127.0.0.1:1"},
		ollamaVerify: &ollamaVerifyLoop{every: time.Hour}}
	passes, done := 0, make(chan struct{})
	r.onPass = func(context.Context) {
		switch passes++; passes {
		case 1:
			r.Nudge()
		case 2:
			r.ollamaVerify.every = 20 * time.Millisecond
		case 3:
			close(done)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() { r.Run(ctx); close(stopped) }()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Error("the pass after the change never came: the ticker kept its first interval")
	}
	cancel()
	<-stopped
}

// The controller is the only source: no agent code, unit or env template names
// the settings as an environment variable, the node's own file cannot set
// them, and the one place they are read is the desired-config answer.
func TestNoNodeCodeReadsTheTimingsFromTheNodesOwnFile(t *testing.T) {
	for k := range nodelocal.Keys {
		if strings.Contains(k, "LEFTOVER") || strings.Contains(k, "RECONCILE") || strings.Contains(k, "NODE_TIMING") {
			t.Errorf("the node's own file can set %s", k)
		}
	}
	var readers []string
	files := 0
	err := filepath.WalkDir("../..", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || strings.HasSuffix(p, "_test.go") {
			return err
		}
		inDeploy := strings.Contains(filepath.ToSlash(p), "/deploy/")
		if !strings.HasSuffix(p, ".go") && !inDeploy {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		files++
		for _, name := range []string{"NOO_LEFTOVER_GRACE", "NOO_RECONCILE_EVERY", "NOO_NODE_TIMING"} {
			if bytes.Contains(b, []byte(name)) {
				t.Errorf("%s names %s", p, name)
			}
		}
		if bytes.Contains(b, []byte(`"leftover_grace_secs"`)) || bytes.Contains(b, []byte(`json:"node_timing"`)) {
			readers = append(readers, filepath.Base(p))
		}
		return nil
	})
	if err != nil || files < 100 {
		t.Fatalf("read %d files: %v", files, err)
	}
	if slices.Sort(readers); !slices.Equal(readers, []string{"node_timing.go", "reconcile.go"}) {
		t.Fatalf("the settings are read in %v", readers)
	}
	src, err := os.ReadFile("node_timing.go")
	if err != nil || bytes.Contains(src, []byte("Getenv")) || bytes.Contains(src, []byte("LookupEnv")) || bytes.Contains(src, []byte("ReadFile")) {
		t.Fatalf("node_timing.go reads the environment or a file (%v)", err)
	}
	src, err = os.ReadFile("../agent/agent.go")
	if err != nil || !bytes.Contains(src, []byte("a.hb.SetNodeTiming(rec.NodeTimingReport)")) {
		t.Fatalf("the heartbeat does not report the settings in force (%v)", err)
	}
}

// With the shortest grace, a removal needs that long AND three passes:
// neither many quick passes nor two slow ones are enough.
func TestTheShortestGraceKeepsBothRules(t *testing.T) {
	short := func() (*Reconciler, *[]dockerpkg.LeftoverBackend) {
		r, removed := sweeper(t)
		r.leftoverHold.secs.Store(120)
		return r, removed
	}
	r, removed := short()
	if got := sweepPasses(t, r, removed, leftoverDesired(), adoptedOllama, leftoverOllama(), 6, 20*time.Second); len(got) != 0 {
		t.Fatalf("removed inside two minutes: %+v", got)
	}
	r, removed = short()
	if got := sweepPasses(t, r, removed, leftoverDesired(), adoptedOllama, leftoverOllama(), 2, time.Hour); len(got) != 0 {
		t.Fatalf("removed after two passes: %+v", got)
	}
	r, removed = short()
	if got := sweepPasses(t, r, removed, leftoverDesired(), adoptedOllama, leftoverOllama(), 3, time.Minute); len(got) != 1 {
		t.Fatalf("not removed after three passes over two minutes: %+v", got)
	}
}

// The floor is held where the removal is decided: a period under it that
// reached the reconciler some other way is the default.
func TestAGraceUnderTheFloorIsTheDefault(t *testing.T) {
	r, removed := sweeper(t)
	r.leftoverHold.secs.Store(1)
	if got := sweepPasses(t, r, removed, leftoverDesired(), adoptedOllama, leftoverOllama(), 5, 2*time.Minute); len(got) != 0 {
		t.Fatalf("removed under the default grace: %+v", got)
	}
}

// The report carries the node's own grace and the container id, and the
// removal time counts the three passes when they take longer than the grace.
func TestTheReportCarriesTheGraceTheIdAndTheRemovalTime(t *testing.T) {
	for _, c := range []struct {
		tick time.Duration
		at   string
	}{{0, "2026-12-01T10:10:00Z"}, {30 * time.Second, "2026-12-01T10:02:00Z"}} {
		r, removed := sweeper(t)
		r.leftoverHold.secs.Store(120)
		r.passEvery.secs.Store(int64(c.tick / time.Second))
		sweepPasses(t, r, removed, leftoverDesired(), adoptedOllama, leftoverOllama(), 1, 0)
		ls, _, _ := backendreap.ReportLeftovers(sweepStart)
		if len(ls) != 1 || ls[0].GraceSecs != 120 || ls[0].ContainerID != "id-ollama" || ls[0].RemovesAt != c.at {
			t.Fatalf("tick %v: report %+v", c.tick, ls)
		}
	}
}

// adoptedPasses runs one five-minute pass per id, the adopted runtime
// running under that id ("!" = it could not be read), and answers how many
// removals each pass had made by its end.
func adoptedPasses(t *testing.T, ids ...string) []int {
	t.Helper()
	r, removed := sweeper(t)
	r.listManagedFn = func(context.Context) ([]dockerpkg.ManagedContainer, error) { return leftoverOllama(), nil }
	var out []int
	for i, id := range ids {
		cur := sweepStart.Add(time.Duration(i) * 5 * time.Minute)
		r.reapNow = func() time.Time { return cur }
		r.adoptedIDFn = func(context.Context) (string, error) {
			if id == "!" {
				return "", errors.New("docker did not answer")
			}
			return id, nil
		}
		r.passSeq++
		r.sweepAgentLeftovers(context.Background(), &tick{desired: leftoverDesired(), native: adoptedOllama})
		out = append(out, len(*removed))
	}
	return out
}

// The adopted runtime recreated between two passes, serving again by the
// second: the grace starts again at the pass that sees the new container.
func TestARecreatedAdoptedRuntimeRestartsTheGrace(t *testing.T) {
	if got := adoptedPasses(t, "rt-1", "rt-1", "rt-1"); got[1] != 0 || got[2] != 1 {
		t.Fatalf("same runtime: removals %v", got)
	}
	if got := adoptedPasses(t, "rt-1", "rt-1", "rt-2", "rt-2", "rt-2"); got[3] != 0 || got[4] != 1 {
		t.Fatalf("recreated runtime: removals %v, want none before a fresh grace", got)
	}
}

// A pass that could not read the runtime's id removes nothing and starts the
// grace again.
func TestAnUnreadAdoptedRuntimeRestartsTheGrace(t *testing.T) {
	if got := adoptedPasses(t, "rt-1", "rt-1", "!", "rt-1", "rt-1", "rt-1"); got[4] != 0 || got[5] != 1 {
		t.Fatalf("removals %v, want none before a fresh grace", got)
	}
	if got := adoptedPasses(t, "!", "!", "!", "!"); got[3] != 0 {
		t.Fatalf("removals %v while the runtime was never read", got)
	}
}

// A swept leftover is off the reported list when its pass ends; another
// leftover stays on it.
func TestASweptLeftoverIsOffTheReportedList(t *testing.T) {
	r, removed := sweeper(t)
	retired := dockerpkg.ManagedContainer{ID: "id-h", Name: "noo-harness", Created: beforeUnix, State: "running",
		Labels: map[string]string{"noo.managed-by": "node-agent-go", "noo.backend": "harness"}}
	if got := sweepPasses(t, r, removed, leftoverDesired(), adoptedOllama, append(leftoverOllama(), retired), 3, 5*time.Minute); len(got) != 1 {
		t.Fatalf("removed %+v", got)
	}
	ls, judged, _ := backendreap.ReportLeftovers(sweepStart)
	if !judged || len(ls) != 1 || ls[0].Container != "noo-harness" {
		t.Fatalf("report %+v judged %v, want the retired container alone", ls, judged)
	}
}

// A removal that fails keeps the entry: the container still runs.
func TestAFailedRemovalKeepsTheEntry(t *testing.T) {
	r, removed := sweeper(t)
	r.removeLeftoverFn = func(context.Context, dockerpkg.HostGuard, dockerpkg.LeftoverBackend) ([]string, error) {
		return nil, errors.New("docker did not answer")
	}
	sweepPasses(t, r, removed, leftoverDesired(), adoptedOllama, leftoverOllama(), 3, 5*time.Minute)
	if ls, _, _ := backendreap.ReportLeftovers(sweepStart); len(ls) != 1 || ls[0].Container != "noo-ollama" {
		t.Fatalf("report %+v", ls)
	}
}

// On the controller's own node the adopted runtime is the stack's container,
// read from Docker; a read Docker refuses is an error, never "no container".
// A native runtime has no container and Docker is not asked.
func TestTheAdoptedRuntimeIsReadFromDockerOnTheStackLane(t *testing.T) {
	fail := false
	daemon := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if fail || !strings.HasSuffix(req.URL.Path, "/containers/json") {
			w.WriteHeader(500)
			_, _ = w.Write([]byte(`{"message":"no"}`))
			return
		}
		_, _ = w.Write([]byte(`[{"Id":"rt-1","Names":["/noo-ollama-embed"],"State":"running","Labels":{"com.docker.compose.service":"ollama-embed"}}]`))
	}))
	t.Cleanup(daemon.Close)
	t.Setenv("DOCKER_HOST", "tcp://"+strings.TrimPrefix(daemon.URL, "http://"))
	dc, err := dockerpkg.NewClient(http.DefaultClient, "http", "test", false)
	if err != nil {
		t.Fatal(err)
	}
	r := &Reconciler{docker: dc, native: backendrt.NewStackAt("http://127.0.0.1:1")}
	if id, err := r.adoptedID(t.Context()); err != nil || id != "rt-1" {
		t.Fatalf("stack: %q %v", id, err)
	}
	fail = true
	if id, err := r.adoptedID(t.Context()); err == nil {
		t.Fatalf("a refused read answered %q", id)
	}
	r.native = backendrt.NewNativeAt("http://127.0.0.1:1")
	if id, err := r.adoptedID(t.Context()); err != nil || id != "" {
		t.Fatalf("native: %q %v", id, err)
	}
}
