// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//go:build unix

package hostd

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// noBootFactCache: the fact is cached for a minute in production; a test that
// changes what Docker says between two calls needs every call evaluated.
func noBootFactCache(t *testing.T) {
	t.Helper()
	ttl := bootFactTTL
	bootFactTTL = 0
	t.Cleanup(func() { bootFactTTL = ttl })
}

func readMarker(t *testing.T, f *bootFixture) (BootRestoreFact, bool) {
	t.Helper()
	b, err := os.ReadFile(f.e.bootMarkerPath())
	if err != nil {
		return BootRestoreFact{}, false
	}
	var m BootRestoreFact
	if jerr := json.Unmarshal(b, &m); jerr != nil {
		t.Fatalf("marker is not JSON: %v: %s", jerr, b)
	}
	return m, true
}

// A container Docker left down is named in the marker, and the fact reports
// it while it stays down.
func TestBootRestoreWarnLeavesAMarkerNamingTheContainersLeftDown(t *testing.T) {
	f := newBootFixture(t)
	f.hang(t, "mounts.bbb", 0)
	f.run(t)
	m, ok := readMarker(t, f)
	if !ok || m.Kind != bootKindDown || len(m.Down) != 1 || m.Down[0] != "bbb" || m.Remedy != "noo stack restart" {
		t.Fatalf("marker = %+v (present %v), want containers_down naming bbb with the restart remedy", m, ok)
	}
}

// Docker that never answers the list: nothing can be named, the kind says so.
func TestBootRestoreDockerNeverAnsweredLeavesAnUnansweredMarker(t *testing.T) {
	f := newBootFixture(t)
	f.hang(t, "ps.ps", 0)
	bootListWindow = 5 * time.Second
	f.run(t)
	if m, ok := readMarker(t, f); !ok || m.Kind != bootKindDockerUnanswered {
		t.Fatalf("marker = %+v (present %v), want docker_unanswered", m, ok)
	}
}

// A clean run leaves no marker, and a marker from an earlier boot is cleared
// by the next run.
func TestBootRestoreCleanRunClearsAnOldMarker(t *testing.T) {
	f := newBootFixture(t)
	if err := os.WriteFile(f.e.bootMarkerPath(), []byte(`{"at":"2026-01-01T00:00:00Z","kind":"containers_down","down":["x"]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	f.run(t)
	if _, ok := readMarker(t, f); ok {
		t.Fatal("a clean boot-restore left or kept a marker")
	}
}

// The fact is true only while a named container is down: running again, or
// gone, clears the marker; a probe that cannot answer keeps it.
func TestBootRestoreFactClearsWhenTheContainersRun(t *testing.T) {
	noBootFactCache(t)
	root := t.TempDir()
	run := &fakeRunner{stdout: map[string]string{"-f {{.State.Running}} -- api": "true", "-f {{.State.Running}} -- db": "false"}}
	e := &Engine{Root: root, Runner: run, Logf: func(string, ...any) {}}
	body := `{"at":"2026-11-28T10:00:00Z","kind":"containers_down","down":["api","db"],"remedy":"noo stack restart"}`
	if err := os.WriteFile(e.bootMarkerPath(), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	got := e.bootRestoreFact(context.Background())
	if got == nil || strings.Join(got.Down, ",") != "db" {
		t.Fatalf("fact = %+v, want only db still down", got)
	}
	run.stdout["-f {{.State.Running}} -- db"] = "true"
	if e.bootRestoreFact(context.Background()) != nil {
		t.Fatal("fact still reported with every container running")
	}
	if _, err := os.Stat(e.bootMarkerPath()); err == nil {
		t.Fatal("the marker was not cleared")
	}
}

// Docker never answered: the marker names the core services the run meant to
// start and clears only when EVERY one runs, not when any container does.
func TestBootRestoreDockerUnansweredClearsOnlyWhenEveryCoreServiceRuns(t *testing.T) {
	noBootFactCache(t)
	f := newBootFixture(t)
	f.hang(t, "ps.ps", 0)
	bootListWindow = 5 * time.Second
	if err := os.WriteFile(f.e.Root+"/docker-compose.cluster.yml", []byte("services:\n  gateway:\n    profiles: [\"controller\"]\n  noo-nats:\n    profiles: [\"controller\"]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f.run(t)
	m, ok := readMarker(t, f)
	if !ok || m.Kind != bootKindDockerUnanswered || m.Project != "noomesh" || strings.Join(m.Services, ",") != "gateway,noo-nats" {
		t.Fatalf("marker = %+v (present %v), want the project and both core services recorded", m, ok)
	}
	run := &fakeRunner{stdout: map[string]string{"service=gateway": "abc"}}
	e := &Engine{Root: f.e.Root, Runner: run, Logf: func(string, ...any) {}}
	got := e.bootRestoreFact(context.Background())
	if got == nil || strings.Join(got.Down, ",") != "noo-nats" {
		t.Fatalf("fact = %+v, want noo-nats still missing while gateway runs", got)
	}
	run.stdout["service=noo-nats"] = "def"
	if e.bootRestoreFact(context.Background()) != nil {
		t.Fatal("fact still reported with every core service running")
	}
}

// No project resolved: nothing to check against, so the marker is kept even
// though some container runs.
func TestBootRestoreUnansweredMarkerWithoutAListIsKept(t *testing.T) {
	noBootFactCache(t)
	root := t.TempDir()
	run := &fakeRunner{stdout: map[string]string{"ps -q": "abc"}}
	e := &Engine{Root: root, Runner: run, Logf: func(string, ...any) {}}
	if err := os.WriteFile(e.bootMarkerPath(), []byte(`{"at":"2026-11-28T10:00:00Z","kind":"docker_unanswered"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	got := e.bootRestoreFact(context.Background())
	if got == nil || !strings.Contains(got.Note, "next boot") {
		t.Fatalf("fact = %+v, want it kept and saying it clears at the next boot", got)
	}
}

func TestBootDownNamesReadsTheSummaryLine(t *testing.T) {
	in := "boot-restore: started 2; still down: noo-nats (exited 1 12:03), api (exited 137 12:04); not handled (left alone): bbb, ccc and the rest (out of time)\n"
	names, more := bootDownNames(in)
	if got := strings.Join(names, ","); got != "noo-nats,api,bbb" || more != 0 {
		t.Fatalf("names = %q", got)
	}
}

func writeRaw(t *testing.T, e *Engine, body string) {
	t.Helper()
	if err := os.WriteFile(e.bootMarkerPath(), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// The marker is untrusted input: a hostile or oversized file is reported as
// unreadable, nothing from it is echoed, and Docker is never asked.
func TestBootRestoreHostileMarkerIsUnreadableAndNotEchoed(t *testing.T) {
	noBootFactCache(t)
	for name, body := range map[string]string{
		"option-like name": `{"at":"2026-11-28T10:00:00Z","kind":"containers_down","down":["--privileged"]}`,
		"shell in name":    `{"at":"2026-11-28T10:00:00Z","kind":"containers_down","down":["a;rm -rf /"]}`,
		"bad kind":         `{"at":"2026-11-28T10:00:00Z","kind":"evil","down":["a"]}`,
		"bad time":         `{"at":"yesterday","kind":"containers_down","down":["a"]}`,
		"bad project":      `{"at":"2026-11-28T10:00:00Z","kind":"docker_unanswered","project":"p q","services":["a"]}`,
		"too many names":   `{"at":"2026-11-28T10:00:00Z","kind":"containers_down","down":["` + strings.Repeat(`a","`, 40) + `a"]}`,
		"oversized":        `{"at":"2026-11-28T10:00:00Z","kind":"containers_down","down":["a"],"pad":"` + strings.Repeat("x", 9000) + `"}`,
		"not json":         `not json`,
	} {
		run := &fakeRunner{}
		e := &Engine{Root: t.TempDir(), Runner: run, Logf: func(string, ...any) {}}
		writeRaw(t, e, body)
		got := e.bootRestoreFact(context.Background())
		if got == nil || got.Kind != bootKindUnreadable || len(got.Down) != 0 || got.Project != "" || got.Remedy != bootRestoreRemedy {
			t.Errorf("%s: fact = %+v, want an empty unreadable fact", name, got)
		}
		if len(run.calls) != 0 {
			t.Errorf("%s: docker was asked about an unreadable marker: %v", name, run.calls)
		}
	}
}

// The remedy is the constant whatever the file says, and the time is re-formatted.
func TestBootRestoreFactTakesNoRemedyFromTheFile(t *testing.T) {
	noBootFactCache(t)
	run := &fakeRunner{stdout: map[string]string{"-- db": "false"}}
	e := &Engine{Root: t.TempDir(), Runner: run, Logf: func(string, ...any) {}}
	writeRaw(t, e, `{"at":"2026-11-28T12:00:00+02:00","kind":"containers_down","down":["db"],"remedy":"rm -rf /"}`)
	got := e.bootRestoreFact(context.Background())
	if got == nil || got.Remedy != "noo stack restart" || got.At != "2026-11-28T10:00:00Z" {
		t.Fatalf("fact = %+v", got)
	}
	for _, c := range run.calls {
		if strings.Join(c, " ") != "docker inspect --type container -f {{.State.Running}} -- db" {
			t.Errorf("unexpected docker call %v", c)
		}
	}
}

// A container the operator removed on purpose ends the marker. The real runner
// returns empty stdout on a failure, so "gone" is decided from the list.
func TestBootRestoreRemovedContainerEndsTheMarkerButAFailedListKeepsIt(t *testing.T) {
	noBootFactCache(t)
	body := `{"at":"2026-11-28T10:00:00Z","kind":"containers_down","down":["old"]}`
	run := &fakeRunner{rc: map[string]int{"inspect --type container": 1}}
	e := &Engine{Root: t.TempDir(), Runner: run, Logf: func(string, ...any) {}}
	writeRaw(t, e, body)
	if got := e.bootRestoreFact(context.Background()); got != nil {
		t.Fatalf("a removed container still counted as down: %+v", got)
	}
	if _, err := os.Stat(e.bootMarkerPath()); err == nil {
		t.Fatal("the marker was not cleared")
	}
	// Inspect and the list both fail: unknown, so still down.
	run = &fakeRunner{rc: map[string]int{"inspect --type container": 1, "ps -a -q": 1}}
	e = &Engine{Root: t.TempDir(), Runner: run, Logf: func(string, ...any) {}}
	writeRaw(t, e, body)
	if got := e.bootRestoreFact(context.Background()); got == nil || len(got.Down) != 1 {
		t.Fatalf("an unknown container was dropped: %+v", got)
	}
}

// hungRunner blocks every docker call until released (ignoring the context, the
// worst case: only the overall deadline can free the caller).
type hungDocker struct {
	release chan struct{}
	started chan struct{}
}

func (h *hungDocker) Run(context.Context, string, []string, string, ...string) (int, string) {
	return 0, ""
}
func (h *hungDocker) Capture(context.Context, string, string, ...string) (int, string) {
	select {
	case h.started <- struct{}{}:
	default:
	}
	<-h.release
	return 1, ""
}

// One deadline for the whole evaluation; a second caller does not queue behind
// the first; both report the marker as written with a note.
func TestBootRestoreFactHungDockerReturnsWithinTheCapAndDoesNotBlockASecondCaller(t *testing.T) {
	noBootFactCache(t)
	c := bootFactCap
	bootFactCap = 300 * time.Millisecond
	t.Cleanup(func() { bootFactCap = c })
	h := &hungDocker{release: make(chan struct{}), started: make(chan struct{}, 1)}
	t.Cleanup(func() { close(h.release) })
	e := &Engine{Root: t.TempDir(), Runner: h, Logf: func(string, ...any) {}}
	writeRaw(t, e, `{"at":"2026-11-28T10:00:00Z","kind":"containers_down","down":["a","b","c","d","e"]}`)
	t0 := time.Now()
	got := e.bootRestoreFact(context.Background())
	if el := time.Since(t0); el > 3*time.Second {
		t.Fatalf("returned after %s, want about the %s cap (not one per container)", el, bootFactCap)
	}
	if got == nil || got.Kind != bootKindDown || got.Note == "" || len(got.Down) != 5 {
		t.Fatalf("fact = %+v, want the marker as written with a note", got)
	}
	t0 = time.Now()
	if second := e.bootRestoreFact(context.Background()); second == nil || time.Since(t0) > time.Second {
		t.Fatalf("a second caller stalled (%s) or got %+v", time.Since(t0), second)
	}
}

// A give-up that names nothing is not "all running": the marker is kept and
// says so, and Docker is not asked.
func TestBootRestoreContainersDownWithNoNamesIsKept(t *testing.T) {
	noBootFactCache(t)
	run := &fakeRunner{}
	e := &Engine{Root: t.TempDir(), Runner: run, Logf: func(string, ...any) {}}
	writeRaw(t, e, `{"at":"2026-11-28T10:00:00Z","kind":"containers_down"}`)
	got := e.bootRestoreFact(context.Background())
	if got == nil || got.Kind != bootKindDown || got.Note != "the containers could not be named" {
		t.Fatalf("fact = %+v, want containers_down saying the containers could not be named", got)
	}
	if _, err := os.Stat(e.bootMarkerPath()); err != nil {
		t.Fatal("the marker was cleared")
	}
}

// More than 32 names: the first 32 are kept, the rest counted, and the marker
// does not clear when the kept ones run.
func TestBootRestoreTruncatedListIsCountedAndDoesNotClearOnTheKeptNames(t *testing.T) {
	noBootFactCache(t)
	var toks []string
	for i := 0; i < 40; i++ {
		toks = append(toks, fmt.Sprintf("c%02d", i))
	}
	names, more := bootDownNames("boot-restore: started 1; still down: " + strings.Join(toks, ", ") + "\n")
	if len(names) != 32 || more != 8 || names[0] != "c00" {
		t.Fatalf("names %d more %d, want the first 32 and 8 more", len(names), more)
	}
	run := &fakeRunner{stdout: map[string]string{"-f {{.State.Running}}": "true"}} // every kept name runs
	e := &Engine{Root: t.TempDir(), Runner: run, Logf: func(string, ...any) {}}
	b, _ := json.Marshal(BootRestoreFact{At: "2026-11-28T10:00:00Z", Kind: bootKindDown, Down: names, More: more})
	writeRaw(t, e, string(b))
	got := e.bootRestoreFact(context.Background())
	if got == nil || got.More != 8 || !strings.Contains(got.Note, "8 more") || !strings.Contains(got.Note, "next boot") {
		t.Fatalf("fact = %+v, want it kept, counting 8 more", got)
	}
	if _, err := os.Stat(e.bootMarkerPath()); err != nil {
		t.Fatal("the marker was cleared on the kept names")
	}
}

type panicDocker struct{}

func (panicDocker) Run(context.Context, string, []string, string, ...string) (int, string) {
	return 0, ""
}

func (panicDocker) Capture(context.Context, string, string, ...string) (int, string) { panic("boom") }

// A panic in the evaluation is logged, frees the slot and leaves the last known
// fact; the next call evaluates again instead of being stuck "in flight".
func TestBootRestoreEvaluationPanicFreesTheSlot(t *testing.T) {
	noBootFactCache(t)
	var logged []string
	e := &Engine{Root: t.TempDir(), Runner: panicDocker{}, Logf: func(f string, a ...any) { logged = append(logged, fmt.Sprintf(f, a...)) }}
	writeRaw(t, e, `{"at":"2026-11-28T10:00:00Z","kind":"containers_down","down":["a"]}`)
	for i := 0; i < 2; i++ {
		if got := e.bootRestoreFact(context.Background()); got == nil || got.Kind != bootKindDown {
			t.Fatalf("call %d: fact = %+v, want the marker as written", i, got)
		}
	}
	if len(logged) != 2 || !strings.Contains(logged[0], "panicked") {
		t.Fatalf("logs = %v, want a panic line per call (so the slot was free the second time)", logged)
	}
	e.bootFact.mu.Lock()
	inflight := e.bootFact.inflight
	e.bootFact.mu.Unlock()
	if inflight {
		t.Fatal("inflight stuck after a panic")
	}
}

// A panic in the facts collection must not leave the facts lock held.
func TestCachedHostFactsReleasesTheLockOnAPanic(t *testing.T) {
	hostFactsCache.mu.Lock()
	saved, savedAt := hostFactsCache.last, hostFactsCache.at
	hostFactsCache.last = nil
	hostFactsCache.mu.Unlock()
	t.Cleanup(func() {
		hostFactsCache.mu.Lock()
		hostFactsCache.last, hostFactsCache.at = saved, savedAt
		hostFactsCache.mu.Unlock()
	})
	func() {
		defer func() { _ = recover() }()
		cachedHostFacts(context.Background(), panicDocker{}) // CollectHostFacts runs commands through it
	}()
	locked := make(chan struct{})
	go func() { hostFactsCache.mu.Lock(); hostFactsCache.mu.Unlock(); close(locked) }()
	select {
	case <-locked:
	case <-time.After(2 * time.Second):
		t.Fatal("the facts lock is still held after a panic")
	}
}
