// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//go:build unix

package hostd

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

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
	root := t.TempDir()
	run := &fakeRunner{stdout: map[string]string{"inspect -f {{.State.Running}} api": "true", "inspect -f {{.State.Running}} db": "false"}}
	e := &Engine{Root: root, Runner: run, Logf: func(string, ...any) {}}
	body := `{"at":"2026-11-28T10:00:00Z","kind":"containers_down","down":["api","db"],"remedy":"noo stack restart"}`
	if err := os.WriteFile(e.bootMarkerPath(), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	got := e.bootRestoreFact(context.Background())
	if got == nil || strings.Join(got.Down, ",") != "db" {
		t.Fatalf("fact = %+v, want only db still down", got)
	}
	run.stdout["inspect -f {{.State.Running}} db"] = "true"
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
	root := t.TempDir()
	run := &fakeRunner{stdout: map[string]string{"ps -q": "abc"}}
	e := &Engine{Root: root, Runner: run, Logf: func(string, ...any) {}}
	if err := os.WriteFile(e.bootMarkerPath(), []byte(`{"at":"2026-11-28T10:00:00Z","kind":"docker_unanswered"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if e.bootRestoreFact(context.Background()) == nil {
		t.Fatal("the marker was cleared on 'something runs'")
	}
}

func TestBootDownNamesReadsTheSummaryLine(t *testing.T) {
	in := "boot-restore: started 2; still down: noo-nats (exited 1 12:03), api (exited 137 12:04); not handled (left alone): bbb, ccc and the rest (out of time)\n"
	if got := strings.Join(bootDownNames(in), ","); got != "noo-nats,api,bbb" {
		t.Fatalf("names = %q", got)
	}
}
