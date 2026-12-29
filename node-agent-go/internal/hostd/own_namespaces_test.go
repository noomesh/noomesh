// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

//go:build unix

package hostd

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const nsForeign = "docker.io/library/"

// putPins writes a pins file whose one add-on has this image.
func putPins(t *testing.T, root, name, ref, pulledFrom string) {
	t.Helper()
	pin := fmt.Sprintf(`{"rhaddon":{"version":"1.0.0","images":{"main":%q},"pulled_from":%q}}`, ref, pulledFrom)
	if err := os.WriteFile(filepath.Join(root, name), []byte(pin), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestTheInstallsNamespacesAreTheStacksAndItsPinnedAddOns(t *testing.T) {
	e, _ := testEngine(t)
	if got := e.ownNamespaces(); !slices.Equal(got, []string{nsNoo}) {
		t.Errorf("no add-on: %v", got)
	}
	putPins(t, e.Root, "addons.lock", nsAddon+"rhaddon@sha256:"+h64("1"), "")
	putPins(t, e.Root, "addons.lock.prev", nsAddon+"rhold@sha256:"+h64("2"), "addons.example.com/rhowner")
	want := []string{nsNoo, nsAddon + "rhaddon/", "addons.example.com/rhowner/rhold/"}
	if got := e.ownNamespaces(); !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	// What cannot be read adds nothing, and is logged.
	var logs []string
	e.Logf = func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) }
	if err := os.WriteFile(filepath.Join(e.Root, "addons.lock"), []byte("{"), 0o644); err != nil {
		t.Fatal(err)
	}
	putPins(t, e.Root, "addons.lock.prev", nsAddon+"rhaddon:latest", "")
	if got := e.ownNamespaces(); !slices.Equal(got, []string{nsNoo}) || len(logs) != 1 || !strings.Contains(logs[0], "addons.lock") {
		t.Errorf("got %v, logged %v", got, logs)
	}
}

// twoSuperseded makes the fake docker hold two unused images that no lock
// names: one of the add-on's, one of nobody's here.
func twoSuperseded(fr *fakeRunner) {
	fr.stdout["ps -aq --no-trunc"] = ""
	fr.stdout["image ls -aq --no-trunc"] = iid("c") + "\n" + iid("d") + "\n"
	fr.stdout["--format {{.Id}}|{{json"] = iid("c") + `|[]|["` + nsAddon + "rhaddon@sha256:" + h64("9") + `"]|10` + "\n" +
		iid("d") + `|["` + nsForeign + `thing:1"]|[]|10` + "\n"
	fr.stdout["system df -v"] = "{}"
	fr.rc["docker image inspect --format {{.Id}} "] = 1
	fr.rcMsg = map[string]string{"docker image inspect --format {{.Id}} ": "No such image"}
}

func removedRefs(fr *fakeRunner) string {
	var out []string
	for _, c := range fr.joined() {
		if strings.Contains(c, "image rm") {
			out = append(out, c)
		}
	}
	return strings.Join(out, "\n")
}

func TestANamespaceOfTheKeepFileThatIsNotTheInstallsIsIgnoredAndSaid(t *testing.T) {
	for _, only := range []bool{true, false} {
		e, fr := testEngine(t)
		var logs []string
		e.Logf = func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) }
		twoSuperseded(fr)
		putPins(t, e.Root, "addons.lock", nsAddon+"rhaddon@sha256:"+h64("1"), "")
		k := currentKeep()
		k.Namespaces = []string{nsNoo, nsForeign, nsAddon + "rhaddon/"}
		writeKeep(t, e.Spool, k)
		args := []string{"dry_run=false", "watermark=1", "keep=spool"}
		if only {
			args = append(args, "only=superseded-images")
		}
		r := queue(t, e, "c", Command{Op: "disk-reclaim", Service: "docker", Args: args})
		if only && (!r.OK || !strings.Contains(r.Stderr, "ignored 1 namespace(s)") || !strings.Contains(r.Stderr, nsForeign)) {
			t.Errorf("not said: %+v", r)
		}
		if !strings.Contains(strings.Join(logs, "\n"), "ignored 1 namespace(s)") {
			t.Errorf("only=%v: not logged: %v", only, logs)
		}
		got := removedRefs(fr)
		if !strings.Contains(got, nsAddon+"rhaddon@sha256:"+h64("9")) {
			t.Errorf("only=%v: the add-on's own superseded image stays: %q", only, got)
		}
		if strings.Contains(got, nsForeign) {
			t.Errorf("only=%v: removed %q", only, got)
		}
	}
}

// With no namespace of the install left, the rung does nothing and the other
// rungs run.
func TestAKeepFileWithoutANamespaceOfTheInstallSkipsOnlyItsRung(t *testing.T) {
	// The registry's host, and an owner whose name begins as ours does.
	for _, ns := range []string{nsForeign, "ghcr.io/", "ghcr.io/noomesh-other/", nsAddon + "rhaddon/"} {
		e, fr := testEngine(t)
		twoSuperseded(fr)
		k := currentKeep()
		k.Namespaces = []string{ns}
		writeKeep(t, e.Spool, k)
		r := queue(t, e, "c", Command{Op: "disk-reclaim", Service: "docker", Args: []string{"dry_run=false", "keep=spool", "only=superseded-images"}})
		if !strings.Contains(r.Stderr, "SKIPPED — the keep file names no namespace of this install") || removedRefs(fr) != "" {
			t.Errorf("%s: %+v, removed %q", ns, r, removedRefs(fr))
		}
		queue(t, e, "d", Command{Op: "disk-reclaim", Service: "docker", Args: []string{"dry_run=false", "keep=spool", "watermark=1"}})
		if !strings.Contains(strings.Join(fr.joined(), "\n"), "docker image prune") || removedRefs(fr) != "" {
			t.Errorf("%s: ran %v", ns, fr.joined())
		}
	}
}

// A node's list includes the add-on workloads placed there, which only its
// agent knows.
func TestANodesKeepFileKeepsItsNamespaces(t *testing.T) {
	e, _ := testEngine(t)
	e.Mode = ModeWorker
	k := currentKeep()
	k.Namespaces = []string{nsNoo, nsAddon + "rhaddon/"}
	if said := e.keepOwnNamespaces(&k); said != "" || len(k.Namespaces) != 2 {
		t.Errorf("%q, %v", said, k.Namespaces)
	}
}
