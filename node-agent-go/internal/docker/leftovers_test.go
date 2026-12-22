// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package docker

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/moby/moby/client"
)

func agentOllama() []ManagedContainer {
	return []ManagedContainer{
		{ID: "id-ollama", Name: "noo-ollama", Labels: map[string]string{"noo.managed-by": "node-agent-go", "noo.backend": "ollama"}},
		{ID: "id-door", Name: "noo-stunnel-ollama", Labels: map[string]string{"noo.managed-by": "node-agent-go", "noo.sidecar-for": "ollama"}},
	}
}

// The host guard refuses before anything else: no docker client is needed to
// see the refusal, and a nil client is never reached.
func TestRemoveLeftoverBackendRefusesOnAHostMismatch(t *testing.T) {
	l, ok := AgentContainerFor(agentOllama(), "ollama")
	if !ok {
		t.Fatal("the agent's ollama was not found")
	}
	for _, g := range []HostGuard{{About: "node-b", Self: "node-a"}, {About: "", Self: "node-a"}, {About: "node-a", Self: ""}} {
		removed, err := (&Client{}).RemoveLeftoverBackend(context.Background(), g, l)
		if !errors.Is(err, ErrWrongHost) || len(removed) != 0 {
			t.Fatalf("%+v: removed %v, err %v", g, removed, err)
		}
	}
	// The guard passes; the ownership rules still refuse a container that is
	// not the agent's before docker is asked.
	bad := l
	bad.Container.Labels = map[string]string{"noo.backend": "ollama"}
	if _, err := (&Client{}).RemoveLeftoverBackend(context.Background(), HostGuard{About: "node-a", Self: "node-a"}, bad); err == nil || errors.Is(err, ErrWrongHost) {
		t.Fatalf("an unowned container: %v", err)
	}
}

// Ownership is the labels AND the exact name, and never a compose, add-on or
// workload container.
func TestLeftoverOwnershipNeedsLabelsAndTheExactName(t *testing.T) {
	cs := agentOllama()
	if !OwnedBackendContainer(cs[0], "ollama") || !OwnedBackendDoor(cs[1], "ollama") {
		t.Fatal("the agent's own pair was not recognised")
	}
	for name, mut := range map[string]func(*ManagedContainer){
		"no ownership label": func(c *ManagedContainer) { delete(c.Labels, "noo.managed-by") },
		"another owner":      func(c *ManagedContainer) { c.Labels["noo.managed-by"] = "agent" },
		"other backend":      func(c *ManagedContainer) { c.Labels["noo.backend"] = "vllm" },
		"name only":          func(c *ManagedContainer) { delete(c.Labels, "noo.backend") },
		"another name":       func(c *ManagedContainer) { c.Name = "noo-ollama-old" },
		"compose service":    func(c *ManagedContainer) { c.Labels["com.docker.compose.service"] = "ollama" },
		"add-on":             func(c *ManagedContainer) { c.Labels["noo.addon"] = "rhaddon" },
		"node workload":      func(c *ManagedContainer) { c.Labels["noo.workload"] = "w" },
	} {
		c := agentOllama()[0]
		mut(&c)
		if OwnedBackendContainer(c, "ollama") {
			t.Fatalf("%s: judged the agent's", name)
		}
	}
	door := agentOllama()[1]
	door.Labels["noo.sidecar-for"] = "llamacpp"
	if OwnedBackendDoor(door, "ollama") {
		t.Fatal("a door for another backend was taken")
	}
	// Two containers under the one exact name: nothing is judged.
	two := append(agentOllama(), agentOllama()[0])
	two[2].ID = "id-other"
	if _, ok := AgentContainerFor(two, "ollama"); ok {
		t.Fatal("judged an ambiguous name")
	}
}

// fakeOps is leftoverOps over a fixed listing; it records each stop and each
// remove with its options.
type fakeOps struct {
	listed  []ManagedContainer
	stopped []string
	removed []string
	opts    []client.ContainerRemoveOptions
}

func (f *fakeOps) list(context.Context) ([]ManagedContainer, error) { return f.listed, nil }

func (f *fakeOps) stop(_ context.Context, id string, _ int) error {
	f.stopped = append(f.stopped, id)
	return nil
}

func (f *fakeOps) remove(_ context.Context, id string, opts client.ContainerRemoveOptions) error {
	f.removed = append(f.removed, id)
	f.opts = append(f.opts, opts)
	return nil
}

var sameNode = HostGuard{About: "node-a", Self: "node-a"}

// The happy path stops and removes exactly the two ids, with the zero remove
// options: no force, no volumes.
func TestRemoveLeftoverRemovesExactlyTheJudgedIdsWithZeroOptions(t *testing.T) {
	l, _ := AgentContainerFor(agentOllama(), "ollama")
	f := &fakeOps{listed: agentOllama()}
	names, err := removeLeftover(context.Background(), f, sameNode, l)
	if err != nil || strings.Join(names, ",") != "noo-ollama,noo-stunnel-ollama" {
		t.Fatalf("names %v err %v", names, err)
	}
	if strings.Join(f.stopped, ",") != "id-ollama,id-door" || strings.Join(f.removed, ",") != "id-ollama,id-door" {
		t.Fatalf("stopped %v removed %v", f.stopped, f.removed)
	}
	for _, o := range f.opts {
		if o.Force || o.RemoveVolumes || !reflect.DeepEqual(o, client.ContainerRemoveOptions{}) {
			t.Fatalf("remove options %+v, want the zero value", o)
		}
	}
}

// The id is gone from the fresh listing: nothing removed.
func TestRemoveLeftoverRemovesNothingWhenTheIdIsGone(t *testing.T) {
	l, _ := AgentContainerFor(agentOllama(), "ollama")
	f := &fakeOps{listed: agentOllama()[1:]}
	if _, err := removeLeftover(context.Background(), f, sameNode, l); err == nil || len(f.removed) != 0 || len(f.stopped) != 0 {
		t.Fatalf("err %v stopped %v removed %v", err, f.stopped, f.removed)
	}
}

// The same name under a new id (recreated since it was judged): nothing removed.
func TestRemoveLeftoverRemovesNothingWhenTheNameHasANewId(t *testing.T) {
	l, _ := AgentContainerFor(agentOllama(), "ollama")
	now := agentOllama()
	now[0].ID = "id-new"
	f := &fakeOps{listed: now}
	if _, err := removeLeftover(context.Background(), f, sameNode, l); err == nil || len(f.removed) != 0 || len(f.stopped) != 0 {
		t.Fatalf("err %v stopped %v removed %v", err, f.stopped, f.removed)
	}
}

// The labels changed since it was judged (backend container or door):
// nothing removed.
func TestRemoveLeftoverRemovesNothingWhenTheLabelsChanged(t *testing.T) {
	for i := range agentOllama() {
		l, _ := AgentContainerFor(agentOllama(), "ollama")
		now := agentOllama()
		now[i].Labels["com.docker.compose.service"] = "ollama"
		f := &fakeOps{listed: now}
		if _, err := removeLeftover(context.Background(), f, sameNode, l); err == nil || len(f.removed) != 0 || len(f.stopped) != 0 {
			t.Fatalf("%d: err %v stopped %v removed %v", i, err, f.stopped, f.removed)
		}
	}
}

// A door left alone is removed by itself; the guard still refuses first.
func TestRemoveLeftoverTakesADoorLeftAlone(t *testing.T) {
	door := agentOllama()[1:]
	l, ok := AgentDoorsAlone(door, "ollama")
	if !ok || !l.DoorOnly() {
		t.Fatalf("door alone: %+v %v", l, ok)
	}
	if _, ok := AgentDoorsAlone(agentOllama(), "ollama"); ok {
		t.Fatal("a door beside its backend container was taken alone")
	}
	f := &fakeOps{listed: door}
	if _, err := removeLeftover(context.Background(), f, HostGuard{About: "node-b", Self: "node-a"}, l); !errors.Is(err, ErrWrongHost) || len(f.removed) != 0 {
		t.Fatalf("guard: %v %v", err, f.removed)
	}
	names, err := removeLeftover(context.Background(), f, sameNode, l)
	if err != nil || strings.Join(names, ",") != "noo-stunnel-ollama" || strings.Join(f.removed, ",") != "id-door" {
		t.Fatalf("names %v removed %v err %v", names, f.removed, err)
	}
}

// A door is the agent's only by its labels AND its exact name, and never a
// compose, add-on or workload container: each one-field change refuses it.
func TestADoorIsTheAgentsOnlyByItsLabelsAndItsExactName(t *testing.T) {
	if !OwnedBackendDoor(agentOllama()[1], "ollama") {
		t.Fatal("the agent's own door was not recognised")
	}
	for name, mut := range map[string]func(*ManagedContainer){
		"no ownership label": func(c *ManagedContainer) { delete(c.Labels, "noo.managed-by") },
		"another owner":      func(c *ManagedContainer) { c.Labels["noo.managed-by"] = "agent" },
		"no relationship":    func(c *ManagedContainer) { delete(c.Labels, "noo.sidecar-for") },
		"another name":       func(c *ManagedContainer) { c.Name = "noo-stunnel-ollama-old" },
		"compose service":    func(c *ManagedContainer) { c.Labels["com.docker.compose.service"] = "stunnel-ollama" },
		"add-on":             func(c *ManagedContainer) { c.Labels["noo.addon"] = "rhaddon" },
		"node workload":      func(c *ManagedContainer) { c.Labels["noo.workload"] = "w" },
	} {
		door := agentOllama()[1]
		mut(&door)
		if OwnedBackendDoor(door, "ollama") {
			t.Fatalf("%s: judged the agent's door", name)
		}
		// Nor is it taken with the backend container, or alone.
		if l, ok := AgentContainerFor([]ManagedContainer{agentOllama()[0], door}, "ollama"); !ok || len(l.Sidecars) != 0 {
			t.Fatalf("%s: taken with the backend: %+v %v", name, l, ok)
		}
		if l, ok := AgentDoorsAlone([]ManagedContainer{door}, "ollama"); ok {
			t.Fatalf("%s: taken as a door left alone: %+v", name, l)
		}
	}
}

// A door is alone only when nothing listed could be its backend container:
// a container carrying the backend's label under another name, or one named
// as the backend's container without the label, keeps the door from being
// taken alone.
func TestADoorIsAloneOnlyWhenNoContainerCouldBeItsBackend(t *testing.T) {
	door := agentOllama()[1]
	if _, ok := AgentDoorsAlone([]ManagedContainer{door}, "ollama"); !ok {
		t.Fatal("a door by itself was not taken alone")
	}
	for name, other := range map[string]ManagedContainer{
		"labelled, another name": {ID: "id-x", Name: "noo-ollama-old", Labels: map[string]string{"noo.backend": "ollama"}},
		"named, no label":        {ID: "id-y", Name: ContainerNameFor("ollama"), Labels: map[string]string{}},
	} {
		for _, cs := range [][]ManagedContainer{{door, other}, {other, door}} {
			if l, ok := AgentDoorsAlone(cs, "ollama"); ok {
				t.Fatalf("%s: the door was taken alone: %+v", name, l)
			}
		}
	}
}
