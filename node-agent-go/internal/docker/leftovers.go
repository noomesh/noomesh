// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package docker

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/moby/moby/client"
)

// Leftover backend containers from an earlier placement.
//
// A node whose backend of some kind is now served by an ADOPTED lane (the
// self-node's stack Ollama, a Mac's native Ollama) can still run the
// container this agent made for that kind before the lane was adopted, and
// its door beside it. The reconciler never converges an adopted backend, so
// nothing stops that pair: it keeps its GPU reservation and its image, and
// nothing routes to it. This file is what removes it (the reconciler's
// sweep, and `noo cluster stop-backend` on the operator's word), and only
// it, by these rules:
//
//   - ownership: the backend container carries `noo.managed-by=node-agent-go`
//     and `noo.backend=<b>` and is named exactly b's container; its door
//     carries `noo.managed-by=node-agent-go` and `noo.sidecar-for=<b>` and is
//     named exactly b's door. A name alone is never enough, and a label
//     alone is never enough;
//   - never a compose service (`com.docker.compose.service`), an add-on's
//     or a node workload's container (`noo.addon`, `noo.workload`);
//   - the host guard first: the instruction is about the node this agent is;
//   - each container is listed again by its id right before it is touched,
//     and judged again: one that changed since it was judged is left alone;
//   - stop with a timeout, then remove, by id; no force and no volume
//     removal: volumes, bind-mounted model data and images stay.

// HostGuard is the check every function here that deletes makes first: the
// node the instruction is about (About: desired-config's `node.node_id`, or
// the node a control call was addressed to) is the node this agent is
// (Self: its configured node id). Either one empty, or the two different,
// refuses.
type HostGuard struct {
	About string
	Self  string
}

// ErrWrongHost is the host guard's refusal.
var ErrWrongHost = errors.New("host guard: the instruction is not about this node")

// Check returns nil only when About and Self name the same node.
func (g HostGuard) Check() error {
	about, self := strings.TrimSpace(g.About), strings.TrimSpace(g.Self)
	if about == "" || self == "" || about != self {
		return fmt.Errorf("%w (about %q, this node %q); nothing removed", ErrWrongHost, g.About, g.Self)
	}
	return nil
}

// LeftoverBackend is one backend container this agent made and the doors
// that front it. A zero Container is a door left alone: its backend
// container is gone (a removal that took the backend and failed on the
// door), and only the doors are removed.
type LeftoverBackend struct {
	Backend   string
	Container ManagedContainer
	Sidecars  []ManagedContainer
}

// DoorOnly: no backend container, only doors.
func (l LeftoverBackend) DoorOnly() bool {
	return l.Container.ID == "" && l.Container.Name == ""
}

// Key is the id a removal streak is kept under: the backend container's,
// or the first door's for a door left alone.
func (l LeftoverBackend) Key() string {
	if !l.DoorOnly() || len(l.Sidecars) == 0 {
		return l.Container.ID
	}
	return l.Sidecars[0].ID
}

// Names is the backend container's name (none for a door left alone), then
// its doors'.
func (l LeftoverBackend) Names() []string {
	var out []string
	if !l.DoorOnly() {
		out = append(out, l.Container.Name)
	}
	return append(out, l.DoorNames()...)
}

// DoorNames is the doors' names.
func (l LeftoverBackend) DoorNames() []string {
	var out []string
	for _, s := range l.Sidecars {
		out = append(out, s.Name)
	}
	return out
}

// ForeignOwned: a label puts the container under someone else's lifecycle
// (compose, an add-on, a node workload). No leftover rule ever touches one.
func ForeignOwned(labels map[string]string) bool {
	return labels[composeServiceLabel] != "" || labels[LabelAddon] != "" || labels[LabelWorkload] != ""
}

// OwnedBackendContainer: c is the container this agent made for backend
// b, by its labels AND its exact name.
func OwnedBackendContainer(c ManagedContainer, b string) bool {
	name := ContainerNameFor(b)
	return b != "" && name != "" && c.Name == name &&
		c.Labels[ManagedByLabel] == ManagedByNodeAgent && c.Labels[BackendLabel] == b &&
		!ForeignOwned(c.Labels)
}

// OwnedBackendDoor: c is the door this agent made for backend b, by its
// labels (`noo.sidecar-for` is the relationship) AND its exact name.
func OwnedBackendDoor(c ManagedContainer, b string) bool {
	name := SidecarContainerFor(b)
	return b != "" && name != "" && c.Name == name &&
		c.Labels[ManagedByLabel] == ManagedByNodeAgent && c.Labels[SidecarLabel] == b &&
		!ForeignOwned(c.Labels)
}

// AgentContainerFor finds, in a managed-container list, the container this
// agent made for backend b and the doors that front it. false when there is
// no such backend container (a door alone is not returned).
func AgentContainerFor(cs []ManagedContainer, b string) (LeftoverBackend, bool) {
	out := LeftoverBackend{Backend: b}
	found := false
	for _, c := range cs {
		switch {
		case OwnedBackendContainer(c, b):
			if found {
				// Two containers claim the one exact name: not a state this
				// agent made, so nothing is judged.
				return LeftoverBackend{}, false
			}
			out.Container, found = c, true
		case OwnedBackendDoor(c, b):
			out.Sidecars = append(out.Sidecars, c)
		}
	}
	if !found {
		return LeftoverBackend{}, false
	}
	return out, true
}

// AgentDoorsAlone finds the doors this agent made for backend b when nothing
// listed could be b's container: no container carries `noo.backend=<b>`
// and none is named b's container (a backend runs in its door's network
// namespace, so a door beside anything that may be its backend stays).
// false when there is such a container, or no such door.
func AgentDoorsAlone(cs []ManagedContainer, b string) (LeftoverBackend, bool) {
	out := LeftoverBackend{Backend: b}
	name := ContainerNameFor(b)
	for _, c := range cs {
		switch {
		case c.Labels[BackendLabel] == b || (name != "" && c.Name == name):
			return LeftoverBackend{}, false
		case OwnedBackendDoor(c, b):
			out.Sidecars = append(out.Sidecars, c)
		}
	}
	if len(out.Sidecars) == 0 {
		return LeftoverBackend{}, false
	}
	return out, true
}

// leftoverOps is the narrow docker surface a leftover removal uses: list
// this agent's containers, stop one by id, remove one by id.
type leftoverOps interface {
	list(ctx context.Context) ([]ManagedContainer, error)
	stop(ctx context.Context, id string, timeout int) error
	remove(ctx context.Context, id string, opts client.ContainerRemoveOptions) error
}

// clientOps is leftoverOps over the docker client.
type clientOps struct{ c *Client }

func (o clientOps) list(ctx context.Context) ([]ManagedContainer, error) {
	return o.c.ManagedContainers(ctx)
}

func (o clientOps) stop(ctx context.Context, id string, timeout int) error {
	_, err := o.c.docker.ContainerStop(ctx, id, client.ContainerStopOptions{Timeout: &timeout})
	return err
}

func (o clientOps) remove(ctx context.Context, id string, opts client.ContainerRemoveOptions) error {
	_, err := o.c.docker.ContainerRemove(ctx, id, opts)
	return err
}

// RemoveLeftoverBackend stops and removes one leftover backend container and
// its doors (or a door left alone), after the host guard, re-judging each by
// its id right before it is touched. It returns the names it removed.
// Nothing is removed when the guard refuses or when any container no longer
// passes the ownership rules.
func (c *Client) RemoveLeftoverBackend(ctx context.Context, g HostGuard, l LeftoverBackend) ([]string, error) {
	if err := g.Check(); err != nil {
		return nil, err
	}
	if err := judgeLeftover(l); err != nil {
		return nil, err
	}
	if c == nil || c.docker == nil {
		return nil, errors.New("docker is not available; nothing removed")
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	return removeLeftover(ctx, clientOps{c}, g, l)
}

// judgeLeftover is the ownership rules over what was judged.
func judgeLeftover(l LeftoverBackend) error {
	if l.DoorOnly() {
		if len(l.Sidecars) == 0 {
			return fmt.Errorf("%s: nothing to remove", l.Backend)
		}
	} else if !OwnedBackendContainer(l.Container, l.Backend) || l.Container.ID == "" {
		return fmt.Errorf("%s: %s is not a container this agent made for it; nothing removed", l.Backend, l.Container.Name)
	}
	for _, s := range l.Sidecars {
		if !OwnedBackendDoor(s, l.Backend) || s.ID == "" {
			return fmt.Errorf("%s: %s is not a door this agent made for it; nothing removed", l.Backend, s.Name)
		}
	}
	return nil
}

// removeLeftover is RemoveLeftoverBackend past the docker check, over ops:
// the host guard and the ownership rules again, then the containers listed
// again and each re-judged by its id, then stop and remove by id with the
// zero remove options (no force, no volumes).
func removeLeftover(ctx context.Context, ops leftoverOps, g HostGuard, l LeftoverBackend) ([]string, error) {
	if err := g.Check(); err != nil {
		return nil, err
	}
	if err := judgeLeftover(l); err != nil {
		return nil, err
	}
	// Listed again, by id: what is removed is what is there now.
	now, err := ops.list(ctx)
	if err != nil {
		return nil, err
	}
	byID := map[string]ManagedContainer{}
	for _, m := range now {
		byID[m.ID] = m
	}
	type target struct {
		mc   ManagedContainer
		door bool
	}
	var targets []target
	if !l.DoorOnly() {
		targets = append(targets, target{l.Container, false})
	}
	for _, s := range l.Sidecars {
		targets = append(targets, target{s, true})
	}
	for _, t := range targets {
		cur, ok := byID[t.mc.ID]
		if !ok {
			return nil, fmt.Errorf("%s: %s is no longer listed; nothing removed", l.Backend, t.mc.Name)
		}
		if (!t.door && !OwnedBackendContainer(cur, l.Backend)) || (t.door && !OwnedBackendDoor(cur, l.Backend)) {
			return nil, fmt.Errorf("%s: %s changed since it was judged; nothing removed", l.Backend, t.mc.Name)
		}
	}
	var removed []string
	for _, t := range targets {
		timeout := 10
		if t.door {
			timeout = 5
		}
		if err := ops.stop(ctx, t.mc.ID, timeout); err != nil {
			slog.Warn("leftover_backend.stop_warning", "backend", l.Backend, "container", t.mc.Name, "id", t.mc.ID, "error", err)
		}
		if err := ops.remove(ctx, t.mc.ID, client.ContainerRemoveOptions{}); err != nil {
			return removed, fmt.Errorf("%s: removing %s: %w", l.Backend, t.mc.Name, err)
		}
		removed = append(removed, t.mc.Name)
	}
	return removed, nil
}
