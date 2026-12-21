// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package mcpsrv

import (
	"context"
	"encoding/json"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/noomesh/noomesh/node-agent-go/internal/docker"
	"github.com/noomesh/noomesh/node-agent-go/internal/refusals"
)

// A controller-declared server is one this node dials (streamable_http).
// Every other transport from the controller is refused by name, reported on
// the refusals channel, and nothing starts; a server the node declares in its
// own file keeps its container transport.

// recordingRuntime starts a stub contained server for each start and records
// the container names it was asked for.
type recordingRuntime struct {
	mu      sync.Mutex
	t       *testing.T
	started []string
}

func (r *recordingRuntime) StartMCPContainer(
	ctx context.Context, spec docker.MCPContainerSpec, stderr io.Writer,
) (*docker.AttachedContainer, error) {
	stub := &stubRuntime{}
	att, err := stub.StartMCPContainer(ctx, spec, stderr)
	if err != nil {
		return nil, err
	}
	go stubMCPServer(r.t, stub.in, stub.out)
	r.mu.Lock()
	r.started = append(r.started, spec.Name)
	r.mu.Unlock()
	return att, nil
}

func (r *recordingRuntime) names() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.started...)
}

func refusalFor(id string) *refusals.Refusal {
	for _, r := range refusals.List() {
		if r.Scope == "mcp_server" && r.Target == id {
			r := r
			return &r
		}
	}
	return nil
}

// Mutation: accept any transport the controller sends that is not stdio.
func TestAControllerPlacementOtherThanDialledIsRefusedByName(t *testing.T) {
	refusals.Reset()
	t.Cleanup(refusals.Reset)
	localFile(t, `[]`)
	bin := rootOwnedBinary(t)
	rt := &recordingRuntime{t: t}
	s := New(nil, nil, rt)
	defer s.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	containerSpec := `{"image":"` + testImage + `","command":"` + bin + `"}`
	cases := []struct{ id, transport, spec string }{
		{"srv_container", transportContainer, containerSpec},
		{"srv_upper", "CONTAINER", containerSpec},
		{"srv_unknown", "websocket", `{"url":"https://mcp.example/mcp"}`},
		{"srv_empty", "", `{"url":"https://mcp.example/mcp"}`},
		{"srv_case", "Streamable_HTTP", `{"url":"https://mcp.example/mcp"}`},
	}
	for _, c := range cases {
		p := Placement{ID: c.id, Transport: c.transport, Spec: json.RawMessage(c.spec)}
		if _, ok := s.resolveWanted([]Placement{p})[c.id]; ok {
			t.Fatalf("%s (%q) must not be wanted", c.id, c.transport)
		}
		s.Apply(ctx, []Placement{p})
		if st := s.Statuses(); len(st) != 0 {
			t.Fatalf("%s (%q) started something: %+v", c.id, c.transport, st)
		}
		r := refusalFor(c.id)
		if r == nil {
			t.Fatalf("%s (%q): the refusal must reach the controller: %+v", c.id, c.transport, refusals.List())
		}
		if !strings.HasPrefix(r.Reason, RefusalTransportNotDialled+":") {
			t.Errorf("%s: the refusal must begin with its name: %q", c.id, r.Reason)
		}
		if !strings.Contains(r.Reason, "mcp-servers.json") {
			t.Errorf("%s: the refusal must name the node-local file: %q", c.id, r.Reason)
		}
	}
	if got := rt.names(); len(got) != 0 {
		t.Fatalf("no container may start from a controller placement: %v", got)
	}
}

// Mutation: refuse streamable_http too.
func TestAControllerPlacementThatIsDialledIsAccepted(t *testing.T) {
	refusals.Reset()
	t.Cleanup(refusals.Reset)
	localFile(t, `[]`)
	s := New(nil, nil, nil)
	p := Placement{ID: "srv_http", Transport: transportDialled, Spec: json.RawMessage(`{"url":"https://mcp.example/mcp"}`)}
	if _, ok := s.resolveWanted([]Placement{p})["srv_http"]; !ok {
		t.Fatal("a streamable_http placement must be wanted")
	}
	if r := refusalFor("srv_http"); r != nil {
		t.Fatalf("a dialled placement is not refused: %+v", r)
	}
}

// A server the node declares in its own file keeps its container transport and
// starts, beside a refused controller placement of the same transport.
// Mutation: apply the transport rule to the node's own entries too.
func TestANodeDeclaredContainerServerStillStarts(t *testing.T) {
	refusals.Reset()
	t.Cleanup(refusals.Reset)
	bin := rootOwnedBinary(t)
	localFile(t, `[{"id":"git","image":"`+testImage+`","command":"`+bin+`","network":"none"}]`)
	rt := &recordingRuntime{t: t}
	s := New(nil, nil, rt)
	defer s.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	ctrl := Placement{ID: "srv_container", Transport: transportContainer,
		Spec: json.RawMessage(`{"image":"` + testImage + `","command":"` + bin + `"}`)}
	s.Apply(ctx, []Placement{ctrl})

	got := rt.names()
	if len(got) != 1 || got[0] != mcpContainerName("git") {
		t.Fatalf("only the node's own server starts, got %v", got)
	}
	if refusalFor("git") != nil {
		t.Fatal("the node's own server is not refused")
	}
	if r := refusalFor("srv_container"); r == nil || !strings.HasPrefix(r.Reason, RefusalTransportNotDialled+":") {
		t.Fatalf("the controller's container placement is refused by name: %+v", r)
	}
	st := s.Statuses()
	if len(st) != 1 || st[0].ID != "git" || st[0].Transport != transportContainer {
		t.Fatalf("statuses = %+v", st)
	}
}
