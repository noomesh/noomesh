// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/noomesh/noomesh/node-agent-go/internal/backendreap"
	"github.com/noomesh/noomesh/node-agent-go/internal/config"
	dockerpkg "github.com/noomesh/noomesh/node-agent-go/internal/docker"
)

func agentMadeOllama() []dockerpkg.ManagedContainer {
	return []dockerpkg.ManagedContainer{
		{ID: "id-ollama", Name: "noo-ollama", Labels: map[string]string{"noo.managed-by": "node-agent-go", "noo.backend": "ollama"}},
		{ID: "id-door", Name: "noo-stunnel-ollama", Labels: map[string]string{"noo.managed-by": "node-agent-go", "noo.sidecar-for": "ollama"}},
	}
}

// leftoverServer is a node whose ollama an adopted lane serves, with fake
// docker seams; removed records each removal's names and guard.
func leftoverServer(t *testing.T, cs []dockerpkg.ManagedContainer) (*Server, *[]string, *[]dockerpkg.HostGuard) {
	t.Helper()
	backendreap.Reset()
	t.Cleanup(backendreap.Reset)
	var removed []string
	var guards []dockerpkg.HostGuard
	s := &Server{cfg: &config.Config{NodeID: "node-a"}, mux: http.NewServeMux(), native: stubOllama(t, "qwen3:8b")}
	s.listManaged = func(context.Context) ([]dockerpkg.ManagedContainer, error) { return cs, nil }
	s.removeLeftover = func(_ context.Context, g dockerpkg.HostGuard, l dockerpkg.LeftoverBackend) ([]string, error) {
		guards = append(guards, g)
		if err := g.Check(); err != nil {
			return nil, err
		}
		removed = append(removed, l.Names()...)
		return l.Names(), nil
	}
	return s, &removed, &guards
}

func stopBody(body, node string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/backends/stop", strings.NewReader(body))
	if node != "" {
		req.Header.Set("X-Noo-Node", node)
	}
	return req
}

// The operator's stop-backend removes the container this agent made beside
// the adopted lane, and its door; the lane is never asked to stop.
func TestStopBackendRemovesTheAgentMadeLeftoverBesideAnAdoptedLane(t *testing.T) {
	s, removed, guards := leftoverServer(t, agentMadeOllama())
	w := httptest.NewRecorder()
	s.handleStopBackend(w, stopBody(`{"backend":"ollama","leftover":true}`, "node-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	if strings.Join(*removed, ",") != "noo-ollama,noo-stunnel-ollama" {
		t.Fatalf("removed %v", *removed)
	}
	if len(*guards) != 1 || (*guards)[0] != (dockerpkg.HostGuard{About: "node-a", Self: "node-a"}) {
		t.Fatalf("guards %+v", *guards)
	}
	if !strings.Contains(w.Body.String(), "keeps being served by the native runtime") {
		t.Fatalf("body %s", w.Body.String())
	}
	_, _, rs := backendreap.ReportLeftovers(time.Now())
	if len(rs) != 1 || rs[0].By != "stop-backend" {
		t.Fatalf("removal report %+v", rs)
	}
}

// Without the operator's flag (the autonomy engine's idle stop) the adopted
// backend is refused as before and nothing is removed.
func TestStopWithoutTheLeftoverFlagStillRefusesAnAdoptedBackend(t *testing.T) {
	s, removed, _ := leftoverServer(t, agentMadeOllama())
	w := httptest.NewRecorder()
	s.handleStopBackend(w, stopBody(`{"backend":"ollama"}`, "node-a"))
	if w.Code != http.StatusNotImplemented || len(*removed) != 0 {
		t.Fatalf("status %d removed %v", w.Code, *removed)
	}
}

// No container this agent made (only the stack's, or one without the
// ownership label): the refusal says so, and nothing is removed.
func TestStopBackendWithNoAgentMadeContainerRefuses(t *testing.T) {
	cs := agentMadeOllama()
	cs[0].Labels = map[string]string{"noo.backend": "ollama"}
	s, removed, _ := leftoverServer(t, cs)
	w := httptest.NewRecorder()
	s.handleStopBackend(w, stopBody(`{"backend":"ollama","leftover":true}`, ""))
	if w.Code != http.StatusNotImplemented || len(*removed) != 0 {
		t.Fatalf("status %d removed %v", w.Code, *removed)
	}
	if !strings.Contains(w.Body.String(), "no container this agent made for it runs here") {
		t.Fatalf("body %s", w.Body.String())
	}
}

// The host guard: a call addressed to another node reaches the removal with
// a mismatched guard, which refuses; nothing is removed.
func TestStopBackendLeftoverCarriesTheHostGuard(t *testing.T) {
	s, removed, guards := leftoverServer(t, agentMadeOllama())
	w := httptest.NewRecorder()
	s.handleStopBackend(w, stopBody(`{"backend":"ollama","leftover":true}`, "node-b"))
	if w.Code == http.StatusOK || len(*removed) != 0 {
		t.Fatalf("status %d removed %v", w.Code, *removed)
	}
	if len(*guards) != 1 || (*guards)[0].About != "node-b" || (*guards)[0].Self != "node-a" {
		t.Fatalf("guards %+v", *guards)
	}
}

// A door left alone beside the adopted lane is removed by the operator's stop.
func TestStopBackendRemovesADoorLeftAlone(t *testing.T) {
	s, removed, _ := leftoverServer(t, agentMadeOllama()[1:])
	w := httptest.NewRecorder()
	s.handleStopBackend(w, stopBody(`{"backend":"ollama","leftover":true}`, "node-a"))
	if w.Code != http.StatusOK || strings.Join(*removed, ",") != "noo-stunnel-ollama" {
		t.Fatalf("status %d removed %v: %s", w.Code, *removed, w.Body.String())
	}
}

// The leftover path is only for a backend an adopted lane serves: for a
// backend no lane serves, the container this agent made is the placement's
// own, and the operator's stop with the leftover flag never removes it as a
// leftover.
func TestStopBackendLeftoverFlagWithNoAdoptedLaneRemovesNothing(t *testing.T) {
	cs := append(agentMadeOllama(), dockerpkg.ManagedContainer{ID: "id-llamacpp", Name: dockerpkg.ContainerNameFor("llamacpp"),
		Labels: map[string]string{"noo.managed-by": "node-agent-go", "noo.backend": "llamacpp"}})
	s, removed, guards := leftoverServer(t, cs)
	w := httptest.NewRecorder()
	s.handleStopBackend(w, stopBody(`{"backend":"llamacpp","leftover":true}`, "node-a"))
	if len(*removed) != 0 || len(*guards) != 0 {
		t.Fatalf("status %d removed %v guards %+v: %s", w.Code, *removed, *guards, w.Body.String())
	}
	if w.Code == http.StatusOK {
		t.Fatalf("answered 200 with no adopted lane: %s", w.Body.String())
	}
}

// What the operator's stop removed is off the reported leftover list at once.
func TestStopBackendTakesTheLeftoverOffTheReportedList(t *testing.T) {
	s, _, _ := leftoverServer(t, agentMadeOllama())
	backendreap.SetLeftovers([]backendreap.Leftover{
		{Backend: "ollama", Container: "noo-ollama", ContainerID: "id-ollama", Sidecars: []string{"noo-stunnel-ollama"}, Reason: "adopted"},
		{Backend: "harness", Container: "noo-harness", ContainerID: "id-h", Reason: "retired"},
	})
	w := httptest.NewRecorder()
	s.handleStopBackend(w, stopBody(`{"backend":"ollama","leftover":true}`, "node-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	if ls, _, _ := backendreap.ReportLeftovers(time.Now()); len(ls) != 1 || ls[0].Container != "noo-harness" {
		t.Fatalf("listed %+v, want the other leftover alone", ls)
	}
}
