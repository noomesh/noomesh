// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package api

import (
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/noomesh/noomesh/node-agent-go/internal/auth"
	"github.com/noomesh/noomesh/node-agent-go/internal/backendreap"
	dockerpkg "github.com/noomesh/noomesh/node-agent-go/internal/docker"
)

// stopLeftoverBeside answers `noo cluster stop-backend <node> <backend>` for
// a backend an adopted lane serves (the self-node's stack Ollama, a Mac's
// native Ollama). The lane is not this agent's and is never touched; what
// this removes is the container this agent made for the backend before the
// lane was adopted, and its door, by the leftover rules
// (docker/leftovers.go: ownership labels and exact names, never a compose,
// add-on or workload container, the host guard first, by id, no force, no
// volumes). The reconciler's sweep removes the same pair after its grace;
// this is the operator's "now". No such container: the 501 as before, saying
// so.
func (s *Server) stopLeftoverBeside(w http.ResponseWriter, r *http.Request, backend string) {
	runtime := s.native.Runtime()
	unmanaged := func(detail string) {
		writeJSON(w, http.StatusNotImplemented, map[string]string{
			"error":   "backend_runtime_unmanaged",
			"backend": backend,
			"runtime": runtime,
			"detail": fmt.Sprintf("%s is served by the %s runtime on this host and was not started by this agent, "+
				"so it will not be stopped by it either; %s", backend, runtime, detail),
		})
	}
	list, remove := s.listManaged, s.removeLeftover
	if s.docker != nil {
		if list == nil {
			list = s.docker.ManagedContainers
		}
		if remove == nil {
			remove = s.docker.RemoveLeftoverBackend
		}
	}
	if list == nil || remove == nil {
		unmanaged("Docker is not available here, so no container this agent made for it can run.")
		return
	}
	cs, err := list(r.Context())
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{
			"error":   "docker_list_failed",
			"backend": backend,
			"detail":  "could not list this node's containers (" + err.Error() + "); nothing removed",
		})
		return
	}
	l, ok := dockerpkg.AgentContainerFor(cs, backend)
	if !ok {
		// A door left alone (its backend container went, the door did not).
		l, ok = dockerpkg.AgentDoorsAlone(cs, backend)
	}
	if !ok {
		unmanaged("no container this agent made for it runs here.")
		return
	}
	// The host guard: the node this call was addressed to (X-Noo-Node; a
	// call over this node's own tunnel or bus subject names no other) is
	// this agent's node.
	about := strings.TrimSpace(r.Header.Get(auth.TargetNodeHeader))
	if about == "" {
		about = s.cfg.NodeID
	}
	g := dockerpkg.HostGuard{About: about, Self: s.cfg.NodeID}
	slog.Info("stop_backend.removing_leftover", "backend", backend, "container", l.Container.Name, "id", l.Key(),
		"labels", l.Container.Labels, "sidecars", l.DoorNames(), "door_only", l.DoorOnly(), "runtime_kept", runtime,
		"why", "operator stop-backend: left over from an earlier placement beside the adopted "+runtime+" runtime")
	removed, err := remove(r.Context(), g, l)
	if len(removed) > 0 {
		backendreap.RecordRemovedLeftover(backend, l.Key(), removed, "adopted", "stop-backend", time.Now())
	}
	if err != nil {
		slog.Warn("stop_backend.remove_leftover_failed", "backend", backend, "removed", removed, "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"error":   "leftover_not_removed",
			"backend": backend,
			"removed": removed,
			"detail":  err.Error(),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":   "stopped",
		"backend":  backend,
		"removed":  removed,
		"runtime":  runtime,
		"leftover": true,
		"detail":   fmt.Sprintf("removed %s, left over from an earlier placement; %s keeps being served by the %s runtime", strings.Join(removed, " and "), backend, runtime),
	})
}
