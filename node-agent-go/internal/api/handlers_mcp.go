// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/noomesh/noomesh/node-agent-go/internal/mcpsrv"
)

// maxCallerAssertion bounds the forwarded token (the gateway refuses to
// mint a larger one).
const maxCallerAssertion = 4096

// assertionShapeOK: three non-empty base64url segments, within the bound.
// A shape check only; the agent never parses or verifies the token.
func assertionShapeOK(a string) bool {
	if a == "" || len(a) > maxCallerAssertion {
		return false
	}
	parts := strings.Split(a, ".")
	if len(parts) != 3 {
		return false
	}
	for _, p := range parts {
		if p == "" {
			return false
		}
		for _, c := range p {
			ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_'
			if !ok {
				return false
			}
		}
	}
	return true
}

// handleMCPCall — POST /api/mcp/{server}/call {"tool": "...", "arguments": {...}}
//
// The node-side half of the bridge. The gateway
// decided WHO may call (audience) and WHICH node hosts the server; this
// handler only runs the call on the live server and returns the MCP
// result verbatim. Controller-only by the certificate principal, like
// every other command route on this agent.
func (s *Server) handleMCPCall(w http.ResponseWriter, r *http.Request) {
	if s.mcp == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "no MCP supervisor on this agent"})
		return
	}
	server := r.PathValue("server")
	var req struct {
		Tool      string          `json:"tool"`
		Arguments json.RawMessage `json:"arguments"`
		TimeoutS  int             `json:"timeout_secs"`
		// ForwardIdentity is the registration's mode at call time: "" or
		// "none" sends no assertion; "signed" requires one; anything else
		// is refused.
		ForwardIdentity string `json:"forward_identity"`
		CallerAssertion string `json:"caller_assertion"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(&req); err != nil || req.Tool == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "body must be {\"tool\": name, \"arguments\": {...}}"})
		return
	}
	switch req.ForwardIdentity {
	case "", "none":
		// No assertion is forwarded, whatever the body carries.
		req.CallerAssertion = ""
	case "signed":
		if !assertionShapeOK(req.CallerAssertion) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "caller_assertion_missing"})
			return
		}
	default:
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "caller_assertion_missing"})
		return
	}
	timeout := 120 * time.Second
	if req.TimeoutS > 0 && req.TimeoutS <= 600 {
		timeout = time.Duration(req.TimeoutS) * time.Second
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	if req.CallerAssertion != "" {
		ctx = mcpsrv.WithCallerAssertion(ctx, req.CallerAssertion)
	}
	res, err := s.mcp.Call(ctx, server, req.Tool, req.Arguments)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error(), "server": server, "tool": req.Tool})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(res)
}

// handleMCPServers — GET /api/mcp/servers: what is live here, for the
// operator and for the controller's health views.
func (s *Server) handleMCPServers(w http.ResponseWriter, _ *http.Request) {
	if s.mcp == nil {
		writeJSON(w, http.StatusOK, map[string]any{"servers": []any{}, "supervisor": false})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"servers": s.mcp.Statuses(), "supervisor": true})
}
