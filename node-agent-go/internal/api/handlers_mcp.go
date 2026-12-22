// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/noomesh/noomesh/node-agent-go/internal/mcpsrv"
)

// maxCallerAssertion bounds the forwarded token (the gateway refuses to
// mint a larger one).
const maxCallerAssertion = 4096

// maxCallBytes bounds one bridged tool-call request: arguments up to the
// gateway's 16 MiB maximum for a call (`mcp_bridge.max_call_mib`) plus 1 MiB
// of headroom for the tool name, the timeout and the caller assertion. It is
// a constant in this release: the agent receives no gateway setting for it, so the
// gateway is where an operator lowers the limit.
const maxCallBytes = 17 << 20

// requestTooLarge names the refusal for a call request over maxCallBytes.
const requestTooLarge = "request_too_large"

// A bridged call's deadline is the request's `timeout_secs`, up to
// maxCallTimeout; a request that names none gets defaultCallTimeout.
const (
	defaultCallTimeout = 120 * time.Second
	maxCallTimeout     = 600 * time.Second
)

// callTimeout is the deadline for a requested `timeout_secs`.
func callTimeout(secs int) time.Duration {
	switch {
	case secs <= 0:
		return defaultCallTimeout
	case secs >= int(maxCallTimeout/time.Second):
		return maxCallTimeout
	}
	return time.Duration(secs) * time.Second
}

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
//
// Every error answer carries `started`: false when the call was certainly
// never handed to the server, true when it may have run. The gateway tries
// another hosting node only on false.
func (s *Server) handleMCPCall(w http.ResponseWriter, r *http.Request) {
	if s.mcp == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "no MCP supervisor on this agent", "started": false})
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
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxCallBytes)).Decode(&req); err != nil || req.Tool == "" {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{
				"error":   requestTooLarge + ": the call request exceeds the " + strconv.Itoa(maxCallBytes) + "-byte limit",
				"started": false,
			})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "body must be {\"tool\": name, \"arguments\": {...}}", "started": false})
		return
	}
	switch req.ForwardIdentity {
	case "", "none":
		// No assertion is forwarded, whatever the body carries.
		req.CallerAssertion = ""
	case "signed":
		if !assertionShapeOK(req.CallerAssertion) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "caller_assertion_missing", "started": false})
			return
		}
	default:
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "caller_assertion_missing", "started": false})
		return
	}
	timeout := callTimeout(req.TimeoutS)
	late := fmt.Errorf("deadline exceeded: MCP server %q did not answer tool %q within %s (the tool may still be running)", server, req.Tool, timeout)
	ctx, cancel := context.WithTimeoutCause(r.Context(), timeout, late)
	defer cancel()
	if req.CallerAssertion != "" {
		ctx = mcpsrv.WithCallerAssertion(ctx, req.CallerAssertion)
	}
	res, err := s.mcp.Call(ctx, server, req.Tool, req.Arguments)
	if err != nil {
		started := !mcpsrv.NotStarted(err)
		if started && context.Cause(ctx) == late {
			err = late
		}
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error(), "server": server, "tool": req.Tool, "started": started})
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

// handleMCPFetch — POST /api/mcp/{server}/fetch {"uri": "...", "max_bytes": N}
//
// Streams back a file the server named in a result (an MCP `resource_link`).
// The address must be on the server's own origin and the server's headers go
// only there (see mcpsrv.Client.Fetch); a redirect is not followed. The bytes
// are passed through as they arrive, never held whole, and always labelled
// opaque: the server's own content type is not forwarded. A file over
// `max_bytes` is refused by its declared length, or cut off by aborting the
// reply, so the reader sees a failed transfer, never a short success.
// Controller-only, like every command route on this agent.
func (s *Server) handleMCPFetch(w http.ResponseWriter, r *http.Request) {
	if s.mcp == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "no MCP supervisor on this agent"})
		return
	}
	var req struct {
		URI      string `json:"uri"`
		MaxBytes int64  `json:"max_bytes"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil || req.URI == "" || req.MaxBytes <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "body must be {\"uri\": address, \"max_bytes\": limit}"})
		return
	}
	resp, err := s.mcp.Fetch(r.Context(), r.PathValue("server"), req.URI)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
		return
	}
	defer resp.Body.Close()
	streamFile(w, resp, req.MaxBytes)
}

// streamFile passes an opened file through to the controller. A file whose
// declared length is over `maxBytes` is refused with 413 before a byte is
// sent; one that turns out longer (or shorter than it declared) aborts the
// reply, so the reader sees a failed transfer and never a short success. The
// type is always opaque: the server's own is not forwarded.
func streamFile(w http.ResponseWriter, resp *http.Response, maxBytes int64) {
	if resp.ContentLength > maxBytes {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": "the file is larger than the limit"})
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	if resp.ContentLength >= 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(resp.ContentLength, 10))
	}
	w.WriteHeader(http.StatusOK)
	n, err := io.Copy(w, io.LimitReader(resp.Body, maxBytes+1))
	if err != nil || n > maxBytes || (resp.ContentLength >= 0 && n != resp.ContentLength) {
		panic(http.ErrAbortHandler)
	}
}
