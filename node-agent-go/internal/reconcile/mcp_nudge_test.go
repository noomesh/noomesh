// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package reconcile

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/noomesh/noomesh/node-agent-go/internal/config"
	"github.com/noomesh/noomesh/node-agent-go/internal/mcpsrv"
)

// fakeMCPServer answers initialize and tools/list with one tool, over plain
// JSON responses.
func fakeMCPServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     *int   `json:"id"`
			Method string `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.ID == nil {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		id := strconv.Itoa(*req.ID)
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "initialize":
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + id + `,"result":{"protocolVersion":"2024-11-05"}}`))
		case "tools/list":
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + id + `,"result":{"tools":[{"name":"render","description":"d","inputSchema":{"type":"object"}}]}}`))
		default:
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + id + `,"result":{}}`))
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// The controller asks a node to reconcile when an MCP server placement is
// created, changed or removed (POST /reconcile, which is Nudge). A nudge
// brings a pass at once, and that pass starts a newly placed bridged server
// and stops a removed one, with the periodic tick an hour away here: nothing
// waits for it. Part of noomesh-internal proposal 68.
//
// Mutation: drop the nudge case from Run's select, or the MCP step from the
// pass, and the server is never started inside the wait.
func TestANudgeAppliesAnMCPPlacementWithoutTheTick(t *testing.T) {
	setFirstPass(t, time.Hour, 0)
	// No node-local servers: only the controller's placement is in play.
	t.Setenv(mcpsrv.LocalStdioFileEnv, filepath.Join(t.TempDir(), "absent.json"))
	mcp := fakeMCPServer(t)

	var desired atomic.Value
	desired.Store(`{"mcp_servers":[]}`)
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/desired-config") {
			_, _ = w.Write([]byte(desired.Load().(string)))
			return
		}
		// The discovery report.
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer gw.Close()

	cfg := &config.Config{ControllerURL: gw.URL, NodeID: "node_a"}
	passed := make(chan struct{}, 4)
	r := &Reconciler{cfg: cfg, client: gw.Client(), mcp: mcpsrv.New(cfg, gw.Client(), nil)}
	// The pass is the real fetch and the real MCP step; the backend steps
	// need Docker and play no part here.
	r.onPass = func(ctx context.Context) {
		tk := &tick{}
		if r.fetchDesired(ctx, tk) {
			r.convergeMcpServers(ctx, tk)
		}
		passed <- struct{}{}
	}
	gate := make(chan struct{})
	close(gate)
	r.SetFirstPassGate(gate)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.Run(ctx)

	waitPass := func(what string) {
		t.Helper()
		select {
		case <-passed:
		case <-time.After(10 * time.Second):
			t.Fatalf("no pass %s", what)
		}
	}
	waitPass("at start")
	if st := r.mcp.Statuses(); len(st) != 0 {
		t.Fatalf("nothing is placed yet: %+v", st)
	}

	// The controller stores a placement and nudges.
	desired.Store(`{"mcp_servers":[{"id":"rhtools","transport":"streamable_http","spec":{"url":"` + mcp.URL + `"},"kind":"tool","desired_state":"running"}]}`)
	r.Nudge()
	waitPass("after the placement's nudge")
	st := r.mcp.Statuses()
	if len(st) != 1 || st[0].ID != "rhtools" || st[0].Tools != 1 || st[0].Error != "" {
		t.Fatalf("the placed server must be live with its tool after the nudge's pass: %+v", st)
	}

	// The controller removes it and nudges.
	desired.Store(`{"mcp_servers":[]}`)
	r.Nudge()
	waitPass("after the removal's nudge")
	if st := r.mcp.Statuses(); len(st) != 0 {
		t.Fatalf("the removed server must be stopped after the nudge's pass: %+v", st)
	}
}
