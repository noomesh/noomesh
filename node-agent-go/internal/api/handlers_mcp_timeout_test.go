// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/noomesh/noomesh/node-agent-go/internal/config"
	"github.com/noomesh/noomesh/node-agent-go/internal/mcpsrv"
)

// serverWithBridged is an agent API whose shared HTTP client has the given
// total timeout, with one bridged server "srv_a" that answers a tools/call
// after `delay`.
func serverWithBridged(t *testing.T, shared, delay time.Duration) *Server {
	t.Helper()
	t.Setenv(mcpsrv.LocalStdioFileEnv, filepath.Join(t.TempDir(), "absent.json"))
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     *int64 `json:"id"`
			Method string `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.ID == nil {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		if req.Method == "tools/call" {
			select {
			case <-time.After(delay):
			case <-r.Context().Done():
				return
			}
		}
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"tools":[]}}`, *req.ID)
	}))
	t.Cleanup(up.Close)
	sup := mcpsrv.New(&config.Config{}, &http.Client{Timeout: shared}, nil)
	t.Cleanup(sup.Close)
	sup.Apply(context.Background(), []mcpsrv.Placement{{
		ID: "srv_a", Transport: "streamable_http", Spec: json.RawMessage(`{"url":"` + up.URL + `/mcp"}`),
	}})
	return &Server{mcp: sup}
}

func callTool(s *Server, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/api/mcp/srv_a/call", strings.NewReader(body))
	req.SetPathValue("server", "srv_a")
	rec := httptest.NewRecorder()
	s.handleMCPCall(rec, req)
	return rec
}

// The agent's shared client gives up after its own total timeout (10 s in the
// agent, 300 ms here). A bridged call runs for what it asked, or the default.
func TestABridgedCallMayOutlastTheSharedClient(t *testing.T) {
	s := serverWithBridged(t, 300*time.Millisecond, time.Second)
	for _, body := range []string{`{"tool":"render","timeout_secs":30}`, `{"tool":"render"}`} {
		if rec := callTool(s, body); rec.Code != http.StatusOK {
			t.Errorf("%s: status %d %s", body, rec.Code, rec.Body.String())
		}
	}
}

func TestABridgedCallPastItsTimeoutNamesServerToolAndLimit(t *testing.T) {
	s := serverWithBridged(t, 10*time.Second, 20*time.Second)
	started := time.Now()
	rec := callTool(s, `{"tool":"render","timeout_secs":1}`)
	if took := time.Since(started); took > 8*time.Second {
		t.Fatalf("took %s with a timeout of 1s", took)
	}
	var out struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	want := `deadline exceeded: MCP server "srv_a" did not answer tool "render" within 1s`
	if rec.Code != http.StatusBadGateway || !strings.HasPrefix(out.Error, want) {
		t.Fatalf("status %d, error %q, want 502 beginning %q", rec.Code, out.Error, want)
	}
}

func TestCallTimeoutIsTheRequestedOneWithinTheMaximum(t *testing.T) {
	for secs, want := range map[int]time.Duration{
		-1: 120 * time.Second, 0: 120 * time.Second, 1: time.Second, 11: 11 * time.Second,
		600: 600 * time.Second, 601: 600 * time.Second, int(^uint(0) >> 1): 600 * time.Second,
	} {
		if got := callTimeout(secs); got != want {
			t.Errorf("timeout_secs %d: %s, want %s", secs, got, want)
		}
	}
}
