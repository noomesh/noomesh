// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package mcpsrv

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
)

// seen records, per JSON-RPC method, the assertion header of each request.
type seen struct {
	mu   sync.Mutex
	by   map[string][]string
	hits int
}

func (s *seen) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpcRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		s.mu.Lock()
		if s.by == nil {
			s.by = map[string][]string{}
		}
		s.hits++
		s.by[req.Method] = append(s.by[req.Method], r.Header.Get(CallerAssertionHeader))
		s.mu.Unlock()
		if req.ID == nil {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		res := `{"content":[{"type":"text","text":"ok"}]}`
		switch req.Method {
		case "initialize":
			res = `{"protocolVersion":"2024-11-05","capabilities":{},"serverInfo":{"name":"f","version":"0"}}`
		case "tools/list":
			res = `{"tools":[]}`
		}
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + itoa(*req.ID) + `,"result":` + res + `}`))
	})
}

// Mutation: set the header on every method, not only tools/call.
func TestAssertionRidesOnlyToolsCall(t *testing.T) {
	var s seen
	srv := httptest.NewServer(s.handler(t))
	defer srv.Close()
	c := newHTTPClient(srv.URL, nil, srv.Client())
	ctx := WithCallerAssertion(context.Background(), "aaa.bbb.ccc")
	if _, err := c.ListTools(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := c.CallTool(ctx, "echo", nil); err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{"initialize", "notifications/initialized", "tools/list"} {
		for _, h := range s.by[m] {
			if h != "" {
				t.Errorf("%s carried an assertion: %q", m, h)
			}
		}
	}
	got := s.by["tools/call"]
	if len(got) != 1 || got[0] != "aaa.bbb.ccc" {
		t.Fatalf("tools/call header = %q, want the exact string", got)
	}
}

// Mutation: do not Header.Del before the context value is applied.
func TestRegisteredCopyOfTheHeaderIsNeverSent(t *testing.T) {
	var s seen
	srv := httptest.NewServer(s.handler(t))
	defer srv.Close()
	c := newHTTPClient(srv.URL, map[string]string{CallerAssertionHeader: "registered.copy.x"}, srv.Client())
	if _, err := c.CallTool(context.Background(), "echo", nil); err != nil {
		t.Fatal(err)
	}
	for m, hs := range s.by {
		for _, h := range hs {
			if h != "" {
				t.Errorf("%s carried the registered copy %q", m, h)
			}
		}
	}
	if _, err := c.CallTool(WithCallerAssertion(context.Background(), "real.one.x"), "echo", nil); err != nil {
		t.Fatal(err)
	}
	if got := s.by["tools/call"]; got[len(got)-1] != "real.one.x" {
		t.Fatalf("tools/call header = %q, want the gateway's", got)
	}
}

// Mutation: keep the assertion in the client's shared header map.
func TestConcurrentCallsEachSendTheirOwnAssertion(t *testing.T) {
	var mu sync.Mutex
	pairs := map[string]string{} // tool name -> header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpcRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.ID == nil {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		res := `{"content":[]}`
		if req.Method == "initialize" {
			res = `{"protocolVersion":"2024-11-05","capabilities":{},"serverInfo":{"name":"f","version":"0"}}`
		}
		if req.Method == "tools/call" {
			var p struct {
				Name string `json:"name"`
			}
			_ = json.Unmarshal(req.Params, &p)
			mu.Lock()
			pairs[p.Name] = r.Header.Get(CallerAssertionHeader)
			mu.Unlock()
		}
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + itoa(*req.ID) + `,"result":` + res + `}`))
	}))
	defer srv.Close()
	c := newHTTPClient(srv.URL, nil, srv.Client())
	var wg sync.WaitGroup
	for _, n := range []string{"a", "b", "c", "d", "e", "f", "g", "h"} {
		wg.Add(1)
		go func(n string) {
			defer wg.Done()
			_, _ = c.CallTool(WithCallerAssertion(context.Background(), "tok."+n+".sig"), n, nil)
		}(n)
	}
	wg.Wait()
	for n, h := range pairs {
		if h != "tok."+n+".sig" {
			t.Errorf("call %s sent %q", n, h)
		}
	}
	if len(pairs) != 8 {
		t.Fatalf("saw %d calls", len(pairs))
	}
}

// Mutation: the header-name constant differs from the Rust constant.
func TestHeaderNameMatchesTheGateway(t *testing.T) {
	if CallerAssertionHeader != "X-Noo-Caller-Assertion" {
		t.Fatalf("header constant = %q", CallerAssertionHeader)
	}
	b, err := os.ReadFile("../../../gateway-rust/src/caller_assertion.rs")
	if err != nil {
		t.Skip("gateway source not present")
	}
	if !strings.Contains(string(b), `"`+CallerAssertionHeader+`"`) {
		t.Fatalf("gateway-rust/src/caller_assertion.rs does not name %q", CallerAssertionHeader)
	}
}

// Mutation: add a log call that mentions the assertion variable.
func TestNoLogCallMentionsTheAssertion(t *testing.T) {
	for _, f := range []string{"rpc.go", "../api/handlers_mcp.go"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(b), "\n") {
			l := strings.ToLower(line)
			logs := strings.Contains(l, "slog.") || strings.Contains(l, "log.print") || strings.Contains(l, "log.fatal") || strings.Contains(l, "fmt.print")
			if logs && strings.Contains(l, "assertion") {
				t.Errorf("%s:%d logs the assertion: %s", f, i+1, strings.TrimSpace(line))
			}
		}
	}
}
