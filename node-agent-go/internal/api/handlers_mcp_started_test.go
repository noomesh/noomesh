// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// The gateway tries another hosting node only on `started: false`, so every
// error answer of the call route says which it is.
func TestEveryFailedBridgedCallSaysWhetherItMayHaveStarted(t *testing.T) {
	s := serverWithBridged(t, 10*time.Second, 20*time.Second)
	call := func(s *Server, server, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/mcp/"+server+"/call", strings.NewReader(body))
		req.SetPathValue("server", server)
		rec := httptest.NewRecorder()
		s.handleMCPCall(rec, req)
		return rec
	}
	for name, c := range map[string]struct {
		rec     *httptest.ResponseRecorder
		status  int
		started bool
	}{
		"past its deadline":     {call(s, "srv_a", `{"tool":"render","timeout_secs":1}`), http.StatusBadGateway, true},
		"not placed here":       {call(s, "srv_b", `{"tool":"render"}`), http.StatusBadGateway, false},
		"no tool named":         {call(s, "srv_a", `{}`), http.StatusBadRequest, false},
		"no assertion":          {call(s, "srv_a", `{"tool":"render","forward_identity":"signed"}`), http.StatusBadRequest, false},
		"unknown identity mode": {call(s, "srv_a", `{"tool":"render","forward_identity":"headers"}`), http.StatusBadRequest, false},
		"request too large":     {call(s, "srv_a", `{"tool":"`+strings.Repeat("x", maxCallBytes)+`"}`), http.StatusRequestEntityTooLarge, false},
		"no supervisor":         {call(&Server{}, "srv_a", `{"tool":"render"}`), http.StatusServiceUnavailable, false},
	} {
		var out struct {
			Started *bool `json:"started"`
		}
		if err := json.Unmarshal(c.rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if c.rec.Code != c.status || out.Started == nil || *out.Started != c.started {
			t.Errorf("%s: status %d %s, want %d with started=%v", name, c.rec.Code, c.rec.Body.String(), c.status, c.started)
		}
	}
}
