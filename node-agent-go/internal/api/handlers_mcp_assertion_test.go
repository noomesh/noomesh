// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/noomesh/noomesh/node-agent-go/internal/config"
	"github.com/noomesh/noomesh/node-agent-go/internal/mcpsrv"
)

func postCall(t *testing.T, body string) *httptest.ResponseRecorder {
	t.Helper()
	s := &Server{mcp: mcpsrv.New(&config.Config{}, nil, nil)}
	req := httptest.NewRequest(http.MethodPost, "/api/mcp/srv_a/call", strings.NewReader(body))
	req.SetPathValue("server", "srv_a")
	rec := httptest.NewRecorder()
	s.handleMCPCall(rec, req)
	return rec
}

// Mutation: let a signed call through without a well-formed assertion.
// A refusal is a 400 with the code; a call that passed the gate reaches the
// supervisor and answers 502 (no such server here), so the status tells the
// two apart, and nothing is sent on a 400.
func TestSignedCallNeedsAWellFormedAssertion(t *testing.T) {
	bad := []string{
		`{"tool":"t","forward_identity":"signed"}`,
		`{"tool":"t","forward_identity":"signed","caller_assertion":""}`,
		`{"tool":"t","forward_identity":"signed","caller_assertion":"a.b"}`,
		`{"tool":"t","forward_identity":"signed","caller_assertion":"a.b.c.d"}`,
		`{"tool":"t","forward_identity":"signed","caller_assertion":"a..c"}`,
		`{"tool":"t","forward_identity":"signed","caller_assertion":"a.b.c d"}`,
		`{"tool":"t","forward_identity":"signed","caller_assertion":"` + strings.Repeat("a", 4097) + `.b.c"}`,
		`{"tool":"t","forward_identity":"headers","caller_assertion":"a.b.c"}`,
		`{"tool":"t","forward_identity":"bogus"}`,
	}
	for _, b := range bad {
		rec := postCall(t, b)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "caller_assertion_missing") {
			t.Errorf("body %.60q: status %d %s", b, rec.Code, rec.Body.String())
		}
	}
	for _, b := range []string{
		`{"tool":"t","forward_identity":"signed","caller_assertion":"aB-_1.cD-_2.eF-_3"}`,
		`{"tool":"t"}`,
		`{"tool":"t","forward_identity":"none"}`,
	} {
		if rec := postCall(t, b); rec.Code != http.StatusBadGateway {
			t.Errorf("body %.60q: status %d, want it to reach the supervisor (502)", b, rec.Code)
		}
	}
}
