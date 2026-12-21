// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package api

import (
	"net/http"
	"strings"
	"testing"
)

// callOfSize is a call request whose body is exactly n bytes.
func callOfSize(n int) string {
	const head = `{"tool":"t","arguments":"`
	const tail = `"}`
	return head + strings.Repeat("a", n-len(head)-len(tail)) + tail
}

// Mutation: lower the request limit, or let an oversize body fall through to
// the generic body error.
func TestACallRequestAtTheLimitPassesAndOneByteOverIsRefusedByName(t *testing.T) {
	// At the limit the call reaches the supervisor, which has no such server
	// here: 502, not a size refusal.
	if rec := postCall(t, callOfSize(maxCallBytes)); rec.Code != http.StatusBadGateway {
		t.Fatalf("at the limit: status %d %.200s, want it to reach the supervisor (502)", rec.Code, rec.Body.String())
	}
	rec := postCall(t, callOfSize(maxCallBytes+1))
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("one byte over: status %d %.200s, want 413", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "request_too_large") || !strings.Contains(rec.Body.String(), "17825792-byte") {
		t.Errorf("the refusal must name itself and the limit: %s", rec.Body.String())
	}
}

// A body that is not a call stays the shape error.
func TestAMalformedCallRequestIsStillTheShapeError(t *testing.T) {
	rec := postCall(t, `{"arguments":{}}`)
	if rec.Code != http.StatusBadRequest || strings.Contains(rec.Body.String(), "request_too_large") {
		t.Fatalf("status %d %s", rec.Code, rec.Body.String())
	}
}
