// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A lane key of a kind takes that kind's branch: serving is reported for a
// lane of an engine it reports, and the metrics route lists a lane of vLLM.
func TestALaneKeyIsServedAndScrapedAsItsKindIs(t *testing.T) {
	for _, key := range []string{"vllm", "vllm:b", "vllm-secondary", "llamacpp:b"} {
		if !servedKind(key) {
			t.Errorf("%q: serving is reported for its kind", key)
		}
	}
	for _, key := range []string{"ollama", "ollama:b", "vllm:", "vllm:B", ""} {
		if servedKind(key) {
			t.Errorf("%q: serving is not reported", key)
		}
	}
	s := &Server{}
	req := httptest.NewRequest(http.MethodGet, "/backend-metrics/x", nil)
	req.SetPathValue("backend", "vllm:b")
	rec := httptest.NewRecorder()
	s.handleBackendMetrics(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("a vllm lane passes the kind check (no docker client here): %d %s", rec.Code, rec.Body.String())
	}
	for _, b := range []string{"ollama:b", "vllm:B"} {
		req.SetPathValue("backend", b)
		rec = httptest.NewRecorder()
		s.handleBackendMetrics(rec, req)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "unknown_backend") {
			t.Fatalf("%q: %d %s", b, rec.Code, rec.Body.String())
		}
	}
}
