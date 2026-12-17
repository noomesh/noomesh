// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package agent

import (
	"net/http"
	"testing"
)

// The GPU watchdog's serving probe of a lane verifies the certificate name a
// lane door carries; a default door keeps the client as it is.
func TestClientForDoorPinsOnlyALaneDoorsName(t *testing.T) {
	base := &http.Client{Transport: &http.Transport{}}
	if got := clientForDoor(base, "https://noo-vllm:8000"); got != base {
		t.Error("the default door's client was replaced")
	}
	got := clientForDoor(base, "https://noo-door-vllm-b:8000")
	tr, ok := got.Transport.(*http.Transport)
	if got == base || !ok || tr.TLSClientConfig == nil || tr.TLSClientConfig.ServerName != "noo-vllm" {
		t.Fatalf("lane client = %+v", got)
	}
	if cfg := base.Transport.(*http.Transport).TLSClientConfig; cfg != nil && cfg.ServerName != "" {
		t.Error("the shared client's transport was changed")
	}
}
