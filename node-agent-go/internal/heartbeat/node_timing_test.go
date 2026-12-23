// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package heartbeat

import "testing"

// `node_timing` carries the timing settings in force once wired.
func TestHeartbeatCarriesNodeTiming(t *testing.T) {
	srv, cap := captureServer(t)
	gpu := &scriptedGPU{model: "RTX 4090", vram: 24, count: 1}
	r := newReporterWith(srv.URL, gpu, func() (map[string]string, error) { return map[string]string{}, nil })
	r.SendHeartbeat()
	if _, ok := cap.last(&cap.beats)["node_timing"]; ok {
		t.Fatal("an unwired reporter sent node_timing")
	}
	r.SetNodeTiming(func() any { return map[string]int64{"leftover_grace_secs": 120, "reconcile_every_secs": 30} })
	r.SendHeartbeat()
	nt, _ := cap.last(&cap.beats)["node_timing"].(map[string]any)
	if nt["leftover_grace_secs"] != float64(120) || nt["reconcile_every_secs"] != float64(30) {
		t.Fatalf("node_timing = %v", cap.last(&cap.beats)["node_timing"])
	}
}
