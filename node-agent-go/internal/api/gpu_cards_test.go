// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package api

import (
	"context"
	"net/http"
	"reflect"
	"testing"

	"github.com/noomesh/noomesh/node-agent-go/internal/gpuyield"
)

const testCard = "GPU-00000000-0000-0000-0000-00000000000a"

// A hold or release that names cards carries them (gpu_devices) to the
// controller; a body without the key is the node-wide request it always was.
func TestGPUHoldAndReleaseCarryNamedCardsOnlyWhenTheBodyNamesThem(t *testing.T) {
	var hold gpuyield.HoldRequest
	var rel gpuyield.ReleaseRequest
	s := &Server{}
	s.SetGPUHold(
		func(_ context.Context, req gpuyield.HoldRequest) (gpuyield.Contention, error) {
			hold = req
			return gpuyield.Contention{State: "free"}, nil
		},
		func(_ context.Context, req gpuyield.ReleaseRequest) (gpuyield.Contention, error) {
			rel = req
			return gpuyield.Contention{State: "free"}, nil
		},
	)
	m := http.NewServeMux()
	m.HandleFunc("POST /gpu/hold", s.handleGPUHold)
	m.HandleFunc("POST /gpu/release", s.handleGPURelease)

	body := `{"reason":"","operation_id":"op-1","owner":"o","workload":"","mode":"drain","timeout_secs":120,"force":false,"legacy":false}`
	if code, out := call(t, m, "POST", "/gpu/hold", body); code != 200 || hold.Cards != nil || hold.OperationID != "op-1" {
		t.Fatalf("the node-wide body names no cards: %d %v %+v", code, out, hold)
	}
	if code, _ := call(t, m, "POST", "/gpu/hold", `{"operation_id":"op-2","owner":"o","mode":"drain","gpu_devices":["`+testCard+`"]}`); code != 200 ||
		!reflect.DeepEqual(hold.Cards, []string{testCard}) {
		t.Fatalf("a per-card body names its cards: %d %+v", code, hold)
	}
	if code, _ := call(t, m, "POST", "/gpu/release", `{"operation_id":"op-1","generation":3,"force":false,"resume":""}`); code != 200 || rel.Cards != nil || rel.Force {
		t.Fatalf("the node-wide release names no cards: %d %+v", code, rel)
	}
	if code, _ := call(t, m, "POST", "/gpu/release", `{"force":true,"gpu_devices":["`+testCard+`"]}`); code != 200 ||
		!reflect.DeepEqual(rel.Cards, []string{testCard}) || !rel.Force {
		t.Fatalf("a per-card release names its cards: %d %+v", code, rel)
	}
}
