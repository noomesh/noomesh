// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package gpuyield

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/noomesh/noomesh/node-agent-go/internal/docker"
)

const (
	laneBID = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	laneCID = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
)

// The hold is node-wide: it pauses every vLLM lane, not only noo-vllm, and
// resumes each one; a lane left running would break the lend guarantee.
func TestANodeWideHoldPausesEveryVLLMLane(t *testing.T) {
	c, p, d, clk := rig(t, nil)
	d.ctrs = append(d.ctrs,
		docker.GPUBackend{Backend: "vllm:b", ID: laneBID, Name: "noo-vllm-b", Running: true},
		docker.GPUBackend{Backend: "vllm:c", ID: laneCID, Name: "noo-vllm-c", Running: true},
	)
	c.SetPlacements([]Placed{
		{Backend: "vllm", Env: map[string]string{"GPU_MEMORY_UTILIZATION": "0.2"}},
		{Backend: "vllm:b", Env: map[string]string{"GPU_MEMORY_UTILIZATION": "0.2"}},
		{Backend: "vllm:c", Env: map[string]string{"GPU_MEMORY_UTILIZATION": "0.2"}},
	})
	p.r = pidReading(8000, 0)
	c.Tick(context.Background())
	r, _ := c.Hold(context.Background(), HoldRequest{Reason: "lend", OperationID: "op-1"})
	if r.State != StateHeld {
		t.Fatalf("hold state = %+v", r)
	}
	if len(d.stops) != 3 {
		t.Fatalf("hold stopped %v, want the default lane and both named lanes", d.stops)
	}
	for _, b := range d.ctrs {
		if b.Running {
			t.Errorf("%s still runs under a node-wide hold", b.Name)
		}
	}
	for _, key := range []string{"vllm", "vllm:b", "vllm:c"} {
		if !c.Holds(key) {
			t.Errorf("reconcile would start %s under the hold", key)
		}
	}
	// Even a lane the node has not started yet is held: the reconciler must
	// not bring it up during the lend.
	c.SetPlacements(append(c.placed, Placed{Backend: "vllm:d", Env: map[string]string{"GPU_MEMORY_UTILIZATION": "0.2"}}))
	if !c.Holds("vllm:d") {
		t.Error("a placed lane that is not running yet is not held")
	}
	// A lane that comes back (a restart policy, a manual start) is stopped again.
	d.ctrs[1].Running = true
	c.Tick(context.Background())
	if d.ctrs[1].Running {
		t.Error("a lane found running under the hold was not stopped again")
	}
	// The hold never auto-resumes; a release resumes every lane that was stopped.
	p.r = pidReading(0, 0)
	tickFor(c, clk, 10*time.Minute)
	if len(d.starts) != 0 {
		t.Fatalf("started %v under a hold", d.starts)
	}
	rel, _ := c.Release(context.Background(), ReleaseRequest{OperationID: "op-1", Generation: 1})
	if rel.State == StateHeld {
		t.Fatalf("release left the hold: %+v", rel)
	}
	tickFor(c, clk, 5*time.Minute)
	started := d.starts
	got := strings.Join(started, ",")
	for _, id := range []string{vllmID, laneBID, laneCID} {
		if !strings.Contains(got, id) {
			t.Errorf("container %s was not resumed after the release (starts %v)", id[:4], started)
		}
	}
}
