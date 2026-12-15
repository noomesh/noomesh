// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package reconcile

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/noomesh/noomesh/node-agent-go/internal/docker"
	"github.com/noomesh/noomesh/node-agent-go/internal/gpuyield"
	"github.com/noomesh/noomesh/node-agent-go/internal/hardware"
)

type heldProbe struct{}

func (heldProbe) Read(context.Context) gpuyield.Reading {
	return gpuyield.Reading{Measured: true, TotalMB: 16384, UsedMB: 11000}
}

type heldDocker struct{ starts int }

func (*heldDocker) GPUBackendContainers(context.Context) ([]docker.GPUBackend, error) {
	return []docker.GPUBackend{{Backend: "vllm", ID: "x", Running: true}}, nil
}
func (*heldDocker) NoomeshContainers(context.Context) ([]docker.NoomeshContainer, error) {
	return nil, nil
}
func (*heldDocker) StopContainerGraceful(context.Context, string, int) error { return nil }
func (d *heldDocker) StartContainer(context.Context, string) error           { d.starts++; return nil }

// A backend the shared-GPU yield has paused is not started by the reconciler:
// the decision says hold, and the running branch consults it before the
// start path (pinned on the source — Once needs a live docker daemon).
func TestReconcileDoesNotStartAPausedGPUBackend(t *testing.T) {
	d := &heldDocker{}
	c := gpuyield.New(gpuyield.ConfigFromEnv(func(string) string { return "" }), heldProbe{}, d, "")
	gpuyield.SetDefault(c)
	t.Cleanup(func() { gpuyield.SetDefault(nil) })
	gpuyield.PublishPlacements(gpuPlacements([]placement{
		{Backend: "vllm", DesiredState: "running"},
		{Backend: "ollama", DesiredState: "running", Target: "cpu"},
	}))
	if gpuHeld(placement{Backend: "vllm"}) {
		t.Fatal("nothing paused yet: vllm must start")
	}
	c.Hold(context.Background(), gpuyield.HoldRequest{Reason: "voice", OperationID: "op-1"})
	if !gpuHeld(placement{Backend: "vllm"}) {
		t.Fatal("held: reconcile must not start vllm")
	}
	if gpuHeld(placement{Backend: "ollama", Target: "cpu"}) {
		t.Fatal("a CPU backend is never held by the GPU yield")
	}

	src, err := os.ReadFile("reconcile.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	running := s[strings.Index(s, `case "running":`):]
	hold := strings.Index(running, "if gpuHeld(p) {")
	start := strings.Index(running, "r.docker.StartBackend(")
	if hold < 0 || start < 0 || hold > start {
		t.Fatal("the running branch must check gpuHeld before StartBackend")
	}
}

// A placement a lent card keeps down is refused with gpu_device_held leading
// the text; a placement on a free card, or no card lent at all, is not.
func TestHeldCardRefusalLeadsWithGPUDeviceHeld(t *testing.T) {
	c := gpuyield.New(gpuyield.Config{Enabled: true}, heldProbe{}, &heldDocker{}, "")
	c.SetCards(func() ([]hardware.GPUCard, error) { return twoCards(), nil })
	gpuyield.SetDefault(c)
	defer gpuyield.SetDefault(nil)
	p := placement{Backend: "vllm:c", GPUDevices: []string{cardB}}
	// The reconciler publishes the placements before it asks (reconcile.go).
	c.SetPlacements([]gpuyield.Placed{{Backend: "vllm:c", GPUDevices: []string{cardB}}, {Backend: "vllm:d", GPUDevices: []string{cardA}}, {Backend: "ollama", Target: "cpu", GPUDevices: []string{cardB}}})
	if got := heldCardRefusal(p); got != "" {
		t.Fatalf("no card is lent: %q", got)
	}
	if _, err := c.Hold(context.Background(), gpuyield.HoldRequest{OperationID: "op-1", Mode: "immediate", Cards: []string{cardB}}); err != nil {
		t.Fatal(err)
	}
	if got := heldCardRefusal(p); !strings.HasPrefix(got, "gpu_device_held: card "+cardB) {
		t.Fatalf("a lane naming the lent card is refused: %q", got)
	}
	if got := heldCardRefusal(placement{Backend: "vllm:d", GPUDevices: []string{cardA}}); got != "" {
		t.Fatalf("a free card is not refused: %q", got)
	}
	// An engine that uses no GPU is never refused, whatever its devices say.
	if got := heldCardRefusal(placement{Backend: "ollama", Target: "cpu", GPUDevices: []string{cardB}}); got != "" {
		t.Fatalf("a CPU engine is never refused by a lent card: %q", got)
	}
}
