// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package api

import (
	"net/http"
	"testing"

	"github.com/noomesh/noomesh/node-agent-go/internal/config"
	"github.com/noomesh/noomesh/node-agent-go/internal/occupancy"
)

func TestLaneRoutingMatrix(t *testing.T) {
	body := func(m string) []byte { return []byte(`{"model":"` + m + `"}`) }
	cases := []struct {
		name    string
		running map[string]string
		hint    string
		body    []byte
		want    string
	}{
		{"exact lane", map[string]string{"vllm": "m-def", "vllm:b": "m-b"}, "vllm:b", body("m-def"), "vllm:b"},
		{"exact lane, no default running", map[string]string{"vllm:b": "m-b"}, "vllm:b", nil, "vllm:b"},
		{"bare kind goes to the default lane", map[string]string{"vllm": "m-def", "vllm:b": "m-b"}, "vllm", body("m-b"), "vllm"},
		{"bare kind, no default: the lane serving the model", map[string]string{"vllm:a": "m-a", "vllm:b": "m-b"}, "vllm", body("m-b"), "vllm:b"},
		{"bare kind, no default, auto: any lane (key order on a tie)", map[string]string{"vllm:b": "m-b", "vllm:a": "m-a"}, "vllm", body("auto"), "vllm:a"},
		{"bare kind, no default, no model: any lane", map[string]string{"vllm:b": "m-b"}, "vllm", nil, "vllm:b"},
		{"bare kind, no default, no lane serves the model: the existing fall-through (none)", map[string]string{"vllm:a": "m-a"}, "vllm", body("other"), ""},
		{"bare kind, no default, no lane serves it, another kind does", map[string]string{"vllm:a": "m-a", "ollama": "other"}, "vllm", body("other"), "ollama"},
		{"a lane is not picked by the preference list", map[string]string{"vllm:a": "m-a"}, "", nil, ""},
		{"a lane serving the model is found without a hint", map[string]string{"vllm:a": "m-a", "ollama": "x"}, "", body("m-a"), "vllm:a"},
		{"the default lane wins a model match over a lane", map[string]string{"vllm": "m", "vllm:a": "m"}, "", body("m"), "vllm"},
		{"a lane hint that is not running falls through to the default", map[string]string{"vllm": "m-def"}, "vllm:b", body("m-def"), "vllm"},
		{"an ollama bare hint is untouched", map[string]string{"ollama:b": "x"}, "ollama", nil, ""},
	}
	for _, c := range cases {
		got, port := pickInferenceBackend(c.running, c.hint, c.body)
		if got != c.want {
			t.Errorf("%s: picked %q, want %q", c.name, got, c.want)
		}
		if got != "" && port <= 0 {
			t.Errorf("%s: picked %q with port %d", c.name, got, port)
		}
	}
}

// The bare-kind rule picks the least busy lane by the occupancy counts.
func TestBareKindPicksTheLeastBusyLane(t *testing.T) {
	running := map[string]string{"vllm:a": "m", "vllm:b": "m", "vllm:c": "other"}
	rel := occupancy.Track("vllm:a")
	defer rel()
	rel2 := occupancy.Track("vllm:a")
	defer rel2()
	rel3 := occupancy.Track("vllm:b")
	defer rel3()
	if got, _ := pickInferenceBackend(running, "vllm", []byte(`{"model":"m"}`)); got != "vllm:b" {
		t.Fatalf("picked %q, want vllm:b (1 in flight against 2)", got)
	}
	rel4 := occupancy.Track("vllm:b")
	defer rel4()
	rel5 := occupancy.Track("vllm:b")
	defer rel5()
	if got, _ := pickInferenceBackend(running, "vllm", []byte(`{"model":"m"}`)); got != "vllm:a" {
		t.Fatalf("picked %q, want vllm:a (2 in flight against 3)", got)
	}
	// vllm:c is idle but serves another model.
	if got, _ := pickInferenceBackend(running, "vllm", []byte(`{"model":"other"}`)); got != "vllm:c" {
		t.Fatalf("picked %q, want vllm:c for the model only it serves", got)
	}
}

// A lane door is dialled by its container name and verified as noo-vllm; every
// other door is verified by the name it is dialled by.
func TestADoorsCertificateNameFollowsTheDoor(t *testing.T) {
	for url, want := range map[string]string{
		"https://noo-door-vllm-b:8000":         "noo-vllm",
		"https://noo-door-vllm-b:8000/v1":      "noo-vllm",
		"https://noo-vllm:8000":                "",
		"https://noo-stunnel-llamacpp:8085":    "",
		"https://noo-door-vllm-secondary:8000": "",
		"http://noo-door-vllm-b:8000":          "noo-vllm",
		"%zz":                                  "",
	} {
		if got := doorTLSNameOf(url); got != want {
			t.Errorf("doorTLSNameOf(%q) = %q, want %q", url, got, want)
		}
	}
	s := &Server{cfg: &config.Config{}}
	if tr := s.inferenceTransportTo("https://noo-door-vllm-b:8000", "https", 0); tr.TLSClientConfig.ServerName != "noo-vllm" {
		t.Errorf("lane transport verifies %q", tr.TLSClientConfig.ServerName)
	}
	if tr := s.inferenceTransportTo("https://noo-vllm:8000", "https", 0); tr.TLSClientConfig.ServerName != "" {
		t.Errorf("default transport pins %q, want the dialled host", tr.TLSClientConfig.ServerName)
	}
	if tr := s.inferenceTransport("https", 0); tr.TLSClientConfig.ServerName != "" {
		t.Errorf("inferenceTransport pins %q", tr.TLSClientConfig.ServerName)
	}
	// The client the proxy builds for a lane door verifies the door's
	// certificate as noo-vllm, with verification on; a default door's client
	// verifies the name it dials.
	lane, ok := s.backendClient("https://noo-door-vllm-b:8000", 0).Transport.(*http.Transport)
	if !ok || lane.TLSClientConfig == nil {
		t.Fatalf("lane client transport = %T", s.backendClient("https://noo-door-vllm-b:8000", 0).Transport)
	}
	if lane.TLSClientConfig.ServerName != "noo-vllm" || lane.TLSClientConfig.InsecureSkipVerify {
		t.Errorf("lane client: ServerName %q, InsecureSkipVerify %v; want noo-vllm with verification on", lane.TLSClientConfig.ServerName, lane.TLSClientConfig.InsecureSkipVerify)
	}
	def, ok := s.backendClient("https://noo-vllm:8000", 0).Transport.(*http.Transport)
	if !ok || def.TLSClientConfig == nil || def.TLSClientConfig.ServerName != "" || def.TLSClientConfig.InsecureSkipVerify {
		t.Errorf("default client TLS config = %+v", def.TLSClientConfig)
	}
	for _, tr := range []*http.Transport{lane, def} {
		if tr.TLSClientConfig.InsecureSkipVerify {
			t.Error("a backend transport skips verification")
		}
	}
}
