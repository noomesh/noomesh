// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package docker

import (
	"testing"

	"github.com/moby/moby/api/types/container"
)

// The stack's Ollama is identified by its running compose service, whichever
// profile runs it; a container of another service, one without a compose
// service (the agent's own) and a stopped one do not count.
func TestStackOllamaIDIsTheRunningComposeServices(t *testing.T) {
	c := func(id, service string, state container.ContainerState) container.Summary {
		l := map[string]string{}
		if service != "" {
			l["com.docker.compose.service"] = service
		}
		return container.Summary{ID: id, Labels: l, State: state}
	}
	rest := []container.Summary{c("door", "stunnel-ollama-embed", container.StateRunning), c("agent", "", container.StateRunning), c("old", "ollama-embed", container.StateExited)}
	if got := stackOllamaID(rest); got != "" {
		t.Fatalf("got %q, want none", got)
	}
	for _, s := range []string{"ollama", "ollama-embed", "ollama-embed-cpu"} {
		if got := stackOllamaID(append(rest, c("x1", s, container.StateRunning))); got != "x1" {
			t.Fatalf("%s: got %q", s, got)
		}
	}
	a, b := c("a", "ollama", container.StateRunning), c("b", "ollama-embed", container.StateRunning)
	if stackOllamaID([]container.Summary{b, a}) != stackOllamaID([]container.Summary{a, b}) {
		t.Fatal("the order Docker lists them in changed the id")
	}
}
