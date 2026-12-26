// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/noomesh/noomesh/node-agent-go/internal/hostd"
)

// Every line of a multi-line entry carries the prefix: the boot step's stderr
// ("…namespace restore…" then "boot-restore: wrote the secret files and
// started 9 container(s)") is logged as ONE entry, and its second line used
// to come out bare.
func TestEveryLineOfAnEntryCarriesThePrefix(t *testing.T) {
	at := time.Date(2026, 11, 14, 3, 26, 0, 0, time.UTC)
	got := logLines(at, "netns-restore: noo-ollama-embed started\nboot-restore: wrote the secret files and started 9 container(s)\n")
	want := "[noo-hostd 2026-11-14T03:26:00Z] netns-restore: noo-ollama-embed started\n" +
		"[noo-hostd 2026-11-14T03:26:00Z] boot-restore: wrote the secret files and started 9 container(s)\n"
	if got != want {
		t.Fatalf("got\n%q\nwant\n%q", got, want)
	}
	if one := logLines(at, "boot-restore: done"); one != "[noo-hostd 2026-11-14T03:26:00Z] boot-restore: done\n" {
		t.Fatalf("a one-line entry changed: %q", one)
	}
	for _, line := range strings.Split(strings.TrimRight(got, "\n"), "\n") {
		if !strings.HasPrefix(line, "[noo-hostd ") {
			t.Fatalf("a line without the prefix: %q", line)
		}
	}
}

// drain is a process of its own: it must not exit while the recovery it
// started is still at work. Here the card takes a second to answer.
func TestDrainWaitsForAGPURecovery(t *testing.T) {
	root := t.TempDir()
	spool := filepath.Join(root, "spool")
	for path, body := range map[string]string{
		"scripts/lib-instance.sh": "",
		"scripts/lib-config.sh":   "load_config() { :; }\n",
		"scripts/lib-compose.sh":  "_compose_gpu_ask_card() { sleep 1; _NOO_GPU_STATE=lost; }\n_compose_project_name() { echo noomesh; }\n",
		"bin/docker":              "#!/bin/sh\necho c1\n",
		".noo-gpu-degraded":       "ollama-embed lost 1700000000\n",
		"spool/x":                 "",
	} {
		p := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("COMPOSE_LOCK_FILE", filepath.Join(root, "lock"))
	t.Setenv("PATH", filepath.Join(root, "bin")+":"+os.Getenv("PATH"))
	if err := hostd.WriteCommand(spool, "g", hostd.Command{Op: "gpu-recover", Service: "stack"}); err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	if err := cmdDrain([]string{"--root", root, "--spool", spool}); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(began); took < time.Second {
		t.Fatalf("drain ended after %s, before the card answered", took)
	}
	r, err := hostd.ReadResult(spool, "g")
	if err != nil {
		t.Fatal(err)
	}
	if !r.OK || r.Status != "done" || r.GPURecover == nil || r.GPURecover.Outcome != hostd.GPUStillLost {
		t.Fatalf("not a final result: %+v", r)
	}
}
