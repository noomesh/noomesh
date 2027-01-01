// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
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

// The controller spool is made for the gateway as well; a worker's is root's
// alone. An existing spool the gateway cannot write is said in the log, which
// is not written through a link.
func TestTheEngineMakesTheSpoolOfItsMode(t *testing.T) {
	root := t.TempDir()
	// Named in .env, so whoever else is in the group does not matter.
	if gid := os.Getegid(); gid != 0 {
		if err := os.WriteFile(filepath.Join(root, ".env"), []byte("NOO_HOST_GID="+strconv.Itoa(gid)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for mode, shared := range map[string]bool{hostd.ModeWorker: false, hostd.ModeController: runtime.GOOS != "darwin"} {
		spool := filepath.Join(root, mode)
		_, done, err := newEngine(mode, root, spool)
		if err != nil {
			t.Fatal(err)
		}
		done()
		fi, err := os.Stat(spool)
		if err != nil {
			t.Fatal(err)
		}
		if got := fi.Mode()&os.ModeSetgid != 0 && fi.Mode().Perm()&0o020 != 0; got != shared {
			t.Errorf("%s: mode %v", mode, fi.Mode())
		}
	}
}

func TestAnUnwritableSpoolIsSaidInTheLogAndNoLinkIsFollowed(t *testing.T) {
	if runtime.GOOS == "darwin" {
		t.Skip("the group does not count there")
	}
	root := t.TempDir()
	spool := filepath.Join(root, "spool")
	if err := os.Mkdir(spool, 0o700); err != nil {
		t.Fatal(err)
	}
	start := func() {
		_, done, err := newEngine(hostd.ModeController, root, spool)
		if err != nil {
			t.Fatal(err)
		}
		done()
	}
	start()
	log := filepath.Join(spool, "hostd.log")
	if b, err := os.ReadFile(log); err != nil || !strings.Contains(string(b), "noo stack start") {
		t.Fatalf("log %q, err %v", b, err)
	}
	target := filepath.Join(root, "target")
	if err := os.Rename(log, target); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(target, 0); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, log); err != nil {
		t.Fatal(err)
	}
	start()
	if b, err := os.ReadFile(target); err != nil || len(b) != 0 {
		t.Fatalf("written through the link: %q, err %v", b, err)
	}
}

// Without its log file the helper still starts, and says on the service's own
// log which file it does not write and what to do.
func TestALogThatIsNotOpenedIsSaidOnTheServicesOwnLog(t *testing.T) {
	root := t.TempDir()
	spool := filepath.Join(root, "spool")
	if err := os.MkdirAll(filepath.Join(spool, "hostd.log"), 0o755); err != nil {
		t.Fatal(err)
	}
	said, err := os.Create(filepath.Join(root, "stderr"))
	if err != nil {
		t.Fatal(err)
	}
	defer said.Close()
	old := os.Stderr
	os.Stderr = said
	defer func() { os.Stderr = old }()
	_, done, err := newEngine(hostd.ModeWorker, root, spool)
	if err != nil {
		t.Fatal(err)
	}
	done()
	b, err := os.ReadFile(said.Name())
	if err != nil || !strings.Contains(string(b), "WARN hostd.log") || !strings.Contains(string(b), filepath.Join(spool, "hostd.log")) ||
		!strings.Contains(string(b), "restart noo-hostd") {
		t.Errorf("said %q, err %v", b, err)
	}
}
