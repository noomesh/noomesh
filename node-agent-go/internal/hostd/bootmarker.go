// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package hostd

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// A boot-restore that ends with a WARN (exit 4) is not retried (a second pass
// would find the secret files and say "nothing to do"), so it used to be
// visible only in noo-hostd's log. This leaves a durable marker beside the
// install, and the host facts (the `host` object of the heartbeat that
// `noo cluster verify` reads) report it for as long as the named containers
// are still down: it clears itself once they run, and a new boot clears it
// first. Nothing here starts, stops or recreates anything.

// bootRestoreMarker is the file, in the install root.
const bootRestoreMarker = ".noo-boot-restore-incomplete"

// Kinds of the marker: the containers named were left down, or Docker never
// answered the container list (no container was started, none can be named).
const (
	bootKindDown             = "containers_down"
	bootKindDockerUnanswered = "docker_unanswered"
)

// BootRestoreFact is the `boot_restore` fact of the host object. Absent when
// boot-restore finished clean, when its containers are running again, and on
// older daemons.
type BootRestoreFact struct {
	At   string   `json:"at"`
	Kind string   `json:"kind"`
	Down []string `json:"down,omitempty"` // names (or ids) still not running
	// Project and Services: for docker_unanswered, the compose project and the
	// core services the run meant to start (the only containers it can name
	// without Docker). The marker clears only when every one runs. Empty when
	// the project could not be resolved: then the marker stays until the next
	// BootRestore run (a new boot) clears it.
	Project  string   `json:"project,omitempty"`
	Services []string `json:"services,omitempty"`
	// Remedy is the command that brings them up; it needs no sudo on the host
	// (noo-hostd's own ops do the privileged part).
	Remedy string `json:"remedy"`
}

const bootRestoreRemedy = "noo stack restart"

// bootDownNames reads the container names out of the script's summary line:
// "started N; still down: a (exited 1 12:03), b (...); not handled (left
// alone): c, d and the rest (out of time)".
func bootDownNames(stderr string) []string {
	var names []string
	for _, line := range strings.Split(stderr, "\n") {
		for _, key := range []string{"still down: ", "not handled (left alone): "} {
			i := strings.Index(line, key)
			if i < 0 || !strings.HasPrefix(line, "boot-restore: started ") {
				continue
			}
			seg := line[i+len(key):]
			if j := strings.Index(seg, "; "); j >= 0 {
				seg = seg[:j]
			}
			for _, tok := range strings.Split(seg, ", ") {
				tok = strings.TrimSpace(tok)
				if k := strings.Index(tok, " ("); k >= 0 {
					tok = tok[:k]
				}
				if k := strings.Index(tok, " and the rest"); k >= 0 {
					continue // not a container: the run ran out of time
				}
				if tok != "" && !strings.Contains(tok, " ") {
					names = append(names, tok)
				}
			}
		}
	}
	return names
}

// bootCoreServices reads the script's "core services (project P): a b c" line.
func bootCoreServices(stderr string) (string, []string) {
	const key = "boot-restore: core services (project "
	for _, line := range strings.Split(stderr, "\n") {
		if !strings.HasPrefix(line, key) {
			continue
		}
		proj, rest, ok := strings.Cut(line[len(key):], "):")
		if !ok || proj == "" || proj == "?" {
			return "", nil
		}
		return proj, strings.Fields(rest)
	}
	return "", nil
}

func (e *Engine) bootMarkerPath() string { return filepath.Join(e.Root, bootRestoreMarker) }

// writeBootMarker records the exit-4 end. Best effort: a failure is logged,
// the WARN line already says the same.
func (e *Engine) writeBootMarker(stderr string) {
	f := BootRestoreFact{At: nowUTC().Format(time.RFC3339), Kind: bootKindDown, Down: bootDownNames(stderr), Remedy: bootRestoreRemedy}
	if strings.Contains(stderr, "did not answer the container list") {
		f.Kind = bootKindDockerUnanswered
		f.Project, f.Services = bootCoreServices(stderr)
	}
	b, _ := json.Marshal(f)
	tmp := e.bootMarkerPath() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		e.logf("BOOT-RESTORE: cannot write %s: %v", bootRestoreMarker, err)
		return
	}
	if err := os.Rename(tmp, e.bootMarkerPath()); err != nil {
		e.logf("BOOT-RESTORE: cannot write %s: %v", bootRestoreMarker, err)
	}
}

func (e *Engine) clearBootMarker() { _ = os.Remove(e.bootMarkerPath()) }

// bootRestoreFact returns the marker's fact while it is still true, else nil
// (removing a marker whose containers run again). Every docker call is
// bounded; an answer that cannot be read keeps the container listed, so a
// wedged Docker never reads as "fine".
func (e *Engine) bootRestoreFact(ctx context.Context) *BootRestoreFact {
	b, err := os.ReadFile(e.bootMarkerPath())
	if err != nil || e.Runner == nil {
		return nil
	}
	var f BootRestoreFact
	if json.Unmarshal(b, &f) != nil || f.At == "" {
		return nil
	}
	probe := func(args ...string) (int, string) {
		c, cancel := context.WithTimeout(ctx, 8*time.Second)
		defer cancel()
		rc, out := e.Runner.Capture(c, e.Root, "docker", args...)
		if c.Err() != nil {
			return 124, out
		}
		return rc, out
	}
	if f.Kind == bootKindDockerUnanswered {
		// Clear only when every core service the run meant to start has a
		// running container. With no list (project unresolved) the marker is
		// kept until the next BootRestore run: "something runs" proves nothing
		// about a half-up stack.
		if f.Project == "" || len(f.Services) == 0 {
			return &f
		}
		var missing []string
		for _, svc := range f.Services {
			rc, out := probe("ps", "-q", "--filter", "status=running",
				"--filter", "label=com.docker.compose.project="+f.Project,
				"--filter", "label=com.docker.compose.service="+svc)
			if rc != 0 || strings.TrimSpace(out) == "" {
				missing = append(missing, svc)
			}
		}
		if len(missing) == 0 {
			e.clearBootMarker()
			return nil
		}
		f.Down = missing
		return &f
	}
	var still []string
	for _, n := range f.Down {
		rc, out := probe("inspect", "-f", "{{.State.Running}}", n)
		switch {
		case rc == 0 && strings.TrimSpace(out) == "true":
		case rc != 0 && strings.Contains(out, "No such"):
		default:
			still = append(still, n)
		}
	}
	if len(still) == 0 {
		e.clearBootMarker()
		return nil
	}
	f.Down = still
	return &f
}
