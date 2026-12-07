// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package hostd

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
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
	// bootKindUnreadable is never written: it is what the fact says when the
	// marker file fails validation (nothing from the file is echoed).
	bootKindUnreadable = "unreadable"
)

const (
	bootMarkerMaxBytes = 8 << 10
	bootMarkerMaxList  = 32
)

// bootNameRe is what a container name, id, compose project or service may be.
var (
	bootNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	bootIDRe   = regexp.MustCompile(`^[0-9a-f]{12,64}$`)
)

// Bounds of the fact evaluation. Variables only so a test can shrink them.
var (
	// bootFactCap: the whole evaluation of one beat, every docker call
	// included (not per call).
	bootFactCap = 10 * time.Second
	// bootFactTTL: how long an evaluated fact is reused.
	bootFactTTL = 60 * time.Second
)

// BootRestoreFact is the `boot_restore` fact of the host object. Absent when
// boot-restore finished clean, when its containers are running again, and on
// older daemons.
type BootRestoreFact struct {
	At   string   `json:"at"`
	Kind string   `json:"kind"`
	Down []string `json:"down,omitempty"` // names (or ids) still not running
	// More counts names past the first bootMarkerMaxList that were not kept.
	// A marker with More > 0 does not clear when the kept names run (it cannot
	// speak for the rest): it clears at the next BootRestore run.
	More int `json:"more,omitempty"`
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
	// Note says what the reader cannot see from the other fields: that Docker
	// did not answer the evaluation (the marker is shown as written), or that
	// no service list was recorded so the marker clears at the next boot. Only
	// constants of this file; never text from the marker.
	Note string `json:"note,omitempty"`
}

const bootRestoreRemedy = "noo stack restart"

// bootDownNames reads the container names out of the script's summary line:
// "started N; still down: a (exited 1 12:03), b (...); not handled (left
// alone): c, d and the rest (out of time)".
func bootDownNames(stderr string) ([]string, int) {
	var names []string
	more := 0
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
				if !bootNameRe.MatchString(tok) {
					continue
				}
				if len(names) < bootMarkerMaxList {
					names = append(names, tok)
				} else {
					more++
				}
			}
		}
	}
	return names, more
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
		svcs := strings.Fields(rest)
		if !bootNameRe.MatchString(proj) || !validBootNames(svcs) {
			return "", nil
		}
		return proj, svcs
	}
	return "", nil
}

// The marker is written as noo-hostd's user into the install root. This code
// does not check who owns that directory; if it is not root-owned, any user
// who can write there can write the marker, so the file is treated as UNTRUSTED
// input: size-capped, every field validated, nothing echoed (see
// parseBootMarker), and the remedy is a constant.
func (e *Engine) bootMarkerPath() string { return filepath.Join(e.Root, bootRestoreMarker) }

// writeBootMarker records the exit-4 end through a temp file made in the same
// directory (a fixed temp name could be pre-planted). Best effort: a failure
// is logged, the WARN line already says the same.
func (e *Engine) writeBootMarker(stderr string) {
	f := BootRestoreFact{At: nowUTC().Format(time.RFC3339), Kind: bootKindDown, Remedy: bootRestoreRemedy}
	f.Down, f.More = bootDownNames(stderr)
	if strings.Contains(stderr, "did not answer the container list") {
		f.Kind = bootKindDockerUnanswered
		f.Project, f.Services = bootCoreServices(stderr)
	}
	b, _ := json.Marshal(f)
	tmp, err := os.CreateTemp(e.Root, bootRestoreMarker+".*")
	if err != nil {
		e.logf("BOOT-RESTORE: cannot write %s: %v", bootRestoreMarker, err)
		return
	}
	_, werr := tmp.Write(b)
	cerr := tmp.Close()
	if err := firstErr(werr, cerr, os.Chmod(tmp.Name(), 0o644), os.Rename(tmp.Name(), e.bootMarkerPath())); err != nil {
		_ = os.Remove(tmp.Name())
		e.logf("BOOT-RESTORE: cannot write %s: %v", bootRestoreMarker, err)
	}
}

func firstErr(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

func (e *Engine) clearBootMarker() { _ = os.Remove(e.bootMarkerPath()) }

// unreadableBootFact is what a marker that fails validation reports.
func unreadableBootFact(mtime time.Time) *BootRestoreFact {
	return &BootRestoreFact{At: mtime.UTC().Format(time.RFC3339), Kind: bootKindUnreadable, Remedy: bootRestoreRemedy}
}

func validBootNames(in []string) bool {
	if len(in) > bootMarkerMaxList {
		return false
	}
	for _, n := range in {
		if !bootNameRe.MatchString(n) {
			return false
		}
	}
	return true
}

// parseBootMarker validates the marker's bytes. ok=false: unreadable. The fact
// returned is rebuilt from validated parts (the time re-formatted, the remedy
// the constant).
func parseBootMarker(b []byte) (BootRestoreFact, bool) {
	var in BootRestoreFact
	if len(b) > bootMarkerMaxBytes || json.Unmarshal(b, &in) != nil || in.More < 0 || in.More > 1<<20 {
		return BootRestoreFact{}, false
	}
	at, err := time.Parse(time.RFC3339, in.At)
	if err != nil || (in.Kind != bootKindDown && in.Kind != bootKindDockerUnanswered) {
		return BootRestoreFact{}, false
	}
	if !validBootNames(in.Down) || !validBootNames(in.Services) || (in.Project != "" && !bootNameRe.MatchString(in.Project)) {
		return BootRestoreFact{}, false
	}
	return BootRestoreFact{At: at.UTC().Format(time.RFC3339), Kind: in.Kind, Down: in.Down, More: in.More, Project: in.Project, Services: in.Services, Remedy: bootRestoreRemedy}, true
}

// bootFactCache: the last evaluation, so a heartbeat never waits on Docker
// twice for the same marker, and at most one evaluation runs at a time.
type bootFactCache struct {
	mu       sync.Mutex
	raw      string // the marker bytes the fact was evaluated from
	at       time.Time
	fact     *BootRestoreFact
	inflight bool
}

// bootRestoreFact returns the marker's fact while it is still true, else nil.
// The marker is read with a size cap, validated, and then judged against
// Docker within ONE overall deadline (bootFactCap), reused for bootFactTTL.
// It never blocks the heartbeat longer than the cap: on a deadline, or while
// another evaluation is still running, it reports the last known fact, or the
// marker as written with a note that Docker did not answer.
func (e *Engine) bootRestoreFact(ctx context.Context) *BootRestoreFact {
	fh, err := os.Open(e.bootMarkerPath())
	if err != nil || e.Runner == nil {
		e.bootFact.mu.Lock()
		e.bootFact.raw, e.bootFact.fact = "", nil
		e.bootFact.mu.Unlock()
		return nil
	}
	b, rerr := io.ReadAll(io.LimitReader(fh, bootMarkerMaxBytes+1))
	mtime := time.Now()
	if st, serr := fh.Stat(); serr == nil {
		mtime = st.ModTime()
	}
	_ = fh.Close()
	if rerr != nil {
		return unreadableBootFact(mtime)
	}
	marker, ok := parseBootMarker(b)
	if !ok {
		return unreadableBootFact(mtime)
	}
	raw := string(b)
	c := &e.bootFact
	c.mu.Lock()
	if c.raw == raw && c.fact != nil && time.Since(c.at) < bootFactTTL {
		f := *c.fact
		c.mu.Unlock()
		return &f
	}
	fallback := func() *BootRestoreFact { // c.mu held
		if c.raw == raw && c.fact != nil {
			f := *c.fact
			return &f
		}
		f := marker
		f.Note = "Docker did not answer the check of whether these are still down; shown as boot-restore wrote it"
		return &f
	}
	if c.inflight {
		f := fallback()
		c.mu.Unlock()
		return f
	}
	c.inflight = true
	c.mu.Unlock()

	done := make(chan *BootRestoreFact, 1)
	dctx, cancel := context.WithTimeout(ctx, bootFactCap)
	defer cancel()
	go func() {
		var f *BootRestoreFact
		judged := false
		// Always: free the slot, cache what was judged, and answer the caller.
		// A panic in the evaluation is logged and leaves the last known fact.
		defer func() {
			r := recover()
			c.mu.Lock()
			if judged {
				c.raw, c.at, c.fact = raw, time.Now(), f
			}
			c.inflight = false
			if !judged {
				f = fallback()
			}
			c.mu.Unlock()
			if r != nil {
				e.logf("BOOT-RESTORE: judging %s panicked: %v (the last known fact is kept)", bootRestoreMarker, r)
			}
			if judged && f == nil {
				if cur, err := os.ReadFile(e.bootMarkerPath()); err == nil && string(cur) == raw {
					e.clearBootMarker() // only the marker that was judged, not a newer one
				}
			}
			done <- f
		}()
		f = e.judgeBootMarker(dctx, marker)
		judged = true
	}()
	select {
	case f := <-done:
		return f
	case <-dctx.Done():
		c.mu.Lock()
		f := fallback()
		c.mu.Unlock()
		return f
	}
}

// judgeBootMarker asks Docker (every call under ctx, the one shared deadline)
// whether what the marker names is still down. nil = nothing is.
func (e *Engine) judgeBootMarker(ctx context.Context, f BootRestoreFact) *BootRestoreFact {
	probe := func(args ...string) (int, string) { return e.Runner.Capture(ctx, e.Root, "docker", args...) }
	if f.Kind == bootKindDockerUnanswered {
		// Clear only when every core service the run meant to start has a
		// running container. With no list (project unresolved) the marker is
		// kept until the next BootRestore run: "something runs" proves nothing
		// about a half-up stack.
		if f.Project == "" || len(f.Services) == 0 {
			f.Note = "no service list was recorded; this clears at the next boot"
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
			return nil
		}
		f.Down = missing
		return &f
	}
	if len(f.Down) == 0 {
		// A give-up that names nothing is not "all running": keep it.
		f.Note = "the containers could not be named"
		return &f
	}
	var still []string
	for _, n := range f.Down {
		rc, out := probe("inspect", "--type", "container", "-f", "{{.State.Running}}", "--", n)
		if rc == 0 {
			if strings.TrimSpace(out) != "true" {
				still = append(still, n)
			}
			continue
		}
		// Inspect failed. The runner keeps only stdout, so "No such container"
		// is never seen: ask the list. A removed container (an operator's
		// choice) is gone, no longer down; a list that fails or times out is
		// unknown, and the container stays counted.
		key := "name=^/" + n + "$"
		if bootIDRe.MatchString(n) {
			key = "id=" + n
		}
		if lrc, lout := probe("ps", "-a", "-q", "--filter", key); lrc == 0 && strings.TrimSpace(lout) == "" {
			continue
		}
		still = append(still, n)
	}
	f.Down = still
	if f.More > 0 {
		// The kept names are only the first of a longer list: never clear on
		// them. (A removed or running container just leaves the list shorter.)
		f.Note = fmt.Sprintf("%d more were not checked; this clears at the next boot", f.More)
		return &f
	}
	if len(still) == 0 {
		return nil
	}
	return &f
}
