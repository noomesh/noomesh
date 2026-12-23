// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

// Package timerratchet holds one test: a ratchet on the node agent's polling
// timers. It has no non-test code.
//
// A timer is a place the agent finds out about a change late. Every timer is
// either pinned here with a class and a reason, or counted per file so that
// a new one cannot arrive unnoticed. The principle: events wake, state
// decides, timers resync. A new poll should wake on an event, and keep a
// timer only as the fallback that catches a lost event.
//
// Two tiers, the same as gateway-rust/src/timer_ratchet.rs:
//
//  1. NAMED: each entry is keyed by (file, name) with a pinned value in
//     seconds, a class and a reason. A longer value fails, a name that is
//     gone fails as stale, an empty class or reason fails. A shorter value
//     passes and prints a hint to lower the pin.
//  2. COUNTS: for every other file, the number of timer sites (time.Sleep,
//     NewTicker, time.Tick, time.NewTimer, time.After, time.AfterFunc) plus
//     the timer-named constants and variables that are not in NAMED. A file
//     not listed may have none; a raised count fails.
//
// Out of scope: the CLI's polls (noo-cli, written in Rust) and the gateway
// (gateway-rust has its own guard). A green run here says nothing about
// them. Test files are not scanned.
package timerratchet

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// Class says why a timer exists.
type Class string

const (
	// Debounce spaces out repeated work; it never decides how late a change is seen.
	Debounce Class = "Debounce"
	// Backoff waits after a failure before trying again.
	Backoff Class = "Backoff"
	// Resync is the fallback tick that catches a lost or missed event.
	Resync Class = "Resync"
	// ExternalPoll asks a system that cannot tell us when it changes.
	ExternalPoll Class = "ExternalPoll"
	// Protocol is a period the other side of a contract relies on.
	Protocol Class = "Protocol"
)

// Named is one pinned timer. Seconds is the most it may be.
type Named struct {
	File    string
	Name    string
	Seconds float64
	Class   Class
	Reason  string
}

// NAMED is sorted by (File, Name). Lower a value when the timer shrinks;
// never raise one.
var NAMED = []Named{
	{"internal/config/config.go", "HEARTBEAT_INTERVAL", 30, Protocol, "how often a node reports in; the gateway's liveness window is built on it"},
	{"internal/heartbeat/heartbeat.go", "kickFloor", 2, Debounce, "the least gap between a beat and the next kicked beat, so a burst of kicks is one beat"},
	{"internal/hostd/exec.go", "groupGrace", 10, Protocol, "how long a launcher's process group has between TERM and KILL at its deadline; nothing polls, the wait ends when the group lets go of its output"},
	{"internal/hostd/gpu_recover.go", "gpuReplayEvery", 300, Resync, "tries again to end an embedder move whose end is not known (Docker did not answer, which no event ends); does nothing while there is none"},
	{"internal/reconcile/agent_leftovers.go", "leftoverGrace", 600, Protocol, "the default of node_timing.leftover_grace_secs: how long a leftover backend container stays superseded before the agent removes it; verify prints this period for a node that reports none"},
	{"internal/reconcile/ollama_verify.go", "ollamaVerifyEvery", 600, Resync, "re-checks a placed model that no event reports changing"},
	{"internal/reconcile/reconcile.go", "defaultInterval", 300, Resync, "the reconcile tick that catches a nudge or desired-state change that was lost"},
	{"internal/reconcile/reconcile.go", "ollamaPullRetryAfter", 600, Backoff, "how long a failed pull is left alone before it is tried again"},
}

// CountRow is the count of timer sites in one file outside NAMED.
type CountRow struct {
	File  string
	Count int
}

// COUNTS is sorted by File. Regenerate by running the test: its failure
// message prints the full table the tree has today. Paste it only after
// lowering counts; a regenerate that raises one is the change this test
// exists to stop.
var COUNTS = []CountRow{
	{"cmd/noo-hostd/main.go", 1},
	{"internal/agent/agent.go", 3},
	{"internal/api/addon_workloads.go", 1},
	{"internal/api/admission.go", 5},
	{"internal/api/backend_serving.go", 2},
	{"internal/api/backend_warm.go", 2},
	{"internal/api/hostlogs.go", 1},
	{"internal/api/inference_proxy.go", 1},
	{"internal/api/keep_warm.go", 2},
	{"internal/api/ollama_chat.go", 1},
	{"internal/api/server.go", 1},
	{"internal/auth/legacy_lanes.go", 1},
	{"internal/ctrlrpc/service.go", 6},
	{"internal/dataroots/probe.go", 2},
	{"internal/diskreclaim/diskreclaim.go", 5},
	{"internal/docker/client.go", 1},
	{"internal/docker/engine_version.go", 2},
	{"internal/docker/gpu_probe.go", 1},
	{"internal/docker/held_images.go", 1},
	{"internal/docker/helper_image.go", 1},
	{"internal/docker/hf_weights.go", 1},
	{"internal/docker/host_ops.go", 1},
	{"internal/docker/image_source.go", 1},
	{"internal/docker/image_space.go", 1},
	{"internal/docker/llamacpp_offload.go", 2},
	{"internal/docker/manifest_probe.go", 2},
	{"internal/docker/nodewl_fetch_backoff.go", 2},
	{"internal/docker/nodewl_lifecycle.go", 6},
	{"internal/docker/ollama_gguf_cache.go", 1},
	{"internal/egressfilter/observe.go", 1},
	{"internal/gpuwatch/watchdog.go", 2},
	{"internal/gpuyield/yield.go", 4},
	{"internal/heartbeat/heartbeat.go", 2},
	{"internal/hostd/bootmarker.go", 1},
	{"internal/hostd/fetch_rearm.go", 4},
	{"internal/hostd/hostfacts.go", 2},
	{"internal/hostd/ops.go", 2},
	{"internal/hostd/spool.go", 1},
	{"internal/hostd/watch.go", 3},
	{"internal/hostd/worker_ops.go", 1},
	{"internal/hostsvc/hostsvc.go", 1},
	{"internal/jobs/embedpull.go", 3},
	{"internal/jobs/executor.go", 5},
	{"internal/logship/shipper.go", 4},
	{"internal/logship/source_docker.go", 2},
	{"internal/logship/source_journal.go", 1},
	{"internal/logship/tail.go", 1},
	{"internal/messaging/mesh.go", 1},
	{"internal/messaging/nats.go", 3},
	{"internal/reconcile/import_door.go", 1},
	{"internal/reconcile/node_workloads.go", 2},
	{"internal/reconcile/ollama_verify.go", 1},
	{"internal/reconcile/pull_retry.go", 1},
	{"internal/reconcile/reconcile.go", 6},
	{"internal/stopdrain/stopdrain.go", 1},
	{"internal/tracing/tracing.go", 3},
	{"internal/tunnel/client.go", 1},
	{"internal/tunnel/frame.go", 2},
	{"internal/tunnel/session.go", 1},
}

// siteFuncs are the time package calls that make a timer.
var siteFuncs = map[string]bool{
	"Sleep":     true,
	"NewTicker": true,
	"Tick":      true,
	"NewTimer":  true,
	"After":     true,
	"AfterFunc": true,
}

// nameKeywords mark a constant or variable as a timer (matched lower case).
var nameKeywords = []string{
	"interval", "ttl", "poll", "tick", "every", "delay", "period", "backoff",
	"grace", "debounce", "spacing", "stale", "threshold", "coalesce", "resync",
	"after", "floor",
}

// item is a timer-named constant, variable or env default with a value in
// seconds.
type item struct {
	Name    string
	Seconds float64
}

// fileScan is what one source file holds.
type fileScan struct {
	Sites int
	Items []item
}

func timerNamed(name string) bool {
	l := strings.ToLower(name)
	for _, k := range nameKeywords {
		if strings.Contains(l, k) {
			return true
		}
	}
	return false
}

// evalSeconds reads a number or a product of numbers and time units.
func evalSeconds(e ast.Expr) (float64, bool) {
	switch v := e.(type) {
	case *ast.BasicLit:
		if v.Kind != token.INT && v.Kind != token.FLOAT {
			return 0, false
		}
		f, err := strconv.ParseFloat(strings.ReplaceAll(v.Value, "_", ""), 64)
		return f, err == nil
	case *ast.ParenExpr:
		return evalSeconds(v.X)
	case *ast.SelectorExpr:
		id, ok := v.X.(*ast.Ident)
		if !ok || id.Name != "time" {
			return 0, false
		}
		units := map[string]float64{
			"Nanosecond": 1e-9, "Microsecond": 1e-6, "Millisecond": 1e-3,
			"Second": 1, "Minute": 60, "Hour": 3600,
		}
		u, ok := units[v.Sel.Name]
		return u, ok
	case *ast.BinaryExpr:
		if v.Op != token.MUL {
			return 0, false
		}
		a, ok1 := evalSeconds(v.X)
		b, ok2 := evalSeconds(v.Y)
		return a * b, ok1 && ok2
	case *ast.CallExpr:
		if len(v.Args) != 1 {
			return 0, false
		}
		sel, ok := v.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "Duration" {
			return 0, false
		}
		return evalSeconds(v.Args[0])
	}
	return 0, false
}

// scanSource reads one file's source. Comments are never code, so a timer
// named in a comment is not counted.
func scanSource(name, src string) (fileScan, error) {
	var out fileScan
	f, err := parser.ParseFile(token.NewFileSet(), name, src, parser.SkipObjectResolution)
	if err != nil {
		return out, err
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch v := n.(type) {
		case *ast.CallExpr:
			if sel, ok := v.Fun.(*ast.SelectorExpr); ok {
				if id, ok := sel.X.(*ast.Ident); ok && id.Name == "time" && siteFuncs[sel.Sel.Name] {
					out.Sites++
				}
			}
			// envInt("HEARTBEAT_INTERVAL", 30): the default is the timer.
			if id, ok := v.Fun.(*ast.Ident); ok && strings.HasPrefix(id.Name, "env") && len(v.Args) == 2 {
				if lit, ok := v.Args[0].(*ast.BasicLit); ok && lit.Kind == token.STRING {
					key, err := strconv.Unquote(lit.Value)
					if secs, ok := evalSeconds(v.Args[1]); err == nil && ok && timerNamed(key) {
						out.Items = append(out.Items, item{key, secs})
					}
				}
			}
		case *ast.ValueSpec:
			for i, nm := range v.Names {
				if i >= len(v.Values) || !timerNamed(nm.Name) {
					continue
				}
				if secs, ok := evalSeconds(v.Values[i]); ok {
					out.Items = append(out.Items, item{nm.Name, secs})
				}
			}
		}
		return true
	})
	return out, nil
}

// scanTree reads every non-test .go file under root, keyed by its path
// relative to root with forward slashes.
func scanTree(root string) (map[string]fileScan, int, error) {
	found := map[string]fileScan{}
	var files int
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		src, err := readFile(path)
		if err != nil {
			return err
		}
		fsn, err := scanSource(rel, src)
		if err != nil {
			return fmt.Errorf("%s: %w", rel, err)
		}
		files++
		found[rel] = fsn
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	return found, files, nil
}

// check compares what the tree holds with the tables. It returns the
// failures and the hints (a timer that got shorter).
func check(found map[string]fileScan, named []Named, counts []CountRow) (bad, hints []string) {
	pinnedCounts := map[string]int{}
	for _, c := range counts {
		if _, dup := pinnedCounts[c.File]; dup {
			bad = append(bad, fmt.Sprintf("%s: counted twice in COUNTS", c.File))
		}
		pinnedCounts[c.File] = c.Count
	}
	namedKey := map[string]bool{}
	for _, n := range named {
		k := n.File + "\x00" + n.Name
		if namedKey[k] {
			bad = append(bad, fmt.Sprintf("%s %s: pinned twice in NAMED", n.File, n.Name))
		}
		namedKey[k] = true
		if strings.TrimSpace(string(n.Class)) == "" {
			bad = append(bad, fmt.Sprintf("%s %s: no class — say Debounce, Backoff, Resync, ExternalPoll or Protocol", n.File, n.Name))
		}
		if strings.TrimSpace(n.Reason) == "" {
			bad = append(bad, fmt.Sprintf("%s %s: no reason — say why this timer exists and what wakes it instead", n.File, n.Name))
		}
		fsn, ok := found[n.File]
		if !ok {
			bad = append(bad, fmt.Sprintf("%s %s: stale pin, the file is gone — delete the NAMED entry", n.File, n.Name))
			continue
		}
		var got float64
		var seen bool
		for _, it := range fsn.Items {
			if it.Name == n.Name && (!seen || it.Seconds > got) {
				got, seen = it.Seconds, true
			}
		}
		switch {
		case !seen:
			bad = append(bad, fmt.Sprintf("%s %s: stale pin, the constant is gone — delete the NAMED entry", n.File, n.Name))
		case got > n.Seconds:
			bad = append(bad, fmt.Sprintf("%s %s: lengthened to %gs, pinned at %gs — never lengthen a timer; wake on an event instead", n.File, n.Name, got, n.Seconds))
		case got < n.Seconds:
			hints = append(hints, fmt.Sprintf("%s %s: now %gs, pinned at %gs — lower the pin", n.File, n.Name, got, n.Seconds))
		}
	}
	// Everything not in NAMED is counted.
	have := map[string]int{}
	for file, fsn := range found {
		n := fsn.Sites
		for _, it := range fsn.Items {
			if !namedKey[file+"\x00"+it.Name] {
				n++
			}
		}
		if n > 0 {
			have[file] = n
		}
	}
	files := make([]string, 0, len(have))
	for f := range have {
		files = append(files, f)
	}
	sort.Strings(files)
	for _, f := range files {
		max, listed := pinnedCounts[f]
		switch {
		case !listed:
			bad = append(bad, fmt.Sprintf("%s: %d timer site(s) but the file is not counted — add the timer to NAMED with a class and reason, or wake on an event", f, have[f]))
		case have[f] > max:
			bad = append(bad, fmt.Sprintf("%s: %d timer site(s), counted at %d — never raise a count; add the timer to NAMED with a class and reason, or wake on an event", f, have[f], max))
		case have[f] < max:
			hints = append(hints, fmt.Sprintf("%s: %d timer site(s), counted at %d — lower the count", f, have[f], max))
		}
	}
	for f, max := range pinnedCounts {
		if _, ok := have[f]; !ok {
			hints = append(hints, fmt.Sprintf("%s: counted at %d but holds none now — delete the row", f, max))
		}
	}
	sort.Strings(hints)
	return bad, hints
}

// table renders the COUNTS rows the tree has today.
func table(found map[string]fileScan, named []Named) string {
	namedKey := map[string]bool{}
	for _, n := range named {
		namedKey[n.File+"\x00"+n.Name] = true
	}
	var files []string
	have := map[string]int{}
	for file, fsn := range found {
		n := fsn.Sites
		for _, it := range fsn.Items {
			if !namedKey[file+"\x00"+it.Name] {
				n++
			}
		}
		if n > 0 {
			have[file] = n
			files = append(files, file)
		}
	}
	sort.Strings(files)
	var b strings.Builder
	for _, f := range files {
		fmt.Fprintf(&b, "\t{%q, %d},\n", f, have[f])
	}
	return b.String()
}

func TestTreeIsWithinTheTimerRatchet(t *testing.T) {
	found, files, err := scanTree("../..")
	if err != nil {
		t.Fatal(err)
	}
	if files < 50 {
		t.Fatalf("the scan found %d files: the walk is broken, not the code", files)
	}
	bad, hints := check(found, NAMED, COUNTS)
	for _, h := range hints {
		t.Log("hint:", h)
	}
	if len(bad) > 0 {
		t.Fatalf("the timer ratchet:\n%s\n\nthe COUNTS table as the tree has it today:\n%s", strings.Join(bad, "\n"), table(found, NAMED))
	}
}

func TestTablesAreSortedAndUnique(t *testing.T) {
	for i := 1; i < len(NAMED); i++ {
		a, b := NAMED[i-1], NAMED[i]
		if a.File+"\x00"+a.Name >= b.File+"\x00"+b.Name {
			t.Errorf("NAMED is not sorted and unique at %s %s", b.File, b.Name)
		}
	}
	for i := 1; i < len(COUNTS); i++ {
		if COUNTS[i-1].File >= COUNTS[i].File {
			t.Errorf("COUNTS is not sorted and unique at %s", COUNTS[i].File)
		}
	}
}

func scanOne(t *testing.T, file, src string) map[string]fileScan {
	t.Helper()
	fsn, err := scanSource(file, src)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]fileScan{file: fsn}
}

func TestNewTickerInUnlistedFileFails(t *testing.T) {
	src := "package x\nimport \"time\"\nfunc f() { t := time.NewTicker(time.Second); _ = t; time.Sleep(1) }\n"
	bad, _ := check(scanOne(t, "internal/newpkg/poll.go", src), nil, nil)
	if len(bad) != 1 || !strings.Contains(bad[0], "internal/newpkg/poll.go: 2 timer site(s)") || !strings.Contains(bad[0], "add the timer to NAMED with a class and reason, or wake on an event") {
		t.Fatalf("an unlisted file with a ticker and a sleep must fail with the rule: %v", bad)
	}
	// Counted at its size, the same file passes; one more site fails.
	ok, _ := check(scanOne(t, "internal/newpkg/poll.go", src), nil, []CountRow{{"internal/newpkg/poll.go", 2}})
	if len(ok) != 0 {
		t.Fatalf("a file counted at its size must pass: %v", ok)
	}
	more := src + "func g() { <-time.After(time.Second) }\n"
	over, _ := check(scanOne(t, "internal/newpkg/poll.go", more), nil, []CountRow{{"internal/newpkg/poll.go", 2}})
	if len(over) != 1 || !strings.Contains(over[0], "never raise a count") {
		t.Fatalf("a raised count must fail: %v", over)
	}
	// A comment or a string naming a timer is not a timer.
	quiet := "package x\n// time.Sleep(1) and time.NewTicker(1)\nvar s = \"time.After(1)\"\n"
	if got := scanOne(t, "internal/newpkg/q.go", quiet)["internal/newpkg/q.go"]; got.Sites != 0 {
		t.Fatalf("comments and strings are not timers, counted %d", got.Sites)
	}
}

func TestLengthenedNamedIntervalFails(t *testing.T) {
	named := []Named{{"internal/heartbeat/x.go", "kickFloor", 2, Debounce, "a reason"}}
	at := func(expr string) map[string]fileScan {
		return scanOne(t, "internal/heartbeat/x.go", "package x\nimport \"time\"\nvar kickFloor = "+expr+"\n")
	}
	if bad, hints := check(at("2 * time.Second"), named, nil); len(bad) != 0 || len(hints) != 0 {
		t.Fatalf("the pinned value must pass quietly: %v %v", bad, hints)
	}
	bad, _ := check(at("3 * time.Second"), named, nil)
	if len(bad) != 1 || !strings.Contains(bad[0], "lengthened to 3s, pinned at 2s") {
		t.Fatalf("a lengthened timer must fail: %v", bad)
	}
	bad, _ = check(at("2500 * time.Millisecond"), named, nil)
	if len(bad) != 1 || !strings.Contains(bad[0], "lengthened") {
		t.Fatalf("units must be compared in seconds: %v", bad)
	}
	bad, hints := check(at("time.Second"), named, nil)
	if len(bad) != 0 || len(hints) != 1 || !strings.Contains(hints[0], "lower the pin") {
		t.Fatalf("a shorter timer passes with a hint: %v %v", bad, hints)
	}
}

func TestEnvDefaultIsAPinnedTimer(t *testing.T) {
	src := "package x\nfunc f() { _ = envInt(\"HEARTBEAT_INTERVAL\", 30) }\n"
	named := []Named{{"internal/c/c.go", "HEARTBEAT_INTERVAL", 30, Protocol, "a reason"}}
	if bad, _ := check(scanOne(t, "internal/c/c.go", src), named, nil); len(bad) != 0 {
		t.Fatalf("the default as pinned must pass: %v", bad)
	}
	longer := "package x\nfunc f() { _ = envInt(\"HEARTBEAT_INTERVAL\", 60) }\n"
	if bad, _ := check(scanOne(t, "internal/c/c.go", longer), named, nil); len(bad) != 1 || !strings.Contains(bad[0], "lengthened") {
		t.Fatalf("a longer default must fail: %v", bad)
	}
}

func TestNamedTimerWithoutAReasonFails(t *testing.T) {
	src := "package x\nconst pollEvery = 5\n"
	for _, n := range []Named{
		{"internal/p/p.go", "pollEvery", 5, Resync, ""},
		{"internal/p/p.go", "pollEvery", 5, Resync, "   "},
		{"internal/p/p.go", "pollEvery", 5, "", "a reason"},
	} {
		bad, _ := check(scanOne(t, "internal/p/p.go", src), []Named{n}, nil)
		if len(bad) != 1 || !strings.Contains(bad[0], "no reason") && !strings.Contains(bad[0], "no class") {
			t.Fatalf("a pin without a class or a reason must fail: %+v -> %v", n, bad)
		}
	}
}

func TestPinWhoseConstantIsGoneIsStale(t *testing.T) {
	src := "package x\nconst other = 5\n"
	bad, _ := check(scanOne(t, "internal/p/p.go", src), []Named{{"internal/p/p.go", "pollEvery", 5, Resync, "a reason"}}, nil)
	if len(bad) != 1 || !strings.Contains(bad[0], "stale pin, the constant is gone") {
		t.Fatalf("a pin whose constant is gone must be stale: %v", bad)
	}
	bad, _ = check(scanOne(t, "internal/p/p.go", src), []Named{{"internal/gone/g.go", "pollEvery", 5, Resync, "a reason"}}, nil)
	if len(bad) != 1 || !strings.Contains(bad[0], "stale pin, the file is gone") {
		t.Fatalf("a pin whose file is gone must be stale: %v", bad)
	}
}

func readFile(path string) (string, error) {
	b, err := os.ReadFile(path)
	return string(b), err
}
