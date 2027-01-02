// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package hostd

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"
)

// ── gpu-recover ────────────────────────────────────────────────────────────
//
// Puts the services the launcher left without the GPU back on it, once the
// card answers. The launcher records them in <root>/.noo-gpu-degraded (format:
// scripts/lib-compose.sh, above compose_record_gpu); this op reads that file,
// asks the card with the launcher's own probe, and runs the launcher's forced
// restart for each service in gpuRecoverServices. It never holds the compose
// lock across a restart, because the script takes that lock itself.
//
// The record is a file anyone who can write the install directory can edit, so
// it only SELECTS from the fixed list below. No text of it reaches a command.
//
// The stack is never left without its embedder: when the move to the GPU does
// not work, the embedder is started on CPU and its line is written back before
// the op reports. A move that did not end, because the daemon did or Docker did
// not answer, is finished by the next recovery or by the daemon, which looks at
// its start and every gpuReplayEvery (gpuFinishMove).
//
// "Docker did not answer" is never read as "it does not run": then nothing is
// changed. A service that was stopped stays stopped.

const (
	gpuRecordFile = ".noo-gpu-degraded"
	// gpuEmbedMarker, in the spool, holds the embedder's record line while the
	// embedder is being moved: one line in the record's format. The CPU start
	// deletes the line from the record. The file's modification time is when
	// the move began; after gpuMarkerMaxAge the marker is dropped, not acted on.
	gpuEmbedMarker  = "gpu-recover.embedder"
	gpuMarkerMaxAge = 24 * time.Hour
	// gpuLockFile, in the spool, is locked for the whole of a recovery: one at
	// a time across processes (the daemon, `noo-hostd drain`).
	gpuLockFile = "gpu-recover.lock"

	gpuEmbedder = "ollama-embed"
	gpuExporter = "nvidia-exporter"

	gpuReasonLost = "lost"
	gpuReasonHeld = "held"

	maxGPURecordBytes = 64 << 10
	maxGPURecordLines = 32
)

// gpuRecoverServices is everything this op may restart, in order. The exporter
// goes first: it serves no requests, so when it cannot get the GPU the
// embedder is not touched.
var gpuRecoverServices = []string{gpuExporter, gpuEmbedder}

// The bound of each step. Together they bound the op: about 50 minutes when
// every one of them runs out, and some 35 more when it first has to end an
// earlier move. Variables so that a test need not wait them out.
var (
	gpuProbeBound  = 60 * time.Second
	gpuDockerBound = 30 * time.Second
	// One restart, not counting its wait for the compose lock.
	gpuRestartBound = 5 * time.Minute
	gpuRecordWait   = 60 * time.Second
	// How long the start on CPU waits for the compose lock. The move to the
	// GPU does not wait at all.
	gpuCPULockWait = 4 * time.Minute
	// A question Docker does not answer is asked again, gpuAskTries in all.
	gpuAskPause = 10 * time.Second
)

const (
	gpuCPUTries = 2
	gpuAskTries = 4
)

// Outcomes, of one service and of the whole op.
const (
	GPURecovered = "recovered"
	GPUStillLost = "still_lost" // the card does not answer; nothing was changed
	GPUFellBack  = "fell_back"  // the embedder runs on CPU; its line says lost
	GPUSkipped   = "skipped"
	GPUBusy      = "busy" // another compose run or recovery is going on
	GPUFailed    = "failed"
	// Whole op only.
	GPUNothing = "nothing_to_recover"
)

// GPURecoverResult is the `gpu_recover` field of the op's result.
type GPURecoverResult struct {
	Outcome string `json:"outcome"`
	// Card is the launcher's probe: ok, busy, lost or none. Empty when the
	// op ended before asking.
	Card     string              `json:"card,omitempty"`
	Reason   string              `json:"reason,omitempty"`
	Services []GPUServiceOutcome `json:"services"`
}

// GPUServiceOutcome is what happened to one line of the record.
type GPUServiceOutcome struct {
	// Service is "?" for a line that names no valid service.
	Service string `json:"service"`
	Outcome string `json:"outcome"`
	Reason  string `json:"reason,omitempty"`
	// DownS is how long the embedder was away, in seconds: at most, for it
	// counts from the launcher's start to the check that found the new
	// container (or found none). Absent when its container was not replaced.
	DownS int64 `json:"down_s,omitempty"`
}

func gpuOutcome(service, outcome, reason string) GPUServiceOutcome {
	return GPUServiceOutcome{Service: service, Outcome: outcome, Reason: reason}
}

// GPUDegraded is one line of the record, as the heartbeat carries it.
type GPUDegraded struct {
	Service string `json:"service"`
	Reason  string `json:"reason"`
	Since   int64  `json:"since"`
}

func (d GPUDegraded) line() string {
	return fmt.Sprintf("%s %s %d", d.Service, d.Reason, d.Since)
}

// parseGPULine reads "<service> <lost|held> <unix seconds>" and nothing else.
func parseGPULine(line string) (GPUDegraded, bool) {
	f := strings.Split(line, " ")
	if len(f) != 3 || ValidateService(f[0]) != nil || (f[1] != gpuReasonLost && f[1] != gpuReasonHeld) {
		return GPUDegraded{}, false
	}
	since, err := strconv.ParseUint(f[2], 10, 40)
	if err != nil {
		return GPUDegraded{}, false
	}
	return GPUDegraded{Service: f[0], Reason: f[1], Since: int64(since)}, true
}

// gpuRecordDir is the install directory with links resolved: the file access
// below refuses a directory that is itself a link, which an install path may be.
func (e *Engine) gpuRecordDir() string {
	if p, err := filepath.EvalSymlinks(e.Root); err == nil {
		return p
	}
	return e.Root
}

// readGPURecord returns the record's non-empty lines; none when there is no
// file. A link, a directory or an oversized file is an error.
func (e *Engine) readGPURecord() ([]string, error) {
	b, _, err := spoolReadFile(e.gpuRecordDir(), gpuRecordFile, maxGPURecordBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var lines []string
	for _, l := range strings.Split(string(b), "\n") {
		if strings.TrimSpace(l) != "" {
			lines = append(lines, l)
		}
	}
	return lines, nil
}

// gpuDegraded is the record for the heartbeat: its valid lines.
func (e *Engine) gpuDegraded() []GPUDegraded {
	lines, err := e.readGPURecord()
	if err != nil {
		// Every beat asks; the log hears of it once per reason.
		if msg := err.Error(); msg != e.gpuRecordWarn {
			e.gpuRecordWarn = msg
			e.logf("WARN cannot read %s: %v", gpuRecordFile, err)
		}
		return nil
	}
	e.gpuRecordWarn = ""
	var out []GPUDegraded
	for _, l := range lines {
		if d, ok := parseGPULine(l); ok && len(out) < maxGPURecordLines {
			out = append(out, d)
		}
	}
	return out
}

// setGPULine replaces the lines of one service with want, or removes them when
// want is nil. Every other line stays as it is. The launchers rewrite the file
// under the compose lock, so this does too.
func (e *Engine) setGPULine(ctx context.Context, service string, want *GPUDegraded) error {
	unlock, err := acquireComposeLockWithin(ctx, gpuRecordWait)
	if err != nil {
		return err
	}
	defer unlock()
	lines, err := e.readGPURecord()
	if err != nil {
		return err
	}
	var kept []string
	mine := 0
	same := false
	for _, l := range lines {
		if f := strings.Fields(l); f[0] == service {
			mine++
			same = want != nil && l == want.line()
			continue
		}
		kept = append(kept, l)
	}
	if want == nil && mine == 0 || same && mine == 1 {
		return nil
	}
	if want != nil {
		kept = append(kept, want.line())
	}
	dir := e.gpuRecordDir()
	if len(kept) > 0 {
		return spoolWriteFile(dir, gpuRecordFile, []byte(strings.Join(kept, "\n")+"\n"), 0o644)
	}
	d, err := openSpoolDir(dir) // the file is never left empty
	if err != nil {
		return err
	}
	defer d.Close()
	return d.remove(gpuRecordFile)
}

// gpuFactsScript asks what the launcher would: its settings (compose_env), its
// probe of the card and its compose project. fd 3 is the answer; everything
// else the libraries print goes to stderr. The probe does not inherit fd 3: an
// nvidia-smi stuck in the driver would hold it open.
const gpuFactsScript = `exec 3>&1 1>&2
. scripts/lib-instance.sh || exit 1
. scripts/lib-config.sh || exit 1
load_config || :
. scripts/lib-compose.sh || exit 1
_compose_gpu_ask_card 3>&-
printf 'card=%s\nsetting=%s\nproject=%s\n' "$_NOO_GPU_STATE" "${NOO_COMPOSE_GPU:-}" "$(_compose_project_name .)" >&3
`

type gpuFacts struct{ card, setting, project string }

func (e *Engine) gpuFacts(ctx context.Context) (gpuFacts, error) {
	ctx, cancel := context.WithTimeout(ctx, gpuProbeBound)
	defer cancel()
	rc, out := e.Runner.Capture(ctx, e.Root, "bash", "-c", gpuFactsScript)
	var f gpuFacts
	for _, l := range strings.Split(out, "\n") {
		k, v, _ := strings.Cut(l, "=")
		switch k {
		case "card":
			f.card = v
		case "setting":
			f.setting = v
		case "project":
			f.project = v
		}
	}
	if rc != 0 || f.card == "" || f.project == "" {
		return f, fmt.Errorf("the launcher's GPU check did not answer (exit %d)", rc)
	}
	return f, nil
}

// gpuContainer is a compose service's container as Docker describes it.
type gpuContainer struct {
	known   bool // Docker answered; nothing below means anything without it
	id      string
	running bool
	gpu     bool // made for the GPU
	stopped bool // ended by a stop, not by a fault
}

const gpuInspectFormat = "{{.State.Status}}\n{{.State.ExitCode}}\n{{.State.Error}}\n{{range .Config.Env}}{{println .}}{{end}}"

func (e *Engine) gpuContainerOnce(ctx context.Context, project, service string) gpuContainer {
	ctx, cancel := context.WithTimeout(ctx, gpuDockerBound)
	defer cancel()
	rc, out := e.Runner.Capture(ctx, e.Root, "docker", "ps", "-aq",
		"--filter", "label=com.docker.compose.project="+project,
		"--filter", "label=com.docker.compose.service="+service)
	if rc != 0 {
		return gpuContainer{}
	}
	id, _, _ := strings.Cut(out, "\n")
	if id == "" {
		return gpuContainer{known: true}
	}
	rc, out = e.Runner.Capture(ctx, e.Root, "docker", "inspect", "-f", gpuInspectFormat, id)
	lines := strings.Split(out, "\n")
	if rc != 0 || len(lines) < 2 {
		return gpuContainer{}
	}
	c := gpuContainer{known: true, id: id, running: lines[0] == "running", gpu: true}
	noError := len(lines) < 3 || strings.TrimSpace(lines[2]) == ""
	// How a container ends on `docker stop`: by itself (0), on TERM (143), or
	// on KILL after the grace period (137). Its restart policy brings it back
	// after anything else.
	c.stopped = lines[0] == "exited" && noError && (lines[1] == "0" || lines[1] == "143" || lines[1] == "137")
	for _, l := range lines[2:] {
		// The launcher's own rule (lib-restart.sh restart_embedder_needs_cpu):
		// a container made for CPU says void, any other was made for the GPU.
		if l == "NVIDIA_VISIBLE_DEVICES=void" {
			c.gpu = false
		}
	}
	return c
}

// gpuContainer asks until Docker answers, a bounded number of times.
func (e *Engine) gpuContainer(ctx context.Context, project, service string) gpuContainer {
	for try := 1; ; try++ {
		c := e.gpuContainerOnce(ctx, project, service)
		if c.known || try == gpuAskTries {
			return c
		}
		sleepCtx(ctx, gpuAskPause)
	}
}

// gpuStackUp says whether any container of the stack runs; known is false when
// Docker did not answer.
func (e *Engine) gpuStackUp(ctx context.Context, project string) (up, known bool) {
	for try := 1; ; try++ {
		askCtx, cancel := context.WithTimeout(ctx, gpuDockerBound)
		rc, out := e.Runner.Capture(askCtx, e.Root, "docker", "ps", "-q",
			"--filter", "label=com.docker.compose.project="+project)
		cancel()
		if rc == 0 {
			return out != "", true
		}
		if try == gpuAskTries {
			return false, false
		}
		sleepCtx(ctx, gpuAskPause)
	}
}

// gpuStackHas says whether the last whole start had the service, from the
// launcher's list (lib-compose.sh compose_record_active). No list: it may.
// Not for the exporter: a start without the GPU leaves it off the list.
func (e *Engine) gpuStackHas(service string) bool {
	b, _, err := spoolReadFile(e.gpuRecordDir(), ".noo-stack-services", maxGPURecordBytes)
	if err != nil {
		return true
	}
	for _, l := range strings.Split(string(b), "\n") {
		if l == service {
			return true
		}
	}
	return false
}

// composeLockGaveUp is what scripts/lib-compose-lock.sh prints when the wait
// for the lock ends without it.
const composeLockGaveUp = "gave up waiting for the compose lock"

// composeNoService is how the launcher refuses a name its compose files and
// profile do not have (lib-restart.sh restart_resolve_all).
const composeNoService = "unknown service: "

// groupRunner is a Runner that can end a command together with everything the
// command started. ExecRunner is one.
type groupRunner interface {
	RunGroup(ctx context.Context, dir string, extraEnv []string, name string, args ...string) (rc int, stderr string)
}

// gpuRestart runs the launcher's forced restart of one service, which is
// always one of gpuRecoverServices. At the deadline the launcher ends with its
// children: a compose left behind would keep the compose lock it inherited.
func (e *Engine) gpuRestart(ctx context.Context, service string, onCPU bool) (int, string) {
	var lockWait time.Duration
	args := []string{filepath.Join(e.Root, "scripts", "noomesh-restart.sh"), "--force"}
	var env []string
	if onCPU {
		// The container is looked at once more under the lock: one that runs
		// with the GPU by then is left alone.
		lockWait = gpuCPULockWait
		args = append(args, "--unless-on-gpu")
		env = append(env, "NOO_COMPOSE_GPU=0")
	}
	args = append(args, service)
	env = append(env, fmt.Sprintf("COMPOSE_LOCK_WAIT=%d", secs(lockWait)))
	ctx, cancel := context.WithTimeout(ctx, lockWait+gpuRestartBound)
	defer cancel()
	run := e.Runner.Run
	if g, ok := e.Runner.(groupRunner); ok {
		run = g.RunGroup
	}
	rc, stderr := run(ctx, e.Root, env, "bash", args...)
	if ctx.Err() == context.DeadlineExceeded {
		stderr += "\nerror: it did not finish in time and was stopped"
	}
	return rc, stderr
}

// gpuWhy picks the line of a launcher's stderr that says what went wrong: the
// last one with "error" in it, else the last one.
func gpuWhy(rc int, stderr string) string {
	last, why := "", ""
	for _, l := range strings.Split(stderr, "\n") {
		l = gpuPrintable(l, 300)
		if l == "" {
			continue
		}
		last = l
		if strings.Contains(strings.ToLower(l), "error") {
			why = l
		}
	}
	if why == "" {
		why = last
	}
	if why == "" {
		return fmt.Sprintf("the launcher exited %d", rc)
	}
	return fmt.Sprintf("the launcher exited %d: %s", rc, why)
}

func gpuPrintable(s string, limit int) string {
	out := []rune(strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return -1
	}, s)))
	if len(out) > limit {
		out = out[:limit]
	}
	return string(out)
}

// opGPURecover answers "running" at once and works in the background: the
// restarts take minutes, and the daemon's loop also publishes its heartbeat.
func opGPURecover(ctx context.Context, e *Engine, name string, c *Command) (int, string) {
	if len(c.Args) > 0 {
		return 1, "gpu-recover takes no arguments"
	}
	release, err := e.gpuClaim()
	if err != nil {
		g := GPURecoverResult{Outcome: GPUBusy, Reason: err.Error(), Services: []GPUServiceOutcome{}}
		if !errors.Is(err, errGPURecovering) {
			g.Outcome = GPUFailed
		}
		e.finishGPURecover(name, c, g)
		return 0, ""
	}
	e.gpuEndDeadResults(name, nil)
	e.writeResult(name, Result{OK: true, Op: c.Op, Service: c.Service, Status: "running"})
	go func() {
		defer release()
		// The daemon does not wait for this when it stops: the process ends and
		// the move with it, wherever it is. (Not cancelled first: that would
		// only make each step fail and start the next.) The marker is what the
		// next start of the daemon finishes the move from.
		e.finishGPURecover(name, c, e.gpuRecover(context.WithoutCancel(ctx)))
	}()
	return 0, ""
}

var errGPURecovering = errors.New("another GPU recovery is running")

// gpuClaim makes the caller the one recovery, in this process and among all
// that use this spool, until release.
func (e *Engine) gpuClaim() (release func(), err error) {
	if !e.gpuBusy.CompareAndSwap(false, true) {
		return nil, errGPURecovering
	}
	unlock, err := lockSpoolFile(e.Spool, gpuLockFile)
	if err != nil {
		e.gpuBusy.Store(false)
		if errors.Is(err, errSpoolFileLocked) {
			return nil, errGPURecovering
		}
		return nil, fmt.Errorf("cannot lock the spool for a recovery: %w", err)
	}
	e.gpuJobs.Add(1)
	return func() {
		unlock()
		e.gpuBusy.Store(false)
		e.gpuJobs.Done()
	}, nil
}

// WaitGPURecover returns when no recovery is running. `drain` calls it: the
// process that started one must not exit under it.
func (e *Engine) WaitGPURecover() { e.gpuJobs.Wait() }

func (e *Engine) finishGPURecover(name string, c *Command, g GPURecoverResult) {
	r := Result{OK: true, Op: c.Op, Service: c.Service, Status: "done", Stderr: g.summary(), GPURecover: &g}
	verb := "OK  "
	switch g.Outcome {
	case GPUFellBack, GPUBusy, GPUFailed:
		r.OK, r.RC, r.Status, verb = false, 1, "failed", "FAIL"
	}
	e.logf("%s %s op=%s rc=%d %s", verb, name, c.Op, r.RC, r.Stderr)
	e.writeResult(name, r)
}

func (g GPURecoverResult) summary() string {
	s := g.Outcome
	if g.Reason != "" {
		s += " (" + g.Reason + ")"
	}
	for _, v := range g.Services {
		s += "; " + v.Service + ": " + v.Outcome
		if v.Reason != "" {
			s += " (" + v.Reason + ")"
		}
	}
	return s
}

// overall is the outcome that most needs attention.
func (g GPURecoverResult) overall() string {
	for _, o := range []string{GPUFailed, GPUFellBack, GPUBusy, GPUStillLost, GPURecovered, GPUSkipped} {
		for _, s := range g.Services {
			if s.Outcome == o {
				return o
			}
		}
	}
	return GPUNothing
}

func (e *Engine) gpuRecover(ctx context.Context) GPURecoverResult {
	res := GPURecoverResult{Services: []GPUServiceOutcome{}}
	end := func(outcome, reason string) GPURecoverResult {
		res.Outcome, res.Reason = outcome, reason
		return res
	}

	// The lock is asked for once without waiting, and let go: while a compose
	// run is going on, what the record says is about to change.
	unlock, err := acquireComposeLockWithin(ctx, 0)
	if err != nil {
		return end(GPUBusy, err.Error())
	}
	unlock()
	earlier := e.gpuFinishMove(ctx)
	if earlier != nil && earlier.Outcome == GPUBusy { // it cannot be told how that move stands
		res.Services = append(res.Services, gpuOutcome(gpuEmbedder, GPUFailed, earlier.Reason))
		return end(GPUFailed, "an earlier move of the embedder is not finished")
	}
	lines, err := e.readGPURecord()
	if err != nil {
		return end(GPUFailed, "cannot read the record: "+err.Error())
	}

	recorded := map[string]GPUDegraded{}
	for i, l := range lines {
		if i == maxGPURecordLines {
			res.Services = append(res.Services, gpuOutcome("?", GPUSkipped, "the record has more lines than this operation reads"))
			break
		}
		d, ok := parseGPULine(l)
		if !ok {
			res.Services = append(res.Services, gpuOutcome("?", GPUSkipped, "not a valid line: "+strconv.QuoteToASCII(gpuPrintable(l, 64))))
			continue
		}
		if d.Service != gpuEmbedder && d.Service != gpuExporter {
			res.Services = append(res.Services, gpuOutcome(d.Service, GPUSkipped, "not a service this operation restarts"))
			continue
		}
		if _, dup := recorded[d.Service]; !dup {
			recorded[d.Service] = d
		}
	}
	// An embedder that the unfinished move left down is said, whatever else is.
	down := earlier != nil && earlier.Outcome == GPUFailed
	if len(recorded) == 0 {
		if down {
			res.Services = append(res.Services, *earlier)
		}
		return end(res.overall(), "")
	}

	facts, err := e.gpuFacts(ctx)
	if err != nil {
		return end(GPUFailed, err.Error())
	}
	res.Card = facts.card
	up, known := e.gpuStackUp(ctx, facts.project)
	if !known {
		return end(GPUFailed, gpuDockerSilent+"; nothing was changed")
	}
	canaryFailed := false
	for _, svc := range gpuRecoverServices {
		line, ok := recorded[svc]
		if !ok {
			continue
		}
		var o GPUServiceOutcome
		switch {
		case !up:
			o = gpuOutcome(svc, GPUSkipped, "the stack is not running; noo stack start starts it")
		case svc == gpuEmbedder && !e.gpuStackHas(svc):
			o = gpuOutcome(svc, GPUSkipped, "not a service of this stack")
		case svc == gpuEmbedder && facts.setting == "0":
			o = gpuOutcome(svc, GPUSkipped, gpuByChoice)
			e.logf("WARN gpu-recover: %s: %s", svc, o.Reason)
		case facts.card != "ok":
			o = gpuOutcome(svc, GPUStillLost, gpuCardReason(facts.card))
		case canaryFailed:
			o = gpuOutcome(svc, GPUSkipped, gpuExporter+" did not get the GPU, so it was not touched")
		default:
			o = e.gpuRecoverService(ctx, facts.project, line)
			canaryFailed = svc == gpuExporter && o.Outcome == GPUFailed
		}
		if svc == gpuEmbedder && down && (o.Outcome == GPUStillLost || o.Outcome == GPUSkipped) {
			o = *earlier
		}
		res.Services = append(res.Services, o)
	}
	return end(res.overall(), "")
}

func gpuCardReason(card string) string {
	switch card {
	case "lost":
		return "the NVIDIA driver cannot read its card"
	case "busy":
		return "the GPU did not answer in time"
	case "none":
		return "nvidia-smi was not found"
	}
	return "the GPU check answered " + strconv.QuoteToASCII(gpuPrintable(card, 32))
}

const (
	gpuDockerSilent = "Docker did not answer"
	gpuByChoice     = "NOO_COMPOSE_GPU=0 keeps it on CPU, so it is not recovered"
)

// gpuRecoverService moves one recorded service to the GPU. The card answers and
// the stack is up.
func (e *Engine) gpuRecoverService(ctx context.Context, project string, line GPUDegraded) GPUServiceOutcome {
	svc := line.Service
	out := func(outcome, reason string) GPUServiceOutcome { return gpuOutcome(svc, outcome, reason) }
	// A marker still here is of a move that left the embedder down: its
	// container is then missing or stopped because of us.
	ours := svc == gpuEmbedder && e.gpuHasMarker()

	// The record is what a launcher last saw. The container may have changed.
	before := e.gpuContainer(ctx, project, svc)
	switch {
	case !before.known:
		return out(GPUFailed, gpuDockerSilent+" about its container; nothing was changed")
	case before.running && (before.gpu || svc == gpuExporter): // the exporter has no CPU form
		return out(GPURecovered, e.gpuCleared(ctx, svc, "it already runs with the GPU"))
	case before.stopped && !ours:
		return out(GPUSkipped, "it was stopped, not held by the GPU; noo stack start starts it")
	case before.id == "" && svc == gpuEmbedder && !ours:
		// noo stack stop removes the container. (The exporter has none either
		// when a start without the GPU left it out.)
		return out(GPUSkipped, "it is not running; noo stack start starts it")
	}

	if svc == gpuEmbedder { // over one of ours too: its time is that of this move
		if err := spoolWriteFile(e.Spool, gpuEmbedMarker, []byte(line.line()+"\n"), 0o644); err != nil {
			return out(GPUFailed, "cannot note the move in the spool, so nothing was changed: "+err.Error())
		}
	}
	e.logf("gpu-recover: restarting %s with the GPU", svc)
	began := time.Now()
	rc, stderr := e.gpuRestart(ctx, svc, false)
	if rc != 0 && strings.Contains(stderr, composeLockGaveUp) {
		if svc == gpuEmbedder && !ours && before.running {
			e.gpuDropMarker()
		}
		return out(GPUBusy, "another compose run is going on; nothing was changed")
	}
	if rc != 0 && strings.Contains(stderr, composeNoService+svc) {
		if svc == gpuEmbedder {
			e.gpuDropMarker()
		}
		return out(GPUSkipped, "not a service of this stack")
	}
	why := ""
	if rc != 0 {
		why = gpuWhy(rc, stderr)
	}
	if svc == gpuEmbedder {
		return e.gpuSettleEmbedder(ctx, project, gpuMove{line: line, why: why, before: before, began: began})
	}
	c := e.gpuContainer(ctx, project, svc)
	switch {
	case !c.known:
		return out(GPUFailed, strings.TrimPrefix(why+"; "+gpuDockerSilent+" about its container", "; "))
	case c.running:
		return out(GPURecovered, e.gpuCleared(ctx, svc, ""))
	case why == "":
		why = "it does not run after the restart"
	}
	if err := e.setGPULine(ctx, svc, &line); err != nil {
		why += "; its line could not be kept in the record: " + err.Error()
	}
	return out(GPUFailed, why)
}

// gpuMove is a move of the embedder that has to be ended.
type gpuMove struct {
	line GPUDegraded
	why  string // what went wrong so far; empty when nothing did
	// byChoice: NOO_COMPOSE_GPU=0 is set now. It belongs on CPU, with no line.
	byChoice bool
	// The container before the move and when the launcher started; zero for a
	// move an earlier process began.
	before gpuContainer
	began  time.Time
}

// gpuSettleEmbedder ends a move: with the GPU, or running on CPU with a `lost`
// line. The marker stays when neither is reached.
func (e *Engine) gpuSettleEmbedder(ctx context.Context, project string, m gpuMove) GPUServiceOutcome {
	why := m.why
	tried := false
	c := e.gpuContainer(ctx, project, gpuEmbedder)
	for try := 1; c.known && !c.running && try <= gpuCPUTries; try++ {
		e.logf("gpu-recover: %s does not run; starting it on CPU (try %d of %d)", gpuEmbedder, try, gpuCPUTries)
		rc, stderr := e.gpuRestart(ctx, gpuEmbedder, true)
		if rc != 0 && strings.Contains(stderr, composeNoService+gpuEmbedder) {
			e.gpuDropMarker()
			return gpuOutcome(gpuEmbedder, GPUSkipped, "not a service of this stack")
		}
		tried = true
		if c = e.gpuContainer(ctx, project, gpuEmbedder); !c.running && rc != 0 {
			why = strings.TrimPrefix(why+"; on CPU "+gpuWhy(rc, stderr), "; ")
		}
	}
	o := gpuOutcome(gpuEmbedder, GPUFellBack, why)
	if c.known && m.before.running && (!c.running || c.id != m.before.id) {
		o.DownS = int64((time.Since(m.began) + time.Second - 1) / time.Second)
	}
	if c.running && (c.gpu || m.byChoice) {
		o.Outcome, o.Reason = GPURecovered, ""
		if !c.gpu {
			o.Outcome, o.Reason = GPUSkipped, gpuByChoice
		}
		o.Reason = e.gpuCleared(ctx, gpuEmbedder, o.Reason)
		e.gpuDropMarker()
		return o
	}
	switch {
	case !c.known:
		o.Outcome = GPUFailed
		o.Reason = strings.TrimPrefix(why+"; "+gpuDockerSilent+" about its container", "; ")
	case !c.running:
		o.Outcome = GPUFailed
		o.Reason = strings.TrimSuffix("it runs neither with the GPU nor on CPU: "+why, ": ")
	case why == "":
		o.Reason = "the launcher started it on CPU"
	}
	if m.byChoice || !c.known && !tried { // no line by choice; or nothing was changed here
		return o
	}
	line := m.line
	if line.Reason != gpuReasonLost {
		line.Reason, line.Since = gpuReasonLost, nowUTC().Unix()
	}
	if err := e.setGPULine(ctx, gpuEmbedder, &line); err != nil {
		o.Reason += "; its line could not be written to the record: " + err.Error()
	} else if c.running {
		e.gpuDropMarker()
	}
	return o
}

// gpuCleared removes a recovered service's line, when the launcher has not
// done so, and returns the reason to report.
func (e *Engine) gpuCleared(ctx context.Context, svc, reason string) string {
	if err := e.setGPULine(ctx, svc, nil); err != nil {
		return strings.TrimPrefix(reason+"; its line could not be removed from the record: "+err.Error(), "; ")
	}
	return reason
}

func (e *Engine) gpuDropMarker() {
	d, err := openSpoolDir(e.Spool)
	if err != nil {
		return
	}
	defer d.Close()
	_ = d.remove(gpuEmbedMarker)
}

func (e *Engine) gpuHasMarker() bool {
	_, _, err := spoolReadFile(e.Spool, gpuEmbedMarker, maxSpoolSmallReadBytes)
	return err == nil
}

// GPUPending is a move of the embedder that has not ended: one going on now, or
// one whose end is not known.
type GPUPending struct {
	Service string `json:"service"`
	Since   int64  `json:"since"` // unix seconds; 0 when the marker cannot be read
}

func (e *Engine) gpuPending() *GPUPending {
	_, began, err := spoolReadFile(e.Spool, gpuEmbedMarker, maxSpoolSmallReadBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	p := &GPUPending{Service: gpuEmbedder}
	if err == nil {
		p.Since = began.Unix()
	}
	return p
}

// gpuReplayEvery is the pause between two tries at ending an unfinished move.
// A variable so that a test need not wait it out.
var gpuReplayEvery = 5 * time.Minute

// gpuReplayLoop runs for the daemon's life. A move may stay unfinished after
// the start as well: Docker did not answer, or nothing would start.
func (e *Engine) gpuReplayLoop(ctx context.Context) {
	for e.Mode != ModeWorker {
		e.gpuFinishInterrupted(ctx)
		if !sleepCtx(ctx, gpuReplayEvery) {
			return
		}
	}
}

// gpuFinishInterrupted ends a move of the embedder that an earlier process or
// recovery left unfinished, and the result of a process that is gone.
func (e *Engine) gpuFinishInterrupted(ctx context.Context) {
	if e.Mode == ModeWorker || ctx.Err() != nil {
		return
	}
	if e.gpuPending() == nil && len(e.gpuRunningResults()) == 0 {
		return // without the claim: a recovery asked for now must not find it taken
	}
	release, err := e.gpuClaim()
	if err != nil {
		if !errors.Is(err, errGPURecovering) { // that one finishes the move first
			e.logf("WARN gpu-recover: %v", err)
		}
		return
	}
	defer release()
	services := []GPUServiceOutcome{}
	if o := e.gpuFinishMove(context.WithoutCancel(ctx)); o != nil {
		if o.Outcome == GPUBusy {
			o.Outcome = GPUFailed
		}
		services = append(services, *o)
	}
	e.gpuEndDeadResults("", services)
}

// gpuRunningResults names the gpu-recover results that say "running". One that
// ReadResult does not take is not this daemon's to end; the gateway, which
// counts the recoveries, says which file that is.
func (e *Engine) gpuRunningResults() map[string]Result {
	out := map[string]Result{}
	names, err := spoolNamesWithSuffix(e.Spool, resultSuffix)
	if err != nil {
		return out
	}
	for _, n := range names {
		name := strings.TrimSuffix(n, resultSuffix)
		if r, err := ReadResult(e.Spool, name); err == nil && r.Op == "gpu-recover" && r.Status == "running" {
			out[name] = *r
		}
	}
	return out
}

// gpuEndDeadResults ends every "running" result but own's. The caller holds the
// claim, and a recovery writes its final result before it lets go of it: any
// other one is of a process that is gone.
func (e *Engine) gpuEndDeadResults(own string, services []GPUServiceOutcome) {
	if services == nil {
		services = []GPUServiceOutcome{}
	}
	for name, r := range e.gpuRunningResults() {
		if name != own {
			e.finishGPURecover(name, &Command{Op: r.Op, Service: r.Service}, GPURecoverResult{
				Outcome: GPUFailed, Reason: "noo-hostd stopped while this recovery was running", Services: services,
			})
		}
	}
}

// gpuFinishMove ends the move the marker is of; nil when there is none, or when
// a later choice made it moot: the marker then goes and no line is written.
// GPUBusy means that Docker, the launcher or the marker could not be asked: the marker
// stays and nothing was changed. The caller holds the claim.
func (e *Engine) gpuFinishMove(ctx context.Context) *GPUServiceOutcome {
	b, began, err := spoolReadFile(e.Spool, gpuEmbedMarker, maxSpoolSmallReadBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	drop := func(why string) *GPUServiceOutcome {
		e.logf("gpu-recover: an interrupted move of %s is not finished: %s", gpuEmbedder, why)
		e.gpuDropMarker()
		return nil
	}
	unknown := func(why string) *GPUServiceOutcome {
		e.logf("WARN gpu-recover: an interrupted move of %s is not finished yet: %s", gpuEmbedder, why)
		o := gpuOutcome(gpuEmbedder, GPUBusy, why)
		return &o
	}
	switch {
	case errors.Is(err, errNotRegular), errors.Is(err, errTooLarge), errors.Is(err, syscall.ELOOP):
		return drop("its marker is not ours: " + err.Error())
	case err != nil:
		return unknown("its marker cannot be read: " + err.Error())
	}
	line, ok := parseGPULine(strings.TrimSpace(string(b)))
	if !ok || line.Service != gpuEmbedder {
		return drop("its marker is not valid")
	}
	if nowUTC().Sub(began) > gpuMarkerMaxAge {
		return drop(fmt.Sprintf("it began more than %d hours ago", int(gpuMarkerMaxAge.Hours())))
	}
	if !e.gpuStackHas(gpuEmbedder) {
		return drop("not a service of this stack")
	}
	// While a start or a restart is going on, a missing embedder says nothing.
	unlock, err := acquireComposeLockWithin(ctx, 0)
	if err != nil {
		return unknown(err.Error())
	}
	unlock()
	facts, err := e.gpuFacts(ctx)
	if err != nil {
		return unknown(err.Error())
	}
	up, known := e.gpuStackUp(ctx, facts.project)
	if !known {
		return unknown(gpuDockerSilent)
	}
	if !up {
		return drop("the stack is not running")
	}
	if c := e.gpuContainer(ctx, facts.project, gpuEmbedder); !c.known {
		return unknown(gpuDockerSilent + " about its container")
	}
	o := e.gpuSettleEmbedder(ctx, facts.project, gpuMove{
		line: line, why: "the move to the GPU was interrupted", byChoice: facts.setting == "0",
	})
	e.logf("gpu-recover: finished an interrupted move of %s: %s (%s)", o.Service, o.Outcome, o.Reason)
	return &o
}
