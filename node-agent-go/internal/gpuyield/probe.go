// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package gpuyield

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/noomesh/noomesh/node-agent-go/internal/hardware"
)

// ComputeApp is one process nvidia-smi says holds GPU memory.
type ComputeApp struct {
	PID    int
	UsedMB int
	// UUID is the card the process runs on, when nvidia-smi named it ("" when
	// it did not: the per-card judgement then reads memory by accounting).
	UUID string
}

// CardMem is one card's memory, in the order nvidia-smi lists the cards
// (their index).
type CardMem struct {
	Index   int
	UsedMB  int
	TotalMB int
}

// Reading is one sample of the GPU's memory.
type Reading struct {
	// Measured is false where this node cannot measure GPU memory at all:
	// macOS / unified memory, no NVIDIA driver, nvidia-smi failing. The
	// yield never acts on an unmeasured GPU.
	Measured bool
	TotalMB  int
	UsedMB   int
	// Cards is how many GPUs TotalMB and UsedMB add up (0 = not counted).
	// Both are sums over every card, so a vLLM spread over all of them
	// already holds util x TotalMB; Cards is what lets a placement that
	// holds only some of them be scaled down to its share.
	Cards int
	// PerCard is each card's own memory, from the same call that gave
	// TotalMB and UsedMB (no extra process). While a card is lent the
	// automatic policy judges the other cards by it.
	PerCard []CardMem
	// Apps are the compute processes, when nvidia-smi could name them.
	Apps []ComputeApp
	// AppsResolved is true only when EVERY compute-app row carried a real
	// PID and a real memory figure. Under WSL2 the rows read "[Not Found]"
	// / "[N/A]" (the Windows driver owns the processes), and PID
	// attribution is then impossible.
	AppsResolved bool
	// Unmeasured says why Measured is false (one of the Unmeasured*
	// constants); empty when Measured.
	Unmeasured string
	// UnmeasuredDetail is a short first-line copy of the error text, set
	// for UnmeasuredDriverLost only.
	UnmeasuredDetail string
}

// Why a GPU is not measured. Values are a contract with `noo cluster verify`.
const (
	// UnmeasuredUnifiedMemory: macOS, no separate GPU pool.
	UnmeasuredUnifiedMemory = "unified-memory"
	// UnmeasuredNoNvidia: nvidia-smi is not installed.
	UnmeasuredNoNvidia = "no-nvidia"
	// UnmeasuredProbeTimeout: nvidia-smi missed its deadline (a saturated
	// GPU or slow driver), NOT a lost GPU.
	UnmeasuredProbeTimeout = "probe-timeout"
	// UnmeasuredDriverLost: nvidia-smi exists but fails, prints
	// "Unknown Error" / "Unable to determine", or prints nothing parseable
	// (Xid 79, "GPU has fallen off the bus").
	UnmeasuredDriverLost = "driver-lost"
)

const detailMax = 120

// classifyUnmeasured turns a failed or unparseable nvidia-smi call into a
// cause. out is stdout (may be empty), err the call error (may be nil).
func classifyUnmeasured(out string, err error) (cause, detail string) {
	if err != nil {
		switch {
		case errors.Is(err, context.DeadlineExceeded):
			return UnmeasuredProbeTimeout, ""
		case errors.Is(err, exec.ErrNotFound) || errors.Is(err, os.ErrNotExist):
			return UnmeasuredNoNvidia, ""
		}
		text := err.Error()
		var ee *exec.ExitError
		if errors.As(err, &ee) && strings.TrimSpace(string(ee.Stderr)) != "" {
			text = string(ee.Stderr)
		} else if strings.TrimSpace(out) != "" {
			text = out
		}
		return UnmeasuredDriverLost, shortDetail(text)
	}
	if strings.TrimSpace(out) == "" {
		return UnmeasuredDriverLost, "no output"
	}
	return UnmeasuredDriverLost, shortDetail(out)
}

// shortDetail is the first non-empty line, capped at detailMax bytes.
func shortDetail(s string) string {
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if len(line) > detailMax {
			line = line[:detailMax]
		}
		return line
	}
	return ""
}

// smiFault mirrors the launcher's _compose_gpu_state: output naming
// "Unknown Error" / "Unable to determine" is a lost GPU even at exit 0.
func smiFault(out string) bool {
	l := strings.ToLower(out)
	return strings.Contains(l, "unknown error") || strings.Contains(l, "unable to determine")
}

// Probe samples GPU memory.
type Probe interface {
	Read(ctx context.Context) Reading
}

// SMIProbe reads nvidia-smi on the host. NVML would need cgo; the agent is a
// static binary, so nvidia-smi is the one measurement it has (method
// "nvidia-smi", or "memory-accounting" when the PIDs are unresolvable).
type SMIProbe struct {
	// run is hardware.NvidiaSMI; a field so tests can feed canned output.
	run func(args ...string) (string, error)
	// goos is runtime.GOOS; darwin is never measured.
	goos string
	// perCard is set by the controller while a card is lent or its engines
	// wait: only then the compute-apps query also asks for the card column.
	perCard atomic.Bool
	// noUUID remembers (for the life of the process) a driver that rejected
	// the gpu_uuid column: the old query is used from then on.
	noUUID atomic.Bool
}

// errColumnRejected stands for a zero-exit answer in the wrong shape.
var errColumnRejected = errors.New("nvidia-smi did not answer the gpu_uuid column")

// queryBudget is hardware.NvidiaSMI's own deadline for one call.
const queryBudget = 5 * time.Second

// SetPerCard says whether a card is lent (the controller sets it each tick).
func (p *SMIProbe) SetPerCard(on bool) { p.perCard.Store(on) }

// fitsAnotherQuery is true when one more nvidia-smi call (at most queryBudget)
// ends inside the probe's deadline. Worst cases, all within ProbeDeadline:
// node-wide form 2 x 5 s = 10 s; per-card form 5 s + 5 s with no retry after
// a timeout, or 5 s + a quick rejection + a 5 s retry only when 5 s are left
// (so at most 12 s, once per process).
func (p *SMIProbe) fitsAnotherQuery(ctx context.Context) bool {
	dl, ok := ctx.Deadline()
	return !ok || time.Until(dl) >= queryBudget
}

// threeColumns: an answer with rows is the shape asked for only when every
// row has three fields; an empty listing is fine.
func threeColumns(out string) bool {
	out = strings.TrimSpace(out)
	if out == "" || strings.HasPrefix(out, "No running") {
		return true
	}
	for _, line := range strings.Split(out, "\n") {
		if len(strings.Split(line, ",")) != 3 {
			return false
		}
	}
	return true
}

// NewSMIProbe is the production probe.
func NewSMIProbe() *SMIProbe { return &SMIProbe{run: hardware.NvidiaSMI, goos: runtime.GOOS} }

func (p *SMIProbe) Read(ctx context.Context) Reading {
	if p.goos == "darwin" {
		// Unified memory: there is no separate GPU pool to contend for that
		// this agent can measure. Reported as "not-measured", never paused.
		return Reading{Unmeasured: UnmeasuredUnifiedMemory}
	}
	out, err := p.run("--query-gpu=memory.used,memory.total", "--format=csv,noheader,nounits")
	if err != nil {
		cause, detail := classifyUnmeasured(out, err)
		return Reading{Unmeasured: cause, UnmeasuredDetail: detail}
	}
	used, total, ok := parseGPUMemory(out)
	if smiFault(out) || !ok {
		_, detail := classifyUnmeasured(out, nil)
		return Reading{Unmeasured: UnmeasuredDriverLost, UnmeasuredDetail: detail}
	}
	r := Reading{Measured: true, TotalMB: total, UsedMB: used, Cards: countGPURows(out), PerCard: parseCardMemory(out)}
	if !p.perCard.Load() || p.noUUID.Load() {
		// No card is lent (or this driver does not know the column): exactly
		// the node-wide probe, one query for the compute processes.
		apps, aerr := p.run("--query-compute-apps=pid,used_memory", "--format=csv,noheader,nounits")
		if aerr == nil {
			r.Apps, r.AppsResolved = parseComputeApps(apps)
		}
		return r
	}
	// Only while a card is lent or its engines wait: the card each process
	// runs on rides the compute-apps query as a third column.
	apps, aerr := p.run("--query-compute-apps=pid,used_memory,gpu_uuid", "--format=csv,noheader,nounits")
	if aerr == nil && !threeColumns(apps) {
		// Exit 0 but not the columns asked for: the column is not understood.
		p.noUUID.Store(true)
		aerr = errColumnRejected
	} else if aerr != nil && !errors.Is(aerr, context.DeadlineExceeded) {
		p.noUUID.Store(true)
	}
	switch {
	case aerr == nil:
		r.Apps, r.AppsResolved = parseComputeApps(apps)
	case errors.Is(aerr, context.DeadlineExceeded):
		// A missed deadline is the answer, as in the node-wide probe: no
		// second query, no compute processes this tick.
	case p.fitsAnotherQuery(ctx):
		// The column was rejected (once per process: it is remembered, and
		// every later probe uses the old form). Asked again without it only
		// if another query still fits the probe deadline.
		if apps, err := p.run("--query-compute-apps=pid,used_memory", "--format=csv,noheader,nounits"); err == nil {
			r.Apps, r.AppsResolved = parseComputeApps(apps)
		}
	}
	return r
}

// parseGPUMemory sums `used, total` rows (one per GPU) in MiB.
func parseGPUMemory(out string) (used, total int, ok bool) {
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		parts := strings.Split(line, ",")
		if len(parts) < 2 {
			continue
		}
		u, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
		t, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
		if err1 != nil || err2 != nil {
			continue
		}
		used += u
		total += t
		ok = true
	}
	return used, total, ok && total > 0
}

// parseCardMemory is each `used, total` row as one card, in listing order.
func parseCardMemory(out string) []CardMem {
	var cards []CardMem
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		parts := strings.Split(line, ",")
		if len(parts) < 2 {
			continue
		}
		u, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
		t, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
		if err1 != nil || err2 != nil {
			continue
		}
		cards = append(cards, CardMem{Index: len(cards), UsedMB: u, TotalMB: t})
	}
	return cards
}

// countGPURows is the number of `used, total` rows parseGPUMemory counted:
// one per GPU.
func countGPURows(out string) int {
	n := 0
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		parts := strings.Split(line, ",")
		if len(parts) < 2 {
			continue
		}
		_, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
		_, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
		if err1 == nil && err2 == nil {
			n++
		}
	}
	return n
}

// parseComputeApps parses `pid, used_memory` rows. resolved is false when
// any row's PID or memory is not a number ("[Not Found]", "[N/A]" — WSL2).
// An empty listing parses as resolved with no apps; the controller then
// decides whether that is believable (it is not, while one of our own GPU
// backends runs — see attribute).
func parseComputeApps(out string) ([]ComputeApp, bool) {
	out = strings.TrimSpace(out)
	if out == "" || strings.HasPrefix(out, "No running") {
		return nil, true
	}
	var apps []ComputeApp
	resolved := true
	for _, line := range strings.Split(out, "\n") {
		parts := strings.Split(line, ",")
		if len(parts) < 2 {
			resolved = false
			continue
		}
		pid, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
		mb, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
		if err1 != nil || err2 != nil || pid <= 0 {
			resolved = false
			continue
		}
		app := ComputeApp{PID: pid, UsedMB: mb}
		if len(parts) >= 3 {
			app.UUID = strings.TrimSpace(parts[2])
		}
		apps = append(apps, app)
	}
	return apps, resolved
}

// procCgroup reads /proc/<pid>/cgroup — world-readable, so the unprivileged
// agent can attribute a root-owned container process to its container.
func procCgroup(pid int) string {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	if err != nil {
		return ""
	}
	return string(b)
}
