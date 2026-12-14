// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

// Package hardware provides system hardware detection for node capabilities.
package hardware

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// GPUMetrics holds real-time GPU telemetry.
type GPUMetrics struct {
	GPUUtilizationPct    *float64 `json:"gpu_utilization_percent,omitempty"`
	MemoryUtilizationPct *float64 `json:"memory_utilization_percent,omitempty"`
	MemoryUsedMB         *float64 `json:"memory_used_mb,omitempty"`
	MemoryTotalMB        *float64 `json:"memory_total_mb,omitempty"`
	TemperatureC         *float64 `json:"temperature_c,omitempty"`
	PowerDrawW           *float64 `json:"power_draw_w,omitempty"`
}

// GPUDetector detects GPU hardware and collects metrics, from nvidia-smi
// only. It never looks a name up: there used to be a second strategy, GET
// https://nvidia-exporter:9400/metrics, written for a containerised agent on
// the compose network. The agent is a host unit, where that compose name has
// no container to answer for it (containerdial falls back to the ordinary
// dialer), so on every GPU-less host the agent asked the host's resolver for
// `nvidia-exporter.<search domain>` once per start and could never get an
// answer; on a GPU host nvidia-smi answers first. See
// gpu_no_name_lookup_test.go.
type GPUDetector struct {
	// Cached availability flag: nil=unknown, true/false=determined
	available *bool

	// True when the most recent Metrics() came up empty because the
	// nvidia-smi probe hit its deadline (GPU saturated, driver slow)
	// rather than failing outright. Busyness is not a wedge: this must
	// never cache available=false, and /gpu reports it as "unknown" so
	// the controller's gpu_health evaluator (which alerts only on an
	// explicit false) does not page the operator for a loaded GPU.
	probeTimedOut bool
}

// NewGPUDetector creates a GPU detector.
func NewGPUDetector() *GPUDetector {
	return &GPUDetector{}
}

// smiQuery runs one nvidia-smi query. The three answers are kept apart:
//
//   - (out, nil): the binary answered.
//   - ("", nil) with absent=true: there is no nvidia-smi on this host. That is
//     a real "no GPU", not a failure.
//   - ("", err): the binary is there but timed out (errors.Is
//     context.DeadlineExceeded), exited non-zero, or could not be run. The
//     GPU's state is UNKNOWN; callers must not read it as "no GPU".
func smiQuery(args ...string) (out string, absent bool, err error) {
	out, err = execTimeout(nvidiaSmi(), args...)
	if err == nil {
		return out, false, nil
	}
	if errors.Is(err, exec.ErrNotFound) || errors.Is(err, fs.ErrNotExist) {
		return "", true, nil
	}
	return "", false, fmt.Errorf("nvidia-smi %s: %w", args[0], err)
}

// firstLine is the first non-blank line of nvidia-smi's stdout.
func firstLine(out string) string {
	for _, l := range strings.Split(out, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			return l
		}
	}
	return ""
}

// DetectModel returns the GPU model name via nvidia-smi. ("", nil) means
// there is no GPU (no nvidia-smi, or it lists none); an error means the probe
// failed and the answer is unknown.
func (g *GPUDetector) DetectModel() (string, error) {
	out, absent, err := smiQuery("--query-gpu=name", "--format=csv,noheader,nounits")
	if err != nil || absent {
		return "", err
	}
	return firstLine(out), nil
}

// DetectVRAM returns ONE GPU's VRAM in GB (the first card nvidia-smi lists)
// via nvidia-smi. (0, nil) means no GPU; an error (including unparseable
// output) means unknown.
func (g *GPUDetector) DetectVRAM() (float64, error) {
	vram, _, err := g.DetectVRAMCards()
	return vram, err
}

// DetectVRAMCards is DetectVRAM plus every card's memory.total in GB (the
// same MiB/1024 unit), read from the SAME nvidia-smi query: one exec. The
// first value is exactly DetectVRAM's (the first line; an unparseable first
// line is an error). cards is nil when any line does not parse: the per-card
// list is then unknown and omitted, while vram_gb stands as before.
func (g *GPUDetector) DetectVRAMCards() (vramGB float64, cards []float64, err error) {
	out, absent, err := smiQuery("--query-gpu=memory.total", "--format=csv,noheader,nounits")
	if err != nil || absent {
		return 0, nil, err
	}
	line := firstLine(out)
	if line == "" {
		return 0, nil, nil
	}
	mb, perr := strconv.ParseFloat(line, 64)
	if perr != nil {
		return 0, nil, fmt.Errorf("nvidia-smi memory.total: unparseable output %q: %w", line, perr)
	}
	return round(mb/1024, 1), parseVRAMCards(out), nil
}

// parseVRAMCards reads one memory.total (MiB) per non-blank line as GB.
// nil when any line is not a number: a partial list would understate the
// node, and the gateway reads a missing list as one card (today's fit).
func parseVRAMCards(out string) []float64 {
	var cards []float64
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		mb, err := strconv.ParseFloat(l, 64)
		if err != nil || mb <= 0 {
			return nil
		}
		cards = append(cards, round(mb/1024, 1))
	}
	return cards
}

// GPUCard is one card's identity as nvidia-smi names it. UUID is what a later
// placement can name a card by; Index is only its position on this host.
type GPUCard struct {
	Index  int     `json:"index"`
	UUID   string  `json:"uuid"`
	Name   string  `json:"name"`
	VRAMGB float64 `json:"vram_gb"` // memory.total MiB/1024, one decimal (the unit of gpu_vram_gb)
}

// gpuUUID is the form nvidia-smi prints for a card: GPU-<hex and dashes>.
var gpuUUID = regexp.MustCompile(`^GPU-[0-9a-fA-F-]+$`)

// DetectGPUCards reads index, uuid, name and memory.total for every card in
// one nvidia-smi query, sorted by index. (nil, nil) means there is no list:
// no nvidia-smi, no card, or output that does not parse. A probe that fails
// (timeout, non-zero exit) returns its error like the other probes; the
// caller treats the list as unknown and omits it. The list is all or nothing.
func (g *GPUDetector) DetectGPUCards() ([]GPUCard, error) {
	out, absent, err := smiQuery("--query-gpu=index,uuid,name,memory.total", "--format=csv,noheader,nounits")
	if err != nil || absent {
		return nil, err
	}
	return parseGPUCards(out), nil
}

// parseGPUCards reads one card per non-blank line: index, uuid, name,
// memory.total (MiB). nil when any line does not parse or carries a UUID that
// is empty, [N/A] or not GPU-<hex and dashes>, or when an index repeats: a
// partial or guessed list could be validated against, so there is none.
func parseGPUCards(out string) []GPUCard {
	var cards []GPUCard
	seen := map[int]bool{}
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		f := strings.Split(l, ",")
		if len(f) < 4 {
			return nil
		}
		idx, err := strconv.Atoi(strings.TrimSpace(f[0]))
		if err != nil || idx < 0 || seen[idx] {
			return nil
		}
		uuid := strings.TrimSpace(f[1])
		if !gpuUUID.MatchString(uuid) {
			return nil
		}
		mb, err := strconv.ParseFloat(strings.TrimSpace(f[len(f)-1]), 64)
		if err != nil || mb <= 0 {
			return nil
		}
		seen[idx] = true
		cards = append(cards, GPUCard{
			Index:  idx,
			UUID:   uuid,
			Name:   strings.TrimSpace(strings.Join(f[2:len(f)-1], ",")),
			VRAMGB: round(mb/1024, 1),
		})
	}
	sort.Slice(cards, func(i, j int) bool { return cards[i].Index < cards[j].Index })
	return cards
}

// SumVRAM is vram_total_gb: the sum of the per-card list, rounded like each
// card. 0 for an empty list.
func SumVRAM(cards []float64) float64 {
	var total float64
	for _, c := range cards {
		total += c
	}
	return round(total, 1)
}

// DetectCount returns the number of GPUs available. (0, nil) means no GPU;
// an error means unknown. It no longer falls back to DetectModel: that probe
// failed the same way and returned "" too.
func (g *GPUDetector) DetectCount() (int, error) {
	out, absent, err := smiQuery("--query-gpu=count", "--format=csv,noheader,nounits")
	if err != nil || absent {
		return 0, err
	}
	line := firstLine(out)
	if line == "" {
		return 0, nil
	}
	n, perr := strconv.Atoi(line)
	if perr != nil {
		return 0, fmt.Errorf("nvidia-smi count: unparseable output %q: %w", line, perr)
	}
	return n, nil
}

// DetectComputeCaps returns each GPU's CUDA compute capability ("8.6") via
// nvidia-smi. (nil, nil) means there is no nvidia-smi; an error means the
// probe failed or printed something that is not a capability, and the answer
// is unknown (an old driver that lacks the field exits non-zero: unknown too).
func (g *GPUDetector) DetectComputeCaps() ([]string, error) {
	out, absent, err := smiQuery("--query-gpu=compute_cap", "--format=csv,noheader,nounits")
	if err != nil || absent {
		return nil, err
	}
	return parseComputeCaps(out)
}

// parseComputeCaps reads one capability per non-blank line. A line that is
// not <major>.<minor> (nvidia-smi prints [N/A]) fails the whole answer.
func parseComputeCaps(out string) ([]string, error) {
	var caps []string
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		if !computeCapLine.MatchString(l) {
			return nil, fmt.Errorf("nvidia-smi compute_cap: unparseable output %q", l)
		}
		caps = append(caps, l)
	}
	return caps, nil
}

var computeCapLine = regexp.MustCompile(`^[0-9]{1,2}\.[0-9]{1,2}$`)

// DetectVRAMUsed returns currently used VRAM in GB across all GPUs.
func (g *GPUDetector) DetectVRAMUsed() float64 {
	out, err := execTimeout(nvidiaSmi(), "--query-gpu=memory.used", "--format=csv,noheader,nounits")
	if err != nil {
		return 0
	}
	var totalMB float64
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if mb, err := strconv.ParseFloat(strings.TrimSpace(line), 64); err == nil {
			totalMB += mb
		}
	}
	return round(totalMB/1024, 1)
}

// GPUComputeApp is one process currently holding the GPU.
type GPUComputeApp struct {
	PID          int     `json:"pid"`
	Name         string  `json:"name"`
	UsedMemoryMB float64 `json:"used_memory_mb"`
}

// ComputeApps returns the processes currently using the GPU. Empty is a
// normal answer (on-demand backends unload between requests), so callers
// must never treat "no compute apps" as a fault by itself.
func (g *GPUDetector) ComputeApps() []GPUComputeApp {
	out, err := execTimeout(nvidiaSmi(),
		"--query-compute-apps=pid,process_name,used_gpu_memory",
		"--format=csv,noheader,nounits")
	if err != nil {
		return nil
	}
	var apps []GPUComputeApp
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		parts := strings.Split(line, ",")
		if len(parts) < 3 {
			continue
		}
		app := GPUComputeApp{Name: strings.TrimSpace(parts[1])}
		app.PID, _ = strconv.Atoi(strings.TrimSpace(parts[0]))
		app.UsedMemoryMB, _ = strconv.ParseFloat(strings.TrimSpace(parts[2]), 64)
		if app.PID > 0 {
			apps = append(apps, app)
		}
	}
	return apps
}

// Metrics collects real-time GPU metrics from nvidia-smi.
// Returns nil if nvidia-smi gave none.
func (g *GPUDetector) Metrics() *GPUMetrics {
	g.probeTimedOut = false
	// Skip if we already know metrics are unavailable
	if g.available != nil && !*g.available {
		return nil
	}

	if m := g.metricsFromSMI(); m != nil {
		t := true
		g.available = &t
		return m
	}

	// No metrics. A deadline miss must not decide "no GPU" — a
	// first probe against a saturated card would otherwise cache
	// available=false for the life of the process (sticky), turning one
	// busy moment into an hourly gpu_health page until the agent
	// restarts. Only an affirmative failure (binary missing, driver
	// error) is allowed to stick.
	if g.available == nil && !g.probeTimedOut {
		f := false
		g.available = &f
	}
	return nil
}

// ProbeTimedOut reports whether the last Metrics() returned nil because the
// nvidia-smi probe missed its deadline rather than failing affirmatively.
func (g *GPUDetector) ProbeTimedOut() bool {
	return g.probeTimedOut
}

func (g *GPUDetector) metricsFromSMI() *GPUMetrics {
	out, err := execTimeout(nvidiaSmi(),
		"--query-gpu=utilization.gpu,utilization.memory,memory.used,memory.total,temperature.gpu,power.draw",
		"--format=csv,noheader,nounits")
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			g.probeTimedOut = true
		}
		return nil
	}

	values := strings.Split(strings.TrimSpace(out), ",")
	if len(values) < 6 {
		return nil
	}

	m := &GPUMetrics{}
	// A field nvidia-smi cannot report ("[N/A]", "N/A", garbage) is unknown
	// (nil), never 0: a card with no temperature sensor must not read as
	// cold and idle to the placement/yield logic.
	m.GPUUtilizationPct = smiFloat("utilization.gpu", values[0])
	m.MemoryUtilizationPct = smiFloat("utilization.memory", values[1])
	m.MemoryUsedMB = smiFloat("memory.used", values[2])
	m.MemoryTotalMB = smiFloat("memory.total", values[3])
	m.TemperatureC = smiFloat("temperature.gpu", values[4])

	powerStr := strings.TrimSpace(values[5])
	if powerStr != "[N/A]" {
		if pw, err := strconv.ParseFloat(powerStr, 64); err == nil {
			m.PowerDrawW = &pw
		}
	}

	return m
}

// smiFloat parses one nvidia-smi CSV field. Anything that is not a number is
// logged and returned as nil (unknown); only a parsed value is reported.
func smiFloat(field, raw string) *float64 {
	raw = strings.TrimSpace(raw)
	v, err := strconv.ParseFloat(raw, 64)
	if err != nil {
		if raw != "[N/A]" && raw != "N/A" {
			slog.Warn("gpu: nvidia-smi field is not a number; reporting unknown", "field", field, "value", raw, "error", err)
		}
		return nil
	}
	return &v
}
