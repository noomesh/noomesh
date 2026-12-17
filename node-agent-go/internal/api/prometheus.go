// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package api

import (
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/noomesh/noomesh/node-agent-go/internal/auth"
	"github.com/noomesh/noomesh/node-agent-go/internal/metrics"
)

// handlePrometheusMetrics renders Prometheus text-format metrics.
// Matches Python api_prometheus_metrics().
func (s *Server) handlePrometheusMetrics(w http.ResponseWriter, r *http.Request) {
	var b strings.Builder
	nodeID := s.cfg.NodeID

	// Node info
	b.WriteString("# HELP noo_node_info Node information\n")
	b.WriteString("# TYPE noo_node_info gauge\n")
	fmt.Fprintf(&b, "noo_node_info{node_id=%q} 1\n", nodeID)

	// System load
	m := s.collector.Collect()
	if m.Load != nil { // unknown is omitted, never exported as 0
		b.WriteString("# HELP noo_node_load Current node load (0-1)\n")
		b.WriteString("# TYPE noo_node_load gauge\n")
		fmt.Fprintf(&b, "noo_node_load{node_id=%q} %g\n", nodeID, *m.Load)
	}

	// GPU metrics
	gpuMetrics := s.gpu.Metrics()
	if gpuMetrics != nil {
		gpuModel, _ := s.gpu.DetectModel()
		if gpuModel == "" {
			gpuModel = "unknown"
		}

		if gpuMetrics.GPUUtilizationPct != nil { // unknown is omitted, never exported as 0
			b.WriteString("# HELP noo_gpu_utilization_percent GPU utilization percentage\n")
			b.WriteString("# TYPE noo_gpu_utilization_percent gauge\n")
			fmt.Fprintf(&b, "noo_gpu_utilization_percent{node_id=%q,gpu=%q} %g\n",
				nodeID, gpuModel, *gpuMetrics.GPUUtilizationPct)
		}

		if gpuMetrics.MemoryUtilizationPct != nil { // unknown is omitted, never exported as 0
			b.WriteString("# HELP noo_gpu_memory_utilization_percent GPU memory utilization percentage\n")
			b.WriteString("# TYPE noo_gpu_memory_utilization_percent gauge\n")
			fmt.Fprintf(&b, "noo_gpu_memory_utilization_percent{node_id=%q,gpu=%q} %g\n",
				nodeID, gpuModel, *gpuMetrics.MemoryUtilizationPct)
		}

		if gpuMetrics.MemoryUsedMB != nil { // unknown is omitted, never exported as 0
			b.WriteString("# HELP noo_gpu_memory_used_mb GPU memory used in MB\n")
			b.WriteString("# TYPE noo_gpu_memory_used_mb gauge\n")
			fmt.Fprintf(&b, "noo_gpu_memory_used_mb{node_id=%q,gpu=%q} %g\n",
				nodeID, gpuModel, *gpuMetrics.MemoryUsedMB)
		}

		if gpuMetrics.MemoryTotalMB != nil { // unknown is omitted, never exported as 0
			b.WriteString("# HELP noo_gpu_memory_total_mb GPU memory total in MB\n")
			b.WriteString("# TYPE noo_gpu_memory_total_mb gauge\n")
			fmt.Fprintf(&b, "noo_gpu_memory_total_mb{node_id=%q,gpu=%q} %g\n",
				nodeID, gpuModel, *gpuMetrics.MemoryTotalMB)
		}

		if gpuMetrics.TemperatureC != nil { // unknown is omitted, never exported as 0
			b.WriteString("# HELP noo_gpu_temperature_celsius GPU temperature in Celsius\n")
			b.WriteString("# TYPE noo_gpu_temperature_celsius gauge\n")
			fmt.Fprintf(&b, "noo_gpu_temperature_celsius{node_id=%q,gpu=%q} %g\n",
				nodeID, gpuModel, *gpuMetrics.TemperatureC)
		}

		if gpuMetrics.PowerDrawW != nil {
			b.WriteString("# HELP noo_gpu_power_draw_watts GPU power draw in watts\n")
			b.WriteString("# TYPE noo_gpu_power_draw_watts gauge\n")
			fmt.Fprintf(&b, "noo_gpu_power_draw_watts{node_id=%q,gpu=%q} %g\n",
				nodeID, gpuModel, *gpuMetrics.PowerDrawW)
		}
	}

	// One info series per card of a node with more than one: its cardinality is
	// the card count, and a single-card node exports nothing new.
	if s.gpuCards != nil {
		writeGPUCards(&b, nodeID, s.gpuCards())
	}

	// Legacy credential lanes admitted since this agent started. Two fixed lanes: the label set is closed.
	writeLegacyLanes(&b, nodeID, auth.LegacyLaneCounts())

	// The agent's own process_* figures and the noomesh units' cgroups
	// (agent, harness, hostd): noomesh-internal i658.
	self, haveSelf := metrics.ReadProcSelf("/proc")
	b.WriteString(metrics.ProcessMetricsText(nodeID, self, haveSelf, metrics.ReadUnitStats("/sys/fs/cgroup", metrics.NoomeshUnits)))

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	w.Write([]byte(b.String()))
}

// writeLegacyLanes renders noo_node_legacy_lane_uses_total, lanes sorted so
// the text is stable.
func writeLegacyLanes(b *strings.Builder, nodeID string, counts map[string]uint64) {
	lanes := make([]string, 0, len(counts))
	for l := range counts {
		lanes = append(lanes, l)
	}
	sort.Strings(lanes)
	b.WriteString("# HELP noo_node_legacy_lane_uses_total Requests admitted by a legacy credential lane since the agent started\n")
	b.WriteString("# TYPE noo_node_legacy_lane_uses_total counter\n")
	for _, l := range lanes {
		fmt.Fprintf(b, "noo_node_legacy_lane_uses_total{node_id=%q,lane=%q} %d\n", nodeID, l, counts[l])
	}
}

// GPUCardMetric is one card of the node as the metrics page reports it.
type GPUCardMetric struct {
	Index  int
	UUID   string
	Name   string
	VRAMGB float64
	// Held is true while the card is lent (a per-card hold, or the whole node's).
	Held bool
}

// cardName makes a card name safe for a label value: printable ASCII only
// (anything else becomes `_`), at most 64 characters.
func cardName(name string) string {
	out := make([]byte, 0, len(name))
	for i := 0; i < len(name) && len(out) < 64; i++ {
		c := name[i]
		if c < 0x20 || c > 0x7e {
			c = '_'
		}
		out = append(out, c)
	}
	return string(out)
}

// writeGPUCards renders the per-card series, only for a node with more than
// one card (a single-card node's series are unchanged):
//
//	noo_gpu_card_info{node_id,index,uuid,name} 1       identity, constant
//	noo_gpu_card_held{node_id,index,uuid} 0|1          1 while the card is lent
//	noo_gpu_card_memory_total_gb{node_id,index,uuid}   the card's memory
//
// Identity lives in the labels of the info series and never changes with a
// hold; a hold changes one gauge's value, not a series. The uuid label is the
// short form (`GPU-1a2b3c4d`): enough to tell cards apart, so the cardinality
// is the card count.
func writeGPUCards(b *strings.Builder, nodeID string, cards []GPUCardMetric) {
	if len(cards) < 2 {
		return
	}
	sorted := append([]GPUCardMetric(nil), cards...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Index < sorted[j].Index })
	short := func(u string) string {
		if len(u) > 12 {
			return u[:12]
		}
		return u
	}
	b.WriteString("# HELP noo_gpu_card_info One series per GPU card of a multi-GPU node; the labels name the card, the value is 1\n")
	b.WriteString("# TYPE noo_gpu_card_info gauge\n")
	for _, c := range sorted {
		fmt.Fprintf(b, "noo_gpu_card_info{node_id=%q,index=\"%d\",uuid=%q,name=%q} 1\n", nodeID, c.Index, short(c.UUID), cardName(c.Name))
	}
	b.WriteString("# HELP noo_gpu_card_held 1 while the GPU card is lent (a per-card hold, or the whole node's)\n")
	b.WriteString("# TYPE noo_gpu_card_held gauge\n")
	for _, c := range sorted {
		held := 0
		if c.Held {
			held = 1
		}
		fmt.Fprintf(b, "noo_gpu_card_held{node_id=%q,index=\"%d\",uuid=%q} %d\n", nodeID, c.Index, short(c.UUID), held)
	}
	b.WriteString("# HELP noo_gpu_card_memory_total_gb Memory of one GPU card, GB\n")
	b.WriteString("# TYPE noo_gpu_card_memory_total_gb gauge\n")
	for _, c := range sorted {
		fmt.Fprintf(b, "noo_gpu_card_memory_total_gb{node_id=%q,index=\"%d\",uuid=%q} %.1f\n", nodeID, c.Index, short(c.UUID), c.VRAMGB)
	}
}
