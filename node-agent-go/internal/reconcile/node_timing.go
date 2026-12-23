// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package reconcile

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"
)

// The node timing settings. The operator sets them once, in the controller's
// noomesh.yaml (`node_timing`); every desired-config answer carries them as
// `node_timing`: {"leftover_grace_secs": 600, "reconcile_every_secs": 300},
// and each pass applies what it fetched, so a change needs no agent restart.
// They are held in memory only: a restarted agent runs on the defaults until
// its first fetch, and no pass acts before a fetch.
//
// Only the two names below are read, each into its own field: nothing here
// writes the node's config or environment, and nothing on the node declares
// them. The limits are the same as the controller's
// (gateway-rust/src/node_timing.rs) and are checked again here.
//
//   - No `node_timing` (an older controller), or a name it does not carry:
//     the default.
//   - A value out of range or not a whole number: refused by name in the log,
//     once per value, and the value in force stays.
//   - A name this agent does not know (a newer controller): ignored.

// The limits, in whole seconds. Leftover: below the lowest, a container could
// be removed while a handover is still settling; above the highest, it holds
// its GPU reservation for more than a day. Reconcile: below the lowest, the
// node reads Docker and the controller too often; the highest is the default,
// so a setting only brings the fallback pass sooner.
const (
	leftoverLowestSecs   = 120
	leftoverHighestSecs  = 86400
	reconcileLowestSecs  = 30
	reconcileHighestSecs = 300
)

// secsSetting is one timing in force: whole seconds, 0 = the default. Written
// by the pass, read by the heartbeat too.
type secsSetting struct {
	secs atomic.Int64
	// refused is the last value refused, so it is logged once. Pass
	// goroutine only.
	refused string
}

// or is the setting in force, def when none was delivered.
func (s *secsSetting) or(def time.Duration) time.Duration {
	if n := s.secs.Load(); n > 0 {
		return time.Duration(n) * time.Second
	}
	return def
}

// take applies one delivered value: absent or null is the default, a whole
// number from lowest to highest is the value, anything else is refused and
// changes nothing.
func (s *secsSetting) take(key string, raw json.RawMessage, lowest, highest int64, def time.Duration) {
	var n int64
	if len(raw) != 0 && string(raw) != "null" {
		if err := json.Unmarshal(raw, &n); err != nil || n < lowest || n > highest {
			s.refuse(key, raw, fmt.Sprintf("allowed %d to %d whole seconds", lowest, highest), def)
			return
		}
	}
	s.refused = ""
	was := s.or(def)
	s.secs.Store(n)
	if now := s.or(def); now != was {
		slog.Info("reconcile.node_timing_applied", "setting", "node_timing."+key,
			"secs", int(now/time.Second), "was_secs", int(was/time.Second))
	}
}

func (s *secsSetting) refuse(key string, raw json.RawMessage, why string, def time.Duration) {
	val := string(raw)
	if len(val) > 64 {
		val = val[:64]
	}
	if s.refused == val {
		return
	}
	s.refused = val
	slog.Warn("reconcile.node_timing_refused: the controller sent a value outside the limits; the one in force stays",
		"setting", "node_timing."+key, "value", val, "why", why, "in_force_secs", int(s.or(def)/time.Second))
}

// applyNodeTiming applies desired-config's `node_timing` (a successful fetch
// only; a failed one keeps what is in force).
func (r *Reconciler) applyNodeTiming(raw json.RawMessage) {
	var sent map[string]json.RawMessage
	if len(raw) != 0 {
		if err := json.Unmarshal(raw, &sent); err != nil {
			r.leftoverHold.refuse("leftover_grace_secs", raw, "node_timing is not an object", leftoverGrace)
			r.passEvery.refuse("reconcile_every_secs", raw, "node_timing is not an object", defaultInterval)
			return
		}
	}
	r.leftoverHold.take("leftover_grace_secs", sent["leftover_grace_secs"], leftoverLowestSecs, leftoverHighestSecs, leftoverGrace)
	r.passEvery.take("reconcile_every_secs", sent["reconcile_every_secs"], reconcileLowestSecs, reconcileHighestSecs, defaultInterval)
}

// NodeTimingReport is the heartbeat's `node_timing`: the settings in force on
// this node, in seconds, under the names the controller delivers them by. The
// tick itself can be shorter than `reconcile_every_secs` (tickInterval).
func (r *Reconciler) NodeTimingReport() any {
	return map[string]int64{
		"leftover_grace_secs":  int64(r.leftoverPeriod() / time.Second),
		"reconcile_every_secs": int64(r.passEvery.or(defaultInterval) / time.Second),
	}
}

// tickInterval is how often the ticker runs a pass: the delivered setting, or
// the Ollama re-verify's own need when that is shorter.
func (r *Reconciler) tickInterval() time.Duration {
	return min(r.passEvery.or(defaultInterval), r.ollamaVerify.tickInterval())
}

// leftoverPeriod is the leftover grace in force. The floor is held here too,
// beside the decision it bounds: a period under it is the default.
func (r *Reconciler) leftoverPeriod() time.Duration {
	if d := r.leftoverHold.or(leftoverGrace); d >= leftoverLowestSecs*time.Second {
		return d
	}
	return leftoverGrace
}
