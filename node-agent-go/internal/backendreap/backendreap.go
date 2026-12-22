// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

// Package backendreap holds what the reconciler's unplace reaper reports on
// the heartbeat:
//
//   - `reaped_backends`: each backend container the agent removed on an
//     explicit unplace (`{backend, at, unplaced_at}`), kept 24 h. The
//     controller deletes the tombstone an entry names (its acknowledgement)
//     and `noo cluster verify` notes it.
//   - `orphan_backends`: each container the agent owns that no placement
//     wants and no unplace names (`{backend, container, since}`). Reported,
//     NEVER removed: an absent placement is not an instruction.
//   - `leftover_backends`: each backend container the agent made that an
//     adopted lane has replaced, or whose backend this agent no longer runs
//     (`{backend, container, container_id?, sidecars, created, seen_since,
//     reason, removes_at?, grace_secs?}`). Reason `adopted` is removed by the
//     reconciler's sweep after the grace (`removes_at`); reason `retired` is
//     reported only. One the agent removed is off the list from then on.
//   - `removed_leftovers`: each one the sweep or `noo cluster stop-backend`
//     removed (`{backend, containers, reason, at, by}`), kept 24 h.
//
// A package-level singleton for the reason modelpresence is one: the
// producer (reconcile) and the consumer (heartbeat) are wired at different
// points in agent startup.
package backendreap

import (
	"slices"
	"sort"
	"sync"
	"time"
)

// Keep is how long a reaped entry stays on the heartbeat.
const Keep = 24 * time.Hour

// Reaped is one backend removed on an explicit unplace.
type Reaped struct {
	Backend    string `json:"backend"`
	At         string `json:"at"`
	UnplacedAt string `json:"unplaced_at"`
	at         time.Time
}

// Orphan is one container the agent owns that nothing wants. Since is the
// container's creation time (RFC 3339).
type Orphan struct {
	Backend   string `json:"backend"`
	Container string `json:"container"`
	Since     string `json:"since"`
}

// Leftover is one backend container the agent made that no placement of
// this node runs any more (see the package comment).
type Leftover struct {
	Backend   string `json:"backend"`
	Container string `json:"container"`
	// ContainerID is Docker's id of Container, so a removed container is
	// told from a new one under the same name. An older agent sends none.
	ContainerID string   `json:"container_id,omitempty"`
	Sidecars    []string `json:"sidecars,omitempty"`
	// Created is the container's creation time; SeenSince when this agent
	// run first judged it a leftover (RFC 3339).
	Created   string `json:"created"`
	SeenSince string `json:"seen_since"`
	// Reason: `adopted` (an adopted lane serves the backend now) or
	// `retired` (this agent no longer runs the backend at all).
	Reason string `json:"reason"`
	// RemovesAt is when the sweep removes it; absent when it will not.
	RemovesAt string `json:"removes_at,omitempty"`
	// GraceSecs is this node's leftover grace, sent with RemovesAt. An older
	// agent sends none; its grace is 600.
	GraceSecs int `json:"grace_secs,omitempty"`
}

// RemovedLeftover is one leftover the agent removed. By is `sweep` (the
// reconciler) or `stop-backend` (the operator's call).
type RemovedLeftover struct {
	Backend    string   `json:"backend"`
	Containers []string `json:"containers"`
	Reason     string   `json:"reason"`
	At         string   `json:"at"`
	By         string   `json:"by"`
	at         time.Time
	// id is the container id the leftover was reported under.
	id string
}

var (
	mu       sync.Mutex
	reaped   []Reaped
	orphans  []Orphan
	judgedOK bool

	leftovers       []Leftover
	leftoversJudged bool
	removedLeft     []RemovedLeftover
)

// afterRemoval is entry e once r is removed. An entry of another container id
// is unchanged. Everything it names removed: false, no entry. A door that
// stayed when its backend container went is still running, so the entry names
// the door until the next judgement does (its own age and removal time are
// not known here).
func afterRemoval(e Leftover, r RemovedLeftover) (Leftover, bool) {
	if r.id == "" || e.ContainerID != r.id {
		return e, true
	}
	var left []string
	for _, n := range append([]string{e.Container}, e.Sidecars...) {
		if !slices.Contains(r.Containers, n) {
			left = append(left, n)
		}
	}
	if len(left) == 0 {
		return Leftover{}, false
	}
	return Leftover{Backend: e.Backend, Container: left[0], Sidecars: left[1:], SeenSince: e.SeenSince, Reason: e.Reason}, true
}

// SetLeftovers replaces the leftover list with the latest judgement, less
// what was removed since the containers it judged were listed (a stop-backend
// call can remove one while a pass runs).
func SetLeftovers(list []Leftover) {
	mu.Lock()
	defer mu.Unlock()
	leftovers = []Leftover{}
	for _, e := range list {
		keep := true
		for _, r := range removedLeft {
			if e, keep = afterRemoval(e, r); !keep {
				break
			}
		}
		if keep {
			leftovers = append(leftovers, e)
		}
	}
	sort.Slice(leftovers, func(i, j int) bool { return leftovers[i].Container < leftovers[j].Container })
	leftoversJudged = true
}

// RecordRemovedLeftover adds one removal at now, of the leftover reported
// under container id, and takes what it removed off the leftover list.
func RecordRemovedLeftover(backend, id string, containers []string, reason, by string, now time.Time) {
	mu.Lock()
	defer mu.Unlock()
	r := RemovedLeftover{Backend: backend, Containers: append([]string{}, containers...),
		Reason: reason, At: now.UTC().Format(time.RFC3339), By: by, at: now, id: id}
	removedLeft = append(removedLeft, r)
	kept := []Leftover{}
	for _, e := range leftovers {
		if e, keep := afterRemoval(e, r); keep {
			kept = append(kept, e)
		}
	}
	leftovers = kept
}

// ReportLeftovers is what the heartbeat sends: the leftovers with whether a
// judgement has been made (false: omit the key), and the removals of the
// last 24 h.
func ReportLeftovers(now time.Time) (ls []Leftover, judged bool, rs []RemovedLeftover) {
	mu.Lock()
	defer mu.Unlock()
	kept := removedLeft[:0]
	for _, r := range removedLeft {
		if now.Sub(r.at) <= Keep {
			kept = append(kept, r)
		}
	}
	removedLeft = kept
	return append([]Leftover{}, leftovers...), leftoversJudged, append([]RemovedLeftover{}, removedLeft...)
}

// RecordReaped adds one removal at now.
func RecordReaped(backend, unplacedAt string, now time.Time) {
	mu.Lock()
	defer mu.Unlock()
	reaped = append(reaped, Reaped{Backend: backend, At: now.UTC().Format(time.RFC3339), UnplacedAt: unplacedAt, at: now})
}

// SetOrphans replaces the orphan list with the latest judgement (an empty
// list is "none": it is then sent as `[]`).
func SetOrphans(list []Orphan) {
	mu.Lock()
	defer mu.Unlock()
	orphans = append([]Orphan{}, list...)
	sort.Slice(orphans, func(i, j int) bool { return orphans[i].Container < orphans[j].Container })
	judgedOK = true
}

// Report is what the heartbeat sends: the removals of the last 24 h, and the
// orphans with whether a judgement has been made yet (false: omit the key,
// an agent that has not looked says nothing).
func Report(now time.Time) (rs []Reaped, os []Orphan, judged bool) {
	mu.Lock()
	defer mu.Unlock()
	kept := reaped[:0]
	for _, r := range reaped {
		if now.Sub(r.at) <= Keep {
			kept = append(kept, r)
		}
	}
	reaped = kept
	return append([]Reaped{}, reaped...), append([]Orphan{}, orphans...), judgedOK
}

// Reset is for tests.
func Reset() {
	mu.Lock()
	defer mu.Unlock()
	reaped, orphans, judgedOK = nil, nil, false
	leftovers, leftoversJudged, removedLeft = nil, false, nil
}
