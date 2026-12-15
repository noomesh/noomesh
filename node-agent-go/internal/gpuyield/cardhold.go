// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package gpuyield

// Lending one card of a node.
//
// A node-wide hold (lease.go) takes the whole GPU. A per-card hold takes the
// named cards only: every GPU engine whose cards intersect the held set
// yields exactly as a node-wide hold yields it (drain first unless immediate,
// then a graceful stop; a drain that outlasts its timeout aborts the hold),
// and an engine on other cards keeps serving. A node-wide hold is all cards:
// the two compose, and an engine resumes only when none of its cards is held.
//
// An engine's cards are, in order: the cards its container was started on
// (the noo.gpu.devices label), the cards its placement is pinned to, else the
// implicit ones: card indices 0..N-1 for GPU_COUNT N (default 1), the same
// assumption the lane rules make (reconcile/lane_rules.go implicitCards).
// Holding a card no engine sits on yields nothing and succeeds; the card is
// still marked held, so a lane naming it is refused to start.
//
// Leases are per card, each with its own owner, operation id, generation,
// mode and expiry; the cards of one request share an operation id and a
// generation. Asking again with the same operation id keeps the hold (and
// moves the expiry of a user hold, as a node-wide hold does); another
// operation needs force. Release ends the named cards; a release without
// cards ends the node's own hold, and a force release of the node also ends
// every per-card hold. A released engine goes back to the automatic policy
// (it resumes once the GPU has stayed free), or at once with ResumeNow, but
// only when none of its cards is still held, and never while the node-wide
// hold is.
//
// The node-wide state machine is untouched: per-card state lives beside it
// (cardLeases, cardStopped) and reaches it only when a released engine is
// handed to the automatic policy.

import (
	"context"
	"fmt"
	"log/slog"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/noomesh/noomesh/node-agent-go/internal/docker"
	"github.com/noomesh/noomesh/node-agent-go/internal/hardware"
)

// goos is runtime.GOOS; a var so a test can pose as a Mac.
var goos = runtime.GOOS

// HeldCard is one lent card in gpu_contention.held_cards.
type HeldCard struct {
	UUID  string `json:"uuid"`
	Index *int   `json:"index,omitempty"`
	// Backends are the engines this card keeps paused.
	Backends []string `json:"backends"`
	Lease
}

// SetCards installs the node's card list source (nil: no card holds). The
// agent wires docker.LiveGPUCards, which caches for a minute.
func (c *Controller) SetCards(f func() ([]hardware.GPUCard, error)) {
	c.mu.Lock()
	c.cards = f
	c.mu.Unlock()
}

// refreshCards reads the card list outside the lock (it may run nvidia-smi)
// and keeps the last good list across a failed read.
func (c *Controller) refreshCards() {
	c.mu.Lock()
	f := c.cards
	c.mu.Unlock()
	if f == nil {
		return
	}
	list, err := f()
	if err != nil || len(list) == 0 {
		return
	}
	c.mu.Lock()
	c.cardList = list
	c.mu.Unlock()
}

// cardCapableLocked: this agent can take a per-card hold. A Mac never can.
func (c *Controller) cardCapableLocked() bool {
	return c.cards != nil && goos != "darwin"
}

// engineCardsLocked is the card UUIDs a GPU engine holds (see the file doc).
func (c *Controller) engineCardsLocked(backend string) []string {
	if u := c.labelCards[backend]; len(u) > 0 {
		return u
	}
	n := 1
	for _, p := range c.placed {
		if p.Backend != backend {
			continue
		}
		if len(p.GPUDevices) > 0 {
			return p.GPUDevices
		}
		if v, err := strconv.Atoi(strings.TrimSpace(p.Env["GPU_COUNT"])); err == nil && v > 1 {
			n = v
		}
		break
	}
	byIndex := map[int]string{}
	for _, card := range c.cardList {
		byIndex[card.Index] = card.UUID
	}
	var out []string
	for i := 0; i < n; i++ {
		if u, ok := byIndex[i]; ok {
			out = append(out, u)
		}
	}
	return out
}

// cardHeldLocked is the first held card the backend sits on, "" when none.
func (c *Controller) cardHeldLocked(backend string) string {
	if len(c.cardLeases) == 0 {
		return ""
	}
	for _, u := range c.engineCardsLocked(backend) {
		if c.cardLeases[u] != nil {
			return u
		}
	}
	return ""
}

// HeldCardOf is the first held card of backend's cards: the named ones
// (devices, a placement's gpu_devices) or, with none, the implicit ones.
// "" when none is held. For the reconciler's start refusal.
func (c *Controller) HeldCardOf(backend string, devices []string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.cardLeases) == 0 {
		return ""
	}
	for _, u := range devices {
		if c.cardLeases[u] != nil {
			return u
		}
	}
	return c.cardHeldLocked(backend)
}

// HeldCardOf is HeldCardOf on the default controller; "" when none is wired.
func HeldCardOf(backend string, devices []string) string {
	if c := Default(); c != nil {
		return c.HeldCardOf(backend, devices)
	}
	return ""
}

// heldCardsLocked is every held card UUID, sorted.
func (c *Controller) heldCardsLocked() []string {
	out := make([]string, 0, len(c.cardLeases))
	for u := range c.cardLeases {
		out = append(out, u)
	}
	sort.Strings(out)
	return out
}

// pausedWithCardsLocked is the node's paused backends plus the engines a
// held card keeps down.
func (c *Controller) pausedWithCardsLocked() []string {
	if len(c.cardLeases) == 0 {
		return sortedKeys(c.paused)
	}
	set := map[string]bool{}
	for k, v := range c.paused {
		if v {
			set[k] = true
		}
	}
	for b := range c.gpuSet {
		if c.cardHeldLocked(b) != "" {
			set[b] = true
		}
	}
	return sortedKeys(set)
}

// cardReportLocked is the card part of the heartbeat's gpu_contention.
func (c *Controller) cardReportLocked() (capable bool, held []HeldCard, byBackend map[string][]string) {
	capable = c.cardCapableLocked()
	if !capable {
		return false, nil, nil
	}
	for b := range c.gpuSet {
		if u := c.engineCardsLocked(b); len(u) > 0 {
			if byBackend == nil {
				byBackend = map[string][]string{}
			}
			byBackend[b] = append([]string(nil), u...)
		}
	}
	index := map[string]int{}
	for _, card := range c.cardList {
		index[card.UUID] = card.Index
	}
	for _, u := range c.heldCardsLocked() {
		h := HeldCard{UUID: u, Backends: []string{}, Lease: *c.cardLeases[u]}
		if i, ok := index[u]; ok {
			i := i
			h.Index = &i
		}
		for b := range c.gpuSet {
			for _, eu := range c.engineCardsLocked(b) {
				if eu == u {
					h.Backends = append(h.Backends, b)
					break
				}
			}
		}
		sort.Strings(h.Backends)
		held = append(held, h)
	}
	return true, held, byBackend
}

// persistableCardsLocked is what saveLocked writes: leases whose drain has
// finished (a drain in progress does not survive a restart, as a node-wide
// one does not).
func (c *Controller) persistableCardsLocked() (map[string]*Lease, map[string]string) {
	var leases map[string]*Lease
	for u, l := range c.cardLeases {
		if l.DrainStarted != "" && l.DrainedAt == "" {
			continue
		}
		if leases == nil {
			leases = map[string]*Lease{}
		}
		leases[u] = l
	}
	var stopped map[string]string
	if len(c.cardStopped) > 0 {
		stopped = map[string]string{}
		for k, v := range c.cardStopped {
			stopped[k] = v
		}
	}
	return leases, stopped
}

func (c *Controller) restoreCardsLocked(p persisted) {
	for u, l := range p.CardLeases {
		if l != nil {
			c.cardLeases[u] = l
		}
	}
	for k, v := range p.CardStopped {
		c.cardStopped[k] = v
	}
	if len(p.CardLeases) > 0 {
		slog.Info("gpuyield: restored per-card holds across agent restart", "cards", len(p.CardLeases))
	}
}

// dropCardLeasesLocked ends the named cards' leases and returns the engines
// (backend -> container id) it stopped for them that no held card keeps down
// any more.
func (c *Controller) dropCardLeasesLocked(cards []string) map[string]string {
	for _, u := range cards {
		delete(c.cardLeases, u)
	}
	freed := map[string]string{}
	for b, id := range c.cardStopped {
		if c.cardHeldLocked(b) == "" {
			freed[b] = id
			delete(c.cardStopped, b)
		}
	}
	return freed
}

// moveFreedCardsLocked hands freed engines to the node's own pause: they stay
// down until the automatic policy (or a resume) starts them.
func (c *Controller) moveFreedCardsLocked(freed map[string]string) {
	for b, id := range freed {
		c.stopped[b] = id
		c.paused[b] = true
	}
}

// settleFreedLocked is the tail of a per-card release or expiry: the freed
// engines resume at once (resumeNow, and the node is not held as a whole), or
// go back to the automatic policy, which starts them once the GPU stays free.
func (c *Controller) settleFreedLocked(freed map[string]string, resumeNow bool, why string) (act actions) {
	if len(freed) == 0 {
		c.saveLocked()
		return act
	}
	c.moveFreedCardsLocked(freed)
	if resumeNow && c.state != StateHeld && c.state != StateDraining {
		act.start = map[string]string{}
		for b, id := range freed {
			if !c.stillPlacedLocked(b) {
				continue
			}
			act.start[b] = id
			delete(c.stopped, b)
			delete(c.paused, b)
		}
		c.startWarmLocked(c.now())
		act.resumed = true
		act.why = why
		c.saveLocked()
		return act
	}
	if c.state == StateFree || c.state == StateShared {
		c.state = StateYielded
		c.since = c.now()
		c.reason = "hold released; resuming when the GPU is free"
		c.clearAt = time.Time{}
	}
	c.saveLocked()
	return act
}

// releaseAllCardsLocked ends every per-card hold (a force release of a node
// with no node-wide hold).
func (c *Controller) releaseAllCardsLocked(resumeNow bool) actions {
	slog.Info("gpuyield: every per-card GPU hold released by a force release of the node")
	return c.settleFreedLocked(c.dropCardLeasesLocked(c.heldCardsLocked()), resumeNow, "hold released, resume now")
}

// expireCardLeasesLocked hands expired card holds back to the automatic
// policy (never a resume-now: the operator's own work may still be there).
func (c *Controller) expireCardLeasesLocked() {
	if len(c.cardLeases) == 0 || c.transition {
		return
	}
	var gone []string
	for u, l := range c.cardLeases {
		if l.ExpiresAt == "" {
			continue
		}
		at, err := time.Parse(time.RFC3339, l.ExpiresAt)
		if err != nil || c.now().Before(at) {
			continue
		}
		slog.Info("gpuyield: user GPU hold on a card expired; handing it back to the automatic policy",
			"card", u, "operation", l.OperationID, "expired_at", l.ExpiresAt)
		gone = append(gone, u)
	}
	if len(gone) == 0 {
		return
	}
	sort.Strings(gone)
	c.settleFreedLocked(c.dropCardLeasesLocked(gone), false, "")
}

// enforceCardsLocked stops a backend a held card keeps down that is running
// (a failed stop, a manual start, a restart policy), as enforceLocked does for
// a node-wide pause. Not while a hold or release is in progress: the drain
// has its own say about when an engine stops.
func (c *Controller) enforceCardsLocked(act *actions, backends []docker.GPUBackend) {
	if len(c.cardLeases) == 0 || c.transition {
		return
	}
	for _, b := range backends {
		if !b.Running || c.cardHeldLocked(b.Backend) == "" {
			continue
		}
		dup := false
		for _, s := range act.stop {
			if s.ID == b.ID {
				dup = true
			}
		}
		if dup {
			continue
		}
		act.stop = append(act.stop, b)
		c.cardStopped[b.Backend] = b.ID
		if act.why == "" {
			act.why = "GPU card held"
		}
	}
}

// validCardsLocked judges a hold or release's cards against the node's own
// card list: every UUID named once and on this node.
func (c *Controller) validCardsLocked(cards []string) error {
	if c.cards == nil || goos == "darwin" {
		return fmt.Errorf("this agent has no GPU card list; a hold on named cards is not available here")
	}
	if len(c.cardList) == 0 {
		return fmt.Errorf("this node's GPU cards could not be listed; no card can be named")
	}
	live := map[string]bool{}
	for _, card := range c.cardList {
		live[card.UUID] = true
	}
	seen := map[string]bool{}
	for _, u := range cards {
		if strings.TrimSpace(u) == "" {
			return fmt.Errorf("gpu_devices holds an empty entry")
		}
		if seen[u] {
			return fmt.Errorf("gpu_devices names %s twice", u)
		}
		seen[u] = true
		if !live[u] {
			return fmt.Errorf("%s is not a card on this node", u)
		}
	}
	return nil
}

// holdCards is Hold for a request that names cards.
func (c *Controller) holdCards(ctx context.Context, req HoldRequest) (Contention, error) {
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		mode = ModeDrain
	}
	if mode != ModeDrain && mode != ModeImmediate {
		return c.Report(), fmt.Errorf("unknown hold mode %q", req.Mode)
	}
	purpose := strings.ToLower(strings.TrimSpace(req.Purpose))
	if purpose != "" && purpose != PurposeUser {
		return c.Report(), fmt.Errorf("unknown hold purpose %q (only %q)", req.Purpose, PurposeUser)
	}
	if purpose != "" && strings.TrimSpace(req.Workload) != "" {
		return c.Report(), fmt.Errorf("a hold for workload %q has no purpose; purpose %q is the operator's own use", req.Workload, purpose)
	}
	if req.For < 0 || (req.For > 0 && (req.For < MinHoldFor || req.For > MaxHoldFor)) {
		return c.Report(), fmt.Errorf("hold duration %s is outside %s to %s", req.For, MinHoldFor, MaxHoldFor)
	}
	if req.For > 0 && purpose != PurposeUser {
		return c.Report(), fmt.Errorf("a hold duration is only for purpose %q", PurposeUser)
	}
	if req.OperationID == "" {
		req.Force = true
		req.OperationID = "legacy-" + c.now().UTC().Format("20060102T150405Z")
	}
	if req.Owner == "" {
		req.Owner = "operator"
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		reason = "operator hold"
	}
	timeout := req.Timeout
	if timeout <= 0 {
		timeout = c.drainTimeout
	}
	if timeout > MaxDrainTimeout {
		timeout = MaxDrainTimeout
	}
	c.refreshCards()

	lctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	backends, err := c.docker.GPUBackendContainers(lctx)
	cancel()
	if err != nil {
		slog.Warn("gpuyield: card hold could not list GPU backends", "error", err)
	}

	c.mu.Lock()
	if c.transition {
		c.mu.Unlock()
		return c.Report(), ErrTransition
	}
	if err := c.validCardsLocked(req.Cards); err != nil {
		c.mu.Unlock()
		return c.Report(), err
	}
	c.refreshGPUSetLocked(backends)

	// Judge every card before changing any: a refused hold changes nothing.
	var add []string
	extended := false
	for _, u := range req.Cards {
		cur := c.cardLeases[u]
		switch {
		case cur == nil:
			add = append(add, u)
		case cur.OperationID == req.OperationID:
			// The same operation asking again: already its hold. A duration
			// on a held user lease moves the expiry, as a node-wide one does.
			if req.For > 0 && cur.Purpose == PurposeUser && cur.DrainedAt != "" {
				cur.ExpiresAt = c.now().Add(req.For).UTC().Format(time.RFC3339)
				extended = true
			}
		case !req.Force:
			held := *cur
			c.mu.Unlock()
			return c.Report(), &ErrHeld{Current: held}
		default:
			slog.Warn("gpuyield: GPU card hold taken over", "card", u, "from", cur.Owner, "from_operation", cur.OperationID,
				"by", req.Owner, "operation", req.OperationID)
			add = append(add, u)
		}
	}
	if len(add) == 0 {
		if extended {
			c.saveLocked()
		}
		c.mu.Unlock()
		return c.Report(), nil
	}

	c.transition = true
	c.generation++
	now := c.now()
	prev := map[string]*Lease{}
	for _, u := range add {
		prev[u] = c.cardLeases[u]
	}
	// The engines this hold newly takes down: running, on an added card, not
	// already kept down by another held card.
	addSet := map[string]bool{}
	for _, u := range add {
		addSet[u] = true
	}
	var targets []docker.GPUBackend
	var targetKeys []string
	for _, b := range backends {
		if !b.Running || c.cardHeldLocked(b.Backend) != "" {
			continue
		}
		for _, eu := range c.engineCardsLocked(b.Backend) {
			if addSet[eu] {
				targets = append(targets, b)
				targetKeys = append(targetKeys, b.Backend)
				break
			}
		}
	}
	sort.Strings(targetKeys)
	drain := mode == ModeDrain && c.drainer != nil && len(targets) > 0
	for _, u := range add {
		l := &Lease{Owner: req.Owner, OperationID: req.OperationID, Workload: strings.TrimSpace(req.Workload),
			Purpose: purpose, Generation: c.generation, Mode: mode, Reason: reason, Since: now.UTC().Format(time.RFC3339)}
		if req.For > 0 {
			l.ExpiresAt = now.Add(req.For).UTC().Format(time.RFC3339)
		}
		if drain {
			l.DrainStarted = l.Since
		} else {
			l.DrainedAt = l.Since
		}
		c.cardLeases[u] = l
	}
	if drain {
		drainer := c.drainer
		c.mu.Unlock()
		slog.Warn("gpuyield: GPU card hold draining", "operation", req.OperationID, "owner", req.Owner,
			"cards", add, "backends", targetKeys, "timeout", timeout)
		drainer.SetDraining(targetKeys, true)
		wctx, wcancel := context.WithTimeout(ctx, timeout)
		idle, remaining := drainer.WaitIdle(wctx, targetKeys)
		wcancel()
		if !idle {
			drainer.SetDraining(targetKeys, false)
			c.mu.Lock()
			for _, u := range add {
				if prev[u] != nil {
					c.cardLeases[u] = prev[u]
				} else {
					delete(c.cardLeases, u)
				}
			}
			c.transition = false
			c.saveLocked()
			c.mu.Unlock()
			slog.Warn("gpuyield: GPU card hold aborted: backends did not go idle", "operation", req.OperationID,
				"timeout", timeout, "in_flight", remaining)
			return c.Report(), &ErrDrainTimeout{Timeout: timeout, Remaining: remaining}
		}
		c.mu.Lock()
		done := c.now().UTC().Format(time.RFC3339)
		for _, u := range add {
			if l := c.cardLeases[u]; l != nil && l.OperationID == req.OperationID {
				l.DrainedAt = done
			}
		}
	}
	slog.Warn("gpuyield: operator GPU card hold", "reason", reason, "operation", req.OperationID, "owner", req.Owner,
		"mode", mode, "cards", add, "backends", targetKeys)
	var act actions
	for _, b := range targets {
		act.stop = append(act.stop, b)
		c.cardStopped[b.Backend] = b.ID
	}
	act.why = reason
	c.saveLocked()
	c.mu.Unlock()
	c.execute(ctx, act)
	if drain {
		c.drainer.SetDraining(targetKeys, false)
	}
	c.mu.Lock()
	c.transition = false
	c.mu.Unlock()
	return c.Report(), nil
}

// releaseCards is Release for a request that names cards.
func (c *Controller) releaseCards(ctx context.Context, req ReleaseRequest) (Contention, error) {
	c.refreshCards()
	c.mu.Lock()
	if c.transition {
		c.mu.Unlock()
		return c.Report(), ErrTransition
	}
	if err := c.validCardsLocked(req.Cards); err != nil {
		c.mu.Unlock()
		return c.Report(), err
	}
	var held []string
	for _, u := range req.Cards {
		l := c.cardLeases[u]
		if l == nil {
			if !req.Force {
				c.mu.Unlock()
				return c.Report(), ErrNotHeld
			}
			continue
		}
		if !req.Force && (l.OperationID != req.OperationID || l.Generation != req.Generation) {
			cur := *l
			c.mu.Unlock()
			return c.Report(), &ErrHeld{Current: cur}
		}
		held = append(held, u)
	}
	if len(held) == 0 {
		c.mu.Unlock()
		return c.Report(), nil // nothing to end; as a force release of a free node
	}
	slog.Info("gpuyield: GPU card hold released", "cards", held, "operation", req.OperationID, "resume_now", req.ResumeNow)
	act := c.settleFreedLocked(c.dropCardLeasesLocked(held), req.ResumeNow, "card hold released, resume now")
	c.mu.Unlock()
	c.execute(ctx, act)
	return c.Report(), nil
}
