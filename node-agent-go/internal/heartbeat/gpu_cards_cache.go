// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package heartbeat

import (
	"sync"
	"time"

	"github.com/noomesh/noomesh/node-agent-go/internal/hardware"
)

const (
	// gpuCardsRefresh is the least gap between two nvidia-smi probes of the
	// card list: card identity does not change while the agent runs.
	gpuCardsRefresh = 60 * time.Second
	// gpuCardsHold is how long the last good list is kept while the probe
	// keeps ERRORING (timeout, non-zero exit), counted from the last success.
	gpuCardsHold = 5 * time.Minute
)

// gpuCardsCache holds the card list the heartbeat reports. The first beat
// probes at once; later beats reuse the answer for gpuCardsRefresh. A probe
// that errors keeps the last good list for up to gpuCardsHold since its last
// success; a probe that answers (even with no valid list) replaces the
// cache at once, so a definite answer is never overridden by an older one.
type gpuCardsCache struct {
	mu       sync.Mutex
	now      func() time.Time // injectable; time.Now when nil
	probed   bool
	lastTry  time.Time
	lastGood time.Time
	cards    []hardware.GPUCard
}

func (c *gpuCardsCache) get(gpu hardware.GPUProbe) []hardware.GPUCard {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	if c.now != nil {
		now = c.now()
	}
	if !c.probed || now.Sub(c.lastTry) >= gpuCardsRefresh {
		cards, err := hardware.ProbeGPUCardsErr(gpu)
		c.probed, c.lastTry = true, now
		if err == nil {
			c.cards, c.lastGood = cards, now
		}
	}
	if c.cards != nil && now.Sub(c.lastGood) > gpuCardsHold {
		c.cards = nil
	}
	return c.cards
}
