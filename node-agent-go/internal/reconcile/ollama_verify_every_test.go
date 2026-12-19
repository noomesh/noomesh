// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package reconcile

import (
	"testing"
	"time"

	"github.com/noomesh/noomesh/node-agent-go/internal/nodelocal"
)

func envOf(v string) func(string) string {
	return func(k string) string {
		if k == nodelocal.OllamaVerifyKey {
			return v
		}
		return ""
	}
}

// Unset, the cadence is the shipped ten minutes exactly.
func TestOllamaVerifyEveryUnsetIsTenMinutes(t *testing.T) {
	if got := ollamaVerifyEveryFromEnv(envOf("")); got != 600*time.Second {
		t.Fatalf("unset = %v, want 10m0s", got)
	}
	t.Setenv(nodelocal.OllamaVerifyKey, "")
	l := newOllamaVerifyLoop(nil, nil)
	if l.every != 600*time.Second || l.slowAfter != 600*time.Second {
		t.Fatalf("loop every=%v slowAfter=%v, want 10m0s both", l.every, l.slowAfter)
	}
}

// A value within the limits is taken as whole seconds, ends included.
func TestOllamaVerifyEveryTakesAValueWithinTheLimits(t *testing.T) {
	for in, want := range map[string]time.Duration{
		"30": 30 * time.Second, "60": time.Minute, " 120 ": 2 * time.Minute, "3600": time.Hour,
	} {
		if got := ollamaVerifyEveryFromEnv(envOf(in)); got != want {
			t.Errorf("%q = %v, want %v", in, got, want)
		}
	}
}

// Below the lowest, above the highest, or not a number: the default stands
// (the value is named in the log, never fatal).
func TestOllamaVerifyEveryRefusedValueLeavesTheDefault(t *testing.T) {
	for _, in := range []string{"29", "0", "-5", "3601", "86400", "soon", "10m", "60.5", "1e3"} {
		if got := ollamaVerifyEveryFromEnv(envOf(in)); got != ollamaVerifyEvery {
			t.Errorf("%q = %v, want the default %v", in, got, ollamaVerifyEvery)
		}
	}
}

// The setting drives when a model is due: with 30 s it is due after 30 s and
// not a second before; with nothing set it is not due until 10 minutes.
func TestOllamaVerifySettingDrivesWhenAModelIsDue(t *testing.T) {
	t.Setenv(nodelocal.OllamaVerifyKey, "30")
	l := newOllamaVerifyLoop(nil, nil)
	now := time.Unix(1_000_000, 0)
	l.now = func() time.Time { return now }
	l.lastRun["m"] = now
	due := func() int { l.mu.Lock(); defer l.mu.Unlock(); return len(l.dueLocked([]string{"m"})) }
	now = now.Add(29 * time.Second)
	if due() != 0 {
		t.Fatal("due after 29 s with a 30 s setting")
	}
	now = now.Add(time.Second)
	if due() != 1 {
		t.Fatal("not due after 30 s with a 30 s setting")
	}

	t.Setenv(nodelocal.OllamaVerifyKey, "")
	d := newOllamaVerifyLoop(nil, nil)
	now = time.Unix(2_000_000, 0)
	d.now = func() time.Time { return now }
	d.lastRun["m"] = now
	now = now.Add(599 * time.Second)
	if len(d.dueLocked([]string{"m"})) != 0 {
		t.Fatal("due after 599 s with nothing set")
	}
	now = now.Add(time.Second)
	if len(d.dueLocked([]string{"m"})) != 1 {
		t.Fatal("not due after 600 s with nothing set")
	}
}

// The slow-check threshold is the loop's own cadence: a check that has run
// past it has missed its cadence, so it follows the setting.
func TestOllamaVerifySlowThresholdFollowsTheSetting(t *testing.T) {
	t.Setenv(nodelocal.OllamaVerifyKey, "45")
	if l := newOllamaVerifyLoop(nil, nil); l.slowAfter != 45*time.Second {
		t.Fatalf("slowAfter = %v, want 45s", l.slowAfter)
	}
}

// The reconcile tick is min(5 minutes, cadence/2): unchanged at the default,
// shorter for a short cadence, never longer than the default.
func TestReconcileTickFollowsTheVerifyCadence(t *testing.T) {
	for _, c := range []struct {
		setting string
		want    time.Duration
	}{
		{"", 300 * time.Second}, {"600", 300 * time.Second}, {"3600", 300 * time.Second},
		{"60", 30 * time.Second}, {"30", 15 * time.Second},
	} {
		t.Setenv(nodelocal.OllamaVerifyKey, c.setting)
		l := newOllamaVerifyLoop(nil, nil)
		if got := l.tickInterval(); got != c.want {
			t.Errorf("setting %q: tick = %v, want %v", c.setting, got, c.want)
		}
	}
	var none *ollamaVerifyLoop
	if none.tickInterval() != defaultInterval {
		t.Error("a nil loop must tick at the default interval")
	}
}
