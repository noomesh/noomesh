// Package stopdrain lets the node agent stop without cutting answers that
// a caller is already reading (option B of the 0.6.26 roll's chat 502,
// 2026-11-17T17:01:09Z; the gateway half is noomesh#1294).
//
// On SIGTERM the agent drains before it exits:
//   - streams this node's controller marked `X-Noo-Resend: whole` are cut
//     at once: the gateway re-sends them whole, nothing of them has reached
//     a caller. When the controller advertised the feature below, the cut
//     carries ErrCutForResend, so the handler can answer node_restarting
//     with how long to wait (CutForResend), and the drain waits up to
//     CutAnswerMax for those answers to be written;
//   - every other inference stream (a caller is reading its bytes) may
//     finish, up to Bound;
//   - a NEW inference call is refused with 503 node_restarting and a
//     Retry-After covering the rest of the drain and the restart, but only
//     when the controller advertised it understands that answer
//     (desired-config gateway_features). Otherwise a new call is served as
//     before the drain existed: an older gateway would read the refusal as
//     a final error.
//
// The marker is honoured only from the controller: a verified controller
// leaf on the mTLS control API, or a stream over this node's own tunnel.
// From anyone else it is ignored (the stream is drained) and it is never
// passed on to the backend.
package stopdrain

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// Bound is the longest a stop waits for streams a caller is reading:
	// above p99 (13.9 s) and short of the longest seen (40.2 s) of the
	// fleet's streamed answers (7 days to 2026-11-17, 33,041 streamed).
	// The unit's TimeoutStopSec is this plus 20 s
	// (cmd/node-agent TestUnitStopTimeoutOutlastsTheDrain), so systemd's
	// SIGKILL never lands inside the drain.
	Bound = 30 * time.Second
	// RestartAllowance is added to the remaining drain in Retry-After: the
	// agent's own restart (0.7-3.5 s on the 0.6.26 roll).
	RestartAllowance = 3 * time.Second
	// CutAnswerMax is the longest a stop waits, from the cut, for the calls
	// it cut to have their node_restarting answer written, so the process
	// does not exit under it. A cut handler only writes a short error, which
	// takes milliseconds: 1 s is ample, and a handler that hangs costs the
	// restart no more. The wait runs beside the drain, not after it, and
	// ends CutLastFrames after every cut call has returned.
	CutAnswerMax = 1 * time.Second
	// CutAnswerMin is what that wait keeps when the drain's bound is shorter
	// still: a few scheduler turns and one network write on a loaded node,
	// too short to be noticed in a restart.
	CutAnswerMin = 250 * time.Millisecond
	// CutLastFrames is how long the stop stays after the last cut call
	// returned, inside CutAnswerMax: over the tunnel a flush only queues the
	// answer's frames for the session's writer, and the frame that ends the
	// stream is sent after the handler returns. Writing them takes a few
	// milliseconds; 100 ms covers a loaded node.
	CutLastFrames = 100 * time.Millisecond
	// ResendWaitMax caps the time a cut call is told to wait. The drain
	// usually ends well before its bound; a node that is still draining or
	// starting when the call comes back has the controller wait again.
	ResendWaitMax = 10 * time.Second
	// Code is the refusal's error code; Feature is the desired-config
	// gateway feature that allows it.
	Code    = "node_restarting"
	Feature = "node_restarting"
	// ResendHeader / ResendWhole: the controller's marker on a call it
	// re-sends whole if it is cut.
	ResendHeader = "X-Noo-Resend"
	ResendWhole  = "whole"
	// Message is what a call answered with Code is told.
	Message = "this node's agent is restarting; send the request again after Retry-After"
)

// ErrCutForResend is the cause (context.Cause) of a marked call's
// cancellation when the drain cut it and the controller reads Code.
var ErrCutForResend = errors.New("cut by this node agent's stop; the controller sends the call again")

// resendCut is ErrCutForResend with how long the caller should wait first.
type resendCut struct{ retryAfter time.Duration }

func (c *resendCut) Error() string { return ErrCutForResend.Error() }
func (c *resendCut) Unwrap() error { return ErrCutForResend }

// CutForResend says whether ctx, a request's context, was cancelled by the
// drain so that the controller sends the call again, and how long it should
// wait before it does. False for a caller that went away, for a stream cut at
// the bound, and for every cut while the controller has not advertised
// Feature.
func CutForResend(ctx context.Context) (retryAfter time.Duration, ok bool) {
	var c *resendCut
	if !errors.As(context.Cause(ctx), &c) {
		return 0, false
	}
	return c.retryAfter, true
}

// RetryAfterSecs is wait as a Retry-After value: whole seconds, rounded up,
// at least 1.
func RetryAfterSecs(wait time.Duration) int {
	return max(int(math.Ceil(wait.Seconds())), 1)
}

// RecordFile is the last drain's record in the agent's state dir; the next
// start reports it once in a heartbeat (heartbeat's last_stop) and removes it.
const RecordFile = "last-stop.json"

// Result is what a drain did, for the log and the next start's report.
type Result struct {
	// Drained: streams that finished on their own during the drain.
	Drained int `json:"drained"`
	// CutMarked: marked streams cut at once (re-sent by the gateway).
	CutMarked int `json:"cut_marked"`
	// CutAtBound: streams still open when Bound passed, cut.
	CutAtBound int `json:"cut_at_bound"`
	// OldestAgeSecs: the oldest stream cut at the bound, seconds old.
	OldestAgeSecs int     `json:"oldest_age_secs"`
	BoundHit      bool    `json:"bound_hit"`
	DrainSecs     float64 `json:"drain_secs"`
	At            string  `json:"at"`
	// AtUnix: when the stop began, seconds since the epoch: the roll keeps
	// only stops that happened during itself.
	AtUnix int64 `json:"at_unix"`
}

type stream struct {
	marked  bool
	cancel  context.CancelCauseFunc
	started time.Time
}

// Gate tracks this agent's inference streams and drains them on stop.
type Gate struct {
	isController func(*http.Request) bool
	now          func() time.Time
	feature      atomic.Bool

	mu        sync.Mutex
	draining  bool
	drainEnds time.Time
	next      uint64
	live      map[uint64]*stream
}

// New makes a gate. isController says whether a request is the verified
// controller (the only source whose marker counts).
func New(isController func(*http.Request) bool) *Gate {
	return &Gate{isController: isController, now: time.Now, live: map[uint64]*stream{}}
}

// SetFeatures takes the controller's gateway_features (desired-config).
// nil or absent (an older gateway): new calls are never refused.
func (g *Gate) SetFeatures(features []string) {
	g.feature.Store(slices.Contains(features, Feature))
}

// Wrap guards an inference handler.
func (g *Gate) Wrap(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		marked := r.Header.Get(ResendHeader) == ResendWhole && g.isController(r)
		r.Header.Del(ResendHeader)
		g.mu.Lock()
		if g.draining {
			ends := g.drainEnds
			g.mu.Unlock()
			if g.feature.Load() {
				refuse(w, ends.Sub(g.now())+RestartAllowance)
				return
			}
			// The controller cannot read the refusal: serve it as before the
			// drain existed (it ends with the process, as every call did).
			h.ServeHTTP(w, r)
			return
		}
		ctx, cancel := context.WithCancelCause(r.Context())
		id := g.next
		g.next++
		g.live[id] = &stream{marked: marked, cancel: cancel, started: g.now()}
		g.mu.Unlock()
		defer func() {
			g.mu.Lock()
			delete(g.live, id)
			g.mu.Unlock()
			cancel(nil)
		}()
		h.ServeHTTP(w, r.WithContext(ctx))
		if _, cut := CutForResend(ctx); cut {
			// The server would send what it buffers only after this returns,
			// when the drain no longer waits for the call.
			_ = http.NewResponseController(w).Flush()
		}
	})
}

func refuse(w http.ResponseWriter, wait time.Duration) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Retry-After", itoa(RetryAfterSecs(wait)))
	w.WriteHeader(http.StatusServiceUnavailable)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{
		"code":    Code,
		"message": Message,
	}})
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

// Drain starts the stop: cuts the marked streams, waits for the rest up to
// bound (polling every step), cuts what is left, and says what it did. When
// the controller reads Code it also waits, up to CutAnswerMax from the cut,
// for the calls it cut to return and CutLastFrames more for their last frames.
func (g *Gate) Drain(bound, step time.Duration) Result {
	start := g.now()
	g.mu.Lock()
	g.draining = true
	g.drainEnds = start.Add(bound)
	res := Result{At: start.UTC().Format(time.RFC3339), AtUnix: start.Unix()}
	waiting := 0
	for _, s := range g.live {
		if !s.marked {
			waiting++
		}
	}
	// What a cut call is told to wait: the time this agent expects to be
	// gone, which is the restart, after the rest of the drain when a stream
	// is still being waited for, capped. nil is a plain cancel, for a
	// controller that does not read Code: nothing waits for that call.
	var cause error
	cutEnds := start
	if g.feature.Load() {
		wait := RestartAllowance
		if waiting > 0 {
			wait += g.drainEnds.Sub(g.now())
		}
		cause = &resendCut{retryAfter: min(wait, ResendWaitMax)}
	}
	for _, s := range g.live {
		if s.marked {
			s.cancel(cause)
			res.CutMarked++
		}
	}
	if cause != nil && res.CutMarked > 0 {
		cutEnds = start.Add(min(max(bound, CutAnswerMin), CutAnswerMax))
	}
	g.mu.Unlock()
	var returned time.Time // when the last cut call was seen to be over
	for drained := false; ; time.Sleep(step) {
		g.mu.Lock()
		open, answering := 0, 0
		for _, s := range g.live {
			if s.marked {
				answering++
			} else {
				open++
			}
		}
		switch {
		case drained: // only the cut calls' answers are waited for
		case open == 0:
			res.Drained = waiting
			drained = true
		case !g.now().Before(g.drainEnds):
			res.BoundHit = true
			res.CutAtBound = open
			res.Drained = waiting - open
			for _, s := range g.live {
				if !s.marked {
					if age := int(g.now().Sub(s.started).Seconds()); age > res.OldestAgeSecs {
						res.OldestAgeSecs = age
					}
					s.cancel(nil)
				}
			}
			drained = true
		}
		g.mu.Unlock()
		now := g.now()
		if answering == 0 && returned.IsZero() {
			returned = now
		}
		written := answering == 0 && !now.Before(returned.Add(CutLastFrames))
		if drained && (written || !now.Before(cutEnds)) {
			break
		}
	}
	res.DrainSecs = math.Round(g.now().Sub(start).Seconds()*10) / 10
	return res
}
