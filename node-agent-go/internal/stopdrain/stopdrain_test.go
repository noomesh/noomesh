package stopdrain

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"
)

// A handler that holds its stream open until released or cut, and says which.
type held struct {
	release chan struct{}
	cut     chan struct{}
	header  chan string
}

func newHeld() *held {
	return &held{release: make(chan struct{}), cut: make(chan struct{}, 1), header: make(chan string, 1)}
}

func (h *held) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.header <- r.Header.Get(ResendHeader)
	select {
	case <-h.release:
		w.WriteHeader(http.StatusOK)
	case <-r.Context().Done():
		h.cut <- struct{}{}
	}
}

const controller = "x-test-controller"

func gate() *Gate {
	return New(func(r *http.Request) bool { return r.Header.Get(controller) == "yes" })
}

// start sends one request through the gate in the background and waits until
// the handler holds it.
func start(t *testing.T, g *Gate, h *held, marked, fromController bool) *sync.WaitGroup {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
	if marked {
		req.Header.Set(ResendHeader, ResendWhole)
	}
	if fromController {
		req.Header.Set(controller, "yes")
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		g.Wrap(h).ServeHTTP(httptest.NewRecorder(), req)
	}()
	if got := <-h.header; got != "" {
		t.Fatalf("the marker reached the backend: %q", got)
	}
	return &wg
}

func cutSoon(h *held) bool {
	select {
	case <-h.cut:
		return true
	case <-time.After(150 * time.Millisecond):
		return false
	}
}

// The controller's marked stream is cut at once; the same marker from anyone
// else is ignored and that stream is drained like any other.
func TestOnlyTheControllersMarkerCutsAtOnce(t *testing.T) {
	g := gate()
	ctrl, other, plain := newHeld(), newHeld(), newHeld()
	w1 := start(t, g, ctrl, true, true)
	w2 := start(t, g, other, true, false)
	w3 := start(t, g, plain, false, true)
	done := make(chan Result)
	go func() { done <- g.Drain(2*time.Second, 5*time.Millisecond) }()
	if !cutSoon(ctrl) {
		t.Fatal("the controller's marked stream was not cut at once")
	}
	if cutSoon(other) || cutSoon(plain) {
		t.Fatal("a stream a caller is reading was cut")
	}
	close(other.release)
	close(plain.release)
	r := <-done
	w1.Wait()
	w2.Wait()
	w3.Wait()
	if r.CutMarked != 1 || r.Drained != 2 || r.BoundHit || r.CutAtBound != 0 {
		t.Fatalf("result %+v", r)
	}
}

// Past the bound what is still open is cut, and the result says so.
func TestTheBoundCutsWhatIsLeftAndSaysSo(t *testing.T) {
	g := gate()
	slow := newHeld()
	w := start(t, g, slow, false, true)
	r := g.Drain(120*time.Millisecond, 5*time.Millisecond)
	if !cutSoon(slow) {
		t.Fatal("the stream outlived the bound")
	}
	w.Wait()
	if !r.BoundHit || r.CutAtBound != 1 || r.Drained != 0 {
		t.Fatalf("result %+v", r)
	}
}

// cutWith starts one call through g, drains, and gives the context the
// handler saw cancelled.
func cutWith(t *testing.T, g *Gate, marked bool, bound time.Duration) (context.Context, Result) {
	t.Helper()
	got := make(chan context.Context, 1)
	in := make(chan struct{})
	h := g.Wrap(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		close(in)
		<-r.Context().Done()
		got <- r.Context()
	}))
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
	req.Header.Set(controller, "yes")
	if marked {
		req.Header.Set(ResendHeader, ResendWhole)
	}
	go h.ServeHTTP(httptest.NewRecorder(), req)
	<-in
	res := g.Drain(bound, 5*time.Millisecond)
	select {
	case ctx := <-got:
		return ctx, res
	case <-time.After(2 * time.Second):
		t.Fatal("the call was not cut")
		return nil, res
	}
}

// A marked call the drain cuts carries the resend cause and the restart's
// length, but only for a controller that reads the answer; otherwise it is
// the plain cancel.
func TestAMarkedCutCarriesTheResendCauseOnlyWithTheFeature(t *testing.T) {
	g := gate()
	g.SetFeatures([]string{Feature})
	ctx, res := cutWith(t, g, true, 2*time.Second)
	wait, ok := CutForResend(ctx)
	if !ok || !errors.Is(context.Cause(ctx), ErrCutForResend) || res.CutMarked != 1 {
		t.Fatalf("cause %v, result %+v", context.Cause(ctx), res)
	}
	if wait != RestartAllowance {
		t.Fatalf("nothing else to drain: wait %v, want the restart's %v", wait, RestartAllowance)
	}

	ctx, res = cutWith(t, gate(), true, 2*time.Second)
	if _, ok := CutForResend(ctx); ok || context.Cause(ctx) != context.Canceled || res.CutMarked != 1 {
		t.Fatalf("without the feature: cause %v, result %+v", context.Cause(ctx), res)
	}
}

// With a stream still being waited for, the agent stays up for the rest of
// the drain, and the cut call's wait covers that too, up to the cap.
func TestAMarkedCutsWaitCoversTheDrainAStreamStillHolds(t *testing.T) {
	for bound, want := range map[time.Duration]int{
		4 * time.Second: 7, // the drain left and the 3 s restart
		7 * time.Second: 10,
		8 * time.Second: 10, // capped
		Bound:           10,
	} {
		g := gate()
		g.SetFeatures([]string{Feature})
		reading := newHeld()
		w := start(t, g, reading, false, true)
		go func() { // it finishes once the drain has begun
			for draining := false; !draining; time.Sleep(time.Millisecond) {
				g.mu.Lock()
				draining = g.draining
				g.mu.Unlock()
			}
			close(reading.release)
		}()
		ctx, res := cutWith(t, g, true, bound)
		w.Wait()
		wait, ok := CutForResend(ctx)
		if secs := RetryAfterSecs(wait); !ok || secs != want || wait > ResendWaitMax {
			t.Fatalf("bound %v: wait %v (%v), want %d s", bound, wait, ok, want)
		}
		if res.Drained != 1 || res.CutMarked != 1 || res.BoundHit {
			t.Fatalf("bound %v: result %+v", bound, res)
		}
	}
}

// answering starts a marked call whose handler, once cut, takes until
// `finish` is closed to return. The channel it gives is closed when the call
// is over.
func answering(t *testing.T, g *Gate, finish <-chan struct{}) <-chan struct{} {
	t.Helper()
	in, over := make(chan struct{}), make(chan struct{})
	h := g.Wrap(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		close(in)
		<-r.Context().Done()
		<-finish
	}))
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
	req.Header.Set(controller, "yes")
	req.Header.Set(ResendHeader, ResendWhole)
	go func() {
		defer close(over)
		h.ServeHTTP(httptest.NewRecorder(), req)
	}()
	<-in
	return over
}

// The drain ends once every cut call has returned, not at the wait's bound.
func TestTheDrainWaitsForTheCutCallsAnswers(t *testing.T) {
	g := gate()
	g.SetFeatures([]string{Feature})
	finish := make(chan struct{})
	first, second := answering(t, g, finish), answering(t, g, finish)
	time.AfterFunc(50*time.Millisecond, func() { close(finish) })
	t0 := time.Now()
	res := g.Drain(Bound, 5*time.Millisecond)
	took := time.Since(t0)
	g.mu.Lock()
	left := len(g.live)
	g.mu.Unlock()
	if left != 0 || took >= CutAnswerMax {
		t.Fatalf("%d cut calls still answering after %v", left, took)
	}
	if res.CutMarked != 2 || res.Drained != 0 || res.BoundHit || res.CutAtBound != 0 {
		t.Fatalf("result %+v", res)
	}
	<-first
	<-second
}

// A cut call that never returns holds the stop for CutAnswerMax and no
// longer; a drain with a shorter bound gives it that bound, and one with next
// to none gives it CutAnswerMin.
func TestACutCallThatNeverReturnsHoldsTheStopOnlyForItsBound(t *testing.T) {
	for bound, want := range map[time.Duration]time.Duration{
		Bound:                  CutAnswerMax,
		500 * time.Millisecond: 500 * time.Millisecond,
		0:                      CutAnswerMin,
	} {
		g := gate()
		g.SetFeatures([]string{Feature})
		finish := make(chan struct{})
		over := answering(t, g, finish)
		t0 := time.Now()
		res := g.Drain(bound, 5*time.Millisecond)
		took := time.Since(t0)
		close(finish)
		<-over
		if took < want || took > want+time.Second {
			t.Fatalf("bound %v: the stop took %v, want %v", bound, took, want)
		}
		if res.CutMarked != 1 || res.BoundHit || res.CutAtBound != 0 {
			t.Fatalf("bound %v: result %+v", bound, res)
		}
	}
}

// A controller that does not read the answer is sent none: the stop does not
// wait for the cut call.
func TestWithoutTheFeatureTheStopDoesNotWaitForCutCalls(t *testing.T) {
	g := gate()
	finish := make(chan struct{})
	over := answering(t, g, finish)
	t0 := time.Now()
	res := g.Drain(Bound, 5*time.Millisecond)
	took := time.Since(t0)
	close(finish)
	<-over
	if took >= CutAnswerMax || res.CutMarked != 1 {
		t.Fatalf("result %+v after %v", res, took)
	}
}

// The stop stays CutLastFrames after the last cut call returned, and only
// then: not without the feature, and not when it cut no call.
func TestTheStopStaysForTheLastFramesOnlyAfterACutCallsAnswer(t *testing.T) {
	stop := func(feature, marked bool) time.Duration {
		g := gate()
		if feature {
			g.SetFeatures([]string{Feature})
		}
		if marked {
			finish := make(chan struct{})
			close(finish) // it returns as soon as it is cut
			over := answering(t, g, finish)
			defer func() { <-over }()
		}
		t0 := time.Now()
		res := g.Drain(Bound, time.Millisecond)
		took := time.Since(t0)
		if (res.CutMarked == 1) != marked || res.BoundHit {
			t.Fatalf("feature=%v marked=%v: result %+v", feature, marked, res)
		}
		return took
	}
	if took := stop(true, true); took < CutLastFrames || took >= CutAnswerMax {
		t.Fatalf("a cut call that returned at once: the stop took %v, want %v and under %v", took, CutLastFrames, CutAnswerMax)
	}
	// The quickest of a few, so one slow scheduler turn does not decide.
	for _, c := range []struct{ feature, marked bool }{{false, true}, {true, false}, {false, false}} {
		quickest := Bound
		for range 5 {
			quickest = min(quickest, stop(c.feature, c.marked))
		}
		if quickest >= CutLastFrames {
			t.Fatalf("feature=%v marked=%v: the stop took %v", c.feature, c.marked, quickest)
		}
	}
}

// With the feature, a stream a caller is reading that ends during the drain
// ends the stop: no call was cut, so no last frames are waited for.
func TestAStreamThatEndsInTheDrainIsNotFollowedByAWait(t *testing.T) {
	quickest := Bound
	for range 5 {
		g := gate()
		g.SetFeatures([]string{Feature})
		reading := newHeld()
		w := start(t, g, reading, false, true)
		done := make(chan Result, 1)
		go func() { done <- g.Drain(Bound, time.Millisecond) }()
		for draining := false; !draining; time.Sleep(time.Millisecond) {
			g.mu.Lock()
			draining = g.draining
			g.mu.Unlock()
		}
		t0 := time.Now()
		close(reading.release)
		res := <-done
		quickest = min(quickest, time.Since(t0))
		w.Wait()
		if res.Drained != 1 || res.CutMarked != 0 || res.BoundHit {
			t.Fatalf("result %+v", res)
		}
	}
	if quickest >= CutLastFrames {
		t.Fatalf("the stop went on %v after the stream ended", quickest)
	}
}

// The wait for the cut calls runs beside the drain: a stream a caller is
// reading is cut at the bound, no later, with a cut call still answering.
func TestAnAnsweringCutCallDoesNotMoveTheStreamsBound(t *testing.T) {
	g := gate()
	g.SetFeatures([]string{Feature})
	finish := make(chan struct{})
	over := answering(t, g, finish)
	reading := newHeld()
	w := start(t, g, reading, false, true)
	bound := 300 * time.Millisecond
	t0 := time.Now()
	done := make(chan Result, 1)
	go func() { done <- g.Drain(bound, 5*time.Millisecond) }()
	<-reading.cut
	cutAt := time.Since(t0)
	res := <-done
	close(finish)
	<-over
	w.Wait()
	if cutAt < bound || cutAt >= time.Second {
		t.Fatalf("the stream was cut after %v, its bound is %v", cutAt, bound)
	}
	if !res.BoundHit || res.CutAtBound != 1 || res.Drained != 0 || res.CutMarked != 1 {
		t.Fatalf("result %+v", res)
	}
}

// What a cut call answered has left the server's buffer when the drain ends.
func TestACutCallsAnswerIsFlushedBeforeTheDrainEnds(t *testing.T) {
	for _, feature := range []bool{true, false} {
		g := gate()
		if feature {
			g.SetFeatures([]string{Feature})
		}
		in, over := make(chan struct{}), make(chan struct{})
		h := g.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			close(in)
			<-r.Context().Done()
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
		req.Header.Set(controller, "yes")
		req.Header.Set(ResendHeader, ResendWhole)
		rec := httptest.NewRecorder()
		go func() {
			defer close(over)
			h.ServeHTTP(rec, req)
		}()
		<-in
		g.Drain(Bound, 5*time.Millisecond)
		<-over
		if rec.Flushed != feature || rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("feature=%v: flushed %v, status %d", feature, rec.Flushed, rec.Code)
		}
	}
}

// A stream a caller is reading still has the whole bound, and its cut there
// is never the resend one.
func TestAnUnmarkedStreamKeepsTheBoundAndIsNotAResendCut(t *testing.T) {
	g := gate()
	g.SetFeatures([]string{Feature})
	bound := 150 * time.Millisecond
	t0 := time.Now()
	ctx, res := cutWith(t, g, false, bound)
	if took := time.Since(t0); took < bound {
		t.Fatalf("cut after %v, before the bound", took)
	}
	if _, ok := CutForResend(ctx); ok || !res.BoundHit || res.CutAtBound != 1 || res.CutMarked != 0 {
		t.Fatalf("cause %v, result %+v", context.Cause(ctx), res)
	}
}

func TestRetryAfterIsWholeSecondsRoundedUpAndNeverZero(t *testing.T) {
	for wait, want := range map[time.Duration]int{0: 1, -time.Second: 1, 200 * time.Millisecond: 1, 3 * time.Second: 3, 3100 * time.Millisecond: 4} {
		if got := RetryAfterSecs(wait); got != want {
			t.Fatalf("RetryAfterSecs(%v) = %d, want %d", wait, got, want)
		}
	}
}

// An idle node stops at once.
func TestAnIdleNodeStopsAtOnce(t *testing.T) {
	t0 := time.Now()
	r := gate().Drain(Bound, 5*time.Millisecond)
	if time.Since(t0) > 100*time.Millisecond || r.Drained != 0 || r.BoundHit {
		t.Fatalf("result %+v after %v", r, time.Since(t0))
	}
}

// A new call during the drain: refused with node_restarting and a Retry-After
// covering the rest of the drain and the restart, ONLY when the controller
// advertised it; otherwise served as before.
func TestANewCallDuringTheDrainIsRefusedOnlyWhenTheControllerCanReadIt(t *testing.T) {
	g := gate()
	hold := newHeld()
	w := start(t, g, hold, false, true)
	go g.Drain(10*time.Second, 5*time.Millisecond)
	time.Sleep(30 * time.Millisecond)

	served := 0
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { served++; w.WriteHeader(http.StatusOK) })
	rec := httptest.NewRecorder()
	g.Wrap(ok).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil))
	if rec.Code != http.StatusOK || served != 1 {
		t.Fatalf("without the feature a new call must be served: %d", rec.Code)
	}

	g.SetFeatures([]string{"something", Feature})
	rec = httptest.NewRecorder()
	g.Wrap(ok).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil))
	if rec.Code != http.StatusServiceUnavailable || served != 1 {
		t.Fatalf("with the feature a new call is refused: %d", rec.Code)
	}
	var body struct {
		Error struct{ Code string } `json:"error"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if body.Error.Code != Code {
		t.Fatalf("code %q", body.Error.Code)
	}
	secs, _ := strconv.Atoi(rec.Header().Get("Retry-After"))
	if secs < 10 || secs > 14 {
		t.Fatalf("Retry-After %q must cover the drain left (~10 s) and the restart (3 s)", rec.Header().Get("Retry-After"))
	}
	g.SetFeatures(nil)
	if g.feature.Load() {
		t.Fatal("an absent feature list allows nothing")
	}
	close(hold.release)
	w.Wait()
}

func TestTheBoundIsAConstantNearTheFleetsP99(t *testing.T) {
	if Bound != 30*time.Second || RestartAllowance != 3*time.Second {
		t.Fatalf("bound %v allowance %v", Bound, RestartAllowance)
	}
	if CutAnswerMax != time.Second || CutAnswerMin != 250*time.Millisecond || ResendWaitMax != 10*time.Second {
		t.Fatalf("cut answers %v to %v, resend wait %v", CutAnswerMin, CutAnswerMax, ResendWaitMax)
	}
	if CutLastFrames != 100*time.Millisecond || CutLastFrames >= CutAnswerMin {
		t.Fatalf("last frames %v, inside the shortest wait for the answers", CutLastFrames)
	}
	_ = context.Background()
}
