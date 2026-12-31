// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package api

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/noomesh/noomesh/node-agent-go/internal/backendrt"
	"github.com/noomesh/noomesh/node-agent-go/internal/config"
	"github.com/noomesh/noomesh/node-agent-go/internal/occupancy"
	"github.com/noomesh/noomesh/node-agent-go/internal/stopdrain"
)

// A call the controller marked "resend whole" and this agent's stop cut is
// answered node_restarting with how long to wait, wherever the call was:
// before its headers as a 503, after them as the stream's error event. Each
// test runs with and without the controller's node_restarting feature; without
// it the answers are the ones a controller that does not know the code gets.

const (
	chatPath     = "/v1/chat/completions" // Ollama's native chat (ollama_chat.go)
	completePath = "/v1/completions"      // the plain reverse proxy
	streamBody   = `{"model":"m","stream":true,"messages":[{"role":"user","content":"hi"}],"prompt":"hi"}`
	wholeBody    = `{"model":"m","messages":[{"role":"user","content":"hi"}],"prompt":"hi"}`

	// The error event of a cut call, byte for byte.
	restartingFrame = `data: {"error":{"code":"node_restarting","message":"this node's agent is restarting; send the request again after Retry-After","retry_after":3,"status":503,"type":"node_agent_proxy_error"}}` + "\n\n"
	doneFrame       = "data: [DONE]\n\n"
)

// ownServer serves h under a path only this test knows and returns its base
// URL. A loopback port is used again after its server closes, so a client of
// an earlier server can still dial this one: it gets a 404 and h never sees
// it. These tests stop the agent when their own call arrives, and count what
// is live then.
func ownServer(t *testing.T, h http.Handler) string {
	t.Helper()
	prefix := "/" + rand.Text()
	srv := httptest.NewServer(http.StripPrefix(prefix, h))
	t.Cleanup(srv.Close)
	return srv.URL + prefix
}

// busyEngine is an ollama that accepts a request, sends `first` (nothing when
// empty) and then stays silent until the request goes away. Each accepted
// request is told on the channel.
func busyEngine(t *testing.T, first string) (string, chan struct{}) {
	t.Helper()
	accepted := make(chan struct{}, 4)
	release := make(chan struct{})
	base := ownServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/tags":
			fmt.Fprint(w, `{"models":[]}`)
			return
		case "/api/ps":
			fmt.Fprint(w, `{"models":[{"name":"m","model":"m"}]}`)
			return
		}
		_, _ = io.Copy(io.Discard, r.Body)
		if first != "" {
			fmt.Fprintln(w, first)
			w.(http.Flusher).Flush()
		}
		accepted <- struct{}{}
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	t.Cleanup(func() { close(release) }) // before the server's Close, which waits for its requests
	return base, accepted
}

// drainGate takes every caller for the controller, which reads
// node_restarting when `feature`.
func drainGate(feature bool) *stopdrain.Gate {
	g := stopdrain.New(func(*http.Request) bool { return true })
	if feature {
		g.SetFeatures([]string{stopdrain.Feature})
	}
	return g
}

func serve(t *testing.T, g *stopdrain.Gate, h http.HandlerFunc) string {
	t.Helper()
	return ownServer(t, g.Wrap(h))
}

// inferenceOn is the agent's inference route in front of the ollama at url.
func inferenceOn(t *testing.T, url string) http.HandlerFunc {
	t.Helper()
	s, _ := newFakeDockerServer(t)
	s.cfg = &config.Config{}
	s.native = backendrt.NewNativeAt(url)
	return s.handleInferenceProxy
}

func markedCall(t *testing.T, url, body string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(stopdrain.ResendHeader, stopdrain.ResendWhole)
	return req
}

type answer struct {
	status     int
	retryAfter string
	body       string
	err        error
}

// sendInBackground sends req and reads its whole answer.
func sendInBackground(req *http.Request) chan answer {
	out := make(chan answer, 1)
	go func() {
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			out <- answer{err: err}
			return
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		out <- answer{resp.StatusCode, resp.Header.Get("Retry-After"), string(b), err}
	}()
	return out
}

func waitAnswer(t *testing.T, out chan answer) answer {
	t.Helper()
	select {
	case a := <-out:
		if a.err != nil {
			t.Fatal(a.err)
		}
		return a
	case <-time.After(5 * time.Second):
		t.Fatal("the cut call was not answered")
		return answer{}
	}
}

func waitAccepted(t *testing.T, accepted chan struct{}) {
	t.Helper()
	select {
	case <-accepted:
	case <-time.After(5 * time.Second):
		t.Fatal("the call did not reach the engine")
	}
}

func waitQueued(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for occupancy.Report()["ollama"].Queued == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the call never queued")
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func stop(g *stopdrain.Gate) { g.Drain(time.Second, 5*time.Millisecond) }

func errorCode(t *testing.T, body string) string {
	t.Helper()
	var e struct {
		Error struct{ Code, Type string }
	}
	if err := json.Unmarshal([]byte(body), &e); err != nil || e.Error.Type != "node_agent_proxy_error" {
		t.Fatalf("not a proxy error body: %q", body)
	}
	return e.Error.Code
}

func fullOllama(t *testing.T) {
	t.Helper()
	occupancy.Reset()
	t.Cleanup(occupancy.Reset)
	occupancy.SetSlots(map[string]int{"ollama": 1})
	hold, err := occupancy.Admit(context.Background(), "ollama")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(hold)
}

// A request from outside the test, to the same host and port, is not taken for
// the test's call at the engine and is not a live stream at the agent.
func TestOnlyTheTestsOwnCallsAreCounted(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	engine, accepted := busyEngine(t, "")
	entered := make(chan struct{}, 4)
	agent := serve(t, drainGate(true), func(http.ResponseWriter, *http.Request) { entered <- struct{}{} })
	for name, base := range map[string]string{"engine": engine, "agent": agent} {
		u, err := url.Parse(base)
		if err != nil {
			t.Fatal(err)
		}
		for _, path := range []string{"/health", completePath} {
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+u.Host+path, strings.NewReader(wholeBody))
			if err != nil {
				t.Fatal(err)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("%s %s: %v", name, path, err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusNotFound {
				t.Errorf("%s %s: status %d, want 404", name, path, resp.StatusCode)
			}
		}
	}
	if len(accepted) != 0 || len(entered) != 0 {
		t.Fatalf("counted %d at the engine and %d at the agent, want none", len(accepted), len(entered))
	}
}

// Admitted, the engine still silent, nothing sent yet: the status can say it.
func TestACallCutBeforeItsHeadersIs503NodeRestarting(t *testing.T) {
	for name, c := range map[string]struct{ path, body string }{
		"reverse proxy":         {completePath, streamBody},
		"ollama chat, streamed": {chatPath, streamBody},
		"ollama chat, whole":    {chatPath, wholeBody},
	} {
		for _, feature := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, feature=%v", name, feature), func(t *testing.T) {
				occupancy.Reset()
				t.Cleanup(occupancy.Reset)
				engine, accepted := busyEngine(t, "")
				g := drainGate(feature)
				url := serve(t, g, inferenceOn(t, engine))
				out := sendInBackground(markedCall(t, url+c.path, c.body))
				waitAccepted(t, accepted)
				stop(g)
				a := waitAnswer(t, out)
				if feature {
					if a.status != http.StatusServiceUnavailable || a.retryAfter != "3" || errorCode(t, a.body) != stopdrain.Code {
						t.Fatalf("%+v", a)
					}
					return
				}
				if a.status != http.StatusBadGateway || a.retryAfter != "" || errorCode(t, a.body) != "backend_unreachable" {
					t.Fatalf("without the feature: %+v", a)
				}
			})
		}
	}
}

// A model with no thinking mode refuses `think: true` and is asked once more
// without it: a cut during that second ask is answered the same way.
func TestAnOllamaCallCutWhileAskedAgainWithoutThinkIsNodeRestarting(t *testing.T) {
	for _, feature := range []bool{true, false} {
		t.Run(fmt.Sprintf("feature=%v", feature), func(t *testing.T) {
			occupancy.Reset()
			t.Cleanup(occupancy.Reset)
			busy, accepted := busyEngine(t, "")
			asks := make(chan bool, 4)
			engine := ownServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/api/chat" {
					body, _ := io.ReadAll(r.Body)
					var ask struct{ Think bool }
					_ = json.Unmarshal(body, &ask)
					asks <- ask.Think
					if ask.Think {
						w.WriteHeader(http.StatusBadRequest)
						fmt.Fprint(w, `{"error":"\"m\" does not support thinking"}`)
						return
					}
				}
				// Everything else, and the second ask, is the busy engine's.
				req, err := http.NewRequestWithContext(r.Context(), r.Method, busy+r.URL.Path, nil)
				if err != nil {
					return
				}
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					return
				}
				defer resp.Body.Close()
				_, _ = io.Copy(w, resp.Body)
			}))
			g := drainGate(feature)
			url := serve(t, g, inferenceOn(t, engine))
			out := sendInBackground(markedCall(t, url+chatPath, `{"model":"m","think":true,"messages":[{"role":"user","content":"hi"}]}`))
			waitAccepted(t, accepted)
			if first, second := <-asks, <-asks; !first || second {
				t.Fatalf("think was %v, then %v; want true, then absent", first, second)
			}
			stop(g)
			a := waitAnswer(t, out)
			status, after, code := http.StatusServiceUnavailable, "3", stopdrain.Code
			if !feature {
				status, after, code = http.StatusBadGateway, "", "backend_unreachable"
			}
			if a.status != status || a.retryAfter != after || errorCode(t, a.body) != code {
				t.Fatalf("%+v", a)
			}
		})
	}
}

// An ollama whose whole (not streamed) answer is cut part-way: still nothing
// sent to the caller.
func TestAWholeOllamaReplyCutPartWayIs503NodeRestarting(t *testing.T) {
	occupancy.Reset()
	t.Cleanup(occupancy.Reset)
	engine, accepted := busyEngine(t, `{"model":"m",`)
	g := drainGate(true)
	url := serve(t, g, inferenceOn(t, engine))
	out := sendInBackground(markedCall(t, url+chatPath, wholeBody))
	waitAccepted(t, accepted)
	stop(g)
	a := waitAnswer(t, out)
	if a.status != http.StatusServiceUnavailable || a.retryAfter != "3" || errorCode(t, a.body) != stopdrain.Code {
		t.Fatalf("%+v", a)
	}
}

// Waiting for a slot. A streamed call has its headers already, so the answer
// is the stream's error event; one that is not streamed gets the 503.
func TestACallCutWhileQueuedIsNodeRestarting(t *testing.T) {
	const wentAway = "the caller went away while waiting for a slot on ollama"
	for _, feature := range []bool{true, false} {
		t.Run(fmt.Sprintf("streamed, feature=%v", feature), func(t *testing.T) {
			fullOllama(t)
			engine, _ := busyEngine(t, "")
			g := drainGate(feature)
			url := serve(t, g, inferenceOn(t, engine))
			out := sendInBackground(markedCall(t, url+chatPath, streamBody))
			waitQueued(t)
			stop(g)
			a := waitAnswer(t, out)
			event := restartingFrame
			if !feature {
				event = `data: {"error":{"code":"backend_error","message":"` + wentAway + `","status":503,"type":"node_agent_proxy_error"}}` + "\n\n"
			}
			if want := ": queued ahead=0\n\n" + event + doneFrame; a.status != http.StatusOK || a.body != want {
				t.Fatalf("status %d\n got %q\nwant %q", a.status, a.body, want)
			}
		})
		t.Run(fmt.Sprintf("whole, feature=%v", feature), func(t *testing.T) {
			fullOllama(t)
			engine, _ := busyEngine(t, "")
			g := drainGate(feature)
			url := serve(t, g, inferenceOn(t, engine))
			out := sendInBackground(markedCall(t, url+chatPath, wholeBody))
			waitQueued(t)
			stop(g)
			a := waitAnswer(t, out)
			code, after := stopdrain.Code, "3"
			if !feature {
				code, after = "backend_busy", "5"
			}
			if a.status != http.StatusServiceUnavailable || a.retryAfter != after || errorCode(t, a.body) != code {
				t.Fatalf("%+v", a)
			}
			if !feature && !strings.Contains(a.body, wentAway) {
				t.Fatalf("without the feature: %q", a.body)
			}
		})
	}
}

// Admitted, the engine silent for so long that the early headers went out.
func TestACallCutAfterEarlyHeadersIsNodeRestartingInItsStream(t *testing.T) {
	for _, feature := range []bool{true, false} {
		t.Run(fmt.Sprintf("feature=%v", feature), func(t *testing.T) {
			occupancy.Reset()
			t.Cleanup(occupancy.Reset)
			engine, accepted := busyEngine(t, "")
			g := drainGate(feature)
			s := &Server{}
			url := serve(t, g, func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				adm := admitWith(w, r, "ollama", true, 5*time.Second, time.Minute, 10*time.Millisecond)
				if adm == nil {
					return
				}
				defer adm.done()
				s.proxyOllamaChat(adm.w, r, body, engine, "http", 5*time.Second)
			})
			// Answered once the early headers are out.
			resp, err := http.DefaultClient.Do(markedCall(t, url+chatPath, streamBody))
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			waitAccepted(t, accepted)
			stop(g)
			b, err := io.ReadAll(resp.Body)
			if err != nil || resp.StatusCode != http.StatusOK {
				t.Fatalf("status %d: %v", resp.StatusCode, err)
			}
			body := string(b)
			if feature {
				if body != restartingFrame+doneFrame {
					t.Fatalf("got %q", body)
				}
				return
			}
			if !strings.Contains(body, `"code":"backend_error"`) || !strings.Contains(body, `"status":502`) ||
				strings.Contains(body, stopdrain.Code) || strings.Contains(body, "retry_after") {
				t.Fatalf("without the feature: %q", body)
			}
		})
	}
}

// Tokens flowing: the event follows the relayed frames, and there is still no
// closing frame, since the answer is not whole.
func TestAnOllamaStreamCutMidAnswerEndsWithNodeRestartingAndNoDone(t *testing.T) {
	for _, feature := range []bool{true, false} {
		t.Run(fmt.Sprintf("feature=%v", feature), func(t *testing.T) {
			occupancy.Reset()
			t.Cleanup(occupancy.Reset)
			engine, _ := busyEngine(t, `{"model":"m","message":{"role":"assistant","content":"first"},"done":false}`)
			g := drainGate(feature)
			url := serve(t, g, inferenceOn(t, engine))
			resp, err := http.DefaultClient.Do(markedCall(t, url+chatPath, streamBody))
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			rd := bufio.NewReader(resp.Body)
			for line := ""; !strings.Contains(line, `"content":"first"`); {
				if line, err = rd.ReadString('\n'); err != nil {
					t.Fatalf("the first frame never came: %v", err)
				}
			}
			stop(g)
			rest, err := readAllLines(rd)
			if err != io.EOF {
				t.Fatal(err)
			}
			want := "\n" // the rest of the first frame
			if feature {
				want += restartingFrame
			}
			if rest != want {
				t.Fatalf("after the cut:\n got %q\nwant %q", rest, want)
			}
		})
	}
}

// A caller that really went away is said to have, whatever the controller
// reads and even when the agent stops right after.
func TestACallerThatWentAwayWhileQueuedIsStillSaidToHave(t *testing.T) {
	fullOllama(t)
	engine, _ := busyEngine(t, "")
	g := drainGate(true)
	h := g.Wrap(inferenceOn(t, engine))
	ctx, leave := context.WithCancel(context.Background())
	defer leave()
	rec := httptest.NewRecorder()
	req := markedCall(t, chatPath, wholeBody).WithContext(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.ServeHTTP(rec, req)
	}()
	waitQueued(t)
	leave()
	stop(g)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the call was not answered")
	}
	if rec.Code != http.StatusServiceUnavailable || errorCode(t, rec.Body.String()) != "backend_busy" ||
		!strings.Contains(rec.Body.String(), "the caller went away while waiting for a slot on ollama") {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
}
