// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package api

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/noomesh/noomesh/node-agent-go/internal/config"
)

// decisionWire is one exchange in full; the gateway's tests read the same file.
type decisionWire struct {
	GatewayRequest json.RawMessage `json:"gateway_request"`
	EngineRequest  json.RawMessage `json:"engine_request"`
	EngineReply    json.RawMessage `json:"engine_reply"`
	AgentReply     json.RawMessage `json:"agent_reply"`
}

func readDecisionWire(t *testing.T) decisionWire {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "tests", "fixtures", "decision_wire.json"))
	if err != nil {
		t.Fatal(err)
	}
	var w decisionWire
	if err := json.Unmarshal(b, &w); err != nil {
		t.Fatal(err)
	}
	return w
}

func wantSameJSON(t *testing.T, what string, got, want []byte) {
	t.Helper()
	var g, w any
	if err := json.Unmarshal(got, &g); err != nil {
		t.Fatalf("%s is not JSON: %v: %s", what, err, got)
	}
	if err := json.Unmarshal(want, &w); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(g, w) {
		t.Fatalf("%s:\n got %s\nwant %s", what, got, want)
	}
}

// stubDecider answers every request with this status and body, and keeps what
// it was sent.
type stubDecider struct {
	path, contentType string
	body              []byte
	asked             int
}

func startDecider(t *testing.T, status int, header http.Header, reply string) (*Server, *stubDecider) {
	t.Helper()
	d := &stubDecider{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d.asked++
		d.path, d.contentType = r.URL.Path, r.Header.Get("Content-Type")
		d.body, _ = io.ReadAll(r.Body)
		for k, v := range header {
			w.Header()[k] = v
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, reply)
	}))
	t.Cleanup(srv.Close)
	return &Server{cfg: &config.Config{}, deciderDoor: srv.URL}, d
}

func postDecision(s *Server, body string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	s.handleDecisionProxy(rec, httptest.NewRequest(http.MethodPost, "/decide", strings.NewReader(body)))
	return rec
}

// The gateway's request reaches the decider as its one choice question, and
// its answer comes back as the gateway reads it.
func TestADecisionIsTranslatedBothWays(t *testing.T) {
	wire := readDecisionWire(t)
	s, d := startDecider(t, http.StatusOK, nil, string(wire.EngineReply))
	rec := postDecision(s, string(wire.GatewayRequest))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	if d.path != "/v1/systemone" || d.contentType != "application/json" {
		t.Fatalf("asked %q with %q", d.path, d.contentType)
	}
	wantSameJSON(t, "the decider's request", d.body, wire.EngineRequest)
	wantSameJSON(t, "the gateway's reply", rec.Body.Bytes(), wire.AgentReply)
}

// The decider reads the options in the caller's order, which is not the
// alphabet's.
func TestTheOptionsKeepTheCallersOrder(t *testing.T) {
	wire := readDecisionWire(t)
	in, err := parseDecision(wire.GatewayRequest)
	if err != nil {
		t.Fatal(err)
	}
	sent, err := buildDecisionRequest(in)
	if err != nil {
		t.Fatal(err)
	}
	last := -1
	for _, key := range []string{`"question":"`, `"feature":"`, `"account":null`} {
		at := bytes.Index(sent, []byte(key))
		if at <= last {
			t.Fatalf("%s is at %d, after %d: %s", key, at, last, sent)
		}
		last = at
	}
}

// The gateway judges the choice: one that is not listed is passed on as it is,
// with the listed options' probabilities alone, and never replaced.
func TestAnUnlistedChoiceIsPassedOnAsItIs(t *testing.T) {
	wire := readDecisionWire(t)
	s, _ := startDecider(t, http.StatusOK, nil,
		`{"answers":{"decision":{"type":"choice","choice":"other","probabilities":{"other":0.7,"question":0.2,"feature":0.1}}},"usage":{}}`)
	rec := postDecision(s, string(wire.GatewayRequest))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	wantSameJSON(t, "the reply", rec.Body.Bytes(), []byte(`{"choice":"other","probabilities":[{"id":"question","p":0.2},{"id":"feature","p":0.1}]}`))
}

// A refusal keeps the status the gateway acts on, and what the decider said is
// in neither the answer nor the log.
func TestADeciderRefusalKeepsItsStatusAndNotItsWords(t *testing.T) {
	const marker = "zq-marker-7731"
	var logged bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	body := `{"model":"rh-decider-model","text":"` + marker + `","rule":"` + marker + `","options":[{"id":"` + marker + `"},{"id":"other"}]}`
	wait := http.Header{"Retry-After": {"7"}}
	for _, c := range []struct {
		status int
		want   int
		retry  string
	}{
		{http.StatusBadRequest, http.StatusBadRequest, ""},
		{http.StatusRequestEntityTooLarge, http.StatusRequestEntityTooLarge, ""},
		{http.StatusTooManyRequests, http.StatusTooManyRequests, "7"},
		{http.StatusServiceUnavailable, http.StatusServiceUnavailable, "7"},
		{http.StatusUnauthorized, http.StatusBadGateway, ""},
		{http.StatusNotFound, http.StatusBadGateway, ""},
		{http.StatusInternalServerError, http.StatusBadGateway, ""},
		{http.StatusGatewayTimeout, http.StatusBadGateway, ""},
	} {
		s, _ := startDecider(t, c.status, wait, `{"error":"`+marker+`"}`)
		rec := postDecision(s, body)
		if rec.Code != c.want || rec.Header().Get("Retry-After") != c.retry {
			t.Errorf("%d: answered %d, Retry-After %q; want %d, %q", c.status, rec.Code, rec.Header().Get("Retry-After"), c.want, c.retry)
		}
		if strings.Contains(rec.Body.String(), marker) {
			t.Errorf("%d: the answer repeats the text: %s", c.status, rec.Body)
		}
	}
	// An answer that cannot be read is refused the same way.
	for _, reply := range []string{marker, `{"answers":{"` + marker + `":{}}}`, `{"answers":{"decision":{"choice":"` + strings.Repeat(marker, maxDecisionReply/len(marker)+1) + `"}}}`} {
		s, _ := startDecider(t, http.StatusOK, nil, reply)
		rec := postDecision(s, body)
		if rec.Code != http.StatusBadGateway || strings.Contains(rec.Body.String(), marker) {
			t.Errorf("an unreadable answer gave %d: %.200s", rec.Code, rec.Body.String())
		}
	}
	if !strings.Contains(logged.String(), "the decider refused a decision") {
		t.Fatalf("the refusals were not logged: %s", logged.String())
	}
	if strings.Contains(logged.String(), marker) {
		t.Fatalf("a log line repeats the text: %s", logged.String())
	}
}

// A body that is no decision is turned down before the decider is asked, in
// words that do not quote it.
func TestABadDecisionBodyAsksNoDecider(t *testing.T) {
	const two = `"options":[{"id":"a"},{"id":"b"}]`
	s, d := startDecider(t, http.StatusOK, nil, `{}`)
	for name, c := range map[string]struct {
		body string
		want int
	}{
		"not JSON":     {"zq-marker-7731", http.StatusBadRequest},
		"wrong type":   {`{"model":["zq-marker-7731"]}`, http.StatusBadRequest},
		"no model":     {`{"text":"t","rule":"r",` + two + `}`, http.StatusBadRequest},
		"no text":      {`{"model":"m","rule":"r",` + two + `}`, http.StatusBadRequest},
		"no rule":      {`{"model":"m","text":"t",` + two + `}`, http.StatusBadRequest},
		"one option":   {`{"model":"m","text":"t","rule":"r","options":[{"id":"a"}]}`, http.StatusBadRequest},
		"an id twice":  {`{"model":"m","text":"t","rule":"r","options":[{"id":"a"},{"id":"a"}]}`, http.StatusBadRequest},
		"an id absent": {`{"model":"m","text":"t","rule":"r","options":[{"id":"a"},{}]}`, http.StatusBadRequest},
		"too large":    {`{"model":"m","text":"` + strings.Repeat("x", maxDecisionBody) + `","rule":"r",` + two + `}`, http.StatusRequestEntityTooLarge},
	} {
		rec := postDecision(s, c.body)
		if rec.Code != c.want || strings.Contains(rec.Body.String(), "zq-marker") {
			t.Errorf("%s: %d %.200s, want %d", name, rec.Code, rec.Body.String(), c.want)
		}
	}
	if d.asked != 0 {
		t.Fatalf("the decider was asked %d times", d.asked)
	}
}

// Without a decider's door on the node the answer is a 503 that says so; a
// container without the door is not dialled. With one, the door is dialled
// by its name.
func TestTheDeciderIsDialledThroughItsDoorOnly(t *testing.T) {
	wire := readDecisionWire(t)
	bare := &Server{cfg: &config.Config{}, docker: embedDockerWithContainer(t, "noo-decider")}
	for name, s := range map[string]*Server{"no docker": {cfg: &config.Config{}}, "no door": bare} {
		rec := postDecision(s, string(wire.GatewayRequest))
		if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "no_local_decider") {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
	s := &Server{cfg: &config.Config{}, docker: embedDockerWithContainer(t, "noo-stunnel-decider")}
	if got := s.localDeciderDoor(t.Context()); got != "https://noo-stunnel-decider:443" {
		t.Fatalf("the door is %q", got)
	}
}
