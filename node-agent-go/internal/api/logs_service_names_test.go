// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/noomesh/noomesh/node-agent-go/internal/ctrlrpc"
	dockerpkg "github.com/noomesh/noomesh/node-agent-go/internal/docker"
	"github.com/noomesh/noomesh/node-agent-go/internal/hostd"
	"github.com/noomesh/noomesh/node-agent-go/internal/logring"
)

// serverWithNoContainers is a node whose Docker answers and holds no
// container by any name. asked counts the container calls Docker received.
func serverWithNoContainers(t *testing.T) (s *Server, asked *atomic.Int32) {
	t.Helper()
	asked = &atomic.Int32{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/_ping") {
			w.Header().Set("API-Version", "1.45")
			_, _ = w.Write([]byte("OK"))
			return
		}
		asked.Add(1)
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"message":"No such container"}`))
	}))
	t.Cleanup(srv.Close)
	t.Setenv("DOCKER_HOST", "tcp://"+strings.TrimPrefix(srv.URL, "http://"))
	dc, err := dockerpkg.NewClient(http.DefaultClient, "http", "test", false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dc.Close() })
	return &Server{docker: dc}, asked
}

func useOwnLog(t *testing.T, lines ...string) {
	t.Helper()
	before := OwnLog
	OwnLog = logring.New(10)
	t.Cleanup(func() { OwnLog = before })
	for _, l := range lines {
		OwnLog.Add(l)
	}
}

func readLog(t *testing.T, s *Server, name string) (int, map[string]any) {
	t.Helper()
	m := http.NewServeMux()
	m.HandleFunc("GET /logs/{container}", s.handleContainerLogs)
	return call(t, m, "GET", "/logs/"+name+"?tail=1", "")
}

// `noo cluster logs <node> agent` asks for noo-agent; it reads the same log
// as `noo cluster logs <node>`, and Docker has no part in it.
func TestTheAgentServiceNameReadsTheAgentsOwnLog(t *testing.T) {
	s, asked := serverWithNoContainers(t)
	useOwnLog(t, "older line", "newest line")
	for _, name := range []string{"noo-agent", "noo-node-agent"} {
		code, out := readLog(t, s, name)
		if code != http.StatusOK {
			t.Fatalf("%s: status %d, want 200: %v", name, code, out)
		}
		if logs, _ := out["logs"].([]any); len(logs) != 1 || logs[0] != "newest line" {
			t.Fatalf("%s: logs = %v", name, out["logs"])
		}
	}
	// The controller's other way in: the same call over the control bus.
	res := s.RPCDo(t.Context(), ctrlrpc.Call{Op: "logs", Arg: "noo-agent", Query: "tail=1"})
	if res.Status != http.StatusOK || !strings.Contains(string(res.Body), "newest line") {
		t.Fatalf("over the bus: %d %s", res.Status, res.Body)
	}
	if n := asked.Load(); n != 0 {
		t.Fatalf("Docker was asked %d time(s) for a host service", n)
	}
}

// With nothing in memory the platform's capture is next; when that cannot be
// read either, the answer is a 503 that names what is missing.
func TestTheAgentServiceNameSaysWhyWhenItsLogCannotBeRead(t *testing.T) {
	if hb, err := hostd.ReadHeartbeat(hostd.WorkerSpoolDir); err == nil && !hb.Stale(time.Now().UTC()) {
		t.Skip("a live hostd is running on this machine; the absent-helper case cannot be exercised here")
	}
	s, asked := serverWithNoContainers(t)
	useOwnLog(t)
	code, out := readLog(t, s, "noo-agent")
	want := "noo-hostd"
	if runtime.GOOS == "darwin" {
		want = "noo-node-agent on darwin"
	}
	if detail, _ := out["detail"].(string); code != http.StatusServiceUnavailable || !strings.Contains(detail, want) {
		t.Fatalf("got %d %v, want 503 naming %q", code, out, want)
	}
	if n := asked.Load(); n != 0 {
		t.Fatalf("Docker was asked %d time(s) for a host service", n)
	}
}

// A name that is neither a host service nor a container is a refusal that
// names it and what can be read here, with a status the gateway passes on
// from the bus as the node's answer.
func TestAnAbsentContainerIsANamedRefusal(t *testing.T) {
	s, _ := serverWithNoContainers(t)
	code, out := readLog(t, s, "noo-ollama")
	if code != http.StatusConflict || out["error"] != "no_container" {
		t.Fatalf("got %d %v, want 409 no_container", code, out)
	}
	detail, _ := out["detail"].(string)
	for _, want := range []string{"noo-ollama", "noo-harness", "noo-node-agent"} {
		if !strings.Contains(detail, want) {
			t.Errorf("detail does not name %s: %q", want, detail)
		}
	}
}

// Any other Docker failure stays an error that carries Docker's own reason.
func TestADockerFailureIsNotReportedAsAnAbsentContainer(t *testing.T) {
	s := &Server{docker: listFailingDocker(t)}
	code, out := readLog(t, s, "noo-ollama")
	b, _ := json.Marshal(out)
	if code != http.StatusInternalServerError || !strings.Contains(string(b), "daemon busy") {
		t.Fatalf("got %d %s", code, b)
	}
}
