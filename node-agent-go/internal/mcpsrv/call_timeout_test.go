// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package mcpsrv

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// slowServer answers the handshake at once and a tools/call after `delay`.
// With `stream`, the call's reply is an event stream whose progress frame
// leaves at once and whose result follows after `delay`.
func slowServer(t *testing.T, delay time.Duration, stream bool) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpcRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.ID == nil {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		body := `{"jsonrpc":"2.0","id":` + itoa(*req.ID) + `,"result":{"ok":true}}`
		if req.Method != "tools/call" {
			_, _ = w.Write([]byte(body))
			return
		}
		if stream {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n\n"))
			w.(http.Flusher).Flush()
			body = "data: " + body + "\n\n"
		}
		select {
		case <-time.After(delay):
			_, _ = w.Write([]byte(body))
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// A tool may run longer than both the shared client's total timeout and the
// setup bound: only the call's own context ends it, for a plain reply and for
// an event stream. The shared client keeps its timeout for its other users.
func TestAToolCallIsBoundedByItsOwnDeadline(t *testing.T) {
	for name, stream := range map[string]bool{"json": false, "event stream": true} {
		t.Run(name, func(t *testing.T) {
			srv := slowServer(t, time.Second, stream)
			shared := &http.Client{Timeout: 300 * time.Millisecond}
			c := newHTTPClientWithSetup(srv.URL, nil, shared, 300*time.Millisecond)
			defer c.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			res, err := c.CallTool(ctx, "render", nil)
			if err != nil {
				t.Fatalf("a call inside its own deadline must succeed: %v", err)
			}
			if string(res) != `{"ok":true}` {
				t.Fatalf("result = %s", res)
			}
			if shared.Timeout != 300*time.Millisecond || shared.Transport != nil {
				t.Fatalf("the shared client must not change: %+v", shared)
			}
		})
	}
}

// failsFast runs a tool call that has 20 s and requires it to end long before
// that, with an error containing `want`.
func failsFast(t *testing.T, c *httpClient, want string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	started := time.Now()
	_, err := c.CallTool(ctx, "render", nil)
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("err = %v, want it to contain %q", err, want)
	}
	if took := time.Since(started); took > 10*time.Second {
		t.Fatalf("took %s of the call's 20s", took)
	}
}

// The listener is never accepted from, so a connection opens in the kernel's
// queue and no byte is ever answered.
func TestAServerThatNeverAcceptsFailsAtTheHandshake(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c := newHTTPClientWithSetup("http://"+ln.Addr().String()+"/mcp", nil, nil, 200*time.Millisecond)
	defer c.Close()
	failsFast(t, c, "the server did not answer initialize within 200ms")
}

// A server whose handshake is already done and whose host then stops taking
// connections: the next call fails at the connection bound.
func TestAHostThatStopsConnectingFailsAtTheConnection(t *testing.T) {
	srv := slowServer(t, 0, false)
	var gone atomic.Bool
	tr := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if gone.Load() {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		},
	}
	c := newHTTPClientWithSetup(srv.URL, nil, &http.Client{Transport: tr}, 500*time.Millisecond)
	defer c.Close()
	if _, err := c.CallTool(context.Background(), "render", nil); err != nil {
		t.Fatalf("the server is up: %v", err)
	}
	gone.Store(true)
	failsFast(t, c, "within 500ms")
}
