// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package mcpsrv

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/noomesh/noomesh/node-agent-go/internal/config"
)

// toolServer completes the handshake and hands each tools/call to `call`.
func toolServer(t *testing.T, call http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpcRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		switch {
		case req.ID == nil:
			w.WriteHeader(http.StatusAccepted)
		case req.Method == "tools/call":
			call(w, r)
		default:
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{}}`, *req.ID)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

type toolCaller interface {
	CallTool(ctx context.Context, name string, args json.RawMessage) (json.RawMessage, error)
}

func callFor(t *testing.T, c toolCaller, d time.Duration) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	_, err := c.CallTool(ctx, "render", nil)
	if err == nil {
		t.Fatal("the call must fail")
	}
	return err
}

// dialing is a client that opens a connection per request, and only to an
// address `allowed` takes.
func dialing(allowed func(addr string) bool) *http.Client {
	return &http.Client{Transport: &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if !allowed(addr) {
				return nil, errors.New("connection refused")
			}
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		},
	}}
}

// The server had the call and answered it with a redirect to an address with
// no connection: the tool may have run.
func TestAFailedConnectionAfterARedirectMayHaveRun(t *testing.T) {
	for _, status := range []int{302, 303, 307, 308} {
		var calls atomic.Int32
		srv := toolServer(t, func(w http.ResponseWriter, _ *http.Request) {
			calls.Add(1)
			w.Header().Set("Location", "http://192.0.2.1:9/result")
			w.WriteHeader(status)
		})
		c := newHTTPClient(srv.URL, nil, dialing(func(addr string) bool { return addr != "192.0.2.1:9" }))
		err := callFor(t, c, 10*time.Second)
		c.Close()
		if !strings.Contains(err.Error(), "connection refused") {
			t.Fatalf("%d: %v: want the failed connection of the second address", status, err)
		}
		if NotStarted(err) || calls.Load() != 1 {
			t.Errorf("%d: %v: not started = %v after %d call(s)", status, err, NotStarted(err), calls.Load())
		}
	}
}

// A redirect is still followed, and only so far.
func TestABridgedServersRedirectIsFollowed(t *testing.T) {
	srv := toolServer(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":2,"result":{"ok":true}}`)
	})
	front := httptest.NewServer(http.RedirectHandler(srv.URL+"/mcp/", http.StatusTemporaryRedirect))
	defer front.Close()
	c := newHTTPClient(front.URL+"/mcp", nil, nil)
	defer c.Close()
	if res, err := c.CallTool(context.Background(), "render", nil); err != nil || string(res) != `{"ok":true}` {
		t.Fatalf("%s %v", res, err)
	}
	loop := httptest.NewServer(http.RedirectHandler("/", http.StatusTemporaryRedirect))
	defer loop.Close()
	l := newHTTPClient(loop.URL, nil, nil)
	defer l.Close()
	if err := callFor(t, l, 10*time.Second); !strings.Contains(err.Error(), "stopped after 10 redirects") {
		t.Fatal(err)
	}
}

// A server that no longer holds the session refuses the call: that call is
// not repeated and may have run; the next one starts a new session.
func TestARefusedSessionIsStartedAgainByTheNextCall(t *testing.T) {
	for _, refusal := range []int{http.StatusNotFound, http.StatusBadRequest} {
		var session, handshakes, posts, ran atomic.Int32
		session.Store(1)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req rpcRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			held, sid := fmt.Sprintf("s%d", session.Load()), r.Header.Get("Mcp-Session-Id")
			if req.Method == "initialize" {
				handshakes.Add(1)
				if sid != "" {
					t.Errorf("a handshake names session %q", sid)
				}
				w.Header().Set("Mcp-Session-Id", held)
			} else if sid != held {
				if req.Method == "tools/call" {
					posts.Add(1)
				}
				w.WriteHeader(refusal)
				return
			}
			switch {
			case req.ID == nil:
				w.WriteHeader(http.StatusAccepted)
				return
			case req.Method == "tools/call":
				posts.Add(1)
				ran.Add(1)
			}
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{}}`, *req.ID)
		}))
		c := newHTTPClient(srv.URL, nil, nil)
		if _, err := c.CallTool(context.Background(), "render", nil); err != nil {
			t.Fatal(err)
		}
		session.Store(2) // the server restarted
		if err := callFor(t, c, 10*time.Second); NotStarted(err) {
			t.Errorf("%d: %v: the status alone does not say the tool did not run", refusal, err)
		}
		if posts.Load() != 2 {
			t.Errorf("%d: the refused call was sent %d times", refusal, posts.Load()-1)
		}
		if _, err := c.CallTool(context.Background(), "render", nil); err != nil {
			t.Errorf("%d: the next call starts a new session: %v", refusal, err)
		}
		if handshakes.Load() != 2 || ran.Load() != 2 {
			t.Errorf("%d: %d handshakes, %d runs", refusal, handshakes.Load(), ran.Load())
		}
		// A late refusal of the old session leaves the new one alone.
		c.endSession("s1")
		if !c.initOK.Load() {
			t.Errorf("%d: the current session was dropped", refusal)
		}
		// A handshake made while a session is held still names none.
		c.initOK.Store(false)
		if err := c.Initialize(context.Background()); err != nil {
			t.Error(err)
		}
		c.Close()
		srv.Close()
	}
}

func TestACallThatNeverReachedTheServerSaysSo(t *testing.T) {
	t.Run("handshake refused", func(t *testing.T) {
		srv := httptest.NewServer(http.NotFoundHandler())
		defer srv.Close()
		c := newHTTPClient(srv.URL, nil, nil)
		defer c.Close()
		if err := callFor(t, c, 10*time.Second); !NotStarted(err) {
			t.Errorf("%v: the tool was never asked for", err)
		}
	})
	t.Run("no connection after the handshake", func(t *testing.T) {
		srv := toolServer(t, func(http.ResponseWriter, *http.Request) { t.Error("the call reached the server") })
		var gone atomic.Bool
		c := newHTTPClient(srv.URL, nil, dialing(func(string) bool { return !gone.Load() }))
		defer c.Close()
		if err := c.Initialize(context.Background()); err != nil {
			t.Fatal(err)
		}
		gone.Store(true)
		if err := callFor(t, c, 10*time.Second); !NotStarted(err) {
			t.Errorf("%v: no connection, so nothing was sent", err)
		}
	})
	t.Run("not placed", func(t *testing.T) {
		if _, err := New(nil, nil, nil).Call(context.Background(), "srv_a", "render", nil); !NotStarted(err) {
			t.Errorf("%v: this node does not have the server", err)
		}
	})
	t.Run("not running", func(t *testing.T) {
		t.Setenv(LocalStdioFileEnv, filepath.Join(t.TempDir(), "absent.json"))
		s := New(&config.Config{}, nil, nil)
		defer s.Close()
		s.Apply(context.Background(), []Placement{{ID: "srv_a", Transport: "streamable_http", Spec: json.RawMessage(`{"url":"not a url"}`)}})
		_, err := s.Call(context.Background(), "srv_a", "render", nil)
		if err == nil || !strings.Contains(err.Error(), "is not running") || !NotStarted(err) {
			t.Errorf("%v: the server is not running here", err)
		}
	})
	t.Run("stream closed during the handshake", func(t *testing.T) {
		r, w := io.Pipe()
		w.Close()
		if err := callFor(t, newPipeClient(r, io.Discard), 10*time.Second); !NotStarted(err) {
			t.Errorf("%v: the tool was never asked for", err)
		}
	})
	t.Run("stream closed before the call", func(t *testing.T) {
		r, w := io.Pipe()
		c := newPipeClient(r, io.Discard)
		c.initOK.Store(true)
		w.Close()
		<-c.done
		if err := callFor(t, c, 10*time.Second); !NotStarted(err) {
			t.Errorf("%v: the server had ended", err)
		}
	})
}

func TestACallThatMayHaveRunIsNeverSaidNotToHaveStarted(t *testing.T) {
	for name, call := range map[string]http.HandlerFunc{
		"deadline":        func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() },
		"connection lost": func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) },
		"server error":    func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) },
		"rpc error": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":2,"error":{"code":-32000,"message":"render failed"}}`)
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := newHTTPClient(toolServer(t, call).URL, nil, nil)
			defer c.Close()
			if err := callFor(t, c, time.Second); NotStarted(err) {
				t.Errorf("%v: the server had the request", err)
			}
		})
	}
	t.Run("stream closed mid-call", func(t *testing.T) {
		fromServer, serverOut := io.Pipe()
		serverIn, toServer := io.Pipe()
		c := newPipeClient(fromServer, toServer)
		c.initOK.Store(true)
		go func() {
			_, _ = bufio.NewReader(serverIn).ReadString('\n')
			serverOut.Close()
		}()
		if err := callFor(t, c, 10*time.Second); NotStarted(err) {
			t.Errorf("%v: the server had the request", err)
		}
	})
}
