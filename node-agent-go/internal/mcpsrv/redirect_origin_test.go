// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package mcpsrv

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/noomesh/noomesh/node-agent-go/internal/config"
)

var redirectStatuses = []int{301, 302, 303, 307, 308}

// originServer is a bridged server registered as https://example.com/mcp. A
// test client reaches it at example.com:443, and `elsewhere`, a second
// listener, at every other address.
type originServer struct {
	client    *http.Client
	elsewhere atomic.Int32 // connections the second listener took
	mu        sync.Mutex
	seen      []*http.Request // the requests this server had, bodies read
	bodies    []string
}

func newOriginServer(t *testing.T, answer http.HandlerFunc) *originServer {
	t.Helper()
	o := &originServer{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		o.mu.Lock()
		o.seen, o.bodies = append(o.seen, r), append(o.bodies, string(b))
		o.mu.Unlock()
		r.Body = io.NopCloser(strings.NewReader(string(b)))
		answer(w, r)
	}))
	t.Cleanup(srv.Close)
	other := httptest.NewUnstartedServer(http.NotFoundHandler())
	other.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			o.elsewhere.Add(1)
		}
	}
	other.Start()
	t.Cleanup(other.Close)
	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		to := other.Listener.Addr().String()
		if strings.EqualFold(addr, "example.com:443") {
			to = srv.Listener.Addr().String()
		}
		var d net.Dialer
		return d.DialContext(ctx, network, to)
	}
	o.client = &http.Client{Transport: tr}
	return o
}

func rpcOK(w http.ResponseWriter, r *http.Request) {
	var req rpcRequest
	_ = json.NewDecoder(r.Body).Decode(&req)
	if req.ID == nil {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"tools":[]}}`, *req.ID)
}

// A redirect to any other scheme, host or port is an error that names the
// other origin, and nothing connects to it: for the handshake, the tool list
// and a tool call, whatever the redirect's status.
func TestABridgedCallFollowsNoRedirectToAnotherOrigin(t *testing.T) {
	for name, c := range map[string]struct{ location, origin string }{
		"another host":              {"https://other.example/x?key=k", "https://other.example"},
		"a subdomain":               {"https://a.example.com/x?key=k", "https://a.example.com"},
		"a scheme-relative address": {"//other.example/x?key=k", "https://other.example"},
		"the host as a user name":   {"https://example.com:pw@other.example/x?key=k", "https://other.example"},
		"another port":              {"https://example.com:8443/x?key=k", "https://example.com:8443"},
		"https to http":             {"http://example.com/x?key=k", "http://example.com"},
		"https to http, same port":  {"http://example.com:443/x?key=k", "http://example.com:443"},
		"no host":                   {"https:///x?key=k", ""},
		"no slashes":                {"https:other.example/x?key=k", ""},
		"not an http address":       {"mailto:a@b/x?key=k", ""},
		"another protocol":          {"ftp://example.com/x?key=k", ""},
	} {
		for _, status := range redirectStatuses {
			for method, call := range map[string]struct {
				ready, started bool
				do             func(context.Context, *httpClient) error
			}{
				"initialize": {false, false, func(ctx context.Context, c *httpClient) error { _, err := c.CallTool(ctx, "render", nil); return err }},
				"tools/list": {true, true, func(ctx context.Context, c *httpClient) error { _, err := c.ListTools(ctx); return err }},
				"tools/call": {true, true, func(ctx context.Context, c *httpClient) error { _, err := c.CallTool(ctx, "render", nil); return err }},
			} {
				t.Run(fmt.Sprintf("%s/%d/%s", name, status, method), func(t *testing.T) {
					o := newOriginServer(t, func(w http.ResponseWriter, _ *http.Request) {
						w.Header().Set("Location", c.location)
						w.WriteHeader(status)
					})
					hc := newHTTPClient("https://example.com/mcp", map[string]string{"X-Api-Key": "k1"}, o.client)
					defer hc.Close()
					hc.initOK.Store(call.ready)
					ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
					defer cancel()
					err := call.do(ctx, hc)
					// The gateway takes the quoted origin out for a tool's
					// caller, so its form is part of the contract.
					want := "redirect_to_other_origin: the server answered with a redirect to another address, which is outside the registered one, so it was not followed"
					if c.origin != "" {
						want = strings.Replace(want, " address,", ` address "`+c.origin+`",`, 1)
					}
					if method == "initialize" {
						want = "initialize: " + want
					}
					if err == nil || err.Error() != want {
						t.Fatalf("err = %v\nwant  %s", err, want)
					}
					for _, part := range []string{"/x", "key=k", "pw@"} {
						if strings.Contains(err.Error(), part) {
							t.Errorf("%v: names more than the origin", err)
						}
					}
					if n := o.elsewhere.Load(); n != 0 {
						t.Errorf("%d connection(s) to the other origin", n)
					}
					if len(o.seen) != 1 {
						t.Errorf("the server had %d requests, want 1", len(o.seen))
					}
					// The server had the request, so a tool call may have run;
					// a failed handshake never asked for the tool.
					if NotStarted(err) == call.started {
						t.Errorf("%v: NotStarted = %v", err, NotStarted(err))
					}
				})
			}
		}
	}
}

// Two listeners on one machine differ by port, and by name.
func TestABridgedCallFollowsNoRedirectToAnotherListener(t *testing.T) {
	var requests atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests.Add(1) }))
	defer other.Close()
	for _, to := range []string{other.URL, strings.Replace(other.URL, "127.0.0.1", "localhost", 1)} {
		for _, status := range redirectStatuses {
			srv := httptest.NewServer(http.RedirectHandler(to+"/x", status))
			c := newHTTPClient(srv.URL, map[string]string{"X-Api-Key": "k1"}, nil)
			c.initOK.Store(true)
			err := callFor(t, c, 10*time.Second)
			if !strings.Contains(err.Error(), RedirectToOtherOrigin) || !strings.Contains(err.Error(), to) || requests.Load() != 0 {
				t.Errorf("%d to %s: %v, %d request(s) there", status, to, err, requests.Load())
			}
			c.Close()
			srv.Close()
		}
	}
}

// Within the origin a redirect is followed, with the call, the
// registered headers and the caller assertion.
func TestABridgedCallFollowsARedirectWithinItsOrigin(t *testing.T) {
	for _, base := range []string{"https://example.com/mcp", "https://user:pw@example.com/mcp"} {
		for _, location := range []string{"/mcp/", "https://example.com/mcp/", "https://example.com:443/mcp/", "https://EXAMPLE.com/mcp/"} {
			for _, status := range []int{307, 308} {
				o := newOriginServer(t, func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path != "/mcp/" {
						w.Header().Set("Location", location)
						w.WriteHeader(status)
						return
					}
					rpcOK(w, r)
				})
				c := newHTTPClient(base, map[string]string{"X-Api-Key": "k1"}, o.client)
				ctx := WithCallerAssertion(context.Background(), "aa.bb.cc")
				if _, err := c.CallTool(ctx, "render", json.RawMessage(`{"a":1}`)); err != nil {
					t.Fatalf("%s %s %d: %v", base, location, status, err)
				}
				c.Close()
				last, body := o.seen[len(o.seen)-1], o.bodies[len(o.bodies)-1]
				if last.Method != http.MethodPost || last.URL.Path != "/mcp/" || !strings.Contains(body, `"tools/call"`) {
					t.Errorf("%s %s %d: the call did not arrive: %s %s %s", base, location, status, last.Method, last.URL, body)
				}
				if last.Header.Get("X-Api-Key") != "k1" || last.Header.Get(CallerAssertionHeader) != "aa.bb.cc" {
					t.Errorf("%s %s %d: headers %v", base, location, status, last.Header)
				}
				if o.elsewhere.Load() != 0 {
					t.Errorf("%s %s %d: a connection to another origin", base, location, status)
				}
			}
		}
	}
}

// Each hop is held to the registered origin, not only the first.
func TestARedirectChainMayNotLeaveTheOrigin(t *testing.T) {
	o := newOriginServer(t, func(w http.ResponseWriter, r *http.Request) {
		to := "/mcp/"
		if r.URL.Path == "/mcp/" {
			to = "https://other.example/x"
		}
		http.Redirect(w, r, to, http.StatusTemporaryRedirect)
	})
	c := newHTTPClient("https://example.com/mcp", nil, o.client)
	defer c.Close()
	c.initOK.Store(true)
	err := callFor(t, c, 10*time.Second)
	if !strings.Contains(err.Error(), RedirectToOtherOrigin) || o.elsewhere.Load() != 0 || len(o.seen) != 2 || NotStarted(err) {
		t.Fatalf("%v, %d requests here, %d connections elsewhere", err, len(o.seen), o.elsewhere.Load())
	}
}

// A server registered over http that answers with its https address.
func TestAnHTTPServerThatRedirectsToHTTPSIsRefusedByName(t *testing.T) {
	var dials []string
	srv := httptest.NewServer(http.RedirectHandler("https://example.com/mcp", http.StatusPermanentRedirect))
	defer srv.Close()
	c := newHTTPClient("http://example.com/mcp", nil, dialingTo(srv, &dials))
	defer c.Close()
	c.initOK.Store(true)
	err := callFor(t, c, 10*time.Second)
	want := `redirect_to_other_origin: the server answered with a redirect to another address "https://example.com", which is outside the registered one, so it was not followed`
	if err.Error() != want || len(dials) != 1 {
		t.Fatalf("%v, dials %v", err, dials)
	}
}

// dialingTo is a client whose every connection reaches srv, and that records
// the address each one was for.
func dialingTo(srv *httptest.Server, dials *[]string) *http.Client {
	return &http.Client{Transport: &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			*dials = append(*dials, addr)
			var d net.Dialer
			return d.DialContext(ctx, network, srv.Listener.Addr().String())
		},
	}}
}

// Host names that differ in a letter other than by ASCII case are different
// DNS names: nothing connects to the second.
func TestARedirectToANameThatOnlyCaseFoldsTheSameIsNotFollowed(t *testing.T) {
	for base, other := range map[string]string{"http://κοσμος.test": "http://κοσμοσ.test", "http://straße.test": "http://STRAẞE.test"} {
		srv := httptest.NewServer(http.RedirectHandler(other+"/n", http.StatusTemporaryRedirect))
		var dials []string
		c := newHTTPClient(base+"/mcp", nil, dialingTo(srv, &dials))
		c.initOK.Store(true)
		err := callFor(t, c, 10*time.Second)
		if !strings.Contains(err.Error(), RedirectToOtherOrigin) || len(dials) != 1 {
			t.Errorf("%s to %s: %v, dials %v", base, other, err, dials)
		}
		c.Close()
		srv.Close()
	}
}

// Only 307 and 308 keep the method and the body. After any other redirect the
// server would get a GET without the call, so none is sent.
func TestARedirectWithinTheOriginThatDropsTheRequestIsNotFollowed(t *testing.T) {
	for _, status := range redirectStatuses {
		for _, ready := range []bool{false, true} {
			o := newOriginServer(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/mcp/" {
					w.Header().Set("Location", "/mcp/")
					w.WriteHeader(status)
					return
				}
				rpcOK(w, r)
			})
			c := newHTTPClient("https://example.com/mcp", map[string]string{"X-Api-Key": "k1"}, o.client)
			c.initOK.Store(ready)
			_, err := c.CallTool(context.Background(), "render", nil)
			c.Close()
			for _, r := range o.seen {
				if r.Method != http.MethodPost {
					t.Errorf("%d: a %s was sent to %s", status, r.Method, r.URL)
				}
			}
			if status == 307 || status == 308 {
				if err != nil {
					t.Errorf("%d: %v", status, err)
				}
				continue
			}
			want := fmt.Sprintf("redirect_drops_request: the server answered with HTTP %d, a redirect that would drop the request, so it was not followed", status)
			if !ready {
				want = "initialize: " + want
			}
			if err == nil || err.Error() != want || len(o.seen) != 1 {
				t.Errorf("%d: err = %v after %d requests, want %s", status, err, len(o.seen), want)
			}
			if NotStarted(err) == ready {
				t.Errorf("%d: NotStarted = %v with the handshake done = %v", status, NotStarted(err), ready)
			}
		}
	}
}

// Whatever ends a call, its error, the agent's log and the server's status
// show no path, query or user name of the registered address or of a
// redirect's target.
func TestAFailedCallShowsNoPartOfAnAddressThatCanCarryAToken(t *testing.T) {
	redirect := func(status int, to string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", to)
			w.WriteHeader(status)
		}
	}
	for name, c := range map[string]struct {
		answer http.HandlerFunc // nil: no connection
		want   string
		start  bool // the call may have run
	}{
		"unreadable target": {redirect(307, "https://tuser:tpass word@evil.test/tpath?tok=tquery"), "redirect_unreadable: the server answered with a redirect to an address that is not a URL", true},
		"redirect loop":     {redirect(307, "/tpath?tok=tquery"), "too_many_redirects: the server answered with 10 redirects in a row", true},
		"other origin":      {redirect(307, "https://tuser:tpass@evil.test/tpath?tok=tquery"), `redirect_to_other_origin: the server answered with a redirect to another address "https://evil.test", which is outside the registered one, so it was not followed`, true},
		"dropped request":   {redirect(302, "/tpath?tok=tquery"), "redirect_drops_request: the server answered with HTTP 302, a redirect that would drop the request, so it was not followed", true},
		"connection lost":   {func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }, "EOF", true},
		"no connection":     {nil, "connection refused", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(LocalStdioFileEnv, filepath.Join(t.TempDir(), "absent.json"))
			var log bytes.Buffer
			old := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
			defer slog.SetDefault(old)
			client := dialing(func(string) bool { return false })
			if c.answer != nil {
				client = newOriginServer(t, c.answer).client
			}
			s := New(&config.Config{}, client, nil)
			defer s.Close()
			spec := json.RawMessage(`{"url":"https://ruser:rpass@example.com/rpath?key=rquery"}`)
			s.Apply(context.Background(), []Placement{{ID: "srv_a", Transport: "streamable_http", Spec: spec}})
			status := s.Statuses()[0].Error
			if status != "initialize: "+c.want {
				t.Errorf("status = %q", status)
			}
			s.live["srv_a"].client.(*httpClient).initOK.Store(true)
			_, err := s.Call(context.Background(), "srv_a", "render", nil)
			if err == nil || err.Error() != c.want || NotStarted(err) == c.start {
				t.Errorf("err = %v, NotStarted = %v", err, NotStarted(err))
			}
			if strings.HasPrefix(c.want, "redirect_") && !strings.Contains(log.String(), "mcpsrv.redirect_not_followed") {
				t.Errorf("the refused call is not in the log:\n%s", log.String())
			}
			for where, text := range map[string]string{"error": fmt.Sprint(err), "log": log.String(), "status": status} {
				for _, part := range []string{"rquery", "rpath", "ruser", "rpass", "tquery", "tpath", "tuser", "tpass"} {
					if strings.Contains(text, part) {
						t.Errorf("the %s shows %q:\n%s", where, part, text)
					}
				}
			}
		})
	}
	c := newHTTPClient("https://example.com:rport/rpath?key=rquery", nil, nil)
	defer c.Close()
	if err := callFor(t, c, time.Second); err.Error() != "initialize: the registered address is not a valid URL" {
		t.Error(err)
	}
}
