// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package mcpsrv

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestSameOriginRefusesAnotherOrigin(t *testing.T) {
	base := "https://srv.example:8443/mcp"
	for target, want := range map[string]bool{
		"https://srv.example:8443/files/1":    true,
		"HTTPS://SRV.example:8443/files/1":    true,
		"https://srv.example:8444/files/1":    false, // another port
		"http://srv.example:8443/files/1":     false, // another scheme
		"https://other.example:8443/files/1":  false, // another host
		"https://srv.example:8443@evil/x":     false, // userinfo
		"https://user@srv.example:8443/files": false, // userinfo
		"https://srv.example.evil:8443/files": false, // suffix host
		"//srv.example:8443/files":            false, // no scheme
		"mailto:srv.example":                  false,
		"":                                    false,
	} {
		if got := SameOrigin(base, target); got != want {
			t.Errorf("SameOrigin(%q, %q) = %v, want %v", base, target, got, want)
		}
	}
	if !SameOrigin("https://srv.example/mcp", "https://srv.example:443/f") {
		t.Error("an explicit default port is the same origin")
	}
}

// The rule for a file's address and for a redirect of a call: only the case
// of ASCII letters is ignored. Letters that share a case mapping name
// different hosts, and an IPv6 zone is exact.
func TestSameOriginForFilesAndRedirectsIgnoresOnlyASCIICase(t *testing.T) {
	for _, c := range []struct {
		base, target string
		want         bool
	}{
		{"https://κοσμος.test/mcp", "https://κοσμοσ.test/n", false},
		{"https://straße.test/mcp", "https://STRAẞE.test/n", false},
		{"https://k.test/mcp", "https://\u212a.test/n", false}, // the Kelvin sign
		{"https://κοσμος.test/mcp", "https://ΚΟΣΜΟΣ.test/n", false},
		{"https://\xff.test/mcp", "https://\xfe.test/n", false},
		{"https://κοσμος.test/mcp", "https://κοσμος.TEST/n", true},
		{"https://straße.test/mcp", "https://STRAßE.test/n", true},
		{"https://[fe80::A%25eth0]/mcp", "https://[FE80::a%25eth0]/n", true},
		{"https://[fe80::a%25eth0]/mcp", "https://[fe80::a%25ETH0]/n", false},
		{"https://[fe80::a%25eth0]/mcp", "https://[fe80::a]/n", false},
	} {
		if got := SameOrigin(c.base, c.target); got != c.want {
			t.Errorf("SameOrigin(%q, %q) = %v, want %v", c.base, c.target, got, c.want)
		}
	}
}

// A file on another origin is refused before any request: the server's
// headers (its secrets) must not be sent there.
func TestFetchSendsNothingToAnotherOrigin(t *testing.T) {
	var hits atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer other.Close()
	home := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer home.Close()
	c := newHTTPClient(home.URL+"/mcp", map[string]string{"X-Secret": "s3cret"}, nil)
	if _, err := c.Fetch(context.Background(), other.URL+"/f"); err == nil {
		t.Fatal("a file on another origin must be refused")
	}
	if hits.Load() != 0 {
		t.Fatalf("no request may be sent for a refused address, saw %d", hits.Load())
	}
}

// A redirect is not followed, so the server's headers never travel on it.
func TestFetchDoesNotFollowARedirect(t *testing.T) {
	var elsewhere atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { elsewhere.Add(1) }))
	defer other.Close()
	home := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/f", http.StatusFound)
	}))
	defer home.Close()
	c := newHTTPClient(home.URL+"/mcp", map[string]string{"X-Secret": "s3cret"}, nil)
	if _, err := c.Fetch(context.Background(), home.URL+"/f"); err == nil {
		t.Fatal("a redirect must be refused")
	}
	if elsewhere.Load() != 0 {
		t.Fatal("the redirect was followed")
	}
}

// The server's headers go on the request to its own address, and the body
// comes back whole.
func TestFetchSendsTheServersHeadersToItsOwnOrigin(t *testing.T) {
	var got string
	home := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("X-Secret")
		_, _ = w.Write([]byte("hello"))
	}))
	defer home.Close()
	c := newHTTPClient(home.URL+"/mcp", map[string]string{"X-Secret": "s3cret"}, nil)
	resp, err := c.Fetch(context.Background(), home.URL+"/f")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if string(b) != "hello" || got != "s3cret" {
		t.Fatalf("body %q header %q", b, got)
	}
}

// A fetch never carries the caller's signed statement, whether it sits in
// the context or is named among the server's registered headers.
func TestFetchCarriesNoCallerAssertion(t *testing.T) {
	var got []string
	home := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Values("X-Noo-Caller-Assertion")
		_, _ = w.Write([]byte("hello"))
	}))
	defer home.Close()
	c := newHTTPClient(home.URL+"/mcp", map[string]string{"X-Noo-Caller-Assertion": "registered.token.value"}, nil)
	ctx := WithCallerAssertion(context.Background(), "aaa.bbb.ccc")
	resp, err := c.Fetch(ctx, home.URL+"/f")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if _, err := io.ReadAll(resp.Body); err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("the fetch carried the assertion header: %v", got)
	}
}

// The error never repeats the address, which can carry a token.
func TestFetchErrorsDoNotEchoTheAddress(t *testing.T) {
	home := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) }))
	base := home.URL
	home.Close() // nothing listens: the dial fails
	c := newHTTPClient(base+"/mcp", nil, nil)
	_, err := c.Fetch(context.Background(), base+"/f?token=abc123")
	if err == nil || strings.Contains(err.Error(), "abc123") {
		t.Fatalf("error %v must exist and must not echo the address", err)
	}
}

// Through the supervisor: a placed HTTP server opens its own file; a server
// that is not placed, or whose transport cannot serve files, is refused.
func TestSupervisorFetchRoutesByServer(t *testing.T) {
	home := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("bytes")) }))
	defer home.Close()
	s := &Supervisor{live: map[string]*server{
		"srv_a": {client: newHTTPClient(home.URL+"/mcp", nil, nil)},
		"srv_b": {client: nil},
	}}
	resp, err := s.Fetch(context.Background(), "srv_a", home.URL+"/f")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if _, err := s.Fetch(context.Background(), "srv_missing", home.URL+"/f"); err == nil {
		t.Error("a server that is not placed here must be refused")
	}
	if _, err := s.Fetch(context.Background(), "srv_b", home.URL+"/f"); err == nil {
		t.Error("a server with no client must be refused")
	}
}
