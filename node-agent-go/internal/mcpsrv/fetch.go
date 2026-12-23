// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package mcpsrv

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// Fetch opens a file a server named in a result (an MCP `resource_link`).
//
// The request carries the server's own headers, which hold its secrets, so
// the address is held to the server's origin before anything is sent: the
// same scheme, host and port as the URL it was registered with, no userinfo,
// and no redirect is followed (a redirect would carry the headers to
// wherever it points). Anything else is refused and nothing leaves the node.
//
// The caller owns the returned response and its body.
func (c *httpClient) Fetch(ctx context.Context, rawURI string) (*http.Response, error) {
	if !SameOrigin(c.url, rawURI) {
		return nil, errors.New("the file is not on the server's own address, so it was not fetched")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURI, nil)
	if err != nil {
		return nil, errors.New("the file address is not valid")
	}
	for k, v := range c.headers {
		req.Header.Set(k, v)
	}
	// The caller's signed statement belongs to a tools/call only: a fetch
	// never carries one, even when the context holds one or a registered
	// header names it.
	req.Header.Del(CallerAssertionHeader)
	// A copy of the client with no total timeout (a large file takes as long
	// as it takes; the caller's context bounds it) and no redirects.
	hc := *c.http
	hc.Timeout = 0
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := hc.Do(req)
	if err != nil {
		// The cause names the address, which can carry a token: not repeated.
		return nil, errors.New("the server could not be reached for the file")
	}
	if resp.StatusCode != http.StatusOK {
		code := resp.StatusCode
		resp.Body.Close()
		if code >= 300 && code < 400 {
			return nil, errors.New("the server answered the file request with a redirect, which is not followed")
		}
		return nil, fmt.Errorf("the server answered the file request with HTTP %d", code)
	}
	return resp, nil
}

// SameOrigin reports whether target is on the origin of base: scheme, host
// and effective port equal, and no userinfo in target. Host names are equal
// when they differ at most in the case of ASCII letters: other letters that
// share a case mapping can be different DNS names. An IPv6 zone is compared
// exactly, as interface names are.
func SameOrigin(base, target string) bool {
	b, err := url.Parse(base)
	if err != nil {
		return false
	}
	t, err := url.Parse(target)
	if err != nil {
		return false
	}
	if t.User != nil || t.Opaque != "" || b.Hostname() == "" {
		return false
	}
	if lowerASCII(b.Scheme) != lowerASCII(t.Scheme) || !sameHost(b.Hostname(), t.Hostname()) {
		return false
	}
	return effectivePort(b) == effectivePort(t)
}

func sameHost(a, b string) bool {
	an, az, _ := strings.Cut(a, "%")
	bn, bz, _ := strings.Cut(b, "%")
	return lowerASCII(an) == lowerASCII(bn) && az == bz
}

// lowerASCII lowers A to Z and keeps every other byte.
func lowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if strings.EqualFold(u.Scheme, "https") {
		return "443"
	}
	return "80"
}

// fetcher is a client that can open a file the server named.
type fetcher interface {
	Fetch(ctx context.Context, uri string) (*http.Response, error)
}

// Fetch opens a file for the live server `id`. A server on a transport that
// cannot serve one (a contained local server) refuses by name.
func (s *Supervisor) Fetch(ctx context.Context, id, uri string) (*http.Response, error) {
	s.mu.Lock()
	srv, ok := s.live[id]
	var client Client
	if ok {
		client = srv.client
	}
	s.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("no MCP server %q is placed on this node", id)
	}
	f, ok := client.(fetcher)
	if !ok {
		return nil, fmt.Errorf("MCP server %q cannot serve files through this node", id)
	}
	return f.Fetch(ctx, uri)
}
