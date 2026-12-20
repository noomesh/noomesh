// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package mcpsrv

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// A running bridged server follows the node's secrets file: a replaced value
// is used from the next call, a removed one makes the next call refuse with
// the missing name, and a server is restarted only when what ITS references
// resolve to changed. Every value here is an obviously fake constant.

// keyedServer is a streamable_http MCP server that records, per method, the
// digest of the X-Rh-Key header each request carried ("-" when absent), and
// counts the handshakes (one per client the agent built).
type keyedServer struct {
	mu    sync.Mutex
	calls []string
	inits int
}

func digest(v string) string {
	if v == "" {
		return "-"
	}
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:6])
}

func (k *keyedServer) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpcRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		k.mu.Lock()
		switch req.Method {
		case "initialize":
			k.inits++
		case "tools/call":
			k.calls = append(k.calls, digest(r.Header.Get("X-Rh-Key")))
		}
		k.mu.Unlock()
		if req.ID == nil {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		res := `{"content":[{"type":"text","text":"ok"}]}`
		switch req.Method {
		case "initialize":
			res = `{"protocolVersion":"2024-11-05","capabilities":{},"serverInfo":{"name":"f","version":"0"}}`
		case "tools/list":
			res = `{"tools":[]}`
		}
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + itoa(*req.ID) + `,"result":` + res + `}`))
	})
}

func (k *keyedServer) lastCall() string {
	k.mu.Lock()
	defer k.mu.Unlock()
	if len(k.calls) == 0 {
		return ""
	}
	return k.calls[len(k.calls)-1]
}

func (k *keyedServer) counts() (calls, inits int) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return len(k.calls), k.inits
}

// fakeSecrets is a lookup the test changes between calls, standing in for
// the node's secrets file.
type fakeSecrets struct {
	mu sync.Mutex
	m  map[string]string
}

func (f *fakeSecrets) set(k, v string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.m[k] = v
}

func (f *fakeSecrets) unset(k string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.m, k)
}

func (f *fakeSecrets) lookup(k string) (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v, ok := f.m[k]
	return v, ok
}

// keyedPlacement places one streamable_http server whose header names $name.
func keyedPlacement(t *testing.T, ks *keyedServer, name string) (*Supervisor, context.Context) {
	t.Helper()
	localFile(t, `[]`)
	srv := httptest.NewServer(ks.handler())
	t.Cleanup(srv.Close)
	spec, _ := json.Marshal(httpSpec{URL: srv.URL, Headers: map[string]string{"X-Rh-Key": "$" + name}})
	s := New(nil, srv.Client(), nil)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	s.Apply(ctx, []Placement{{ID: "srv_a", Transport: "streamable_http", Spec: spec}})
	t.Cleanup(s.Close)
	return s, ctx
}

// Mutation: drop the secretsChanged check from Call (the call then carries
// the value the server started with).
func TestARunningServerUsesAReplacedSecretOnItsNextCall(t *testing.T) {
	ks := &keyedServer{}
	sec := &fakeSecrets{m: map[string]string{"RH_KEY": "fake-value-one"}}
	localFile(t, `[]`)
	srv := httptest.NewServer(ks.handler())
	defer srv.Close()
	spec, _ := json.Marshal(httpSpec{URL: srv.URL, Headers: map[string]string{"X-Rh-Key": "$RH_KEY"}})
	s := New(nil, srv.Client(), nil)
	s.lookup = sec.lookup
	defer s.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s.Apply(ctx, []Placement{{ID: "srv_a", Transport: "streamable_http", Spec: spec}})

	if _, err := s.Call(ctx, "srv_a", "echo", nil); err != nil {
		t.Fatalf("first call: %v", err)
	}
	if got := ks.lastCall(); got != digest("fake-value-one") {
		t.Fatalf("first call carried %s, want the value set", got)
	}

	// Replaced, with no Apply in between: the next call carries the new value.
	sec.set("RH_KEY", "fake-value-two")
	if _, err := s.Call(ctx, "srv_a", "echo", nil); err != nil {
		t.Fatalf("call after replace: %v", err)
	}
	if got := ks.lastCall(); got != digest("fake-value-two") {
		t.Fatalf("the call after a replace carried %s, want the replaced value %s", got, digest("fake-value-two"))
	}
}

// Mutation: let a server whose reference no longer resolves keep its client
// (the call then goes out with the removed value).
func TestARemovedSecretMakesTheNextCallRefuseNamingIt(t *testing.T) {
	ks := &keyedServer{}
	sec := &fakeSecrets{m: map[string]string{"RH_KEY": "fake-value-one"}}
	localFile(t, `[]`)
	srv := httptest.NewServer(ks.handler())
	defer srv.Close()
	spec, _ := json.Marshal(httpSpec{URL: srv.URL, Headers: map[string]string{"X-Rh-Key": "$RH_KEY"}})
	s := New(nil, srv.Client(), nil)
	s.lookup = sec.lookup
	defer s.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s.Apply(ctx, []Placement{{ID: "srv_a", Transport: "streamable_http", Spec: spec}})
	if _, err := s.Call(ctx, "srv_a", "echo", nil); err != nil {
		t.Fatalf("first call: %v", err)
	}
	before, _ := ks.counts()

	sec.unset("RH_KEY")
	_, err := s.Call(ctx, "srv_a", "echo", nil)
	if err == nil || !strings.Contains(err.Error(), "unresolved secret reference(s) [RH_KEY]") {
		t.Fatalf("a call after unset must refuse naming the reference, got %v", err)
	}
	if after, _ := ks.counts(); after != before {
		t.Fatalf("a call after unset reached the server (%d calls, was %d)", after, before)
	}
	// The tick path agrees: Apply leaves it stopped, with the same reason.
	s.Apply(ctx, []Placement{{ID: "srv_a", Transport: "streamable_http", Spec: spec}})
	if st := s.Statuses(); len(st) != 1 || !strings.Contains(st[0].Error, "RH_KEY") {
		t.Fatalf("statuses after unset = %+v", st)
	}

	// Set again: the next call starts it and carries the new value.
	sec.set("RH_KEY", "fake-value-three")
	if _, err := s.Call(ctx, "srv_a", "echo", nil); err != nil {
		t.Fatalf("call after set again: %v", err)
	}
	if got := ks.lastCall(); got != digest("fake-value-three") {
		t.Fatalf("the call after set again carried %s", got)
	}
}

// Mutation: drop the secretsChanged check from Apply (a changed secret then
// waits for a call).
func TestApplyRestartsAServerWhoseSecretChanged(t *testing.T) {
	ks := &keyedServer{}
	sec := &fakeSecrets{m: map[string]string{"RH_KEY": "fake-value-one"}}
	localFile(t, `[]`)
	srv := httptest.NewServer(ks.handler())
	defer srv.Close()
	spec, _ := json.Marshal(httpSpec{URL: srv.URL, Headers: map[string]string{"X-Rh-Key": "$RH_KEY"}})
	want := []Placement{{ID: "srv_a", Transport: "streamable_http", Spec: spec}}
	s := New(nil, srv.Client(), nil)
	s.lookup = sec.lookup
	defer s.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s.Apply(ctx, want)
	_, inits := ks.counts()

	s.Apply(ctx, want)
	if _, again := ks.counts(); again != inits {
		t.Fatalf("an unchanged secret restarted the server (%d handshakes, was %d)", again, inits)
	}
	sec.set("RH_KEY", "fake-value-two")
	s.Apply(ctx, want)
	if _, again := ks.counts(); again != inits+1 {
		t.Fatalf("a changed secret must restart the server once on Apply (%d handshakes, was %d)", again, inits)
	}
}

// Mutation: fingerprint every name in the file rather than the server's own
// references (an unrelated change then restarts it).
func TestOnlyAServersOwnReferencesRestartIt(t *testing.T) {
	ks := &keyedServer{}
	sec := &fakeSecrets{m: map[string]string{"RH_KEY": "fake-value-one", "RH_OTHER": "fake-other"}}
	localFile(t, `[]`)
	srv := httptest.NewServer(ks.handler())
	defer srv.Close()
	spec, _ := json.Marshal(httpSpec{URL: srv.URL, Headers: map[string]string{"X-Rh-Key": "$RH_KEY"}})
	s := New(nil, srv.Client(), nil)
	s.lookup = sec.lookup
	defer s.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s.Apply(ctx, []Placement{{ID: "srv_a", Transport: "streamable_http", Spec: spec}})
	if _, err := s.Call(ctx, "srv_a", "echo", nil); err != nil {
		t.Fatal(err)
	}
	_, inits := ks.counts()
	sec.set("RH_OTHER", "fake-other-two")
	if _, err := s.Call(ctx, "srv_a", "echo", nil); err != nil {
		t.Fatal(err)
	}
	if _, again := ks.counts(); again != inits {
		t.Fatalf("a name the server does not use restarted it (%d handshakes, was %d)", again, inits)
	}
}

func TestSecretsFingerprint(t *testing.T) {
	httpP := Placement{Transport: "streamable_http", Spec: json.RawMessage(`{"url":"https://x","headers":{"A":"$RH_A","B":"$RH_A","C":"literal"}}`)}
	ctrP := Placement{Transport: transportContainer, Spec: json.RawMessage(`{"image":"i","command":"/c","env":{"E":"$RH_E","F":"$5 fee"}}`)}
	if got := secretRefNames(httpP); len(got) != 1 || got[0] != "RH_A" {
		t.Fatalf("http refs = %v", got)
	}
	if got := secretRefNames(ctrP); len(got) != 1 || got[0] != "RH_E" {
		t.Fatalf("container refs = %v", got)
	}
	none := Placement{Transport: "streamable_http", Spec: json.RawMessage(`{"url":"https://x"}`)}
	if fp := secretsFingerprint(none, func(string) (string, bool) { return "fake", true }); fp != "" {
		t.Fatalf("a placement with no references has the empty fingerprint, got %q", fp)
	}
	at := func(v string, ok bool) string {
		return secretsFingerprint(httpP, func(string) (string, bool) { return v, ok })
	}
	one, two, unset, empty := at("fake-one", true), at("fake-two", true), at("", false), at("", true)
	if one == two || one == unset || two == unset {
		t.Fatal("set, replaced and unset must be three different fingerprints")
	}
	if empty != unset {
		t.Fatal("an empty value reads as unresolved, as in ResolveRefs")
	}
	if strings.Contains(one, "fake-one") {
		t.Fatal("the fingerprint must not carry the value")
	}
}

// End to end through the real secrets file: an atomic replace of the file is
// seen by the next call of a running server.
func TestARunningServerFollowsTheSecretsFile(t *testing.T) {
	path := secretsAt(t)
	write := func(content string) {
		tmp := path + ".tmp"
		if err := os.WriteFile(tmp, []byte(content), 0o640); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, path); err != nil {
			t.Fatal(err)
		}
	}
	write("RH_KEY=fake-file-one\n")
	ks := &keyedServer{}
	s, ctx := keyedPlacement(t, ks, "RH_KEY")
	if _, err := s.Call(ctx, "srv_a", "echo", nil); err != nil {
		t.Fatalf("first call: %v", err)
	}
	if got := ks.lastCall(); got != digest("fake-file-one") {
		t.Fatalf("first call carried %s", got)
	}
	write("RH_KEY=fake-file-two\n")
	if _, err := s.Call(ctx, "srv_a", "echo", nil); err != nil {
		t.Fatalf("call after the file changed: %v", err)
	}
	if got := ks.lastCall(); got != digest("fake-file-two") {
		t.Fatalf("the call after the file changed carried %s, want %s", got, digest("fake-file-two"))
	}
	write("# emptied\n")
	if _, err := s.Call(ctx, "srv_a", "echo", nil); err == nil || !strings.Contains(err.Error(), "unresolved secret reference(s) [RH_KEY]") {
		t.Fatalf("a call after the name left the file must refuse naming it, got %v", err)
	}
}
