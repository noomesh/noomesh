// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

// Package mcpsrv supervises the EXTERNAL MCP servers placed on this node
// and speaks MCP to them on the gateway's behalf.
//
// Two transports, one client shape:
//
//   - stdio: the server is a child process of the agent (uvx, npx, a
//     binary). JSON-RPC rides newline-delimited stdin/stdout. The command
//     comes from the registry the controller holds; the agent runs it as
//     itself, never as root, with `$NAME` env references resolved from the
//     credential file the node was delivered.
//   - streamable_http: the server is somewhere the node can dial; each
//     request is one POST. The response may be a JSON object or a single
//     SSE frame; both are read.
//
// The client speaks the LEGACY handshake (initialize → tools/list) on
// purpose: every server in the wild answers it, and a 2026-07-28 server
// that is dual-era (ours is) answers it too. Nothing here is a general MCP
// SDK — it is the four calls the node needs: initialize, tools/list,
// tools/call, and the notification that closes the handshake.
package mcpsrv

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/noomesh/noomesh/node-agent-go/internal/containerdial"
)

// Tool is one entry of a server's catalog, in the shape the gateway records.
type Tool struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"input_schema"`
}

// Client is what the supervisor needs from a transport.
type Client interface {
	// Initialize performs the legacy handshake. Idempotent.
	Initialize(ctx context.Context) error
	ListTools(ctx context.Context) ([]Tool, error)
	CallTool(ctx context.Context, name string, args json.RawMessage) (json.RawMessage, error)
	Close() error
}

// notStartedError marks a failed call whose `tools/call` was never handed to
// the server. Its text is the cause's own.
type notStartedError struct{ err error }

func (e *notStartedError) Error() string { return e.err.Error() }
func (e *notStartedError) Unwrap() error { return e.err }

// NotStarted reports whether a failed Call certainly never reached the
// server, so that running it on another node runs it once. False for every
// error that leaves it open: a deadline, a connection lost once the request
// was on its way, an answer from the server itself.
func NotStarted(err error) bool {
	var n *notStartedError
	return errors.As(err, &n)
}

// dialError marks a connection to a bridged server that was never made.
// `post` decides what it says about the call: after a redirect the server has
// already had the request.
type dialError struct{ err error }

func (e *dialError) Error() string { return e.err.Error() }
func (e *dialError) Unwrap() error { return e.err }

// redirectedKey carries a request's *atomic.Bool, set once a redirect of it
// is followed.
type redirectedKey struct{}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      *int64          `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

type rpcResponse struct {
	ID     *int64          `json:"id"`
	Result json.RawMessage `json:"result"`
	Error  *rpcError       `json:"error"`
}

func (e *rpcError) Error() string { return fmt.Sprintf("rpc %d: %s", e.Code, e.Message) }

// parseTools reads a tools/list result into the recorded shape. The MCP
// field is `inputSchema`; the registry column is `input_schema`.
func parseTools(result json.RawMessage) ([]Tool, error) {
	var body struct {
		Tools []struct {
			Name        string          `json:"name"`
			Description string          `json:"description"`
			InputSchema json.RawMessage `json:"inputSchema"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(result, &body); err != nil {
		return nil, fmt.Errorf("tools/list result: %w", err)
	}
	out := make([]Tool, 0, len(body.Tools))
	for _, t := range body.Tools {
		if strings.TrimSpace(t.Name) == "" {
			continue
		}
		schema := t.InputSchema
		if len(schema) == 0 {
			schema = json.RawMessage(`{"type":"object"}`)
		}
		out = append(out, Tool{Name: t.Name, Description: t.Description, InputSchema: schema})
	}
	return out, nil
}

// ───────────────────────── stdio transport ─────────────────────────

// pipeClient is the JSON-RPC core over a byte stream pair. The stdio
// client wraps a child process around it; the tests wrap io.Pipes.
type pipeClient struct {
	w      io.Writer
	wmu    sync.Mutex
	nextID atomic.Int64
	// pending maps a request id to the channel its response lands on.
	pmu     sync.Mutex
	pending map[int64]chan rpcResponse
	done    chan struct{}
	readErr error
	initOK  atomic.Bool
}

func newPipeClient(r io.Reader, w io.Writer) *pipeClient {
	c := &pipeClient{w: w, pending: map[int64]chan rpcResponse{}, done: make(chan struct{})}
	go c.readLoop(r)
	return c
}

// readLoop demultiplexes responses by id. A line that is not a response
// (a server notification, a log line the child wrote to stdout) is
// ignored rather than fatal — stdout noise is common in stdio servers.
func (c *pipeClient) readLoop(r io.Reader) {
	defer close(c.done)
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 || line[0] != '{' {
			continue
		}
		var resp rpcResponse
		if err := json.Unmarshal(line, &resp); err != nil || resp.ID == nil {
			continue
		}
		c.pmu.Lock()
		ch, ok := c.pending[*resp.ID]
		if ok {
			delete(c.pending, *resp.ID)
		}
		c.pmu.Unlock()
		if ok {
			ch <- resp
		}
	}
	c.readErr = sc.Err()
	// Fail every waiter: the stream is gone.
	c.pmu.Lock()
	for id, ch := range c.pending {
		delete(c.pending, id)
		close(ch)
	}
	c.pmu.Unlock()
}

func (c *pipeClient) write(msg any) error {
	b, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	_, err = c.w.Write(append(b, '\n'))
	return err
}

func (c *pipeClient) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	id := c.nextID.Add(1)
	ch := make(chan rpcResponse, 1)
	c.pmu.Lock()
	c.pending[id] = ch
	c.pmu.Unlock()
	var raw json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return nil, err
		}
		raw = b
	}
	if err := c.write(rpcRequest{JSONRPC: "2.0", ID: &id, Method: method, Params: raw}); err != nil {
		c.pmu.Lock()
		delete(c.pending, id)
		c.pmu.Unlock()
		return nil, err
	}
	select {
	case resp, ok := <-ch:
		if !ok {
			return nil, errors.New("server closed the stream before answering")
		}
		if resp.Error != nil {
			return nil, resp.Error
		}
		return resp.Result, nil
	case <-ctx.Done():
		c.pmu.Lock()
		delete(c.pending, id)
		c.pmu.Unlock()
		return nil, ctx.Err()
	case <-c.done:
		return nil, errors.New("server stream closed")
	}
}

func (c *pipeClient) notify(method string) error {
	return c.write(rpcRequest{JSONRPC: "2.0", Method: method})
}

func (c *pipeClient) Initialize(ctx context.Context) error {
	if c.initOK.Load() {
		return nil
	}
	_, err := c.call(ctx, "initialize", map[string]any{
		"protocolVersion": "2025-06-18",
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "noo-node-agent", "version": "1"},
	})
	if err != nil {
		return fmt.Errorf("initialize: %w", err)
	}
	if err := c.notify("notifications/initialized"); err != nil {
		return err
	}
	c.initOK.Store(true)
	return nil
}

func (c *pipeClient) ListTools(ctx context.Context) ([]Tool, error) {
	if err := c.Initialize(ctx); err != nil {
		return nil, err
	}
	res, err := c.call(ctx, "tools/list", map[string]any{})
	if err != nil {
		return nil, err
	}
	return parseTools(res)
}

func (c *pipeClient) CallTool(ctx context.Context, name string, args json.RawMessage) (json.RawMessage, error) {
	if err := c.Initialize(ctx); err != nil {
		return nil, &notStartedError{err}
	}
	select {
	case <-c.done:
		// The server ended before this call: nothing is written to it.
		return nil, &notStartedError{errors.New("server stream closed")}
	default:
	}
	if len(args) == 0 {
		args = json.RawMessage(`{}`)
	}
	return c.call(ctx, "tools/call", map[string]any{"name": name, "arguments": args})
}

// ───────────────────────── http transport ─────────────────────────

// httpClient: one POST per message. No sessions are tracked — a modern
// server has none, and a legacy one that mints an Mcp-Session-Id is
// echoed it back, which is all the legacy transport requires.
type httpClient struct {
	url     string
	headers map[string]string
	http    *http.Client
	// setup bounds what must be quick on a live server: connecting, the
	// handshake and the catalog. A tools/call is bounded by its context.
	setup   time.Duration
	nextID  atomic.Int64
	session atomic.Value // string
	initOK  atomic.Bool
}

// setupTimeout is the bound on connecting to a bridged server and on its
// answer to `initialize` and `tools/list`, so a dead one is reported soon
// however long the tool call waiting on it may run.
const setupTimeout = 10 * time.Second

func newHTTPClient(url string, headers map[string]string, hc *http.Client) *httpClient {
	return newHTTPClientWithSetup(url, headers, hc, setupTimeout)
}

func newHTTPClientWithSetup(url string, headers map[string]string, hc *http.Client, setup time.Duration) *httpClient {
	c := &httpClient{url: url, headers: headers, http: bridgeClient(hc, setup), setup: setup}
	c.session.Store("")
	return c
}

// bridgeClient derives a bridged server's own HTTP client from the agent's
// shared one: the same TLS material and dialer, no total timeout (a tool runs
// as long as its caller asked; the call's context bounds it), and at most
// `setup` to connect. It follows a redirect only within the origin of the
// request's first address, and only one that keeps the method and the body
// (307 and 308). `hc` itself is not changed.
func bridgeClient(hc *http.Client, setup time.Duration) *http.Client {
	var out http.Client
	if hc != nil {
		out = *hc
	}
	out.Timeout = 0
	follow := out.CheckRedirect
	if follow == nil {
		follow = tenRedirects
	}
	out.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if r, ok := req.Context().Value(redirectedKey{}).(*atomic.Bool); ok {
			r.Store(true)
		}
		if !withinOrigin(via[0].URL, req.URL) {
			return otherOrigin(req.URL)
		}
		if code := req.Response.StatusCode; code != http.StatusTemporaryRedirect && code != http.StatusPermanentRedirect {
			return &redirectError{fmt.Sprintf("%s: the server answered with HTTP %d, a redirect that would drop the request, so it was not followed", RedirectDropsRequest, code)}
		}
		return follow(req, via)
	}
	rt := out.Transport
	if rt == nil {
		rt = http.DefaultTransport
	}
	base, ok := rt.(*http.Transport)
	if !ok {
		return &out // not ours to bound; the handshake still has `setup`
	}
	t := base.Clone()
	if t.DialContext == nil {
		containerdial.ApplyDial(t)
	}
	dial := t.DialContext
	t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		late := fmt.Errorf("no connection to %s within %s", addr, setup)
		dctx, cancel := context.WithTimeoutCause(ctx, setup, late)
		defer cancel()
		conn, err := dial(dctx, network, addr)
		if err != nil {
			if context.Cause(dctx) == late {
				err = late
			}
			return nil, &dialError{err}
		}
		return conn, nil
	}
	out.Transport = t
	return &out
}

// The names a redirect that was not followed is reported by.
const (
	// RedirectToOtherOrigin: it leaves the registered scheme, host or port.
	RedirectToOtherOrigin = "redirect_to_other_origin"
	// RedirectDropsRequest: a 301, 302 or 303, after which a POST becomes a
	// GET with no body.
	RedirectDropsRequest = "redirect_drops_request"
	// TooManyRedirects: the tenth redirect of one request.
	TooManyRedirects = "too_many_redirects"
	// RedirectUnreadable: its target is not a URL.
	RedirectUnreadable = "redirect_unreadable"
)

// redirectError: the server answered with a redirect that was not followed.
// The text names no path, query or user name.
type redirectError struct{ text string }

func (e *redirectError) Error() string { return e.text }

// otherOrigin refuses a redirect to `to`. The origin is quoted: the gateway
// takes quoted http(s) addresses out of what a tool's caller reads, and the
// sentence stands without it. The agent's log and server status keep it.
func otherOrigin(to *url.URL) error {
	origin := ""
	if to.Host != "" && (to.Scheme == "http" || to.Scheme == "https") {
		origin = fmt.Sprintf(" %q", truncate(to.Scheme+"://"+to.Host, 200))
	}
	return &redirectError{RedirectToOtherOrigin + ": the server answered with a redirect to another address" + origin +
		", which is outside the registered one, so it was not followed"}
}

// withinOrigin reports whether `to` is on the origin of `from`. A user name
// in `to` changes neither the host nor what is sent there: a relative
// redirect keeps the one the server was registered with.
func withinOrigin(from, to *url.URL) bool {
	target := *to
	target.User = nil
	return SameOrigin(from.String(), target.String())
}

// tenRedirects is net/http's own rule for a client that names none.
func tenRedirects(_ *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return &redirectError{TooManyRedirects + ": the server answered with 10 redirects in a row"}
	}
	return nil
}

// MaxReplyBytes is the largest reply this agent reads from a bridged server
// (16 MiB). It is a constant in this release: the agent has no setting for it, so
// the gateway's own read cap sits above it. A longer reply is refused with
// ReplyTooLarge, never cut short.
const MaxReplyBytes = 16 << 20

// ReplyTooLarge names the refusal for a reply over MaxReplyBytes.
const ReplyTooLarge = "reply_too_large"

// CallerAssertionHeader carries the gateway's signed statement of who is
// calling, on the one `tools/call` POST it was minted for. The agent only
// forwards the string it was handed: it holds no signing key and never
// parses, edits or records the value.
const CallerAssertionHeader = "X-Noo-Caller-Assertion"

type callerAssertionKey struct{}

// WithCallerAssertion returns a context that carries `token` to the
// transport. It travels with the call, never in the client's shared header
// map, because one client serves every caller.
func WithCallerAssertion(ctx context.Context, token string) context.Context {
	return context.WithValue(ctx, callerAssertionKey{}, token)
}

func callerAssertionFrom(ctx context.Context) string {
	v, _ := ctx.Value(callerAssertionKey{}).(string)
	return v
}

// sendError is a failed send as this agent reports it: without the address,
// which can carry a token in its query, and marked when no server had the
// request.
func sendError(err error, redirected bool) error {
	var refused *redirectError
	if errors.As(err, &refused) {
		return refused
	}
	var named *url.Error
	if errors.As(err, &named) {
		err = named.Err
	}
	// net/http has no type for this one, and its text repeats the target.
	if strings.HasPrefix(err.Error(), "failed to parse Location header") {
		return &redirectError{RedirectUnreadable + ": the server answered with a redirect to an address that is not a URL"}
	}
	// No connection for the first hop: no server had the request. Once a
	// redirect was followed, the server that answered with it did.
	var d *dialError
	if errors.As(err, &d) && !redirected {
		return &notStartedError{err}
	}
	return err
}

func (c *httpClient) post(ctx context.Context, msg rpcRequest) (*rpcResponse, error) {
	b, err := json.Marshal(msg)
	if err != nil {
		return nil, err
	}
	var redirected atomic.Bool
	ctx = context.WithValue(ctx, redirectedKey{}, &redirected)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(b))
	if err != nil {
		return nil, errors.New("the registered address is not a valid URL")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	for k, v := range c.headers {
		req.Header.Set(k, v)
	}
	// A copy named in the registration is never sent. Only a `tools/call`
	// carries an assertion, and only the one handed to this call.
	req.Header.Del(CallerAssertionHeader)
	if msg.Method == "tools/call" {
		if a := callerAssertionFrom(ctx); a != "" {
			req.Header.Set(CallerAssertionHeader, a)
		}
	}
	// A handshake starts a session, so it names none.
	sent, _ := c.session.Load().(string)
	if msg.Method == "initialize" {
		sent = ""
	}
	if sent != "" {
		req.Header.Set("Mcp-Session-Id", sent)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, sendError(err, redirected.Load())
	}
	defer resp.Body.Close()
	if sent != "" && (resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusBadRequest) {
		// How a server answers a session it no longer holds (404 in the MCP
		// transport, 400 from some servers). The status does not prove that
		// the tool did not run, so this call is not sent again; the next one
		// starts with a new handshake.
		c.endSession(sent)
	} else if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
		c.session.Store(sid)
	}
	if resp.StatusCode == http.StatusAccepted {
		return nil, nil // a notification
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxReplyBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > MaxReplyBytes {
		return nil, fmt.Errorf("%s: the bridged server's reply exceeds the %d MiB limit", ReplyTooLarge, MaxReplyBytes>>20)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, truncate(string(body), 200))
	}
	payload := body
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		payload = lastSSEData(body)
	}
	var out rpcResponse
	if err := json.Unmarshal(payload, &out); err != nil {
		return nil, fmt.Errorf("response is not JSON-RPC: %s", truncate(string(payload), 120))
	}
	return &out, nil
}

// endSession forgets session `sid`, so the next request is preceded by a
// handshake. A session another call has started since is kept.
func (c *httpClient) endSession(sid string) {
	if c.session.CompareAndSwap(sid, "") {
		c.initOK.Store(false)
	}
}

// lastSSEData returns the payload of the last `data:` line — the response
// on a stream that carried progress frames before it.
func lastSSEData(body []byte) []byte {
	var last []byte
	for _, line := range bytes.Split(body, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if rest, ok := bytes.CutPrefix(line, []byte("data:")); ok {
			rest = bytes.TrimSpace(rest)
			if len(rest) > 0 && rest[0] == '{' {
				last = rest
			}
		}
	}
	return last
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func (c *httpClient) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	id := c.nextID.Add(1)
	var raw json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return nil, err
		}
		raw = b
	}
	resp, err := c.post(ctx, rpcRequest{JSONRPC: "2.0", ID: &id, Method: method, Params: raw})
	if err != nil {
		return nil, err
	}
	if resp == nil {
		return nil, errors.New("server answered a request with 202 (no body)")
	}
	if resp.Error != nil {
		return nil, resp.Error
	}
	return resp.Result, nil
}

// setupCall is `call` for the requests a live server answers at once: at most
// `setup`, or what is left of the caller's own deadline when that is less.
func (c *httpClient) setupCall(ctx context.Context, method string, params any) (json.RawMessage, error) {
	late := fmt.Errorf("the server did not answer %s within %s", method, c.setup)
	sctx, cancel := context.WithTimeoutCause(ctx, c.setup, late)
	defer cancel()
	res, err := c.call(sctx, method, params)
	if err != nil && context.Cause(sctx) == late {
		return nil, late
	}
	return res, err
}

func (c *httpClient) Initialize(ctx context.Context) error {
	if c.initOK.Load() {
		return nil
	}
	_, err := c.setupCall(ctx, "initialize", map[string]any{
		"protocolVersion": "2025-06-18",
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "noo-node-agent", "version": "1"},
	})
	if err != nil {
		return fmt.Errorf("initialize: %w", err)
	}
	nctx, cancel := context.WithTimeout(ctx, c.setup)
	defer cancel()
	_, _ = c.post(nctx, rpcRequest{JSONRPC: "2.0", Method: "notifications/initialized"})
	c.initOK.Store(true)
	return nil
}

func (c *httpClient) ListTools(ctx context.Context) ([]Tool, error) {
	if err := c.Initialize(ctx); err != nil {
		return nil, err
	}
	res, err := c.setupCall(ctx, "tools/list", map[string]any{})
	if err != nil {
		return nil, err
	}
	return parseTools(res)
}

func (c *httpClient) CallTool(ctx context.Context, name string, args json.RawMessage) (json.RawMessage, error) {
	if err := c.Initialize(ctx); err != nil {
		return nil, &notStartedError{err}
	}
	if len(args) == 0 {
		args = json.RawMessage(`{}`)
	}
	return c.call(ctx, "tools/call", map[string]any{"name": name, "arguments": args})
}

// Close drops the idle connections of this server's own transport.
func (c *httpClient) Close() error {
	if t, ok := c.http.Transport.(*http.Transport); ok {
		t.CloseIdleConnections()
	}
	return nil
}
