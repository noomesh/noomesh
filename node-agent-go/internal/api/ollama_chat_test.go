// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package api

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func decode(t *testing.T, b []byte) map[string]any {
	t.Helper()
	var v map[string]any
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, b)
	}
	return v
}

func TestOpenAIChatBecomesOllamaApiChat(t *testing.T) {
	in := `{"model":"gemma4:12b","stream":true,"stream_options":{"include_usage":true},
	  "messages":[
	    {"role":"system","content":"be brief"},
	    {"role":"user","content":[{"type":"text","text":"look: "},{"type":"image_url","image_url":{"url":"data:image/png;base64,AAAA"}}]},
	    {"role":"assistant","content":null,"tool_calls":[{"id":"call_1","type":"function","function":{"name":"noo_cluster_status","arguments":"{\"detail\":true}"}}]},
	    {"role":"tool","tool_call_id":"call_1","name":"noo_cluster_status","content":"5 nodes"}],
	  "tools":[{"type":"function","function":{"name":"noo_cluster_status","parameters":{"type":"object"}}}],
	  "reasoning_effort":"none","chat_template_kwargs":{"enable_thinking":false},
	  "max_tokens":64,"temperature":0.2,"stop":"END","options":{"num_ctx":32768},"keep_alive":"-1"}`
	req, err := openAIToOllamaChat([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	if !req.stream || !req.includeUsage || req.model != "gemma4:12b" {
		t.Fatalf("request facts: %+v", req)
	}
	out := decode(t, req.body)
	if out["model"] != "gemma4:12b" || out["stream"] != true || out["think"] != false {
		t.Fatalf("model/stream/think: %v", out)
	}
	msgs := out["messages"].([]any)
	if len(msgs) != 4 {
		t.Fatalf("messages: %v", msgs)
	}
	user := msgs[1].(map[string]any)
	if user["content"] != "look: " || user["images"].([]any)[0] != "AAAA" {
		t.Fatalf("parts content + image: %v", user)
	}
	// A tool call's arguments is a string on OpenAI's wire and must be an object on Ollama's.
	call := msgs[2].(map[string]any)["tool_calls"].([]any)[0].(map[string]any)["function"].(map[string]any)
	if call["name"] != "noo_cluster_status" || call["arguments"].(map[string]any)["detail"] != true {
		t.Fatalf("tool call: %v", call)
	}
	tool := msgs[3].(map[string]any)
	if tool["role"] != "tool" || tool["tool_name"] != "noo_cluster_status" || tool["tool_call_id"] != "call_1" {
		t.Fatalf("tool result: %v", tool)
	}
	if len(out["tools"].([]any)) != 1 {
		t.Fatalf("tools: %v", out["tools"])
	}
	opts := out["options"].(map[string]any)
	if opts["num_predict"] != 64.0 || opts["temperature"] != 0.2 || opts["num_ctx"] != 32768.0 || opts["stop"].([]any)[0] != "END" {
		t.Fatalf("options: %v", opts)
	}
	if out["keep_alive"] != "-1" {
		t.Fatalf("keep_alive: %v", out["keep_alive"])
	}
}

func TestOllamaThinkFollowsEveryReasoningField(t *testing.T) {
	cases := []struct {
		body string
		want string // "true", "false" or "unset"
	}{
		{`{"think":false}`, "false"},
		{`{"think":true,"reasoning_effort":"none"}`, "true"},
		{`{"reasoning":{"effort":"none"}}`, "false"},
		{`{"reasoning_effort":"minimal"}`, "false"},
		{`{"reasoning_effort":"high"}`, "true"},
		{`{"chat_template_kwargs":{"enable_thinking":false}}`, "false"},
		{`{"chat_template_kwargs":{"enable_thinking":true}}`, "true"},
		{`{"messages":[]}`, "unset"},
		{`{"tool_choice":"none","tools":[{"type":"function","function":{"name":"x"}}]}`, "unset"},
	}
	for _, c := range cases {
		req, err := openAIToOllamaChat([]byte(c.body))
		if err != nil {
			t.Fatal(err)
		}
		out := decode(t, req.body)
		got := "unset"
		if v, ok := out["think"]; ok {
			got = fmt.Sprint(v)
		}
		if got != c.want {
			t.Errorf("%s: think=%s, want %s", c.body, got, c.want)
		}
		if strings.Contains(c.body, `"tool_choice":"none"`) {
			if _, ok := out["tools"]; ok {
				t.Errorf("tool_choice none must send no tools: %v", out)
			}
		}
	}
}

func TestOllamaWholeReplyBecomesChatCompletion(t *testing.T) {
	raw := `{"model":"gemma4:12b","message":{"role":"assistant","content":"","thinking":"I should list them.",
	  "tool_calls":[{"function":{"name":"noo_cluster_status","arguments":{"detail":true}}}]},
	  "done":true,"done_reason":"stop","prompt_eval_count":20,"eval_count":7}`
	var r ollamaReply
	if err := json.Unmarshal([]byte(raw), &r); err != nil {
		t.Fatal(err)
	}
	out := ollamaToOpenAIResponse(&r, "auto", "chatcmpl-x", 1)
	choice := out["choices"].([]map[string]any)[0]
	msg := choice["message"].(map[string]any)
	if choice["finish_reason"] != "tool_calls" || msg["reasoning"] != "I should list them." || out["model"] != "gemma4:12b" {
		t.Fatalf("choice: %v", out)
	}
	tc := msg["tool_calls"].([]map[string]any)[0]
	if tc["id"] != "call_0" || tc["type"] != "function" {
		t.Fatalf("tool call id/type: %v", tc)
	}
	// Arguments are a JSON string on OpenAI's wire.
	args := tc["function"].(map[string]any)["arguments"].(string)
	if decode(t, []byte(args))["detail"] != true {
		t.Fatalf("arguments: %q", args)
	}
	if _, has := tc["index"]; has {
		t.Fatalf("a whole reply's tool call carries no index: %v", tc)
	}
	u := out["usage"].(map[string]any)
	if u["prompt_tokens"] != int64(20) || u["completion_tokens"] != int64(7) || u["total_tokens"] != int64(27) {
		t.Fatalf("usage: %v", u)
	}
}

// Ollama's NDJSON lines, as gemma4 streams them: thinking first, then
// content, a tool call whole, then the closing object with the counts.
const ollamaLines = `{"model":"gemma4:12b","message":{"role":"assistant","content":"","thinking":"Let me "},"done":false}
{"model":"gemma4:12b","message":{"role":"assistant","content":"","thinking":"think."},"done":false}
{"model":"gemma4:12b","message":{"role":"assistant","content":"ok"},"done":false}
{"model":"gemma4:12b","message":{"role":"assistant","content":"","tool_calls":[{"function":{"name":"noo_task_done","arguments":{"result":"ok"}}}]},"done":false}
{"model":"gemma4:12b","message":{"role":"assistant","content":""},"done":true,"done_reason":"stop","prompt_eval_count":30,"eval_count":9}
`

func sseData(t *testing.T, body string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(body, "\n") {
		if !strings.HasPrefix(line, "data: ") || line == "data: [DONE]" {
			continue
		}
		out = append(out, decode(t, []byte(strings.TrimPrefix(line, "data: "))))
	}
	return out
}

func TestOllamaStreamBecomesOpenAIChunks(t *testing.T) {
	c := &ollamaChunker{id: "chatcmpl-x", model: "auto", created: 1, includeUsage: true}
	rec := httptest.NewRecorder()
	streamOllamaChat(t.Context(), rec, strings.NewReader(ollamaLines), c)
	if ct := rec.Header().Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("content type: %s", ct)
	}
	body := rec.Body.String()
	if !strings.HasSuffix(body, "data: [DONE]\n\n") {
		t.Fatalf("no [DONE]: %q", body)
	}
	chunks := sseData(t, body)
	// reasoning, reasoning, content, tool call, finish, usage
	if len(chunks) != 6 {
		t.Fatalf("want 6 chunks, got %d: %v", len(chunks), chunks)
	}
	delta := func(i int) map[string]any {
		return chunks[i]["choices"].([]any)[0].(map[string]any)["delta"].(map[string]any)
	}
	if delta(0)["reasoning"] != "Let me " || delta(0)["role"] != "assistant" || delta(1)["reasoning"] != "think." {
		t.Fatalf("reasoning deltas: %v %v", delta(0), delta(1))
	}
	if _, again := delta(1)["role"]; again {
		t.Fatalf("role is sent once: %v", delta(1))
	}
	if delta(2)["content"] != "ok" {
		t.Fatalf("content delta: %v", delta(2))
	}
	tc := delta(3)["tool_calls"].([]any)[0].(map[string]any)
	if tc["index"] != 0.0 || tc["id"] != "call_0" || tc["function"].(map[string]any)["name"] != "noo_task_done" {
		t.Fatalf("tool call delta: %v", tc)
	}
	if decode(t, []byte(tc["function"].(map[string]any)["arguments"].(string)))["result"] != "ok" {
		t.Fatalf("tool call arguments: %v", tc)
	}
	fin := chunks[4]["choices"].([]any)[0].(map[string]any)
	if fin["finish_reason"] != "tool_calls" {
		t.Fatalf("finish: %v", fin)
	}
	if _, onFinish := chunks[4]["usage"]; onFinish {
		t.Fatalf("with include_usage the usage is its own chunk: %v", chunks[4])
	}
	if len(chunks[5]["choices"].([]any)) != 0 || chunks[5]["usage"].(map[string]any)["total_tokens"] != 39.0 {
		t.Fatalf("usage chunk: %v", chunks[5])
	}
	for _, ch := range chunks {
		if ch["model"] != "gemma4:12b" || ch["object"] != "chat.completion.chunk" {
			t.Fatalf("chunk envelope: %v", ch)
		}
	}
}

func TestOllamaStreamUsageRidesTheFinishChunkWhenNotAskedFor(t *testing.T) {
	c := &ollamaChunker{id: "chatcmpl-x", model: "auto", created: 1}
	rec := httptest.NewRecorder()
	streamOllamaChat(t.Context(), rec, strings.NewReader(ollamaLines), c)
	chunks := sseData(t, rec.Body.String())
	if len(chunks) != 5 {
		t.Fatalf("want 5 chunks, got %d", len(chunks))
	}
	last := chunks[4]
	if last["choices"].([]any)[0].(map[string]any)["finish_reason"] != "tool_calls" || last["usage"].(map[string]any)["prompt_tokens"] != 30.0 {
		t.Fatalf("finish chunk carries the usage: %v", last)
	}
}

// The point of the whole file: the first chunk reaches the caller while
// Ollama is still generating, tools or not.
func TestOllamaChatStreamsTheFirstTokenBeforeTheAnswerIsComplete(t *testing.T) {
	release := make(chan struct{})
	var seenBody []byte
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/chat" {
			http.Error(w, "wrong path "+r.URL.Path, 404)
			return
		}
		var in map[string]any
		_ = json.NewDecoder(r.Body).Decode(&in)
		seenBody, _ = json.Marshal(in)
		w.Header().Set("Content-Type", "application/x-ndjson")
		f := w.(http.Flusher)
		fmt.Fprintln(w, `{"model":"gemma4:12b","message":{"role":"assistant","content":"first"},"done":false}`)
		f.Flush()
		<-release // the rest only once the test has seen the first chunk
		fmt.Fprintln(w, `{"model":"gemma4:12b","message":{"role":"assistant","content":"","tool_calls":[{"function":{"name":"noop","arguments":{}}}]},"done":false}`)
		fmt.Fprintln(w, `{"model":"gemma4:12b","message":{"role":"assistant","content":""},"done":true,"done_reason":"stop","prompt_eval_count":5,"eval_count":2}`)
		f.Flush()
	}))
	defer mock.Close()

	s := &Server{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := []byte(`{"model":"gemma4:12b","stream":true,"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"noop","parameters":{"type":"object"}}}]}`)
		s.proxyOllamaChat(w, r, body, mock.URL, "http", 5*time.Second)
	}))
	defer srv.Close()

	resp, err := http.Post(srv.URL+"/v1/chat/completions", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("status %d, type %s", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	rd := bufio.NewReader(resp.Body)
	first := make(chan string, 1)
	go func() {
		for {
			line, err := rd.ReadString('\n')
			if err != nil {
				first <- "EOF: " + err.Error()
				return
			}
			if strings.HasPrefix(line, "data: ") {
				first <- line
				return
			}
		}
	}()
	select {
	case line := <-first:
		if !strings.Contains(line, `"content":"first"`) {
			t.Fatalf("first chunk: %s", line)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no chunk arrived while the upstream was still generating: the stream is buffered")
	}
	close(release)
	rest, _ := readAllLines(rd)
	if !strings.Contains(rest, `"finish_reason":"tool_calls"`) || !strings.Contains(rest, "data: [DONE]") {
		t.Fatalf("tail: %s", rest)
	}
	if !strings.Contains(string(seenBody), `"tools":[`) || !strings.Contains(string(seenBody), `"stream":true`) {
		t.Fatalf("upstream body: %s", seenBody)
	}
}

func readAllLines(rd *bufio.Reader) (string, error) {
	var sb strings.Builder
	for {
		line, err := rd.ReadString('\n')
		sb.WriteString(line)
		if err != nil {
			return sb.String(), err
		}
	}
}

func TestOllamaChatWholeReplyAndErrorsKeepOpenAIShape(t *testing.T) {
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in map[string]any
		_ = json.NewDecoder(r.Body).Decode(&in)
		if in["model"] == "missing" {
			w.WriteHeader(404)
			fmt.Fprint(w, `{"error":"model 'missing' not found"}`)
			return
		}
		fmt.Fprint(w, `{"model":"gemma4:12b","message":{"role":"assistant","content":"ok"},"done":true,"done_reason":"stop","prompt_eval_count":3,"eval_count":1}`)
	}))
	defer mock.Close()
	s := &Server{}
	call := func(body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
		s.proxyOllamaChat(rec, req, []byte(body), mock.URL, "http", 5*time.Second)
		return rec
	}
	rec := call(`{"model":"gemma4:12b","messages":[{"role":"user","content":"hi"}]}`)
	if rec.Code != 200 {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	out := decode(t, rec.Body.Bytes())
	msg := out["choices"].([]any)[0].(map[string]any)["message"].(map[string]any)
	if out["object"] != "chat.completion" || msg["content"] != "ok" || out["usage"].(map[string]any)["total_tokens"] != 4.0 {
		t.Fatalf("completion: %v", out)
	}
	rec = call(`{"model":"missing","messages":[]}`)
	if rec.Code != 404 {
		t.Fatalf("status %d", rec.Code)
	}
	e := decode(t, rec.Body.Bytes())["error"].(map[string]any)
	if e["message"] != "model 'missing' not found" || e["code"] != "backend_error" {
		t.Fatalf("error shape: %v", e)
	}
	rec = call(`not json`)
	if rec.Code != 400 {
		t.Fatalf("bad body status %d", rec.Code)
	}
}

// A stream whose request is cancelled while Ollama is still generating (the
// agent's stop does this to a stream its caller will send again) ends with
// the frames it relayed and no closing frame: the closing frame says "this
// is the whole answer", and it is not.
func TestACutOllamaStreamNeverEndsWithDone(t *testing.T) {
	release := make(chan struct{})
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-ndjson")
		fmt.Fprintln(w, `{"model":"m","message":{"role":"assistant","content":"first"},"done":false}`)
		w.(http.Flusher).Flush()
		select { // still generating: nothing more until the request goes away
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer mock.Close()

	cut := make(chan context.CancelFunc, 1)
	s := &Server{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The request's context is cancelled while its connection stays
		// open, so whatever the handler writes after the cut reaches the caller.
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		cut <- cancel
		body := []byte(`{"model":"m","stream":true,"messages":[{"role":"user","content":"hi"}]}`)
		s.proxyOllamaChat(w, r.WithContext(ctx), body, mock.URL, "http", 5*time.Second)
	}))
	defer srv.Close()
	defer close(release)

	resp, err := http.Post(srv.URL+"/v1/chat/completions", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	rd := bufio.NewReader(resp.Body)
	var seen strings.Builder
	for {
		line, err := rd.ReadString('\n')
		seen.WriteString(line)
		if err != nil {
			t.Fatalf("the stream ended before its first frame: %v: %q", err, seen.String())
		}
		if strings.HasPrefix(line, "data: ") {
			break
		}
	}
	(<-cut)()
	rest, _ := readAllLines(rd)
	body := seen.String() + rest
	if !strings.Contains(body, `"content":"first"`) {
		t.Fatalf("the relayed frame is missing: %q", body)
	}
	if strings.Contains(body, "[DONE]") {
		t.Fatalf("a cut stream ended with the closing frame: %q", body)
	}
	if n := strings.Count(body, "data: "); n != 1 {
		t.Fatalf("want the one relayed frame and nothing after the cut, got %d: %q", n, body)
	}
}

// Ollama closing its stream before the final `done` object is not an
// answer's end either: the frames relayed so far, no finish reason, no
// closing frame.
func TestAnOllamaStreamThatStopsBeforeDoneNeverEndsWithDone(t *testing.T) {
	lines := strings.SplitAfter(ollamaLines, "\n")
	whole := httptest.NewRecorder()
	streamOllamaChat(t.Context(), whole, strings.NewReader(ollamaLines), &ollamaChunker{id: "chatcmpl-x", model: "auto", created: 1})
	rec := httptest.NewRecorder()
	streamOllamaChat(t.Context(), rec, strings.NewReader(strings.Join(lines[:3], "")), &ollamaChunker{id: "chatcmpl-x", model: "auto", created: 1})
	body := rec.Body.String()
	if strings.Contains(body, "[DONE]") {
		t.Fatalf("a stream without Ollama's final object ended with the closing frame: %q", body)
	}
	if strings.Contains(body, `"error"`) {
		t.Fatalf("a plain end is not an error event: %q", body)
	}
	chunks := sseData(t, body)
	if len(chunks) != 3 {
		t.Fatalf("want the 3 relayed chunks, got %d: %q", len(chunks), body)
	}
	for _, ch := range chunks {
		if fr := ch["choices"].([]any)[0].(map[string]any)["finish_reason"]; fr != nil {
			t.Fatalf("no finish reason without Ollama's final object: %v", ch)
		}
	}
	// What was relayed is what the complete stream starts with.
	if !strings.HasPrefix(whole.Body.String(), body) || body == "" {
		t.Fatalf("relayed frames differ from the complete stream's:\n%q\n%q", body, whole.Body.String())
	}
}

// The upstream connection dropping mid-answer is said in the stream as the
// proxy's backend_error event, and the stream ends there: no closing frame.
func TestAnOllamaStreamReadErrorIsAnErrorEventWithoutDone(t *testing.T) {
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-ndjson")
		fmt.Fprintln(w, `{"model":"m","message":{"role":"assistant","content":"first"},"done":false}`)
		w.(http.Flusher).Flush()
		// The connection drops with the chunked body unfinished.
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		conn.Close()
	}))
	defer mock.Close()
	s := &Server{}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
	s.proxyOllamaChat(rec, req, []byte(`{"model":"m","stream":true,"messages":[{"role":"user","content":"hi"}]}`), mock.URL, "http", 5*time.Second)
	body := rec.Body.String()
	if strings.Contains(body, "[DONE]") {
		t.Fatalf("an upstream stream that failed mid-answer ended with the closing frame: %q", body)
	}
	chunks := sseData(t, body)
	if len(chunks) != 2 {
		t.Fatalf("want the relayed chunk and the error event, got %d: %q", len(chunks), body)
	}
	if !strings.Contains(body, `"content":"first"`) {
		t.Fatalf("the relayed frame is missing: %q", body)
	}
	e, _ := chunks[1]["error"].(map[string]any)
	if e["code"] != "backend_error" || e["type"] != "node_agent_proxy_error" || e["message"] == "" || len(e) != 3 {
		t.Fatalf("error event shape: %q", body)
	}
}

// A completed stream: its frames byte for byte, then the closing frame, once.
func TestACompletedOllamaStreamEndsWithExactlyOneDone(t *testing.T) {
	in := `{"model":"m","message":{"role":"assistant","content":"Hel"},"done":false}
{"model":"m","message":{"role":"assistant","content":"lo"},"done":false}
{"model":"m","message":{"role":"assistant","content":""},"done":true,"done_reason":"stop","prompt_eval_count":3,"eval_count":2}
`
	want := `data: {"choices":[{"delta":{"content":"Hel","role":"assistant"},"finish_reason":null,"index":0}],"created":1,"id":"chatcmpl-x","model":"m","object":"chat.completion.chunk"}` + "\n\n" +
		`data: {"choices":[{"delta":{"content":"lo"},"finish_reason":null,"index":0}],"created":1,"id":"chatcmpl-x","model":"m","object":"chat.completion.chunk"}` + "\n\n" +
		`data: {"choices":[{"delta":{},"finish_reason":"stop","index":0}],"created":1,"id":"chatcmpl-x","model":"m","object":"chat.completion.chunk","usage":{"completion_tokens":2,"prompt_tokens":3,"total_tokens":5}}` + "\n\n" +
		"data: [DONE]\n\n"
	rec := httptest.NewRecorder()
	streamOllamaChat(t.Context(), rec, strings.NewReader(in), &ollamaChunker{id: "chatcmpl-x", model: "auto", created: 1})
	if got := rec.Body.String(); got != want {
		t.Fatalf("completed stream:\n got %q\nwant %q", got, want)
	}
	if n := strings.Count(rec.Body.String(), "[DONE]"); n != 1 {
		t.Fatalf("want exactly one closing frame, got %d", n)
	}
}

// noomesh-internal i174: a reply made of reserved tokens only is a backend
// error, never an answer; a stream of them is cut with an error event.
func TestReservedTokensOnlyIsABackendErrorNotAnAnswer(t *testing.T) {
	for s, want := range map[string]bool{
		"<unused49><unused49><unused49>": true,
		" <unused0> \n<unused12>":        true,
		"ok":                             false,
		"":                               false,
		"<unused49> and a word":          false,
		"the <unused3> token":            false,
	} {
		if got := reservedTokensOnly(s); got != want {
			t.Fatalf("reservedTokensOnly(%q) = %v", s, got)
		}
	}
	var g reservedTokenGuard
	for i := 0; i < reservedTokenTripAfter-1; i++ {
		if g.feed("<unused49>", false) {
			t.Fatalf("tripped at %d tokens", i+1)
		}
	}
	if !g.feed("<unused49>", false) {
		t.Fatal("trips at the limit")
	}
	g = reservedTokenGuard{}
	if g.feed("<unused49><unused49>", false) || !g.feed("", true) {
		t.Fatal("a stream that ends with only reserved tokens trips at done")
	}
	g = reservedTokenGuard{}
	if g.feed("Sure", false) || g.feed("<unused49>", false) || g.feed("<unused49><unused49><unused49><unused49><unused49><unused49><unused49><unused49>", true) {
		t.Fatal("real text first: never tripped")
	}
}

func TestProxyRefusesAReservedTokenReplyAndCutsAReservedTokenStream(t *testing.T) {
	garbage := strings.Repeat("<unused49>", 20)
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Stream bool `json:"stream"`
		}
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &req)
		if !req.Stream {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"model":"m","message":{"role":"assistant","content":%q},"done":true,"done_reason":"stop"}`, garbage)
			return
		}
		w.Header().Set("Content-Type", "application/x-ndjson")
		for i := 0; i < 20; i++ {
			fmt.Fprint(w, `{"model":"m","message":{"role":"assistant","content":"<unused49>"},"done":false}`+"\n")
		}
		fmt.Fprint(w, `{"model":"m","message":{"role":"assistant","content":""},"done":true,"done_reason":"stop"}`+"\n")
	}))
	defer mock.Close()
	s := &Server{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		s.proxyOllamaChat(w, r, body, mock.URL, "http", time.Second)
	}))
	defer srv.Close()

	resp, err := http.Post(srv.URL+"/v1/chat/completions", "application/json", strings.NewReader(`{"model":"m","messages":[{"role":"user","content":"hi"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 502 || !strings.Contains(string(body), `"bad_output"`) || strings.Contains(string(body), "<unused49><unused49>") {
		t.Fatalf("whole reply: %d %s", resp.StatusCode, body)
	}

	resp, err = http.Post(srv.URL+"/v1/chat/completions", "application/json", strings.NewReader(`{"model":"m","messages":[{"role":"user","content":"hi"}],"stream":true}`))
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	out := string(body)
	if resp.StatusCode != 200 || !strings.Contains(out, `"bad_output"`) || !strings.HasSuffix(strings.TrimSpace(out), "data: [DONE]") {
		t.Fatalf("stream: %d %s", resp.StatusCode, out)
	}
	if n := strings.Count(out, "<unused49>"); n >= 20 {
		t.Fatalf("the stream was cut, not relayed whole: %d tokens reached the caller", n)
	}
}

// The allowlist runs before the translator (handleInferenceProxy): a
// thinking switch the translator reads must survive it, or it is a silent
// no-op (i183: chat_template_kwargs was stripped for ollama, so
// enable_thinking=false left thinking on). Composed, the two must agree.
func TestThinkingOffSurvivesTheAllowlistIntoTheOllamaBody(t *testing.T) {
	for _, body := range []string{
		`{"model":"x","messages":[],"chat_template_kwargs":{"enable_thinking":false}}`,
		`{"model":"x","messages":[],"reasoning":{"effort":"none"}}`,
		`{"model":"x","messages":[],"reasoning_effort":"none"}`,
		`{"model":"x","messages":[],"think":false}`,
	} {
		filtered := filterBodyForBackend([]byte(body), "ollama")
		req, err := openAIToOllamaChat(filtered)
		if err != nil {
			t.Fatal(err)
		}
		out := decode(t, req.body)
		if v, ok := out["think"]; !ok || v != false {
			t.Errorf("%s: think=%v after the allowlist, want false", body, out["think"])
		}
		for _, k := range []string{"chat_template_kwargs", "reasoning", "reasoning_effort"} {
			if _, ok := out[k]; ok {
				t.Errorf("%s: %s must be consumed by the translator, not sent to ollama", body, k)
			}
		}
	}
}

// i764: the thinking hint (chat_template_kwargs.enable_thinking) is the
// AUTHORITATIVE signal a node gets for "think on this turn", so a model that
// can think still thinks; a model that cannot is answered once more without
// `think` instead of failing.
func TestOllamaThinkingHintThinksWhereItCanAndIsDroppedWhereItCannot(t *testing.T) {
	type seen struct {
		model string
		think any
	}
	var got []seen
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in map[string]any
		_ = json.NewDecoder(r.Body).Decode(&in)
		got = append(got, seen{model: fmt.Sprint(in["model"]), think: in["think"]})
		if th, _ := in["think"].(bool); th && in["model"] != "gemma4:e2b" {
			w.WriteHeader(400)
			fmt.Fprintf(w, `{"error":"%q does not support thinking"}`, in["model"])
			return
		}
		if in["model"] == "broken" {
			w.WriteHeader(500)
			fmt.Fprint(w, `{"error":"model runner crashed"}`)
			return
		}
		if in["stream"] == true {
			fmt.Fprint(w, `{"message":{"role":"assistant","content":"ok"},"done":false}`+"\n")
			fmt.Fprint(w, `{"message":{"role":"assistant","content":""},"done":true,"done_reason":"stop","prompt_eval_count":1,"eval_count":1}`+"\n")
			return
		}
		fmt.Fprint(w, `{"message":{"role":"assistant","content":"ok"},"done":true,"done_reason":"stop","prompt_eval_count":1,"eval_count":1}`)
	}))
	defer mock.Close()
	s := &Server{}
	call := func(body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
		s.proxyOllamaChat(rec, req, []byte(body), mock.URL, "http", 5*time.Second)
		return rec
	}
	ask := func(model string, stream bool) string {
		return fmt.Sprintf(`{"model":%q,"stream":%v,"messages":[{"role":"user","content":"hi"}],"chat_template_kwargs":{"enable_thinking":true}}`, model, stream)
	}

	// A model that can think: think:true reaches it, once, and it answers.
	got = nil
	if rec := call(ask("gemma4:e2b", false)); rec.Code != 200 {
		t.Fatalf("gemma4: %d %s", rec.Code, rec.Body)
	}
	if len(got) != 1 || got[0].think != true {
		t.Fatalf("a thinking-capable model must get think:true on a turn that asks for it, once: %+v", got)
	}

	// A model that cannot: refused with think, answered without it.
	for _, stream := range []bool{false, true} {
		got = nil
		rec := call(ask("qwen2.5:0.5b", stream))
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), "ok") {
			t.Fatalf("qwen stream=%v: %d %s", stream, rec.Code, rec.Body)
		}
		if len(got) != 2 || got[0].think != true || got[1].think != nil {
			t.Fatalf("stream=%v: want think:true then no think, got %+v", stream, got)
		}
	}

	// Any other error is the caller's to see, unretried.
	got = nil
	rec := call(`{"model":"broken","messages":[{"role":"user","content":"hi"}]}`)
	if rec.Code != 500 || !strings.Contains(rec.Body.String(), "model runner crashed") || len(got) != 1 {
		t.Fatalf("another error must pass through once: %d %s %+v", rec.Code, rec.Body, got)
	}
}

func TestWithoutThinkOnlyOnThatRefusalAndOnlyWhenThinkWasAsked(t *testing.T) {
	refusal := `"qwen2.5:0.5b" does not support thinking`
	b, ok := withoutThinkOnRefusal(400, refusal, []byte(`{"model":"qwen2.5:0.5b","think":true,"stream":true}`))
	if !ok || strings.Contains(string(b), "think") || !strings.Contains(string(b), `"stream":true`) {
		t.Fatalf("think must go, the rest stay: %s %v", b, ok)
	}
	for name, c := range map[string]struct {
		status int
		msg    string
		body   string
	}{
		"another status":     {500, refusal, `{"think":true}`},
		"another refusal":    {400, "model 'x' not found", `{"think":true}`},
		"think was false":    {400, refusal, `{"think":false}`},
		"think was not sent": {400, refusal, `{"model":"x"}`},
	} {
		if _, ok := withoutThinkOnRefusal(c.status, c.msg, []byte(c.body)); ok {
			t.Errorf("%s: retried", name)
		}
	}
}
