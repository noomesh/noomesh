// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package mcpsrv

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

// replyServer answers tools/call with a JSON-RPC reply of exactly n bytes.
func replyServer(t *testing.T, n int) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpcRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.ID == nil {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		id := strconv.FormatInt(*req.ID, 10)
		if req.Method != "tools/call" {
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + id + `,"result":{"protocolVersion":"2024-11-05","capabilities":{},"serverInfo":{"name":"f","version":"0"}}}`))
			return
		}
		head := `{"jsonrpc":"2.0","id":` + id + `,"result":{"content":[{"type":"text","text":"`
		tail := `"}]}}`
		_, _ = w.Write([]byte(head + strings.Repeat("a", n-len(head)-len(tail)) + tail))
	}))
}

// Mutation: read without the extra byte (a reply over the limit is cut and
// fails as a parse error), or move the limit.
func TestAReplyAtTheLimitReadsAndOneByteOverIsRefusedByName(t *testing.T) {
	ok := replyServer(t, MaxReplyBytes)
	defer ok.Close()
	if _, err := newHTTPClient(ok.URL, nil, ok.Client()).CallTool(context.Background(), "t", nil); err != nil {
		t.Fatalf("a reply of exactly the limit must read: %v", err)
	}
	over := replyServer(t, MaxReplyBytes+1)
	defer over.Close()
	_, err := newHTTPClient(over.URL, nil, over.Client()).CallTool(context.Background(), "t", nil)
	if err == nil || !strings.HasPrefix(err.Error(), "reply_too_large:") || !strings.Contains(err.Error(), "16 MiB") {
		t.Fatalf("one byte over: %v, want the named reply_too_large refusal", err)
	}
	if strings.Contains(err.Error(), "not JSON-RPC") {
		t.Fatalf("an oversize reply must not surface as a parse error: %v", err)
	}
}
