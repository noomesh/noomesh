// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package api

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func openedFile(body string, declared int64, ctype string) *http.Response {
	h := http.Header{}
	h.Set("Content-Type", ctype)
	return &http.Response{StatusCode: 200, ContentLength: declared, Header: h, Body: io.NopCloser(strings.NewReader(body))}
}

func aborted(f func()) (did bool) {
	defer func() {
		if r := recover(); r != nil {
			did = r == http.ErrAbortHandler
		}
	}()
	f()
	return false
}

// A declared length over the limit is refused with 413 before any byte moves.
func TestStreamFileRefusesADeclaredOverLimitFileWith413(t *testing.T) {
	rec := httptest.NewRecorder()
	streamFile(rec, openedFile(strings.Repeat("x", 20), 20, "text/plain"), 10)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status %d, want 413", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "xxxx") {
		t.Fatal("no file byte may be sent with the refusal")
	}
}

// A file that runs over the limit with no declared length is cut off by
// aborting the reply, not by ending it cleanly.
func TestStreamFileAbortsAnUndeclaredOverLimitFile(t *testing.T) {
	rec := httptest.NewRecorder()
	if !aborted(func() { streamFile(rec, openedFile(strings.Repeat("x", 20), -1, "text/plain"), 10) }) {
		t.Fatal("an over-limit stream must abort the reply")
	}
}

// A body that ends short of its declared length is a failed transfer.
func TestStreamFileAbortsABodyShorterThanDeclared(t *testing.T) {
	rec := httptest.NewRecorder()
	if !aborted(func() { streamFile(rec, openedFile("abc", 10, "text/plain"), 100) }) {
		t.Fatal("a short body must abort the reply")
	}
}

// A good file passes whole, always labelled opaque whatever the server said.
func TestStreamFilePassesTheBytesAsOpaque(t *testing.T) {
	rec := httptest.NewRecorder()
	streamFile(rec, openedFile("hello", 5, "text/html"), 10)
	if rec.Code != http.StatusOK || rec.Body.String() != "hello" {
		t.Fatalf("code %d body %q", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Content-Type"); got != "application/octet-stream" {
		t.Fatalf("content type %q, want opaque", got)
	}
	if got := rec.Header().Get("Content-Length"); got != "5" {
		t.Fatalf("content length %q", got)
	}
}
