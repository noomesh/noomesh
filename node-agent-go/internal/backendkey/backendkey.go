// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

// Package backendkey splits a backend key into its KIND and its LANE.
//
// A node runs engines of a kind (vllm, ollama, llamacpp, ...). The backend
// string every record carries is that kind for the default lane ("vllm",
// every row there is today) and "<kind>:<lane>" for a named lane ("vllm:b").
// The key rides in the existing backend string, so anything that counts,
// remembers or holds per backend keeps working on the whole key.
//
// Contract:
//   - one separator, ':'; at most one per key; both parts non-empty;
//   - a lane name matches ^[a-z0-9]{1,12}$ and is not "secondary"
//     ("vllm-secondary" is a kind of its own);
//   - code that asks "is this a vLLM?" asks IsKind / IsVLLM, never
//     == "vllm"; code that asks "is this the same backend?" compares whole
//     keys;
//   - a malformed key has no kind: KindOf returns the whole string, which no
//     engine is named, so it matches nothing;
//   - a container, host, directory or volume name derives from kind and lane
//     (via Parse), never from the raw key.
//
// The Rust twin is gateway-rust/src/backend_key.rs; the two case tables
// (parseCases here, PARSE_CASES there) are kept textually parallel.
package backendkey

import (
	"errors"
	"strings"
)

// Sep is the kind/lane separator.
const Sep = ":"

// ReservedLane is a lane name that is not available.
const ReservedLane = "secondary"

// MaxLaneLen is the longest lane name.
const MaxLaneLen = 12

// Why a key is not "<kind>" or "<kind>:<lane>".
var (
	ErrEmpty             = errors.New("backend key is empty")
	ErrEmptyKind         = errors.New("backend key has no kind before the separator")
	ErrEmptyLane         = errors.New("backend key has no lane after the separator")
	ErrTooManySeparators = errors.New("backend key has more than one separator")
	ErrInvalidLane       = errors.New("lane is not [a-z0-9]{1,12} or is reserved")
)

// ValidLane reports whether name can be a lane name: ^[a-z0-9]{1,12}$, not
// "secondary".
func ValidLane(name string) bool {
	if name == "" || len(name) > MaxLaneLen || name == ReservedLane {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

// Parse returns key as (kind, lane, error). The lane is "" for the default
// lane.
func Parse(key string) (kind, lane string, err error) {
	if key == "" {
		return "", "", ErrEmpty
	}
	kind, lane, found := strings.Cut(key, Sep)
	if !found {
		return key, "", nil
	}
	if strings.Contains(lane, Sep) {
		return "", "", ErrTooManySeparators
	}
	if kind == "" {
		return "", "", ErrEmptyKind
	}
	if lane == "" {
		return "", "", ErrEmptyLane
	}
	if !ValidLane(lane) {
		return "", "", ErrInvalidLane
	}
	return kind, lane, nil
}

// KindOf is the engine kind of key. A malformed key has no kind: the whole
// string comes back, so it equals no engine name.
func KindOf(key string) string {
	kind, _, err := Parse(key)
	if err != nil {
		return key
	}
	return kind
}

// LaneOf is the lane of key: "" for the default lane and for a malformed key.
func LaneOf(key string) string {
	_, lane, err := Parse(key)
	if err != nil {
		return ""
	}
	return lane
}

// IsKind reports whether key is a (well-formed) key of engine kind kind, any
// lane.
func IsKind(key, kind string) bool {
	return KindOf(key) == kind
}

// IsVLLM reports whether key runs the pinned vLLM image: kind vllm or
// vllm-secondary.
func IsVLLM(key string) bool {
	return IsKind(key, "vllm") || IsKind(key, "vllm-secondary")
}

// Join is the key of kind on lane ("": the default lane, the bare kind).
func Join(kind, lane string) string {
	if lane == "" {
		return kind
	}
	return kind + Sep + lane
}
