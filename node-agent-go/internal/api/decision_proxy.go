// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"time"

	dockerpkg "github.com/noomesh/noomesh/node-agent-go/internal/docker"
)

// ─────────────────────────── decision proxy ───────────────────────────
//
// The GATEWAY-facing contract, one item per call:
//
//	POST /decide {model, text, rule, options: [{id, description?}]}
//	  →  {choice: "<id>", probabilities: [{id, p}], usage?}
//
// The LOCAL decider serves POST /v1/systemone, where one question of type
// `choice` names its options as the keys of an object. The proxy translates
// both ways (tests/fixtures/decision_wire.json is one exchange in full) and
// judges nothing: the gateway checks that the choice is one of the caller's
// options and scales the probabilities.
//
// The item, the rule and the options are a caller's text. They are in no
// error and no log line here, and neither is what the decider says: a refusal
// carries a status and a fixed message.

const (
	// decisionQuestion is the name the one question is sent and answered under.
	decisionQuestion = "decision"
	// maxDecisionBody holds the longest item, rule and options the gateway
	// accepts, each character in its longest JSON spelling.
	maxDecisionBody = 256 << 10
	// maxDecisionReply is the most of the decider's answer that is read.
	maxDecisionReply = 256 << 10
	// decisionTimeout bounds one answer; the gateway's own window is shorter.
	decisionTimeout = 60 * time.Second
)

type decisionOption struct {
	ID          string  `json:"id"`
	Description *string `json:"description"`
}

type decisionRequest struct {
	Model   string           `json:"model"`
	Text    string           `json:"text"`
	Rule    string           `json:"rule"`
	Options []decisionOption `json:"options"`
}

type optionProbability struct {
	ID string  `json:"id"`
	P  float64 `json:"p"`
}

type decisionUsage struct {
	PromptTokens     int64 `json:"prompt_tokens"`
	CompletionTokens int64 `json:"completion_tokens"`
}

type decisionReply struct {
	Choice        string              `json:"choice"`
	Probabilities []optionProbability `json:"probabilities"`
	Usage         *decisionUsage      `json:"usage,omitempty"`
}

// parseDecision reads and checks the gateway's body. The errors are fixed
// texts: a parser's own error quotes the body.
func parseDecision(body []byte) (decisionRequest, error) {
	var in decisionRequest
	if err := json.Unmarshal(body, &in); err != nil {
		return in, errors.New("the body is not a decision request")
	}
	if in.Model == "" || in.Text == "" || in.Rule == "" || len(in.Options) < 2 {
		return in, errors.New("a decision needs a model, a text, a rule and two options or more")
	}
	seen := make(map[string]bool, len(in.Options))
	for _, o := range in.Options {
		if o.ID == "" || seen[o.ID] {
			return in, errors.New("every option needs an id of its own")
		}
		seen[o.ID] = true
	}
	return in, nil
}

// optionCriteria is the options as the JSON object the decider reads, in the
// order the caller sent them: a Go map would sort its keys, and the decider
// settles a tie by their order.
func optionCriteria(options []decisionOption) (json.RawMessage, error) {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, o := range options {
		id, err := json.Marshal(o.ID)
		if err != nil {
			return nil, err
		}
		description, err := json.Marshal(o.Description)
		if err != nil {
			return nil, err
		}
		if i > 0 {
			b.WriteByte(',')
		}
		b.Write(id)
		b.WriteByte(':')
		b.Write(description)
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

// buildDecisionRequest is the decider's body for one item.
func buildDecisionRequest(in decisionRequest) ([]byte, error) {
	criteria, err := optionCriteria(in.Options)
	if err != nil {
		return nil, err
	}
	return json.Marshal(map[string]any{
		"model": in.Model,
		"state": in.Text,
		"questions": map[string]any{
			decisionQuestion: map[string]any{
				"type":         "choice",
				"instructions": in.Rule,
				"criteria":     criteria,
			},
		},
	})
}

// readDecisionReply is the decider's answer in the gateway's shape: its choice
// as it said it, and the probability of every listed option it gave one.
func readDecisionReply(raw []byte, options []decisionOption) (decisionReply, error) {
	var out struct {
		Answers map[string]struct {
			Choice        string             `json:"choice"`
			Probabilities map[string]float64 `json:"probabilities"`
		} `json:"answers"`
		Usage struct {
			InputTokens  *int64 `json:"input_tokens"`
			OutputTokens *int64 `json:"output_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return decisionReply{}, errors.New("not the decider's answer")
	}
	answer, ok := out.Answers[decisionQuestion]
	if !ok {
		return decisionReply{}, errors.New("no answer to the question")
	}
	reply := decisionReply{Choice: answer.Choice, Probabilities: make([]optionProbability, 0, len(options))}
	for _, o := range options {
		if p, given := answer.Probabilities[o.ID]; given {
			reply.Probabilities = append(reply.Probabilities, optionProbability{ID: o.ID, P: p})
		}
	}
	if out.Usage.InputTokens != nil && out.Usage.OutputTokens != nil {
		reply.Usage = &decisionUsage{PromptTokens: *out.Usage.InputTokens, CompletionTokens: *out.Usage.OutputTokens}
	}
	return reply, nil
}

// localDeciderDoor is where this node's decider is dialled: its stunnel door,
// which takes a client certificate. "" when no such door runs here; a decider
// without one is not dialled.
func (s *Server) localDeciderDoor(ctx context.Context) string {
	if s.deciderDoor != "" {
		return s.deciderDoor
	}
	door := dockerpkg.StunnelContainerPrefix + "decider"
	for _, name := range s.dockerContainerNames(ctx, false) {
		if name == door {
			return "https://" + door + ":443"
		}
	}
	return ""
}

// handleDecisionProxy puts one decision to this node's decider. The gateway
// routes here by NODE; the decider is never reached from outside the node's
// own docker network.
func (s *Server) handleDecisionProxy(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxDecisionBody))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			jsonError(w, http.StatusRequestEntityTooLarge, "decision_too_large", "the decision is over the size this node takes")
			return
		}
		jsonError(w, http.StatusBadRequest, "read_body_failed", "the body could not be read")
		return
	}
	in, err := parseDecision(body)
	if err != nil {
		jsonError(w, http.StatusBadRequest, "bad_decision_body", err.Error())
		return
	}
	door := s.localDeciderDoor(r.Context())
	if door == "" {
		jsonError(w, http.StatusServiceUnavailable, "no_local_decider", "no decider is running on this node")
		return
	}
	payload, err := buildDecisionRequest(in)
	if err != nil {
		jsonError(w, http.StatusBadRequest, "bad_decision_body", "the decision could not be written for the decider")
		return
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, door+"/v1/systemone", bytes.NewReader(payload))
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "bad_decider_url", "the decider's address is not usable")
		return
	}
	req.Header.Set("Content-Type", "application/json")

	// The door requires a client certificate: present the node leaf.
	resp, err := s.backendClient(door, decisionTimeout).Do(req)
	if err != nil {
		slog.Warn("the decider did not answer", "err", err)
		jsonError(w, http.StatusBadGateway, "decider_unreachable", "the local decider did not answer")
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		slog.Warn("the decider refused a decision", "status", resp.StatusCode)
		passDeciderRefusal(w, resp)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxDecisionReply+1))
	if err != nil || len(raw) > maxDecisionReply {
		jsonError(w, http.StatusBadGateway, "bad_decider_reply", "the decider's answer could not be read whole")
		return
	}
	reply, err := readDecisionReply(raw, in.Options)
	if err != nil {
		jsonError(w, http.StatusBadGateway, "bad_decider_reply", err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(reply)
}

// passDeciderRefusal answers with the decider's status where the gateway acts
// on it: the request is at fault (400, 413), or the decider is busy, loading
// or held (429, 503, with its Retry-After). Anything else is a 502.
func passDeciderRefusal(w http.ResponseWriter, resp *http.Response) {
	status := http.StatusBadGateway
	switch resp.StatusCode {
	case http.StatusBadRequest, http.StatusRequestEntityTooLarge:
		status = resp.StatusCode
	case http.StatusTooManyRequests, http.StatusServiceUnavailable:
		status = resp.StatusCode
		if wait := resp.Header.Get("Retry-After"); wait != "" {
			w.Header().Set("Retry-After", wait)
		}
	}
	jsonError(w, status, "decider_refused", "the local decider did not take the decision")
}
