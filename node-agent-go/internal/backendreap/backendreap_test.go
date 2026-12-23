// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 PersonifAI LLC

package backendreap

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"
)

var at = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

func pair(id string) Leftover {
	return Leftover{Backend: "ollama", Container: "noo-ollama", ContainerID: id, Sidecars: []string{"noo-stunnel-ollama"},
		Created: "2026-11-25T10:00:00Z", SeenSince: "2026-12-01T09:50:00Z", Reason: "adopted", RemovesAt: "2026-12-01T10:00:00Z", GraceSecs: 600}
}

func reported() []Leftover { ls, _, _ := ReportLeftovers(at); return ls }

// A list judged from containers read before a removal does not bring the
// removed container back; a new container under the same name is reported.
func TestAJudgementOlderThanARemovalDoesNotListTheRemovedContainer(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	RecordRemovedLeftover("ollama", "id-1", []string{"noo-ollama", "noo-stunnel-ollama"}, "adopted", "stop-backend", at)
	SetLeftovers([]Leftover{pair("id-1")})
	if ls := reported(); len(ls) != 0 {
		t.Fatalf("listed %+v", ls)
	}
	SetLeftovers([]Leftover{pair("id-2")})
	if ls := reported(); len(ls) != 1 || ls[0].ContainerID != "id-2" {
		t.Fatalf("a new container under the same name: %+v", ls)
	}
}

// A removal that took the backend container and not its door leaves the door
// on the list, by its own name.
func TestADoorThatStayedIsListedAfterItsBackendIsRemoved(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	SetLeftovers([]Leftover{pair("id-1")})
	RecordRemovedLeftover("ollama", "id-1", []string{"noo-ollama"}, "adopted", "sweep", at)
	ls := reported()
	if len(ls) != 1 || ls[0].Container != "noo-stunnel-ollama" || len(ls[0].Sidecars) != 0 || ls[0].ContainerID != "" || ls[0].RemovesAt != "" {
		t.Fatalf("listed %+v", ls)
	}
}

// Releases mix during a roll. What an older reader knows is unchanged beside
// the new keys, and an entry without them reads as one that reports none.
func TestLeftoverEntriesDecodeAcrossReleases(t *testing.T) {
	type older struct {
		Backend   string   `json:"backend"`
		Container string   `json:"container"`
		Sidecars  []string `json:"sidecars,omitempty"`
		Created   string   `json:"created"`
		SeenSince string   `json:"seen_since"`
		Reason    string   `json:"reason"`
		RemovesAt string   `json:"removes_at,omitempty"`
	}
	n := pair("id-1")
	want := older{n.Backend, n.Container, n.Sidecars, n.Created, n.SeenSince, n.Reason, n.RemovesAt}
	b, _ := json.Marshal(n)
	var o older
	if err := json.Unmarshal(b, &o); err != nil || !reflect.DeepEqual(o, want) {
		t.Fatalf("older reader: %+v %v", o, err)
	}
	var keys map[string]any
	_ = json.Unmarshal(b, &keys)
	if keys["container_id"] != "id-1" || keys["grace_secs"] != float64(600) {
		t.Fatalf("keys %v", keys)
	}
	b, _ = json.Marshal(want)
	var back Leftover
	if err := json.Unmarshal(b, &back); err != nil || back.ContainerID != "" || back.GraceSecs != 0 || back.Container != "noo-ollama" {
		t.Fatalf("newer reader: %+v %v", back, err)
	}
}
