// SPDX-FileCopyrightText: 2026 Brice Arnould
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// state_test.go: persistence, wire encoding, and key parsing tests.

package state

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestStateRoundTrip(t *testing.T) {
	dir := t.TempDir()

	owner := OwnerState{
		Owner:      "mac",
		Epoch:      7,
		Since:      time.Date(2026, 8, 14, 12, 0, 0, 0, time.UTC),
		Activation: 4,
		Assignments: []StoredAssignment{{
			Assignment: Assignment{Kind: KindScreen, Name: "LG", Assignee: "mac", Prev: "linux", Seq: 7, Input: "F4:50=D1"},
			Activation: 4,
		}},
	}
	subDir := filepath.Join(dir, "nested")
	ownerPath := filepath.Join(subDir, "owner.json")
	if err := Save(ownerPath, owner); err != nil {
		t.Fatalf("Save owner: %v", err)
	}

	var loadedOwner OwnerState
	if err := Load(ownerPath, &loadedOwner); err != nil {
		t.Fatalf("Load owner: %v", err)
	}
	if !reflect.DeepEqual(loadedOwner, owner) {
		t.Errorf("owner round-trip mismatch: got %+v, want %+v", loadedOwner, owner)
	}

	// Overwriting replaces the file cleanly and leaves no temp files behind.
	owner.Owner = "linux"
	owner.Epoch = 8
	if err := Save(ownerPath, owner); err != nil {
		t.Fatalf("overwrite owner: %v", err)
	}
	var overwritten OwnerState
	if err := Load(ownerPath, &overwritten); err != nil {
		t.Fatalf("Load overwritten owner: %v", err)
	}
	if !reflect.DeepEqual(overwritten, owner) {
		t.Errorf("overwritten owner mismatch: got %+v, want %+v", overwritten, owner)
	}
	entries, err := os.ReadDir(subDir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "owner.json" {
		t.Errorf("unexpected files in state dir: %v", entries)
	}

	agent := AgentState{HandledOwner: "linux", HandledActivation: 3, HandledSeqs: map[string]Seq{"hid/mouse": 5}}
	agentPath := filepath.Join(dir, "agent.json")
	if err := Save(agentPath, agent); err != nil {
		t.Fatalf("Save agent: %v", err)
	}

	var loadedAgent AgentState
	if err := Load(agentPath, &loadedAgent); err != nil {
		t.Fatalf("Load agent: %v", err)
	}
	if !reflect.DeepEqual(loadedAgent, agent) {
		t.Errorf("agent round-trip mismatch: got %+v, want %+v", loadedAgent, agent)
	}
}

func TestStateMissingFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "does-not-exist.json")

	var v OwnerState
	if err := Load(path, &v); err != nil {
		t.Fatalf("missing file returned error: %v", err)
	}
	if !reflect.DeepEqual(v, OwnerState{}) {
		t.Errorf("missing file should leave value zero; got %+v", v)
	}
}

func TestStateGarbageFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "garbage.json")
	if err := os.WriteFile(path, []byte("not json"), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	var v OwnerState
	if err := Load(path, &v); err == nil {
		t.Fatal("garbage file should return an error")
	}
}

// Assignment encodes every field without omitempty, so a client decoding into
// a reused struct never keeps a stale value.
func TestAssignmentEncodesEveryField(t *testing.T) {
	data, err := json.Marshal(Assignment{Kind: KindHID, Name: "mouse"})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"kind", "name", "assignee", "prev", "seq", "input", "channel", "arrived"} {
		if !strings.Contains(string(data), `"`+f+`":`) {
			t.Errorf("assignment JSON %s lacks %q", data, f)
		}
	}
}

func TestAssignmentKey(t *testing.T) {
	a := Assignment{Kind: KindScreen, Name: "LG"}
	if a.Key() != (AssignmentKey{KindScreen, "LG"}) || a.Key().String() != "screen/LG" {
		t.Errorf("Key() = %+v / %q", a.Key(), a.Key().String())
	}
}

func TestParseAssignmentKey(t *testing.T) {
	for _, k := range []AssignmentKey{{KindScreen, "LG HDR WQHD"}, {KindHID, "mouse"}, {KindHID, "a/b"}} {
		if got, ok := ParseAssignmentKey(k.String()); !ok || got != k {
			t.Errorf("ParseAssignmentKey(%q) = %+v, %v; want %+v", k.String(), got, ok, k)
		}
	}
	for _, s := range []string{"", "mouse", "led/x", "hid/", "/x"} {
		if got, ok := ParseAssignmentKey(s); ok {
			t.Errorf("ParseAssignmentKey(%q) = %+v, want no key", s, got)
		}
	}
}

func TestValidID(t *testing.T) {
	for _, s := range []string{"mac", "linux-1.local_2", strings.Repeat("a", 64)} {
		if !ValidID(s) {
			t.Errorf("ValidID(%q) = false, want true", s)
		}
	}
	for _, s := range []string{"", ".", "..", "a/b", "bad id", strings.Repeat("a", 65)} {
		if ValidID(s) {
			t.Errorf("ValidID(%q) = true, want false", s)
		}
	}
}
