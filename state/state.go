// SPDX-FileCopyrightText: 2026 Brice Arnould
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// state.go: coordinator/agent wire types and atomic JSON persistence.

// Package state defines the JSON wire types exchanged between the coordinator
// and host agents, the on-disk state records, and crash-safe JSON persistence.
package state

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// idRE matches valid host identifiers on the wire: 1-64 ASCII letters, digits,
// dots, underscores, or hyphens.
var idRE = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// ValidID reports whether s is a valid host identifier accepted by the
// coordinator API and agent flags. "." and ".." are rejected so URL path
// parameters cannot be canonicalized away by http.ServeMux.
func ValidID(s string) bool { return s != "." && s != ".." && idRE.MatchString(s) }

// Assignment kinds identify what a take targets: a shared monitor or a HID
// peripheral.
const (
	KindScreen = "screen"
	KindHID    = "hid"
)

// AssignmentKey identifies an assignment: a monitor and a device may share a
// name.
type AssignmentKey struct{ Kind, Name string }

// String renders the key as "kind/name", the form agent.json stores it in.
func (k AssignmentKey) String() string { return k.Kind + "/" + k.Name }

// ParseAssignmentKey reads the "kind/name" form back; ok is false for any other
// string. A name may contain "/", a kind never does.
func ParseAssignmentKey(s string) (AssignmentKey, bool) {
	kind, name, ok := strings.Cut(s, "/")
	if !ok || name == "" || (kind != KindScreen && kind != KindHID) {
		return AssignmentKey{}, false
	}
	return AssignmentKey{kind, name}, true
}

// Seq identifies one recording of an assignment: the server sets it to the
// epoch at which it recorded the take. Clients treat it as opaque and compare
// for equality only, because a restored or reset server state file can move
// epochs backwards.
type Seq int64

// Assignment is the server's record of the last take for one (kind, name). No
// field uses omitempty: every field is always encoded so a client decoding into
// a reused struct cannot retain a stale value.
type Assignment struct {
	Kind     string `json:"kind"`
	Name     string `json:"name"`
	Assignee string `json:"assignee"`
	// Prev is the assignee before this one, empty on a first take.
	Prev string `json:"prev"`
	// Seq changes every time the assignment is recorded anew.
	Seq Seq `json:"seq"`
	// Input is a screen's VCP:SRC=VAL write, empty for a device.
	Input string `json:"input"`
	// Channel is a device's Easy-Switch channel, 0 for a screen.
	Channel uint8 `json:"channel"`
	// Arrived is set once the assignee holds the device's link.
	Arrived bool `json:"arrived"`
}

// Key returns the assignment's identity.
func (a Assignment) Key() AssignmentKey { return AssignmentKey{a.Kind, a.Name} }

// Take is one item of a POST /take request: what the owner asks to come to it.
type Take struct {
	Kind    string `json:"kind"`
	Name    string `json:"name"`
	Input   string `json:"input"`
	Channel uint8  `json:"channel"`
	Arrived bool   `json:"arrived"`
}

// Key returns the identity of the assignment the take addresses.
func (t Take) Key() AssignmentKey { return AssignmentKey{t.Kind, t.Name} }

// Arrival is one item of a POST /arrived request: the assignee reports the link
// of the device held at Seq.
type Arrival struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
	Seq  Seq    `json:"seq"`
}

// ServerState is the JSON wire format of GET /state and the input to the
// agent's state machine. Clients treat Epoch, Activation, and every Seq as
// opaque — adopt whatever the server returns and compare for equality only,
// since a restored or reset state.json can move them backwards.
type ServerState struct {
	Owner      string          `json:"owner"`
	Epoch      int64           `json:"epoch"`
	Since      time.Time       `json:"since"`
	Activation int64           `json:"activation"`
	Live       map[string]bool `json:"live"`
	ServerID   string          `json:"server_id"`
	// Assignments is sorted by kind, then name, and never nil in JSON.
	Assignments []Assignment `json:"assignments"`
}

// OwnerState is the coordinator's persisted state (state.json). Each stored
// assignment also records the activation it was taken under so the server can
// treat re-posted takes from a restarted agent as idempotent across restarts;
// clients never see that per-assignment activation on the wire.
type OwnerState struct {
	Owner       string             `json:"owner"`
	Epoch       int64              `json:"epoch"`
	Since       time.Time          `json:"since"`
	Activation  int64              `json:"activation"`
	Assignments []StoredAssignment `json:"assignments"`
}

// StoredAssignment is an Assignment as persisted on disk, paired with the
// activation under which it was taken.
type StoredAssignment struct {
	Assignment
	Activation int64 `json:"activation"`
}

// AgentState is the agent's persisted record (agent.json) of what it has
// already handled: the ownership transition whose activation or deactivation
// commands last ran, and the seq of the last assignment handled per resource.
// An agent starting with no local record adopts current assignments without
// switching (reconciling -A only if its own startup claim won ownership).
type AgentState struct {
	HandledOwner      string `json:"handled_owner"`
	HandledActivation int64  `json:"handled_activation"`
	// HandledSeqs maps "kind/name" to the seq of the last assignment handled.
	HandledSeqs map[string]Seq `json:"handled_seqs"`
}

// Load reads JSON from path into v. A missing file is not an error: v is left
// untouched (fresh install). On any other error (such as a truncated or corrupt
// state file after a power cut), the caller must discard v (it may be partially
// decoded) and start from the zero value so the service does not crash-loop.
func Load(path string, v any) error {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}

// Save writes v as JSON to path atomically and crash-durably: write to a temp
// file in the same directory, fsync the file, rename over path, and fsync the
// parent directory.
func Save(path string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".soft-kvm-*.tmp")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	// Fsync the directory so the rename itself is crash-durable.
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}
