// SPDX-FileCopyrightText: 2026 Brice Arnould
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// server.go: coordinator HTTP API, ownership state, liveness, and long-poll.

package server

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/unbrice/soft-kvm/hidpp"
	"github.com/unbrice/soft-kvm/identity"
	"github.com/unbrice/soft-kvm/state"
)

// DefaultWaitTimeout is how long GET /wait blocks before returning 204. Must
// be smaller than client.WaitClientTimeout so the server fires first.
const DefaultWaitTimeout = 50 * time.Second

// LiveGraceTime is how long a host stays live after its last /wait closed.
// Every wake and 204 closes the long-poll and the agent re-opens it one /state
// round trip later; without the grace, peers reading /state in that gap would
// see the assignee offline and refuse to give away.
const LiveGraceTime = 30 * time.Second

// MaxTakes bounds the takes of one POST /take.
const MaxTakes = 16

// maxBody bounds JSON request bodies: MaxTakes entries are a few KiB at most.
const maxBody = 64 << 10

// maxNameRunes bounds an assignment's name in runes.
const maxNameRunes = 64

// validInput matches a screen take's VCP:SRC=VAL wire encoding (three hex bytes).
var validInput = regexp.MustCompile(`^[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}=[0-9A-Fa-f]{2}$`)

// Server owns the coordinator state, assignments, and liveness, and serves the
// /claim, /take, /arrived, /state, and /wait endpoints.
type Server struct {
	mu         sync.Mutex
	token      string
	statePath  string
	owner      string
	epoch      int64
	since      time.Time
	activation int64
	// assignments is the last take per (kind, name), paired with the activation
	// under which it was taken.
	assignments map[state.AssignmentKey]state.StoredAssignment
	// serverID is a random UUID regenerated on every process start so clients
	// can distinguish a coordinator restart from an ownership change.
	serverID    string
	waiters     map[string]int
	lastWait    map[string]time.Time // when each host's last /wait closed
	broadcast   chan struct{}        // closed and replaced under mu on every state change
	waitTimeout time.Duration
}

// NewServer loads persisted coordinator state from statePath. A missing file
// starts a fresh server (owner="", epoch=0); a corrupt or truncated file logs a
// warning and starts fresh the same way so a power cut cannot crash-loop the
// service.
func NewServer(statePath, token string) *Server {
	var persisted state.OwnerState
	if err := state.Load(statePath, &persisted); err != nil {
		slog.Warn("corrupt state file, starting fresh", "path", statePath, "error", err)
		persisted = state.OwnerState{}
	}

	s := &Server{
		token:       token,
		statePath:   statePath,
		owner:       persisted.Owner,
		epoch:       persisted.Epoch,
		since:       persisted.Since,
		activation:  persisted.Activation,
		assignments: make(map[state.AssignmentKey]state.StoredAssignment, len(persisted.Assignments)),
		serverID:    newUUID(),
		waiters:     make(map[string]int),
		lastWait:    make(map[string]time.Time),
		broadcast:   make(chan struct{}),
		waitTimeout: DefaultWaitTimeout,
	}
	for _, a := range persisted.Assignments {
		s.assignments[a.Key()] = a
	}
	return s
}

// isLiveLocked reports whether id has an open /wait, or closed its last one
// within the grace. Caller must hold s.mu.
func (s *Server) isLiveLocked(id string) bool {
	if s.waiters[id] > 0 {
		return true
	}
	last, ok := s.lastWait[id]
	return ok && time.Since(last) < LiveGraceTime
}

// liveLocked builds the /state live map: the owner is always present, every
// other host only while live. It drops expired grace entries. Caller must hold
// s.mu.
func (s *Server) liveLocked() map[string]bool {
	live := make(map[string]bool, len(s.waiters)+1)
	live[s.owner] = false
	for id := range s.waiters {
		live[id] = true
	}
	for id := range s.lastWait {
		if s.isLiveLocked(id) {
			live[id] = true
		} else {
			delete(s.lastWait, id)
		}
	}
	return live
}

// SetWaitTimeout configures the long-poll timeout. Exported for tests.
func (s *Server) SetWaitTimeout(d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.waitTimeout = d
}

// SetWaiterCount is a test hook that makes id appear live with the given
// waiter count.
func (s *Server) SetWaiterCount(id string, n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n <= 0 {
		delete(s.waiters, id)
		return
	}
	s.waiters[id] = n
}

// WaiterCount returns the number of registered waiters for id. Exported for
// tests.
func (s *Server) WaiterCount(id string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.waiters[id]
}

// newUUID returns a random UUIDv4 as a hyphenated hex string.
func newUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(fmt.Errorf("crypto/rand.Read: %w", err))
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// Handler returns the http.Handler for the coordinator endpoints.
// Authentication is mutual TLS: the server only accepts a client certificate
// signed by the secret-derived CA, and clients pin the secret-derived server
// identity.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /claim/{id}", s.handleClaim)
	mux.HandleFunc("POST /take/{id}", s.handleTake)
	mux.HandleFunc("POST /arrived/{id}", s.handleArrived)
	mux.HandleFunc("GET /state", s.handleState)
	mux.HandleFunc("GET /wait", s.handleWait)
	return mux
}

// handleClaim implements POST /claim/{id}. A change of owner bumps activation
// and epoch; so does ?retake=true on the current owner (used by `activate`).
// Either requires a live agent for id unless ?force=true.
func (s *Server) handleClaim(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !state.ValidID(id) {
		writeError(w, http.StatusBadRequest, "invalid id")
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	retake := queryBool(r, "retake")
	if id == s.owner && !retake {
		writeJSON(w, http.StatusOK, map[string]any{
			"owner":   s.owner,
			"epoch":   s.epoch,
			"changed": false,
		})
		return
	}

	if !s.isLiveLocked(id) && !queryBool(r, "force") {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("no live agent for %s", id))
		return
	}

	old := s.owner
	if old != id {
		s.owner = id
		s.since = time.Now().UTC()
	}
	s.activation++
	s.bumpLocked(true)
	slog.Info("claimed", "from", old, "to", s.owner,
		"epoch", s.epoch, "activation", s.activation, "retake", retake)

	writeJSON(w, http.StatusOK, map[string]any{
		"owner":   s.owner,
		"epoch":   s.epoch,
		"changed": true,
	})
}

// takeRequest is the body of POST /take/{id}.
type takeRequest struct {
	Activation int64        `json:"activation"`
	Takes      []state.Take `json:"takes"`
}

// handleTake implements POST /take/{id}. Only the current owner under the
// current activation may take (409 otherwise, fencing stale activations after
// a flip). Identical takes under the same activation are no-ops so restarted
// agents re-post for free.
func (s *Server) handleTake(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !state.ValidID(id) {
		writeError(w, http.StatusBadRequest, "invalid id")
		return
	}
	var req takeRequest
	if err := decodeBody(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := validateTakes(req.Takes); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if id != s.owner || req.Activation != s.activation {
		slog.Info("take refused", "id", id, "owner", s.owner,
			"activation", req.Activation, "current", s.activation)
		writeError(w, http.StatusConflict, "not the owner under this activation")
		return
	}

	next := s.epoch + 1
	changed := false
	for _, t := range req.Takes {
		old, held := s.assignments[t.Key()]
		input := strings.ToUpper(t.Input)
		if held && old.Assignee == id && old.Input == input && old.Channel == t.Channel &&
			old.Activation == req.Activation {
			continue
		}
		a := state.Assignment{
			Kind: t.Kind, Name: t.Name, Assignee: id, Seq: state.Seq(next),
			Input: input, Channel: t.Channel, Arrived: t.Arrived && t.Kind == state.KindHID,
		}
		if held {
			a.Prev = old.Prev
			if old.Assignee != id {
				a.Prev = old.Assignee
			}
		}
		s.assignments[t.Key()] = state.StoredAssignment{Assignment: a, Activation: req.Activation}
		changed = true
		slog.Info("take recorded", "kind", a.Kind, "name", a.Name, "assignee", id,
			"prev", a.Prev, "seq", a.Seq, "input", a.Input, "channel", a.Channel, "arrived", a.Arrived)
	}
	s.bumpLocked(changed)
	writeJSON(w, http.StatusOK, map[string]any{"epoch": s.epoch, "changed": changed})
}

// arrivedRequest is the body of POST /arrived/{id}.
type arrivedRequest struct {
	Arrivals []state.Arrival `json:"arrivals"`
}

// handleArrived implements POST /arrived/{id}: the assignee reports that a
// device it took is linked locally. Arrivals not matching a current HID
// assignment at the exact seq are ignored.
func (s *Server) handleArrived(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !state.ValidID(id) {
		writeError(w, http.StatusBadRequest, "invalid id")
		return
	}
	var req arrivedRequest
	if err := decodeBody(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	changed := false
	for _, arr := range req.Arrivals {
		if arr.Kind != state.KindHID {
			continue
		}
		key := state.AssignmentKey{Kind: arr.Kind, Name: arr.Name}
		a, ok := s.assignments[key]
		if !ok || a.Assignee != id || a.Seq != arr.Seq || a.Arrived {
			continue
		}
		a.Arrived = true
		s.assignments[key] = a
		changed = true
		slog.Info("arrived", "kind", a.Kind, "name", a.Name, "assignee", id, "seq", a.Seq)
	}
	s.bumpLocked(changed)
	writeJSON(w, http.StatusOK, map[string]any{"epoch": s.epoch, "changed": changed})
}

// bumpLocked ends a mutation: when changed, one epoch step, persisted, and
// every waiter woken. Caller must hold s.mu.
func (s *Server) bumpLocked(changed bool) {
	if !changed {
		return
	}
	s.epoch++
	s.persist()
	s.wake()
}

// validateTakes checks the wire shape of a POST /take payload, not hardware
// safety policy: which VCP:SRC pairs are permitted to write (Input Source vs.
// dangerous VCP codes like factory reset or power) is enforced by each host's
// screen writer.
func validateTakes(takes []state.Take) error {
	if len(takes) > MaxTakes {
		return fmt.Errorf("%d takes, at most %d", len(takes), MaxTakes)
	}
	seen := make(map[state.AssignmentKey]struct{}, len(takes))
	for _, t := range takes {
		if t.Kind != state.KindScreen && t.Kind != state.KindHID {
			return fmt.Errorf("invalid kind %q", t.Kind)
		}
		if n := utf8.RuneCountInString(t.Name); n < 1 || n > maxNameRunes ||
			strings.IndexFunc(t.Name, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
			return fmt.Errorf("invalid name %q: want 1-%d printable characters", t.Name, maxNameRunes)
		}
		if _, dup := seen[t.Key()]; dup {
			return fmt.Errorf("%s/%s taken twice", t.Kind, t.Name)
		}
		seen[t.Key()] = struct{}{}
		switch t.Kind {
		case state.KindScreen:
			if !validInput.MatchString(t.Input) || t.Channel != 0 {
				return fmt.Errorf("invalid screen take %q: want input VCP:SRC=VAL as three hex bytes", t.Name)
			}
		case state.KindHID:
			if t.Input != "" || t.Channel < 1 || t.Channel > hidpp.MaxChannel {
				return fmt.Errorf("invalid hid take %q: want channel 1-%d and no input", t.Name, hidpp.MaxChannel)
			}
		}
	}
	return nil
}

// decodeBody reads a bounded JSON request body into v. json.Unmarshal rejects
// trailing non-whitespace tokens natively.
func decodeBody(w http.ResponseWriter, r *http.Request, v any) error {
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		return fmt.Errorf("invalid body: %w", err)
	}
	if err := json.Unmarshal(data, v); err != nil {
		return fmt.Errorf("invalid body: %w", err)
	}
	return nil
}

// queryBool reads a flag such as ?force=true; "1" is accepted too.
func queryBool(r *http.Request, name string) bool {
	v := r.URL.Query().Get(name)
	return v == "true" || v == "1"
}

// writeError answers with a JSON error body.
func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// handleState implements GET /state.
func (s *Server) handleState(w http.ResponseWriter, r *http.Request) {
	st := s.CurrentState()
	writeJSON(w, http.StatusOK, st)
}

// CurrentState returns a snapshot of ServerState; caller must not mutate it.
func (s *Server) CurrentState() state.ServerState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.serverStateLocked()
}

// handleWait implements GET /wait?epoch=N&id=<me>: if epoch differs, refreshes
// id's liveness grace and returns 200 immediately; else registers id as live
// and waits for an epoch change (200), waitTimeout (204), or cancellation.
func (s *Server) handleWait(w http.ResponseWriter, r *http.Request) {
	epochStr := r.URL.Query().Get("epoch")
	id := r.URL.Query().Get("id")

	if epochStr == "" || id == "" {
		writeError(w, http.StatusBadRequest, "missing epoch or id")
		return
	}
	if !state.ValidID(id) {
		writeError(w, http.StatusBadRequest, "invalid id")
		return
	}
	epoch, err := strconv.ParseInt(epochStr, 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid epoch")
		return
	}

	s.mu.Lock()
	if epoch != s.epoch {
		// Refresh liveness even on immediate stale-epoch returns so a host
		// catching up across rapid epoch steps stays marked live.
		s.lastWait[id] = time.Now()
		owner, curEpoch := s.owner, s.epoch
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"owner": owner, "epoch": curEpoch})
		return
	}

	s.waiters[id]++
	bc := s.broadcast
	timeout := s.waitTimeout
	slog.Debug("wait registered", "id", id, "epoch", s.epoch)
	s.mu.Unlock()

	defer s.deregisterWaiter(id)

	if timeout <= 0 {
		timeout = DefaultWaitTimeout
	}

	select {
	case <-bc:
		s.mu.Lock()
		owner, curEpoch := s.owner, s.epoch
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"owner": owner, "epoch": curEpoch})
	case <-time.After(timeout):
		w.WriteHeader(http.StatusNoContent)
	case <-r.Context().Done():
	}
}

// deregisterWaiter decrements id's active /wait count and starts its
// LiveGraceTime window when the last /wait for id closes.
func (s *Server) deregisterWaiter(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.waiters[id]--
	if s.waiters[id] <= 0 {
		delete(s.waiters, id)
		s.lastWait[id] = time.Now()
	}
	slog.Debug("wait deregistered", "id", id)
}

// serverStateLocked returns the ServerState snapshot while s.mu is held. The
// assignments are sorted by kind, then name, and never nil.
func (s *Server) serverStateLocked() state.ServerState {
	return state.ServerState{
		Owner:       s.owner,
		Epoch:       s.epoch,
		Since:       s.since,
		Activation:  s.activation,
		Live:        s.liveLocked(),
		ServerID:    s.serverID,
		Assignments: s.assignmentsLocked(),
	}
}

// assignmentsLocked lists the assignments sorted by kind, then name. Caller
// must hold s.mu.
func (s *Server) assignmentsLocked() []state.Assignment {
	assignments := make([]state.Assignment, 0, len(s.assignments))
	for _, a := range s.assignments {
		assignments = append(assignments, a.Assignment)
	}
	slices.SortFunc(assignments, func(a, b state.Assignment) int {
		return cmpKeys(a.Key(), b.Key())
	})
	return assignments
}

func cmpKeys(a, b state.AssignmentKey) int {
	if c := strings.Compare(a.Kind, b.Kind); c != 0 {
		return c
	}
	return strings.Compare(a.Name, b.Name)
}

// wake closes the current broadcast channel and replaces it. Caller must hold s.mu.
func (s *Server) wake() {
	close(s.broadcast)
	s.broadcast = make(chan struct{})
}

// Run serves HTTPS on addr ("[IP:]PORT") until ctx is cancelled, then shuts
// down gracefully. The TLS server identity and client CA are derived from the
// shared secret. WriteTimeout is 0 so long-running /wait polls are never cut
// off, and BaseContext ties every request context to ctx so a single cancel
// unblocks all in-flight /wait handlers and lets Shutdown finish in
// milliseconds. Returns nil on ctx cancellation.
func (s *Server) Run(ctx context.Context, addr string) error {
	tlsCfg, err := identity.ServerTLSConfig(s.token)
	if err != nil {
		return fmt.Errorf("derive TLS identity: %w", err)
	}
	srv := &http.Server{
		Addr:              addr,
		Handler:           s.Handler(),
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout:      0,
		BaseContext: func(net.Listener) context.Context {
			return ctx
		},
	}

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.ListenAndServeTLS("", "")
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		shutdownErr := srv.Shutdown(shutdownCtx)
		if shutdownErr != nil {
			_ = srv.Close()
		}
		serveErr := <-errCh
		if shutdownErr != nil {
			return shutdownErr
		}
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			return serveErr
		}
		return nil
	case err := <-errCh:
		return err
	}
}

// writeJSON sets Content-Type, writes status, and encodes v to w. A marshal
// error is a programming bug — every payload here is a JSON-safe value — so it
// panics before writing headers. A write error means the client is already gone
// and is ignored.
func writeJSON(w http.ResponseWriter, status int, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

// persist atomically saves the ownership state and assignments to statePath. A
// write failure is logged and does not block or revert the in-memory state.
// Caller must hold s.mu.
func (s *Server) persist() {
	stored := make([]state.StoredAssignment, 0, len(s.assignments))
	for _, a := range s.assignments {
		stored = append(stored, a)
	}
	slices.SortFunc(stored, func(a, b state.StoredAssignment) int { return cmpKeys(a.Key(), b.Key()) })
	err := state.Save(s.statePath, state.OwnerState{
		Owner:       s.owner,
		Epoch:       s.epoch,
		Since:       s.since,
		Activation:  s.activation,
		Assignments: stored,
	})
	if err != nil {
		slog.Error("failed to persist state", "path", s.statePath, "error", err)
	}
}
