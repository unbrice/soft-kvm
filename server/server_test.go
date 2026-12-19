// SPDX-FileCopyrightText: 2026 Brice Arnould
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// server_test.go: coordinator HTTP API, persistence, and long-poll tests.

package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/unbrice/soft-kvm/client"
	"github.com/unbrice/soft-kvm/identity"
	"github.com/unbrice/soft-kvm/server"
	"github.com/unbrice/soft-kvm/state"
)

const testToken = "test-token-12345"

type testEnv struct {
	s    *server.Server
	c    *client.Client
	raw  *http.Client
	base string
}

// runSync runs fn inside a testing/synctest bubble whose fake clock has been
// advanced into identity's certificate validity window (2026-2126).
func runSync(t *testing.T, fn func(*testing.T)) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		if d := time.Until(time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)); d > 0 {
			time.Sleep(d)
		}
		fn(t)
	})
}

func newMTLSClient(t *testing.T, h http.Handler, serverToken, clientToken string) *http.Client {
	t.Helper()
	srvTLS, err := identity.ServerTLSConfig(serverToken)
	if err != nil {
		t.Fatalf("ServerTLSConfig: %v", err)
	}
	cliTLS, err := identity.ClientTLSConfig(clientToken)
	if err != nil {
		t.Fatalf("ClientTLSConfig: %v", err)
	}
	srv := httptest.NewTestServer(t, h)
	srv.TLS = srvTLS
	baseCtx := t.Context()
	srv.Config.BaseContext = func(net.Listener) context.Context { return baseCtx }
	hc := srv.Client()
	// Override httptest's default InsecureSkipVerify with the real mTLS config.
	hc.Transport.(*http.Transport).TLSClientConfig = cliTLS
	return hc
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	return newTestEnvAt(t, filepath.Join(t.TempDir(), "state.json"))
}

func newTestEnvAt(t *testing.T, statePath string) *testEnv {
	t.Helper()
	s := server.NewServer(statePath, testToken)
	s.SetWaitTimeout(200 * time.Millisecond)

	raw := newMTLSClient(t, s.Handler(), testToken, testToken)
	return &testEnv{
		s:    s,
		c:    client.NewWithTransport(raw.Transport),
		raw:  raw,
		base: "example.com",
	}
}

func (e *testEnv) do(t *testing.T, method, path string, body io.Reader) *http.Response {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, "https://"+e.base+path, body)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	resp, err := e.raw.Do(req)
	if err != nil {
		t.Fatalf("Do %s %s: %v", method, path, err)
	}
	return resp
}

// claim makes id the owner, forced: no agent is live in these tests.
func (e *testEnv) claim(t *testing.T, id string) {
	t.Helper()
	if _, err := e.c.Claim(t.Context(), e.base, id, true, false); err != nil {
		t.Fatalf("claim %s: %v", id, err)
	}
}

// startWait opens GET /wait?epoch=N&id=ID in the background inside a synctest
// bubble, blocks until the server registers the waiter, and returns a function
// that awaits the response.
func (e *testEnv) startWait(t *testing.T, epoch int64, id string) func() *http.Response {
	t.Helper()
	want := e.s.WaiterCount(id) + 1
	type result struct {
		resp *http.Response
		err  error
	}
	ctx := t.Context()
	ch := make(chan result, 1)
	go func() {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet,
			fmt.Sprintf("https://%s/wait?epoch=%d&id=%s", e.base, epoch, id), nil)
		if err != nil {
			ch <- result{err: err}
			return
		}
		resp, err := e.raw.Do(req)
		ch <- result{resp, err}
	}()

	synctest.Wait()
	if got := e.s.WaiterCount(id); got < want {
		select {
		case r := <-ch:
			if r.err != nil {
				t.Fatalf("GET /wait exited early: %v", r.err)
			}
			_ = r.resp.Body.Close()
			t.Fatalf("GET /wait returned early with status %d", r.resp.StatusCode)
		default:
			t.Fatalf("waiter count for %q is %d, want %d", id, got, want)
		}
	}

	return func() *http.Response {
		t.Helper()
		r := <-ch
		if r.err != nil {
			t.Fatalf("GET /wait: %v", r.err)
		}
		return r.resp
	}
}

func mustStatus(t *testing.T, resp *http.Response, want int) {
	t.Helper()
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != want {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status %d, want %d: %s", resp.StatusCode, want, body)
	}
}

func mustJSON(t *testing.T, resp *http.Response, want int, v any) {
	t.Helper()
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != want {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status %d, want %d: %s", resp.StatusCode, want, body)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	if err := json.NewDecoder(resp.Body).Decode(v); err != nil {
		t.Fatalf("decode JSON: %v", err)
	}
}

func screenTake(name, input string) state.Take {
	return state.Take{Kind: state.KindScreen, Name: name, Input: input}
}

func hidTake(name string, channel uint8, arrived bool) state.Take {
	return state.Take{Kind: state.KindHID, Name: name, Channel: channel, Arrived: arrived}
}

func TestServerClaimPersists(t *testing.T) {
	runSync(t, func(t *testing.T) {
		statePath := filepath.Join(t.TempDir(), "state.json")
		e := newTestEnvAt(t, statePath)

		// The server only accepts a claim for a live id (or with force=true).
		waitResp := e.startWait(t, 0, "mac")

		var claim map[string]any
		mustJSON(t, e.do(t, http.MethodPost, "/claim/mac", nil), http.StatusOK, &claim)
		if claim["changed"] != true || claim["epoch"] != float64(1) || claim["owner"] != "mac" {
			t.Fatalf("unexpected claim response: %+v", claim)
		}
		mustStatus(t, waitResp(), http.StatusOK)

		// A new server on the same state path reloads the persisted owner/epoch.
		s2 := server.NewServer(statePath, testToken)
		st := s2.CurrentState()
		if st.Owner != "mac" || st.Epoch != 1 {
			t.Fatalf("reloaded state mismatch: %+v", st)
		}
	})
}

func TestServerClaimIdempotent(t *testing.T) {
	runSync(t, func(t *testing.T) {
		e := newTestEnv(t)

		wait1 := e.startWait(t, 0, "mac")
		mustStatus(t, e.do(t, http.MethodPost, "/claim/mac", nil), http.StatusOK)
		mustStatus(t, wait1(), http.StatusOK)

		// Re-claims at the current epoch must neither bump epoch nor wake waiters.
		wait2 := e.startWait(t, 1, "mac")
		for i := range 50 {
			var body map[string]any
			mustJSON(t, e.do(t, http.MethodPost, "/claim/mac", nil), http.StatusOK, &body)
			if body["changed"] != false || body["epoch"] != float64(1) {
				t.Fatalf("re-claim %d moved epoch: %+v", i, body)
			}
		}
		mustStatus(t, wait2(), http.StatusNoContent)
	})
}

func TestServerWaitWokenByClaim(t *testing.T) {
	runSync(t, func(t *testing.T) {
		e := newTestEnv(t)

		wait1 := e.startWait(t, 0, "mac")
		wait2 := e.startWait(t, 0, "mac")

		// Claim linux with force because no linux agent is currently live.
		mustStatus(t, e.do(t, http.MethodPost, "/claim/linux?force=true", nil), http.StatusOK)

		for _, waitResp := range []func() *http.Response{wait1, wait2} {
			var body map[string]any
			mustJSON(t, waitResp(), http.StatusOK, &body)
			if body["owner"] != "linux" || body["epoch"] != float64(1) {
				t.Fatalf("waiter got wrong state: %+v", body)
			}
		}
	})
}

func TestServerWaitStaleEpoch(t *testing.T) {
	e := newTestEnv(t)

	// Current epoch is 0; asking for 99 returns immediately and refreshes liveness.
	var body map[string]any
	mustJSON(t, e.do(t, http.MethodGet, "/wait?epoch=99&id=mac", nil), http.StatusOK, &body)
	if body["epoch"] != float64(0) {
		t.Fatalf("stale epoch response: %+v", body)
	}
	if !e.s.CurrentState().Live["mac"] {
		t.Fatal("stale-epoch /wait did not refresh liveness")
	}
	mustStatus(t, e.do(t, http.MethodPost, "/claim/mac", nil), http.StatusOK)
}

func TestServerWaitTimeout(t *testing.T) {
	runSync(t, func(t *testing.T) {
		e := newTestEnv(t)

		start := time.Now()
		mustStatus(t, e.do(t, http.MethodGet, "/wait?epoch=0&id=mac", nil), http.StatusNoContent)
		if elapsed := time.Since(start); elapsed < 200*time.Millisecond || elapsed > 500*time.Millisecond {
			t.Fatalf("wait elapsed = %v, want ~200ms", elapsed)
		}
	})
}

func TestServerStateLive(t *testing.T) {
	runSync(t, func(t *testing.T) {
		e := newTestEnv(t)

		// No waiters yet; live map contains only the owner key.
		st := e.s.CurrentState()
		if st.Live == nil {
			t.Fatal("live map is nil")
		}
		if _, ok := st.Live[st.Owner]; !ok {
			t.Fatalf("owner key missing from live map: %+v", st.Live)
		}

		waitResp := e.startWait(t, 0, "mac")
		if !e.s.CurrentState().Live["mac"] {
			t.Fatalf("mac not live while waiting: %+v", e.s.CurrentState().Live)
		}

		// Let the wait time out; mac stays live for LiveGraceTime afterward.
		mustStatus(t, waitResp(), http.StatusNoContent)
		if st = e.s.CurrentState(); !st.Live["mac"] {
			t.Fatalf("mac not live inside the grace: %+v", st.Live)
		}
	})
}

func TestServerAuth(t *testing.T) {
	e := newTestEnv(t)

	// A client with the matching token succeeds.
	mustStatus(t, e.do(t, http.MethodGet, "/state", nil), http.StatusOK)

	// A client with a different token fails at the TLS handshake.
	badClient := newMTLSClient(t, e.s.Handler(), testToken, "wrong-token")
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+e.base+"/state", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	resp, err := badClient.Do(req)
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("expected TLS handshake failure for wrong token")
	}
	if !strings.Contains(err.Error(), "tls:") {
		t.Fatalf("expected tls error, got %v", err)
	}
}

func TestServerClaimNoLiveAgent(t *testing.T) {
	e := newTestEnv(t)

	var errBody map[string]string
	mustJSON(t, e.do(t, http.MethodPost, "/claim/linux", nil), http.StatusBadRequest, &errBody)
	if !strings.Contains(errBody["error"], "no live agent") {
		t.Fatalf("unexpected error: %q", errBody["error"])
	}

	// With force=true the claim succeeds anyway.
	var claim map[string]any
	mustJSON(t, e.do(t, http.MethodPost, "/claim/linux?force=true", nil), http.StatusOK, &claim)
	if claim["changed"] != true || claim["owner"] != "linux" {
		t.Fatalf("forced claim failed: %+v", claim)
	}

	// force=1 is also accepted.
	mustStatus(t, e.do(t, http.MethodPost, "/claim/mac?force=1", nil), http.StatusOK)
}

func TestServerBadRequests(t *testing.T) {
	e := newTestEnv(t)

	cases := []struct {
		name, method, path string
	}{
		{"malformed id", http.MethodPost, "/claim/bad$id"},
		{"missing epoch", http.MethodGet, "/wait?id=mac"},
		{"missing id", http.MethodGet, "/wait?epoch=0"},
		{"invalid wait id", http.MethodGet, "/wait?epoch=0&id=bad$id"},
		{"dot-segment wait id", http.MethodGet, "/wait?epoch=0&id=.."},
		{"long wait id", http.MethodGet, "/wait?epoch=0&id=" + strings.Repeat("a", 65)},
		{"non-numeric epoch", http.MethodGet, "/wait?epoch=abc&id=mac"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mustStatus(t, e.do(t, tc.method, tc.path, nil), http.StatusBadRequest)
		})
	}
	if st := e.s.CurrentState(); st.Live["bad$id"] {
		t.Fatalf("invalid wait id recorded as live: %+v", st.Live)
	}
}

func TestServerEpochBackwards(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")

	// Seed epoch 10.
	if err := state.Save(statePath, state.OwnerState{Owner: "mac", Epoch: 10, Since: time.Now().UTC()}); err != nil {
		t.Fatalf("seed state: %v", err)
	}

	e := newTestEnvAt(t, statePath)
	var claim map[string]any
	mustJSON(t, e.do(t, http.MethodPost, "/claim/linux?force=true", nil), http.StatusOK, &claim)
	if claim["epoch"] != float64(11) {
		t.Fatalf("expected epoch 11, got %+v", claim)
	}

	// Rewind the file to epoch 3; the server serves what it loaded.
	if err := state.Save(statePath, state.OwnerState{Owner: "mac", Epoch: 3, Since: time.Now().UTC()}); err != nil {
		t.Fatalf("rewind state: %v", err)
	}
	s2 := server.NewServer(statePath, testToken)
	if st := s2.CurrentState(); st.Epoch != 3 {
		t.Fatalf("expected reloaded epoch 3, got %d", st.Epoch)
	}
}

func TestServerCorruptState(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(statePath, []byte("not json"), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	s := server.NewServer(statePath, testToken)
	if st := s.CurrentState(); st.Owner != "" || st.Epoch != 0 {
		t.Fatalf("corrupt state did not start fresh: %+v", st)
	}
}

func TestServerRunShutdown(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	s := server.NewServer(filepath.Join(t.TempDir(), "state.json"), testToken)

	done := make(chan error, 1)
	go func() {
		done <- s.Run(ctx, "127.0.0.1:0")
	}()

	time.Sleep(50 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run returned error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not shut down in time")
	}
}

func TestServerClaimActivation(t *testing.T) {
	runSync(t, func(t *testing.T) {
		e := newTestEnv(t)

		e.claim(t, "linux")
		if st := e.s.CurrentState(); st.Owner != "linux" || st.Activation != 1 || st.Epoch != 1 {
			t.Fatalf("after first claim: %+v", st)
		}

		// An idempotent re-claim moves nothing.
		if changed, err := e.c.Claim(t.Context(), e.base, "linux", false, false); err != nil || changed {
			t.Fatalf("re-claim = %v, %v; want unchanged", changed, err)
		}
		if st := e.s.CurrentState(); st.Activation != 1 || st.Epoch != 1 {
			t.Fatalf("re-claim moved the state: %+v", st)
		}

		// A retake of the same owner bumps activation and epoch, keeps Since, and wakes waiters.
		waitResp := e.startWait(t, 1, "linux")
		since := e.s.CurrentState().Since
		if changed, err := e.c.Claim(t.Context(), e.base, "linux", false, true); err != nil || !changed {
			t.Fatalf("retake = %v, %v; want changed", changed, err)
		}
		mustStatus(t, waitResp(), http.StatusOK)
		st := e.s.CurrentState()
		if st.Owner != "linux" || st.Activation != 2 || st.Epoch != 2 || !st.Since.Equal(since) {
			t.Fatalf("after retake: %+v (since was %v)", st, since)
		}

		// A change of owner bumps both again.
		e.claim(t, "mac")
		if st := e.s.CurrentState(); st.Owner != "mac" || st.Activation != 3 || st.Epoch != 3 {
			t.Fatalf("after owner change: %+v", st)
		}
	})
}

// The liveness rule applies to a retake as it does to a claim.
func TestServerRetakeNeedsLiveAgent(t *testing.T) {
	e := newTestEnv(t)

	e.claim(t, "linux")
	if _, err := e.c.Claim(t.Context(), e.base, "linux", false, true); !errors.Is(err, client.ErrNoLiveAgent) {
		t.Fatalf("retake of an owner with no live agent: %v, want ErrNoLiveAgent", err)
	}
	if _, err := e.c.Claim(t.Context(), e.base, "linux", true, true); err != nil {
		t.Fatalf("forced retake: %v", err)
	}
	if st := e.s.CurrentState(); st.Activation != 2 {
		t.Fatalf("activation = %d, want 2", st.Activation)
	}
}

func TestServerTakeRecordsAssignments(t *testing.T) {
	e := newTestEnv(t)

	if st := e.s.CurrentState(); st.Assignments == nil {
		t.Fatal("assignments is nil on a fresh server")
	}
	var raw map[string]json.RawMessage
	mustJSON(t, e.do(t, http.MethodGet, "/state", nil), http.StatusOK, &raw)
	if string(raw["assignments"]) != "[]" {
		t.Fatalf("assignments on the wire = %s, want []", raw["assignments"])
	}

	e.claim(t, "linux") // epoch 1, activation 1
	err := e.c.Take(t.Context(), e.base, "linux", 1, []state.Take{
		hidTake("mouse", 2, false),
		screenTake("LG HDR WQHD", "f4:50=d1"),
		hidTake("keyboard", 1, true),
	})
	if err != nil {
		t.Fatalf("take: %v", err)
	}
	st := e.s.CurrentState()
	if st.Epoch != 2 {
		t.Fatalf("epoch = %d, want one step for the whole request", st.Epoch)
	}
	want := []state.Assignment{
		{Kind: "hid", Name: "keyboard", Assignee: "linux", Seq: 2, Channel: 1, Arrived: true},
		{Kind: "hid", Name: "mouse", Assignee: "linux", Seq: 2, Channel: 2},
		{Kind: "screen", Name: "LG HDR WQHD", Assignee: "linux", Seq: 2, Input: "F4:50=D1"},
	}
	if !reflect.DeepEqual(st.Assignments, want) {
		t.Fatalf("assignments = %+v\nwant    %+v", st.Assignments, want)
	}

	// The same take again, same activation: nothing changes, nothing wakes.
	err = e.c.Take(t.Context(), e.base, "linux", 1, []state.Take{hidTake("mouse", 2, false), screenTake("LG HDR WQHD", "F4:50=D1")})
	if err != nil {
		t.Fatalf("re-take: %v", err)
	}
	if got := e.s.CurrentState(); got.Epoch != 2 || !reflect.DeepEqual(got.Assignments, want) {
		t.Fatalf("an identical take moved the state: %+v", got)
	}

	// Another input from the same assignee replaces the assignment; prev stays.
	if err := e.c.Take(t.Context(), e.base, "linux", 1, []state.Take{screenTake("LG HDR WQHD", "F4:50=D0")}); err != nil {
		t.Fatalf("take: %v", err)
	}
	got := e.s.CurrentState()
	if h := got.Assignments[2]; h.Input != "F4:50=D0" || h.Seq != 3 || h.Prev != "" || got.Epoch != 3 {
		t.Fatalf("replaced assignment = %+v, epoch %d", h, got.Epoch)
	}

	// A new assignee: prev becomes the old one, seq the new epoch, and the
	// arrival the take reported.
	e.claim(t, "mac") // epoch 4, activation 2
	if err := e.c.Take(t.Context(), e.base, "mac", 2, []state.Take{hidTake("mouse", 3, false), screenTake("LG HDR WQHD", "F4:50=D1")}); err != nil {
		t.Fatalf("take: %v", err)
	}
	got = e.s.CurrentState()
	byName := map[string]state.Assignment{}
	for _, h := range got.Assignments {
		byName[h.Key().String()] = h
	}
	if h := byName["hid/mouse"]; h.Assignee != "mac" || h.Prev != "linux" || h.Seq != 5 || h.Channel != 3 || h.Arrived {
		t.Fatalf("mouse = %+v", h)
	}
	if h := byName["screen/LG HDR WQHD"]; h.Assignee != "mac" || h.Prev != "linux" || h.Seq != 5 || h.Input != "F4:50=D1" {
		t.Fatalf("screen = %+v", h)
	}
	if h := byName["hid/keyboard"]; h.Assignee != "linux" || h.Seq != 2 {
		t.Fatalf("an untouched assignment changed: %+v", h)
	}
}

// A restarted agent re-posts its takes for free under the same activation,
// whereas a re-activation (retake) records them anew with a fresh seq.
func TestServerTakeNewActivationRecordsAgain(t *testing.T) {
	e := newTestEnv(t)

	e.claim(t, "linux")
	takes := []state.Take{hidTake("mouse", 2, false)}
	if err := e.c.Take(t.Context(), e.base, "linux", 1, takes); err != nil {
		t.Fatal(err)
	}
	first := e.s.CurrentState().Assignments[0]
	if _, err := e.c.Claim(t.Context(), e.base, "linux", true, true); err != nil {
		t.Fatal(err)
	}
	if err := e.c.Take(t.Context(), e.base, "linux", 2, takes); err != nil {
		t.Fatal(err)
	}
	again := e.s.CurrentState().Assignments[0]
	if again.Seq == first.Seq || again.Prev != "" || again.Assignee != "linux" {
		t.Fatalf("assignment after re-activation = %+v, was %+v", again, first)
	}
}

func TestServerTakeRefusals(t *testing.T) {
	e := newTestEnv(t)
	takes := []state.Take{hidTake("mouse", 2, false)}

	// Nobody owns yet.
	if err := e.c.Take(t.Context(), e.base, "linux", 0, takes); !errors.Is(err, client.ErrNotOwner) {
		t.Fatalf("take with no owner: %v, want ErrNotOwner", err)
	}
	e.claim(t, "linux")
	// Not the owner.
	if err := e.c.Take(t.Context(), e.base, "mac", 1, takes); !errors.Is(err, client.ErrNotOwner) {
		t.Fatalf("take by a non-owner: %v, want ErrNotOwner", err)
	}
	// A stale activation: the flip back landed while the commands ran.
	e.claim(t, "mac")
	e.claim(t, "linux") // activation 3
	if err := e.c.Take(t.Context(), e.base, "linux", 1, takes); !errors.Is(err, client.ErrNotOwner) {
		t.Fatalf("take under a stale activation: %v, want ErrNotOwner", err)
	}
	if st := e.s.CurrentState(); len(st.Assignments) != 0 || st.Epoch != 3 {
		t.Fatalf("a refused take changed the state: %+v", st)
	}
	if err := e.c.Take(t.Context(), e.base, "linux", 3, takes); err != nil {
		t.Fatalf("take under the current activation: %v", err)
	}
}

func TestServerTakeValidation(t *testing.T) {
	e := newTestEnv(t)
	e.claim(t, "linux")

	many := make([]state.Take, 17)
	for i := range many {
		many[i] = hidTake(fmt.Sprintf("d%d", i), 1, false)
	}
	cases := []struct {
		name  string
		takes any
	}{
		{"unknown kind", []state.Take{{Kind: "led", Name: "x", Channel: 1}}},
		{"empty name", []state.Take{hidTake("", 1, false)}},
		{"long name", []state.Take{hidTake(strings.Repeat("n", 65), 1, false)}},
		{"unprintable name", []state.Take{hidTake("a\nb", 1, false)}},
		{"screen without input", []state.Take{screenTake("LG", "")}},
		{"screen input not hex", []state.Take{screenTake("LG", "F4:50=ZZ")}},
		{"screen input malformed", []state.Take{screenTake("LG", "F4-50=D1")}},
		{"screen input with a channel", []state.Take{{Kind: "screen", Name: "LG", Input: "60:51=0F", Channel: 1}}},
		{"hid channel 0", []state.Take{hidTake("mouse", 0, false)}},
		{"hid channel 4", []state.Take{hidTake("mouse", 4, false)}},
		{"hid with input", []state.Take{{Kind: "hid", Name: "mouse", Channel: 1, Input: "60:51=0F"}}},
		{"taken twice", []state.Take{hidTake("mouse", 1, false), hidTake("mouse", 2, false)}},
		{"seventeen takes", many},
		{"not an object", "nope"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body, _ := json.Marshal(map[string]any{"activation": 1, "takes": tc.takes})
			mustStatus(t, e.do(t, http.MethodPost, "/take/linux", bytes.NewReader(body)), http.StatusBadRequest)
		})
	}
	if st := e.s.CurrentState(); len(st.Assignments) != 0 {
		t.Fatalf("a malformed take left assignments: %+v", st.Assignments)
	}

	// Sixteen takes and a 64-character name are the limits, and fit.
	ok := many[:16]
	ok[0].Name = strings.Repeat("n", 64)
	body, _ := json.Marshal(map[string]any{"activation": 1, "takes": ok})
	mustStatus(t, e.do(t, http.MethodPost, "/take/linux", bytes.NewReader(body)), http.StatusOK)

	mustStatus(t, e.do(t, http.MethodPost, "/take/bad$id", strings.NewReader("{}")), http.StatusBadRequest)

	// Trailing tokens after the JSON value are rejected; trailing whitespace is fine.
	for _, tc := range []struct {
		path, body string
		want       int
	}{
		{"/take/linux", `{"activation":1,"takes":[]}{"extra":1}`, http.StatusBadRequest},
		{"/arrived/linux", `{"arrivals":[]} trailing`, http.StatusBadRequest},
		{"/take/linux", "{\"activation\":1,\"takes\":[]} \n", http.StatusOK},
	} {
		mustStatus(t, e.do(t, http.MethodPost, tc.path, strings.NewReader(tc.body)), tc.want)
	}
}

func TestServerArrived(t *testing.T) {
	runSync(t, func(t *testing.T) {
		e := newTestEnv(t)

		e.claim(t, "mac")
		if err := e.c.Take(t.Context(), e.base, "mac", 1, []state.Take{hidTake("mouse", 3, false), screenTake("LG", "60:51=0F")}); err != nil {
			t.Fatal(err)
		}
		epoch := e.s.CurrentState().Epoch
		seq := e.s.CurrentState().Assignments[0].Seq
		screenSeq := e.s.CurrentState().Assignments[1].Seq

		// None of these matches a current HID assignment of the sender: ignored, 200.
		for name, a := range map[string]struct {
			id string
			a  state.Arrival
		}{
			"another host":      {"linux", state.Arrival{Kind: "hid", Name: "mouse", Seq: seq}},
			"stale seq":         {"mac", state.Arrival{Kind: "hid", Name: "mouse", Seq: seq - 1}},
			"unknown name":      {"mac", state.Arrival{Kind: "hid", Name: "pen", Seq: seq}},
			"wrong kind":        {"mac", state.Arrival{Kind: "screen", Name: "mouse", Seq: seq}},
			"screen assignment": {"mac", state.Arrival{Kind: "screen", Name: "LG", Seq: screenSeq}},
		} {
			if err := e.c.Arrived(t.Context(), e.base, a.id, a.a); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if got := e.s.CurrentState(); got.Epoch != epoch || got.Assignments[0].Arrived || got.Assignments[1].Arrived {
				t.Fatalf("%s moved the state: %+v", name, got)
			}
		}

		waitResp := e.startWait(t, epoch, "linux")
		if err := e.c.Arrived(t.Context(), e.base, "mac", state.Arrival{Kind: "hid", Name: "mouse", Seq: seq}); err != nil {
			t.Fatal(err)
		}
		mustStatus(t, waitResp(), http.StatusOK)
		got := e.s.CurrentState()
		if h := got.Assignments[0]; !h.Arrived || h.Seq != seq || got.Epoch != epoch+1 {
			t.Fatalf("after arrival: %+v, epoch %d", h, got.Epoch)
		}

		// A second report of the same arrival changes nothing.
		if err := e.c.Arrived(t.Context(), e.base, "mac", state.Arrival{Kind: "hid", Name: "mouse", Seq: seq}); err != nil {
			t.Fatal(err)
		}
		if e.s.CurrentState().Epoch != epoch+1 {
			t.Fatal("a repeated arrival moved the epoch")
		}
	})
}

func TestServerAssignmentsPersist(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	e := newTestEnvAt(t, statePath)

	e.claim(t, "mac")
	takes := []state.Take{hidTake("mouse", 3, false), screenTake("LG", "F4:50=D1")}
	if err := e.c.Take(t.Context(), e.base, "mac", 1, takes); err != nil {
		t.Fatal(err)
	}
	before := e.s.CurrentState()

	e2 := newTestEnvAt(t, statePath)
	after := e2.s.CurrentState()
	if after.Owner != "mac" || after.Activation != 1 || after.Epoch != before.Epoch || !reflect.DeepEqual(after.Assignments, before.Assignments) {
		t.Fatalf("reloaded %+v, want %+v", after, before)
	}

	// The reloaded server remembers the activation each assignment was taken
	// under: an identical re-take from a restarted agent changes nothing.
	if err := e2.c.Take(t.Context(), e2.base, "mac", 1, takes); err != nil {
		t.Fatal(err)
	}
	if got := e2.s.CurrentState(); got.Epoch != before.Epoch {
		t.Fatalf("re-take after a restart moved the epoch to %d", got.Epoch)
	}
}
