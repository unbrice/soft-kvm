// SPDX-FileCopyrightText: 2026 Brice Arnould
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// client_test.go: mTLS client tests against the real coordinator handler.

package client_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/unbrice/soft-kvm/client"
	"github.com/unbrice/soft-kvm/identity"
	"github.com/unbrice/soft-kvm/server"
	"github.com/unbrice/soft-kvm/state"
)

const clientTestToken = "client-test-token"

func startTLSHandler(t *testing.T, h http.Handler) (*client.Client, string) {
	t.Helper()
	tlsCfg, err := identity.ServerTLSConfig(clientTestToken)
	if err != nil {
		t.Fatalf("ServerTLSConfig: %v", err)
	}
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = tlsCfg
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return newTestClient(t, clientTestToken), srv.Listener.Addr().String()
}

func newClientTestServer(t *testing.T) (*server.Server, *client.Client, string) {
	t.Helper()
	s := server.NewServer(filepath.Join(t.TempDir(), "state.json"), clientTestToken)
	s.SetWaitTimeout(300 * time.Millisecond)
	c, base := startTLSHandler(t, s.Handler())
	return s, c, base
}

func newTestClient(t *testing.T, token string) *client.Client {
	t.Helper()
	c, err := client.NewClient(token)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return c
}

func TestClientClaimForce(t *testing.T) {
	_, c, base := newClientTestServer(t)

	changed, err := c.Claim(t.Context(), base, "mac", true, false)
	if err != nil {
		t.Fatalf("claim force: %v", err)
	}
	if !changed {
		t.Fatal("expected changed=true")
	}

	st, err := c.State(t.Context(), base)
	if err != nil {
		t.Fatalf("state: %v", err)
	}
	if st.Owner != "mac" || st.Epoch != 1 {
		t.Fatalf("state after claim: %+v", st)
	}
}

func assertStatus(t *testing.T, err error, wantCode int) {
	t.Helper()
	var se *client.StatusError
	if !errors.As(err, &se) || se.Code != wantCode {
		t.Fatalf("got err=%v (StatusError=%+v), want HTTP %d", err, se, wantCode)
	}
	wantClientErr := wantCode >= http.StatusBadRequest && wantCode < http.StatusInternalServerError
	if client.IsClientError(err) != wantClientErr {
		t.Fatalf("IsClientError(%v) = %v, want %v", err, !wantClientErr, wantClientErr)
	}
}

func TestClientClaimNoLiveAgent(t *testing.T) {
	_, c, base := newClientTestServer(t)

	_, err := c.Claim(t.Context(), base, "mac", false, false)
	assertStatus(t, err, http.StatusBadRequest)
	if !errors.Is(err, client.ErrNoLiveAgent) {
		t.Fatalf("expected ErrNoLiveAgent, got %v", err)
	}
}

func TestClientWaitWakesOnClaim(t *testing.T) {
	s, c, base := newClientTestServer(t)

	type waitResult struct {
		woke bool
		err  error
	}
	ctx := t.Context()
	waitCh := make(chan waitResult, 1)
	go func() {
		woke, err := c.Wait(ctx, base, 0, "mac")
		waitCh <- waitResult{woke, err}
	}()

	deadline := time.Now().Add(time.Second)
	for s.WaiterCount("mac") == 0 {
		if time.Now().After(deadline) {
			t.Fatal("mac never registered as live")
		}
		time.Sleep(5 * time.Millisecond)
	}

	changed, err := c.Claim(t.Context(), base, "mac", false, false)
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	if !changed {
		t.Fatal("expected changed=true")
	}

	select {
	case r := <-waitCh:
		if r.err != nil {
			t.Fatalf("wait returned error: %v", r.err)
		}
		if !r.woke {
			t.Fatal("expected woke=true")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("wait did not return")
	}
}

func TestClientWaitTimeout(t *testing.T) {
	_, c, base := newClientTestServer(t)

	woke, err := c.Wait(t.Context(), base, 0, "mac")
	if err != nil {
		t.Fatalf("wait: %v", err)
	}
	if woke {
		t.Fatal("expected woke=false on server timeout")
	}
}

func TestClientState(t *testing.T) {
	_, c, base := newClientTestServer(t)

	st, err := c.State(t.Context(), base)
	if err != nil {
		t.Fatalf("state: %v", err)
	}
	if st.ServerID == "" {
		t.Fatal("expected non-empty server_id")
	}
	if st.Epoch != 0 {
		t.Fatalf("initial epoch should be 0, got %d", st.Epoch)
	}
}

func TestClientWrongSecret(t *testing.T) {
	_, _, base := newClientTestServer(t)
	// A client holding a different secret derives a different trust root and
	// client certificate, so mutual TLS fails at the handshake.
	c := newTestClient(t, "wrong-token")
	ctx := t.Context()

	for _, tc := range []struct {
		name string
		call func() error
	}{
		{"claim", func() error { _, err := c.Claim(ctx, base, "mac", true, false); return err }},
		{"state", func() error { _, err := c.State(ctx, base); return err }},
		{"wait", func() error { _, err := c.Wait(ctx, base, 0, "mac"); return err }},
	} {
		err := tc.call()
		if err == nil || !strings.Contains(err.Error(), "certificate") {
			t.Fatalf("%s: expected certificate error, got %v", tc.name, err)
		}
	}
}

func TestClientConnectionRefused(t *testing.T) {
	c := newTestClient(t, clientTestToken)
	if _, err := c.State(t.Context(), "127.0.0.1:1"); err == nil || client.IsClientError(err) {
		t.Fatalf("expected non-client transport error, got %v", err)
	}
}

func TestClientMalformedResponse(t *testing.T) {
	for _, tc := range []struct {
		name, body, wantErr string
	}{
		{"malformed JSON", "not json", "decode state response"},
		{"oversized body", strings.Repeat("a", (1<<20)+64), "exceeds"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, base := startTLSHandler(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = fmt.Fprint(w, tc.body)
			}))
			if _, err := c.State(t.Context(), base); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("got %v, want error containing %q", err, tc.wantErr)
			}
		})
	}
}

func TestClientNonJSONErrorBody(t *testing.T) {
	c, base := startTLSHandler(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/state" {
			w.WriteHeader(http.StatusInternalServerError)
		} else {
			w.WriteHeader(http.StatusBadRequest)
		}
		_, _ = fmt.Fprint(w, "plain text error")
	}))

	_, err := c.Claim(t.Context(), base, "mac", false, false)
	assertStatus(t, err, http.StatusBadRequest)
	if !strings.Contains(err.Error(), "plain text error") {
		t.Fatalf("400 error missing body: %v", err)
	}

	// 5xx is a StatusError, not a client error.
	_, err = c.State(t.Context(), base)
	assertStatus(t, err, http.StatusInternalServerError)
}

func TestClientTakeAndArrived(t *testing.T) {
	_, c, base := newClientTestServer(t)
	ctx := t.Context()
	takes := []state.Take{{Kind: state.KindHID, Name: "mouse", Channel: 2}}

	// Nobody owns: a 409 wraps ErrNotOwner inside a 4xx StatusError.
	err := c.Take(ctx, base, "mac", 0, takes)
	assertStatus(t, err, http.StatusConflict)
	if !errors.Is(err, client.ErrNotOwner) {
		t.Fatalf("take by a non-owner: %v, want ErrNotOwner", err)
	}
	if _, err := c.Claim(ctx, base, "mac", true, false); err != nil {
		t.Fatalf("claim: %v", err)
	}
	if err := c.Take(ctx, base, "mac", 1, takes); err != nil {
		t.Fatalf("take: %v", err)
	}
	// A malformed take is a 400 StatusError, not ErrNotOwner.
	err = c.Take(ctx, base, "mac", 1, []state.Take{{Kind: "led", Name: "x"}})
	assertStatus(t, err, http.StatusBadRequest)
	if errors.Is(err, client.ErrNotOwner) {
		t.Fatalf("malformed take wrapped ErrNotOwner: %v", err)
	}

	st, err := c.State(ctx, base)
	if err != nil || len(st.Assignments) != 1 {
		t.Fatalf("state: %+v, %v", st, err)
	}
	h := st.Assignments[0]
	if err := c.Arrived(ctx, base, "mac", state.Arrival{Kind: h.Kind, Name: h.Name, Seq: h.Seq}); err != nil {
		t.Fatalf("arrived: %v", err)
	}
	if st, err = c.State(ctx, base); err != nil || !st.Assignments[0].Arrived {
		t.Fatalf("assignment not arrived: %+v, err=%v", st, err)
	}
}

func TestClientPathEscaping(t *testing.T) {
	type reqPath struct{ path, query string }
	gotCh := make(chan reqPath, 1)
	c, base := startTLSHandler(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCh <- reqPath{r.URL.EscapedPath(), r.URL.RawQuery}
		_, _ = fmt.Fprint(w, `{"changed":false}`)
	}))

	ctx := t.Context()
	for _, tc := range []struct {
		call func() error
		want string
	}{
		{func() error { _, err := c.Claim(ctx, base, "bad/id?force=true", false, false); return err }, "/claim/" + url.PathEscape("bad/id?force=true")},
		{func() error { return c.Take(ctx, base, "a/b?x=1", 1, nil) }, "/take/" + url.PathEscape("a/b?x=1")},
		{func() error { return c.Arrived(ctx, base, "a/b#frag") }, "/arrived/" + url.PathEscape("a/b#frag")},
	} {
		if err := tc.call(); err != nil {
			t.Fatalf("call failed: %v", err)
		}
		if got := <-gotCh; got.path != tc.want || got.query != "" {
			t.Fatalf("got path=%q query=%q, want %q", got.path, got.query, tc.want)
		}
	}
}

func TestClientIgnoresEnvProxy(t *testing.T) {
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("request routed through proxy: %s %s", r.Method, r.URL)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer proxy.Close()
	t.Setenv("HTTPS_PROXY", proxy.URL)

	_, _, base := newClientTestServer(t)
	tr, err := client.NewTransport(clientTestToken)
	if err != nil {
		t.Fatalf("NewTransport: %v", err)
	}
	if tr.Proxy != nil {
		t.Fatal("NewTransport left Proxy enabled")
	}
	if tr.ForceAttemptHTTP2 {
		t.Fatal("NewTransport enabled ForceAttemptHTTP2")
	}
	t.Cleanup(tr.CloseIdleConnections)
	// Dial a non-loopback host (http.ProxyFromEnvironment skips 127.0.0.1)
	// redirected to the local mTLS test server, leaving all other addresses
	// untouched so an inherited Proxy would actually reach the trap proxy.
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == "coordinator.example:14873" {
			addr = base
		}
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	c := client.NewWithTransport(tr)
	if _, err := c.State(t.Context(), "coordinator.example:14873"); err != nil {
		t.Fatalf("State: %v", err)
	}
}
