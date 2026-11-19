// SPDX-FileCopyrightText: 2026 Brice Arnould
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// watcher.go: server discovery, backoff, and /state + /wait long-poll.

package agent

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/unbrice/soft-kvm/client"
	"github.com/unbrice/soft-kvm/state"
)

const (
	// stateTimeout bounds one short coordinator RPC (/state, /claim, /take,
	// /arrived) against a single candidate address.
	stateTimeout = 5 * time.Second
	// resolveTimeout bounds one multi-candidate resolution attempt (for claim
	// and arrival reporting) so a stale cached address timing out at
	// stateTimeout still leaves budget to fall through to mDNS and reach the
	// live coordinator.
	resolveTimeout = 15 * time.Second
	// waitTimeout bounds one GET /wait long-poll. It must exceed
	// client.WaitClientTimeout (which in turn exceeds server.DefaultWaitTimeout)
	// so the server's 204 timeout fires before the client or agent cancels.
	waitTimeout = 65 * time.Second
)

// errSleepDetected signals that the wall clock jumped far enough during a
// long-poll that the host probably slept. The caller re-resolves
// immediately without advancing the connection backoff.
var errSleepDetected = errors.New("sleep detected")

// watch resolves the server and pumps fresh states into stateCh until ctx is
// cancelled. Transient failures wait on the backoff before re-resolving; a
// sleep detection skips the backoff.
func (a *agent) watch(ctx context.Context, stateCh chan<- *state.ServerState) error {
	b := a.newBackoff()
	for {
		base, st, ok := a.connectServer(ctx)
		if !ok {
			if ctx.Err() != nil {
				return context.Cause(ctx)
			}
			slog.Error("watcher: no server candidate answered")
			if err := b.wait(ctx); err != nil {
				return err
			}
			continue
		}
		// A successful /state proves the coordinator is reachable; only now
		// does the reconnect backoff reset.
		b.reset()
		a.saveServer(base)
		if !a.sendState(ctx, stateCh, st) {
			return context.Cause(ctx)
		}
		if err := a.poll(ctx, stateCh, base, st.Epoch); err != nil {
			if ctx.Err() != nil {
				return context.Cause(ctx)
			}
			if !a.sendState(ctx, stateCh, nil) {
				return context.Cause(ctx)
			}
			if errors.Is(err, errSleepDetected) {
				continue
			}
			if werr := b.wait(ctx); werr != nil {
				return werr
			}
		}
	}
}

// poll runs one long-poll session against base, sending every wake to stateCh.
// It returns errSleepDetected when the wall jump implies a sleep, or any error
// that should tear down this session. Cancellation returns context.Cause(ctx).
func (a *agent) poll(ctx context.Context, stateCh chan<- *state.ServerState, base string, epoch int64) error {
	for {
		// Strip the monotonic clock reading so time.Since measures wall-clock
		// elapsed time; a jump exceeding 2*client.WaitClientTimeout implies the
		// host slept through the long-poll and should re-resolve at once, even
		// when sleep broke the socket and clientWait returned an error.
		start := time.Now().Round(0)
		woke, err := a.clientWait(ctx, base, epoch)
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		if time.Since(start) > 2*client.WaitClientTimeout {
			slog.Info("watcher: sleep detected, re-resolving")
			return errSleepDetected
		}
		if err != nil {
			slog.Error("watcher: wait failed", "error", err)
			return err
		}
		if !woke {
			continue
		}
		st, err := a.clientState(ctx, base)
		if err != nil {
			if ctx.Err() != nil {
				return context.Cause(ctx)
			}
			slog.Error("watcher: state failed", "error", err)
			return err
		}
		if !a.sendState(ctx, stateCh, st) {
			return context.Cause(ctx)
		}
		epoch = st.Epoch
	}
}

// connectServer ranges over Resolver.Resolve's candidates (explicit flag/env
// override, cached address, then mDNS browse rounds) and returns the base and
// state of the first whose GET /state answers. ok is false when the sequence
// ends without a working candidate — after one candidate for explicit/env
// sources, or only on ctx cancellation when browsing via mDNS.
func (a *agent) connectServer(ctx context.Context) (base string, st *state.ServerState, ok bool) {
	for base := range a.resolve(ctx) {
		st, err := a.clientState(ctx, base)
		if err == nil {
			return base, st, true
		}
		if ctx.Err() != nil {
			return "", nil, false
		}
		slog.Debug("watcher: candidate failed", "base", base, "error", err)
	}
	return "", nil, false
}

func (a *agent) clientState(ctx context.Context, base string) (*state.ServerState, error) {
	ctx, cancel := context.WithTimeout(ctx, stateTimeout)
	defer cancel()
	return a.cfg.Client.State(ctx, base)
}

func (a *agent) clientWait(ctx context.Context, base string, epoch int64) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, waitTimeout)
	defer cancel()
	return a.cfg.Client.Wait(ctx, base, epoch, a.cfg.ID)
}

func (a *agent) sendState(ctx context.Context, stateCh chan<- *state.ServerState, st *state.ServerState) bool {
	select {
	case stateCh <- st:
		return true
	case <-ctx.Done():
		return false
	}
}
