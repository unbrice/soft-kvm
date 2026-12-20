// SPDX-FileCopyrightText: 2026 The soft-kvm Authors
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// service_test.go: OS-independent tests for shared service helpers.

package main

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestWaitServiceRunning(t *testing.T) {
	t.Run("zero timeout probes once without sleeping", func(t *testing.T) {
		calls := 0
		state, ok, err := waitServiceRunning(t.Context(), verifySchedule{}, func(context.Context) (string, bool) {
			calls++
			return "running", true
		})
		if err != nil || !ok || state != "running" || calls != 1 {
			t.Fatalf("got (%q, %v, %v) calls=%d, want (running, true, nil) calls=1", state, ok, err, calls)
		}
	})

	t.Run("slow start succeeds once continuously running for settle", func(t *testing.T) {
		var calls atomic.Int32
		sched := verifySchedule{
			timeout: 500 * time.Millisecond,
			settle:  25 * time.Millisecond,
			poll:    10 * time.Millisecond,
		}
		state, ok, err := waitServiceRunning(t.Context(), sched, func(context.Context) (string, bool) {
			if calls.Add(1) <= 2 {
				return "spawn scheduled", false
			}
			return "running", true
		})
		if err != nil || !ok || state != "running" {
			t.Fatalf("got (%q, %v, %v), want (running, true, nil)", state, ok, err)
		}
		if n := calls.Load(); n < 4 {
			t.Fatalf("expected at least 4 polls (2 starting + settle), got %d", n)
		}
	})

	t.Run("crash after initial running resets settle window and fails", func(t *testing.T) {
		var calls atomic.Int32
		sched := verifySchedule{
			timeout: 80 * time.Millisecond,
			settle:  30 * time.Millisecond,
			poll:    10 * time.Millisecond,
		}
		state, ok, err := waitServiceRunning(t.Context(), sched, func(context.Context) (string, bool) {
			if calls.Add(1) == 1 {
				return "running", true
			}
			return "activating", false
		})
		if err != nil || ok || state != "activating" {
			t.Fatalf("got (%q, %v, %v), want (activating, false, nil)", state, ok, err)
		}
	})

	t.Run("context cancellation returns immediately", func(t *testing.T) {
		ctx, cancel := context.WithCancelCause(t.Context())
		wantErr := errors.New("stop now")
		cancel(wantErr)

		sched := verifySchedule{
			timeout: 5 * time.Second,
			settle:  2 * time.Second,
			poll:    1 * time.Second,
		}
		_, ok, err := waitServiceRunning(ctx, sched, func(context.Context) (string, bool) {
			return "activating", false
		})
		if ok || !errors.Is(err, wantErr) {
			t.Fatalf("got (ok=%v, err=%v), want (false, %v)", ok, err, wantErr)
		}
	})
}
