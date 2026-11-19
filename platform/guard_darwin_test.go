// SPDX-FileCopyrightText: 2026 Brice Arnould
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// guard_darwin_test.go: unit tests for the macOS switching guard.

package platform

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestDisplayPresent(t *testing.T) {
	names := func(ns ...string) func() ([]string, error) {
		return func() ([]string, error) { return ns, nil }
	}
	cases := []struct {
		name     string
		match    string
		displays func() ([]string, error)
		want     bool
		wantErr  bool
	}{
		{name: "any external", displays: names("LG HDR 5K"), want: true},
		{name: "no external display", displays: names(), want: false},
		{name: "unnamed counts as any", displays: names(""), want: true},
		{name: "match is case-insensitive", match: "lg hdr", displays: names("Dell U2720Q", "LG HDR 5K"), want: true},
		{name: "no match", match: "dell", displays: names("LG HDR 5K"), want: false},
		{name: "lister fails", displays: func() ([]string, error) { return nil, errors.New("IOKit") }, wantErr: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := NewGuard(c.match, false, c.displays).displayPresent()
			if (err != nil) != c.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, c.wantErr)
			}
			if got != c.want {
				t.Errorf("present = %v, want %v", got, c.want)
			}
		})
	}
}

func TestGuardOK(t *testing.T) {
	const acOut, batteryOut = "Now drawing from 'AC Power'\n", "Now drawing from 'Battery Power'\n"

	// Real-clock check outside synctest (which omits monotonic readings from time.Now).
	realG := NewGuard("LG", false, func() ([]string, error) { return []string{"LG HDR 5K"}, nil })
	realG.run = func(context.Context, []string) ([]byte, error) { return []byte(acOut), nil }
	if ok, reason := realG.OK(t.Context()); !ok || realG.lastSeen.IsZero() || realG.lastSeen != realG.lastSeen.Round(0) {
		t.Fatalf("real-clock OK = (%v, %q), lastSeen = %v (want stripped monotonic reading)", ok, reason, realG.lastSeen)
	}

	synctest.Test(t, func(t *testing.T) {
		present, powerOut := true, acOut
		var powerErr error
		g := NewGuard("LG", false, func() ([]string, error) {
			if present {
				return []string{"LG HDR 5K"}, nil
			}
			return nil, nil
		})
		g.run = func(ctx context.Context, _ []string) ([]byte, error) {
			if powerErr != nil {
				return nil, powerErr
			}
			if ctx.Err() != nil {
				return nil, fmt.Errorf("pmset: %w: signal: terminated", ctx.Err())
			}
			return []byte(powerOut), nil
		}
		check := func(ctx context.Context, wantOK bool, wantSub string) {
			t.Helper()
			ok, reason := g.OK(ctx)
			if ok != wantOK || (wantSub == "" && reason != "") || (wantSub != "" && !strings.Contains(reason, wantSub)) {
				t.Fatalf("OK = %v, %q; want %v, %q", ok, reason, wantOK, wantSub)
			}
		}
		dock := func() {
			t.Helper()
			present, powerOut, powerErr = true, acOut, nil
			check(t.Context(), true, "")
		}

		// Wall-clock grace holds through displayGrace and expires past it or on a backwards jump.
		dock()
		present = false
		time.Sleep(displayGrace)
		check(t.Context(), true, "")
		time.Sleep(time.Second)
		check(t.Context(), false, "display not seen")
		dock()
		present = false
		g.lastSeen = g.lastSeen.Add(time.Minute)
		check(t.Context(), false, "display not seen")

		// Battery clears lastSeen so plugging into a charger elsewhere doesn't inherit desk grace.
		dock()
		present, powerOut, powerErr = false, batteryOut, nil
		time.Sleep(time.Minute)
		check(t.Context(), false, "no AC power")
		powerOut = acOut
		check(t.Context(), false, "display not seen")

		// Transient pmset errors and cancellation fail closed without wiping displayGrace.
		dock()
		present, powerOut, powerErr = false, acOut, errors.New("pmset: denied")
		time.Sleep(time.Minute)
		check(t.Context(), false, "denied")
		powerErr = nil
		check(t.Context(), true, "")

		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		check(ctx, false, context.Canceled.Error())
		check(t.Context(), true, "")
	})
}
