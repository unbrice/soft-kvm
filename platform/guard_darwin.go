// SPDX-FileCopyrightText: 2026 Brice Arnould
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// guard_darwin.go: macOS AC-power and external-display switching guard.

package platform

import (
	"context"
	"strings"
	"sync"
	"time"
)

const (
	// acPowerTimeout bounds `pmset -g ps` so a stalled system tool cannot block
	// the guard poll indefinitely.
	acPowerTimeout = 5 * time.Second
	// displayGrace keeps the display check satisfied after the shared monitor
	// was last seen, protecting a docked Mac if monitor Deep Sleep drops the
	// video link while showing another host's input. Measured on the wall clock
	// (monotonic reading stripped) so time spent in system sleep counts toward
	// the grace window.
	displayGrace = 10 * time.Minute
)

// Guard is the macOS AC-power and display-presence guard. It keeps a laptop
// dormant when away from the desk, on battery, or undocked.
type Guard struct {
	match    string
	disabled bool
	displays func() ([]string, error)
	run      func(ctx context.Context, argv []string) ([]byte, error)
	mu       sync.Mutex
	// lastSeen records the wall-clock time (no monotonic reading) when the
	// display was last observed. Cleared on battery power or when grace
	// expires.
	lastSeen time.Time
}

// NewGuard returns a macOS guard. When disabled is true all checks are
// bypassed. displays lists the external monitors by EDID name — main passes
// screen.DisplayNames, since platform imports nothing internal — and match is
// the case-insensitive substring that identifies the shared monitor ("" matches
// any external display).
func NewGuard(match string, disabled bool, displays func() ([]string, error)) *Guard {
	return &Guard{
		match:    strings.ToLower(match),
		disabled: disabled,
		displays: displays,
		run:      Output,
	}
}

func (g *Guard) clearLastSeen() {
	g.mu.Lock()
	g.lastSeen = time.Time{}
	g.mu.Unlock()
}

// OK reports whether this host may participate in switching, along with a
// human-readable reason so logs distinguish power failures from missing
// displays.
func (g *Guard) OK(ctx context.Context) (ok bool, reason string) {
	if g.disabled {
		return true, "guards disabled"
	}

	onAC, err := g.acPower(ctx)
	if err != nil {
		return false, "AC power check failed: " + err.Error()
	}
	if !onAC {
		g.clearLastSeen()
		return false, "no AC power"
	}

	present, err := g.displayPresent()
	if err != nil {
		return false, "no display: " + err.Error()
	}
	// Strip the monotonic reading (Round(0)) so durations span macOS system
	// sleep, during which the monotonic clock pauses.
	now := time.Now().Round(0)
	if present {
		g.mu.Lock()
		g.lastSeen = now
		g.mu.Unlock()
		return true, ""
	}

	g.mu.Lock()
	seen := g.lastSeen
	elapsed := now.Sub(seen)
	expired := seen.IsZero() || elapsed < 0 || elapsed > displayGrace
	if expired {
		g.lastSeen = time.Time{}
	}
	g.mu.Unlock()

	if expired {
		return false, "display not seen"
	}
	return true, ""
}

// acPower reports whether the host is currently drawing AC power. A non-nil
// error means pmset failed, timed out, or was cancelled — distinct from a clean
// battery reading (false, nil).
func (g *Guard) acPower(ctx context.Context) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, acPowerTimeout)
	defer cancel()
	out, err := g.run(ctx, []string{"pmset", "-g", "ps"})
	if err != nil {
		return false, err
	}
	return strings.Contains(strings.ToLower(string(out)), "ac power"), nil
}

// displayPresent reports whether any external display name from g.displays
// contains g.match.
func (g *Guard) displayPresent() (bool, error) {
	names, err := g.displays()
	if err != nil {
		return false, err
	}
	for _, name := range names {
		if strings.Contains(strings.ToLower(name), g.match) {
			return true, nil
		}
	}
	return false, nil
}
