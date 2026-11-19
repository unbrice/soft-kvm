// SPDX-FileCopyrightText: 2026 Brice Arnould
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// guard_darwin.go: macOS switching guard checking AC power and external
// display presence.

package platform

import (
	"context"
	"fmt"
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
	// video link while showing another host's input.
	displayGrace = 10 * time.Minute
)

// Guard is the macOS AC-power and display-presence guard. It keeps a laptop
// dormant when away from the desk, on battery, or undocked.
type Guard struct {
	match    string
	disabled bool
	displays func() ([]string, error)
	mu       sync.Mutex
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
	}
}

// OK reports whether this host may participate in switching, along with a
// human-readable reason so logs distinguish power failures from missing
// displays.
func (g *Guard) OK(ctx context.Context) (ok bool, reason string) {
	if g.disabled {
		return true, "guards disabled"
	}

	if err := g.acPower(ctx); err != nil {
		return false, "no AC power"
	}

	present, err := g.displayPresent()
	if err != nil {
		return false, "no display: " + err.Error()
	}
	if present {
		g.mu.Lock()
		g.lastSeen = time.Now()
		g.mu.Unlock()
		return true, ""
	}

	g.mu.Lock()
	seen := g.lastSeen
	g.mu.Unlock()

	if seen.IsZero() || time.Since(seen) > displayGrace {
		return false, "display not seen"
	}
	return true, ""
}

func (g *Guard) acPower(ctx context.Context) error {
	ctx2, cancel := context.WithTimeout(ctx, acPowerTimeout)
	defer cancel()
	out, err := CommandContext(ctx2, []string{"pmset", "-g", "ps"}).Output()
	if err != nil {
		return err
	}
	if !strings.Contains(strings.ToLower(string(out)), "ac power") {
		return fmt.Errorf("on battery")
	}
	return nil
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
