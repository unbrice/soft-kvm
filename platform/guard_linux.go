// SPDX-FileCopyrightText: 2026 Brice Arnould
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// guard_linux.go: no-op switching guard for always-on Linux hosts.

package platform

import "context"

// Guard is the Linux no-op guard: an always-on desktop has no battery or
// docking checks and is always allowed to participate in switching.
type Guard struct{}

// NewGuard returns a Linux guard; its arguments are ignored.
func NewGuard(match string, disabled bool, displays func() ([]string, error)) *Guard {
	return &Guard{}
}

// OK always reports that switching is allowed.
func (*Guard) OK(context.Context) (bool, string) { return true, "no guards" }
