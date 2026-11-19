// SPDX-FileCopyrightText: 2026 Brice Arnould
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// service_darwin.go: stub for the Linux-only service subcommand on macOS.

package main

import (
	"context"
	"errors"
)

func serviceCmd(_ context.Context, _ []string) error {
	return errors.New("service management is only supported on Linux (systemd); on macOS, run connect from a LaunchAgent in ~/Library/LaunchAgents")
}
