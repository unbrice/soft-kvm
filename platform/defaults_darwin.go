// SPDX-FileCopyrightText: 2026 Brice Arnould
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// defaults_darwin.go: macOS flag defaults and state directory for connect.

package platform

import (
	"os"
	"path/filepath"
)

const (
	// DefaultID is the default host identity for `connect --id` on macOS.
	DefaultID = "mac"
	// DefaultNotifyCmd is the default `--notify-cmd` command run on macOS when
	// giving an assignment away still fails after all retries.
	DefaultNotifyCmd = `osascript -e 'display notification "Handover failed: switch by hand" with title "soft-kvm"'`
)

// StateDir returns the per-host state directory on macOS
// (~/Library/Application Support/soft-kvm), which holds agent.json and the
// server discovery cache.
func StateDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "Library", "Application Support", "soft-kvm"), nil
}
