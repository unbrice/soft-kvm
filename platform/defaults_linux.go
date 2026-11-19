// SPDX-FileCopyrightText: 2026 Brice Arnould
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// defaults_linux.go: Linux flag defaults and state directory for connect.

package platform

import (
	"os"
	"path/filepath"
)

const (
	// DefaultID is the default host identity for `connect --id` on Linux.
	DefaultID = "linux"
	// DefaultNotifyCmd is the default `--notify-cmd` command run on Linux when
	// giving an assignment away still fails after all retries.
	DefaultNotifyCmd = "notify-send 'soft-kvm' 'Handover failed: switch by hand'"
)

// StateDir returns the per-host state directory on Linux
// ($XDG_STATE_HOME/soft-kvm, defaulting to ~/.local/state/soft-kvm), which
// holds agent.json and the server discovery cache.
func StateDir() (string, error) {
	if dir := os.Getenv("XDG_STATE_HOME"); dir != "" {
		return filepath.Join(dir, "soft-kvm"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".local", "state", "soft-kvm"), nil
}
