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
	DefaultID        = "mac"
	DefaultNotifyCmd = `osascript -e 'display notification "Handover failed: switch by hand" with title "soft-kvm"'`
)

// StateDir is ~/Library/Application Support/soft-kvm.
func StateDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "Library", "Application Support", "soft-kvm"), nil
}
