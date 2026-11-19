// SPDX-FileCopyrightText: 2026 Brice Arnould
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// defaults.go: binary naming and coordinator state path defaults shared across
// operating systems.

// Package platform provides OS-specific defaults, switching guards, child
// process execution conventions, and terminal detection. It imports nothing
// internal to soft-kvm.
package platform

import (
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
)

// ProgName is how to name this binary in messages: "go run ." when an
// unversioned build starts in the source directory, "soft-kvm" otherwise.
var ProgName = progName()

func progName() string {
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Path != "" && info.Main.Version == "(devel)" {
		if b, err := os.ReadFile("go.mod"); err == nil && strings.Contains(string(b), "module "+info.Main.Path+"\n") {
			return "go run ."
		}
	}
	return "soft-kvm"
}

// DefaultServeStatePath returns the default path for `serve --state`:
// $STATE_DIRECTORY/state.json when systemd provides a StateDirectory= (created
// with the right owner regardless of User=), or StateDir()/state.json
// otherwise (launchd sets no equivalent, so macOS always uses StateDir).
func DefaultServeStatePath() (string, error) {
	if dirs := os.Getenv("STATE_DIRECTORY"); dirs != "" {
		dir, _, _ := strings.Cut(dirs, ":") // one per StateDirectory= entry
		return filepath.Join(dir, "state.json"), nil
	}
	dir, err := StateDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "state.json"), nil
}
