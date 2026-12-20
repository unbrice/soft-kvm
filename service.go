// SPDX-FileCopyrightText: 2026 Brice Arnould
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// service.go: shared helpers for the Linux (systemd) and macOS (launchd) service subcommands.

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

const (
	// serviceVerifyTimeout is the total window service install gives a newly
	// started service to come up and stay running (covering slow first-run
	// launches such as macOS AMFI checks).
	serviceVerifyTimeout = 15 * time.Second
	// serviceVerifySettle is how long the service must remain continuously
	// running before install declares success, catching immediate crashes
	// after systemctl start / launchctl bootstrap returns.
	serviceVerifySettle = 2 * time.Second
	// serviceVerifyPoll is the interval between state checks during install
	// verification.
	serviceVerifyPoll = 1 * time.Second
)

type verifySchedule struct {
	timeout time.Duration
	settle  time.Duration
	poll    time.Duration
}

var defaultVerifySchedule = verifySchedule{
	timeout: serviceVerifyTimeout,
	settle:  serviceVerifySettle,
	poll:    serviceVerifyPoll,
}

// waitServiceRunning polls probe every sched.poll until it reports ok
// continuously for sched.settle, or until sched.timeout elapses. When
// sched.timeout <= 0 (unit tests), it probes once without sleeping.
func waitServiceRunning(ctx context.Context, sched verifySchedule, probe func(context.Context) (state string, ok bool)) (string, bool, error) {
	state, ok := probe(ctx)
	if sched.timeout <= 0 {
		return state, ok, nil
	}
	now := time.Now()
	var healthySince time.Time
	if ok {
		healthySince = now
		if sched.settle <= 0 {
			return state, true, nil
		}
	}
	poll := sched.poll
	if poll <= 0 {
		poll = serviceVerifyPoll
	}
	deadline := time.NewTimer(sched.timeout)
	defer deadline.Stop()
	ticker := time.NewTicker(poll)
	defer ticker.Stop()

	for {
		final := false
		select {
		case <-ctx.Done():
			return state, false, context.Cause(ctx)
		case <-deadline.C:
			final = true
		case <-ticker.C:
		}
		now = time.Now()
		state, ok = probe(ctx)
		if ok {
			if healthySince.IsZero() {
				healthySince = now
			}
			if now.Sub(healthySince) >= sched.settle {
				return state, true, nil
			}
		} else {
			healthySince = time.Time{}
		}
		if final {
			return state, false, nil
		}
	}
}

// selfExecutable resolves the running binary's canonical absolute path:
// os.Executable (falling back to exec.LookPath(os.Args[0])), with symlinks
// resolved so a symlink such as ~/.local/bin/soft-kvm points to the real
// binary inside soft-kvm.app on macOS.
func selfExecutable() (string, error) {
	p, err := os.Executable()
	if err != nil {
		p, err = exec.LookPath(os.Args[0])
		if err != nil {
			return "", fmt.Errorf("cannot resolve the running binary's path: %w", err)
		}
	}
	if abs, err := filepath.Abs(p); err == nil {
		p = abs
	}
	if resolved, err := filepath.EvalSymlinks(p); err == nil {
		return resolved, nil
	}
	return p, nil
}

// checkInstallManaged refuses service install when the binary was built with
// -X main.managedBy=<packager> so Nix and distro packages manage services
// through their package manager instead of writing unmanaged units.
func checkInstallManaged(managed string) error {
	switch managed {
	case "":
		return nil
	case "nix":
		return errors.New("service install is disabled in this nix package; configure services.soft-kvm via nixosModules.default instead")
	default:
		return fmt.Errorf("service install is disabled in this %s package; manage the service through your package manager instead", managed)
	}
}

// writeAtomic creates parent directories if needed and replaces path via a
// synced temp file in the same directory with explicit perm, so a crash never
// leaves a partial file and an existing looser file cannot keep wider mode.
func writeAtomic(path string, r io.Reader, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := io.Copy(tmp, r); err != nil {
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	ok = true
	return nil
}
