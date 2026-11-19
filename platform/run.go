// SPDX-FileCopyrightText: 2026 Brice Arnould
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// run.go: argv child-process runner and graceful cancellation conventions.

package platform

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

// cancelWaitDelay bounds how long CommandContext waits after sending SIGTERM
// before falling back to SIGKILL and closing child I/O pipes.
const cancelWaitDelay = 2 * time.Second

// CommandContext builds an *exec.Cmd that cancels gracefully: unlike the
// stdlib default (immediate SIGKILL), it sends SIGTERM first and withholds
// SIGKILL for cancelWaitDelay so tools such as ddcutil are not terminated
// mid-I²C transaction.
func CommandContext(ctx context.Context, argv []string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Cancel = func() error {
		err := cmd.Process.Signal(syscall.SIGTERM)
		if errors.Is(err, os.ErrProcessDone) {
			return nil
		}
		return err
	}
	cmd.WaitDelay = cancelWaitDelay
	return cmd
}

// Run executes one argv slice and reports the exit status: nil on exit 0,
// an error wrapping *exec.ExitError otherwise. Child output is captured and
// attached to the error, never streamed.
func Run(ctx context.Context, argv []string) error {
	_, err := Output(ctx, argv)
	return err
}

// Output is Run for callers that read what the child printed: it returns the
// combined stdout and stderr alongside the same error.
func Output(ctx context.Context, argv []string) ([]byte, error) {
	if len(argv) == 0 {
		return nil, errors.New("empty argv")
	}
	cmd := CommandContext(ctx, argv)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		if tail := strings.TrimSpace(out.String()); tail != "" {
			return out.Bytes(), fmt.Errorf("%s: %w: %s", argv[0], err, tail)
		}
		return out.Bytes(), fmt.Errorf("%s: %w", argv[0], err)
	}
	return out.Bytes(), nil
}

// ShellArgv wraps a --notify-cmd string for `sh -c`. Its per-OS defaults carry
// shell quoting (such as osascript and notify-send arguments), making it the
// sole command run through a shell; -A/--on-activation and -D/--on-deactivation
// commands are split into argv slices directly and never passed to a shell.
func ShellArgv(cmdline string) []string {
	return []string{"sh", "-c", cmdline}
}
