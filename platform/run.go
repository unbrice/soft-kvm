// SPDX-FileCopyrightText: 2026 Brice Arnould
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// run.go: argv child-process runner and graceful cancellation conventions.

package platform

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

const cancelWaitDelay = 2 * time.Second

// errEmptyArgv is returned when a caller passes an empty argv slice.
var errEmptyArgv = errors.New("empty argv")

// commandContext builds an *exec.Cmd that sends SIGTERM on cancel and waits
// cancelWaitDelay before SIGKILL so tools like ddcutil are not cut mid-I²C.
func commandContext(ctx context.Context, argv []string) *exec.Cmd {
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
// combined stdout and stderr alongside the same error, wrapping context.Cause(ctx)
// when cancellation ended the child (os/exec reports only *exec.ExitError on SIGTERM).
func Output(ctx context.Context, argv []string) ([]byte, error) {
	if len(argv) == 0 {
		return nil, errEmptyArgv
	}
	out, err := commandContext(ctx, argv).CombinedOutput()
	if err != nil {
		if cerr := context.Cause(ctx); cerr != nil && !errors.Is(err, cerr) {
			err = fmt.Errorf("%w: %w", cerr, err)
		}
		if tail := strings.TrimSpace(string(out)); tail != "" {
			return out, fmt.Errorf("%s: %w: %s", argv[0], err, tail)
		}
		return out, fmt.Errorf("%s: %w", argv[0], err)
	}
	return out, nil
}

// ShellArgv wraps --notify-cmd for `sh -c`: its per-OS defaults carry shell
// quoting, unlike -A/-D commands which are split into argv slices directly.
func ShellArgv(cmdline string) []string {
	return []string{"sh", "-c", cmdline}
}
