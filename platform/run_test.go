// SPDX-FileCopyrightText: 2026 Brice Arnould
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// run_test.go: unit tests for empty-argv handling in platform command runners.

package platform

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestEmptyArgv(t *testing.T) {
	for _, argv := range [][]string{nil, {}} {
		if _, err := Output(t.Context(), argv); !errors.Is(err, errEmptyArgv) {
			t.Errorf("Output(%v) = %v, want %v", argv, err, errEmptyArgv)
		}
		if err := Run(t.Context(), argv); !errors.Is(err, errEmptyArgv) {
			t.Errorf("Run(%v) = %v, want %v", argv, err, errEmptyArgv)
		}
	}
}

func TestOutputWrapsCancel(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	_, err := Output(ctx, []string{"sleep", "10"})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Output(timed out child) = %v, want context.DeadlineExceeded", err)
	}
}
