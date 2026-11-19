// SPDX-FileCopyrightText: 2026 Brice Arnould
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// screen_linux.go: Linux DDC/CI screen backend over ddcutil and /sys/class/drm.

package screen

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const backend = "ddcutil"

// drmEDIDs is where the kernel publishes the EDID of every connector. A
// variable so the tests can point it at a temp dir.
var drmEDIDs = "/sys/class/drm/*/edid"

// DisplayNames is used by the macOS display-presence guard. Linux hosts have
// no switching guards, so nothing calls it here.
func DisplayNames() ([]string, error) { return nil, errors.ErrUnsupported }

// attachedNames lists the EDID names of the monitors attached now. It reads
// files only — no DDC traffic — so it costs milliseconds. A connector with no
// monitor has an empty EDID and is skipped; an EDID that cannot be read fails
// the call, and one that does not parse is skipped with a warning.
func attachedNames() ([]string, error) {
	paths, err := filepath.Glob(drmEDIDs)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, p := range paths {
		edid, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		if len(edid) == 0 {
			continue
		}
		_, name, ok := parseEDID(edid)
		if !ok {
			slog.Warn("ignoring an EDID that does not parse", "path", p)
			continue
		}
		if name != "" {
			names = append(names, name)
		}
	}
	return names, nil
}

// Do writes w to the attached monitor matching name (case-insensitively) via
// ddcutil and checks after a settle delay that the monitor did not ignore it.
// Firmware may silently drop a write (e.g. after idling on an input) while
// ddcutil still exits 0, so Do reads Input Source (VCP 0x60) beforehand:
//   - If the monitor already answers with w's target input, Do skips the write
//     to avoid blanking it unnecessarily.
//   - If the monitor is silent beforehand, Do still writes — silence from an
//     inactive input cannot be distinguished from a broken DDC setup.
//   - After writing, checkLeft fails if the monitor still answers with the
//     pre-write input, or (when it was silent before, e.g. mid-switch into this
//     host) answers with an input other than w's known target, allowing the
//     agent to retry.
//
// ErrNoDisplay means no attached monitor carries name. Two ddcutil flags are
// load-bearing: --noverify prevents ddcutil's own verification from reporting
// failure on firmware that goes silent as soon as it leaves this input, and
// --model avoids pinning a /dev/i2c-N bus number that changes across hotplug
// and reboots (especially over DisplayPort AUX).
func (w Write) Do(ctx context.Context, run Runner, name string) error {
	names, err := attachedNames()
	if err != nil {
		return fmt.Errorf("screen write: %w", err)
	}
	i, err := pickByName(names, name)
	if err != nil {
		return err
	}
	model := names[i]
	before, shown, err := readInput(ctx, run, model, false)
	if err != nil {
		return err
	}
	target, hasTarget := w.reads()
	if shown && hasTarget && before == target {
		slog.Info("monitor already shows the input; not writing", "monitor", model, "input", fmt.Sprintf("%#02x", before))
		return nil
	}
	argv := []string{backend, "setvcp",
		fmt.Sprintf("0x%02X", w.VCP), fmt.Sprintf("0x%02X", w.Value), "--noverify"}
	if w.Source != ddcHost {
		argv = append(argv, fmt.Sprintf("--i2c-source-addr=0x%02X", w.Source))
	}
	w.mustBeValid()
	if _, err := run(ctx, append(argv, "--model", model)); err != nil {
		return err
	}
	// When the monitor was silent before the write and w has no known VCP 0x60
	// read-back (e.g. a raw vendor value), post-write verification cannot tell
	// whether the write landed.
	if !shown && !hasTarget {
		return nil
	}
	return checkLeft(ctx, run, model, before, shown, target)
}

// settle is how long a monitor is given to settle after a write before it is
// read: it falls silent while it switches, even on a switch it then undoes, so
// an earlier read cannot tell a landed write from a flicker. A Linux host not
// on screen also waits this long when the write has a known target read-back.
// A variable so the tests need not wait.
var settle = 5 * time.Second

// checkLeft reads the monitor once it has settled after a write, returning an
// error if it still answers with the pre-write input or — when it was silent
// beforehand — finishes transitioning onto an input other than target.
func checkLeft(ctx context.Context, run Runner, model string, before uint8, shown bool, target uint8) error {
	if err := sleep(ctx, settle); err != nil {
		return err
	}
	v, ok, err := readInput(ctx, run, model, true)
	if err != nil {
		return err
	}
	if !ok {
		return nil
	}
	stayedOnOld := shown && v == before
	landedElsewhere := !shown && v != target
	if stayedOnOld || landedElsewhere {
		return fmt.Errorf("%s ignored the write: back on input %#02x after %v", model, v, settle)
	}
	return nil
}

// readInput reads the monitor's Input Source. ok is false with a nil error
// when ddcutil ran and the monitor did not answer, as a monitor may fall
// silent on an input it does not show. Context cancellation or timeout,
// inability to execute ddcutil, and abnormal signal termination are returned
// as errors rather than mistaken for monitor silence. once makes ddcutil try
// a single time, so that silence costs one exchange, not its retries.
func readInput(ctx context.Context, run Runner, model string, once bool) (uint8, bool, error) {
	argv := []string{backend, "--terse"}
	if once {
		argv = append(argv, "--maxtries", "1,1,1")
	}
	out, err := run(ctx, append(argv, "getvcp", "60", "--model", model))
	if err != nil {
		// Only a normal non-zero exit from ddcutil means the monitor stopped
		// answering DDC/CI; cancellation, timeouts, exec failures, and signal
		// death are real errors.
		var exitErr *exec.ExitError
		if !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) &&
			errors.As(err, &exitErr) && exitErr.ExitCode() > 0 {
			return 0, false, nil
		}
		return 0, false, err
	}
	v, ok := parseInputSource(out)
	return v, ok, nil
}

// unreachableErr says why no monitor answers DDC although ddcutil exited 0
// and found some by EDID: it reports a bus it may not open on its output only.
func unreachableErr(out []byte, unreachable []Display) error {
	if bytes.Contains(out, []byte("EACCES")) {
		return errors.New("ddcutil: permission denied on /dev/i2c-*.\n" +
			"Add this user to the i2c group: https://www.ddcutil.com/i2c_permissions")
	}
	models := make([]string, len(unreachable))
	for i, d := range unreachable {
		models[i] = d.Model
	}
	return fmt.Errorf("%s does not answer DDC/CI: it is showing another input,\n"+
		"or DDC/CI is off in its menu", strings.Join(models, ", "))
}

// Probe reports whether ddcutil reaches a monitor, which, and the input each
// is on — this host's own port, since a monitor answers for the active input.
func Probe(ctx context.Context, run Runner) Report {
	r := Report{Backend: backend}
	out, err := run(ctx, []string{backend, "detect", "--terse"})
	if err != nil {
		r.Err = err
		return r
	}
	r.Displays, r.Unreachable = parseDetect(out)
	if len(r.Displays) == 0 && len(r.Unreachable) > 0 {
		r.Err = unreachableErr(out, r.Unreachable)
	}
	for i := range r.Displays {
		d := &r.Displays[i]
		out, err := run(ctx, []string{backend, "--terse", "getvcp", "60", "--model", d.Model})
		if err != nil {
			d.InputErr = err
			continue
		}
		if d.Input, d.InputOK = parseInputSource(out); !d.InputOK {
			d.InputErr = fmt.Errorf("%s getvcp 60: unrecognised output %q", backend, bytes.TrimSpace(out))
		}
	}
	return r
}
