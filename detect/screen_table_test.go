// SPDX-FileCopyrightText: 2026 Brice Arnould
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// screen_table_test.go: unit tests for vendor VCP table monitor notes and wiring.

package detect

import (
	"errors"
	"strings"
	"testing"

	"github.com/unbrice/soft-kvm/screen"
)

func TestRenderNotesUnreachable(t *testing.T) {
	r := screen.Report{
		Backend:     "ddcutil",
		Err:         errors.New("ddcutil: permission denied on /dev/i2c-*."),
		Unreachable: []screen.Display{{Mfg: "GSM", Model: "LG ULTRAWIDE"}},
	}
	out := renderNotesText(t, r, buildWiring(nil, r, nil))
	unwrapped := unwrapNotes(out)
	for _, want := range []string{
		"(dp1, hdmi1, hdmi2, usbc1,",
		"# Monitor: LG ULTRAWIDE (GSM), mapping table lg.\n",
		"# ⚠️ ddcutil: permission denied on /dev/i2c-*.\n",
	} {
		if !strings.Contains(unwrapped, want) && !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "dp2") {
		t.Errorf("standard-table alias dp2 leaked into LG monitor notes:\n%s", out)
	}
}

// A vendor table offers its own ports, and reads this host's from the
// standard Input Source value the monitor reports.
func TestRenderNotesVendorTable(t *testing.T) {
	r := screen.Report{Backend: "ddcutil", Displays: []screen.Display{
		{Mfg: "GSM", Model: "LG ULTRAWIDE", Input: 0x0F, InputOK: true},
	}}
	w := buildWiring(nil, r, nil)
	if got := w.screens; len(got) != 1 || got[0].input != "dp1" || got[0].table != "lg" {
		t.Fatalf("screens = %+v, want the LG on dp1 through its table", got)
	}
	out := renderNotesText(t, r, w)
	if want := "# Monitor: LG ULTRAWIDE (GSM), mapping table lg, showing this host on dp1.\n"; !strings.Contains(out, want) {
		t.Errorf("missing %q in:\n%s", want, out)
	}
}
