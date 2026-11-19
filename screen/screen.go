// SPDX-FileCopyrightText: 2026 Brice Arnould
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// screen.go: screen declarations, VCP tables, wire form, and DDC/EDID helpers.

// Package screen parses monitor input declarations, maps port aliases to
// DDC/CI VCP writes, validates the VCP:SRC=VAL wire form, and drives the
// per-OS monitor backends (ddcutil on Linux, IOAVService on macOS).
package screen

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Runner executes one argv slice and returns its combined output: nil error
// on exit 0. It is the seam the tests fake; main passes platform.Output.
type Runner func(ctx context.Context, argv []string) ([]byte, error)

// Table is how one family of monitors wants its input selected: which VCP
// feature to write, from which I²C source address, and the value per port.
// The port names are the table's own: a command is always about one monitor,
// so no list of inputs spans the tables.
type Table struct {
	Name string
	VCP  uint8
	// Source overrides the I²C source address; 0 keeps the backend's default.
	Source uint8
	// Mfg lists the EDID manufacturer IDs `detect` maps to this table.
	Mfg    []string
	Inputs map[string]uint8
	// Reads is what the monitor reports in Input Source for a port, where
	// that is not the value written — a table that writes another feature. A
	// port missing from it has no known read-back value.
	Reads map[string]uint8
}

// reads returns the Input Source value the monitor reports while it shows
// alias. ok is false when this table does not know it.
func (t *Table) reads(alias string) (value uint8, ok bool) {
	if v, ok := t.Reads[alias]; ok {
		return v, true
	}
	if t.VCP != inputSourceVCP {
		return 0, false
	}
	v, ok := t.Inputs[alias]
	return v, ok
}

// inputSourceVCP is the MCCS Input Source feature: what the standard table
// writes, and what `detect` reads to name this host's own port.
const inputSourceVCP = 0x60

// StandardName names the table a declaration gets when it names none, and the
// one TableFor falls back to.
const StandardName = "standard"

// standard is the MCCS table, and the one a declaration names no table for. MCCS
// stops at HDMI 2: usbc1 is 0x1B by convention only and vendors deviate, which
// is what a raw INPUT value is for.
var standard = &Table{
	Name: StandardName,
	VCP:  inputSourceVCP,
	Inputs: map[string]uint8{
		"dp1": 0x0F, "dp2": 0x10, "hdmi1": 0x11, "hdmi2": 0x12, "usbc1": 0x1B,
	},
}

// lg is LG's vendor-specific input-switch channel: firmware that ignores
// standard MCCS 0x60 writes honours VCP 0xF4 sent from I²C source address 0x50.
var lg = &Table{
	Name:   "lg",
	VCP:    0xF4,
	Source: 0x50,
	Mfg:    []string{"GSM"},
	Inputs: map[string]uint8{
		"dp1": 0xD0, "usbc1": 0xD1, "hdmi1": 0x90, "hdmi2": 0x91,
	},
	// It reports the standard values in Input Source: measured on dp1,
	// assumed for the other ports.
	Reads: standard.Inputs,
}

// tables holds every mapping, standard first. A vendor table describes what
// a backend that writes raw VCP features must send, and both backends do.
var tables = []*Table{standard, lg}

// TableNames lists the mapping tables' names, standard first.
func TableNames() []string {
	names := make([]string, len(tables))
	for i, t := range tables {
		names[i] = t.Name
	}
	return names
}

// Aliases lists the port names this table maps, sorted.
func (t *Table) Aliases() []string {
	return slices.Sorted(maps.Keys(t.Inputs))
}

// AliasFor names the port a value read from Input Source stands for. ok is
// false when the table cannot tell: no port of it is known to read as value.
func (t *Table) AliasFor(value uint8) (alias string, ok bool) {
	for alias := range t.Inputs {
		if v, ok := t.reads(alias); ok && v == value {
			return alias, true
		}
	}
	return "", false
}

// TableFor maps an EDID manufacturer ID to its table: standard unless a
// vendor table claims the ID. Only `detect` calls it — a declaration names its
// table, or gets the standard one.
func TableFor(mfg string) *Table {
	for _, t := range tables {
		if slices.Contains(t.Mfg, strings.ToUpper(mfg)) {
			return t
		}
	}
	return standard
}

// TableByName returns the mapping table named name (case-insensitively), or
// nil when no built-in table carries that name.
func TableByName(name string) *Table {
	for _, t := range tables {
		if strings.EqualFold(t.Name, name) {
			return t
		}
	}
	return nil
}

// ErrNoDisplay reports that no attached monitor carries the requested EDID
// name. Because every non-assignee host attempts a screen give-away, a missing
// monitor simply means there is nothing to move on this host, not a failure.
var ErrNoDisplay = errors.New("no attached monitor of that name")

// Write is one DDC/CI Set VCP Feature operation: the VCP feature code, the
// I²C source address it is sent from, and the byte value to write. Its text
// form is VCP:SRC=VAL (three two-digit hex bytes, e.g. F4:50=D1), which travels
// on the wire in a screen take so the writing host needs no vendor table for
// another host's port.
type Write struct{ VCP, Source, Value uint8 }

// ParseWrite reads the VCP:SRC=VAL wire form: exactly three two-digit hex
// bytes, in either case, that are IsValid. It is the only way in from the wire,
// and where giving away an assignment that names it is refused: a backend only
// panics on what should never reach it.
func ParseWrite(s string) (Write, error) {
	bad := fmt.Errorf("invalid write %q: want VCP:SRC=VAL as three hex bytes, e.g. F4:50=D1", s)
	vcp, rest, ok := strings.Cut(s, ":")
	if !ok {
		return Write{}, bad
	}
	src, val, ok := strings.Cut(rest, "=")
	if !ok {
		return Write{}, bad
	}
	var b [3]uint8
	for i, f := range []string{vcp, src, val} {
		if len(f) != 2 {
			return Write{}, bad
		}
		v, err := strconv.ParseUint(f, 16, 8)
		if err != nil {
			return Write{}, bad
		}
		b[i] = uint8(v)
	}
	w := Write{b[0], b[1], b[2]}
	if !w.IsValid() {
		return Write{}, fmt.Errorf("refusing write %s: no table lists feature %02X from source %02X", w, w.VCP, w.Source)
	}
	return w, nil
}

// String renders the wire form, upper case.
func (w Write) String() string {
	return fmt.Sprintf("%02X:%02X=%02X", w.VCP, w.Source, w.Value)
}

// IsValid reports whether a built-in mapping table writes this (VCP, Source)
// pair, regardless of Value. This acts as a security allowlist on assignments
// received over the wire so a take can only switch inputs and can never reach
// neighbouring dangerous VCP features such as factory reset (0x04) or power
// mode (0xD6).
func (w Write) IsValid() bool {
	for _, t := range tables {
		if t.VCP == w.VCP && t.source() == w.Source {
			return true
		}
	}
	return false
}

// reads is the Input Source value the monitor reports once w has landed. ok
// is false when no table knows it: a raw value outside the standard table.
func (w Write) reads() (value uint8, ok bool) {
	for _, t := range tables {
		if t.VCP != w.VCP || t.source() != w.Source {
			continue
		}
		for alias, v := range t.Inputs {
			if v == w.Value {
				return t.reads(alias)
			}
		}
		if t.VCP == inputSourceVCP {
			return w.Value, true
		}
	}
	return 0, false
}

// mustBeValid panics on a write that is not IsValid. ParseWrite already
// refused it, so reaching a backend with one is a bug: the backends call this
// last, right before the bytes leave.
func (w Write) mustBeValid() {
	if !w.IsValid() {
		panic(fmt.Sprintf("screen: write %s reached the backend unvalidated", w))
	}
}

// source is the I²C source address the table writes from.
func (t *Table) source() uint8 {
	if t.Source != 0 {
		return t.Source
	}
	return ddcHost
}

// Declaration is a parsed `--declare-screen 'NAME INPUT [TABLE]'` flag: the
// monitor with EDID name Name shows this host on the input selected by Write.
type Declaration struct {
	Name  string
	Write Write
}

const declarationUsage = "want NAME INPUT [TABLE]"

// maxNameRunes caps a declared monitor name to match the coordinator's
// assignment validation limit.
const maxNameRunes = 64

// ParseDeclaration validates the words of a screen declaration. NAME is the
// monitor's EDID name, compared ignoring case. INPUT is one of TABLE's aliases
// or a raw value (0x1B, 27) written as is; TABLE defaults to standard and is
// never guessed here — `detect` prints it when the monitor needs one.
func ParseDeclaration(args []string) (Declaration, error) {
	if len(args) != 2 && len(args) != 3 {
		return Declaration{}, fmt.Errorf("invalid screen declaration %q: %s", strings.Join(args, " "), declarationUsage)
	}
	name := args[0]
	if n := utf8.RuneCountInString(name); n < 1 || n > maxNameRunes ||
		strings.IndexFunc(name, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
		return Declaration{}, fmt.Errorf("invalid screen name %q: want 1-%d printable characters", name, maxNameRunes)
	}
	t := standard
	if len(args) == 3 {
		if t = TableByName(args[2]); t == nil {
			return Declaration{}, fmt.Errorf("invalid table %q for screen %q: want one of %s",
				args[2], name, strings.Join(TableNames(), ", "))
		}
	}
	input := strings.ToLower(args[1])
	value, ok := t.Inputs[input]
	if !ok {
		v, err := strconv.ParseUint(input, 0, 8)
		if err != nil {
			return Declaration{}, fmt.Errorf("invalid input %q for table %q: want %s or a raw value such as 0x1B",
				args[1], t.Name, strings.Join(t.Aliases(), ", "))
		}
		value = uint8(v)
	}
	return Declaration{Name: name, Write: Write{VCP: t.VCP, Source: t.source(), Value: value}}, nil
}

// pickByName finds the one monitor named name, ignoring case, among the EDID
// names of the attached monitors: ErrNoDisplay when none, an error when
// several, since a write must not guess which one.
func pickByName(names []string, name string) (int, error) {
	found := -1
	for i, n := range names {
		if !strings.EqualFold(n, name) {
			continue
		}
		if found >= 0 {
			return 0, fmt.Errorf("two attached monitors are named %q: not writing to either", name)
		}
		found = i
	}
	if found < 0 {
		return 0, ErrNoDisplay
	}
	return found, nil
}

// Display is one DDC-capable monitor `detect` found.
type Display struct {
	Mfg   string // EDID manufacturer ID, e.g. GSM
	Model string // EDID product name used by --declare-screen and --display-match
	// Input is the monitor's current Input Source value — this host's own
	// port, since it is the one on screen. InputOK is false when unread, and
	// InputErr says why.
	Input    uint8
	InputOK  bool
	InputErr error
}

// Report is what Probe learned for `detect`: whether the backend works at all
// and, where it can tell, which monitors it reaches.
type Report struct {
	Backend  string // what writes the monitor on this OS
	Err      error  // why the backend is unusable; nil when it answered
	Displays []Display
	// Unreachable are monitors known by their EDID alone: they do not answer
	// DDC, so only Mfg and Model are set.
	Unreachable []Display
}

// parseInputSource reads the value out of `ddcutil --terse getvcp 60`, e.g.
// "VCP 60 SNC x0f": the low byte is the last field.
func parseInputSource(out []byte) (uint8, bool) {
	for line := range strings.Lines(string(out)) {
		f := strings.Fields(line)
		if len(f) < 4 || f[0] != "VCP" || !strings.EqualFold(f[1], "60") {
			continue
		}
		v, err := strconv.ParseUint(strings.TrimPrefix(f[len(f)-1], "x"), 16, 8)
		if err != nil {
			return 0, false
		}
		return uint8(v), true
	}
	return 0, false
}

// parseDetect reads the monitors out of `ddcutil detect --terse`, each block
// carrying a "Monitor: MFG:MODEL:SERIAL" line: the "Display N" blocks answer
// DDC, the "Invalid display" ones do not — a monitor on another input, one
// with DDC/CI off, an I²C bus this user may not open, a laptop panel.
func parseDetect(out []byte) (displays, unreachable []Display) {
	var into *[]Display
	for line := range strings.Lines(string(out)) {
		if line == strings.TrimLeft(line, " \t") { // a block header
			switch {
			case strings.HasPrefix(line, "Display "):
				into = &displays
			case strings.HasPrefix(line, "Invalid display"):
				into = &unreachable
			default:
				into = nil
			}
			continue
		}
		rest, ok := strings.CutPrefix(strings.TrimSpace(line), "Monitor:")
		if !ok || into == nil {
			continue
		}
		f := strings.SplitN(strings.TrimSpace(rest), ":", 3)
		if len(f) < 2 {
			continue
		}
		*into = append(*into, Display{Mfg: f[0], Model: f[1]})
	}
	return displays, unreachable
}

// DDC/CI wire protocol and EDID constants for in-process I²C backends (macOS
// IOAVService) and EDID parsing on both OSes. On DDC/CI requests, the I²C
// write sends the 7-bit chip address and source byte first; the frames built
// below follow the source byte.
const (
	ddcAddr  = 0x37 // monitor's 7-bit DDC/CI I²C address (8-bit write address 0x6E)
	ddcHost  = 0x51 // standard host source address in DDC/CI requests
	edidAddr = 0x50 // monitor's 7-bit EDID EEPROM I²C address

	ddcReplyDest   = 0x50 // implicit host destination address covered by reply checksums
	ddcLengthFlag  = 0x80 // bit 7 marks a DDC/CI length byte; low 7 bits hold payload length
	ddcNullReplyCS = 0xBE // checksum of a zero-length null reply (0x50 ^ 0x6E ^ 0x80)

	ddcOpGetVCP      = 0x01 // Get VCP Feature request opcode
	ddcOpGetVCPReply = 0x02 // Get VCP Feature reply opcode
	ddcOpSetVCP      = 0x03 // Set VCP Feature request opcode

	// Get VCP Feature reply is 11 bytes:
	// [0]=0x6E (src), [1]=0x88 (len=8), [2]=0x02 (opcode), [3]=result (0=ok),
	// [4]=VCP, [5]=type, [6..7]=max (MH,ML), [8..9]=current (SH,SL), [10]=XOR checksum.
	ddcVCPReplySize    = 11
	ddcVCPReplyLenByte = ddcLengthFlag | 8

	edidBlockSize      = 128
	edidHeader         = "\x00\xff\xff\xff\xff\xff\xff\x00"
	edidTagProductName = 0xFC
)

// errNoReply is a read that brought nothing back from the monitor: it no
// longer answers DDC/CI on this input.
var errNoReply = errors.New("no DDC/CI reply")

// getVCPRequest frames a Get VCP Feature request for vcp, sent from src.
func getVCPRequest(src, vcp uint8) []byte { return ddcFrame(src, ddcOpGetVCP, vcp) }

// setVCPRequest frames a Set VCP Feature request writing value to vcp.
func setVCPRequest(src, vcp uint8, value uint16) []byte {
	return ddcFrame(src, ddcOpSetVCP, vcp, byte(value>>8), byte(value))
}

// ddcFrame lays out a host message after its source byte: the length byte
// (0x80 | len(payload)), the payload, and an XOR checksum covering the 8-bit
// write address (0x6E), the source byte, the length byte, and the payload.
func ddcFrame(src uint8, payload ...byte) []byte {
	msg := append([]byte{ddcLengthFlag | byte(len(payload))}, payload...)
	sum := byte(ddcAddr<<1) ^ src
	for _, b := range msg {
		sum ^= b
	}
	return append(msg, sum)
}

// parseVCPReply reads the 16-bit current value (SH<<8 | SL) out of the 11-byte
// Get VCP Feature reply for vcp.
func parseVCPReply(reply []byte, vcp uint8) (uint16, error) {
	if len(reply) < ddcVCPReplySize || reply[0] != ddcAddr<<1 {
		return 0, errNoReply
	}
	// A null message (length 0x80, checksum 0xBE) is what LG firmware answers
	// once it shows another input: nothing to report, which ddcutil also treats
	// as no response.
	if reply[1] == ddcLengthFlag && reply[2] == ddcNullReplyCS {
		return 0, fmt.Errorf("%w: null message", errNoReply)
	}
	// On Apple Silicon (measured on M4 Pro), the length byte of a VCP reply can
	// come back as 0x51 while the checksum still covers the expected 0x88:
	// verify against ddcVCPReplyLenByte rather than reply[1].
	sum := byte(ddcReplyDest) ^ reply[0] ^ ddcVCPReplyLenByte
	for _, b := range reply[2:10] {
		sum ^= b
	}
	switch {
	case sum != reply[10]:
		return 0, fmt.Errorf("DDC/CI reply % x: bad checksum", reply)
	case reply[2] != ddcOpGetVCPReply || reply[4] != vcp:
		return 0, fmt.Errorf("DDC/CI reply % x: not about VCP %#02x", reply, vcp)
	case reply[3] != 0:
		return 0, fmt.Errorf("DDC/CI reply % x: VCP %#02x unsupported", reply, vcp)
	}
	return uint16(reply[8])<<8 | uint16(reply[9]), nil
}

// parseEDID reads the PnP manufacturer ID and monitor product name out of a
// 128-byte EDID base block. ok is false when edid has an invalid header,
// length, or checksum.
func parseEDID(edid []byte) (mfg, name string, ok bool) {
	if len(edid) < edidBlockSize || string(edid[:8]) != edidHeader {
		return "", "", false
	}
	var sum byte
	for _, b := range edid[:edidBlockSize] {
		sum += b
	}
	if sum != 0 {
		return "", "", false
	}
	// Four 18-byte descriptor blocks start at byte 54; a leading 0x00, 0x00
	// marks a display descriptor, and tag 0xFC holds up to 13 ASCII bytes of
	// product name terminated by a newline and padded with spaces.
	for d := 54; d < 126; d += 18 {
		if edid[d] == 0 && edid[d+1] == 0 && edid[d+3] == edidTagProductName {
			name, _, _ = strings.Cut(string(edid[d+5:d+18]), "\n")
			name = strings.TrimRight(name, " ")
		}
	}
	return pnpID(uint16(edid[8])<<8 | uint16(edid[9])), name, true
}

// pnpID decodes a big-endian EDID PnP manufacturer ID: three 5-bit letters
// where 'A' is 1 (so '@' + 1 == 'A' and 0x1E6D decodes to "GSM"). Returns ""
// for 0 when no manufacturer is set.
func pnpID(code uint16) string {
	if code == 0 {
		return ""
	}
	return string([]byte{'@' + byte(code>>10&31), '@' + byte(code>>5&31), '@' + byte(code&31)})
}

// sleep waits d unless ctx ends first.
func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return context.Cause(ctx)
	case <-t.C:
		return nil
	}
}
