// SPDX-FileCopyrightText: 2026 Brice Arnould
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// hidpp.go: Logitech HID++ declarations, host switching, probing, and link events.

// Package hidpp implements Logitech HID++ device declarations and protocol
// operations: moving Easy-Switch peripherals via changeHost (0x1814), checking
// live link presence, inventorying Unifying/Bolt receiver pairing tables via
// HID++ 1.0 registers, and passively watching receiver link notifications.
package hidpp

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"iter"
	"log/slog"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/telesma-app/hid"
)

const (
	// HID++ wire framing:
	//   Short report (0x10, 7 bytes):  [0x10, devIdx, featIdx/subID, fn<<4|sw / addr, param0..2]
	//   Long report  (0x11, 20 bytes): [0x11, devIdx, featIdx/subID, fn<<4|sw / addr, param0..15]
	// Requests are built short (receivers STALL 20-byte SET_REPORT on their
	// control pipe) and reframed long on interfaces that declare only 0x11.
	reportShort    = 0x10
	reportLong     = 0x11
	reportShortLen = 7
	reportLongLen  = 20

	// Error replies arrive in a normal short/long report; the sub-ID byte
	// (report[2]) carries the error indicator, followed by the request's
	// feature index (or HID++ 1.0 sub-ID), function|swID (or register address),
	// and the error code in report[5].
	errSubShort = 0x8F // HID++ 1.0 error reply (also used by receivers rejecting a 2.0 slot request)
	errSubLong  = 0xFF // HID++ 2.0 error reply

	// HID++ 1.0 register reads, answered locally by receivers at 0xFF.
	// Following Solaar's convention, register numbers >= 0x200 select a long
	// read (0x83) with the low byte (register & 0xFF) as the wire address.
	subRegReadShort = 0x81 // short register read (3-byte payload)
	subRegReadLong  = 0x83 // long register read (16-byte payload, registers 0x200+)

	regReceiverInfo = 0x2B5 // receiver info register (wire address 0xB5, long): pairing table & names

	// Pairing-info sub-registers per slot: Unifying 0x20+slot-1, Bolt
	// 0x50+slot (Solaar hidpp10_constants.py InfoSubRegisters).
	subPairingUnifying = 0x20
	subPairingBolt     = 0x50
	// Device-name sub-registers per slot: Unifying 0x40+slot-1, Bolt
	// 0x60+slot followed by the part number, 1 for the first.
	subNameUnifying = 0x40
	subNameBolt     = 0x60

	featRoot       = 0x0000 // IRoot: fn 0 getFeature, always at index 0
	featFeatureSet = 0x0001 // IFeatureSet: every HID++ 2.0 device has it
	featDeviceName = 0x0005 // GetDeviceNameType: fn 2 is getDeviceType
	featChangeHost = 0x1814 // changeHost: fn 0 getHostInfo, fn 1 setHost

	fnGetFeature    = 0
	fnGetHostInfo   = 0
	fnSetHost       = 1
	fnGetDeviceType = 2

	// HID++ 2.0 packs a 4-bit caller tag ("software ID", 0x0..0xF) into the
	// low nibble of byte 3; the device ignores its value and echoes it back in
	// the reply so the caller can match replies to requests.
	//
	// We cycle through 0x08..0x0F (conn.nextSwID) for two reasons:
	//   1. Linux hidraw delivers every incoming report to every open fd, so
	//      staying in 0x08..0x0F avoids device events (0x00), the kernel's
	//      hid-logitech-hidpp driver (0x01), and Solaar (0x02).
	//   2. Back-to-back IRoot.getFeature queries share feature 0x00 and fn 0,
	//      and the reply does not echo which feature ID was asked about —
	//      advancing the tag per request ensures a late duplicate wake reply to
	//      an earlier query is never mistaken for the answer to the next one.
	swIDMin   = 0x08
	swIDCount = 8

	// subDeviceConnection is the HID++ 1.0 device-connection notification a
	// receiver sends, unprompted, whenever a paired device's radio link comes
	// up or goes down: [reportID, slot, 0x41, protocol, flags, ...]. Bit 0x40
	// in byte 4 (flags) is set when the link is NOT established (Solaar
	// notifications.py).
	subDeviceConnection = 0x41
	linkNotEstablished  = 0x40

	// DeviceIndexDirect addresses the device the HID interface belongs to
	// (Bluetooth pairing or own dongle). Devices behind a Bolt/Unifying
	// receiver are addressed by pairing slot 1-6 through the receiver's
	// interface.
	DeviceIndexDirect = 0xFF

	probeTimeout         = 500 * time.Millisecond // per request while probing
	receiverProbeTimeout = 100 * time.Millisecond // local flash register read (answers in <1ms)
	setHostTimeout       = 1 * time.Second        // waiting for the setHost ACK

	// linkReadTimeout bounds one SlotWatcher.Events read so cancellation stays
	// responsive. Expiry is the normal case: links change rarely.
	linkReadTimeout = 500 * time.Millisecond

	probeAttempts = 3 // handshake nudges for a dozing Bluetooth device
)

// Kind is the HID++ device type byte returned by getDeviceType.
type Kind uint8

const (
	KindKeyboard Kind = 0x00
	KindMouse    Kind = 0x03
	KindReceiver Kind = 0x07
	KindUnknown  Kind = 0xFF
)

func (k Kind) String() string {
	switch k {
	case KindKeyboard:
		return "keyboard"
	case KindMouse:
		return "mouse"
	case KindReceiver:
		return "receiver"
	default:
		return fmt.Sprintf("kind 0x%02x", uint8(k))
	}
}

// MaxPairingSlot is the highest addressable receiver pairing slot.
const MaxPairingSlot = 6

// MaxChannel is the highest Easy-Switch channel, as printed on the key.
const MaxChannel = 3

// MaxNameLen is the maximum length of a valid device name.
const MaxNameLen = 64

// ParseTarget parses the one device address this tool uses everywhere:
// "VID:PID" or "VID:PID:SLOT", hex VID and PID, decimal 1-based pairing slot.
// slot is 0 when none was given. --trigger and --declare-hid share it so the
// two can never drift into different spellings of the same device.
func ParseTarget(s string) (vid, pid uint16, slot uint8, err error) {
	parts := strings.Split(strings.TrimSpace(s), ":")
	if len(parts) != 2 && len(parts) != 3 {
		return 0, 0, 0, fmt.Errorf("invalid device %q: want VID:PID or VID:PID:SLOT", s)
	}
	v, err := strconv.ParseUint(parts[0], 16, 16)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("invalid VID %q: %w", parts[0], err)
	}
	p, err := strconv.ParseUint(parts[1], 16, 16)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("invalid PID %q: %w", parts[1], err)
	}
	if len(parts) == 3 {
		n, err := strconv.ParseUint(parts[2], 10, 8)
		if err != nil || n < 1 || n > MaxPairingSlot {
			return 0, 0, 0, fmt.Errorf("invalid pairing slot %q in %q: want 1-%d", parts[2], s, MaxPairingSlot)
		}
		slot = uint8(n)
	}
	return uint16(v), uint16(p), slot, nil
}

// Target is a device as this host reaches it: a receiver's pairing slot (1-6,
// stored in receiver flash, with VID:PID naming the receiver), or — with
// Slot 0 — a standalone peripheral whose own HID node comes and goes with its
// link, as over Bluetooth.
type Target struct {
	VID, PID uint16
	Slot     uint8
}

// String renders the VID:PID[:SLOT] spelling ParseTarget reads.
func (t Target) String() string {
	if t.Slot != 0 {
		return fmt.Sprintf("%04x:%04x:%d", t.VID, t.PID, t.Slot)
	}
	return fmt.Sprintf("%04x:%04x", t.VID, t.PID)
}

// Compare orders targets by VID, then PID, then slot.
func (t Target) Compare(o Target) int {
	return cmp.Or(cmp.Compare(t.VID, o.VID), cmp.Compare(t.PID, o.PID), cmp.Compare(t.Slot, o.Slot))
}

// Declaration is a parsed `--declare-hid 'NAME VID:PID[:SLOT] [host=N]'`: the
// device every host calls Name (shared across hosts even when one reaches it
// through a receiver slot and another over Bluetooth) reaches this host as
// Target, on Easy-Switch channel Channel.
type Declaration struct {
	Name   string
	Target Target
	// Channel is 0 without host=N: this host watches the device and gives it
	// away, and never takes it.
	Channel uint8
}

// nameRE is a device name: 1-64 characters of [A-Za-z0-9._-]. It holds no
// ":", so a name is never read as a VID:PID.
var nameRE = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// ValidName reports whether s is a device name, the same on every host.
func ValidName(s string) bool { return nameRE.MatchString(s) }

// ParseDeclaration validates the words of a device declaration. Taking the
// device requires host=N: changeHost reports only the host count and the
// currently active host index — never which channel belongs to another host —
// so the assignee must declare its channel before the device is linked here.
// N is 1-MaxChannel as printed on the Easy-Switch key, matching the 1-based
// pairing slots.
func ParseDeclaration(args []string) (Declaration, error) {
	const usage = "want NAME VID:PID[:SLOT] [host=N]"
	if len(args) != 2 && len(args) != 3 {
		return Declaration{}, fmt.Errorf("invalid device declaration %q: %s", strings.Join(args, " "), usage)
	}
	if !ValidName(args[0]) {
		return Declaration{}, fmt.Errorf("invalid device name %q: want 1-64 characters of [A-Za-z0-9._-]", args[0])
	}
	vid, pid, slot, err := ParseTarget(args[1])
	if err != nil {
		return Declaration{}, fmt.Errorf("device %q: %w", args[0], err)
	}
	d := Declaration{Name: args[0], Target: Target{vid, pid, slot}}
	if len(args) == 2 {
		return d, nil
	}
	channelStr, ok := strings.CutPrefix(args[2], "host=")
	if !ok {
		return Declaration{}, fmt.Errorf("invalid argument %q for device %q: %s", args[2], args[0], usage)
	}
	n, err := strconv.ParseUint(channelStr, 10, 8)
	if err != nil || n < 1 || n > MaxChannel {
		return Declaration{}, fmt.Errorf("invalid host channel %q for device %q: want 1-%d, as printed on the key",
			channelStr, args[0], MaxChannel)
	}
	d.Channel = uint8(n)
	return d, nil
}

// Present reports whether the device is linked to this host, as used by
// take-hid and the arrival watcher. For a pairing slot it probes the receiver
// (an unplugged receiver returns false, nil); for a bare VID:PID it checks
// whether any matching HID node is enumerated, opening nothing.
func (t Target) Present(ctx context.Context) (bool, error) {
	if t.Slot != 0 {
		c, err := openReceiver(ctx, t.VID, t.PID)
		if errors.Is(err, ErrNoInterface) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		defer func() { _ = c.dev.Close() }()
		return c.slotOnline(ctx, t.Slot)
	}
	for _, err := range hid.Enumerate(hid.WithVendorID(t.VID), hid.WithProductID(t.PID)) {
		if err != nil {
			return false, err
		}
		return true, nil
	}
	return false, nil
}

// Send moves the device to Easy-Switch channel (1-MaxChannel) with changeHost.
// sent is false, with a nil error, when the device is not linked to this host
// (HID node absent, receiver absent, or the slot off the link): there is
// nothing to move, which is not a failure so a peripheral that already moved
// or carried the trigger gesture is skipped. A dropped link or silence while
// waiting for the ACK is the device switching away, not an error; arrival on
// the assignee serves as the receipt.
func (t Target) Send(ctx context.Context, channel uint8) (sent bool, err error) {
	if channel < 1 || channel > MaxChannel {
		return false, fmt.Errorf("device %s: channel %d outside 1-%d", t, channel, MaxChannel)
	}
	c, err := openForSlot(ctx, t.VID, t.PID, t.Slot)
	if errors.Is(err, ErrNoInterface) {
		slog.Info("hidpp: device not on this host, nothing to move", "device", t.String())
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer func() {
		if err := c.dev.Close(); err != nil {
			slog.Warn("hidpp: device close failed", "error", err)
		}
	}()
	return c.moveTo(ctx, t, channel)
}

// moveTo is Send on an open interface.
func (c *conn) moveTo(ctx context.Context, t Target, channel uint8) (bool, error) {
	devIdx := uint8(DeviceIndexDirect)
	if t.Slot != 0 {
		devIdx = t.Slot
		on, err := c.slotOnline(ctx, t.Slot)
		if err != nil {
			return false, err
		}
		if !on {
			slog.Info("hidpp: slot not linked to this host, nothing to move", "device", t.String())
			return false, nil
		}
	}
	feat, err := c.getFeatureNudged(ctx, devIdx, featChangeHost)
	if err != nil {
		return false, err
	}
	if feat == 0 {
		return false, fmt.Errorf("device %s %w", t, ErrNoChangeHost)
	}
	slog.Info("hidpp: sending device to channel", "device", t.String(), "channel", channel)
	// The wire and the key legend are off by one: changeHost takes 0-2.
	return true, c.setHost(ctx, feat, devIdx, channel-1)
}

// CurrentChannel reports which Easy-Switch channel (1-MaxChannel) this host
// occupies on the given device via changeHost's getHostInfo (fn 0), which
// returns the host count and the 0-based current host index. slot 0 addresses
// a directly attached device.
//
// A host can always learn its own channel while the device is linked here,
// never a peer's: `detect` queries this to fill in host=N for --declare-hid,
// which is how the assignee tells other hosts which channel to send to.
func CurrentChannel(ctx context.Context, vid, pid uint16, slot uint8) (uint8, error) {
	c, err := openForSlot(ctx, vid, pid, slot)
	if err != nil {
		return 0, err
	}
	defer func() { _ = c.dev.Close() }()

	devIdx := uint8(DeviceIndexDirect)
	if slot != 0 {
		devIdx = slot
	}
	ch, err := c.currentChannel(ctx, devIdx)
	if err != nil {
		return 0, fmt.Errorf("device %04x:%04x index %d: %w", vid, pid, devIdx, err)
	}
	return ch, nil
}

// currentChannel is CurrentChannel on an open interface.
func (c *conn) currentChannel(ctx context.Context, devIdx uint8) (uint8, error) {
	feat, err := c.getFeatureNudged(ctx, devIdx, featChangeHost)
	if err != nil {
		return 0, err
	}
	if feat == 0 {
		return 0, ErrNoChangeHost
	}
	reply, err := withTimeout(ctx, probeTimeout, func(rctx context.Context) ([]byte, error) {
		return c.request(rctx, devIdx, feat, fnGetHostInfo)
	})
	if err != nil {
		return 0, err
	}
	if len(reply) < 2 {
		return 0, errors.New("short getHostInfo reply")
	}
	// reply[0] is the host count, reply[1] the current host index (0-based).
	if reply[1] >= reply[0] {
		return 0, fmt.Errorf("getHostInfo: current host %d outside the %d it reports", reply[1], reply[0])
	}
	ch := reply[1] + 1
	if ch > MaxChannel {
		return 0, fmt.Errorf("getHostInfo: current host %d outside supported 1-%d", ch, MaxChannel)
	}
	return ch, nil
}

// Error is a HID++ error reply (sub-ID 0x8F/0xFF) from the device.
type Error struct{ Code uint8 }

func (e *Error) Error() string { return fmt.Sprintf("hid++ error 0x%02x", e.Code) }

// deviceConn is the subset of *hid.Device used by conn, extracted so tests
// can fake I/O without touching hardware.
type deviceConn interface {
	Write(ctx context.Context, p []byte) (int, error)
	Read(ctx context.Context, p []byte) (int, error)
	Close() error
}

// featureReporter is *hid.Device shaped for featureWriteFallback: the
// regular write plus the feature-report write the fallback uses.
type featureReporter interface {
	deviceConn
	SendFeatureReport(p []byte) error
}

// featureWriteFallback retries a write as a feature report when the
// interface's descriptor declares the report ID as Feature rather than
// Output — Logitech's HID++ collection flattened into a Bluetooth device's
// primary node on macOS, where IOHIDDeviceSetReport(kIOHIDReportTypeOutput,
// 0x10) fails with kIOReturnNotFound. Linux hidraw never consults the
// descriptor, so it never triggers there. When the fallback ran, its
// error is the one returned: the output-report failure is fully explained,
// and a feature failure (NotPermitted — the Input Monitoring gate; NotFound
// again — no such report at all) is the actionable one.
type featureWriteFallback struct {
	featureReporter
}

func (f featureWriteFallback) Write(ctx context.Context, p []byte) (int, error) {
	n, err := f.featureReporter.Write(ctx, p)
	if !isReportNotFound(err) {
		return n, err
	}
	slog.Debug("hidpp: no output report with that ID, retrying as a feature report")
	if err := f.SendFeatureReport(p); err != nil {
		return 0, err
	}
	return len(p), nil
}

// isReportNotFound reports whether err is IOHIDDeviceSetReport's
// kIOReturnNotFound (0xe00002f0): the report ID is not in the interface's
// descriptor for the report type used. The library renders IOKit errors as
// plain text, so matching is on the rendered code; Linux never produces it.
func isReportNotFound(err error) bool {
	return err != nil && strings.Contains(strings.ToLower(err.Error()), "0xe00002f0")
}

// isPermissionError reports whether err is a permission denial on a HID
// interface: os.ErrPermission (EACCES/EPERM on Linux hidraw) or macOS IOKit's
// kIOReturnNotPermitted (0xe00002e2, TCC Input Monitoring gate).
func isPermissionError(err error) bool {
	return err != nil && (errors.Is(err, os.ErrPermission) ||
		strings.Contains(strings.ToLower(err.Error()), "0xe00002e2"))
}

// conn is an open HID++ interface. long is set once the interface has shown
// it declares no short report: every short request then goes out long (send).
// seq advances the software-ID nibble on each logical request.
type conn struct {
	dev  deviceConn
	long bool
	seq  uint8
}

func (c *conn) nextSwID() uint8 {
	sw := swIDMin + c.seq%swIDCount
	c.seq++
	return sw
}

// openInterface returns an HID++-answering interface of VID:PID. Vendor-defined
// interfaces are tried first because Logitech receivers expose HID++ on usage
// pages ≥0xFF00; Bluetooth devices may flatten the HID++ collection into the
// same node as the mouse/keyboard collection, so ordinary interfaces are tried
// next. Each candidate must still pass speaksHIDPP.
func openInterface(ctx context.Context, vid, pid uint16) (*conn, error) {
	return openDevice(ctx, vid, pid, func(ctx context.Context, c *conn) error { return c.speaksHIDPP(ctx) })
}

// openReceiver returns a receiver HID++ interface of VID:PID, probing directly
// with a local HID++ 1.0 flash read instead of waiting through a 2.0 nudge.
func openReceiver(ctx context.Context, vid, pid uint16) (*conn, error) {
	return openDevice(ctx, vid, pid, func(ctx context.Context, c *conn) error { return c.speaksReceiver(ctx) })
}

func openForSlot(ctx context.Context, vid, pid uint16, slot uint8) (*conn, error) {
	if slot != 0 {
		return openReceiver(ctx, vid, pid)
	}
	return openInterface(ctx, vid, pid)
}

func openDevice(ctx context.Context, vid, pid uint16, probe func(context.Context, *conn) error) (*conn, error) {
	var candidates []*hid.DeviceInfo
	for info, err := range hid.Enumerate(hid.WithVendorID(vid), hid.WithProductID(pid)) {
		if err != nil {
			return nil, err
		}
		candidates = append(candidates, info)
	}
	return openCandidates(ctx, vid, pid, candidates, func(path string) (deviceConn, error) {
		dev, err := hid.OpenPath(path)
		if err != nil {
			return nil, err
		}
		return featureWriteFallback{dev}, nil
	}, probe)
}

func openCandidates(ctx context.Context, vid, pid uint16, candidates []*hid.DeviceInfo,
	open func(path string) (deviceConn, error), probe func(context.Context, *conn) error,
) (*conn, error) {
	if len(candidates) == 0 {
		return nil, fmt.Errorf("%w for %04x:%04x", ErrNoInterface, vid, pid)
	}
	var vendor, other []*hid.DeviceInfo
	for _, info := range candidates {
		if info.UsagePage >= 0xFF00 {
			vendor = append(vendor, info)
		} else {
			other = append(other, info)
		}
	}

	var openErrs, permErrs []error
	var lastErr, rejectedErr error
	for _, info := range slices.Concat(vendor, other) {
		slog.Debug("hidpp: trying interface", "path", info.Path,
			"usagePage", fmt.Sprintf("%04x", info.UsagePage),
			"usage", fmt.Sprintf("%04x", info.Usage))
		dev, err := open(info.Path)
		if err != nil {
			slog.Debug("hidpp: cannot open interface", "path", info.Path, "error", err)
			openErrs = append(openErrs, err)
			if isPermissionError(err) {
				permErrs = append(permErrs, err)
			}
			continue
		}
		c := &conn{dev: dev}
		if err := probe(ctx, c); err != nil {
			_ = dev.Close()
			if ctx.Err() != nil {
				return nil, context.Cause(ctx)
			}
			// Preserve permission denials over non-HID++ rejections or
			// timeouts so a denied HID++ interface is not misclassified when
			// a sibling non-HID++ interface fails differently.
			switch {
			case isPermissionError(err):
				permErrs = append(permErrs, err)
			case isReportRejected(err):
				rejectedErr = err
			default:
				lastErr = err
			}
			continue
		}
		return c, nil
	}
	tried := len(candidates)
	switch {
	case len(permErrs) > 0:
		// Wrap os.ErrPermission so callers (including macOS TCC denials) can
		// match via errors.Is without parsing IOKit hex codes.
		return nil, fmt.Errorf("%w on HID interface for %04x:%04x (%d tried): %w", os.ErrPermission, vid, pid, tried, errors.Join(permErrs...))
	case len(openErrs) == tried:
		return nil, fmt.Errorf("cannot open a HID interface for %04x:%04x: %w", vid, pid, errors.Join(openErrs...))
	case lastErr != nil:
		return nil, fmt.Errorf("no HID++ interface answered for %04x:%04x (%d tried): %w", vid, pid, tried, lastErr)
	case len(openErrs) > 0:
		return nil, fmt.Errorf("cannot open a HID interface for %04x:%04x (%d/%d failed to open): %w", vid, pid, len(openErrs), tried, errors.Join(openErrs...))
	default:
		return nil, fmt.Errorf("%w for %04x:%04x (%d tried): %w", ErrNotHIDPP, vid, pid, tried, rejectedErr)
	}
}

// isReportRejected reports whether the interface rejected the HID++ report on
// write: the report ID is not in the interface's report descriptor — EPIPE or
// EINVAL from a hidraw write on Linux, kIOReturnNotFound from
// IOHIDDeviceSetReport on macOS — so the interface cannot speak HID++ at all.
func isReportRejected(err error) bool {
	return errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.EINVAL) || isReportNotFound(err)
}

// errLocalTimeout marks a per-request HID++ timeout (distinct from the
// caller's ctx deadline expiring).
var errLocalTimeout = errors.New("hidpp: request timed out")

// withTimeout runs fn under a child context bounded by d. When that local
// deadline expires while the caller's ctx is still live, the returned error
// wraps both errLocalTimeout and the original error so callers classify local
// silence with errors.Is instead of inspecting ctx.
func withTimeout[T any](ctx context.Context, d time.Duration, fn func(context.Context) (T, error)) (T, error) {
	rctx, cancel := context.WithTimeoutCause(ctx, d, errLocalTimeout)
	defer cancel()
	v, err := fn(rctx)
	cancel()
	if ctx.Err() == nil && errors.Is(err, context.DeadlineExceeded) && errors.Is(context.Cause(rctx), errLocalTimeout) {
		return v, fmt.Errorf("%w: %w", errLocalTimeout, err)
	}
	return v, err
}

// speaksHIDPP reports whether the interface answers Logitech-framed requests.
// Any framed reply counts — even an error reply or "feature unsupported". The
// handshake is repeated up to probeAttempts times on silence: a dozing
// Bluetooth device may ignore the first nudges before its vendor channel
// wakes. probeTimeout bounds one nudge.
//
// After the first HID++ 2.0 nudge times out, probe the receiver pairing-table
// register before sending the remaining nudges: receivers speak only HID++ 1.0
// registers at 0xFF, answered locally from their own flash — no RF,
// sub-millisecond — and even an error reply (wrong layout, empty slot) proves
// Logitech framing. Checking after the first nudge leaves caller budget for
// follow-up slot reads instead of spending all probeAttempts on 2.0 silence.
func (c *conn) speaksHIDPP(ctx context.Context) error {
	sw := c.nextSwID()
	report := buildReport(DeviceIndexDirect, 0, fnGetFeature, sw, []byte{byte(featFeatureSet >> 8), byte(featFeatureSet)})
	match := func(r []byte) ([]byte, error) { return matchReply(r, DeviceIndexDirect, 0, fnGetFeature, sw) }

	// Try one 2.0 ping first; on silence, check for a HID++ 1.0 receiver before
	// spending the remaining wake nudges on 2.0 silence.
	err := c.ping20(ctx, report, match)
	if !errors.Is(err, errLocalTimeout) {
		return err
	}
	if rerr := c.probeReceiver(ctx, receiverProbeTimeout); !errors.Is(rerr, errLocalTimeout) {
		if rerr == nil {
			slog.Debug("hidpp: interface answered a HID++ 1.0 register read — a receiver")
		}
		return rerr
	}
	for i := 1; i < probeAttempts; i++ {
		slog.Debug("hidpp: no answer, nudging again", "deviceIndex", DeviceIndexDirect, "attempt", i)
		err = c.ping20(ctx, report, match)
		if !errors.Is(err, errLocalTimeout) {
			return err
		}
	}
	return err
}

// ping20 sends one HID++ 2.0 handshake report; any framed reply (including a
// HID++ error) proves Logitech framing.
func (c *conn) ping20(ctx context.Context, report []byte, match func([]byte) ([]byte, error)) error {
	_, err := withTimeout(ctx, probeTimeout, func(rctx context.Context) ([]byte, error) {
		return c.exchange(rctx, report, match, nil)
	})
	var herr *Error
	if err == nil || errors.As(err, &herr) {
		return nil
	}
	return err
}

// speaksReceiver probes a receiver directly with a local HID++ 1.0 flash read
// at 0xFF so slot-addressed calls do not wait through a 2.0 nudge first.
func (c *conn) speaksReceiver(ctx context.Context) error {
	return c.probeReceiver(ctx, probeTimeout)
}

func (c *conn) probeReceiver(ctx context.Context, timeout time.Duration) error {
	_, err := withTimeout(ctx, timeout, func(rctx context.Context) ([]byte, error) {
		return c.readRegister(rctx, DeviceIndexDirect, regReceiverInfo, subPairingUnifying)
	})
	var herr *Error
	if err == nil || errors.As(err, &herr) {
		return nil
	}
	return err
}

// getFeature maps a feature ID to its index on the device at devIdx via
// IRoot. Index 0 means the device does not support the feature. The caller's
// ctx deadline bounds the exchange.
func (c *conn) getFeature(ctx context.Context, devIdx uint8, feature uint16) (uint8, error) {
	return featureIndex(c.request(ctx, devIdx, 0, fnGetFeature, byte(feature>>8), byte(feature)))
}

// getFeatureNudged is getFeature repeated on silence via requestNudged.
func (c *conn) getFeatureNudged(ctx context.Context, devIdx uint8, feature uint16) (uint8, error) {
	return featureIndex(c.requestNudged(ctx, devIdx, 0, fnGetFeature, byte(feature>>8), byte(feature)))
}

func featureIndex(reply []byte, err error) (uint8, error) {
	if err != nil {
		return 0, err
	}
	if len(reply) == 0 {
		return 0, errors.New("empty getFeature reply")
	}
	return reply[0], nil
}

// getKind reads the device type byte (feature 0x0005, fn 2).
func (c *conn) getKind(ctx context.Context, devIdx uint8) (Kind, error) {
	idx, err := c.getFeature(ctx, devIdx, featDeviceName)
	if err != nil {
		return KindUnknown, err
	}
	if idx == 0 {
		return KindUnknown, nil
	}
	reply, err := c.request(ctx, devIdx, idx, fnGetDeviceType)
	if err != nil {
		return KindUnknown, err
	}
	if len(reply) == 0 {
		return KindUnknown, errors.New("empty getDeviceType reply")
	}
	return Kind(reply[0]), nil
}

// errLinkDropped marks a read that failed because the device went away
// mid-exchange (EIO on Linux hidraw). For setHost that is the device
// switching hosts mid-ACK — a success, not a failure.
var errLinkDropped = errors.New("hidpp: link dropped")

// ErrNoInterface means the device is not present on this host at all. For a
// send that is not a failure: a peripheral that already left has nothing left
// to move.
var ErrNoInterface = errors.New("no HID interface")

// ErrNoChangeHost reports that a HID++ device does not expose the changeHost
// (0x1814) Easy-Switch feature (a single-host peripheral).
var ErrNoChangeHost = errors.New("does not support changeHost (0x1814)")

// ErrNotHIDPP reports that every HID interface of the device rejected the
// HID++ report on write, so the device cannot speak HID++.
var ErrNotHIDPP = errors.New("no interface carries the HID++ report")

// setHost sends changeHost's fn 1, waiting up to setHostTimeout for the ACK.
// A matching ACK is success; an error reply is a failure; no reply at all is
// also success, because a device that switched drops the link to this host
// mid-reply — over Bluetooth that drop surfaces as a read error, not a
// timeout.
func (c *conn) setHost(ctx context.Context, featIdx, devIdx, host uint8) error {
	_, err := withTimeout(ctx, setHostTimeout, func(rctx context.Context) ([]byte, error) {
		return c.request(rctx, devIdx, featIdx, fnSetHost, host)
	})
	if errors.Is(err, errLocalTimeout) || errors.Is(err, errLinkDropped) {
		slog.Debug("hidpp: no ACK, the device presumably switched away")
		return nil
	}
	return err
}

// request sends one HID++ 2.0 request and waits for its reply. An error
// reply comes back as *Error. The caller's ctx deadline bounds the exchange.
func (c *conn) request(ctx context.Context, devIdx, featIdx, fn uint8, params ...byte) ([]byte, error) {
	sw := c.nextSwID()
	return c.exchange(ctx, buildReport(devIdx, featIdx, fn, sw, params),
		func(r []byte) ([]byte, error) { return matchReply(r, devIdx, featIdx, fn, sw) }, nil)
}

// requestNudged repeats one HID++ 2.0 request up to probeAttempts times on
// silence: a dozing wireless device wakes on the first request (RF cold wake
// is ~700ms, past one probeTimeout) and answers a later one. All nudges of one
// request share a software ID so a wake reply to an earlier nudge still
// matches; the next request gets a new one. Only deadline misses retry — an
// error reply or a write failure is an answer, not sleep.
func (c *conn) requestNudged(ctx context.Context, devIdx, featIdx, fn uint8, params ...byte) ([]byte, error) {
	return c.nudge(ctx, devIdx, featIdx, fn, nil, params...)
}

func (c *conn) nudge(ctx context.Context, devIdx, featIdx, fn uint8, onLink func(LinkEvent), params ...byte) ([]byte, error) {
	sw := c.nextSwID()
	report := buildReport(devIdx, featIdx, fn, sw, params)
	match := func(r []byte) ([]byte, error) { return matchReply(r, devIdx, featIdx, fn, sw) }
	var err error
	for i := range probeAttempts {
		var reply []byte
		reply, err = withTimeout(ctx, probeTimeout, func(rctx context.Context) ([]byte, error) {
			return c.exchange(rctx, report, match, onLink)
		})
		if err == nil {
			return reply, nil
		}
		if !errors.Is(err, errLocalTimeout) {
			return nil, err
		}
		slog.Debug("hidpp: no answer, nudging again", "deviceIndex", devIdx, "attempt", i+1)
	}
	return nil, err
}

// exchange writes one report, then reads until match accepts a reply,
// discarding unrelated reports (notifications, forwarded to onLink when
// non-nil). Replies may arrive in either report size. A link drop mid-exchange
// (EIO on Linux hidraw) comes back wrapped in errLinkDropped. The caller's ctx
// deadline bounds the exchange.
func (c *conn) exchange(ctx context.Context, report []byte, match func([]byte) ([]byte, error), onLink func(LinkEvent)) ([]byte, error) {
	if err := c.send(ctx, report); err != nil {
		slog.Debug("hidpp: write failed", "error", err)
		return nil, err
	}
	buf := make([]byte, 64)
	for {
		n, err := c.dev.Read(ctx, buf)
		if err != nil {
			switch {
			// A device gone mid-exchange (EIO on Linux hidraw).
			case errors.Is(err, syscall.EIO) && ctx.Err() == nil:
				slog.Debug("hidpp: link dropped mid-exchange")
				return nil, fmt.Errorf("%w: %w", errLinkDropped, err)
			case errors.Is(err, context.DeadlineExceeded):
				slog.Debug("hidpp: no reply (silence, or a device ignoring the request)")
			default:
				slog.Debug("hidpp: read failed", "error", err)
			}
			return nil, err
		}
		slog.Debug("hidpp: report in", "report", fmt.Sprintf("%x", buf[:n]))
		if reply, herr := match(buf[:n]); reply != nil || herr != nil {
			return reply, herr
		}
		if onLink != nil {
			if ev, ok := parseLinkEvent(buf[:n]); ok {
				onLink(ev)
			}
		}
	}
}

// send writes one request. A short request the interface refuses for want
// of a short report is resent long, and later ones go out long from the
// start: Bluetooth LE peripherals (such as Ergo K860 and Lift) omit 0x10 from
// their report descriptor and declare only the 20-byte long report (0x11).
// Only macOS reports the missing report (kIOReturnNotFound); Linux hidraw
// sends any report ID as is and BlueZ drops undeclared ones, so a long-only
// peripheral paired with Linux stays silent and the handshake times out. When
// the resend ran, its error is the one returned: NotFound again means no
// HID++ report at all, anything else (such as Input Monitoring denial) is the
// actionable one.
func (c *conn) send(ctx context.Context, report []byte) error {
	if c.long && len(report) > 0 && report[0] == reportShort {
		report = toLongReport(report)
	}
	slog.Debug("hidpp: report out", "report", fmt.Sprintf("%x", report))
	_, err := c.dev.Write(ctx, report)
	if !isReportNotFound(err) || len(report) == 0 || report[0] != reportShort {
		return err
	}
	long := toLongReport(report)
	slog.Debug("hidpp: no short report, resending long", "error", err, "report", fmt.Sprintf("%x", long))
	if _, err := c.dev.Write(ctx, long); err != nil {
		return err
	}
	c.long = true
	return nil
}

// buildReport frames a short HID++ 2.0 request (see reportShort); send
// reframes it long if the interface declares no short report.
func buildReport(devIdx, featIdx, fn, sw uint8, params []byte) []byte {
	r := make([]byte, reportShortLen)
	r[0] = reportShort
	r[1] = devIdx
	r[2] = featIdx
	r[3] = fn<<4 | sw
	copy(r[4:], params)
	return r
}

// toLongReport reframes a built short request as the 20-byte long report:
// same header and parameters, zero-padded — how the Linux kernel's HID++
// driver frames every 2.0 request.
func toLongReport(short []byte) []byte {
	long := make([]byte, reportLongLen)
	long[0] = reportLong
	copy(long[1:], short[1:])
	return long
}

// matchReply picks the reply to a request out of the input stream. It
// returns (params, nil) for a matching data reply, (nil, *Error) for a
// matching error reply, and (nil, nil) for anything else.
//
// Data reply:  reportID, devIdx, featIdx, fn|sw, params...
// Error reply: reportID, devIdx, errSubShort|errSubLong, featIdx, fn|sw, code
func matchReply(report []byte, devIdx, featIdx, fn, sw uint8) ([]byte, error) {
	if len(report) < 5 || report[1] != devIdx {
		return nil, nil
	}
	switch report[0] {
	case reportShort, reportLong:
	default:
		return nil, nil
	}
	fnSw := fn<<4 | sw
	if report[2] == featIdx && report[3] == fnSw {
		return report[4:], nil
	}
	if (report[2] == errSubShort || report[2] == errSubLong) && len(report) >= 6 &&
		report[3] == featIdx && report[4] == fnSw {
		return nil, &Error{Code: report[5]}
	}
	return nil, nil
}

// readRegister performs a HID++ 1.0 register read — answered locally by
// receivers at 0xFF, with no RF traffic. Registers below 0x200 are read with
// sub-command 0x81, long ones with 0x83; long-register replies arrive in a
// long report. The reply echoes the sub-register before the register data;
// the return starts at that echo (Solaar's slicing convention). A 1.0 error
// reply comes back as *Error.
func (c *conn) readRegister(ctx context.Context, devIdx uint8, register uint16, subreg byte, params ...byte) ([]byte, error) {
	sub := byte(subRegReadShort)
	if register >= 0x200 {
		sub = subRegReadLong
	}
	addr := byte(register)
	report := []byte{reportShort, devIdx, sub, addr, subreg, 0, 0}
	copy(report[5:], params)
	return c.exchange(ctx, report, func(r []byte) ([]byte, error) {
		return matchRegisterReply(r, devIdx, sub, addr, subreg)
	}, nil)
}

// matchRegisterReply picks the reply to a HID++ 1.0 register read out of the
// input stream, same return contract as matchReply.
//
// Data reply:  reportID, devIdx, sub, addr, subreg, data...
// Error reply: reportID, devIdx, 0x8F, sub, addr, code
func matchRegisterReply(report []byte, devIdx, sub, addr, subreg byte) ([]byte, error) {
	if len(report) < 5 || report[1] != devIdx {
		return nil, nil
	}
	switch report[0] {
	case reportShort, reportLong:
	default:
		return nil, nil
	}
	if report[2] == errSubShort && len(report) >= 6 && report[3] == sub && report[4] == addr {
		return nil, &Error{Code: report[5]}
	}
	if report[2] == sub && report[3] == addr && report[4] == subreg {
		return report[4:], nil
	}
	return nil, nil
}

// ChangeHostSupport reports what Probe learned about a device's changeHost
// (0x1814) Easy-Switch feature. The zero value means unknown (not probed, e.g.
// an offline receiver slot, or the feature query failed).
type ChangeHostSupport uint8

const (
	ChangeHostUnknown ChangeHostSupport = iota
	ChangeHostSupported
	ChangeHostUnsupported
)

func (s ChangeHostSupport) String() string {
	switch s {
	case ChangeHostUnknown:
		return "unknown"
	case ChangeHostSupported:
		return "supported"
	case ChangeHostUnsupported:
		return "unsupported"
	default:
		return fmt.Sprintf("ChangeHostSupport(%d)", uint8(s))
	}
}

// PairedDevice is one occupied receiver slot.
type PairedDevice struct {
	Index      uint8
	Kind       Kind
	Name       string            // the model as the receiver stores it, "" when it has none
	Online     bool              // the device is linked to this receiver right now
	ChangeHost ChangeHostSupport // changeHost (0x1814) support (probed only when Online)
}

// Inventory is what Probe learned about one VID:PID: the kind of the device
// itself, whether a directly attached device supports Easy-Switch changeHost
// (0x1814), and, for receivers, the occupied pairing slots.
type Inventory struct {
	Kind       Kind
	ChangeHost ChangeHostSupport
	Paired     []PairedDevice
}

// Probe opens the first HID++ interface of VID:PID and reports the device
// kind and changeHost support; for a receiver it also inventories occupied
// pairing slots from the receiver's local flash table. Used by `detect` to
// build the slot map.
func Probe(ctx context.Context, vid, pid uint16) (*Inventory, error) {
	c, err := openInterface(ctx, vid, pid)
	if err != nil {
		return nil, err
	}
	defer func() { _ = c.dev.Close() }()
	return c.probe(ctx)
}

func (c *conn) probe(ctx context.Context) (*Inventory, error) {
	kind, kerr := withTimeout(ctx, probeTimeout, func(rctx context.Context) (Kind, error) {
		return c.getKind(rctx, DeviceIndexDirect)
	})
	if kerr == nil && kind != KindReceiver {
		// A directly attached device: don't scan slots — a Bluetooth device
		// answers pairing-slot scans as itself, once per slot.
		ch, err := c.probeChangeHost(ctx, DeviceIndexDirect)
		if err != nil {
			return nil, err
		}
		return &Inventory{Kind: kind, ChangeHost: ch}, nil
	}
	if kerr != nil && !isNoAnswer(kerr) {
		return nil, kerr
	}
	// A receiver speaks only HID++ 1.0 registers at 0xFF. Its pairing table
	// is local flash: no RF, and no dependence on the paired devices being
	// awake, on, or switched to this host.
	paired, ok, err := c.pairingTable(ctx)
	if err != nil {
		return nil, err
	}
	if ok {
		return &Inventory{Kind: KindReceiver, Paired: paired}, nil
	}
	if kerr != nil {
		return nil, fmt.Errorf("answered the handshake but reads fail now: %w", kerr)
	}
	return &Inventory{Kind: kind}, nil
}

// probeChangeHost queries whether the device at devIdx exposes the changeHost
// (0x1814) Easy-Switch feature. Silence or a HID++ error reply returns
// ChangeHostUnknown with a nil error so transient per-device silence does not
// drop a device from Easy-Switch suggestions; caller cancellation and transport
// errors are returned.
func (c *conn) probeChangeHost(ctx context.Context, devIdx uint8) (ChangeHostSupport, error) {
	feat, err := withTimeout(ctx, probeTimeout, func(rctx context.Context) (uint8, error) {
		return c.getFeature(rctx, devIdx, featChangeHost)
	})
	if err != nil {
		if isNoAnswer(err) {
			slog.Debug("hidpp: changeHost query failed", "deviceIndex", devIdx, "error", err)
			return ChangeHostUnknown, nil
		}
		return ChangeHostUnknown, err
	}
	if feat == 0 {
		return ChangeHostUnsupported, nil
	}
	return ChangeHostSupported, nil
}

// pairingTable reads the receiver's local pairing table (register 0x2B5) and
// returns the occupied slots. ok is false when nothing answers the register
// reads at all — the interface is not a receiver.
func (c *conn) pairingTable(ctx context.Context) (paired []PairedDevice, ok bool, err error) {
	for slot := uint8(1); slot <= MaxPairingSlot; slot++ {
		data, bolt, answered, err := c.readPairingInfo(ctx, slot)
		if err != nil {
			return nil, false, err
		}
		if !answered {
			// Silence on the very first read means no receiver; a receiver
			// that answered before does not go silent mid-table.
			if slot == 1 {
				return nil, false, nil
			}
			continue
		}
		ok = true
		if data == nil {
			continue
		}
		online, err := c.slotOnline(ctx, slot)
		if err != nil {
			return nil, false, err
		}
		changeHost := ChangeHostUnknown
		if online {
			if changeHost, err = c.probeChangeHost(ctx, slot); err != nil {
				return nil, false, err
			}
		}
		name, err := c.readPairingName(ctx, slot, bolt)
		if err != nil {
			return nil, false, err
		}
		paired = append(paired, PairedDevice{
			Index:      slot,
			Kind:       pairingKind(bolt, data),
			Name:       name,
			Online:     online,
			ChangeHost: changeHost,
		})
	}
	return paired, ok, nil
}

// readPairingInfo reads one slot's pairing info, trying the Unifying layout
// (sub-register 0x20+slot-1) then the Bolt one (0x50+slot). answered is false
// on silence; data is nil when the slot is empty (error reply on both
// layouts) — an empty slot and a wrong layout both draw an immediate error,
// so both layouts are always tried before a slot is declared empty.
func (c *conn) readPairingInfo(ctx context.Context, slot uint8) (data []byte, bolt, answered bool, err error) {
	for i, subreg := range []byte{subPairingUnifying + slot - 1, subPairingBolt + slot} {
		d, err := withTimeout(ctx, probeTimeout, func(rctx context.Context) ([]byte, error) {
			return c.readRegister(rctx, DeviceIndexDirect, regReceiverInfo, subreg)
		})
		if err == nil {
			return d, i == 1, true, nil
		}
		var herr *Error
		if errors.As(err, &herr) {
			answered = true
			continue
		}
		if !errors.Is(err, errLocalTimeout) {
			return nil, false, false, err
		}
	}
	return nil, false, answered, nil
}

// pairingKind extracts the device kind from a pairing-info reply. data starts
// at the echoed sub-register byte (Solaar's slicing convention): the HID++
// 1.0 kind nibble (0x01 = keyboard, 0x02 = mouse) is at data[7] on Unifying
// and data[1] on Bolt.
func pairingKind(bolt bool, data []byte) Kind {
	var nibble byte
	if bolt {
		if len(data) < 2 {
			return KindUnknown
		}
		nibble = data[1] & 0x0F
	} else {
		if len(data) < 8 {
			return KindUnknown
		}
		nibble = data[7] & 0x0F
	}
	switch nibble {
	case 0x01:
		return KindKeyboard
	case 0x02:
		return KindMouse
	default:
		return KindUnknown
	}
}

// readPairingName reads the model name the receiver stores for a slot — local
// flash, like the pairing info, so it answers for a device linked elsewhere.
func (c *conn) readPairingName(ctx context.Context, slot uint8, bolt bool) (string, error) {
	data, err := withTimeout(ctx, probeTimeout, func(rctx context.Context) ([]byte, error) {
		if bolt {
			return c.readRegister(rctx, DeviceIndexDirect, regReceiverInfo, subNameBolt+slot, 1)
		}
		return c.readRegister(rctx, DeviceIndexDirect, regReceiverInfo, subNameUnifying+slot-1)
	})
	if err != nil {
		if isNoAnswer(err) {
			return "", nil
		}
		return "", err
	}
	return pairingName(bolt, data), nil
}

// pairingName extracts the name from a device-name reply. data starts at the
// echoed sub-register byte: a length then the ASCII name, after the echoed
// part number on Bolt. A name the report truncates is returned as far as it
// goes.
func pairingName(bolt bool, data []byte) string {
	at := 1
	if bolt {
		at = 2
	}
	if len(data) <= at {
		return ""
	}
	name := data[at+1:]
	if n := int(data[at]); n < len(name) {
		name = name[:n]
	}
	for _, b := range name {
		if b < 0x20 || b > 0x7e {
			return ""
		}
	}
	return strings.TrimSpace(string(name))
}

// isNoAnswer reports whether a probe error means the device or slot gave no
// answer (a HID++ error reply or a per-request timeout) rather than a
// transport failure or caller cancellation.
func isNoAnswer(err error) bool {
	var herr *Error
	return errors.Is(err, errLocalTimeout) || errors.As(err, &herr)
}

// slotOnline reports whether the device in a receiver pairing slot is linked
// right now. The probe is one HID++ 2.0 request addressed to the slot: an
// unlinked slot is refused locally by the receiver in about 2ms, while a
// linked device answers over RF — so a scan of six slots costs milliseconds
// per dead slot and one round trip per live one.
func (c *conn) slotOnline(ctx context.Context, slot uint8) (bool, error) {
	_, err := c.getFeatureNudged(ctx, slot, featRoot)
	if err == nil {
		return true, nil
	}
	if isNoAnswer(err) {
		return false, nil
	}
	return false, err
}

// LinkEvent is one receiver device-connection notification: a paired device's
// radio link came up or went down.
type LinkEvent struct {
	Slot        uint8
	Established bool
}

// parseLinkEvent extracts a HID++ 1.0 device-connection (0x41) notification
// from a raw HID report. The report ID is checked too: r[2] alone is a sub-ID
// in a 1.0 notification but a feature index in a 2.0 reply, and only a
// HID++-framed report may be read with the 1.0 layout.
func parseLinkEvent(r []byte) (LinkEvent, bool) {
	if len(r) < 5 || (r[0] != reportShort && r[0] != reportLong) ||
		r[2] != subDeviceConnection {
		return LinkEvent{}, false
	}
	return LinkEvent{Slot: r[1], Established: r[4]&linkNotEstablished == 0}, true
}

// SlotWatcher holds an open receiver handle whose initial pairing-slot probe
// has completed and streams subsequent link notifications on that same handle.
// Callers must call Close when done.
type SlotWatcher struct {
	c        *conn
	vid, pid uint16
}

// OpenSlots opens the receiver at VID:PID once, probes each slot in slots for
// its initial link state while capturing any 0x41 notifications that arrive on
// the same handle during probing, and returns a SlotWatcher for subsequent
// LinkEvents alongside the sorted initially linked slots. Keeping one handle
// open across probing and watching closes the TOCTOU window where a 0x41
// notification arriving between probing and watching would otherwise be missed.
func OpenSlots(ctx context.Context, vid, pid uint16, slots []uint8) (*SlotWatcher, []uint8, error) {
	c, err := openReceiver(ctx, vid, pid)
	if err != nil {
		return nil, nil, err
	}
	linked, err := c.probeSlots(ctx, slots)
	if err != nil {
		_ = c.dev.Close()
		return nil, nil, err
	}
	return &SlotWatcher{c: c, vid: vid, pid: pid}, linked, nil
}

// Events yields subsequent HID++ 1.0 device-connection (0x41) notifications
// until ctx is done or a read error occurs.
//
// This is a passive tap, not a poll. A receiver cannot be polled for live link
// state: register 0x02 returns only the paired-device count, and the "announce
// every device" write (0x02 <- 0x02) replays a fabricated arrival whose link
// bit does not track reality (reporting a device linked even while it is on
// another host). The receiver does volunteer an unsolicited 0x41 notification
// the instant a link changes — the same signal Linux's hid-logitech-hidpp
// driver uses to update hidpp_battery_*/online.
func (w *SlotWatcher) Events(ctx context.Context) iter.Seq2[LinkEvent, error] {
	return w.c.linkEvents(ctx, w.vid, w.pid)
}

// Close closes the underlying receiver handle.
func (w *SlotWatcher) Close() error {
	return w.c.dev.Close()
}

func (c *conn) probeSlots(ctx context.Context, slots []uint8) ([]uint8, error) {
	linked := make(map[uint8]bool, len(slots))
	var curSlot uint8
	var curEv LinkEvent // Slot != 0 once a 0x41 notification arrived for curSlot

	onLink := func(ev LinkEvent) {
		if ev.Slot == curSlot {
			curEv = ev
		} else if _, ok := linked[ev.Slot]; ok {
			linked[ev.Slot] = ev.Established
		}
	}

	for _, slot := range slots {
		curSlot, curEv = slot, LinkEvent{}
		_, err := c.nudge(ctx, slot, 0, fnGetFeature, onLink, byte(featRoot>>8), byte(featRoot))
		if err != nil && !isNoAnswer(err) {
			return nil, err
		}
		linked[slot] = err == nil || (curEv.Slot == slot && curEv.Established)
	}
	var out []uint8
	for slot, on := range linked {
		if on {
			out = append(out, slot)
		}
	}
	slices.Sort(out)
	return out, nil
}

func (c *conn) linkEvents(ctx context.Context, vid, pid uint16) iter.Seq2[LinkEvent, error] {
	return func(yield func(LinkEvent, error) bool) {
		buf := make([]byte, 64)
		for {
			n, rerr := withTimeout(ctx, linkReadTimeout, func(rctx context.Context) (int, error) {
				return c.dev.Read(rctx, buf)
			})
			if rerr != nil {
				if errors.Is(rerr, errLocalTimeout) {
					continue
				}
				if ctx.Err() != nil {
					return
				}
				yield(LinkEvent{}, fmt.Errorf("hidpp: receiver %04x:%04x read: %w", vid, pid, rerr))
				return
			}
			r := buf[:n]
			ev, ok := parseLinkEvent(r)
			if !ok {
				continue
			}
			slog.Debug("hidpp: link notification",
				"slot", ev.Slot, "established", ev.Established,
				"report", fmt.Sprintf("%x", r))
			if !yield(ev, nil) {
				return
			}
		}
	}
}
