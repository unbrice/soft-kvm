// SPDX-FileCopyrightText: 2026 Brice Arnould
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// detect_hid.go: HID attach detector for Linux and macOS using
// github.com/telesma-app/hid (netlink uevents on Linux hidraw, IOHIDManager
// matching callbacks on macOS — purego FFI, no cgo, no forked processes).
// Matches any configured slotless VID:PID target: a USB receiver moved by a
// switch, or a Bluetooth peripheral (HID over Bluetooth surfaces as a standard
// HID node on both OSes).

package detect

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/telesma-app/hid"
)

type vidpid struct{ vid, pid uint16 }

// presence tracks which interface paths of which targets are attached. It
// answers one question: did this target just go from absent to present?
//
// The bookkeeping is per target, not global. A receiver that stays plugged in
// for months may be watched alongside a moving peripheral, so a single global
// count would never return to zero and would mask every later attach edge.
type presence struct {
	paths map[string]vidpid // attached interface path → its target
	count map[vidpid]int    // interfaces currently attached per target
}

func newPresence() *presence {
	return &presence{paths: map[string]vidpid{}, count: map[vidpid]int{}}
}

// add records one interface and reports whether it is the first one of its
// target — the absent→present edge. Re-adding a known path is not an edge.
func (p *presence) add(info *hid.DeviceInfo) bool {
	if info == nil {
		return false
	}
	if _, dup := p.paths[info.Path]; dup {
		return false
	}
	t := vidpid{info.VendorID, info.ProductID}
	p.paths[info.Path] = t
	p.count[t]++
	return p.count[t] == 1
}

// remove drops one interface, keyed by path: the disconnect event is the one
// place VID:PID may be missing, and the path alone identifies the interface.
func (p *presence) remove(info *hid.DeviceInfo) {
	if info == nil {
		return
	}
	t, ok := p.paths[info.Path]
	if !ok {
		return
	}
	delete(p.paths, info.Path)
	if p.count[t]--; p.count[t] <= 0 {
		delete(p.count, t)
	}
}

// any reports whether at least one watched target currently has an interface
// attached.
func (p *presence) any() bool {
	return len(p.count) > 0
}

// HIDDetector watches HID device events for the configured targets. It is
// built by NewDetector from the slotless --trigger entries.
type HIDDetector struct {
	targets []vidpid
}

func (d *HIDDetector) matches(info *hid.DeviceInfo) bool {
	if info == nil {
		return false
	}
	for _, t := range d.targets {
		if info.VendorID == t.vid && info.ProductID == t.pid {
			return true
		}
	}
	return false
}

// run watches HID device events until ctx is cancelled, reporting the startup
// snapshot, each absent→present target edge, and transitions to all-absent.
func (d *HIDDetector) run(ctx context.Context, id int, reports chan<- sourceReport) error {
	reported := false
	defer func() {
		if !reported {
			reports <- sourceReport{source: id, initial: true}
		}
	}()

	w, err := hid.Watch()
	if err != nil {
		return fmt.Errorf("hid watch: %w", err)
	}
	// The hid watcher runs on a library goroutine (netlink poll on Linux,
	// locked-thread CFRunLoop on macOS) that ctx cancellation cannot reach;
	// Close stops it from outside (on macOS bounded by the run loop's 1 s
	// wakeup). A failed close leaves that goroutine running, and the caller may
	// re-watch, so a leak would stack watchers.
	defer func() {
		if err := w.Close(); err != nil {
			slog.Warn("hid watcher close failed", "error", err)
		}
	}()

	// Each target exposes several HID interfaces (keyboard, mouse, raw), each
	// reported as a separate device with the same VID:PID, so presence is
	// tracked per target and one physical attach yields exactly one edge.
	p := newPresence()

	// A target already attached at startup counts as one attach edge.
	var first *hid.DeviceInfo
	for _, dev := range w.Snapshot().Devices {
		if d.matches(dev.DeviceInfo) {
			p.add(dev.DeviceInfo)
			if first == nil {
				first = dev.DeviceInfo
			}
		}
	}
	if first != nil {
		slog.Info("hid target attached",
			"vid", fmt.Sprintf("%04x", first.VendorID),
			"pid", fmt.Sprintf("%04x", first.ProductID))
	}
	reported = true
	reports <- sourceReport{source: id, initial: true, edge: first != nil, present: p.any()}

	for {
		select {
		case <-ctx.Done():
			return nil
		case ev, ok := <-w.Listen():
			if !ok {
				return fmt.Errorf("hid watch closed unexpectedly")
			}
			if ev.MetadataErr != nil {
				slog.Debug("hid event metadata incomplete", "type", ev.Type, "error", ev.MetadataErr)
			}
			switch ev.Type {
			case hid.DeviceEventConnected:
				if d.matches(ev.DeviceInfo) && p.add(ev.DeviceInfo) {
					slog.Info("hid target attached",
						"vid", fmt.Sprintf("%04x", ev.DeviceInfo.VendorID),
						"pid", fmt.Sprintf("%04x", ev.DeviceInfo.ProductID))
					reports <- sourceReport{source: id, edge: true, present: p.any()}
				}
			case hid.DeviceEventDisconnected:
				// Not gated on matches: a disconnect can arrive without
				// VID:PID once the node is gone from sysfs, and remove
				// ignores paths it never tracked anyway.
				wasPresent := p.any()
				p.remove(ev.DeviceInfo)
				if wasPresent && !p.any() {
					reports <- sourceReport{source: id, present: false}
				}
			}
		}
	}
}
