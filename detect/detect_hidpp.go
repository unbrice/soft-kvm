// SPDX-FileCopyrightText: 2026 Brice Arnould
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// detect_hidpp.go: receiver-link trigger detector and --trigger routing.
//
// A device paired through a plugged-in Logitech receiver never produces a HID
// attach/detach event on Linux when switched with Easy-Switch: hid-logitech-dj
// creates one child HID node per paired slot, and that node stays alive for as
// long as the pairing exists, not as long as the radio link is active.
// Easy-Switch moves the radio link without changing the pairing, so the
// receiver's unsolicited HID++ 1.0 device-connection (0x41) notification is
// what signals link changes instead.

package detect

import (
	"context"
	"fmt"
	"iter"
	"log/slog"
	"slices"
	"strings"
	"sync"

	"github.com/unbrice/soft-kvm/hidpp"
	"golang.org/x/sync/errgroup"
)

// trigger is one --trigger entry, resolved: a HID device, optionally narrowed
// to a single pairing slot of a receiver.
type trigger struct {
	vidpid
	slot uint8 // 0 = the device itself; 1-6 = a receiver pairing slot
}

// parseTriggers resolves a comma-separated list of names against the devices
// --declare-hid declared: an address is spelled once, in its declaration.
func parseTriggers(list string, named map[string]hidpp.Target) ([]trigger, error) {
	var out []trigger
	for s := range strings.SplitSeq(list, ",") {
		s = strings.TrimSpace(s)
		if s == "" {
			return nil, fmt.Errorf("empty --trigger entry")
		}
		t, ok := named[s]
		if !ok {
			return nil, fmt.Errorf("--trigger %q: no --declare-hid has that name", s)
		}
		out = append(out, trigger{vidpid: vidpid{t.VID, t.PID}, slot: t.Slot})
	}
	return out, nil
}

// receiverTarget is one receiver and the pairing slots watched on it.
type receiverTarget struct {
	vidpid
	slots []uint8
}

// Detector fans every configured trigger source into one attach channel: HID
// attach edges for plain VID:PID entries, receiver link notifications for
// VID:PID:SLOT ones. It satisfies agent.Detector.
type Detector struct {
	hidTargets []vidpid
	receivers  []receiverTarget
}

// NewDetector builds the detector for a --trigger list of names. named holds
// the devices --declare-hid declared.
func NewDetector(list string, named map[string]hidpp.Target) (*Detector, error) {
	triggers, err := parseTriggers(list, named)
	if err != nil {
		return nil, err
	}
	d := &Detector{}
	for _, t := range triggers {
		if t.slot == 0 {
			if !slices.Contains(d.hidTargets, t.vidpid) {
				d.hidTargets = append(d.hidTargets, t.vidpid)
			}
			continue
		}
		i := slices.IndexFunc(d.receivers, func(r receiverTarget) bool { return r.vidpid == t.vidpid })
		if i < 0 {
			d.receivers = append(d.receivers, receiverTarget{vidpid: t.vidpid})
			i = len(d.receivers) - 1
		}
		if !slices.Contains(d.receivers[i].slots, t.slot) {
			d.receivers[i].slots = append(d.receivers[i].slots, t.slot)
		}
	}
	return d, nil
}

// sourceReport is one update from a trigger source (the HID watcher or a
// receiver watcher) to Detector's fan-in.
type sourceReport struct {
	source  int
	edge    bool
	present bool
}

// fanIn merges startup snapshots and live presence/edge updates from n trigger
// sources into the agent's attach channel:
//   - Once every source has reported its initial snapshot, it emits one bool:
//     true if any source had a target present at startup, false otherwise.
//   - Thereafter, it emits true on any target attach edge, and false when the
//     last present source becomes absent.
type fanIn struct {
	seen    []bool // per-source initial snapshot received
	present []bool // per-source latest presence state
	ready   bool   // true once all sources have reported their initial snapshot
}

func newFanIn(n int) *fanIn {
	return &fanIn{
		seen:    make([]bool, n),
		present: make([]bool, n),
	}
}

func (f *fanIn) update(r sourceReport) (emit bool, attached bool) {
	wasPresent := f.anyPresent()
	f.seen[r.source] = true
	f.present[r.source] = r.present
	if !f.ready {
		if slices.Contains(f.seen, false) {
			return false, false
		}
		f.ready = true
		return true, f.anyPresent()
	}
	if r.edge {
		return true, true
	}
	if wasPresent && !f.anyPresent() {
		return true, false
	}
	return false, false
}

func (f *fanIn) anyPresent() bool {
	return slices.Contains(f.present, true)
}

// Run starts every configured source and blocks until ctx is cancelled or a
// source fails. A failure returns: the agent's detectorLoop retries the whole
// detector on backoff, which is also how an unplugged receiver is recovered.
func (d *Detector) Run(ctx context.Context, attach chan<- bool) error {
	n := len(d.receivers)
	if len(d.hidTargets) > 0 {
		n++
	}
	if n == 0 {
		select {
		case attach <- false:
		case <-ctx.Done():
			return nil
		}
		<-ctx.Done()
		return nil
	}

	reports := make(chan sourceReport, n*2)
	var sourcesWG sync.WaitGroup
	g, gctx := errgroup.WithContext(ctx)

	nextID := 0
	if len(d.hidTargets) > 0 {
		id := nextID
		nextID++
		hd := &HIDDetector{targets: d.hidTargets}
		sourcesWG.Add(1)
		g.Go(func() error {
			defer sourcesWG.Done()
			return hd.run(gctx, id, reports)
		})
	}
	for _, r := range d.receivers {
		id := nextID
		nextID++
		sourcesWG.Add(1)
		g.Go(func() error {
			defer sourcesWG.Done()
			return watchReceiver(gctx, id, r, reports)
		})
	}
	go func() {
		sourcesWG.Wait()
		close(reports)
	}()

	fi := newFanIn(n)
	for r := range reports {
		if emit, attached := fi.update(r); emit {
			select {
			case attach <- attached:
			case <-gctx.Done():
			}
		}
	}

	if err := g.Wait(); err != nil && ctx.Err() == nil {
		return err
	}
	return nil
}

type openSlotsFunc func(ctx context.Context, vid, pid uint16, slots []uint8) (initial []uint8, events iter.Seq2[hidpp.LinkEvent, error], cleanup func() error, err error)

// watchReceiver reports the startup link state of the watched slots on this
// receiver, each subsequent link-established edge, and transitions where all
// watched slots on the receiver have lost the link.
func watchReceiver(ctx context.Context, id int, r receiverTarget, reports chan<- sourceReport) error {
	return watchReceiverWith(ctx, id, r, reports, func(ctx context.Context, vid, pid uint16, slots []uint8) ([]uint8, iter.Seq2[hidpp.LinkEvent, error], func() error, error) {
		w, initial, err := hidpp.OpenSlots(ctx, vid, pid, slots)
		if err != nil {
			return nil, nil, nil, err
		}
		return initial, w.Events(ctx), w.Close, nil
	})
}

func watchReceiverWith(ctx context.Context, id int, r receiverTarget, reports chan<- sourceReport, open openSlotsFunc) error {
	// OpenSlots probes all watched slots and streams 0x41 link notifications
	// on one continuous receiver handle so link changes occurring during the
	// initial probes are folded into initial without a TOCTOU gap. A slot
	// already linked at startup counts as one attach edge, matching the HID
	// detector's snapshot rule.
	initial, events, cleanup, err := open(ctx, r.vid, r.pid, r.slots)
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return err
	}
	if cleanup != nil {
		defer func() { _ = cleanup() }()
	}

	linked := make(map[uint8]struct{}, len(r.slots))
	for _, slot := range initial {
		if !slices.Contains(r.slots, slot) {
			continue
		}
		slog.Info("receiver slot linked at startup",
			"receiver", fmt.Sprintf("%04x:%04x", r.vid, r.pid), "slot", slot)
		linked[slot] = struct{}{}
	}
	reports <- sourceReport{source: id, present: len(linked) > 0}

	for ev, err := range events {
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		if !slices.Contains(r.slots, ev.Slot) {
			continue
		}
		if ev.Established {
			linked[ev.Slot] = struct{}{}
			slog.Info("receiver slot took the link",
				"receiver", fmt.Sprintf("%04x:%04x", r.vid, r.pid), "slot", ev.Slot)
			reports <- sourceReport{source: id, edge: true, present: true}
			continue
		}
		wasPresent := len(linked) > 0
		delete(linked, ev.Slot)
		if wasPresent && len(linked) == 0 {
			reports <- sourceReport{source: id, present: false}
		}
	}
	return nil
}
