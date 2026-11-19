// SPDX-FileCopyrightText: 2026 Brice Arnould
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// hidpp_test.go: unit tests for hidpp.go. Parsing and framing are table-tested;
// exchanges run against scripted fakes inside synctest bubbles, so
// silent-device paths cost fake time, not real time. t.Run cannot be called
// from inside a bubble, so the nesting is reversed: each timed subtest wraps
// its body in synctest.Test. The real HID I/O path needs physical hardware and
// is verified by manual hardware integration testing.

package hidpp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
)

func TestParseDeclaration(t *testing.T) {
	cases := []struct {
		name    string
		args    []string
		want    Declaration
		wantErr string // substring; empty means success
	}{
		{name: "receiver slot", args: []string{"mouse", "046d:c548:2", "host=1"},
			want: Declaration{"mouse", Target{0x046d, 0xc548, 2}, 1}},
		{name: "bluetooth device", args: []string{"keyboard", "046d:b35b", "host=3"},
			want: Declaration{"keyboard", Target{0x046d, 0xb35b, 0}, 3}},
		{name: "name charset", args: []string{"Ergo_K860.v2-b", "046d:b35b", "host=2"},
			want: Declaration{"Ergo_K860.v2-b", Target{0x046d, 0xb35b, 0}, 2}},
		{name: "no arguments", args: nil, wantErr: "NAME VID:PID"},
		{name: "no channel: watched and given away, never taken", args: []string{"mouse", "046d:c548:2"},
			want: Declaration{"mouse", Target{0x046d, 0xc548, 2}, 0}},
		{name: "name alone", args: []string{"mouse"}, wantErr: "NAME VID:PID"},
		{name: "too many words", args: []string{"mouse", "046d:c548:2", "host=1", "x"}, wantErr: "NAME VID:PID"},
		{name: "name with a space", args: []string{"my mouse", "046d:c548:2", "host=1"}, wantErr: "invalid device name"},
		{name: "empty name", args: []string{"", "046d:c548:2", "host=1"}, wantErr: "invalid device name"},
		{name: "long name", args: []string{strings.Repeat("n", 65), "046d:c548:2", "host=1"}, wantErr: "invalid device name"},
		{name: "bad separator", args: []string{"m", "046db35b", "host=1"}, wantErr: "VID:PID"},
		{name: "bad vid", args: []string{"m", "zzzz:b35b", "host=1"}, wantErr: "invalid VID"},
		{name: "slot zero", args: []string{"m", "046d:c548:0", "host=1"}, wantErr: "pairing slot"},
		{name: "slot too high", args: []string{"m", "046d:c548:7", "host=1"}, wantErr: "pairing slot"},
		{name: "channel zero", args: []string{"m", "046d:b35b", "host=0"}, wantErr: "host channel"},
		{name: "channel too high", args: []string{"m", "046d:b35b", "host=4"}, wantErr: "host channel"},
		{name: "channel not a number", args: []string{"m", "046d:b35b", "host=mac"}, wantErr: "host channel"},
		{name: "bare channel number", args: []string{"m", "046d:b35b", "1"}, wantErr: "host=N"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := ParseDeclaration(c.args)
			if c.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), c.wantErr) {
					t.Fatalf("ParseDeclaration(%q) error = %v, want substring %q", c.args, err, c.wantErr)
				}
				return
			}
			if err != nil || got != c.want {
				t.Fatalf("ParseDeclaration(%q) = %+v, %v; want %+v", c.args, got, err, c.want)
			}
		})
	}
}

func TestTargetString(t *testing.T) {
	for in, want := range map[string]string{"046d:c548:2": "046d:c548:2", "046D:B35B": "046d:b35b"} {
		vid, pid, slot, err := ParseTarget(in)
		if err != nil {
			t.Fatal(err)
		}
		if got := (Target{vid, pid, slot}).String(); got != want {
			t.Errorf("Target(%q).String() = %q, want %q", in, got, want)
		}
	}
}

func TestBuildReport(t *testing.T) {
	// Requests are built as the 7-byte short report: receivers STALL the
	// 20-byte SET_REPORT on their control pipe. conn.send reframes them long
	// on an interface that declares no 0x10.
	r := buildReport(0x02, 0x07, fnSetHost, swIDMin, []byte{0x01})
	if len(r) != 7 {
		t.Fatalf("report length = %d, want 7", len(r))
	}
	if r[0] != reportShort || r[1] != 0x02 || r[2] != 0x07 ||
		r[3] != fnSetHost<<4|swIDMin || r[4] != 0x01 {
		t.Errorf("report = %x", r)
	}
	for i, b := range r[5:] {
		if b != 0 {
			t.Errorf("report padding byte %d = %#x, want 0", i+5, b)
		}
	}
}

func TestMatchReply(t *testing.T) {
	devIdx, featIdx, fn, sw := uint8(0xFF), uint8(0x00), uint8(fnGetFeature), uint8(swIDMin)
	fnSw := fn<<4 | sw

	// A matching data reply yields its parameters.
	reply, err := matchReply([]byte{reportShort, devIdx, featIdx, fnSw, 0x05, 0x00, 0x00}, devIdx, featIdx, fn, sw)
	if err != nil || len(reply) == 0 || reply[0] != 0x05 {
		t.Errorf("data reply = %x, %v; want feature index 5", reply, err)
	}

	// A matching error reply yields an *Error carrying the code. The error
	// indicator sits in the sub-ID byte of a normal short/long report.
	_, err = matchReply([]byte{reportShort, devIdx, errSubShort, featIdx, fnSw, 0x02, 0x00}, devIdx, featIdx, fn, sw)
	var herr *Error
	if !errors.As(err, &herr) || herr.Code != 0x02 {
		t.Errorf("error reply = %v, want *Error{Code:2}", err)
	}

	// Everything else is discarded, including replies to the kernel (swID 1)
	// or to an earlier query of ours (sw+1) for the same function.
	noise := [][]byte{
		{reportShort, 0x01, featIdx, fnSw, 0x05},                           // other device index
		{reportShort, devIdx, 0x07, fnSw, 0x05},                            // other feature index
		{reportShort, devIdx, featIdx, fn<<4 | 0x01, 0x00},                 // kernel swID on same fn
		{reportShort, devIdx, featIdx, fn<<4 | (sw + 1), 0x00},             // other swID on same fn
		{reportShort, devIdx, featIdx, 0x9<<4 | sw, 0x05},                  // other fn, same swID
		{0x20, devIdx, featIdx, fnSw, 0x05},                                // unknown report ID
		{reportShort, devIdx, featIdx},                                     // truncated
		{reportLong, 0x01, errSubLong, featIdx, fnSw, 0x02, 0},             // error for another device
		{reportLong, devIdx, errSubLong, featIdx, fn<<4 | 0x01, 0x02, 0},   // error for another swID
		{reportLong, devIdx, errSubLong, featIdx, 0x9<<4 | 0x2, 0x02, 0},   // error for another fn
		{reportShort, devIdx, errSubShort, featIdx, fn<<4 | 0x01, 0x09, 0}, // 1.0 error for another swID
	}
	for i, r := range noise {
		if reply, err := matchReply(r, devIdx, featIdx, fn, sw); reply != nil || err != nil {
			t.Errorf("noise %d: got (%x, %v), want (nil, nil)", i, reply, err)
		}
	}
}

// regReceiverInfoAddr is the low address byte of the pairing-table register,
// as it appears on the wire.
const regReceiverInfoAddr = byte(regReceiverInfo & 0xFF)

func TestMatchRegisterReply(t *testing.T) {
	devIdx, addr, subreg := uint8(0xFF), regReceiverInfoAddr, uint8(0x20)

	// A matching data reply yields the register data starting at the echoed
	// sub-register (Solaar's slicing convention).
	reply, err := matchRegisterReply(
		[]byte{reportLong, devIdx, subRegReadLong, addr, subreg, 0x04, 0x08}, devIdx, subRegReadLong, addr, subreg)
	if err != nil || len(reply) < 2 || reply[0] != subreg || reply[1] != 0x04 {
		t.Errorf("data reply = %x, %v; want sub-reg echo then data", reply, err)
	}

	// A 1.0 error reply (empty slot) yields an *Error carrying the code.
	_, err = matchRegisterReply(
		[]byte{reportShort, devIdx, errSubShort, subRegReadLong, addr, 0x03}, devIdx, subRegReadLong, addr, subreg)
	var herr *Error
	if !errors.As(err, &herr) || herr.Code != 0x03 {
		t.Errorf("error reply = %v, want *Error{Code:3}", err)
	}

	// Everything else is discarded.
	noise := [][]byte{
		{reportLong, 0x01, subRegReadLong, addr, subreg, 0x04}, // other device index
		{reportLong, devIdx, subRegReadLong, addr, 0x21, 0x04}, // other sub-register
		{reportLong, devIdx, subRegReadLong, 0xB4, subreg, 0x04},
		{reportShort, devIdx, subRegReadLong, addr}, // truncated
	}
	for i, r := range noise {
		if reply, err := matchRegisterReply(r, devIdx, subRegReadLong, addr, subreg); reply != nil || err != nil {
			t.Errorf("noise %d: got (%x, %v), want (nil, nil)", i, reply, err)
		}
	}
}

func TestPairingKind(t *testing.T) {
	unifying := make([]byte, 17) // data starts at the echoed sub-register
	unifying[7] = 0x01
	bolt := make([]byte, 17)
	bolt[1] = 0x02
	cases := []struct {
		name string
		bolt bool
		data []byte
		want Kind
	}{
		{"unifying keyboard", false, unifying, KindKeyboard},
		{"bolt mouse", true, bolt, KindMouse},
		{"unifying truncated", false, unifying[:7], KindUnknown},
		{"bolt truncated", true, bolt[:1], KindUnknown},
		{"unknown nibble", false, make([]byte, 17), KindUnknown},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := pairingKind(c.bolt, c.data); got != c.want {
				t.Errorf("pairingKind(%t, %x) = %v, want %v", c.bolt, c.data, got, c.want)
			}
		})
	}
}

// TestPairingName reads the replies a Unifying and a Bolt receiver gave, from
// the echoed sub-register on.
func TestPairingName(t *testing.T) {
	cases := []struct {
		name string
		bolt bool
		data []byte
		want string
	}{
		{"unifying", false, append([]byte{0x40, 0x0b}, "MX Master 3\x00\x00\x00"...), "MX Master 3"},
		{"bolt", true, append([]byte{0x61, 0x01, 0x0c}, "MX Master 3S\x00"...), "MX Master 3S"},
		{"bolt, longer than the report", true, append([]byte{0x61, 0x01, 0x10}, "MX Anywhere 3"...), "MX Anywhere 3"},
		{"empty", true, []byte{0x62, 0x01, 0x00, 0x00}, ""},
		{"truncated", false, []byte{0x40}, ""},
		{"not ASCII", false, []byte{0x40, 0x02, 0xc3, 0xa9}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := pairingName(c.bolt, c.data); got != c.want {
				t.Errorf("pairingName(%t, %x) = %q, want %q", c.bolt, c.data, got, c.want)
			}
		})
	}
}

// reportQueue fakes a device's incoming report stream: fakes push reports the
// device would answer, and Read returns one queued report — waking a parked
// read, as a real report does — or parks until ctx is done. A parked read on
// an empty queue models a silent device; inside a synctest bubble that costs
// fake time only. The channel is buffered (capacity 8) so fakes can pre-queue
// background noise or flush multiple buffered wake replies without blocking.
type reportQueue struct{ ch chan []byte }

func (q *reportQueue) push(report []byte) {
	if q.ch == nil {
		q.ch = make(chan []byte, 8)
	}
	q.ch <- report
}

// Read and Close satisfy deviceConn; embedding reportQueue promotes them
// unmodified into every fake conn below except fakeConn, which overrides
// Read to also honor readErr.
func (q *reportQueue) Read(ctx context.Context, p []byte) (int, error) {
	select {
	case r := <-q.ch: // nil channel: never ready, only ctx can fire
		return copy(p, r), nil
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

func (q *reportQueue) Close() error { return nil }

// fakeConn is a scripted deviceConn: it records writes, and a write whose
// report ID is wantID queues the scripted reply. writeErr and readErr fail
// the corresponding operation; shortErr fails short writes only — a
// descriptor without 0x10.
type fakeConn struct {
	reportQueue
	writes   [][]byte
	wantID   byte
	reply    []byte
	echoSw   bool
	writeErr error
	shortErr error
	readErr  error
}

func (f *fakeConn) Write(_ context.Context, p []byte) (int, error) {
	f.writes = append(f.writes, slices.Clone(p))
	if f.shortErr != nil && p[0] == reportShort {
		return 0, f.shortErr
	}
	if f.writeErr == nil && f.reply != nil && p[0] == f.wantID {
		r := slices.Clone(f.reply)
		if f.echoSw && len(r) > 3 && len(p) > 3 {
			r[3] = p[3]
		}
		f.push(r)
	}
	return len(p), f.writeErr
}

func (f *fakeConn) Read(ctx context.Context, p []byte) (int, error) {
	if f.readErr != nil {
		return 0, f.readErr
	}
	return f.reportQueue.Read(ctx, p)
}

// runSync runs fn as a subtest inside a synctest bubble. t.Run cannot be
// called from inside a bubble, so every timed subtest needs this same
// wrapping; the helper keeps that nesting out of each call site.
func runSync(t *testing.T, name string, fn func(t *testing.T)) {
	t.Helper()
	t.Run(name, func(t *testing.T) { synctest.Test(t, fn) })
}

func TestRequest(t *testing.T) {
	devIdx, featIdx, fn := uint8(0xFF), uint8(0x00), uint8(fnGetFeature)
	fnSw := fn<<4 | swIDMin

	// request is bounded by the ctx deadline alone: one write, then reads
	// until a matching reply or the deadline.
	request := func(t *testing.T, c *conn) ([]byte, error) {
		ctx, cancel := context.WithTimeout(t.Context(), probeTimeout)
		defer cancel()
		return c.request(ctx, devIdx, featIdx, fn)
	}

	runSync(t, "answered", func(t *testing.T) {
		fake := &fakeConn{wantID: reportShort,
			reply: []byte{reportShort, devIdx, featIdx, fnSw, 0x05}}
		reply, err := request(t, &conn{dev: fake})
		if err != nil || len(reply) == 0 || reply[0] != 0x05 {
			t.Fatalf("request = %x, %v; want feature index 5", reply, err)
		}
		if len(fake.writes) != 1 || fake.writes[0][0] != reportShort {
			t.Errorf("writes = %x, want one short report", fake.writes)
		}
	})

	runSync(t, "write error is terminal", func(t *testing.T) {
		werr := errors.New("invalid argument")
		fake := &fakeConn{writeErr: werr}
		if _, err := request(t, &conn{dev: fake}); !errors.Is(err, werr) {
			t.Fatalf("request error = %v, want %v", err, werr)
		}
		if len(fake.writes) != 1 {
			t.Errorf("%d writes, want 1", len(fake.writes))
		}
	})

	runSync(t, "hid++ error reply", func(t *testing.T) {
		fake := &fakeConn{wantID: reportShort,
			reply: []byte{reportShort, devIdx, errSubShort, featIdx, fnSw, 0x02}}
		_, err := request(t, &conn{dev: fake})
		var herr *Error
		if !errors.As(err, &herr) || herr.Code != 0x02 {
			t.Fatalf("request error = %v, want *Error{Code:2}", err)
		}
	})

	runSync(t, "no answer", func(t *testing.T) {
		fake := &fakeConn{} // nothing is ever queued: reads park until the deadline
		if _, err := request(t, &conn{dev: fake}); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("request error = %v, want DeadlineExceeded", err)
		}
		if len(fake.writes) != 1 {
			t.Errorf("%d writes, want 1", len(fake.writes))
		}
	})
}

// emuConn emulates a HID++ device tree well enough to exercise moveTo and
// receiver/direct exchanges: a directly attached device and/or occupied
// receiver pairing slots, each with a kind and a changeHost capability.
// Unknown device indexes and requests queue no reply — the read parks on the
// context, which a synctest bubble resolves in fake time. When slots is set,
// 0xFF also answers HID++ 1.0 pairing-table register reads from its local
// "flash".
type emuConn struct {
	reportQueue
	writes [][]byte
	direct *emuDevice
	slots  map[uint8]emuDevice
}

type emuDevice struct {
	kind       Kind
	changeHost bool
}

func (e *emuConn) device(devIdx uint8) (emuDevice, bool) {
	if devIdx == DeviceIndexDirect {
		if e.direct == nil {
			return emuDevice{}, false
		}
		return *e.direct, true
	}
	dev, ok := e.slots[devIdx]
	return dev, ok
}

func (e *emuConn) Write(_ context.Context, p []byte) (int, error) {
	e.writes = append(e.writes, slices.Clone(p))
	if reply := e.answer(p); reply != nil {
		e.push(reply)
	}
	return len(p), nil
}

// answer computes the reply the device tree would send for a request report,
// or nil when it would stay silent.
func (e *emuConn) answer(report []byte) []byte {
	if report[2] == subRegReadLong && report[3] == regReceiverInfoAddr {
		return e.pairingReply(report)
	}
	devIdx, featIdx, fnSw := report[1], report[2], report[3]
	fn := fnSw >> 4
	dev, ok := e.device(devIdx)
	if !ok {
		return nil
	}
	var params []byte
	switch {
	case featIdx == 0 && fn == fnGetFeature: // IRoot
		switch feature := uint16(report[4])<<8 | uint16(report[5]); feature {
		case featFeatureSet:
			params = []byte{0x01}
		case featDeviceName:
			params = []byte{0x03}
		case featChangeHost:
			if dev.changeHost {
				params = []byte{0x04}
			} else {
				params = []byte{0x00}
			}
		default:
			params = []byte{0x00}
		}
	case featIdx == 0x03 && fn == fnGetDeviceType:
		params = []byte{byte(dev.kind)}
	}
	if params == nil {
		return nil
	}
	return append([]byte{report[0], devIdx, featIdx, fnSw}, params...)
}

// pairingReply answers a pairing-table register read from the receiver's
// local "flash": an occupied slot gets a long data reply echoing the
// sub-register (the kind nibble lands at data[1] on Bolt, data[7] on
// Unifying, past the echo), an empty slot an immediate 1.0 error. Without
// slots the interface is not a receiver and stays silent.
func (e *emuConn) pairingReply(report []byte) []byte {
	if e.slots == nil {
		return nil
	}
	subreg := report[4]
	var slot uint8
	var bolt bool
	switch {
	case subreg >= 0x20 && subreg <= 0x25: // Unifying: 0x20+slot-1
		slot = subreg - 0x20 + 1
	case subreg >= 0x51 && subreg <= 0x56: // Bolt: 0x50+slot
		slot, bolt = subreg-0x50, true
	default:
		return nil
	}
	dev, ok := e.slots[slot]
	if !ok {
		return []byte{reportShort, report[1], errSubShort, subRegReadLong, regReceiverInfoAddr, 0x03}
	}
	var nibble byte
	switch dev.kind {
	case KindKeyboard:
		nibble = 0x01
	case KindMouse:
		nibble = 0x02
	}
	data := make([]byte, 16)
	if bolt {
		data[0] = nibble
	} else {
		data[6] = nibble
	}
	return append([]byte{reportLong, report[1], subRegReadLong, regReceiverInfoAddr, subreg}, data...)
}

func TestRequestLinkDropped(t *testing.T) {
	fake := &fakeConn{readErr: syscall.EIO}
	c := &conn{dev: fake}
	_, err := c.request(t.Context(), 0xFF, 0, fnGetFeature)
	if !errors.Is(err, errLinkDropped) {
		t.Fatalf("request error = %v, want errLinkDropped", err)
	}
	if len(fake.writes) != 1 {
		t.Errorf("%d writes, want 1", len(fake.writes))
	}
}

func TestSetHost(t *testing.T) {
	featIdx, devIdx, host := uint8(0x04), uint8(0xFF), uint8(1)

	runSync(t, "link dropped after write is success", func(t *testing.T) {
		c := &conn{dev: &fakeConn{readErr: syscall.EIO}}
		if err := c.setHost(t.Context(), featIdx, devIdx, host); err != nil {
			t.Errorf("setHost = %v, want nil", err)
		}
	})

	// The silence case waits one full setHostTimeout — fake time in the bubble.
	runSync(t, "silence is success", func(t *testing.T) {
		c := &conn{dev: &fakeConn{}}
		if err := c.setHost(t.Context(), featIdx, devIdx, host); err != nil {
			t.Errorf("setHost = %v, want nil", err)
		}
	})

	runSync(t, "write error is failure", func(t *testing.T) {
		werr := errors.New("permission denied")
		c := &conn{dev: &fakeConn{writeErr: werr}}
		if err := c.setHost(t.Context(), featIdx, devIdx, host); !errors.Is(err, werr) {
			t.Errorf("setHost = %v, want %v", err, werr)
		}
	})

	runSync(t, "hid++ error reply is failure", func(t *testing.T) {
		fnSw := uint8(fnSetHost)<<4 | swIDMin
		c := &conn{dev: &fakeConn{wantID: reportShort,
			reply: []byte{reportShort, devIdx, errSubShort, featIdx, fnSw, 0x06}}}
		var herr *Error
		if err := c.setHost(t.Context(), featIdx, devIdx, host); !errors.As(err, &herr) {
			t.Errorf("setHost = %v, want *Error", err)
		}
	})
}

// nudgeConn queues its reply only once answerFrom reports have been written,
// emulating a device that sleeps through the first handshake nudges.
type nudgeConn struct {
	reportQueue
	writes     [][]byte
	answerFrom int
	reply      []byte
}

func (n *nudgeConn) Write(_ context.Context, p []byte) (int, error) {
	n.writes = append(n.writes, slices.Clone(p))
	if len(n.writes) >= n.answerFrom {
		n.push(slices.Clone(n.reply))
	}
	return len(p), nil
}

// featureWriteEmu fakes a featureReporter: Write fails with writeErr,
// SendFeatureReport with featureErr; both record their reports.
type featureWriteEmu struct {
	reportQueue
	writeErr, featureErr error
	writes, features     [][]byte
}

func (f *featureWriteEmu) Write(_ context.Context, p []byte) (int, error) {
	f.writes = append(f.writes, slices.Clone(p))
	return len(p), f.writeErr
}

func (f *featureWriteEmu) SendFeatureReport(p []byte) error {
	f.features = append(f.features, slices.Clone(p))
	return f.featureErr
}

func TestFeatureWriteFallback(t *testing.T) {
	notFound := errors.New("IOHIDDeviceSetReport failed: 0xe00002f0")
	report := []byte{reportShort, DeviceIndexDirect, 0, fnGetFeature<<4 | swIDMin, 0x00, 0x01, 0x00}

	cases := []struct {
		name         string
		writeErr     error
		featureErr   error
		wantFeatures int
		wantErr      error // nil means success
	}{
		{name: "output report accepted"},
		{name: "no output report, feature accepted", writeErr: notFound, wantFeatures: 1},
		{name: "no output report, feature denied", writeErr: notFound,
			featureErr:   errors.New("IOHIDDeviceSetReport failed: 0xe00002e2"),
			wantFeatures: 1, wantErr: errors.New("IOHIDDeviceSetReport failed: 0xe00002e2")},
		// NotFound passes up: conn.send then tries the long report.
		{name: "no such report at all", writeErr: notFound, featureErr: notFound,
			wantFeatures: 1, wantErr: notFound},
		{name: "other write error, no fallback", writeErr: syscall.EINVAL, wantErr: syscall.EINVAL},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			emu := &featureWriteEmu{writeErr: c.writeErr, featureErr: c.featureErr}
			w := featureWriteFallback{emu}
			n, err := w.Write(t.Context(), report)
			if c.wantErr == nil {
				if err != nil || n != len(report) {
					t.Errorf("Write = %d, %v; want %d, nil", n, err, len(report))
				}
			} else if !errors.Is(err, c.wantErr) && err.Error() != c.wantErr.Error() {
				t.Errorf("Write error = %v, want %v", err, c.wantErr)
			}
			if len(emu.features) != c.wantFeatures {
				t.Errorf("%d feature reports sent, want %d", len(emu.features), c.wantFeatures)
			}
			if len(emu.writes) != 1 {
				t.Errorf("%d output writes, want 1", len(emu.writes))
			}
		})
	}
}

// errReportNotFound is how macOS refuses a report its descriptor lacks
// (kIOReturnNotFound), as the library renders IOKit errors.
var errReportNotFound = errors.New("IOHIDDeviceSetReport failed: 0xe00002f0")

// descriptorEmu is a featureReporter as macOS presents it: output and
// feature list the report IDs its descriptor declares per type, and any
// other report fails with kIOReturnNotFound. Each attempt is logged as type
// and ID ("O10", "F11"); an accepted one draws reply.
type descriptorEmu struct {
	reportQueue
	output, feature []byte
	reply           []byte
	log             []string
}

func (d *descriptorEmu) Write(_ context.Context, p []byte) (int, error) {
	return len(p), d.set("O", d.output, p)
}

func (d *descriptorEmu) SendFeatureReport(p []byte) error {
	return d.set("F", d.feature, p)
}

func (d *descriptorEmu) set(kind string, declared, p []byte) error {
	d.log = append(d.log, fmt.Sprintf("%s%02x", kind, p[0]))
	if !slices.Contains(declared, p[0]) {
		return errReportNotFound
	}
	r := slices.Clone(d.reply)
	if len(r) > 3 && len(p) > 3 {
		r[3] = p[3]
	}
	d.push(r)
	return nil
}

// TestReportFraming sends two requests through conn and featureWriteFallback
// for each descriptor shape. The first finds the framing that gets through;
// the second must reuse the report size without relearning it, while the
// report type is retried on every write.
func TestReportFraming(t *testing.T) {
	reply := []byte{reportLong, DeviceIndexDirect, 0x00, fnGetFeature<<4 | swIDMin, 0x05}
	cases := []struct {
		name            string
		output, feature []byte
		want            string
	}{
		{"receiver: short output", []byte{reportShort, reportLong}, nil, "O10 | O10"},
		{"Bluetooth LE: long output only", []byte{reportLong}, nil, "O10 F10 O11 | O11"},
		{"short feature only", nil, []byte{reportShort}, "O10 F10 | O10 F10"},
		{"long feature only", nil, []byte{reportLong}, "O10 F10 O11 F11 | O11 F11"},
	}
	for _, tc := range cases {
		runSync(t, tc.name, func(t *testing.T) {
			emu := &descriptorEmu{output: tc.output, feature: tc.feature, reply: reply}
			c := &conn{dev: featureWriteFallback{emu}}
			var rounds []string
			for range 2 {
				ctx, cancel := context.WithTimeout(t.Context(), probeTimeout)
				_, err := c.getFeature(ctx, DeviceIndexDirect, featChangeHost)
				cancel()
				if err != nil {
					t.Fatalf("getFeature = %v after %v", err, emu.log)
				}
				rounds = append(rounds, strings.Join(emu.log, " "))
				emu.log = nil
			}
			if got := strings.Join(rounds, " | "); got != tc.want {
				t.Errorf("attempts = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestSendLong(t *testing.T) {
	devIdx, featIdx, fn := uint8(0xFF), uint8(0x00), uint8(fnGetFeature)
	fnSw0 := fn<<4 | swIDMin
	fnSw1 := fn<<4 | (swIDMin + 1)
	request := func(t *testing.T, c *conn) ([]byte, error) {
		ctx, cancel := context.WithTimeout(t.Context(), probeTimeout)
		defer cancel()
		return c.request(ctx, devIdx, featIdx, fn, 0x18, 0x14)
	}

	runSync(t, "resent long, zero-padded, and long it stays", func(t *testing.T) {
		fake := &fakeConn{shortErr: errReportNotFound, wantID: reportLong, echoSw: true,
			reply: []byte{reportLong, devIdx, featIdx, fnSw0, 0x05}}
		c := &conn{dev: fake}
		for range 2 {
			if reply, err := request(t, c); err != nil || len(reply) == 0 || reply[0] != 0x05 {
				t.Fatalf("request = %x, %v; want feature index 5", reply, err)
			}
		}
		short0 := []byte{reportShort, devIdx, featIdx, fnSw0, 0x18, 0x14, 0x00}
		long0 := append([]byte{reportLong, devIdx, featIdx, fnSw0, 0x18, 0x14}, make([]byte, 14)...)
		long1 := append([]byte{reportLong, devIdx, featIdx, fnSw1, 0x18, 0x14}, make([]byte, 14)...)
		if want := [][]byte{short0, long0, long1}; !slices.EqualFunc(fake.writes, want, bytes.Equal) {
			t.Errorf("writes = %x, want %x", fake.writes, want)
		}
	})

	runSync(t, "the long write's error is the one returned", func(t *testing.T) {
		tcc := errors.New("IOHIDDeviceSetReport failed: 0xe00002e2")
		c := &conn{dev: &fakeConn{shortErr: errReportNotFound, writeErr: tcc}}
		if _, err := request(t, c); !errors.Is(err, tcc) {
			t.Errorf("request error = %v, want the Input Monitoring denial %v", err, tcc)
		}
		if c.long {
			t.Error("a refused long write switched the interface to long reports")
		}
	})

	// Linux refuses a report only on an interface that carries no HID++ at
	// all — a USB STALL (EPIPE), a DJ node's EINVAL — where no other report
	// helps: one write, no resend.
	for _, werr := range []error{syscall.EPIPE, syscall.EINVAL} {
		runSync(t, "linux "+werr.Error()+" is not resent", func(t *testing.T) {
			fake := &fakeConn{writeErr: werr}
			if _, err := request(t, &conn{dev: fake}); !errors.Is(err, werr) {
				t.Errorf("request error = %v, want %v", err, werr)
			}
			if len(fake.writes) != 1 {
				t.Errorf("%d writes, want 1", len(fake.writes))
			}
		})
	}
}

func TestIsReportRejected(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"linux EPIPE", syscall.EPIPE, true},
		{"linux EINVAL", syscall.EINVAL, true},
		{"macOS report not in descriptor", errors.New("IOHIDDeviceSetReport failed: 0xe00002f0"), true},
		// The Input Monitoring gate is NOT a rejection: it wants the
		// remediation hint, not a "cannot speak HID++" classification.
		{"macOS TCC denial", errors.New("IOHIDDeviceSetReport failed: 0xe00002e2"), false},
		{"timeout", context.DeadlineExceeded, false},
		{"nil", nil, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := isReportRejected(c.err); got != c.want {
				t.Errorf("isReportRejected(%v) = %v, want %v", c.err, got, c.want)
			}
		})
	}
}

func TestSpeaksHIDPP(t *testing.T) {
	reply := []byte{reportLong, DeviceIndexDirect, 0x00, fnGetFeature<<4 | swIDMin, 0x01}

	runSync(t, "dozing device wakes on a later nudge", func(t *testing.T) {
		// Answers the second written report: one write per nudge.
		c := &conn{dev: &nudgeConn{answerFrom: 2, reply: reply}}
		if err := c.speaksHIDPP(t.Context()); err != nil {
			t.Errorf("speaksHIDPP = %v, want nil", err)
		}
	})

	runSync(t, "gives up after the attempts", func(t *testing.T) {
		c := &conn{dev: &nudgeConn{answerFrom: 99, reply: reply}}
		if err := c.speaksHIDPP(t.Context()); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("speaksHIDPP = %v, want DeadlineExceeded", err)
		}
	})

	runSync(t, "write error is not retried", func(t *testing.T) {
		werr := errors.New("permission denied")
		c := &conn{dev: &fakeConn{writeErr: werr}}
		if err := c.speaksHIDPP(t.Context()); !errors.Is(err, werr) {
			t.Errorf("speaksHIDPP = %v, want %v", err, werr)
		}
	})
}

// A bad channel is refused before any hardware is touched: sending a device to
// a guessed channel moves it somewhere the user cannot reach it.
func TestSendRefusesABadChannel(t *testing.T) {
	for _, ch := range []uint8{0, MaxChannel + 1} {
		sent, err := Target{VID: 0x046d, PID: 0xc52b}.Send(t.Context(), ch)
		if sent || err == nil || !strings.Contains(err.Error(), "outside") {
			t.Errorf("Send(channel %d) = %v, %v; want a refusal", ch, sent, err)
		}
	}
}

func TestMoveTo(t *testing.T) {
	changeHostWrites := func(c *emuConn) (n int) {
		for _, w := range c.writes {
			if w[3]>>4 == fnSetHost {
				n++
			}
		}
		return n
	}

	runSync(t, "a linked slot is sent", func(t *testing.T) {
		emu := &emuConn{
			direct: &emuDevice{kind: KindReceiver},
			slots:  map[uint8]emuDevice{2: {kind: KindMouse, changeHost: true}},
		}
		sent, err := (&conn{dev: emu}).moveTo(t.Context(), Target{0x046d, 0xc548, 2}, 3)
		if !sent || err != nil {
			t.Fatalf("moveTo = %v, %v; want sent", sent, err)
		}
		last := emu.writes[len(emu.writes)-1]
		// setHost addressed to slot 2 on the changeHost feature index, with
		// the 0-based host: channel 3 is 2 on the wire.
		if last[1] != 2 || last[2] != 0x04 || last[3]>>4 != fnSetHost || last[4] != 2 {
			t.Errorf("last write % x, want setHost(2) to slot 2", last)
		}
	})

	runSync(t, "a slot off the link is nothing to move", func(t *testing.T) {
		emu := &emuConn{
			direct: &emuDevice{kind: KindReceiver},
			slots:  map[uint8]emuDevice{4: {kind: KindKeyboard, changeHost: true}},
		}
		sent, err := (&conn{dev: emu}).moveTo(t.Context(), Target{0x046d, 0xc548, 2}, 1)
		if sent || err != nil || changeHostWrites(emu) != 0 {
			t.Fatalf("moveTo = %v, %v after %d setHost writes; want nothing sent", sent, err, changeHostWrites(emu))
		}
	})

	runSync(t, "an unlinked slot refused by the receiver is nothing to move", func(t *testing.T) {
		fnSw := uint8(fnGetFeature)<<4 | swIDMin
		fake := &fakeConn{
			wantID: reportShort,
			reply:  []byte{reportShort, 2, errSubShort, 0x00, fnSw, 0x09},
		}
		sent, err := (&conn{dev: fake}).moveTo(t.Context(), Target{0x046d, 0xc548, 2}, 1)
		if sent || err != nil {
			t.Fatalf("moveTo = %v, %v; want false, nil", sent, err)
		}
		if len(fake.writes) != 1 {
			t.Errorf("%d writes, want 1 (error reply is immediate, no retry nudges)", len(fake.writes))
		}
	})

	runSync(t, "a sleeping slot that flushes duplicate IRoot replies on wake still moves", func(t *testing.T) {
		fake := &sleepingBoltSlot{emuConn: emuConn{
			direct: &emuDevice{kind: KindReceiver},
			slots:  map[uint8]emuDevice{5: {kind: KindMouse, changeHost: true}},
		}}
		// Also queue a kernel hid-logitech-hidpp reply (swID 0x01) on the shared hidraw stream.
		fake.push([]byte{reportLong, 5, 0x00, fnGetFeature<<4 | 0x01, 0x00, 0x00, 0x00})

		sent, err := (&conn{dev: fake}).moveTo(t.Context(), Target{0x046d, 0xc548, 5}, 3)
		if !sent || err != nil {
			t.Fatalf("moveTo = %v, %v; want sent", sent, err)
		}
		if changeHostWrites(&fake.emuConn) != 1 {
			t.Errorf("%d setHost writes, want 1", changeHostWrites(&fake.emuConn))
		}
	})

	runSync(t, "a direct device is addressed at 0xFF", func(t *testing.T) {
		emu := &emuConn{direct: &emuDevice{kind: KindMouse, changeHost: true}}
		sent, err := (&conn{dev: emu}).moveTo(t.Context(), Target{VID: 0x046d, PID: 0xb035}, 1)
		if !sent || err != nil {
			t.Fatalf("moveTo = %v, %v; want sent", sent, err)
		}
		if last := emu.writes[len(emu.writes)-1]; last[1] != DeviceIndexDirect || last[4] != 0 {
			t.Errorf("last write % x, want setHost(0) to 0xFF", last)
		}
	})

	runSync(t, "a device without changeHost is a failure", func(t *testing.T) {
		emu := &emuConn{direct: &emuDevice{kind: KindMouse}}
		sent, err := (&conn{dev: emu}).moveTo(t.Context(), Target{VID: 0x046d, PID: 0xb035}, 1)
		if sent || err == nil || !strings.Contains(err.Error(), "changeHost") {
			t.Fatalf("moveTo = %v, %v; want a changeHost failure", sent, err)
		}
	})

	runSync(t, "a HID++ error reply to setHost is a failure", func(t *testing.T) {
		fake := &errorOnSetHost{emuConn: emuConn{direct: &emuDevice{kind: KindMouse, changeHost: true}}}
		sent, err := (&conn{dev: fake}).moveTo(t.Context(), Target{VID: 0x046d, PID: 0xb035}, 1)
		var herr *Error
		if !sent || !errors.As(err, &herr) {
			t.Fatalf("moveTo = %v, %v; want sent with a *Error", sent, err)
		}
	})
}

// sleepingBoltSlot holds the first request's reply until the second nudge
// arrives, then flushes both together — emulating a Bolt receiver whose paired
// mouse wakes after probeTimeout and answers both buffered slotOnline nudges.
type sleepingBoltSlot struct {
	emuConn
	held [][]byte
}

func (s *sleepingBoltSlot) Write(_ context.Context, p []byte) (int, error) {
	s.writes = append(s.writes, slices.Clone(p))
	reply := s.answer(p)
	if len(s.writes) == 1 {
		if reply != nil {
			s.held = append(s.held, reply)
		}
		return len(p), nil
	}
	for _, h := range s.held {
		s.push(h)
	}
	s.held = nil
	if reply != nil {
		s.push(reply)
	}
	return len(p), nil
}

// errorOnSetHost answers setHost with a HID++ error reply.
type errorOnSetHost struct{ emuConn }

func (e *errorOnSetHost) Write(ctx context.Context, p []byte) (int, error) {
	if p[3]>>4 == fnSetHost {
		e.push([]byte{reportShort, p[1], errSubShort, p[2], p[3], 0x06})
		return len(p), nil
	}
	return e.emuConn.Write(ctx, p)
}

func TestParseTarget(t *testing.T) {
	cases := []struct {
		in       string
		vid, pid uint16
		slot     uint8
	}{
		{"046d:c52b", 0x046d, 0xc52b, 0},
		{"046d:c52b:2", 0x046d, 0xc52b, 2},
		{" 046d:c52b:6 ", 0x046d, 0xc52b, 6},
	}
	for _, c := range cases {
		vid, pid, slot, err := ParseTarget(c.in)
		if err != nil {
			t.Errorf("ParseTarget(%q): %v", c.in, err)
			continue
		}
		if vid != c.vid || pid != c.pid || slot != c.slot {
			t.Errorf("ParseTarget(%q) = %04x:%04x:%d, want %04x:%04x:%d",
				c.in, vid, pid, slot, c.vid, c.pid, c.slot)
		}
	}
	for _, in := range []string{"", "046d", "046d:c52b:2:3", "zz:c52b", "046d:c52b:0", "046d:c52b:7"} {
		if _, _, _, err := ParseTarget(in); err == nil {
			t.Errorf("ParseTarget(%q) succeeded, want error", in)
		}
	}
}

func TestSwIDRotation(t *testing.T) {
	runSync(t, "cycles 0x08..0x0F across logical requests", func(t *testing.T) {
		fake := &fakeConn{
			wantID: reportShort,
			echoSw: true,
			reply:  []byte{reportShort, DeviceIndexDirect, 0x00, 0x00, 0x04},
		}
		c := &conn{dev: fake}
		var got []uint8
		for range swIDCount + 2 {
			ctx, cancel := context.WithTimeout(t.Context(), probeTimeout)
			_, err := c.getFeature(ctx, DeviceIndexDirect, featChangeHost)
			cancel()
			if err != nil {
				t.Fatalf("getFeature: %v", err)
			}
			got = append(got, fake.writes[len(fake.writes)-1][3]&0x0F)
		}
		want := []uint8{0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x08, 0x09}
		if !slices.Equal(got, want) {
			t.Errorf("swIDs = %x, want %x", got, want)
		}
	})

	runSync(t, "nudges of one lookup share a swID, next lookup advances it", func(t *testing.T) {
		// Reply carries the first lookup's swID (0x08): if nudge 2 rotated to
		// 0x09, a 1-deep receiver answering nudge 1 after 700ms would be
		// rejected.
		nudge := &nudgeConn{
			answerFrom: 2,
			reply:      []byte{reportShort, 5, 0x00, fnGetFeature<<4 | swIDMin, 0x04},
		}
		c := &conn{dev: nudge}
		feat, err := c.getFeatureNudged(t.Context(), 5, featChangeHost)
		if err != nil || feat != 0x04 {
			t.Fatalf("first getFeatureNudged = %d, %v; want 4, nil", feat, err)
		}
		if len(nudge.writes) != 2 || nudge.writes[0][3]&0x0F != swIDMin || nudge.writes[1][3]&0x0F != swIDMin {
			t.Fatalf("first lookup writes = %x, want two nudges with swID %#x", nudge.writes, swIDMin)
		}

		nudge.reply = []byte{reportShort, 5, 0x00, fnGetFeature<<4 | (swIDMin + 1), 0x04}
		feat, err = c.getFeatureNudged(t.Context(), 5, featChangeHost)
		if err != nil || feat != 0x04 {
			t.Fatalf("second getFeatureNudged = %d, %v; want 4, nil", feat, err)
		}
		if got := nudge.writes[len(nudge.writes)-1][3] & 0x0F; got != swIDMin+1 {
			t.Errorf("second lookup swID = %#x, want %#x", got, swIDMin+1)
		}
	})
}
