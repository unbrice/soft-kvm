// SPDX-FileCopyrightText: 2026 Brice Arnould
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// agent_test.go: wiring tests for the agent loop with real decider and server.

package agent

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/unbrice/soft-kvm/client"
	"github.com/unbrice/soft-kvm/discover"
	"github.com/unbrice/soft-kvm/hidpp"
	"github.com/unbrice/soft-kvm/identity"
	"github.com/unbrice/soft-kvm/model"
	"github.com/unbrice/soft-kvm/screen"
	"github.com/unbrice/soft-kvm/server"
	"github.com/unbrice/soft-kvm/state"
)

const testToken = "test-token-12345"

func newAgentTestServer(t *testing.T) (*server.Server, string, *client.Client) {
	t.Helper()
	s := server.NewServer(filepath.Join(t.TempDir(), "state.json"), testToken)
	s.SetWaitTimeout(200 * time.Millisecond)
	tlsCfg, err := identity.ServerTLSConfig(testToken)
	if err != nil {
		t.Fatalf("ServerTLSConfig: %v", err)
	}
	srv := httptest.NewUnstartedServer(s.Handler())
	srv.TLS = tlsCfg
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return s, srv.Listener.Addr().String(), newTestClient(t)
}

func newTestClient(t *testing.T) *client.Client {
	t.Helper()
	c, err := client.NewClient(testToken)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return c
}

// fakeDetector lets tests inject attach and detach edges, starting with
// initialAttached on connect. Run is not started until the agent's guard
// allows it.
type fakeDetector struct {
	ch              chan bool
	initialAttached bool
	runCalled       atomic.Bool
}

func newFakeDetector() *fakeDetector {
	return &fakeDetector{ch: make(chan bool, 1)}
}

func (d *fakeDetector) attach() {
	d.ch <- true
}

func (d *fakeDetector) Run(ctx context.Context, attach chan<- bool) error {
	d.runCalled.Store(true)
	select {
	case attach <- d.initialAttached:
	case <-ctx.Done():
		return nil
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case v := <-d.ch:
			select {
			case attach <- v:
			case <-ctx.Done():
				return nil
			}
		}
	}
}

type fakeGuard bool

func (g fakeGuard) OK(context.Context) (bool, string) {
	if g {
		return true, "ok"
	}
	return false, "guards down"
}

// recordingRunner records the commands run. Commands run in parallel, so it
// fails them by argv, not by call order: fails holds, per argv joined by
// spaces, the results of its successive runs; a run past them succeeds.
type recordingRunner struct {
	mu    sync.Mutex
	calls [][]string
	fails map[string][]error
}

func (r *recordingRunner) run(_ context.Context, argv []string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, argv)
	key := strings.Join(argv, " ")
	if errs := r.fails[key]; len(errs) > 0 {
		r.fails[key] = errs[1:]
		return errs[0]
	}
	return nil
}

// Calls returns the commands run, sorted: parallel runs have no order.
func (r *recordingRunner) Calls() [][]string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return sortedCalls(r.calls)
}

func sortedCalls(calls [][]string) [][]string {
	out := slices.Clone(calls)
	slices.SortFunc(out, slices.Compare[[]string])
	return out
}

func agentDeciderConfig(id string) *model.DeciderConfig {
	return &model.DeciderConfig{
		ID:             id,
		OnDeactivation: [][]string{{"switch", "cmd"}},
		Settle:         50 * time.Millisecond,
		SwitchRetries:  1,
		RetrySpacing:   50 * time.Millisecond,
		ArrivalWindow:  500 * time.Millisecond,
		Cooldown:       50 * time.Millisecond,
		BreakerWindow:  1 * time.Minute,
		BreakerMax:     10,
		BreakerPause:   1 * time.Minute,
	}
}

func agentTestConfig(t *testing.T, base, id string) Config {
	t.Helper()
	dir := t.TempDir()
	return Config{
		ID:             id,
		ExplicitServer: base,
		KeyFP:          identity.KeyFingerprint(testToken),
		Detector:       newFakeDetector(),
		Guard:          fakeGuard(true),
		Client:         newTestClient(t),
		Runner:         (&recordingRunner{}).run,
		Decider:        agentDeciderConfig(id),
		AgentStatePath: filepath.Join(dir, "agent.json"),
		NotifyArgv:     []string{"notify", "cmd"},
		SwitchTimeout:  1 * time.Second,
		GuardPoll:      20 * time.Millisecond,
		BackoffBase:    10 * time.Millisecond,
		Resolver:       discover.NewResolver(filepath.Join(dir, "server")),
	}
}

func runAgent(t *testing.T, cfg Config) {
	t.Helper()
	ctx := t.Context()
	done := make(chan error, 1)
	go func() { done <- Run(ctx, cfg) }()
	t.Cleanup(func() {
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("agent run returned error: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Error("agent run did not return after cancel")
		}
	})
}

func TestAgentAttachClaims(t *testing.T) {
	s, base, cl := newAgentTestServer(t)

	det := newFakeDetector()
	cfg := agentTestConfig(t, base, "linux")
	cfg.Detector = det
	runAgent(t, cfg)

	waitForLive(t, s, "linux")
	det.attach()

	waitFor(t, "server owner becomes linux", func() bool {
		st, err := cl.State(t.Context(), base)
		if err != nil {
			t.Fatalf("state: %v", err)
		}
		return st.Owner == "linux"
	})
}

// seedOwner makes ownerID the owner on the server and records, in agent.json,
// that the agent has followed that ownership: it starts as the owner or as a
// host that was left, not as a fresh install.
func seedOwner(t *testing.T, cl *client.Client, base, ownerID, statePath, agentLastOwner string) {
	t.Helper()
	if _, err := cl.Claim(t.Context(), base, ownerID, true, false); err != nil {
		t.Fatalf("seed claim %s: %v", ownerID, err)
	}
	rec := state.AgentState{HandledOwner: agentLastOwner, HandledActivation: 1}
	if err := state.Save(statePath, rec); err != nil {
		t.Fatalf("save agent state: %v", err)
	}
}

func TestAgentDeactivationPath(t *testing.T) {
	s, base, cl := newAgentTestServer(t)

	runner := &recordingRunner{}
	cfg := agentTestConfig(t, base, "linux")
	cfg.Runner = runner.run
	// Every deactivation command runs when ownership leaves.
	cfg.Decider.OnDeactivation = append(cfg.Decider.OnDeactivation, []string{"switch", "usb"})
	seedOwner(t, cl, base, "linux", cfg.AgentStatePath, "linux")

	runAgent(t, cfg)
	waitForLive(t, s, "linux")

	// Nothing about the new owner is checked: not live, no cooldown.
	if _, err := cl.Claim(t.Context(), base, "other", true, false); err != nil {
		t.Fatalf("force claim other: %v", err)
	}

	waitForLastOwner(t, cfg.AgentStatePath, "other")
	if calls := runner.Calls(); !slices.EqualFunc(calls, sortedCalls(cfg.Decider.OnDeactivation), slices.Equal[[]string]) {
		t.Fatalf("calls = %v, want deactivation commands %v", calls, cfg.Decider.OnDeactivation)
	}
}

// Ownership coming to this host runs --on-activation, and only that;
// --on-deactivation commands are for the host losing ownership.
func TestAgentActivationPath(t *testing.T) {
	s, base, cl := newAgentTestServer(t)

	runner := &recordingRunner{}
	cfg := agentTestConfig(t, base, "linux")
	cfg.Runner = runner.run
	cfg.Decider.OnActivation = [][]string{{"activate", "cmd"}, {"activate", "usb"}}
	seedOwner(t, cl, base, "other", cfg.AgentStatePath, "other")

	runAgent(t, cfg)
	waitForLive(t, s, "linux")

	if _, err := cl.Claim(t.Context(), base, "linux", true, false); err != nil {
		t.Fatalf("force claim linux: %v", err)
	}

	waitForLastOwner(t, cfg.AgentStatePath, "linux")
	if calls := runner.Calls(); !slices.EqualFunc(calls, sortedCalls(cfg.Decider.OnActivation), slices.Equal[[]string]) {
		t.Errorf("calls = %v, want exactly the activation commands %v", calls, cfg.Decider.OnActivation)
	}
}

// An explicit retake against the current owner bumps activation and re-runs
// its -A commands, whereas an attach-driven idempotent claim does not.
func TestAgentReactivation(t *testing.T) {
	s, base, cl := newAgentTestServer(t)

	det := newFakeDetector()
	runner := &recordingRunner{}
	cfg := agentTestConfig(t, base, "linux")
	cfg.Detector = det
	cfg.Runner = runner.run
	cfg.Decider.OnActivation = [][]string{{"activate", "cmd"}}
	seedOwner(t, cl, base, "linux", cfg.AgentStatePath, "linux")

	runAgent(t, cfg)
	waitForLive(t, s, "linux")

	// A receiver flap claims the bit it already holds: nothing runs.
	det.attach()
	time.Sleep(300 * time.Millisecond)
	if calls := runner.Calls(); len(calls) != 0 {
		t.Fatalf("an attach-driven claim ran %v", calls)
	}

	if _, err := cl.Claim(t.Context(), base, "linux", false, true); err != nil {
		t.Fatalf("retake: %v", err)
	}
	waitFor(t, "the activation commands run again", func() bool { return len(runner.Calls()) == 1 })
	waitForRecord(t, cfg.AgentStatePath, func(as state.AgentState) bool { return as.HandledActivation == 2 })
}

// A retry re-runs only the commands that failed: the peripheral the second
// command already moved must not be chased again.
func TestAgentRetryRunsOnlyFailedCommands(t *testing.T) {
	s, base, cl := newAgentTestServer(t)

	// Attempt 1: switch display fails, switch usb succeeds. Attempt 2: switch
	// display succeeds.
	runner := &recordingRunner{fails: map[string][]error{"switch display": {errors.New("monitor still here")}}}
	cfg := agentTestConfig(t, base, "linux")
	cfg.Runner = runner.run
	cfg.Decider.OnDeactivation = [][]string{{"switch", "display"}, {"switch", "usb"}}
	seedOwner(t, cl, base, "linux", cfg.AgentStatePath, "linux")

	runAgent(t, cfg)
	waitForLive(t, s, "linux")

	if _, err := cl.Claim(t.Context(), base, "other", true, false); err != nil {
		t.Fatalf("force claim other: %v", err)
	}

	waitForLastOwner(t, cfg.AgentStatePath, "other")
	want := sortedCalls([][]string{cfg.Decider.OnDeactivation[0], cfg.Decider.OnDeactivation[1], cfg.Decider.OnDeactivation[0]})
	if calls := runner.Calls(); !slices.EqualFunc(calls, want, slices.Equal[[]string]) {
		t.Fatalf("calls = %v, want %v", calls, want)
	}
}

// take-screen and take-hid are built-in -A commands: they post this host's
// declarations via POST /take and are never exec'd as child processes.
func TestAgentTakeCommandsAreBuiltIn(t *testing.T) {
	s, base, cl := newAgentTestServer(t)

	runner := &recordingRunner{}
	cfg := agentTestConfig(t, base, "linux")
	cfg.Runner = runner.run
	cfg.Decider.OnActivation = [][]string{{"take-screen"}, {"take-hid"}, {"after", "takes"}}
	cfg.Screens = []screen.Declaration{{Name: "LG HDR WQHD", Write: screen.Write{VCP: 0xF4, Source: 0x50, Value: 0xD0}}}
	cfg.HIDs = []hidpp.Declaration{
		{Name: "keyboard", Target: hidpp.Target{VID: 0x046d, PID: 0xc548, Slot: 1}, Channel: 1},
		{Name: "mouse", Target: hidpp.Target{VID: 0x046d, PID: 0xc548, Slot: 2}, Channel: 1},
	}
	// The keyboard carried the gesture and is already here; the mouse is not.
	cfg.HIDPresent = func(_ context.Context, tg hidpp.Target) (bool, error) { return tg.Slot == 1, nil }
	seedOwner(t, cl, base, "other", cfg.AgentStatePath, "other")

	runAgent(t, cfg)
	waitForLive(t, s, "linux")

	if _, err := cl.Claim(t.Context(), base, "linux", true, false); err != nil {
		t.Fatalf("force claim linux: %v", err)
	}
	waitForLastOwner(t, cfg.AgentStatePath, "linux")

	st, err := cl.State(t.Context(), base)
	if err != nil {
		t.Fatal(err)
	}
	want := []state.Assignment{
		{Kind: "hid", Name: "keyboard", Assignee: "linux", Seq: st.Assignments[0].Seq, Channel: 1, Arrived: true},
		{Kind: "hid", Name: "mouse", Assignee: "linux", Seq: st.Assignments[0].Seq, Channel: 1},
		{Kind: "screen", Name: "LG HDR WQHD", Assignee: "linux", Seq: st.Assignments[0].Seq, Input: "F4:50=D0"},
	}
	if !slices.Equal(st.Assignments, want) {
		t.Fatalf("assignments = %+v\nwant    %+v", st.Assignments, want)
	}
	if calls := runner.Calls(); !slices.EqualFunc(calls, [][]string{{"after", "takes"}}, slices.Equal[[]string]) {
		t.Fatalf("exec'd %v, want only the ordinary command", calls)
	}
}

// A take carrying an activation that is no longer current is rejected by the
// server with 409 (client.ErrNotOwner), failing the take command.
func TestAgentTakeUnderStaleActivationFails(t *testing.T) {
	s, base, cl := newAgentTestServer(t)
	if _, err := cl.Claim(t.Context(), base, "linux", true, false); err != nil {
		t.Fatal(err)
	}

	cfg := agentTestConfig(t, base, "linux")
	cfg.Screens = []screen.Declaration{{Name: "LG", Write: screen.Write{VCP: 0x60, Source: 0x51, Value: 0x0F}}}
	a := newAgent(cfg)

	a.runCommands(t.Context(), []model.Command{{TakeScreen: 99}})
	if err := (<-a.results).Ran.Results[0]; !errors.Is(err, client.ErrNotOwner) {
		t.Fatalf("take under a stale activation: %v, want ErrNotOwner", err)
	}
	a.runCommands(t.Context(), []model.Command{{TakeScreen: 1}})
	if err := (<-a.results).Ran.Results[0]; err != nil {
		t.Fatalf("take under the current activation: %v", err)
	}
	if st := s.CurrentState(); len(st.Assignments) != 1 || st.Assignments[0].Input != "60:51=0F" {
		t.Fatalf("assignments = %+v", st.Assignments)
	}
}

// Starting an agent on the host that physically holds the trigger when another
// live host had previously claimed and taken must claim ownership without
// giving the screen or keyboard away to the previous owner first.
func TestAgentStartupWithAttachedTriggerHoldsGiveAway(t *testing.T) {
	s, base, cl := newAgentTestServer(t)
	mac := agentTestConfig(t, base, "mac")
	mac.Decider.OnDeactivation = nil

	linuxDet := newFakeDetector()
	linuxDet.initialAttached = true
	linuxSeams := &fakeSeams{sendHere: true}
	linux := agentTestConfig(t, base, "linux")
	linux.Detector = linuxDet
	linux.Decider.OnActivation = [][]string{{"take-screen"}, {"take-hid"}}
	linux.Screens = []screen.Declaration{{Name: "LG HDR WQHD", Write: screen.Write{VCP: 0xF4, Source: 0x50, Value: 0xD0}}}
	linux.HIDs = []hidpp.Declaration{{Name: "keyboard", Target: hidpp.Target{VID: 0x046d, PID: 0xc548, Slot: 1}, Channel: 1}}
	linux.WriteScreen, linux.SendHID, linux.HIDPresent = linuxSeams.writeScreen, linuxSeams.sendHID, func(context.Context, hidpp.Target) (bool, error) {
		return true, nil
	}

	// Seed mac as the current owner (activation 1) with screen + keyboard takes,
	// while linux's agent.json still has HandledOwner="linux", HandledSeqs={}.
	seedOwner(t, cl, base, "mac", mac.AgentStatePath, "mac")
	if err := cl.Take(t.Context(), base, "mac", 1, []state.Take{
		{Kind: state.KindScreen, Name: "LG HDR WQHD", Input: "F4:50=D1"},
		{Kind: state.KindHID, Name: "keyboard", Channel: 2},
	}); err != nil {
		t.Fatal(err)
	}
	if err := state.Save(linux.AgentStatePath, state.AgentState{HandledOwner: "linux", HandledActivation: 0}); err != nil {
		t.Fatal(err)
	}

	// Start mac first so s.Live["mac"] is true when linux connects.
	runAgent(t, mac)
	waitForLive(t, s, "mac")

	// Start linux with the trigger already attached at startup.
	runAgent(t, linux)

	waitFor(t, "linux claims and takes screen and keyboard", func() bool {
		st := s.CurrentState()
		if st.Owner != "linux" || len(st.Assignments) != 2 {
			return false
		}
		return st.Assignments[0].Assignee == "linux" && st.Assignments[1].Assignee == "linux"
	})
	if w := linuxSeams.Writes(); len(w) != 0 {
		t.Fatalf("linux gave away the screen to mac on startup despite attached trigger: %v", w)
	}
	if sd := linuxSeams.Sends(); len(sd) != 0 {
		t.Fatalf("linux gave away the keyboard to mac on startup despite attached trigger: %v", sd)
	}
}

// fakeSeams records screen writes and HID sends, and returns canned results.
type fakeSeams struct {
	mu       sync.Mutex
	writes   []string // "NAME VCP:SRC=VAL"
	sends    []string // "VID:PID:SLOT channel"
	writeErr error
	sendErr  error
	sendHere bool // the device is linked to this host before the send
}

func (f *fakeSeams) writeScreen(_ context.Context, w screen.Write, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.writes = append(f.writes, name+" "+w.String())
	return f.writeErr
}

func (f *fakeSeams) sendHID(_ context.Context, tg hidpp.Target, channel uint8) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sends = append(f.sends, fmt.Sprintf("%s %d", tg, channel))
	return f.sendHere, f.sendErr
}

func (f *fakeSeams) Writes() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.writes)
}

func (f *fakeSeams) Sends() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.sends)
}

func TestGiveAwayAssignment(t *testing.T) {
	mouse := hidpp.Declaration{Name: "mouse", Target: hidpp.Target{VID: 0x046d, PID: 0xc548, Slot: 2}, Channel: 1}
	lg := state.Assignment{Kind: state.KindScreen, Name: "LG HDR WQHD", Assignee: "mac", Seq: 3, Input: "F4:50=D1"}
	mouseAssignment := state.Assignment{Kind: state.KindHID, Name: "mouse", Assignee: "mac", Seq: 3, Channel: 3}

	cases := []struct {
		name       string
		assignment state.Assignment
		seams      *fakeSeams
		want       error
		check      func(t *testing.T, f *fakeSeams)
	}{
		{name: "a screen is written, as the wire says", assignment: lg,
			check: func(t *testing.T, f *fakeSeams) {
				if w := f.Writes(); !slices.Equal(w, []string{"LG HDR WQHD F4:50=D1"}) {
					t.Errorf("writes = %q", w)
				}
			}},
		{name: "no monitor of that name is nothing to move", assignment: lg,
			seams: &fakeSeams{writeErr: screen.ErrNoDisplay}, want: model.ErrNotHere},
		{name: "a write that fails is an error", assignment: lg,
			seams: &fakeSeams{writeErr: errors.New("ddcutil missing")}, want: errors.New("ddcutil missing")},
		{name: "a malformed input is an error and writes nothing", assignment: state.Assignment{Kind: state.KindScreen, Name: "LG", Input: "nonsense"},
			want: errors.New("invalid write")},
		{name: "a pair no table lists is an error and writes nothing", assignment: state.Assignment{Kind: state.KindScreen, Name: "LG", Input: "04:51=01"},
			want: errors.New("refusing write"),
			check: func(t *testing.T, f *fakeSeams) {
				if w := f.Writes(); len(w) != 0 {
					t.Errorf("wrote %q", w)
				}
			}},
		{name: "a device is sent to the assignee's channel", assignment: mouseAssignment, seams: &fakeSeams{sendHere: true},
			check: func(t *testing.T, f *fakeSeams) {
				if s := f.Sends(); !slices.Equal(s, []string{"046d:c548:2 3"}) {
					t.Errorf("sends = %q", s)
				}
			}},
		{name: "a device not linked here is nothing to move", assignment: mouseAssignment, want: model.ErrNotHere},
		{name: "a device with no local declaration is nothing to move",
			assignment: state.Assignment{Kind: state.KindHID, Name: "pen", Seq: 3, Channel: 1}, want: model.ErrNotHere,
			check: func(t *testing.T, f *fakeSeams) {
				if s := f.Sends(); len(s) != 0 {
					t.Errorf("sent %q", s)
				}
			}},
		{name: "a send that fails is an error", assignment: mouseAssignment,
			seams: &fakeSeams{sendHere: true, sendErr: errors.New("EACCES")}, want: errors.New("EACCES")},
		{name: "an unknown kind is an error", assignment: state.Assignment{Kind: "led", Name: "x"}, want: errors.New("unknown kind")},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := c.seams
			if f == nil {
				f = &fakeSeams{}
			}
			cfg := Config{WriteScreen: f.writeScreen, SendHID: f.sendHID, SwitchTimeout: time.Second, HIDs: []hidpp.Declaration{mouse}}
			a := newAgent(cfg)
			got := a.giveAwayAssignment(t.Context(), c.assignment)
			switch {
			case c.want == nil || errors.Is(c.want, model.ErrNotHere):
				if !errors.Is(got, c.want) {
					t.Fatalf("error = %v, want %v", got, c.want)
				}
			case got == nil || errors.Is(got, model.ErrNotHere) || !strings.Contains(got.Error(), c.want.Error()):
				t.Fatalf("error = %v, want it to contain %q", got, c.want)
			}
			if c.check != nil {
				c.check(t, f)
			}
		})
	}
}

// A hung write is cancelled by --switch-timeout and reported as
// errSwitchTimeout, so one stuck monitor cannot freeze the agent.
func TestGiveAwayAssignmentTimesOut(t *testing.T) {
	hang := func(ctx context.Context, _ screen.Write, _ string) error {
		<-ctx.Done()
		return ctx.Err()
	}
	a := newAgent(Config{WriteScreen: hang, SwitchTimeout: 30 * time.Millisecond})
	got := a.giveAwayAssignment(t.Context(), state.Assignment{Kind: state.KindScreen, Name: "LG", Input: "60:51=0F"})
	if !errors.Is(got, errSwitchTimeout) {
		t.Fatalf("error = %v, want errSwitchTimeout", got)
	}
}

// A batch is given away in parallel: the devices report their results without
// waiting behind a hung monitor write, and two devices behind one receiver are
// sent one after the other.
func TestGiveAwayRunsInParallel(t *testing.T) {
	release := make(chan struct{})
	var inFlight, overlapped atomic.Int32
	a := newAgent(Config{
		SwitchTimeout: time.Minute,
		WriteScreen: func(context.Context, screen.Write, string) error {
			<-release
			return nil
		},
		SendHID: func(_ context.Context, _ hidpp.Target, _ uint8) (bool, error) {
			if inFlight.Add(1) > 1 {
				overlapped.Store(1)
			}
			time.Sleep(10 * time.Millisecond)
			inFlight.Add(-1)
			return true, nil
		},
		HIDs: []hidpp.Declaration{
			{Name: "keyboard", Target: hidpp.Target{VID: 0x046d, PID: 0xc548, Slot: 1}, Channel: 1},
			{Name: "mouse", Target: hidpp.Target{VID: 0x046d, PID: 0xc548, Slot: 2}, Channel: 1},
		},
	})
	batch := []state.Assignment{
		{Kind: state.KindScreen, Name: "LG", Assignee: "mac", Seq: 3, Input: "F4:50=D1"},
		{Kind: state.KindHID, Name: "keyboard", Assignee: "mac", Seq: 3, Channel: 2},
		{Kind: state.KindHID, Name: "mouse", Assignee: "mac", Seq: 3, Channel: 2},
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		_ = a.workerLoop(ctx)
		close(done)
	}()
	defer func() {
		cancel()
		<-done
	}()

	a.decisions <- model.Decision{GiveAway: batch}

	// Both devices report to a.results in queue order before the monitor write
	// unblocks.
	var gotKeys []state.AssignmentKey
	for range 2 {
		select {
		case obs := <-a.results:
			if obs.GaveAway == nil || obs.GaveAway.Err != nil {
				t.Fatalf("observation = %+v, want nil error", obs.GaveAway)
			}
			gotKeys = append(gotKeys, obs.GaveAway.Key)
		case <-time.After(5 * time.Second):
			t.Fatal("the devices waited behind the monitor write")
		}
	}
	wantDevices := []state.AssignmentKey{
		{Kind: state.KindHID, Name: "keyboard"},
		{Kind: state.KindHID, Name: "mouse"},
	}
	if !slices.Equal(gotKeys, wantDevices) {
		t.Errorf("device results = %v, want %v", gotKeys, wantDevices)
	}
	if overlapped.Load() != 0 {
		t.Fatal("two sends overlapped on one receiver")
	}

	close(release)
	select {
	case obs := <-a.results:
		if obs.GaveAway == nil || obs.GaveAway.Err != nil || obs.GaveAway.Key != (state.AssignmentKey{Kind: state.KindScreen, Name: "LG"}) {
			t.Fatalf("screen observation = %+v", obs.GaveAway)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("screen write never reported")
	}
}

// A peripheral that fails its first send retries on its own RetrySpacing even
// while a slow monitor write is still running in parallel.
func TestAgentPeripheralRetriesDuringSlowScreen(t *testing.T) {
	s, base, cl := newAgentTestServer(t)
	cfg := agentTestConfig(t, base, "linux")
	if err := state.Save(cfg.AgentStatePath, state.AgentState{HandledOwner: "mac", HandledActivation: 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := cl.Claim(t.Context(), base, "mac", true, false); err != nil {
		t.Fatalf("seed claim: %v", err)
	}
	if err := cl.Take(t.Context(), base, "mac", 1, []state.Take{
		{Kind: state.KindScreen, Name: "LG", Input: "F4:50=D1"},
		{Kind: state.KindHID, Name: "mouse", Channel: 3, Arrived: false},
	}); err != nil {
		t.Fatalf("seed take: %v", err)
	}

	releaseScreen := make(chan struct{})
	var screenStarted atomic.Bool
	var sendAttempts atomic.Int32

	cfg.Decider.RetrySpacing = 20 * time.Millisecond
	cfg.HIDs = []hidpp.Declaration{{Name: "mouse", Target: hidpp.Target{VID: 0x046d, PID: 0xc548, Slot: 5}, Channel: 1}}
	cfg.WriteScreen = func(ctx context.Context, _ screen.Write, _ string) error {
		screenStarted.Store(true)
		select {
		case <-releaseScreen:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	cfg.SendHID = func(_ context.Context, _ hidpp.Target, _ uint8) (bool, error) {
		if sendAttempts.Add(1) == 1 {
			return false, errors.New("transient RF wake error")
		}
		return true, nil
	}

	// Keep "mac" live via a background /wait loop so Linux's liveness gate passes.
	ctx := t.Context()
	macDone := make(chan struct{})
	go func() {
		defer close(macDone)
		for ctx.Err() == nil {
			_, _ = cl.Wait(ctx, base, s.CurrentState().Epoch, "mac")
		}
	}()
	t.Cleanup(func() { <-macDone })
	waitForLive(t, s, "mac")

	runAgent(t, cfg)
	waitFor(t, "screen write starts", screenStarted.Load)
	waitFor(t, "mouse retries and succeeds while screen write is still blocked", func() bool {
		return sendAttempts.Load() >= 2
	})

	if err := cl.Arrived(ctx, base, "mac", state.Arrival{Kind: state.KindHID, Name: "mouse", Seq: 2}); err != nil {
		t.Fatalf("arrived: %v", err)
	}
	close(releaseScreen)
	waitForRecord(t, cfg.AgentStatePath, func(as state.AgentState) bool {
		return as.HandledSeqs["screen/LG"] == 2 && as.HandledSeqs["hid/mouse"] == 2
	})
}

// End-to-end handover with two real agents against a real server: the Mac
// claims and takes screen and mouse, Linux deactivates and gives away both
// assignments through its fakes, and the Mac's arrival watcher reports the
// mouse once it links.
func TestAgentHandover(t *testing.T) {
	s, base, cl := newAgentTestServer(t)

	lgOnMac := screen.Write{VCP: 0xF4, Source: 0x50, Value: 0xD1}
	mouseOnMac := hidpp.Target{VID: 0x046d, PID: 0xb035}
	mouseOnLinux := hidpp.Target{VID: 0x046d, PID: 0xc548, Slot: 2}

	linuxSeams, macSeams := &fakeSeams{sendHere: true}, &fakeSeams{}
	var macMousePresent atomic.Bool
	linuxRunner := &recordingRunner{}

	linux := agentTestConfig(t, base, "linux")
	linux.Runner = linuxRunner.run
	linux.Decider.OnDeactivation = [][]string{{"notify", "left"}}
	linux.WriteScreen, linux.SendHID = linuxSeams.writeScreen, linuxSeams.sendHID
	linux.HIDs = []hidpp.Declaration{{Name: "mouse", Target: mouseOnLinux, Channel: 1}}

	mac := agentTestConfig(t, base, "mac")
	mac.Decider.OnDeactivation = nil
	mac.Decider.OnActivation = [][]string{{"take-screen"}, {"take-hid"}}
	mac.Screens = []screen.Declaration{{Name: "LG HDR WQHD", Write: lgOnMac}}
	mac.HIDs = []hidpp.Declaration{{Name: "mouse", Target: mouseOnMac, Channel: 3}}
	mac.WriteScreen, mac.SendHID = macSeams.writeScreen, macSeams.sendHID
	mac.HIDPresent = func(_ context.Context, tg hidpp.Target) (bool, error) {
		return tg == mouseOnMac && macMousePresent.Load(), nil
	}
	mac.ArrivalPoll, mac.ArrivalFor = 10*time.Millisecond, 5*time.Second

	seedOwner(t, cl, base, "linux", linux.AgentStatePath, "linux")
	if err := state.Save(mac.AgentStatePath, state.AgentState{HandledOwner: "linux", HandledActivation: 1}); err != nil {
		t.Fatal(err)
	}

	runAgent(t, linux)
	runAgent(t, mac)
	waitForLive(t, s, "linux")
	waitForLive(t, s, "mac")

	if _, err := cl.Claim(t.Context(), base, "mac", false, false); err != nil {
		t.Fatalf("mac claim: %v", err)
	}

	// Linux gives the monitor and the mouse to the Mac's input and channel.
	waitFor(t, "linux writes the monitor", func() bool { return len(linuxSeams.Writes()) == 1 })
	waitFor(t, "linux sends the mouse", func() bool { return len(linuxSeams.Sends()) == 1 })
	if w := linuxSeams.Writes(); w[0] != "LG HDR WQHD F4:50=D1" {
		t.Errorf("linux wrote %q", w)
	}
	if sd := linuxSeams.Sends(); sd[0] != "046d:c548:2 3" {
		t.Errorf("linux sent %q", sd)
	}
	if calls := linuxRunner.Calls(); !slices.EqualFunc(calls, [][]string{{"notify", "left"}}, slices.Equal[[]string]) {
		t.Errorf("linux deactivation ran %v", calls)
	}
	if w := macSeams.Writes(); len(w) != 0 {
		t.Errorf("the taker wrote the monitor: %q", w)
	}

	// The mouse links on the Mac; its watcher reports it.
	macMousePresent.Store(true)
	waitFor(t, "the mouse assignment arrives", func() bool {
		for _, h := range s.CurrentState().Assignments {
			if h.Kind == state.KindHID && h.Name == "mouse" && h.Arrived && h.Assignee == "mac" && h.Prev == "" {
				return true
			}
		}
		return false
	})

	// Linux marks both assignments handled, and sends nothing more.
	waitForRecord(t, linux.AgentStatePath, func(as state.AgentState) bool {
		return as.HandledOwner == "mac" && len(as.HandledSeqs) == 2
	})
	time.Sleep(200 * time.Millisecond)
	if n := len(linuxSeams.Sends()); n != 1 {
		t.Errorf("linux sent the mouse %d times, want 1", n)
	}
	if n := len(linuxSeams.Writes()); n != 1 {
		t.Errorf("linux wrote the monitor %d times, want 1", n)
	}
}

func startArrivalWatch(t *testing.T, a *agent, states <-chan *state.ServerState) {
	t.Helper()
	ctx := t.Context()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = a.arrivalWatch(ctx, states)
	}()
	t.Cleanup(func() { <-done })
}

func TestArrivalWatcher(t *testing.T) {
	s, base, cl := newAgentTestServer(t)
	if _, err := cl.Claim(t.Context(), base, "linux", true, false); err != nil {
		t.Fatal(err)
	}
	mouseT := hidpp.Target{VID: 0x046d, PID: 0xc548, Slot: 2}
	if err := cl.Take(t.Context(), base, "linux", 1, []state.Take{
		{Kind: state.KindHID, Name: "mouse", Channel: 1},
		{Kind: state.KindHID, Name: "pen", Channel: 2}, // no local declaration
	}); err != nil {
		t.Fatal(err)
	}

	var polls atomic.Int32
	var present atomic.Bool
	cfg := agentTestConfig(t, base, "linux")
	cfg.HIDs = []hidpp.Declaration{{Name: "mouse", Target: mouseT, Channel: 1}}
	cfg.HIDPresent = func(_ context.Context, tg hidpp.Target) (bool, error) {
		if tg != mouseT {
			t.Errorf("polled %v, want only the declared mouse", tg)
		}
		polls.Add(1)
		return present.Load(), nil
	}
	cfg.ArrivalPoll, cfg.ArrivalFor = 10*time.Millisecond, 400*time.Millisecond
	a := newAgent(cfg)

	states := make(chan *state.ServerState, 1)
	startArrivalWatch(t, a, states)
	st := s.CurrentState()
	states <- &st

	waitFor(t, "the watcher polls", func() bool { return polls.Load() >= 3 })
	for _, h := range s.CurrentState().Assignments {
		if h.Arrived {
			t.Fatalf("%s arrived before the device did", h.Name)
		}
	}

	present.Store(true)
	waitFor(t, "the mouse is reported", func() bool {
		for _, h := range s.CurrentState().Assignments {
			if h.Name == "mouse" {
				return h.Arrived
			}
		}
		return false
	})
	// Reported once, then not polled again for that seq.
	n := polls.Load()
	time.Sleep(100 * time.Millisecond)
	if got := polls.Load(); got > n+1 {
		t.Errorf("polling went on after the arrival: %d -> %d", n, got)
	}
}

func TestArrivalWatcherGivesUp(t *testing.T) {
	s, base, cl := newAgentTestServer(t)
	if _, err := cl.Claim(t.Context(), base, "linux", true, false); err != nil {
		t.Fatal(err)
	}
	if err := cl.Take(t.Context(), base, "linux", 1, []state.Take{{Kind: state.KindHID, Name: "mouse", Channel: 1}}); err != nil {
		t.Fatal(err)
	}

	var polls atomic.Int32
	cfg := agentTestConfig(t, base, "linux")
	cfg.HIDPresent = func(context.Context, hidpp.Target) (bool, error) { polls.Add(1); return false, nil }
	cfg.HIDs = []hidpp.Declaration{{Name: "mouse"}}
	cfg.ArrivalPoll, cfg.ArrivalFor = 10*time.Millisecond, 100*time.Millisecond
	a := newAgent(cfg)

	states := make(chan *state.ServerState)
	startArrivalWatch(t, a, states)
	st := s.CurrentState()
	states <- &st

	time.Sleep(400 * time.Millisecond)
	n := polls.Load()
	if n == 0 {
		t.Fatal("never polled")
	}
	// A subsequent state carrying the same expired seq must not re-insert it.
	stSame := st
	states <- &stSame
	time.Sleep(100 * time.Millisecond)
	if got := polls.Load(); got != n {
		t.Errorf("still polling %v after the window: %d -> %d", cfg.ArrivalFor, n, got)
	}
	// A new take of the name replaces the expired entry and starts a new window.
	if err := cl.Take(t.Context(), base, "linux", 1, []state.Take{{Kind: state.KindHID, Name: "mouse", Channel: 2}}); err != nil {
		t.Fatal(err)
	}
	st2 := s.CurrentState()
	states <- &st2
	waitFor(t, "polling resumes for the new take", func() bool { return polls.Load() > n })
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for: %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func waitForRecord(t *testing.T, statePath string, ok func(state.AgentState) bool) {
	t.Helper()
	var as state.AgentState
	deadline := time.Now().Add(3 * time.Second)
	for {
		as = state.AgentState{}
		if err := state.Load(statePath, &as); err == nil && ok(as) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("agent state never reached the expected record (got %+v)", as)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func waitForLastOwner(t *testing.T, statePath, want string) {
	t.Helper()
	waitForRecord(t, statePath, func(as state.AgentState) bool { return as.HandledOwner == want })
}

func TestAgentGuardsDown(t *testing.T) {
	s, base, cl := newAgentTestServer(t)

	det := newFakeDetector()
	runner := &recordingRunner{}
	cfg := agentTestConfig(t, base, "linux")
	cfg.Detector = det
	cfg.Guard = fakeGuard(false)
	cfg.Runner = runner.run
	seedOwner(t, cl, base, "other", cfg.AgentStatePath, "linux")

	runAgent(t, cfg)

	// This asserts an absence (no decisions while dormant); it cannot be
	// event-driven. Sleep a small multiple of the injected guard poll.
	time.Sleep(5 * cfg.GuardPoll)
	det.attach()
	time.Sleep(5 * cfg.GuardPoll)

	if det.runCalled.Load() {
		t.Error("detector started while guards were down")
	}
	if len(runner.Calls()) != 0 {
		t.Errorf("expected zero runner calls, got %v", runner.Calls())
	}
	st := s.CurrentState()
	if st.Owner != "other" {
		t.Errorf("server owner changed to %q while guards down", st.Owner)
	}
}

func TestAgentSwitchTimeout(t *testing.T) {
	s, base, cl := newAgentTestServer(t)

	var calls atomic.Int32
	var firstCanceled atomic.Bool
	cfg := agentTestConfig(t, base, "linux")
	cfg.SwitchTimeout = 50 * time.Millisecond
	cfg.Runner = func(ctx context.Context, argv []string) error {
		if len(argv) == 0 || argv[0] != "switch" {
			return nil
		}
		n := calls.Add(1)
		<-ctx.Done()
		if n == 1 {
			firstCanceled.Store(true)
		}
		return ctx.Err()
	}
	seedOwner(t, cl, base, "linux", cfg.AgentStatePath, "linux")

	runAgent(t, cfg)
	waitForLive(t, s, "linux")

	if _, err := cl.Claim(t.Context(), base, "other", true, false); err != nil {
		t.Fatalf("force claim other: %v", err)
	}

	waitFor(t, "first switch call", func() bool { return calls.Load() >= 1 })
	// The agent must stay responsive: the timeout produces a result and the
	// decider retries (SwitchRetries=1), so a second switch call arrives.
	waitFor(t, "a second switch call", func() bool { return calls.Load() >= 2 })
	if !firstCanceled.Load() {
		t.Error("first switch context was not canceled by timeout")
	}
}

func TestTimingOrdering(t *testing.T) {
	if server.DefaultWaitTimeout >= client.WaitClientTimeout || client.WaitClientTimeout >= waitTimeout {
		t.Fatalf("wait timeouts out of order: server=%v client=%v agent=%v",
			server.DefaultWaitTimeout, client.WaitClientTimeout, waitTimeout)
	}
}

func TestBackoff(t *testing.T) {
	b := newBackoff(backoffBase)
	for range 100 {
		if d := b.next(); d < 0 || d > backoffCap {
			t.Fatalf("next() = %v, out of [0, %v]", d, backoffCap)
		}
	}
	if b.cur != backoffCap {
		t.Fatalf("cur = %v, want the %v cap", b.cur, backoffCap)
	}
	b.reset()
	if b.cur != backoffBase {
		t.Fatalf("after reset cur = %v, want %v", b.cur, backoffBase)
	}
	if d := b.next(); d > backoffBase {
		t.Fatalf("next() after reset = %v, want <= %v", d, backoffBase)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := b.wait(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("wait on cancelled ctx = %v, want context.Canceled", err)
	}
}

func waitForLive(t *testing.T, s *server.Server, id string) {
	t.Helper()
	waitFor(t, fmt.Sprintf("waiter %q registered", id), func() bool {
		return s.CurrentState().Live[id]
	})
}

// A declaration without host=N is watched and given away, never taken:
// take-hid does not post it.
func TestHIDTakesSkipDevicesWithoutChannel(t *testing.T) {
	a := newAgent(Config{HIDs: []hidpp.Declaration{
		{Name: "keyboard", Target: hidpp.Target{VID: 0x1532, PID: 0x0285}},
		{Name: "mouse", Target: hidpp.Target{VID: 0x046d, PID: 0xc548, Slot: 2}, Channel: 2},
	}})
	got := a.hidTakes(t.Context())
	want := []state.Take{{Kind: state.KindHID, Name: "mouse", Channel: 2}}
	if !slices.Equal(got, want) {
		t.Errorf("hidTakes = %+v, want %+v", got, want)
	}
}

// pipeAddr satisfies net.Addr for in-memory net.Pipe listeners.
type pipeAddr string

func (a pipeAddr) Network() string { return "pipe" }
func (a pipeAddr) String() string  { return string(a) }

// pipeListener is an in-memory net.Listener backed by net.Pipe so http.Server
// and http.Client communicate entirely inside a testing/synctest bubble.
type pipeListener struct {
	addr   pipeAddr
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	clientConn, serverConn := net.Pipe()
	select {
	case l.conns <- serverConn:
		return clientConn, nil
	case <-l.closed:
		_ = clientConn.Close()
		_ = serverConn.Close()
		return nil, net.ErrClosed
	case <-ctx.Done():
		_ = clientConn.Close()
		_ = serverConn.Close()
		return nil, ctx.Err()
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *pipeListener) Addr() net.Addr { return l.addr }

func startPipeTLSServer(t *testing.T, addr string, h http.Handler) *pipeListener {
	t.Helper()
	tlsCfg, err := identity.ServerTLSConfig(testToken)
	if err != nil {
		t.Fatalf("ServerTLSConfig: %v", err)
	}
	ln := &pipeListener{
		addr:   pipeAddr(addr),
		conns:  make(chan net.Conn),
		closed: make(chan struct{}),
	}
	baseCtx := t.Context()
	srv := &http.Server{
		Handler:     h,
		BaseContext: func(net.Listener) context.Context { return baseCtx },
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(tls.NewListener(ln, tlsCfg))
	}()
	t.Cleanup(func() {
		_ = srv.Shutdown(context.Background())
		<-done
	})
	return ln
}

func pipeDialer(lns ...*pipeListener) func(context.Context, string, string) (net.Conn, error) {
	byAddr := make(map[string]*pipeListener, len(lns))
	for _, ln := range lns {
		byAddr[string(ln.addr)] = ln
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		ln, ok := byAddr[addr]
		if !ok {
			return nil, fmt.Errorf("unknown test server %q", addr)
		}
		return ln.DialContext(ctx, network, addr)
	}
}

func newPipeClient(t *testing.T, wrap func(*http.Transport) http.RoundTripper, lns ...*pipeListener) *client.Client {
	t.Helper()
	tr, err := client.NewTransport(testToken)
	if err != nil {
		t.Fatalf("NewTransport: %v", err)
	}
	t.Cleanup(tr.CloseIdleConnections)
	tr.DialContext = pipeDialer(lns...)
	var rt http.RoundTripper = tr
	if wrap != nil {
		rt = wrap(tr)
	}
	return client.NewWithTransport(rt)
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// advanceBubbleToCertValidity moves synctest's 2000-01-01 fake clock into
// identity's certificate validity window (2026-2126).
func advanceBubbleToCertValidity() {
	if d := time.Until(time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)); d > 0 {
		time.Sleep(d)
	}
}

func TestWatchRecovery(t *testing.T) {
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		advanceBubbleToCertValidity()

		var waitCalls, stateCalls atomic.Int32
		srv := startPipeTLSServer(t, "srv:443", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/state" {
				n := stateCalls.Add(1)
				if n == 3 { // times out inside poll after the second wait wakes
					<-r.Context().Done()
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(state.ServerState{
					Owner: "linux", Epoch: int64(n), Activation: int64(n), Live: map[string]bool{"linux": true},
				})
				return
			}
			if waitCalls.Load() == 2 { // wakes poll so state call 3 runs and times out
				w.WriteHeader(http.StatusOK)
				return
			}
			<-r.Context().Done() // first wait times out; later waits block until cancel
		}))

		cl := newPipeClient(t, func(base *http.Transport) http.RoundTripper {
			return roundTripperFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Path == "/wait" && waitCalls.Add(1) == 3 {
					// Simulate host sleep jumping the wall clock past
					// 2*WaitClientTimeout and breaking the wait socket.
					time.Sleep(2*client.WaitClientTimeout + time.Second)
					return nil, errors.New("connection reset after sleep")
				}
				return base.RoundTrip(req)
			})
		}, srv)

		a := newAgent(Config{
			ID:             "linux",
			ExplicitServer: "srv:443",
			Client:         cl,
			Resolver:       discover.NewResolver(filepath.Join(dir, "server")),
		})

		ctx, cancel := context.WithCancel(t.Context())
		stateCh, done := make(chan *state.ServerState, 8), make(chan error, 1)
		joined := false
		go func() { done <- a.watch(ctx, stateCh) }()
		defer func() {
			cancel()
			if !joined {
				if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
					t.Errorf("watch cleanup: %v", err)
				}
			}
		}()
		for _, wantEpoch := range []int64{1, 0, 2, 0, 4, 0, 5} {
			select {
			case st := <-stateCh:
				var got int64
				if st != nil {
					got = st.Epoch
				}
				if got != wantEpoch {
					t.Fatalf("epoch = %d, want %d", got, wantEpoch)
				}
			case err := <-done:
				joined = true
				t.Fatalf("watch exited early: %v", err)
			}
		}
		cancel()
		err := <-done
		joined = true
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("watch = %v, want context.Canceled", err)
		}
		// Verify directly that a sleep wall-clock jump on a wait error returns errSleepDetected.
		waitCalls.Store(2)
		if err := a.poll(t.Context(), stateCh, a.cfg.ExplicitServer, 1); !errors.Is(err, errSleepDetected) {
			t.Fatalf("poll = %v, want errSleepDetected", err)
		}
	})
}

type detectorFunc func(context.Context, chan<- bool) error

func (f detectorFunc) Run(ctx context.Context, ch chan<- bool) error { return f(ctx, ch) }

type guardFunc func(context.Context) (bool, string)

func (f guardFunc) OK(ctx context.Context) (bool, string) { return f(ctx) }

func TestDetectorLoopRetries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		var (
			calls     int
			lastExit  time.Time
			nilSleeps time.Duration
		)
		const (
			quickFails     = 7  // saturates backoff to backoffCap (30 s)
			healthyErrRuns = 4  // each must reset backoff so next sleep <= backoffBase
			healthyNilRuns = 4  // healthy run before nil exit must also reset backoff
			quickNilRuns   = 20 // immediate nil exits must back off, not reset
		)
		det := detectorFunc(func(_ context.Context, attach chan<- bool) error {
			now := time.Now()
			gap := now.Sub(lastExit)
			calls++
			switch {
			case calls == 1:
				lastExit = now
				return fmt.Errorf("probe: %w", context.DeadlineExceeded)
			case calls == 2:
				lastExit = now
				return fmt.Errorf("sub-op: %w", context.Canceled)
			case calls <= quickFails:
				lastExit = now
				return errors.New("transient failure")
			case calls <= quickFails+healthyErrRuns:
				if calls > quickFails+1 && gap > backoffBase {
					t.Errorf("call %d waited %v after healthy error exit, want <= %v", calls, gap, backoffBase)
				}
				time.Sleep(detectorHealthyAfter)
				lastExit = time.Now()
				return errors.New("unplugged")
			case calls <= quickFails+healthyErrRuns+healthyNilRuns:
				if gap > backoffBase {
					t.Errorf("call %d waited %v after healthy exit, want <= %v", calls, gap, backoffBase)
				}
				time.Sleep(detectorHealthyAfter)
				lastExit = time.Now()
				return nil
			case calls <= quickFails+healthyErrRuns+healthyNilRuns+quickNilRuns:
				if calls == quickFails+healthyErrRuns+healthyNilRuns+1 {
					if gap > backoffBase {
						t.Errorf("call %d waited %v after healthy nil exit, want <= %v", calls, gap, backoffBase)
					}
				} else {
					nilSleeps += gap
				}
				lastExit = now
				return nil // unexpected immediate exit backs off instead of resetting
			default:
				nilSleeps += gap
				if nilSleeps <= time.Duration(quickNilRuns)*backoffBase {
					t.Errorf("accumulated sleep over %d immediate nil exits = %v, want > %v (backoff did not grow)",
						quickNilRuns, nilSleeps, time.Duration(quickNilRuns)*backoffBase)
				}
				attach <- true
				cancel()
				return nil
			}
		})
		a := newAgent(Config{Detector: det})
		ch := make(chan bool, 1)
		wantCalls := quickFails + healthyErrRuns + healthyNilRuns + quickNilRuns + 1
		if err := a.detectorLoop(ctx, ch); !errors.Is(err, context.Canceled) || calls != wantCalls || len(ch) != 1 || !<-ch {
			t.Fatalf("detectorLoop = %v, calls = %d (want %d), attach len = %d", err, calls, wantCalls, len(ch))
		}
	})
}

func TestLoopDispatchSurvivesGenerationCancel(t *testing.T) {
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		advanceBubbleToCertValidity()

		statePath := filepath.Join(dir, "agent.json")
		rec := state.AgentState{HandledOwner: "mac", HandledActivation: 1}
		decCfg := agentDeciderConfig("linux")
		m, err := model.NewDecider(*decCfg, &rec)
		if err != nil {
			t.Fatal(err)
		}

		s := server.NewServer(filepath.Join(dir, "server.json"), testToken)
		s.SetWaiterCount("mac", 1)
		srv := startPipeTLSServer(t, "srv:443", s.Handler())
		cl := newPipeClient(t, nil, srv)
		lgTake := []state.Take{{Kind: state.KindScreen, Name: "LG", Input: "F4:50=D1"}}
		if _, err := cl.Claim(t.Context(), "srv:443", "mac", true, false); err != nil {
			t.Fatal(err)
		}
		if err := cl.Take(t.Context(), "srv:443", "mac", 1, lgTake); err != nil {
			t.Fatal(err)
		}

		var guardOK atomic.Bool
		guardOK.Store(true)
		seams := &fakeSeams{}
		a := newAgent(Config{
			ID:             "linux",
			ExplicitServer: "srv:443",
			Client:         cl,
			Resolver:       discover.NewResolver(filepath.Join(dir, "server")),
			Detector:       detectorFunc(func(ctx context.Context, ch chan<- bool) error { ch <- false; <-ctx.Done(); return nil }),
			Guard:          guardFunc(func(context.Context) (bool, string) { return guardOK.Load(), "down" }),
			GuardPoll:      50 * time.Millisecond,
			AgentStatePath: statePath,
			WriteScreen:    seams.writeScreen,
			SwitchTimeout:  time.Second,
		})
		for range cap(a.decisions) { // fill decisions so dispatch blocks after m.Decide commits seq 2
			a.decisions <- model.Decision{}
		}

		runCtx, cancelRun := context.WithCancel(t.Context())
		var wg sync.WaitGroup
		defer func() {
			cancelRun()
			wg.Wait()
		}()

		gen1Done := make(chan error, 1)
		wg.Go(func() { gen1Done <- a.generation(runCtx, m) })
		synctest.Wait()

		// Flip guard down so generation 1 cancels while dispatch is blocked.
		guardOK.Store(false)
		time.Sleep(a.cfg.GuardPoll)
		synctest.Wait()
		select {
		case err := <-gen1Done:
			t.Fatalf("gen1 aborted dispatch on generation cancel: %v", err)
		default:
		}

		wg.Go(func() { _ = a.workerLoop(runCtx) })
		if err := <-gen1Done; !errors.Is(err, errGuardsDown) {
			t.Fatalf("gen1 = %v, want errGuardsDown", err)
		}

		// Gen 2 reuses m: it must settle seq 2 and still process a new take (seq 4 after retake).
		if _, err := cl.Claim(t.Context(), "srv:443", "mac", true, true); err != nil {
			t.Fatal(err)
		}
		if err := cl.Take(t.Context(), "srv:443", "mac", 2, lgTake); err != nil {
			t.Fatal(err)
		}
		guardOK.Store(true)
		wg.Go(func() { _ = a.generation(runCtx, m) })
		synctest.Wait()
		var as state.AgentState
		if err := state.Load(statePath, &as); err != nil || as.HandledSeqs["screen/LG"] != 2 {
			t.Fatalf("after seq 2: state=%+v err=%v", as, err)
		}
		time.Sleep(decCfg.Cooldown + time.Millisecond)
		synctest.Wait()
		if err := state.Load(statePath, &as); err != nil || as.HandledSeqs["screen/LG"] != 4 {
			t.Fatalf("after seq 4: state=%+v err=%v", as, err)
		}
		if got := len(seams.Writes()); got != 2 {
			t.Fatalf("writes = %d, want 2", got)
		}

		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if err := (&agent{decisions: make(chan model.Decision)}).dispatch(ctx, model.Decision{Notify: true}); !errors.Is(err, context.Canceled) {
			t.Fatalf("dispatch on cancelled runCtx = %v, want context.Canceled", err)
		}
	})
}

func TestCandidateResolution(t *testing.T) {
	setup := func(t *testing.T, firstHandler http.HandlerFunc) (*server.Server, *client.Client, *agent, *[]string) {
		t.Helper()
		dir := t.TempDir()
		advanceBubbleToCertValidity()

		s := server.NewServer(filepath.Join(dir, "state.json"), testToken)
		s.SetWaiterCount("linux", 1)
		liveSrv := startPipeTLSServer(t, "live:443", s.Handler())
		firstSrv := startPipeTLSServer(t, "first:443", firstHandler)
		cl := newPipeClient(t, nil, firstSrv, liveSrv)

		var yielded []string
		a := newAgent(Config{
			ID: "linux", Client: cl, SwitchTimeout: time.Second,
			Resolver:   discover.NewResolver(filepath.Join(dir, "server")),
			HIDs:       []hidpp.Declaration{{Name: "mouse"}},
			HIDPresent: func(context.Context, hidpp.Target) (bool, error) { return true, nil },
		})
		a.resolveFn = func(ctx context.Context) iter.Seq[string] {
			return func(yield func(string) bool) {
				for _, addr := range []string{"first:443", "live:443"} {
					if ctx.Err() != nil {
						return
					}
					yielded = append(yielded, addr)
					if !yield(addr) {
						return
					}
				}
			}
		}
		return s, cl, a, &yielded
	}

	t.Run("hanging candidate fails over for claim and arrival", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			s, cl, a, _ := setup(t, func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				<-r.Context().Done()
			})
			ctx := t.Context()
			a.claim(ctx, "linux")
			if got := s.CurrentState().Owner; got != "linux" {
				t.Fatalf("owner = %q, want linux", got)
			}
			take := []state.Take{{Kind: state.KindHID, Name: "mouse", Channel: 1}}
			if err := cl.Take(ctx, "live:443", "linux", 1, take); err != nil {
				t.Fatal(err)
			}
			w := newArrivals(a)
			st := s.CurrentState()
			w.track(time.Now(), &st)
			w.poll(ctx)
			if got := s.CurrentState().Assignments; len(got) != 1 || !got[0].Arrived {
				t.Fatalf("assignments = %+v, want mouse arrived", got)
			}
		})
	})

	t.Run("permanent 4xx aborts claim without failover or retry", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			_, _, a, yielded := setup(t, func(w http.ResponseWriter, r *http.Request) {
				http.Error(w, "rejected", http.StatusBadRequest)
			})
			a.claim(t.Context(), "linux")
			if !slices.Equal(*yielded, []string{"first:443"}) {
				t.Fatalf("400 claim tried %v, want only first:443 once", *yielded)
			}
		})
	})

	t.Run("ErrNoLiveAgent skips remaining candidates and retries after backoff", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var first atomic.Bool
			first.Store(true)
			_, _, a, yielded := setup(t, func(w http.ResponseWriter, r *http.Request) {
				if first.CompareAndSwap(true, false) {
					http.Error(w, `{"error":"no live agent for linux"}`, http.StatusBadRequest)
					return
				}
				_, _ = io.WriteString(w, `{"changed":false}`)
			})
			a.claim(t.Context(), "linux")
			if !slices.Equal(*yielded, []string{"first:443", "first:443"}) {
				t.Fatalf("ErrNoLiveAgent claim tried %v, want [first:443 first:443]", *yielded)
			}
		})
	})

	t.Run("eachServer stops on 4xx and fails over on 5xx", func(t *testing.T) {
		for _, status := range []int{http.StatusBadRequest, http.StatusConflict, http.StatusInternalServerError} {
			t.Run(http.StatusText(status), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					s, cl, a, _ := setup(t, func(w http.ResponseWriter, r *http.Request) {
						http.Error(w, "rejected", status)
					})
					ctx := t.Context()
					if _, err := cl.Claim(ctx, "live:443", "linux", true, false); err != nil {
						t.Fatal(err)
					}
					take := []state.Take{{Kind: state.KindHID, Name: "mouse", Channel: 1}}
					var tries int
					err := a.eachServer(ctx, func(ctx context.Context, base string) error {
						tries++
						return cl.Take(ctx, base, "linux", 1, take)
					})
					is4xx := status < 500
					wantTries := 2
					if is4xx {
						wantTries = 1
					}
					if tries != wantTries || is4xx != client.IsClientError(err) || (status == http.StatusConflict && !errors.Is(err, client.ErrNotOwner)) || (!is4xx && err != nil) {
						t.Fatalf("status %d: tries=%d (want %d), err=%v (state=%+v)", status, tries, wantTries, err, s.CurrentState())
					}
				})
			})
		}
	})
}
