// SPDX-FileCopyrightText: 2026 Brice Arnould
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// agent.go: the connect agent — supervisor, generations, decision loop, and
// claims.
//
// Invariants this package maintains:
//
//  1. *model.Decider is owned exclusively by the loop goroutine and never
//     shared: it is passed to loop rather than stored on agent.
//  2. Observations carry no timestamps: loop reads the clock at the moment it
//     processes each observation and passes now to Decide.
//  3. Channels are scoped by lifetime and freshness:
//     - attachCh, stateCh, and arrivalCh are created fresh per guards-up
//       generation so stale events from a torn-down generation are discarded.
//     - results (cap 1), decisions (cap 4 — worst case is a notification plus
//       the next issue in one batch while an earlier decision is still being
//       carried out), and claims (unbuffered) are run-level.
//     - Attach, state, result, and decision sends block (must not be lost);
//       claim sends are non-blocking and coalescing (claims are idempotent on
//       the server); arrivalCh is cap 1 and latest-wins so the arrival watcher
//       can never stall the loop.
//  4. Every goroutine belongs to exactly one errgroup and exits only on its
//     context or the errGuardsDown sentinel. No goroutine outlives Run.
//     Worker and claim loops are run-level so a guard flap never interrupts an
//     in-flight DDC/CI write or claim; detector, state watcher, guard watcher,
//     arrival watcher, and loop belong to the current guards-up generation.
//  5. No blocking I/O on the loop goroutine. Exception: Save performs a small
//     atomic file write inline; nothing downstream depends on it synchronously,
//     and deferring it would reorder persistence against logs for no gain.
//  6. The loop makes no policy decisions: every action is a model.Decision.
//     The worker and arrival watcher carry out side effects and report back as
//     ordinary Observations.

// Package agent wires the pure model.Decider to the coordinator HTTP API,
// trigger detectors, OS guards, child-process runners, and screen/HID
// give-away backends. It contains no switch policy.
package agent

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"math"
	"math/rand/v2"
	"os"
	"time"

	"github.com/unbrice/soft-kvm/client"
	"github.com/unbrice/soft-kvm/discover"
	"github.com/unbrice/soft-kvm/hidpp"
	"github.com/unbrice/soft-kvm/model"
	"github.com/unbrice/soft-kvm/screen"
	"github.com/unbrice/soft-kvm/state"
	"golang.org/x/sync/errgroup"
)

// DefaultSwitchTimeout bounds one --on-activation or --on-deactivation command
// run, and one write giving an assignment away, so a hung I²C write cannot
// freeze the agent.
const DefaultSwitchTimeout = 30 * time.Second

const (
	// DefaultArrivalPoll and DefaultArrivalFor control how often, and for how
	// long after a take, the assignee polls a HID device it took to report
	// arrival to the coordinator.
	DefaultArrivalPoll = 1 * time.Second
	DefaultArrivalFor  = 60 * time.Second
)

const (
	// backoffBase and backoffCap bound exponential backoff with full jitter
	// for reconnects, claim retries, and detector restarts. Full jitter
	// desynchronises agents recovering from a shared coordinator outage.
	backoffBase = 1 * time.Second
	backoffCap  = 30 * time.Second

	// defaultGuardPoll is how often guardWatch checks the Guard.
	defaultGuardPoll = 15 * time.Second
)

// backoff is an exponential backoff with full jitter.
type backoff struct {
	base time.Duration
	cur  time.Duration
}

func newBackoff() *backoff { return newBackoffWithBase(backoffBase) }

func newBackoffWithBase(base time.Duration) *backoff {
	return &backoff{base: base, cur: base}
}

// next returns the sleep for this failure: uniform in [0, cur], then doubles
// cur up to backoffCap.
func (b *backoff) next() time.Duration {
	d := b.cur
	if b.cur < backoffCap {
		b.cur *= 2
		if b.cur > backoffCap {
			b.cur = backoffCap
		}
	}
	return time.Duration(rand.Int64N(int64(d) + 1))
}

func (b *backoff) reset() { b.cur = b.base }

// wait sleeps for the next backoff interval or returns ctx.Err().
func (b *backoff) wait(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(b.next()):
		return nil
	}
}

// Detector reports the startup trigger state and subsequent attach/detach
// transitions. Implementations are HID and receiver link watchers via
// detect.Detector, plus test fakes. Run returns nil on ctx cancellation.
type Detector interface {
	Run(ctx context.Context, attach chan<- bool) error
}

// Guard reports whether this host may participate in switching. The reason
// distinguishes failure modes in logs (for example, "dormant, no AC power" vs.
// "dormant, display not seen"). Linux uses a no-op guard; macOS checks AC
// power and external display presence.
type Guard interface {
	OK(ctx context.Context) (ok bool, reason string)
}

// Runner executes one argv slice and reports the exit status: nil on exit 0,
// an error wrapping *exec.ExitError otherwise. It is a func type rather than
// an interface because production has one implementation (platform.Run) and
// tests inject a fake function directly. Child output is captured and attached
// to the error, never streamed.
type Runner func(ctx context.Context, argv []string) error

// ScreenWriter writes w to the attached monitor named name, once. It returns
// screen.ErrNoDisplay when no attached monitor has that name. Implemented by
// screen.Write.Do; a func type rather than an interface for the same reason as
// Runner.
type ScreenWriter func(ctx context.Context, w screen.Write, name string) error

// DeviceSender sends a HID++ device to an Easy-Switch channel. sent is false,
// with a nil error, when the device is not linked to this host. Implemented by
// hidpp.Target.Send.
type DeviceSender func(ctx context.Context, t hidpp.Target, channel uint8) (sent bool, err error)

// DevicePresence reports whether a HID++ device is currently linked to this
// host. Implemented by hidpp.Target.Present.
type DevicePresence func(ctx context.Context, t hidpp.Target) (bool, error)

// Config holds the wiring and timing knobs for Run. It carries no switch
// policy; policy lives in model.Decider.
type Config struct {
	ID             string
	ExplicitServer string
	KeyFP          string
	Detector       Detector
	Guard          Guard
	Client         *client.Client
	Runner         Runner
	Decider        *model.DeciderConfig
	AgentStatePath string
	// Screens and HIDs are this host's local declarations: what take-screen and
	// take-hid post to the coordinator, and (for HIDs, matched by Name) how
	// this host reaches a device another host took.
	Screens []screen.Declaration
	HIDs    []hidpp.Declaration
	// WriteScreen, SendHID and HIDPresent are the seams to the monitor and the
	// peripherals.
	WriteScreen   ScreenWriter
	SendHID       DeviceSender
	HIDPresent    DevicePresence
	NotifyArgv    []string
	SwitchTimeout time.Duration
	GuardPoll     time.Duration
	BackoffBase   time.Duration
	// ArrivalPoll and ArrivalFor pace the arrival watcher; zero means the
	// defaults.
	ArrivalPoll time.Duration
	ArrivalFor  time.Duration
	Resolver    *discover.Resolver
}

func (c Config) switchTimeoutOrDefault() time.Duration {
	if c.SwitchTimeout > 0 {
		return c.SwitchTimeout
	}
	return DefaultSwitchTimeout
}

func (c Config) guardPollOrDefault() time.Duration {
	if c.GuardPoll > 0 {
		return c.GuardPoll
	}
	return defaultGuardPoll
}

func (c Config) arrivalPollOrDefault() time.Duration {
	if c.ArrivalPoll > 0 {
		return c.ArrivalPoll
	}
	return DefaultArrivalPoll
}

func (c Config) arrivalForOrDefault() time.Duration {
	if c.ArrivalFor > 0 {
		return c.ArrivalFor
	}
	return DefaultArrivalFor
}

func (c Config) backoffBaseOrDefault() time.Duration {
	if c.BackoffBase > 0 {
		return c.BackoffBase
	}
	return backoffBase
}

// agent runs the connect loop until ctx is cancelled.
type agent struct {
	cfg       Config
	claims    chan string // unbuffered: a claim is only handed over while none is in flight
	decisions chan model.Decision
	results   chan model.Observation

	// hids indexes the local device declarations by name.
	hids map[string]hidpp.Declaration
}

// newBackoff returns a backoff using the configured base.
func (a *agent) newBackoff() *backoff {
	return newBackoffWithBase(a.cfg.backoffBaseOrDefault())
}

var errGuardsDown = errors.New("guards down")

// Run starts the connect agent and blocks until ctx is cancelled. Returns nil
// on ctx cancellation.
func Run(ctx context.Context, cfg Config) error {
	// rec stays nil when there is no agent.json: the decider then adopts the
	// first state. An agent.json that cannot be read or parsed stops the agent
	// rather than silently forgetting what it handled.
	var rec *state.AgentState
	if _, err := os.Stat(cfg.AgentStatePath); err == nil {
		var as state.AgentState
		if err := state.Load(cfg.AgentStatePath, &as); err != nil {
			return fmt.Errorf("agent state %s: %w", cfg.AgentStatePath, err)
		}
		rec = &as
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("agent state %s: %w", cfg.AgentStatePath, err)
	}

	// Invariant 1: the Decider lives on the loop goroutine, never on agent.
	m, err := model.NewDecider(*cfg.Decider, rec)
	if err != nil {
		return fmt.Errorf("agent state %s: %w", cfg.AgentStatePath, err)
	}

	a := &agent{cfg: cfg, hids: make(map[string]hidpp.Declaration, len(cfg.HIDs))}
	for _, d := range cfg.HIDs {
		a.hids[d.Name] = d
	}
	a.claims = make(chan string)
	a.decisions = make(chan model.Decision, 4)
	a.results = make(chan model.Observation, 1)

	return a.run(ctx, m)
}

// run starts the worker and the claimer, then loops over guards-up generations
// until ctx is cancelled. Both are run-level, so a guard flap cancels neither a
// switch mid-I²C nor an in-flight claim.
func (a *agent) run(ctx context.Context, m *model.Decider) error {
	ctx, cancel := context.WithCancel(ctx)

	var workers errgroup.Group
	workers.Go(func() error { return a.workerLoop(ctx) })
	workers.Go(func() error { return a.claimLoop(ctx) })

	// cancel must run before Wait, else a claim mid-backoff holds shutdown for
	// the rest of its retry schedule.
	defer func() {
		cancel()
		_ = workers.Wait()
	}()

	for {
		if !a.waitGuardsUp(ctx) {
			return nil
		}

		err := a.generation(ctx, m)
		if errors.Is(err, errGuardsDown) {
			continue
		}
		if ctx.Err() != nil {
			return nil
		}
		return err
	}
}

// waitGuardsUp blocks until the Guard reports up, logging each transition
// once. Returns false on ctx cancellation.
func (a *agent) waitGuardsUp(ctx context.Context) bool {
	ok, reason := a.cfg.Guard.OK(ctx)
	if ok {
		slog.Info("guards up", "reason", reason)
		return true
	}
	slog.Info("guards down, dormant", "reason", reason)
	for !ok {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(a.cfg.guardPollOrDefault()):
		}
		ok, reason = a.cfg.Guard.OK(ctx)
	}
	slog.Info("guards up", "reason", reason)
	return true
}

// generation runs one guards-up generation. Its five goroutines share a
// context cancelled on first error. The only non-nil errors a generation
// goroutine may return are errGuardsDown and ctx.Err(); transient failures
// (HTTP, HID) are retried in place.
func (a *agent) generation(ctx context.Context, m *model.Decider) error {
	attachCh := make(chan bool, 1)
	stateCh := make(chan *state.ServerState, 1)
	arrivalCh := make(chan *state.ServerState, 1)

	g, ctx := errgroup.WithContext(ctx)
	g.Go(func() error { return a.detectorLoop(ctx, attachCh) })
	g.Go(func() error { return a.watch(ctx, stateCh) })
	g.Go(func() error { return a.guardWatch(ctx) })
	g.Go(func() error { return a.arrivalWatch(ctx, arrivalCh) })
	g.Go(func() error { return a.loop(ctx, m, attachCh, stateCh, arrivalCh) })
	return g.Wait()
}

// guardWatch polls the Guard and returns errGuardsDown on the down edge.
func (a *agent) guardWatch(ctx context.Context) error {
	ticker := time.NewTicker(a.cfg.guardPollOrDefault())
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			ok, reason := a.cfg.Guard.OK(ctx)
			if !ok {
				slog.Info("guards down, tearing down generation", "reason", reason)
				return errGuardsDown
			}
		}
	}
}

// detectorLoop runs the detector with backoff until ctx is cancelled. It only
// ever returns nil or ctx.Err(): failures are retried, cancellation is the
// only exit.
func (a *agent) detectorLoop(ctx context.Context, attachCh chan<- bool) error {
	b := a.newBackoff()
	for {
		err := a.cfg.Detector.Run(ctx, attachCh)
		if err == nil {
			return nil
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil
		}
		slog.Error("detector failed", "error", err)
		if err := b.wait(ctx); err != nil {
			return err
		}
	}
}

func attachObs(attached bool) model.Observation {
	if attached {
		return model.Observation{Attach: true}
	}
	return model.Observation{Detach: true}
}

// loop is the only goroutine that touches m. It reads the clock at processing
// time, dispatches the Decisions Decide returns, and rearms its timer for the
// decider's next deadline.
func (a *agent) loop(ctx context.Context, m *model.Decider, attachCh <-chan bool, stateCh <-chan *state.ServerState, arrivalCh chan *state.ServerState) error {
	timer := stoppedTimer()
	decide := func(o model.Observation) error {
		ds, wake := m.Decide(time.Now(), o) // Invariant 2: loop is the sole clock
		for _, d := range ds {
			if err := a.dispatch(ctx, d); err != nil {
				return err
			}
		}
		if wake.IsZero() {
			timer.Stop()
			return nil
		}
		timer.Reset(max(time.Until(wake), time.Nanosecond))
		return nil
	}
	// Wait for the detector's initial snapshot before reconciling any state,
	// so a trigger already attached at startup (or on guard wake) holds back
	// giving away to a previous owner while its claim settles; this also lets
	// the decider catch up on deadlines that elapsed while dormant.
	select {
	case <-ctx.Done():
		return ctx.Err()
	case attached := <-attachCh:
		if err := decide(attachObs(attached)); err != nil {
			return err
		}
	}
	for {
		var o model.Observation
		select {
		case <-ctx.Done():
			return ctx.Err()
		case attached := <-attachCh:
			o = attachObs(attached)
		case s := <-stateCh:
			offerLatest(arrivalCh, s)
			o = model.Observation{State: s}
		case r := <-a.results:
			o = r
		case <-timer.C:
		}
		if err := decide(o); err != nil {
			return err
		}
	}
}

// dispatch carries out one Decision from the loop: logging, persisting
// agent.json inline, coalescing claims, and forwarding async work to workerLoop.
func (a *agent) dispatch(ctx context.Context, d model.Decision) error {
	if d.Log != "" {
		slog.Info(d.Log)
	}
	if d.Save != nil {
		if err := state.Save(a.cfg.AgentStatePath, *d.Save); err != nil {
			slog.Error("failed to save agent state", "path", a.cfg.AgentStatePath, "error", err)
		}
	}
	if d.Claim != "" {
		// Claims are idempotent server-side: coalescing one while another is
		// already in flight loses nothing.
		select {
		case a.claims <- d.Claim:
		default:
			slog.Debug("claim already in flight, coalesced", "id", d.Claim)
		}
	}
	if !hasWork(d) {
		return nil
	}
	select {
	case a.decisions <- d:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// offerLatest hands s to the arrival watcher without ever blocking: a state
// it has not read yet is replaced, since only the newest one matters. The
// loop is the only sender, so the second send cannot lose a race.
func offerLatest(ch chan *state.ServerState, s *state.ServerState) {
	select {
	case ch <- s:
	default:
		select {
		case <-ch:
		default:
		}
		select {
		case ch <- s:
		default:
		}
	}
}

func stoppedTimer() *time.Timer {
	t := time.NewTimer(time.Duration(math.MaxInt64))
	t.Stop()
	return t
}

// claimLoop runs one claim at a time until ctx is cancelled. The loop hands it
// a claim only while it waits here, so a trigger during a claim's retries is
// coalesced.
func (a *agent) claimLoop(ctx context.Context) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case id := <-a.claims:
			a.claim(ctx, id)
		}
	}
}

// claim POSTs /claim/<id> with force=false and retake=false, retrying up
// to four times with full-jitter exponential backoff capped at 30 s. Each
// attempt iterates server candidates under one 5 s context and stops at the
// first candidate that answers. Errors are logged; a claim that changes server
// state caches the answering server address.
func (a *agent) claim(ctx context.Context, id string) {
	b := a.newBackoff()
	for attempt := 0; attempt < 4; attempt++ {
		if attempt > 0 {
			if err := b.wait(ctx); err != nil {
				return
			}
		}

		cctx, cancel := context.WithTimeout(ctx, stateTimeout)
		claimed := false
		for base := range a.cfg.Resolver.Resolve(cctx, a.cfg.ExplicitServer, a.cfg.KeyFP) {
			changed, err := a.cfg.Client.Claim(cctx, base, id, false, false)
			if err != nil {
				slog.Debug("claim: candidate failed", "base", base, "attempt", attempt+1, "error", err)
				continue
			}
			if changed {
				a.cfg.Resolver.Save(base)
			}
			slog.Info("claim: success", "id", id, "changed", changed)
			claimed = true
			break
		}
		cancel()
		if claimed {
			return
		}
		if ctx.Err() == nil {
			slog.Error("claim: no candidate answered", "attempt", attempt+1)
		}
	}
}
