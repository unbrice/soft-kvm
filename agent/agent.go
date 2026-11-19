// SPDX-FileCopyrightText: 2026 Brice Arnould
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// agent.go: supervisor, generations, decision loop, and claims.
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
	"iter"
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

// DefaultSwitchTimeout bounds one --on-activation, --on-deactivation, or
// --notify-cmd command run, one write giving an assignment away, and one
// HIDPresent poll, so a hung I²C write or child process cannot freeze the
// agent.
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

	// detectorHealthyAfter is how long a detector run must stay up before a
	// subsequent failure resets its restart backoff back to base.
	detectorHealthyAfter = backoffCap

	// defaultGuardPoll is how often guardWatch checks the Guard.
	defaultGuardPoll = 15 * time.Second
)

// backoff is an exponential backoff with full jitter.
type backoff struct {
	base time.Duration
	cur  time.Duration
}

func newBackoff(base time.Duration) *backoff {
	return &backoff{base: base, cur: base}
}

// next returns the sleep for this failure: uniform in [0, cur], then doubles
// cur up to backoffCap.
func (b *backoff) next() time.Duration {
	d := b.cur
	if b.cur < backoffCap {
		b.cur = min(b.cur*2, backoffCap)
	}
	return time.Duration(rand.Int64N(int64(d) + 1))
}

func (b *backoff) reset() { b.cur = b.base }

// wait sleeps for the next backoff interval or returns context.Cause(ctx).
func (b *backoff) wait(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return context.Cause(ctx)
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
// an error wrapping *exec.ExitError otherwise. Child output is captured and
// attached to the error, never streamed. Implemented by platform.Run.
type Runner func(ctx context.Context, argv []string) error

// ScreenWriter writes w to the attached monitor named name, once. It returns
// screen.ErrNoDisplay when no attached monitor has that name. Implemented by
// screen.Write.Do.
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

func (c *Config) applyDefaults() {
	if c.SwitchTimeout <= 0 {
		c.SwitchTimeout = DefaultSwitchTimeout
	}
	if c.GuardPoll <= 0 {
		c.GuardPoll = defaultGuardPoll
	}
	if c.BackoffBase <= 0 {
		c.BackoffBase = backoffBase
	}
	if c.ArrivalPoll <= 0 {
		c.ArrivalPoll = DefaultArrivalPoll
	}
	if c.ArrivalFor <= 0 {
		c.ArrivalFor = DefaultArrivalFor
	}
}

// agent runs the connect loop until ctx is cancelled.
type agent struct {
	cfg       Config
	claims    chan string // unbuffered: a claim is only handed over while none is in flight
	decisions chan model.Decision
	results   chan model.Observation

	// hids indexes the local device declarations by name.
	hids map[string]hidpp.Declaration

	// resolveFn overrides cfg.Resolver.Resolve in tests that exercise
	// multi-candidate failover without mDNS.
	resolveFn func(context.Context) iter.Seq[string]
}

func newAgent(cfg Config) *agent {
	cfg.applyDefaults()
	a := &agent{
		cfg:       cfg,
		claims:    make(chan string),
		decisions: make(chan model.Decision, 4),
		results:   make(chan model.Observation, 1),
		hids:      make(map[string]hidpp.Declaration, len(cfg.HIDs)),
	}
	for _, d := range cfg.HIDs {
		a.hids[d.Name] = d
	}
	return a
}

func (a *agent) resolve(ctx context.Context) iter.Seq[string] {
	if a.resolveFn != nil {
		return a.resolveFn(ctx)
	}
	return a.cfg.Resolver.Resolve(ctx, a.cfg.ExplicitServer, a.cfg.KeyFP)
}

func (a *agent) saveServer(base string) {
	if a.cfg.Resolver != nil {
		a.cfg.Resolver.Save(base)
	}
}

// newBackoff returns a backoff using the configured base.
func (a *agent) newBackoff() *backoff {
	return newBackoff(a.cfg.BackoffBase)
}

// eachServer calls fn against the candidates the resolver yields, each under
// its own stateTimeout, until one answers. Any 4xx refusal (including
// ErrNotOwner and ErrNoLiveAgent) ends the iteration immediately: another
// candidate would be the same server rejecting the same request.
func (a *agent) eachServer(ctx context.Context, fn func(ctx context.Context, base string) error) error {
	var last error
	for base := range a.resolve(ctx) {
		reqCtx, cancel := context.WithTimeout(ctx, stateTimeout)
		err := fn(reqCtx, base)
		cancel()
		if err == nil {
			a.saveServer(base)
			return nil
		}
		if client.IsClientError(err) {
			return err
		}
		slog.Debug("candidate failed", "base", base, "error", err)
		last = err
		if ctx.Err() != nil {
			break
		}
	}
	if last == nil {
		last = errors.New("no server candidate answered")
	}
	return last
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

	return newAgent(cfg).run(ctx, m)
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
		case <-time.After(a.cfg.GuardPoll):
		}
		ok, reason = a.cfg.Guard.OK(ctx)
	}
	slog.Info("guards up", "reason", reason)
	return true
}

// generation runs one guards-up generation. Its five goroutines share a
// context cancelled on first error. The only non-nil errors a generation
// goroutine may return are errGuardsDown and context.Cause(ctx); transient failures
// (HTTP, HID) are retried in place.
func (a *agent) generation(runCtx context.Context, m *model.Decider) error {
	attachCh := make(chan bool, 1)
	stateCh := make(chan *state.ServerState, 1)
	arrivalCh := make(chan *state.ServerState, 1)

	// Decisions already emitted by Decide are dispatched under runCtx (the
	// worker's lifetime) rather than the generation ctx so a concurrent
	// errGuardsDown can never drop a decision and strand m's in-flight job
	// across generations.
	dispatch := func(d model.Decision) error { return a.dispatch(runCtx, d) }

	g, ctx := errgroup.WithContext(runCtx)
	g.Go(func() error { return a.detectorLoop(ctx, attachCh) })
	g.Go(func() error { return a.watch(ctx, stateCh) })
	g.Go(func() error { return a.guardWatch(ctx) })
	g.Go(func() error { return a.arrivalWatch(ctx, arrivalCh) })
	g.Go(func() error { return a.loop(ctx, m, attachCh, stateCh, arrivalCh, dispatch) })
	return g.Wait()
}

// guardWatch polls the Guard and returns errGuardsDown on the down edge.
func (a *agent) guardWatch(ctx context.Context) error {
	ticker := time.NewTicker(a.cfg.GuardPoll)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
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
// exits when ctx is cancelled: transient failures (including internal timeouts)
// and unexpected early exits are retried, resetting backoff after a healthy run.
func (a *agent) detectorLoop(ctx context.Context, attachCh chan<- bool) error {
	b := a.newBackoff()
	for {
		start := time.Now()
		err := a.cfg.Detector.Run(ctx, attachCh)
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		if time.Since(start) >= detectorHealthyAfter {
			b.reset()
		}
		if err == nil {
			slog.Warn("detector exited unexpectedly, restarting")
		} else {
			slog.Error("detector failed", "error", err)
		}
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
// time, dispatches the Decisions Decide returns via dispatch, and rearms its
// timer for the decider's next deadline.
func (a *agent) loop(ctx context.Context, m *model.Decider, attachCh <-chan bool, stateCh <-chan *state.ServerState, arrivalCh chan *state.ServerState, dispatch func(model.Decision) error) error {
	timer := stoppedTimer()
	defer timer.Stop()
	// Clear any server state carried over from a previous guards-up generation
	// before processing the initial trigger snapshot so stale ownership cannot
	// skip a claim hold or be reconciled before watch reconnects.
	m.Disconnected()
	decide := func(o model.Observation) error {
		ds, wake := m.Decide(time.Now(), o) // Invariant 2: loop is the sole clock
		for _, d := range ds {
			if err := dispatch(d); err != nil {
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
		return context.Cause(ctx)
	case attached := <-attachCh:
		if err := decide(attachObs(attached)); err != nil {
			return err
		}
	}
	for {
		var o model.Observation
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case attached := <-attachCh:
			o = attachObs(attached)
		case s := <-stateCh:
			if s == nil {
				m.Disconnected()
				continue
			}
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
		return context.Cause(ctx)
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
			return context.Cause(ctx)
		case id := <-a.claims:
			a.claim(ctx, id)
		}
	}
}

// claim POSTs /claim/<id> with force=false and retake=false, retrying up
// to four times with full-jitter exponential backoff capped at 30 s. Each
// attempt iterates server candidates under resolveTimeout, giving each
// candidate its own stateTimeout so one unreachable cached address falls
// through to mDNS and remaining candidates. Any 4xx refusal stops candidate
// iteration immediately (ErrNoLiveAgent still retries on backoff while /wait
// registers; other 4xx refusals abort retries).
func (a *agent) claim(ctx context.Context, id string) {
	b := a.newBackoff()
	for attempt := 1; attempt <= 4; attempt++ {
		if attempt > 1 {
			if err := b.wait(ctx); err != nil {
				return
			}
		}
		err := a.claimAttempt(ctx, id)
		if err == nil || ctx.Err() != nil {
			return
		}
		if client.IsClientError(err) && !errors.Is(err, client.ErrNoLiveAgent) {
			slog.Error("claim: rejected by coordinator", "attempt", attempt, "error", err)
			return
		}
		slog.Error("claim: attempt failed", "attempt", attempt, "error", err)
	}
}

func (a *agent) claimAttempt(ctx context.Context, id string) error {
	ctx, cancel := context.WithTimeout(ctx, resolveTimeout)
	defer cancel()
	return a.eachServer(ctx, func(ctx context.Context, base string) error {
		changed, err := a.cfg.Client.Claim(ctx, base, id, false, false)
		if err == nil {
			slog.Info("claim: success", "id", id, "changed", changed)
		}
		return err
	})
}
