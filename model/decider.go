// SPDX-FileCopyrightText: 2026 Brice Arnould
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// decider.go: the pure decision state machine.

// Package model implements the connect agent's pure decision state machine. It
// performs no I/O, spawns no goroutines, and reads no clock: the agent feeds
// every event as an Observation alongside the current time, carries out the
// returned Decisions, and calls Decide again at the returned wake deadline.
package model

import (
	"errors"
	"fmt"
	"iter"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/unbrice/soft-kvm/state"
)

// Observation is one event the agent witnessed, the decider's only input
// besides the current time. At most one field is set; an empty Observation
// means only time passed (a wake deadline fired). Each completion field is the
// past-tense counterpart of the Decision that started the work.
type Observation struct {
	Attach   bool                 // receiver attach edge from the Detector
	Detach   bool                 // all watched receivers/slots are absent
	State    *state.ServerState   // from /state or a /wait wake
	Ran      *CommandsRun         // the commands in flight finished
	GaveAway *AssignmentGivenAway // one assignment in flight finished its give-away attempt
}

// CommandsRun ends a run of commands: one result per command, in the order
// they ran, nil when it exited 0.
type CommandsRun struct {
	Results []error
}

// AssignmentGivenAway reports one assignment give-away attempt: nil when its
// screen or device moved, ErrNotHere when there was nothing to move. Each
// assignment reports as soon as its own write ends so a slow monitor never
// holds back a peripheral's arrival window or retries.
type AssignmentGivenAway struct {
	Key state.AssignmentKey
	Err error
}

// ErrNotHere is the result of giving away an assignment with nothing to move on
// this host: no monitor or device of that name, or the device not linked here.
// It is not a failure.
var ErrNotHere = errors.New("nothing to move on this host")

// Decision is an imperative returned by Decide. The agent carries it out and
// reports asynchronous completions back as the next Observation.
type Decision struct {
	Claim    string             // non-empty: POST /claim/<id>
	Run      []Command          // run these commands, in parallel
	GiveAway []state.Assignment // give away what these assignments name: move each screen or device to its assignee
	Notify   bool               // run --notify-cmd
	Save     *state.AgentState  // non-nil: persist this as agent.json
	Log      string             // non-empty: the decision loop logs it at Info
}

// Built-in --on-activation (-A) command names: the agent runs them in-process
// instead of exec'ing child processes.
const (
	TakeScreen = "take-screen"
	TakeHID    = "take-hid"
)

// Command is one -A or -D command to run. Exactly one field is set.
type Command struct {
	Argv       []string // exec this argv
	TakeScreen int64    // non-zero: post this host's screen declarations as takes, under this activation
	TakeHID    int64    // non-zero: post this host's device declarations as takes, under this activation
}

// command turns one argv of the -A or -D list into the Command it runs. Only an
// activation takes, under its activation: connect refuses take-screen and
// take-hid in -D.
func command(argv []string, activating bool, activation int64) Command {
	if activating && len(argv) > 0 {
		switch argv[0] {
		case TakeScreen:
			return Command{TakeScreen: activation}
		case TakeHID:
			return Command{TakeHID: activation}
		}
	}
	return Command{Argv: argv}
}

// String is the command as the flag spelled it.
func (c Command) String() string {
	switch {
	case c.TakeScreen != 0:
		return TakeScreen
	case c.TakeHID != 0:
		return TakeHID
	}
	return strings.Join(c.Argv, " ")
}

// DeciderConfig holds the policy knobs configured via `connect` flags.
type DeciderConfig struct {
	ID string
	// OnActivation runs when this host becomes the owner (or is re-activated),
	// and OnDeactivation runs when it stops being the owner. Each entry is an
	// argv slice; commands in a list run in parallel and either list may be
	// empty. In OnActivation, the reserved names TakeScreen and TakeHID run
	// in-process to post this host's declarations as takes.
	OnActivation   [][]string
	OnDeactivation [][]string
	// Settle is how long a trigger attach must persist without detaching before
	// this host claims ownership.
	Settle time.Duration
	// SwitchRetries and RetrySpacing bound retries of failed commands and
	// give-aways, and the minimum spacing between consecutive attempts.
	SwitchRetries int
	RetrySpacing  time.Duration
	// ArrivalWindow is how long a host that sent a HID device waits for the
	// assignee to report arrival before counting the attempt as failed.
	ArrivalWindow time.Duration
	// Cooldown, BreakerWindow, BreakerMax, and BreakerPause tune the per-name
	// give-away cooldown and global circuit breaker that prevent write loops.
	Cooldown      time.Duration
	BreakerWindow time.Duration
	BreakerMax    int
	BreakerPause  time.Duration
}

// status is where one task stands.
type status int

const (
	pending         status = iota // not issued yet
	issued                        // its result is awaited
	awaitingArrival               // a device sent: waiting for the assignee to report it arrived
	failed                        // the issue failed, or the device did not arrive in time
	done                          // succeeded, arrived, or nothing to move here
	dropped                       // a newer state no longer called for it: see dropReason
)

// ownership is who owns, under which activation: what /state says, and what
// agent.json records as handled.
type ownership struct {
	owner      string
	activation int64
}

// handled is what this host has already acted on, as persisted in agent.json:
// the ownership (owner + activation) whose -A/-D commands last ran, and the
// seq of each assignment last handled.
type handled struct {
	ownership ownership
	seqs      map[state.AssignmentKey]state.Seq
}

func (h handled) has(key state.AssignmentKey, seq state.Seq) bool {
	s, ok := h.seqs[key]
	return ok && s == seq
}

// add adds what a job handled.
func (h *handled) add(r record) {
	if r.ownership != nil {
		h.ownership = *r.ownership
	}
	if r.clearSeqs {
		clear(h.seqs)
	}
	maps.Copy(h.seqs, r.seqs)
}

// agentState is what agent.json persists.
func (h handled) agentState() *state.AgentState {
	rec := &state.AgentState{
		HandledOwner:      h.ownership.owner,
		HandledActivation: h.ownership.activation,
		HandledSeqs:       make(map[string]state.Seq, len(h.seqs)),
	}
	for k, seq := range h.seqs {
		rec.HandledSeqs[k.String()] = seq
	}
	return rec
}

// rateLimiter throttles giving assignments away — never -A/-D commands, which
// are not one-way doors — in two ways: a per-name cooldown after each write
// attempt, and a circuit breaker that pauses every give-away for BreakerPause
// once one name reaches BreakerMax attempts within BreakerWindow. It stores
// recent attempt timestamps and derives both holds from them on read.
type rateLimiter struct {
	cfg DeciderConfig
	// recent is the attempts per name still within the cooldown or the
	// breaker window.
	recent    map[state.AssignmentKey][]time.Time
	trippedAt time.Time // the attempt that last tripped the breaker
}

func newRateLimiter(cfg DeciderConfig) rateLimiter {
	return rateLimiter{
		cfg:    cfg,
		recent: make(map[state.AssignmentKey][]time.Time),
	}
}

// cooldownEnds is when the cooldown after the last attempt of key ends; zero
// when key was never attempted.
func (l *rateLimiter) cooldownEnds(key state.AssignmentKey) time.Time {
	r := l.recent[key]
	if len(r) == 0 {
		return time.Time{}
	}
	return r[len(r)-1].Add(l.cfg.Cooldown)
}

// pauseEnds is when the pause the breaker last tripped ends; zero when it
// never tripped.
func (l *rateLimiter) pauseEnds() time.Time {
	if l.trippedAt.IsZero() {
		return time.Time{}
	}
	return l.trippedAt.Add(l.cfg.BreakerPause)
}

// limitedUntil reports until when key may not be given away, and why; the zero
// time means it may be now.
func (l *rateLimiter) limitedUntil(now time.Time, key state.AssignmentKey) (time.Time, string) {
	var until time.Time
	var parts []string
	if t := l.cooldownEnds(key); now.Before(t) {
		until = t
		parts = append(parts, fmt.Sprintf("cooldown until %v", t))
	}
	if t := l.pauseEnds(); now.Before(t) {
		if t.After(until) {
			until = t
		}
		parts = append(parts, fmt.Sprintf("every give-away paused until %v", t))
	}
	return until, strings.Join(parts, ", ")
}

// count records an attempt to give key away at now, and trips the breaker
// when it makes BreakerMax attempts of key within BreakerWindow.
func (l *rateLimiter) count(now time.Time, key state.AssignmentKey) {
	cutoff := now.Add(-max(l.cfg.BreakerWindow, l.cfg.Cooldown))
	windowCutoff := now.Add(-l.cfg.BreakerWindow)
	inWindow := 1
	var kept []time.Time
	for _, at := range l.recent[key] {
		if at.After(cutoff) {
			kept = append(kept, at)
		}
		if at.After(windowCutoff) {
			inWindow++
		}
	}
	l.recent[key] = append(kept, now)
	if inWindow >= l.cfg.BreakerMax {
		l.trippedAt = now
	}
}

// taskHeader is what every task carries: its name, where it stands and its
// attempts. A failed task is issued again RetrySpacing after its last issue,
// until it succeeds or runs out of attempts.
type taskHeader struct {
	name        string // names the task in logs
	status      status
	attempts    int
	lastFailure string    // why it last failed
	lastIssued  time.Time // when it was last issued
	// dropReason is why a newer state no longer calls for the task. An issued
	// task is only marked, since the worker is still on it: once its result
	// arrives, it is done if it succeeded and dropped otherwise.
	dropReason string
}

// drop drops the task for reason, or marks it when it is issued. A finished
// task stays as it is.
func (h *taskHeader) drop(reason string) {
	switch h.status {
	case done, dropped:
		return
	case issued:
		if h.dropReason == "" {
			h.dropReason = reason
		}
		return
	}
	h.status, h.dropReason = dropped, reason
}

// report records the result of the task's issue: done, or failed — dropped
// instead when it was marked meanwhile, as no retry is called for.
func (h *taskHeader) report(err error) {
	switch {
	case err == nil:
		h.status = done
	case h.dropReason != "":
		h.status = dropped
	default:
		h.status, h.lastFailure = failed, err.Error()
	}
}

func (h *taskHeader) retriable(maxAttempts int) bool {
	return h.status == failed && h.attempts < maxAttempts
}

// retryAt is when a failed task may be issued again: spacing after its last
// issue.
func (h *taskHeader) retryAt(spacing time.Duration) time.Time {
	return h.lastIssued.Add(spacing)
}

// due reports whether the task is to be issued at now: it never was, or it
// failed with attempts left and spacing has passed since its last issue.
func (h *taskHeader) due(now time.Time, maxAttempts int, spacing time.Duration) bool {
	return h.status == pending || h.retriable(maxAttempts) && !now.Before(h.retryAt(spacing))
}

// issueLog names the task in the log of its issue: by name the first time,
// with the attempt and the last failure on a retry.
func (h *taskHeader) issueLog() string {
	if h.status == pending {
		return h.name
	}
	return fmt.Sprintf("%s attempt %d after %s", h.name, h.attempts+1, h.lastFailure)
}

// issue marks the task issued at now.
func (h *taskHeader) issue(now time.Time) {
	h.status = issued
	h.attempts++
	h.lastIssued = now
}

// commandTask runs one -A or -D command. Each is retried on its own, so a
// take-screen or take-hid the server already accepted is not posted again.
type commandTask struct {
	taskHeader
	cmd Command
}

// assignmentTask gives one assignment away.
type assignmentTask struct {
	taskHeader
	assignment state.Assignment
	// triedToMove is set once giving the assignment away reported anything but
	// ErrNotHere: only an attempt counts for the cooldown and the breaker.
	// Nothing to move here is not a write, and the breaker exists to stop write
	// loops.
	triedToMove bool
	sentAt      time.Time // awaitingArrival: when the worker reported the device sent
}

// arrivalDeadline is when the arrival window of a device sent closes.
func (t *assignmentTask) arrivalDeadline(window time.Duration) time.Time {
	return t.sentAt.Add(window)
}

// record is what a job adds to handled once its tasks are settled, whether or
// not they succeeded: a failed give-away is final until a newer take replaces
// the assignment, and the commands of an ownership change do not run again for
// it.
type record struct {
	ownership *ownership                        // the ownership to record, if any
	seqs      map[state.AssignmentKey]state.Seq // the seq of each assignment to record
	clearSeqs bool                              // drop all previously recorded seqs (server state reset)
}

// String names the record in logs.
func (r record) String() string {
	var parts []string
	if r.ownership != nil {
		parts = append(parts, fmt.Sprintf("owner %q (activation %d)", r.ownership.owner, r.ownership.activation))
	}
	if len(r.seqs) > 0 {
		parts = append(parts, fmt.Sprintf("%d assignments", len(r.seqs)))
	}
	if len(parts) == 0 {
		return "nothing"
	}
	return strings.Join(parts, ", ")
}

// job is the work in flight — at most one job runs at a time, either the -A or
// -D commands of an ownership change or a batch of pending assignments to give
// away. Tasks are issued together, then once every task is settled the job
// records what it handled (a restart before recording runs the tasks again). A
// job is built whole with pending tasks and drops tasks a newer state no longer
// calls for.
type job struct {
	commands    []*commandTask    // in the order the flags list them, run in parallel
	assignments []*assignmentTask // in the order /state lists them
	record      record
}

// headers yields the header of every task of the job.
func (j *job) headers() iter.Seq[*taskHeader] {
	return func(yield func(*taskHeader) bool) {
		for _, t := range j.commands {
			if !yield(&t.taskHeader) {
				return
			}
		}
		for _, t := range j.assignments {
			if !yield(&t.taskHeader) {
				return
			}
		}
	}
}

// settled reports whether nothing is left to issue, in flight or left to
// retry: every task is done, dropped or out of attempts.
func (j *job) settled(maxAttempts int) bool {
	for h := range j.headers() {
		if h.status == pending || h.status == issued || h.status == awaitingArrival || h.retriable(maxAttempts) {
			return false
		}
	}
	return true
}

// issue marks the tasks due at now issued and returns the Decision that
// carries them out; ok is false when none is due. The tasks due go together:
// the worker runs them in parallel. When holdUntil is non-zero, assignment
// give-aways are held back while this host's claim settles.
func (j *job) issue(now time.Time, maxAttempts int, spacing time.Duration, holdUntil time.Time) (d Decision, ok bool) {
	starting := false
	var commands, assignments []string
	for _, t := range j.commands {
		if t.due(now, maxAttempts, spacing) {
			starting = starting || t.status == pending
			commands = append(commands, t.issueLog())
			t.issue(now)
			d.Run = append(d.Run, t.cmd)
		}
	}
	if holdUntil.IsZero() {
		for _, t := range j.assignments {
			if t.due(now, maxAttempts, spacing) {
				starting = starting || t.status == pending
				assignments = append(assignments, t.issueLog())
				t.issue(now)
				d.GiveAway = append(d.GiveAway, t.assignment)
			}
		}
	}
	if len(commands) == 0 && len(assignments) == 0 {
		return Decision{}, false
	}
	if !starting {
		d.Log = "retrying " + strings.Join(slices.Concat(commands, assignments), ", ")
		return d, true
	}
	var parts []string
	if len(commands) > 0 {
		parts = append(parts, "running "+strings.Join(commands, ", "))
	}
	if len(assignments) > 0 {
		parts = append(parts, "giving away "+strings.Join(assignments, ", "))
	}
	d.Log = strings.Join(parts, "; ")
	return d, true
}

// expire fails the assignments awaiting arrival whose window closed by now.
func (j *job) expire(now time.Time, window time.Duration) {
	for _, t := range j.assignments {
		if t.status == awaitingArrival && !now.Before(t.arrivalDeadline(window)) {
			t.status = failed
			t.lastFailure = fmt.Sprintf("did not arrive within %v", window)
		}
	}
}

// deadlines lists when the job next needs attention: open arrival windows and
// pending or retriable tasks.
func (j *job) deadlines(maxAttempts int, spacing, window time.Duration, holdUntil time.Time) []time.Time {
	var ds []time.Time
	for _, t := range j.commands {
		if t.retriable(maxAttempts) {
			ds = append(ds, t.retryAt(spacing))
		}
	}
	for _, t := range j.assignments {
		switch {
		case t.status == awaitingArrival:
			ds = append(ds, t.arrivalDeadline(window))
		case t.status == pending:
			ds = append(ds, holdUntil)
		case t.retriable(maxAttempts):
			d := t.retryAt(spacing)
			if holdUntil.After(d) {
				d = holdUntil
			}
			ds = append(ds, d)
		}
	}
	return ds
}

// reportRun records the results of the commands issued, matched to them in
// order. A command with no result counts as failed: its run never reported it.
// ok is false when no command is issued: the result is late.
func (j *job) reportRun(results []error) (ok bool) {
	i := 0
	for _, t := range j.commands {
		if t.status != issued {
			continue
		}
		ok = true
		var err error
		if i < len(results) {
			err = results[i]
		} else {
			err = errors.New("no result for it")
		}
		i++
		t.report(err)
	}
	return ok
}

// reportGiveAway records the result of one assignment give-away attempt,
// reported at now. A device sent away awaits its arrival. ok is false when key
// is not currently issued: the result is late.
func (j *job) reportGiveAway(now time.Time, key state.AssignmentKey, err error) (ok bool) {
	for _, t := range j.assignments {
		if t.status != issued || t.assignment.Key() != key {
			continue
		}
		notHere := errors.Is(err, ErrNotHere)
		t.triedToMove = t.triedToMove || !notHere
		switch {
		case notHere:
			t.status = done
		case err != nil:
			t.status, t.lastFailure = failed, err.Error()
		case key.Kind == state.KindScreen:
			// A screen has no receipt: the write was made, and that is all.
			t.status = done
		default:
			t.status, t.sentAt = awaitingArrival, now
		}
		if t.dropReason != "" && t.status != done {
			// Not retried, and a device sent is not waited for.
			t.status = dropped
		}
		return true
	}
	return false
}

// applyState brings the job up to date with the newest state s, as host me
// sees it: it finishes the devices s shows arrived before dropping tasks s no
// longer calls for, so an arrival coinciding with an owner or liveness change
// settles cleanly. It is idempotent, so it runs on every step of the job.
func (j *job) applyState(s *state.ServerState, me string) {
	if s == nil {
		return
	}
	if reason := j.commandsExpired(s, me); reason != "" {
		for _, t := range j.commands {
			t.drop(reason)
		}
	}
	if len(j.assignments) == 0 {
		return
	}
	current := assignmentsByKey(s)
	j.markArrived(current)
	j.dropExpiredAssignments(s, current)
}

// commandsExpired says why s no longer calls for the job's commands, "" when
// it still does: an activation once s shows another owner or activation, a
// deactivation once the ownership is back on me.
func (j *job) commandsExpired(s *state.ServerState, me string) string {
	o := j.record.ownership
	switch {
	case o == nil:
		return ""
	case o.owner == me && (s.Owner != me || s.Activation != o.activation):
		return fmt.Sprintf("the ownership moved on (owner %q, activation %d)", s.Owner, s.Activation)
	case o.owner != me && s.Owner == me:
		return "the ownership came back to me"
	}
	return ""
}

// dropExpiredAssignments drops the assignment tasks s no longer calls for. An
// assignment that is gone or has a new seq was replaced by a newer take, which
// will be reconciled on its own once this job settles; the record keeps the old
// seq as handled. An assignee that is not the current owner or no longer live
// stops tasks not currently in flight and deletes them from the record so they
// stay pending until a state shows the assignee owning and live again —
// matching the gates applied at reconcile.
func (j *job) dropExpiredAssignments(s *state.ServerState, current map[state.AssignmentKey]state.Assignment) {
	for _, t := range j.assignments {
		key := t.assignment.Key()
		a, ok := current[key]
		if !ok || a.Seq != t.assignment.Seq {
			t.drop("a newer take replaced its assignment")
			continue
		}
		if t.status == issued || t.status == done || t.status == dropped {
			continue
		}
		switch {
		case t.assignment.Assignee != s.Owner:
			t.drop(fmt.Sprintf("assignee %q is not the owner (%q); it stays pending", t.assignment.Assignee, s.Owner))
			delete(j.record.seqs, key)
		case !s.Live[t.assignment.Assignee]:
			t.drop(fmt.Sprintf("assignee %q is not live; it stays pending", t.assignment.Assignee))
			delete(j.record.seqs, key)
		}
	}
}

// markArrived finishes the devices given away whose current assignment reads
// arrived: the arrival is their receipt, even after the window closed.
func (j *job) markArrived(current map[state.AssignmentKey]state.Assignment) {
	for _, t := range j.assignments {
		if t.status != awaitingArrival && t.status != failed {
			continue
		}
		a, ok := current[t.assignment.Key()]
		if ok && a.Seq == t.assignment.Seq && a.Kind == state.KindHID && a.Arrived {
			t.status = done
		}
	}
}

// tried yields the keys of the assignments the job tried to move.
func (j *job) tried() iter.Seq[state.AssignmentKey] {
	return func(yield func(state.AssignmentKey) bool) {
		for _, t := range j.assignments {
			if t.triedToMove && !yield(t.assignment.Key()) {
				return
			}
		}
	}
}

// failureLogs logs, once the job is settled, what did not succeed in it. A
// failed command is only logged: nothing in a command is a one-way door, and
// the user's fallback is the monitor's Input button.
func (j *job) failureLogs() []Decision {
	var ds []Decision
	for h := range j.headers() {
		switch h.status {
		case failed:
			ds = append(ds, Decision{Log: fmt.Sprintf("%s failed after %d attempts (%s)", h.name, h.attempts, h.lastFailure)})
		case dropped:
			ds = append(ds, Decision{Log: fmt.Sprintf("%s dropped: %s", h.name, h.dropReason)})
		}
	}
	return ds
}

// notifyFor names, once the job is settled, the assignments host me should
// notify the user about: those that still failed after the last retry where me
// was the previous assignee — the host the monitor was showing and therefore
// the only one where a notification is visible. Any other host only logs the
// failure.
func (j *job) notifyFor(me string) []string {
	var names []string
	for _, t := range j.assignments {
		if t.status == failed && t.assignment.Prev == me {
			names = append(names, t.name)
		}
	}
	return names
}

// assignmentsByKey indexes the assignments of s by key.
func assignmentsByKey(s *state.ServerState) map[state.AssignmentKey]state.Assignment {
	m := make(map[state.AssignmentKey]state.Assignment, len(s.Assignments))
	for _, a := range s.Assignments {
		m[a.Key()] = a
	}
	return m
}

// claimHold is how long after emitting a claim this host holds back giving
// assignments away while it is not yet the server owner, covering candidate
// failover (stale cache timeout plus mDNS discovery) and claim retry backoff.
const claimHold = 30 * time.Second

// Decider is the pure decision state machine: no I/O, no goroutines, no clock.
// All timestamps arrive as Decide's now parameter.
type Decider struct {
	cfg DeciderConfig

	// handled is what agent.json says this host handled; nil when there was
	// none, until the first state is adopted as handled.
	handled *handled

	job     *job // the work in flight, nil when idle
	limiter rateLimiter

	// latest is the newest state seen, which the decider reconciles whenever it
	// is idle.
	latest *state.ServerState
	// reasons is the last reason logged for holding back each assignment not
	// given away: a reason is logged again only once it changed.
	reasons map[state.AssignmentKey]string

	// pendingAttach is when the latest unanswered, uncancelled attach edge
	// arrived (zero when no attach is pending). lastClaim is when the last
	// unfulfilled claim was emitted.
	pendingAttach time.Time
	lastClaim     time.Time
}

// NewDecider creates a decider initialized from the persisted agent.json
// record. When rec is nil (fresh install), the first State observation adopts
// the server's current state as already handled without switching anything,
// because assignments older than this agent say nothing about where the
// monitor currently points. If this host already claimed ownership before that
// first State arrived and now owns on the server, ownership is left unhandled
// so -A still runs.
func NewDecider(cfg DeciderConfig, rec *state.AgentState) (*Decider, error) {
	m := &Decider{
		cfg:     cfg,
		limiter: newRateLimiter(cfg),
		reasons: make(map[state.AssignmentKey]string),
	}
	if rec == nil {
		return m, nil
	}
	m.handled = &handled{
		ownership: ownership{owner: rec.HandledOwner, activation: rec.HandledActivation},
		seqs:      make(map[state.AssignmentKey]state.Seq, len(rec.HandledSeqs)),
	}
	for k, seq := range rec.HandledSeqs {
		key, ok := state.ParseAssignmentKey(k)
		if !ok {
			return nil, fmt.Errorf("invalid assignment key: %q", k)
		}
		m.handled.seqs[key] = seq
	}
	return m, nil
}

// Decide records one observation made at now and returns what to do about it,
// and when to call it again with nothing observed: the earliest deadline it
// tracks, zero when there is none. After the observation, a due claim is made,
// the job in flight moves on, and once idle the latest state is reconciled.
func (m *Decider) Decide(now time.Time, o Observation) (ds []Decision, wake time.Time) {
	switch {
	case o.State != nil:
		ds = append(ds, m.handleState(o.State)...)
	case o.Attach:
		m.handleAttach(now)
	case o.Detach:
		m.handleDetach()
	case o.Ran != nil:
		ds = append(ds, m.handleRan(o.Ran)...)
	case o.GaveAway != nil:
		ds = append(ds, m.handleGaveAway(now, o.GaveAway)...)
	}

	m.advanceTime(now, &ds)
	return ds, m.wakeAt(now)
}

// Disconnected clears the cached server snapshot when the watcher loses its
// session or a new guards-up generation starts, so stale pre-disconnect state
// is neither reconciled nor trusted to skip a claim hold.
func (m *Decider) Disconnected() {
	m.latest = nil
}

// handleState processes a State observation, adopting the server's baseline on
// a fresh install (when no agent.json existed) and clearing any pending claim
// hold once the server shows this host as the owner.
func (m *Decider) handleState(s *state.ServerState) []Decision {
	selfClaimed := !m.lastClaim.IsZero()
	if s.Owner == m.cfg.ID {
		m.lastClaim = time.Time{}
	}
	m.latest = s
	if m.handled != nil {
		return nil
	}
	var own ownership
	var logMsg string
	if selfClaimed && s.Owner == m.cfg.ID {
		// This host already emitted a claim before seeing the first state,
		// so the server's current ownership may be the result of that
		// startup self-claim; leave ownership unhandled so -A still runs.
		logMsg = fmt.Sprintf("adopted %d assignments from server; reconciling startup self-claim (owner %q, activation %d)",
			len(s.Assignments), s.Owner, s.Activation)
	} else {
		own = ownership{owner: s.Owner, activation: s.Activation}
		logMsg = fmt.Sprintf("adopted owner %q, activation %d and %d assignments from server; nothing runs on first reconcile",
			s.Owner, s.Activation, len(s.Assignments))
	}
	m.handled = &handled{
		ownership: own,
		seqs:      make(map[state.AssignmentKey]state.Seq, len(s.Assignments)),
	}
	for _, a := range s.Assignments {
		m.handled.seqs[a.Key()] = a.Seq
	}
	return []Decision{{
		Save: m.handled.agentState(),
		Log:  logMsg,
	}}
}

// handleAttach processes a receiver attach edge: the claim waits Settle after
// the last one, so a flapping receiver claims once it is stable.
func (m *Decider) handleAttach(now time.Time) {
	m.pendingAttach = now
}

// handleDetach records that no watched trigger device is present, cancelling
// any unsettled attach.
func (m *Decider) handleDetach() {
	m.pendingAttach = time.Time{}
}

// claimAt is when to claim the ownership: Settle after a pending attach; zero
// when none is pending.
func (m *Decider) claimAt() time.Time {
	if m.pendingAttach.IsZero() {
		return time.Time{}
	}
	return m.pendingAttach.Add(m.cfg.Settle)
}

// holdUntil reports until when giving assignments away is held back because this
// host is claiming ownership: while an attach is settling, or for claimHold
// after a claim until the server shows this host as the owner.
func (m *Decider) holdUntil(now time.Time) time.Time {
	if c := m.claimAt(); !c.IsZero() {
		return c.Add(claimHold)
	}
	if !m.lastClaim.IsZero() {
		if until := m.lastClaim.Add(claimHold); now.Before(until) {
			return until
		}
	}
	return time.Time{}
}

// handleRan records the results of the commands in flight. A result is
// accepted only while an issued command batch is outstanding; a late result is
// logged and ignored so it cannot be mistaken for a retry's outcome.
func (m *Decider) handleRan(d *CommandsRun) []Decision {
	if m.job == nil || !m.job.reportRun(d.Results) {
		return []Decision{{Log: "ignoring a late command result"}}
	}
	return nil
}

// handleGaveAway records the result of one assignment give-away in flight. A
// result is accepted only while that assignment's issue is outstanding; a late
// result is logged and ignored.
func (m *Decider) handleGaveAway(now time.Time, d *AssignmentGivenAway) []Decision {
	if m.job == nil || !m.job.reportGiveAway(now, d.Key, d.Err) {
		return []Decision{{Log: "ignoring a late give-away result"}}
	}
	return nil
}

// reconcile picks the job a state calls for while idle (or nil when none is
// needed), in strict priority order:
//  1. Activation edge (ownership came to this host, or its activation bumped).
//  2. Deactivation edge (ownership moved away from this host to another non-empty owner).
//  3. Server reset (empty owner, activation 0, no assignments: clear recorded state without running -D).
//  4. Pending assignments for other hosts that pass every give-away gate.
//
// Reconciling the same state again is a no-op once its job settles because
// every job records what it handled.
func (m *Decider) reconcile(now time.Time, s *state.ServerState) (*job, []Decision) {
	me := m.cfg.ID
	last := m.handled.ownership
	switch {
	case s.Owner == me && (last.owner != me || s.Activation != last.activation):
		// Ownership came to this host, or was re-activated: run the activation
		// commands. Not a one-way door, so the rate limiter does not hold it
		// back.
		return ownershipChangeJob(s, m.cfg.OnActivation, true), []Decision{{
			Log: fmt.Sprintf("activating %q: ownership came to me (activation %d)", me, s.Activation)}}
	case s.Owner != me && s.Owner != "" && last.owner == me:
		return ownershipChangeJob(s, m.cfg.OnDeactivation, false), []Decision{{
			Log: fmt.Sprintf("deactivating: ownership went to %q", s.Owner)}}
	case s.Owner == "" && s.Activation == 0 && len(s.Assignments) == 0 && (last != (ownership{}) || len(m.handled.seqs) > 0):
		// Server state was wiped or reset: clear recorded ownership and seqs
		// without running -D so a subsequent claim by this host at activation
		// 1 still runs -A and new takes reusing low seq numbers are not skipped.
		return &job{record: record{ownership: &ownership{}, clearSeqs: true}}, []Decision{{
			Log: "server has no owner; clearing recorded state without deactivating"}}
	}
	ps := pendingAssignments(now, s, me, *m.handled, &m.limiter, m.holdUntil(now))
	return giveAwayJob(ps), m.explain(ps)
}

// ownershipChangeJob is the job an ownership change runs: the -A or -D
// commands argvs, then the record of the ownership s shows — a restart before
// it runs them again. With no command on that side, the record is the whole
// job.
func ownershipChangeJob(s *state.ServerState, argvs [][]string, activating bool) *job {
	flag := "-D "
	if activating {
		flag = "-A "
	}
	j := &job{record: record{ownership: &ownership{owner: s.Owner, activation: s.Activation}}}
	for _, argv := range argvs {
		c := command(argv, activating, s.Activation)
		j.commands = append(j.commands, &commandTask{taskHeader: taskHeader{name: flag + c.String()}, cmd: c})
	}
	return j
}

// verdict is what host me does now with an assignment it has not handled.
type verdict int

const (
	giveNow          verdict = iota
	alreadyArrived           // on its assignee already: recorded, not given away
	assigneeNotOwner         // waits for its assignee to be the owner
	assigneeNotLive          // waits for its assignee to be live
	claimPending             // waits for this host's pending claim to settle
	rateLimited              // waits for the rate limiter to let it go
)

// pendingAssignment is an assignment host me has not handled, and what it does
// with it now.
type pendingAssignment struct {
	assignment state.Assignment
	verdict    verdict
	reason     string    // not giveNow: why, as logged
	until      time.Time // rateLimited or claimPending: when the hold lets it go
}

// pendingAssignments assesses every assignment in s belonging to another host
// whose seq host me has not yet handled. Giving a screen away is a one-way
// door (DDC stops answering once the monitor leaves this host's input), so
// this is the single place where all give-away authorization gates and the
// rate limiter are applied:
//  1. Already arrived on the assignee -> record as handled without writing.
//  2. Assignee must be the current owner -> fences stale takes after a flip.
//  3. Assignee must be live -> avoids switching toward an unreachable host.
//  4. No local claim pending -> holds give-aways while our own claim settles.
//  5. Per-name cooldown and global breaker -> stops repeated write loops.
func pendingAssignments(now time.Time, s *state.ServerState, me string, h handled, l *rateLimiter, holdUntil time.Time) []pendingAssignment {
	var ps []pendingAssignment
	for _, a := range s.Assignments {
		key := a.Key()
		if a.Assignee == me || h.has(key, a.Seq) {
			continue
		}
		p := pendingAssignment{assignment: a}
		switch {
		case a.Arrived:
			p.verdict = alreadyArrived
			p.reason = fmt.Sprintf("not giving away %s: already arrived on %q", key, a.Assignee)
		case a.Assignee != s.Owner:
			p.verdict = assigneeNotOwner
			p.reason = fmt.Sprintf("not giving away %s: assignee %q is not the owner (%q); it stays pending", key, a.Assignee, s.Owner)
		case !s.Live[a.Assignee]:
			p.verdict = assigneeNotLive
			p.reason = fmt.Sprintf("not giving away %s: assignee %q is not live; it stays pending", key, a.Assignee)
		case !holdUntil.IsZero():
			p.verdict, p.until = claimPending, holdUntil
			p.reason = fmt.Sprintf("deferring %s: claim pending until %v", key, holdUntil)
		default:
			if until, why := l.limitedUntil(now, key); !until.IsZero() {
				p.verdict, p.until = rateLimited, until
				p.reason = fmt.Sprintf("deferring %s: %s", key, why)
			}
		}
		ps = append(ps, p)
	}
	return ps
}

// giveAwayJob is the job of the pending assignments ps: giving away those to
// give now, then recording their seqs along with those already arrived on
// their assignee; nil when nothing is to give away or record.
func giveAwayJob(ps []pendingAssignment) *job {
	j := &job{record: record{seqs: make(map[state.AssignmentKey]state.Seq)}}
	for _, p := range ps {
		key := p.assignment.Key()
		switch p.verdict {
		case giveNow:
			j.assignments = append(j.assignments, &assignmentTask{taskHeader: taskHeader{name: key.String()}, assignment: p.assignment})
			j.record.seqs[key] = p.assignment.Seq
		case alreadyArrived:
			j.record.seqs[key] = p.assignment.Seq
		}
	}
	if len(j.record.seqs) == 0 {
		return nil
	}
	return j
}

// limitLifts is when the rate limiter or a pending claim first lets one of the
// pending assignments ps go; zero when it holds none back.
func limitLifts(ps []pendingAssignment) time.Time {
	var first time.Time
	for _, p := range ps {
		if (p.verdict == rateLimited || p.verdict == claimPending) && (first.IsZero() || p.until.Before(first)) {
			first = p.until
		}
	}
	return first
}

// explain logs why each pending assignment of ps is held back, each reason
// once: it is logged again only after it changed, and forgotten once the
// assignment is given away or handled.
func (m *Decider) explain(ps []pendingAssignment) []Decision {
	var ds []Decision
	held := make(map[state.AssignmentKey]bool, len(ps))
	for _, p := range ps {
		if p.verdict == giveNow {
			continue
		}
		key := p.assignment.Key()
		held[key] = true
		if m.reasons[key] != p.reason {
			m.reasons[key] = p.reason
			ds = append(ds, Decision{Log: p.reason})
		}
	}
	for key := range m.reasons {
		if !held[key] {
			delete(m.reasons, key)
		}
	}
	return ds
}

// maxAttempts is how many times a task may be issued: once, then the retries.
func (m *Decider) maxAttempts() int { return 1 + m.cfg.SwitchRetries }

// advanceTime moves the decider on to now: a due claim first, then the job in
// flight, then — once idle — the latest state reconciled. It loops because
// ending a job calls for the next job.
func (m *Decider) advanceTime(now time.Time, ds *[]Decision) {
	for {
		c := m.claimAt()
		switch {
		case !c.IsZero() && !c.After(now):
			m.pendingAttach = time.Time{}
			if m.latest == nil || m.latest.Owner != m.cfg.ID {
				m.lastClaim = now
			}
			*ds = append(*ds, Decision{Claim: m.cfg.ID, Log: fmt.Sprintf("claim %q", m.cfg.ID)})
		case m.job != nil:
			m.advanceJob(now, ds)
			if m.job != nil {
				return
			}
		case m.latest != nil:
			j, more := m.reconcile(now, m.latest)
			*ds = append(*ds, more...)
			if j == nil {
				return
			}
			m.job = j
		default:
			return
		}
	}
}

// advanceJob moves the job in flight on at now: it brings it up to date with
// the latest state, expires closed arrival windows, and issues any tasks due.
// Once every task is settled, the job is over: what it handled is recorded and
// saved, the names it tried to move count toward the rate limit, what failed
// is logged and, when this host was the previous assignee, notified.
func (m *Decider) advanceJob(now time.Time, ds *[]Decision) {
	m.job.applyState(m.latest, m.cfg.ID)
	m.job.expire(now, m.cfg.ArrivalWindow)
	if !m.job.settled(m.maxAttempts()) {
		if d, ok := m.job.issue(now, m.maxAttempts(), m.cfg.RetrySpacing, m.holdUntil(now)); ok {
			*ds = append(*ds, d)
		}
		return
	}
	m.handled.add(m.job.record)
	for key := range m.job.tried() {
		m.limiter.count(now, key)
	}
	*ds = append(*ds, m.job.failureLogs()...)
	d := Decision{Save: m.handled.agentState(), Log: "recording " + m.job.record.String()}
	if names := m.job.notifyFor(m.cfg.ID); len(names) > 0 {
		d.Notify = true
		d.Log += "; notifying: I was the previous assignee of " + strings.Join(names, ", ")
	}
	*ds = append(*ds, d)
	m.job = nil
}

// wakeAt returns the earliest future deadline the decider is tracking: the
// claim, then the job's deadlines, or the rate limiter when idle.
func (m *Decider) wakeAt(now time.Time) time.Time {
	candidates := []time.Time{m.claimAt()}
	switch {
	case m.job != nil:
		candidates = append(candidates, m.job.deadlines(m.maxAttempts(), m.cfg.RetrySpacing, m.cfg.ArrivalWindow, m.holdUntil(now))...)
	case m.latest != nil:
		candidates = append(candidates, limitLifts(pendingAssignments(now, m.latest, m.cfg.ID, *m.handled, &m.limiter, m.holdUntil(now))))
	}
	var wake time.Time
	for _, c := range candidates {
		if c.IsZero() || !c.After(now) {
			continue
		}
		if wake.IsZero() || c.Before(wake) {
			wake = c
		}
	}
	return wake
}
