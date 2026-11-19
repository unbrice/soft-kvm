// SPDX-FileCopyrightText: 2026 Brice Arnould
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// decider_test.go: table-driven tests of the pure decision state machine.

package model

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/unbrice/soft-kvm/state"
)

func testConfig(id string) DeciderConfig {
	return DeciderConfig{
		ID:             id,
		OnActivation:   [][]string{{TakeScreen}},
		OnDeactivation: [][]string{{"down"}},
		Settle:         2 * time.Second,
		SwitchRetries:  3,
		RetrySpacing:   1 * time.Second,
		ArrivalWindow:  10 * time.Second,
		Cooldown:       5 * time.Second,
		BreakerWindow:  30 * time.Second,
		BreakerMax:     3,
		BreakerPause:   60 * time.Second,
	}
}

var t0 = time.Unix(1000, 0)

func at(sec int) time.Time { return t0.Add(time.Duration(sec) * time.Second) }

// Assignment keys used throughout.
var (
	lgKey    = state.AssignmentKey{Kind: state.KindScreen, Name: "LG"}
	mouseKey = state.AssignmentKey{Kind: state.KindHID, Name: "mouse"}
)

func screenAssignment(name, assignee, prev string, seq state.Seq) state.Assignment {
	return state.Assignment{Kind: state.KindScreen, Name: name, Assignee: assignee, Prev: prev, Seq: seq, Input: "F4:50=D1"}
}

func hidAssignment(name, assignee, prev string, seq state.Seq, arrived bool) state.Assignment {
	return state.Assignment{Kind: state.KindHID, Name: name, Assignee: assignee, Prev: prev, Seq: seq, Channel: 2, Arrived: arrived}
}

// mk builds a state with every host live.
func mk(owner string, activation int64, assignments ...state.Assignment) *state.ServerState {
	return &state.ServerState{
		Owner:       owner,
		Activation:  activation,
		Epoch:       activation + int64(len(assignments)),
		Live:        map[string]bool{"linux": true, "mac": true},
		Assignments: assignments,
	}
}

func notLive(s *state.ServerState, id string) *state.ServerState {
	s.Live = map[string]bool{"linux": true, "mac": true}
	s.Live[id] = false
	return s
}

// agentAt is the record of an agent that follows owner at activation, having
// handled the given assignments.
func agentAt(owner string, activation int64, seen map[state.AssignmentKey]state.Seq) state.AgentState {
	rec := state.AgentState{HandledOwner: owner, HandledActivation: activation, HandledSeqs: map[string]state.Seq{}}
	for k, seq := range seen {
		rec.HandledSeqs[k.String()] = seq
	}
	return rec
}

func newDecider(t *testing.T, id string, rec state.AgentState) *Decider {
	t.Helper()
	return mustDecider(t, testConfig(id), &rec)
}

// mustDecider is NewDecider that fails the test on error.
func mustDecider(t *testing.T, cfg DeciderConfig, rec *state.AgentState) *Decider {
	t.Helper()
	m, err := NewDecider(cfg, rec)
	if err != nil {
		t.Fatalf("NewDecider: %v", err)
	}
	return m
}

// outcome is what one Decide returns.
type outcome struct {
	d    []Decision
	wake time.Time
}

// decide is Decide, as the tests read it.
func (m *Decider) decide(now time.Time, o Observation) outcome {
	ds, wake := m.Decide(now, o)
	return outcome{ds, wake}
}

// sum renders the decisions that do something as short strings, then the wake
// as "wake:N" when there is one, so a test reads as the sequence it expects.
// Log-only decisions are left out; logs() returns them.
func sum(o outcome) []string {
	var out []string
	for _, d := range o.d {
		var parts []string
		if d.Claim != "" {
			parts = append(parts, "claim:"+d.Claim)
		}
		if len(d.Run) > 0 {
			names := make([]string, len(d.Run))
			for i, c := range d.Run {
				names[i] = c.String()
				switch {
				case c.TakeScreen != 0:
					names[i] += fmt.Sprintf("@%d", c.TakeScreen)
				case c.TakeHID != 0:
					names[i] += fmt.Sprintf("@%d", c.TakeHID)
				}
			}
			parts = append(parts, "run:"+strings.Join(names, ","))
		}
		if len(d.GiveAway) > 0 {
			names := make([]string, len(d.GiveAway))
			for i, h := range d.GiveAway {
				names[i] = h.Key().String()
			}
			parts = append(parts, "give:"+strings.Join(names, ","))
		}
		if d.Notify {
			parts = append(parts, "notify")
		}
		if d.Save != nil {
			parts = append(parts, "save")
		}
		if len(parts) > 0 {
			out = append(out, strings.Join(parts, "+"))
		}
	}
	if !o.wake.IsZero() {
		out = append(out, fmt.Sprintf("wake:%d", int(o.wake.Sub(t0)/time.Second)))
	}
	return out
}

func logs(o outcome) string {
	var out []string
	for _, d := range o.d {
		if d.Log != "" {
			out = append(out, d.Log)
		}
	}
	return strings.Join(out, "\n")
}

func want(t *testing.T, ds outcome, w ...string) {
	t.Helper()
	if got := sum(ds); !slices.Equal(got, w) {
		t.Fatalf("decisions = %q, want %q\nlogs:\n%s", got, w, logs(ds))
	}
}

func wantLog(t *testing.T, ds outcome, substr string) {
	t.Helper()
	if !strings.Contains(logs(ds), substr) {
		t.Fatalf("logs %q lack %q", logs(ds), substr)
	}
}

func saved(t *testing.T, ds outcome) *state.AgentState {
	t.Helper()
	var rec *state.AgentState
	for _, d := range ds.d {
		if d.Save != nil {
			rec = d.Save
		}
	}
	if rec == nil {
		t.Fatalf("no Save in %+v", ds)
	}
	return rec
}

// coolUntil makes key's cooldown end at t: its last attempt was Cooldown
// before.
func coolUntil(m *Decider, key state.AssignmentKey, t time.Time) {
	m.limiter.recent[key] = []time.Time{t.Add(-m.cfg.Cooldown)}
}

// pauseUntil makes the breaker's pause end at t: it tripped BreakerPause
// before.
func pauseUntil(m *Decider, t time.Time) {
	m.limiter.trippedAt = t.Add(-m.cfg.BreakerPause)
}

var (
	attach = Observation{Attach: true}
	detach = Observation{Detach: true}
	tick   = Observation{}
)

func state_(s *state.ServerState) Observation { return Observation{State: s} }

// ran is the result of a run of commands, one error per command.
func ran(results ...error) Observation { return Observation{Ran: &CommandsRun{Results: results}} }

func gave(key state.AssignmentKey, err error) Observation {
	return Observation{GaveAway: &AssignmentGivenAway{Key: key, Err: err}}
}

var errWrite = errors.New("ddcutil: no i2c-dev")

func TestFirstReconcileAdopts(t *testing.T) {
	m := mustDecider(t, testConfig("linux"), nil)
	s := mk("mac", 4, screenAssignment("LG", "mac", "linux", 3), hidAssignment("mouse", "mac", "linux", 4, false))

	ds := m.decide(at(0), state_(s))
	want(t, ds, "save")
	rec := saved(t, ds)
	if rec.HandledOwner != "mac" || rec.HandledActivation != 4 ||
		rec.HandledSeqs["screen/LG"] != 3 || rec.HandledSeqs["hid/mouse"] != 4 {
		t.Fatalf("adopted record = %+v", rec)
	}

	// The adopted state is the baseline: the same state runs nothing.
	want(t, m.decide(at(1), state_(s)))

	// A name the agent meets after the first reconcile is new, and so is a
	// new take of a name it adopted.
	dell := state.AssignmentKey{Kind: state.KindScreen, Name: "DELL"}
	next := mk("mac", 4, screenAssignment("DELL", "mac", "", 5), screenAssignment("LG", "mac", "linux", 3), hidAssignment("mouse", "mac", "linux", 4, false))
	want(t, m.decide(at(2), state_(next)), "give:screen/DELL")
	want(t, m.decide(at(3), gave(dell, nil)), "save")
	next = mk("mac", 4, screenAssignment("DELL", "mac", "", 5), screenAssignment("LG", "mac", "linux", 6), hidAssignment("mouse", "mac", "linux", 4, false))
	want(t, m.decide(at(10), state_(next)), "give:screen/LG")

	t.Run("startup self-claim before first state runs -A and keeps hold until owner flips", func(t *testing.T) {
		// First state already shows our startup claim won: adopt assignments, still run -A.
		m := mustDecider(t, testConfig("linux"), nil)
		want(t, m.decide(at(0), attach), "wake:2")
		want(t, m.decide(at(2), tick), "claim:linux")
		want(t, m.decide(at(3), state_(mk("linux", 1, screenAssignment("LG", "mac", "", 5)))), "save", "run:take-screen@1")
		ds := m.decide(at(4), ran(nil))
		want(t, ds, "save")
		if rec := saved(t, ds); rec.HandledOwner != "linux" || rec.HandledActivation != 1 || rec.HandledSeqs["screen/LG"] != 5 {
			t.Fatalf("record = %+v", rec)
		}

		// First state still shows mac owning: adopt baseline without clearing claim hold.
		m = mustDecider(t, testConfig("linux"), nil)
		want(t, m.decide(at(0), attach), "wake:2")
		want(t, m.decide(at(2), tick), "claim:linux")
		want(t, m.decide(at(3), state_(mk("mac", 4, screenAssignment("LG", "mac", "linux", 5)))), "save")
		want(t, m.decide(at(4), state_(mk("mac", 4, screenAssignment("LG", "mac", "linux", 5), hidAssignment("mouse", "mac", "linux", 6, false)))), "wake:32")
		want(t, m.decide(at(5), state_(mk("linux", 5))), "run:take-screen@5")
	})
}

// A restarted agent builds its decider from agent.json: what it handled stays
// handled, and corrupt keys are rejected.
func TestRecordSurvivesARestart(t *testing.T) {
	m := newDecider(t, "linux", agentAt("mac", 2, nil))
	s := mk("mac", 2, screenAssignment("LG", "mac", "linux", 3))
	want(t, m.decide(at(0), state_(s)), "give:screen/LG")
	ds := m.decide(at(1), gave(lgKey, nil))
	want(t, ds, "save")

	again := mustDecider(t, testConfig("linux"), saved(t, ds))
	want(t, again.decide(at(100), state_(s)))

	if _, err := NewDecider(testConfig("linux"), &state.AgentState{HandledSeqs: map[string]state.Seq{"invalid": 1}}); err == nil {
		t.Fatal("NewDecider accepted invalid assignment key")
	}
}

func TestActivation(t *testing.T) {
	t.Run("ownership comes here: run, then save the record", func(t *testing.T) {
		m := newDecider(t, "linux", agentAt("mac", 1, nil))
		want(t, m.decide(at(0), state_(mk("linux", 2))), "run:take-screen@2")
		ds := m.decide(at(2), ran(nil))
		want(t, ds, "save")
		if rec := saved(t, ds); rec.HandledOwner != "linux" || rec.HandledActivation != 2 {
			t.Fatalf("record = %+v", rec)
		}
		// Nothing more for the same transition.
		want(t, m.decide(at(3), state_(mk("linux", 2))))
	})

	t.Run("a re-activation of the owner runs the commands again", func(t *testing.T) {
		m := newDecider(t, "linux", agentAt("linux", 2, nil))
		want(t, m.decide(at(0), state_(mk("linux", 2))))
		want(t, m.decide(at(1), state_(mk("linux", 3))), "run:take-screen@3")
		ds := m.decide(at(2), ran(nil))
		if rec := saved(t, ds); rec.HandledActivation != 3 {
			t.Fatalf("record = %+v", rec)
		}
		want(t, m.decide(at(3), state_(mk("linux", 3))))
	})

	t.Run("an agent that never activated runs on an owner it already was", func(t *testing.T) {
		m := newDecider(t, "linux", agentAt("", 0, nil))
		want(t, m.decide(at(0), state_(mk("linux", 1))), "run:take-screen@1")
	})

	t.Run("a failure retries only after the spacing, then is saved without a notification", func(t *testing.T) {
		m := newDecider(t, "linux", agentAt("mac", 1, nil))
		m.decide(at(0), state_(mk("linux", 2)))

		// Fast failure: the retry waits for 1 s after the previous start.
		want(t, m.decide(at(0), ran(errors.New("exit 1"))), "wake:1")
		want(t, m.decide(at(1), tick), "run:take-screen@2")
		// A slow failure retries at once.
		want(t, m.decide(at(5), ran(errors.New("exit 1"))), "run:take-screen@2")
		want(t, m.decide(at(9), ran(errors.New("exit 1"))), "run:take-screen@2")

		// 1 + 3 retries are spent: the failure is logged, never notified, and
		// the record moves on so the same transition does not run again.
		ds := m.decide(at(12), ran(errors.New("exit 1")))
		want(t, ds, "save")
		wantLog(t, ds, "failed")
		if rec := saved(t, ds); rec.HandledOwner != "linux" || rec.HandledActivation != 2 {
			t.Fatalf("record = %+v", rec)
		}
		want(t, m.decide(at(13), state_(mk("linux", 2))))
	})

	t.Run("never waits behind the cooldown or the breaker", func(t *testing.T) {
		m := newDecider(t, "linux", agentAt("mac", 1, nil))
		coolUntil(m, lgKey, at(100))
		pauseUntil(m, at(100))
		want(t, m.decide(at(0), state_(mk("linux", 2))), "run:take-screen@2")
	})

	t.Run("a flip away during activation deactivates when it returns", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			err  error
		}{
			{"succeeded", nil},
			{"failed with 409", errors.New("409")},
		} {
			t.Run(tc.name, func(t *testing.T) {
				m := newDecider(t, "linux", agentAt("mac", 1, nil))
				m.decide(at(0), state_(mk("linux", 2)))
				// Stashed: the activation is still running.
				want(t, m.decide(at(1), state_(mk("mac", 3))))
				ds := m.decide(at(2), ran(tc.err))
				want(t, ds, "save", "run:down")
				if rec := saved(t, ds); rec.HandledOwner != "linux" {
					t.Fatalf("record = %+v", rec)
				}
			})
		}
	})
}

func TestDeactivation(t *testing.T) {
	t.Run("ownership goes away: run, then save the new owner", func(t *testing.T) {
		m := newDecider(t, "linux", agentAt("linux", 1, nil))
		want(t, m.decide(at(0), state_(mk("mac", 2))), "run:down")
		ds := m.decide(at(2), ran(nil))
		want(t, ds, "save")
		if rec := saved(t, ds); rec.HandledOwner != "mac" {
			t.Fatalf("record = %+v", rec)
		}
		want(t, m.decide(at(3), state_(mk("mac", 2))))
	})

	t.Run("no liveness gate", func(t *testing.T) {
		m := newDecider(t, "linux", agentAt("linux", 1, nil))
		want(t, m.decide(at(0), state_(notLive(mk("mac", 2), "mac"))), "run:down")
	})

	t.Run("no cooldown and no breaker", func(t *testing.T) {
		m := newDecider(t, "linux", agentAt("linux", 1, nil))
		coolUntil(m, lgKey, at(100))
		pauseUntil(m, at(100))
		want(t, m.decide(at(0), state_(mk("mac", 2))), "run:down")
	})

	t.Run("an empty owner deactivates nothing and clears handled ownership and seqs", func(t *testing.T) {
		m := newDecider(t, "linux", agentAt("linux", 1, map[state.AssignmentKey]state.Seq{lgKey: 2}))
		ds := m.decide(at(0), state_(mk("", 0)))
		want(t, ds, "save")
		if rec := saved(t, ds); rec.HandledOwner != "" || rec.HandledActivation != 0 || len(rec.HandledSeqs) != 0 {
			t.Fatalf("record = %+v, want cleared ownership and seqs", rec)
		}
		want(t, m.decide(at(1), state_(mk("", 0))))
		// A subsequent take from another host reusing seq 2 after the server
		// reset is not mistaken for the pre-wipe seq.
		want(t, m.decide(at(2), state_(mk("mac", 1, screenAssignment("LG", "mac", "linux", 2)))), "give:screen/LG")
		want(t, m.decide(at(3), gave(lgKey, nil)), "save")
		// And claiming as linux at activation 1 still runs -A.
		want(t, m.decide(at(4), state_(mk("", 0))), "save")
		want(t, m.decide(at(5), state_(mk("linux", 1))), "run:take-screen@1")
	})

	t.Run("a host that was not the owner has nothing to deactivate", func(t *testing.T) {
		m := newDecider(t, "linux", agentAt("mac", 1, nil))
		want(t, m.decide(at(0), state_(mk("third", 2))))
	})

	t.Run("a third host as owner deactivates the previous one", func(t *testing.T) {
		m := newDecider(t, "linux", agentAt("linux", 1, nil))
		want(t, m.decide(at(0), state_(mk("third", 2))), "run:down")
	})

	t.Run("failure retries, is logged, never notified, and the record moves on", func(t *testing.T) {
		m := newDecider(t, "linux", agentAt("linux", 1, nil))
		m.decide(at(0), state_(mk("mac", 2)))
		want(t, m.decide(at(0), ran(errors.New("x"))), "wake:1")
		want(t, m.decide(at(1), tick), "run:down")
		want(t, m.decide(at(3), ran(errors.New("x"))), "run:down")
		want(t, m.decide(at(5), ran(errors.New("x"))), "run:down")
		ds := m.decide(at(7), ran(errors.New("x")))
		want(t, ds, "save")
		wantLog(t, ds, "failed")
	})

	t.Run("a flip back during deactivation activates when it returns", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			err  error
		}{
			{"succeeded", nil},
			{"failed", errors.New("x")},
		} {
			t.Run(tc.name, func(t *testing.T) {
				m := newDecider(t, "linux", agentAt("linux", 1, nil))
				m.decide(at(0), state_(mk("mac", 2)))
				want(t, m.decide(at(1), state_(mk("linux", 3))))
				want(t, m.decide(at(2), ran(tc.err)), "save", "run:take-screen@3")
			})
		}
	})
}

// Each -A or -D command is a task of its own, all issued together and run in
// parallel: a retry re-runs only the commands that failed, and an ownership
// flip drops any pending retries.
func TestCommands(t *testing.T) {
	threeCmds := func(t *testing.T, id string, rec state.AgentState) *Decider {
		t.Helper()
		cfg := testConfig(id)
		cfg.OnActivation = [][]string{{"a"}, {"b"}, {"c"}}
		return mustDecider(t, cfg, &rec)
	}

	t.Run("a retry re-runs only the commands that failed", func(t *testing.T) {
		m := threeCmds(t, "linux", agentAt("mac", 1, nil))
		want(t, m.decide(at(0), state_(mk("linux", 2))), "run:a,b,c")
		want(t, m.decide(at(0), ran(errors.New("x"), nil, errors.New("y"))), "wake:1")
		want(t, m.decide(at(1), tick), "run:a,c")
		ds := m.decide(at(2), ran(nil, nil))
		want(t, ds, "save")
		if rec := saved(t, ds); rec.HandledOwner != "linux" || rec.HandledActivation != 2 {
			t.Fatalf("record = %+v", rec)
		}
	})

	t.Run("a command with no result counts as failed", func(t *testing.T) {
		m := threeCmds(t, "linux", agentAt("mac", 1, nil))
		m.decide(at(0), state_(mk("linux", 2)))
		want(t, m.decide(at(5), ran(nil)), "run:b,c")
	})

	t.Run("a flip drops the retries; what succeeded is done", func(t *testing.T) {
		m := threeCmds(t, "linux", agentAt("mac", 1, nil))
		m.decide(at(0), state_(mk("linux", 2)))
		want(t, m.decide(at(1), state_(mk("mac", 3))))
		ds := m.decide(at(2), ran(nil, errors.New("x"), nil))
		want(t, ds, "save", "run:down")
		wantLog(t, ds, "-A b dropped")
		if strings.Contains(logs(ds), "-A a dropped") {
			t.Fatalf("logs %q drop a command that ran", logs(ds))
		}
	})

	t.Run("a command still failing is logged by name, and the record moves on", func(t *testing.T) {
		m := threeCmds(t, "linux", agentAt("mac", 1, nil))
		m.decide(at(0), state_(mk("linux", 2)))
		fail := ran(nil, errors.New("exit 1"), nil)
		var ds outcome
		for i := range 4 {
			ds = m.decide(at(1+i), fail)
			fail = ran(errors.New("exit 1"))
		}
		want(t, ds, "save")
		wantLog(t, ds, "-A b failed")
		if rec := saved(t, ds); rec.HandledOwner != "linux" || rec.HandledActivation != 2 {
			t.Fatalf("record = %+v", rec)
		}
	})

	t.Run("a side with no commands records the change at once and goes on", func(t *testing.T) {
		cfg := testConfig("linux")
		cfg.OnDeactivation = nil
		rec := agentAt("linux", 1, nil)
		m := mustDecider(t, cfg, &rec)
		ds := m.decide(at(0), state_(mk("mac", 2, screenAssignment("LG", "mac", "linux", 3))))
		want(t, ds, "save", "give:screen/LG")
		if rec := saved(t, ds); rec.HandledOwner != "mac" {
			t.Fatalf("record = %+v", rec)
		}
	})
}

func TestGiveAwayGates(t *testing.T) {
	// Exhaustively test every combination of the give-away gates on a pending
	// assignment: already handled, already arrived, assignee liveness, per-name
	// cooldown, global breaker, and self-assignment.
	for _, seenSame := range []bool{false, true} {
		for _, arrived := range []bool{false, true} {
			for _, assigneeLive := range []bool{true, false} {
				for _, cooling := range []bool{false, true} {
					for _, breaker := range []bool{false, true} {
						for _, assigneeIsMe := range []bool{false, true} {
							name := fmt.Sprintf("seen=%v arrived=%v live=%v cooling=%v breaker=%v mine=%v",
								seenSame, arrived, assigneeLive, cooling, breaker, assigneeIsMe)
							t.Run(name, func(t *testing.T) {
								seenSeq := state.Seq(6)
								if seenSame {
									seenSeq = 7
								}
								m := newDecider(t, "linux", agentAt("mac", 2, map[state.AssignmentKey]state.Seq{mouseKey: seenSeq}))
								assignee := "mac"
								if assigneeIsMe {
									assignee = "linux"
								}
								s := mk("mac", 2, hidAssignment("mouse", assignee, "linux", 7, arrived))
								s.Live["mac"] = assigneeLive
								if cooling {
									coolUntil(m, mouseKey, at(3))
								}
								if breaker {
									pauseUntil(m, at(30))
								}
								ds := m.decide(at(0), state_(s))

								switch {
								case assigneeIsMe, seenSame:
									want(t, ds)
									if logs(ds) != "" {
										t.Fatalf("unexpected logs %q", logs(ds))
									}
								case arrived:
									want(t, ds, "save")
									if saved(t, ds).HandledSeqs["hid/mouse"] != 7 {
										t.Fatal("an arrived assignment is not marked seen")
									}
								case !assigneeLive:
									want(t, ds)
									wantLog(t, ds, "not live")
								case breaker:
									want(t, ds, "wake:30")
								case cooling:
									want(t, ds, "wake:3")
								default:
									want(t, ds, "give:hid/mouse")
								}
							})
						}
					}
				}
			}
		}
	}
}

// A reason for holding an assignment back is logged once, however often the
// decider reconciles while idle, and again only once it changed.
func TestHoldBackReasonsLogOnce(t *testing.T) {
	m := newDecider(t, "linux", agentAt("mac", 2, nil))
	s := notLive(mk("mac", 2, screenAssignment("LG", "mac", "linux", 3)), "mac")
	ds := m.decide(at(0), state_(s))
	want(t, ds)
	wantLog(t, ds, "is not live")
	// An attach and its claim reconcile again: nothing new to say.
	for _, ds := range []outcome{m.decide(at(1), attach), m.decide(at(3), tick)} {
		if strings.Contains(logs(ds), "not live") {
			t.Fatalf("logs %q repeat the reason", logs(ds))
		}
	}
	// The assignee comes back once the unfulfilled claim hold expires: LG is
	// given away, and the reason forgotten.
	want(t, m.decide(at(34), state_(mk("mac", 2, screenAssignment("LG", "mac", "linux", 3)))), "give:screen/LG")
	m.decide(at(35), gave(lgKey, nil))
	// A newer take to a host that is not live is a new reason.
	wantLog(t, m.decide(at(36), state_(notLive(mk("mac", 2, screenAssignment("LG", "mac", "linux", 4)), "mac"))), "is not live")
}

func TestGiveAway(t *testing.T) {
	t.Run("a live assignee's new assignment is given away and handled once", func(t *testing.T) {
		m := newDecider(t, "linux", agentAt("mac", 2, nil))
		s := mk("mac", 2, screenAssignment("LG", "mac", "linux", 3))
		ds := m.decide(at(0), state_(s))
		want(t, ds, "give:screen/LG")
		if ds.d[0].GiveAway[0].Input != "F4:50=D1" {
			t.Fatalf("give away = %+v", ds.d[0].GiveAway)
		}
		ds = m.decide(at(1), gave(lgKey, nil))
		want(t, ds, "save")
		if rec := saved(t, ds); rec.HandledSeqs["screen/LG"] != 3 {
			t.Fatalf("record = %+v", rec)
		}
		want(t, m.decide(at(2), state_(s)))
	})

	t.Run("one run in the order /state lists them", func(t *testing.T) {
		m := newDecider(t, "linux", agentAt("mac", 2, nil))
		s := mk("mac", 2, hidAssignment("keyboard", "mac", "linux", 3, false),
			hidAssignment("mouse", "mac", "linux", 3, false), screenAssignment("LG", "mac", "linux", 3))
		want(t, m.decide(at(0), state_(s)), "give:hid/keyboard,hid/mouse,screen/LG")
	})

	t.Run("nothing to move here is done, silently", func(t *testing.T) {
		m := newDecider(t, "linux", agentAt("mac", 2, nil))
		m.decide(at(0), state_(mk("mac", 2, screenAssignment("LG", "mac", "linux", 3))))
		ds := m.decide(at(1), gave(lgKey, ErrNotHere))
		want(t, ds, "save")
		if strings.Contains(logs(ds), "failed") {
			t.Fatalf("logs %q", logs(ds))
		}
	})

	t.Run("a failed write retries only that assignment, spaced by the retry spacing", func(t *testing.T) {
		m := newDecider(t, "linux", agentAt("mac", 2, nil))
		s := mk("mac", 2, hidAssignment("mouse", "mac", "linux", 3, false), screenAssignment("LG", "mac", "linux", 3))
		m.decide(at(0), state_(s))
		want(t, m.decide(at(0), gave(mouseKey, ErrNotHere)))
		want(t, m.decide(at(0), gave(lgKey, errWrite)), "wake:1")
		want(t, m.decide(at(1), tick), "give:screen/LG")

		// A slow failure retries at once.
		want(t, m.decide(at(5), gave(lgKey, errWrite)), "give:screen/LG")
		want(t, m.decide(at(8), gave(lgKey, nil)), "save")
	})

	t.Run("a fast peripheral retries and awaits arrival while a slow screen write is still in flight", func(t *testing.T) {
		m := newDecider(t, "linux", agentAt("mac", 2, nil))
		s := mk("mac", 2, hidAssignment("mouse", "mac", "linux", 3, false), screenAssignment("LG", "mac", "linux", 3))
		want(t, m.decide(at(0), state_(s)), "give:hid/mouse,screen/LG")

		// Mouse fails at 0s while LG is still issued: schedules mouse retry at 1s.
		want(t, m.decide(at(0), gave(mouseKey, errWrite)), "wake:1")
		// At 1s, mouse retries on its own without re-issuing or waiting on LG.
		want(t, m.decide(at(1), tick), "give:hid/mouse")
		// Mouse succeeds at 2s: starts its 10s arrival window (wake:12) while LG is still issued.
		want(t, m.decide(at(2), gave(mouseKey, nil)), "wake:12")
		// Mouse arrives at 3s while LG is still issued: job waits for LG before saving.
		want(t, m.decide(at(3), state_(mk("mac", 2, hidAssignment("mouse", "mac", "linux", 3, true), screenAssignment("LG", "mac", "linux", 3)))))
		// LG finishes at 6s: now the whole job settles.
		ds := m.decide(at(6), gave(lgKey, nil))
		want(t, ds, "save")
		if rec := saved(t, ds); rec.HandledSeqs["hid/mouse"] != 3 || rec.HandledSeqs["screen/LG"] != 3 {
			t.Fatalf("record = %+v", rec)
		}
	})

	t.Run("ownership flipping away drops a failed sibling immediately and waits only for the in-flight write", func(t *testing.T) {
		m := newDecider(t, "linux", agentAt("mac", 2, nil))
		s := mk("mac", 2, hidAssignment("mouse", "mac", "linux", 3, false), screenAssignment("LG", "mac", "linux", 3))
		want(t, m.decide(at(0), state_(s)), "give:hid/mouse,screen/LG")
		want(t, m.decide(at(0), gave(mouseKey, errWrite)), "wake:1")

		// Ownership returns to linux while LG is still issued: mouse's pending retry
		// is dropped at once (no wake at 1s), and activation waits for LG's write.
		want(t, m.decide(at(0), state_(mk("linux", 3, hidAssignment("mouse", "mac", "linux", 3, false), screenAssignment("LG", "mac", "linux", 3)))))
		want(t, m.decide(at(1), tick))
		ds := m.decide(at(5), gave(lgKey, errWrite))
		want(t, ds, "save", "run:take-screen@3")
		if rec := saved(t, ds); len(rec.HandledSeqs) != 0 {
			t.Fatalf("record = %+v, want dropped assignments left pending", rec)
		}
	})

	t.Run("failing after the last retry notifies only the previous assignee", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			prev  string
			final string
		}{
			{"previous assignee notifies", "linux", "notify+save"},
			{"other host only logs", "third", "save"},
			{"first assignment never notifies", "", "save"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				m := newDecider(t, "linux", agentAt("mac", 2, nil))
				s := mk("mac", 2, screenAssignment("LG", "mac", tc.prev, 3))
				m.decide(at(0), state_(s))
				fail := gave(lgKey, errWrite)
				now := 0
				for range 3 {
					now += 2
					want(t, m.decide(at(now), fail), "give:screen/LG")
				}
				now += 2
				ds := m.decide(at(now), fail)
				want(t, ds, tc.final)
				wantLog(t, ds, "failed")
				if rec := saved(t, ds); rec.HandledSeqs["screen/LG"] != 3 {
					t.Fatalf("a failure is final for that seq: %+v", rec)
				}
				want(t, m.decide(at(now+1), state_(s)))
			})
		}
	})

	t.Run("one failing assignment does not skip or fail the rest", func(t *testing.T) {
		m := newDecider(t, "linux", agentAt("mac", 2, nil))
		m.decide(at(0), state_(mk("mac", 2, hidAssignment("mouse", "mac", "linux", 3, false), screenAssignment("LG", "mac", "linux", 3))))
		m.decide(at(2), gave(mouseKey, errWrite))
		m.decide(at(4), gave(mouseKey, errWrite))
		m.decide(at(5), gave(lgKey, nil))
		m.decide(at(6), gave(mouseKey, errWrite))
		ds := m.decide(at(8), gave(mouseKey, errWrite))
		want(t, ds, "notify+save")
		rec := saved(t, ds)
		if rec.HandledSeqs["screen/LG"] != 3 || rec.HandledSeqs["hid/mouse"] != 3 {
			t.Fatalf("record = %+v", rec)
		}
	})

	t.Run("a state during the job is stashed, and reconciled when it ends", func(t *testing.T) {
		m := newDecider(t, "linux", agentAt("mac", 2, nil))
		m.decide(at(0), state_(mk("mac", 2, screenAssignment("LG", "mac", "linux", 3))))
		want(t, m.decide(at(1), state_(mk("mac", 2, screenAssignment("LG", "mac", "linux", 3), hidAssignment("mouse", "mac", "linux", 4, false)))))
		want(t, m.decide(at(2), gave(lgKey, nil)), "save", "give:hid/mouse")
	})

	t.Run("a flip back to me during a batch of assignments activates when it ends", func(t *testing.T) {
		m := newDecider(t, "linux", agentAt("linux", 1, nil))
		third := func(owner string, activation int64) *state.ServerState {
			s := mk(owner, activation, screenAssignment("LG", "third", "linux", 3))
			s.Live["third"] = true
			return s
		}
		m.decide(at(0), state_(third("third", 2)))
		m.decide(at(1), ran(nil)) // the deactivation ends, the assignment is given away
		want(t, m.decide(at(2), state_(third("linux", 3))))
		want(t, m.decide(at(3), gave(lgKey, nil)), "save", "run:take-screen@3")
	})

	t.Run("an assignee no longer live stops the retries, and the assignment stays pending", func(t *testing.T) {
		m := newDecider(t, "linux", agentAt("mac", 2, nil))
		lg := screenAssignment("LG", "mac", "linux", 3)
		m.decide(at(0), state_(mk("mac", 2, lg)))
		want(t, m.decide(at(0), gave(lgKey, errWrite)), "wake:1")
		ds := m.decide(at(0), state_(notLive(mk("mac", 2, lg), "mac")))
		want(t, ds, "save")
		if _, ok := saved(t, ds).HandledSeqs["screen/LG"]; ok {
			t.Fatalf("record = %+v, want LG left pending", saved(t, ds))
		}
		// Back, and past the cooldown its attempt started: given away again.
		want(t, m.decide(at(6), state_(mk("mac", 2, lg))), "give:screen/LG")
	})

	t.Run("an assignee that is not the owner is held back and dropped from in-flight jobs without marking handled", func(t *testing.T) {
		m := newDecider(t, "linux", agentAt("mac", 2, nil))
		lg := screenAssignment("LG", "mac", "linux", 3)
		// Stale assignment to "mac" while "third" owns: held back, not recorded.
		want(t, m.decide(at(0), state_(mk("third", 3, lg))))
		// Ownership returns to "mac": LG is given away.
		want(t, m.decide(at(1), state_(mk("mac", 4, lg))), "give:screen/LG")
		want(t, m.decide(at(1), gave(lgKey, errWrite)), "wake:2")
		// Ownership moves away before retry: dropped and left out of HandledSeqs.
		ds := m.decide(at(1), state_(mk("third", 5, lg)))
		want(t, ds, "save")
		if _, ok := saved(t, ds).HandledSeqs["screen/LG"]; ok {
			t.Fatalf("record = %+v, want LG left pending", saved(t, ds))
		}
		// Past cooldown, ownership returns to "mac": given away again.
		want(t, m.decide(at(7), state_(mk("mac", 6, lg))), "give:screen/LG")
	})
}

func TestClaimHold(t *testing.T) {
	t.Run("giving away is held back while a local claim is settling or in flight", func(t *testing.T) {
		m := newDecider(t, "linux", agentAt("mac", 2, nil))
		lg := screenAssignment("LG", "mac", "linux", 3)
		// Attach at 0 s: settle is at 2 s, claimHold extends to 32 s.
		want(t, m.decide(at(0), attach), "wake:2")
		want(t, m.decide(at(1), state_(mk("mac", 2, lg))), "wake:2")
		// At 2 s, claim fires; LG stays held until 32 s without re-logging the hold reason.
		ds := m.decide(at(2), tick)
		want(t, ds, "claim:linux", "wake:32")
		if len(ds.d) != 1 {
			t.Fatalf("decisions %+v repeat hold-back log across claim transition", ds.d)
		}
		// Once "linux" becomes the owner, the claim is fulfilled; a later switch
		// back to "mac" within the original 30s window is not blocked.
		want(t, m.decide(at(3), state_(mk("linux", 3))), "run:take-screen@3")
		want(t, m.decide(at(4), ran(nil)), "save")
		want(t, m.decide(at(5), state_(mk("mac", 4, lg))), "run:down")
		want(t, m.decide(at(6), ran(nil)), "save", "give:screen/LG")
	})

	t.Run("in-flight retry is held back while an attach settles and resumes on detach", func(t *testing.T) {
		m := newDecider(t, "linux", agentAt("mac", 2, nil))
		lg := screenAssignment("LG", "mac", "linux", 3)
		want(t, m.decide(at(0), state_(mk("mac", 2, lg))), "give:screen/LG")
		want(t, m.decide(at(0), gave(lgKey, errWrite)), "wake:1")
		// Attach arrives before the retry at 1 s: retry is held back while settling.
		want(t, m.decide(at(0), attach), "wake:2")
		want(t, m.decide(at(1), tick), "wake:2")
		// Detach cancels the unsettled attach: the due retry issues immediately.
		want(t, m.decide(at(1), detach), "give:screen/LG")
	})

	t.Run("idempotent self-claim does not hold back a subsequent takeover", func(t *testing.T) {
		// After first-reconcile adoption sets latest, attaching while already owning
		// emits an idempotent claim without starting a 30 s claim hold.
		m := mustDecider(t, testConfig("linux"), nil)
		want(t, m.decide(at(0), state_(mk("linux", 1))), "save")
		want(t, m.decide(at(1), attach), "wake:3")
		want(t, m.decide(at(3), tick), "claim:linux")
		want(t, m.decide(at(5), state_(mk("mac", 2, screenAssignment("LG", "mac", "linux", 3)))), "run:down")
		want(t, m.decide(at(6), ran(nil)), "save", "give:screen/LG")

		// Startup self-claim before first state is cleared once state confirms self-ownership.
		m = newDecider(t, "linux", agentAt("linux", 1, nil))
		want(t, m.decide(at(0), attach), "wake:2")
		want(t, m.decide(at(2), tick), "claim:linux")
		want(t, m.decide(at(3), state_(mk("linux", 1))))
		want(t, m.decide(at(5), state_(mk("mac", 2, screenAssignment("LG", "mac", "linux", 3)))), "run:down")
		want(t, m.decide(at(6), ran(nil)), "save", "give:screen/LG")
	})

	t.Run("disconnect invalidates stale self-ownership so claim hold engages on wake", func(t *testing.T) {
		m := newDecider(t, "mac", agentAt("mac", 1, nil))
		want(t, m.decide(at(0), state_(mk("mac", 1))))
		// Session drops (dormancy or sleep) while linux takes over elsewhere.
		m.Disconnected()
		want(t, m.decide(at(100), attach), "wake:102")
		want(t, m.decide(at(102), tick), "claim:mac")
		// Fresh state arrives showing linux owning before our claim lands:
		// mac deactivates but holds giving LG away until claimHold expires or mac wins.
		lg := screenAssignment("LG", "linux", "mac", 3)
		want(t, m.decide(at(103), state_(mk("linux", 2, lg))), "run:down")
		want(t, m.decide(at(104), ran(nil)), "save", "wake:132")
		want(t, m.decide(at(105), state_(mk("mac", 3, lg))), "run:take-screen@3")
	})
}

func TestArrival(t *testing.T) {
	sent := func(t *testing.T) *Decider {
		t.Helper()
		m := newDecider(t, "linux", agentAt("mac", 2, nil))
		want(t, m.decide(at(0), state_(mk("mac", 2, hidAssignment("mouse", "mac", "linux", 3, false)))), "give:hid/mouse")
		return m
	}

	t.Run("a sent device waits for its arrival, then is done", func(t *testing.T) {
		m := sent(t)
		// Sent at 1 s: the window closes at 11 s; an unarrived state changes nothing.
		want(t, m.decide(at(1), gave(mouseKey, nil)), "wake:11")
		want(t, m.decide(at(2), state_(mk("mac", 2, hidAssignment("mouse", "mac", "linux", 3, false)))), "wake:11")
		ds := m.decide(at(3), state_(mk("mac", 2, hidAssignment("mouse", "mac", "linux", 3, true))))
		want(t, ds, "save")
		if rec := saved(t, ds); rec.HandledSeqs["hid/mouse"] != 3 {
			t.Fatalf("record = %+v", rec)
		}
		// Nothing re-sends it, and no window fires later.
		want(t, m.decide(at(30), tick))
	})

	t.Run("an arrival already in the state at the exit is the receipt", func(t *testing.T) {
		m := sent(t)
		m.decide(at(1), state_(mk("mac", 2, hidAssignment("mouse", "mac", "linux", 3, true))))
		want(t, m.decide(at(2), gave(mouseKey, nil)), "save")
	})

	t.Run("no arrival within the window re-sends and notifies the previous assignee after the last retry", func(t *testing.T) {
		m := sent(t)
		now := 1
		want(t, m.decide(at(now), gave(mouseKey, nil)), "wake:11")
		for range 3 {
			now += 10
			want(t, m.decide(at(now), tick), "give:hid/mouse")
			now++
			want(t, m.decide(at(now), gave(mouseKey, nil)), fmt.Sprintf("wake:%d", now+10))
		}
		now += 10
		want(t, m.decide(at(now), tick), "notify+save")
	})

	t.Run("an assignment superseded while awaiting is dropped, and its successor is pending", func(t *testing.T) {
		m := sent(t)
		m.decide(at(1), gave(mouseKey, nil))
		// The successor appears while the mouse awaits: the old assignment is
		// dropped and the batch ends at once, without marking the new seq seen.
		ds := m.decide(at(2), state_(mk("mac", 2, hidAssignment("mouse", "linux", "mac", 4, false))))
		want(t, ds, "save")
		if rec := saved(t, ds); rec.HandledSeqs["hid/mouse"] != 3 {
			t.Fatalf("record = %+v, want the old seq handled and the new one not", rec)
		}
		// The new assignee is me: nothing to run for it, and no window fires.
		want(t, m.decide(at(12), tick))
	})

	t.Run("a superseding take by another host is given away after the cooldown", func(t *testing.T) {
		m := sent(t)
		m.decide(at(1), gave(mouseKey, nil))
		third := mk("third", 3, hidAssignment("mouse", "third", "mac", 4, false))
		third.Live["third"] = true
		// The batch ends at 2 s; the mouse cooled down for 5 s since.
		want(t, m.decide(at(2), state_(third)), "save", "wake:7")
		want(t, m.decide(at(6), tick), "wake:7")
		want(t, m.decide(at(7), tick), "give:hid/mouse")
	})

	t.Run("a failed assignment superseded before its retry is not retried", func(t *testing.T) {
		m := newDecider(t, "linux", agentAt("mac", 2, nil))
		m.decide(at(0), state_(mk("mac", 2, hidAssignment("mouse", "mac", "linux", 3, false))))
		want(t, m.decide(at(0), gave(mouseKey, errWrite)), "wake:1")
		want(t, m.decide(at(0), state_(mk("mac", 2, hidAssignment("mouse", "linux", "mac", 4, false)))), "save")
		want(t, m.decide(at(1), tick))
	})

	t.Run("an assignment that vanished is superseded", func(t *testing.T) {
		m := sent(t)
		m.decide(at(1), gave(mouseKey, nil))
		want(t, m.decide(at(2), state_(mk("mac", 2))), "save")
	})

	t.Run("a screen failing while a device awaits retries without waiting for the window", func(t *testing.T) {
		m := newDecider(t, "linux", agentAt("mac", 2, nil))
		m.decide(at(0), state_(mk("mac", 2, hidAssignment("mouse", "mac", "linux", 3, false), screenAssignment("LG", "mac", "linux", 3))))
		want(t, m.decide(at(0), gave(mouseKey, nil)), "wake:10")
		want(t, m.decide(at(0), gave(lgKey, errWrite)), "wake:1")
		want(t, m.decide(at(1), tick), "give:screen/LG", "wake:10")
		want(t, m.decide(at(2), gave(lgKey, nil)), "wake:10")
		want(t, m.decide(at(3), state_(mk("mac", 2, hidAssignment("mouse", "mac", "linux", 3, true), screenAssignment("LG", "mac", "linux", 3)))), "save")
	})

	t.Run("a device awaiting arrival is dropped when ownership leaves its assignee", func(t *testing.T) {
		m := sent(t)
		want(t, m.decide(at(1), gave(mouseKey, nil)), "wake:11")
		// Ownership returns to "linux" while the mouse was awaiting arrival on "mac":
		// dropped immediately without waiting out the 10s arrival window.
		ds := m.decide(at(2), state_(mk("linux", 3, hidAssignment("mouse", "mac", "linux", 3, false))))
		want(t, ds, "save", "run:take-screen@3")
		if _, ok := saved(t, ds).HandledSeqs["hid/mouse"]; ok {
			t.Fatalf("record = %+v, want mouse left pending", saved(t, ds))
		}
	})

	t.Run("a device already arrived is recorded with the screen given away beside it", func(t *testing.T) {
		m := newDecider(t, "linux", agentAt("mac", 2, nil))
		want(t, m.decide(at(0), state_(mk("mac", 2, hidAssignment("mouse", "mac", "linux", 3, true), screenAssignment("LG", "mac", "linux", 3)))), "give:screen/LG")
		ds := m.decide(at(1), gave(lgKey, nil))
		want(t, ds, "save")
		if rec := saved(t, ds); rec.HandledSeqs["hid/mouse"] != 3 || rec.HandledSeqs["screen/LG"] != 3 {
			t.Fatalf("record = %+v", rec)
		}
	})

	t.Run("arrival coinciding with owner or liveness loss settles without dropping", func(t *testing.T) {
		m := sent(t)
		want(t, m.decide(at(1), gave(mouseKey, nil)), "wake:11")
		ds := m.decide(at(2), state_(mk("linux", 3, hidAssignment("mouse", "mac", "linux", 3, true))))
		want(t, ds, "save", "run:take-screen@3")
		if saved(t, ds).HandledSeqs["hid/mouse"] != 3 {
			t.Fatalf("record = %+v, want arrived mouse recorded", saved(t, ds))
		}

		m = sent(t)
		want(t, m.decide(at(0), gave(mouseKey, errWrite)), "wake:1")
		ds = m.decide(at(0), state_(notLive(mk("mac", 2, hidAssignment("mouse", "mac", "linux", 3, true)), "mac")))
		want(t, ds, "save")
		if saved(t, ds).HandledSeqs["hid/mouse"] != 3 {
			t.Fatalf("record = %+v, want arrived mouse recorded", saved(t, ds))
		}
	})
}

func TestCooldownAndBreaker(t *testing.T) {
	handled := func(m *Decider, sec int, assignments ...state.Assignment) outcome {
		return m.decide(at(sec), state_(mk("mac", 2, assignments...)))
	}

	t.Run("cooldown is per name", func(t *testing.T) {
		m := newDecider(t, "linux", agentAt("mac", 2, nil))
		handled(m, 0, screenAssignment("LG", "mac", "linux", 3))
		m.decide(at(1), gave(lgKey, nil))
		// 2 s later: the screen cooled down until 6 s, the mouse did not.
		want(t, handled(m, 3, screenAssignment("LG", "mac", "linux", 4), hidAssignment("mouse", "mac", "linux", 4, false)), "give:hid/mouse")
		m.decide(at(4), gave(mouseKey, ErrNotHere))
		// The cooled screen runs when the cooldown ends.
		want(t, m.decide(at(5), tick), "wake:6")
		want(t, m.decide(at(6), tick), "give:screen/LG")
	})

	t.Run("three give-aways of one name in 30 s pause every name", func(t *testing.T) {
		m := newDecider(t, "linux", agentAt("mac", 2, nil))
		seq := state.Seq(3)
		for i, sec := range []int{0, 6, 12} {
			want(t, handled(m, sec, screenAssignment("LG", "mac", "linux", seq+state.Seq(i))), "give:screen/LG")
			m.decide(at(sec+1), gave(lgKey, nil))
		}
		// The third ended at 13 s: the breaker pauses every give-away until 73 s.
		want(t, handled(m, 20, hidAssignment("mouse", "mac", "linux", 9, false)), "wake:73")
		want(t, m.decide(at(72), tick), "wake:73")
		want(t, m.decide(at(73), tick), "give:hid/mouse")
	})

	t.Run("give-aways spread beyond the window never trip it", func(t *testing.T) {
		m := newDecider(t, "linux", agentAt("mac", 2, nil))
		for i, sec := range []int{0, 20, 40, 60, 80} {
			want(t, handled(m, sec, screenAssignment("LG", "mac", "linux", state.Seq(3+i))), "give:screen/LG")
			m.decide(at(sec+1), gave(lgKey, nil))
		}
	})

	t.Run("the breaker never blocks an activation or a deactivation", func(t *testing.T) {
		m := newDecider(t, "linux", agentAt("mac", 2, nil))
		for i, sec := range []int{0, 6, 12} {
			handled(m, sec, screenAssignment("LG", "mac", "linux", state.Seq(3+i)))
			m.decide(at(sec+1), gave(lgKey, nil))
		}
		want(t, m.decide(at(14), state_(mk("linux", 3))), "run:take-screen@3")
	})
}

// Only assignments this host attempted to move count for the cooldown and the
// breaker: the peripheral that carried the gesture is ErrNotHere on every
// handover, and neither is a write.
func TestCooldownCountsOnlyAttempts(t *testing.T) {
	notHere := gave(lgKey, ErrNotHere)
	assignment := func(seq state.Seq) *state.ServerState {
		return mk("mac", 2, screenAssignment("LG", "mac", "linux", seq))
	}

	t.Run("nothing to move starts no cooldown and never trips the breaker", func(t *testing.T) {
		m := newDecider(t, "linux", agentAt("mac", 2, nil))
		for i, sec := range []int{0, 1, 2, 3} {
			// Each assignment follows the previous at once: no cooldown defers it.
			want(t, m.decide(at(sec), state_(assignment(state.Seq(3+i)))), "give:screen/LG")
			ds := m.decide(at(sec), notHere)
			want(t, ds, "save")
			if rec := saved(t, ds); rec.HandledSeqs["screen/LG"] != state.Seq(3+i) {
				t.Fatalf("an ErrNotHere assignment must still be marked seen: %+v", rec)
			}
		}
		// Four ErrNotHere runs within the window did not trip the breaker for other keys.
		want(t, m.decide(at(4), state_(mk("mac", 2, hidAssignment("mouse", "mac", "linux", 9, false)))), "give:hid/mouse")
	})

	t.Run("a failed write starts the cooldown and counts once toward the breaker", func(t *testing.T) {
		m := newDecider(t, "linux", agentAt("mac", 2, nil))
		m.decide(at(0), state_(assignment(3)))
		fail := gave(lgKey, errWrite)
		for _, sec := range []int{2, 4, 6, 8} {
			m.decide(at(sec), fail)
		}
		// Cooldown ends 5 s after settling at 8 s; the 4 retries did not trip the 3-attempt breaker.
		want(t, m.decide(at(9), state_(assignment(4))), "wake:13")
		want(t, m.decide(at(13), tick), "give:screen/LG")
		// Two more attempts (at 14 s and 20 s) reach 3 within 30 s and trip the breaker until 80 s.
		want(t, m.decide(at(14), gave(lgKey, nil)), "save")
		want(t, m.decide(at(19), state_(assignment(5))), "give:screen/LG")
		want(t, m.decide(at(20), gave(lgKey, nil)), "save")
		want(t, m.decide(at(21), state_(mk("mac", 2, hidAssignment("mouse", "mac", "linux", 6, false)))), "wake:80")
	})

	t.Run("superseded before any run reported it as attempted does not count", func(t *testing.T) {
		m := newDecider(t, "linux", agentAt("mac", 2, nil))
		m.decide(at(0), state_(assignment(3)))
		m.decide(at(1), state_(assignment(4))) // the job is still in flight
		want(t, m.decide(at(2), notHere), "save", "give:screen/LG")
	})

	t.Run("a mixed batch gates only the key that was written", func(t *testing.T) {
		m := newDecider(t, "linux", agentAt("mac", 2, nil))
		s := func(lg, mouse state.Seq) *state.ServerState {
			return mk("mac", 2, hidAssignment("mouse", "mac", "linux", mouse, false), screenAssignment("LG", "mac", "linux", lg))
		}
		want(t, m.decide(at(0), state_(s(3, 3))), "give:hid/mouse,screen/LG")
		want(t, m.decide(at(1), gave(mouseKey, ErrNotHere)))
		want(t, m.decide(at(1), gave(lgKey, nil)), "save")
		// Both are taken again at once: the mouse runs immediately while the screen cools down until 6 s.
		want(t, m.decide(at(2), state_(s(4, 4))), "give:hid/mouse")
		want(t, m.decide(at(3), gave(mouseKey, ErrNotHere)), "save", "wake:6")
		want(t, m.decide(at(6), tick), "give:screen/LG")
	})
}

func TestLateResults(t *testing.T) {
	t.Run("a result with no run in flight is ignored", func(t *testing.T) {
		m := newDecider(t, "linux", agentAt("mac", 2, nil))
		ds := m.decide(at(0), ran(nil))
		want(t, ds)
		wantLog(t, ds, "ignoring a late")
	})

	t.Run("a result after its batch ended is ignored", func(t *testing.T) {
		m := newDecider(t, "linux", agentAt("mac", 2, nil))
		m.decide(at(0), state_(mk("mac", 2, screenAssignment("LG", "mac", "linux", 3))))
		m.decide(at(1), gave(lgKey, nil))
		ds := m.decide(at(2), gave(lgKey, nil))
		want(t, ds)
		wantLog(t, ds, "ignoring a late")
	})

	t.Run("a duplicate result for one assignment while a sibling is still in flight is ignored", func(t *testing.T) {
		m := newDecider(t, "linux", agentAt("mac", 2, nil))
		m.decide(at(0), state_(mk("mac", 2, hidAssignment("mouse", "mac", "linux", 3, false), screenAssignment("LG", "mac", "linux", 3))))
		want(t, m.decide(at(1), gave(mouseKey, ErrNotHere)))
		ds := m.decide(at(1), gave(mouseKey, ErrNotHere))
		want(t, ds)
		wantLog(t, ds, "ignoring a late")
		want(t, m.decide(at(2), gave(lgKey, nil)), "save")
	})

	t.Run("a command result during a batch of assignments is ignored", func(t *testing.T) {
		m := newDecider(t, "linux", agentAt("mac", 2, nil))
		m.decide(at(0), state_(mk("mac", 2, screenAssignment("LG", "mac", "linux", 3))))
		ds := m.decide(at(1), ran(nil))
		want(t, ds)
		wantLog(t, ds, "ignoring a late")
		want(t, m.decide(at(2), gave(lgKey, nil)), "save")
	})

	t.Run("a give-away result during a command is ignored", func(t *testing.T) {
		m := newDecider(t, "linux", agentAt("linux", 1, nil))
		m.decide(at(0), state_(mk("mac", 2)))
		ds := m.decide(at(1), gave(lgKey, nil))
		want(t, ds)
		wantLog(t, ds, "ignoring a late")
		want(t, m.decide(at(2), ran(nil)), "save")
	})
}

func TestAttachSettle(t *testing.T) {
	t.Run("a stable attach claims after the settle", func(t *testing.T) {
		m := newDecider(t, "linux", agentAt("linux", 1, nil))
		want(t, m.decide(at(0), attach), "wake:2")
		want(t, m.decide(at(1), tick), "wake:2")
		want(t, m.decide(at(2), tick), "claim:linux")
		want(t, m.decide(at(3), tick))
	})

	t.Run("a flapping attach restarts the settle", func(t *testing.T) {
		m := newDecider(t, "linux", agentAt("linux", 1, nil))
		m.decide(at(0), attach)
		want(t, m.decide(at(1), attach), "wake:3")
		want(t, m.decide(at(2), tick), "wake:3")
		want(t, m.decide(at(3), tick), "claim:linux")
	})

	t.Run("a detach before the settle cancels the claim, and a detach after the claim is a no-op", func(t *testing.T) {
		m := newDecider(t, "linux", agentAt("linux", 1, nil))
		want(t, m.decide(at(0), attach), "wake:2")
		want(t, m.decide(at(1), detach))
		want(t, m.decide(at(2), tick))
		// A new attach settles and claims normally; a later detach does not re-claim.
		want(t, m.decide(at(3), attach), "wake:5")
		want(t, m.decide(at(5), tick), "claim:linux")
		want(t, m.decide(at(6), detach))
	})

	t.Run("an attach during a deactivation settles from the attach and claims without waiting for the job", func(t *testing.T) {
		m := newDecider(t, "linux", agentAt("linux", 1, nil))
		m.decide(at(0), state_(mk("mac", 2)))
		want(t, m.decide(at(1), attach), "wake:3")
		want(t, m.decide(at(3), tick), "claim:linux")
		want(t, m.decide(at(5), ran(nil)), "save")
	})

	t.Run("an attach late in a deactivation still waits out its settle", func(t *testing.T) {
		m := newDecider(t, "linux", agentAt("linux", 1, nil))
		m.decide(at(0), state_(mk("mac", 2)))
		m.decide(at(4), attach)
		want(t, m.decide(at(5), ran(nil)), "save", "wake:6")
		want(t, m.decide(at(6), tick), "claim:linux")
	})

	t.Run("a settle that elapsed during a deactivation fires as soon as it is due", func(t *testing.T) {
		m := newDecider(t, "linux", agentAt("linux", 1, nil))
		m.decide(at(0), attach)
		want(t, m.decide(at(1), state_(mk("mac", 2))), "run:down", "wake:2")
		want(t, m.decide(at(2), tick), "claim:linux")
		want(t, m.decide(at(3), ran(nil)), "save")
	})

	t.Run("a claim is not blocked by the cooldown or the breaker", func(t *testing.T) {
		m := newDecider(t, "linux", agentAt("linux", 1, nil))
		pauseUntil(m, at(100))
		m.decide(at(0), attach)
		want(t, m.decide(at(2), tick), "claim:linux")
	})

	t.Run("a stale epoch still reconciles", func(t *testing.T) {
		m := newDecider(t, "linux", agentAt("linux", 1, nil))
		s := mk("linux", 1)
		s.Epoch = 1
		want(t, m.decide(at(0), state_(s)))
		s2 := mk("mac", 2)
		s2.Epoch = 0 // the server's state was restored from a backup
		want(t, m.decide(at(1), state_(s2)), "run:down")
	})

	t.Run("same-timestamp edges preserve order", func(t *testing.T) {
		m := newDecider(t, "linux", agentAt("mac", 1, nil))
		want(t, m.decide(at(0), detach))
		want(t, m.decide(at(0), attach), "wake:2")
		want(t, m.decide(at(2), tick), "claim:linux")

		want(t, m.decide(at(3), attach), "wake:5")
		want(t, m.decide(at(3), detach))
		want(t, m.decide(at(5), tick))

		cfg := testConfig("linux")
		cfg.Settle = 0
		rec := agentAt("mac", 1, nil)
		z := mustDecider(t, cfg, &rec)
		want(t, z.decide(at(0), attach), "claim:linux")
		want(t, z.decide(at(0), attach), "claim:linux")
	})
}

func TestWakeAt(t *testing.T) {
	m := newDecider(t, "linux", agentAt("mac", 2, nil))
	m.decide(at(0), state_(mk("mac", 2, hidAssignment("mouse", "mac", "linux", 3, false), screenAssignment("LG", "mac", "linux", 3))))
	m.decide(at(0), gave(mouseKey, nil))
	m.decide(at(0), gave(lgKey, nil))
	// The earliest deadline wins: the settle at 3 s, not the arrival window at
	// 10 s; and when the settle expires at 3 s, the claim fires without waiting
	// for the arrival window.
	if _, wake := m.Decide(at(1), attach); !wake.Equal(at(3)) {
		t.Fatalf("wake = %v, want %v", wake, at(3))
	}
	want(t, m.decide(at(3), tick), "claim:linux", "wake:10")

	// With nothing pending, nothing to do and no wake.
	if ds, wake := newDecider(t, "linux", agentAt("mac", 2, nil)).Decide(at(0), tick); len(ds) != 0 || !wake.IsZero() {
		t.Fatalf("idle decider returned %+v, wake %v", ds, wake)
	}
}

func ExampleDecider_Decide() {
	m, _ := NewDecider(testConfig("linux"), &state.AgentState{HandledOwner: "linux"})
	ds, _ := m.Decide(time.Unix(0, 0), Observation{
		State: &state.ServerState{
			Owner:      "mac",
			Activation: 2,
		},
	})
	fmt.Println(ds[0].Log)
	fmt.Println("run:", ds[1].Run[0].Argv, ds[1].Log)
	// Output:
	// deactivating: ownership went to "mac"
	// run: [down] running -D down
}
