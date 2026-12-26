// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0

// Package reprobe says when a replica that is not Live should converge
// again. A round can be lost (a dropped datagram), so it must some time; but
// a new round makes the master drop the one it is sending, so a replica that
// asked again at a fixed interval would never finish a round that takes
// longer than that to compute or to arrive.
package reprobe

import "time"

// longest is the most a wait grows to, unless it started longer.
const longest = 30 * time.Second

// Timer fires when nothing has been heard of a round for its wait. The wait
// doubles with each probe, so however slow the link is, one round is in the
// end given the time it needs.
type Timer struct {
	t           *time.Timer
	first, wait time.Duration
}

// New returns a Timer whose first wait is wait.
func New(wait time.Duration) *Timer {
	return &Timer{t: time.NewTimer(wait), first: wait, wait: wait}
}

// C fires when it is time to look: call Heard if the round is still coming,
// Probed after starting another, or Settled if none is needed.
func (t *Timer) C() <-chan time.Time { return t.t.C }

// Heard starts the wait over: the round has got further.
func (t *Timer) Heard() { t.t.Reset(t.wait) }

// Probed starts a wait twice as long: a new round has begun.
func (t *Timer) Probed() {
	t.wait = max(t.wait, min(2*t.wait, longest))
	t.t.Reset(t.wait)
}

// Settled starts the first wait again: the replica is Live.
func (t *Timer) Settled() {
	t.wait = t.first
	t.t.Reset(t.wait)
}

// Stop ends the Timer.
func (t *Timer) Stop() { t.t.Stop() }
