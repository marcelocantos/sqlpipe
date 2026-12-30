// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0

package reprobe

import "time"

// transport/ws is a separate Go module that imports this package, and a
// consumer may build an older ws against a newer core. What it uses must keep
// these signatures: add to them, never change or remove one.
var (
	_ func(time.Duration) *Timer    = New
	_ func(*Timer) <-chan time.Time = (*Timer).C
	_ func(*Timer)                  = (*Timer).Heard
	_ func(*Timer)                  = (*Timer).Probed
	_ func(*Timer)                  = (*Timer).Settled
	_ func(*Timer)                  = (*Timer).Stop
)
