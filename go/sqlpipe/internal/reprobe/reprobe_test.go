// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0

package reprobe

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestTimer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		tm := New(time.Second)
		defer tm.Stop()
		at := func(want time.Duration) {
			t.Helper()
			<-tm.C()
			if got := time.Since(start); got != want {
				t.Fatalf("fired at %v, want %v", got, want)
			}
		}
		at(1 * time.Second)
		tm.Probed() // 2 s
		time.Sleep(1900 * time.Millisecond)
		tm.Heard() // starts over, no longer than before
		at(4900 * time.Millisecond)
		for range 10 {
			tm.Probed()
		}
		at(34900 * time.Millisecond) // the longest wait
		tm.Settled()
		at(35900 * time.Millisecond)
	})
}

func TestAWaitThatStartsLongerThanTheLongestStays(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tm := New(time.Minute)
		defer tm.Stop()
		start := time.Now()
		tm.Probed()
		<-tm.C()
		if got := time.Since(start); got != time.Minute {
			t.Fatalf("waited %v", got)
		}
	})
}
