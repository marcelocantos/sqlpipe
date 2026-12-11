// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package transport_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	sqlpipe "github.com/marcelocantos/sqlpipe/go/sqlpipe"
	"github.com/marcelocantos/sqlpipe/go/sqlpipe/transport"
)

// ownerSpy is an owner lock that also reports when a runner asks for it
// while another of that runner's calls still holds it. A runner that makes
// its native calls from one loop never does. The test takes the lock
// through app(), which is not counted.
type ownerSpy struct {
	mu       sync.Mutex
	byRunner atomic.Bool
	locks    atomic.Int64
	overlaps atomic.Int64
}

func (s *ownerSpy) Lock() {
	if !s.mu.TryLock() {
		if s.byRunner.Load() {
			s.overlaps.Add(1)
		}
		s.mu.Lock()
	}
	s.byRunner.Store(true)
	s.locks.Add(1)
}

func (s *ownerSpy) Unlock() {
	s.byRunner.Store(false)
	s.mu.Unlock()
}

func (s *ownerSpy) app(f func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f()
}

// Stream and datagram traffic arrive together, with flushes and
// re-converge probes on top. Neither runner may be inside two native calls
// at once, and both must return, receivers joined, once the context ends.
func TestLinkRunnersSerializeNativeCalls(t *testing.T) {
	mDB, rDB, master, replica := setupMasterReplica(t)
	mt, rt := newMockPair()
	mSpy, rSpy := &ownerSpy{}, &ownerSpy{}
	mLink, rLink := transport.NewLink(mt), transport.NewLink(rt)
	mLink.OwnerLock, rLink.OwnerLock = mSpy, rSpy
	rLink.ReConvergeInterval = time.Millisecond

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	flushCh := make(chan struct{}, 1)
	var applied atomic.Int64
	done := make(chan error, 2)
	go func() { done <- mLink.RunMaster(ctx, master, flushCh) }()
	go func() {
		done <- rLink.RunReplica(ctx, replica, func(hr sqlpipe.HandleResult) error {
			applied.Add(int64(len(hr.Changes)))
			return nil
		})
	}()

	// Datagrams both sides must drop, arriving while the stream is busy.
	// A probe is a valid message, so the master answers each one.
	var probe []byte
	rSpy.app(func() {
		om, err := replica.Converge()
		if err != nil {
			t.Error(err)
			return
		}
		probe = sqlpipe.Serialize(om.Msg)
	})
	// One of each per write: the mock's channels are bounded, and a runner
	// blocked on a full one would stall the test, not the code under test.
	noise := func() {
		select {
		case mt.dgIn <- probe:
		default:
		}
		select {
		case rt.dgIn <- []byte{0xff, 0xff}:
		default:
		}
	}

	const rows = 200
	for i := 1; i <= rows; i++ {
		mSpy.app(func() {
			if err := mDB.Exec(fmt.Sprintf("INSERT INTO t1 VALUES (%d, 'v%d')", i, i)); err != nil {
				t.Error(err)
			}
		})
		noise()
		select {
		case flushCh <- struct{}{}:
		default:
		}
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		var n int64
		rSpy.app(func() {
			res, err := rDB.Query("SELECT count(*) FROM t1")
			if err != nil {
				t.Error(err)
				return
			}
			n = res.Rows[0][0].(int64)
		})
		if n == rows {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("replica holds %d of %d rows", n, rows)
		}
		select {
		case flushCh <- struct{}{}:
		default:
		}
		time.Sleep(time.Millisecond)
	}

	cancel()
	for range 2 {
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Errorf("runner returned %v, want context.Canceled", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("a runner did not return after its context ended")
		}
	}
	for name, spy := range map[string]*ownerSpy{"master": mSpy, "replica": rSpy} {
		if spy.locks.Load() == 0 {
			t.Errorf("%s runner made no call under OwnerLock", name)
		}
		if n := spy.overlaps.Load(); n != 0 {
			t.Errorf("%s runner overlapped native calls %d times", name, n)
		}
	}
	if applied.Load() == 0 {
		t.Error("handler saw no changes")
	}
}
