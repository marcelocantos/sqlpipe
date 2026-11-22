// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0

// D2 through the shipped Go transport (docs/analysis/replication-protocol-2026-11-22.md).
//
// transport.RunReplica sends a new Converge() every ReConvergeInterval while
// the replica is not Live, without waiting for the round in flight. This
// program gives the master's reliable stream a 60 ms delay (a slow link),
// holds the replica's second BucketHashes datagram at the master until the
// first round has finished, drops any later probe (best-effort), and deletes
// a row on the master in between. Nothing else is unusual: no duplicate, no
// reordering inside a channel, and every reliable message is delivered.
//
// Exit 0 means the defect reproduced: the replica ends Live at the master's
// sequence holding a row the master deleted.
package main

import (
	"context"
	"fmt"
	"os"
	"sync"
	"time"

	sqlpipe "github.com/marcelocantos/sqlpipe/go/sqlpipe"
	"github.com/marcelocantos/sqlpipe/go/sqlpipe/transport"
)

const tagBucketHashes = 0x0A // MessageTag::BucketHashes, dist/sqlpipe.h 732

// end is one side of a linked in-memory transport.
type end struct {
	streamIn, streamOut chan []byte
	dgIn, dgOut         chan []byte
	// Master side only: reliable sends are delivered after delay, in order.
	delay   time.Duration
	delayed chan []byte
	// Master side only: what to do with an inbound BucketHashes datagram.
	mu        sync.Mutex
	probes    int
	held      [][]byte
	releaseCh chan []byte
}

func link() (*end, *end) {
	ab, ba := make(chan []byte, 100), make(chan []byte, 100)
	dab, dba := make(chan []byte, 100), make(chan []byte, 100)
	return &end{streamIn: ba, streamOut: ab, dgIn: dba, dgOut: dab},
		&end{streamIn: ab, streamOut: ba, dgIn: dab, dgOut: dba}
}

func (e *end) startDelay() {
	e.delayed = make(chan []byte, 100)
	go func() {
		for data := range e.delayed {
			time.Sleep(e.delay)
			e.streamOut <- data
		}
	}()
}

func (e *end) Send(_ context.Context, data []byte) error {
	data = append([]byte(nil), data...)
	if e.delayed != nil {
		e.delayed <- data
		return nil
	}
	e.streamOut <- data
	return nil
}

func (e *end) Recv(ctx context.Context) ([]byte, error) {
	select {
	case d := <-e.streamIn:
		return d, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (e *end) SendDatagram(data []byte) error {
	e.dgOut <- append([]byte(nil), data...)
	return nil
}

// RecvDatagram on the master side passes the first probe, holds the second
// until release(), and drops the rest (best-effort loss).
func (e *end) RecvDatagram(ctx context.Context) ([]byte, error) {
	for {
		select {
		case d := <-e.releaseCh:
			return d, nil
		case d := <-e.dgIn:
			if e.delay == 0 || len(d) < 5 || d[4] != tagBucketHashes {
				return d, nil
			}
			e.mu.Lock()
			e.probes++
			n := e.probes
			if n == 2 {
				e.held = append(e.held, d)
			}
			e.mu.Unlock()
			if n == 1 {
				return d, nil
			}
			// n == 2 is held; later probes are lost.
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// release hands the held probe to the master.
func (e *end) release() int {
	e.mu.Lock()
	held := e.held
	e.held = nil
	e.mu.Unlock()
	for _, d := range held {
		e.releaseCh <- d
	}
	return len(held)
}

func rows(db *sqlpipe.Database) string {
	r, err := db.Query("SELECT id, val FROM t ORDER BY id")
	if err != nil {
		return "<" + err.Error() + ">"
	}
	return fmt.Sprint(r.Rows)
}

func run() (bool, string, error) {
	open := func() (*sqlpipe.Database, error) {
		db, err := sqlpipe.OpenDatabase(":memory:")
		if err != nil {
			return nil, err
		}
		return db, db.Exec("CREATE TABLE t (id INTEGER PRIMARY KEY, val TEXT)")
	}
	mDB, err := open()
	if err != nil {
		return false, "", err
	}
	defer mDB.Close()
	rDB, err := open()
	if err != nil {
		return false, "", err
	}
	defer rDB.Close()
	master, err := sqlpipe.NewMaster(mDB, sqlpipe.MasterConfig{})
	if err != nil {
		return false, "", err
	}
	defer master.Close()
	replica, err := sqlpipe.NewReplica(rDB, sqlpipe.ReplicaConfig{})
	if err != nil {
		return false, "", err
	}
	defer replica.Close()

	// A row committed and not yet flushed when the replica connects.
	if err := mDB.Exec("INSERT INTO t VALUES (1, 'a')"); err != nil {
		return false, "", err
	}

	mEnd, rEnd := link()
	mEnd.delay = 60 * time.Millisecond
	mEnd.releaseCh = make(chan []byte, 4)
	mEnd.startDelay()
	mLink, rLink := transport.NewLink(mEnd), transport.NewLink(rEnd)
	rLink.ReConvergeInterval = 10 * time.Millisecond

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	flushCh := make(chan struct{}, 4)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); _ = mLink.RunMaster(ctx, master, flushCh) }()
	go func() { defer wg.Done(); _ = rLink.RunReplica(ctx, replica, nil) }()

	for replica.State() != sqlpipe.ReplicaLive {
		if ctx.Err() != nil {
			return false, "replica never reached Live", nil
		}
		time.Sleep(2 * time.Millisecond)
	}
	afterRound1 := rows(rDB)
	// The master deletes the row (not flushed yet), then the held probe of
	// the second round arrives.
	if err := mDB.Exec("DELETE FROM t WHERE id = 1"); err != nil {
		return false, "", err
	}
	held := mEnd.release()
	time.Sleep(300 * time.Millisecond)
	flushCh <- struct{}{}
	time.Sleep(500 * time.Millisecond)
	cancel()
	wg.Wait()

	detail := fmt.Sprintf("held-probes=%d replica-after-round1=%s master=%s replica=%s seq m/r=%d/%d state=%d (Live=%d)",
		held, afterRound1, rows(mDB), rows(rDB), master.CurrentSeq(), replica.CurrentSeq(),
		replica.State(), sqlpipe.ReplicaLive)
	reproduced := held == 1 && rows(mDB) == "[]" && rows(rDB) != "[]" &&
		master.CurrentSeq() == replica.CurrentSeq() && replica.State() == sqlpipe.ReplicaLive
	return reproduced, detail, nil
}

func main() {
	ok, detail, err := run()
	if err != nil {
		fmt.Println("error:", err)
		os.Exit(2)
	}
	fmt.Printf("CASE go-runreplica-overlap reproduced=%v %s\n", ok, detail)
	if !ok {
		os.Exit(1)
	}
}
