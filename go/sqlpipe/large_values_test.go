// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0

package sqlpipe

// Design principles: docs/principles.md. The faults the blobbench spike
// found (docs/design/large-values.md), through the Go binding.

import (
	"errors"
	"fmt"
	"sync"
	"testing"
)

func count(t *testing.T, db *Database, sql string) int64 {
	t.Helper()
	for row := range db.Rows(sql) {
		return row.Int64(0)
	}
	t.Fatalf("%s: no row", sql)
	return 0
}

// Exec on one goroutine while Flush runs on another loses nothing. Before,
// a commit that landed between Flush taking the session's changes and
// starting a new session was thrown away, and the replica stayed Live
// without it (62 of 64 chunks in the spike).
func TestConcurrentExecAndFlushLoseNothing(t *testing.T) {
	const schema = "CREATE TABLE t (id INTEGER PRIMARY KEY, v BLOB)"
	const writes = 2000
	mDB, rDB := openMemory(t), openMemory(t)
	mustExec(t, mDB, schema)
	mustExec(t, rDB, schema)
	master, err := NewMaster(mDB, MasterConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer master.Close()
	replica, err := NewReplica(rDB, ReplicaConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer replica.Close()
	probe, err := replica.Converge()
	if err != nil {
		t.Fatal(err)
	}
	pumpReplica(t, master, replica, []OutMessage{probe})

	var wg sync.WaitGroup
	wg.Add(1)
	done := make(chan struct{})
	go func() {
		defer wg.Done()
		defer close(done)
		for i := 1; i <= writes; i++ {
			if err := mDB.Exec("INSERT INTO t VALUES (?, zeroblob(64))", i); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	var sent []OutMessage
	for flushing := true; flushing; {
		select {
		case <-done:
			flushing = false
		default:
		}
		msgs, err := master.Flush()
		if err != nil {
			t.Fatal(err)
		}
		sent = append(sent, msgs...)
	}
	wg.Wait()
	for _, out := range sent {
		if _, err := replica.HandleMessage(out.Msg); err != nil {
			t.Fatal(err)
		}
	}
	if got := count(t, rDB, "SELECT count(*) FROM t"); got != writes {
		t.Fatalf("replica has %d rows of %d", got, writes)
	}
}

// A row too large for one message is refused at the write, with an error
// the application sees, and replication goes on. Before, it was accepted
// and every flush after it failed.
func TestOversizedRowRefusedAtWrite(t *testing.T) {
	db := openMemory(t)
	mustExec(t, db, "CREATE TABLE t (id INTEGER PRIMARY KEY, v BLOB)")
	master, err := NewMaster(db, MasterConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer master.Close()
	err = db.Exec(fmt.Sprintf("INSERT INTO t VALUES (1, randomblob(%d))", MaxRowBytes+1))
	var se *Error
	if !errors.As(err, &se) {
		t.Fatalf("writing %d bytes: got %v, want an error", MaxRowBytes+1, err)
	}
	mustExec(t, db, "INSERT INTO t VALUES (2, x'00')")
	msgs, err := master.Flush()
	if err != nil {
		t.Fatalf("flush after a refused write: %v", err)
	}
	if len(msgs) != 1 {
		t.Fatalf("flush sent %d messages, want 1", len(msgs))
	}
}
