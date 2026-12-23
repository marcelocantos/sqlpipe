// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0

package sqlpipe

// Design principles: docs/principles.md. The faults the blobbench spike
// found (docs/design/large-values.md), through the Go binding.

import (
	"fmt"
	"strings"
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

// A row no message could carry is refused where it is written, on a
// table the Master publishes: the application sees the error, the
// transaction goes on, and the rows written with it still go. Before, the
// write was accepted and the row was left out of every changeset and diff
// for ever. A table the Master does not publish takes it.
func TestOversizedWriteIsRefusedAndTheRestFlows(t *testing.T) {
	db := openMemory(t)
	mustExec(t, db, "CREATE TABLE t (id INTEGER PRIMARY KEY, v BLOB)")
	mustExec(t, db, "CREATE TABLE local (id INTEGER PRIMARY KEY, v BLOB)")
	master, err := NewMaster(db, MasterConfig{TableFilter: &TableFilter{Tables: map[string]bool{"t": true}}})
	if err != nil {
		t.Fatal(err)
	}
	defer master.Close()
	mustExec(t, db, "BEGIN")
	err = db.Exec(fmt.Sprintf("INSERT INTO t VALUES (1, randomblob(%d))", MaxChangesetBytes+1024))
	if err == nil || !strings.Contains(err.Error(), "could never be replicated") {
		t.Fatalf("writing a row no message carries: %v", err)
	}
	mustExec(t, db, "INSERT INTO t VALUES (2, x'00')")
	mustExec(t, db, fmt.Sprintf("INSERT INTO local VALUES (1, randomblob(%d))", MaxChangesetBytes+1024))
	mustExec(t, db, "COMMIT")
	msgs, err := master.Flush()
	if err != nil {
		t.Fatalf("flush: %v", err)
	}
	if master.RowsTooLarge() != 0 {
		t.Fatalf("RowsTooLarge is %d after a refused write", master.RowsTooLarge())
	}
	sawRow := false
	for _, out := range msgs {
		if _, err := SerializeChecked(out.Msg); err != nil {
			t.Fatal(err)
		}
		if cs, ok := out.Msg.(ChangesetMsg); ok && len(cs.Data) > 0 {
			sawRow = true
		}
	}
	if !sawRow {
		t.Fatal("the small row written with it was not sent")
	}
}

// A parent no message carries, there before the Master, and a child that
// refers to it, on a replica that enforces foreign keys: the replica holds
// every other row, stays Live, and RowsWithheld says what it lacks.
// Before, the replica cleared every replicated row and stopped in Error.
func TestWithheldParentLeavesReplicaLive(t *testing.T) {
	const schema = "CREATE TABLE parent (id INTEGER PRIMARY KEY, v BLOB);" +
		"CREATE TABLE child (id INTEGER PRIMARY KEY, p INTEGER REFERENCES parent(id))"
	mDB, rDB := openMemory(t), openMemory(t)
	mustExec(t, mDB, schema)
	mustExec(t, rDB, schema)
	mustExec(t, rDB, "PRAGMA foreign_keys = ON")
	mustExec(t, mDB, fmt.Sprintf("INSERT INTO parent VALUES (1, randomblob(%d)), (2, x'02')", MaxChangesetBytes+1024))
	mustExec(t, mDB, "INSERT INTO child VALUES (1, 1), (2, 2)")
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
	if replica.State() != ReplicaLive {
		t.Fatalf("replica state %v, want Live", replica.State())
	}
	if got := count(t, rDB, "SELECT count(*) FROM child"); got != 2 {
		t.Fatalf("replica holds %d children of 2", got)
	}
	if got := count(t, rDB, "SELECT count(*) FROM parent"); got != 1 {
		t.Fatalf("replica holds %d parents, want 1", got)
	}
	if n, err := replica.RowsWithheld(); err != nil || n != 1 {
		t.Fatalf("RowsWithheld %d (%v), want 1", n, err)
	}
}

// DiffReadyMsg.Withheld goes on the wire under its flag, and only when it
// is not 0; SerializeChecked refuses what no message may be.
func TestWithheldAndSizeOnTheWire(t *testing.T) {
	m := DiffReadyMsg{Seq: 9, Patchset: Changeset{1, 2}, Round: 5, Withheld: 3}
	back, err := Deserialize(Serialize(m))
	if err != nil {
		t.Fatal(err)
	}
	if got := back.(DiffReadyMsg); got.Withheld != 3 || got.Round != 5 || got.Partial {
		t.Fatalf("round trip: %+v", got)
	}
	plain := Serialize(DiffReadyMsg{Seq: 9, Patchset: Changeset{1, 2}, Round: 5})
	if len(Serialize(m)) != len(plain)+8 {
		t.Fatalf("withheld costs %d bytes, want 8", len(Serialize(m))-len(plain))
	}
	data := make(Changeset, MaxMessageSize)
	x := uint64(0x9E3779B97F4A7C15)
	for i := range data { // incompressible
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		data[i] = byte(x)
	}
	big := ChangesetMsg{Seq: 1, Data: data}
	if _, err := SerializeChecked(big); err == nil {
		t.Fatal("SerializeChecked took a message larger than MaxMessageSize")
	}
	if _, err := SerializeChecked(m); err != nil {
		t.Fatal(err)
	}
}

// A flush larger than one message comes back through the Go codec as the
// parts of one changeset, and a replica applies them together.
func TestLargeFlushGoesAsPartsThroughGo(t *testing.T) {
	const schema = "CREATE TABLE t (id INTEGER PRIMARY KEY, v BLOB)"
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
	mustExec(t, mDB, "BEGIN")
	for i := 1; i <= 4; i++ {
		mustExec(t, mDB, fmt.Sprintf("INSERT INTO t VALUES (%d, randomblob(%d))", i, 20<<20))
	}
	mustExec(t, mDB, "COMMIT")
	msgs, err := master.Flush()
	if err != nil {
		t.Fatal(err)
	}
	// n parts take n sequence numbers: n-1 empty changesets, then the parts
	// under the last.
	if len(msgs) < 3 || len(msgs)%2 == 0 {
		t.Fatalf("%d messages, want parts after empty changesets", len(msgs))
	}
	n := (len(msgs) + 1) / 2
	for i, out := range msgs {
		cs, ok := out.Msg.(ChangesetMsg)
		if i < n-1 {
			if !ok || cs.Parts > 1 || len(cs.Data) != 0 {
				t.Fatalf("message %d: %+v, want an empty changeset", i, out.Msg)
			}
		} else if !ok || cs.Parts != uint32(n) || cs.Part != uint32(i-(n-1)) {
			t.Fatalf("message %d: %+v", i, out.Msg)
		}
		back, err := Deserialize(Serialize(out.Msg))
		if err != nil {
			t.Fatal(err)
		}
		if b := back.(ChangesetMsg); b.Part != cs.Part || b.Parts != cs.Parts || b.Seq != cs.Seq {
			t.Fatalf("round trip: %d/%d seq %d", b.Part, b.Parts, b.Seq)
		}
		if _, err := replica.HandleMessage(out.Msg); err != nil {
			t.Fatal(err)
		}
		if i+1 < len(msgs) {
			if got := count(t, rDB, "SELECT count(*) FROM t"); got != 0 {
				t.Fatalf("after part %d of %d the replica holds %d rows", i+1, len(msgs), got)
			}
		}
	}
	if got := count(t, rDB, "SELECT count(*) FROM t"); got != 4 {
		t.Fatalf("replica holds %d rows of 4", got)
	}
}

// One flush, each session's share. 10 takes the parts as they are; 9 is
// left out of them and asked to converge; 7 (and 8, on Postgres, and a
// session not yet known) gets each part under its own sequence number, in
// place of the empty changesets that held them, and applies them in order.
func TestShareForVersionGivesEachVersionItsShare(t *testing.T) {
	const schema = "CREATE TABLE t (id INTEGER PRIMARY KEY, v BLOB)"
	mDB, rDB := openMemory(t), openMemory(t)
	mustExec(t, mDB, schema)
	mustExec(t, rDB, schema)
	master, err := NewMaster(mDB, MasterConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer master.Close()
	replica, err := NewReplica(rDB, ReplicaConfig{ProtocolVersion: BaseProtocolVersion})
	if err != nil {
		t.Fatal(err)
	}
	defer replica.Close()
	hello, err := replica.Hello()
	if err != nil {
		t.Fatal(err)
	}
	if v := SessionVersion(hello.Msg, 0); v != BaseProtocolVersion {
		t.Fatalf("SessionVersion %d, want %d", v, BaseProtocolVersion)
	}
	pumpReplica(t, master, replica, []OutMessage{hello})
	before := master.CurrentSeq()
	mustExec(t, mDB, "BEGIN")
	for i := 1; i <= 4; i++ {
		mustExec(t, mDB, fmt.Sprintf("INSERT INTO t VALUES (%d, randomblob(%d))", i, 20<<20))
	}
	mustExec(t, mDB, "COMMIT")
	msgs, err := master.Flush()
	if err != nil {
		t.Fatal(err)
	}
	n := (len(msgs) + 1) / 2
	for _, v := range []uint32{ProtocolVersion, PostgresProtocolVersion} {
		share, err := ShareForVersion(msgs, v)
		if err != nil || len(share) != len(msgs) {
			t.Fatalf("version %d: %d messages (%v), want the flush itself", v, len(share), err)
		}
	}
	share, err := ShareForVersion(msgs, PartialDiffProtocolVersion)
	if err != nil {
		t.Fatal(err)
	}
	asked := false
	for _, out := range share {
		if cs, ok := out.Msg.(ChangesetMsg); ok && cs.Parts > 1 {
			t.Fatalf("version 9 was sent part %d of %d", cs.Part, cs.Parts)
		}
		if e, ok := out.Msg.(ErrorMsg); ok && e.Code == ErrResyncNeeded {
			asked = true
		}
	}
	if !asked {
		t.Fatal("version 9 was not asked to converge")
	}
	for _, v := range []uint32{BaseProtocolVersion, PostgresBaseProtocolVersion, 0} {
		share, err := ShareForVersion(msgs, v)
		if err != nil || len(share) != n {
			t.Fatalf("version %d: %d messages (%v), want %d", v, len(share), err, n)
		}
		for i, out := range share {
			cs, ok := out.Msg.(ChangesetMsg)
			if !ok || cs.Parts > 1 || cs.Seq != before+Seq(i)+1 || len(cs.Data) == 0 {
				t.Fatalf("version %d, message %d: %+v", v, i, out.Msg)
			}
		}
	}
	share, _ = ShareForVersion(msgs, BaseProtocolVersion)
	for _, out := range share {
		if _, err := replica.HandleMessage(out.Msg); err != nil {
			t.Fatal(err)
		}
	}
	if replica.State() != ReplicaLive || replica.CurrentSeq() != master.CurrentSeq() {
		t.Fatalf("replica %v at %d, master at %d", replica.State(), replica.CurrentSeq(), master.CurrentSeq())
	}
	if got := count(t, rDB, "SELECT count(*) FROM t"); got != 4 {
		t.Fatalf("replica holds %d rows of 4", got)
	}
}
