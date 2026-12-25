// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package sqlpipe

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

func TestMasterInitialState(t *testing.T) {
	db := openMemory(t)
	if err := db.Exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)"); err != nil {
		t.Fatal(err)
	}

	m, err := NewMaster(db, MasterConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	if m.CurrentSeq() != 0 {
		t.Errorf("initial seq = %d, want 0", m.CurrentSeq())
	}
}

func TestMasterFlushNoChanges(t *testing.T) {
	db := openMemory(t)
	if err := db.Exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)"); err != nil {
		t.Fatal(err)
	}

	m, err := NewMaster(db, MasterConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	msgs, err := m.Flush()
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 0 {
		t.Errorf("expected 0 messages, got %d", len(msgs))
	}
}

func TestMasterFlushAfterInsert(t *testing.T) {
	db := openMemory(t)
	if err := db.Exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)"); err != nil {
		t.Fatal(err)
	}

	m, err := NewMaster(db, MasterConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	if err := db.Exec("INSERT INTO t1 VALUES (1, 'hello')"); err != nil {
		t.Fatal(err)
	}
	msgs, err := m.Flush()
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 1 {
		t.Fatalf("expected 1 message, got %d", len(msgs))
	}
	cs, ok := msgs[0].Msg.(ChangesetMsg)
	if !ok {
		t.Fatalf("expected ChangesetMsg, got %T", msgs[0].Msg)
	}
	if cs.Seq != 1 {
		t.Errorf("seq = %d, want 1", cs.Seq)
	}
	if m.CurrentSeq() != 1 {
		t.Errorf("current_seq = %d, want 1", m.CurrentSeq())
	}
}

func TestMasterMultipleFlushes(t *testing.T) {
	db := openMemory(t)
	if err := db.Exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)"); err != nil {
		t.Fatal(err)
	}

	m, err := NewMaster(db, MasterConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	if err := db.Exec("INSERT INTO t1 VALUES (1, 'a')"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Flush(); err != nil {
		t.Fatal(err)
	}

	if err := db.Exec("INSERT INTO t1 VALUES (2, 'b')"); err != nil {
		t.Fatal(err)
	}
	msgs, err := m.Flush()
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 1 {
		t.Fatalf("expected 1 message, got %d", len(msgs))
	}
	cs := msgs[0].Msg.(ChangesetMsg)
	if cs.Seq != 2 {
		t.Errorf("seq = %d, want 2", cs.Seq)
	}
}

func TestMasterHandleHello(t *testing.T) {
	db := openMemory(t)
	if err := db.Exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)"); err != nil {
		t.Fatal(err)
	}

	m, err := NewMaster(db, MasterConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	sv, err := m.SchemaVersion()
	if err != nil {
		t.Fatal(err)
	}
	msgs, err := m.HandleMessage(HelloMsg{
		ProtocolVersion: ProtocolVersion,
		SchemaVersion:   sv,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 1 {
		t.Fatalf("expected 1 message, got %d", len(msgs))
	}
	reply, ok := msgs[0].Msg.(HelloMsg)
	if !ok {
		t.Fatalf("expected HelloMsg, got %T", msgs[0].Msg)
	}
	if !bytes.Equal(reply.SchemaVersion, sv) {
		t.Errorf("reply schema_version = %d, want %d", reply.SchemaVersion, sv)
	}
}

func TestMasterSchemaMismatch(t *testing.T) {
	db := openMemory(t)
	if err := db.Exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)"); err != nil {
		t.Fatal(err)
	}

	m, err := NewMaster(db, MasterConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	msgs, err := m.HandleMessage(HelloMsg{
		ProtocolVersion: ProtocolVersion,
		SchemaVersion:   SchemaVersion{0xde, 0xad, 0xbe, 0xef},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 1 {
		t.Fatalf("expected 1 message, got %d", len(msgs))
	}
	errMsg, ok := msgs[0].Msg.(ErrorMsg)
	if !ok {
		t.Fatalf("expected ErrorMsg, got %T", msgs[0].Msg)
	}
	if errMsg.Code != ErrSchemaMismatch {
		t.Errorf("error code = %d, want %d", errMsg.Code, ErrSchemaMismatch)
	}
}

func TestMasterProtocolVersionMismatch(t *testing.T) {
	db := openMemory(t)
	if err := db.Exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)"); err != nil {
		t.Fatal(err)
	}

	m, err := NewMaster(db, MasterConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	msgs, err := m.HandleMessage(HelloMsg{
		ProtocolVersion: 999,
		SchemaVersion:   nil,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 1 {
		t.Fatalf("expected 1 message, got %d", len(msgs))
	}
	if _, ok := msgs[0].Msg.(ErrorMsg); !ok {
		t.Fatalf("expected ErrorMsg, got %T", msgs[0].Msg)
	}
}

func TestLiveStreamingEndToEnd(t *testing.T) {
	mDB := openMemory(t)
	rDB := openMemory(t)

	if err := mDB.Exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)"); err != nil {
		t.Fatal(err)
	}
	if err := rDB.Exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)"); err != nil {
		t.Fatal(err)
	}

	m, err := NewMaster(mDB, MasterConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	r, err := NewReplica(rDB, ReplicaConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	if err := SyncHandshake(m, r); err != nil {
		t.Fatal(err)
	}

	if r.State() != ReplicaLive {
		t.Fatalf("replica state = %d, want Live (%d)", r.State(), ReplicaLive)
	}

	// Insert on master, flush, apply on replica.
	if err := mDB.Exec("INSERT INTO t1 VALUES (1, 'hello')"); err != nil {
		t.Fatal(err)
	}
	msgs, err := m.Flush()
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 1 {
		t.Fatalf("expected 1 message, got %d", len(msgs))
	}

	hr, err := r.HandleMessage(msgs[0].Msg)
	if err != nil {
		t.Fatal(err)
	}
	if len(hr.Changes) != 1 {
		t.Fatalf("expected 1 change, got %d", len(hr.Changes))
	}
	if hr.Changes[0].Table != "t1" {
		t.Errorf("change table = %q, want t1", hr.Changes[0].Table)
	}
	if hr.Changes[0].Op != OpInsert {
		t.Errorf("change op = %d, want Insert", hr.Changes[0].Op)
	}

	// Verify data on replica.
	qr, err := rDB.Query("SELECT val FROM t1 WHERE id=1")
	if err != nil {
		t.Fatal(err)
	}
	if len(qr.Rows) != 1 {
		t.Fatalf("expected 1 row, got %d", len(qr.Rows))
	}
	if val, ok := qr.Rows[0][0].(string); !ok || val != "hello" {
		t.Errorf("replica val = %v, want hello", qr.Rows[0][0])
	}
}

// A QueryWatch over the replica's database sees what the replica applies.
func TestQueryWatchAfterReplicaApplies(t *testing.T) {
	for _, sqldeep := range []bool{false, true} {
		query := "SELECT id, val FROM t1 ORDER BY id"
		if sqldeep {
			query = "SELECT {id, val} FROM t1 ORDER BY id"
		}
		t.Run(query, func(t *testing.T) {
			mDB := openMemory(t)
			rDB := openMemory(t)

			if err := mDB.Exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)"); err != nil {
				t.Fatal(err)
			}
			if err := rDB.Exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)"); err != nil {
				t.Fatal(err)
			}

			m, err := NewMaster(mDB, MasterConfig{})
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close()

			r, err := NewReplica(rDB, ReplicaConfig{})
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()

			// Watch before the handshake: the first result is the empty table.
			watch, err := NewQueryWatch(rDB)
			if err != nil {
				t.Fatal(err)
			}
			defer watch.Close()
			first, err := watch.Subscribe(query)
			if err != nil {
				t.Fatal(err)
			}
			subID := first.ID
			if len(first.Rows) != 0 {
				t.Fatalf("initial rows = %v, want none", first.Rows)
			}

			if err := SyncHandshake(m, r); err != nil {
				t.Fatal(err)
			}

			// Insert and flush.
			if err := mDB.Exec("INSERT INTO t1 VALUES (1, 'a')"); err != nil {
				t.Fatal(err)
			}
			msgs, err := m.Flush()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := r.HandleMessage(msgs[0].Msg); err != nil {
				t.Fatal(err)
			}

			// The watch fires.
			updates, err := watch.Notify()
			if err != nil {
				t.Fatal(err)
			}
			if len(updates) != 1 {
				t.Fatalf("expected 1 subscription update, got %d", len(updates))
			}
			sub := updates[0]
			if sub.ID != subID {
				t.Errorf("subscription id = %d, want %d", sub.ID, subID)
			}
			if len(sub.Rows) != 1 {
				t.Fatalf("expected 1 row, got %d", len(sub.Rows))
			}

			if sqldeep && (len(sub.Rows[0]) != 1 || string(sub.Rows[0][0].([]byte)) != `{"id":1,"val":"a"}`) {
				t.Fatalf("sqldeep result = %v", sub.Rows)
			}

			// Unsubscribe.
			if err := watch.Unsubscribe(subID); err != nil {
				t.Fatal(err)
			}

			// Another insert should not trigger subscription.
			if err := mDB.Exec("INSERT INTO t1 VALUES (2, 'b')"); err != nil {
				t.Fatal(err)
			}
			msgs, err = m.Flush()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := r.HandleMessage(msgs[0].Msg); err != nil {
				t.Fatal(err)
			}
			updates, err = watch.Notify()
			if err != nil {
				t.Fatal(err)
			}
			if len(updates) != 0 {
				t.Errorf("expected 0 subscription updates after unsubscribe, got %d", len(updates))
			}

		})
	}
}

func TestReplicaReset(t *testing.T) {
	mDB := openMemory(t)
	rDB := openMemory(t)

	if err := mDB.Exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)"); err != nil {
		t.Fatal(err)
	}
	if err := rDB.Exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)"); err != nil {
		t.Fatal(err)
	}

	m, err := NewMaster(mDB, MasterConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	r, err := NewReplica(rDB, ReplicaConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	if r.State() != ReplicaInit {
		t.Fatalf("state = %d, want Init", r.State())
	}

	if err := SyncHandshake(m, r); err != nil {
		t.Fatal(err)
	}
	if r.State() != ReplicaLive {
		t.Fatalf("state = %d, want Live", r.State())
	}

	// Reset.
	if err := r.Reset(); err != nil {
		t.Fatal(err)
	}
	if r.State() != ReplicaInit {
		t.Errorf("state after reset = %d, want Init", r.State())
	}
}

func TestSchemaMismatchCallback(t *testing.T) {
	db := openMemory(t)
	if err := db.Exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)"); err != nil {
		t.Fatal(err)
	}

	callbackCalled := false
	m, err := NewMaster(db, MasterConfig{
		OnSchemaMismatch: func(remoteSV, localSV SchemaVersion, remoteSQL string) bool {
			callbackCalled = true
			return false
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	msgs, err := m.HandleMessage(HelloMsg{
		ProtocolVersion: ProtocolVersion,
		SchemaVersion:   SchemaVersion{0xde, 0xad, 0xbe, 0xef},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !callbackCalled {
		t.Error("expected OnSchemaMismatch callback to be called")
	}
	if len(msgs) != 1 {
		t.Fatalf("expected 1 message, got %d", len(msgs))
	}
	if _, ok := msgs[0].Msg.(ErrorMsg); !ok {
		t.Fatalf("expected ErrorMsg, got %T", msgs[0].Msg)
	}
}

func TestPeerBidirectional(t *testing.T) {
	sDB := openMemory(t)
	cDB := openMemory(t)

	if err := sDB.Exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)"); err != nil {
		t.Fatal(err)
	}
	if err := sDB.Exec("CREATE TABLE t2 (id INTEGER PRIMARY KEY, val TEXT)"); err != nil {
		t.Fatal(err)
	}
	if err := cDB.Exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)"); err != nil {
		t.Fatal(err)
	}
	if err := cDB.Exec("CREATE TABLE t2 (id INTEGER PRIMARY KEY, val TEXT)"); err != nil {
		t.Fatal(err)
	}

	server, err := NewPeer(sDB, PeerConfig{
		ApproveOwnership: func(tables map[string]bool) bool { return true },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	client, err := NewPeer(cDB, PeerConfig{
		OwnedTables: map[string]bool{"t2": true},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	if err := SyncPeerHandshake(client, server); err != nil {
		t.Fatal(err)
	}
	if server.State() != PeerLive || client.State() != PeerLive {
		t.Fatalf("peers not live: server=%d, client=%d", server.State(), client.State())
	}

	// Client owns t2; server owns t1.
	clientOwned := client.OwnedTables()
	if !clientOwned["t2"] {
		t.Errorf("client should own t2, owns: %v", clientOwned)
	}
	serverOwned := server.OwnedTables()
	if !serverOwned["t1"] {
		t.Errorf("server should own t1, owns: %v", serverOwned)
	}

	// Insert on server's t1, flush, apply on client.
	if err := sDB.Exec("INSERT INTO t1 VALUES (1, 'from_server')"); err != nil {
		t.Fatal(err)
	}
	sMsgs, err := server.Flush()
	if err != nil {
		t.Fatal(err)
	}
	for _, om := range sMsgs {
		if _, err := client.HandleMessage(om.Msg); err != nil {
			t.Fatal(err)
		}
	}

	qr, err := cDB.Query("SELECT val FROM t1 WHERE id=1")
	if err != nil {
		t.Fatal(err)
	}
	if len(qr.Rows) != 1 {
		t.Fatalf("expected 1 row, got %d", len(qr.Rows))
	}
	if val, ok := qr.Rows[0][0].(string); !ok || val != "from_server" {
		t.Errorf("client t1 val = %v, want from_server", qr.Rows[0][0])
	}

	// Insert on client's t2, flush, apply on server.
	if err := cDB.Exec("INSERT INTO t2 VALUES (1, 'from_client')"); err != nil {
		t.Fatal(err)
	}
	cMsgs, err := client.Flush()
	if err != nil {
		t.Fatal(err)
	}
	for _, om := range cMsgs {
		if _, err := server.HandleMessage(om.Msg); err != nil {
			t.Fatal(err)
		}
	}

	qr, err = sDB.Query("SELECT val FROM t2 WHERE id=1")
	if err != nil {
		t.Fatal(err)
	}
	if len(qr.Rows) != 1 {
		t.Fatalf("expected 1 row, got %d", len(qr.Rows))
	}
	if val, ok := qr.Rows[0][0].(string); !ok || val != "from_client" {
		t.Errorf("server t2 val = %v, want from_client", qr.Rows[0][0])
	}
}

func TestDatabaseQuery(t *testing.T) {
	db := openMemory(t)
	if err := db.Exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)"); err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("INSERT INTO t1 VALUES (1, 'a'), (2, 'b')"); err != nil {
		t.Fatal(err)
	}

	qr, err := db.Query("SELECT id, val FROM t1 ORDER BY id")
	if err != nil {
		t.Fatal(err)
	}
	if len(qr.Columns) != 2 {
		t.Fatalf("expected 2 columns, got %d", len(qr.Columns))
	}
	if qr.Columns[0] != "id" || qr.Columns[1] != "val" {
		t.Errorf("columns = %v, want [id val]", qr.Columns)
	}
	if len(qr.Rows) != 2 {
		t.Fatalf("expected 2 rows, got %d", len(qr.Rows))
	}
	if qr.Rows[0][0] != int64(1) {
		t.Errorf("row[0][0] = %v, want 1", qr.Rows[0][0])
	}
	if qr.Rows[1][1] != "b" {
		t.Errorf("row[1][1] = %v, want b", qr.Rows[1][1])
	}
}

func TestMasterExecWithFlushCallback(t *testing.T) {
	db := openMemory(t)
	if err := db.Exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)"); err != nil {
		t.Fatal(err)
	}

	var flushedMsgs []OutMessage
	m, err := NewMaster(db, MasterConfig{
		OnFlush: func(msgs []OutMessage) {
			flushedMsgs = append(flushedMsgs, msgs...)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	if err := m.Exec("INSERT INTO t1 VALUES (1, 'auto')"); err != nil {
		t.Fatal(err)
	}

	if len(flushedMsgs) != 1 {
		t.Fatalf("expected 1 flushed message, got %d", len(flushedMsgs))
	}
	cs, ok := flushedMsgs[0].Msg.(ChangesetMsg)
	if !ok {
		t.Fatalf("expected ChangesetMsg, got %T", flushedMsgs[0].Msg)
	}
	if cs.Seq != 1 {
		t.Errorf("seq = %d, want 1", cs.Seq)
	}
}

// A QueryWatch over a peer's database sees the tables the remote peer owns.
func TestQueryWatchAfterPeerApplies(t *testing.T) {
	for _, sqldeep := range []bool{false, true} {
		query := "SELECT id, val FROM t1 ORDER BY id"
		if sqldeep {
			query = "SELECT {id, val} FROM t1 ORDER BY id"
		}
		t.Run(query, func(t *testing.T) {
			sDB := openMemory(t)
			cDB := openMemory(t)

			for _, db := range []*Database{sDB, cDB} {
				if err := db.Exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)"); err != nil {
					t.Fatal(err)
				}
				if err := db.Exec("CREATE TABLE t2 (id INTEGER PRIMARY KEY, val TEXT)"); err != nil {
					t.Fatal(err)
				}
			}

			server, err := NewPeer(sDB, PeerConfig{
				ApproveOwnership: func(tables map[string]bool) bool { return true },
			})
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()

			client, err := NewPeer(cDB, PeerConfig{
				OwnedTables: map[string]bool{"t2": true},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()

			if err := SyncPeerHandshake(client, server); err != nil {
				t.Fatal(err)
			}

			// Watch on the client after the handshake (t1 is owned by server).
			watch, err := NewQueryWatch(cDB)
			if err != nil {
				t.Fatal(err)
			}
			defer watch.Close()
			first, err := watch.Subscribe(query)
			if err != nil {
				t.Fatal(err)
			}
			subID := first.ID

			// Insert on server's t1, flush, apply on client.
			if err := sDB.Exec("INSERT INTO t1 VALUES (1, 'x')"); err != nil {
				t.Fatal(err)
			}
			sMsgs, err := server.Flush()
			if err != nil {
				t.Fatal(err)
			}

			var gotSubs []QueryResult
			for _, om := range sMsgs {
				if _, err := client.HandleMessage(om.Msg); err != nil {
					t.Fatal(err)
				}
			}
			gotSubs, err = watch.Notify()
			if err != nil {
				t.Fatal(err)
			}

			if len(gotSubs) != 1 {
				t.Fatalf("expected 1 subscription update, got %d", len(gotSubs))
			}
			if gotSubs[0].ID != subID {
				t.Errorf("subscription id = %d, want %d", gotSubs[0].ID, subID)
			}
			if len(gotSubs[0].Rows) != 1 {
				t.Fatalf("expected 1 row, got %d", len(gotSubs[0].Rows))
			}

			if sqldeep && (len(gotSubs[0].Rows[0]) != 1 || string(gotSubs[0].Rows[0][0].([]byte)) != `{"id":1,"val":"x"}`) {
				t.Fatalf("sqldeep result = %v", gotSubs[0].Rows)
			}

			// Unsubscribe.
			if err := watch.Unsubscribe(subID); err != nil {
				t.Fatal(err)
			}

			// Another insert on server's t1 should not fire subscription.
			if err := sDB.Exec("INSERT INTO t1 VALUES (2, 'y')"); err != nil {
				t.Fatal(err)
			}
			sMsgs, err = server.Flush()
			if err != nil {
				t.Fatal(err)
			}
			for _, om := range sMsgs {
				if _, err := client.HandleMessage(om.Msg); err != nil {
					t.Fatal(err)
				}
			}
			gotSubs, err = watch.Notify()
			if err != nil {
				t.Fatal(err)
			}
			if len(gotSubs) != 0 {
				t.Errorf("expected 0 subscription updates after unsubscribe, got %d", len(gotSubs))
			}

		})
	}
}

func TestExecWithParams(t *testing.T) {
	db := openMemory(t)
	mustExec(t, db, "CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT, score REAL)")

	if err := db.Exec("INSERT INTO t VALUES (?, ?, ?)", 1, "alice", 95.5); err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("INSERT INTO t VALUES (?, ?, ?)", 2, "bob", 87.3); err != nil {
		t.Fatal(err)
	}

	qr, err := db.Query("SELECT name, score FROM t WHERE score > ?", 90.0)
	if err != nil {
		t.Fatal(err)
	}
	if len(qr.Rows) != 1 {
		t.Fatalf("expected 1 row, got %d", len(qr.Rows))
	}
	if qr.Rows[0][0] != "alice" {
		t.Errorf("expected alice, got %v", qr.Rows[0][0])
	}
}

func TestRows(t *testing.T) {
	db := openMemory(t)
	mustExec(t, db, "CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT, score REAL)")
	mustExec(t, db, "INSERT INTO t VALUES (1, 'alice', 95.5)")
	mustExec(t, db, "INSERT INTO t VALUES (2, 'bob', 87.3)")
	mustExec(t, db, "INSERT INTO t VALUES (3, 'carol', 92.1)")

	var names []string
	var scores []float64
	for row := range db.Rows("SELECT name, score FROM t WHERE score > ? ORDER BY name", 90.0) {
		if row.Err() != nil {
			t.Fatal(row.Err())
		}
		names = append(names, row.Text(0))
		scores = append(scores, row.Float64(1))
	}
	if len(names) != 2 {
		t.Fatalf("expected 2 rows, got %d", len(names))
	}
	if names[0] != "alice" || names[1] != "carol" {
		t.Errorf("expected [alice carol], got %v", names)
	}
}

func TestRowsEarlyBreak(t *testing.T) {
	db := openMemory(t)
	mustExec(t, db, "CREATE TABLE t (id INTEGER PRIMARY KEY)")
	for i := range 100 {
		if err := db.Exec("INSERT INTO t VALUES (?)", i); err != nil {
			t.Fatal(err)
		}
	}

	count := 0
	for row := range db.Rows("SELECT id FROM t") {
		if row.Err() != nil {
			t.Fatal(row.Err())
		}
		count++
		if count == 5 {
			break // early exit — statement should be finalized
		}
	}
	if count != 5 {
		t.Errorf("expected 5, got %d", count)
	}

	// Verify the database is still usable after early break.
	qr, err := db.Query("SELECT count(*) FROM t")
	if err != nil {
		t.Fatal(err)
	}
	if qr.Rows[0][0] != int64(100) {
		t.Errorf("expected 100, got %v", qr.Rows[0][0])
	}
}

func TestTransaction(t *testing.T) {
	db := openMemory(t)
	mustExec(t, db, "CREATE TABLE t (id INTEGER PRIMARY KEY, val TEXT)")

	// Successful transaction.
	err := db.Tx(func(tx *Tx) error {
		if err := tx.Exec("INSERT INTO t VALUES (?, ?)", 1, "a"); err != nil {
			return err
		}
		return tx.Exec("INSERT INTO t VALUES (?, ?)", 2, "b")
	})
	if err != nil {
		t.Fatal(err)
	}
	qr, _ := db.Query("SELECT count(*) FROM t")
	if qr.Rows[0][0] != int64(2) {
		t.Errorf("expected 2 rows after commit, got %v", qr.Rows[0][0])
	}

	// Rolled-back transaction.
	err = db.Tx(func(tx *Tx) error {
		if err := tx.Exec("INSERT INTO t VALUES (?, ?)", 3, "c"); err != nil {
			return err
		}
		return &Error{Code: ErrSqlite, Msg: "simulated error"}
	})
	if err == nil {
		t.Fatal("expected error from rolled-back tx")
	}
	qr, _ = db.Query("SELECT count(*) FROM t")
	if qr.Rows[0][0] != int64(2) {
		t.Errorf("expected 2 rows after rollback, got %v", qr.Rows[0][0])
	}
}

// A commit another connection's read holds up leaves nothing behind: its
// rows are not read back, and the next transaction begins and commits.
func TestTransactionIsRolledBackWhenItsCommitFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "commit.db")
	db, err := OpenDatabase(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Exec("CREATE TABLE t (id TEXT PRIMARY KEY)"); err != nil {
		t.Fatal(err)
	}
	reader, err := OpenDatabase(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	ids := func() []string {
		t.Helper()
		var out []string
		for row := range db.Rows("SELECT id FROM t ORDER BY id") {
			if err := row.Err(); err != nil {
				t.Fatal(err)
			}
			out = append(out, row.Text(0))
		}
		return out
	}
	insert := func(tx *Tx, id string) error { return tx.Exec("INSERT INTO t (id) VALUES (?)", id) }
	explicit := func(id string) error {
		tx, err := db.Begin()
		if err != nil {
			return err
		}
		if err := insert(tx, id); err != nil {
			return err
		}
		return tx.Commit()
	}
	for name, write := range map[string]func(string) error{
		"Tx":     func(id string) error { return db.Tx(func(tx *Tx) error { return insert(tx, id) }) },
		"Commit": explicit,
	} {
		if err := reader.Exec("BEGIN"); err != nil {
			t.Fatal(err)
		}
		if _, err := reader.Query("SELECT count(*) FROM t"); err != nil {
			t.Fatal(err)
		}
		before := len(ids())
		if err := write("lost"); err == nil || !strings.Contains(err.Error(), "locked") {
			t.Fatalf("%s: a commit beside a reader: %v", name, err)
		}
		if got := ids(); len(got) != before {
			t.Errorf("%s: a write that failed is read back: %v", name, got)
		}
		if err := reader.Exec("COMMIT"); err != nil {
			t.Fatal(err)
		}
		if err := write("kept by " + name); err != nil {
			t.Fatalf("%s: the next transaction: %v", name, err)
		}
	}
	if got := ids(); len(got) != 2 || strings.Contains(strings.Join(got, ","), "lost") {
		t.Fatalf("%v", got)
	}
}

func TestRowValueTypes(t *testing.T) {
	db := openMemory(t)
	mustExec(t, db, "CREATE TABLE t (i INTEGER, r REAL, s TEXT, b BLOB, n)")
	if err := db.Exec("INSERT INTO t VALUES (?, ?, ?, ?, ?)",
		42, 3.14, "hello", []byte{0xDE, 0xAD}, nil); err != nil {
		t.Fatal(err)
	}

	for row := range db.Rows("SELECT i, r, s, b, n FROM t") {
		if row.Err() != nil {
			t.Fatal(row.Err())
		}
		if row.Int64(0) != 42 {
			t.Errorf("int64: got %d", row.Int64(0))
		}
		if row.Float64(1) != 3.14 {
			t.Errorf("float64: got %f", row.Float64(1))
		}
		if row.Text(2) != "hello" {
			t.Errorf("text: got %s", row.Text(2))
		}
		blob := row.Blob(3)
		if len(blob) != 2 || blob[0] != 0xDE || blob[1] != 0xAD {
			t.Errorf("blob: got %v", blob)
		}
		if !row.IsNull(4) {
			t.Errorf("expected null at column 4")
		}
	}
}

func TestFTS5Enabled(t *testing.T) {
	db := openMemory(t)
	if err := db.Exec("CREATE VIRTUAL TABLE docs USING fts5(content)"); err != nil {
		t.Fatalf("FTS5 not available: %v", err)
	}
	mustExec(t, db, "INSERT INTO docs(content) VALUES ('hello world')")
	qr, err := db.Query("SELECT content FROM docs WHERE docs MATCH 'hello'")
	if err != nil {
		t.Fatal(err)
	}
	if len(qr.Rows) != 1 {
		t.Fatalf("expected 1 match, got %d", len(qr.Rows))
	}
	if qr.Rows[0][0] != "hello world" {
		t.Errorf("content = %v", qr.Rows[0][0])
	}
}

func TestOpenDatabaseWithSchema(t *testing.T) {
	ddl := "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT NOT NULL)"
	db, err := OpenDatabase(":memory:", ddl)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })

	mustExec(t, db, "INSERT INTO items (id, name) VALUES (1, 'Widget')")
	qr, err := db.Query("SELECT name FROM items WHERE id = 1")
	if err != nil {
		t.Fatal(err)
	}
	if len(qr.Rows) != 1 || qr.Rows[0][0] != "Widget" {
		t.Fatalf("unexpected rows: %v", qr.Rows)
	}

	// Migrate adds a column.
	if err := db.Migrate("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT NOT NULL, qty INTEGER)"); err != nil {
		t.Fatal(err)
	}
	mustExec(t, db, "UPDATE items SET qty = 10 WHERE id = 1")
	qr, err = db.Query("SELECT qty FROM items WHERE id = 1")
	if err != nil {
		t.Fatal(err)
	}
	if len(qr.Rows) != 1 || qr.Rows[0][0] != int64(10) {
		t.Fatalf("qty after migrate: %v", qr.Rows)
	}
}

func TestSqldeepTranspileOnQuery(t *testing.T) {
	db, err := OpenDatabase(":memory:",
		"CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT, qty INTEGER)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	mustExec(t, db, "INSERT INTO items VALUES (1, 'Widget', 10)")
	mustExec(t, db, "INSERT INTO items VALUES (2, 'Gadget', 25)")

	qr, err := db.Query("SELECT {id, name, qty} FROM items ORDER BY id")
	if err != nil {
		t.Fatal(err)
	}
	if len(qr.Rows) != 2 {
		t.Fatalf("expected 2 rows, got %d", len(qr.Rows))
	}
	// Object literal becomes a JSON column (text or blob depending on SQLite).
	raw := qr.Rows[0][0]
	var s string
	switch v := raw.(type) {
	case string:
		s = v
	case []byte:
		s = string(v)
	default:
		t.Fatalf("expected JSON text/blob, got %T %v", raw, raw)
	}
	if !bytes.Contains([]byte(s), []byte("Widget")) {
		t.Errorf("json missing Widget: %s", s)
	}
}
