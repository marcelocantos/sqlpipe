// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0

package sqlpipe

import "testing"

// pumpReplica hands the replica's messages to the master and the master's
// answers to the replica until both are quiet.
func pumpReplica(t *testing.T, master *Master, replica *Replica, toMaster []OutMessage) {
	t.Helper()
	for guard := 0; len(toMaster) > 0; guard++ {
		if guard > 100 {
			t.Fatal("the exchange does not settle")
		}
		var next []OutMessage
		for _, out := range toMaster {
			answers, err := master.HandleMessage(out.Msg)
			if err != nil {
				t.Fatal(err)
			}
			for _, answer := range answers {
				hr, err := replica.HandleMessage(answer.Msg)
				if err != nil {
					t.Fatal(err)
				}
				next = append(next, hr.Messages...)
			}
		}
		toMaster = next
	}
}

// A replica that offers protocol 7 sends what a master older than v0.38.0
// can read: its version, and no round id.
func TestReplicaConfigProtocolVersion(t *testing.T) {
	const schema = "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)"
	mDB, rDB := openMemory(t), openMemory(t)
	for _, db := range []*Database{mDB, rDB} {
		if err := db.Exec(schema); err != nil {
			t.Fatal(err)
		}
	}
	if err := mDB.Exec("INSERT INTO t VALUES (1, 'a')"); err != nil {
		t.Fatal(err)
	}
	master, err := NewMaster(mDB, MasterConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer master.Close()
	replica, err := NewReplica(rDB, ReplicaConfig{ProtocolVersion: 7})
	if err != nil {
		t.Fatal(err)
	}
	defer replica.Close()

	out, err := replica.Converge()
	if err != nil {
		t.Fatal(err)
	}
	buckets, ok := out.Msg.(BucketHashesMsg)
	if !ok {
		t.Fatalf("converge sent %T", out.Msg)
	}
	if buckets.ProtocolVersion != 7 || buckets.Round != 0 {
		t.Fatalf("offered version %d with round %d; want 7 and no round id",
			buckets.ProtocolVersion, buckets.Round)
	}
	pumpReplica(t, master, replica, []OutMessage{out})
	if replica.State() != ReplicaLive {
		t.Fatalf("state %v after converging at protocol 7", replica.State())
	}
}

// The schema policy reaches the replica: refusing is the default, and
// adopting takes the master's new column and its rows.
func TestReplicaConfigSchemaPolicy(t *testing.T) {
	for _, tc := range []struct {
		name   string
		policy SchemaPolicy
		adopts bool
	}{{"refuse", SchemaRefuse, false}, {"adopt", SchemaAdopt, true}} {
		t.Run(tc.name, func(t *testing.T) {
			mDB, rDB := openMemory(t), openMemory(t)
			if err := mDB.Exec("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT, w TEXT)"); err != nil {
				t.Fatal(err)
			}
			if err := rDB.Exec("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)"); err != nil {
				t.Fatal(err)
			}
			if err := mDB.Exec("INSERT INTO t VALUES (1, 'a', 'W')"); err != nil {
				t.Fatal(err)
			}
			master, err := NewMaster(mDB, MasterConfig{})
			if err != nil {
				t.Fatal(err)
			}
			defer master.Close()
			replica, err := NewReplica(rDB, ReplicaConfig{SchemaPolicy: tc.policy})
			if err != nil {
				t.Fatal(err)
			}
			defer replica.Close()

			// The first round is refused on the schema. A replica that
			// adopts migrates and is ready to start again.
			out, err := replica.Converge()
			if err != nil {
				t.Fatal(err)
			}
			pumpReplica(t, master, replica, []OutMessage{out})
			if !tc.adopts {
				if replica.State() != ReplicaError {
					t.Fatalf("state %v; a replica that refuses stops", replica.State())
				}
				return
			}
			out, err = replica.Converge()
			if err != nil {
				t.Fatal(err)
			}
			pumpReplica(t, master, replica, []OutMessage{out})
			if replica.State() != ReplicaLive {
				t.Fatalf("state %v after adopting", replica.State())
			}
			rows, err := rDB.Query("SELECT w FROM t WHERE id = 1")
			if err != nil {
				t.Fatal(err)
			}
			if len(rows.Rows) != 1 || rows.Rows[0][0] != "W" {
				t.Fatalf("rows after adopting: %v", rows.Rows)
			}
		})
	}
}
