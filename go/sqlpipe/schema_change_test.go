// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package sqlpipe

import "testing"

// One rule says when to notify a QueryWatch: when the result's Changes is
// not empty. A replica that adopts a schema writes no row, yet SELECT *
// over the table now returns another column; the result says so with an
// OpSchema change. These tests follow the documented pattern literally.

// run delivers toMaster to the master and the replies to the replica until
// quiet, calling after on every HandleResult, as the documented loop does.
func run(t *testing.T, master *Master, replica *Replica, toMaster []OutMessage, after func(HandleResult)) {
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
				after(hr)
				next = append(next, hr.Messages...)
			}
		}
		toMaster = next
	}
}

func TestAdoptedSchemaIsAChangeThatNotifiesAWatch(t *testing.T) {
	mDB, rDB := openMemory(t), openMemory(t)
	if err := mDB.Exec("CREATE TABLE t (id INTEGER PRIMARY KEY, a TEXT, b TEXT)"); err != nil {
		t.Fatal(err)
	}
	if err := rDB.Exec("CREATE TABLE t (id INTEGER PRIMARY KEY, a TEXT)"); err != nil {
		t.Fatal(err)
	}
	master, err := NewMaster(mDB, MasterConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer master.Close()
	replica, err := NewReplica(rDB, ReplicaConfig{SchemaPolicy: SchemaAdopt})
	if err != nil {
		t.Fatal(err)
	}
	defer replica.Close()
	w, err := NewQueryWatch(rDB)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	initial, err := w.Subscribe("SELECT * FROM t")
	if err != nil {
		t.Fatal(err)
	}
	if len(initial.Columns) != 2 {
		t.Fatalf("initial columns %v", initial.Columns)
	}

	// The documented pattern: Notify when len(hr.Changes) > 0.
	var seen [][]string
	var schemaChanges, other int
	after := func(hr HandleResult) {
		for _, ev := range hr.Changes {
			if ev.Op == OpSchema && ev.Table == "t" {
				schemaChanges++
			} else {
				other++
			}
		}
		if len(hr.Changes) > 0 {
			results, err := w.Notify()
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range results {
				seen = append(seen, r.Columns)
			}
		}
	}
	hello, err := replica.Hello()
	if err != nil {
		t.Fatal(err)
	}
	run(t, master, replica, []OutMessage{hello}, after)
	round, err := replica.Converge() // adopting resets the replica to Init
	if err != nil {
		t.Fatal(err)
	}
	run(t, master, replica, []OutMessage{round}, after)

	if replica.State() != ReplicaLive {
		t.Fatalf("state %v", replica.State())
	}
	if len(seen) != 1 || len(seen[0]) != 3 {
		t.Fatalf("the watch was told %v; want the new column, once", seen)
	}
	if schemaChanges != 1 || other != 0 {
		t.Fatalf("schema changes %d, others %d; want one change and no row", schemaChanges, other)
	}
}

func TestResyncThatFindsNothingReportsNothing(t *testing.T) {
	const schema = "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)"
	mDB, rDB := openMemory(t), openMemory(t)
	for _, db := range []*Database{mDB, rDB} {
		if err := db.Exec(schema); err != nil {
			t.Fatal(err)
		}
	}
	if err := mDB.Exec("INSERT INTO t VALUES (1, 'one'), (2, 'two')"); err != nil {
		t.Fatal(err)
	}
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

	changes := 0
	count := func(hr HandleResult) { changes += len(hr.Changes) }
	round, err := replica.Converge()
	if err != nil {
		t.Fatal(err)
	}
	run(t, master, replica, []OutMessage{round}, count)
	if replica.State() != ReplicaLive || changes != 2 {
		t.Fatalf("state %v with %d changes after the first round", replica.State(), changes)
	}

	changes = 0
	for i := 0; i < 3; i++ {
		round, err = replica.Converge()
		if err != nil {
			t.Fatal(err)
		}
		run(t, master, replica, []OutMessage{round}, count)
		if replica.State() != ReplicaLive {
			t.Fatalf("state %v", replica.State())
		}
	}
	if changes != 0 {
		t.Fatalf("an identical resync reported %d changes", changes)
	}
}
