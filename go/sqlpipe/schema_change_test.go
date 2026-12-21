// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package sqlpipe

import (
	"fmt"
	"reflect"
	"testing"
)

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

// A schema change never stops Flush or leaves a Live replica with other
// rows, and the application's own tables do not stop the next adoption
// (T155.1). The C++ suite has every kind of change; this is that they reach
// a Go caller.
func TestSchemaChangesBetweenFlushesReachAnAdoptingReplica(t *testing.T) {
	mDB, rDB := openMemory(t), openMemory(t)
	mustExec(t, mDB, `CREATE TABLE t (id INTEGER PRIMARY KEY, a TEXT, b TEXT);
		CREATE TABLE gone (id INTEGER PRIMARY KEY); INSERT INTO t VALUES (1, 'a', 'b')`)
	master, err := NewMaster(mDB, MasterConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer master.Close()
	replica, err := NewReplica(rDB, ReplicaConfig{SchemaPolicy: SchemaAdopt, TableFilter: &TableFilter{Tables: map[string]bool{"t": true, "gone": true}}})
	if err != nil {
		t.Fatal(err)
	}
	defer replica.Close()
	nothing := func(HandleResult) {}
	for range 2 {
		start, err := replica.Converge()
		if err != nil {
			t.Fatal(err)
		}
		run(t, master, replica, []OutMessage{start}, nothing)
	}
	const again = `DROP TABLE t; CREATE TABLE t (id INTEGER PRIMARY KEY, a TEXT)`
	for i, change := range []string{
		// Captured, and then gone with what it was captured from.
		`INSERT INTO gone VALUES (1); DELETE FROM gone; INSERT INTO t VALUES (2, 'x', 'y'); ALTER TABLE t DROP COLUMN b`,
		// The same table again: the schema reads as before.
		`DROP TABLE t; CREATE TABLE t (id INTEGER PRIMARY KEY, a TEXT); INSERT INTO t VALUES (7, 'new')`,
		`ALTER TABLE t ADD COLUMN c TEXT DEFAULT 'c'`,
	} {
		mustExec(t, rDB, fmt.Sprintf(`CREATE TABLE local%d (id INTEGER PRIMARY KEY)`, i))
		mustExec(t, mDB, change)
		down, err := master.Flush()
		if err != nil {
			t.Fatalf("%s: %v", change, err)
		}
		var up []OutMessage
		for _, m := range down {
			hr, err := replica.HandleMessage(m.Msg)
			if err != nil {
				t.Fatal(err)
			}
			up = append(up, hr.Messages...)
		}
		run(t, master, replica, up, nothing)
		want, err := mDB.Query(`SELECT * FROM t ORDER BY id`)
		if err != nil {
			t.Fatal(err)
		}
		got, err := rDB.Query(`SELECT * FROM t ORDER BY id`)
		if err != nil {
			t.Fatal(err)
		}
		if replica.State() != ReplicaLive || !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: state %v, rows %v; the master has %v", change, replica.State(), got, want)
		}
		if i != 1 {
			continue
		}
		// And the same under the replica: it asks for the rows again, and
		// does not offer its sequence as what it holds.
		mustExec(t, rDB, again)
		start, err := replica.Hello()
		if err != nil {
			t.Fatal(err)
		}
		if seq := start.Msg.(HelloMsg).LastSeq; seq != -1 {
			t.Fatalf("offered sequence %d over a table made again", seq)
		}
		run(t, master, replica, []OutMessage{start}, nothing)
		if got, err = rDB.Query(`SELECT * FROM t ORDER BY id`); err != nil {
			t.Fatal(err)
		}
		if replica.State() != ReplicaLive || !reflect.DeepEqual(got, want) {
			t.Fatalf("made again on the replica: state %v, rows %v; the master has %v", replica.State(), got, want)
		}
	}
}
