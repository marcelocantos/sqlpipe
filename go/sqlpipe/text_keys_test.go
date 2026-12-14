// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package sqlpipe

import (
	"fmt"
	"testing"
)

// A table keyed by text syncs through the Go binding: a row's identity is
// its key, not the rowid each database assigns (docs/principles.md).
func TestTextPrimaryKeySync(t *testing.T) {
	mDB := openMemory(t)
	rDB := openMemory(t)
	const schema = "CREATE TABLE topics (id TEXT PRIMARY KEY NOT NULL, title TEXT)"
	mustExec(t, mDB, schema)
	mustExec(t, rDB, schema)
	mustExec(t, mDB, "INSERT INTO topics VALUES ('t-alpha','A'),('t-bravo','B'),('t-charlie','C')")
	// Different insertion order and a stale row: rowids disagree.
	mustExec(t, rDB, "INSERT INTO topics VALUES ('t-charlie','old'),('t-zulu','gone')")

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
		t.Fatalf("replica state = %d, want Live", r.State())
	}

	rows := func(db *Database) string {
		res, err := db.Query("SELECT group_concat(id || '=' || title, ',') FROM (SELECT * FROM topics ORDER BY id)")
		if err != nil {
			t.Fatal(err)
		}
		return fmt.Sprint(res.Rows)
	}
	if got, want := rows(rDB), rows(mDB); got != want {
		t.Fatalf("after converge: replica %s, master %s", got, want)
	}

	mustExec(t, mDB, "UPDATE topics SET title = 'B2' WHERE id = 't-bravo'")
	mustExec(t, mDB, "DELETE FROM topics WHERE id = 't-alpha'")
	msgs, err := m.Flush()
	if err != nil {
		t.Fatal(err)
	}
	for _, out := range msgs {
		if _, err := r.HandleMessage(out.Msg); err != nil {
			t.Fatal(err)
		}
	}
	if got, want := rows(rDB), rows(mDB); got != want || want != "[[t-bravo=B2,t-charlie=C]]" {
		t.Fatalf("after changes: replica %s, master %s", got, want)
	}
}
