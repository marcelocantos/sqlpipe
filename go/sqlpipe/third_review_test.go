// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package sqlpipe

import (
	"errors"
	"path/filepath"
	"testing"
)

// The third confirming review (Astra, 2026-12-14). SchemaVersion reads the
// database, and a database another connection holds is an ordinary thing
// to meet. With no error to return it panicked (cv 3912); before that the
// C++ exception ended the process. It is an error now, and the replica
// answers again once the lock is gone.
func TestSchemaVersionReturnsALockedDatabaseAsAnError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.db")
	const schema = `CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)`
	db, err := OpenDatabase(path, schema)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	mustExec(t, db, `PRAGMA journal_mode = DELETE`)
	r, err := NewReplica(db, ReplicaConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	// Its own key: the replica on this database holds "seq".
	m, err := NewMaster(db, MasterConfig{SeqKey: "master_seq"})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if _, err := r.SchemaVersion(); err != nil {
		t.Fatalf("with nothing in the way: %v", err)
	}

	other, err := OpenDatabase(path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	mustExec(t, other, `BEGIN EXCLUSIVE`)

	for name, read := range map[string]func() (SchemaVersion, error){
		"Replica": r.SchemaVersion,
		"Master":  m.SchemaVersion,
	} {
		version, err := read()
		if err == nil {
			t.Fatalf("%s.SchemaVersion read a database locked by another connection: %x", name, version)
		}
		var failure *Error
		if !errors.As(err, &failure) {
			t.Fatalf("%s.SchemaVersion: error = %T %v, want a *sqlpipe.Error", name, err, err)
		}
	}

	mustExec(t, other, `ROLLBACK`)
	if _, err := r.SchemaVersion(); err != nil {
		t.Fatalf("after the lock was released: %v", err)
	}
	if err := r.Reset(); err != nil {
		t.Fatalf("Reset: %v", err)
	}
}

// A table is SQLite's or sqlpipe's own by the literal start of its name.
// As LIKE patterns, 'sqlite_%' and '_sqlpipe_%' also took "SQLite Users"
// and xsqlpipeData: Migrate saw neither in the schema it was given nor in
// the database, so it never created them.
func TestMigrateKeepsTablesThatOnlyLookReserved(t *testing.T) {
	const schema = `
CREATE TABLE "SQLite Users" (id INTEGER PRIMARY KEY, name TEXT);
CREATE TABLE xsqlpipeData (id INTEGER PRIMARY KEY, v TEXT);
CREATE TABLE xsqliftData (id INTEGER PRIMARY KEY, v TEXT);`
	path := filepath.Join(t.TempDir(), "store.db")
	db, err := OpenDatabase(path, schema)
	if err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{`"SQLite Users"`, `xsqlpipeData`, `xsqliftData`} {
		if err := db.Exec(`INSERT INTO ` + table + ` VALUES (1, 'kept')`); err != nil {
			t.Fatalf("%s after the first migration: %v", table, err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	// The same schema again, and then one more column: the rows stay.
	db, err = OpenDatabase(path, schema)
	if err != nil {
		t.Fatalf("migrating to the schema it already has: %v", err)
	}
	defer db.Close()
	if err := db.Migrate(schema + `
CREATE TABLE more (id INTEGER PRIMARY KEY);`); err != nil {
		t.Fatalf("adding a table beside them: %v", err)
	}
	for _, table := range []string{`"SQLite Users"`, `xsqlpipeData`, `xsqliftData`} {
		res, err := db.Query(`SELECT id FROM ` + table)
		if err != nil {
			t.Fatalf("%s: %v", table, err)
		}
		if len(res.Rows) != 1 {
			t.Fatalf("%s: %d rows, want the 1 inserted", table, len(res.Rows))
		}
	}
}
