// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package sqlpipe

import (
	"path/filepath"
	"strings"
	"testing"
)

// The fourth confirming review (Astra, 2026-12-15). Which tables are the
// application's was asked of SQL with LIKE, and LIKE answers by PRAGMA
// case_sensitive_like: with it on, _SQLPIPE_LOCAL was the application's,
// and a migration planned around a table that is sqlpipe's. The test is
// made on the name now, by reservedTable, as C++ detail::reserved_table
// makes it.
func TestMigrateKnowsItsOwnTablesWhateverLikeIsSetTo(t *testing.T) {
	for _, setting := range []string{"ON", "OFF"} {
		path := filepath.Join(t.TempDir(), "store-"+setting+".db")
		db, err := OpenDatabase(path, `CREATE TABLE t (id INTEGER PRIMARY KEY)`)
		if err != nil {
			t.Fatal(err)
		}
		mustExec(t, db, `CREATE TABLE _SQLPIPE_LOCAL (id INTEGER PRIMARY KEY, v TEXT)`)
		mustExec(t, db, `INSERT INTO _SQLPIPE_LOCAL VALUES (1, 'kept')`)
		mustExec(t, db, `PRAGMA case_sensitive_like = `+setting)

		ddl, err := appSchemaSQL(db.db)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(ddl, "_SQLPIPE_LOCAL") {
			t.Errorf("case_sensitive_like=%s: the application's schema has sqlpipe's own table: %s",
				setting, ddl)
		}
		if err := db.Migrate(`CREATE TABLE t (id INTEGER PRIMARY KEY, note TEXT)`); err != nil {
			t.Errorf("case_sensitive_like=%s: Migrate: %v", setting, err)
		}
		res, err := db.Query(`SELECT v FROM _SQLPIPE_LOCAL`)
		if err != nil {
			t.Fatalf("case_sensitive_like=%s: %v", setting, err)
		}
		if len(res.Rows) != 1 {
			t.Errorf("case_sensitive_like=%s: _SQLPIPE_LOCAL has %d rows, want the 1 inserted",
				setting, len(res.Rows))
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestReservedTableIsTheLiteralPrefixInAnyCase(t *testing.T) {
	for name, want := range map[string]bool{
		"sqlite_sequence": true, "SQLITE_STAT1": true, "_sqlpipe_meta": true,
		"_SqlPipe_Local": true, "_sqlift_state": true, "_SQLIFT_X": true,
		"SQLite Users": false, "xsqlpipeData": false, "xsqliftData": false,
		"sqlite": false, "_sqlpipe": false, "": false, "notes": false,
		// Only A-Z fold: the Kelvin sign is not k, and ſ is not s.
		"ſqlite_x": false,
	} {
		if got := reservedTable(name); got != want {
			t.Errorf("reservedTable(%q) = %v, want %v", name, got, want)
		}
	}
}
