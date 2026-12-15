// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package sqlpipe

import "testing"

func TestQueryWatchCommittedDependencies(t *testing.T) {
	db, err := OpenDatabase(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	exec := func(sql string) {
		t.Helper()
		if err := db.Exec(sql); err != nil {
			t.Fatal(err)
		}
	}
	exec("CREATE TABLE items(id INTEGER PRIMARY KEY, value TEXT); CREATE TABLE other(id INTEGER PRIMARY KEY); INSERT INTO items VALUES(1,'first')")
	w, err := NewQueryWatch(db)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	// An empty notification means nothing was delivered. (This query once
	// carried hex(randomblob(16)) to show it was not even evaluated; a
	// query that calls such a function is now evaluated at every notify,
	// as it must be. That a narrowed query is not run is held by counting
	// runs in tests/test_fifth_review.cpp. The steps inside a transaction
	// still tell: evaluated there, the query would see the uncommitted
	// value.)
	initial, err := w.Subscribe("SELECT {value} FROM items WHERE id=1")
	if err != nil {
		t.Fatal(err)
	}
	expect := func(count int) {
		t.Helper()
		results, err := w.Notify()
		if err != nil {
			t.Fatal(err)
		}
		if len(results) != count {
			t.Fatalf("results=%+v, want %d", results, count)
		}
	}
	if len(initial.Rows) != 1 {
		t.Fatal("missing initial result")
	}
	expect(0)
	exec("INSERT INTO other VALUES(1)")
	expect(0)
	exec("UPDATE items SET value='first' WHERE id=1")
	expect(0)
	exec("BEGIN; UPDATE items SET value='rolled back' WHERE id=1")
	expect(0)
	exec("ROLLBACK")
	expect(0)
	exec("SAVEPOINT test; UPDATE items SET value='savepoint' WHERE id=1; ROLLBACK TO test; RELEASE test")
	expect(0)
	exec("BEGIN; UPDATE items SET value='second' WHERE id=1")
	expect(0)
	exec("COMMIT")
	expect(1)
	exec("INSERT INTO items VALUES(2,'another row of the same table')")
	expect(0)
	exec("UPDATE items SET value='again' WHERE id=1")
	expect(1)
	if err := w.Unsubscribe(initial.ID); err != nil {
		t.Fatal(err)
	}
	exec("UPDATE items SET value='third' WHERE id=1")
	expect(0)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Notify(); err == nil {
		t.Fatal("closed watch accepted notify")
	}
}

func TestQueryWatchSuppressesUnchangedProjection(t *testing.T) {
	db, err := OpenDatabase(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Exec("CREATE TABLE items(id INTEGER PRIMARY KEY, value TEXT); INSERT INTO items VALUES(1,'first')"); err != nil {
		t.Fatal(err)
	}
	w, err := NewQueryWatch(db)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if _, err := w.Subscribe("SELECT count(*) FROM items"); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Notify(); err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("UPDATE items SET value='second'"); err != nil {
		t.Fatal(err)
	}
	results, err := w.Notify()
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 0 {
		t.Fatalf("unchanged count emitted: %+v", results)
	}
}

func TestQueryWatchSurvivesTableReplacement(t *testing.T) {
	db, err := OpenDatabase(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Exec("CREATE TABLE items(id INTEGER PRIMARY KEY, value TEXT); INSERT INTO items VALUES(1,'old')"); err != nil {
		t.Fatal(err)
	}
	w, err := NewQueryWatch(db)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if _, err := w.Subscribe("SELECT value FROM items"); err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("BEGIN; DROP TABLE items; CREATE TABLE items(id INTEGER PRIMARY KEY, value TEXT); INSERT INTO items VALUES(1,'new'); COMMIT"); err != nil {
		t.Fatal(err)
	}
	result, err := w.Notify()
	if err != nil {
		t.Fatal(err)
	}
	if len(result) != 1 || result[0].Rows[0][0] != "new" {
		t.Fatalf("replacement: %+v", result)
	}
}

func TestQueryWatchSurvivesPeerClose(t *testing.T) {
	db, err := OpenDatabase(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Exec("CREATE TABLE items(id INTEGER PRIMARY KEY, value TEXT); INSERT INTO items VALUES(1,'old')"); err != nil {
		t.Fatal(err)
	}
	w, err := NewQueryWatch(db)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if _, err := w.Subscribe("SELECT value FROM items"); err != nil {
		t.Fatal(err)
	}
	p, err := NewPeer(db, PeerConfig{OwnedTables: map[string]bool{"items": true}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Start(); err != nil {
		t.Fatal(err)
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("UPDATE items SET value='new'"); err != nil {
		t.Fatal(err)
	}
	result, err := w.Notify()
	if err != nil {
		t.Fatal(err)
	}
	if len(result) != 1 {
		t.Fatalf("after peer close: %+v", result)
	}
}

func TestQueryWatchScalarSubqueryAndTransactionBoundary(t *testing.T) {
	db, err := OpenDatabase(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	exec := func(sql string) {
		t.Helper()
		if err := db.Exec(sql); err != nil {
			t.Fatal(err)
		}
	}
	exec("CREATE TABLE providers(id INTEGER PRIMARY KEY, provider TEXT, status TEXT); INSERT INTO providers VALUES(1,'claude','available'); CREATE TABLE overrides(id INTEGER PRIMARY KEY,label TEXT); INSERT INTO overrides VALUES(1,'first')")
	w, err := NewQueryWatch(db)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	initial, err := w.Subscribe("SELECT {status, label: (SELECT label FROM overrides WHERE id=1)} FROM providers WHERE provider='claude'")
	if err != nil {
		t.Fatal(err)
	}
	exec("UPDATE overrides SET label='second' WHERE id=1")
	result, err := w.Notify()
	if err != nil {
		t.Fatal(err)
	}
	if len(result) != 1 || result[0].ID != initial.ID {
		t.Fatalf("scalar subquery failed to invalidate: %+v", result)
	}
	exec("BEGIN")
	if _, err := w.Subscribe("SELECT count(*) FROM providers"); err == nil {
		t.Fatal("subscription accepted uncommitted initial state")
	}
	exec("ROLLBACK")
}

func TestQueryWatchRuntimeErrorsPreserveRetry(t *testing.T) {
	db, err := OpenDatabase(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	exec := func(sql string) {
		t.Helper()
		if err := db.Exec(sql); err != nil {
			t.Fatal(err)
		}
	}
	exec(`CREATE TABLE items(id INTEGER PRIMARY KEY,value TEXT); INSERT INTO items VALUES(1,'{')`)
	w, err := NewQueryWatch(db)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	query := `SELECT json_extract(value,'$.x') FROM items`
	if _, err := w.Subscribe(query); err == nil {
		t.Fatal("malformed initial JSON reported success")
	}
	exec(`UPDATE items SET value='{"x":1}'`)
	first, err := w.Subscribe(`SELECT value FROM items`)
	if err != nil {
		t.Fatal(err)
	}
	broken, err := w.Subscribe(query)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Notify(); err != nil {
		t.Fatal(err)
	}
	exec(`UPDATE items SET value='{'`)
	results, err := w.Notify()
	if err != nil {
		t.Fatal(err)
	}
	if failures := w.Failures(); len(failures) != 1 || failures[0].ID != broken.ID {
		t.Fatalf("malformed live JSON did not report the failed subscription: %+v", failures)
	}
	if len(results) != 1 || results[0].ID != first.ID || results[0].Rows[0][0] != "{" {
		t.Fatalf("healthy query was not published with the diagnostic: %+v", results)
	}

	// Restore the same value as the last good result. The failed query's
	// hash was invalidated, so it must be delivered again.
	exec(`UPDATE items SET value='{"x":1}'`)
	results, err = w.Notify()
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 2 || results[0].ID != first.ID || results[1].ID != broken.ID {
		t.Fatalf("repair did not publish both queries: %+v", results)
	}
	if failures := w.Failures(); len(failures) != 0 {
		t.Fatalf("repair left active failures: %+v", failures)
	}
}

func TestQueryWatchReportsLocalFailureWithHealthyResults(t *testing.T) {
	db, err := OpenDatabase(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	exec := func(sql string) {
		t.Helper()
		if err := db.Exec(sql); err != nil {
			t.Fatal(err)
		}
	}
	exec(`CREATE TABLE t(id INTEGER PRIMARY KEY, v INTEGER);
          CREATE TABLE u(id INTEGER PRIMARY KEY, doc TEXT);
          INSERT INTO t VALUES(1,1); INSERT INTO u VALUES(1,'{"a":7}');`)
	w, err := NewQueryWatch(db)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	good, err := w.Subscribe("SELECT v FROM t")
	if err != nil {
		t.Fatal(err)
	}
	bad, err := w.Subscribe("SELECT json_extract(doc, '$.a') AS value FROM u")
	if err != nil {
		t.Fatal(err)
	}

	check := func(query string, want SubscriptionID, faults int) {
		t.Helper()
		exec(query)
		results, err := w.Notify()
		if err != nil || len(results) != 1 || results[0].ID != want {
			t.Fatalf("results=%+v, err=%v, want result for %v", results, err, want)
		}
		failures := w.Failures()
		if len(failures) != faults || (faults > 0 && failures[0].ID != bad.ID) {
			t.Fatalf("failures=%+v, want %d for %v", failures, faults, bad.ID)
		}
	}
	check("UPDATE t SET v=2; UPDATE u SET doc='not json'", good.ID, 1)
	check("UPDATE t SET v=3", good.ID, 0)
	check(`UPDATE u SET doc='{"a":7}'`, bad.ID, 0)
}
