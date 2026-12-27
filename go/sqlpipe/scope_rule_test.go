// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package sqlpipe

import (
	"errors"
	"strings"
	"testing"
)

// The builders name a table as SQLite does. Whole("Customers") followed by
// Project("customers") was two tables: the projection named nothing, and
// the table crossed with every column (Astra review, 2026-12-27).
func TestScopeBuildersNameATableAsSQLiteDoes(t *testing.T) {
	limit := (&Scope{}).Whole("Customers").Project("customers", "name")
	if len(limit.Tables) != 1 || limit.Tables[0].Columns == nil {
		t.Fatalf("Whole and Project in two spellings made %+v", limit.Tables)
	}
	limit.Where("CUSTOMERS", []ScopeTerm{{"region", ScopeEq, []Value{"EU"}}}, nil)
	if len(limit.Tables) != 1 || len(limit.Tables[0].AnyOf) != 2 {
		t.Fatalf("Where in a third spelling made %+v", limit.Tables)
	}
	if err := limit.Err(); err != nil {
		t.Fatal(err)
	}

	p := newScopedPair(t, MasterViewConfig{
		Limit: (&Scope{}).Whole("Customers").Project("customers", "name"),
	}, ReplicaConfig{})
	p.converge()
	p.answers("SELECT id, name, region FROM customers ORDER BY id",
		"SELECT id, name, NULL FROM customers ORDER BY id")
	p.write("UPDATE customers SET region = 'ZZ', name = 'Ada L' WHERE id = 1")
	p.answers("SELECT id, name, region FROM customers ORDER BY id",
		"SELECT id, name, NULL FROM customers ORDER BY id")
}

// A projection of a table the scope does not list is a mistake that is
// kept and refused where the scope is used, not a projection of nothing.
func TestProjectingAnUnlistedTableIsRefused(t *testing.T) {
	bad := (&Scope{}).Whole("customers").Project("orders", "total").Whole("orders")
	var invalid *Error
	if err := bad.Err(); !errors.As(err, &invalid) || invalid.Code != ErrInvalidState ||
		!strings.Contains(invalid.Msg, "orders") {
		t.Fatalf("Err() = %v, want ErrInvalidState naming orders", bad.Err())
	}
	p := newScopedPair(t, MasterViewConfig{}, ReplicaConfig{})
	if err := p.replica.SetScope(bad); !errors.As(err, &invalid) || invalid.Code != ErrInvalidState {
		t.Errorf("SetScope took the scope: %v", err)
	}
	for _, config := range []MasterViewConfig{{Limit: bad}, {Fixed: bad}} {
		view, err := NewMasterView(p.master, config)
		if !errors.As(err, &invalid) || invalid.Code != ErrInvalidState {
			t.Errorf("NewMasterView took the scope: %v", err)
		}
		if view != nil {
			view.Close()
		}
	}
	// Nothing was set: the replica still asks for, and gets, everything.
	p.converge()
	p.same("orders", "1")
}

// A list of queries is one scope only where that says exactly what the
// queries do; a view's rows go out only under a scope it has granted.
func TestQueryListsAndGrants(t *testing.T) {
	db := openMemory(t)
	mustExec(t, db, scopedSchema)
	_, err := QueryScope(db,
		"SELECT name FROM customers WHERE id = 1", "SELECT region FROM customers WHERE id = 2")
	var refused *Error
	if !errors.As(err, &refused) || refused.Code != ErrScopeRefused ||
		!strings.Contains(refused.Msg, "[same-columns]") {
		t.Errorf("two queries with different columns of one table: %v", err)
	}
	// A refused text runs nothing on the caller's connection.
	if _, err := QueryScope(db, "PRAGMA reverse_unordered_selects = ON"); !errors.As(err, &refused) ||
		refused.Code != ErrScopeRefused {
		t.Errorf("a PRAGMA: %v", err)
	}
	if res, err := db.Query("PRAGMA reverse_unordered_selects"); err != nil || res.Rows[0][0] != int64(0) {
		t.Errorf("the refused PRAGMA ran: %v, %v", res, err)
	}

	// Before its first round a view passes no changeset.
	p := newScopedPair(t, MasterViewConfig{
		LimitQueries: []string{"SELECT name FROM customers WHERE region = 'EU'"},
	}, ReplicaConfig{})
	mustExec(t, p.mDB, "INSERT INTO customers VALUES (20, 'Early', 'EU')")
	flushed, err := p.master.Flush()
	if err != nil {
		t.Fatal(err)
	}
	share, err := p.view.Filter(flushed)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range share {
		if _, ok := m.Msg.(ChangesetMsg); ok {
			t.Errorf("a changeset before the view's first round: %+v", m.Msg)
		}
	}
	// The round grants: the rows the limit's query reads, the early one
	// among them, with the columns it reads (name, and region for its WHERE).
	p.converge()
	p.answers("SELECT id, name, region FROM customers ORDER BY id",
		"SELECT id, name, region FROM customers WHERE region = 'EU' ORDER BY id")
	p.same("orders", "0")
}
