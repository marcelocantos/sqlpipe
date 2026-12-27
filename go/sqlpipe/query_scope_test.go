// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package sqlpipe

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// answers requires the replica to answer query as the master answers want
// (a query on the master that states what the replica should hold).
func (p *scopedPair) answers(query, want string) {
	p.t.Helper()
	expected, err := p.mDB.Query(want)
	if err != nil {
		p.t.Fatal(err)
	}
	got, err := p.rDB.Query(query)
	if err != nil {
		p.t.Fatal(err)
	}
	if fmt.Sprint(got.Rows) != fmt.Sprint(expected.Rows) {
		p.t.Errorf("replica answers %q with %v, master's %q is %v", query, got.Rows, want, expected.Rows)
	}
}

func TestQueryScopeStatesRowsAndColumns(t *testing.T) {
	db := openMemory(t)
	mustExec(t, db, scopedSchema)
	scope, err := QueryScope(db,
		"SELECT o.total FROM orders o JOIN customers c ON o.customer_id = c.id WHERE c.region = 'EU'")
	if err != nil {
		t.Fatal(err)
	}
	want := (&Scope{}).
		Where("customers", []ScopeTerm{{"region", ScopeEq, []Value{"EU"}}}, nil).
		Project("customers", "id", "region").
		Where("orders", nil, []ScopeFollow{{"customer_id", "customers"}}).
		Project("orders", "customer_id", "total")
	if !bytes.Equal(Serialize(BucketHashesMsg{Scope: scope}), Serialize(BucketHashesMsg{Scope: want})) {
		t.Errorf("QueryScope = %+v, want %+v", *scope, *want)
	}

	// No queries hold nothing.
	if none, err := QueryScope(db); err != nil || len(none.Tables) != 0 {
		t.Errorf("QueryScope() = %+v, %v; want no tables", none, err)
	}

	// A shape outside the rules is refused by rule and construct, never
	// widened.
	for query, rule := range map[string]string{
		"SELECT id FROM customers ORDER BY id LIMIT 1":                   "[no-limit]",
		"SELECT id FROM customers WHERE name = ?":                        "[literals-only]",
		"SELECT id FROM customers WHERE upper(name) = 'ADA'":             "[literal-comparisons]",
		"SELECT c.id FROM customers c JOIN orders o ON o.total = c.name": "[key-joins]",
		"SELECT id FROM nowhere":                                         "[stored-tables]",
	} {
		_, err := QueryScope(db, query)
		var refused *Error
		if !errors.As(err, &refused) || refused.Code != ErrScopeRefused {
			t.Errorf("%q: got %v, want ErrScopeRefused", query, err)
			continue
		}
		if !strings.Contains(refused.Msg, rule) {
			t.Errorf("%q: refusal %q does not name %s", query, refused.Msg, rule)
		}
	}
}

func TestSetQueryScopeHoldsWhatTheQueryReads(t *testing.T) {
	p := newScopedPair(t, MasterViewConfig{}, ReplicaConfig{})
	if err := p.replica.SetQueryScope("SELECT name FROM customers WHERE id > 1"); err != nil {
		t.Fatal(err)
	}
	p.converge()
	held := "SELECT id, name, region FROM customers ORDER BY id"
	want := "SELECT id, name, NULL FROM customers WHERE id > 1 ORDER BY id"
	p.answers(held, want)
	p.same("orders", "0")

	// Writes: one to a column held, one to a column left out, a row in.
	p.write("UPDATE customers SET name = 'Grace H' WHERE id = 2")
	p.write("UPDATE customers SET region = 'ZZ' WHERE id = 3")
	p.write("INSERT INTO customers VALUES (9, 'Barbara', 'US')")
	p.answers(held, want)

	// A refused query changes nothing.
	err := p.replica.SetQueryScope("SELECT name FROM customers LIMIT 1")
	var refused *Error
	if !errors.As(err, &refused) || refused.Code != ErrScopeRefused {
		t.Fatalf("SetQueryScope accepted a LIMIT: %v", err)
	}
	p.converge()
	p.answers(held, want)
}

func TestViewQueriesBoundAReplica(t *testing.T) {
	// The view grants names of EU customers; the replica asks for the lot.
	p := newScopedPair(t, MasterViewConfig{
		LimitQueries: []string{"SELECT name FROM customers WHERE region = 'EU'"},
	}, ReplicaConfig{})
	if err := p.replica.SetScope((&Scope{}).Whole("customers").Whole("orders")); err != nil {
		t.Fatal(err)
	}
	p.converge()
	p.answers("SELECT id, name, region FROM customers ORDER BY id",
		"SELECT id, name, region FROM customers WHERE region = 'EU' ORDER BY id")
	p.same("orders", "0")

	// Fixed queries: the replica holds what they read whatever it asks.
	q := newScopedPair(t, MasterViewConfig{
		FixedQueries: []string{"SELECT body FROM notes WHERE id = 1"},
	}, ReplicaConfig{})
	q.converge()
	q.same("notes", "id = 1")
	q.same("customers", "0")

	// A view's query of a refused shape fails the view, by code.
	master := p.master
	_, err := NewMasterView(master, MasterViewConfig{LimitQueries: []string{"SELECT count(*) FROM notes"}})
	var refused *Error
	if !errors.As(err, &refused) || refused.Code != ErrScopeRefused {
		t.Errorf("NewMasterView accepted an aggregate: %v", err)
	}
	// An empty list is given, and holds nothing; nil is not given.
	e := newScopedPair(t, MasterViewConfig{FixedQueries: []string{}}, ReplicaConfig{})
	e.converge()
	e.same("customers", "0")
}

func TestProjectedScopeJSONAndWire(t *testing.T) {
	scope := (&Scope{}).Whole("customers").Project("customers", "name").Whole("notes").Project("notes")
	text, err := json.Marshal(scope)
	if err != nil {
		t.Fatal(err)
	}
	var back Scope
	if err := json.Unmarshal(text, &back); err != nil {
		t.Fatal(err)
	}
	wire := Serialize(BucketHashesMsg{Scope: scope})
	if !bytes.Equal(Serialize(BucketHashesMsg{Scope: &back}), wire) {
		t.Errorf("projection changed through JSON: %s", text)
	}
	if back.Tables[1].Columns == nil {
		t.Error("an empty projection came back as every column")
	}
	msg, err := Deserialize(wire)
	if err != nil {
		t.Fatal(err)
	}
	if got := Serialize(msg); !bytes.Equal(got, wire) {
		t.Error("a projected scope changed through the wire")
	}
	// A scope with no projection is written in the form older peers read;
	// one with a projection says so in the byte ahead of it.
	base := BucketHashesMsg{ProtocolVersion: ProtocolVersion, Round: 7}
	formAt := len(Serialize(base))
	base.Scope = (&Scope{}).Whole("customers")
	plain := Serialize(base)
	base.Scope = scope
	projected := Serialize(base)
	if plain[formAt] != bucketHashesScope || projected[formAt] != bucketHashesProjectedScope {
		t.Errorf("form bytes %d and %d, want %d and %d", plain[formAt], projected[formAt],
			bucketHashesScope, bucketHashesProjectedScope)
	}
}
