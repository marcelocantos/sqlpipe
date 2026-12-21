// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package sqlpipe

import (
	"fmt"
	"testing"
)

const scopedSchema = `
CREATE TABLE customers (id INTEGER PRIMARY KEY, name TEXT, region TEXT);
CREATE TABLE orders (id INTEGER PRIMARY KEY, customer_id INTEGER, total REAL);
CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT);`

const scopedData = `
INSERT INTO customers VALUES (1, 'Ada', 'EU'), (2, 'Grace', 'US'), (3, 'Linus', 'EU'), (4, 'Ken', 'APAC');
INSERT INTO orders VALUES (10, 1, 5.0), (11, 1, 6.5), (12, 2, 7.0), (13, 3, 8.0), (14, 4, 9.0);
INSERT INTO notes VALUES (1, 'public'), (2, 'also public');`

// scopedPair is a master with data, an empty replica, and a view between
// them. Every message crosses the Go codec on its way in and out.
type scopedPair struct {
	t       *testing.T
	mDB     *Database
	rDB     *Database
	master  *Master
	view    *MasterView
	replica *Replica
}

func newScopedPair(t *testing.T, vc MasterViewConfig, rc ReplicaConfig) *scopedPair {
	t.Helper()
	p := &scopedPair{t: t, mDB: openMemory(t), rDB: openMemory(t)}
	mustExec(t, p.mDB, scopedSchema)
	mustExec(t, p.mDB, scopedData)
	mustExec(t, p.rDB, scopedSchema)
	var err error
	if p.master, err = NewMaster(p.mDB, MasterConfig{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.master.Close() })
	if p.view, err = NewMasterView(p.master, vc); err != nil {
		t.Fatal(err)
	}
	// Registered after the master's cleanup, so it runs first.
	t.Cleanup(func() { p.view.Close() })
	if p.replica, err = NewReplica(p.rDB, rc); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.replica.Close() })
	return p
}

// pump carries messages between replica and view until both are quiet.
func (p *scopedPair) pump(toMaster []OutMessage) {
	p.t.Helper()
	for guard := 0; len(toMaster) > 0; guard++ {
		if guard > 200 {
			p.t.Fatal("replica and view never went quiet")
		}
		var next []OutMessage
		for _, out := range toMaster {
			replies, err := p.view.HandleMessage(out.Msg)
			if err != nil {
				p.t.Fatal(err)
			}
			for _, reply := range replies {
				hr, err := p.replica.HandleMessage(reply.Msg)
				if err != nil {
					p.t.Fatal(err)
				}
				next = append(next, hr.Messages...)
			}
		}
		toMaster = next
	}
}

func (p *scopedPair) converge() {
	p.t.Helper()
	probe, err := p.replica.Converge()
	if err != nil {
		p.t.Fatal(err)
	}
	p.pump([]OutMessage{probe})
	if got := p.replica.State(); got != ReplicaLive {
		p.t.Fatalf("replica state %d after converge, want Live", got)
	}
}

// write runs sql on the master and hands the replica its share of the flush.
func (p *scopedPair) write(sql string) {
	p.t.Helper()
	mustExec(p.t, p.mDB, sql)
	flushed, err := p.master.Flush()
	if err != nil {
		p.t.Fatal(err)
	}
	share, err := p.view.Filter(flushed)
	if err != nil {
		p.t.Fatal(err)
	}
	var back []OutMessage
	for _, m := range share {
		hr, err := p.replica.HandleMessage(m.Msg)
		if err != nil {
			p.t.Fatal(err)
		}
		back = append(back, hr.Messages...)
	}
	p.pump(back)
}

// same requires the replica's rows of table to be exactly the rows where
// selects on the master.
func (p *scopedPair) same(table, where string) {
	p.t.Helper()
	want, err := p.mDB.Query(fmt.Sprintf("SELECT * FROM %s WHERE %s ORDER BY id", table, where))
	if err != nil {
		p.t.Fatal(err)
	}
	got, err := p.rDB.Query(fmt.Sprintf("SELECT * FROM %s ORDER BY id", table))
	if err != nil {
		p.t.Fatal(err)
	}
	if fmt.Sprint(got.Rows) != fmt.Sprint(want.Rows) {
		p.t.Errorf("%s: replica holds %v, master's %q is %v", table, got.Rows, where, want.Rows)
	}
}

const (
	euCustomers = "region = 'EU'"
	euOrders    = "customer_id IN (SELECT id FROM customers WHERE region = 'EU')"
)

func euScope() *Scope {
	s := &Scope{}
	s.Where("customers", []ScopeTerm{{"region", ScopeEq, []Value{"EU"}}}, nil)
	s.Where("orders", nil, []ScopeFollow{{"customer_id", "customers"}})
	return s
}

func TestScopedReplicaHoldsItsScope(t *testing.T) {
	p := newScopedPair(t, MasterViewConfig{}, ReplicaConfig{})
	if p.view.Scoped() {
		t.Error("a view with no limit and no request is scoped")
	}
	if err := p.replica.SetScope(euScope()); err != nil {
		t.Fatal(err)
	}
	p.converge()
	if !p.view.Scoped() {
		t.Error("view is not scoped after a scoped round")
	}
	check := func() {
		t.Helper()
		p.same("customers", euCustomers)
		p.same("orders", euOrders)
		p.same("notes", "0")
	}
	check()

	// Live: a row in scope changes, one enters by its parent, one leaves.
	p.write("UPDATE orders SET total = 50 WHERE id = 10")
	check()
	p.write("UPDATE customers SET region = 'EU' WHERE id = 2")
	check()
	p.write("UPDATE customers SET region = 'US' WHERE id = 1")
	check()
	p.write("INSERT INTO orders VALUES (20, 3, 1.0), (21, 4, 2.0)")
	check()
	p.write("DELETE FROM orders WHERE id = 13")
	check()
	if got, want := p.replica.CurrentSeq(), p.master.CurrentSeq(); got != want {
		t.Errorf("replica seq %d, master %d", got, want)
	}

	// The scope read back is the scope set.
	got, err := p.replica.Scope()
	if err != nil || got == nil {
		t.Fatalf("Scope() = %v, %v", got, err)
	}
	if fmt.Sprint(*got) != fmt.Sprint(*euScope()) {
		t.Errorf("Scope() = %+v, want %+v", *got, *euScope())
	}

	// A wider scope is served by the next converge; nil is everything.
	wider := euScope()
	wider.Whole("notes")
	if err := p.replica.SetScope(wider); err != nil {
		t.Fatal(err)
	}
	p.converge()
	p.same("notes", "1")
	p.same("orders", euOrders)
	if err := p.replica.SetScope(nil); err != nil {
		t.Fatal(err)
	}
	p.converge()
	for _, table := range []string{"customers", "orders", "notes"} {
		p.same(table, "1")
	}
	if got, err := p.replica.Scope(); err != nil || got != nil {
		t.Errorf("Scope() after SetScope(nil) = %v, %v", got, err)
	}
}

func TestScopedViewLimitAndFixed(t *testing.T) {
	limit := &Scope{}
	limit.Where("customers", []ScopeTerm{{"region", ScopeIn, []Value{"EU", "US"}}}, nil)
	limit.Where("orders", []ScopeTerm{{"total", ScopeGt, []Value{6.0}}}, nil)

	// A replica that asks for everything gets the limit, and no more.
	p := newScopedPair(t, MasterViewConfig{Limit: limit}, ReplicaConfig{})
	p.converge()
	p.same("customers", "region IN ('EU', 'US')")
	p.same("orders", "total > 6.0")
	p.same("notes", "0")
	// What it asks for is narrowed to the limit.
	if err := p.replica.SetScope(euScope()); err != nil {
		t.Fatal(err)
	}
	p.converge()
	p.same("customers", euCustomers)
	p.same("orders", "total > 6.0 AND "+euOrders)

	// A fixed scope ignores the request.
	f := newScopedPair(t, MasterViewConfig{Fixed: euScope()}, ReplicaConfig{})
	ask := &Scope{}
	ask.Whole("notes")
	if err := f.replica.SetScope(ask); err != nil {
		t.Fatal(err)
	}
	f.converge()
	f.same("customers", euCustomers)
	f.same("orders", euOrders)

	// A scope that names what the database does not have is refused.
	bad := &Scope{}
	bad.Whole("nowhere")
	if _, err := NewMasterView(p.master, MasterViewConfig{Limit: bad}); err == nil {
		t.Error("a view was built with a limit on a table the master does not have")
	}
	if err := p.replica.SetScope(bad); err != nil {
		t.Fatal(err)
	}
	probe, err := p.replica.Converge()
	if err != nil {
		t.Fatal(err)
	}
	replies, err := p.view.HandleMessage(probe.Msg)
	if err != nil {
		t.Fatal(err)
	}
	if len(replies) != 1 {
		t.Fatalf("%d replies to a bad scope, want one error", len(replies))
	}
	if e, ok := replies[0].Msg.(ErrorMsg); !ok || e.Code != ErrProtocol {
		t.Errorf("reply to a bad scope is %+v, want a protocol error", replies[0].Msg)
	}
}

func TestScopeOfQueryAndScopeQueries(t *testing.T) {
	p := newScopedPair(t, MasterViewConfig{}, ReplicaConfig{})
	scope, err := ScopeOfQuery(p.mDB,
		"SELECT o.id FROM orders o JOIN customers c ON o.customer_id = c.id WHERE c.region = 'EU'")
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(*scope) != fmt.Sprint(*euScope()) {
		t.Errorf("ScopeOfQuery = %+v, want %+v", *scope, *euScope())
	}
	if _, err := ScopeOfQuery(p.mDB, "SELECT * FROM nowhere"); err == nil {
		t.Error("ScopeOfQuery accepted a query on a missing table")
	}

	// No queries: nothing held.
	if err := p.replica.SetScopeQueries(nil); err != nil {
		t.Fatal(err)
	}
	p.converge()
	p.same("customers", "0")
	if err := p.replica.SetScopeQueries([]string{
		"SELECT o.id FROM orders o JOIN customers c ON o.customer_id = c.id WHERE c.region = 'EU'"}); err != nil {
		t.Fatal(err)
	}
	if err := p.replica.SetScopeQueries([]string{"SELECT * FROM nowhere"}); err == nil {
		t.Error("SetScopeQueries accepted a query on a missing table")
	}
	p.converge()
	p.same("customers", euCustomers)
	p.same("orders", euOrders)
	p.same("notes", "0")
}
