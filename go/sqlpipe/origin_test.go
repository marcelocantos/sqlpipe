// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package sqlpipe

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

// originPad is one device of the Jevons shape: it writes its own rows of
// pad_state, sends them up, and takes every other device's back.
type originPad struct {
	name string
	db   *Database
	up   *Master
	down *Replica
	// The hub's end.
	in   *Replica
	back *MasterView
}

func originSchema(t *testing.T) string {
	t.Helper()
	sql, err := OriginTablesSQL()
	if err != nil {
		t.Fatal(err)
	}
	return `CREATE TABLE pad_state (id INTEGER PRIMARY KEY,
		sqlpipe_origin_device TEXT NOT NULL, slot TEXT NOT NULL, value TEXT,
		UNIQUE (sqlpipe_origin_device, slot));` + sql
}

var (
	originUp   = &TableFilter{Tables: map[string]bool{"pad_state": true, "sqlpipe_origin_claim": true}}
	originDown = &TableFilter{Tables: map[string]bool{
		"pad_state": true, "sqlpipe_origin_claim": true, "sqlpipe_origin_grant": true}}
)

func newOriginPad(t *testing.T, hub *Database, out *Master, name string) *originPad {
	t.Helper()
	p := &originPad{name: name, db: openMemory(t)}
	mustExec(t, p.db, originSchema(t))
	var err error
	if p.up, err = NewMaster(p.db, MasterConfig{
		SeqKey: "up", TableFilter: originUp, Origin: OriginFixed(name)}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.up.Close() })
	if p.down, err = NewReplica(p.db, ReplicaConfig{
		SeqKey: "down", TableFilter: originDown, Origin: OriginExcept(name)}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.down.Close() })
	if p.in, err = NewReplica(hub, ReplicaConfig{
		SeqKey: "in_" + name, TableFilter: originUp, Origin: OriginLearn(), Receiver: "mac"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.in.Close() })
	if p.back, err = NewMasterView(out, MasterViewConfig{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.back.Close() })
	return p
}

func (p *originPad) set(t *testing.T, slot, value string) {
	t.Helper()
	mustExec(t, p.db, fmt.Sprintf(`INSERT INTO pad_state VALUES (%d, '%s', '%s', '%s')
		ON CONFLICT (id) DO UPDATE SET value = excluded.value`,
		StableRowID(p.name, slot), p.name, slot, value))
}

// originRound carries a converge between replica and serve until quiet.
func originRound(r *Replica, serve func(Message) ([]OutMessage, error)) error {
	first, err := r.Converge()
	toMaster := []OutMessage{first}
	for guard := 0; err == nil && len(toMaster) > 0 && guard < 100; guard++ {
		var next []OutMessage
		for _, out := range toMaster {
			replies, err := serve(out.Msg)
			if err != nil {
				return err
			}
			for _, reply := range replies {
				hr, err := r.HandleMessage(reply.Msg)
				if err != nil {
					return err
				}
				next = append(next, hr.Messages...)
			}
		}
		toMaster = next
	}
	return err
}

func originRows(t *testing.T, db *Database, sql string) string {
	t.Helper()
	result, err := db.Query(sql)
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	for _, row := range result.Rows {
		for i, v := range row {
			if i > 0 {
				out.WriteString("|")
			}
			fmt.Fprint(&out, v)
		}
		out.WriteString(";")
	}
	return out.String()
}

// originWatch is a subscription on a database, whichever channel or local
// write changes what it reads.
type originWatch struct{ watch *QueryWatch }

func newOriginWatch(t *testing.T, db *Database, sql string) *originWatch {
	t.Helper()
	w, err := NewQueryWatch(db)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close() })
	if _, err := w.Subscribe(sql); err != nil {
		t.Fatal(err)
	}
	return &originWatch{w}
}

// wants checks that the query's answer changed since the last look and now
// has n rows, or, for n = 0, that it did not change.
func (o *originWatch) wants(t *testing.T, n int) {
	t.Helper()
	results, err := o.watch.Notify()
	if err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		if len(results) != 0 {
			t.Fatalf("told of %+v, want nothing", results)
		}
		return
	}
	if len(results) != 1 || len(results[0].Rows) != n {
		t.Fatalf("told of %+v, want one result of %d rows", results, n)
	}
}

// TestOriginsJevonsShape: two pads and a hub share one table, each pad
// writing its own rows and receiving the other's.
func TestOriginsJevonsShape(t *testing.T) {
	hub := openMemory(t)
	mustExec(t, hub, originSchema(t))
	out, err := NewMaster(hub, MasterConfig{SeqKey: "out", TableFilter: originDown})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { out.Close() })
	pads := []*originPad{newOriginPad(t, hub, out, "fold"), newOriginPad(t, hub, out, "pippa")}
	fold, pippa := pads[0], pads[1]

	const rows = `SELECT sqlpipe_origin_device, slot, value FROM pad_state
		ORDER BY sqlpipe_origin_device, slot`
	check := func(want string) {
		t.Helper()
		for _, db := range []*Database{hub, fold.db, pippa.db} {
			if got := originRows(t, db, rows); got != want {
				t.Fatalf("rows = %q, want %q", got, want)
			}
		}
	}

	// One query, on the database, over what both channels bring the hub and
	// one over what the Fold writes and takes back.
	const watched = "SELECT sqlpipe_origin_device, slot, value FROM pad_state ORDER BY id"
	onHub, onFold := newOriginWatch(t, hub, watched), newOriginWatch(t, fold.db, watched)
	onHub.wants(t, 0)

	fold.set(t, "dictation", "on")
	onFold.wants(t, 1) // the Fold's own write
	pippa.set(t, "page", "3")
	for _, p := range pads {
		if err := originRound(p.in, p.up.HandleMessage); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range pads {
		if err := originRound(p.down, p.back.HandleMessage); err != nil {
			t.Fatal(err)
		}
	}
	check("fold|dictation|on;pippa|page|3;")
	onHub.wants(t, 2)
	onFold.wants(t, 2)

	// Live: up from each pad, then down to both.
	for _, p := range pads {
		p.set(t, "zoom", "2")
		sent, err := p.up.Flush()
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range sent {
			if _, err := p.in.HandleMessage(m.Msg); err != nil {
				t.Fatal(err)
			}
		}
		onHub.wants(t, map[string]int{"fold": 3, "pippa": 4}[p.name]) // each channel
	}
	flushed, err := out.Flush()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range pads {
		share, err := p.back.Filter(flushed)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range share {
			if _, err := p.down.HandleMessage(m.Msg); err != nil {
				t.Fatal(err)
			}
		}
	}
	check("fold|dictation|on;fold|zoom|2;pippa|page|3;pippa|zoom|2;")
	onFold.wants(t, 4) // Pippa's row, through the hub, beside its own

	// Each pad can read that the hub has taken it.
	const grants = "SELECT sqlpipe_origin, channel, tbl, origin, state FROM sqlpipe_origin_grant ORDER BY channel"
	want := "mac|in_fold|pad_state|fold|bound;mac|in_pippa|pad_state|pippa|bound;"
	if got := originRows(t, pippa.db, grants); got != want {
		t.Fatalf("grants = %q, want %q", got, want)
	}

	// A row tagged as another device's does not leave.
	mustExec(t, fold.db, "INSERT INTO pad_state VALUES (7, 'pippa', 'forged', 'x')")
	if _, err := fold.up.Flush(); err == nil || !strings.Contains(err.Error(), "'pippa'") {
		t.Fatalf("Flush of a stray row = %v", err)
	}
}

// TestOriginGranted: a device with no key of its own takes the one the hub
// offers its channel, through the grant table and nothing else.
func TestOriginGranted(t *testing.T) {
	hub, pad := openMemory(t), openMemory(t)
	mustExec(t, hub, originSchema(t))
	mustExec(t, pad, originSchema(t))
	out, err := NewMaster(hub, MasterConfig{SeqKey: "out", TableFilter: originDown})
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	in, err := NewReplica(hub, ReplicaConfig{SeqKey: "in_7", TableFilter: originUp,
		Origin: OriginAllocate(), Receiver: "mac"})
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	up, err := NewMaster(pad, MasterConfig{SeqKey: "up", TableFilter: originUp,
		Origin: OriginGranted("in_7")})
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	down, err := NewReplica(pad, ReplicaConfig{SeqKey: "down", TableFilter: originDown,
		Origin: OriginExceptGranted("in_7")})
	if err != nil {
		t.Fatal(err)
	}
	defer down.Close()
	if origin, ok, err := up.Origin(); err != nil || ok || origin != "" {
		t.Fatalf("before the grant: %q %v %v", origin, ok, err)
	}
	back, err := NewMasterView(out, MasterViewConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer back.Close()
	if err := originRound(down, back.HandleMessage); err != nil {
		t.Fatal(err)
	}
	origin, ok, err := up.Origin()
	if err != nil || !ok || len(origin) != 36 {
		t.Fatalf("after the grant: %q %v %v", origin, ok, err)
	}
	mustExec(t, pad, fmt.Sprintf("INSERT INTO pad_state VALUES (%d, '%s', 'page', '1')",
		StableRowID(origin, "page"), origin))
	if err := originRound(in, up.HandleMessage); err != nil {
		t.Fatal(err)
	}
	if got := originRows(t, hub, "SELECT sqlpipe_origin_device, value FROM pad_state"); got != origin+"|1;" {
		t.Fatalf("hub rows = %q", got)
	}
}

// TestOriginRefusesToDeleteTheOnlyCopy: a row nobody brought to this device
// and nobody sent from it is not deleted because the hub lacks it.
func TestOriginRefusesToDeleteTheOnlyCopy(t *testing.T) {
	hub := openMemory(t)
	mustExec(t, hub, originSchema(t))
	mustExec(t, hub, "INSERT INTO pad_state VALUES (101, 'pippa', 'page', '3')")
	out, err := NewMaster(hub, MasterConfig{SeqKey: "out", TableFilter: originDown})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { out.Close() })
	back, err := NewMasterView(out, MasterViewConfig{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { back.Close() })

	const stray = "INSERT INTO pad_state VALUES (7, 'pippa', 'draft', 'only copy')"
	for _, when := range []string{"before the Master", "on another connection"} {
		t.Run(when, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "pad.db")
			open := func() *Database {
				db, err := OpenDatabase(path)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { db.Close() })
				return db
			}
			pad := open()
			mustExec(t, pad, originSchema(t))
			if when == "before the Master" {
				mustExec(t, pad, stray)
			}
			var log strings.Builder
			up, err := NewMaster(pad, MasterConfig{SeqKey: "up", TableFilter: originUp,
				Origin: OriginFixed("fold"), OnLog: func(level LogLevel, line string) {
					if level >= LogWarn {
						log.WriteString(line + "\n")
					}
				}})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { up.Close() })
			down, err := NewReplica(pad, ReplicaConfig{SeqKey: "down", TableFilter: originDown,
				Origin: OriginExcept("fold")})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { down.Close() })
			if when == "on another connection" {
				mustExec(t, open(), stray)
			}
			named := func(text string) bool {
				return strings.Contains(text, "'pad_state'") && strings.Contains(text, "key 7") &&
					strings.Contains(text, "'pippa'")
			}
			if _, err := up.Flush(); err != nil || !named(log.String()) {
				t.Fatalf("Flush = %v, log %q", err, log.String())
			}
			err = originRound(down, back.HandleMessage)
			if err == nil || !named(err.Error()) {
				t.Fatalf("converge over an only copy = %v", err)
			}
			if got := originRows(t, pad, "SELECT value FROM pad_state WHERE id = 7"); got != "only copy;" {
				t.Fatalf("the row = %q", got)
			}
			// Put right, everything arrives.
			mustExec(t, pad, "UPDATE pad_state SET sqlpipe_origin_device = 'fold' WHERE id = 7")
			if err := originRound(down, back.HandleMessage); err != nil {
				t.Fatal(err)
			}
			if got := originRows(t, pad, "SELECT id, value FROM pad_state ORDER BY id"); got != "7|only copy;101|3;" {
				t.Fatalf("rows = %q", got)
			}
		})
	}
}

// TestOriginGrantBesideItsRows: a device that lost its database gets its
// grant in the same diff as the rows it once sent, and keeps it.
func TestOriginGrantBesideItsRows(t *testing.T) {
	hub, pad := openMemory(t), openMemory(t)
	mustExec(t, hub, originSchema(t))
	mustExec(t, pad, originSchema(t))
	out, err := NewMaster(hub, MasterConfig{SeqKey: "out", TableFilter: originDown})
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	in, err := NewReplica(hub, ReplicaConfig{SeqKey: "in_7", TableFilter: originUp,
		Origin: OriginAllocate(), Receiver: "mac"})
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	mustExec(t, hub, `INSERT INTO pad_state
		SELECT 1, origin, 'page', 'old' FROM sqlpipe_origin_grant;
		INSERT INTO pad_state VALUES (101, 'pippa', 'page', '3')`)
	back, err := NewMasterView(out, MasterViewConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer back.Close()
	// The second is a Replica made again, as a reconnect makes it.
	for i := 0; i < 2; i++ {
		down, err := NewReplica(pad, ReplicaConfig{SeqKey: "down", TableFilter: originDown,
			Origin: OriginExceptGranted("in_7")})
		if err != nil {
			t.Fatal(err)
		}
		err = originRound(down, back.HandleMessage)
		state := down.State()
		down.Close()
		if err != nil || state != ReplicaLive {
			t.Fatalf("round %d: %v, state %v", i, err, state)
		}
		if got := originRows(t, pad, "SELECT id, value FROM pad_state"); got != "101|3;" {
			t.Fatalf("rows = %q", got)
		}
		// The grant table is not what it is kept in.
		mustExec(t, hub, "DELETE FROM sqlpipe_origin_grant")
	}
	up, err := NewMaster(pad, MasterConfig{SeqKey: "up", TableFilter: originUp,
		Origin: OriginGranted("in_7")})
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	if origin, ok, err := up.Origin(); err != nil || !ok || len(origin) != 36 {
		t.Fatalf("origin = %q %v %v", origin, ok, err)
	}
}

func TestOriginConfig(t *testing.T) {
	db := openMemory(t)
	mustExec(t, db, "CREATE TABLE t (id INTEGER PRIMARY KEY, who TEXT, note TEXT)")
	filter := &TableFilter{Tables: map[string]bool{"t": true}}
	// The kinds a Master cannot have.
	for _, origin := range []*Origin{OriginLearn(), OriginExcept("a"), OriginFixed("")} {
		if _, err := NewMaster(db, MasterConfig{TableFilter: filter, Origin: origin}); err == nil {
			t.Fatalf("a Master took %+v", *origin)
		}
	}
	// Two channels on one table, by a column named in the config; and the
	// same two without it.
	for i, columns := range []map[string]string{nil, {"t": "who"}} {
		var errs []error
		for _, name := range []string{"a", "b"} {
			r, err := NewReplica(db, ReplicaConfig{SeqKey: name, TableFilter: filter,
				Origin: OriginFixed(name), OriginColumns: columns})
			if err == nil {
				defer r.Close()
			}
			errs = append(errs, err)
		}
		if refused := errs[0] != nil && errs[1] != nil; refused != (i == 0) {
			t.Fatalf("columns %v: %v", columns, errs)
		}
	}
}

func TestStableRowID(t *testing.T) {
	// The values the C++ suite pins (tests/test_origins.cpp).
	if got := StableRowID(); got != 5472609002491880229 {
		t.Fatalf("StableRowID() = %d", got)
	}
	if got := StableRowID("fold", "dictation"); got != 2585921361421512308 {
		t.Fatalf("StableRowID(fold, dictation) = %d", got)
	}
}

// TestOriginProofIsOfTheRow: a row that takes the key of one the hub sent, in
// one transaction, is not the hub's to drop or to replace.
func TestOriginProofIsOfTheRow(t *testing.T) {
	for name, change := range map[string]string{
		"dropped by the hub": "DELETE FROM pad_state WHERE id = 101",
		"changed by the hub": "UPDATE pad_state SET value = '4' WHERE id = 101",
	} {
		t.Run(name, func(t *testing.T) {
			hub, pad := openMemory(t), openMemory(t)
			mustExec(t, hub, originSchema(t))
			mustExec(t, pad, originSchema(t))
			mustExec(t, hub, "INSERT INTO pad_state VALUES (101, 'pippa', 'page', '3'), (102, 'pippa', 'zoom', '1')")
			out, err := NewMaster(hub, MasterConfig{SeqKey: "out", TableFilter: originDown})
			if err != nil {
				t.Fatal(err)
			}
			defer out.Close()
			back, err := NewMasterView(out, MasterViewConfig{})
			if err != nil {
				t.Fatal(err)
			}
			defer back.Close()
			down, err := NewReplica(pad, ReplicaConfig{SeqKey: "down", TableFilter: originDown,
				Origin: OriginExcept("fold")})
			if err != nil {
				t.Fatal(err)
			}
			defer down.Close()
			if err := originRound(down, back.HandleMessage); err != nil {
				t.Fatal(err)
			}
			mustExec(t, pad, `BEGIN; DELETE FROM pad_state WHERE id = 101;
				INSERT INTO pad_state VALUES (101, 'pippa', 'page', 'draft'); COMMIT`)
			mustExec(t, hub, change)
			err = originRound(down, back.HandleMessage)
			for _, part := range []string{"'pad_state'", "key 101", "'pippa'"} {
				if err == nil || !strings.Contains(err.Error(), part) {
					t.Fatalf("converge over an only copy = %v, want %s named", err, part)
				}
			}
			const all = "SELECT id, value FROM pad_state ORDER BY id"
			if got := originRows(t, pad, all); got != "101|draft;102|1;" {
				t.Fatalf("rows = %q", got)
			}
			// Put right, the pad follows the hub again.
			mustExec(t, pad, "DELETE FROM pad_state WHERE id = 101")
			mustExec(t, hub, "DELETE FROM pad_state WHERE id = 102")
			if err := originRound(down, back.HandleMessage); err != nil {
				t.Fatal(err)
			}
			if got, want := originRows(t, pad, all), originRows(t, hub, all); got != want {
				t.Fatalf("rows = %q, want %q", got, want)
			}
		})
	}
}
