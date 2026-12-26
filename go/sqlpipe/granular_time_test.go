// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package sqlpipe

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

// A subscribed query reads the time with sqlpipe_now, is told once when the
// clock crosses its step and not between, and may not read SQLite's own
// clock. The test moves the time by hand and never sleeps.
func TestQueryWatchTime(t *testing.T) {
	db, err := OpenDatabase(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	at := func(minute, second, milli int) time.Time {
		return time.Date(2026, 12, 25, 10, minute, second, milli*int(time.Millisecond), time.UTC)
	}
	set := func(now time.Time) {
		t.Helper()
		if err := db.SetTime(now); err != nil {
			t.Fatal(err)
		}
	}
	set(at(22, 33, 500))
	if err := db.Exec("CREATE TABLE task(id INTEGER PRIMARY KEY, due TEXT); " +
		"INSERT INTO task VALUES (1, '2026-12-25 10:23:00'), (2, '2026-12-25 10:24:00')"); err != nil {
		t.Fatal(err)
	}
	w, err := NewQueryWatch(db)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	boundary := func() (time.Time, bool) {
		t.Helper()
		next, ok, err := w.NextTimeBoundary()
		if err != nil {
			t.Fatal(err)
		}
		return next, ok
	}
	notify := func(want int) []QueryResult {
		t.Helper()
		results, err := w.Notify()
		if err != nil {
			t.Fatal(err)
		}
		if len(results) != want {
			t.Fatalf("results=%+v, want %d", results, want)
		}
		return results
	}

	// SQLite's own clock is refused, and the error says what to write.
	for _, sql := range []string{
		"SELECT id FROM task WHERE due <= datetime('now')",
		"SELECT id FROM task WHERE unixepoch(due) <= unixepoch()",
		"SELECT CURRENT_TIMESTAMP",
	} {
		if _, err := w.Subscribe(sql); err == nil || !strings.Contains(err.Error(), "sqlpipe_now('1 minute')") {
			t.Fatalf("%s: err=%v, want a refusal naming sqlpipe_now", sql, err)
		}
	}
	if _, ok := boundary(); ok {
		t.Fatal("a boundary with no subscription that reads the time")
	}

	due, err := w.Subscribe("SELECT id FROM task WHERE due <= sqlpipe_now('1 minute') ORDER BY id")
	if err != nil {
		t.Fatal(err)
	}
	if len(due.Rows) != 0 {
		t.Fatalf("initial rows=%v, want none", due.Rows)
	}
	if next, ok := boundary(); !ok || !next.Equal(at(23, 0, 0)) {
		t.Fatalf("boundary=%v %v, want 10:23:00", next, ok)
	}

	// Between boundaries: nothing.
	set(at(22, 59, 999))
	notify(0)
	// Across one: told once.
	set(at(23, 0, 0))
	if rows := notify(1)[0].Rows; len(rows) != 1 {
		t.Fatalf("rows=%v, want task 1", rows)
	}
	notify(0)
	if next, ok := boundary(); !ok || !next.Equal(at(24, 0, 0)) {
		t.Fatalf("boundary=%v %v, want 10:24:00", next, ok)
	}

	// A subscription made just after a boundary evaluates what the clock
	// made due while it takes its own first answer. That answer is not
	// lost: it is due now, and the next Notify hands it over, once.
	set(at(24, 0, 0))
	if _, err := w.Subscribe("SELECT count(*) FROM task"); err != nil {
		t.Fatal(err)
	}
	if next, ok := boundary(); !ok || next.After(at(24, 0, 0)) {
		t.Fatalf("boundary=%v %v, want one already due", next, ok)
	}
	results := notify(1)
	if results[0].ID != due.ID || len(results[0].Rows) != 2 {
		t.Fatalf("results=%+v, want tasks 1 and 2 for subscription %d", results, due.ID)
	}
	notify(0)
	if next, ok := boundary(); !ok || !next.Equal(at(25, 0, 0)) {
		t.Fatalf("boundary=%v %v, want 10:25:00", next, ok)
	}

	// The system's clock again: the query is due, being hours or years
	// from the step it was answered in.
	if err := db.ClearTime(); err != nil {
		t.Fatal(err)
	}
	if next, ok := boundary(); !ok || next.After(time.Now()) {
		t.Fatalf("boundary=%v %v, want one already due", next, ok)
	}
}

// The scenario every binding runs, on a clock moved by hand
// (testdata/granular-time.json).
func TestGranularTimeScenario(t *testing.T) {
	type rows = [][]string
	data, err := os.ReadFile("testdata/granular-time.json")
	if err != nil {
		t.Fatal(err)
	}
	var scenario struct {
		Steps []struct {
			Do, SQL, As string
			MS          *int64
			Rows        rows
			Told        map[string]rows
		}
	}
	if err := json.Unmarshal(data, &scenario); err != nil {
		t.Fatal(err)
	}
	if len(scenario.Steps) == 0 {
		t.Fatal("no steps")
	}
	db, err := OpenDatabase(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	w, err := NewQueryWatch(db)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	names := map[SubscriptionID]string{}
	text := func(from [][]Value) rows {
		to := rows{}
		for _, row := range from {
			line := []string{}
			for _, value := range row {
				line = append(line, fmt.Sprint(value))
			}
			to = append(to, line)
		}
		return to
	}
	for i, step := range scenario.Steps {
		fail := func(got any, err error) {
			t.Helper()
			t.Fatalf("step %d %+v: got %v, err %v", i, step, got, err)
		}
		told := func(results []QueryResult, err error) {
			t.Helper()
			got := map[string]rows{}
			for _, result := range results {
				got[names[result.ID]] = text(result.Rows)
			}
			if err != nil || !reflect.DeepEqual(got, step.Told) {
				fail(got, err)
			}
		}
		switch step.Do {
		case "exec":
			err = db.Exec(step.SQL)
		case "set":
			err = db.SetTime(time.UnixMilli(*step.MS))
		case "set refused":
			if err := db.SetTime(time.UnixMilli(*step.MS)); err == nil || !strings.Contains(err.Error(), "1678 to 2261") {
				fail(nil, err)
			}
		case "clear":
			err = db.ClearTime()
		case "refused":
			if _, err := w.Subscribe(step.SQL); err == nil || !strings.Contains(err.Error(), "sqlpipe_now('1 minute')") {
				fail(nil, err)
			}
		case "subscribe":
			result, err := w.Subscribe(step.SQL)
			if got := text(result.Rows); err != nil || !reflect.DeepEqual(got, step.Rows) {
				fail(got, err)
			}
			names[result.ID] = step.As
		case "notify":
			told(w.Notify())
		case "tick":
			told(w.Tick())
		case "next":
			next, ok, err := w.NextTimeBoundary()
			if err != nil || ok != (step.MS != nil) || (ok && next.UnixMilli() != *step.MS) {
				fail(next, err)
			}
		case "next past":
			if next, ok, err := w.NextTimeBoundary(); err != nil || !ok || next.After(time.Now()) {
				fail(next, err)
			}
		default:
			t.Fatalf("step %d: no way to do %q", i, step.Do)
		}
		if err != nil {
			fail(nil, err)
		}
	}
}

// What Subscribe evaluated for another subscription is due now, by the
// connection's own clock: a clock before 1970 included, where the time 0 is
// still to come.
func TestQueryWatchTimeBefore1970(t *testing.T) {
	db, err := OpenDatabase(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	w, err := NewQueryWatch(db)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if err := db.SetTime(time.UnixMilli(-90_000)); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Subscribe("SELECT sqlpipe_now('1 minute')"); err != nil {
		t.Fatal(err)
	}
	now := time.UnixMilli(-60_000)
	if err := db.SetTime(now); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Subscribe("SELECT 1"); err != nil {
		t.Fatal(err)
	}
	if next, ok, err := w.NextTimeBoundary(); err != nil || !ok || next.After(now) {
		t.Fatalf("boundary=%v %v %v, want one already due at %v", next, ok, err, now)
	}
}

// A time no clock of nanoseconds holds is refused by name, not wrapped
// round to another year.
func TestSetTimeRange(t *testing.T) {
	db, err := OpenDatabase(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	year := func(y int) time.Time { return time.Date(y, 1, 1, 0, 0, 0, 0, time.UTC) }
	for _, at := range []time.Time{
		{}, year(0), year(1678).Add(-time.Millisecond), year(2262), year(2286),
		time.UnixMilli(math.MaxInt64), time.UnixMilli(math.MinInt64),
		// Its milliseconds do not fit 64 bits, and wrap round to 1970.
		time.Unix(18_446_744_073_709_552, 0),
	} {
		if err := db.SetTime(at); err == nil || !strings.Contains(err.Error(), "1678 to 2261") {
			t.Errorf("SetTime(%v): err=%v, want the range", at.UnixMilli(), err)
		}
	}
	for _, at := range []time.Time{year(1678), year(2262).Add(-time.Millisecond)} {
		if err := db.SetTime(at); err != nil {
			t.Errorf("SetTime(%v): %v", at, err)
		}
	}
}

// A database that is closed has no clock to set, and says so.
func TestSetTimeAfterClose(t *testing.T) {
	db, err := OpenDatabase(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := db.SetTime(time.UnixMilli(0)); err == nil || !strings.Contains(err.Error(), "closed") {
		t.Errorf("SetTime: err=%v, want closed", err)
	}
	if err := db.ClearTime(); err == nil || !strings.Contains(err.Error(), "closed") {
		t.Errorf("ClearTime: err=%v, want closed", err)
	}
	if w, err := NewQueryWatch(db); err == nil || !strings.Contains(err.Error(), "closed") {
		t.Errorf("NewQueryWatch: %v err=%v, want closed", w, err)
	}
}
