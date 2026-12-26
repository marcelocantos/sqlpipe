// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package sqlpipe

/*
#include <stdlib.h>
#include "sqlpipe_capi.h"
*/
import "C"

import (
	"fmt"
	"time"
	"unsafe"
)

// QueryWatch keeps native query dependencies and result hashes for a database,
// independently of any replication connection. Tables must have explicit primary
// keys, as required by sqlpipe replication. Serialize access with all database
// operations and close the watch before its database. Only one watch is needed
// for any number of subscriptions.
type QueryWatch struct {
	ptr      *C.sqlpipe_query_watch
	failures []QueryFailure
}

// Failures reports query errors from the last published Notify or Tick.
// Other subscriptions may have delivered results in the same notification.
func (w *QueryWatch) Failures() []QueryFailure { return w.failures }

func NewQueryWatch(db *Database) (*QueryWatch, error) {
	if db == nil || db.db == nil {
		return nil, errDatabaseClosed()
	}
	w := &QueryWatch{}
	if err := convertError(C.sqlpipe_query_watch_new(db.db, &w.ptr)); err != nil {
		return nil, err
	}
	return w, nil
}

// Subscribe registers SQL or sqldeep and returns its initial cached result.
// It does not drain pending changes or notify other subscriptions.
func (w *QueryWatch) Subscribe(query string) (QueryResult, error) {
	if w.ptr == nil {
		return QueryResult{}, fmt.Errorf("sqlpipe: query watch closed")
	}
	sql, err := transpile(query)
	if err != nil {
		return QueryResult{}, err
	}
	csql := C.CString(sql)
	defer C.free(unsafe.Pointer(csql))
	var buf C.sqlpipe_buf
	if err := convertError(C.sqlpipe_query_watch_subscribe(w.ptr, csql, &buf)); err != nil {
		return QueryResult{}, err
	}
	defer C.sqlpipe_free_buf(buf)
	d := decoder{data: C.GoBytes(unsafe.Pointer(buf.data), C.int(buf.len))}
	return decodeQueryResult(&d), nil
}

// Unsubscribe removes a subscription. The error is a failure in the
// library (an allocation, say); up to v0.39.0 it had no way out.
func (w *QueryWatch) Unsubscribe(id SubscriptionID) error {
	if w.ptr == nil {
		return nil
	}
	return convertError(C.sqlpipe_query_watch_unsubscribe(w.ptr, C.uint64_t(id)))
}

// Notify evaluates native dependencies against net changes since the previous
// notification, including writes by replication, and re-evaluates every
// subscription when the schema changed since. Call it after a complete local
// batch, and after each Replica or Peer HandleMessage whose result has
// len(Changes) > 0 (rows applied, or a table's shape changed: OpSchema).
// That is the whole rule: a result with no Changes needs no call. An open
// transaction defers notification; rollbacks and same-value writes emit
// nothing.
func (w *QueryWatch) Notify() ([]QueryResult, error) {
	if w.ptr == nil {
		return nil, fmt.Errorf("sqlpipe: query watch closed")
	}
	var buf C.sqlpipe_buf
	if err := convertError(C.sqlpipe_query_watch_notify(w.ptr, &buf)); err != nil {
		return nil, err
	}
	return w.handedOver(buf)
}

// Tick evaluates the subscriptions whose answer the clock has run out, and
// no other: call it at the time NextTimeBoundary gives. Unlike Notify it
// looks for no writes, leaves them for the next Notify, and does not run the
// queries that run at every Notify. Called early it evaluates nothing, and
// an open transaction defers it as it does Notify.
//
// A timer's goroutine does not call it beside the watch's other calls:
// serialize it with them, as with every use of the database.
func (w *QueryWatch) Tick() ([]QueryResult, error) {
	if w.ptr == nil {
		return nil, fmt.Errorf("sqlpipe: query watch closed")
	}
	var buf C.sqlpipe_buf
	if err := convertError(C.sqlpipe_query_watch_tick(w.ptr, &buf)); err != nil {
		return nil, err
	}
	return w.handedOver(buf)
}

// handedOver reads and frees what a notify or a tick gave.
func (w *QueryWatch) handedOver(buf C.sqlpipe_buf) ([]QueryResult, error) {
	if buf.data == nil {
		return nil, nil
	}
	defer C.sqlpipe_free_buf(buf)
	d := decoder{data: C.GoBytes(unsafe.Pointer(buf.data), C.int(buf.len))}
	results := make([]QueryResult, d.u32())
	for i := range results {
		results[i] = decodeQueryResult(&d)
	}
	failures := decodeQueryFailures(&d)
	if d.err != nil {
		return nil, d.err
	}
	w.failures = failures
	return results, nil
}

// NextTimeBoundary reports when the first subscription that reads the time
// falls due. A subscribed query reads the time with sqlpipe_now('<step>'),
// for example sqlpipe_now('15 minutes'): the current time rounded down to
// that step, as datetime('now') writes it. Such a subscription is evaluated
// again when the clock leaves the step its answer was given in, and at no
// other time because of the clock. A query that reads SQLite's own clock
// (datetime('now'), unixepoch(), CURRENT_TIMESTAMP) is refused by Subscribe,
// and so is one that gives a date function a time other than a literal,
// sqlpipe_now() or a column of a stored table.
//
// ok is false when no subscription depends on the time. Otherwise keep one
// timer for the time returned and call Tick when it fires, and read this
// again after every Subscribe, Notify and Tick. A time already past means a
// subscription is due now.
func (w *QueryWatch) NextTimeBoundary() (at time.Time, ok bool, err error) {
	if w.ptr == nil {
		return time.Time{}, false, fmt.Errorf("sqlpipe: query watch closed")
	}
	var has C.int
	var ms C.int64_t
	if err := convertError(C.sqlpipe_query_watch_next_time(w.ptr, &has, &ms)); err != nil {
		return time.Time{}, false, err
	}
	if has == 0 {
		return time.Time{}, false, nil
	}
	return time.UnixMilli(int64(ms)), true, nil
}

// The times sqlpipe's clock may give: kFirstTimeMs and kEndTimeMs of
// sqlpipe.h.
var (
	firstTime = time.Date(1678, 1, 1, 0, 0, 0, 0, time.UTC)
	endTime   = time.Date(2262, 1, 1, 0, 0, 0, 0, time.UTC)
)

func errDatabaseClosed() error {
	return &Error{Code: ErrInvalidState, Msg: "database closed"}
}

// SetTime has sqlpipe_now() on this database read t and stay there, for a
// test that moves the time by hand. A time outside the years 1678 to 2261 is
// refused. ClearTime gives it the system's clock back.
func (d *Database) SetTime(t time.Time) error {
	if d.db == nil {
		return errDatabaseClosed()
	}
	// Asked of the Time itself: UnixMilli of one far enough out wraps round
	// to a year in the range.
	if t.Before(firstTime) || !t.Before(endTime) {
		return &Error{Code: ErrInvalidState,
			Msg: fmt.Sprintf("set_time: %v is outside the years 1678 to 2261", t)}
	}
	return convertError(C.sqlpipe_set_time(d.db, C.int64_t(t.UnixMilli())))
}

// ClearTime undoes SetTime.
func (d *Database) ClearTime() error {
	if d.db == nil {
		return errDatabaseClosed()
	}
	return convertError(C.sqlpipe_clear_time(d.db))
}

func (w *QueryWatch) Close() error {
	if w.ptr != nil {
		C.sqlpipe_query_watch_free(w.ptr)
		w.ptr = nil
	}
	return nil
}
