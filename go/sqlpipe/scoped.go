// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package sqlpipe

/*
#include <stdlib.h>
#include "sqlpipe_capi.h"
*/
import "C"

import (
	"encoding/json"
	"fmt"
	"unsafe"
)

// scopeCString is a scope as the JSON the C API takes, or nil for no scope.
// Free a non-nil result with C.free.
func scopeCString(scope *Scope) (*C.char, error) {
	if scope == nil {
		return nil, nil
	}
	text, err := json.Marshal(scope)
	if err != nil {
		return nil, err
	}
	return C.CString(string(text)), nil
}

// scopeFromBuf reads the scope JSON in a C buffer and frees the buffer. An
// empty buffer is no scope.
func scopeFromBuf(buf C.sqlpipe_buf) (*Scope, error) {
	if buf.data == nil || buf.len == 0 {
		return nil, nil
	}
	defer C.sqlpipe_free_buf(buf)
	scope := &Scope{}
	if err := json.Unmarshal(C.GoBytes(unsafe.Pointer(buf.data), C.int(buf.len)), scope); err != nil {
		return nil, err
	}
	return scope, nil
}

// SetScope makes the replica hold only the rows scope admits; nil goes back
// to holding everything. It takes effect at the next Converge, which sends
// the scope to the master, fetches the rows now in scope and deletes the
// rest. The master must serve this replica through a MasterView, or it is
// sent everything. SQLite engine only.
func (r *Replica) SetScope(scope *Scope) error {
	text, err := scopeCString(scope)
	if err != nil {
		return err
	}
	defer C.free(unsafe.Pointer(text))
	return convertError(C.sqlpipe_replica_set_scope(r.ptr, text))
}

// SetScopeQueries makes the replica hold exactly what these queries read:
// each Converge asks for the union of ScopeOfQuery over them, naming only
// tables the replica replicates, and derives it again when the schema has
// changed. The list replaces the one before and any scope set; SetScope
// replaces it in turn. An empty list holds nothing. On error nothing is
// changed. It takes effect at the next Converge; serve the replica through a
// MasterView. To read the replica's rows, subscribe on the database
// (QueryWatch): the two lists are independent. SQLite engine only.
func (r *Replica) SetScopeQueries(queries []string) error {
	cs := make([]*C.char, len(queries))
	for i, q := range queries {
		cs[i] = C.CString(q)
	}
	defer func() {
		for _, c := range cs {
			C.free(unsafe.Pointer(c))
		}
	}()
	var first **C.char
	if len(cs) > 0 {
		first = &cs[0]
	}
	return convertError(C.sqlpipe_replica_set_scope_queries(r.ptr, first, C.size_t(len(cs))))
}

// cStrings copies strings for a C call that takes an array of them. The
// caller frees them with the function returned.
func cStrings(list []string) (**C.char, func()) {
	cs := make([]*C.char, len(list))
	for i, s := range list {
		cs[i] = C.CString(s)
	}
	free := func() {
		for _, c := range cs {
			C.free(unsafe.Pointer(c))
		}
	}
	if len(cs) == 0 {
		return nil, free
	}
	return &cs[0], free
}

// SetQueryScope makes the replica hold exactly what these queries state,
// rows and columns alike: QueryScope of the list, derived again when the
// schema changes. A list that is not accepted (a query of another shape,
// one that reads a table the replica does not replicate, two that read
// different columns of one table) fails with ErrScopeRefused and nothing
// changed; it is never widened to whole tables, as SetScopeQueries
// widens. If a later schema change leaves the list refused, the replica
// states no scope from the schema before: Converge fails with
// ErrScopeRefused, and so does HandleMessage for a message that would
// start a round, until queries the schema takes are set. It replaces any
// scope set and takes effect at the next Converge; serve the replica
// through a MasterView. SQLite engine only.
func (r *Replica) SetQueryScope(queries ...string) error {
	first, free := cStrings(queries)
	defer free()
	return convertError(C.sqlpipe_replica_set_query_scope(r.ptr, first, C.size_t(len(queries))))
}

// QueryScope returns the scope the queries state, rows and columns alike:
// of each table a query reads, the rows that pass its WHERE (and, of a
// table joined to another's key, the rows that name a row held there), and
// of those rows the columns the query reads. A replica that holds it
// answers each query as the master does.
//
// Only a query of an accepted shape gives a scope
// (docs/scoped-replication.md, "The ladder"): one SELECT of plain columns
// from one stored table with a WHERE of comparisons with literals, or from
// several, each with an INTEGER PRIMARY KEY, joined in a chain on those
// keys. Any other fails with ErrScopeRefused and a message of the form
//
//	query scope refused [<rule>]: <construct>: <what the rule requires>
//
// A text that is refused is never given to SQLite: it runs nothing on db.
// A list is taken only where one scope says exactly what its queries do:
// two queries that read one table read the same columns of it, and a
// table one query joins to by its key is read with the same comparisons
// by every query that reads it.
func QueryScope(db *Database, queries ...string) (*Scope, error) {
	first, free := cStrings(queries)
	defer free()
	var buf C.sqlpipe_buf
	if err := convertError(C.sqlpipe_query_scope(db.db, first, C.size_t(len(queries)), &buf)); err != nil {
		return nil, err
	}
	scope, err := scopeFromBuf(buf)
	if err == nil && scope == nil {
		scope = &Scope{}
	}
	return scope, err
}

// Scope returns the scope in effect: the last set, or derived by the last
// Converge from SetScopeQueries; nil when the replica holds everything.
func (r *Replica) Scope() (*Scope, error) {
	var buf C.sqlpipe_buf
	if err := convertError(C.sqlpipe_replica_scope(r.ptr, &buf)); err != nil {
		return nil, err
	}
	return scopeFromBuf(buf)
}

// ScopeOfQuery returns a scope that holds every row sql can read: for each
// table, the literal comparisons the query makes on it, with a table
// joined to the key of a narrowed table following it. It is always a
// superset of what the query needs.
func ScopeOfQuery(db *Database, sql string) (*Scope, error) {
	csql := C.CString(sql)
	defer C.free(unsafe.Pointer(csql))
	var buf C.sqlpipe_buf
	if err := convertError(C.sqlpipe_scope_of_query(db.db, csql, &buf)); err != nil {
		return nil, err
	}
	scope, err := scopeFromBuf(buf)
	if err == nil && scope == nil {
		scope = &Scope{}
	}
	return scope, err
}

// MasterViewConfig configures a MasterView.
type MasterViewConfig struct {
	// Limit is the rows this replica may ever be sent, and the columns of
	// them. Whatever scope it asks for is narrowed to it, rows and
	// columns: a column the limit leaves out is never sent, and a request
	// that compares or follows such a column is refused for that round.
	// nil = no limit.
	Limit *Scope
	// Fixed is the replica's scope, decided here; a scope the replica
	// sends is ignored. nil = the replica chooses.
	Fixed *Scope
	// LimitQueries and FixedQueries give Limit and Fixed as the queries
	// that state them (QueryScope), derived against the master's database
	// when the view is made and again when its schema changes. A list
	// that is not accepted fails NewMasterView with ErrScopeRefused; one
	// that a later schema refuses states no scope, and the view sends its
	// replica no rows until the schema takes the queries again. nil = not
	// given; a list that is not nil, even an empty one, is given. Give a
	// scope or its queries, not both.
	LimitQueries []string
	FixedQueries []string
}

// MasterView is one replica's view of a Master: it answers that replica's
// messages from the rows its scope admits, and turns each flush into the
// replica's share. Rows reach the replica only under a scope the view has
// granted in a round (or handshake) it took: before the first, Filter
// passes no changeset; a request it refuses leaves the scope last
// granted; and a grant ends when the master's schema changes, until the
// replica converges again. One per connected replica. It makes native calls into
// its Master, so serialize it with every other use of that Master, and
// close it before the Master. SQLite engine only.
type MasterView struct {
	ptr *C.sqlpipe_master_view
}

// NewMasterView creates a view of master for one replica.
func NewMasterView(master *Master, config MasterViewConfig) (*MasterView, error) {
	limit, err := scopeCString(config.Limit)
	if err != nil {
		return nil, err
	}
	defer C.free(unsafe.Pointer(limit))
	fixed, err := scopeCString(config.Fixed)
	if err != nil {
		return nil, err
	}
	defer C.free(unsafe.Pointer(fixed))
	v := &MasterView{}
	if config.LimitQueries == nil && config.FixedQueries == nil {
		if err := convertError(C.sqlpipe_master_view_new(master.ptr, limit, fixed, &v.ptr)); err != nil {
			return nil, err
		}
		return v, nil
	}
	limitSQL, freeLimit := cStrings(config.LimitQueries)
	defer freeLimit()
	fixedSQL, freeFixed := cStrings(config.FixedQueries)
	defer freeFixed()
	given := func(list []string) C.uint8_t {
		if list == nil {
			return 0
		}
		return 1
	}
	if err := convertError(C.sqlpipe_master_view_new_queries(
		master.ptr, limit, fixed,
		limitSQL, C.size_t(len(config.LimitQueries)), given(config.LimitQueries),
		fixedSQL, C.size_t(len(config.FixedQueries)), given(config.FixedQueries),
		&v.ptr)); err != nil {
		return nil, err
	}
	return v, nil
}

// HandleMessage answers a message from this view's replica.
func (v *MasterView) HandleMessage(msg Message) ([]OutMessage, error) {
	if v.ptr == nil {
		return nil, fmt.Errorf("sqlpipe: master view closed")
	}
	wire := Serialize(msg)
	var buf C.sqlpipe_buf
	if err := convertError(C.sqlpipe_master_view_handle_message(
		v.ptr,
		(*C.uint8_t)(unsafe.Pointer(&wire[0])), C.size_t(len(wire)),
		&buf,
	)); err != nil {
		return nil, err
	}
	return decodeMessages(buf)
}

// Filter turns what Master.Flush returned into this replica's share. Call
// it for every flush, in order: a scoped replica is sent a message for
// each, empty if none of its rows changed, so its sequence stays in step.
// It is also ShareForVersion for the version the view's replica runs at,
// as its messages through HandleMessage said.
func (v *MasterView) Filter(flushed []OutMessage) ([]OutMessage, error) {
	if v.ptr == nil {
		return nil, fmt.Errorf("sqlpipe: master view closed")
	}
	if len(flushed) == 0 {
		return nil, nil
	}
	packed := packOutMessages(flushed)
	var buf C.sqlpipe_buf
	if err := convertError(C.sqlpipe_master_view_filter(
		v.ptr,
		(*C.uint8_t)(unsafe.Pointer(&packed[0])), C.size_t(len(packed)),
		&buf,
	)); err != nil {
		return nil, err
	}
	return decodeMessages(buf)
}

// Scoped reports whether this view restricts its replica: it has a limit or
// a fixed scope, or the replica has asked for a scope.
func (v *MasterView) Scoped() bool {
	return v.ptr != nil && C.sqlpipe_master_view_scoped(v.ptr) != 0
}

// Close releases the view. Close it before its Master.
func (v *MasterView) Close() error {
	if v.ptr != nil {
		C.sqlpipe_master_view_free(v.ptr)
		v.ptr = nil
	}
	return nil
}

// packOutMessages frames messages as Master.Flush's buffer is framed:
// [u32 count][[msg][u8 delivery]]...
func packOutMessages(msgs []OutMessage) []byte {
	packed := putU32(nil, uint32(len(msgs)))
	for _, om := range msgs {
		packed = append(packed, Serialize(om.Msg)...)
		packed = append(packed, byte(om.Delivery))
	}
	return packed
}

// SessionVersion returns the protocol version a replica's session runs at,
// given the version it was at (soFar, 0 before any) and the next message
// the replica sent: the version its HelloMsg offered, or that its
// BucketHashesMsg carries. A transport keeps one per connection for
// ShareForVersion (sqlpipe::session_version).
func SessionVersion(fromReplica Message, soFar uint32) uint32 {
	switch m := fromReplica.(type) {
	case HelloMsg:
		return m.ProtocolVersion
	case *HelloMsg:
		return m.ProtocolVersion
	case BucketHashesMsg:
		if m.ProtocolVersion != 0 {
			return m.ProtocolVersion
		}
	case *BucketHashesMsg:
		if m.ProtocolVersion != 0 {
			return m.ProtocolVersion
		}
	}
	return soFar
}

// ShareForVersion returns one session's share of what Master.Flush
// returned, for a replica at protocolVersion (SessionVersion; 0 while it is
// unknown). A master sends one stream to every replica; what depends on a
// replica's version is decided here, per session (sqlpipe::share_for_version).
//
// A commit larger than one message goes as Parts, after empty changesets
// that hold its sequence numbers. A session at 10 or 11 takes that as it
// is. One at 9 is left out of the parts and asked to converge, so it gets
// the commit by diff; one at 7, 8 (Postgres) or not yet known gets each
// part as a changeset of its own, under consecutive sequence numbers.
// MasterView.Filter applies it for its replica; ws.Server and
// transport.Link.RunMaster apply it for each connection.
func ShareForVersion(flushed []OutMessage, protocolVersion uint32) ([]OutMessage, error) {
	parts := false
	for _, om := range flushed {
		if cs, ok := om.Msg.(ChangesetMsg); ok && cs.Parts > 1 {
			parts = true
		}
		if cs, ok := om.Msg.(*ChangesetMsg); ok && cs.Parts > 1 {
			parts = true
		}
	}
	// A flush with no parts in it is its own share at every version.
	if !parts || protocolVersion == ProtocolVersion || protocolVersion == PostgresProtocolVersion {
		return flushed, nil
	}
	packed := packOutMessages(flushed)
	var buf C.sqlpipe_buf
	if err := convertError(C.sqlpipe_share_for_version(
		(*C.uint8_t)(unsafe.Pointer(&packed[0])), C.size_t(len(packed)),
		C.uint32_t(protocolVersion), &buf,
	)); err != nil {
		return nil, err
	}
	return decodeMessages(buf)
}
