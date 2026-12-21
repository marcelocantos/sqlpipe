// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package sqlpipe

/*
#include <stdlib.h>
#include "sqlpipe_capi.h"
*/
import "C"

import (
	"encoding/binary"
	"hash/fnv"
	"math"
	"unsafe"
)

// Origin says whose rows a channel carries of the tables that have an
// origin column: one named sqlpipe_origin, or starting sqlpipe_origin_, in
// the schema every side shares. It records who said the row
// (sqlpipe_origin_device = 'fold'), as text. See docs/partitioned-tables.md.
// Make one with the Origin functions. SQLite engine only.
type Origin struct {
	kind  C.uint8_t
	value string
}

// OriginFixed is the rows whose origin is value. For a Master, the rows this
// database writes; for a Replica, the rows its sender may write.
func OriginFixed(value string) *Origin {
	return &Origin{C.SQLPIPE_ORIGIN_FIXED, value}
}

// OriginLearn is, for a Replica, the origin its sender's first rows carry.
// It is kept across restarts, and refused if another channel holds it.
func OriginLearn() *Origin { return &Origin{C.SQLPIPE_ORIGIN_LEARN, ""} }

// OriginAllocate is OriginLearn for a sender that may have no key of its
// own: until it has said, a UUID is offered to it in sqlpipe_origin_grant.
func OriginAllocate() *Origin { return &Origin{C.SQLPIPE_ORIGIN_ALLOCATE, ""} }

// OriginExcept is, for a Replica, every origin but value: the return path to
// a device whose own rows must never be overwritten by what comes back.
// Serve it through a MasterView. Like any partitioned Replica, it refuses a
// diff that would delete or replace a row that is not as a channel brought it
// here (it may be the only copy), naming table, key and origin.
func OriginExcept(value string) *Origin {
	return &Origin{C.SQLPIPE_ORIGIN_EXCEPT, value}
}

// OriginGranted is, for a Master, the origin the receiver has granted to its
// channel of this name (the SeqKey there). Master.Origin says which it is
// once sqlpipe_origin_grant has arrived.
func OriginGranted(channel string) *Origin {
	return &Origin{C.SQLPIPE_ORIGIN_GRANTED, channel}
}

// OriginExceptGranted is, for a Replica, every origin but the one
// OriginGranted is of the same channel.
func OriginExceptGranted(channel string) *Origin {
	return &Origin{C.SQLPIPE_ORIGIN_EXCEPT_GRANTED, channel}
}

// originToC is an origin as the C API takes it. Call the returned function
// once the C call is done.
func originToC(origin *Origin, columns map[string]string) (C.sqlpipe_origin, func()) {
	var out C.sqlpipe_origin
	var value *C.char
	if origin != nil {
		value = C.CString(origin.value)
		out.kind = origin.kind
		out.value = value
	}
	var pairs []*C.char
	for table, column := range columns {
		pairs = append(pairs, C.CString(table), C.CString(column))
	}
	if len(pairs) > 0 {
		out.columns = &pairs[0]
		out.column_count = C.size_t(len(columns))
	}
	return out, func() {
		C.free(unsafe.Pointer(value))
		for _, p := range pairs {
			C.free(unsafe.Pointer(p))
		}
	}
}

// OriginTablesSQL is the CREATE TABLE statements (IF NOT EXISTS) of
// sqlpipe_origin_claim and sqlpipe_origin_grant, through which senders say
// what they write and receivers which channel owns what. Add it to the
// schema every side shares, and name the tables in the TableFilter of each
// channel that carries them.
func OriginTablesSQL() (string, error) {
	var buf C.sqlpipe_buf
	if err := convertError(C.sqlpipe_origin_tables_sql(&buf)); err != nil {
		return "", err
	}
	defer C.sqlpipe_free_buf(buf)
	return string(C.GoBytes(unsafe.Pointer(buf.data), C.int(buf.len))), nil
}

// StableRowID is a row id worked out from what the row is about: the same on
// every side, never negative. Row ids of a partitioned table must be unique
// across origins, so make the origin one of the parts:
// StableRowID("fold", "dictation").
func StableRowID(parts ...string) int64 {
	hash := fnv.New64a()
	for _, part := range parts {
		var size [4]byte
		binary.LittleEndian.PutUint32(size[:], uint32(len(part)))
		hash.Write(size[:])
		hash.Write([]byte(part))
	}
	return int64(hash.Sum64() & math.MaxInt64)
}
