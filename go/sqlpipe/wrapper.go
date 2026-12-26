// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package sqlpipe

/*
#cgo CXXFLAGS: -std=c++23 -DSQLITE_ENABLE_SESSION -DSQLITE_ENABLE_PREUPDATE_HOOK -DSQLITE_ENABLE_DESERIALIZE -DSQLITE_ENABLE_FTS5 -I${SRCDIR}/internal/c -I${SRCDIR}/internal/c/deepparser
#cgo CFLAGS: -DSQLITE_ENABLE_SESSION -DSQLITE_ENABLE_PREUPDATE_HOOK -DSQLITE_ENABLE_DESERIALIZE -DSQLITE_ENABLE_FTS5 -I${SRCDIR}/internal/c -I${SRCDIR}/internal/c/deepparser

#include <stdlib.h>
#include <stdint.h>
#include "internal/c/sqlite3.h"
#include "sqlpipe_capi.h"

// Bundled C APIs from dist/sqlpipe (linked via sqlpipe_impl.cpp). Declared
// here rather than #include "sqlpipe.h" because that header continues into
// C++ after the sqldeep/sqlift extern "C" blocks.
char* sqldeep_transpile(const char* input, char** err_msg, int* err_line, int* err_col);
void sqldeep_free(void* ptr);
int sqldeep_register_sqlite(sqlite3* db);

int sqlpipe_reconcile_schema_hash(sqlite3* db, char** err_msg);

#include "internal/c/sqlift.h"
// sqlpipe shim over the canonical sqlift C API.
sqlift_db* sqlift_db_wrap(sqlite3* handle);

// SQLITE_TRANSIENT is a macro casting -1 to a function pointer,
// which CGo can't handle. Provide a C wrapper.
#define SQLPIPE_TRANSIENT ((sqlite3_destructor_type)-1)

static int sqlpipe_bind_text(sqlite3_stmt* s, int i, const char* v, int n) {
	return sqlite3_bind_text(s, i, v, n, SQLPIPE_TRANSIENT);
}
static int sqlpipe_bind_blob(sqlite3_stmt* s, int i, const void* v, int n) {
	return sqlite3_bind_blob(s, i, v, n, SQLPIPE_TRANSIENT);
}

// Forward-declare Go callback trampolines (defined in cgo_exports.go).
extern void goProgressTrampoline(uintptr_t, uint8_t, const char*, int64_t, int64_t);
extern int goSchemaMismatchTrampoline(uintptr_t, const uint8_t*, size_t, const uint8_t*, size_t, const char*);
extern uint8_t goConflictTrampoline(uintptr_t, uint8_t, const uint8_t*, size_t);
extern int goApproveOwnershipTrampoline(uintptr_t, const char**, size_t);
extern void goLogTrampoline(uintptr_t, uint8_t, const char*);
extern void goFlushTrampoline(uintptr_t, const uint8_t*, size_t);
extern int goBlobReadTrampoline(uintptr_t, uint8_t*, size_t, size_t*, char*, size_t);

// C trampolines load a cgo.Handle from a malloc'd uintptr_t.
// The void* is that allocation. A cgo.Handle is a small integer, and
// stuffing it into void* trips checkptr under the race detector.
// These cannot be static because CGo needs them as exported symbols.
void cProgressTrampoline(void* ctx, uint8_t phase, const char* table, int64_t done, int64_t total) {
	goProgressTrampoline(*(uintptr_t*)ctx, phase, table, done, total);
}
int cSchemaMismatchTrampoline(void* ctx, const uint8_t* remote_sv, size_t remote_sv_len, const uint8_t* local_sv, size_t local_sv_len, const char* remote_sql) {
	return goSchemaMismatchTrampoline(*(uintptr_t*)ctx, remote_sv, remote_sv_len, local_sv, local_sv_len, remote_sql);
}
uint8_t cConflictTrampoline(void* ctx, uint8_t ct, const uint8_t* data, size_t len) {
	return goConflictTrampoline(*(uintptr_t*)ctx, ct, data, len);
}
int cApproveOwnershipTrampoline(void* ctx, const char** tables, size_t count) {
	return goApproveOwnershipTrampoline(*(uintptr_t*)ctx, tables, count);
}
void cLogTrampoline(void* ctx, uint8_t level, const char* message) {
	goLogTrampoline(*(uintptr_t*)ctx, level, message);
}
void cFlushTrampoline(void* ctx, const uint8_t* data, size_t len) {
	goFlushTrampoline(*(uintptr_t*)ctx, data, len);
}
int cBlobReadTrampoline(void* ctx, uint8_t* dst, size_t max_len, size_t* out_n, char* err_buf, size_t err_buf_len) {
	return goBlobReadTrampoline(*(uintptr_t*)ctx, dst, max_len, out_n, err_buf, err_buf_len);
}
*/
import "C"

import (
	"encoding/binary"
	"fmt"
	"iter"
	"math"
	"runtime/cgo"
	"strconv"
	"strings"
	"unsafe"
)

// ── Database ─────────────────────────────────────────────────────

// Database wraps a raw sqlite3* handle. It provides a self-contained
// SQLite connection without depending on database/sql or mattn/go-sqlite3.
// Exec/Query/Rows transpile sqldeep syntax automatically (mirroring C++
// Database). Optional schema_ddl on open (or Migrate) applies sqlift.
type Database struct {
	db *C.sqlite3
}

// OpenDatabase opens a SQLite database at the given path.
// Use ":memory:" for an in-memory database.
//
// If schemaDDL is non-empty (optional second argument), applies a sqlift
// structural migration so the on-disk schema matches the desired DDL —
// same behaviour as C++ Database(path, schema_ddl).
func OpenDatabase(path string, schemaDDL ...string) (*Database, error) {
	cpath := C.CString(path)
	defer C.free(unsafe.Pointer(cpath))
	var db *C.sqlite3
	rc := C.sqlite3_open(cpath, &db)
	if rc != C.SQLITE_OK {
		msg := C.GoString(C.sqlite3_errmsg(db))
		C.sqlite3_close(db)
		return nil, &Error{Code: ErrSqlite, Msg: msg}
	}
	d := &Database{db: db}
	// Register sqldeep runtime helpers (xml_*, sqldeep_json*) for queries
	// that need them after transpilation.
	if C.sqldeep_register_sqlite(db) != C.SQLITE_OK {
		_ = d.Close()
		return nil, &Error{Code: ErrSqlite, Msg: "sqldeep_register_sqlite failed"}
	}
	if len(schemaDDL) > 0 && schemaDDL[0] != "" {
		if err := d.Migrate(schemaDDL[0]); err != nil {
			_ = d.Close()
			return nil, err
		}
	}
	return d, nil
}

// Close closes the database connection.
func (d *Database) Close() error {
	if d.db != nil {
		rc := C.sqlite3_close(d.db)
		if rc != C.SQLITE_OK {
			return &Error{Code: ErrSqlite, Msg: C.GoString(C.sqlite3_errmsg(d.db))}
		}
		d.db = nil
	}
	return nil
}

// Migrate brings the open database's schema in line with schemaDDL using
// sqlift (app-schema parse → diff → apply). Matches C++ Database open-time
// migration: allows rebuild, not destructive drops.
//
// Current schema is built from app tables only (not sqlift_extract of the
// whole DB), so sqlpipe/sqlift internal tables are never planned for drop.
// sqlift stays product-agnostic; sqlpipe preserves its meta by controlling
// what is presented as "current".
func (d *Database) Migrate(schemaDDL string) error {
	if schemaDDL == "" {
		return nil
	}
	sdb := C.sqlift_db_wrap(d.db)
	if sdb == nil {
		return &Error{Code: ErrSqlite, Msg: "sqlift_db_wrap failed"}
	}
	defer C.sqlift_db_close(sdb)

	var errType C.int
	var errMsg *C.char

	currentSQL, err := appSchemaSQL(d.db)
	if err != nil {
		return err
	}
	ccur := C.CString(currentSQL)
	defer C.free(unsafe.Pointer(ccur))
	currentJSON := C.sqlift_parse(ccur, &errType, &errMsg)
	if currentJSON == nil {
		return &Error{Code: ErrSqlite, Msg: formatSqliftFailure("failed to parse current app schema", errType, errMsg, nil)}
	}
	defer C.sqlift_free(unsafe.Pointer(currentJSON))

	cddl := C.CString(schemaDDL)
	defer C.free(unsafe.Pointer(cddl))
	errMsg = nil
	desiredJSON := C.sqlift_parse(cddl, &errType, &errMsg)
	if desiredJSON == nil {
		return &Error{Code: ErrSqlite, Msg: formatSqliftFailure("failed to parse schema DDL", errType, errMsg, nil)}
	}
	defer C.sqlift_free(unsafe.Pointer(desiredJSON))

	errMsg = nil
	planJSON := C.sqlift_diff(currentJSON, desiredJSON, &errType, &errMsg)
	if planJSON == nil {
		return &Error{Code: ErrSqlite, Msg: formatSqliftFailure("failed to diff schemas", errType, errMsg, nil)}
	}
	defer C.sqlift_free(unsafe.Pointer(planJSON))

	// sqlpipe's own tables (_sqlpipe_meta) appear after the first
	// migration; without this the next migration of an existing store is
	// refused as drift. See reconcile_schema_hash in dist/sqlpipe.cpp.
	var reconcileMsg *C.char
	if code := C.sqlpipe_reconcile_schema_hash(d.db, &reconcileMsg); code != 0 {
		msg := C.GoString(reconcileMsg)
		C.free(unsafe.Pointer(reconcileMsg))
		return &Error{Code: ErrorCode(code), Msg: "failed to reconcile the recorded schema hash: " + msg}
	}

	errMsg = nil
	rc := C.sqlift_apply(sdb, planJSON,
		C.sqlift_apply_options{allow: C.SQLIFT_ALLOW_REBUILD},
		&errType, &errMsg)
	if rc != 0 {
		// Include plan JSON so on-device reports can diagnose without re-diff.
		return &Error{Code: ErrSqlite, Msg: formatSqliftFailure("failed to apply migration", errType, errMsg, planJSON)}
	}
	return nil
}

// reservedTable reports whether a table is SQLite's or sqlpipe's own, as
// C++ detail::reserved_table does: its name starts with sqlite_,
// _sqlpipe_ or _sqlift_, the letters A-Z in any case. The test is made
// here, on the name, and not in SQL: LIKE reads `_` as any character
// ("SQLite Users" was left out of every migration), and with PRAGMA
// case_sensitive_like on it reads case too, so _SQLPIPE_LOCAL was the
// application's and a migration planned to drop it.
func reservedTable(name string) bool {
	fold := func(c byte) byte {
		if c >= 'A' && c <= 'Z' {
			return c + ('a' - 'A')
		}
		return c
	}
prefixes:
	for _, prefix := range [...]string{"sqlite_", "_sqlpipe_", "_sqlift_"} {
		if len(name) < len(prefix) {
			continue
		}
		for i := 0; i < len(prefix); i++ {
			if fold(name[i]) != prefix[i] {
				continue prefixes
			}
		}
		return true
	}
	return false
}

// appSchemaSQL returns CREATE statements for app tables only: the tables
// reservedTable does not take.
func appSchemaSQL(db *C.sqlite3) (string, error) {
	const q = `SELECT name, sql FROM sqlite_master
WHERE type='table' AND sql IS NOT NULL
ORDER BY name`
	cq := C.CString(q)
	defer C.free(unsafe.Pointer(cq))
	var stmt *C.sqlite3_stmt
	if C.sqlite3_prepare_v2(db, cq, -1, &stmt, nil) != C.SQLITE_OK {
		return "", &Error{Code: ErrSqlite, Msg: C.GoString(C.sqlite3_errmsg(db))}
	}
	defer C.sqlite3_finalize(stmt)

	var b strings.Builder
	for {
		more, err := stepRow(db, stmt)
		if err != nil {
			return "", err
		}
		if !more {
			break
		}
		name := C.sqlite3_column_text(stmt, 0)
		p := C.sqlite3_column_text(stmt, 1)
		if name == nil || p == nil ||
			reservedTable(C.GoString((*C.char)(unsafe.Pointer(name)))) {
			continue
		}
		if b.Len() > 0 {
			b.WriteString(";\n")
		}
		b.WriteString(C.GoString((*C.char)(unsafe.Pointer(p))))
	}
	if b.Len() > 0 {
		b.WriteByte(';')
	}
	return b.String(), nil
}

// formatSqliftFailure mirrors C++ format_sqlift_failure: stage, sqlift class,
// message, and optional plan JSON (truncated) for mobile crash diagnosis.
func formatSqliftFailure(stage string, errType C.int, errMsg *C.char, planJSON *C.char) string {
	detail := "unknown error"
	if errMsg != nil {
		detail = C.GoString(errMsg)
		C.sqlift_free(unsafe.Pointer(errMsg))
	}
	msg := stage + " [sqlift:" + sqliftErrorName(errType) + "] " + detail
	if planJSON != nil {
		plan := C.GoString(planJSON)
		const maxPlan = 8192
		if n := len(plan); n > maxPlan {
			plan = plan[:maxPlan] + "…[truncated, total " + strconv.Itoa(n) + " bytes]"
		}
		msg += " | plan=" + plan
	}
	return msg
}

func sqliftErrorName(t C.int) string {
	switch t {
	case C.SQLIFT_OK:
		return "OK"
	case C.SQLIFT_ERROR:
		return "ERROR"
	case C.SQLIFT_PARSE_ERROR:
		return "PARSE_ERROR"
	case C.SQLIFT_EXTRACT_ERROR:
		return "EXTRACT_ERROR"
	case C.SQLIFT_DIFF_ERROR:
		return "DIFF_ERROR"
	case C.SQLIFT_APPLY_ERROR:
		return "APPLY_ERROR"
	case C.SQLIFT_DRIFT_ERROR:
		return "DRIFT_ERROR"
	case C.SQLIFT_DESTRUCTIVE_ERROR:
		return "DESTRUCTIVE_ERROR"
	case C.SQLIFT_BREAKING_CHANGE_ERROR:
		return "BREAKING_CHANGE_ERROR"
	case C.SQLIFT_JSON_ERROR:
		return "JSON_ERROR"
	case C.SQLIFT_REBUILD_ERROR:
		return "REBUILD_ERROR"
	default:
		return "UNKNOWN"
	}
}

// looksLikeSqldeep reports whether sql likely uses sqldeep extended syntax.
// sqldeep currently rewrites some plain DDL (e.g. FTS5 virtual tables) into
// broken SQL; skip the transpiler unless extended syntax is present.
// Markers: `{...}` object/set literals, and XML-ish `<ident` tags (not `<=`/`<>`).
func looksLikeSqldeep(sql string) bool {
	for i := 0; i < len(sql); i++ {
		switch sql[i] {
		case '{':
			return true
		case '<':
			if i+1 < len(sql) {
				c := sql[i+1]
				if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '/' || c == '!' {
					return true
				}
			}
		}
	}
	return false
}

// transpile runs sqldeep over sql. Plain SQL is returned unchanged.
func transpile(sql string) (string, error) {
	if !looksLikeSqldeep(sql) {
		return sql, nil
	}
	csql := C.CString(sql)
	defer C.free(unsafe.Pointer(csql))
	var errMsg *C.char
	var errLine, errCol C.int
	result := C.sqldeep_transpile(csql, &errMsg, &errLine, &errCol)
	if result != nil {
		out := C.GoString(result)
		C.sqldeep_free(unsafe.Pointer(result))
		return out, nil
	}
	if errMsg != nil {
		msg := fmt.Sprintf("%s (line %d, col %d)", C.GoString(errMsg), int(errLine), int(errCol))
		C.sqldeep_free(unsafe.Pointer(errMsg))
		return "", &Error{Code: ErrSqlite, Msg: msg}
	}
	// No result and no error → plain SQL.
	return sql, nil
}

// Exec executes one or more SQL statements without returning results.
// Use ? placeholders for parameters to avoid SQL injection.
// sqldeep syntax is transpiled automatically.
func (d *Database) Exec(sql string, args ...any) error {
	tsql, err := transpile(sql)
	if err != nil {
		return err
	}
	if len(args) == 0 {
		csql := C.CString(tsql)
		defer C.free(unsafe.Pointer(csql))
		return convertError(C.sqlpipe_db_exec(d.db, csql))
	}
	stmt, err := d.prepareTranspiled(tsql)
	if err != nil {
		return err
	}
	defer C.sqlite3_finalize(stmt)
	if err := bindArgs(d.db, stmt, args); err != nil {
		return err
	}
	_, err = stepRow(d.db, stmt)
	return err
}

// Query executes a SQL query and returns the full result set in memory.
// Use ? placeholders for parameters. Suitable for small result sets.
// sqldeep syntax is transpiled automatically.
func (d *Database) Query(sql string, args ...any) (QueryResult, error) {
	tsql, err := transpile(sql)
	if err != nil {
		return QueryResult{}, err
	}
	if len(args) == 0 {
		csql := C.CString(tsql)
		defer C.free(unsafe.Pointer(csql))
		var buf C.sqlpipe_buf
		if err := convertError(C.sqlpipe_db_query(d.db, csql, &buf)); err != nil {
			return QueryResult{}, err
		}
		defer C.sqlpipe_free_buf(buf)
		data := C.GoBytes(unsafe.Pointer(buf.data), C.int(buf.len))
		dec := &decoder{data: data}
		return decodeQueryResult(dec), nil
	}
	// Parameterized query — use prepared statement.
	stmt, err := d.prepareTranspiled(tsql)
	if err != nil {
		return QueryResult{}, err
	}
	defer C.sqlite3_finalize(stmt)
	if err := bindArgs(d.db, stmt, args); err != nil {
		return QueryResult{}, err
	}
	return stmtToQueryResult(d.db, stmt)
}

// Rows executes a SQL query and returns an iterator over the result rows.
// Use ? placeholders for parameters. The iterator streams rows one at a
// time — suitable for large result sets. The statement is finalized when
// the iterator is exhausted or the loop breaks early.
//
// Check Row.Err() after the loop to detect errors during iteration.
//
//	for row := range db.Rows("SELECT id, name FROM t WHERE score > ?", 90) {
//	    fmt.Println(row.Int64(0), row.Text(1))
//	}
//
// sqldeep syntax is transpiled automatically.
func (d *Database) Rows(sql string, args ...any) iter.Seq[*Row] {
	return func(yield func(*Row) bool) {
		tsql, err := transpile(sql)
		if err != nil {
			yield(&Row{err: err})
			return
		}
		stmt, err := d.prepareTranspiled(tsql)
		if err != nil {
			yield(&Row{err: err})
			return
		}
		defer C.sqlite3_finalize(stmt)
		if err := bindArgs(d.db, stmt, args); err != nil {
			yield(&Row{err: err})
			return
		}
		ncols := int(C.sqlite3_column_count(stmt))
		for {
			more, err := stepRow(d.db, stmt)
			if err != nil {
				yield(&Row{err: err})
				return
			}
			if !more {
				return
			}
			if !yield(&Row{stmt: stmt, ncols: ncols}) {
				return
			}
		}
	}
}

// Begin starts a transaction. Call Commit() or Rollback() on the
// returned Tx to end it. For convenience, use Database.Tx() instead.
func (d *Database) Begin() (*Tx, error) {
	if err := d.Exec("BEGIN"); err != nil {
		return nil, err
	}
	return &Tx{db: d}, nil
}

// Tx runs fn inside a transaction. If fn returns nil, the transaction
// is committed. If fn returns an error (or panics), or the commit fails
// (Commit), it is rolled back. No transaction is open when Tx returns.
func (d *Database) Tx(fn func(tx *Tx) error) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer func() {
		if r := recover(); r != nil {
			_ = tx.Rollback()
			panic(r)
		}
	}()
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// Handle returns the raw sqlite3* pointer for use with CGo.
func (d *Database) Handle() unsafe.Pointer {
	return unsafe.Pointer(d.db)
}

func (d *Database) prepare(sql string) (*C.sqlite3_stmt, error) {
	tsql, err := transpile(sql)
	if err != nil {
		return nil, err
	}
	return d.prepareTranspiled(tsql)
}

func (d *Database) prepareTranspiled(sql string) (*C.sqlite3_stmt, error) {
	csql := C.CString(sql)
	defer C.free(unsafe.Pointer(csql))
	var stmt *C.sqlite3_stmt
	rc := C.sqlite3_prepare_v2(d.db, csql, -1, &stmt, nil)
	if rc != C.SQLITE_OK {
		return nil, d.sqliteErr()
	}
	return stmt, nil
}

func (d *Database) sqliteErr() error {
	return &Error{Code: ErrSqlite, Msg: C.GoString(C.sqlite3_errmsg(d.db))}
}

// ── Tx ──────────────────────────────────────────────────────────

// Tx represents an active database transaction.
type Tx struct {
	db   *Database
	done bool
}

// Exec executes a parameterized SQL statement within the transaction.
func (tx *Tx) Exec(sql string, args ...any) error {
	if tx.done {
		return &Error{Code: ErrInvalidState, Msg: "transaction already ended"}
	}
	return tx.db.Exec(sql, args...)
}

// Query executes a parameterized SQL query within the transaction.
func (tx *Tx) Query(sql string, args ...any) (QueryResult, error) {
	if tx.done {
		return QueryResult{}, &Error{Code: ErrInvalidState, Msg: "transaction already ended"}
	}
	return tx.db.Query(sql, args...)
}

// Rows returns a row iterator within the transaction.
func (tx *Tx) Rows(sql string, args ...any) iter.Seq[*Row] {
	if tx.done {
		return func(yield func(*Row) bool) {
			yield(&Row{err: &Error{Code: ErrInvalidState, Msg: "transaction already ended"}})
		}
	}
	return tx.db.Rows(sql, args...)
}

// Commit commits the transaction. If it cannot (another connection is
// reading, the disk is full, a deferred constraint does not hold), the
// transaction is rolled back and the error returned. SQLite itself would
// keep the transaction open: this connection would read back what it was
// told had failed, and no later transaction could begin.
func (tx *Tx) Commit() error {
	if tx.done {
		return &Error{Code: ErrInvalidState, Msg: "transaction already ended"}
	}
	tx.done = true
	err := tx.db.Exec("COMMIT")
	if err != nil {
		// SQLite ends the transaction itself on some errors. There is then
		// nothing to roll back, and that failing says nothing.
		_ = tx.db.Exec("ROLLBACK")
	}
	return err
}

// Rollback rolls back the transaction.
func (tx *Tx) Rollback() error {
	if tx.done {
		return &Error{Code: ErrInvalidState, Msg: "transaction already ended"}
	}
	tx.done = true
	return tx.db.Exec("ROLLBACK")
}

// ── Row ─────────────────────────────────────────────────────────

// Row provides access to column values of the current result row.
// Column accessors use zero-based indices.
type Row struct {
	stmt  *C.sqlite3_stmt
	ncols int
	err   error
}

// Err returns any error that occurred during iteration.
func (r *Row) Err() error { return r.err }

// ColumnCount returns the number of columns in the result.
func (r *Row) ColumnCount() int { return r.ncols }

// IsNull returns true if the column value is NULL.
func (r *Row) IsNull(col int) bool {
	return C.sqlite3_column_type(r.stmt, C.int(col)) == C.SQLITE_NULL
}

// Int64 returns the column value as int64.
func (r *Row) Int64(col int) int64 {
	return int64(C.sqlite3_column_int64(r.stmt, C.int(col)))
}

// Float64 returns the column value as float64.
func (r *Row) Float64(col int) float64 {
	return float64(C.sqlite3_column_double(r.stmt, C.int(col)))
}

// Text returns the column value as string.
func (r *Row) Text(col int) string {
	p := C.sqlite3_column_text(r.stmt, C.int(col))
	if p == nil {
		return ""
	}
	return C.GoString((*C.char)(unsafe.Pointer(p)))
}

// Blob returns the column value as []byte.
func (r *Row) Blob(col int) []byte {
	p := C.sqlite3_column_blob(r.stmt, C.int(col))
	n := C.sqlite3_column_bytes(r.stmt, C.int(col))
	if p == nil || n == 0 {
		return nil
	}
	return C.GoBytes(p, n)
}

// Value returns the column value using SQLite's type affinity.
// Returns nil (NULL), int64, float64, string, or []byte.
func (r *Row) Value(col int) any {
	switch C.sqlite3_column_type(r.stmt, C.int(col)) {
	case C.SQLITE_NULL:
		return nil
	case C.SQLITE_INTEGER:
		return r.Int64(col)
	case C.SQLITE_FLOAT:
		return r.Float64(col)
	case C.SQLITE_TEXT:
		return r.Text(col)
	case C.SQLITE_BLOB:
		return r.Blob(col)
	default:
		return nil
	}
}

// ── Bind helpers ────────────────────────────────────────────────

func bindArgs(db *C.sqlite3, stmt *C.sqlite3_stmt, args []any) error {
	for i, arg := range args {
		idx := C.int(i + 1) // SQLite bind indices are 1-based
		var rc C.int
		switch v := arg.(type) {
		case nil:
			rc = C.sqlite3_bind_null(stmt, idx)
		case int:
			rc = C.sqlite3_bind_int64(stmt, idx, C.sqlite3_int64(v))
		case int64:
			rc = C.sqlite3_bind_int64(stmt, idx, C.sqlite3_int64(v))
		case float64:
			rc = C.sqlite3_bind_double(stmt, idx, C.double(v))
		case string:
			cs := C.CString(v)
			rc = C.sqlpipe_bind_text(stmt, idx, cs, C.int(len(v)))
			C.free(unsafe.Pointer(cs))
		case []byte:
			if len(v) == 0 {
				rc = C.sqlite3_bind_zeroblob(stmt, idx, 0)
			} else {
				rc = C.sqlpipe_bind_blob(stmt, idx, unsafe.Pointer(&v[0]), C.int(len(v)))
			}
		case bool:
			if v {
				rc = C.sqlite3_bind_int64(stmt, idx, 1)
			} else {
				rc = C.sqlite3_bind_int64(stmt, idx, 0)
			}
		default:
			return fmt.Errorf("unsupported bind type %T at index %d", arg, i)
		}
		if rc != C.SQLITE_OK {
			return &Error{Code: ErrSqlite, Msg: C.GoString(C.sqlite3_errmsg(db))}
		}
	}
	return nil
}

// stepRow advances stmt: true for a row, false at the end of the rows, and
// an error for anything else. It is the only call of sqlite3_step in this
// package, and scripts/check-code.py refuses another: a step that fails is
// never the end of the rows, so no caller can hand back part of a result
// as the whole of it.
func stepRow(db *C.sqlite3, stmt *C.sqlite3_stmt) (bool, error) {
	switch C.sqlite3_step(stmt) {
	case C.SQLITE_ROW:
		return true, nil
	case C.SQLITE_DONE:
		return false, nil
	}
	return false, &Error{Code: ErrSqlite, Msg: C.GoString(C.sqlite3_errmsg(db))}
}

func stmtToQueryResult(db *C.sqlite3, stmt *C.sqlite3_stmt) (QueryResult, error) {
	ncols := int(C.sqlite3_column_count(stmt))
	columns := make([]string, ncols)
	for i := range ncols {
		name := C.sqlite3_column_name(stmt, C.int(i))
		if name != nil {
			columns[i] = C.GoString(name)
		}
	}
	var rows [][]Value
	for {
		more, err := stepRow(db, stmt)
		if err != nil {
			return QueryResult{}, err
		}
		if !more {
			break
		}
		row := make([]Value, ncols)
		for i := range ncols {
			switch C.sqlite3_column_type(stmt, C.int(i)) {
			case C.SQLITE_NULL:
				row[i] = nil
			case C.SQLITE_INTEGER:
				row[i] = int64(C.sqlite3_column_int64(stmt, C.int(i)))
			case C.SQLITE_FLOAT:
				row[i] = float64(C.sqlite3_column_double(stmt, C.int(i)))
			case C.SQLITE_TEXT:
				p := C.sqlite3_column_text(stmt, C.int(i))
				row[i] = C.GoString((*C.char)(unsafe.Pointer(p)))
			case C.SQLITE_BLOB:
				p := C.sqlite3_column_blob(stmt, C.int(i))
				n := C.sqlite3_column_bytes(stmt, C.int(i))
				if p != nil && n > 0 {
					row[i] = C.GoBytes(p, n)
				} else {
					row[i] = []byte(nil)
				}
			}
		}
		rows = append(rows, row)
	}
	return QueryResult{Columns: columns, Rows: rows}, nil
}

// ── Error conversion ────────────────────────────────────────────

func convertError(e C.sqlpipe_error) error {
	if e.code == 0 {
		return nil
	}
	err := &Error{Code: ErrorCode(e.code), Msg: C.GoString(e.msg)}
	C.sqlpipe_free_error(e)
	return err
}

// ── Message buffer decoding ─────────────────────────────────────

// decodeMessages reads [u32 count][[msg][u8 delivery]]... from a C buffer.
func decodeMessages(buf C.sqlpipe_buf) ([]OutMessage, error) {
	if buf.data == nil || buf.len == 0 {
		return nil, nil
	}
	defer C.sqlpipe_free_buf(buf)
	data := C.GoBytes(unsafe.Pointer(buf.data), C.int(buf.len))
	return decodeMessagesFromBytes(data)
}

func decodeMessagesFromBytes(data []byte) ([]OutMessage, error) {
	if len(data) < 4 {
		return nil, nil
	}
	count := binary.LittleEndian.Uint32(data[:4])
	pos := 4
	msgs := make([]OutMessage, 0, count)
	for i := uint32(0); i < count; i++ {
		if pos+4 > len(data) {
			break
		}
		mlen := binary.LittleEndian.Uint32(data[pos:])
		total := 4 + int(mlen)
		if pos+total > len(data) {
			break
		}
		msg, err := Deserialize(data[pos : pos+total])
		if err != nil {
			return nil, err
		}
		pos += total
		// Read delivery byte.
		if pos >= len(data) {
			break
		}
		delivery := Delivery(data[pos])
		pos++
		msgs = append(msgs, OutMessage{Msg: msg, Delivery: delivery})
	}
	return msgs, nil
}

// decodePeerMessages reads [u32 count][[pmsg][u8 delivery]]... from a C buffer.
func decodePeerMessages(buf C.sqlpipe_buf) ([]PeerOutMessage, error) {
	if buf.data == nil || buf.len == 0 {
		return nil, nil
	}
	defer C.sqlpipe_free_buf(buf)
	data := C.GoBytes(unsafe.Pointer(buf.data), C.int(buf.len))
	if len(data) < 4 {
		return nil, nil
	}
	count := binary.LittleEndian.Uint32(data[:4])
	pos := 4
	msgs := make([]PeerOutMessage, 0, count)
	for i := uint32(0); i < count; i++ {
		if pos+4 > len(data) {
			break
		}
		mlen := binary.LittleEndian.Uint32(data[pos:])
		total := 4 + int(mlen)
		if pos+total > len(data) {
			break
		}
		msg, err := DeserializePeer(data[pos : pos+total])
		if err != nil {
			return nil, err
		}
		pos += total
		// Read delivery byte.
		if pos >= len(data) {
			break
		}
		delivery := Delivery(data[pos])
		pos++
		msgs = append(msgs, PeerOutMessage{Msg: msg, Delivery: delivery})
	}
	return msgs, nil
}

// ── Value decoding ──────────────────────────────────────────────

type decoder struct {
	data []byte
	pos  int
	err  error
}

func (d *decoder) need(n int) bool {
	if d.err != nil {
		return false
	}
	if n < 0 || d.pos > len(d.data) || n > len(d.data)-d.pos {
		d.err = errorf(ErrProtocol, "handle result truncated")
		return false
	}
	return true
}

func (d *decoder) needCount(n uint32) bool {
	if d.err != nil {
		return false
	}
	if d.pos > len(d.data) || uint64(n) > uint64(len(d.data)-d.pos) {
		d.err = errorf(ErrProtocol, "handle result truncated")
		return false
	}
	return true
}

func (d *decoder) u8() uint8 {
	if !d.need(1) {
		return 0
	}
	v := d.data[d.pos]
	d.pos++
	return v
}
func (d *decoder) u32() uint32 {
	if !d.need(4) {
		return 0
	}
	v := binary.LittleEndian.Uint32(d.data[d.pos:])
	d.pos += 4
	return v
}
func (d *decoder) i32() int32 { return int32(d.u32()) }

// op reads a ChangeEvent's op. A byte this decoder does not know is an
// error, not an event to pass on: a buffer from a newer library must not
// be read as if its events meant what the old ones did.
func (d *decoder) op() OpType {
	b := OpType(d.u8())
	if d.err == nil && !b.valid() {
		d.err = errorf(ErrProtocol, "handle result: unknown change op %d", uint8(b))
	}
	return b
}
func (d *decoder) u64() uint64 {
	if !d.need(8) {
		return 0
	}
	v := binary.LittleEndian.Uint64(d.data[d.pos:])
	d.pos += 8
	return v
}
func (d *decoder) i64() int64 { return int64(d.u64()) }
func (d *decoder) str() string {
	n := d.u32()
	if !d.needCount(n) {
		return ""
	}
	s := string(d.data[d.pos : d.pos+int(n)])
	d.pos += int(n)
	return s
}
func (d *decoder) bytes(n int) []byte {
	if !d.need(n) {
		return nil
	}
	b := make([]byte, n)
	copy(b, d.data[d.pos:])
	d.pos += n
	return b
}

// splitFramed splits one [4B LE length][payload][u8 delivery] frame.
// A length past the buffer is a protocol error, not a panic.
func splitFramed(data []byte) (frame []byte, delivery byte, rest []byte, err error) {
	if len(data) < 5 {
		return nil, 0, nil, errorf(ErrProtocol, "message too short")
	}
	mlen := uint64(binary.LittleEndian.Uint32(data[:4]))
	if mlen >= uint64(len(data)-4) {
		return nil, 0, nil, errorf(ErrProtocol, "message length exceeds buffer")
	}
	total := 4 + int(mlen)
	return data[:total], data[total], data[total+1:], nil
}

func (d *decoder) value() Value {
	tag := d.u8()
	switch tag {
	case 0x00:
		return nil
	case 0x01:
		return d.i64()
	case 0x02:
		bits := d.u64()
		return math.Float64frombits(bits)
	case 0x03:
		return d.str()
	case 0x04:
		n := d.u32()
		if !d.needCount(n) {
			return nil
		}
		return d.bytes(int(n))
	default:
		return nil
	}
}

func decodeChangeEvent(data []byte) ChangeEvent {
	d := &decoder{data: data}
	table := d.str()
	op := d.op()
	ncols := d.u32()
	pkFlags := make([]bool, ncols)
	for i := uint32(0); i < ncols; i++ {
		pkFlags[i] = d.u8() != 0
	}
	oldCount := d.u32()
	oldValues := make([]Value, oldCount)
	for i := uint32(0); i < oldCount; i++ {
		oldValues[i] = d.value()
	}
	newCount := d.u32()
	newValues := make([]Value, newCount)
	for i := uint32(0); i < newCount; i++ {
		newValues[i] = d.value()
	}
	return ChangeEvent{
		Table:     table,
		Op:        op,
		PKFlags:   pkFlags,
		OldValues: oldValues,
		NewValues: newValues,
	}
}

func decodeQueryResult(d *decoder) QueryResult {
	id := d.u64()
	colCount := d.u32()
	columns := make([]string, colCount)
	for i := uint32(0); i < colCount; i++ {
		columns[i] = d.str()
	}
	rowCount := d.u32()
	rows := make([][]Value, rowCount)
	for i := uint32(0); i < rowCount; i++ {
		row := make([]Value, colCount)
		for j := uint32(0); j < colCount; j++ {
			row[j] = d.value()
		}
		rows[i] = row
	}
	return QueryResult{
		ID:      SubscriptionID(id),
		Columns: columns,
		Rows:    rows,
	}
}

func decodeQueryFailures(d *decoder) []QueryFailure {
	var failures []QueryFailure
	if d.err == nil && d.pos < len(d.data) {
		count := d.u32()
		for i := uint32(0); i < count && d.err == nil; i++ {
			failures = append(failures, QueryFailure{ID: SubscriptionID(d.u64()), Message: d.str()})
		}
	}
	return failures
}

// decodeHandleResult decodes the binary HandleResult encoding from C.
func decodeHandleResult(buf C.sqlpipe_buf) (HandleResult, error) {
	if buf.data == nil || buf.len == 0 {
		return HandleResult{}, nil
	}
	defer C.sqlpipe_free_buf(buf)
	data := C.GoBytes(unsafe.Pointer(buf.data), C.int(buf.len))
	return decodeHandleResultBytes(data)
}

func decodeHandleResultBytes(data []byte) (HandleResult, error) {
	d := &decoder{data: data}

	// Messages.
	msgCount := d.u32()
	if d.err != nil {
		return HandleResult{}, d.err
	}
	var msgs []OutMessage
	for i := uint32(0); i < msgCount; i++ {
		frame, delivery, rest, err := splitFramed(d.data[d.pos:])
		if err != nil {
			return HandleResult{}, err
		}
		msg, err := Deserialize(frame)
		if err != nil {
			return HandleResult{}, err
		}
		d.pos += len(d.data[d.pos:]) - len(rest)
		msgs = append(msgs, OutMessage{Msg: msg, Delivery: Delivery(delivery)})
	}

	// Changes.
	changeCount := d.u32()
	var changes []ChangeEvent
	for i := uint32(0); i < changeCount; i++ {
		table := d.str()
		op := d.op()
		ncols := d.u32()
		pkFlags := make([]bool, ncols)
		for j := uint32(0); j < ncols; j++ {
			pkFlags[j] = d.u8() != 0
		}
		oldCount := d.u32()
		oldValues := make([]Value, oldCount)
		for j := uint32(0); j < oldCount; j++ {
			oldValues[j] = d.value()
		}
		newCount := d.u32()
		newValues := make([]Value, newCount)
		for j := uint32(0); j < newCount; j++ {
			newValues[j] = d.value()
		}
		changes = append(changes, ChangeEvent{
			Table: table, Op: op, PKFlags: pkFlags,
			OldValues: oldValues, NewValues: newValues,
		})
	}

	if d.err != nil {
		return HandleResult{}, d.err
	}

	return HandleResult{Messages: msgs, Changes: changes}, nil
}

// decodePeerHandleResult decodes the binary PeerHandleResult encoding.
func decodePeerHandleResult(buf C.sqlpipe_buf) (PeerHandleResult, error) {
	if buf.data == nil || buf.len == 0 {
		return PeerHandleResult{}, nil
	}
	defer C.sqlpipe_free_buf(buf)
	data := C.GoBytes(unsafe.Pointer(buf.data), C.int(buf.len))
	d := &decoder{data: data}

	// PeerMessages.
	msgCount := d.u32()
	if d.err != nil {
		return PeerHandleResult{}, d.err
	}
	var msgs []PeerOutMessage
	for i := uint32(0); i < msgCount; i++ {
		frame, delivery, rest, err := splitFramed(d.data[d.pos:])
		if err != nil {
			return PeerHandleResult{}, err
		}
		msg, err := DeserializePeer(frame)
		if err != nil {
			return PeerHandleResult{}, err
		}
		d.pos += len(d.data[d.pos:]) - len(rest)
		msgs = append(msgs, PeerOutMessage{Msg: msg, Delivery: Delivery(delivery)})
	}

	// Changes.
	changeCount := d.u32()
	var changes []ChangeEvent
	for i := uint32(0); i < changeCount; i++ {
		table := d.str()
		op := d.op()
		ncols := d.u32()
		pkFlags := make([]bool, ncols)
		for j := uint32(0); j < ncols; j++ {
			pkFlags[j] = d.u8() != 0
		}
		oldCount := d.u32()
		oldValues := make([]Value, oldCount)
		for j := uint32(0); j < oldCount; j++ {
			oldValues[j] = d.value()
		}
		newCount := d.u32()
		newValues := make([]Value, newCount)
		for j := uint32(0); j < newCount; j++ {
			newValues[j] = d.value()
		}
		changes = append(changes, ChangeEvent{
			Table: table, Op: op, PKFlags: pkFlags,
			OldValues: oldValues, NewValues: newValues,
		})
	}

	if d.err != nil {
		return PeerHandleResult{}, d.err
	}

	return PeerHandleResult{Messages: msgs, Changes: changes}, nil
}

// ── Callback handle management ──────────────────────────────────

// callbackHandles keeps cgo.Handles alive for the lifetime of a
// Master/Replica/Peer and stores each one in a C-allocated uintptr_t.
// The pointer passed to sqlpipe is that allocation. Freed on Close(),
// after the C object that would call back has been released.
type callbackHandles struct {
	handles []cgo.Handle
	boxes   []unsafe.Pointer
}

func (h *callbackHandles) add(v any) unsafe.Pointer {
	handle := cgo.NewHandle(v)
	box := C.malloc(C.size_t(unsafe.Sizeof(C.uintptr_t(0))))
	if box == nil {
		handle.Delete()
		panic("sqlpipe: malloc cgo handle box")
	}
	*(*C.uintptr_t)(box) = C.uintptr_t(handle)
	h.handles = append(h.handles, handle)
	h.boxes = append(h.boxes, box)
	return box
}

func (h *callbackHandles) free() {
	for _, handle := range h.handles {
		handle.Delete()
	}
	h.handles = nil
	for _, box := range h.boxes {
		C.free(box)
	}
	h.boxes = nil
}

// ── C string array helpers ──────────────────────────────────────

// toCStrings converts a map[string]bool to a C string array.
// Caller must free with freeCStrings.
func toCStrings(m map[string]bool) (**C.char, C.size_t) {
	if len(m) == 0 {
		return nil, 0
	}
	ptrs := make([]*C.char, 0, len(m))
	for k := range m {
		ptrs = append(ptrs, C.CString(k))
	}
	return &ptrs[0], C.size_t(len(ptrs))
}

func freeCStrings(ptrs **C.char, n C.size_t) {
	if ptrs == nil {
		return
	}
	s := unsafe.Slice(ptrs, int(n))
	for _, p := range s {
		C.free(unsafe.Pointer(p))
	}
}

// tableFilterToCStrings converts a *TableFilter.
func tableFilterToCStrings(tf *TableFilter) (**C.char, C.size_t) {
	if tf == nil {
		return nil, 0
	}
	return toCStrings(tf.Tables)
}

// ── Master ──────────────────────────────────────────────────────

// Master is the sending side of the replication protocol.
type Master struct {
	ptr     *C.sqlpipe_master
	db      *Database
	handles callbackHandles
}

// NewMaster creates a Master that tracks changes on the database.
func NewMaster(db *Database, config MasterConfig) (*Master, error) {
	m := &Master{db: db}
	var cfg C.sqlpipe_master_config

	tfPtrs, tfCount := tableFilterToCStrings(config.TableFilter)
	defer freeCStrings(tfPtrs, tfCount)
	cfg.table_filter = tfPtrs
	cfg.table_filter_count = tfCount

	if config.SeqKey != "" {
		csk := C.CString(config.SeqKey)
		defer C.free(unsafe.Pointer(csk))
		cfg.seq_key = csk
	}
	cfg.bucket_size = C.int64_t(config.BucketSize)
	cfg.changeset_queue_size = C.uint64_t(config.ChangesetQueueSize)
	cfg.diff_chunk_bytes = C.uint64_t(config.DiffChunkBytes)
	cfg.max_flush_bytes = C.uint64_t(config.MaxFlushBytes)

	if config.OnProgress != nil {
		h := m.handles.add(config.OnProgress)
		cfg.on_progress = C.sqlpipe_progress_fn(C.cProgressTrampoline)
		cfg.progress_ctx = h
	}
	if config.OnSchemaMismatch != nil {
		h := m.handles.add(config.OnSchemaMismatch)
		cfg.on_schema_mismatch = C.sqlpipe_schema_mismatch_fn(C.cSchemaMismatchTrampoline)
		cfg.schema_mismatch_ctx = h
	}
	if config.OnLog != nil {
		h := m.handles.add(config.OnLog)
		cfg.on_log = C.sqlpipe_log_fn(C.cLogTrampoline)
		cfg.log_ctx = h
	}
	if config.OnFlush != nil {
		h := m.handles.add(config.OnFlush)
		cfg.on_flush = C.sqlpipe_flush_fn(C.cFlushTrampoline)
		cfg.flush_ctx = h
	}

	origin, freeOrigin := originToC(config.Origin, config.OriginColumns)
	defer freeOrigin()
	cfg.origin = origin

	if err := convertError(C.sqlpipe_master_new(db.db, cfg, &m.ptr)); err != nil {
		m.handles.free()
		return nil, err
	}
	return m, nil
}

// Exec executes SQL on the master's database. If OnFlush is set, any
// committed changes are automatically delivered via the callback.
func (m *Master) Exec(sql string) error {
	csql := C.CString(sql)
	defer C.free(unsafe.Pointer(csql))
	return convertError(C.sqlpipe_master_exec(m.ptr, csql))
}

// Flush extracts the changeset since the last flush and returns messages to send.
//
// The master's Database may be written from other goroutines while Flush
// runs: Flush holds the connection's mutex throughout, so a commit lands
// wholly before it or wholly after it and is never lost. Inside an open
// transaction Flush returns nothing and keeps the changes for the next
// flush. Call the Master itself from one goroutine at a time. No message is
// larger than MaxMessageSize: a large flush returns the parts of one
// changeset (ChangesetMsg.Parts), which a replica applies together.
func (m *Master) Flush() ([]OutMessage, error) {
	var buf C.sqlpipe_buf
	if err := convertError(C.sqlpipe_master_flush(m.ptr, &buf)); err != nil {
		return nil, err
	}
	return decodeMessages(buf)
}

// HandleMessage processes an incoming message from a replica.
func (m *Master) HandleMessage(msg Message) ([]OutMessage, error) {
	wire := Serialize(msg)
	var buf C.sqlpipe_buf
	if err := convertError(C.sqlpipe_master_handle_message(
		m.ptr,
		(*C.uint8_t)(unsafe.Pointer(&wire[0])), C.size_t(len(wire)),
		&buf,
	)); err != nil {
		return nil, err
	}
	return decodeMessages(buf)
}

// CurrentSeq returns the latest sequence number.
func (m *Master) CurrentSeq() Seq {
	return Seq(C.sqlpipe_master_current_seq(m.ptr))
}

// RowsTooLarge reports how many times the master left a row out of a diff
// or a changeset because no message can carry it (larger than
// MaxChangesetBytes as an insert). Each is also logged at LogError with its
// table and key. A replica that converged past such a row is Live without
// it. Zero means every row the master was asked to send was sent.
func (m *Master) RowsTooLarge() uint64 {
	return uint64(C.sqlpipe_master_rows_too_large(m.ptr))
}

// Origin returns the origin to write rows with, and whether there is one:
// false when MasterConfig.Origin is nil, or has not been granted yet.
func (m *Master) Origin() (string, bool, error) {
	var has C.uint8_t
	var buf C.sqlpipe_buf
	if err := convertError(C.sqlpipe_master_origin(m.ptr, &has, &buf)); err != nil {
		return "", false, err
	}
	defer C.sqlpipe_free_buf(buf)
	return string(C.GoBytes(unsafe.Pointer(buf.data), C.int(buf.len))), has != 0, nil
}

// SchemaVersion returns the current schema fingerprint (opaque bytes). It
// reads the database, so it fails when the database does: locked by
// another connection, say.
func (m *Master) SchemaVersion() (SchemaVersion, error) {
	var buf C.sqlpipe_buf
	if err := convertError(C.sqlpipe_master_schema_version(m.ptr, &buf)); err != nil {
		return nil, err
	}
	defer C.sqlpipe_free_buf(buf)
	return SchemaVersion(C.GoBytes(unsafe.Pointer(buf.data), C.int(buf.len))), nil
}

// Close releases the Master.
func (m *Master) Close() error {
	if m.ptr != nil {
		C.sqlpipe_master_free(m.ptr)
		m.ptr = nil
	}
	m.handles.free()
	return nil
}

// ── Replica ─────────────────────────────────────────────────────

// Replica is the receiving side of the replication protocol.
type Replica struct {
	ptr     *C.sqlpipe_replica
	db      *Database
	handles callbackHandles
}

// NewReplica creates a Replica.
func NewReplica(db *Database, config ReplicaConfig) (*Replica, error) {
	r := &Replica{db: db}
	var cfg C.sqlpipe_replica_config

	if config.OnConflict != nil {
		h := r.handles.add(config.OnConflict)
		cfg.on_conflict = C.sqlpipe_conflict_fn(C.cConflictTrampoline)
		cfg.conflict_ctx = h
	}

	tfPtrs, tfCount := tableFilterToCStrings(config.TableFilter)
	defer freeCStrings(tfPtrs, tfCount)
	cfg.table_filter = tfPtrs
	cfg.table_filter_count = tfCount

	if config.SeqKey != "" {
		csk := C.CString(config.SeqKey)
		defer C.free(unsafe.Pointer(csk))
		cfg.seq_key = csk
	}
	cfg.bucket_size = C.int64_t(config.BucketSize)

	if config.OnProgress != nil {
		h := r.handles.add(config.OnProgress)
		cfg.on_progress = C.sqlpipe_progress_fn(C.cProgressTrampoline)
		cfg.progress_ctx = h
	}
	if config.OnSchemaMismatch != nil {
		h := r.handles.add(config.OnSchemaMismatch)
		cfg.on_schema_mismatch = C.sqlpipe_schema_mismatch_fn(C.cSchemaMismatchTrampoline)
		cfg.schema_mismatch_ctx = h
	}
	if config.OnLog != nil {
		h := r.handles.add(config.OnLog)
		cfg.on_log = C.sqlpipe_log_fn(C.cLogTrampoline)
		cfg.log_ctx = h
	}
	if config.QueueWhilePredicting {
		cfg.queue_while_predicting = 1
	}
	cfg.schema_policy = C.uint8_t(config.SchemaPolicy)
	cfg.protocol_version = C.uint32_t(config.ProtocolVersion)

	origin, freeOrigin := originToC(config.Origin, config.OriginColumns)
	defer freeOrigin()
	cfg.origin = origin
	if config.Receiver != "" {
		receiver := C.CString(config.Receiver)
		defer C.free(unsafe.Pointer(receiver))
		cfg.receiver = receiver
	}

	if err := convertError(C.sqlpipe_replica_new(db.db, cfg, &r.ptr)); err != nil {
		r.handles.free()
		return nil, err
	}
	return r, nil
}

// Hello generates the initial HelloMsg to send to the master.
func (r *Replica) Hello() (OutMessage, error) {
	var buf C.sqlpipe_buf
	if err := convertError(C.sqlpipe_replica_hello(r.ptr, &buf)); err != nil {
		return OutMessage{}, err
	}
	defer C.sqlpipe_free_buf(buf)
	data := C.GoBytes(unsafe.Pointer(buf.data), C.int(buf.len))
	frame, delivery, _, err := splitFramed(data)
	if err != nil {
		return OutMessage{}, err
	}
	msg, err := Deserialize(frame)
	if err != nil {
		return OutMessage{}, err
	}
	return OutMessage{Msg: msg, Delivery: Delivery(delivery)}, nil
}

// Converge initiates a convergence round. Computes bucket hashes for
// the current local state and returns the message to send to the
// master. Can be called in any state — replaces the hello() handshake
// for loss-tolerant, stateless sync.
func (r *Replica) Converge() (OutMessage, error) {
	var buf C.sqlpipe_buf
	if err := convertError(C.sqlpipe_replica_converge(r.ptr, &buf)); err != nil {
		return OutMessage{}, err
	}
	defer C.sqlpipe_free_buf(buf)
	data := C.GoBytes(unsafe.Pointer(buf.data), C.int(buf.len))
	frame, delivery, _, err := splitFramed(data)
	if err != nil {
		return OutMessage{}, err
	}
	msg, err := Deserialize(frame)
	if err != nil {
		return OutMessage{}, err
	}
	return OutMessage{Msg: msg, Delivery: Delivery(delivery)}, nil
}

// HandleMessage processes an incoming message from the master.
func (r *Replica) HandleMessage(msg Message) (HandleResult, error) {
	wire := Serialize(msg)
	var buf C.sqlpipe_buf
	if err := convertError(C.sqlpipe_replica_handle_message(
		r.ptr,
		(*C.uint8_t)(unsafe.Pointer(&wire[0])), C.size_t(len(wire)),
		&buf,
	)); err != nil {
		return HandleResult{}, err
	}
	return decodeHandleResult(buf)
}

// HandleMessages processes multiple messages and returns one result: the
// messages to send and the changes of all of them, in order.
func (r *Replica) HandleMessages(msgs []Message) (HandleResult, error) {
	// Encode as [u32 count][msg1][msg2]...
	var enc []byte
	enc = binary.LittleEndian.AppendUint32(enc, uint32(len(msgs)))
	for _, msg := range msgs {
		enc = append(enc, Serialize(msg)...)
	}
	var buf C.sqlpipe_buf
	if err := convertError(C.sqlpipe_replica_handle_messages(
		r.ptr,
		(*C.uint8_t)(unsafe.Pointer(&enc[0])), C.size_t(len(enc)),
		&buf,
	)); err != nil {
		return HandleResult{}, err
	}
	return decodeHandleResult(buf)
}

// Reset returns to Init state for reconnection. It rolls back a
// prediction in progress, which is a write and can fail.
func (r *Replica) Reset() error { return convertError(C.sqlpipe_replica_reset(r.ptr)) }

// State returns the current replica state.
func (r *Replica) State() ReplicaState {
	return ReplicaState(C.sqlpipe_replica_state(r.ptr))
}

// CurrentSeq returns the latest applied sequence number.
func (r *Replica) CurrentSeq() Seq {
	return Seq(C.sqlpipe_replica_current_seq(r.ptr))
}

// RowsWithheld reports how many rows the master holds that this replica
// does not, because no message carries one of them, as of the last
// complete diff (stored with the rows, so it survives a restart). While it
// is not zero the replica is Live but incomplete, and its foreign keys may
// name a parent it lacks; each such diff is logged at LogError. A master
// too old to say counts as zero (Replica::rows_withheld in sqlpipe.h). It
// fails when the count cannot be read (the database locked, say): a
// failure is never reported as zero.
func (r *Replica) RowsWithheld() (uint64, error) {
	var n C.uint64_t
	if err := convertError(C.sqlpipe_replica_rows_withheld(r.ptr, &n)); err != nil {
		return 0, err
	}
	return uint64(n), nil
}

// SchemaVersion returns the current schema fingerprint (opaque bytes). It
// reads the database, so it fails when the database does: locked by
// another connection, say.
func (r *Replica) SchemaVersion() (SchemaVersion, error) {
	var buf C.sqlpipe_buf
	if err := convertError(C.sqlpipe_replica_schema_version(r.ptr, &buf)); err != nil {
		return nil, err
	}
	defer C.sqlpipe_free_buf(buf)
	return SchemaVersion(C.GoBytes(unsafe.Pointer(buf.data), C.int(buf.len))), nil
}

// BeginPrediction opens a SAVEPOINT sandbox for optimistic local truth.
// A QueryWatch notified meanwhile sees the predicted rows. Only one prediction at a time.
func (r *Replica) BeginPrediction() error {
	return convertError(C.sqlpipe_replica_begin_prediction(r.ptr))
}

// CommitPrediction marks the prediction ready (still sandboxed until
// EndPrediction or auto-clear on inbound apply).
func (r *Replica) CommitPrediction() error {
	return convertError(C.sqlpipe_replica_commit_prediction(r.ptr))
}

// EndPrediction rolls back the prediction savepoint and applies any
// queued inbound messages (when QueueWhilePredicting). Prefer this over
// RollbackPrediction so acks in HandleResult are returned.
func (r *Replica) EndPrediction() (HandleResult, error) {
	var buf C.sqlpipe_buf
	if err := convertError(C.sqlpipe_replica_end_prediction(r.ptr, &buf)); err != nil {
		return HandleResult{}, err
	}
	return decodeHandleResult(buf)
}

// RollbackPrediction ends the prediction (same drain as EndPrediction)
// and discards the HandleResult.
func (r *Replica) RollbackPrediction() error {
	return convertError(C.sqlpipe_replica_rollback_prediction(r.ptr))
}

// PredictionQueueSize is the number of inbound messages held while
// QueueWhilePredicting is active.
func (r *Replica) PredictionQueueSize() int {
	return int(C.sqlpipe_replica_prediction_queue_size(r.ptr))
}

// QueuesWhilePredicting reports whether this replica was constructed
// with QueueWhilePredicting.
func (r *Replica) QueuesWhilePredicting() bool {
	return C.sqlpipe_replica_queues_while_predicting(r.ptr) != 0
}

// Close releases the Replica.
func (r *Replica) Close() error {
	if r.ptr != nil {
		C.sqlpipe_replica_free(r.ptr)
		r.ptr = nil
	}
	r.handles.free()
	return nil
}

// ── Peer ────────────────────────────────────────────────────────

// Peer is a bidirectional replication peer.
type Peer struct {
	ptr     *C.sqlpipe_peer
	db      *Database
	handles callbackHandles
}

// NewPeer creates a Peer.
func NewPeer(db *Database, config PeerConfig) (*Peer, error) {
	p := &Peer{db: db}
	var cfg C.sqlpipe_peer_config
	cfg.schema_policy = C.uint8_t(config.SchemaPolicy)
	if config.ApproveAnyOwnership {
		cfg.approve_any_ownership = 1
	}

	otPtrs, otCount := toCStrings(config.OwnedTables)
	defer freeCStrings(otPtrs, otCount)
	cfg.owned_tables = otPtrs
	cfg.owned_table_count = otCount

	tfPtrs, tfCount := tableFilterToCStrings(config.TableFilter)
	defer freeCStrings(tfPtrs, tfCount)
	cfg.table_filter = tfPtrs
	cfg.table_filter_count = tfCount

	if config.ApproveOwnership != nil {
		h := p.handles.add(config.ApproveOwnership)
		cfg.approve_ownership = C.sqlpipe_approve_ownership_fn(C.cApproveOwnershipTrampoline)
		cfg.approve_ownership_ctx = h
	}
	if config.OnConflict != nil {
		h := p.handles.add(config.OnConflict)
		cfg.on_conflict = C.sqlpipe_conflict_fn(C.cConflictTrampoline)
		cfg.conflict_ctx = h
	}
	if config.OnProgress != nil {
		h := p.handles.add(config.OnProgress)
		cfg.on_progress = C.sqlpipe_progress_fn(C.cProgressTrampoline)
		cfg.progress_ctx = h
	}
	if config.OnSchemaMismatch != nil {
		h := p.handles.add(config.OnSchemaMismatch)
		cfg.on_schema_mismatch = C.sqlpipe_schema_mismatch_fn(C.cSchemaMismatchTrampoline)
		cfg.schema_mismatch_ctx = h
	}
	if config.OnLog != nil {
		h := p.handles.add(config.OnLog)
		cfg.on_log = C.sqlpipe_log_fn(C.cLogTrampoline)
		cfg.log_ctx = h
	}

	if err := convertError(C.sqlpipe_peer_new(db.db, cfg, &p.ptr)); err != nil {
		p.handles.free()
		return nil, err
	}
	return p, nil
}

// Start initiates the handshake (client only).
func (p *Peer) Start() ([]PeerOutMessage, error) {
	var buf C.sqlpipe_buf
	if err := convertError(C.sqlpipe_peer_start(p.ptr, &buf)); err != nil {
		return nil, err
	}
	return decodePeerMessages(buf)
}

// Flush extracts changes on owned tables.
func (p *Peer) Flush() ([]PeerOutMessage, error) {
	var buf C.sqlpipe_buf
	if err := convertError(C.sqlpipe_peer_flush(p.ptr, &buf)); err != nil {
		return nil, err
	}
	return decodePeerMessages(buf)
}

// HandleMessage processes an incoming PeerMessage.
func (p *Peer) HandleMessage(msg PeerMessage) (PeerHandleResult, error) {
	wire := SerializePeer(msg)
	var buf C.sqlpipe_buf
	if err := convertError(C.sqlpipe_peer_handle_message(
		p.ptr,
		(*C.uint8_t)(unsafe.Pointer(&wire[0])), C.size_t(len(wire)),
		&buf,
	)); err != nil {
		return PeerHandleResult{}, err
	}
	return decodePeerHandleResult(buf)
}

// Reset returns to Init state for reconnection. It rolls back a
// prediction in progress, which is a write and can fail.
func (p *Peer) Reset() error { return convertError(C.sqlpipe_peer_reset(p.ptr)) }

// State returns the current peer state.
func (p *Peer) State() PeerState {
	return PeerState(C.sqlpipe_peer_state(p.ptr))
}

// OwnedTables returns the tables this peer owns.
func (p *Peer) OwnedTables() map[string]bool {
	var arr **C.char
	var count C.size_t
	C.sqlpipe_peer_owned_tables(p.ptr, &arr, &count)
	defer C.sqlpipe_free_string_array(arr, count)
	return cStringArrayToMap(arr, count)
}

// RemoteTables returns the tables the remote peer owns.
func (p *Peer) RemoteTables() map[string]bool {
	var arr **C.char
	var count C.size_t
	C.sqlpipe_peer_remote_tables(p.ptr, &arr, &count)
	defer C.sqlpipe_free_string_array(arr, count)
	return cStringArrayToMap(arr, count)
}

// Close releases the Peer.
func (p *Peer) Close() error {
	if p.ptr != nil {
		C.sqlpipe_peer_free(p.ptr)
		p.ptr = nil
	}
	p.handles.free()
	return nil
}

func cStringArrayToMap(arr **C.char, count C.size_t) map[string]bool {
	if arr == nil || count == 0 {
		return nil
	}
	n := int(count)
	ptrs := unsafe.Slice(arr, n)
	m := make(map[string]bool, n)
	for _, p := range ptrs {
		m[C.GoString(p)] = true
	}
	return m
}

// ── Convenience utilities ────────────────────────────────────────

// SyncHandshake drives the Master/Replica handshake protocol to completion
// when both are in the same process. Exchanges messages until no more remain.
func SyncHandshake(m *Master, r *Replica) error {
	hello, err := r.Hello()
	if err != nil {
		return err
	}
	pending, err := m.HandleMessage(hello.Msg)
	if err != nil {
		return err
	}
	for len(pending) > 0 {
		var forMaster []OutMessage
		for _, om := range pending {
			hr, err := r.HandleMessage(om.Msg)
			if err != nil {
				return err
			}
			forMaster = append(forMaster, hr.Messages...)
		}
		pending = nil
		for _, om := range forMaster {
			resp, err := m.HandleMessage(om.Msg)
			if err != nil {
				return err
			}
			pending = append(pending, resp...)
		}
	}
	return nil
}

// SyncPeerHandshake drives the Peer handshake protocol to completion when
// both peers are in the same process. The client initiates; messages are
// exchanged until both peers reach Live state or no more messages remain.
func SyncPeerHandshake(client, server *Peer) error {
	pendingForServer, err := client.Start()
	if err != nil {
		return err
	}
	for len(pendingForServer) > 0 ||
		client.State() != PeerLive || server.State() != PeerLive {
		var pendingForClient []PeerOutMessage
		for _, om := range pendingForServer {
			hr, err := server.HandleMessage(om.Msg)
			if err != nil {
				return err
			}
			pendingForClient = append(pendingForClient, hr.Messages...)
		}
		pendingForServer = nil
		for _, om := range pendingForClient {
			hr, err := client.HandleMessage(om.Msg)
			if err != nil {
				return err
			}
			pendingForServer = append(pendingForServer, hr.Messages...)
		}
		if len(pendingForServer) == 0 &&
			(client.State() != PeerLive || server.State() != PeerLive) {
			break
		}
	}
	return nil
}
