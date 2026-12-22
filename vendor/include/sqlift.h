// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

#pragma once

// sqlift - Declarative SQLite schema migration library
// C API for FFI consumers (cgo, etc.). Data interchange is JSON strings.
// Callers must free returned strings with sqlift_free().

#define SQLIFT_VERSION "0.20.0"
#define SQLIFT_VERSION_MAJOR 0
#define SQLIFT_VERSION_MINOR 20
#define SQLIFT_VERSION_PATCH 0

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Error types returned by all C wrapper functions.
enum sqlift_error_type {
    SQLIFT_OK               = 0,
    SQLIFT_ERROR            = 1,
    SQLIFT_PARSE_ERROR      = 2,
    SQLIFT_EXTRACT_ERROR    = 3,
    SQLIFT_DIFF_ERROR       = 4,
    SQLIFT_APPLY_ERROR      = 5,
    SQLIFT_DRIFT_ERROR      = 6,
    SQLIFT_DESTRUCTIVE_ERROR = 7,
    SQLIFT_BREAKING_CHANGE_ERROR = 8,
    SQLIFT_JSON_ERROR       = 9,
    SQLIFT_REBUILD_ERROR    = 10,
};

// Atomic permission bits for sqlift_apply_options.allow.
// Adding a new bit is a non-breaking change: callers that don't set it
// inherit the safe (deny) behaviour.

// Allow RebuildTable operations (SQLite's 12-step table rebuild) or
// Postgres ALTER COLUMN ... TYPE (may rewrite the table). Required for
// any table change beyond appending nullable / DEFAULTed columns --
// e.g. column type change, dropping a CHECK/FK constraint, reordering
// columns. Rebuilds are expensive on large tables.
#define SQLIFT_ALLOW_REBUILD     (1u << 0)

// Allow operations that drop data: DropTable, DropColumn (via rebuild),
// and DropIndex/DropView/DropTrigger when the object is removed entirely.
#define SQLIFT_ALLOW_DESTRUCTIVE (1u << 1)

// Allow rebuilds whose only changes are strict relaxations of existing
// constraints (drop a CHECK or FK, NOT NULL becomes nullable). Rebuilds
// with any other change still require SQLIFT_ALLOW_REBUILD. Use this for
// "backwards-compatible only" policies: old readers and writers keep
// working through a loosening rebuild.
#define SQLIFT_ALLOW_LOOSEN      (1u << 2)

// Allow operations whose success depends on existing data: tightening a
// nullable column to NOT NULL, adding a FK or CHECK constraint to an
// existing table, adding a NOT NULL column without DEFAULT. These can
// succeed on an empty or known-clean database and fail elsewhere; sqlift
// rejects them by default to keep migrations deterministic across
// instances.
#define SQLIFT_ALLOW_DATA_DEPENDENT (1u << 3)

// Allow removing an index, view or trigger entirely. They hold no rows, so
// this is narrower than SQLIFT_ALLOW_DESTRUCTIVE, which also permits it.
#define SQLIFT_ALLOW_DROP_DERIVED (1u << 4)

// Themed combinations.
#define SQLIFT_ALLOW_NONE        0u
#define SQLIFT_ALLOW_ALL         (SQLIFT_ALLOW_REBUILD | SQLIFT_ALLOW_DESTRUCTIVE | SQLIFT_ALLOW_LOOSEN | SQLIFT_ALLOW_DATA_DEPENDENT | SQLIFT_ALLOW_DROP_DERIVED)

// Options controlling sqlift_apply policy. All fields default to 0 (deny).
// Zero-init with `(sqlift_apply_options){0}` (C99) or `{}` (C++) for the
// strictest defaults: only pure additions (CREATE, ADD COLUMN) and benign
// reorderings are permitted; rebuilds and destructive ops are rejected.
typedef struct sqlift_apply_options {
    // Bitmask of SQLIFT_ALLOW_* flags. 0 = deny everything (strictest).
    unsigned int allow;
} sqlift_apply_options;

// Opaque database handle.
typedef struct sqlift_db sqlift_db;

enum sqlift_engine {
    SQLIFT_ENGINE_SQLITE   = 0,
    SQLIFT_ENGINE_POSTGRES = 1,
};

// Executor vtable so Postgres (and other engines) can be wrapped without
// putting libpq types in this header.
typedef struct sqlift_exec {
    void* ctx;
    int (*exec)(void* ctx, const char* sql, char** err_msg);
    int (*query)(void* ctx, const char* sql,
                 void (*row)(void* row_ctx, int ncols, const char* const* cols),
                 void* row_ctx, char** err_msg);
} sqlift_exec;

// Open a database. Returns NULL on error with err_type/err_msg set.
// flags: SQLite open flags (0 = default READWRITE|CREATE).
sqlift_db* sqlift_db_open(const char* path, int flags,
                          int* err_type, char** err_msg);

// Borrow an existing sqlite3* (not owned; caller keeps it open).
typedef struct sqlite3 sqlite3;
sqlift_db* sqlift_db_wrap_sqlite(sqlite3* handle,
                                 int* err_type, char** err_msg);

// Wrap an executor. `engine` is SQLIFT_ENGINE_POSTGRES (or SQLITE if the
// executor talks to SQLite). Does not take ownership of ctx.
sqlift_db* sqlift_db_wrap_exec(int engine, sqlift_exec exec,
                               int* err_type, char** err_msg);

// Parse DDL against a live connection (temp schema + extract). Required
// for Postgres; SQLite callers can keep using sqlift_parse().
char* sqlift_parse_on(sqlift_db* db, const char* ddl,
                      int* err_type, char** err_msg);

// Close a database handle. Safe to call with NULL.
void sqlift_db_close(sqlift_db* db);

// Execute SQL with no result. Returns 0 on success, non-zero on error.
int sqlift_db_exec(sqlift_db* db, const char* sql, char** err_msg);

// Open an empty in-memory SQLite database fit to run SQL nobody here wrote
// (a schema from elsewhere, an expression to evaluate): it cannot attach a
// file (so neither ATTACH nor VACUUM INTO writes one), use a pragma beyond the
// catalogue and the foreign-key and trigger settings, load an extension,
// call a function SQLite would not let an untrusted schema call (one marked
// SQLITE_DIRECTONLY, or one not SQLite's own and not SQLITE_INNOCUOUS, such
// as readfile from an application's auto-extension), create or write
// anything outside main, hold a value or statement over 8 MiB, or run
// without end. Defensive mode is on and the schema is not trusted. sqlift_parse runs DDL in one. Returns
// NULL on failure with err_msg set (free with sqlift_free); close the handle
// with sqlite3_close.
sqlite3* sqlift_open_scratch(char** err_msg);

// Parse DDL into a schema. Returns JSON string (caller frees with sqlift_free).
// On error, returns NULL and sets err_type + err_msg.
char* sqlift_parse(const char* ddl, int* err_type, char** err_msg);

// Extract schema from an open database. Returns JSON string.
char* sqlift_extract(sqlift_db* db, int* err_type, char** err_msg);

// Diff two schemas (JSON). Returns migration plan as JSON string.
char* sqlift_diff(const char* current_json, const char* desired_json,
                  int* err_type, char** err_msg);

// Apply a migration plan (JSON) to a database.
// `opts` controls policy gates; pass `{}` (C++) or `(sqlift_apply_options){0}`
// (C99) for strictest defaults.
// Returns 0 on success, non-zero on error.
int sqlift_apply(sqlift_db* db, const char* plan_json,
                 const sqlift_apply_options opts,
                 int* err_type, char** err_msg);

// Return the migration version counter (0 if no migrations have run).
int64_t sqlift_migration_version(sqlift_db* db, int* err_type, char** err_msg);

// Detect redundant indexes in a schema (JSON). Returns warnings as JSON array.
char* sqlift_detect_redundant_indexes(const char* schema_json,
                                      int* err_type, char** err_msg);

// Compute the deterministic SHA-256 hash of a schema (JSON).
// Returns the hex hash string (caller frees with sqlift_free).
char* sqlift_schema_hash(const char* schema_json,
                         int* err_type, char** err_msg);

// The hash as sqlift computed it before v0.19: no version prefix, and blind
// to UNIQUE constraints, column-level CHECKs and index column lists. For
// consumers that exchanged or persisted those hashes (sqlpipe's wire schema
// fingerprint). New code should use sqlift_schema_hash.
char* sqlift_schema_hash_v1(const char* schema_json,
                            int* err_type, char** err_msg);

// Execute a query that returns a single int64 value.
// Returns 0 on success, non-zero on error.
int sqlift_db_query_int64(sqlift_db* db, const char* sql,
                          int64_t* result, char** err_msg);

// Execute a query that returns a single TEXT value.
// Returns a malloc'd string on success (caller frees with sqlift_free),
// or NULL on error with err_msg set.
char* sqlift_db_query_text(sqlift_db* db, const char* sql, char** err_msg);

// Free a string or buffer allocated by the C wrapper.
void sqlift_free(void* ptr);

#ifdef __cplusplus
}
#endif
