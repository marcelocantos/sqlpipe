// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0
//
// Design principles: docs/principles.md (https://github.com/marcelocantos/sqlpipe/blob/master/docs/principles.md)
//
// C API shim for sqlpipe. Provides an extern "C" interface with opaque
// handles so that the C++ library can be called from Go via CGo.
//
// Messages cross the boundary as serialized bytes (wire format).
// HandleResult uses a custom binary encoding (see sqlpipe_capi.cpp).
#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Forward-declare sqlite3 (defined in go-sqlite3's compiled binding).
typedef struct sqlite3 sqlite3;
typedef struct pg_conn PGconn;

// The default sqldeep backend emits sqldeep_json_* functions. C++ Database
// and Go OpenDatabase register them at open; Swift must call this too.
int sqldeep_register_sqlite(sqlite3* db);

// ── Opaque handles ──────────────────────────────────────────────

typedef struct sqlpipe_master  sqlpipe_master;
typedef struct sqlpipe_replica sqlpipe_replica;
typedef struct sqlpipe_peer    sqlpipe_peer;
typedef struct sqlpipe_query_watch sqlpipe_query_watch;
typedef struct sqlpipe_master_view sqlpipe_master_view;
typedef struct sqlpipe_blob_reader sqlpipe_blob_reader;

// ── Byte buffer ─────────────────────────────────────────────────

// Heap-allocated byte buffer returned by C functions.
// Caller must free with sqlpipe_free_buf().
typedef struct {
    uint8_t* data;
    size_t   len;
} sqlpipe_buf;

void sqlpipe_free_buf(sqlpipe_buf buf);

// ── Error ───────────────────────────────────────────────────────

// Error result. code == 0 means success.
// If code != 0, msg points to a heap-allocated string (free with sqlpipe_free_error).
typedef struct {
    int   code;  // 0 = OK, >0 = sqlpipe::ErrorCode
    char* msg;   // Heap-allocated error message, or NULL.
} sqlpipe_error;

void sqlpipe_free_error(sqlpipe_error err);

// ── Callback signatures ─────────────────────────────────────────

// Progress callback. phase is DiffPhase enum value.
typedef void (*sqlpipe_progress_fn)(
    void* ctx, uint8_t phase, const char* table,
    int64_t done, int64_t total);

// Schema mismatch callback. Return non-zero to retry after ALTER. The schema
// fingerprints are opaque bytes (algorithm-agnostic), passed as pointer+length.
typedef int (*sqlpipe_schema_mismatch_fn)(
    void* ctx,
    const uint8_t* remote_sv, size_t remote_sv_len,
    const uint8_t* local_sv, size_t local_sv_len,
    const char* remote_schema_sql);

// Conflict callback. event_data/event_len is an encoded ChangeEvent.
// Return ConflictAction value (0=Omit, 1=Replace, 2=Abort).
typedef uint8_t (*sqlpipe_conflict_fn)(
    void* ctx, uint8_t conflict_type,
    const uint8_t* event_data, size_t event_len);

// Approve ownership callback. Return non-zero to approve.
typedef int (*sqlpipe_approve_ownership_fn)(
    void* ctx, const char** tables, size_t table_count);

// Log callback. level is LogLevel enum value.
typedef void (*sqlpipe_log_fn)(
    void* ctx, uint8_t level, const char* message);

// Flush callback. data/len is encoded messages buffer [u32 count][msg1][msg2]...
typedef void (*sqlpipe_flush_fn)(void* ctx, const uint8_t* data, size_t len);

// ── Config structs ──────────────────────────────────────────────

// Whose rows of the tables with an origin column a channel carries
// (sqlpipe::Origin; docs/partitioned-tables.md). A Master takes FIXED or
// GRANTED, a Replica all but GRANTED. `value` is the origin, or for the
// two GRANTED kinds the name of the receiver's channel. SQLite engine only:
// on Postgres anything but NONE is an error.
typedef enum {
    SQLPIPE_ORIGIN_NONE = 0,
    SQLPIPE_ORIGIN_FIXED = 1,
    SQLPIPE_ORIGIN_LEARN = 2,
    SQLPIPE_ORIGIN_EXCEPT = 3,
    SQLPIPE_ORIGIN_ALLOCATE = 4,
    SQLPIPE_ORIGIN_GRANTED = 5,
    SQLPIPE_ORIGIN_EXCEPT_GRANTED = 6,
} sqlpipe_origin_kind;

typedef struct {
    uint8_t      kind;            // sqlpipe_origin_kind
    const char*  value;           // NULL where the kind has none.
    // Origin columns of tables that do not follow the naming convention:
    // table, column, table, column, ...
    const char** columns;
    size_t       column_count;    // Pairs.
} sqlpipe_origin;

typedef struct {
    const char** table_filter;       // NULL = all tables.
    size_t       table_filter_count;
    // NULL = "seq". Names this outgoing channel: each Master and Replica
    // on one connection needs its own (a held key is refused, so a Master
    // and a Replica cannot both keep the default).
    const char*  seq_key;
    int64_t      bucket_size;        // 0 = default (1024).
    uint64_t     changeset_queue_size; // 0 = use default (64).
    sqlpipe_progress_fn         on_progress;
    void*                       progress_ctx;
    sqlpipe_schema_mismatch_fn  on_schema_mismatch;
    void*                       schema_mismatch_ctx;
    sqlpipe_log_fn              on_log;
    void*                       log_ctx;
    sqlpipe_flush_fn            on_flush;
    void*                       flush_ctx;
    // The origin this database writes (MasterConfig::origin).
    sqlpipe_origin              origin;
    // Largest patchset, in uncompressed bytes, built for one diff round
    // (MasterConfig::diff_chunk_bytes). 0 = default (16 MiB).
    uint64_t                    diff_chunk_bytes;
    // The most one flush sends as a changeset; what is beyond it goes by
    // diff (MasterConfig::max_flush_bytes). 0 = no such limit.
    uint64_t                    max_flush_bytes;
} sqlpipe_master_config;

typedef struct {
    sqlpipe_conflict_fn         on_conflict;
    void*                       conflict_ctx;
    // NULL = all tables, now and later. A table is written by at most one
    // Replica on a connection; an overlapping one is refused.
    const char** table_filter;
    size_t       table_filter_count;
    const char*  seq_key;            // NULL = "seq"; one key per channel.
    int64_t      bucket_size;
    sqlpipe_progress_fn         on_progress;
    void*                       progress_ctx;
    sqlpipe_schema_mismatch_fn  on_schema_mismatch;
    void*                       schema_mismatch_ctx;
    sqlpipe_log_fn              on_log;
    void*                       log_ctx;
    // When non-zero, inbound messages queue while a prediction is active
    // (Drafting or Committed). Drain with end_prediction / rollback_prediction.
    uint8_t                     queue_while_predicting;
    // What to do about a schema mismatch when no callback decides:
    // 0 refuses (the default), 1 adopts the master's schema
    // (ReplicaConfig::schema_policy).
    uint8_t                     schema_policy;
    // The protocol version to offer; 0 means the newest this build speaks
    // (ReplicaConfig::protocol_version). 7 is what a v0.37 master reads.
    uint32_t                    protocol_version;
    // The partition this channel owns (ReplicaConfig::origin), and this
    // database's own name, to sign the grants it records with
    // (ReplicaConfig::receiver); NULL records none.
    sqlpipe_origin              origin;
    const char*                 receiver;
} sqlpipe_replica_config;

typedef struct {
    const char** owned_tables;
    size_t       owned_table_count;
    const char** table_filter;
    size_t       table_filter_count;
    sqlpipe_approve_ownership_fn approve_ownership;
    void*                        approve_ownership_ctx;
    sqlpipe_conflict_fn          on_conflict;
    void*                        conflict_ctx;
    sqlpipe_progress_fn          on_progress;
    void*                        progress_ctx;
    sqlpipe_schema_mismatch_fn   on_schema_mismatch;
    void*                        schema_mismatch_ctx;
    sqlpipe_log_fn               on_log;
    void*                        log_ctx;
    // 0 refuses a schema mismatch (the default), 1 adopts the other
    // side's schema for the tables it owns (PeerConfig::schema_policy).
    uint8_t                      schema_policy;
    // Non-zero: without approve_ownership, accept any claim the other side
    // makes within table_filter (PeerConfig::approve_any_ownership). 0,
    // the default, refuses it: a table filter approves nothing.
    uint8_t                      approve_any_ownership;
} sqlpipe_peer_config;

// ── Master ──────────────────────────────────────────────────────

sqlpipe_error sqlpipe_master_new(
    sqlite3* db, sqlpipe_master_config cfg, sqlpipe_master** out);
sqlpipe_error sqlpipe_master_new_pg(
    PGconn* conn, sqlpipe_master_config cfg, sqlpipe_master** out);
void sqlpipe_master_free(sqlpipe_master* m);

// Returns serialized messages: [u32 count][msg1][msg2]...
// Each msg is the wire format [4B len][tag][payload].
sqlpipe_error sqlpipe_master_flush(sqlpipe_master* m, sqlpipe_buf* out);

sqlpipe_error sqlpipe_master_handle_message(
    sqlpipe_master* m,
    const uint8_t* msg_data, size_t msg_len,
    sqlpipe_buf* out);

// Execute SQL on the master's database. If on_flush is set, changes
// are delivered via the callback automatically. Every auto-flushing master
// on the connection delivers after any commit on it, so on_flush may also
// run inside another master's exec or a replica's handle_message.
sqlpipe_error sqlpipe_master_exec(sqlpipe_master* m, const char* sql);

int64_t sqlpipe_master_current_seq(sqlpipe_master* m);

// How many times the master left a row out of a diff or a changeset because
// no message can carry it (Master::rows_too_large).
uint64_t sqlpipe_master_rows_too_large(sqlpipe_master* m);

// The origin to write rows with (Master::origin): *has is 0 when none is
// configured, or none has been granted yet.
sqlpipe_error sqlpipe_master_origin(sqlpipe_master* m, uint8_t* has, sqlpipe_buf* out);

// The CREATE TABLE statements of sqlpipe's replicated tables
// (sqlpipe::origin_tables_sql).
sqlpipe_error sqlpipe_origin_tables_sql(sqlpipe_buf* out);
sqlpipe_error sqlpipe_master_schema_version(sqlpipe_master* m, sqlpipe_buf* out);

// ── Replica ─────────────────────────────────────────────────────

sqlpipe_error sqlpipe_replica_new(
    sqlite3* db, sqlpipe_replica_config cfg, sqlpipe_replica** out);
sqlpipe_error sqlpipe_replica_new_pg(
    PGconn* conn, sqlpipe_replica_config cfg, sqlpipe_replica** out);
void sqlpipe_replica_free(sqlpipe_replica* r);

// Returns a single serialized HelloMsg.
sqlpipe_error sqlpipe_replica_hello(sqlpipe_replica* r, sqlpipe_buf* out);

// Returns encoded HandleResult:
//   [u32 msg_count][msgs...][u32 change_count][changes...]
sqlpipe_error sqlpipe_replica_handle_message(
    sqlpipe_replica* r,
    const uint8_t* msg_data, size_t msg_len,
    sqlpipe_buf* out);

// msgs_buf format: [u32 count][msg1][msg2]...
sqlpipe_error sqlpipe_replica_handle_messages(
    sqlpipe_replica* r,
    const uint8_t* msgs_buf, size_t msgs_buf_len,
    sqlpipe_buf* out);

sqlpipe_error sqlpipe_replica_converge(
    sqlpipe_replica* r, sqlpipe_buf* out);

// ── Scoped replication ──────────────────────────────────────────
//
// A scope crosses this boundary as JSON (sqlpipe::scope_to_json). SQLite
// engine only.

// Hold only the rows the scope admits; NULL goes back to holding
// everything. Takes effect at the next converge.
sqlpipe_error sqlpipe_replica_set_scope(sqlpipe_replica* r, const char* scope_json);
// Hold what these queries read (sqlpipe::Replica::set_scope_queries).
sqlpipe_error sqlpipe_replica_set_scope_queries(
    sqlpipe_replica* r, const char* const* sqls, size_t count);
// The scope in effect, as JSON. An empty buffer means the replica has no
// scope.
sqlpipe_error sqlpipe_replica_scope(sqlpipe_replica* r, sqlpipe_buf* out);
// The scope that holds every row `sql` can read (sqlpipe::scope_of_query).
sqlpipe_error sqlpipe_scope_of_query(sqlite3* db, const char* sql, sqlpipe_buf* out);

// The scope these queries state, rows and columns alike
// (sqlpipe::query_scope), as JSON. A query of a shape that is not accepted
// fails with code 11 (ScopeRefused) and a message that names the
// construct and the rule it breaks.
sqlpipe_error sqlpipe_query_scope(
    sqlite3* db, const char* const* sqls, size_t count, sqlpipe_buf* out);
// Hold exactly what these queries state (sqlpipe::Replica::set_query_scope).
sqlpipe_error sqlpipe_replica_set_query_scope(
    sqlpipe_replica* r, const char* const* sqls, size_t count);
// As sqlpipe_master_view_new, with the limit or the fixed scope given as
// the queries that state it (sqlpipe::MasterViewConfig::limit_queries,
// fixed_queries). has_limit and has_fixed say whether each list is given:
// an empty list that is given holds nothing. limit_json and fixed_json are
// as for sqlpipe_master_view_new; give a scope or its queries, not both.
sqlpipe_error sqlpipe_master_view_new_queries(
    sqlpipe_master* m, const char* limit_json, const char* fixed_json,
    const char* const* limit_sqls, size_t limit_count, uint8_t has_limit,
    const char* const* fixed_sqls, size_t fixed_count, uint8_t has_fixed,
    sqlpipe_master_view** out);

// One replica's view of a master (sqlpipe::MasterView). limit_json and
// fixed_json are scopes or NULL. Free the view before its master.
sqlpipe_error sqlpipe_master_view_new(
    sqlpipe_master* m, const char* limit_json, const char* fixed_json,
    sqlpipe_master_view** out);
void sqlpipe_master_view_free(sqlpipe_master_view* v);
// As sqlpipe_master_handle_message, for this view's replica.
sqlpipe_error sqlpipe_master_view_handle_message(
    sqlpipe_master_view* v,
    const uint8_t* msg_data, size_t msg_len,
    sqlpipe_buf* out);
// This replica's share of a flush. `flushed` is the buffer
// sqlpipe_master_flush returned ([u32 count][[msg][u8 delivery]]...); the
// result has the same form. Call it for every flush, in order.
sqlpipe_error sqlpipe_master_view_filter(
    sqlpipe_master_view* v,
    const uint8_t* flushed, size_t flushed_len,
    sqlpipe_buf* out);
uint8_t sqlpipe_master_view_scoped(sqlpipe_master_view* v);

// One session's share of a flush, for a replica at `protocol_version`
// (sqlpipe::share_for_version; 0 while it is unknown). `flushed` and the
// result have the form sqlpipe_master_flush returns. A transport that sends
// one master's flush to several replicas calls it for each.
sqlpipe_error sqlpipe_share_for_version(
    const uint8_t* flushed, size_t flushed_len, uint32_t protocol_version,
    sqlpipe_buf* out);

sqlpipe_error sqlpipe_replica_reset(sqlpipe_replica* r);
uint8_t sqlpipe_replica_state(sqlpipe_replica* r);
int64_t sqlpipe_replica_current_seq(sqlpipe_replica* r);
// Rows the master holds that this replica does not, because no message
// carries one of them, as of the last complete diff (Replica::rows_withheld).
// Fails, and leaves *out alone, when the count cannot be read.
sqlpipe_error sqlpipe_replica_rows_withheld(sqlpipe_replica* r, uint64_t* out);
sqlpipe_error sqlpipe_replica_schema_version(sqlpipe_replica* r, sqlpipe_buf* out);

// Prediction (optimistic local truth on Replica). See agents guide.
sqlpipe_error sqlpipe_replica_begin_prediction(sqlpipe_replica* r);
sqlpipe_error sqlpipe_replica_commit_prediction(sqlpipe_replica* r);
// Rolls back savepoint and applies any queued inbound; out = HandleResult wire.
sqlpipe_error sqlpipe_replica_end_prediction(sqlpipe_replica* r, sqlpipe_buf* out);
sqlpipe_error sqlpipe_replica_rollback_prediction(sqlpipe_replica* r);
size_t sqlpipe_replica_prediction_queue_size(sqlpipe_replica* r);
uint8_t sqlpipe_replica_queues_while_predicting(sqlpipe_replica* r);

// ── Peer ────────────────────────────────────────────────────────

sqlpipe_error sqlpipe_peer_new(
    sqlite3* db, sqlpipe_peer_config cfg, sqlpipe_peer** out);
sqlpipe_error sqlpipe_peer_new_pg(
    PGconn* conn, sqlpipe_peer_config cfg, sqlpipe_peer** out);
void sqlpipe_peer_free(sqlpipe_peer* p);

// Returns serialized PeerMessages: [u32 count][pmsg1][pmsg2]...
sqlpipe_error sqlpipe_peer_start(sqlpipe_peer* p, sqlpipe_buf* out);
sqlpipe_error sqlpipe_peer_flush(sqlpipe_peer* p, sqlpipe_buf* out);

// Returns encoded PeerHandleResult:
//   [u32 msg_count][pmsgs...][u32 change_count][changes...]
sqlpipe_error sqlpipe_peer_handle_message(
    sqlpipe_peer* p,
    const uint8_t* msg_data, size_t msg_len,
    sqlpipe_buf* out);

sqlpipe_error sqlpipe_peer_reset(sqlpipe_peer* p);
uint8_t sqlpipe_peer_state(sqlpipe_peer* p);

// Returns table name arrays. Caller must free with sqlpipe_free_string_array.
void sqlpipe_peer_owned_tables(
    sqlpipe_peer* p, char*** out_tables, size_t* out_count);
void sqlpipe_peer_remote_tables(
    sqlpipe_peer* p, char*** out_tables, size_t* out_count);
void sqlpipe_free_string_array(char** arr, size_t count);

// A database-lifetime native query watch. Tracks net committed changes using
// SQLite sessions; notify inside a transaction leaves changes pending.
sqlpipe_error sqlpipe_query_watch_new(sqlite3* db, sqlpipe_query_watch** out);
void sqlpipe_query_watch_free(sqlpipe_query_watch* watch);
sqlpipe_error sqlpipe_query_watch_subscribe(sqlpipe_query_watch* watch, const char* sql, sqlpipe_buf* out);
sqlpipe_error sqlpipe_query_watch_unsubscribe(sqlpipe_query_watch* watch, uint64_t id);
// Encoded [u32 count][QueryResult...] for delivered results, then, when a
// query failed, [u32 count][u64 id][string message]... (absent when none
// did; HandleResult has no such trailer). It re-evaluates every
// subscription when the schema changed since the last call, so a result
// whose HandleResult carried a Schema change is picked up with no row
// written: call it when that result's changes are not empty.
sqlpipe_error sqlpipe_query_watch_notify(sqlpipe_query_watch* watch, sqlpipe_buf* out);

// Time in a subscribed query (sqlpipe.h, "Time in a subscribed query"): a
// query reads the time with sqlpipe_now('<step>'), and is due when the
// clock leaves the step its answer was given in. *out_has is 0 when no
// subscription depends on the time. Otherwise *out_unix_ms is when the
// first of them falls due, in milliseconds since 1970-01-01 UTC, and a
// time already past means now: call sqlpipe_query_watch_tick then, and read
// this again after every subscribe, notify and tick. One timer serves every
// subscription of the watch. The calls on one watch are made from one
// thread at a time: a timer's callback hands over to that thread, or takes
// the lock those calls are made under.
sqlpipe_error sqlpipe_query_watch_next_time(sqlpipe_query_watch* watch, int* out_has,
                                            int64_t* out_unix_ms);
// Evaluate the subscriptions whose answer the clock has run out, and no
// other: unlike sqlpipe_query_watch_notify it looks for no writes, leaves
// them for the next notify, and does not run the queries that run at every
// notify. Out is as notify's. Called early it evaluates nothing, and in an
// open transaction it defers, as notify does.
sqlpipe_error sqlpipe_query_watch_tick(sqlpipe_query_watch* watch, sqlpipe_buf* out);
// Have sqlpipe_now() on this connection read `unix_ms` and stay there, for
// a test that moves the time by hand; sqlpipe_clear_time gives the
// connection the system's clock back. Either registers sqlpipe_now() on a
// connection that has no watch yet. A time outside the years 1678 to 2261
// is refused, and the clock left as it was.
sqlpipe_error sqlpipe_set_time(sqlite3* db, int64_t unix_ms);
sqlpipe_error sqlpipe_clear_time(sqlite3* db);

// ── Database utilities ──────────────────────────────────────────

// Execute a one-shot query. Returns encoded QueryResult in out.
sqlpipe_error sqlpipe_db_query(sqlite3* db, const char* sql, sqlpipe_buf* out);

// Execute SQL statement(s) without returning results.
sqlpipe_error sqlpipe_db_exec(sqlite3* db, const char* sql);

// ── Content-addressed blob store ────────────────────────────────

typedef enum {
    SQLPIPE_BLOB_ABSENT   = 0,
    SQLPIPE_BLOB_PARTIAL  = 1,
    SQLPIPE_BLOB_COMPLETE = 2,
} sqlpipe_blob_status;

typedef struct {
    uint8_t status;        // sqlpipe_blob_status
    int64_t size;
    int64_t chunks_have;
    int64_t chunks_total;
    int64_t bytes_have;
} sqlpipe_blob_info;

// Streaming read callback for sqlpipe_put_blob_stream. Fill up to max_len
// bytes into dst and set *out_n (0 = EOF). Return 0 on success, non-zero on
// error (optional NUL-terminated message in err_buf).
typedef int (*sqlpipe_blob_read_fn)(
    void* ctx, uint8_t* dst, size_t max_len, size_t* out_n,
    char* err_buf, size_t err_buf_len);

// CREATE TABLE statements for sqlpipe_blob and sqlpipe_blob_chunk.
sqlpipe_error sqlpipe_blob_tables_sql(sqlpipe_buf* out);

// Store a blob from a byte buffer; returns lowercase 64-hex SHA-256 in out_sha256.
sqlpipe_error sqlpipe_put_blob(
    sqlite3* db, const uint8_t* data, size_t len, sqlpipe_buf* out_sha256);

// Store a blob from a streaming read callback; returns SHA-256 in out_sha256.
sqlpipe_error sqlpipe_put_blob_stream(
    sqlite3* db, sqlpipe_blob_read_fn read_fn, void* read_ctx,
    sqlpipe_buf* out_sha256);

// Query blob completeness from sqlpipe_blob and sqlpipe_blob_chunk.
sqlpipe_error sqlpipe_blob_state(
    sqlite3* db, const char* sha256, sqlpipe_blob_info* out);

// Open a complete blob for verified streaming reads.
sqlpipe_error sqlpipe_open_blob(
    sqlite3* db, const char* sha256, sqlpipe_blob_reader** out);

// Read up to max_len verified bytes into dst; sets *out_n = 0 at verified EOF.
sqlpipe_error sqlpipe_blob_reader_read(
    sqlpipe_blob_reader* r, uint8_t* dst, size_t max_len, size_t* out_n);

int64_t sqlpipe_blob_reader_size(sqlpipe_blob_reader* r);
sqlpipe_error sqlpipe_blob_reader_sha256(sqlpipe_blob_reader* r, sqlpipe_buf* out);
void sqlpipe_blob_reader_close(sqlpipe_blob_reader* r);
void sqlpipe_blob_reader_free(sqlpipe_blob_reader* r);

// Delete every blob whose sha256 is not in keep[0..keep_count-1].
sqlpipe_error sqlpipe_garbage_collect(
    sqlite3* db, const char* const* keep, size_t keep_count, uint64_t* out_deleted);

#ifdef __cplusplus
}
#endif
