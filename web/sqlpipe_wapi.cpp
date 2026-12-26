// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0
//
// Emscripten C API shim for sqlpipe. Provides extern "C" functions
// callable from JavaScript via cwrap/ccall. Messages cross the boundary
// as serialized bytes (wire format).

#include "../dist/sqlpipe.h"
#include "../dist/sqlpipe_ffi.h"

#include <cmath>
#include <cstring>
#include <new>
#include <vector>

#include <emscripten/emscripten.h>
#include <sqlite3.h>

// ── Opaque handle structs ───────────────────────────────────────

struct sqlpipe_master {
    sqlpipe::Master impl;
    sqlpipe_master(sqlite3* db, sqlpipe::MasterConfig cfg)
        : impl(db, std::move(cfg)) {}
};

struct sqlpipe_replica {
    sqlpipe::Replica impl;
    sqlpipe_replica(sqlite3* db, sqlpipe::ReplicaConfig cfg)
        : impl(db, std::move(cfg)) {}
};

struct sqlpipe_peer {
    sqlpipe::Peer impl;
    sqlpipe_peer(sqlite3* db, sqlpipe::PeerConfig cfg)
        : impl(db, std::move(cfg)) {}
};

struct sqlpipe_master_view {
    sqlpipe::MasterView impl;
    sqlpipe_master_view(sqlpipe::Master& master, sqlpipe::MasterViewConfig cfg)
        : impl(master, std::move(cfg)) {}
};

struct sqlpipe_buf;

struct sqlpipe_query_watch {
    sqlpipe::QueryWatch impl;
    sqlpipe_query_watch(sqlite3* db) : impl(db) {}

    // What a notify or a tick gives JavaScript: `results`, and the failures
    // of the same evaluation.
    sqlpipe_buf hand_over(const std::vector<sqlpipe::QueryResult>& results);
};

struct sqlpipe_blob_writer {
    sqlpipe::BlobWriter impl;
    bool refused = false;  // a write was turned away before it reached impl
    void check_live() const {
        if (refused) {
            throw sqlpipe::Error(sqlpipe::ErrorCode::InvalidState,
                                 "blob writer: an earlier write failed, start again");
        }
    }
    explicit sqlpipe_blob_writer(sqlite3* db) : impl(db) {}
};

struct sqlpipe_blob_reader {
    sqlpipe::BlobStream impl;
    explicit sqlpipe_blob_reader(sqlpipe::BlobStream s) : impl(std::move(s)) {}
};

// ── Byte buffer ─────────────────────────────────────────────────

struct sqlpipe_buf {
    uint8_t* data;
    size_t   len;
};

// ── Error ───────────────────────────────────────────────────────

struct sqlpipe_error {
    int   code;  // 0 = OK, >0 = sqlpipe::ErrorCode
    char* msg;   // Heap-allocated, or NULL.
};

// ── Callback signatures ─────────────────────────────────────────

typedef void (*sqlpipe_progress_fn)(
    int ctx, uint8_t phase, const char* table,
    int64_t done, int64_t total);

typedef int (*sqlpipe_schema_mismatch_fn)(
    int ctx,
    const uint8_t* remote_sv, size_t remote_sv_len,
    const uint8_t* local_sv, size_t local_sv_len,
    const char* remote_schema_sql);

typedef uint8_t (*sqlpipe_conflict_fn)(
    int ctx, uint8_t conflict_type,
    const uint8_t* event_data, size_t event_len);

typedef int (*sqlpipe_approve_ownership_fn)(
    int ctx, const char** tables, size_t table_count);

typedef void (*sqlpipe_log_fn)(
    int ctx, uint8_t level, const char* message);

// ── Encoding helpers ────────────────────────────────────────────

namespace {

using namespace sqlpipe::ffi;

sqlpipe_buf to_buf(Buf&& v) {
    if (v.empty()) return {nullptr, 0};
    // checked_malloc throws std::bad_alloc on failure so the enclosing
    // guard returns a clean error instead of memcpy dereferencing null (F9).
    auto* p = static_cast<uint8_t*>(sqlpipe::detail::checked_malloc(v.size()));
    std::memcpy(p, v.data(), v.size());
    return {p, v.size()};
}

// Every entry point whose work can throw runs it in here, so the failure
// reaches JavaScript as a code and a message. See "The foreign boundary"
// in sqlpipe.h; scripts/check-code.py holds this file to it.
template <typename Body>
int guard(sqlpipe_error* err, Body&& body) noexcept {
    auto failure = sqlpipe::detail::guard(std::forward<Body>(body));
    *err = {failure.code, failure.msg};
    return failure.code;
}

// Convert callback + context to C++ config helpers.

sqlpipe::MasterConfig to_master_config(
    const char** table_filter, size_t table_filter_count,
    const char* seq_key, int64_t bucket_size,
    sqlpipe_progress_fn on_progress, int progress_ctx,
    sqlpipe_schema_mismatch_fn on_schema_mismatch, int schema_mismatch_ctx,
    sqlpipe_log_fn on_log, int log_ctx) {

    sqlpipe::MasterConfig mc;
    if (table_filter && table_filter_count > 0) {
        std::set<std::string> tf;
        for (size_t i = 0; i < table_filter_count; ++i)
            tf.insert(table_filter[i]);
        mc.table_filter = std::move(tf);
    }
    if (seq_key) mc.seq_key = seq_key;
    if (bucket_size > 0) mc.bucket_size = bucket_size;
    if (on_progress) {
        auto fn = on_progress;
        auto ctx = progress_ctx;
        mc.on_progress = [fn, ctx](const sqlpipe::DiffProgress& dp) {
            fn(ctx, static_cast<uint8_t>(dp.phase),
               dp.table.c_str(), dp.items_done, dp.items_total);
        };
    }
    if (on_schema_mismatch) {
        auto fn = on_schema_mismatch;
        auto ctx = schema_mismatch_ctx;
        mc.on_schema_mismatch = [fn, ctx](
            const sqlpipe::SchemaVersion& rsv, const sqlpipe::SchemaVersion& lsv,
            const std::string& rsql) -> bool {
            return fn(ctx, rsv.data(), rsv.size(), lsv.data(), lsv.size(),
                      rsql.c_str()) != 0;
        };
    }
    if (on_log) {
        auto fn = on_log;
        auto ctx = log_ctx;
        mc.on_log = [fn, ctx](sqlpipe::LogLevel level, std::string_view msg) {
            fn(ctx, static_cast<uint8_t>(level),
               std::string(msg).c_str());
        };
    }
    return mc;
}

sqlpipe::ReplicaConfig to_replica_config(
    sqlpipe_conflict_fn on_conflict, int conflict_ctx,
    const char** table_filter, size_t table_filter_count,
    const char* seq_key, int64_t bucket_size,
    sqlpipe_progress_fn on_progress, int progress_ctx,
    sqlpipe_schema_mismatch_fn on_schema_mismatch, int schema_mismatch_ctx,
    sqlpipe_log_fn on_log, int log_ctx) {

    sqlpipe::ReplicaConfig rc;
    if (on_conflict) {
        auto fn = on_conflict;
        auto ctx = conflict_ctx;
        rc.on_conflict = [fn, ctx](
            sqlpipe::ConflictType ct,
            const sqlpipe::ChangeEvent& ce) -> sqlpipe::ConflictAction {
            Buf eb;
            encode_change_event(eb, ce);
            uint8_t action = fn(ctx, static_cast<uint8_t>(ct), eb.data(), eb.size());
            return static_cast<sqlpipe::ConflictAction>(action);
        };
    }
    if (table_filter && table_filter_count > 0) {
        std::set<std::string> tf;
        for (size_t i = 0; i < table_filter_count; ++i)
            tf.insert(table_filter[i]);
        rc.table_filter = std::move(tf);
    }
    if (seq_key) rc.seq_key = seq_key;
    if (bucket_size > 0) rc.bucket_size = bucket_size;
    if (on_progress) {
        auto fn = on_progress;
        auto ctx = progress_ctx;
        rc.on_progress = [fn, ctx](const sqlpipe::DiffProgress& dp) {
            fn(ctx, static_cast<uint8_t>(dp.phase),
               dp.table.c_str(), dp.items_done, dp.items_total);
        };
    }
    if (on_schema_mismatch) {
        auto fn = on_schema_mismatch;
        auto ctx = schema_mismatch_ctx;
        rc.on_schema_mismatch = [fn, ctx](
            const sqlpipe::SchemaVersion& rsv, const sqlpipe::SchemaVersion& lsv,
            const std::string& rsql) -> bool {
            return fn(ctx, rsv.data(), rsv.size(), lsv.data(), lsv.size(),
                      rsql.c_str()) != 0;
        };
    }
    if (on_log) {
        auto fn = on_log;
        auto ctx = log_ctx;
        rc.on_log = [fn, ctx](sqlpipe::LogLevel level, std::string_view msg) {
            fn(ctx, static_cast<uint8_t>(level),
               std::string(msg).c_str());
        };
    }
    return rc;
}

sqlpipe::PeerConfig to_peer_config(
    const char** owned_tables, size_t owned_table_count,
    const char** table_filter, size_t table_filter_count,
    sqlpipe_approve_ownership_fn approve_ownership, int approve_ownership_ctx,
    sqlpipe_conflict_fn on_conflict, int conflict_ctx,
    sqlpipe_progress_fn on_progress, int progress_ctx,
    sqlpipe_schema_mismatch_fn on_schema_mismatch, int schema_mismatch_ctx,
    sqlpipe_log_fn on_log, int log_ctx) {

    sqlpipe::PeerConfig pc;
    for (size_t i = 0; i < owned_table_count; ++i)
        pc.owned_tables.insert(owned_tables[i]);
    if (table_filter && table_filter_count > 0) {
        std::set<std::string> tf;
        for (size_t i = 0; i < table_filter_count; ++i)
            tf.insert(table_filter[i]);
        pc.table_filter = std::move(tf);
    }
    if (approve_ownership) {
        auto fn = approve_ownership;
        auto ctx = approve_ownership_ctx;
        pc.approve_ownership = [fn, ctx](
            const std::set<std::string>& tables) -> bool {
            std::vector<const char*> ptrs;
            ptrs.reserve(tables.size());
            for (auto& t : tables) ptrs.push_back(t.c_str());
            return fn(ctx, ptrs.data(), ptrs.size()) != 0;
        };
    }
    if (on_conflict) {
        auto fn = on_conflict;
        auto ctx = conflict_ctx;
        pc.on_conflict = [fn, ctx](
            sqlpipe::ConflictType ct,
            const sqlpipe::ChangeEvent& ce) -> sqlpipe::ConflictAction {
            Buf eb;
            encode_change_event(eb, ce);
            uint8_t action = fn(ctx, static_cast<uint8_t>(ct), eb.data(), eb.size());
            return static_cast<sqlpipe::ConflictAction>(action);
        };
    }
    if (on_progress) {
        auto fn = on_progress;
        auto ctx = progress_ctx;
        pc.on_progress = [fn, ctx](const sqlpipe::DiffProgress& dp) {
            fn(ctx, static_cast<uint8_t>(dp.phase),
               dp.table.c_str(), dp.items_done, dp.items_total);
        };
    }
    if (on_schema_mismatch) {
        auto fn = on_schema_mismatch;
        auto ctx = schema_mismatch_ctx;
        pc.on_schema_mismatch = [fn, ctx](
            const sqlpipe::SchemaVersion& rsv, const sqlpipe::SchemaVersion& lsv,
            const std::string& rsql) -> bool {
            return fn(ctx, rsv.data(), rsv.size(), lsv.data(), lsv.size(),
                      rsql.c_str()) != 0;
        };
    }
    if (on_log) {
        auto fn = on_log;
        auto ctx = log_ctx;
        pc.on_log = [fn, ctx](sqlpipe::LogLevel level, std::string_view msg) {
            fn(ctx, static_cast<uint8_t>(level),
               std::string(msg).c_str());
        };
    }
    return pc;
}

} // anonymous namespace

// ── Exported C API ──────────────────────────────────────────────

sqlpipe_buf sqlpipe_query_watch::hand_over(const std::vector<sqlpipe::QueryResult>& results) {
    Buf b;
    put_u32(b, static_cast<uint32_t>(results.size()));
    for (const auto& qr : results) encode_query_result(b, qr);
    encode_query_failures(b, impl.failures());
    return to_buf(std::move(b));
}

extern "C" {

// ── Memory management ───────────────────────────────────────────

EMSCRIPTEN_KEEPALIVE
void sqlpipe_free_buf(uint8_t* data) {
    std::free(data);
}

EMSCRIPTEN_KEEPALIVE
void sqlpipe_free_error(char* msg) {
    std::free(msg);
}

EMSCRIPTEN_KEEPALIVE
void sqlpipe_free_string_array(char** arr, size_t count) {
    if (!arr) return;
    for (size_t i = 0; i < count; ++i) std::free(arr[i]);
    std::free(arr);
}

// ── SQLite database management ──────────────────────────────────

EMSCRIPTEN_KEEPALIVE
sqlite3* sqlpipe_db_open(const char* path) {
    sqlite3* db = nullptr;
    sqlite3_open(path, &db);
    if (db) sqldeep_register_sqlite(db);
    return db;
}

EMSCRIPTEN_KEEPALIVE
void sqlpipe_db_close(sqlite3* db) {
    sqlite3_close(db);
}

EMSCRIPTEN_KEEPALIVE
int sqlpipe_db_exec(sqlite3* db, const char* sql) {
    return sqlite3_exec(db, sql, nullptr, nullptr, nullptr);
}

EMSCRIPTEN_KEEPALIVE
const char* sqlpipe_db_errmsg(sqlite3* db) {
    return sqlite3_errmsg(db);
}

// Serialize a database to a byte buffer. Caller must free data with sqlite3_free().
// Returns 0 on success, sets *out_data and *out_len.
EMSCRIPTEN_KEEPALIVE
int sqlpipe_db_serialize(sqlite3* db, uint8_t** out_data, int64_t* out_len) {
    sqlite3_int64 sz = 0;
    uint8_t* data = sqlite3_serialize(db, "main", &sz, 0);
    if (!data) return 1;
    *out_data = data;
    *out_len = sz;
    return 0;
}

// Deserialize a byte buffer into an open :memory: database.
// The buffer is copied; caller retains ownership.
EMSCRIPTEN_KEEPALIVE
int sqlpipe_db_deserialize(sqlite3* db, const uint8_t* data, int64_t len) {
    // sqlite3_deserialize takes ownership of the buffer, so we must
    // provide a sqlite3_malloc'd copy.
    uint8_t* copy = static_cast<uint8_t*>(sqlite3_malloc64(len));
    if (!copy) return SQLITE_NOMEM;
    std::memcpy(copy, data, len);
    return sqlite3_deserialize(db, "main", copy, len, len,
        SQLITE_DESERIALIZE_FREEONCLOSE | SQLITE_DESERIALIZE_RESIZEABLE);
}

// Free a buffer allocated by sqlite3_serialize.
EMSCRIPTEN_KEEPALIVE
void sqlpipe_db_free_serialized(uint8_t* data) {
    sqlite3_free(data);
}

// ── One-shot query ──────────────────────────────────────────────

EMSCRIPTEN_KEEPALIVE
int sqlpipe_db_query(sqlite3* db, const char* sql,
                     sqlpipe_buf* out, sqlpipe_error* err) {
    return guard(err, [&] {
        auto qr = sqlpipe::query(db, sql);
        Buf b;
        encode_query_result(b, qr);
        *out = to_buf(std::move(b));
    });
}

// ── Result accessors ────────────────────────────────────────────
// These let JS read fields from heap-allocated result structs.

EMSCRIPTEN_KEEPALIVE
int sqlpipe_error_code(sqlpipe_error* e) { return e->code; }

EMSCRIPTEN_KEEPALIVE
const char* sqlpipe_error_msg(sqlpipe_error* e) { return e->msg; }

EMSCRIPTEN_KEEPALIVE
uint8_t* sqlpipe_buf_data(sqlpipe_buf* b) { return b->data; }

EMSCRIPTEN_KEEPALIVE
size_t sqlpipe_buf_len(sqlpipe_buf* b) { return b->len; }

// ── Master ──────────────────────────────────────────────────────

EMSCRIPTEN_KEEPALIVE
int sqlpipe_master_new(
    sqlite3* db,
    const char** table_filter, size_t table_filter_count,
    const char* seq_key, int64_t bucket_size,
    sqlpipe_progress_fn on_progress, int progress_ctx,
    sqlpipe_schema_mismatch_fn on_schema_mismatch, int schema_mismatch_ctx,
    sqlpipe_log_fn on_log, int log_ctx,
    sqlpipe_master** out, sqlpipe_error* err) {
    *out = nullptr;
    return guard(err, [&] {
        *out = new sqlpipe_master(db, to_master_config(
            table_filter, table_filter_count, seq_key, bucket_size,
            on_progress, progress_ctx,
            on_schema_mismatch, schema_mismatch_ctx,
            on_log, log_ctx));
    });
}

EMSCRIPTEN_KEEPALIVE
void sqlpipe_master_free(sqlpipe_master* m) { delete m; }

EMSCRIPTEN_KEEPALIVE
int sqlpipe_master_flush(sqlpipe_master* m, sqlpipe_buf* out, sqlpipe_error* err) {
    return guard(err, [&] {
        auto msgs = m->impl.flush();
        *out = to_buf(encode_messages(msgs));
    });
}

EMSCRIPTEN_KEEPALIVE
int sqlpipe_master_handle_message(
    sqlpipe_master* m,
    const uint8_t* msg_data, size_t msg_len,
    sqlpipe_buf* out, sqlpipe_error* err) {
    return guard(err, [&] {
        auto msg = sqlpipe::deserialize(
            std::span<const uint8_t>(msg_data, msg_len));
        auto resp = m->impl.handle_message(msg);
        *out = to_buf(encode_messages(resp));
    });
}

EMSCRIPTEN_KEEPALIVE
int64_t sqlpipe_master_current_seq(sqlpipe_master* m) {
    return SQLPIPE_NOTHROW(m->impl.current_seq());
}

EMSCRIPTEN_KEEPALIVE
uint64_t sqlpipe_master_rows_too_large(sqlpipe_master* m) {
    return SQLPIPE_NOTHROW(m->impl.rows_too_large());
}

EMSCRIPTEN_KEEPALIVE
int sqlpipe_master_schema_version(sqlpipe_master* m, sqlpipe_buf* out, sqlpipe_error* err) {
    return guard(err, [&] {
        *out = to_buf(Buf(m->impl.schema_version()));
    });
}

// ── Replica ─────────────────────────────────────────────────────

EMSCRIPTEN_KEEPALIVE
int sqlpipe_replica_new(
    sqlite3* db,
    sqlpipe_conflict_fn on_conflict, int conflict_ctx,
    const char** table_filter, size_t table_filter_count,
    const char* seq_key, int64_t bucket_size,
    sqlpipe_progress_fn on_progress, int progress_ctx,
    sqlpipe_schema_mismatch_fn on_schema_mismatch, int schema_mismatch_ctx,
    sqlpipe_log_fn on_log, int log_ctx,
    int schema_policy, int protocol_version,
    sqlpipe_replica** out, sqlpipe_error* err) {
    *out = nullptr;
    return guard(err, [&] {
        auto config = to_replica_config(
            on_conflict, conflict_ctx,
            table_filter, table_filter_count, seq_key, bucket_size,
            on_progress, progress_ctx,
            on_schema_mismatch, schema_mismatch_ctx,
            on_log, log_ctx);
        if (schema_policy != 0) config.schema_policy = sqlpipe::SchemaPolicy::Adopt;
        if (protocol_version != 0) {
            config.protocol_version = static_cast<std::uint32_t>(protocol_version);
        }
        *out = new sqlpipe_replica(db, std::move(config));
    });
}

EMSCRIPTEN_KEEPALIVE
void sqlpipe_replica_free(sqlpipe_replica* r) { delete r; }

EMSCRIPTEN_KEEPALIVE
int sqlpipe_replica_hello(sqlpipe_replica* r, sqlpipe_buf* out, sqlpipe_error* err) {
    return guard(err, [&] {
        auto hello_out = r->impl.hello();
        auto wire = sqlpipe::serialize(hello_out.msg);
        *out = to_buf(Buf(wire.begin(), wire.end()));
    });
}

// Start a convergence round: one serialized BucketHashesMsg. Needs no
// handshake first, and may be called in any state.
EMSCRIPTEN_KEEPALIVE
int sqlpipe_replica_converge(sqlpipe_replica* r, sqlpipe_buf* out, sqlpipe_error* err) {
    return guard(err, [&] {
        auto msgs = r->impl.converge();
        auto wire = sqlpipe::serialize(msgs.at(0).msg);
        *out = to_buf(Buf(wire.begin(), wire.end()));
    });
}

// ── Scoped replication ──────────────────────────────────────────
//
// A scope crosses this boundary as JSON (sqlpipe::scope_to_json).

// scope_json == NULL goes back to holding everything.
EMSCRIPTEN_KEEPALIVE
int sqlpipe_replica_set_scope(sqlpipe_replica* r, const char* scope_json, sqlpipe_error* err) {
    return guard(err, [&] {
        r->impl.set_scope(scope_json
            ? std::optional<sqlpipe::Scope>(sqlpipe::scope_from_json(scope_json))
            : std::nullopt);
    });
}

// The queries are an array of count C strings.
EMSCRIPTEN_KEEPALIVE
int sqlpipe_replica_set_scope_queries(
    sqlpipe_replica* r, const char** sqls, size_t count, sqlpipe_error* err) {
    return guard(err, [&] {
        std::vector<std::string> queries;
        for (size_t i = 0; i < count; ++i) queries.emplace_back(sqls[i]);
        r->impl.set_scope_queries(std::move(queries));
    });
}

// The replica's scope as JSON; an empty buffer when it has none.
EMSCRIPTEN_KEEPALIVE
int sqlpipe_replica_scope(sqlpipe_replica* r, sqlpipe_buf* out, sqlpipe_error* err) {
    return guard(err, [&] {
        const auto& scope = r->impl.scope();
        std::string json = scope ? sqlpipe::scope_to_json(*scope) : std::string{};
        *out = to_buf(Buf(json.begin(), json.end()));
    });
}

EMSCRIPTEN_KEEPALIVE
int sqlpipe_scope_of_query(sqlite3* db, const char* sql, sqlpipe_buf* out, sqlpipe_error* err) {
    return guard(err, [&] {
        std::string json = sqlpipe::scope_to_json(sqlpipe::scope_of_query(db, sql));
        *out = to_buf(Buf(json.begin(), json.end()));
    });
}

// limit_json and fixed_json are scopes or NULL. Free the view before its master.
EMSCRIPTEN_KEEPALIVE
int sqlpipe_master_view_new(
    sqlpipe_master* m, const char* limit_json, const char* fixed_json,
    sqlpipe_master_view** out, sqlpipe_error* err) {
    *out = nullptr;
    return guard(err, [&] {
        sqlpipe::MasterViewConfig cfg;
        if (limit_json) cfg.limit = sqlpipe::scope_from_json(limit_json);
        if (fixed_json) cfg.fixed = sqlpipe::scope_from_json(fixed_json);
        *out = new sqlpipe_master_view(m->impl, std::move(cfg));
    });
}

EMSCRIPTEN_KEEPALIVE
void sqlpipe_master_view_free(sqlpipe_master_view* v) { delete v; }

EMSCRIPTEN_KEEPALIVE
int sqlpipe_master_view_handle_message(
    sqlpipe_master_view* v,
    const uint8_t* msg_data, size_t msg_len,
    sqlpipe_buf* out, sqlpipe_error* err) {
    return guard(err, [&] {
        auto msg = sqlpipe::deserialize(
            std::span<const uint8_t>(msg_data, msg_len));
        *out = to_buf(encode_messages(v->impl.handle_message(msg)));
    });
}

// This replica's share of a flush. `flushed` is the flushed messages end
// to end, each with its 4-byte length prefix. Call it for every flush.
EMSCRIPTEN_KEEPALIVE
int sqlpipe_master_view_filter(
    sqlpipe_master_view* v,
    const uint8_t* flushed, size_t flushed_len,
    sqlpipe_buf* out, sqlpipe_error* err) {
    return guard(err, [&] {
        std::vector<sqlpipe::OutMessage> msgs;
        for (size_t pos = 0; pos < flushed_len;) {
            if (flushed_len - pos < 4) {
                throw sqlpipe::Error(sqlpipe::ErrorCode::ProtocolError,
                                     "truncated message buffer");
            }
            size_t total = 4 + (static_cast<size_t>(flushed[pos]) |
                                static_cast<size_t>(flushed[pos + 1]) << 8 |
                                static_cast<size_t>(flushed[pos + 2]) << 16 |
                                static_cast<size_t>(flushed[pos + 3]) << 24);
            if (flushed_len - pos < total) {
                throw sqlpipe::Error(sqlpipe::ErrorCode::ProtocolError,
                                     "truncated message buffer");
            }
            msgs.push_back({sqlpipe::deserialize(
                std::span<const uint8_t>(flushed + pos, total)),
                sqlpipe::Delivery::Reliable});
            pos += total;
        }
        *out = to_buf(encode_messages(v->impl.filter(msgs)));
    });
}

EMSCRIPTEN_KEEPALIVE
int sqlpipe_master_view_scoped(sqlpipe_master_view* v) {
    return SQLPIPE_NOTHROW(v->impl.scoped()) ? 1 : 0;
}

EMSCRIPTEN_KEEPALIVE
int sqlpipe_replica_handle_message(
    sqlpipe_replica* r,
    const uint8_t* msg_data, size_t msg_len,
    sqlpipe_buf* out, sqlpipe_error* err) {
    return guard(err, [&] {
        auto msg = sqlpipe::deserialize(
            std::span<const uint8_t>(msg_data, msg_len));
        auto hr = r->impl.handle_message(msg);
        *out = to_buf(encode_handle_result(hr));
    });
}

EMSCRIPTEN_KEEPALIVE
int sqlpipe_replica_reset(sqlpipe_replica* r, sqlpipe_error* err) {
    return guard(err, [&] {
        r->impl.reset();
    });
}

EMSCRIPTEN_KEEPALIVE
uint8_t sqlpipe_replica_state(sqlpipe_replica* r) {
    return static_cast<uint8_t>(SQLPIPE_NOTHROW(r->impl.state()));
}

EMSCRIPTEN_KEEPALIVE
int64_t sqlpipe_replica_current_seq(sqlpipe_replica* r) {
    return SQLPIPE_NOTHROW(r->impl.current_seq());
}

EMSCRIPTEN_KEEPALIVE
int sqlpipe_replica_schema_version(sqlpipe_replica* r, sqlpipe_buf* out, sqlpipe_error* err) {
    return guard(err, [&] {
        *out = to_buf(Buf(r->impl.schema_version()));
    });
}

// ── Peer ────────────────────────────────────────────────────────

EMSCRIPTEN_KEEPALIVE
int sqlpipe_peer_new(
    sqlite3* db,
    const char** owned_tables, size_t owned_table_count,
    const char** table_filter, size_t table_filter_count,
    sqlpipe_approve_ownership_fn approve_ownership, int approve_ownership_ctx,
    sqlpipe_conflict_fn on_conflict, int conflict_ctx,
    sqlpipe_progress_fn on_progress, int progress_ctx,
    sqlpipe_schema_mismatch_fn on_schema_mismatch, int schema_mismatch_ctx,
    sqlpipe_log_fn on_log, int log_ctx,
    int schema_policy, int approve_any_ownership,
    sqlpipe_peer** out, sqlpipe_error* err) {
    *out = nullptr;
    return guard(err, [&] {
        auto config = to_peer_config(
            owned_tables, owned_table_count,
            table_filter, table_filter_count,
            approve_ownership, approve_ownership_ctx,
            on_conflict, conflict_ctx,
            on_progress, progress_ctx,
            on_schema_mismatch, schema_mismatch_ctx,
            on_log, log_ctx);
        if (schema_policy != 0) config.schema_policy = sqlpipe::SchemaPolicy::Adopt;
        config.approve_any_ownership = approve_any_ownership != 0;
        *out = new sqlpipe_peer(db, std::move(config));
    });
}

EMSCRIPTEN_KEEPALIVE
void sqlpipe_peer_free(sqlpipe_peer* p) { delete p; }

EMSCRIPTEN_KEEPALIVE
int sqlpipe_peer_start(sqlpipe_peer* p, sqlpipe_buf* out, sqlpipe_error* err) {
    return guard(err, [&] {
        auto msgs = p->impl.start();
        *out = to_buf(encode_peer_messages(msgs));
    });
}

EMSCRIPTEN_KEEPALIVE
int sqlpipe_peer_flush(sqlpipe_peer* p, sqlpipe_buf* out, sqlpipe_error* err) {
    return guard(err, [&] {
        auto msgs = p->impl.flush();
        *out = to_buf(encode_peer_messages(msgs));
    });
}

EMSCRIPTEN_KEEPALIVE
int sqlpipe_peer_handle_message(
    sqlpipe_peer* p,
    const uint8_t* msg_data, size_t msg_len,
    sqlpipe_buf* out, sqlpipe_error* err) {
    return guard(err, [&] {
        auto msg = sqlpipe::deserialize_peer(
            std::span<const uint8_t>(msg_data, msg_len));
        auto phr = p->impl.handle_message(msg);
        *out = to_buf(encode_peer_handle_result(phr));
    });
}

EMSCRIPTEN_KEEPALIVE
int sqlpipe_peer_reset(sqlpipe_peer* p, sqlpipe_error* err) {
    return guard(err, [&] {
        p->impl.reset();
    });
}

EMSCRIPTEN_KEEPALIVE
uint8_t sqlpipe_peer_state(sqlpipe_peer* p) {
    return static_cast<uint8_t>(SQLPIPE_NOTHROW(p->impl.state()));
}

// ── QueryWatch ──────────────────────────────────────────────────

EMSCRIPTEN_KEEPALIVE
int sqlpipe_query_watch_new(sqlite3* db, sqlpipe_query_watch** out, sqlpipe_error* err) {
    *out = nullptr;
    return guard(err, [&] {
        *out = new sqlpipe_query_watch(db);
    });
}

EMSCRIPTEN_KEEPALIVE
void sqlpipe_query_watch_free(sqlpipe_query_watch* w) { delete w; }

EMSCRIPTEN_KEEPALIVE
int sqlpipe_query_watch_subscribe(
    sqlpipe_query_watch* w, const char* sql,
    uint64_t* out_id, sqlpipe_error* err) {
    return guard(err, [&] {
        *out_id = w->impl.subscribe(sql);
    });
}

EMSCRIPTEN_KEEPALIVE
int sqlpipe_query_watch_unsubscribe(sqlpipe_query_watch* w, uint64_t id, sqlpipe_error* err) {
    return guard(err, [&] {
        w->impl.unsubscribe(id);
    });
}

EMSCRIPTEN_KEEPALIVE
int sqlpipe_query_watch_notify(
    sqlpipe_query_watch* w,
    const char** tables, size_t table_count,
    sqlpipe_buf* out, sqlpipe_error* err) {
    return guard(err, [&] {
        std::set<std::string> ts;
        for (size_t i = 0; i < table_count; ++i)
            ts.insert(tables[i]);
        *out = w->hand_over(w->impl.notify(ts));
    });
}

// Evaluate the subscriptions whose answer the clock has run out, and no
// other. Out is as notify's.
EMSCRIPTEN_KEEPALIVE
int sqlpipe_query_watch_tick(sqlpipe_query_watch* w, sqlpipe_buf* out, sqlpipe_error* err) {
    return guard(err, [&] {
        *out = w->hand_over(w->impl.tick());
    });
}

// When the first subscription falls due because of the clock (sqlpipe.h,
// "Time in a subscribed query"). *out_has is 0 when no subscription depends
// on the time. Milliseconds since 1970-01-01 UTC as a double: the form
// JavaScript keeps a time in, and exact for every time a step can end at.
EMSCRIPTEN_KEEPALIVE
int sqlpipe_query_watch_next_time(
    sqlpipe_query_watch* w, int* out_has, double* out_unix_ms, sqlpipe_error* err) {
    *out_has = 0;
    *out_unix_ms = 0;
    return guard(err, [&] {
        if (auto at = w->impl.next_time_boundary()) {
            *out_has = 1;
            *out_unix_ms = static_cast<double>(
                std::chrono::floor<std::chrono::milliseconds>(*at).time_since_epoch().count());
        }
    });
}

// Have sqlpipe_now() on this connection read `unix_ms` and stay there, for a
// test that moves the time by hand; sqlpipe_clear_time gives it the system's
// clock back. A time out of range, NaN included, is refused.
EMSCRIPTEN_KEEPALIVE
int sqlpipe_set_time(sqlite3* db, double unix_ms, sqlpipe_error* err) {
    return guard(err, [&] {
        // Refused here as set_time refuses it, because a double that int64_t
        // cannot hold may not be cast to ask it. NaN is in no range.
        if (!(unix_ms >= sqlpipe::kFirstTimeMs && unix_ms < sqlpipe::kEndTimeMs)) {
            char given[32];
            std::snprintf(given, sizeof given, "%.16g", unix_ms);
            throw sqlpipe::Error(sqlpipe::ErrorCode::InvalidState,
                                 std::string("set_time: ") + given +
                                 " ms since 1970 is outside the years 1678 to 2261");
        }
        sqlpipe::set_time(db, static_cast<std::int64_t>(std::floor(unix_ms)));
    });
}

EMSCRIPTEN_KEEPALIVE
int sqlpipe_clear_time(sqlite3* db, sqlpipe_error* err) {
    return guard(err, [&] {
        sqlpipe::set_clock(db, {});
    });
}

EMSCRIPTEN_KEEPALIVE
int sqlpipe_query_watch_empty(sqlpipe_query_watch* w) {
    return SQLPIPE_NOTHROW(w->impl.empty()) ? 1 : 0;
}

// ── Sync handshake (convenience) ────────────────────────────────

EMSCRIPTEN_KEEPALIVE
int sqlpipe_sync_handshake(
    sqlpipe_master* m, sqlpipe_replica* r, sqlpipe_error* err) {
    return guard(err, [&] {
        sqlpipe::sync_handshake(m->impl, r->impl);
    });
}

EMSCRIPTEN_KEEPALIVE
int sqlpipe_sync_handshake_peer(
    sqlpipe_peer* client, sqlpipe_peer* server, sqlpipe_error* err) {
    return guard(err, [&] {
        sqlpipe::sync_handshake(client->impl, server->impl);
    });
}

// ── Content-addressed blob store ────────────────────────────────

EMSCRIPTEN_KEEPALIVE
int sqlpipe_blob_tables_sql(sqlpipe_buf* out, sqlpipe_error* err) {
    return guard(err, [&] {
        std::string sql = sqlpipe::blob_tables_sql();
        *out = to_buf(Buf(sql.begin(), sql.end()));
    });
}

EMSCRIPTEN_KEEPALIVE
int sqlpipe_put_blob(
    sqlite3* db, const uint8_t* data, size_t len,
    sqlpipe_buf* out_sha256, sqlpipe_error* err) {
    return guard(err, [&] {
        if (len > 0 && !data) {
            throw sqlpipe::Error(sqlpipe::ErrorCode::InvalidState, "data is null");
        }
        std::string sha = sqlpipe::put_blob(db, std::span<const uint8_t>(data, len));
        *out_sha256 = to_buf(Buf(sha.begin(), sha.end()));
    });
}

EMSCRIPTEN_KEEPALIVE
int sqlpipe_blob_writer_new(
    sqlite3* db, sqlpipe_blob_writer** out, sqlpipe_error* err) {
    *out = nullptr;
    return guard(err, [&] {
        *out = new sqlpipe_blob_writer(db);
    });
}

EMSCRIPTEN_KEEPALIVE
int sqlpipe_blob_writer_write(
    sqlpipe_blob_writer* w, const uint8_t* data, size_t len, sqlpipe_error* err) {
    return guard(err, [&] {
        if (!w) throw sqlpipe::Error(sqlpipe::ErrorCode::InvalidState, "blob writer is closed");
        w->check_live();
        if (len > 0 && !data) {
            w->refused = true;  // finish() would store what came before
            throw sqlpipe::Error(sqlpipe::ErrorCode::InvalidState, "data is null");
        }
        w->impl.write(std::span<const uint8_t>(data, len));
    });
}

EMSCRIPTEN_KEEPALIVE
int sqlpipe_blob_writer_finish(
    sqlpipe_blob_writer* w, sqlpipe_buf* out_sha256, sqlpipe_error* err) {
    return guard(err, [&] {
        if (!w) throw sqlpipe::Error(sqlpipe::ErrorCode::InvalidState, "blob writer is closed");
        w->check_live();
        std::string sha = w->impl.finish();
        *out_sha256 = to_buf(Buf(sha.begin(), sha.end()));
    });
}

EMSCRIPTEN_KEEPALIVE
void sqlpipe_blob_writer_free(sqlpipe_blob_writer* w) { delete w; }

// Encodes BlobInfo into out: [u8 status][i64 size][i64 chunks_have][i64 chunks_total][i64 bytes_have].
EMSCRIPTEN_KEEPALIVE
int sqlpipe_blob_state(
    sqlite3* db, const char* sha256, sqlpipe_buf* out, sqlpipe_error* err) {
    return guard(err, [&] {
        if (!sha256) throw sqlpipe::Error(sqlpipe::ErrorCode::InvalidState, "sha256 is null");
        auto info = sqlpipe::blob_state(db, sha256);
        Buf b;
        put_u8(b, static_cast<uint8_t>(info.status));
        put_i64(b, info.size);
        put_i64(b, info.chunks_have);
        put_i64(b, info.chunks_total);
        put_i64(b, info.bytes_have);
        *out = to_buf(std::move(b));
    });
}

EMSCRIPTEN_KEEPALIVE
int sqlpipe_open_blob(
    sqlite3* db, const char* sha256,
    sqlpipe_blob_reader** out, sqlpipe_error* err) {
    *out = nullptr;
    return guard(err, [&] {
        if (!sha256) throw sqlpipe::Error(sqlpipe::ErrorCode::InvalidState, "sha256 is null");
        *out = new sqlpipe_blob_reader(sqlpipe::open_blob(db, sha256));
    });
}

EMSCRIPTEN_KEEPALIVE
int sqlpipe_blob_reader_read(
    sqlpipe_blob_reader* r, uint32_t max_len,
    sqlpipe_buf* out, sqlpipe_error* err) {
    return guard(err, [&] {
        if (!r) throw sqlpipe::Error(sqlpipe::ErrorCode::InvalidState, "blob reader is closed");
        std::size_t cap = std::min<std::size_t>(max_len, sqlpipe::kBlobChunkSize);
        Buf b(cap);
        std::size_t n = r->impl.read(std::span<uint8_t>(b.data(), b.size()));
        b.resize(n);
        *out = to_buf(std::move(b));
    });
}

EMSCRIPTEN_KEEPALIVE
int64_t sqlpipe_blob_reader_size(sqlpipe_blob_reader* r) {
    if (!r) return 0;
    return SQLPIPE_NOTHROW(r->impl.size());
}

EMSCRIPTEN_KEEPALIVE
int sqlpipe_blob_reader_sha256(
    sqlpipe_blob_reader* r, sqlpipe_buf* out, sqlpipe_error* err) {
    return guard(err, [&] {
        if (!r) throw sqlpipe::Error(sqlpipe::ErrorCode::InvalidState, "blob reader is closed");
        const auto& s = r->impl.sha256();
        *out = to_buf(Buf(s.begin(), s.end()));
    });
}

EMSCRIPTEN_KEEPALIVE
void sqlpipe_blob_reader_close(sqlpipe_blob_reader* r) {
    if (r) { SQLPIPE_NOTHROW(r->impl.close()); }
}

EMSCRIPTEN_KEEPALIVE
void sqlpipe_blob_reader_free(sqlpipe_blob_reader* r) { delete r; }

// Encodes deleted count as little-endian u64 in out.
EMSCRIPTEN_KEEPALIVE
int sqlpipe_garbage_collect(
    sqlite3* db, const char** keep, size_t keep_count,
    sqlpipe_buf* out, sqlpipe_error* err) {
    return guard(err, [&] {
        std::set<std::string> keep_set;
        for (size_t i = 0; i < keep_count; ++i) {
            if (!keep || !keep[i]) {
                throw sqlpipe::Error(sqlpipe::ErrorCode::InvalidState, "null entry in keep");
            }
            keep_set.emplace(keep[i]);
        }
        auto deleted = sqlpipe::garbage_collect(db, keep_set);
        Buf b;
        put_u64(b, static_cast<uint64_t>(deleted));
        *out = to_buf(std::move(b));
    });
}

// ── Version ─────────────────────────────────────────────────────

EMSCRIPTEN_KEEPALIVE
const char* sqlpipe_version() {
    return SQLPIPE_VERSION;
}

EMSCRIPTEN_KEEPALIVE
uint32_t sqlpipe_protocol_version() {
    return SQLPIPE_NOTHROW(sqlpipe::kProtocolVersion);
}

} // extern "C"
