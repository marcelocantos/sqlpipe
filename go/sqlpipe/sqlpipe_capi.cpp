// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

#include "sqlpipe_capi.h"
#include "internal/c/sqlpipe.h"
#include "internal/c/sqlpipe_ffi.h"

#include <cstring>
#include <new>
#include <vector>

// ── Opaque handle structs ───────────────────────────────────────

struct sqlpipe_master {
    sqlpipe::Master impl;
    sqlpipe_master(sqlite3* db, sqlpipe::MasterConfig cfg)
        : impl(db, std::move(cfg)) {}
    sqlpipe_master(PGconn* conn, sqlpipe::MasterConfig cfg)
        : impl(conn, std::move(cfg)) {}
};

struct sqlpipe_replica {
    sqlpipe::Replica impl;
    sqlpipe_replica(sqlite3* db, sqlpipe::ReplicaConfig cfg)
        : impl(db, std::move(cfg)) {}
    sqlpipe_replica(PGconn* conn, sqlpipe::ReplicaConfig cfg)
        : impl(conn, std::move(cfg)) {}
};

struct sqlpipe_peer {
    sqlpipe::Peer impl;
    sqlpipe_peer(PGconn* conn, sqlpipe::PeerConfig cfg)
        : impl(conn, std::move(cfg)) {}
    sqlpipe_peer(sqlite3* db, sqlpipe::PeerConfig cfg)
        : impl(db, std::move(cfg)) {}
};

struct sqlpipe_master_view {
    sqlpipe::MasterView impl;
    sqlpipe_master_view(sqlpipe::Master& master, sqlpipe::MasterViewConfig cfg)
        : impl(master, std::move(cfg)) {}
};

struct sqlpipe_blob_reader {
    sqlpipe::BlobStream impl;
    explicit sqlpipe_blob_reader(sqlpipe::BlobStream s) : impl(std::move(s)) {}
};

// One native dependency/hash engine, independent of replication connections.
struct sqlpipe_query_watch {
    sqlite3* db;
    sqlpipe::QueryWatch watch;
    sqlite3_session* session = nullptr;

    explicit sqlpipe_query_watch(sqlite3* handle) : db(handle), watch(handle) { reset(); }
    ~sqlpipe_query_watch() { if (session) sqlite3session_delete(session); }

    void reset() {
        sqlite3_session* next = nullptr;
        int rc = sqlite3session_create(db, "main", &next);
        if (rc == SQLITE_OK) rc = sqlite3session_attach(next, nullptr);
        if (rc != SQLITE_OK) {
            if (next) sqlite3session_delete(next);
            throw sqlpipe::Error(sqlpipe::ErrorCode::SqliteError, sqlite3_errstr(rc));
        }
        if (session) sqlite3session_delete(session);
        session = next;
    }

    // What a notify evaluated and nobody was handed. Subscribing hands back
    // one answer, and the notify that makes it may evaluate other
    // subscriptions too: one the clock has made due, one that runs at every
    // notify. Dropped, their subscribers would never hear of an answer the
    // watch already takes as told. They go out with the next notify, behind
    // anything newer it has for the same subscription.
    std::vector<sqlpipe::QueryResult> carried;
    std::vector<sqlpipe::QueryFailure> carried_failures;

    void forget(sqlpipe::SubscriptionId id) {
        std::erase_if(carried, [id](const auto& r) { return r.id == id; });
        std::erase_if(carried_failures, [id](const auto& f) { return f.id == id; });
    }
    void carry(sqlpipe::QueryResult result) {
        forget(result.id);
        carried.push_back(std::move(result));
    }
    void carry(sqlpipe::QueryFailure failure) {
        forget(failure.id);
        carried_failures.push_back(std::move(failure));
    }

    // What a notify or a tick gives its caller: `results`, the failures of
    // the same evaluation, and what was carried.
    sqlpipe_buf hand_over(const std::vector<sqlpipe::QueryResult>& results);
};

// ── Encoding helpers ────────────────────────────────────────────

namespace {

using namespace sqlpipe::ffi;

// Deserialize multiple messages from a packed buffer.
// Format: [u32 count][msg1 (with 4B length prefix)][msg2]...
std::vector<sqlpipe::Message> decode_messages(const uint8_t* data, size_t len) {
    if (len < 4) return {};
    uint32_t count = data[0] | (data[1] << 8) | (data[2] << 16) | (data[3] << 24);
    size_t pos = 4;
    std::vector<sqlpipe::Message> msgs;
    msgs.reserve(count);
    for (uint32_t i = 0; i < count && pos + 4 <= len; ++i) {
        uint32_t mlen = data[pos] | (data[pos+1] << 8) |
                        (data[pos+2] << 16) | (data[pos+3] << 24);
        size_t total = 4 + mlen;
        if (pos + total > len) break;
        auto msg = sqlpipe::deserialize(
            std::span<const uint8_t>(data + pos, total));
        msgs.push_back(std::move(msg));
        pos += total;
    }
    return msgs;
}

// The inverse of encode_messages: [u32 count][[msg][u8 delivery]]...
std::vector<sqlpipe::OutMessage> decode_out_messages(const uint8_t* data, size_t len) {
    auto truncated = [] {
        return sqlpipe::Error(sqlpipe::ErrorCode::ProtocolError,
                              "truncated message buffer");
    };
    std::vector<sqlpipe::OutMessage> msgs;
    if (len == 0) return msgs;
    if (len < 4) throw truncated();
    uint32_t count = data[0] | (data[1] << 8) | (data[2] << 16) |
                     (static_cast<uint32_t>(data[3]) << 24);
    size_t pos = 4;
    for (uint32_t i = 0; i < count; ++i) {
        if (len - pos < 4) throw truncated();
        uint32_t mlen = data[pos] | (data[pos+1] << 8) | (data[pos+2] << 16) |
                        (static_cast<uint32_t>(data[pos+3]) << 24);
        // The message, then its delivery byte.
        if (len - pos - 4 < static_cast<size_t>(mlen) + 1) throw truncated();
        size_t total = 4 + static_cast<size_t>(mlen);
        auto msg = sqlpipe::deserialize(std::span<const uint8_t>(data + pos, total));
        pos += total;
        msgs.push_back({std::move(msg), static_cast<sqlpipe::Delivery>(data[pos++])});
    }
    return msgs;
}

// Copy a Buf into a heap-allocated sqlpipe_buf.
sqlpipe_buf to_buf(Buf&& v) {
    if (v.empty()) return {nullptr, 0};
    // checked_malloc throws std::bad_alloc on failure so the enclosing
    // try/catch returns a clean error instead of memcpy dereferencing null (F9).
    auto* p = static_cast<uint8_t*>(sqlpipe::detail::checked_malloc(v.size()));
    std::memcpy(p, v.data(), v.size());
    return {p, v.size()};
}

sqlpipe_buf to_buf(const std::string& text) {
    return to_buf(Buf(text.begin(), text.end()));
}

// Every entry point below that runs sqlpipe's C++ runs it in here, so
// that nothing it throws reaches Go or Swift (sqlpipe.h, "The foreign
// boundary"; scripts/check-code.py holds the entry points to it).
template <typename Body>
sqlpipe_error guard(Body&& body) noexcept {
    auto failure = sqlpipe::detail::guard(std::forward<Body>(body));
    return {failure.code, failure.msg};
}

// The C origin, for either config.
template <typename Config>
void take_origin(const sqlpipe_origin& from, Config& to) {
    for (size_t i = 0; i < from.column_count; ++i) {
        to.origin_columns[from.columns[2 * i]] = from.columns[2 * i + 1];
    }
    using K = sqlpipe::Origin::Kind;
    std::string value = from.value ? from.value : "";
    switch (from.kind) {
    case SQLPIPE_ORIGIN_NONE: return;
    case SQLPIPE_ORIGIN_FIXED: to.origin = {K::Fixed, std::move(value)}; return;
    case SQLPIPE_ORIGIN_LEARN: to.origin = {K::Learn, {}}; return;
    case SQLPIPE_ORIGIN_EXCEPT: to.origin = {K::Except, std::move(value)}; return;
    case SQLPIPE_ORIGIN_ALLOCATE: to.origin = {K::Allocate, {}}; return;
    case SQLPIPE_ORIGIN_GRANTED: to.origin = {K::Granted, std::move(value)}; return;
    case SQLPIPE_ORIGIN_EXCEPT_GRANTED:
        to.origin = {K::ExceptGranted, std::move(value)};
        return;
    }
    throw sqlpipe::Error(sqlpipe::ErrorCode::InvalidState,
                         "unknown origin kind " + std::to_string(from.kind));
}

// Convert C config to C++ MasterConfig.
sqlpipe::MasterConfig to_master_config(sqlpipe_master_config cfg) {
    sqlpipe::MasterConfig mc;
    if (cfg.table_filter && cfg.table_filter_count > 0) {
        std::set<std::string> tf;
        for (size_t i = 0; i < cfg.table_filter_count; ++i)
            tf.insert(cfg.table_filter[i]);
        mc.table_filter = std::move(tf);
    }
    if (cfg.seq_key) mc.seq_key = cfg.seq_key;
    if (cfg.bucket_size > 0) mc.bucket_size = cfg.bucket_size;
    if (cfg.on_progress) {
        auto fn = cfg.on_progress;
        auto ctx = cfg.progress_ctx;
        mc.on_progress = [fn, ctx](const sqlpipe::DiffProgress& dp) {
            fn(ctx, static_cast<uint8_t>(dp.phase),
               dp.table.c_str(), dp.items_done, dp.items_total);
        };
    }
    if (cfg.on_schema_mismatch) {
        auto fn = cfg.on_schema_mismatch;
        auto ctx = cfg.schema_mismatch_ctx;
        mc.on_schema_mismatch = [fn, ctx](
            const sqlpipe::SchemaVersion& rsv, const sqlpipe::SchemaVersion& lsv,
            const std::string& rsql) -> bool {
            return fn(ctx, rsv.data(), rsv.size(), lsv.data(), lsv.size(),
                      rsql.c_str()) != 0;
        };
    }
    if (cfg.on_log) {
        auto fn = cfg.on_log;
        auto ctx = cfg.log_ctx;
        mc.on_log = [fn, ctx](sqlpipe::LogLevel level, std::string_view msg) {
            fn(ctx, static_cast<uint8_t>(level),
               std::string(msg).c_str());
        };
    }
    if (cfg.on_flush) {
        auto fn = cfg.on_flush;
        auto ctx = cfg.flush_ctx;
        mc.on_flush = [fn, ctx](const std::vector<sqlpipe::OutMessage>& msgs) {
            auto encoded = encode_messages(msgs);
            fn(ctx, encoded.data(), encoded.size());
        };
    }
    if (cfg.changeset_queue_size > 0)
        mc.changeset_queue_size = cfg.changeset_queue_size;
    if (cfg.diff_chunk_bytes > 0)
        mc.diff_chunk_bytes = static_cast<std::size_t>(cfg.diff_chunk_bytes);
    mc.max_flush_bytes = static_cast<std::size_t>(cfg.max_flush_bytes);
    take_origin(cfg.origin, mc);
    return mc;
}

// Convert C config to C++ ReplicaConfig.
sqlpipe::ReplicaConfig to_replica_config(sqlpipe_replica_config cfg) {
    sqlpipe::ReplicaConfig rc;
    if (cfg.on_conflict) {
        auto fn = cfg.on_conflict;
        auto ctx = cfg.conflict_ctx;
        rc.on_conflict = [fn, ctx](
            sqlpipe::ConflictType ct,
            const sqlpipe::ChangeEvent& ce) -> sqlpipe::ConflictAction {
            Buf eb;
            encode_change_event(eb, ce);
            uint8_t action = fn(ctx, static_cast<uint8_t>(ct), eb.data(), eb.size());
            return static_cast<sqlpipe::ConflictAction>(action);
        };
    }
    if (cfg.table_filter && cfg.table_filter_count > 0) {
        std::set<std::string> tf;
        for (size_t i = 0; i < cfg.table_filter_count; ++i)
            tf.insert(cfg.table_filter[i]);
        rc.table_filter = std::move(tf);
    }
    if (cfg.seq_key) rc.seq_key = cfg.seq_key;
    if (cfg.bucket_size > 0) rc.bucket_size = cfg.bucket_size;
    rc.queue_while_predicting = cfg.queue_while_predicting != 0;
    if (cfg.schema_policy != 0) rc.schema_policy = sqlpipe::SchemaPolicy::Adopt;
    if (cfg.protocol_version != 0) rc.protocol_version = cfg.protocol_version;
    if (cfg.on_progress) {
        auto fn = cfg.on_progress;
        auto ctx = cfg.progress_ctx;
        rc.on_progress = [fn, ctx](const sqlpipe::DiffProgress& dp) {
            fn(ctx, static_cast<uint8_t>(dp.phase),
               dp.table.c_str(), dp.items_done, dp.items_total);
        };
    }
    if (cfg.on_schema_mismatch) {
        auto fn = cfg.on_schema_mismatch;
        auto ctx = cfg.schema_mismatch_ctx;
        rc.on_schema_mismatch = [fn, ctx](
            const sqlpipe::SchemaVersion& rsv, const sqlpipe::SchemaVersion& lsv,
            const std::string& rsql) -> bool {
            return fn(ctx, rsv.data(), rsv.size(), lsv.data(), lsv.size(),
                      rsql.c_str()) != 0;
        };
    }
    if (cfg.on_log) {
        auto fn = cfg.on_log;
        auto ctx = cfg.log_ctx;
        rc.on_log = [fn, ctx](sqlpipe::LogLevel level, std::string_view msg) {
            fn(ctx, static_cast<uint8_t>(level),
               std::string(msg).c_str());
        };
    }
    take_origin(cfg.origin, rc);
    if (cfg.receiver) rc.receiver = cfg.receiver;
    return rc;
}

// Convert C config to C++ PeerConfig.
sqlpipe::PeerConfig to_peer_config(sqlpipe_peer_config cfg) {
    sqlpipe::PeerConfig pc;
    if (cfg.schema_policy != 0) pc.schema_policy = sqlpipe::SchemaPolicy::Adopt;
    pc.approve_any_ownership = cfg.approve_any_ownership != 0;
    for (size_t i = 0; i < cfg.owned_table_count; ++i)
        pc.owned_tables.insert(cfg.owned_tables[i]);
    if (cfg.table_filter && cfg.table_filter_count > 0) {
        std::set<std::string> tf;
        for (size_t i = 0; i < cfg.table_filter_count; ++i)
            tf.insert(cfg.table_filter[i]);
        pc.table_filter = std::move(tf);
    }
    if (cfg.approve_ownership) {
        auto fn = cfg.approve_ownership;
        auto ctx = cfg.approve_ownership_ctx;
        pc.approve_ownership = [fn, ctx](
            const std::set<std::string>& tables) -> bool {
            std::vector<const char*> ptrs;
            ptrs.reserve(tables.size());
            for (auto& t : tables) ptrs.push_back(t.c_str());
            return fn(ctx, ptrs.data(), ptrs.size()) != 0;
        };
    }
    if (cfg.on_conflict) {
        auto fn = cfg.on_conflict;
        auto ctx = cfg.conflict_ctx;
        pc.on_conflict = [fn, ctx](
            sqlpipe::ConflictType ct,
            const sqlpipe::ChangeEvent& ce) -> sqlpipe::ConflictAction {
            Buf eb;
            encode_change_event(eb, ce);
            uint8_t action = fn(ctx, static_cast<uint8_t>(ct), eb.data(), eb.size());
            return static_cast<sqlpipe::ConflictAction>(action);
        };
    }
    if (cfg.on_progress) {
        auto fn = cfg.on_progress;
        auto ctx = cfg.progress_ctx;
        pc.on_progress = [fn, ctx](const sqlpipe::DiffProgress& dp) {
            fn(ctx, static_cast<uint8_t>(dp.phase),
               dp.table.c_str(), dp.items_done, dp.items_total);
        };
    }
    if (cfg.on_schema_mismatch) {
        auto fn = cfg.on_schema_mismatch;
        auto ctx = cfg.schema_mismatch_ctx;
        pc.on_schema_mismatch = [fn, ctx](
            const sqlpipe::SchemaVersion& rsv, const sqlpipe::SchemaVersion& lsv,
            const std::string& rsql) -> bool {
            return fn(ctx, rsv.data(), rsv.size(), lsv.data(), lsv.size(),
                      rsql.c_str()) != 0;
        };
    }
    if (cfg.on_log) {
        auto fn = cfg.on_log;
        auto ctx = cfg.log_ctx;
        pc.on_log = [fn, ctx](sqlpipe::LogLevel level, std::string_view msg) {
            fn(ctx, static_cast<uint8_t>(level),
               std::string(msg).c_str());
        };
    }
    return pc;
}

// Helper to copy a std::set<std::string> into a C string array.
void set_to_string_array(const std::set<std::string>& s,
                         char*** out, size_t* count) noexcept {
    *count = s.size();
    if (s.empty()) { *out = nullptr; return; }
    *out = static_cast<char**>(std::malloc(s.size() * sizeof(char*)));
    size_t i = 0;
    for (auto& str : s) {
        (*out)[i++] = strdup(str.c_str());
    }
}

void free_string_array(char** arr, size_t count) noexcept {
    if (!arr) return;
    for (size_t i = 0; i < count; ++i) std::free(arr[i]);
    std::free(arr);
}

} // anonymous namespace

// ── Free functions ──────────────────────────────────────────────

sqlpipe_buf sqlpipe_query_watch::hand_over(const std::vector<sqlpipe::QueryResult>& results) {
    // What subscribe left to hand over goes first, unless this evaluation
    // has a newer word on the same subscription.
    std::vector<sqlpipe::QueryFailure> failures(watch.failures().begin(), watch.failures().end());
    std::set<sqlpipe::SubscriptionId> fresh;
    for (const auto& result : results) fresh.insert(result.id);
    for (const auto& failure : failures) fresh.insert(failure.id);
    std::erase_if(carried, [&](const auto& r) { return fresh.contains(r.id); });
    std::erase_if(carried_failures, [&](const auto& f) { return fresh.contains(f.id); });
    failures.insert(failures.begin(), carried_failures.begin(), carried_failures.end());
    Buf b;
    put_u32(b, static_cast<uint32_t>(carried.size() + results.size()));
    for (const auto& result : carried) encode_query_result(b, result);
    for (const auto& result : results) encode_query_result(b, result);
    encode_query_failures(b, failures);
    const auto out = to_buf(std::move(b));
    carried.clear();
    carried_failures.clear();
    return out;
}

extern "C" {

void sqlpipe_free_buf(sqlpipe_buf buf) {
    std::free(buf.data);
}

void sqlpipe_free_error(sqlpipe_error err) {
    std::free(err.msg);
}

void sqlpipe_free_string_array(char** arr, size_t count) {
    SQLPIPE_NOTHROW(free_string_array(arr, count));
}

// ── Master ──────────────────────────────────────────────────────

sqlpipe_error sqlpipe_master_new(
    sqlite3* db, sqlpipe_master_config cfg, sqlpipe_master** out) {
    return guard([&] {
        *out = nullptr;
        *out = new sqlpipe_master(db, to_master_config(cfg));
    });
}

sqlpipe_error sqlpipe_master_new_pg(
    PGconn* conn, sqlpipe_master_config cfg, sqlpipe_master** out) {
    return guard([&] {
        *out = nullptr;
        *out = new sqlpipe_master(conn, to_master_config(cfg));
    });
}

void sqlpipe_master_free(sqlpipe_master* m) { delete m; }

sqlpipe_error sqlpipe_master_flush(sqlpipe_master* m, sqlpipe_buf* out) {
    return guard([&] {
        auto msgs = m->impl.flush();
        *out = to_buf(encode_messages(msgs));
    });
}

sqlpipe_error sqlpipe_master_exec(sqlpipe_master* m, const char* sql) {
    return guard([&] {
        m->impl.exec(sql);
    });
}

sqlpipe_error sqlpipe_master_handle_message(
    sqlpipe_master* m,
    const uint8_t* msg_data, size_t msg_len,
    sqlpipe_buf* out) {
    return guard([&] {
        auto msg = sqlpipe::deserialize(
            std::span<const uint8_t>(msg_data, msg_len));
        auto resp = m->impl.handle_message(msg);
        *out = to_buf(encode_messages(resp));
    });
}

int64_t sqlpipe_master_current_seq(sqlpipe_master* m) {
    return SQLPIPE_NOTHROW(m->impl.current_seq());
}

uint64_t sqlpipe_master_rows_too_large(sqlpipe_master* m) {
    return SQLPIPE_NOTHROW(m->impl.rows_too_large());
}

sqlpipe_error sqlpipe_master_origin(sqlpipe_master* m, uint8_t* has, sqlpipe_buf* out) {
    return guard([&] {
        auto origin = m->impl.origin();
        *has = origin ? 1 : 0;
        *out = to_buf(origin ? Buf(origin->begin(), origin->end()) : Buf{});
    });
}

sqlpipe_error sqlpipe_origin_tables_sql(sqlpipe_buf* out) {
    return guard([&] {
        auto sql = sqlpipe::origin_tables_sql();
        *out = to_buf(Buf(sql.begin(), sql.end()));
    });
}

sqlpipe_error sqlpipe_master_schema_version(sqlpipe_master* m, sqlpipe_buf* out) {
    return guard([&] {
        *out = to_buf(Buf(m->impl.schema_version()));
    });
}

// ── Replica ─────────────────────────────────────────────────────

sqlpipe_error sqlpipe_replica_new(
    sqlite3* db, sqlpipe_replica_config cfg, sqlpipe_replica** out) {
    return guard([&] {
        *out = nullptr;
        *out = new sqlpipe_replica(db, to_replica_config(cfg));
    });
}

sqlpipe_error sqlpipe_replica_new_pg(
    PGconn* conn, sqlpipe_replica_config cfg, sqlpipe_replica** out) {
    return guard([&] {
        *out = nullptr;
        *out = new sqlpipe_replica(conn, to_replica_config(cfg));
    });
}

void sqlpipe_replica_free(sqlpipe_replica* r) { delete r; }

sqlpipe_error sqlpipe_replica_hello(sqlpipe_replica* r, sqlpipe_buf* out) {
    return guard([&] {
        auto hello_out = r->impl.hello();
        auto wire = sqlpipe::serialize(hello_out.msg);
        Buf b(wire.begin(), wire.end());
        put_u8(b, static_cast<uint8_t>(hello_out.delivery));
        *out = to_buf(std::move(b));
    });
}

sqlpipe_error sqlpipe_replica_handle_message(
    sqlpipe_replica* r,
    const uint8_t* msg_data, size_t msg_len,
    sqlpipe_buf* out) {
    return guard([&] {
        auto msg = sqlpipe::deserialize(
            std::span<const uint8_t>(msg_data, msg_len));
        auto hr = r->impl.handle_message(msg);
        *out = to_buf(encode_handle_result(hr));
    });
}

sqlpipe_error sqlpipe_replica_handle_messages(
    sqlpipe_replica* r,
    const uint8_t* msgs_buf, size_t msgs_buf_len,
    sqlpipe_buf* out) {
    return guard([&] {
        auto msgs = decode_messages(msgs_buf, msgs_buf_len);
        auto hr = r->impl.handle_messages(msgs);
        *out = to_buf(encode_handle_result(hr));
    });
}

sqlpipe_error sqlpipe_replica_converge(sqlpipe_replica* r, sqlpipe_buf* out) {
    return guard([&] {
        auto msgs = r->impl.converge();
        // Encode the same way as Hello: single message + delivery byte.
        // converge() always returns exactly one BucketHashesMsg.
        if (msgs.empty()) {
            *out = {nullptr, 0};
        } else {
            auto wire = sqlpipe::serialize(msgs[0].msg);
            Buf b(wire.begin(), wire.end());
            put_u8(b, static_cast<uint8_t>(msgs[0].delivery));
            *out = to_buf(std::move(b));
        }
    });
}

// ── Scoped replication ──────────────────────────────────────────

sqlpipe_error sqlpipe_replica_set_scope(sqlpipe_replica* r, const char* scope_json) {
    return guard([&] {
        r->impl.set_scope(scope_json
            ? std::optional<sqlpipe::Scope>(sqlpipe::scope_from_json(scope_json))
            : std::nullopt);
    });
}

sqlpipe_error sqlpipe_replica_set_scope_queries(
    sqlpipe_replica* r, const char* const* sqls, size_t count) {
    return guard([&] {
        std::vector<std::string> queries;
        for (size_t i = 0; i < count; ++i) queries.emplace_back(sqls[i]);
        r->impl.set_scope_queries(std::move(queries));
    });
}

sqlpipe_error sqlpipe_replica_scope(sqlpipe_replica* r, sqlpipe_buf* out) {
    return guard([&] {
        const auto& scope = r->impl.scope();
        *out = scope ? to_buf(sqlpipe::scope_to_json(*scope)) : sqlpipe_buf{nullptr, 0};
    });
}

sqlpipe_error sqlpipe_scope_of_query(sqlite3* db, const char* sql, sqlpipe_buf* out) {
    return guard([&] {
        *out = to_buf(sqlpipe::scope_to_json(sqlpipe::scope_of_query(db, sql)));
    });
}

sqlpipe_error sqlpipe_query_scope(
    sqlite3* db, const char* const* sqls, size_t count, sqlpipe_buf* out) {
    return guard([&] {
        std::vector<std::string> queries;
        for (size_t i = 0; i < count; ++i) queries.emplace_back(sqls[i]);
        *out = to_buf(sqlpipe::scope_to_json(sqlpipe::query_scope(db, queries)));
    });
}

sqlpipe_error sqlpipe_replica_set_query_scope(
    sqlpipe_replica* r, const char* const* sqls, size_t count) {
    return guard([&] {
        std::vector<std::string> queries;
        for (size_t i = 0; i < count; ++i) queries.emplace_back(sqls[i]);
        r->impl.set_query_scope(std::move(queries));
    });
}

sqlpipe_error sqlpipe_master_view_new_queries(
    sqlpipe_master* m, const char* limit_json, const char* fixed_json,
    const char* const* limit_sqls, size_t limit_count, uint8_t has_limit,
    const char* const* fixed_sqls, size_t fixed_count, uint8_t has_fixed,
    sqlpipe_master_view** out) {
    *out = nullptr;
    return guard([&] {
        sqlpipe::MasterViewConfig cfg;
        if (limit_json) cfg.limit = sqlpipe::scope_from_json(limit_json);
        if (fixed_json) cfg.fixed = sqlpipe::scope_from_json(fixed_json);
        if (has_limit) {
            cfg.limit_queries.emplace();
            for (size_t i = 0; i < limit_count; ++i) cfg.limit_queries->emplace_back(limit_sqls[i]);
        }
        if (has_fixed) {
            cfg.fixed_queries.emplace();
            for (size_t i = 0; i < fixed_count; ++i) cfg.fixed_queries->emplace_back(fixed_sqls[i]);
        }
        *out = new sqlpipe_master_view(m->impl, std::move(cfg));
    });
}

sqlpipe_error sqlpipe_master_view_new(
    sqlpipe_master* m, const char* limit_json, const char* fixed_json,
    sqlpipe_master_view** out) {
    *out = nullptr;
    return guard([&] {
        sqlpipe::MasterViewConfig cfg;
        if (limit_json) cfg.limit = sqlpipe::scope_from_json(limit_json);
        if (fixed_json) cfg.fixed = sqlpipe::scope_from_json(fixed_json);
        *out = new sqlpipe_master_view(m->impl, std::move(cfg));
    });
}

void sqlpipe_master_view_free(sqlpipe_master_view* v) { delete v; }

sqlpipe_error sqlpipe_master_view_handle_message(
    sqlpipe_master_view* v,
    const uint8_t* msg_data, size_t msg_len,
    sqlpipe_buf* out) {
    return guard([&] {
        auto msg = sqlpipe::deserialize(
            std::span<const uint8_t>(msg_data, msg_len));
        *out = to_buf(encode_messages(v->impl.handle_message(msg)));
    });
}

sqlpipe_error sqlpipe_master_view_filter(
    sqlpipe_master_view* v,
    const uint8_t* flushed, size_t flushed_len,
    sqlpipe_buf* out) {
    return guard([&] {
        *out = to_buf(encode_messages(
            v->impl.filter(decode_out_messages(flushed, flushed_len))));
    });
}

uint8_t sqlpipe_master_view_scoped(sqlpipe_master_view* v) {
    return SQLPIPE_NOTHROW(v->impl.scoped()) ? 1 : 0;
}

sqlpipe_error sqlpipe_share_for_version(
    const uint8_t* flushed, size_t flushed_len, uint32_t protocol_version,
    sqlpipe_buf* out) {
    return guard([&] {
        *out = to_buf(encode_messages(sqlpipe::share_for_version(
            decode_out_messages(flushed, flushed_len), protocol_version)));
    });
}

sqlpipe_error sqlpipe_replica_reset(sqlpipe_replica* r) {
    return guard([&] {
        r->impl.reset();
    });
}

uint8_t sqlpipe_replica_state(sqlpipe_replica* r) {
    return static_cast<uint8_t>(SQLPIPE_NOTHROW(r->impl.state()));
}

int64_t sqlpipe_replica_current_seq(sqlpipe_replica* r) {
    return SQLPIPE_NOTHROW(r->impl.current_seq());
}

sqlpipe_error sqlpipe_replica_rows_withheld(sqlpipe_replica* r, uint64_t* out) {
    return guard([&] {
        *out = r->impl.rows_withheld();
    });
}

sqlpipe_error sqlpipe_replica_schema_version(sqlpipe_replica* r, sqlpipe_buf* out) {
    return guard([&] {
        *out = to_buf(Buf(r->impl.schema_version()));
    });
}

sqlpipe_error sqlpipe_replica_begin_prediction(sqlpipe_replica* r) {
    return guard([&] {
        r->impl.begin_prediction();
    });
}

sqlpipe_error sqlpipe_replica_commit_prediction(sqlpipe_replica* r) {
    return guard([&] {
        r->impl.commit_prediction();
    });
}

sqlpipe_error sqlpipe_replica_end_prediction(sqlpipe_replica* r, sqlpipe_buf* out) {
    return guard([&] {
        auto hr = r->impl.end_prediction();
        *out = to_buf(encode_handle_result(hr));
    });
}

sqlpipe_error sqlpipe_replica_rollback_prediction(sqlpipe_replica* r) {
    return guard([&] {
        r->impl.rollback_prediction();
    });
}

size_t sqlpipe_replica_prediction_queue_size(sqlpipe_replica* r) {
    return SQLPIPE_NOTHROW(r->impl.prediction_queue_size());
}

uint8_t sqlpipe_replica_queues_while_predicting(sqlpipe_replica* r) {
    return SQLPIPE_NOTHROW(r->impl.queues_while_predicting()) ? 1 : 0;
}

// ── Peer ────────────────────────────────────────────────────────

sqlpipe_error sqlpipe_peer_new(
    sqlite3* db, sqlpipe_peer_config cfg, sqlpipe_peer** out) {
    return guard([&] {
        *out = nullptr;
        *out = new sqlpipe_peer(db, to_peer_config(cfg));
    });
}

sqlpipe_error sqlpipe_peer_new_pg(
    PGconn* conn, sqlpipe_peer_config cfg, sqlpipe_peer** out) {
    return guard([&] {
        *out = nullptr;
        *out = new sqlpipe_peer(conn, to_peer_config(cfg));
    });
}

void sqlpipe_peer_free(sqlpipe_peer* p) { delete p; }

sqlpipe_error sqlpipe_peer_start(sqlpipe_peer* p, sqlpipe_buf* out) {
    return guard([&] {
        auto msgs = p->impl.start();
        *out = to_buf(encode_peer_messages(msgs));
    });
}

sqlpipe_error sqlpipe_peer_flush(sqlpipe_peer* p, sqlpipe_buf* out) {
    return guard([&] {
        auto msgs = p->impl.flush();
        *out = to_buf(encode_peer_messages(msgs));
    });
}

sqlpipe_error sqlpipe_peer_handle_message(
    sqlpipe_peer* p,
    const uint8_t* msg_data, size_t msg_len,
    sqlpipe_buf* out) {
    return guard([&] {
        auto msg = sqlpipe::deserialize_peer(
            std::span<const uint8_t>(msg_data, msg_len));
        auto phr = p->impl.handle_message(msg);
        *out = to_buf(encode_peer_handle_result(phr));
    });
}

sqlpipe_error sqlpipe_peer_reset(sqlpipe_peer* p) {
    return guard([&] {
        p->impl.reset();
    });
}

uint8_t sqlpipe_peer_state(sqlpipe_peer* p) {
    return static_cast<uint8_t>(SQLPIPE_NOTHROW(p->impl.state()));
}

void sqlpipe_peer_owned_tables(
    sqlpipe_peer* p, char*** out_tables, size_t* out_count) {
    SQLPIPE_NOTHROW(set_to_string_array(p->impl.owned_tables(), out_tables, out_count));
}

void sqlpipe_peer_remote_tables(
    sqlpipe_peer* p, char*** out_tables, size_t* out_count) {
    SQLPIPE_NOTHROW(set_to_string_array(p->impl.remote_tables(), out_tables, out_count));
}

sqlpipe_error sqlpipe_query_watch_new(sqlite3* db, sqlpipe_query_watch** out) {
    return guard([&] {
        *out = nullptr;
        if (!db) throw sqlpipe::Error(sqlpipe::ErrorCode::InvalidState, "database closed");
        *out = new sqlpipe_query_watch(db);
    });
}

void sqlpipe_query_watch_free(sqlpipe_query_watch* w) { delete w; }

sqlpipe_error sqlpipe_query_watch_subscribe(sqlpipe_query_watch* w, const char* sql, sqlpipe_buf* out) {
    return guard([&] {
        if (!sqlite3_get_autocommit(w->db))
            throw sqlpipe::Error(sqlpipe::ErrorCode::SqliteError, "subscribe requires a committed database");
        auto id = w->watch.subscribe(sql);
        // Evaluate only the new subscription, without draining changes or
        // notifying existing subscriptions during incomplete replication.
        try {
            auto results = w->watch.notify({});
            const sqlpipe::QueryResult* mine = nullptr;
            for (auto& result : results) {
                if (result.id == id) mine = &result;
                else w->carry(std::move(result));
            }
            std::string failed;
            bool mine_failed = false;
            for (const auto& failure : w->watch.failures()) {
                if (failure.id == id) {
                    failed = failure.message;
                    mine_failed = true;
                } else {
                    w->carry(failure);
                }
            }
            if (mine) {
                Buf b;
                encode_query_result(b, *mine);
                *out = to_buf(std::move(b));
                return;
            }
            if (mine_failed) throw sqlpipe::Error(sqlpipe::ErrorCode::QueryFailed, failed);
            throw sqlpipe::Error(sqlpipe::ErrorCode::SqliteError, "missing initial query result");
        } catch (...) { w->watch.unsubscribe(id); throw; }
    });
}

sqlpipe_error sqlpipe_query_watch_unsubscribe(sqlpipe_query_watch* w, uint64_t id) {
    return guard([&] {
        w->watch.unsubscribe(id);
        w->forget(id);
    });
}

sqlpipe_error sqlpipe_query_watch_next_time(sqlpipe_query_watch* w, int* out_has,
                                            int64_t* out_unix_ms) {
    return guard([&] {
        *out_has = 0;
        *out_unix_ms = 0;
        // What subscribe evaluated and has yet to hand over is due now.
        const auto next = !w->carried.empty() || !w->carried_failures.empty()
            ? std::optional(sqlpipe::clock_now(w->db))
            : w->watch.next_time_boundary();
        if (!next) return;
        *out_has = 1;
        *out_unix_ms = std::chrono::floor<std::chrono::milliseconds>(*next).time_since_epoch().count();
    });
}

sqlpipe_error sqlpipe_set_time(sqlite3* db, int64_t unix_ms) {
    return guard([&] {
        sqlpipe::set_time(db, unix_ms);
    });
}

sqlpipe_error sqlpipe_clear_time(sqlite3* db) {
    return guard([&] {
        sqlpipe::set_clock(db, {});
    });
}

sqlpipe_error sqlpipe_query_watch_notify(sqlpipe_query_watch* w, sqlpipe_buf* out) {
    return guard([&] {
        // A partial transaction is never a published observation. Session
        // changesets compare the original and current rows, so rollback,
        // savepoint rollback and same-value updates produce no dirty rows.
        if (!sqlite3_get_autocommit(w->db)) { *out = {nullptr, 0}; return; }
        int size = 0;
        void* raw = nullptr;
        int rc = sqlite3session_changeset(w->session, &size, &raw);
        if (rc != SQLITE_OK) throw sqlpipe::Error(sqlpipe::ErrorCode::SqliteError, sqlite3_errstr(rc));
        std::unique_ptr<void, decltype(&sqlite3_free)> data(raw, sqlite3_free);
        sqlite3_changeset_iter* iter = nullptr;
        rc = sqlite3changeset_start(&iter, size, raw);
        if (rc != SQLITE_OK) throw sqlpipe::Error(sqlpipe::ErrorCode::SqliteError, sqlite3_errstr(rc));
        std::set<std::string> tables;
        while ((rc = sqlite3changeset_next(iter)) == SQLITE_ROW) {
            const char* table = nullptr;
            int columns, operation, indirect;
            int op_rc = sqlite3changeset_op(iter, &table, &columns, &operation, &indirect);
            if (op_rc != SQLITE_OK) { rc = op_rc; break; }
            tables.insert(table);
        }
        int finish_rc = sqlite3changeset_finalize(iter);
        if (rc != SQLITE_DONE || finish_rc != SQLITE_OK)
            throw sqlpipe::Error(sqlpipe::ErrorCode::SqliteError, sqlite3_errstr(rc != SQLITE_DONE ? rc : finish_rc));
        // Table-level invalidation is conservative for arbitrary SQL, including
        // scalar subqueries whose changed columns are not represented by the
        // optional native predicate optimizer. Native result hashes still
        // suppress unchanged projections.
        auto results = w->watch.notify(tables);
        w->reset();
        *out = w->hand_over(results);
    });
}

sqlpipe_error sqlpipe_query_watch_tick(sqlpipe_query_watch* w, sqlpipe_buf* out) {
    return guard([&] {
        // As in notify: nothing is told of a transaction that may roll back.
        if (!sqlite3_get_autocommit(w->db)) { *out = {nullptr, 0}; return; }
        // The session is left as it is: what was written is still the next
        // notify's to find.
        *out = w->hand_over(w->watch.tick());
    });
}

// ── Database utilities ──────────────────────────────────────────

sqlpipe_error sqlpipe_db_query(sqlite3* db, const char* sql, sqlpipe_buf* out) {
    return guard([&] {
        auto qr = sqlpipe::query(db, sql);
        Buf b;
        encode_query_result(b, qr);
        *out = to_buf(std::move(b));
    });
}

sqlpipe_error sqlpipe_db_exec(sqlite3* db, const char* sql) {
    return guard([&] {
        char* err = nullptr;
        if (sqlite3_exec(db, sql, nullptr, nullptr, &err) != SQLITE_OK) {
            std::string msg = err ? err : "sqlite3_exec failed";
            sqlite3_free(err);
            throw sqlpipe::Error(sqlpipe::ErrorCode::SqliteError, msg);
        }
    });
}

// ── Content-addressed blob store ────────────────────────────────

sqlpipe_error sqlpipe_blob_tables_sql(sqlpipe_buf* out) {
    return guard([&] {
        if (!out) throw sqlpipe::Error(sqlpipe::ErrorCode::InvalidState, "out is null");
        std::string sql = sqlpipe::blob_tables_sql();
        *out = to_buf(Buf(sql.begin(), sql.end()));
    });
}

sqlpipe_error sqlpipe_put_blob(
    sqlite3* db, const uint8_t* data, size_t len, sqlpipe_buf* out_sha256) {
    return guard([&] {
        if (!out_sha256) {
            throw sqlpipe::Error(sqlpipe::ErrorCode::InvalidState, "out_sha256 is null");
        }
        if (len > 0 && !data) {
            throw sqlpipe::Error(sqlpipe::ErrorCode::InvalidState, "data is null");
        }
        std::string sha = sqlpipe::put_blob(
            db, std::span<const uint8_t>(data, len));
        *out_sha256 = to_buf(Buf(sha.begin(), sha.end()));
    });
}

sqlpipe_error sqlpipe_put_blob_stream(
    sqlite3* db, sqlpipe_blob_read_fn read_fn, void* read_ctx,
    sqlpipe_buf* out_sha256) {
    return guard([&] {
        if (!out_sha256) {
            throw sqlpipe::Error(sqlpipe::ErrorCode::InvalidState, "out_sha256 is null");
        }
        if (!read_fn) {
            throw sqlpipe::Error(sqlpipe::ErrorCode::InvalidState, "read_fn is null");
        }
        std::string sha = sqlpipe::put_blob(db,
            [&](std::span<uint8_t> dst) -> std::size_t {
                size_t got = 0;
                char err_buf[512];
                err_buf[0] = '\0';
                int rc = read_fn(read_ctx, dst.data(), dst.size(), &got,
                                 err_buf, sizeof(err_buf));
                if (rc != 0) {
                    throw sqlpipe::Error(
                        sqlpipe::ErrorCode::InvalidState,
                        err_buf[0] ? std::string(err_buf) : "blob read callback failed");
                }
                return got;
            });
        *out_sha256 = to_buf(Buf(sha.begin(), sha.end()));
    });
}

sqlpipe_error sqlpipe_blob_state(
    sqlite3* db, const char* sha256, sqlpipe_blob_info* out) {
    return guard([&] {
        if (!out) throw sqlpipe::Error(sqlpipe::ErrorCode::InvalidState, "out is null");
        if (!sha256) throw sqlpipe::Error(sqlpipe::ErrorCode::InvalidState, "sha256 is null");
        auto info = sqlpipe::blob_state(db, sha256);
        out->status = static_cast<uint8_t>(info.status);
        out->size = info.size;
        out->chunks_have = info.chunks_have;
        out->chunks_total = info.chunks_total;
        out->bytes_have = info.bytes_have;
    });
}

sqlpipe_error sqlpipe_open_blob(
    sqlite3* db, const char* sha256, sqlpipe_blob_reader** out) {
    if (out) *out = nullptr;
    return guard([&] {
        if (!out) throw sqlpipe::Error(sqlpipe::ErrorCode::InvalidState, "out is null");
        if (!sha256) throw sqlpipe::Error(sqlpipe::ErrorCode::InvalidState, "sha256 is null");
        *out = new sqlpipe_blob_reader(sqlpipe::open_blob(db, sha256));
    });
}

sqlpipe_error sqlpipe_blob_reader_read(
    sqlpipe_blob_reader* r, uint8_t* dst, size_t max_len, size_t* out_n) {
    return guard([&] {
        if (!out_n) throw sqlpipe::Error(sqlpipe::ErrorCode::InvalidState, "out_n is null");
        *out_n = 0;
        if (!r) throw sqlpipe::Error(sqlpipe::ErrorCode::InvalidState, "blob reader is closed");
        if (max_len > 0 && !dst) {
            throw sqlpipe::Error(sqlpipe::ErrorCode::InvalidState, "dst is null");
        }
        *out_n = r->impl.read(std::span<uint8_t>(dst, max_len));
    });
}

int64_t sqlpipe_blob_reader_size(sqlpipe_blob_reader* r) {
    if (!r) return 0;
    return SQLPIPE_NOTHROW(r->impl.size());
}

sqlpipe_error sqlpipe_blob_reader_sha256(sqlpipe_blob_reader* r, sqlpipe_buf* out) {
    return guard([&] {
        if (!out) throw sqlpipe::Error(sqlpipe::ErrorCode::InvalidState, "out is null");
        if (!r) throw sqlpipe::Error(sqlpipe::ErrorCode::InvalidState, "blob reader is closed");
        const auto& s = r->impl.sha256();
        *out = to_buf(Buf(s.begin(), s.end()));
    });
}

void sqlpipe_blob_reader_close(sqlpipe_blob_reader* r) {
    if (r) { SQLPIPE_NOTHROW(r->impl.close()); }
}

void sqlpipe_blob_reader_free(sqlpipe_blob_reader* r) {
    delete r;
}

sqlpipe_error sqlpipe_garbage_collect(
    sqlite3* db, const char* const* keep, size_t keep_count, uint64_t* out_deleted) {
    return guard([&] {
        std::set<std::string> keep_set;
        for (size_t i = 0; i < keep_count; ++i) {
            if (!keep || !keep[i]) {
                throw sqlpipe::Error(sqlpipe::ErrorCode::InvalidState, "null entry in keep");
            }
            keep_set.emplace(keep[i]);
        }
        auto n = sqlpipe::garbage_collect(db, keep_set);
        if (out_deleted) *out_deleted = static_cast<uint64_t>(n);
    });
}

} // extern "C"
