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

sqlpipe_error ok() { return {0, nullptr}; }

sqlpipe_error make_error(const sqlpipe::Error& e) {
    return {static_cast<int>(e.code()), strdup(e.what())};
}

sqlpipe_error make_error(int code, const char* msg) {
    return {code, strdup(msg)};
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
    rc.scope_from_subscriptions = cfg.scope_from_subscriptions != 0;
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
    return rc;
}

// Convert C config to C++ PeerConfig.
sqlpipe::PeerConfig to_peer_config(sqlpipe_peer_config cfg) {
    sqlpipe::PeerConfig pc;
    if (cfg.schema_policy != 0) pc.schema_policy = sqlpipe::SchemaPolicy::Adopt;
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
                         char*** out, size_t* count) {
    *count = s.size();
    if (s.empty()) { *out = nullptr; return; }
    *out = static_cast<char**>(std::malloc(s.size() * sizeof(char*)));
    size_t i = 0;
    for (auto& str : s) {
        (*out)[i++] = strdup(str.c_str());
    }
}

} // anonymous namespace

// ── Free functions ──────────────────────────────────────────────

extern "C" {

void sqlpipe_free_buf(sqlpipe_buf buf) {
    std::free(buf.data);
}

void sqlpipe_free_error(sqlpipe_error err) {
    std::free(err.msg);
}

void sqlpipe_free_string_array(char** arr, size_t count) {
    if (!arr) return;
    for (size_t i = 0; i < count; ++i) std::free(arr[i]);
    std::free(arr);
}

// ── Master ──────────────────────────────────────────────────────

sqlpipe_error sqlpipe_master_new(
    sqlite3* db, sqlpipe_master_config cfg, sqlpipe_master** out) {
    try {
        *out = new sqlpipe_master(db, to_master_config(cfg));
        return ok();
    } catch (const sqlpipe::Error& e) {
        *out = nullptr;
        return make_error(e);
    } catch (const std::exception& e) {
        *out = nullptr;
        return make_error(1, e.what());
    }
}

sqlpipe_error sqlpipe_master_new_pg(
    PGconn* conn, sqlpipe_master_config cfg, sqlpipe_master** out) {
    try {
        *out = new sqlpipe_master(conn, to_master_config(cfg));
        return ok();
    } catch (const sqlpipe::Error& e) {
        *out = nullptr;
        return make_error(e);
    } catch (const std::exception& e) {
        *out = nullptr;
        return make_error(1, e.what());
    }
}

void sqlpipe_master_free(sqlpipe_master* m) { delete m; }

sqlpipe_error sqlpipe_master_flush(sqlpipe_master* m, sqlpipe_buf* out) {
    try {
        auto msgs = m->impl.flush();
        *out = to_buf(encode_messages(msgs));
        return ok();
    } catch (const sqlpipe::Error& e) { return make_error(e); }
      catch (const std::exception& e) { return make_error(1, e.what()); }
}

sqlpipe_error sqlpipe_master_exec(sqlpipe_master* m, const char* sql) {
    try {
        m->impl.exec(sql);
        return ok();
    } catch (const sqlpipe::Error& e) { return make_error(e); }
      catch (const std::exception& e) { return make_error(1, e.what()); }
}

sqlpipe_error sqlpipe_master_handle_message(
    sqlpipe_master* m,
    const uint8_t* msg_data, size_t msg_len,
    sqlpipe_buf* out) {
    try {
        auto msg = sqlpipe::deserialize(
            std::span<const uint8_t>(msg_data, msg_len));
        auto resp = m->impl.handle_message(msg);
        *out = to_buf(encode_messages(resp));
        return ok();
    } catch (const sqlpipe::Error& e) { return make_error(e); }
      catch (const std::exception& e) { return make_error(1, e.what()); }
}

int64_t sqlpipe_master_current_seq(sqlpipe_master* m) {
    return m->impl.current_seq();
}

sqlpipe_buf sqlpipe_master_schema_version(sqlpipe_master* m) {
    return to_buf(Buf(m->impl.schema_version()));
}

// ── Replica ─────────────────────────────────────────────────────

sqlpipe_error sqlpipe_replica_new(
    sqlite3* db, sqlpipe_replica_config cfg, sqlpipe_replica** out) {
    try {
        *out = new sqlpipe_replica(db, to_replica_config(cfg));
        return ok();
    } catch (const sqlpipe::Error& e) {
        *out = nullptr;
        return make_error(e);
    } catch (const std::exception& e) {
        *out = nullptr;
        return make_error(1, e.what());
    }
}

sqlpipe_error sqlpipe_replica_new_pg(
    PGconn* conn, sqlpipe_replica_config cfg, sqlpipe_replica** out) {
    try {
        *out = new sqlpipe_replica(conn, to_replica_config(cfg));
        return ok();
    } catch (const sqlpipe::Error& e) {
        *out = nullptr;
        return make_error(e);
    } catch (const std::exception& e) {
        *out = nullptr;
        return make_error(1, e.what());
    }
}

void sqlpipe_replica_free(sqlpipe_replica* r) { delete r; }

sqlpipe_error sqlpipe_replica_hello(sqlpipe_replica* r, sqlpipe_buf* out) {
    try {
        auto hello_out = r->impl.hello();
        auto wire = sqlpipe::serialize(hello_out.msg);
        Buf b(wire.begin(), wire.end());
        put_u8(b, static_cast<uint8_t>(hello_out.delivery));
        *out = to_buf(std::move(b));
        return ok();
    } catch (const sqlpipe::Error& e) { return make_error(e); }
      catch (const std::exception& e) { return make_error(1, e.what()); }
}

sqlpipe_error sqlpipe_replica_handle_message(
    sqlpipe_replica* r,
    const uint8_t* msg_data, size_t msg_len,
    sqlpipe_buf* out) {
    try {
        auto msg = sqlpipe::deserialize(
            std::span<const uint8_t>(msg_data, msg_len));
        auto hr = r->impl.handle_message(msg);
        *out = to_buf(encode_handle_result(hr));
        return ok();
    } catch (const sqlpipe::Error& e) { return make_error(e); }
      catch (const std::exception& e) { return make_error(1, e.what()); }
}

sqlpipe_error sqlpipe_replica_handle_messages(
    sqlpipe_replica* r,
    const uint8_t* msgs_buf, size_t msgs_buf_len,
    sqlpipe_buf* out) {
    try {
        auto msgs = decode_messages(msgs_buf, msgs_buf_len);
        auto hr = r->impl.handle_messages(msgs);
        *out = to_buf(encode_handle_result(hr));
        return ok();
    } catch (const sqlpipe::Error& e) { return make_error(e); }
      catch (const std::exception& e) { return make_error(1, e.what()); }
}

sqlpipe_error sqlpipe_replica_subscribe(
    sqlpipe_replica* r, const char* sql, uint64_t* out) {
    try {
        *out = r->impl.subscribe(sql);
        return ok();
    } catch (const sqlpipe::Error& e) { return make_error(e); }
      catch (const std::exception& e) { return make_error(1, e.what()); }
}

sqlpipe_error sqlpipe_replica_unsubscribe(sqlpipe_replica* r, uint64_t id) {
    try {
        r->impl.unsubscribe(id);
        return ok();
    } catch (const sqlpipe::Error& e) { return make_error(e); }
      catch (const std::exception& e) { return make_error(1, e.what()); }
}

sqlpipe_error sqlpipe_replica_converge(sqlpipe_replica* r, sqlpipe_buf* out) {
    try {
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
        return ok();
    } catch (const sqlpipe::Error& e) { return make_error(e); }
      catch (const std::exception& e) { return make_error(1, e.what()); }
}

// ── Scoped replication ──────────────────────────────────────────

sqlpipe_error sqlpipe_replica_set_scope(sqlpipe_replica* r, const char* scope_json) {
    try {
        r->impl.set_scope(scope_json
            ? std::optional<sqlpipe::Scope>(sqlpipe::scope_from_json(scope_json))
            : std::nullopt);
        return ok();
    } catch (const sqlpipe::Error& e) { return make_error(e); }
      catch (const std::exception& e) { return make_error(1, e.what()); }
}

sqlpipe_error sqlpipe_replica_scope(sqlpipe_replica* r, sqlpipe_buf* out) {
    try {
        const auto& scope = r->impl.scope();
        *out = scope ? to_buf(sqlpipe::scope_to_json(*scope)) : sqlpipe_buf{nullptr, 0};
        return ok();
    } catch (const sqlpipe::Error& e) { return make_error(e); }
      catch (const std::exception& e) { return make_error(1, e.what()); }
}

sqlpipe_error sqlpipe_scope_of_query(sqlite3* db, const char* sql, sqlpipe_buf* out) {
    try {
        *out = to_buf(sqlpipe::scope_to_json(sqlpipe::scope_of_query(db, sql)));
        return ok();
    } catch (const sqlpipe::Error& e) { return make_error(e); }
      catch (const std::exception& e) { return make_error(1, e.what()); }
}

sqlpipe_error sqlpipe_master_view_new(
    sqlpipe_master* m, const char* limit_json, const char* fixed_json,
    sqlpipe_master_view** out) {
    *out = nullptr;
    try {
        sqlpipe::MasterViewConfig cfg;
        if (limit_json) cfg.limit = sqlpipe::scope_from_json(limit_json);
        if (fixed_json) cfg.fixed = sqlpipe::scope_from_json(fixed_json);
        *out = new sqlpipe_master_view(m->impl, std::move(cfg));
        return ok();
    } catch (const sqlpipe::Error& e) { return make_error(e); }
      catch (const std::exception& e) { return make_error(1, e.what()); }
}

void sqlpipe_master_view_free(sqlpipe_master_view* v) { delete v; }

sqlpipe_error sqlpipe_master_view_handle_message(
    sqlpipe_master_view* v,
    const uint8_t* msg_data, size_t msg_len,
    sqlpipe_buf* out) {
    try {
        auto msg = sqlpipe::deserialize(
            std::span<const uint8_t>(msg_data, msg_len));
        *out = to_buf(encode_messages(v->impl.handle_message(msg)));
        return ok();
    } catch (const sqlpipe::Error& e) { return make_error(e); }
      catch (const std::exception& e) { return make_error(1, e.what()); }
}

sqlpipe_error sqlpipe_master_view_filter(
    sqlpipe_master_view* v,
    const uint8_t* flushed, size_t flushed_len,
    sqlpipe_buf* out) {
    try {
        *out = to_buf(encode_messages(
            v->impl.filter(decode_out_messages(flushed, flushed_len))));
        return ok();
    } catch (const sqlpipe::Error& e) { return make_error(e); }
      catch (const std::exception& e) { return make_error(1, e.what()); }
}

uint8_t sqlpipe_master_view_scoped(sqlpipe_master_view* v) {
    return v->impl.scoped() ? 1 : 0;
}

void sqlpipe_replica_reset(sqlpipe_replica* r) {
    r->impl.reset();
}

uint8_t sqlpipe_replica_state(sqlpipe_replica* r) {
    return static_cast<uint8_t>(r->impl.state());
}

int64_t sqlpipe_replica_current_seq(sqlpipe_replica* r) {
    return r->impl.current_seq();
}

sqlpipe_buf sqlpipe_replica_schema_version(sqlpipe_replica* r) {
    return to_buf(Buf(r->impl.schema_version()));
}

sqlpipe_error sqlpipe_replica_begin_prediction(sqlpipe_replica* r) {
    try {
        r->impl.begin_prediction();
        return ok();
    } catch (const sqlpipe::Error& e) { return make_error(e); }
      catch (const std::exception& e) { return make_error(1, e.what()); }
}

sqlpipe_error sqlpipe_replica_commit_prediction(sqlpipe_replica* r) {
    try {
        r->impl.commit_prediction();
        return ok();
    } catch (const sqlpipe::Error& e) { return make_error(e); }
      catch (const std::exception& e) { return make_error(1, e.what()); }
}

sqlpipe_error sqlpipe_replica_end_prediction(sqlpipe_replica* r, sqlpipe_buf* out) {
    try {
        auto hr = r->impl.end_prediction();
        *out = to_buf(encode_handle_result(hr));
        return ok();
    } catch (const sqlpipe::Error& e) { return make_error(e); }
      catch (const std::exception& e) { return make_error(1, e.what()); }
}

sqlpipe_error sqlpipe_replica_rollback_prediction(sqlpipe_replica* r) {
    try {
        r->impl.rollback_prediction();
        return ok();
    } catch (const sqlpipe::Error& e) { return make_error(e); }
      catch (const std::exception& e) { return make_error(1, e.what()); }
}

size_t sqlpipe_replica_prediction_queue_size(sqlpipe_replica* r) {
    return r->impl.prediction_queue_size();
}

uint8_t sqlpipe_replica_queues_while_predicting(sqlpipe_replica* r) {
    return r->impl.queues_while_predicting() ? 1 : 0;
}

// ── Peer ────────────────────────────────────────────────────────

sqlpipe_error sqlpipe_peer_new(
    sqlite3* db, sqlpipe_peer_config cfg, sqlpipe_peer** out) {
    try {
        *out = new sqlpipe_peer(db, to_peer_config(cfg));
        return ok();
    } catch (const sqlpipe::Error& e) {
        *out = nullptr;
        return make_error(e);
    } catch (const std::exception& e) {
        *out = nullptr;
        return make_error(1, e.what());
    }
}

sqlpipe_error sqlpipe_peer_new_pg(
    PGconn* conn, sqlpipe_peer_config cfg, sqlpipe_peer** out) {
    try {
        *out = new sqlpipe_peer(conn, to_peer_config(cfg));
        return ok();
    } catch (const sqlpipe::Error& e) {
        *out = nullptr;
        return make_error(e);
    } catch (const std::exception& e) {
        *out = nullptr;
        return make_error(1, e.what());
    }
}

void sqlpipe_peer_free(sqlpipe_peer* p) { delete p; }

sqlpipe_error sqlpipe_peer_start(sqlpipe_peer* p, sqlpipe_buf* out) {
    try {
        auto msgs = p->impl.start();
        *out = to_buf(encode_peer_messages(msgs));
        return ok();
    } catch (const sqlpipe::Error& e) { return make_error(e); }
      catch (const std::exception& e) { return make_error(1, e.what()); }
}

sqlpipe_error sqlpipe_peer_flush(sqlpipe_peer* p, sqlpipe_buf* out) {
    try {
        auto msgs = p->impl.flush();
        *out = to_buf(encode_peer_messages(msgs));
        return ok();
    } catch (const sqlpipe::Error& e) { return make_error(e); }
      catch (const std::exception& e) { return make_error(1, e.what()); }
}

sqlpipe_error sqlpipe_peer_handle_message(
    sqlpipe_peer* p,
    const uint8_t* msg_data, size_t msg_len,
    sqlpipe_buf* out) {
    try {
        auto msg = sqlpipe::deserialize_peer(
            std::span<const uint8_t>(msg_data, msg_len));
        auto phr = p->impl.handle_message(msg);
        *out = to_buf(encode_peer_handle_result(phr));
        return ok();
    } catch (const sqlpipe::Error& e) { return make_error(e); }
      catch (const std::exception& e) { return make_error(1, e.what()); }
}

sqlpipe_error sqlpipe_peer_subscribe(
    sqlpipe_peer* p, const char* sql, uint64_t* out) {
    try {
        *out = p->impl.subscribe(sql);
        return ok();
    } catch (const sqlpipe::Error& e) { return make_error(e); }
      catch (const std::exception& e) { return make_error(1, e.what()); }
}

sqlpipe_error sqlpipe_peer_unsubscribe(sqlpipe_peer* p, uint64_t id) {
    try {
        p->impl.unsubscribe(id);
        return ok();
    } catch (const sqlpipe::Error& e) { return make_error(e); }
      catch (const std::exception& e) { return make_error(1, e.what()); }
}

void sqlpipe_peer_reset(sqlpipe_peer* p) {
    p->impl.reset();
}

uint8_t sqlpipe_peer_state(sqlpipe_peer* p) {
    return static_cast<uint8_t>(p->impl.state());
}

void sqlpipe_peer_owned_tables(
    sqlpipe_peer* p, char*** out_tables, size_t* out_count) {
    set_to_string_array(p->impl.owned_tables(), out_tables, out_count);
}

void sqlpipe_peer_remote_tables(
    sqlpipe_peer* p, char*** out_tables, size_t* out_count) {
    set_to_string_array(p->impl.remote_tables(), out_tables, out_count);
}

sqlpipe_error sqlpipe_query_watch_new(sqlite3* db, sqlpipe_query_watch** out) {
    try { *out = new sqlpipe_query_watch(db); return ok(); }
    catch (const sqlpipe::Error& e) { return make_error(e); }
    catch (const std::exception& e) { return make_error(1, e.what()); }
}
void sqlpipe_query_watch_free(sqlpipe_query_watch* w) { delete w; }
sqlpipe_error sqlpipe_query_watch_subscribe(sqlpipe_query_watch* w, const char* sql, sqlpipe_buf* out) {
    try {
        if (!sqlite3_get_autocommit(w->db))
            throw sqlpipe::Error(sqlpipe::ErrorCode::SqliteError, "subscribe requires a committed database");
        auto id = w->watch.subscribe(sql);
        // Evaluate only the new subscription, without draining changes or
        // notifying existing subscriptions during incomplete replication.
        try {
            auto results = w->watch.notify({});
            for (const auto& result : results) {
                if (result.id == id) {
                    Buf b;
                    encode_query_result(b, result);
                    *out = to_buf(std::move(b));
                    return ok();
                }
            }
            throw sqlpipe::Error(sqlpipe::ErrorCode::SqliteError, "missing initial query result");
        } catch (...) { w->watch.unsubscribe(id); throw; }
    }
    catch (const sqlpipe::Error& e) { return make_error(e); }
    catch (const std::exception& e) { return make_error(1, e.what()); }
}
void sqlpipe_query_watch_unsubscribe(sqlpipe_query_watch* w, uint64_t id) { w->watch.unsubscribe(id); }
sqlpipe_error sqlpipe_query_watch_notify(sqlpipe_query_watch* w, sqlpipe_buf* out) {
    try {
        // A partial transaction is never a published observation. Session
        // changesets compare the original and current rows, so rollback,
        // savepoint rollback and same-value updates produce no dirty rows.
        if (!sqlite3_get_autocommit(w->db)) { *out = {nullptr, 0}; return ok(); }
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
        Buf b;
        put_u32(b, static_cast<uint32_t>(results.size()));
        for (const auto& result : results) encode_query_result(b, result);
        *out = to_buf(std::move(b));
        return ok();
    } catch (const sqlpipe::Error& e) { return make_error(e); }
      catch (const std::exception& e) { return make_error(1, e.what()); }
}

// ── Database utilities ──────────────────────────────────────────

sqlpipe_error sqlpipe_db_query(sqlite3* db, const char* sql, sqlpipe_buf* out) {
    try {
        auto qr = sqlpipe::query(db, sql);
        Buf b;
        encode_query_result(b, qr);
        *out = to_buf(std::move(b));
        return ok();
    } catch (const sqlpipe::Error& e) { return make_error(e); }
      catch (const std::exception& e) { return make_error(1, e.what()); }
}

sqlpipe_error sqlpipe_db_exec(sqlite3* db, const char* sql) {
    char* err = nullptr;
    int rc = sqlite3_exec(db, sql, nullptr, nullptr, &err);
    if (rc != SQLITE_OK) {
        std::string msg = err ? err : "sqlite3_exec failed";
        if (err) sqlite3_free(err);
        return make_error(1, msg.c_str());
    }
    return ok();
}

} // extern "C"
