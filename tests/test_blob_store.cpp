// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0
//
// Design principles: docs/principles.md. Content-addressed blob store
// (docs/design/large-values.md, T164):
//
// - Shared scenario (go/sqlpipe/testdata/blob-store.json) through C++ Database,
//   raw sqlite3* C++ API, and C API (sqlpipe_capi.h).
// - Streaming > 1 MiB blobs (spilling to private staging DB), multi-transaction
//   commits, idempotency, reader-error rollback, open-transaction refusal.
// - Interruption & resume across chunked diff sync and replica restart.
// - Scoped opt-out (Android replica pulls Android blob only, 0 iOS chunks).
// - Object lifetimes (stream outliving connection, connection closed mid-read,
//   multiple interleaved streams, writer outliving connection).
#include <doctest.h>
#include <sqlpipe.h>
#include "../go/sqlpipe/sqlpipe_capi.h"

#include <nlohmann/json.hpp>
#include <sqlite3.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <thread>
#include <unistd.h>
#include <vector>

using namespace sqlpipe;

namespace {

struct TempDir {
    std::filesystem::path path;
    TempDir() {
        auto tmpl = (std::filesystem::temp_directory_path() / "sqlpipe-blob-XXXXXX").string();
        std::vector<char> buf(tmpl.begin(), tmpl.end());
        buf.push_back('\0');
        char* made = mkdtemp(buf.data());
        REQUIRE(made != nullptr);
        path = made;
    }
    ~TempDir() {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
    std::string file(const std::string& name) const { return (path / name).string(); }
};

struct RawDB {
    sqlite3* db = nullptr;
    RawDB() { REQUIRE(sqlite3_open(":memory:", &db) == SQLITE_OK); }
    explicit RawDB(const std::string& p) { REQUIRE(sqlite3_open(p.c_str(), &db) == SQLITE_OK); }
    ~RawDB() { close(); }
    int close() {
        if (!db) return SQLITE_OK;
        int rc = sqlite3_close(db);
        if (rc == SQLITE_OK) db = nullptr;
        return rc;
    }
    void exec(const std::string& sql) {
        char* err = nullptr;
        int rc = sqlite3_exec(db, sql.c_str(), nullptr, nullptr, &err);
        if (rc != SQLITE_OK) {
            std::string msg = err ? err : sqlite3_errmsg(db);
            sqlite3_free(err);
            FAIL("sqlite3_exec failed: " << msg);
        }
    }
    std::int64_t one_i64(const std::string& sql) {
        auto r = query(db, sql);
        REQUIRE(!r.rows.empty());
        return std::get<std::int64_t>(r.rows[0][0]);
    }
};

std::map<std::string, std::vector<std::uint8_t>> load_payloads(const nlohmann::json& j) {
    std::map<std::string, std::vector<std::uint8_t>> out;
    for (auto& [name, spec] : j.at("payloads").items()) {
        std::vector<std::uint8_t> bytes;
        std::string kind = spec.at("kind").get<std::string>();
        if (kind == "text") {
            std::string t = spec.at("text").get<std::string>();
            bytes.assign(t.begin(), t.end());
        } else {
            REQUIRE(kind == "pattern");
            std::size_t len = spec.at("len").get<std::size_t>();
            std::uint64_t mul = spec.at("mul").get<std::uint64_t>();
            std::uint64_t add = spec.at("add").get<std::uint64_t>();
            bytes.resize(len);
            for (std::size_t i = 0; i < len; ++i) {
                bytes[i] = static_cast<std::uint8_t>((i * mul + add) & 0xffu);
            }
        }
        out.emplace(name, std::move(bytes));
    }
    return out;
}

BlobStatus parse_status(const std::string& s) {
    if (s == "absent") return BlobStatus::Absent;
    if (s == "partial") return BlobStatus::Partial;
    if (s == "complete") return BlobStatus::Complete;
    FAIL("unknown status: " << s);
    return BlobStatus::Absent;
}

nlohmann::json load_scenario() {
    std::ifstream in("go/sqlpipe/testdata/blob-store.json");
    REQUIRE(in.good());
    nlohmann::json j;
    in >> j;
    return j;
}

void check_blob_info(const BlobInfo& got, const nlohmann::json& step) {
    CHECK(got.status == parse_status(step.at("status").get<std::string>()));
    CHECK(got.size == step.at("size").get<std::int64_t>());
    CHECK(got.chunks_have == step.at("chunks_have").get<std::int64_t>());
    CHECK(got.chunks_total == step.at("chunks_total").get<std::int64_t>());
    CHECK(got.bytes_have == step.at("bytes_have").get<std::int64_t>());
}

std::vector<std::uint8_t> pattern_bytes(std::size_t len, std::uint64_t seed) {
    std::vector<std::uint8_t> out(len);
    std::uint64_t x = seed ? seed : 0x9e3779b97f4a7c15ULL;
    for (std::size_t i = 0; i < len; ++i) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        out[i] = static_cast<std::uint8_t>(x & 0xffu);
    }
    return out;
}

} // namespace

// ── Shared scenario: C++ API (raw sqlite3* and Database) ──────────────

TEST_CASE("blob store: shared scenario (C++ API)") {
    auto doc = load_scenario();
    auto payloads = load_payloads(doc);
    RawDB db;

    for (const auto& step : doc.at("steps")) {
        std::string op = step.at("do").get<std::string>();
        CAPTURE(op);
        if (op == "init") {
            db.exec(blob_tables_sql());
            db.exec("PRAGMA foreign_keys = ON;");
        } else if (op == "state") {
            check_blob_info(blob_state(db.db, step.at("sha").get<std::string>()), step);
        } else if (op == "open_refused") {
            bool threw = false;
            try {
                auto s = open_blob(db.db, step.at("sha").get<std::string>());
                (void)s;
            } catch (const Error& e) {
                threw = true;
                CHECK(std::string(e.what()).find(step.at("error_contains").get<std::string>()) !=
                      std::string::npos);
            }
            CHECK(threw);
        } else if (op == "put") {
            const auto& data = payloads.at(step.at("payload").get<std::string>());
            CHECK(put_blob(db.db, data) == step.at("sha").get<std::string>());
        } else if (op == "put_stream") {
            const auto& data = payloads.at(step.at("payload").get<std::string>());
            std::size_t chunk_step = step.at("step").get<std::size_t>();
            std::size_t pos = 0;
            auto sha = put_blob(db.db, [&](std::span<std::uint8_t> dst) -> std::size_t {
                if (pos >= data.size()) return 0;
                std::size_t n = std::min({dst.size(), chunk_step, data.size() - pos});
                std::memcpy(dst.data(), data.data() + pos, n);
                pos += n;
                return n;
            });
            CHECK(sha == step.at("sha").get<std::string>());
        } else if (op == "read_verify") {
            const auto& want = payloads.at(step.at("payload").get<std::string>());
            std::size_t read_step = step.at("step").get<std::size_t>();
            auto s = open_blob(db.db, step.at("sha").get<std::string>());
            CHECK(s.size() == static_cast<std::int64_t>(want.size()));
            CHECK(s.sha256() == step.at("sha").get<std::string>());
            std::vector<std::uint8_t> got;
            std::vector<std::uint8_t> buf(read_step);
            for (;;) {
                std::size_t n = s.read(buf);
                if (n == 0) break;
                got.insert(got.end(), buf.data(), buf.data() + n);
            }
            CHECK(got == want);
            s.close();
            s.close();
        } else if (op == "exec") {
            db.exec(step.at("sql").get<std::string>());
        } else if (op == "read_fails") {
            std::size_t read_step = step.at("step").get<std::size_t>();
            auto s = open_blob(db.db, step.at("sha").get<std::string>());
            std::vector<std::uint8_t> buf(read_step);
            bool threw = false;
            try {
                while (s.read(buf) > 0) {}
            } catch (const Error& e) {
                threw = true;
                CHECK(std::string(e.what()).find(step.at("error_contains").get<std::string>()) !=
                      std::string::npos);
            }
            CHECK(threw);
        } else if (op == "open_read_delete_read_fails") {
            auto s = open_blob(db.db, step.at("sha").get<std::string>());
            std::vector<std::uint8_t> first(step.at("first_bytes").get<std::size_t>());
            CHECK(s.read(first) == first.size());
            db.exec(step.at("sql").get<std::string>());
            std::vector<std::uint8_t> buf(kBlobChunkSize);
            bool threw = false;
            try {
                while (s.read(buf) > 0) {}
            } catch (const Error& e) {
                threw = true;
                CHECK(std::string(e.what()).find(step.at("error_contains").get<std::string>()) !=
                      std::string::npos);
            }
            CHECK(threw);
        } else if (op == "gc") {
            std::set<std::string> keep;
            for (const auto& k : step.at("keep")) keep.insert(k.get<std::string>());
            CHECK(garbage_collect(db.db, keep) == step.at("deleted").get<std::size_t>());
        } else if (op == "close_stream_mid_read") {
            auto s = open_blob(db.db, step.at("sha").get<std::string>());
            std::vector<std::uint8_t> first(step.at("first_bytes").get<std::size_t>());
            CHECK(s.read(first) == first.size());
            s.close();
            s.close();
            CHECK_FALSE(s.is_open());
            bool threw = false;
            try {
                (void)s.read(first);
            } catch (const Error& e) {
                threw = true;
                CHECK(e.code() == ErrorCode::InvalidState);
                CHECK(std::string(e.what()).find(step.at("error_contains").get<std::string>()) !=
                      std::string::npos);
            }
            CHECK(threw);
        } else if (op == "close_db_before_read") {
            std::optional<BlobStream> s;
            {
                RawDB temp;
                temp.exec(blob_tables_sql());
                const auto& data = payloads.at(step.at("payload").get<std::string>());
                auto sha = put_blob(temp.db, data);
                REQUIRE(sha == step.at("sha").get<std::string>());
                s = open_blob(temp.db, sha);
                CHECK(temp.close() == SQLITE_OK);  // must NOT return SQLITE_BUSY
            }
            std::vector<std::uint8_t> buf(64);
            bool threw = false;
            try {
                (void)s->read(buf);
            } catch (const Error& e) {
                threw = true;
                CHECK(e.code() == ErrorCode::InvalidState);
                CHECK(std::string(e.what()).find(step.at("error_contains").get<std::string>()) !=
                      std::string::npos);
            }
            CHECK(threw);
            s->close();
        } else if (op == "close_db_mid_read") {
            std::optional<BlobStream> s;
            {
                RawDB temp;
                temp.exec(blob_tables_sql());
                const auto& data = payloads.at(step.at("payload").get<std::string>());
                auto sha = put_blob(temp.db, data);
                REQUIRE(sha == step.at("sha").get<std::string>());
                s = open_blob(temp.db, sha);
                std::vector<std::uint8_t> first(step.at("first_bytes").get<std::size_t>());
                CHECK(s->read(first) == first.size());
                CHECK(temp.close() == SQLITE_OK);  // must NOT return SQLITE_BUSY
            }
            std::vector<std::uint8_t> buf(4096);
            bool threw = false;
            try {
                (void)s->read(buf);
            } catch (const Error& e) {
                threw = true;
                CHECK(e.code() == ErrorCode::InvalidState);
                CHECK(std::string(e.what()).find(step.at("error_contains").get<std::string>()) !=
                      std::string::npos);
            }
            CHECK(threw);
            s->close();
        } else {
            FAIL("unhandled scenario step: " << op);
        }
    }
}

// ── Shared scenario: C API ────────────────────────────────────────────

namespace {

struct CStreamCtx {
    const std::vector<std::uint8_t>* data;
    std::size_t pos;
    std::size_t step;
};

int c_blob_read_cb(void* ctx, uint8_t* dst, size_t max_len, size_t* out_n,
                   char* /*err_buf*/, size_t /*err_buf_len*/) {
    auto* c = static_cast<CStreamCtx*>(ctx);
    if (c->pos >= c->data->size()) {
        *out_n = 0;
        return 0;
    }
    size_t n = std::min({max_len, c->step, c->data->size() - c->pos});
    std::memcpy(dst, c->data->data() + c->pos, n);
    c->pos += n;
    *out_n = n;
    return 0;
}

std::string take_c_buf(sqlpipe_buf buf) {
    std::string s;
    if (buf.data && buf.len > 0) {
        s.assign(reinterpret_cast<const char*>(buf.data), buf.len);
    }
    sqlpipe_free_buf(buf);
    return s;
}

std::string take_c_err(sqlpipe_error err) {
    std::string s = err.msg ? err.msg : "";
    sqlpipe_free_error(err);
    return s;
}

} // namespace

TEST_CASE("blob store: shared scenario (C API)") {
    auto doc = load_scenario();
    auto payloads = load_payloads(doc);
    RawDB db;

    for (const auto& step : doc.at("steps")) {
        std::string op = step.at("do").get<std::string>();
        CAPTURE(op);
        if (op == "init") {
            sqlpipe_buf b{};
            auto err = sqlpipe_blob_tables_sql(&b);
            REQUIRE(err.code == 0);
            db.exec(take_c_buf(b));
            db.exec("PRAGMA foreign_keys = ON;");
        } else if (op == "state") {
            sqlpipe_blob_info info{};
            auto sha = step.at("sha").get<std::string>();
            auto err = sqlpipe_blob_state(db.db, sha.c_str(), &info);
            REQUIRE(err.code == 0);
            CHECK(static_cast<BlobStatus>(info.status) ==
                  parse_status(step.at("status").get<std::string>()));
            CHECK(info.size == step.at("size").get<std::int64_t>());
            CHECK(info.chunks_have == step.at("chunks_have").get<std::int64_t>());
            CHECK(info.chunks_total == step.at("chunks_total").get<std::int64_t>());
            CHECK(info.bytes_have == step.at("bytes_have").get<std::int64_t>());
        } else if (op == "open_refused") {
            sqlpipe_blob_reader* r = nullptr;
            auto sha = step.at("sha").get<std::string>();
            auto err = sqlpipe_open_blob(db.db, sha.c_str(), &r);
            CHECK(err.code != 0);
            CHECK(r == nullptr);
            CHECK(take_c_err(err).find(step.at("error_contains").get<std::string>()) !=
                  std::string::npos);
        } else if (op == "put") {
            const auto& data = payloads.at(step.at("payload").get<std::string>());
            sqlpipe_buf out{};
            auto err = sqlpipe_put_blob(db.db, data.empty() ? nullptr : data.data(),
                                        data.size(), &out);
            REQUIRE(err.code == 0);
            CHECK(take_c_buf(out) == step.at("sha").get<std::string>());
        } else if (op == "put_stream") {
            const auto& data = payloads.at(step.at("payload").get<std::string>());
            CStreamCtx ctx{&data, 0, step.at("step").get<std::size_t>()};
            sqlpipe_buf out{};
            auto err = sqlpipe_put_blob_stream(db.db, &c_blob_read_cb, &ctx, &out);
            REQUIRE(err.code == 0);
            CHECK(take_c_buf(out) == step.at("sha").get<std::string>());
        } else if (op == "read_verify") {
            const auto& want = payloads.at(step.at("payload").get<std::string>());
            auto sha = step.at("sha").get<std::string>();
            sqlpipe_blob_reader* r = nullptr;
            REQUIRE(sqlpipe_open_blob(db.db, sha.c_str(), &r).code == 0);
            CHECK(sqlpipe_blob_reader_size(r) == static_cast<int64_t>(want.size()));
            sqlpipe_buf sha_buf{};
            REQUIRE(sqlpipe_blob_reader_sha256(r, &sha_buf).code == 0);
            CHECK(take_c_buf(sha_buf) == sha);
            std::vector<std::uint8_t> got;
            std::vector<std::uint8_t> buf(step.at("step").get<std::size_t>());
            for (;;) {
                size_t n = 0;
                auto err = sqlpipe_blob_reader_read(r, buf.data(), buf.size(), &n);
                REQUIRE(err.code == 0);
                if (n == 0) break;
                got.insert(got.end(), buf.data(), buf.data() + n);
            }
            CHECK(got == want);
            sqlpipe_blob_reader_close(r);
            sqlpipe_blob_reader_free(r);
        } else if (op == "exec") {
            db.exec(step.at("sql").get<std::string>());
        } else if (op == "read_fails") {
            auto sha = step.at("sha").get<std::string>();
            sqlpipe_blob_reader* r = nullptr;
            REQUIRE(sqlpipe_open_blob(db.db, sha.c_str(), &r).code == 0);
            std::vector<std::uint8_t> buf(step.at("step").get<std::size_t>());
            bool failed = false;
            for (;;) {
                size_t n = 0;
                auto err = sqlpipe_blob_reader_read(r, buf.data(), buf.size(), &n);
                if (err.code != 0) {
                    failed = true;
                    CHECK(take_c_err(err).find(step.at("error_contains").get<std::string>()) !=
                          std::string::npos);
                    break;
                }
                if (n == 0) break;
            }
            CHECK(failed);
            sqlpipe_blob_reader_free(r);
        } else if (op == "open_read_delete_read_fails") {
            auto sha = step.at("sha").get<std::string>();
            sqlpipe_blob_reader* r = nullptr;
            REQUIRE(sqlpipe_open_blob(db.db, sha.c_str(), &r).code == 0);
            std::vector<std::uint8_t> first(step.at("first_bytes").get<std::size_t>());
            size_t n = 0;
            REQUIRE(sqlpipe_blob_reader_read(r, first.data(), first.size(), &n).code == 0);
            CHECK(n == first.size());
            db.exec(step.at("sql").get<std::string>());
            std::vector<std::uint8_t> buf(kBlobChunkSize);
            bool failed = false;
            for (;;) {
                auto err = sqlpipe_blob_reader_read(r, buf.data(), buf.size(), &n);
                if (err.code != 0) {
                    failed = true;
                    CHECK(take_c_err(err).find(step.at("error_contains").get<std::string>()) !=
                          std::string::npos);
                    break;
                }
                if (n == 0) break;
            }
            CHECK(failed);
            sqlpipe_blob_reader_free(r);
        } else if (op == "gc") {
            std::vector<std::string> keep;
            std::vector<const char*> ptrs;
            for (const auto& k : step.at("keep")) keep.push_back(k.get<std::string>());
            for (const auto& k : keep) ptrs.push_back(k.c_str());
            uint64_t deleted = 0;
            auto err = sqlpipe_garbage_collect(
                db.db, ptrs.empty() ? nullptr : ptrs.data(), ptrs.size(), &deleted);
            REQUIRE(err.code == 0);
            CHECK(deleted == step.at("deleted").get<std::uint64_t>());
        } else if (op == "close_stream_mid_read") {
            auto sha = step.at("sha").get<std::string>();
            sqlpipe_blob_reader* r = nullptr;
            REQUIRE(sqlpipe_open_blob(db.db, sha.c_str(), &r).code == 0);
            std::vector<std::uint8_t> first(step.at("first_bytes").get<std::size_t>());
            size_t n = 0;
            REQUIRE(sqlpipe_blob_reader_read(r, first.data(), first.size(), &n).code == 0);
            sqlpipe_blob_reader_close(r);
            sqlpipe_blob_reader_close(r);
            auto err = sqlpipe_blob_reader_read(r, first.data(), first.size(), &n);
            CHECK(err.code == static_cast<int>(ErrorCode::InvalidState));
            CHECK(take_c_err(err).find(step.at("error_contains").get<std::string>()) !=
                  std::string::npos);
            sqlpipe_blob_reader_free(r);
        } else if (op == "close_db_before_read") {
            sqlpipe_blob_reader* r = nullptr;
            {
                RawDB temp;
                temp.exec(blob_tables_sql());
                const auto& data = payloads.at(step.at("payload").get<std::string>());
                sqlpipe_buf sha_buf{};
                REQUIRE(sqlpipe_put_blob(temp.db, data.data(), data.size(), &sha_buf).code == 0);
                auto sha = take_c_buf(sha_buf);
                REQUIRE(sqlpipe_open_blob(temp.db, sha.c_str(), &r).code == 0);
                CHECK(temp.close() == SQLITE_OK);
            }
            std::vector<std::uint8_t> buf(64);
            size_t n = 0;
            auto err = sqlpipe_blob_reader_read(r, buf.data(), buf.size(), &n);
            CHECK(err.code == static_cast<int>(ErrorCode::InvalidState));
            CHECK(take_c_err(err).find(step.at("error_contains").get<std::string>()) !=
                  std::string::npos);
            sqlpipe_blob_reader_free(r);
        } else if (op == "close_db_mid_read") {
            sqlpipe_blob_reader* r = nullptr;
            {
                RawDB temp;
                temp.exec(blob_tables_sql());
                const auto& data = payloads.at(step.at("payload").get<std::string>());
                sqlpipe_buf sha_buf{};
                REQUIRE(sqlpipe_put_blob(temp.db, data.data(), data.size(), &sha_buf).code == 0);
                auto sha = take_c_buf(sha_buf);
                REQUIRE(sqlpipe_open_blob(temp.db, sha.c_str(), &r).code == 0);
                std::vector<std::uint8_t> first(step.at("first_bytes").get<std::size_t>());
                size_t n = 0;
                REQUIRE(sqlpipe_blob_reader_read(r, first.data(), first.size(), &n).code == 0);
                CHECK(n == first.size());
                CHECK(temp.close() == SQLITE_OK);
            }
            std::vector<std::uint8_t> buf(4096);
            size_t n = 0;
            auto err = sqlpipe_blob_reader_read(r, buf.data(), buf.size(), &n);
            CHECK(err.code == static_cast<int>(ErrorCode::InvalidState));
            CHECK(take_c_err(err).find(step.at("error_contains").get<std::string>()) !=
                  std::string::npos);
            sqlpipe_blob_reader_free(r);
        } else {
            FAIL("unhandled scenario step: " << op);
        }
    }
}

// ── Streaming > 1 MiB (staging spill), Database reopen, transactions ──

TEST_CASE("blob store: streaming >1 MiB spills cleanly, Database reopen and subscriptions work") {
    TempDir dir;
    std::string db_path = dir.file("blobs.db");
    // Database(path, blob_tables_sql()) migrates cleanly and reopens cleanly.
    {
        Database db(db_path, blob_tables_sql());
        int notify_count = 0;
        auto sub = db.subscribe("SELECT count(*) FROM sqlpipe_blob",
                                [&](const QueryResult&) { ++notify_count; });
        CHECK(notify_count == 1);

        // 2.5 MiB blob exercises > kBlobTxnBytes staging spill and 3 transactions.
        auto data = pattern_bytes(2'600'000, 42);
        std::size_t pos = 0;
        auto sha = db.put_blob([&](std::span<std::uint8_t> dst) -> std::size_t {
            if (pos >= data.size()) return 0;
            std::size_t n = std::min({dst.size(), std::size_t{25000}, data.size() - pos});
            std::memcpy(dst.data(), data.data() + pos, n);
            pos += n;
            return n;
        });
        CHECK(sha.size() == 64);
        CHECK(notify_count == 2);

        auto info = db.blob_state(sha);
        CHECK(info.status == BlobStatus::Complete);
        CHECK(info.size == 2'600'000);
        CHECK(info.chunks_total == 40);
        CHECK(info.chunks_have == 40);
        CHECK(info.bytes_have == 2'600'000);

        // Second put is a no-op and does not fire subscriptions.
        CHECK(db.put_blob(data) == sha);
        CHECK(notify_count == 2);

        auto stream = db.open_blob(sha);
        CHECK(stream.read_all() == data);
    }

    // Reopen with the same DDL: sqlift plan must be empty and blob intact.
    {
        Database db(db_path, blob_tables_sql());
        auto r = db.query("SELECT sha256 FROM sqlpipe_blob");
        REQUIRE(r.rows.size() == 1);
        auto sha = std::get<std::string>(r.rows[0][0]);
        CHECK(db.blob_state(sha).status == BlobStatus::Complete);
        CHECK(db.open_blob(sha).read_all() == pattern_bytes(2'600'000, 42));
        CHECK(db.garbage_collect({}) == 1);
        CHECK(db.blob_state(sha).status == BlobStatus::Absent);
    }
}

TEST_CASE("blob store: reader error writes nothing and open transaction is refused") {
    RawDB db;
    db.exec(blob_tables_sql());

    // Reader failing after 1.5 MiB (after staging spill) must leave 0 rows in db.
    std::size_t sent = 0;
    CHECK_THROWS_AS(put_blob(db.db, [&](std::span<std::uint8_t> dst) -> std::size_t {
        if (sent >= 1'500'000) throw std::runtime_error("disk read error");
        std::fill(dst.begin(), dst.end(), std::uint8_t{0xAB});
        sent += dst.size();
        return dst.size();
    }), std::runtime_error);
    CHECK(db.one_i64("SELECT count(*) FROM sqlpipe_blob") == 0);
    CHECK(db.one_i64("SELECT count(*) FROM sqlpipe_blob_chunk") == 0);

    // Inside an open transaction, put_blob and garbage_collect refuse with InvalidState.
    db.exec("BEGIN");
    auto sample = pattern_bytes(1024, 7);
    bool put_refused = false;
    try {
        (void)put_blob(db.db, sample);
    } catch (const Error& e) {
        put_refused = (e.code() == ErrorCode::InvalidState);
    }
    CHECK(put_refused);

    bool gc_refused = false;
    try {
        (void)garbage_collect(db.db, {});
    } catch (const Error& e) {
        gc_refused = (e.code() == ErrorCode::InvalidState);
    }
    CHECK(gc_refused);
    db.exec("ROLLBACK");
}

// ── Lifetimes: Database destruction, multiple interleaved streams, BlobWriter ──

TEST_CASE("blob store: object lifetimes across Database close and interleaved streams") {
    auto data_a = pattern_bytes(200'000, 1);
    auto data_b = pattern_bytes(200'000, 2);
    std::optional<BlobStream> s_a;
    std::optional<BlobStream> s_b;
    std::optional<BlobWriter> w;
    {
        Database db(":memory:", blob_tables_sql());
        auto sha_a = db.put_blob(data_a);
        auto sha_b = db.put_blob(data_b);

        s_a = db.open_blob(sha_a);
        s_b = db.open_blob(sha_b);
        w.emplace(db.handle());
        w->write(std::span<const std::uint8_t>(data_a.data(), 1024));

        // Interleave reads from both streams on the same connection.
        std::vector<std::uint8_t> ba(50000), bb(50000);
        CHECK(s_a->read(ba) == 50000);
        CHECK(s_b->read(bb) == 50000);
        CHECK(std::equal(ba.begin(), ba.end(), data_a.begin()));
        CHECK(std::equal(bb.begin(), bb.end(), data_b.begin()));
        // Database goes out of scope and closes sqlite3* while s_a, s_b, w remain alive.
    }
    std::vector<std::uint8_t> buf(4096);
    CHECK_THROWS_AS(s_a->read(buf), Error);
    CHECK_THROWS_AS(s_b->read(buf), Error);
    CHECK_THROWS_AS(w->finish(), Error);
    s_a->close();
    s_b->close();
    // Streams and writer destroy cleanly after DB close (verified by ASan/UBSan).
}

// ── Interruption, pad restart, resume from state, GC replication, auto-flush ──

TEST_CASE("blob store: interrupted chunked diff resumes after replica restart and verifies") {
    TempDir dir;
    RawDB master_db(dir.file("master.db"));
    std::string rep_path = dir.file("replica.db");

    master_db.exec(blob_tables_sql());
    master_db.exec("PRAGMA foreign_keys = ON;");

    auto payload = pattern_bytes(2'500'000, 99);  // 39 chunks (64 KiB each)
    auto sha = put_blob(master_db.db, payload);
    REQUIRE(blob_state(master_db.db, sha).chunks_total == 39);

    MasterConfig mcfg;
    mcfg.seq_key = "blobs";
    mcfg.table_filter = std::set<std::string>{"sqlpipe_blob", "sqlpipe_blob_chunk"};
    mcfg.diff_chunk_bytes = 512 * 1024;  // ~8 chunks per diff round
    Master master(master_db.db, mcfg);

    // First session: replica takes 2 partial diff rounds, then "crashes/restarts".
    std::int64_t chunks_before_restart = 0;
    {
        RawDB rep_db(rep_path);
        rep_db.exec(blob_tables_sql());
        rep_db.exec("PRAGMA foreign_keys = ON;");
        ReplicaConfig rcfg;
        rcfg.seq_key = "blobs";
        rcfg.table_filter = std::set<std::string>{"sqlpipe_blob", "sqlpipe_blob_chunk"};
        Replica replica(rep_db.db, rcfg);

        int partial_rounds = 0;
        auto to_master = replica.converge();
        while (!to_master.empty() && partial_rounds < 2) {
            std::vector<OutMessage> next;
            for (const auto& out : to_master) {
                auto wire_in = deserialize(serialize(out.msg));
                for (const auto& reply : master.handle_message(wire_in)) {
                    auto wire_out = deserialize(serialize(reply.msg));
                    if (const auto* dr = std::get_if<DiffReadyMsg>(&wire_out)) {
                        if (dr->partial) ++partial_rounds;
                    }
                    auto hr = replica.handle_message(wire_out);
                    next.insert(next.end(), hr.messages.begin(), hr.messages.end());
                    if (partial_rounds >= 2) break;
                }
                if (partial_rounds >= 2) break;
            }
            to_master = std::move(next);
        }
        CHECK(partial_rounds == 2);
        CHECK(replica.state() != Replica::State::Live);

        auto mid = blob_state(rep_db.db, sha);
        CHECK(mid.status == BlobStatus::Partial);
        CHECK(mid.chunks_have > 0);
        CHECK(mid.chunks_have < mid.chunks_total);
        chunks_before_restart = mid.chunks_have;
        CHECK_THROWS_AS(open_blob(rep_db.db, sha), Error);
    }

    // Pad restarts on the same SQLite file: state is still Partial, then converges to Complete.
    {
        RawDB rep_db(rep_path);
        rep_db.exec("PRAGMA foreign_keys = ON;");
        auto after_restart = blob_state(rep_db.db, sha);
        CHECK(after_restart.status == BlobStatus::Partial);
        CHECK(after_restart.chunks_have == chunks_before_restart);
        CHECK_THROWS_AS(open_blob(rep_db.db, sha), Error);

        ReplicaConfig rcfg;
        rcfg.seq_key = "blobs";
        rcfg.table_filter = std::set<std::string>{"sqlpipe_blob", "sqlpipe_blob_chunk"};
        Replica replica(rep_db.db, rcfg);

        std::size_t resume_wire_bytes = 0;
        auto to_master = replica.converge();
        while (!to_master.empty()) {
            std::vector<OutMessage> next;
            for (const auto& out : to_master) {
                auto raw_out = serialize(out.msg);
                for (const auto& reply : master.handle_message(deserialize(raw_out))) {
                    auto raw_rep = serialize(reply.msg);
                    resume_wire_bytes += raw_rep.size();
                    auto hr = replica.handle_message(deserialize(raw_rep));
                    next.insert(next.end(), hr.messages.begin(), hr.messages.end());
                }
            }
            to_master = std::move(next);
        }
        CHECK(replica.state() == Replica::State::Live);
        // Only what the replica lacked was sent again, give or take one round.
        CHECK(resume_wire_bytes < payload.size() + 128 * 1024 -
              static_cast<std::size_t>(chunks_before_restart) * kBlobChunkSize);

        auto done = blob_state(rep_db.db, sha);
        CHECK(done.status == BlobStatus::Complete);
        CHECK(done.chunks_have == 39);
        CHECK(open_blob(rep_db.db, sha).read_all() == payload);

        // GarbageCollect on master replicates deletion to replica with foreign keys ON.
        CHECK(garbage_collect(master_db.db, {}) == 1);
        for (const auto& out : master.flush()) {
            auto hr = replica.handle_message(deserialize(serialize(out.msg)));
            for (const auto& reply : hr.messages) {
                CHECK_FALSE(std::holds_alternative<ErrorMsg>(reply.msg));
            }
        }
        CHECK(blob_state(rep_db.db, sha).status == BlobStatus::Absent);
        CHECK(rep_db.one_i64("SELECT count(*) FROM sqlpipe_blob_chunk") == 0);
    }
}

// ── Scoped opt-out: Android replica pulls only Android blob, 0 iOS chunks ──

TEST_CASE("blob store: scoped opt-out delivers only the wanted blob") {
    RawDB master_db, android_db;
    std::string schema = blob_tables_sql() +
        "CREATE TABLE published_build ("
        "  id INTEGER PRIMARY KEY,"
        "  platform TEXT NOT NULL UNIQUE,"
        "  blob_id INTEGER NOT NULL REFERENCES sqlpipe_blob(id),"
        "  sha256 TEXT NOT NULL"
        ");";
    master_db.exec(schema);
    master_db.exec("PRAGMA foreign_keys = ON;");
    android_db.exec(schema);
    android_db.exec("PRAGMA foreign_keys = ON;");

    auto android_apk = pattern_bytes(300'000, 101);
    auto ios_bundle  = pattern_bytes(400'000, 202);
    auto android_sha = put_blob(master_db.db, android_apk);
    auto ios_sha     = put_blob(master_db.db, ios_bundle);

    master_db.exec("INSERT INTO published_build VALUES (1, 'android', "
                   "(SELECT id FROM sqlpipe_blob WHERE sha256 = '" + android_sha + "'), '" +
                   android_sha + "')");
    master_db.exec("INSERT INTO published_build VALUES (2, 'ios', "
                   "(SELECT id FROM sqlpipe_blob WHERE sha256 = '" + ios_sha + "'), '" +
                   ios_sha + "')");

    Master master(master_db.db);
    MasterView view(master);
    Replica replica(android_db.db);

    // Scope: sqlpipe_blob where sha256 = android_sha; sqlpipe_blob_chunk follows sqlpipe_blob.
    Scope scope;
    scope.tables.push_back(TableScope{
        .table = "published_build",
        .any_of = {ScopeClause{.terms = {ScopeTerm{"platform", ScopeOp::Eq, {std::string("android")}}}}},
    });
    scope.tables.push_back(TableScope{
        .table = "sqlpipe_blob",
        .any_of = {ScopeClause{.terms = {ScopeTerm{"sha256", ScopeOp::Eq, {android_sha}}}}},
    });
    scope.tables.push_back(TableScope{
        .table = "sqlpipe_blob_chunk",
        .any_of = {ScopeClause{.follows = {ScopeFollow{"blob", "sqlpipe_blob"}}}},
    });
    replica.set_scope(scope);

    std::size_t wire_bytes = 0;
    auto to_master = replica.converge();
    while (!to_master.empty()) {
        std::vector<OutMessage> next;
        for (const auto& out : to_master) {
            for (const auto& reply : view.handle_message(deserialize(serialize(out.msg)))) {
                auto raw = serialize(reply.msg);
                wire_bytes += raw.size();
                auto hr = replica.handle_message(deserialize(raw));
                next.insert(next.end(), hr.messages.begin(), hr.messages.end());
            }
        }
        to_master = std::move(next);
    }

    CHECK(replica.state() == Replica::State::Live);
    CHECK(blob_state(android_db.db, android_sha).status == BlobStatus::Complete);
    CHECK(open_blob(android_db.db, android_sha).read_all() == android_apk);
    CHECK(blob_state(android_db.db, ios_sha).status == BlobStatus::Absent);
    CHECK(android_db.one_i64("SELECT count(*) FROM sqlpipe_blob") == 1);
    CHECK(android_db.one_i64("SELECT count(*) FROM sqlpipe_blob_chunk") == 5);
    // Wire never carried the 400 KB iOS bundle.
    CHECK(wire_bytes < android_apk.size() + 64 * 1024);
}

// ── Auto-flushing Master delivers incremental 1 MiB batches during put_blob ──

TEST_CASE("blob store: auto-flush master delivers bounded batches per put_blob commit") {
    RawDB master_db, replica_db;
    master_db.exec(blob_tables_sql());
    master_db.exec("PRAGMA foreign_keys = ON;");
    replica_db.exec(blob_tables_sql());
    replica_db.exec("PRAGMA foreign_keys = ON;");

    Replica replica(replica_db.db);
    int flush_batches = 0;
    MasterConfig mcfg;
    mcfg.on_flush = [&](const std::vector<OutMessage>& msgs) {
        if (!msgs.empty()) ++flush_batches;
        for (const auto& m : msgs) {
            (void)replica.handle_message(deserialize(serialize(m.msg)));
        }
    };
    Master master(master_db.db, mcfg);
    sync_handshake(master, replica);
    REQUIRE(replica.state() == Replica::State::Live);

    auto data = pattern_bytes(2'500'000, 77);  // 39 chunks -> 3 transactions (16+16+7)
    auto sha = put_blob(master_db.db, data);
    CHECK(flush_batches == 3);
    CHECK(blob_state(replica_db.db, sha).status == BlobStatus::Complete);
    CHECK(open_blob(replica_db.db, sha).read_all() == data);
}

// ── Failure and repair: a put that returns has stored the value ───────

namespace {

MasterConfig master_config(std::size_t diff_chunk_bytes) {
    auto cfg = blob_master_config();
    cfg.diff_chunk_bytes = diff_chunk_bytes;
    return cfg;
}

// Runs a converge to its end; returns the bytes the master sent.
std::size_t converge_fully(Master& master, Replica& replica) {
    std::size_t bytes = 0;
    auto to_master = replica.converge();
    while (!to_master.empty()) {
        std::vector<OutMessage> next;
        for (const auto& out : to_master) {
            for (const auto& reply : master.handle_message(deserialize(serialize(out.msg)))) {
                auto raw = serialize(reply.msg);
                bytes += raw.size();
                auto hr = replica.handle_message(deserialize(raw));
                next.insert(next.end(), hr.messages.begin(), hr.messages.end());
            }
        }
        to_master = std::move(next);
    }
    return bytes;
}

} // namespace

TEST_CASE("blob store: putting a value again repairs whatever is wrong with the stored one") {
    RawDB db;
    db.exec(blob_tables_sql());
    auto data = pattern_bytes(200'000, 5);  // 4 chunks
    auto sha = put_blob(db.db, data);
    auto damage = [&](const std::string& sql) {
        CAPTURE(sql);
        db.exec(sql);
        CHECK(put_blob(db.db, data) == sha);
        CHECK(blob_state(db.db, sha).status == BlobStatus::Complete);
        bool same = false;
        try {
            same = open_blob(db.db, sha).read_all() == data;
        } catch (const Error& e) {
            MESSAGE(e.what());
        }
        CHECK(same);
    };
    // Bytes changed, length kept: blob_state cannot see it, open_blob does.
    damage("UPDATE sqlpipe_blob_chunk SET data = zeroblob(length(data)) WHERE idx = 2");
    damage("UPDATE sqlpipe_blob_chunk SET data = X'00' WHERE idx = 1");
    damage("DELETE FROM sqlpipe_blob_chunk WHERE idx = 3");
    // A chunk the value has not got.
    damage("INSERT INTO sqlpipe_blob_chunk (blob, idx, data) "
           "SELECT id, 9, X'0102' FROM sqlpipe_blob");
    // A wrong description of the value.
    damage("UPDATE sqlpipe_blob SET size = 7, chunks = 1");

    // Nothing wrong: nothing written.
    auto before = sqlite3_total_changes64(db.db);
    CHECK(put_blob(db.db, data) == sha);
    CHECK(sqlite3_total_changes64(db.db) == before);
}

TEST_CASE("blob store: a garbage collection in the middle of a put costs the put nothing") {
    RawDB db;
    db.exec(blob_tables_sql());
    auto data = pattern_bytes(2'500'000, 6);  // three transactions
    int flushes = 0;
    MasterConfig cfg = master_config(1 << 20);
    // on_flush runs between the put's transactions, where another thread's
    // or another connection's collection would land.
    cfg.on_flush = [&](const std::vector<OutMessage>&) {
        if (++flushes == 1) CHECK(garbage_collect(db.db, {}) == 1);
    };
    Master master(db.db, cfg);
    auto sha = put_blob(db.db, data);
    CHECK(blob_state(db.db, sha).status == BlobStatus::Complete);
    CHECK(db.one_i64("SELECT count(*) FROM sqlpipe_blob_chunk "
                     "WHERE blob NOT IN (SELECT id FROM sqlpipe_blob)") == 0);
    REQUIRE(blob_state(db.db, sha).status == BlobStatus::Complete);
    CHECK(open_blob(db.db, sha).read_all() == data);
}

TEST_CASE("blob store: a delivery that fails does not leave the value half stored") {
    RawDB db;
    db.exec(blob_tables_sql());
    auto data = pattern_bytes(2'500'000, 7);
    int flushes = 0;
    MasterConfig cfg = master_config(1 << 20);
    cfg.on_flush = [&](const std::vector<OutMessage>&) {
        if (++flushes == 1) throw std::runtime_error("link is down");
    };
    Master master(db.db, cfg);
    CHECK_THROWS_WITH(put_blob(db.db, data), "link is down");
    auto r = query(db.db, "SELECT sha256 FROM sqlpipe_blob");
    REQUIRE(r.rows.size() == 1);
    CHECK(blob_state(db.db, std::get<std::string>(r.rows[0][0])).status ==
          BlobStatus::Complete);
}

TEST_CASE("blob store: a Database tells its subscribers of a put whatever its Masters' on_flush does") {
    Database db(":memory:", blob_tables_sql() +
                "CREATE TABLE log (id INTEGER PRIMARY KEY, n INTEGER);");
    std::int64_t seen = -1;
    auto sub = db.subscribe("SELECT count(*) FROM sqlpipe_blob_chunk",
                            [&](const QueryResult& r) {
                                seen = std::get<std::int64_t>(r.rows.at(0).at(0));
                            });
    MasterConfig cfg = master_config(1 << 20);
    cfg.on_flush = [&](const std::vector<OutMessage>&) {
        db.exec("INSERT INTO log (n) VALUES (1)");
    };
    Master master(db.handle(), cfg);
    db.put_blob(pattern_bytes(2'500'000, 8));
    CHECK(seen == 39);
    CHECK(db.garbage_collect({}) == 1);
    CHECK(seen == 0);
}

TEST_CASE("blob store: a replica that slept through a collection and new puts converges") {
    // Ids that followed the order of insertion would be handed to other
    // values here, and a diff in rounds would meet the old holder of a
    // UNIQUE (blob, idx) or sha256 it has not reached yet.
    RawDB master_db, replica_db;
    for (auto* d : {&master_db, &replica_db}) {
        d->exec(blob_tables_sql());
        d->exec("PRAGMA foreign_keys = ON;");
    }
    Master master(master_db.db, master_config(128 * 1024));
    std::vector<std::vector<std::uint8_t>> values;
    for (std::uint64_t i = 0; i < 6; ++i) {
        values.push_back(pattern_bytes(300'000 + 70'000 * i, 20 + i));
    }
    std::vector<std::string> shas;
    for (const auto& v : values) shas.push_back(put_blob(master_db.db, v));
    {
        Replica replica(replica_db.db, blob_replica_config());
        converge_fully(master, replica);
        REQUIRE(replica.state() == Replica::State::Live);
    }
    CHECK(garbage_collect(master_db.db, {}) == values.size());
    (void)master.flush();
    for (std::size_t i = values.size(); i-- > 0;) put_blob(master_db.db, values[i]);
    (void)master.flush();

    Replica replica(replica_db.db, blob_replica_config());
    auto bytes = converge_fully(master, replica);
    CHECK(replica.state() == Replica::State::Live);
    for (std::size_t i = 0; i < values.size(); ++i) {
        REQUIRE(blob_state(replica_db.db, shas[i]).status == BlobStatus::Complete);
        CHECK(open_blob(replica_db.db, shas[i]).read_all() == values[i]);
    }
    // The same values, put again, are the same rows: nothing to send.
    CHECK(bytes < 64 * 1024);
}

TEST_CASE("blob store: bytes damaged on a replica are found by open_blob and repaired by converging") {
    RawDB master_db, replica_db;
    master_db.exec(blob_tables_sql());
    replica_db.exec(blob_tables_sql());
    auto data = pattern_bytes(1'000'000, 31);
    auto sha = put_blob(master_db.db, data);
    Master master(master_db.db, master_config(1 << 20));
    Replica replica(replica_db.db, blob_replica_config());
    converge_fully(master, replica);
    REQUIRE(open_blob(replica_db.db, sha).read_all() == data);

    replica_db.exec("UPDATE sqlpipe_blob_chunk SET data = zeroblob(length(data)) WHERE idx = 9");
    CHECK_THROWS_AS(open_blob(replica_db.db, sha).read_all(), Error);
    auto bytes = converge_fully(master, replica);
    CHECK(open_blob(replica_db.db, sha).read_all() == data);
    CHECK(bytes < 256 * 1024);  // the chunk, not the value
}

TEST_CASE("blob store: garbage_collect refuses a keep entry that names no value") {
    RawDB db;
    db.exec(blob_tables_sql());
    auto sha = put_blob(db.db, pattern_bytes(1000, 9));
    std::string upper = sha;
    for (auto& c : upper) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    for (const auto& bad : {upper, std::string{}, sha.substr(1), sha + "0"}) {
        CAPTURE(bad);
        CHECK_THROWS_AS(garbage_collect(db.db, {bad}), Error);
        CHECK(blob_state(db.db, sha).status == BlobStatus::Complete);
    }
    const char* null_entry[] = {nullptr};
    uint64_t deleted = 0;
    auto err = sqlpipe_garbage_collect(db.db, null_entry, 1, &deleted);
    CHECK(err.code != 0);
    sqlpipe_free_error(err);
    CHECK(blob_state(db.db, sha).status == BlobStatus::Complete);
}

TEST_CASE("blob store: a finish that another connection blocked can be called again") {
    TempDir dir;
    RawDB db(dir.file("a.db"));
    db.exec(blob_tables_sql());
    RawDB other(dir.file("a.db"));
    auto data = pattern_bytes(1'500'000, 10);  // past the staging spill
    BlobWriter w(db.db);
    w.write(data);
    other.exec("BEGIN IMMEDIATE");
    CHECK_THROWS_AS(w.finish(), Error);
    other.exec("ROLLBACK");
    auto sha = w.finish();
    CHECK(open_blob(db.db, sha).read_all() == data);
    CHECK_THROWS_AS(w.finish(), Error);
}

TEST_CASE("blob store: a write refused after a failed finish ends the writer") {
    TempDir dir;
    RawDB db(dir.file("a.db"));
    db.exec(blob_tables_sql());
    RawDB other(dir.file("a.db"));
    auto data = pattern_bytes(1000, 10);
    BlobWriter w(db.db);
    w.write(data);
    other.exec("BEGIN IMMEDIATE");
    CHECK_THROWS_AS(w.finish(), Error);
    CHECK_THROWS_AS(w.write(data), Error);  // sealed: its hash is taken
    other.exec("ROLLBACK");
    // The caller meant to store more than was sealed.
    CHECK_THROWS_AS(w.finish(), Error);
}

TEST_CASE("blob store: a connection closed by another thread mid-read ends the read with an error") {
    auto data = pattern_bytes(3'000'000, 11);
    const std::size_t chunks = (data.size() + kBlobChunkSize - 1) / kBlobChunkSize;
    for (int round = 0; round < 20; ++round) {
        auto db = std::make_unique<RawDB>();
        db->exec(blob_tables_sql());
        auto sha = put_blob(db->db, data);
        std::atomic<bool> started{false};
        std::atomic<bool> closed{false};
        std::atomic<bool> refused{false};
        std::thread reader([&, stream = open_blob(db->db, sha)]() mutable {
            std::vector<std::uint8_t> buf(kBlobChunkSize);
            started = true;
            try {
                // The close races with these reads, and the last chunk is
                // not asked for until it is done: the stream cannot win.
                for (std::size_t i = 1; i < chunks; ++i) (void)stream.read(buf);
                while (!closed) std::this_thread::yield();
                (void)stream.read(buf);
            } catch (const Error& e) {
                refused = e.code() == ErrorCode::InvalidState;
            }
        });
        while (!started) std::this_thread::yield();
        // SQLITE_BUSY is right while a chunk's statement runs: ask again.
        while (db->close() != SQLITE_OK) std::this_thread::yield();
        closed = true;
        reader.join();
        CHECK(refused);
    }
}

TEST_CASE("blob store: an empty chunk before the last is an error, not an early end") {
    RawDB db;
    db.exec(blob_tables_sql());
    auto data = pattern_bytes(70'000, 5);
    auto sha = put_blob(db.db, data);
    // Every byte is there and hashes right, with nothing between them.
    db.exec("UPDATE sqlpipe_blob SET chunks = 3");
    db.exec("UPDATE sqlpipe_blob_chunk SET idx = 2 WHERE idx = 1");
    db.exec("INSERT INTO sqlpipe_blob_chunk (blob, idx, data)"
            " SELECT id, 1, zeroblob(0) FROM sqlpipe_blob");
    REQUIRE(blob_state(db.db, sha).status == BlobStatus::Complete);

    auto stream = open_blob(db.db, sha);
    std::vector<std::uint8_t> buf(kBlobChunkSize);
    CHECK(stream.read(buf) == kBlobChunkSize);
    CHECK_THROWS_AS((void)stream.read(buf), Error);
    CHECK_THROWS_AS((void)stream.read(buf), Error);  // and it stays failed
    CHECK_THROWS_AS((void)open_blob(db.db, sha).read_all(), Error);
}

TEST_CASE("blob store: a write refused as too large ends the writer") {
    if constexpr (sizeof(std::size_t) > 4) {
        RawDB db;
        db.exec(blob_tables_sql());
        BlobWriter w(db.db);
        const std::uint8_t abc[3] = {'a', 'b', 'c'};
        w.write(abc);
        // The size alone is refused: no byte of this span is looked at.
        const std::size_t too_big = std::size_t{1} << 36;
        CHECK_THROWS_AS(w.write(std::span<const std::uint8_t>(abc, too_big)), Error);
        CHECK_THROWS_AS(w.finish(), Error);  // not the prefix, as if whole
        CHECK_THROWS_AS(w.write(abc), Error);
    }
}

TEST_CASE("blob store: a value is stored and read in bounded memory") {
    TempDir dir;
    RawDB db(dir.file("m.db"));
    db.exec(blob_tables_sql());
    constexpr std::size_t kSize = 24 * 1024 * 1024;
    std::size_t sent = 0;
    // A delta from here, never the absolute mark (T164.10).
    auto base = sqlite3_memory_used();
    (void)sqlite3_memory_highwater(1);
    auto sha = put_blob(db.db, [&](std::span<std::uint8_t> dst) -> std::size_t {
        std::size_t n = std::min(dst.size(), kSize - sent);
        for (std::size_t i = 0; i < n; ++i) {
            dst[i] = static_cast<std::uint8_t>((sent + i) * 2654435761u >> 13);
        }
        sent += n;
        return n;
    });
    CHECK(sqlite3_memory_highwater(1) - base < 8 * 1024 * 1024);
    auto stream = open_blob(db.db, sha);
    std::vector<std::uint8_t> buf(10'000);
    std::size_t got = 0;
    while (auto n = stream.read(buf)) got += n;
    CHECK(got == kSize);
    CHECK(sqlite3_memory_highwater(1) - base < 8 * 1024 * 1024);
}

// put_blob and garbage_collect let go of the connection between batches, but
// a mutex is not fair: taken back at once, it never reaches the thread asleep
// on it, and one small insert waited out most of a 64 MiB put. What is
// counted is rows, not time, so a loaded machine changes nothing: how far the
// blob moved between two of the writer's inserts.
TEST_CASE("blob store: another thread writes on the connection all through a put and a collection") {
    TempDir dir;
    RawDB db(dir.file("m.db"));
    db.exec("PRAGMA journal_mode=WAL");
    db.exec(blob_tables_sql());
    db.exec("CREATE TABLE notes (id INTEGER PRIMARY KEY, chunks INTEGER NOT NULL)");
    std::vector<std::uint8_t> data(64 * 1024 * 1024);
    std::uint32_t x = 1;
    for (auto& b : data) {
        x ^= x << 13; x ^= x >> 17; x ^= x << 5;
        b = static_cast<std::uint8_t>(x);
    }
    const int total = static_cast<int>(data.size() / kBlobChunkSize);

    // The most chunks that came or went while the writer waited.
    auto furthest = [&](auto&& work) {
        db.exec("DELETE FROM notes");
        auto note = [&] {
            db.exec("INSERT INTO notes (chunks) SELECT count(*) FROM sqlpipe_blob_chunk");
        };
        note();
        std::atomic<bool> stop{false};
        std::atomic<bool> failed{false};
        std::thread writer([&] {
            while (!stop) {
                if (sqlite3_exec(db.db,
                                 "INSERT INTO notes (chunks) SELECT count(*) FROM sqlpipe_blob_chunk",
                                 nullptr, nullptr, nullptr) != SQLITE_OK) {
                    failed = true;
                    return;
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
        });
        work();
        stop = true;
        writer.join();
        CHECK_FALSE(failed);
        note();
        sqlite3_stmt* stmt = nullptr;
        REQUIRE(sqlite3_prepare_v2(db.db,
            "SELECT max(abs(chunks - before)) FROM"
            " (SELECT chunks, lag(chunks) OVER (ORDER BY id) AS before FROM notes)",
            -1, &stmt, nullptr) == SQLITE_OK);
        REQUIRE(sqlite3_step(stmt) == SQLITE_ROW);
        int most = sqlite3_column_int(stmt, 0);
        sqlite3_finalize(stmt);
        return most;
    };

    CHECK(furthest([&] { put_blob(db.db, data); }) < total / 4);
    CHECK(furthest([&] { garbage_collect(db.db, {}); }) < total / 4);
}

// A value put whole and then flushed once is one large changeset, which a
// replica applies whole: nothing to see until the end, and nothing kept of it
// after a cut. The blob channel sends it in rounds instead.
TEST_CASE("blob store: a large put flushed at once reaches a live replica in rounds") {
    auto payload = pattern_bytes(8 * 1024 * 1024, 7);
    for (bool in_rounds : {false, true}) {
        CAPTURE(in_rounds);
        RawDB m, r;
        for (auto* db : {&m, &r}) db->exec(blob_tables_sql());
        auto cfg = blob_master_config();
        if (!in_rounds) cfg.max_flush_bytes = 0;  // what the limit is for
        Master master(m.db, cfg);
        Replica replica(r.db, blob_replica_config());

        std::size_t largest = 0;        // message to the replica
        std::set<std::int64_t> seen;    // chunk counts it could report
        std::string sha;
        auto run = [&](std::vector<OutMessage> to_replica) {
            while (!to_replica.empty()) {
                std::vector<OutMessage> back;
                for (const auto& out : to_replica) {
                    auto raw = serialize(out.msg);
                    largest = std::max(largest, raw.size());
                    for (const auto& reply : replica.handle_message(deserialize(raw)).messages) {
                        REQUIRE_FALSE(std::holds_alternative<ErrorMsg>(reply.msg));
                        for (auto& answer : master.handle_message(reply.msg)) {
                            back.push_back(std::move(answer));
                        }
                    }
                    if (!sha.empty()) seen.insert(blob_state(r.db, sha).chunks_have);
                }
                to_replica = std::move(back);
            }
        };
        std::vector<OutMessage> first;
        for (const auto& hello : replica.converge()) {
            for (auto& answer : master.handle_message(hello.msg)) first.push_back(std::move(answer));
        }
        run(std::move(first));
        REQUIRE(replica.state() == Replica::State::Live);

        sha = put_blob(m.db, payload);
        run(master.flush());
        CHECK(replica.state() == Replica::State::Live);
        CHECK(blob_state(r.db, sha).status == BlobStatus::Complete);
        CHECK(open_blob(r.db, sha).read_all() == payload);
        if (in_rounds) {
            CHECK(largest < 2 * 1024 * 1024);
            CHECK(seen.size() > 6);
        } else {
            CHECK(largest > 7 * 1024 * 1024);
            CHECK(seen.size() <= 2);
        }

        // A small value still goes as the changeset it is.
        auto small = pattern_bytes(100'000, 8);
        auto small_sha = put_blob(m.db, small);
        auto flushed = master.flush();
        REQUIRE(flushed.size() == 1);
        CHECK(std::holds_alternative<ChangesetMsg>(flushed[0].msg));
        run(std::move(flushed));
        CHECK(open_blob(r.db, small_sha).read_all() == small);
    }
}
