// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0
#include <doctest.h>
#include <sqlpipe.h>

#include <bit>
#include <cmath>
#include <sqlite3.h>

using namespace sqlpipe;

namespace {

struct DB {
    sqlite3* db = nullptr;
    DB() { sqlite3_open(":memory:", &db); }
    ~DB() { if (db) sqlite3_close(db); }
    void exec(const char* sql) {
        char* err = nullptr;
        int rc = sqlite3_exec(db, sql, nullptr, nullptr, &err);
        if (rc != SQLITE_OK) {
            std::string msg = err ? err : "error";
            sqlite3_free(err);
            throw std::runtime_error(msg);
        }
    }
};

} // namespace

TEST_CASE("replica: conflict omission compares stored float representations") {
    DB source, target;
    for (auto* db : {&source, &target}) {
        // No affinity: SQLite can preserve the sign of zero in storage.
        db->exec("CREATE TABLE t (id INTEGER PRIMARY KEY, val)");
    }
    Master master(source.db);
    int conflicts = 0;
    ReplicaConfig config;
    config.on_conflict = [&](ConflictType type, const ChangeEvent&) {
        CHECK(type == ConflictType::Conflict);
        ++conflicts;
        return ConflictAction::Replace;
    };
    Replica replica(target.db, config);
    sync_handshake(master, replica);

    source.exec("INSERT INTO t VALUES (1, 0.0), (2, -0.0)");
    target.exec("INSERT INTO t VALUES (1, -0.0), (2, -0.0)");
    // SQLite normalizes even distinct NaN payloads to the same SQL NULL.
    const std::uint64_t payloads[] = {0x7ff8000000000001ULL, 0x7ff8000000000002ULL};
    for (auto* db : {&source, &target}) {
        sqlite3_stmt* insert = nullptr;
        REQUIRE(sqlite3_prepare_v2(db->db, "INSERT INTO t VALUES (3, ?)", -1,
                                   &insert, nullptr) == SQLITE_OK);
        CHECK(sqlite3_bind_double(insert, 1, std::bit_cast<double>(
            payloads[db == &source ? 0 : 1])) == SQLITE_OK);
        CHECK(sqlite3_step(insert) == SQLITE_DONE);
        CHECK(sqlite3_finalize(insert) == SQLITE_OK);
    }
    for (const auto& message : master.flush()) {
        replica.handle_message(message.msg);
    }
    CHECK(conflicts == 1);
    sqlite3_stmt* rows = nullptr;
    REQUIRE(sqlite3_prepare_v2(target.db, "SELECT val FROM t ORDER BY id", -1,
                               &rows, nullptr) == SQLITE_OK);
    CHECK(sqlite3_step(rows) == SQLITE_ROW);
    CHECK_FALSE(std::signbit(sqlite3_column_double(rows, 0)));
    CHECK(sqlite3_step(rows) == SQLITE_ROW);
    CHECK(std::signbit(sqlite3_column_double(rows, 0)));
    CHECK(sqlite3_step(rows) == SQLITE_ROW);
    CHECK(sqlite3_column_type(rows, 0) == SQLITE_NULL);
    CHECK(sqlite3_finalize(rows) == SQLITE_OK);
}

TEST_CASE("replica: initial state") {
    DB d;
    Replica r(d.db);
    CHECK(r.current_seq() == 0);
    CHECK(r.state() == Replica::State::Init);
}

TEST_CASE("replica: hello produces HelloMsg") {
    DB d;
    Replica r(d.db);
    auto out = r.hello();
    auto& h = std::get<HelloMsg>(out.msg);
    CHECK(h.protocol_version == kProtocolVersion);
    CHECK(r.state() == Replica::State::Handshake);
}

TEST_CASE("replica: transitions through diff states to live") {
    DB d;
    d.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");
    Replica r(d.db);
    r.hello();

    // Master says hello back.
    auto result = r.handle_message(HelloMsg{kProtocolVersion, r.schema_version(), {}});
    CHECK(r.state() == Replica::State::DiffBuckets);
    // Replica sends BucketHashesMsg.
    REQUIRE(!result.messages.empty());
    CHECK(std::holds_alternative<BucketHashesMsg>(result.messages[0].msg));

    // Master says no buckets needed (empty NeedBucketsMsg).
    result = r.handle_message(NeedBucketsMsg{});
    CHECK(r.state() == Replica::State::DiffRows);

    // Master sends empty DiffReadyMsg.
    result = r.handle_message(DiffReadyMsg{0, {}, {}});
    CHECK(r.state() == Replica::State::Live);
    // Should produce an AckMsg.
    REQUIRE(!result.messages.empty());
    CHECK(std::holds_alternative<AckMsg>(result.messages[0].msg));
}

TEST_CASE("replica: subscribe returns subscription id") {
    DB d;
    d.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");
    d.exec("INSERT INTO t1 VALUES (1, 'a')");
    d.exec("INSERT INTO t1 VALUES (2, 'b')");

    Replica r(d.db);
    auto sub_id = r.subscribe("SELECT id, val FROM t1 ORDER BY id");

    // subscribe() returns a SubscriptionId (non-zero).
    CHECK(sub_id == 1);
}

TEST_CASE("replica: unsubscribe stops delivery") {
    DB d;
    d.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");
    Replica r(d.db);
    auto sub_id = r.subscribe("SELECT * FROM t1");
    r.unsubscribe(sub_id);

    // No subscriptions left — even if we could trigger evaluation,
    // there should be nothing to evaluate. Verify the ID is gone
    // by subscribing again and getting a new ID.
    auto sub_id2 = r.subscribe("SELECT * FROM t1");
    CHECK(sub_id2 != sub_id);
}
