// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0
#include <doctest.h>
#include <sqlpipe.h>

#include <cstdint>
#include <limits>
#include <memory>
#include <vector>
#include <sqlite3.h>
#include <string>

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
    int count(const char* table) {
        std::string sql = std::string("SELECT COUNT(*) FROM ") + table;
        sqlite3_stmt* stmt = nullptr;
        sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, nullptr);
        sqlite3_step(stmt);
        int n = sqlite3_column_int(stmt, 0);
        sqlite3_finalize(stmt);
        return n;
    }
    std::string query_val(const char* sql) {
        sqlite3_stmt* stmt = nullptr;
        sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr);
        std::string result;
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            auto* text = reinterpret_cast<const char*>(
                sqlite3_column_text(stmt, 0));
            if (text) result = text;
        }
        sqlite3_finalize(stmt);
        return result;
    }
};

// Full handshake including diff exchange.
void handshake(Master& master, Replica& replica) {
    auto hello = replica.hello();
    auto resp = master.handle_message(hello.msg);
    HandleResult r;
    for (const auto& m : resp) {
        auto result = replica.handle_message(m.msg);
        r.messages.insert(r.messages.end(),
                          result.messages.begin(), result.messages.end());
    }
    for (const auto& m : r.messages) {
        auto result = master.handle_message(m.msg);
        HandleResult r2;
        for (const auto& m2 : result) {
            auto result2 = replica.handle_message(m2.msg);
            r2.messages.insert(r2.messages.end(),
                               result2.messages.begin(), result2.messages.end());
        }
        for (const auto& m3 : r2.messages) {
            auto result3 = master.handle_message(m3.msg);
            for (const auto& m4 : result3) {
                replica.handle_message(m4.msg);
            }
        }
    }
}

// Pump converge() until the replica has nothing left to send.
void converge(Master& master, Replica& replica) {
    auto pending = replica.converge();
    for (int guard = 0; guard < 8 && !pending.empty(); ++guard) {
        std::vector<OutMessage> back;
        for (const auto& message : pending) {
            auto resp = master.handle_message(message.msg);
            back.insert(back.end(), resp.begin(), resp.end());
        }
        pending.clear();
        for (const auto& message : back) {
            auto hr = replica.handle_message(message.msg);
            pending.insert(pending.end(),
                           hr.messages.begin(), hr.messages.end());
        }
    }
    REQUIRE(pending.empty());
}

HandleResult deliver(const std::vector<OutMessage>& msgs, Replica& handler) {
    HandleResult result;
    for (const auto& m : msgs) {
        auto resp = handler.handle_message(m.msg);
        result.messages.insert(result.messages.end(),
                               resp.messages.begin(), resp.messages.end());
        result.changes.insert(result.changes.end(),
                              resp.changes.begin(), resp.changes.end());
    }
    return result;
}

} // namespace

// Each replica's round has its own id, so the master keeps their ranges apart.
TEST_CASE("convergence: simultaneous fan-out rounds (T50)") {
    DB source, first, second;
    for (auto* db : {&source, &first, &second}) {
        db->exec("CREATE TABLE t (id INTEGER PRIMARY KEY, val TEXT)");
    }
    source.exec("INSERT INTO t VALUES (1, 'one'), (5000, 'five')");
    SUBCASE("identical requested ranges") {}
    SUBCASE("different requested ranges") {
        first.exec("INSERT INTO t VALUES (5000, 'five')");
        second.exec("INSERT INTO t VALUES (1, 'one')");
    }
    SUBCASE("second replica already matches") {
        second.exec("INSERT INTO t VALUES (1, 'one'), (5000, 'five')");
    }
    Master master(source.db);
    Replica a(first.db), b(second.db);
    auto ah = a.converge();
    auto bh = b.converge();
    REQUIRE(ah.size() == 1);
    REQUIRE(bh.size() == 1);
    // Both bucket comparisons precede either row-hash response.
    auto an = master.handle_message(ah.front().msg);
    auto bn = master.handle_message(bh.front().msg);
    auto ar = deliver(an, a);
    auto br = deliver(bn, b);
    for (auto* response : {&ar, &br}) {
        auto& replica = response == &ar ? a : b;
        for (const auto& message : response->messages) {
            for (const auto& answer : master.handle_message(message.msg)) {
                CHECK_FALSE(std::holds_alternative<ErrorMsg>(answer.msg));
                replica.handle_message(answer.msg);
            }
        }
    }
    for (auto* replica : {&a, &b}) {
        CHECK(replica->state() == Replica::State::Live);
        CHECK(replica->current_seq() == master.current_seq());
    }
    for (auto* db : {&first, &second}) {
        CHECK(db->count("t") == 2);
        CHECK(db->query_val("SELECT val FROM t WHERE id = 1") == "one");
        CHECK(db->query_val("SELECT val FROM t WHERE id = 5000") == "five");
    }
}

// Answers carry the id of the round they belong to; a replica that has
// moved on to another round ignores them.
TEST_CASE("convergence: overlapping and delayed round messages (T51)") {
    DB source, target;
    for (auto* db : {&source, &target}) {
        db->exec("CREATE TABLE t (id INTEGER PRIMARY KEY, val TEXT)");
    }
    MasterConfig config;
    config.changeset_queue_size = 0;
    Master master(source.db, config);
    Replica replica(target.db);
    sync_handshake(master, replica);
    source.exec("INSERT INTO t VALUES (1, 'one')");
    auto first_probe = replica.converge();
    auto first_need = master.handle_message(first_probe.front().msg);
    auto first_rows = deliver(first_need, replica);
    REQUIRE(first_rows.messages.size() == 1);

    SUBCASE("overlap with duplicated first BucketHashes and delayed Error") {
        auto second_probe = replica.converge();
        auto second_need = master.handle_message(second_probe.front().msg);
        // Transport duplication: identical first BucketHashes, no new call.
        master.handle_message(first_probe.front().msg);
        auto second_rows = deliver(second_need, replica);
        REQUIRE(second_rows.messages.size() == 1);
        // The first round's diff answers a round the replica abandoned
        // when it converged again: it is ignored, not applied.
        deliver(master.handle_message(first_rows.messages.front().msg), replica);
        CHECK(replica.state() == Replica::State::DiffRows);
        deliver(master.handle_message(second_rows.messages.front().msg), replica);
        CHECK(replica.state() == Replica::State::Live);
    }
    SUBCASE("old NeedBuckets arrives during the next row exchange") {
        deliver(master.handle_message(first_rows.messages.front().msg), replica);
        REQUIRE(replica.state() == Replica::State::Live);
        source.exec("INSERT INTO t VALUES (5000, 'five')");
        auto second_probe = replica.converge();
        auto second_rows = deliver(
            master.handle_message(second_probe.front().msg), replica);
        REQUIRE(second_rows.messages.size() == 1);
        REQUIRE(replica.state() == Replica::State::DiffRows);
        deliver(first_need, replica);
        CHECK(replica.state() == Replica::State::DiffRows);
        deliver(master.handle_message(second_rows.messages.front().msg), replica);
        CHECK(replica.state() == Replica::State::Live);
        CHECK(target.count("t") == source.count("t"));
    }
    SUBCASE("old DiffReady arrives after a new bucket snapshot") {
        auto first_diff = master.handle_message(first_rows.messages.front().msg);
        auto second_probe = replica.converge();
        source.exec("DELETE FROM t WHERE id = 1");
        // Old DiffReady changes the rows after the newer empty snapshot.
        deliver(first_diff, replica);
        deliver(master.handle_message(second_probe.front().msg), replica);
        for (const auto& message : master.flush()) {
            replica.handle_message(message.msg);
        }
        CHECK(replica.state() == Replica::State::Live);
        CHECK(target.count("t") == source.count("t"));
    }
    CHECK(replica.current_seq() == master.current_seq());
    CHECK(target.count("t") == source.count("t"));
}

TEST_CASE("convergence: foreign keys are valid after applying the diff") {
    DB source, target;
    for (auto* db : {&source, &target}) {
        db->exec("PRAGMA foreign_keys = ON");
        db->exec("CREATE TABLE parent (id INTEGER PRIMARY KEY, val TEXT);"
                 "CREATE TABLE child (id INTEGER PRIMARY KEY, parent_id INTEGER, val TEXT,"
                 "FOREIGN KEY (parent_id) REFERENCES parent (id) ON DELETE CASCADE)");
    }
    Master master(source.db);
    Replica replica(target.db);
    source.exec("INSERT INTO parent VALUES (1, 'parent');"
                "INSERT INTO child VALUES (10, 1, 'child')");
    target.exec("INSERT INTO parent VALUES (2, 'obsolete');"
                "INSERT INTO child VALUES (10, 2, 'old'), (20, 2, 'obsolete')");

    auto probe = replica.converge();
    REQUIRE(probe.size() == 1);
    auto need = deliver(master.handle_message(probe.front().msg), replica);
    REQUIRE(need.messages.size() == 1);
    auto diff = master.handle_message(need.messages.front().msg);
    deliver(diff, replica);
    CHECK(replica.state() == Replica::State::Live);
    CHECK(target.count("parent") == 1);
    CHECK(target.count("child") == 1);
    CHECK(target.query_val("SELECT val FROM child WHERE id = 10 AND parent_id = 1") == "child");
    CHECK(target.query_val("SELECT COUNT(*) FROM pragma_foreign_key_check") == "0");
    CHECK(source.query_val("PRAGMA foreign_keys") == "1");
    CHECK(target.query_val("PRAGMA foreign_keys") == "1");

    // A later diff may be incomplete, for example if the parent is out of
    // the table filter. With enforcement on, an orphan must roll back. The
    // first such diff is taken as a sign the rows cannot be repaired: the
    // replica clears them and converges from empty. A second, before any
    // diff has landed, stops it with its rows as they were.
    const DiffReadyMsg orphaning{replica.current_seq() + 1, {}, {{"parent", {1}}}};
    auto again = replica.handle_message(orphaning);
    CHECK(again.messages.size() == 1);
    CHECK(replica.state() == Replica::State::DiffBuckets);
    CHECK(target.count("parent") == 0);
    CHECK(target.count("child") == 0);
    CHECK(target.query_val("PRAGMA foreign_keys") == "1");
    deliver(master.handle_message(again.messages.front().msg), replica);
    REQUIRE(replica.state() == Replica::State::DiffRows);
    target.exec("INSERT INTO parent VALUES (1, 'parent'); INSERT INTO child VALUES (10, 1, 'child')");
    CHECK_THROWS_AS(replica.handle_message(DiffReadyMsg{
        replica.current_seq() + 1, {}, {{"parent", {1}}}}), Error);
    CHECK(replica.state() == Replica::State::Error);
    CHECK(target.count("parent") == 1);
    CHECK(target.count("child") == 1);
    CHECK(target.query_val("PRAGMA foreign_keys") == "1");
    CHECK(replica.current_seq() == master.current_seq());
}

TEST_CASE("convergence: stale DiffReady reports an interrupted round (T52)") {
    for (bool batch : {false, true}) {
        for (auto state : {Replica::State::DiffBuckets,
                           Replica::State::DiffRows, Replica::State::Live}) {
            CAPTURE(batch);
            CAPTURE(static_cast<int>(state));
            DB source, target;
            for (auto* db : {&source, &target}) {
                db->exec("CREATE TABLE t (id INTEGER PRIMARY KEY, val TEXT)");
            }
            // This real diff has an older row value and sequence zero.
            source.exec("INSERT INTO t VALUES (1, 'old')");
            Master master(source.db);
            Replica replica(target.db);
            auto probe = replica.converge();
            auto rows = deliver(master.handle_message(probe.front().msg), replica);
            REQUIRE(rows.messages.size() == 1);
            auto old_diff = master.handle_message(rows.messages.front().msg);
            REQUIRE(old_diff.size() == 1);
            REQUIRE(std::holds_alternative<DiffReadyMsg>(old_diff.front().msg));
            REQUIRE(std::get<DiffReadyMsg>(old_diff.front().msg).seq == 0);
            deliver(old_diff, replica);
            source.exec("UPDATE t SET val = 'current' WHERE id = 1");
            deliver(master.flush(), replica);
            source.exec("INSERT INTO t VALUES (2, 'two')");
            deliver(master.flush(), replica);
            REQUIRE(replica.current_seq() == 2);
            REQUIRE(replica.state() == Replica::State::Live);
            QueryWatch watch(target.db);
            watch.subscribe("SELECT val FROM t WHERE id = 1");
            watch.notify({});  // the initial result

            // The stale diff is one a master with restored history sends in
            // answer to the current round, so it carries that round's id.
            // The same bytes under their own, finished round are ignored,
            // which is the Live case.
            if (state != Replica::State::Live) {
                auto current_probe = replica.converge();
                std::get<DiffReadyMsg>(old_diff.front().msg).round =
                    std::get<BucketHashesMsg>(current_probe.front().msg).round;
                if (state == Replica::State::DiffRows) {
                    auto need = master.handle_message(current_probe.front().msg);
                    REQUIRE(!need.empty());
                    REQUIRE(std::holds_alternative<NeedBucketsMsg>(need.front().msg));
                    replica.handle_message(need.front().msg);
                }
            }
            REQUIRE(replica.state() == state);
            const std::vector<Message> stale{old_diff.front().msg};
            auto result = batch ? replica.handle_messages(stale)
                                : replica.handle_message(stale.front());
            CHECK(result.changes.empty());
            // Nothing was applied, so the subscribed query's result is as it was.
            CHECK(watch.notify({"t"}).empty());
            CHECK(replica.current_seq() == 2);
            CHECK(target.query_val("SELECT value FROM _sqlpipe_meta WHERE key = 'seq'") == "2");
            CHECK(target.query_val("SELECT val FROM t WHERE id = 1") == "current");
            CHECK(target.count("t") == 2);
            if (state == Replica::State::Live) {
                CHECK(result.messages.empty());
                CHECK(replica.state() == Replica::State::Live);
                // Preserve the existing late-empty-NeedBuckets protection.
                replica.handle_message(NeedBucketsMsg{});
                CHECK(replica.state() == Replica::State::Live);
            } else {
                CHECK(replica.state() == Replica::State::Error);
                CHECK(replica.sync_status() == SyncStatus::Failed);
                CHECK(result.messages.size() == 1);
                if (result.messages.size() == 1) {
                    REQUIRE(std::holds_alternative<ErrorMsg>(result.messages.front().msg));
                    const auto& error = std::get<ErrorMsg>(result.messages.front().msg);
                    CHECK(error.code == ErrorCode::ProtocolError);
                    CHECK(error.detail.find("0") != std::string::npos);
                    CHECK(error.detail.find("2") != std::string::npos);
                }
                // Recover explicitly against a master with intact history.
                auto retry = replica.converge();
                deliver(master.handle_message(retry.front().msg), replica);
                CHECK(replica.state() == Replica::State::Live);
            }
            source.exec("INSERT INTO t VALUES (3, 'three')");
            deliver(master.flush(), replica);
            CHECK(replica.state() == Replica::State::Live);
            CHECK(replica.current_seq() == 3);
            CHECK(target.count("t") == 3);
        }
    }
}

TEST_CASE("diff sync: schema mismatch produces ErrorMsg") {
    DB master_db, replica_db;
    master_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");
    // Replica has a DIFFERENT schema (extra column) → fingerprint mismatch.
    replica_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT, extra TEXT)");

    Master master(master_db.db);
    Replica replica(replica_db.db);

    auto hello = replica.hello();
    auto master_resp = master.handle_message(hello.msg);

    // Master should detect schema mismatch and send ErrorMsg.
    REQUIRE(master_resp.size() == 1);
    CHECK(std::holds_alternative<ErrorMsg>(master_resp[0].msg));
    auto& err = std::get<ErrorMsg>(master_resp[0].msg);
    CHECK(err.code == ErrorCode::SchemaMismatch);
    CHECK(err.remote_schema_version == master.schema_version());
    CHECK(!err.remote_schema_sql.empty());
}

TEST_CASE("diff sync: populated master vs empty replica") {
    DB master_db, replica_db;
    master_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");
    replica_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");

    Master master(master_db.db);
    master_db.exec("INSERT INTO t1 VALUES (1, 'a')");
    master.flush();
    master_db.exec("INSERT INTO t1 VALUES (2, 'b')");
    master.flush();

    Replica replica(replica_db.db);
    handshake(master, replica);

    CHECK(replica.state() == Replica::State::Live);
    CHECK(replica_db.count("t1") == 2);
    CHECK(replica_db.query_val("SELECT val FROM t1 WHERE id=1") == "a");
    CHECK(replica_db.query_val("SELECT val FROM t1 WHERE id=2") == "b");
}

TEST_CASE("diff sync: empty master vs populated replica (deletes all)") {
    DB master_db, replica_db;
    master_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");
    replica_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");

    Master master(master_db.db);

    // Replica has data that master doesn't — diff should delete on replica.
    replica_db.exec("INSERT INTO t1 VALUES (1, 'stale')");
    replica_db.exec("INSERT INTO t1 VALUES (2, 'old')");

    Replica replica(replica_db.db);
    handshake(master, replica);

    CHECK(replica.state() == Replica::State::Live);
    CHECK(replica_db.count("t1") == 0);
}

TEST_CASE("diff sync: both populated with overlap") {
    DB master_db, replica_db;
    master_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");
    replica_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");

    // Master has rows 1, 2, 3.
    master_db.exec("INSERT INTO t1 VALUES (1, 'a')");
    master_db.exec("INSERT INTO t1 VALUES (2, 'b')");
    master_db.exec("INSERT INTO t1 VALUES (3, 'c')");

    Master master(master_db.db);
    master.flush();

    // Replica has rows 2 (stale), 3 (current), 4 (extra).
    replica_db.exec("INSERT INTO t1 VALUES (2, 'OLD')");
    replica_db.exec("INSERT INTO t1 VALUES (3, 'c')");
    replica_db.exec("INSERT INTO t1 VALUES (4, 'extra')");

    Replica replica(replica_db.db);
    handshake(master, replica);

    CHECK(replica.state() == Replica::State::Live);
    CHECK(replica_db.count("t1") == 3);
    CHECK(replica_db.query_val("SELECT val FROM t1 WHERE id=1") == "a");   // inserted
    CHECK(replica_db.query_val("SELECT val FROM t1 WHERE id=2") == "b");   // updated
    CHECK(replica_db.query_val("SELECT val FROM t1 WHERE id=3") == "c");   // unchanged
    // Row 4 should be deleted.
    CHECK(replica_db.query_val("SELECT val FROM t1 WHERE id=4") == "");
}

TEST_CASE("diff sync: already in sync") {
    DB master_db, replica_db;
    master_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");
    replica_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");

    // Same data on both sides.
    master_db.exec("INSERT INTO t1 VALUES (1, 'a')");
    master_db.exec("INSERT INTO t1 VALUES (2, 'b')");
    replica_db.exec("INSERT INTO t1 VALUES (1, 'a')");
    replica_db.exec("INSERT INTO t1 VALUES (2, 'b')");

    Master master(master_db.db);
    master.flush();

    Replica replica(replica_db.db);
    handshake(master, replica);

    CHECK(replica.state() == Replica::State::Live);
    CHECK(replica_db.count("t1") == 2);
}

TEST_CASE("diff sync: then live streaming continues") {
    DB master_db, replica_db;
    master_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");
    replica_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");

    Master master(master_db.db);
    master_db.exec("INSERT INTO t1 VALUES (1, 'before')");
    master.flush();

    Replica replica(replica_db.db);
    handshake(master, replica);

    CHECK(replica.state() == Replica::State::Live);
    CHECK(replica_db.count("t1") == 1);

    // Now do live streaming.
    master_db.exec("INSERT INTO t1 VALUES (2, 'after')");
    auto msgs = master.flush();
    auto result = deliver(msgs, replica);

    CHECK(replica_db.count("t1") == 2);
    CHECK(replica_db.query_val("SELECT val FROM t1 WHERE id=2") == "after");
    REQUIRE(!result.changes.empty());
    CHECK(result.changes[0].op == OpType::Insert);
}

TEST_CASE("diff sync: auto-migrate empty replica to master schema") {
    DB master_db, replica_db;

    // Master has schema and data; replica is completely empty.
    master_db.exec(
        "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT NOT NULL, value REAL);"
        "INSERT INTO items VALUES (1, 'hello', 3.14);"
        "INSERT INTO items VALUES (2, 'world', 2.72)");

    Master master(master_db.db);
    ReplicaConfig follow;
    follow.schema_policy = SchemaPolicy::Adopt;
    Replica replica(replica_db.db, follow);  // no schema, no tables

    // First handshake attempt: schema mismatch → auto-migration → reset.
    auto pending = master.handle_message(replica.hello().msg);
    REQUIRE(pending.size() == 1);  // ErrorMsg with schema SQL

    auto result = replica.handle_message(pending[0].msg);
    // Auto-migration should have resolved the mismatch and reset to Init.
    CHECK(replica.state() == Replica::State::Init);

    // Second handshake: schemas now match → proceed to diff sync → live.
    sync_handshake(master, replica);
    CHECK(replica.state() == Replica::State::Live);

    // Verify data was replicated.
    CHECK(replica_db.count("items") == 2);
    CHECK(replica_db.query_val("SELECT name FROM items WHERE id=1") == "hello");
}

TEST_CASE("diff sync: auto-migrate adds new column") {
    DB master_db, replica_db;

    // Both start with same schema.
    master_db.exec("CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT)");
    replica_db.exec("CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT)");

    Master master(master_db.db);
    ReplicaConfig follow;
    follow.schema_policy = SchemaPolicy::Adopt;
    Replica replica(replica_db.db, follow);

    // Initial sync.
    sync_handshake(master, replica);
    CHECK(replica.state() == Replica::State::Live);

    // Master evolves schema — add a column and insert data.
    master_db.exec("ALTER TABLE t ADD COLUMN score REAL DEFAULT 0");
    master_db.exec("INSERT INTO t VALUES (1, 'alice', 95.5)");

    // Replica reconnects with old schema.
    replica.reset();
    Master master2(master_db.db);  // new master with evolved schema

    auto pending = master2.handle_message(replica.hello().msg);
    REQUIRE(pending.size() == 1);  // ErrorMsg

    auto result = replica.handle_message(pending[0].msg);
    CHECK(replica.state() == Replica::State::Init);  // auto-migrated

    sync_handshake(master2, replica);
    CHECK(replica.state() == Replica::State::Live);
    CHECK(replica_db.count("t") == 1);
}

TEST_CASE("diff sync: fast reconnect when seq matches (no diff messages)") {
    DB master_db, replica_db;
    master_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");
    replica_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");

    // Initial sync with data.
    Master master(master_db.db);
    Replica replica(replica_db.db);
    sync_handshake(master, replica);
    master_db.exec("INSERT INTO t1 VALUES (1, 'hello')");
    auto msgs = master.flush();
    for (auto& m : msgs) replica.handle_message(m.msg);
    CHECK(replica.current_seq() == 1);

    // The replica reconnects to the same master with no changes: the
    // sequences match. (A master that has restarted cannot vouch for its
    // sequence and makes the replica diff: tests/test_foreign_writes.cpp.)
    Replica replica2(replica_db.db);

    // Track what messages are exchanged.
    auto hello = replica2.hello();
    auto resp = master.handle_message(hello.msg);

    // Master should respond with a single HelloMsg (fast path).
    REQUIRE(resp.size() == 1);
    CHECK(std::holds_alternative<HelloMsg>(resp[0].msg));
    auto& hm = std::get<HelloMsg>(resp[0].msg);
    CHECK(hm.last_seq == 1);  // confirms fast path

    // Replica receives the HelloMsg and goes straight to Live.
    auto result = replica2.handle_message(resp[0].msg);
    CHECK(replica2.state() == Replica::State::Live);

    // No BucketHashesMsg — just an AckMsg back.
    REQUIRE(result.messages.size() == 1);
    CHECK(std::holds_alternative<AckMsg>(result.messages[0].msg));

    // Data is still there.
    CHECK(replica_db.count("t1") == 1);
}

TEST_CASE("diff sync: no fast reconnect when seq differs") {
    DB master_db, replica_db;
    master_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");
    replica_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");

    // Initial sync.
    Master master(master_db.db);
    Replica replica(replica_db.db);
    sync_handshake(master, replica);
    master_db.exec("INSERT INTO t1 VALUES (1, 'hello')");
    auto msgs = master.flush();
    for (auto& m : msgs) replica.handle_message(m.msg);

    // Master adds more data (seq=2), replica stays at seq=1.
    {
        Master m2(master_db.db);
        master_db.exec("INSERT INTO t1 VALUES (2, 'world')");
        m2.flush();
    }

    // Reconnect — seqs don't match, full diff sync.
    Master master3(master_db.db);
    Replica replica3(replica_db.db);
    sync_handshake(master3, replica3);
    CHECK(replica3.state() == Replica::State::Live);
    CHECK(replica_db.count("t1") == 2);
}

// ── Convergence loop tests ─────────────────────────────────────────

TEST_CASE("convergence: replica-initiated sync without hello") {
    DB master_db, replica_db;
    master_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");
    replica_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");

    // Populate master.
    master_db.exec("INSERT INTO t1 VALUES (1, 'a')");
    master_db.exec("INSERT INTO t1 VALUES (2, 'b')");
    Master master(master_db.db);
    master.flush();
    master.flush();

    Replica replica(replica_db.db);

    // Instead of hello → handshake, use converge() directly.
    auto bucket_msgs = replica.converge();
    REQUIRE(!bucket_msgs.empty());
    CHECK(std::holds_alternative<BucketHashesMsg>(bucket_msgs[0].msg));
    CHECK(bucket_msgs[0].delivery == Delivery::BestEffort);

    // Feed bucket hashes to master — no prior HelloMsg needed.
    auto master_resp = master.handle_message(bucket_msgs[0].msg);
    REQUIRE(!master_resp.empty());

    // Master responds with NeedBuckets (+ maybe DiffReady).
    // Feed all responses to replica.
    for (const auto& om : master_resp) {
        auto hr = replica.handle_message(om.msg);
        // Feed replica responses back to master.
        for (const auto& rom : hr.messages) {
            auto mr = master.handle_message(rom.msg);
            // Continue relay if needed.
            for (const auto& m : mr) {
                replica.handle_message(m.msg);
            }
        }
    }

    // Replica should reach Live and have the data.
    CHECK(replica.state() == Replica::State::Live);
    CHECK(replica_db.count("t1") == 2);
}

TEST_CASE("convergence: re-convergence check while live") {
    DB master_db, replica_db;
    master_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");
    replica_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");

    Master master(master_db.db);
    Replica replica(replica_db.db);
    sync_handshake(master, replica);
    CHECK(replica.state() == Replica::State::Live);

    // Insert and deliver one row.
    master_db.exec("INSERT INTO t1 VALUES (1, 'hello')");
    auto msgs = master.flush();
    for (const auto& om : msgs) replica.handle_message(om.msg);
    CHECK(replica_db.count("t1") == 1);

    // Run a convergence check while already Live.
    // This verifies the master and replica are still in sync.
    auto bucket_msgs = replica.converge();
    REQUIRE(!bucket_msgs.empty());

    auto master_resp = master.handle_message(bucket_msgs[0].msg);
    // All buckets should match — master responds with empty NeedBuckets + DiffReady.
    REQUIRE(master_resp.size() == 2);
    CHECK(std::holds_alternative<NeedBucketsMsg>(master_resp[0].msg));
    CHECK(std::get<NeedBucketsMsg>(master_resp[0].msg).ranges.empty());
    CHECK(std::holds_alternative<DiffReadyMsg>(master_resp[1].msg));
    auto& dr = std::get<DiffReadyMsg>(master_resp[1].msg);
    CHECK(dr.patchset.empty());
    CHECK(dr.deletes.empty());

    // Feed back to replica — should stay Live and data unchanged.
    for (const auto& om : master_resp) {
        replica.handle_message(om.msg);
    }
    CHECK(replica.state() == Replica::State::Live);
    CHECK(replica_db.count("t1") == 1);
}

TEST_CASE("convergence: queue replay via converge()") {
    DB master_db, replica_db;
    master_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");
    replica_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");

    MasterConfig cfg;
    cfg.changeset_queue_size = 16;
    Master master(master_db.db, cfg);
    Replica replica(replica_db.db);

    // Initial sync.
    sync_handshake(master, replica);
    CHECK(replica.state() == Replica::State::Live);

    // Deliver first changeset normally.
    master_db.exec("INSERT INTO t1 VALUES (1, 'a')");
    auto msgs = master.flush();
    for (const auto& om : msgs) replica.handle_message(om.msg);
    CHECK(replica.current_seq() == 1);

    // Master writes more, but we "lose" the delivery.
    master_db.exec("INSERT INTO t1 VALUES (2, 'b')");
    master.flush();
    master_db.exec("INSERT INTO t1 VALUES (3, 'c')");
    master.flush();
    CHECK(master.current_seq() == 3);
    CHECK(replica.current_seq() == 1);

    // Replica converges — seq=1 is in the queue, so master replays
    // changesets 2 and 3 from the queue instead of doing full diff.
    auto bucket_msgs = replica.converge();
    auto master_resp = master.handle_message(bucket_msgs[0].msg);

    // Should get: NeedBuckets(empty) + DiffReady(empty) + Changeset(2) + Changeset(3).
    REQUIRE(master_resp.size() == 4);
    CHECK(std::holds_alternative<NeedBucketsMsg>(master_resp[0].msg));
    CHECK(std::holds_alternative<DiffReadyMsg>(master_resp[1].msg));
    CHECK(std::holds_alternative<ChangesetMsg>(master_resp[2].msg));
    CHECK(std::get<ChangesetMsg>(master_resp[2].msg).seq == 2);
    CHECK(std::holds_alternative<ChangesetMsg>(master_resp[3].msg));
    CHECK(std::get<ChangesetMsg>(master_resp[3].msg).seq == 3);

    // Feed to replica.
    for (const auto& om : master_resp) {
        replica.handle_message(om.msg);
    }
    CHECK(replica.state() == Replica::State::Live);
    CHECK(replica.current_seq() == 3);
    CHECK(replica_db.count("t1") == 3);
}

TEST_CASE("convergence: repeated converge() calls are safe") {
    DB master_db, replica_db;
    master_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");
    replica_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");

    master_db.exec("INSERT INTO t1 VALUES (1, 'a')");
    Master master(master_db.db);
    master.flush();

    Replica replica(replica_db.db);

    // Call converge() multiple times before any response arrives.
    // Each call should be safe — just recomputes and resends.
    auto msgs1 = replica.converge();
    auto msgs2 = replica.converge();  // overwrites DiffBuckets state
    auto msgs3 = replica.converge();  // again

    CHECK(replica.state() == Replica::State::DiffBuckets);

    // Only the last round's BucketHashes matters — process it.
    auto master_resp = master.handle_message(msgs3[0].msg);

    // Feed responses back. The relay loop should converge.
    for (const auto& om : master_resp) {
        auto hr = replica.handle_message(om.msg);
        for (const auto& rom : hr.messages) {
            auto mr = master.handle_message(rom.msg);
            for (const auto& m : mr) {
                replica.handle_message(m.msg);
            }
        }
    }

    CHECK(replica.state() == Replica::State::Live);
    CHECK(replica_db.count("t1") == 1);

    // Now deliver the old round's BucketHashes (msgs1) — stale.
    // The master sees last_seq=0 (stale), detects it's behind, and
    // responds (queue replay or fresh diff). Either way it's safe —
    // the replica is already converged, so applying the response
    // is a no-op or idempotent.
    auto stale_resp = master.handle_message(msgs1[0].msg);
    CHECK(!stale_resp.empty());  // master responds (not a silent drop)
}

TEST_CASE("convergence: re-convergence discovers missed changes") {
    DB master_db, replica_db;
    master_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");
    replica_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");

    Master master(master_db.db);
    Replica replica(replica_db.db);
    sync_handshake(master, replica);

    // Master writes but we "lose" the changeset (don't deliver).
    master_db.exec("INSERT INTO t1 VALUES (1, 'lost')");
    master.flush();  // changesets generated but not delivered
    master_db.exec("INSERT INTO t1 VALUES (2, 'also lost')");
    master.flush();

    CHECK(master_db.count("t1") == 2);
    CHECK(replica_db.count("t1") == 0);

    // Replica initiates convergence — discovers the gap.
    auto bucket_msgs = replica.converge();
    auto master_resp = master.handle_message(bucket_msgs[0].msg);

    // Relay the diff exchange.
    for (const auto& om : master_resp) {
        auto hr = replica.handle_message(om.msg);
        for (const auto& rom : hr.messages) {
            auto mr = master.handle_message(rom.msg);
            for (const auto& m : mr) {
                replica.handle_message(m.msg);
            }
        }
    }

    // Replica should now have both rows.
    CHECK(replica.state() == Replica::State::Live);
    CHECK(replica_db.count("t1") == 2);
}

// ── Edge cases from TLA+ model ─────────────────────────────────────

TEST_CASE("convergence: live changeset during convergence round") {
    // Convergence round overlapping with live changeset delivery.
    // The master sends a changeset via flush() while also processing
    // a convergence probe. The replica should get both.
    DB master_db, replica_db;
    master_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");
    replica_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");

    Master master(master_db.db);
    Replica replica(replica_db.db);
    sync_handshake(master, replica);

    // Deliver one row normally.
    master_db.exec("INSERT INTO t1 VALUES (1, 'a')");
    auto msgs = master.flush();
    for (const auto& om : msgs) replica.handle_message(om.msg);
    CHECK(replica.current_seq() == 1);

    // Master writes row 2 but we "lose" the changeset.
    master_db.exec("INSERT INTO t1 VALUES (2, 'b')");
    auto lost = master.flush();
    // Don't deliver.

    // Master writes row 3 and flushes (this one we keep).
    master_db.exec("INSERT INTO t1 VALUES (3, 'c')");
    auto kept = master.flush();

    // Meanwhile, replica starts a convergence round (stale — missing row 2).
    auto probe = replica.converge();
    auto master_resp = master.handle_message(probe[0].msg);

    // Master's response: queue replay for seq 2 and 3 (if queue covers),
    // or a diff patchset. Either way, feed it all to the replica.
    for (const auto& om : master_resp) {
        auto hr = replica.handle_message(om.msg);
        for (const auto& rom : hr.messages) {
            master.handle_message(rom.msg);
        }
    }

    // Also deliver the kept changeset (seq 3) — may be duplicate if
    // queue replay already delivered it. Should be safe (seq check).
    for (const auto& om : kept) {
        // Seq may not match if queue replay already advanced past it.
        // The replica handles seq gaps by throwing, so catch and ignore
        // if the seq was already applied.
        try {
            replica.handle_message(om.msg);
        } catch (...) {
            // Expected: seq gap or duplicate.
        }
    }

    CHECK(replica.state() == Replica::State::Live);
    CHECK(replica_db.count("t1") == 3);
}

TEST_CASE("convergence: master writes during queue replay response") {
    // Master writes a new row after producing queue replay messages
    // but before the replica processes them.
    DB master_db, replica_db;
    master_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");
    replica_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");

    MasterConfig cfg;
    cfg.changeset_queue_size = 16;
    Master master(master_db.db, cfg);
    Replica replica(replica_db.db);
    sync_handshake(master, replica);

    // Deliver seq 1.
    master_db.exec("INSERT INTO t1 VALUES (1, 'a')");
    for (const auto& om : master.flush()) replica.handle_message(om.msg);

    // Master writes 2 and 3, not delivered.
    master_db.exec("INSERT INTO t1 VALUES (2, 'b')");
    master.flush();
    master_db.exec("INSERT INTO t1 VALUES (3, 'c')");
    master.flush();

    // Replica converges — gets queue replay for 2 and 3.
    auto probe = replica.converge();
    auto replay = master.handle_message(probe[0].msg);

    // Master writes 4 AFTER producing the replay response.
    master_db.exec("INSERT INTO t1 VALUES (4, 'd')");
    auto new_flush = master.flush();

    // Deliver the replay, then the new changeset.
    for (const auto& om : replay) replica.handle_message(om.msg);
    CHECK(replica.current_seq() == 3);

    for (const auto& om : new_flush) replica.handle_message(om.msg);
    CHECK(replica.current_seq() == 4);
    CHECK(replica_db.count("t1") == 4);
}

TEST_CASE("convergence: stale DiffReady after queue replay") {
    // Replica converges twice. First round produces a DiffReady via full
    // diff. Second round uses queue replay. The stale DiffReady from
    // round 1 arrives after queue replay has already converged.
    DB master_db, replica_db;
    master_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");
    replica_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");

    MasterConfig cfg;
    cfg.changeset_queue_size = 16;
    Master master(master_db.db, cfg);
    Replica replica(replica_db.db);
    sync_handshake(master, replica);

    // Deliver seq 1.
    master_db.exec("INSERT INTO t1 VALUES (1, 'a')");
    for (const auto& om : master.flush()) replica.handle_message(om.msg);

    // Master writes 2, not delivered.
    master_db.exec("INSERT INTO t1 VALUES (2, 'b')");
    master.flush();

    // Round 1: converge via full diff. Capture the master's response
    // but DON'T deliver to replica.
    auto probe1 = replica.converge();
    auto diff_resp = master.handle_message(probe1[0].msg);

    // Round 2: converge again. This time, master does queue replay.
    auto probe2 = replica.converge();
    auto replay_resp = master.handle_message(probe2[0].msg);

    // Deliver round 2 (queue replay) first.
    for (const auto& om : replay_resp) replica.handle_message(om.msg);
    CHECK(replica.state() == Replica::State::Live);
    CHECK(replica_db.count("t1") == 2);

    // Now deliver round 1's stale diff response. Replica is already
    // Live and has all the data. Messages from the stale round are
    // processed — some may be no-ops, others may trigger benign errors
    // (e.g., patchset applying already-present rows). Either way, the
    // replica's data should remain correct.
    for (const auto& om : diff_resp) {
        try {
            replica.handle_message(om.msg);
        } catch (const Error&) {
            // Stale patchset on already-converged data — benign.
        }
    }
    CHECK(replica_db.count("t1") == 2);
}

// A duplicated round delivers DiffReady twice. The second copy is stale.
// Its NeedBuckets still arrives afterwards. Stepping into DiffRows to wait
// for a DiffReady that was already refused rejects every later changeset.
TEST_CASE("convergence: stale DiffReady keeps its NeedBuckets from waiting") {
    DB master_db, replica_db;
    master_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");
    replica_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");
    Master master(master_db.db);
    Replica replica(replica_db.db);
    sync_handshake(master, replica);
    master_db.exec("INSERT INTO t1 VALUES (1, 'a')");
    for (const auto& message : master.flush()) replica.handle_message(message.msg);
    REQUIRE(replica.state() == Replica::State::Live);
    REQUIRE(replica.current_seq() == 1);

    replica.handle_message(DiffReadyMsg{0, {}, {}});
    replica.handle_message(NeedBucketsMsg{});
    CHECK(replica.state() == Replica::State::Live);
    CHECK(replica.current_seq() == 1);

    master_db.exec("INSERT INTO t1 VALUES (2, 'b')");
    for (const auto& message : master.flush()) replica.handle_message(message.msg);
    CHECK(replica.state() == Replica::State::Live);
    CHECK(replica.current_seq() == 2);
    CHECK(replica_db.count("t1") == 2);
}

// All-match round: NeedBuckets, then DiffReady. A second copy of that
// empty NeedBuckets arrives after the round is Live. It must not enter
// DiffRows, or the next changeset is refused.
TEST_CASE("convergence: duplicate empty NeedBuckets does not wait") {
    DB master_db, replica_db;
    master_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");
    replica_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");
    Master master(master_db.db);
    Replica replica(replica_db.db);
    sync_handshake(master, replica);

    auto probe = replica.converge();
    auto response = master.handle_message(probe.front().msg);
    REQUIRE(response.size() == 2);
    REQUIRE(std::holds_alternative<NeedBucketsMsg>(response[0].msg));
    REQUIRE(std::holds_alternative<DiffReadyMsg>(response[1].msg));
    REQUIRE(std::get<NeedBucketsMsg>(response[0].msg).ranges.empty());
    replica.handle_message(response[0].msg);
    replica.handle_message(response[1].msg);
    replica.handle_message(response[0].msg);
    CHECK(replica.state() == Replica::State::Live);

    master_db.exec("INSERT INTO t1 VALUES (1, 'a')");
    for (const auto& message : master.flush()) replica.handle_message(message.msg);
    CHECK(replica.state() == Replica::State::Live);
    CHECK(replica.current_seq() == 1);
    CHECK(replica_db.count("t1") == 1);
}

TEST_CASE("convergence: schema mismatch via converge()") {
    // Schema mismatch detected through converge() rather than hello().
    DB master_db, replica_db;
    master_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");
    replica_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT, extra INT)");

    Master master(master_db.db);
    Replica replica(replica_db.db);

    // converge() sends BucketHashes with schema_version.
    auto probe = replica.converge();
    auto resp = master.handle_message(probe[0].msg);

    // Master should detect schema mismatch and return ErrorMsg.
    REQUIRE(!resp.empty());
    CHECK(std::holds_alternative<ErrorMsg>(resp[0].msg));
    auto& err = std::get<ErrorMsg>(resp[0].msg);
    CHECK(err.code == ErrorCode::SchemaMismatch);
    CHECK(!err.remote_schema_sql.empty());
}

// T15/F1: diff sync identifies rows by rowid, which is only stable across
// databases when the PK is an INTEGER PRIMARY KEY (rowid alias). A TEXT or
// composite PK would silently diverge/lose rows, so such tables must be
// rejected at construction rather than tracked.
TEST_CASE("diff sync: non-integer-PK table is rejected at construction (T15/F1)") {
    {
        DB d;
        d.exec("CREATE TABLE t (id TEXT PRIMARY KEY, v TEXT)");
        CHECK_THROWS_AS(Master(d.db), Error);
    }
    {
        DB d;
        d.exec("CREATE TABLE t (id TEXT PRIMARY KEY, v TEXT)");
        CHECK_THROWS_AS(Replica(d.db), Error);
    }
    {
        // Composite PK is not a rowid alias either.
        DB d;
        d.exec("CREATE TABLE t (a INTEGER, b INTEGER, v TEXT, PRIMARY KEY(a, b))");
        CHECK_THROWS_AS(Master(d.db), Error);
    }
    {
        // A single INTEGER PRIMARY KEY (rowid alias) is fine.
        DB d;
        d.exec("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)");
        CHECK_NOTHROW(Master(d.db));
    }
}

// T17/F3: the master must honor each transmitted bucket_hi so that a
// bucket_size mismatch between the two sides never leaves rows un-diffed.
TEST_CASE("diff sync: bucket_size mismatch still converges (T17/F3)") {
    DB master_db, replica_db;
    const char* schema = "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)";
    master_db.exec(schema);
    replica_db.exec(schema);

    MasterConfig mcfg;
    mcfg.bucket_size = 1024;
    Master master(master_db.db, mcfg);  // master empty

    // Replica has rows 1..4000 that the (empty) master lacks.
    replica_db.exec("BEGIN");
    for (int i = 1; i <= 4000; ++i) {
        replica_db.exec(("INSERT INTO t VALUES (" + std::to_string(i) +
                         ", 'x')").c_str());
    }
    replica_db.exec("COMMIT");

    ReplicaConfig rcfg;
    rcfg.bucket_size = 4096;
    Replica replica(replica_db.db, rcfg);

    handshake(master, replica);

    CHECK(replica.state() == Replica::State::Live);
    // Master is empty, so the replica must be emptied. Before the fix the
    // master requests only [0,1023] and rows 1024..4000 survive (2977 rows).
    CHECK(replica_db.count("t") == 0);
}

// T21/F7: if the diff-ready delete loop throws, handle_diff_ready must roll
// back the transaction and restore the prior foreign_keys setting.
TEST_CASE("diff sync: delete-loop failure rolls back and restores FK (T21/F7)") {
    DB master_db, replica_db;
    const char* schema = "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)";
    master_db.exec(schema);
    replica_db.exec(schema);

    Master master(master_db.db);
    master_db.exec("INSERT INTO t VALUES (1, 'a')");
    master.flush();

    // Replica has an extra row (id=2) the master lacks → master emits a
    // delete for it; the caller's authorizer aborts that delete. User
    // triggers are disabled during apply, so they cannot inject a failure.
    replica_db.exec("INSERT INTO t VALUES (1, 'a')");
    replica_db.exec("INSERT INTO t VALUES (2, 'b')");
    REQUIRE(sqlite3_set_authorizer(replica_db.db,
        [](void*, int action, const char* table, const char*, const char*, const char*) {
            return action == SQLITE_DELETE && table && std::string_view(table) == "t"
                ? SQLITE_DENY : SQLITE_OK;
        }, nullptr) == SQLITE_OK);
    replica_db.exec("PRAGMA foreign_keys = ON");

    Replica replica(replica_db.db);
    CHECK_THROWS_AS(handshake(master, replica), Error);

    // Transaction must be rolled back and FK enforcement restored.
    CHECK(sqlite3_get_autocommit(replica_db.db) == 1);
    CHECK(replica_db.query_val("PRAGMA foreign_keys") == "1");
    CHECK(replica.state() == Replica::State::Error);
    CHECK(replica.current_seq() == 0);
    CHECK(replica_db.count("t") == 2);
    REQUIRE(sqlite3_set_authorizer(replica_db.db, nullptr, nullptr) == SQLITE_OK);
}

// T22/F8: a throw inside build_insert_patchset must not leave its
// attachment behind and poison future diff syncs on the same connection.
TEST_CASE("diff sync: failed patchset build does not leak _sqlpipe_stage (T22/F8)") {
    DB master_db, replica_db;
    const char* schema = "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)";
    master_db.exec(schema);
    replica_db.exec(schema);

    Master master(master_db.db);
    master_db.exec("INSERT INTO t (id, v) VALUES (1, 'hello')");

    REQUIRE(sqlite3_set_authorizer(master_db.db,
        [](void*, int op, const char* table, const char*, const char* schema, const char*) {
            return op == SQLITE_INSERT && schema && table &&
                std::string_view(schema) == "_sqlpipe_stage" &&
                std::string_view(table) == "t" ? SQLITE_DENY : SQLITE_OK;
        }, nullptr) == SQLITE_OK);
    Replica replica(replica_db.db);
    CHECK_THROWS_AS(handshake(master, replica), Error);
    REQUIRE(sqlite3_set_authorizer(master_db.db, nullptr, nullptr) == SQLITE_OK);
    CHECK(master_db.query_val(
        "SELECT name FROM pragma_database_list WHERE name='_sqlpipe_stage'")
        == "");

    Replica replica2(replica_db.db);
    handshake(master, replica2);
    CHECK(replica2.state() == Replica::State::Live);
    CHECK(replica_db.count("t") == 1);
}

// T24/F10: the schema fingerprint carries the full sqlift structural hash
// ([algo_id][32-byte SHA-256]), not a 32-bit fold, so the compatibility gate
// has full collision resistance instead of a ~2^-32 false-match.
TEST_CASE("schema fingerprint carries the full hash, not a 32-bit fold (T24/F10)") {
    DB a;
    a.exec("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)");
    Master ma(a.db);
    auto fp = ma.schema_version();
    // 1 algorithm-id byte + 32-byte SHA-256 digest — not a 4-byte fold.
    REQUIRE(fp.size() == 33);
    CHECK(fp[0] == static_cast<std::uint8_t>(SchemaFingerprintAlgo::SqliftSha256));

    // Determinism: the same schema yields the same fingerprint.
    DB a2;
    a2.exec("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)");
    Master ma2(a2.db);
    CHECK(ma2.schema_version() == fp);

    // Distinctness: a schema differing only in a column's declared type — the
    // exact affinity-only difference the audit flagged as silently corrupting
    // under a fold — now produces a different fingerprint.
    DB b;
    b.exec("CREATE TABLE t (id INTEGER PRIMARY KEY, v INTEGER)");
    Master mb(b.db);
    CHECK(mb.schema_version() != fp);
}

// T24: bumping the protocol version means a peer on an older protocol is
// rejected cleanly, so a v6<->v7 pair cannot silently interoperate across the
// wire-format change.
TEST_CASE("handshake rejects a mismatched protocol version (T24)") {
    DB master_db;
    master_db.exec("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)");
    Master master(master_db.db);

    auto resp = master.handle_message(
        HelloMsg{kBaseProtocolVersion - 1, SchemaVersion{0x01}, {}});
    REQUIRE(resp.size() == 1);
    REQUIRE(std::holds_alternative<ErrorMsg>(resp[0].msg));
    CHECK(std::get<ErrorMsg>(resp[0].msg).code == ErrorCode::ProtocolError);
}

TEST_CASE("sqlite peer rejects postgres protocol v8 Hello (T34)") {
    DB master_db;
    master_db.exec("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)");
    Master master(master_db.db);

    auto resp = master.handle_message(
        HelloMsg{kPostgresProtocolVersion, SchemaVersion{0x02}, {}});
    REQUIRE(resp.size() == 1);
    REQUIRE(std::holds_alternative<ErrorMsg>(resp[0].msg));
    CHECK(std::get<ErrorMsg>(resp[0].msg).code == ErrorCode::ProtocolError);
}

// A live changeset that arrives while converge is still exchanging bucket
// hashes must not stick the replica in Error, and is not refused: it is
// held, with no reply, until the replica is Live. The diff finishes, the
// row lands, and redelivering the changeset afterwards is a no-op.
TEST_CASE("changeset during converge does not latch Error") {
    DB master_db;
    master_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");
    DB replica_db;
    replica_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");
    Master master(master_db.db);
    Replica replica(replica_db.db);
    handshake(master, replica);

    master_db.exec("INSERT INTO t1 VALUES (1, 'live')");
    auto live = master.flush();
    REQUIRE_FALSE(live.empty());

    auto probe = replica.converge();
    REQUIRE(replica.state() == Replica::State::DiffBuckets);
    auto early = replica.handle_message(live[0].msg);
    CHECK(replica.state() == Replica::State::DiffBuckets);
    CHECK(early.messages.empty());
    CHECK(early.changes.empty());

    auto resp = master.handle_message(probe[0].msg);
    for (const auto& om : resp) {
        auto next = replica.handle_message(om.msg);
        for (const auto& om2 : next.messages) {
            auto back = master.handle_message(om2.msg);
            for (const auto& om3 : back) replica.handle_message(om3.msg);
        }
    }
    CHECK(replica.state() == Replica::State::Live);
    CHECK(replica_db.query_val("SELECT val FROM t1 WHERE id = 1") == "live");
    CHECK_NOTHROW(replica.handle_message(live[0].msg));
    CHECK(replica.state() == Replica::State::Live);
    CHECK(replica_db.count("t1") == 1);

    // The batch entry point has the same gate.
    Replica batch(replica_db.db);
    handshake(master, batch);
    auto again = batch.converge();
    REQUIRE(batch.state() == Replica::State::DiffBuckets);
    Message one = live[0].msg;
    auto batched = batch.handle_messages(std::span<const Message>(&one, 1));
    CHECK(batch.state() == Replica::State::DiffBuckets);
    CHECK(batched.messages.empty());
    (void)again;
}

TEST_CASE("a changeset that overtakes its DiffReady is applied once Live") {
    // Found by TLC (formal/Sync.tla). The master's replay answer is an
    // empty diff at the replica's sequence followed by the queued
    // changesets. On a transport that does not order them, a changeset can
    // arrive first. It used to be refused and lost, so the replica went
    // Live one changeset behind, and its report of the refusal drew an
    // error from the master that stopped it.
    DB master_db, replica_db;
    for (auto* db : {&master_db, &replica_db}) {
        db->exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");
    }
    Master master(master_db.db);
    Replica replica(replica_db.db);
    master_db.exec("INSERT INTO t1 VALUES (1, 'one')");
    handshake(master, replica);
    REQUIRE(replica.current_seq() == 1);

    // Two more changesets land in the master's queue while the link is down.
    master_db.exec("INSERT INTO t1 VALUES (2, 'two')");
    for (const auto& out : master.flush()) (void)out;
    master_db.exec("INSERT INTO t1 VALUES (3, 'three')");
    for (const auto& out : master.flush()) (void)out;

    auto answer = master.handle_message(replica.converge().front().msg);
    // Empty NeedBuckets, empty DiffReady at sequence 1, changesets 2 and 3.
    REQUIRE(answer.size() == 4);
    REQUIRE(std::holds_alternative<DiffReadyMsg>(answer[1].msg));

    // Delivered last to first.
    std::vector<OutMessage> replies;
    for (auto it = answer.rbegin(); it != answer.rend(); ++it) {
        auto hr = replica.handle_message(it->msg);
        replies.insert(replies.end(), hr.messages.begin(), hr.messages.end());
    }
    CHECK(replica.state() == Replica::State::Live);
    CHECK(replica.current_seq() == master.current_seq());
    CHECK(replica_db.count("t1") == 3);
    for (const auto& reply : replies) {
        CHECK_FALSE(std::holds_alternative<ErrorMsg>(reply.msg));
    }

    // A replica's error report is logged by the master, not answered.
    CHECK(master.handle_message(
        Message{ErrorMsg{ErrorCode::InvalidState, "a report"}}).empty());
}


// A delete table name is data. It must not close the quoted identifier
// and turn the rest of the statement into SQL.
TEST_CASE("diff delete name cannot become SQL") {
    DB master_db;
    master_db.exec("CREATE TABLE items (id INTEGER PRIMARY KEY, val TEXT)");
    master_db.exec("INSERT INTO items VALUES (1, 'a'), (2, 'b')");
    DB replica_db;
    replica_db.exec("CREATE TABLE items (id INTEGER PRIMARY KEY, val TEXT)");
    replica_db.exec("INSERT INTO items VALUES (1, 'a'), (2, 'b')");
    Master master(master_db.db);
    Replica replica(replica_db.db);
    handshake(master, replica);
    REQUIRE(replica.state() == Replica::State::Live);
    REQUIRE(replica_db.count("items") == 2);

    DiffReadyMsg evil;
    evil.seq = replica.current_seq();
    evil.deletes.push_back(TableDeletes{"items\" WHERE 1 --", {1}});
    CHECK_THROWS_AS(replica.handle_message(Message{evil}), Error);
    CHECK(replica_db.count("items") == 2);
    CHECK(replica.state() == Replica::State::Live);
}

// A delete may name only a table the replica replicates. A table that
// exists on the replica but is outside its filter is the replica's own,
// and a quoted name for it is valid SQL, so only the tracked-set check
// stands between a DiffReady and its rows.
TEST_CASE("diff delete of a table outside the filter is refused") {
    DB master_db;
    master_db.exec("CREATE TABLE items (id INTEGER PRIMARY KEY, val TEXT)");
    master_db.exec("INSERT INTO items VALUES (1, 'a')");
    DB replica_db;
    replica_db.exec("CREATE TABLE items (id INTEGER PRIMARY KEY, val TEXT)");
    replica_db.exec("INSERT INTO items VALUES (1, 'a')");
    replica_db.exec("CREATE TABLE local_notes (id INTEGER PRIMARY KEY, val TEXT)");
    replica_db.exec("INSERT INTO local_notes VALUES (1, 'mine'), (2, 'also mine')");
    MasterConfig mc;
    mc.table_filter = std::set<std::string>{"items"};
    ReplicaConfig rc;
    rc.table_filter = std::set<std::string>{"items"};
    Master master(master_db.db, mc);
    Replica replica(replica_db.db, rc);
    handshake(master, replica);
    REQUIRE(replica.state() == Replica::State::Live);

    DiffReadyMsg evil;
    evil.seq = replica.current_seq();
    evil.deletes.push_back(TableDeletes{"local_notes", {1}});
    CHECK_THROWS_AS(replica.handle_message(Message{evil}), Error);
    CHECK(replica_db.count("local_notes") == 2);
    CHECK(replica_db.count("items") == 1);
    CHECK(replica.state() == Replica::State::Live);
}

// A row written and flushed while converge is waiting for row hashes, in a
// bucket that already matched, is in no requested range. The replica
// refuses the changeset while it is diffing and skips it afterwards, since
// the DiffReady carries a later sequence. The diff has to carry the row.
TEST_CASE("row flushed during a converge round trip in a matched bucket") {
    for (const bool exclusive : {false, true}) {
        CAPTURE(exclusive);
        DB master_db;
        DB replica_db;
        for (auto* db : {&master_db, &replica_db}) {
            db->exec("CREATE TABLE t (id INTEGER PRIMARY KEY, val TEXT)");
            db->exec("INSERT INTO t VALUES (5000, 'same')");
        }
        MasterConfig mc;
        mc.changeset_queue_size = 0;
        mc.exclusive_replica = exclusive;
        Master master(master_db.db, mc);
        Replica replica(replica_db.db);
        handshake(master, replica);

        master_db.exec("INSERT INTO t VALUES (1, 'a')");
        for (const auto& om : master.flush()) replica.handle_message(om.msg);
        replica_db.exec("UPDATE t SET val = 'drift' WHERE id = 1");

        auto buckets = replica.converge();
        auto need = master.handle_message(buckets[0].msg);
        master_db.exec("INSERT INTO t VALUES (5001, 'during')");
        auto live = master.flush();
        REQUIRE_FALSE(live.empty());
        for (const auto& om : live) replica.handle_message(om.msg);

        std::vector<Message> to_master;
        for (const auto& om : need) {
            for (const auto& back : replica.handle_message(om.msg).messages) {
                to_master.push_back(back.msg);
            }
        }
        for (const auto& msg : to_master) {
            for (const auto& om : master.handle_message(msg)) replica.handle_message(om.msg);
        }
        for (const auto& om : live) replica.handle_message(om.msg);

        CHECK(replica.state() == Replica::State::Live);
        CHECK(replica.current_seq() == master.current_seq());
        CHECK(replica_db.query_val("SELECT val FROM t WHERE id = 1") == "a");
        CHECK(replica_db.query_val("SELECT val FROM t WHERE id = 5001") == "during");
    }
}

// The master builds its bucket hashes from the tables present now, not
// from the list it scanned at construction. The row hashes that answer
// them name the same tables and must be accepted.
TEST_CASE("converge covers a table created after the master") {
    DB master_db;
    DB replica_db;
    Master master(master_db.db);
    for (auto* db : {&master_db, &replica_db}) {
        db->exec("CREATE TABLE later (id INTEGER PRIMARY KEY, val TEXT)");
    }
    master_db.exec("INSERT INTO later VALUES (1, 'new')");
    replica_db.exec("INSERT INTO later VALUES (2, 'remove')");
    Replica replica(replica_db.db);

    handshake(master, replica);

    CHECK(replica.state() == Replica::State::Live);
    CHECK(replica_db.query_val("SELECT val FROM later WHERE id = 1") == "new");
    CHECK(replica_db.count("later") == 1);
}

// INTEGER PRIMARY KEY DESC is not a rowid alias: the logical id and the
// rowid diverge, and a diff then inserts the master's row beside the
// replica's. Rejecting the table is the safe outcome.
TEST_CASE("descending INTEGER PRIMARY KEY cannot finish live with both rows") {
    DB src, dst;
    const char* schema = "CREATE TABLE t(id INTEGER PRIMARY KEY DESC, v TEXT)";
    src.exec(schema);
    dst.exec(schema);
    try {
        Master master(src.db);
        Replica replica(dst.db);
        sync_handshake(master, replica);
        src.exec("INSERT INTO t(id, v) VALUES (5, 'master')");
        dst.exec("INSERT INTO t(id, v) VALUES (9, 'local')");
        converge(master, replica);
        CHECK(replica.state() == Replica::State::Live);
        CHECK(src.query_val(
                  "SELECT group_concat(id || '=' || v, ',') "
                  "FROM (SELECT id, v FROM t ORDER BY id)") ==
              dst.query_val(
                  "SELECT group_concat(id || '=' || v, ',') "
                  "FROM (SELECT id, v FROM t ORDER BY id)"));
        FAIL("descending INTEGER PRIMARY KEY was replicated");
    } catch (const Error& e) {
        CHECK(e.code() == ErrorCode::WithoutRowidTable);
    }
}

TEST_CASE("top rowid bucket is diffed when bucket_size is not a power of two") {
    const auto rid = std::to_string(std::numeric_limits<std::int64_t>::max() - 10);
    MasterConfig mc;
    ReplicaConfig rc;
    mc.bucket_size = rc.bucket_size = 1000;
    DB src, dst;
    src.exec("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)");
    dst.exec("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)");
    Master master(src.db, mc);
    Replica replica(dst.db, rc);
    sync_handshake(master, replica);
    src.exec(("INSERT INTO t(id, v) VALUES (" + rid + ", 'master')").c_str());
    dst.exec(("INSERT INTO t(id, v) VALUES (" + rid + ", 'replica')").c_str());
    converge(master, replica);
    CHECK(replica.state() == Replica::State::Live);
    CHECK(replica.current_seq() == master.current_seq());
    CHECK(dst.query_val("SELECT v FROM t") == "master");
    CHECK(src.query_val("SELECT count(*) FROM t") ==
          dst.query_val("SELECT count(*) FROM t"));
}

TEST_CASE("default bucket size still diffs a rowid near INT64_MAX") {
    const auto rid = std::to_string(std::numeric_limits<std::int64_t>::max() - 10);
    DB src, dst;
    src.exec("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)");
    dst.exec("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)");
    Master master(src.db);
    Replica replica(dst.db);
    sync_handshake(master, replica);
    src.exec(("INSERT INTO t(id, v) VALUES (" + rid + ", 'master')").c_str());
    dst.exec(("INSERT INTO t(id, v) VALUES (" + rid + ", 'replica')").c_str());
    converge(master, replica);
    CHECK(replica.state() == Replica::State::Live);
    CHECK(dst.query_val("SELECT v FROM t") == "master");
}

TEST_CASE("negative rowid is diffed when bucket_size is not a power of two") {
    MasterConfig mc;
    ReplicaConfig rc;
    mc.bucket_size = rc.bucket_size = 1000;
    DB src, dst;
    src.exec("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)");
    dst.exec("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)");
    Master master(src.db, mc);
    Replica replica(dst.db, rc);
    sync_handshake(master, replica);
    src.exec("INSERT INTO t(id, v) VALUES (-1500, 'master')");
    dst.exec("INSERT INTO t(id, v) VALUES (-1500, 'replica')");
    converge(master, replica);
    CHECK(replica.state() == Replica::State::Live);
    CHECK(dst.query_val("SELECT v FROM t") == "master");
}

TEST_CASE("bucket_size of zero is rejected when buckets are computed") {
    DB src, dst;
    src.exec("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)");
    dst.exec("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)");
    src.exec("INSERT INTO t VALUES (1, 'a')");
    MasterConfig mc;
    ReplicaConfig rc;
    mc.bucket_size = rc.bucket_size = 0;
    Master master(src.db, mc);
    Replica replica(dst.db, rc);
    CHECK_THROWS_AS(sync_handshake(master, replica), Error);
}

TEST_CASE("schema mismatch handshake does not return while the replica is in Error") {
    // TEXT versus NUMERIC is a mismatch sqlift can migrate, and that path
    // resets the replica to Init. A callback that refuses the migration is
    // what leaves the replica in Error.
    DB master_db, replica_db;
    master_db.exec("CREATE TABLE t(id INTEGER PRIMARY KEY, val TEXT)");
    replica_db.exec("CREATE TABLE t(id INTEGER PRIMARY KEY, val NUMERIC)");
    Master master(master_db.db);
    ReplicaConfig rc;
    rc.on_schema_mismatch = [](const SchemaVersion&, const SchemaVersion&,
                               const std::string&) { return false; };
    Replica replica(replica_db.db, rc);
    CHECK_THROWS_AS(sync_handshake(master, replica), Error);
    CHECK(replica.state() == Replica::State::Error);
}

TEST_CASE("review: rowid alias validation covers every role") {
    for (const char* ddl : {
            "CREATE TABLE t(id INTEGER PRIMARY KEY DESC, v TEXT)",
            "CREATE TABLE t(id INTEGER PRIMARY KEY ASC, v TEXT)",
            "CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)",
            "CREATE TABLE t(id INTEGER, v TEXT, PRIMARY KEY(id DESC))"}) {
        CAPTURE(ddl);
        const bool rejected = std::string(ddl).find("KEY DESC") != std::string::npos;
        for (const std::string role : {"master", "replica", "relay", "client", "server"}) {
            CAPTURE(role);
            DB db;
            db.exec(ddl);
            bool threw = false;
            try {
                if (role == "master") { Master value(db.db); }
                if (role == "replica") { Replica value(db.db); }
                if (role == "relay") { Relay value(db.db); }
                if (role == "client") {
                    PeerConfig cfg;
                    cfg.approve_any_ownership = true;  // the tests own both ends
                    cfg.owned_tables = {"t"};
                    Peer value(db.db, cfg);
                    value.start();
                }
                if (role == "server") {
                    DB remote;
                    remote.exec("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)");
                    PeerConfig client_cfg;
                    client_cfg.approve_any_ownership = true;  // the tests own both ends
                    client_cfg.owned_tables = {"t"};
                    Peer client(remote.db, client_cfg);
                    PeerConfig server_cfg;
                    server_cfg.approve_any_ownership = true;  // the tests own both ends
                    server_cfg.role = PeerRole::Server;
                    Peer server(db.db, server_cfg);
                    server.handle_message(client.start().front().msg);
                }
            } catch (const Error& e) {
                threw = true;
                CHECK(e.code() == ErrorCode::WithoutRowidTable);
            }
            CHECK(threw == rejected);
            if (!rejected) {
                db.exec("INSERT INTO t VALUES (5, 'row')");
                CHECK(db.query_val("SELECT rowid FROM t") == "5");
            }
        }
    }
}

TEST_CASE("review: bucket ranges retain their rowid grid on the wire") {
    const struct {
        const char* rowid;
        std::int64_t size, lo, hi;
    } cases[] = {
        {"-2000", 1000, -2000, -1001},
        {"-1000", 1000, -1000, -1},
        {"-1", 1000, -1000, -1},
        {"0", 1000, 0, 999},
        {"1000", 1000, 1000, 1999},
        {"9223372036854775797", 1000, 9223372036854775000LL, INT64_MAX},
        {"9223372036854775797", 1024, 9223372036854774784LL, INT64_MAX},
        // Clip only the unrepresentable portion of the mathematical bucket.
        {"-9223372036854775808", 1000, INT64_MIN, -9223372036854775001LL},
        {"-9223372036854775808", 1024, INT64_MIN, -9223372036854774785LL},
        {"-9223372036854775808", INT64_MAX, INT64_MIN, INT64_MIN},
    };
    for (const auto& c : cases) {
        CAPTURE(c.rowid);
        CAPTURE(c.size);
        DB db;
        db.exec("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)");
        db.exec((std::string("INSERT INTO t VALUES (") + c.rowid + ", 'row')").c_str());
        ReplicaConfig cfg;
        cfg.bucket_size = c.size;
        Replica replica(db.db, cfg);
        auto msg = replica.converge();
        REQUIRE(msg.size() == 1);
        const auto wire = serialize(msg.front().msg);
        const auto decoded = deserialize(wire);
        const auto& buckets = std::get<BucketHashesMsg>(decoded).buckets;
        REQUIRE(buckets.size() == 1);
        CHECK(buckets.front().bucket_lo == c.lo);
        CHECK(buckets.front().bucket_hi == c.hi);
        CHECK(buckets.front().row_count == 1);
    }
}

TEST_CASE("convergence: a duplicate NeedBuckets after the round finished is ignored") {
    // Found while adding round ids: the duplicate sent a Live replica back
    // to DiffRows, and the master, having closed the round, never answered.
    DB source, target;
    for (auto* db : {&source, &target}) {
        db->exec("CREATE TABLE t (id INTEGER PRIMARY KEY, val TEXT)");
    }
    source.exec("INSERT INTO t VALUES (1, 'one')");
    Master master(source.db);
    Replica replica(target.db);
    auto need = master.handle_message(replica.converge().front().msg);
    REQUIRE(std::holds_alternative<NeedBucketsMsg>(need.front().msg));
    auto rows = deliver(need, replica);
    auto diff = master.handle_message(rows.messages.front().msg);
    deliver(diff, replica);
    REQUIRE(replica.state() == Replica::State::Live);

    auto again = deliver(need, replica);       // transport duplicate
    CHECK(again.messages.empty());
    CHECK(replica.state() == Replica::State::Live);
    deliver(diff, replica);                    // and of the diff
    CHECK(replica.state() == Replica::State::Live);
    // The master does not answer hashes for a round it has closed.
    CHECK(master.handle_message(rows.messages.front().msg).empty());

    source.exec("INSERT INTO t VALUES (2, 'two')");
    deliver(master.flush(), replica);
    CHECK(target.count("t") == 2);
}

TEST_CASE("convergence: three replicas converge at once while the master writes") {
    DB source;
    source.exec("CREATE TABLE t (id INTEGER PRIMARY KEY, val TEXT)");
    source.exec("INSERT INTO t VALUES (1, 'one'), (2000, 'two'), (5000, 'five')");
    std::vector<std::unique_ptr<DB>> dbs;
    std::vector<std::unique_ptr<Replica>> replicas;
    Master master(source.db);
    for (int i = 0; i < 3; ++i) {
        dbs.push_back(std::make_unique<DB>());
        dbs.back()->exec("CREATE TABLE t (id INTEGER PRIMARY KEY, val TEXT)");
        if (i == 1) dbs.back()->exec("INSERT INTO t VALUES (1, 'stale'), (9, 'extra')");
        replicas.push_back(std::make_unique<Replica>(dbs.back()->db));
    }
    // Every bucket comparison first, then a write, then the row hashes in
    // reverse order.
    std::vector<std::vector<OutMessage>> needs;
    for (auto& r : replicas) needs.push_back(master.handle_message(r->converge().front().msg));
    source.exec("INSERT INTO t VALUES (3, 'three'); DELETE FROM t WHERE id = 2000");
    std::vector<std::vector<OutMessage>> pending;
    for (int i = 2; i >= 0; --i) {
        auto rows = deliver(needs[i], *replicas[i]);
        for (const auto& m : rows.messages) {
            for (const auto& answer : master.handle_message(m.msg)) {
                CHECK_FALSE(std::holds_alternative<ErrorMsg>(answer.msg));
                replicas[i]->handle_message(answer.msg);
            }
        }
    }
    auto live = master.flush();
    for (int i = 0; i < 3; ++i) {
        CAPTURE(i);
        for (const auto& m : live) replicas[i]->handle_message(m.msg);
        CHECK(replicas[i]->state() == Replica::State::Live);
        CHECK(replicas[i]->current_seq() == master.current_seq());
        CHECK(dbs[i]->count("t") == 3);
        CHECK(dbs[i]->query_val("SELECT group_concat(val, ',') FROM (SELECT val FROM t ORDER BY id)")
              == "one,three,five");
    }
}

TEST_CASE("convergence: a duplicate BucketHashes does not restart an open round") {
    // Found by TLC (formal/Sync.tla). The master used to restart the round
    // on the duplicate and ask for ranges computed from its rows now, while
    // the replica's RowHashes, already sent, answered the first ranges.
    // Rows the stale answer did not cover were read as absent on the
    // replica, their deletes were skipped, and the replica went Live at the
    // master's sequence holding a row the master had deleted.
    DB source, target;
    for (auto* db : {&source, &target}) {
        db->exec("CREATE TABLE t (id INTEGER PRIMARY KEY, val TEXT)");
    }
    target.exec("INSERT INTO t VALUES (1, 'stays?'), (5000, 'extra')");
    source.exec("INSERT INTO t VALUES (1, 'stays?')");
    Master master(source.db);
    Replica replica(target.db);

    auto probe = replica.converge();
    auto need = master.handle_message(probe.front().msg);   // asks about row 5000's bucket
    source.exec("DELETE FROM t WHERE id = 1");               // now bucket 0 differs too
    for (const auto& m : master.flush()) (void)m;            // closed while the round waits
    auto rows = deliver(need, replica);
    REQUIRE(rows.messages.size() == 1);

    // The transport delivers the first BucketHashes a second time.
    auto again = master.handle_message(probe.front().msg);
    CHECK(again.empty());

    deliver(master.handle_message(rows.messages.front().msg), replica);
    REQUIRE(replica.state() == Replica::State::Live);
    CHECK(replica.current_seq() == master.current_seq());
    CHECK(target.count("t") == 0);
}

TEST_CASE("convergence: row hashes for other ranges are ignored (protocol 7)") {
    // Without round ids a second BucketHashes still restarts the round, so
    // the RowHashes that answered the first NeedBuckets must not be read
    // against the second one's ranges.
    DB source, target;
    for (auto* db : {&source, &target}) {
        db->exec("CREATE TABLE t (id INTEGER PRIMARY KEY, val TEXT)");
    }
    target.exec("INSERT INTO t VALUES (1, 'gone'), (5000, 'extra')");
    source.exec("INSERT INTO t VALUES (1, 'gone')");
    Master master(source.db);
    ReplicaConfig rc;
    rc.protocol_version = kBaseProtocolVersion;
    Replica replica(target.db, rc);

    auto probe = replica.converge();
    auto first_need = master.handle_message(probe.front().msg);
    auto first_rows = deliver(first_need, replica);
    REQUIRE(first_rows.messages.size() == 1);
    source.exec("DELETE FROM t WHERE id = 1");
    auto second_need = master.handle_message(probe.front().msg);  // duplicate restarts
    REQUIRE(std::get<NeedBucketsMsg>(second_need.front().msg).ranges.size() == 2);

    // The stale answer covers one range of the two now asked for.
    CHECK(master.handle_message(first_rows.messages.front().msg).empty());
    CHECK(target.count("t") == 2);

    // A fresh round finishes the job.
    auto retry = replica.converge();
    auto rows = deliver(master.handle_message(retry.front().msg), replica);
    deliver(master.handle_message(rows.messages.front().msg), replica);
    CHECK(replica.state() == Replica::State::Live);
    CHECK(target.count("t") == 0);
}

TEST_CASE("schema mismatch: the default refuses and changes nothing") {
    // 🎯T121: adoption is something the application asks for.
    DB master_db, replica_db;
    master_db.exec("CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT, score REAL);"
                   "INSERT INTO t VALUES (1, 'a', 1.5)");
    replica_db.exec("CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT);"
                    "INSERT INTO t VALUES (7, 'local')");
    Master master(master_db.db);
    Replica replica(replica_db.db);
    auto answer = master.handle_message(replica.converge().front().msg);
    REQUIRE(answer.size() == 1);
    REQUIRE(std::get<ErrorMsg>(answer[0].msg).code == ErrorCode::SchemaMismatch);
    replica.handle_message(answer[0].msg);
    CHECK(replica.state() == Replica::State::Error);
    CHECK(replica_db.query_val("SELECT count(*) FROM pragma_table_info('t')") == "2");
    CHECK(replica_db.query_val("SELECT name FROM t WHERE id = 7") == "local");
}

TEST_CASE("schema adoption: indexes, triggers and views come with the tables") {
    // 🎯T121.
    DB master_db, replica_db;
    master_db.exec(
        "CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT, score REAL);"
        "CREATE TABLE log (id INTEGER PRIMARY KEY, what TEXT);"
        "CREATE INDEX ix_t_name ON t(name);"
        "CREATE VIEW v_t AS SELECT id, name FROM t;"
        "CREATE TRIGGER tr_t AFTER INSERT ON t BEGIN "
        "  INSERT INTO log (what) VALUES ('t'); END;"
        "INSERT INTO t VALUES (1, 'a', 1.5)");
    replica_db.exec("CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT);"
                    "CREATE TABLE gone (id INTEGER PRIMARY KEY);"
                    "CREATE INDEX ix_old ON t(id, name)");
    Master master(master_db.db);
    ReplicaConfig follow;
    follow.schema_policy = SchemaPolicy::Adopt;
    Replica replica(replica_db.db, follow);

    auto answer = master.handle_message(replica.converge().front().msg);
    // Adopted in the middle of a round: the round starts again by itself.
    replica.handle_message(answer.at(0).msg);
    REQUIRE(replica.state() == Replica::State::DiffBuckets);
    sync_handshake(master, replica);
    CHECK(replica.state() == Replica::State::Live);

    auto objects = replica_db.query_val(
        "SELECT group_concat(name, ',') FROM (SELECT name FROM sqlite_master "
        "WHERE name NOT LIKE '\\_%' ESCAPE '\\' AND name NOT LIKE 'sqlite_%' ORDER BY name)");
    CHECK(objects == "ix_t_name,log,t,tr_t,v_t");
    CHECK(replica_db.query_val("SELECT name FROM v_t WHERE id = 1") == "a");
    // The master's log row is replicated once; the adopted trigger does not
    // fire for replicated rows.
    CHECK(replica_db.count("log") == master_db.count("log"));
}

TEST_CASE("schema change while live: an adopting replica follows it") {
    // 🎯T121. No converge() or hello() is called after the first sync: the
    // master's flush announces the change and the replica does the rest.
    auto pump = [](Master& master, Replica& replica, std::vector<OutMessage> to_replica) {
        while (!to_replica.empty()) {
            std::vector<OutMessage> to_master;
            for (const auto& m : to_replica) {
                auto hr = replica.handle_message(m.msg);
                to_master.insert(to_master.end(), hr.messages.begin(), hr.messages.end());
            }
            to_replica.clear();
            for (const auto& m : to_master) {
                auto out = master.handle_message(m.msg);
                to_replica.insert(to_replica.end(), out.begin(), out.end());
            }
        }
    };
    auto snapshot = [](DB& db, const char* table) {
        return db.query_val((std::string(
            "SELECT group_concat(quote(id) || ':' || quote(v), ',') FROM "
            "(SELECT * FROM ") + table + " ORDER BY id)").c_str());
    };

    struct Change { const char* name; const char* ddl; const char* dml; const char* table; };
    for (const Change& change : {
            Change{"add column",
                   "ALTER TABLE t ADD COLUMN extra TEXT DEFAULT 'd'",
                   "INSERT INTO t (id, v, extra) VALUES (2, 'two', 'x'); UPDATE t SET v = 'ONE' WHERE id = 1",
                   "t"},
            Change{"add table",
                   "CREATE TABLE u (id INTEGER PRIMARY KEY, v TEXT)",
                   "INSERT INTO u VALUES (1, 'in the new table'); INSERT INTO t VALUES (2, 'two')",
                   "u"},
            Change{"rebuild",
                   "CREATE TABLE t2 (id INTEGER PRIMARY KEY, v TEXT, n INTEGER NOT NULL DEFAULT 0);"
                   "INSERT INTO t2 (id, v) SELECT id, v FROM t; DROP TABLE t; ALTER TABLE t2 RENAME TO t",
                   "INSERT INTO t (id, v, n) VALUES (2, 'two', 5)",
                   "t"}}) {
        CAPTURE(change.name);
        DB master_db, replica_db;
        for (auto* db : {&master_db, &replica_db}) {
            db->exec("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)");
        }
        master_db.exec("INSERT INTO t VALUES (1, 'one')");
        Master master(master_db.db);
        ReplicaConfig follow;
        follow.schema_policy = SchemaPolicy::Adopt;
        Replica replica(replica_db.db, follow);
        pump(master, replica, master.handle_message(replica.converge().front().msg));
        REQUIRE(replica.state() == Replica::State::Live);

        master_db.exec(change.ddl);
        master_db.exec(change.dml);
        pump(master, replica, master.flush());

        CHECK(replica.state() == Replica::State::Live);
        CHECK(replica.current_seq() == master.current_seq());
        CHECK(snapshot(replica_db, "t") == snapshot(master_db, "t"));
        CHECK(snapshot(replica_db, change.table) == snapshot(master_db, change.table));
        CHECK(replica_db.query_val(
                  (std::string("SELECT count(*) FROM pragma_table_info('") + change.table + "')").c_str()) ==
              master_db.query_val(
                  (std::string("SELECT count(*) FROM pragma_table_info('") + change.table + "')").c_str()));

        // And it keeps following ordinary writes afterwards.
        master_db.exec("INSERT INTO t (id, v) VALUES (99, 'later')");
        pump(master, replica, master.flush());
        CHECK(replica.state() == Replica::State::Live);
        CHECK(replica_db.query_val("SELECT v FROM t WHERE id = 99") == "later");
    }
}

TEST_CASE("schema change while live: the default stops, with the data as it was") {
    DB master_db, replica_db;
    for (auto* db : {&master_db, &replica_db}) {
        db->exec("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)");
    }
    master_db.exec("INSERT INTO t VALUES (1, 'one')");
    Master master(master_db.db);
    Replica replica(replica_db.db);
    sync_handshake(master, replica);
    REQUIRE(replica.state() == Replica::State::Live);

    master_db.exec("ALTER TABLE t ADD COLUMN extra TEXT");
    master_db.exec("INSERT INTO t VALUES (2, 'two', 'x')");
    for (const auto& out : master.flush()) replica.handle_message(out.msg);

    CHECK(replica.state() == Replica::State::Error);
    CHECK(replica_db.query_val("SELECT count(*) FROM pragma_table_info('t')") == "2");
    CHECK(replica_db.count("t") == 1);
    CHECK(replica_db.query_val("SELECT v FROM t WHERE id = 1") == "one");
}

TEST_CASE("convergence: a row that matched and is then written is in the diff") {
    // Found by TLC (formal/Sync.tla, SyncSafety). The master compares
    // buckets, and a row whose bucket matched is in no range it asks for.
    // If that row is written before the diff is built, the diff must carry
    // it. The master took "written since" from what its capture session
    // would send, which is the net change since the session began: a row
    // inserted before the comparison and deleted after it nets out to
    // nothing, and reached the replica in neither the diff nor a changeset.
    DB m, r;
    const char* schema = "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)";
    m.exec(schema);
    r.exec(schema);
    // Rows 1 and 5000 are in different buckets.
    r.exec("INSERT INTO t VALUES (1, 'x')");
    r.exec("INSERT INTO t VALUES (5000, 'stale')");
    Master master(m.db);
    Replica replica(r.db);

    SUBCASE("inserted before the comparison, deleted after") {
        m.exec("INSERT INTO t VALUES (1, 'x')");  // not flushed
        auto need = master.handle_message(replica.converge()[0].msg);
        REQUIRE(need.size() == 1);
        // Only row 5000's bucket differs.
        REQUIRE(std::get<NeedBucketsMsg>(need[0].msg).ranges.size() == 1);
        m.exec("DELETE FROM t WHERE id = 1");
        auto rows = replica.handle_message(need[0].msg).messages;
        REQUIRE(rows.size() == 1);
        for (auto& out : master.handle_message(rows[0].msg)) {
            replica.handle_message(out.msg);
        }
        for (auto& out : master.flush()) replica.handle_message(out.msg);
        CHECK(replica.state() == Replica::State::Live);
        CHECK(r.count("t") == 0);
        CHECK(m.count("t") == 0);
    }

    SUBCASE("updated before the comparison, put back after") {
        m.exec("INSERT INTO t VALUES (1, 'before')");
        for (auto& out : master.flush()) (void)out;  // a new capture session
        m.exec("UPDATE t SET v = 'x' WHERE id = 1");  // not flushed
        auto need = master.handle_message(replica.converge()[0].msg);
        REQUIRE(need.size() == 1);
        REQUIRE(std::get<NeedBucketsMsg>(need[0].msg).ranges.size() == 1);
        m.exec("UPDATE t SET v = 'before' WHERE id = 1");
        auto rows = replica.handle_message(need[0].msg).messages;
        REQUIRE(rows.size() == 1);
        for (auto& out : master.handle_message(rows[0].msg)) {
            replica.handle_message(out.msg);
        }
        for (auto& out : master.flush()) replica.handle_message(out.msg);
        CHECK(replica.state() == Replica::State::Live);
        auto got = query(r.db, "SELECT v FROM t WHERE id = 1");
        REQUIRE(got.rows.size() == 1);
        CHECK(std::get<std::string>(got.rows[0][0]) == "before");
    }
}
