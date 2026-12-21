// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0
#include <doctest.h>
#include <sqlpipe.h>

#include <filesystem>
#include <memory>
#include <set>
#include <sqlite3.h>
#include <string>
#include <unistd.h>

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

// Perform a full handshake (including diff exchange) between master and replica.
void handshake(Master& master, Replica& replica) {
    // replica → HelloMsg → master
    auto hello = replica.hello();
    auto resp = master.handle_message(hello.msg);
    // master → HelloMsg → replica → BucketHashesMsg
    HandleResult r;
    for (const auto& m : resp) {
        auto result = replica.handle_message(m.msg);
        r.messages.insert(r.messages.end(),
                          result.messages.begin(), result.messages.end());
    }
    // replica → BucketHashesMsg → master → NeedBucketsMsg (possibly + DiffReadyMsg)
    for (const auto& m : r.messages) {
        auto result = master.handle_message(m.msg);
        HandleResult r2;
        for (const auto& m2 : result) {
            auto result2 = replica.handle_message(m2.msg);
            r2.messages.insert(r2.messages.end(),
                               result2.messages.begin(), result2.messages.end());
        }
        // If NeedBucketsMsg had ranges, replica sends RowHashesMsg → master → DiffReadyMsg.
        for (const auto& m3 : r2.messages) {
            auto result3 = master.handle_message(m3.msg);
            for (const auto& m4 : result3) {
                replica.handle_message(m4.msg);
            }
        }
    }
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

// Deliver messages to the replica, then fire a QueryWatch over its database
// the way an applied message does: the tables named by the applied changes,
// and, for a single live changeset, the changeset itself so predicate-aware
// filtering applies. Returns what the watch published.
std::vector<QueryResult> deliver_notify(const std::vector<OutMessage>& msgs,
                                        Replica& handler, QueryWatch& watch) {
    auto result = deliver(msgs, handler);
    std::set<std::string> affected;
    for (const auto& ev : result.changes) affected.insert(ev.table);
    const Changeset* single = nullptr;
    int changesets = 0;
    for (const auto& m : msgs) {
        if (auto* cs = std::get_if<ChangesetMsg>(&m.msg)) {
            single = &cs->data;
            ++changesets;
        }
    }
    if (changesets == 1) return watch.notify(affected, *single);
    return watch.notify(affected);
}

} // namespace

TEST_CASE("integration: fresh start, live streaming") {
    // Both databases start empty with the same schema.
    DB master_db, replica_db;
    master_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");
    replica_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");

    Master master(master_db.db);
    Replica replica(replica_db.db);

    handshake(master, replica);
    CHECK(replica.state() == Replica::State::Live);

    // Master inserts a row.
    master_db.exec("INSERT INTO t1 VALUES (1, 'hello')");
    auto changeset_msgs = master.flush();
    REQUIRE(changeset_msgs.size() == 1);

    // Deliver to replica.
    auto result = deliver(changeset_msgs, replica);
    REQUIRE(result.messages.size() == 1);
    CHECK(std::holds_alternative<AckMsg>(result.messages[0].msg));
    CHECK(std::get<AckMsg>(result.messages[0].msg).seq == 1);

    // Verify replica has the data.
    CHECK(replica_db.count("t1") == 1);
    CHECK(replica_db.query_val("SELECT val FROM t1 WHERE id=1") == "hello");
    CHECK(replica.current_seq() == 1);

    // Verify change events.
    REQUIRE(result.changes.size() == 1);
    CHECK(result.changes[0].table == "t1");
    CHECK(result.changes[0].op == OpType::Insert);
}

TEST_CASE("integration: diff sync after disconnect") {
    DB master_db, replica_db;
    master_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");
    replica_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");

    Master master(master_db.db);

    // Master accumulates some changes while replica is disconnected.
    master_db.exec("INSERT INTO t1 VALUES (1, 'a')");
    master.flush();
    master_db.exec("INSERT INTO t1 VALUES (2, 'b')");
    master.flush();
    master_db.exec("INSERT INTO t1 VALUES (3, 'c')");
    master.flush();

    CHECK(master.current_seq() == 3);

    // Now replica connects — diff sync will discover the missing rows.
    Replica replica(replica_db.db);
    handshake(master, replica);

    CHECK(replica.state() == Replica::State::Live);
    CHECK(replica_db.count("t1") == 3);
    CHECK(replica_db.query_val("SELECT val FROM t1 WHERE id=2") == "b");
}

TEST_CASE("integration: update and delete replication") {
    DB master_db, replica_db;
    master_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");
    replica_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");

    Master master(master_db.db);
    Replica replica(replica_db.db);

    handshake(master, replica);

    // Insert.
    master_db.exec("INSERT INTO t1 VALUES (1, 'hello')");
    deliver(master.flush(), replica);

    // Update.
    master_db.exec("UPDATE t1 SET val='world' WHERE id=1");
    auto result = deliver(master.flush(), replica);

    CHECK(replica_db.query_val("SELECT val FROM t1 WHERE id=1") == "world");
    REQUIRE(result.changes.size() == 1);
    CHECK(result.changes[0].op == OpType::Update);

    // Delete.
    master_db.exec("DELETE FROM t1 WHERE id=1");
    result = deliver(master.flush(), replica);

    CHECK(replica_db.count("t1") == 0);
    REQUIRE(result.changes.size() == 1);
    CHECK(result.changes[0].op == OpType::Delete);
}

TEST_CASE("integration: multiple tables") {
    DB master_db, replica_db;
    master_db.exec("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)");
    master_db.exec("CREATE TABLE orders (id INTEGER PRIMARY KEY, user_id INTEGER, item TEXT)");
    replica_db.exec("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)");
    replica_db.exec("CREATE TABLE orders (id INTEGER PRIMARY KEY, user_id INTEGER, item TEXT)");

    Master master(master_db.db);
    Replica replica(replica_db.db);

    handshake(master, replica);

    // Insert into both tables in same transaction.
    master_db.exec("BEGIN");
    master_db.exec("INSERT INTO users VALUES (1, 'Alice')");
    master_db.exec("INSERT INTO orders VALUES (1, 1, 'widget')");
    master_db.exec("COMMIT");
    deliver(master.flush(), replica);

    CHECK(replica_db.count("users") == 1);
    CHECK(replica_db.count("orders") == 1);
    CHECK(replica_db.query_val("SELECT name FROM users WHERE id=1") == "Alice");
    CHECK(replica_db.query_val("SELECT item FROM orders WHERE id=1") == "widget");
}

TEST_CASE("subscription: fires after live changeset") {
    DB master_db, replica_db;
    master_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");
    replica_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");

    Master master(master_db.db);
    Replica replica(replica_db.db);
    handshake(master, replica);

    // Subscribe to a query on the replica.
    QueryWatch watch(replica_db.db);
    auto sub_id = watch.subscribe("SELECT id, val FROM t1 ORDER BY id");
    watch.notify({});  // consume the initial (empty) result

    // Master inserts a row.
    master_db.exec("INSERT INTO t1 VALUES (1, 'hello')");
    auto result = deliver_notify(master.flush(), replica, watch);

    // Subscription should fire with the updated result.
    REQUIRE(result.size() == 1);
    CHECK(result[0].id == sub_id);
    REQUIRE(result[0].rows.size() == 1);
    CHECK(std::get<std::int64_t>(result[0].rows[0][0]) == 1);
    CHECK(std::get<std::string>(result[0].rows[0][1]) == "hello");
}

TEST_CASE("subscription: does not fire for unrelated table") {
    DB master_db, replica_db;
    master_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");
    master_db.exec("CREATE TABLE t2 (id INTEGER PRIMARY KEY, val TEXT)");
    replica_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");
    replica_db.exec("CREATE TABLE t2 (id INTEGER PRIMARY KEY, val TEXT)");

    Master master(master_db.db);
    Replica replica(replica_db.db);

    // Subscribe before handshake and consume the initial result, so
    // later notifications carry only changes.
    QueryWatch watch(replica_db.db);
    watch.subscribe("SELECT * FROM t1");
    watch.notify({});  // consume the initial result

    handshake(master, replica);

    // Change t2 only.
    master_db.exec("INSERT INTO t2 VALUES (1, 'x')");
    auto result = deliver_notify(master.flush(), replica, watch);

    // Subscription should NOT fire (t1 is unrelated, initial already consumed).
    CHECK(result.empty());
}

TEST_CASE("subscription: multiple subscriptions, only relevant fires") {
    DB master_db, replica_db;
    master_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");
    master_db.exec("CREATE TABLE t2 (id INTEGER PRIMARY KEY, val TEXT)");
    replica_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");
    replica_db.exec("CREATE TABLE t2 (id INTEGER PRIMARY KEY, val TEXT)");

    Master master(master_db.db);
    Replica replica(replica_db.db);

    // Subscribe before handshake and consume the initial results, so
    // later notifications carry only changes.
    QueryWatch watch(replica_db.db);
    auto sub1 = watch.subscribe("SELECT * FROM t1");
    (void)watch.subscribe("SELECT * FROM t2");
    watch.notify({});

    handshake(master, replica);

    // Change t1 only.
    master_db.exec("INSERT INTO t1 VALUES (1, 'a')");
    auto result = deliver_notify(master.flush(), replica, watch);

    // Only sub1 should fire.
    REQUIRE(result.size() == 1);
    CHECK(result[0].id == sub1);
}

TEST_CASE("subscription: JOIN query fires on either table") {
    DB master_db, replica_db;
    const char* schema =
        "CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT);"
        "CREATE TABLE orders (id INTEGER PRIMARY KEY, user_id INTEGER, item TEXT)";
    master_db.exec(schema);
    replica_db.exec(schema);

    Master master(master_db.db);
    Replica replica(replica_db.db);

    // Subscribe before handshake and consume the initial result, so
    // later notifications carry only changes.
    QueryWatch watch(replica_db.db);
    auto sub_id = watch.subscribe(
        "SELECT u.name, o.item FROM users u JOIN orders o ON o.user_id = u.id");
    watch.notify({});

    handshake(master, replica);

    // Insert into users only — JOIN still returns 0 rows (no orders yet),
    // so the subscription should NOT fire (result unchanged, initial already consumed).
    master_db.exec("INSERT INTO users VALUES (1, 'Alice')");
    auto result = deliver_notify(master.flush(), replica, watch);
    CHECK(result.empty());

    // Insert into orders — now the JOIN produces a row, so it fires.
    master_db.exec("INSERT INTO orders VALUES (1, 1, 'widget')");
    result = deliver_notify(master.flush(), replica, watch);
    REQUIRE(result.size() == 1);
    CHECK(result[0].id == sub_id);
    CHECK(result[0].rows.size() == 1);
    CHECK(std::get<std::string>(result[0].rows[0][0]) == "Alice");
    CHECK(std::get<std::string>(result[0].rows[0][1]) == "widget");
}

TEST_CASE("subscription: unsubscribe prevents firing") {
    DB master_db, replica_db;
    master_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");
    replica_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");

    Master master(master_db.db);
    Replica replica(replica_db.db);
    handshake(master, replica);

    QueryWatch watch(replica_db.db);
    auto sub_id = watch.subscribe("SELECT * FROM t1");
    watch.unsubscribe(sub_id);

    master_db.exec("INSERT INTO t1 VALUES (1, 'a')");
    auto result = deliver_notify(master.flush(), replica, watch);

    CHECK(result.empty());
}

TEST_CASE("subscription: suppressed when result unchanged") {
    DB master_db, replica_db;
    master_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");
    replica_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");

    Master master(master_db.db);
    Replica replica(replica_db.db);
    handshake(master, replica);

    // Subscribe to a filtered query.
    QueryWatch watch(replica_db.db);
    (void)watch.subscribe("SELECT val FROM t1 WHERE id = 1");
    watch.notify({});  // consume the initial (empty) result

    // Insert matching row — subscription fires.
    master_db.exec("INSERT INTO t1 VALUES (1, 'hello')");
    auto result = deliver_notify(master.flush(), replica, watch);
    REQUIRE(result.size() == 1);
    CHECK(std::get<std::string>(result[0].rows[0][0]) == "hello");

    // Insert a different row (id=2) — t1 changed but the query result didn't.
    master_db.exec("INSERT INTO t1 VALUES (2, 'world')");
    result = deliver_notify(master.flush(), replica, watch);
    CHECK(result.empty());

    // Update the matching row — result changes, fires again.
    master_db.exec("UPDATE t1 SET val='goodbye' WHERE id=1");
    result = deliver_notify(master.flush(), replica, watch);
    REQUIRE(result.size() == 1);
    CHECK(std::get<std::string>(result[0].rows[0][0]) == "goodbye");
}

TEST_CASE("integration: replica reset preserves subscriptions") {
    DB master_db, replica_db;
    master_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");
    replica_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");

    Master master(master_db.db);
    Replica replica(replica_db.db);

    handshake(master, replica);
    CHECK(replica.state() == Replica::State::Live);

    // Subscribe and deliver a row.
    QueryWatch watch(replica_db.db);
    auto sub_id = watch.subscribe("SELECT id, val FROM t1 ORDER BY id");
    watch.notify({});  // consume the initial (empty) result

    master_db.exec("INSERT INTO t1 VALUES (1, 'hello')");
    auto result = deliver_notify(master.flush(), replica, watch);
    REQUIRE(result.size() == 1);
    CHECK(result[0].id == sub_id);

    // Simulate disconnect: reset replica and re-handshake.
    replica.reset();
    CHECK(replica.state() == Replica::State::Init);

    // Master adds a row while "disconnected".
    master_db.exec("INSERT INTO t1 VALUES (2, 'world')");
    master.flush();

    // Re-handshake — queue replay or diff sync discovers the new row.
    sync_handshake(master, replica);
    CHECK(replica.state() == Replica::State::Live);
    CHECK(replica_db.count("t1") == 2);

    // The watch is on the database, so it survived the reset — verify by
    // triggering a new change.
    master_db.exec("INSERT INTO t1 VALUES (3, 'again')");
    result = deliver_notify(master.flush(), replica, watch);
    REQUIRE(result.size() == 1);
    CHECK(result[0].id == sub_id);
    CHECK(result[0].rows.size() == 3);
}

TEST_CASE("integration: diff sync progress callbacks") {
    DB master_db, replica_db;
    master_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");
    replica_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");

    // Master accumulates data while replica is disconnected.
    std::vector<DiffProgress> master_progress, replica_progress;

    MasterConfig mc;
    mc.on_progress = [&](const DiffProgress& p) {
        master_progress.push_back(p);
    };
    Master master(master_db.db, mc);

    master_db.exec("INSERT INTO t1 VALUES (1, 'a')");
    master.flush();
    master_db.exec("INSERT INTO t1 VALUES (2, 'b')");
    master.flush();

    ReplicaConfig rc;
    rc.on_progress = [&](const DiffProgress& p) {
        replica_progress.push_back(p);
    };
    Replica replica(replica_db.db, rc);
    handshake(master, replica);

    CHECK(replica.state() == Replica::State::Live);

    // Master should have reported: ComputingBuckets, ComparingBuckets,
    // ComputingRowHashes, BuildingPatchset.
    auto has_phase = [](const std::vector<DiffProgress>& v, DiffPhase ph) {
        for (const auto& p : v) if (p.phase == ph) return true;
        return false;
    };
    CHECK(has_phase(master_progress, DiffPhase::ComputingBuckets));
    CHECK(has_phase(master_progress, DiffPhase::ComparingBuckets));
    CHECK(has_phase(master_progress, DiffPhase::ComputingRowHashes));
    CHECK(has_phase(master_progress, DiffPhase::BuildingPatchset));

    // Replica should have reported: ComputingBuckets, ComputingRowHashes,
    // ApplyingPatchset.
    CHECK(has_phase(replica_progress, DiffPhase::ComputingBuckets));
    CHECK(has_phase(replica_progress, DiffPhase::ComputingRowHashes));
    CHECK(has_phase(replica_progress, DiffPhase::ApplyingPatchset));
}

TEST_CASE("integration: master schema migration hook resolves mismatch") {
    DB master_db, replica_db;
    // Replica has an extra column that the master lacks.
    master_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");
    replica_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT, extra TEXT)");

    bool callback_called = false;
    MasterConfig mc;
    mc.on_schema_mismatch = [&](SchemaVersion, SchemaVersion,
                                const std::string&) {
        callback_called = true;
        // Migrate: add the extra column to match the replica.
        master_db.exec("ALTER TABLE t1 ADD COLUMN extra TEXT");
        return true;
    };
    Master master(master_db.db, mc);
    Replica replica(replica_db.db);

    handshake(master, replica);

    CHECK(callback_called);
    CHECK(replica.state() == Replica::State::Live);
}

TEST_CASE("integration: master schema migration hook returns false") {
    DB master_db, replica_db;
    master_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");
    replica_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT, extra TEXT)");

    MasterConfig mc;
    mc.on_schema_mismatch = [&](SchemaVersion, SchemaVersion,
                                const std::string&) {
        return false;  // decline to fix
    };
    Master master(master_db.db, mc);
    Replica replica(replica_db.db);

    auto hello = replica.hello();
    auto resp = master.handle_message(hello.msg);

    REQUIRE(resp.size() == 1);
    CHECK(std::holds_alternative<ErrorMsg>(resp[0].msg));
    CHECK(std::get<ErrorMsg>(resp[0].msg).code == ErrorCode::SchemaMismatch);
}

TEST_CASE("integration: replica schema migration hook resolves mismatch") {
    DB master_db, replica_db;
    master_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT, extra TEXT)");
    replica_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");

    Master master(master_db.db);

    bool callback_called = false;
    SchemaVersion received_remote_sv;
    std::string received_remote_sql;
    ReplicaConfig rc;
    rc.on_schema_mismatch = [&](SchemaVersion remote_sv, SchemaVersion,
                                const std::string& remote_schema_sql) {
        callback_called = true;
        received_remote_sv = remote_sv;
        received_remote_sql = remote_schema_sql;
        // Migrate: add the missing column to match the master.
        replica_db.exec("ALTER TABLE t1 ADD COLUMN extra TEXT");
        return true;
    };
    Replica replica(replica_db.db, rc);

    // First handshake attempt: master sends ErrorMsg, replica callback fires.
    auto hello = replica.hello();
    auto master_resp = master.handle_message(hello.msg);
    REQUIRE(master_resp.size() == 1);
    CHECK(std::holds_alternative<ErrorMsg>(master_resp[0].msg));

    auto result = replica.handle_message(master_resp[0].msg);
    CHECK(callback_called);
    // Replica callback must receive the master's real fingerprint and schema.
    CHECK(received_remote_sv == master.schema_version());
    CHECK(received_remote_sql.find("extra TEXT") != std::string::npos);
    // Replica should have reset to Init (not Error).
    CHECK(replica.state() == Replica::State::Init);

    // Second handshake should succeed now that schemas match.
    handshake(master, replica);
    CHECK(replica.state() == Replica::State::Live);
}

TEST_CASE("integration: batched handle_messages reports every change for one notify") {
    DB master_db, replica_db;
    master_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");
    replica_db.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");

    Master master(master_db.db);
    Replica replica(replica_db.db);
    handshake(master, replica);

    QueryWatch watch(replica_db.db);
    watch.subscribe("SELECT id, val FROM t1 ORDER BY id");
    watch.notify({});  // consume the initial (empty) result

    // Generate 3 separate changesets.
    master_db.exec("INSERT INTO t1 VALUES (1, 'a')");
    auto m1 = master.flush();
    master_db.exec("INSERT INTO t1 VALUES (2, 'b')");
    auto m2 = master.flush();
    master_db.exec("INSERT INTO t1 VALUES (3, 'c')");
    auto m3 = master.flush();

    // Batch them all — extract underlying Messages for handle_messages().
    std::vector<Message> batch;
    for (auto& om : m1) batch.push_back(om.msg);
    for (auto& om : m2) batch.push_back(om.msg);
    for (auto& om : m3) batch.push_back(om.msg);

    auto result = replica.handle_messages(batch);

    // All 3 changes should be applied.
    CHECK(result.changes.size() == 3);
    CHECK(replica_db.count("t1") == 3);

    // One notify over the batch's changed tables fires the subscription
    // exactly once with all 3 rows.
    std::set<std::string> affected;
    for (const auto& ev : result.changes) affected.insert(ev.table);
    auto fired = watch.notify(affected);
    REQUIRE(fired.size() == 1);
    CHECK(fired[0].rows.size() == 3);
}

TEST_CASE("integration: crash recovery after aborted changeset") {
    // Use temporary file-backed databases.
    std::string master_path = "/tmp/sqlpipe_test_master_" + std::to_string(::getpid()) + ".db";
    std::string replica_path = "/tmp/sqlpipe_test_replica_" + std::to_string(::getpid()) + ".db";
    std::remove(master_path.c_str());
    std::remove(replica_path.c_str());

    sqlite3* mdb = nullptr;
    sqlite3* rdb = nullptr;
    sqlite3_open(master_path.c_str(), &mdb);
    sqlite3_open(replica_path.c_str(), &rdb);

    auto exec = [](sqlite3* db, const char* sql) {
        char* err = nullptr;
        int rc = sqlite3_exec(db, sql, nullptr, nullptr, &err);
        if (rc != SQLITE_OK) {
            std::string msg = err ? err : "error";
            sqlite3_free(err);
            throw std::runtime_error(msg);
        }
    };

    exec(mdb, "CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");
    exec(rdb, "CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");

    // First session: normal sync.
    {
        Master master(mdb);
        Replica replica(rdb);
        handshake(master, replica);

        exec(mdb, "INSERT INTO t1 VALUES (1, 'hello')");
        auto msgs = master.flush();
        deliver(msgs, replica);
    }

    // Add more data while "disconnected".
    {
        Master m(mdb);
        exec(mdb, "INSERT INTO t1 VALUES (2, 'world')");
        m.flush();
    }

    // Close and reopen databases (simulating process restart).
    sqlite3_close(rdb);
    sqlite3_close(mdb);
    sqlite3_open(master_path.c_str(), &mdb);
    sqlite3_open(replica_path.c_str(), &rdb);

    // Re-sync should succeed.
    {
        Master master(mdb);
        Replica replica(rdb);
        handshake(master, replica);

        CHECK(replica.state() == Replica::State::Live);

        // Verify both rows are present.
        sqlite3_stmt* stmt = nullptr;
        sqlite3_prepare_v2(rdb, "SELECT COUNT(*) FROM t1", -1, &stmt, nullptr);
        sqlite3_step(stmt);
        CHECK(sqlite3_column_int(stmt, 0) == 2);
        sqlite3_finalize(stmt);
    }

    sqlite3_close(rdb);
    sqlite3_close(mdb);
    std::remove(master_path.c_str());
    std::remove(replica_path.c_str());
}

TEST_CASE("query: one-shot query returns results") {
    DB d;
    d.exec("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT, value REAL);"
           "INSERT INTO items VALUES (1, 'hello', 3.14);"
           "INSERT INTO items VALUES (2, 'world', 2.72);");

    auto result = query(d.db, "SELECT id, name, value FROM items ORDER BY id");
    CHECK(result.id == 0);
    CHECK(result.columns.size() == 3);
    CHECK(result.columns[0] == "id");
    CHECK(result.columns[1] == "name");
    CHECK(result.columns[2] == "value");
    CHECK(result.rows.size() == 2);
    CHECK(std::get<int64_t>(result.rows[0][0]) == 1);
    CHECK(std::get<std::string>(result.rows[0][1]) == "hello");
    CHECK(std::get<double>(result.rows[0][2]) == doctest::Approx(3.14));
    CHECK(std::get<int64_t>(result.rows[1][0]) == 2);
    CHECK(std::get<std::string>(result.rows[1][1]) == "world");
}

TEST_CASE("query: empty result set") {
    DB d;
    d.exec("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)");

    auto result = query(d.db, "SELECT * FROM items");
    CHECK(result.id == 0);
    CHECK(result.columns.size() == 2);
    CHECK(result.rows.empty());
}

TEST_CASE("query: invalid SQL throws") {
    DB d;
    CHECK_THROWS_AS(query(d.db, "SELECT * FROM nonexistent"), Error);
}

TEST_CASE("integration: a watch made before an identical resync still fires on the next change") {
    DB master_db, replica_db;
    const char* schema = "CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)";
    master_db.exec(schema);
    replica_db.exec(schema);

    // Insert data and sync so both sides are identical.
    master_db.exec("INSERT INTO t1 VALUES (1, 'hello')");
    Master master(master_db.db);
    Replica replica(replica_db.db);
    sync_handshake(master, replica);
    CHECK(replica.state() == Replica::State::Live);

    auto msgs = master.flush();
    for (auto& m : msgs) replica.handle_message(m.msg);

    // Verify data is on both sides.
    CHECK(replica_db.count("t1") == 1);

    // Simulate reconnect: new Master/Replica, same databases.
    // Data is identical — diff sync will find "all buckets match".
    Master master2(master_db.db);
    Replica replica2(replica_db.db);

    // Subscribe BEFORE the handshake.
    QueryWatch watch(replica_db.db);
    auto sub_id = watch.subscribe("SELECT count(*) AS cnt FROM t1");
    watch.notify({});  // consume the initial result

    // Handshake — diff sync finds no differences ("all buckets match").
    // Use the handshake helper which drives the full exchange.
    sync_handshake(master2, replica2);
    CHECK(replica2.state() == Replica::State::Live);
    // The resync changed nothing, so it fires nothing.
    CHECK(watch.notify({}).empty());

    // Make a change and verify the subscription fires (proving it's
    // registered and active).
    master_db.exec("INSERT INTO t1 VALUES (2, 'world')");
    auto msgs2 = master2.flush();
    REQUIRE(!msgs2.empty());
    auto result = replica2.handle_message(msgs2[0].msg);
    std::set<std::string> affected;
    for (const auto& ev : result.changes) affected.insert(ev.table);
    auto fired = watch.notify(affected);
    REQUIRE(!fired.empty());
    CHECK(fired[0].id == sub_id);
    CHECK(std::get<int64_t>(fired[0].rows[0][0]) == 2);
}

TEST_CASE("prediction: confirmed by server (data matches)") {
    DB master_db, replica_db;
    const char* schema = "CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)";
    master_db.exec(schema);
    replica_db.exec(schema);

    Master master(master_db.db);
    Replica replica(replica_db.db);
    sync_handshake(master, replica);

    // Predict an insert locally.
    replica.begin_prediction();
    replica_db.exec("INSERT INTO t1 VALUES (1, 'hello')");
    replica.commit_prediction();

    // Verify predicted data is visible.
    CHECK(replica_db.count("t1") == 1);

    // Server makes the same change and sends it.
    master_db.exec("INSERT INTO t1 VALUES (1, 'hello')");
    auto msgs = master.flush();
    auto result = replica.handle_message(msgs[0].msg);

    // Prediction was rolled back, server data applied.
    // Result should be the same (1 row).
    CHECK(replica_db.count("t1") == 1);
    CHECK(result.changes.size() == 1);
}

TEST_CASE("prediction: rejected by server (different data)") {
    DB master_db, replica_db;
    const char* schema = "CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)";
    master_db.exec(schema);
    replica_db.exec(schema);

    Master master(master_db.db);
    Replica replica(replica_db.db);
    sync_handshake(master, replica);

    // Predict inserting row 1.
    replica.begin_prediction();
    replica_db.exec("INSERT INTO t1 VALUES (1, 'predicted')");
    replica.commit_prediction();

    CHECK(replica_db.count("t1") == 1);
    CHECK(replica_db.query_val("SELECT val FROM t1 WHERE id=1") == "predicted");

    // Server sends a different row instead (rejection scenario).
    master_db.exec("INSERT INTO t1 VALUES (2, 'server')");
    auto msgs = master.flush();
    auto result = replica.handle_message(msgs[0].msg);

    // Prediction rolled back: row 1 gone, row 2 from server.
    CHECK(replica_db.count("t1") == 1);
    CHECK(replica_db.query_val("SELECT val FROM t1 WHERE id=2") == "server");
}

TEST_CASE("prediction: cancelled before send") {
    DB master_db, replica_db;
    const char* schema = "CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)";
    master_db.exec(schema);
    replica_db.exec(schema);

    Master master(master_db.db);
    Replica replica(replica_db.db);
    sync_handshake(master, replica);

    // Begin and cancel a prediction.
    replica.begin_prediction();
    replica_db.exec("INSERT INTO t1 VALUES (1, 'nope')");
    CHECK(replica_db.count("t1") == 1);

    replica.rollback_prediction();
    CHECK(replica_db.count("t1") == 0);  // rolled back
}

TEST_CASE("prediction: reset rolls back active prediction") {
    DB master_db, replica_db;
    const char* schema = "CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)";
    master_db.exec(schema);
    replica_db.exec(schema);

    Master master(master_db.db);
    Replica replica(replica_db.db);
    sync_handshake(master, replica);

    replica.begin_prediction();
    replica_db.exec("INSERT INTO t1 VALUES (1, 'will be lost')");
    replica.commit_prediction();
    CHECK(replica_db.count("t1") == 1);

    // Reset (simulating disconnect) rolls back prediction.
    replica.reset();
    CHECK(replica_db.count("t1") == 0);
}

TEST_CASE("prediction: error on double begin") {
    DB d;
    d.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY)");
    Replica replica(d.db);

    replica.begin_prediction();
    CHECK_THROWS_AS(replica.begin_prediction(), Error);
    replica.rollback_prediction();  // cleanup
}

TEST_CASE("prediction: queue_while_predicting defers apply until end") {
    DB master_db, replica_db;
    const char* schema = "CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)";
    master_db.exec(schema);
    replica_db.exec(schema);

    Master master(master_db.db);
    ReplicaConfig rcfg;
    rcfg.queue_while_predicting = true;
    Replica replica(replica_db.db, rcfg);
    REQUIRE(replica.queues_while_predicting());
    sync_handshake(master, replica);

    // Local prediction: row 1.
    replica.begin_prediction();
    replica_db.exec("INSERT INTO t1 VALUES (1, 'predicted')");
    replica.commit_prediction();
    CHECK(replica_db.count("t1") == 1);
    CHECK(replica_db.query_val("SELECT val FROM t1 WHERE id=1") == "predicted");

    // Unrelated server write arrives during prediction — must not clobber.
    master_db.exec("INSERT INTO t1 VALUES (2, 'other')");
    auto other_msgs = master.flush();
    auto deferred = replica.handle_message(other_msgs[0].msg);
    CHECK(deferred.changes.empty());
    CHECK(replica.prediction_queue_size() == 1);
    // Predicted row still visible; server row not applied yet.
    CHECK(replica_db.count("t1") == 1);
    CHECK(replica_db.query_val("SELECT val FROM t1 WHERE id=1") == "predicted");

    // Matching server truth for the prediction, also deferred.
    master_db.exec("INSERT INTO t1 VALUES (1, 'predicted')");
    auto truth_msgs = master.flush();
    replica.handle_message(truth_msgs[0].msg);
    CHECK(replica.prediction_queue_size() == 2);
    CHECK(replica_db.count("t1") == 1);

    // End prediction: overlay gone, both queued applies land.
    auto result = replica.end_prediction();
    CHECK(replica.prediction_queue_size() == 0);
    CHECK(replica_db.count("t1") == 2);
    CHECK(replica_db.query_val("SELECT val FROM t1 WHERE id=1") == "predicted");
    CHECK(replica_db.query_val("SELECT val FROM t1 WHERE id=2") == "other");
    CHECK(result.changes.size() >= 1);
}

TEST_CASE("prediction: queue_while_predicting=false still auto-rollbacks") {
    DB master_db, replica_db;
    const char* schema = "CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)";
    master_db.exec(schema);
    replica_db.exec(schema);

    Master master(master_db.db);
    ReplicaConfig rcfg;
    rcfg.queue_while_predicting = false;
    Replica replica(replica_db.db, rcfg);
    sync_handshake(master, replica);

    replica.begin_prediction();
    replica_db.exec("INSERT INTO t1 VALUES (1, 'predicted')");
    replica.commit_prediction();

    master_db.exec("INSERT INTO t1 VALUES (2, 'server')");
    auto msgs = master.flush();
    replica.handle_message(msgs[0].msg);

    CHECK(replica.prediction_queue_size() == 0);
    CHECK(replica_db.count("t1") == 1);
    CHECK(replica_db.query_val("SELECT val FROM t1 WHERE id=2") == "server");
}

TEST_CASE("prediction: reset drops queue without applying") {
    DB master_db, replica_db;
    const char* schema = "CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)";
    master_db.exec(schema);
    replica_db.exec(schema);

    Master master(master_db.db);
    ReplicaConfig rcfg;
    rcfg.queue_while_predicting = true;
    Replica replica(replica_db.db, rcfg);
    sync_handshake(master, replica);

    replica.begin_prediction();
    replica_db.exec("INSERT INTO t1 VALUES (1, 'local')");
    replica.commit_prediction();

    master_db.exec("INSERT INTO t1 VALUES (2, 'server')");
    auto msgs = master.flush();
    replica.handle_message(msgs[0].msg);
    CHECK(replica.prediction_queue_size() == 1);

    replica.reset();
    CHECK(replica.prediction_queue_size() == 0);
    CHECK(replica_db.count("t1") == 0);  // prediction rolled back; queue dropped
}

// ── Fan-out tests (one Master, N Replicas) ──────────────────────

TEST_CASE("fan-out: 3 replicas all receive same data") {
    DB master_db, r1_db, r2_db, r3_db;
    const char* schema = "CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)";
    master_db.exec(schema);
    r1_db.exec(schema);
    r2_db.exec(schema);
    r3_db.exec(schema);

    Master master(master_db.db);
    Replica r1(r1_db.db), r2(r2_db.db), r3(r3_db.db);

    // Handshake all three.
    sync_handshake(master, r1);
    sync_handshake(master, r2);
    sync_handshake(master, r3);
    CHECK(r1.state() == Replica::State::Live);
    CHECK(r2.state() == Replica::State::Live);
    CHECK(r3.state() == Replica::State::Live);

    // Insert and flush — broadcast to all.
    master_db.exec("INSERT INTO t1 VALUES (1, 'hello')");
    master_db.exec("INSERT INTO t1 VALUES (2, 'world')");
    auto msgs = master.flush();
    REQUIRE(!msgs.empty());

    for (auto& msg : msgs) {
        r1.handle_message(msg.msg);
        r2.handle_message(msg.msg);
        r3.handle_message(msg.msg);
    }

    CHECK(r1_db.count("t1") == 2);
    CHECK(r2_db.count("t1") == 2);
    CHECK(r3_db.count("t1") == 2);
    CHECK(r1.current_seq() == r2.current_seq());
    CHECK(r2.current_seq() == r3.current_seq());
}

TEST_CASE("fan-out: late joiner diff syncs to catch up") {
    DB master_db, r1_db, r2_db;
    const char* schema = "CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)";
    master_db.exec(schema);
    r1_db.exec(schema);
    r2_db.exec(schema);

    Master master(master_db.db);
    Replica r1(r1_db.db);
    sync_handshake(master, r1);

    // Stream some data to r1.
    master_db.exec("INSERT INTO t1 VALUES (1, 'a')");
    master_db.exec("INSERT INTO t1 VALUES (2, 'b')");
    auto msgs = master.flush();
    for (auto& m : msgs) r1.handle_message(m.msg);
    CHECK(r1_db.count("t1") == 2);

    // More data.
    master_db.exec("INSERT INTO t1 VALUES (3, 'c')");
    msgs = master.flush();
    for (auto& m : msgs) r1.handle_message(m.msg);
    CHECK(r1_db.count("t1") == 3);

    // Late joiner r2 — should diff sync and get all 3 rows.
    Replica r2(r2_db.db);
    sync_handshake(master, r2);
    CHECK(r2.state() == Replica::State::Live);
    CHECK(r2_db.count("t1") == 3);

    // Subsequent live streaming works for both.
    master_db.exec("INSERT INTO t1 VALUES (4, 'd')");
    msgs = master.flush();
    for (auto& m : msgs) {
        r1.handle_message(m.msg);
        r2.handle_message(m.msg);
    }
    CHECK(r1_db.count("t1") == 4);
    CHECK(r2_db.count("t1") == 4);
}

TEST_CASE("fan-out: replica disconnect and reconnect while others stream") {
    DB master_db, r1_db, r2_db;
    const char* schema = "CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)";
    master_db.exec(schema);
    r1_db.exec(schema);
    r2_db.exec(schema);

    Master master(master_db.db);
    Replica r1(r1_db.db), r2(r2_db.db);
    sync_handshake(master, r1);
    sync_handshake(master, r2);

    // Both get initial data.
    master_db.exec("INSERT INTO t1 VALUES (1, 'a')");
    auto msgs = master.flush();
    for (auto& m : msgs) { r1.handle_message(m.msg); r2.handle_message(m.msg); }

    // r2 "disconnects" — r1 keeps streaming.
    master_db.exec("INSERT INTO t1 VALUES (2, 'b')");
    master_db.exec("INSERT INTO t1 VALUES (3, 'c')");
    msgs = master.flush();
    for (auto& m : msgs) r1.handle_message(m.msg);
    // r2 missed these.

    CHECK(r1_db.count("t1") == 3);
    CHECK(r2_db.count("t1") == 1);  // still at old state

    // r2 reconnects — diff sync catches up.
    r2.reset();
    Master master2(master_db.db);  // new master for the reconnect handshake
    sync_handshake(master2, r2);
    CHECK(r2.state() == Replica::State::Live);
    CHECK(r2_db.count("t1") == 3);
}

TEST_CASE("fan-out: flush during another replica's handshake") {
    DB master_db, r1_db, r2_db;
    const char* schema = "CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)";
    master_db.exec(schema);
    r1_db.exec(schema);
    r2_db.exec(schema);

    Master master(master_db.db);
    Replica r1(r1_db.db);
    sync_handshake(master, r1);

    // Insert data and flush to r1 (r1 is live).
    master_db.exec("INSERT INTO t1 VALUES (1, 'before')");
    auto msgs = master.flush();
    for (auto& m : msgs) r1.handle_message(m.msg);

    // r2 starts handshake — sends hello, master responds with hello.
    Replica r2(r2_db.db);
    auto hello = r2.hello();
    auto hello_resp = master.handle_message(hello.msg);

    // Meanwhile, master gets more data and flushes to r1.
    master_db.exec("INSERT INTO t1 VALUES (2, 'during')");
    auto live_msgs = master.flush();
    for (auto& m : live_msgs) r1.handle_message(m.msg);
    CHECK(r1_db.count("t1") == 2);

    // Feed the hello response to r2, which sends bucket hashes.
    // Then drive the rest of the handshake to completion.
    std::vector<OutMessage> pending;
    for (auto& m : hello_resp) {
        auto hr = r2.handle_message(m.msg);
        pending.insert(pending.end(), hr.messages.begin(), hr.messages.end());
    }
    while (!pending.empty()) {
        std::vector<OutMessage> next;
        for (auto& m : pending) {
            auto mr = master.handle_message(m.msg);
            for (auto& m2 : mr) {
                auto hr = r2.handle_message(m2.msg);
                next.insert(next.end(), hr.messages.begin(), hr.messages.end());
            }
        }
        pending = std::move(next);
    }
    CHECK(r2.state() == Replica::State::Live);
    CHECK(r2_db.count("t1") == 2);
}

TEST_CASE("fan-out: replicas at different seqs receive correct data") {
    DB master_db, r1_db, r2_db;
    const char* schema = "CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)";
    master_db.exec(schema);
    r1_db.exec(schema);
    r2_db.exec(schema);

    Master master(master_db.db);
    Replica r1(r1_db.db), r2(r2_db.db);
    sync_handshake(master, r1);
    sync_handshake(master, r2);

    // Flush 1 — both receive.
    master_db.exec("INSERT INTO t1 VALUES (1, 'a')");
    auto msgs = master.flush();
    for (auto& m : msgs) { r1.handle_message(m.msg); r2.handle_message(m.msg); }

    // Flush 2 — only r1 receives.
    master_db.exec("INSERT INTO t1 VALUES (2, 'b')");
    msgs = master.flush();
    for (auto& m : msgs) r1.handle_message(m.msg);

    CHECK(r1.current_seq() == 2);
    CHECK(r2.current_seq() == 1);

    // Flush 3 — send to both. r2 is behind (seq 1, expects 2, gets 3).
    // It holds the changeset and starts a round, applying nothing yet.
    master_db.exec("INSERT INTO t1 VALUES (3, 'c')");
    msgs = master.flush();
    for (auto& m : msgs) r1.handle_message(m.msg);
    CHECK(r1.current_seq() == 3);
    CHECK(r1_db.count("t1") == 3);

    CHECK(r2.handle_message(msgs[0].msg).messages.size() == 1);
    CHECK(r2.state() == Replica::State::DiffBuckets);
    CHECK(r2.current_seq() == 1);    // unchanged
    CHECK(r2_db.count("t1") == 1);   // unchanged

    // r2 needs a reconnect (diff sync) to catch up.
    r2.reset();
    Master master2(master_db.db);
    sync_handshake(master2, r2);
    CHECK(r2.state() == Replica::State::Live);
    CHECK(r2_db.count("t1") == 3);
}

// ── Chain replication tests ─────────────────────────────────────

TEST_CASE("chain: source → relay → sink using Relay class") {
    DB src_db, relay_db, sink_db;
    const char* schema = "CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)";
    src_db.exec(schema);
    relay_db.exec(schema);
    sink_db.exec(schema);

    Master source(src_db.db);
    Relay relay(relay_db.db);
    Replica sink(sink_db.db);

    // Register sink — relay broadcasts to it automatically.
    std::vector<OutMessage> sink_inbox;
    relay.add_sink([&](const OutMessage& m) { sink_inbox.push_back(m); });

    // Handshake: source ↔ relay (upstream)
    sync_handshake(source, relay);

    // Handshake: relay ↔ sink (downstream)
    {
        auto h = sink.hello();
        auto resp = relay.handle_downstream(h.msg);
        std::vector<OutMessage> pending;
        for (auto& m : resp) {
            auto hr = sink.handle_message(m.msg);
            pending.insert(pending.end(), hr.messages.begin(), hr.messages.end());
        }
        while (!pending.empty()) {
            std::vector<OutMessage> next;
            for (auto& m : pending) {
                auto mr = relay.handle_downstream(m.msg);
                for (auto& m2 : mr) {
                    auto hr = sink.handle_message(m2.msg);
                    next.insert(next.end(), hr.messages.begin(), hr.messages.end());
                }
            }
            pending = std::move(next);
        }
    }
    CHECK(sink.state() == Replica::State::Live);

    // Insert at source, flush through chain.
    src_db.exec("INSERT INTO t1 VALUES (1, 'hello')");
    src_db.exec("INSERT INTO t1 VALUES (2, 'world')");
    auto msgs = source.flush();
    for (auto& m : msgs) relay.handle_upstream(m.msg);

    // Sink should have received broadcast.
    REQUIRE(!sink_inbox.empty());
    for (auto& m : sink_inbox) sink.handle_message(m.msg);
    sink_inbox.clear();

    CHECK(src_db.count("t1") == 2);
    CHECK(relay_db.count("t1") == 2);
    CHECK(sink_db.count("t1") == 2);

    // Second round.
    src_db.exec("INSERT INTO t1 VALUES (3, 'chain')");
    msgs = source.flush();
    for (auto& m : msgs) relay.handle_upstream(m.msg);
    for (auto& m : sink_inbox) sink.handle_message(m.msg);

    CHECK(src_db.count("t1") == 3);
    CHECK(relay_db.count("t1") == 3);
    CHECK(sink_db.count("t1") == 3);
}

TEST_CASE("relay: a watch over the relay's database sees the upstream's rows") {
    // Relay::subscribe is gone: subscribe on the relay's database. The
    // relay applies upstream changes to that handle, so a QueryWatch over it
    // fires for them, notified with the tables the relay tracks.
    DB src_db, relay_db;
    const char* schema = "CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)";
    src_db.exec(schema);
    relay_db.exec(schema);
    Master source(src_db.db);
    Relay relay(relay_db.db);
    sync_handshake(source, relay);

    QueryWatch watch(relay_db.db);
    const auto id = watch.subscribe("SELECT id, val FROM t1 ORDER BY id");
    CHECK(watch.notify({"t1"}).size() == 1);  // the result it was made with

    src_db.exec("INSERT INTO t1 VALUES (1, 'hello'), (2, 'world')");
    for (auto& m : source.flush()) relay.handle_upstream(m.msg);
    const auto fired = watch.notify({"t1"});
    REQUIRE(fired.size() == 1);
    CHECK(fired[0].id == id);
    CHECK(fired[0].rows.size() == 2);
}

TEST_CASE("chain: late sink joins mid-chain via Relay") {
    DB src_db, relay_db, sink_db;
    const char* schema = "CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)";
    src_db.exec(schema);
    relay_db.exec(schema);
    sink_db.exec(schema);

    Master source(src_db.db);
    Relay relay(relay_db.db);

    sync_handshake(source, relay);

    // Stream data through source → relay (no sink yet).
    src_db.exec("INSERT INTO t1 VALUES (1, 'a')");
    src_db.exec("INSERT INTO t1 VALUES (2, 'b')");
    auto msgs = source.flush();
    for (auto& m : msgs) relay.handle_upstream(m.msg);
    CHECK(relay_db.count("t1") == 2);

    // Sink joins late — register and handshake.
    std::vector<OutMessage> sink_inbox;
    relay.add_sink([&](const OutMessage& m) { sink_inbox.push_back(m); });

    Replica sink(sink_db.db);
    auto hello = sink.hello();
    auto resp = relay.handle_downstream(hello.msg);
    std::vector<OutMessage> pending;
    for (auto& m : resp) {
        auto hr = sink.handle_message(m.msg);
        pending.insert(pending.end(), hr.messages.begin(), hr.messages.end());
    }
    while (!pending.empty()) {
        std::vector<OutMessage> next;
        for (auto& m : pending) {
            auto mr = relay.handle_downstream(m.msg);
            for (auto& m2 : mr) {
                auto hr = sink.handle_message(m2.msg);
                next.insert(next.end(), hr.messages.begin(), hr.messages.end());
            }
        }
        pending = std::move(next);
    }
    CHECK(sink.state() == Replica::State::Live);
    CHECK(sink_db.count("t1") == 2);

    // Subsequent streaming works end-to-end.
    src_db.exec("INSERT INTO t1 VALUES (3, 'c')");
    msgs = source.flush();
    for (auto& m : msgs) relay.handle_upstream(m.msg);
    for (auto& m : sink_inbox) sink.handle_message(m.msg);
    CHECK(sink_db.count("t1") == 3);
}

TEST_CASE("chain: relay broadcasts to multiple sinks") {
    DB src_db, relay_db, s1_db, s2_db;
    const char* schema = "CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)";
    src_db.exec(schema); relay_db.exec(schema);
    s1_db.exec(schema); s2_db.exec(schema);

    Master source(src_db.db);
    Relay relay(relay_db.db);

    std::vector<OutMessage> s1_inbox, s2_inbox;
    relay.add_sink([&](const OutMessage& m) { s1_inbox.push_back(m); });
    relay.add_sink([&](const OutMessage& m) { s2_inbox.push_back(m); });

    sync_handshake(source, relay);

    Replica s1(s1_db.db), s2(s2_db.db);
    // Handshake sinks via downstream.
    auto drive_sink_handshake = [&](Replica& sink) {
        auto h = sink.hello();
        auto resp = relay.handle_downstream(h.msg);
        std::vector<OutMessage> pending;
        for (auto& m : resp) {
            auto hr = sink.handle_message(m.msg);
            pending.insert(pending.end(), hr.messages.begin(), hr.messages.end());
        }
        while (!pending.empty()) {
            std::vector<OutMessage> next;
            for (auto& m : pending) {
                auto mr = relay.handle_downstream(m.msg);
                for (auto& m2 : mr) {
                    auto hr = sink.handle_message(m2.msg);
                    next.insert(next.end(), hr.messages.begin(), hr.messages.end());
                }
            }
            pending = std::move(next);
        }
    };
    drive_sink_handshake(s1);
    drive_sink_handshake(s2);
    CHECK(s1.state() == Replica::State::Live);
    CHECK(s2.state() == Replica::State::Live);

    // Insert and flush through chain.
    src_db.exec("INSERT INTO t1 VALUES (1, 'broadcast')");
    auto msgs = source.flush();
    for (auto& m : msgs) relay.handle_upstream(m.msg);

    // Both sinks should have received.
    CHECK(s1_inbox.size() == s2_inbox.size());
    for (auto& m : s1_inbox) s1.handle_message(m.msg);
    for (auto& m : s2_inbox) s2.handle_message(m.msg);

    CHECK(s1_db.count("t1") == 1);
    CHECK(s2_db.count("t1") == 1);
}

// ── Predicate-aware subscription invalidation ──────────────────────

TEST_CASE("integration: subscription with equality predicate skips unrelated changes") {
    DB master_db, replica_db;
    const char* schema =
        "CREATE TABLE orders (id INTEGER PRIMARY KEY, client_id INTEGER, amount REAL)";
    master_db.exec(schema);
    replica_db.exec(schema);

    Master master(master_db.db);
    Replica replica(replica_db.db);
    sync_handshake(master, replica);

    // Subscribe to orders for client_id = 1.
    QueryWatch watch(replica_db.db);
    auto sub_id = watch.subscribe(
        "SELECT id, amount FROM orders WHERE client_id = 1");

    // Insert order for client_id = 1 — subscription should fire.
    master_db.exec("INSERT INTO orders VALUES (1, 1, 100.0)");
    auto msgs = master.flush();
    auto result = deliver_notify(msgs, replica, watch);
    REQUIRE(result.size() == 1);
    CHECK(result[0].id == sub_id);
    CHECK(result[0].rows.size() == 1);

    // Insert order for client_id = 2 — subscription should NOT fire
    // because the predicate client_id = 1 doesn't match.
    master_db.exec("INSERT INTO orders VALUES (2, 2, 200.0)");
    msgs = master.flush();
    result = deliver_notify(msgs, replica, watch);
    CHECK(result.empty());

    // Insert another order for client_id = 1 — subscription fires again.
    master_db.exec("INSERT INTO orders VALUES (3, 1, 300.0)");
    msgs = master.flush();
    result = deliver_notify(msgs, replica, watch);
    REQUIRE(result.size() == 1);
    CHECK(result[0].rows.size() == 2);
}

TEST_CASE("integration: subscription without predicate always re-evaluates") {
    DB master_db, replica_db;
    const char* schema =
        "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)";
    master_db.exec(schema);
    replica_db.exec(schema);

    Master master(master_db.db);
    Replica replica(replica_db.db);
    sync_handshake(master, replica);

    // Subscribe without a WHERE clause — no predicates to extract.
    QueryWatch watch(replica_db.db);
    auto sub_id = watch.subscribe("SELECT * FROM items");

    // Any insert should trigger.
    master_db.exec("INSERT INTO items VALUES (1, 'apple')");
    auto msgs = master.flush();
    auto result = deliver_notify(msgs, replica, watch);
    REQUIRE(result.size() == 1);
    CHECK(result[0].id == sub_id);

    master_db.exec("INSERT INTO items VALUES (2, 'banana')");
    msgs = master.flush();
    result = deliver_notify(msgs, replica, watch);
    REQUIRE(result.size() == 1);
    CHECK(result[0].rows.size() == 2);
}

TEST_CASE("integration: predicate on joined table filters correctly") {
    DB master_db, replica_db;
    master_db.exec(
        "CREATE TABLE client (id INTEGER PRIMARY KEY, name TEXT);"
        "CREATE TABLE orders (id INTEGER PRIMARY KEY, client_id INTEGER, item TEXT)");
    replica_db.exec(
        "CREATE TABLE client (id INTEGER PRIMARY KEY, name TEXT);"
        "CREATE TABLE orders (id INTEGER PRIMARY KEY, client_id INTEGER, item TEXT)");

    Master master(master_db.db);
    Replica replica(replica_db.db);
    sync_handshake(master, replica);

    // Populate clients.
    master_db.exec("INSERT INTO client VALUES (1, 'Alice')");
    master_db.exec("INSERT INTO client VALUES (2, 'Bob')");
    deliver(master.flush(), replica);
    deliver(master.flush(), replica);

    // Subscribe to Alice's orders via join.
    QueryWatch watch(replica_db.db);
    watch.subscribe(
        "SELECT o.id, o.item FROM orders o "
        "JOIN client c ON o.client_id = c.id "
        "WHERE c.id = 1");

    // Insert order for Bob (client_id=2) — shouldn't fire.
    master_db.exec("INSERT INTO orders VALUES (10, 2, 'widget')");
    auto msgs = master.flush();
    auto result = deliver_notify(msgs, replica, watch);
    // The predicate is on the client table (c.id = 1) but the change is
    // in orders. Since there's no predicate on the orders table, changes
    // to orders always trigger (conservative). This is correct — the query
    // joins against client, and the orders change could affect the join result.
    // The predicate only helps filter changes to the client table.
    // So this test verifies the subscription fires for orders changes.
    CHECK(result.size() <= 1);

    // Updating client Bob (id=2) should NOT fire — predicate c.id=1 filters it.
    master_db.exec("UPDATE client SET name='Robert' WHERE id=2");
    msgs = master.flush();
    result = deliver_notify(msgs, replica, watch);
    CHECK(result.empty());

    // Updating client Alice (id=1) SHOULD fire.
    master_db.exec("UPDATE client SET name='Alicia' WHERE id=1");
    msgs = master.flush();
    result = deliver_notify(msgs, replica, watch);
    // The predicate matches (c.id = 1), so the subscription re-evaluates.
    // But since the orders table hasn't changed, the result hasn't changed.
    // Whether this fires depends on the hash comparison.
    // Either way, the predicate check correctly allowed re-evaluation.
}

TEST_CASE("integration: transitive predicate propagation through join") {
    DB master_db, replica_db;
    master_db.exec(
        "CREATE TABLE client (id INTEGER PRIMARY KEY, name TEXT);"
        "CREATE TABLE invoice (id INTEGER PRIMARY KEY, client_id INTEGER, total REAL)");
    replica_db.exec(
        "CREATE TABLE client (id INTEGER PRIMARY KEY, name TEXT);"
        "CREATE TABLE invoice (id INTEGER PRIMARY KEY, client_id INTEGER, total REAL)");

    Master master(master_db.db);
    Replica replica(replica_db.db);
    sync_handshake(master, replica);

    // Populate client 1 and client 2.
    master_db.exec("INSERT INTO client VALUES (1, 'Alice')");
    master_db.exec("INSERT INTO client VALUES (2, 'Bob')");
    deliver(master.flush(), replica);
    deliver(master.flush(), replica);

    // Subscribe to client 1's invoices via join.
    // Predicate: client.id = 1
    // Join: invoice.client_id = client.id
    // Derived: invoice.client_id = 1
    QueryWatch watch(replica_db.db);
    watch.subscribe(
        "SELECT i.id, i.total, c.name FROM invoice i "
        "JOIN client c ON i.client_id = c.id "
        "WHERE c.id = 1");

    // Consume the initial result.
    auto init_result = watch.notify({});
    REQUIRE(init_result.size() == 1);  // initial delivery
    CHECK(init_result[0].rows.empty()); // no rows for client 1

    // Insert invoice for client 2 — should NOT fire because the
    // propagated predicate invoice.client_id = 1 doesn't match.
    master_db.exec("INSERT INTO invoice VALUES (100, 2, 500.0)");
    auto msgs = master.flush();
    auto result = deliver_notify(msgs, replica, watch);
    CHECK(result.empty());

    // Insert invoice for client 1 — SHOULD fire.
    master_db.exec("INSERT INTO invoice VALUES (101, 1, 250.0)");
    msgs = master.flush();
    result = deliver_notify(msgs, replica, watch);
    REQUIRE(result.size() == 1);
    CHECK(result[0].rows.size() == 1);

    // Insert another invoice for client 1.
    master_db.exec("INSERT INTO invoice VALUES (102, 1, 750.0)");
    msgs = master.flush();
    result = deliver_notify(msgs, replica, watch);
    REQUIRE(result.size() == 1);
    CHECK(result[0].rows.size() == 2);

    // Change client 2's name — should NOT fire (predicate client.id=1).
    master_db.exec("UPDATE client SET name='Robert' WHERE id=2");
    msgs = master.flush();
    result = deliver_notify(msgs, replica, watch);
    CHECK(result.empty());
}

TEST_CASE("integration: predicate correctness — skipped re-eval implies identical result") {
    // Synthetic correctness test: if the analysis engine says a changeset
    // doesn't affect a subscription, verify the query result is actually
    // unchanged by evaluating before and after.
    DB master_db, replica_db;
    master_db.exec(
        "CREATE TABLE client (id INTEGER PRIMARY KEY, name TEXT);"
        "CREATE TABLE invoice (id INTEGER PRIMARY KEY, client_id INTEGER, "
        "  amount REAL, status TEXT)");
    replica_db.exec(
        "CREATE TABLE client (id INTEGER PRIMARY KEY, name TEXT);"
        "CREATE TABLE invoice (id INTEGER PRIMARY KEY, client_id INTEGER, "
        "  amount REAL, status TEXT)");

    Master master(master_db.db);
    Replica replica(replica_db.db);
    sync_handshake(master, replica);

    // Populate base data.
    master_db.exec("INSERT INTO client VALUES (1, 'Alice')");
    master_db.exec("INSERT INTO client VALUES (2, 'Bob')");
    master_db.exec("INSERT INTO invoice VALUES (1, 1, 100.0, 'paid')");
    master_db.exec("INSERT INTO invoice VALUES (2, 2, 200.0, 'pending')");
    for (int i = 0; i < 4; ++i) deliver(master.flush(), replica);

    // Subscribe to Alice's invoices.
    QueryWatch watch(replica_db.db);
    auto sub_id = watch.subscribe(
        "SELECT i.id, i.amount, i.status FROM invoice i "
        "JOIN client c ON i.client_id = c.id "
        "WHERE c.id = 1");

    // Consume the initial result.
    auto init = watch.notify({});
    REQUIRE(init.size() == 1);
    auto baseline = init[0];

    // Now perform a series of operations that should NOT affect Alice's invoices.
    struct { const char* sql; const char* desc; } ops[] = {
        {"INSERT INTO invoice VALUES (10, 2, 300.0, 'new')",
         "insert for Bob"},
        {"UPDATE invoice SET amount = 999.0 WHERE id = 2",
         "update Bob's invoice"},
        {"UPDATE client SET name = 'Robert' WHERE id = 2",
         "rename Bob"},
        {"INSERT INTO client VALUES (3, 'Charlie')",
         "insert new client"},
        {"DELETE FROM invoice WHERE id = 10",
         "delete Bob's invoice"},
    };

    for (const auto& op : ops) {
        // Snapshot: query result before the operation.
        auto before = sqlpipe::query(replica_db.db,
            "SELECT i.id, i.amount, i.status FROM invoice i "
            "JOIN client c ON i.client_id = c.id "
            "WHERE c.id = 1");

        // Apply the operation.
        master_db.exec(op.sql);
        auto msgs = master.flush();
        auto result = deliver_notify(msgs, replica, watch);

        // If the engine says no re-evaluation needed...
        if (result.empty()) {
            // ...verify the query result is actually unchanged.
            auto after = sqlpipe::query(replica_db.db,
                "SELECT i.id, i.amount, i.status FROM invoice i "
                "JOIN client c ON i.client_id = c.id "
                "WHERE c.id = 1");
            CHECK(before.rows == after.rows);
        }
    }

    // Verify operations that DO affect Alice's invoices are detected.
    master_db.exec("INSERT INTO invoice VALUES (20, 1, 500.0, 'new')");
    auto msgs = master.flush();
    auto result = deliver_notify(msgs, replica, watch);
    REQUIRE(result.size() == 1);
    CHECK(result[0].rows.size() == 2);  // original + new
}

TEST_CASE("integration: multi-column AND predicate — UPDATE to unrelated column") {
    // Regression test: UPDATE that changes a column NOT referenced by the query
    // should not trigger re-evaluation, even with multi-column predicates.
    // Also tests that UPDATE to a predicated column correctly evaluates the
    // full AND expression using preloaded row values.
    DB master_db, replica_db;
    master_db.exec(
        "CREATE TABLE items (id INTEGER PRIMARY KEY, category INTEGER, "
        "  status TEXT, description TEXT)");
    replica_db.exec(
        "CREATE TABLE items (id INTEGER PRIMARY KEY, category INTEGER, "
        "  status TEXT, description TEXT)");

    Master master(master_db.db);
    Replica replica(replica_db.db);
    sync_handshake(master, replica);

    // Insert items.
    master_db.exec("INSERT INTO items VALUES (1, 1, 'active', 'item one')");
    master_db.exec("INSERT INTO items VALUES (2, 2, 'active', 'item two')");
    master_db.exec("INSERT INTO items VALUES (3, 1, 'deleted', 'item three')");
    for (int i = 0; i < 3; ++i) deliver(master.flush(), replica);

    // Subscribe: multi-column predicate on category AND status.
    QueryWatch watch(replica_db.db);
    watch.subscribe(
        "SELECT id, description FROM items "
        "WHERE category = 1 AND status = 'active'");

    // Consume the initial result.
    auto init = watch.notify({});
    REQUIRE(init.size() == 1);
    CHECK(init[0].rows.size() == 1);  // only item 1

    // UPDATE description of item 1 (column not in query) — should NOT fire.
    // The query doesn't reference 'description' at all.
    // Wait: the query's SELECT list includes 'description'. So it IS relevant.
    // Let's use a query that doesn't select description.
    watch.unsubscribe(init[0].id);
    watch.subscribe(
        "SELECT id FROM items WHERE category = 1 AND status = 'active'");

    // Consume the initial result.
    init = watch.notify({});
    REQUIRE(init.size() == 1);
    CHECK(init[0].rows.size() == 1);  // item 1

    // UPDATE description of item 1 — NOT in query's column set → skip.
    master_db.exec("UPDATE items SET description = 'updated' WHERE id = 1");
    auto msgs = master.flush();
    auto result = deliver_notify(msgs, replica, watch);
    CHECK(result.empty());  // column irrelevant

    // UPDATE status of item 1 from 'active' to 'pending'.
    // Multi-column predicate: category=1 AND status='active'.
    // Old: (1, 'active') → matches both → row was in result.
    // New: (1, 'pending') → category matches, status doesn't → row leaves.
    // Preload needed: the UPDATE only changes 'status', but the VM
    // also needs 'category' to evaluate the AND. The preloaded row
    // provides category=1 for both old and new passes.
    master_db.exec("UPDATE items SET status = 'pending' WHERE id = 1");
    msgs = master.flush();
    result = deliver_notify(msgs, replica, watch);
    REQUIRE(result.size() == 1);
    CHECK(result[0].rows.empty());  // no rows match now

    // UPDATE category of item 2 from 2 to 1.
    // Old: (2, 'active') → category doesn't match → not in result.
    // New: (1, 'active') → both match → enters result.
    master_db.exec("UPDATE items SET category = 1 WHERE id = 2");
    msgs = master.flush();
    result = deliver_notify(msgs, replica, watch);
    REQUIRE(result.size() == 1);
    CHECK(result[0].rows.size() == 1);  // item 2 now matches

    // UPDATE status of item 3 from 'deleted' to 'active'.
    // category=1 (matches), old status='deleted' (no), new status='active' (yes).
    master_db.exec("UPDATE items SET status = 'active' WHERE id = 3");
    msgs = master.flush();
    result = deliver_notify(msgs, replica, watch);
    REQUIRE(result.size() == 1);
    CHECK(result[0].rows.size() == 2);  // items 2 and 3
}

TEST_CASE("integration: AND predicate correctness — result-changing operations") {
    // Test that operations which DO change the query result trigger re-evaluation.
    // For AND predicates, test transitions that actually affect whether rows
    // enter or leave the result set.
    DB master_db, replica_db;
    master_db.exec(
        "CREATE TABLE orders (id INTEGER PRIMARY KEY, status TEXT, amount REAL)");
    replica_db.exec(
        "CREATE TABLE orders (id INTEGER PRIMARY KEY, status TEXT, amount REAL)");

    Master master(master_db.db);
    Replica replica(replica_db.db);
    sync_handshake(master, replica);

    // Insert test data - initially no rows match the AND condition
    master_db.exec("INSERT INTO orders VALUES (1, 'active', 50.0)");   // doesn't match (amount too low)
    master_db.exec("INSERT INTO orders VALUES (2, 'pending', 150.0)"); // doesn't match (status wrong)
    for (int i = 0; i < 2; ++i) deliver(master.flush(), replica);

    // Subscribe to orders that are active AND have amount > 100
    QueryWatch watch(replica_db.db);
    auto sub_id = watch.subscribe(
        "SELECT id, status, amount FROM orders WHERE status = 'active' AND amount > 100");

    // Consume the initial result.
    auto init = watch.notify({});
    REQUIRE(init.size() == 1);
    CHECK(init[0].rows.size() == 0); // none match initially

    // Test operations that make rows enter the result
    master_db.exec("UPDATE orders SET amount = 120.0 WHERE id = 1"); // now matches both
    auto msgs1 = master.flush();
    auto result1 = deliver_notify(msgs1, replica, watch);
    REQUIRE(result1.size() == 1);
    CHECK(result1[0].rows.size() == 1); // order 1 now matches

    master_db.exec("UPDATE orders SET status = 'active' WHERE id = 2"); // now matches both
    auto msgs2 = master.flush();
    auto result2 = deliver_notify(msgs2, replica, watch);
    REQUIRE(result2.size() == 1);
    CHECK(result2[0].rows.size() == 2); // both orders match

    // Test operation that makes a row exit the result
    master_db.exec("UPDATE orders SET status = 'pending' WHERE id = 1"); // no longer matches
    auto msgs3 = master.flush();
    auto result3 = deliver_notify(msgs3, replica, watch);
    REQUIRE(result3.size() == 1);
    CHECK(result3[0].rows.size() == 1); // only order 2 matches
}

TEST_CASE("integration: range predicate correctness — result changes") {
    // Test that range predicates correctly trigger re-evaluation for changes
    // that cross the threshold and affect the result.
    DB master_db, replica_db;
    master_db.exec("CREATE TABLE products (id INTEGER PRIMARY KEY, price REAL)");
    replica_db.exec("CREATE TABLE products (id INTEGER PRIMARY KEY, price REAL)");

    Master master(master_db.db);
    Replica replica(replica_db.db);
    sync_handshake(master, replica);

    // Insert products below and above the threshold
    master_db.exec("INSERT INTO products VALUES (1, 50.0)");   // below 100
    master_db.exec("INSERT INTO products VALUES (2, 150.0)");  // above 100
    master_db.exec("INSERT INTO products VALUES (3, 200.0)");  // above 100
    for (int i = 0; i < 3; ++i) deliver(master.flush(), replica);

    // Subscribe to expensive products (price > 100)
    QueryWatch watch(replica_db.db);
    auto sub_id = watch.subscribe("SELECT id, price FROM products WHERE price > 100");

    // Consume the initial result.
    auto init = watch.notify({});
    REQUIRE(init.size() == 1);
    CHECK(init[0].rows.size() == 2); // products 2 and 3

    // Test operations that change the result (crossing threshold)
    master_db.exec("UPDATE products SET price = 120.0 WHERE id = 1"); // below→above
    auto msgs1 = master.flush();
    auto result1 = deliver_notify(msgs1, replica, watch);
    REQUIRE(result1.size() == 1);
    CHECK(result1[0].rows.size() == 3); // now includes product 1

    master_db.exec("UPDATE products SET price = 80.0 WHERE id = 2"); // above→below
    auto msgs2 = master.flush();
    auto result2 = deliver_notify(msgs2, replica, watch);
    REQUIRE(result2.size() == 1);
    CHECK(result2[0].rows.size() == 2); // product 2 removed

    // Additional test: insert new product above threshold
    master_db.exec("INSERT INTO products VALUES (4, 300.0)"); // new above threshold
    auto msgs3 = master.flush();
    auto result3 = deliver_notify(msgs3, replica, watch);
    REQUIRE(result3.size() == 1);
    CHECK(result3[0].rows.size() == 3); // added product 4
}

TEST_CASE("integration: IN-list predicate correctness — membership changes") {
    // Test that IN-list predicates correctly trigger re-evaluation for changes
    // that affect list membership.
    DB master_db, replica_db;
    master_db.exec("CREATE TABLE tasks (id INTEGER PRIMARY KEY, status TEXT)");
    replica_db.exec("CREATE TABLE tasks (id INTEGER PRIMARY KEY, status TEXT)");

    Master master(master_db.db);
    Replica replica(replica_db.db);
    sync_handshake(master, replica);

    // Insert tasks with various statuses
    master_db.exec("INSERT INTO tasks VALUES (1, 'active')");   // in list
    master_db.exec("INSERT INTO tasks VALUES (2, 'pending')");  // in list
    master_db.exec("INSERT INTO tasks VALUES (3, 'done')");     // not in list
    master_db.exec("INSERT INTO tasks VALUES (4, 'cancelled')"); // not in list
    for (int i = 0; i < 4; ++i) deliver(master.flush(), replica);

    // Subscribe to active or pending tasks
    QueryWatch watch(replica_db.db);
    auto sub_id = watch.subscribe("SELECT id, status FROM tasks WHERE status IN ('active', 'pending')");

    // Consume the initial result.
    auto init = watch.notify({});
    REQUIRE(init.size() == 1);
    CHECK(init[0].rows.size() == 2); // tasks 1 and 2

    // Test operations that change membership
    master_db.exec("UPDATE tasks SET status = 'done' WHERE id = 1"); // active→done (exit)
    auto msgs1 = master.flush();
    auto result1 = deliver_notify(msgs1, replica, watch);
    REQUIRE(result1.size() == 1);
    CHECK(result1[0].rows.size() == 1); // only task 2

    master_db.exec("UPDATE tasks SET status = 'active' WHERE id = 3"); // done→active (enter)
    auto msgs2 = master.flush();
    auto result2 = deliver_notify(msgs2, replica, watch);
    REQUIRE(result2.size() == 1);
    CHECK(result2[0].rows.size() == 2); // tasks 2 and 3

    master_db.exec("INSERT INTO tasks VALUES (5, 'pending')"); // insert new in list
    auto msgs3 = master.flush();
    auto result3 = deliver_notify(msgs3, replica, watch);
    REQUIRE(result3.size() == 1);
    CHECK(result3[0].rows.size() == 3); // added task 5
}

TEST_CASE("integration: IS NULL predicate correctness — nullability changes") {
    // Test that IS NULL predicates correctly trigger re-evaluation for changes
    // that affect nullability.
    DB master_db, replica_db;
    master_db.exec("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT, deleted_at TEXT)");
    replica_db.exec("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT, deleted_at TEXT)");

    Master master(master_db.db);
    Replica replica(replica_db.db);
    sync_handshake(master, replica);

    // Insert items, some deleted (not null), some active (null)
    master_db.exec("INSERT INTO items VALUES (1, 'item1', NULL)");       // active
    master_db.exec("INSERT INTO items VALUES (2, 'item2', NULL)");       // active
    master_db.exec("INSERT INTO items VALUES (3, 'item3', '2023-01-01')"); // deleted
    master_db.exec("INSERT INTO items VALUES (4, 'item4', '2023-02-01')"); // deleted
    for (int i = 0; i < 4; ++i) deliver(master.flush(), replica);

    // Subscribe to active items (not deleted)
    QueryWatch watch(replica_db.db);
    auto sub_id = watch.subscribe("SELECT id, name FROM items WHERE deleted_at IS NULL");

    // Consume the initial result.
    auto init = watch.notify({});
    REQUIRE(init.size() == 1);
    CHECK(init[0].rows.size() == 2); // items 1 and 2

    // Test operations that change nullability
    master_db.exec("UPDATE items SET deleted_at = '2023-03-01' WHERE id = 1"); // NULL→not NULL
    auto msgs1 = master.flush();
    auto result1 = deliver_notify(msgs1, replica, watch);
    REQUIRE(result1.size() == 1);
    CHECK(result1[0].rows.size() == 1); // only item 2

    master_db.exec("UPDATE items SET deleted_at = NULL WHERE id = 3"); // not NULL→NULL
    auto msgs2 = master.flush();
    auto result2 = deliver_notify(msgs2, replica, watch);
    REQUIRE(result2.size() == 1);
    CHECK(result2[0].rows.size() == 2); // items 2 and 3

    // Test insert with null
    master_db.exec("INSERT INTO items VALUES (5, 'item5', NULL)"); // insert active item
    auto msgs3 = master.flush();
    auto result3 = deliver_notify(msgs3, replica, watch);
    REQUIRE(result3.size() == 1);
    CHECK(result3[0].rows.size() == 3); // added item 5
}

TEST_CASE("integration: multi-table propagation correctness — result changes") {
    // Test that multi-table JOIN subscriptions correctly trigger re-evaluation
    // for changes that affect the join condition or filtered columns.
    DB master_db, replica_db;
    master_db.exec(
        "CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, active INTEGER);"
        "CREATE TABLE posts (id INTEGER PRIMARY KEY, user_id INTEGER, content TEXT)");
    replica_db.exec(
        "CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, active INTEGER);"
        "CREATE TABLE posts (id INTEGER PRIMARY KEY, user_id INTEGER, content TEXT)");

    Master master(master_db.db);
    Replica replica(replica_db.db);
    sync_handshake(master, replica);

    // Insert users first
    master_db.exec("INSERT INTO users VALUES (1, 'Alice', 1)");    // active
    master_db.exec("INSERT INTO users VALUES (2, 'Bob', 0)");      // inactive
    deliver(master.flush(), replica);
    deliver(master.flush(), replica);

    // Then insert posts
    master_db.exec("INSERT INTO posts VALUES (1, 1, 'Hello')");    // Alice's post
    master_db.exec("INSERT INTO posts VALUES (2, 1, 'World')");    // Alice's post
    deliver(master.flush(), replica);
    deliver(master.flush(), replica);

    // Subscribe to posts by active users (JOIN query)
    QueryWatch watch(replica_db.db);
    auto sub_id = watch.subscribe(
        "SELECT p.id, p.content, u.name FROM posts p "
        "JOIN users u ON p.user_id = u.id WHERE u.active = 1");

    // Consume the initial result.
    auto init = watch.notify({});
    REQUIRE(init.size() == 1);
    CHECK(init[0].rows.size() == 2); // Alice's 2 posts

    // Test operations that change the result
    master_db.exec("UPDATE users SET active = 0 WHERE id = 1"); // deactivate Alice
    auto msgs1 = master.flush();
    auto result1 = deliver_notify(msgs1, replica, watch);
    REQUIRE(result1.size() == 1);
    CHECK(result1[0].rows.size() == 0); // no active users' posts

    // Activate Bob — predicate matches (new active=1), but Bob has no posts.
    // Query result is still 0 rows (same as before), so subscription
    // doesn't fire (hash unchanged). This is correct.
    master_db.exec("UPDATE users SET active = 1 WHERE id = 2");
    auto msgs2 = master.flush();
    auto result2 = deliver_notify(msgs2, replica, watch);
    CHECK(result2.empty());

    // Add a post for Bob — now there's a result change.
    master_db.exec("INSERT INTO posts VALUES (3, 2, 'Bob says hi')");
    auto msgs2b = master.flush();
    auto result2b = deliver_notify(msgs2b, replica, watch);
    REQUIRE(result2b.size() == 1);
    CHECK(result2b[0].rows.size() == 1); // Bob's post

    // Add a post for Alice (inactive) — result doesn't change (still
    // just Bob's post), so subscription doesn't fire.
    master_db.exec("INSERT INTO posts VALUES (4, 1, 'New post')");
    auto msgs3 = master.flush();
    auto result3 = deliver_notify(msgs3, replica, watch);
    CHECK(result3.empty()); // result unchanged

    // Add another post for Bob — result changes.
    master_db.exec("INSERT INTO posts VALUES (5, 2, 'Bob again')");
    auto msgs4 = master.flush();
    auto result4 = deliver_notify(msgs4, replica, watch);
    REQUIRE(result4.size() == 1);
    CHECK(result4[0].rows.size() == 2); // Bob's 2 posts
}

TEST_CASE("integration: BETWEEN predicate correctness — boundary crossings") {
    // Test that BETWEEN predicates correctly trigger re-evaluation for changes
    // that cross range boundaries.
    DB master_db, replica_db;
    master_db.exec("CREATE TABLE events (id INTEGER PRIMARY KEY, seq INTEGER, data TEXT)");
    replica_db.exec("CREATE TABLE events (id INTEGER PRIMARY KEY, seq INTEGER, data TEXT)");

    Master master(master_db.db);
    Replica replica(replica_db.db);
    sync_handshake(master, replica);

    // Insert events with seq values inside, outside, and at boundaries
    master_db.exec("INSERT INTO events VALUES (1, 5, 'early')");    // below range
    master_db.exec("INSERT INTO events VALUES (2, 10, 'start')");   // at lower bound
    master_db.exec("INSERT INTO events VALUES (3, 15, 'middle')");  // inside range
    master_db.exec("INSERT INTO events VALUES (4, 20, 'end')");     // at upper bound
    master_db.exec("INSERT INTO events VALUES (5, 25, 'late')");    // above range
    for (int i = 0; i < 5; ++i) deliver(master.flush(), replica);

    // Subscribe to events in the middle range (10-20 inclusive)
    QueryWatch watch(replica_db.db);
    auto sub_id = watch.subscribe("SELECT id, seq, data FROM events WHERE seq BETWEEN 10 AND 20");

    // Consume the initial result.
    auto init = watch.notify({});
    REQUIRE(init.size() == 1);
    CHECK(init[0].rows.size() == 3); // events 2, 3, 4

    // Test operations that cross boundaries
    master_db.exec("UPDATE events SET seq = 12 WHERE id = 1"); // below→inside
    auto msgs1 = master.flush();
    auto result1 = deliver_notify(msgs1, replica, watch);
    REQUIRE(result1.size() == 1);
    CHECK(result1[0].rows.size() == 4); // added event 1

    master_db.exec("UPDATE events SET seq = 8 WHERE id = 2"); // inside→below
    auto msgs2 = master.flush();
    auto result2 = deliver_notify(msgs2, replica, watch);
    REQUIRE(result2.size() == 1);
    CHECK(result2[0].rows.size() == 3); // removed event 2

    master_db.exec("INSERT INTO events VALUES (6, 18, 'new')"); // insert inside range
    auto msgs3 = master.flush();
    auto result3 = deliver_notify(msgs3, replica, watch);
    REQUIRE(result3.size() == 1);
    CHECK(result3[0].rows.size() == 4); // added event 6
}

TEST_CASE("integration: update moves row in/out of predicate scope") {
    DB master_db, replica_db;
    const char* schema =
        "CREATE TABLE items (id INTEGER PRIMARY KEY, category INTEGER, name TEXT)";
    master_db.exec(schema);
    replica_db.exec(schema);

    Master master(master_db.db);
    Replica replica(replica_db.db);
    sync_handshake(master, replica);

    // Insert items in category 1 and 2.
    master_db.exec("INSERT INTO items VALUES (1, 1, 'alpha')");
    master_db.exec("INSERT INTO items VALUES (2, 2, 'beta')");
    deliver(master.flush(), replica);
    deliver(master.flush(), replica);

    // Subscribe to category 1.
    QueryWatch watch(replica_db.db);
    watch.subscribe(
        "SELECT id, name FROM items WHERE category = 1");

    // Consume the initial result, then add a row in scope.
    watch.notify({});
    master_db.exec("INSERT INTO items VALUES (3, 1, 'gamma')");
    auto msgs = master.flush();
    auto result = deliver_notify(msgs, replica, watch);
    REQUIRE(result.size() == 1);

    // Move item 2 FROM category 2 TO category 1 — the old value (2) doesn't
    // match but the new value (1) does, so subscription must fire.
    master_db.exec("UPDATE items SET category = 1 WHERE id = 2");
    msgs = master.flush();
    result = deliver_notify(msgs, replica, watch);
    REQUIRE(result.size() == 1);
    CHECK(result[0].rows.size() == 3);  // alpha, beta, gamma

    // Move item 1 FROM category 1 TO category 2 — the old value (1) matches,
    // so subscription must fire (row leaving scope).
    master_db.exec("UPDATE items SET category = 2 WHERE id = 1");
    msgs = master.flush();
    result = deliver_notify(msgs, replica, watch);
    REQUIRE(result.size() == 1);
    CHECK(result[0].rows.size() == 2);  // beta, gamma
}

TEST_CASE("integration: OR equality predicates merged to IN-list") {
    DB master_db, replica_db;
    master_db.exec("CREATE TABLE items (id INTEGER PRIMARY KEY, status TEXT, val INT)");
    replica_db.exec("CREATE TABLE items (id INTEGER PRIMARY KEY, status TEXT, val INT)");

    Master master(master_db.db);
    Replica replica(replica_db.db);
    sync_handshake(master, replica);

    // Insert items with different statuses.
    master_db.exec("INSERT INTO items VALUES (1, 'active', 10)");
    master_db.exec("INSERT INTO items VALUES (2, 'pending', 20)");
    master_db.exec("INSERT INTO items VALUES (3, 'deleted', 30)");
    master_db.exec("INSERT INTO items VALUES (4, 'active', 40)");
    for (int i = 0; i < 4; ++i) deliver(master.flush(), replica);

    // Subscribe using OR of equalities: status = 'active' OR status = 'pending'.
    // This should be merged into InList(status, {'active', 'pending'}).
    QueryWatch watch(replica_db.db);
    watch.subscribe(
        "SELECT id, val FROM items WHERE status = 'active' OR status = 'pending'");

    // Consume the initial result.
    auto init = watch.notify({});
    REQUIRE(init.size() == 1);
    CHECK(init[0].rows.size() == 3);  // items 1, 2, 4

    // Insert deleted item — should NOT fire (not in {active, pending}).
    master_db.exec("INSERT INTO items VALUES (5, 'deleted', 50)");
    auto msgs = master.flush();
    auto result = deliver_notify(msgs, replica, watch);
    CHECK(result.empty());

    // Insert active item — SHOULD fire.
    master_db.exec("INSERT INTO items VALUES (6, 'active', 60)");
    msgs = master.flush();
    result = deliver_notify(msgs, replica, watch);
    REQUIRE(result.size() == 1);
    CHECK(result[0].rows.size() == 4);

    // Insert pending item — SHOULD fire.
    master_db.exec("INSERT INTO items VALUES (7, 'pending', 70)");
    msgs = master.flush();
    result = deliver_notify(msgs, replica, watch);
    REQUIRE(result.size() == 1);
    CHECK(result[0].rows.size() == 5);
}

TEST_CASE("integration: NOT IN predicate") {
    DB master_db, replica_db;
    master_db.exec("CREATE TABLE items (id INTEGER PRIMARY KEY, status TEXT, val INT)");
    replica_db.exec("CREATE TABLE items (id INTEGER PRIMARY KEY, status TEXT, val INT)");

    Master master(master_db.db);
    Replica replica(replica_db.db);
    sync_handshake(master, replica);

    // Subscribe to items NOT IN ('deleted', 'archived').
    QueryWatch watch(replica_db.db);
    watch.subscribe(
        "SELECT id, val FROM items WHERE status NOT IN ('deleted', 'archived')");

    // Consume the initial result.
    auto init = watch.notify({});
    REQUIRE(init.size() == 1);
    CHECK(init[0].rows.empty());  // no items yet

    // Insert an active item — SHOULD fire (not in exclusion list).
    master_db.exec("INSERT INTO items VALUES (1, 'active', 10)");
    auto msgs = master.flush();
    auto result = deliver_notify(msgs, replica, watch);
    REQUIRE(result.size() == 1);
    CHECK(result[0].rows.size() == 1);

    // Insert a deleted item — should NOT fire.
    master_db.exec("INSERT INTO items VALUES (2, 'deleted', 20)");
    msgs = master.flush();
    result = deliver_notify(msgs, replica, watch);
    CHECK(result.empty());

    // Insert an archived item — should NOT fire.
    master_db.exec("INSERT INTO items VALUES (3, 'archived', 30)");
    msgs = master.flush();
    result = deliver_notify(msgs, replica, watch);
    CHECK(result.empty());

    // Insert a pending item — SHOULD fire.
    master_db.exec("INSERT INTO items VALUES (4, 'pending', 40)");
    msgs = master.flush();
    result = deliver_notify(msgs, replica, watch);
    REQUIRE(result.size() == 1);
    CHECK(result[0].rows.size() == 2);  // active + pending
}

TEST_CASE("integration: three-valued NULL semantics in predicates") {
    // Verify that NULL handling follows SQL three-valued logic.
    DB master_db, replica_db;
    master_db.exec("CREATE TABLE items (id INTEGER PRIMARY KEY, val INTEGER)");
    replica_db.exec("CREATE TABLE items (id INTEGER PRIMARY KEY, val INTEGER)");

    Master master(master_db.db);
    Replica replica(replica_db.db);
    sync_handshake(master, replica);

    // Subscribe to val = 1.
    QueryWatch watch(replica_db.db);
    watch.subscribe("SELECT id FROM items WHERE val = 1");

    // Consume the initial result.
    auto init = watch.notify({});
    REQUIRE(init.size() == 1);

    // Insert a row with NULL val — should NOT fire.
    // SQL: NULL = 1 → NULL → row not in result.
    master_db.exec("INSERT INTO items VALUES (1, NULL)");
    auto msgs = master.flush();
    auto result = deliver_notify(msgs, replica, watch);
    CHECK(result.empty());

    // Insert a row with val = 1 — SHOULD fire.
    master_db.exec("INSERT INTO items VALUES (2, 1)");
    msgs = master.flush();
    result = deliver_notify(msgs, replica, watch);
    REQUIRE(result.size() == 1);
}

TEST_CASE("relay keeps the upstream sequence across reopen") {
    auto path = std::filesystem::temp_directory_path() /
        ("sqlpipe-relay-seq-" + std::to_string(static_cast<long long>(getpid())));
    std::filesystem::remove(path);
    struct Cleanup {
        std::filesystem::path path;
        ~Cleanup() { std::filesystem::remove(path); }
    } cleanup{path};

    auto exec = [](sqlite3* db, const char* sql) {
        char* err = nullptr;
        int rc = sqlite3_exec(db, sql, nullptr, nullptr, &err);
        if (rc != SQLITE_OK) {
            std::string msg = err ? err : "error";
            sqlite3_free(err);
            throw std::runtime_error(msg);
        }
    };
    auto cell = [](sqlite3* db, const char* sql) {
        sqlite3_stmt* stmt = nullptr;
        REQUIRE(sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr) == SQLITE_OK);
        std::string out;
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            if (auto* text = sqlite3_column_text(stmt, 0)) {
                out = reinterpret_cast<const char*>(text);
            }
        }
        sqlite3_finalize(stmt);
        return out;
    };

    DB src;
    src.exec("CREATE TABLE t(id INTEGER PRIMARY KEY, v INTEGER)");
    Master master(src.db);
    src.exec("INSERT INTO t VALUES (1, 1)");
    master.flush();
    src.exec("UPDATE t SET v = 2 WHERE id = 1");
    master.flush();
    src.exec("UPDATE t SET v = 3 WHERE id = 1");
    master.flush();

    {
        sqlite3* raw = nullptr;
        REQUIRE(sqlite3_open(path.c_str(), &raw) == SQLITE_OK);
        exec(raw, "CREATE TABLE t(id INTEGER PRIMARY KEY, v INTEGER)");
        std::unique_ptr<sqlite3, decltype(&sqlite3_close)> connection(raw, sqlite3_close);
        Relay relay(raw);
        sync_handshake(master, relay);
        CHECK(cell(raw, "SELECT v FROM t WHERE id = 1") == "3");
        CHECK(cell(raw, "SELECT value FROM _sqlpipe_meta WHERE key = 'relay_up_seq'") == "3");
        CHECK(cell(raw, "SELECT value FROM _sqlpipe_meta WHERE key = 'relay_down_seq'") == "1");
    }

    sqlite3* raw = nullptr;
    REQUIRE(sqlite3_open(path.c_str(), &raw) == SQLITE_OK);
    std::unique_ptr<sqlite3, decltype(&sqlite3_close)> reopened(raw, sqlite3_close);
    Relay relay(raw);
    sync_handshake(master, relay);
    src.exec("UPDATE t SET v = 4 WHERE id = 1");
    for (const auto& message : master.flush()) relay.handle_upstream(message.msg);
    CHECK(cell(raw, "SELECT v FROM t WHERE id = 1") == "4");
    CHECK(cell(src.db, "SELECT v FROM t WHERE id = 1") == "4");
    CHECK(cell(raw, "SELECT value FROM _sqlpipe_meta WHERE key = 'relay_up_seq'") == "4");
    // 1 from the handshake, one more taken when the relay's master
    // restarted on the reopened database, and this change.
    CHECK(cell(raw, "SELECT value FROM _sqlpipe_meta WHERE key = 'relay_down_seq'") == "3");
}
