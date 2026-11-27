// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0
#include <doctest.h>
#include <sqlpipe.h>

#include <bit>
#include <cmath>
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
};

} // namespace

TEST_CASE("replica: live foreign key actions are replayed only once") {
    bool batch = false;
    SUBCASE("single-message delivery") {}
    SUBCASE("batched delivery") { batch = true; }
    const struct {
        const char* action;
        const char* mutation;
        const char* expected;
    } scenarios[] = {
        {"ON DELETE SET NULL", "DELETE FROM t WHERE id <= 2", "3:NULL"},
        {"ON DELETE CASCADE", "DELETE FROM t WHERE id = 1", ""},
        {"ON UPDATE CASCADE", "UPDATE t SET id = id + 10", "11:NULL,12:11,13:12"},
        {"ON UPDATE SET NULL", "UPDATE t SET id = id + 10", "11:NULL,12:NULL,13:NULL"},
    };
    for (const auto& scenario : scenarios) {
        CAPTURE(scenario.action);
        DB source, target;
        const auto schema = std::string("CREATE TABLE t (id INTEGER PRIMARY KEY, "
            "parent_id INTEGER REFERENCES t(id) ") + scenario.action + ")";
        for (auto* db : {&source, &target}) {
            db->exec("PRAGMA foreign_keys = ON");
            db->exec(schema.c_str());
        }
        Master master(source.db);
        Replica replica(target.db);
        sync_handshake(master, replica);
        auto stream = [&] {
            const auto messages = master.flush();
            REQUIRE(messages.size() == 1);
            if (batch) {
                const Message batch_messages[] = {messages.front().msg};
                replica.handle_messages(batch_messages);
            } else {
                replica.handle_message(messages.front().msg);
            }
            CHECK(replica.state() == Replica::State::Live);
            CHECK(replica.current_seq() == master.current_seq());
        };
        source.exec("INSERT INTO t VALUES (1, NULL), (2, 1), (3, 2)");
        stream();
        source.exec(scenario.mutation);
        stream();
        for (auto* db : {&source, &target}) {
            const auto rows = query(db->db,
                "SELECT COALESCE(group_concat(row_value, ','), '') FROM "
                "(SELECT id || ':' || COALESCE(parent_id, 'NULL') AS row_value "
                "FROM t ORDER BY id)");
            CHECK(std::get<std::string>(rows.rows.at(0).at(0)) == scenario.expected);
            CHECK(query(db->db, "PRAGMA foreign_key_check").rows.empty());
            CHECK(std::get<std::int64_t>(query(db->db,
                "PRAGMA foreign_keys").rows.at(0).at(0)) == 1);
        }
        // Enforcement still applies to subsequent local writes.
        CHECK_THROWS(target.exec("INSERT INTO t VALUES (99, 999)"));
    }
}

TEST_CASE("replica: live foreign key violations roll back rows and sequence") {
    DB source, target;
    for (auto* db : {&source, &target}) {
        db->exec("PRAGMA foreign_keys = ON");
        db->exec("CREATE TABLE parent (id INTEGER PRIMARY KEY);"
                 "CREATE TABLE child (id INTEGER PRIMARY KEY, parent_id INTEGER "
                 "REFERENCES parent(id) ON DELETE CASCADE ON UPDATE CASCADE)");
    }
    Master master(source.db);
    Replica replica(target.db);
    sync_handshake(master, replica);
    source.exec("INSERT INTO parent VALUES (1); INSERT INTO child VALUES (1, 1)");
    for (const auto& message : master.flush()) replica.handle_message(message.msg);
    const auto before_seq = replica.current_seq();
    const auto before_parent = query(target.db, "SELECT id FROM parent").rows;
    const auto before_child = query(target.db, "SELECT id, parent_id FROM child").rows;

    // An incomplete batch (e.g. a filtered-out child table) must fail rather
    // than use CASCADE to delete local rows that are absent from the wire.
    source.exec("PRAGMA foreign_keys = OFF");
    source.exec("DELETE FROM parent");
    const auto messages = master.flush();
    REQUIRE(messages.size() == 1);
    CHECK_THROWS_AS(replica.handle_message(messages.front().msg), Error);
    CHECK(query(target.db, "SELECT id FROM parent").rows == before_parent);
    CHECK(query(target.db, "SELECT id, parent_id FROM child").rows == before_child);
    CHECK(replica.current_seq() == before_seq);
    CHECK(std::get<std::string>(query(target.db,
        "SELECT value FROM _sqlpipe_meta WHERE key = 'seq'").rows.at(0).at(0)) ==
        std::to_string(before_seq));
    CHECK(sqlite3_get_autocommit(target.db) != 0);
    CHECK(query(target.db, "PRAGMA foreign_key_check").rows.empty());
    // FK actions are restored after an unsuccessful apply as well.
    target.exec("DELETE FROM parent");
    CHECK(query(target.db, "SELECT id FROM child").rows.empty());
}

TEST_CASE("replica: a cached foreign key action is not replayed over the changeset") {
    DB source, target;
    const char* schema = "CREATE TABLE t (id INTEGER PRIMARY KEY, "
        "parent_id INTEGER REFERENCES t(id) ON DELETE SET NULL)";
    for (auto* db : {&source, &target}) {
        db->exec("PRAGMA foreign_keys = ON");
        db->exec(schema);
    }
    Master master(source.db);
    Replica replica(target.db);
    sync_handshake(master, replica);
    source.exec("INSERT INTO t VALUES (1, NULL), (2, 1), (3, 2)");
    for (const auto& message : master.flush()) replica.handle_message(message.msg);

    // A local delete compiles the ON DELETE trigger. A later apply must not
    // fire that cached trigger over rows the changeset already describes.
    target.exec("INSERT INTO t VALUES (100, NULL), (101, 100)");
    target.exec("DELETE FROM t WHERE id = 100");
    source.exec("DELETE FROM t WHERE id <= 2");
    const auto messages = master.flush();
    REQUIRE(messages.size() == 1);
    replica.handle_message(messages.front().msg);
    CHECK(replica.state() == Replica::State::Live);
    CHECK(replica.current_seq() == master.current_seq());
    const auto rows = query(target.db,
        "SELECT COALESCE(group_concat(row_value, ','), '') FROM "
        "(SELECT id || ':' || COALESCE(parent_id, 'NULL') AS row_value "
        "FROM t ORDER BY id)");
    CHECK(std::get<std::string>(rows.rows.at(0).at(0)) == "3:NULL,101:NULL");
    CHECK(query(target.db, "PRAGMA foreign_key_check").rows.empty());
}

TEST_CASE("replica: a foreign key post-image already stored is not a conflict") {
    DB source, target;
    const char* schema = "CREATE TABLE t (id INTEGER PRIMARY KEY, "
        "parent_id INTEGER REFERENCES t(id) ON DELETE SET NULL)";
    for (auto* db : {&source, &target}) {
        db->exec("PRAGMA foreign_keys = ON");
        db->exec(schema);
    }
    Master master(source.db);
    Replica replica(target.db);
    sync_handshake(master, replica);
    source.exec("INSERT INTO t VALUES (1, NULL), (2, 1), (3, 2)");
    for (const auto& message : master.flush()) replica.handle_message(message.msg);
    target.exec("UPDATE t SET parent_id = NULL WHERE id = 3");
    source.exec("DELETE FROM t WHERE id <= 2");
    const auto messages = master.flush();
    REQUIRE(messages.size() == 1);
    replica.handle_message(messages.front().msg);
    CHECK(replica.current_seq() == master.current_seq());
    const auto rows = query(target.db,
        "SELECT COALESCE(group_concat(row_value, ','), '') FROM "
        "(SELECT id || ':' || COALESCE(parent_id, 'NULL') AS row_value "
        "FROM t ORDER BY id)");
    CHECK(std::get<std::string>(rows.rows.at(0).at(0)) == "3:NULL");
    CHECK(query(target.db, "PRAGMA foreign_key_check").rows.empty());
}

TEST_CASE("replica: a cached cascade does not delete rows absent from the changeset") {
    DB source, target;
    for (auto* db : {&source, &target}) {
        db->exec("PRAGMA foreign_keys = ON");
        db->exec("CREATE TABLE parent (id INTEGER PRIMARY KEY);"
                 "CREATE TABLE child (id INTEGER PRIMARY KEY, parent_id INTEGER "
                 "REFERENCES parent(id) ON DELETE CASCADE)");
    }
    Master master(source.db);
    Replica replica(target.db);
    sync_handshake(master, replica);
    source.exec("INSERT INTO parent VALUES (1); INSERT INTO child VALUES (1, 1)");
    for (const auto& message : master.flush()) replica.handle_message(message.msg);
    target.exec("INSERT INTO parent VALUES (9); INSERT INTO child VALUES (9, 9)");
    target.exec("DELETE FROM parent WHERE id = 9");
    const auto before_seq = replica.current_seq();
    const auto before_parent = query(target.db, "SELECT id FROM parent").rows;
    const auto before_child = query(target.db, "SELECT id, parent_id FROM child").rows;

    source.exec("PRAGMA foreign_keys = OFF");
    source.exec("DELETE FROM parent");
    const auto messages = master.flush();
    REQUIRE(messages.size() == 1);
    CHECK_THROWS_AS(replica.handle_message(messages.front().msg), Error);
    CHECK(query(target.db, "SELECT id FROM parent").rows == before_parent);
    CHECK(query(target.db, "SELECT id, parent_id FROM child").rows == before_child);
    CHECK(replica.current_seq() == before_seq);
    CHECK(sqlite3_get_autocommit(target.db) != 0);
    target.exec("DELETE FROM parent");
    CHECK(query(target.db, "SELECT id FROM child").rows.empty());
}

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

std::string cell(sqlite3* db, const char* sql) {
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
}

TEST_CASE("user trigger does not run again when a changeset is applied") {
    const char* schema =
        "CREATE TABLE item(id INTEGER PRIMARY KEY, n INTEGER);"
        "CREATE TRIGGER bump AFTER INSERT ON item BEGIN "
        "  UPDATE item SET n = n + 10 WHERE id = new.id; "
        "END;";
    bool batch = false;
    SUBCASE("single-message delivery") {}
    SUBCASE("batched delivery") { batch = true; }
    DB src, dst;
    src.exec(schema);
    dst.exec(schema);
    Master master(src.db);
    Replica replica(dst.db);
    sync_handshake(master, replica);
    src.exec("INSERT INTO item(id, n) VALUES (1, 1)");
    const auto messages = master.flush();
    REQUIRE(messages.size() == 1);
    if (batch) {
        const Message batch_messages[] = {messages.front().msg};
        replica.handle_messages(batch_messages);
    } else {
        replica.handle_message(messages.front().msg);
    }
    CHECK(replica.state() == Replica::State::Live);
    CHECK(replica.current_seq() == master.current_seq());
    CHECK(cell(src.db, "SELECT n FROM item WHERE id = 1") == "11");
    CHECK(cell(dst.db, "SELECT n FROM item WHERE id = 1") == "11");
}

TEST_CASE("user trigger does not run again when a diff is applied") {
    const char* schema =
        "CREATE TABLE item(id INTEGER PRIMARY KEY, n INTEGER);"
        "CREATE TRIGGER bump AFTER INSERT ON item BEGIN "
        "  UPDATE item SET n = n + 10 WHERE id = new.id; "
        "END;";
    DB src, dst;
    src.exec(schema);
    dst.exec(schema);
    Master master(src.db);
    src.exec("INSERT INTO item(id, n) VALUES (1, 1)");
    master.flush();
    Replica replica(dst.db);
    sync_handshake(master, replica);
    CHECK(replica.state() == Replica::State::Live);
    CHECK(replica.current_seq() == master.current_seq());
    CHECK(cell(src.db, "SELECT n FROM item WHERE id = 1") == "11");
    CHECK(cell(dst.db, "SELECT n FROM item WHERE id = 1") == "11");
}

TEST_CASE("replica-only trigger does not add a row the master does not have") {
    DB src, dst;
    src.exec("CREATE TABLE item(id INTEGER PRIMARY KEY, n INTEGER);"
             "CREATE TABLE alog(id INTEGER PRIMARY KEY, n INTEGER);");
    dst.exec("CREATE TABLE item(id INTEGER PRIMARY KEY, n INTEGER);"
             "CREATE TABLE alog(id INTEGER PRIMARY KEY, n INTEGER);"
             "CREATE TRIGGER audit AFTER INSERT ON item BEGIN "
             "  INSERT INTO alog(n) VALUES (new.n); "
             "END;");
    Master master(src.db);
    Replica replica(dst.db);
    sync_handshake(master, replica);
    src.exec("INSERT INTO item(id, n) VALUES (1, 7)");
    for (const auto& message : master.flush()) replica.handle_message(message.msg);
    CHECK(replica.state() == Replica::State::Live);
    CHECK(replica.current_seq() == master.current_seq());
    CHECK(cell(src.db, "SELECT n FROM item WHERE id = 1") == "7");
    CHECK(cell(dst.db, "SELECT n FROM item WHERE id = 1") == "7");
    CHECK(cell(src.db, "SELECT count(*) FROM alog") == "0");
    CHECK(cell(dst.db, "SELECT count(*) FROM alog") == "0");
}

TEST_CASE("changeset apply failure leaves the replica in Error") {
    bool batch = false;
    SUBCASE("single-message delivery") {}
    SUBCASE("batched delivery") { batch = true; }
    DB src, dst;
    src.exec("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)");
    dst.exec("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT);"
             "CREATE UNIQUE INDEX t_v ON t(v);");
    Master master(src.db);
    Replica replica(dst.db);
    sync_handshake(master, replica);
    src.exec("INSERT INTO t VALUES (1, 'a')");
    for (const auto& message : master.flush()) replica.handle_message(message.msg);
    CHECK(replica.state() == Replica::State::Live);
    CHECK(replica.current_seq() == 1);
    src.exec("INSERT INTO t VALUES (2, 'a')");
    const auto messages = master.flush();
    REQUIRE(messages.size() == 1);
    if (batch) {
        const Message batch_messages[] = {messages.front().msg};
        CHECK_THROWS_AS(replica.handle_messages(batch_messages), Error);
    } else {
        CHECK_THROWS_AS(replica.handle_message(messages.front().msg), Error);
    }
    CHECK(replica.state() == Replica::State::Error);
    CHECK(replica.current_seq() == 1);
    CHECK(cell(dst.db, "SELECT count(*) FROM t") == "1");
    CHECK(cell(src.db, "SELECT count(*) FROM t") == "2");
}

TEST_CASE("review: trigger DELETE is not replayed and caller authorizer survives") {
    bool diff = false;
    SUBCASE("live") {}
    SUBCASE("diff") { diff = true; }
    DB src, dst;
    const char* schema =
        "CREATE TABLE item(id INTEGER PRIMARY KEY, n INTEGER);"
        "CREATE TABLE audit(id INTEGER PRIMARY KEY);"
        "INSERT INTO audit VALUES (1), (2);"
        "CREATE TRIGGER prune AFTER INSERT ON item BEGIN "
        "DELETE FROM audit WHERE id = (SELECT MIN(id) FROM audit); END;";
    src.exec(schema);
    dst.exec(schema);
    Master master(src.db);
    Replica replica(dst.db);
    sync_handshake(master, replica);
    int authorized = 0;
    REQUIRE(sqlite3_set_authorizer(dst.db,
        [](void* ctx, int, const char*, const char*, const char*, const char*) {
            ++*static_cast<int*>(ctx);
            return SQLITE_OK;
        }, &authorized) == SQLITE_OK);
    src.exec("INSERT INTO item VALUES (1, 7)");
    if (diff) {
        master.flush();
        replica.reset();
        sync_handshake(master, replica);
    } else {
        for (const auto& msg : master.flush()) replica.handle_message(msg.msg);
    }
    CHECK(replica.state() == Replica::State::Live);
    sqlite3_stmt* stmt = nullptr;
    REQUIRE(sqlite3_prepare_v2(dst.db, "SELECT id FROM audit ORDER BY id", -1,
                              &stmt, nullptr) == SQLITE_OK);
    REQUIRE(sqlite3_step(stmt) == SQLITE_ROW);
    CHECK(sqlite3_column_int(stmt, 0) == 2);
    CHECK(sqlite3_step(stmt) == SQLITE_DONE);
    sqlite3_finalize(stmt);
    authorized = 0;
    dst.exec("SELECT id FROM item");
    CHECK(authorized > 0);
    sqlite3_set_authorizer(dst.db, nullptr, nullptr);
    // Normal local writes still run the trigger after apply.
    dst.exec("INSERT INTO item VALUES (2, 8)");
    REQUIRE(sqlite3_prepare_v2(dst.db, "SELECT COUNT(*) FROM audit", -1,
                              &stmt, nullptr) == SQLITE_OK);
    REQUIRE(sqlite3_step(stmt) == SQLITE_ROW);
    CHECK(sqlite3_column_int(stmt, 0) == 0);
    sqlite3_finalize(stmt);
}

TEST_CASE("review: RAISE bodies are disabled and TEMP triggers fail closed") {
    for (const std::string mode : {"live", "batch", "diff", "temp"}) {
        CAPTURE(mode);
        DB src, dst;
        src.exec("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)");
        dst.exec("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)");
        Master master(src.db);
        Replica replica(dst.db);
        sync_handshake(master, replica);
        dst.exec((std::string("CREATE ") + (mode == "temp" ? "TEMP " : "") +
                  "TRIGGER guard BEFORE INSERT ON t BEGIN SELECT RAISE(IGNORE); END").c_str());
        src.exec("INSERT INTO t VALUES (1, 'row')");
        const auto msgs = master.flush();
        REQUIRE(msgs.size() == 1);
        if (mode == "temp") {
            CHECK_THROWS_AS(replica.handle_message(msgs.front().msg), Error);
            CHECK(replica.state() == Replica::State::Error);
            CHECK(replica.current_seq() == 0);
        } else {
            if (mode == "diff") {
                replica.reset();
                sync_handshake(master, replica);
            } else if (mode == "batch") {
                const Message batch[] = {msgs.front().msg};
                replica.handle_messages(batch);
            } else {
                replica.handle_message(msgs.front().msg);
            }
            CHECK(replica.state() == Replica::State::Live);
            CHECK(replica.current_seq() == master.current_seq());
        }
        sqlite3_stmt* stmt = nullptr;
        REQUIRE(sqlite3_prepare_v2(dst.db, "SELECT COUNT(*) FROM t", -1, &stmt, nullptr) == SQLITE_OK);
        REQUIRE(sqlite3_step(stmt) == SQLITE_ROW);
        CHECK(sqlite3_column_int(stmt, 0) == (mode == "temp" ? 0 : 1));
        sqlite3_finalize(stmt);
        int enabled = 0;
        REQUIRE(sqlite3_db_config(dst.db, SQLITE_DBCONFIG_ENABLE_TRIGGER, -1, &enabled) == SQLITE_OK);
        CHECK(enabled == 1);
    }
}
