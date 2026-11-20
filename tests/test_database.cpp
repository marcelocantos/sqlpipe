// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0
#include <cstdio>
#include <doctest.h>
#include <sqlpipe.h>
#include <string>

using namespace sqlpipe;

TEST_CASE("database: open and exec") {
    Database db(":memory:", "CREATE TABLE t (id INTEGER PRIMARY KEY, val TEXT)");
    db.exec("INSERT INTO t VALUES (1, 'hello')");
    auto r = db.query("SELECT val FROM t WHERE id = 1");
    REQUIRE(r.rows.size() == 1);
    CHECK(std::get<std::string>(r.rows[0][0]) == "hello");
}

TEST_CASE("database: schema migration creates tables") {
    Database db(":memory:");
    // No tables yet.
    auto r1 = db.query("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='t'");
    CHECK(std::get<int64_t>(r1.rows[0][0]) == 0);

    // Reopen with schema DDL — sqlift should create the table.
    Database db2(":memory:", "CREATE TABLE t (id INTEGER PRIMARY KEY, val TEXT)");
    auto r2 = db2.query("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='t'");
    CHECK(std::get<int64_t>(r2.rows[0][0]) == 1);
}

TEST_CASE("database: reopen with same schema_ddl preserves _sqlpipe_meta") {
    // 🎯T29: second open must not plan DropTable on sqlpipe-owned meta.
    // sqlpipe injects "preserve" by only presenting app tables as current
    // schema to sqlift (get_schema_sql), never by teaching sqlift product names.
    const char* path = "test_meta_preserve.db";
    std::remove(path);
    const char* ddl =
        "CREATE TABLE pose (id INTEGER PRIMARY KEY, x REAL, y REAL)";
    {
        Database first(path, ddl);
        first.exec("INSERT INTO pose VALUES (1, 1.0, 2.0)");
        auto n = first.query(
            "SELECT count(*) FROM sqlite_master WHERE name='_sqlpipe_meta'");
        CHECK(std::get<int64_t>(n.rows[0][0]) == 1);
    }
    // Second open: same app DDL; file already has pose + _sqlpipe_meta +
    // _sqlift_state. Must succeed without DESTRUCTIVE_ERROR.
    Database second(path, ddl);
    auto r = second.query("SELECT x FROM pose WHERE id = 1");
    REQUIRE(r.rows.size() == 1);
    CHECK(std::get<double>(r.rows[0][0]) == doctest::Approx(1.0));
    auto meta = second.query(
        "SELECT count(*) FROM sqlite_master WHERE name='_sqlpipe_meta'");
    CHECK(std::get<int64_t>(meta.rows[0][0]) == 1);
    auto state = second.query(
        "SELECT count(*) FROM sqlite_master WHERE name='_sqlift_state'");
    CHECK(std::get<int64_t>(state.rows[0][0]) >= 0);  // may exist after apply
    std::remove(path);
}

TEST_CASE("database: a later schema change migrates despite _sqlpipe_meta") {
    // sqlift stored its schema hash after the first migration, before
    // _sqlpipe_meta existed. The next schema change must not read that
    // table as drift (orthograph T38: every existing store refused a new
    // column).
    const char* path = "test_meta_then_migrate.db";
    std::remove(path);
    {
        Database first(path, "CREATE TABLE t (id INTEGER PRIMARY KEY, val TEXT)");
        first.exec("INSERT INTO t VALUES (1, 'kept')");
    }
    {
        Database second(path,
            "CREATE TABLE t (id INTEGER PRIMARY KEY, val TEXT, "
            "trashed TEXT NOT NULL DEFAULT '')");
        auto r = second.query("SELECT val, trashed FROM t WHERE id = 1");
        REQUIRE(r.rows.size() == 1);
        CHECK(std::get<std::string>(r.rows[0][0]) == "kept");
    }
    // And again: the hash recorded by that migration covers the meta table.
    Database third(path,
        "CREATE TABLE t (id INTEGER PRIMARY KEY, val TEXT, "
        "trashed TEXT NOT NULL DEFAULT '', note TEXT NOT NULL DEFAULT '')");
    CHECK(std::get<int64_t>(third.query("SELECT count(*) FROM t").rows[0][0]) == 1);
    std::remove(path);
}

TEST_CASE("database: a table created outside sqlift is still drift") {
    const char* path = "test_genuine_drift.db";
    std::remove(path);
    {
        Database first(path, "CREATE TABLE t (id INTEGER PRIMARY KEY, val TEXT)");
        first.exec("CREATE TABLE stray (x INTEGER)");
    }
    try {
        // The new schema declares stray too, so the plan is not destructive
        // and the drift check is what must refuse it.
        Database reopen(path,
            "CREATE TABLE t (id INTEGER PRIMARY KEY, val TEXT, extra TEXT);"
            "CREATE TABLE stray (x INTEGER)");
        FAIL("expected a drift error");
    } catch (const Error& e) {
        CHECK(std::string(e.what()).find("[sqlift:DRIFT_ERROR]") != std::string::npos);
    }
    std::remove(path);
}

TEST_CASE("database: failed destructive migration error is diagnostic") {
    // Database apply allows rebuild but not destructive drops. Opening an
    // existing file DB with a schema that drops a column must throw a message
    // rich enough for on-device crash reports (no offline re-diff).
    const char* path = "test_mig_diag.db";
    std::remove(path);
    {
        Database setup(path,
                       "CREATE TABLE t (id INTEGER PRIMARY KEY, val TEXT, doomed TEXT)");
        setup.exec("INSERT INTO t VALUES (1, 'a', 'x')");
    }
    try {
        Database reopen(path, "CREATE TABLE t (id INTEGER PRIMARY KEY, val TEXT)");
        FAIL("expected destructive migration to throw");
    } catch (const Error& e) {
        std::string msg = e.what();
        CHECK(e.code() == ErrorCode::SqliteError);
        CHECK(msg.find("failed to apply migration") != std::string::npos);
        CHECK(msg.find("[sqlift:DESTRUCTIVE_ERROR]") != std::string::npos);
        CHECK(msg.find("doomed") != std::string::npos);  // column / description
        CHECK(msg.find("SQLIFT_ALLOW_DESTRUCTIVE") != std::string::npos);
        CHECK(msg.find("| plan=") != std::string::npos);
        CHECK(msg.find("\"description\"") != std::string::npos);
    }
    std::remove(path);
}

TEST_CASE("database: subscription fires on change") {
    Database db(":memory:", "CREATE TABLE t (id INTEGER PRIMARY KEY, val TEXT)");
    int fired = 0;
    int64_t last_count = -1;
    auto sub = db.subscribe("SELECT count(*) FROM t", [&](const QueryResult& r) {
        fired++;
        last_count = std::get<int64_t>(r.rows[0][0]);
    });

    // Initial fire.
    CHECK(fired == 1);
    CHECK(last_count == 0);

    db.exec("INSERT INTO t VALUES (1, 'a')");
    CHECK(fired == 2);
    CHECK(last_count == 1);

    db.exec("INSERT INTO t VALUES (2, 'b')");
    CHECK(fired == 3);
    CHECK(last_count == 2);
}

TEST_CASE("database: subscription does not fire when result unchanged") {
    Database db(":memory:", "CREATE TABLE t (id INTEGER PRIMARY KEY, val TEXT)");
    int fired = 0;
    auto sub = db.subscribe("SELECT count(*) FROM t WHERE val = 'x'",
                            [&](const QueryResult&) { fired++; });

    // Initial fire (count=0).
    CHECK(fired == 1);

    // Insert a row that doesn't match the predicate.
    db.exec("INSERT INTO t VALUES (1, 'a')");
    // QueryWatch detects result unchanged (still 0), so no fire.
    CHECK(fired == 1);

    // Insert a matching row.
    db.exec("INSERT INTO t VALUES (2, 'x')");
    CHECK(fired == 2);
}

TEST_CASE("database: subscription auto-unsubscribes on destruction") {
    Database db(":memory:", "CREATE TABLE t (id INTEGER PRIMARY KEY, val TEXT)");
    int fired = 0;
    {
        auto sub = db.subscribe("SELECT count(*) FROM t",
                                [&](const QueryResult&) { fired++; });
        CHECK(fired == 1); // initial
        db.exec("INSERT INTO t VALUES (1, 'a')");
        CHECK(fired == 2);
    }
    // Subscription destroyed — no more callbacks.
    db.exec("INSERT INTO t VALUES (2, 'b')");
    CHECK(fired == 2);
}

TEST_CASE("database: subscription is move-safe") {
    Database db(":memory:", "CREATE TABLE t (id INTEGER PRIMARY KEY, val TEXT)");
    int fired = 0;
    auto sub1 = db.subscribe("SELECT count(*) FROM t",
                             [&](const QueryResult&) { fired++; });
    CHECK(fired == 1);

    auto sub2 = std::move(sub1);
    db.exec("INSERT INTO t VALUES (1, 'a')");
    CHECK(fired == 2); // still fires via sub2
}

TEST_CASE("database: handle() works with Master/Replica") {
    Database master_db(":memory:",
        "CREATE TABLE t (id INTEGER PRIMARY KEY, val TEXT)");
    Database replica_db(":memory:",
        "CREATE TABLE t (id INTEGER PRIMARY KEY, val TEXT)");

    Master master(master_db.handle());
    Replica replica(replica_db.handle());
    sync_handshake(master, replica);

    // Subscribe on replica side.
    int fired = 0;
    int64_t last_count = -1;
    auto sub = replica_db.subscribe("SELECT count(*) FROM t",
        [&](const QueryResult& r) {
            fired++;
            last_count = std::get<int64_t>(r.rows[0][0]);
        });
    CHECK(fired == 1); // initial (count=0)

    // Insert on master side.
    master_db.exec("INSERT INTO t VALUES (1, 'hello')");
    auto msgs = master.flush();

    // Apply on replica side.
    for (auto& om : msgs) {
        replica.handle_message(om.msg);
    }
    // Notify replica_db so subscriptions fire.
    replica_db.notify();

    CHECK(fired == 2);
    CHECK(last_count == 1);
}

TEST_CASE("database: generate_migration static method") {
    auto plan = Database::migration(
        "",
        "CREATE TABLE t (id INTEGER PRIMARY KEY, val TEXT)");
    // sqlift returns a JSON plan for creating the table.
    CHECK(!plan.empty());
}

TEST_CASE("database: query returns correct columns") {
    Database db(":memory:", "CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT)");
    db.exec("INSERT INTO t VALUES (1, 'Alice')");
    auto r = db.query("SELECT id, name FROM t");
    REQUIRE(r.columns.size() == 2);
    CHECK(r.columns[0] == "id");
    CHECK(r.columns[1] == "name");
    REQUIRE(r.rows.size() == 1);
    CHECK(std::get<int64_t>(r.rows[0][0]) == 1);
    CHECK(std::get<std::string>(r.rows[0][1]) == "Alice");
}

// Helper to extract string from a Value that may be TEXT or BLOB.
static std::string value_to_string(const Value& v) {
    if (auto* s = std::get_if<std::string>(&v)) return *s;
    if (auto* b = std::get_if<std::vector<std::uint8_t>>(&v))
        return std::string(b->begin(), b->end());
    FAIL("expected TEXT or BLOB");
    return {};
}

TEST_CASE("database: sqldeep transpilation is automatic") {
    Database db(":memory:",
        "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT, qty INTEGER)");
    db.exec("INSERT INTO items VALUES (1, 'Widget', 10)");
    db.exec("INSERT INTO items VALUES (2, 'Gadget', 25)");

    // sqldeep object syntax: SELECT {col, col} → json_object(...)
    auto r = db.query("SELECT {id, name, qty} FROM items ORDER BY id");
    REQUIRE(r.rows.size() == 2);
    auto val = value_to_string(r.rows[0][0]);
    CHECK(val.find("Widget") != std::string::npos);
}

TEST_CASE("database: explain query plan for a sqldeep object projection") {
    Database db(":memory:",
        "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)");
    db.exec("INSERT INTO items VALUES (1, 'Widget')");

    // Reduced shape of Jevons internal/planusage/projection.sql.
    const std::string projection = R"sql(
        WITH visible_items AS MATERIALIZED (
            SELECT id, name FROM items WHERE id > 0
        )
        SELECT {items: SELECT {item.id, item.name} FROM visible_items AS item}
    )sql";

    auto result = db.query(projection);
    REQUIRE(result.rows.size() == 1);
    CHECK(value_to_string(result.rows[0][0]) ==
          R"({"items":[{"id":1,"name":"Widget"}]})");

    auto plan = db.query("EXPLAIN QUERY PLAN " + projection);
    CHECK(plan.columns ==
          std::vector<std::string>{"id", "parent", "notused", "detail"});
    CHECK_FALSE(plan.rows.empty());

    auto bytecode = db.query("EXPLAIN " + projection);
    REQUIRE(bytecode.columns.size() >= 2);
    CHECK(bytecode.columns[1] == "opcode");
    CHECK_FALSE(bytecode.rows.empty());
}

TEST_CASE("database: sqldeep subscription works") {
    Database db(":memory:",
        "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)");
    int fired = 0;
    std::string last_json;
    auto sub = db.subscribe("SELECT {id, name} FROM items ORDER BY id",
        [&](const QueryResult& r) {
            fired++;
            if (!r.rows.empty()) {
                last_json = value_to_string(r.rows[0][0]);
            }
        });
    CHECK(fired == 1); // initial (empty)

    db.exec("INSERT INTO items VALUES (1, 'Alice')");
    CHECK(fired == 2);
    CHECK(last_json.find("Alice") != std::string::npos);
}

TEST_CASE("database: sqldeep mixed columns with object literal") {
    Database db(":memory:",
        "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT, qty INTEGER)");
    db.exec("INSERT INTO items VALUES (1, 'Widget', 10)");
    db.exec("INSERT INTO items VALUES (2, 'Gadget', 25)");

    // Mix plain columns with sqldeep object literal.
    auto r = db.query("SELECT id, {name, qty} FROM items ORDER BY id");
    REQUIRE(r.rows.size() == 2);
    // First column should be the plain id.
    CHECK(std::get<int64_t>(r.rows[0][0]) == 1);
    // Second column should be a JSON object (TEXT or BLOB).
    auto json = value_to_string(r.rows[0][1]);
    CHECK(json.find("Widget") != std::string::npos);
    CHECK(json.find("10") != std::string::npos);
}

TEST_CASE("database: sqldeep XML literals") {
    Database db(":memory:",
        "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT, qty INTEGER)");
    db.exec("INSERT INTO items VALUES (1, 'Widget', 10)");
    db.exec("INSERT INTO items VALUES (2, 'Gadget', 25)");

    // XML element with dynamic content.
    auto r = db.query("SELECT <li>{name}</li> FROM items WHERE id = 1");
    REQUIRE(r.rows.size() == 1);
    CHECK(value_to_string(r.rows[0][0]) == "<li>Widget</li>");

    // XML with attributes.
    auto r2 = db.query("SELECT <span class=\"price\">{qty}</span> FROM items WHERE id = 2");
    REQUIRE(r2.rows.size() == 1);
    CHECK(value_to_string(r2.rows[0][0]) == "<span class=\"price\">25</span>");

    // Escaping: name with special chars.
    db.exec("INSERT INTO items VALUES (3, '<b>Bold</b>', 5)");
    auto r3 = db.query("SELECT <td>{name}</td> FROM items WHERE id = 3");
    REQUIRE(r3.rows.size() == 1);
    CHECK(value_to_string(r3.rows[0][0]).find("&lt;b&gt;") != std::string::npos);
}
