// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0
#include <algorithm>
#include <cstdio>
#include <doctest.h>
#include <sqlpipe.h>
#include <set>
#include <string>
#include <vector>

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

TEST_CASE("database: exec runs every statement") {
    // 🎯T108: statements after the first semicolon were dropped silently.
    Database db(":memory:", "CREATE TABLE t (id INTEGER PRIMARY KEY, val TEXT)");
    db.exec("INSERT INTO t VALUES (1, 'a'); INSERT INTO t VALUES (2, 'b');\n"
            "-- trailing comment\n");
    auto r = db.query("SELECT count(*) FROM t");
    CHECK(std::get<int64_t>(r.rows[0][0]) == 2);

    // A failing later statement reports; earlier ones stay applied.
    CHECK_THROWS_AS(
        db.exec("INSERT INTO t VALUES (3, 'c'); INSERT INTO nope VALUES (1)"),
        Error);
    r = db.query("SELECT count(*) FROM t");
    CHECK(std::get<int64_t>(r.rows[0][0]) == 3);
}

TEST_CASE("database: reopen with indexes, views, triggers and untracked tables") {
    // 🎯T105: the current side of the migration diff was tables only, so a
    // second open tried to create every index, view and trigger again.
    const char* path = "test_reopen_objects.db";
    std::remove(path);
    const char* ddl =
        "CREATE TABLE u (id INTEGER PRIMARY KEY, email TEXT, n INTEGER);"
        "CREATE TABLE log (msg TEXT);"                       // no primary key
        "CREATE TABLE pair (a INTEGER, b INTEGER, PRIMARY KEY (a, b));"
        "CREATE INDEX ix_u_email ON u(email);"
        "CREATE VIEW v_u AS SELECT id, email FROM u;"
        "CREATE TRIGGER tr_u AFTER INSERT ON u BEGIN "
        "  INSERT INTO log VALUES ('ins'); END;";
    {
        Database first(path, ddl);
        first.exec("INSERT INTO u VALUES (1, 'a@b', 1)");
    }
    for (int i = 0; i < 2; ++i) {
        Database again(path, ddl);
        auto r = again.query("SELECT count(*) FROM v_u");
        CHECK(std::get<int64_t>(r.rows[0][0]) == 1);
        auto objs = again.query(
            "SELECT count(*) FROM sqlite_master WHERE name IN "
            "('ix_u_email','v_u','tr_u','log','pair','_sqlpipe_meta')");
        CHECK(std::get<int64_t>(objs.rows[0][0]) == 6);
    }
    std::remove(path);
}

TEST_CASE("database: dropping an index from the DDL drops it; a table still needs consent") {
    const char* path = "test_drop_derived.db";
    std::remove(path);
    { Database db(path, "CREATE TABLE u (id INTEGER PRIMARY KEY, e TEXT);"
                        "CREATE TABLE gone (id INTEGER PRIMARY KEY);"
                        "CREATE INDEX ix ON u(e);"); }
    { Database db(path, "CREATE TABLE u (id INTEGER PRIMARY KEY, e TEXT);"
                        "CREATE TABLE gone (id INTEGER PRIMARY KEY);");
      auto r = db.query("SELECT count(*) FROM sqlite_master WHERE name='ix'");
      CHECK(std::get<int64_t>(r.rows[0][0]) == 0); }
    CHECK_THROWS_AS(
        Database(path, "CREATE TABLE u (id INTEGER PRIMARY KEY, e TEXT);"), Error);
    std::remove(path);
}

TEST_CASE("database: adding UNIQUE or a column CHECK is not silently skipped") {
    // 🎯T109: the open used to succeed with the table unchanged.
    const char* path = "test_unique_check.db";
    std::remove(path);
    const char* v1 = "CREATE TABLE u (id INTEGER PRIMARY KEY, e TEXT, n INTEGER)";
    { Database db(path, v1); db.exec("INSERT INTO u VALUES (1, 'a', 1)"); }
    for (const char* v2 : {
            "CREATE TABLE u (id INTEGER PRIMARY KEY, e TEXT UNIQUE, n INTEGER)",
            "CREATE TABLE u (id INTEGER PRIMARY KEY, e TEXT, n INTEGER CHECK (n > 0))"}) {
        CAPTURE(v2);
        // Success would depend on the rows already there, so it is refused.
        CHECK_THROWS_WITH_AS(Database(path, v2),
                             doctest::Contains("BREAKING_CHANGE_ERROR"), Error);
        // The refusal changed nothing: the old schema still opens.
        Database db(path, v1);
        auto r = db.query("SELECT e FROM u WHERE id = 1");
        CHECK(std::get<std::string>(r.rows[0][0]) == "a");
    }
    // Dropping a constraint is allowed and takes effect.
    std::remove(path);
    { Database db(path,
        "CREATE TABLE u (id INTEGER PRIMARY KEY, e TEXT UNIQUE, n INTEGER)");
      db.exec("INSERT INTO u VALUES (1, 'a', 1)"); }
    { Database db(path, v1);
      db.exec("INSERT INTO u VALUES (2, 'a', 1)");  // duplicate now accepted
    }
    std::remove(path);
}

TEST_CASE("database: rebuilding a table under an unchanged view") {
    // 🎯T109: the rebuild's rename failed with "error in view va".
    const char* path = "test_rebuild_view.db";
    std::remove(path);
    const char* view = "CREATE VIEW va AS SELECT id, v FROM a;";
    { Database db(path, std::string("CREATE TABLE a (id INTEGER PRIMARY KEY, v INTEGER);") + view);
      db.exec("INSERT INTO a VALUES (1, 7)"); }
    Database db(path, std::string("CREATE TABLE a (id INTEGER PRIMARY KEY, v TEXT);") + view);
    auto r = db.query("SELECT typeof(v) FROM va");
    REQUIRE(r.rows.size() == 1);
    CHECK(std::get<std::string>(r.rows[0][0]) == "text");
    std::remove(path);
}

TEST_CASE("database: a migration that fails partway changes nothing") {
    // 🎯T109: a failed apply left a half-migrated file that every later open
    // refused with DRIFT_ERROR.
    const char* path = "test_failed_migration.db";
    std::remove(path);
    const char* v1 =
        "CREATE TABLE a (id INTEGER PRIMARY KEY, x TEXT);"
        "CREATE TABLE b (id INTEGER PRIMARY KEY, v TEXT) STRICT;";
    { Database db(path, v1); db.exec("INSERT INTO b VALUES (1, 'not a number')"); }
    // a gains a column (applies first), then b's rebuild fails on the copy.
    CHECK_THROWS_WITH_AS(
        Database(path,
            "CREATE TABLE a (id INTEGER PRIMARY KEY, x TEXT, y TEXT);"
            "CREATE TABLE b (id INTEGER PRIMARY KEY, v INTEGER) STRICT;"),
        doctest::Contains("APPLY_ERROR"), Error);
    { Database db(path, v1);  // unchanged schema still opens
      auto r = db.query("SELECT count(*) FROM pragma_table_info('a')");
      CHECK(std::get<int64_t>(r.rows[0][0]) == 2); }
    Database db(path,       // and a migration that can work, works
        "CREATE TABLE a (id INTEGER PRIMARY KEY, x TEXT, y TEXT);"
        "CREATE TABLE b (id INTEGER PRIMARY KEY, v TEXT) STRICT;");
    auto r = db.query("SELECT count(*) FROM pragma_table_info('a')");
    CHECK(std::get<int64_t>(r.rows[0][0]) == 3);
    std::remove(path);
}

TEST_CASE("database: exec, query and subscribe bind parameters") {
    // 🎯T110.
    Database db(":memory:",
        "CREATE TABLE t (id INTEGER PRIMARY KEY, i INTEGER, r REAL, s TEXT, b BLOB)");
    const std::vector<std::uint8_t> blob{0, 1, 255};
    const std::string hostile = "x'); DROP TABLE t; --";
    db.exec("INSERT INTO t VALUES (?, ?, ?, ?, ?)",
            {Value{std::int64_t{1}}, Value{std::int64_t{-7}}, Value{2.5},
             Value{hostile}, Value{blob}});
    db.exec("INSERT INTO t VALUES (?, ?, ?, ?, ?)",
            {Value{std::int64_t{2}}, Value{}, Value{}, Value{std::string{}},
             Value{std::vector<std::uint8_t>{}}});

    auto r = db.query("SELECT i, r, s, b FROM t WHERE s = ?", {Value{hostile}});
    REQUIRE(r.rows.size() == 1);
    CHECK(std::get<std::int64_t>(r.rows[0][0]) == -7);
    CHECK(std::get<double>(r.rows[0][1]) == doctest::Approx(2.5));
    CHECK(std::get<std::string>(r.rows[0][2]) == hostile);
    CHECK(std::get<std::vector<std::uint8_t>>(r.rows[0][3]) == blob);

    // NULL binds as NULL; an empty string and an empty blob stay what they are.
    r = db.query("SELECT typeof(i), typeof(s), typeof(b) FROM t WHERE id = ?",
                 {Value{std::int64_t{2}}});
    CHECK(std::get<std::string>(r.rows[0][0]) == "null");
    CHECK(std::get<std::string>(r.rows[0][1]) == "text");
    CHECK(std::get<std::string>(r.rows[0][2]) == "blob");

    // The wrong number of parameters, or a second statement, is refused.
    CHECK_THROWS_AS(db.exec("INSERT INTO t (id) VALUES (?)", {}), Error);
    CHECK_THROWS_AS(db.query("SELECT 1", {Value{std::int64_t{1}}}), Error);
    CHECK_THROWS_AS(
        db.exec("INSERT INTO t (id) VALUES (?); DELETE FROM t",
                {Value{std::int64_t{9}}}),
        Error);
    CHECK(std::get<std::int64_t>(db.query("SELECT count(*) FROM t").rows[0][0]) == 2);

    // A subscription keeps its bindings across notifications and sees
    // parameterised writes.
    std::vector<std::int64_t> counts;
    auto sub = db.subscribe("SELECT count(*) FROM t WHERE i > ?",
                            {Value{std::int64_t{0}}},
                            [&](const QueryResult& q) {
        counts.push_back(std::get<std::int64_t>(q.rows[0][0]));
    });
    db.exec("INSERT INTO t (id, i) VALUES (?, ?)",
            {Value{std::int64_t{3}}, Value{std::int64_t{5}}});
    db.exec("INSERT INTO t (id, i) VALUES (?, ?)",
            {Value{std::int64_t{4}}, Value{std::int64_t{-5}}});
    db.exec("UPDATE t SET i = ? WHERE id = ?",
            {Value{std::int64_t{6}}, Value{std::int64_t{4}}});
    CHECK(counts == std::vector<std::int64_t>{0, 1, 2});

    // sqldeep syntax goes through with its placeholders in order.
    r = db.query("SELECT {id, s} FROM t WHERE id = ?", {Value{std::int64_t{1}}});
    REQUIRE(r.rows.size() == 1);
}

TEST_CASE("database: a replica made by the Database fires its subscriptions") {
    // 🎯T111: no notify() call anywhere in this test.
    const char* ddl = "CREATE TABLE t (id INTEGER PRIMARY KEY, val TEXT);"
                      "CREATE TABLE other (id INTEGER PRIMARY KEY)";
    Database source(":memory:", ddl);
    Database target(":memory:", ddl);
    Master master(source.handle());

    std::vector<std::set<std::string>> seen_by_app;
    ReplicaConfig rc;
    rc.on_changes = [&](const std::set<std::string>& tables) {
        seen_by_app.push_back(tables);
    };
    Replica replica = target.replica(rc);

    std::vector<std::int64_t> counts;
    int other_calls = 0;
    auto sub = target.subscribe("SELECT count(*) FROM t", [&](const QueryResult& r) {
        counts.push_back(std::get<std::int64_t>(r.rows[0][0]));
    });
    auto other = target.subscribe("SELECT count(*) FROM other",
                                  [&](const QueryResult&) { ++other_calls; });
    REQUIRE(counts == std::vector<std::int64_t>{0});
    REQUIRE(other_calls == 1);

    // A diff brings a row over.
    source.exec("INSERT INTO t VALUES (1, 'one')");
    sync_handshake(master, replica);
    REQUIRE(replica.state() == Replica::State::Live);
    CHECK(counts == std::vector<std::int64_t>{0, 1});

    // So does a live changeset.
    source.exec("INSERT INTO t VALUES (2, 'two')");
    for (const auto& out : master.flush()) replica.handle_message(out.msg);
    CHECK(counts == std::vector<std::int64_t>{0, 1, 2});

    // A subscription on a table replication did not touch is left alone,
    // and the application's own callback still runs.
    CHECK(other_calls == 1);
    REQUIRE(seen_by_app.size() == 2);
    CHECK(seen_by_app[1] == std::set<std::string>{"t"});

    // The manual path still works.
    target.notify();
    CHECK(counts == std::vector<std::int64_t>{0, 1, 2});
}

TEST_CASE("database: a peer made by the Database fires its subscriptions") {
    const char* ddl = "CREATE TABLE mine (id INTEGER PRIMARY KEY, v TEXT);"
                      "CREATE TABLE theirs (id INTEGER PRIMARY KEY, v TEXT)";
    Database client_db(":memory:", ddl);
    Database server_db(":memory:", ddl);
    PeerConfig client_cfg;
    client_cfg.approve_any_ownership = true;  // the tests own both ends
    client_cfg.owned_tables = {"mine"};
    Peer client = client_db.peer(client_cfg);
    PeerConfig server_cfg;
    server_cfg.approve_any_ownership = true;  // the tests own both ends
    server_cfg.role = PeerRole::Server;
    Peer server = server_db.peer(server_cfg);

    std::vector<std::int64_t> counts;
    auto sub = server_db.subscribe("SELECT count(*) FROM mine", [&](const QueryResult& r) {
        counts.push_back(std::get<std::int64_t>(r.rows[0][0]));
    });

    // Exchange until quiet.
    auto pump = [&](std::vector<PeerOutMessage> to_server) {
        while (!to_server.empty()) {
            std::vector<PeerOutMessage> to_client;
            for (const auto& m : to_server) {
                auto r = server.handle_message(m.msg);
                to_client.insert(to_client.end(), r.messages.begin(), r.messages.end());
            }
            to_server.clear();
            for (const auto& m : to_client) {
                auto r = client.handle_message(m.msg);
                to_server.insert(to_server.end(), r.messages.begin(), r.messages.end());
            }
        }
    };
    pump(client.start());
    REQUIRE(server.state() == Peer::State::Live);

    client_db.exec("INSERT INTO mine VALUES (1, 'from the client')");
    pump(client.flush());
    CHECK(counts.back() == 1);
}

TEST_CASE("database: sqldeep joins follow declared foreign keys") {
    // 🎯T122: a declared key says how two tables join, whatever its columns
    // are called. Without it, sqldeep assumes customer.customer_id =
    // orders.customer_id, and neither table has such a column.
    Database db(":memory:",
        "CREATE TABLE customer (id INTEGER PRIMARY KEY, name TEXT);"
        "CREATE TABLE orders (id INTEGER PRIMARY KEY, total INTEGER,"
        "                     buyer INTEGER REFERENCES customer(id));");
    db.exec("INSERT INTO customer VALUES (1, 'ada'), (2, 'bob');"
            "INSERT INTO orders VALUES (10, 5, 1), (11, 7, 1), (12, 9, 2)");

    auto r = db.query(
        "SELECT { name, orders: SELECT { total } FROM customer->orders ORDER BY total } "
        "FROM customer ORDER BY name");
    REQUIRE(r.rows.size() == 2);
    auto text = [](const Value& v) { return value_to_string(v); };
    CHECK(text(r.rows[0][0]) == R"({"name":"ada","orders":[{"total":5},{"total":7}]})");
    CHECK(text(r.rows[1][0]) == R"({"name":"bob","orders":[{"total":9}]})");

    // The naming convention still joins tables with no declared key.
    db.exec("CREATE TABLE team (team_id INTEGER PRIMARY KEY, label TEXT);"
            "CREATE TABLE member (member_id INTEGER PRIMARY KEY, team_id INTEGER, who TEXT);"
            "INSERT INTO team VALUES (1, 'core');"
            "INSERT INTO member VALUES (1, 1, 'cy'), (2, 1, 'di')");
    r = db.query(
        "SELECT { label, members: SELECT { who } FROM team->member ORDER BY who } FROM team");
    REQUIRE(r.rows.size() == 1);
    CHECK(text(r.rows[0][0]) == R"({"label":"core","members":[{"who":"cy"},{"who":"di"}]})");

    // A key added by a later schema change is picked up.
    db.exec("CREATE TABLE note (id INTEGER PRIMARY KEY, body TEXT,"
            "                   about INTEGER REFERENCES customer(id));"
            "INSERT INTO note VALUES (1, 'vip', 1)");
    r = db.query(
        "SELECT { name, notes: SELECT { body } FROM customer->note } "
        "FROM customer WHERE id = 1");
    REQUIRE(r.rows.size() == 1);
    CHECK(text(r.rows[0][0]) == R"({"name":"ada","notes":[{"body":"vip"}]})");
}

TEST_CASE("database and query watch subscriptions can deliver row deltas") {
    // 🎯T114: the mode is reachable through Database::subscribe and
    // QueryWatch::subscribe.
    const char* ddl = "CREATE TABLE t (id INTEGER PRIMARY KEY, val TEXT)";
    Database source(":memory:", ddl);
    Database target(":memory:", ddl);
    Master master(source.handle());
    Replica replica = target.replica();

    SubscribeOptions keyed;
    keyed.deltas = true;
    keyed.key = {"id"};
    std::vector<QueryDelta> seen;
    auto sub = target.subscribe("SELECT id, val FROM t ORDER BY id", keyed,
                                [&](const QueryResult& r) { seen.push_back(*r.delta); });
    QueryWatch watch(target.handle());
    auto watch_sub = watch.subscribe("SELECT id, val FROM t ORDER BY id", keyed);
    watch.notify({});  // initial result

    source.exec("INSERT INTO t VALUES (1, 'one')");
    sync_handshake(master, replica);
    watch.notify({"t"});
    source.exec("UPDATE t SET val = 'ONE' WHERE id = 1");
    HandleResult last;
    for (const auto& out : master.flush()) last = replica.handle_message(out.msg);

    REQUIRE(seen.size() == 3);           // initial (empty), the diff, the update
    CHECK(seen[1].added.size() == 1);
    REQUIRE(seen[2].changed.size() == 1);
    CHECK(std::get<std::string>(seen[2].changed[0].second[1]) == "ONE");

    std::set<std::string> changed;
    for (const auto& ev : last.changes) changed.insert(ev.table);
    auto watched = watch.notify(changed);
    REQUIRE(watched.size() == 1);
    CHECK(watched[0].id == watch_sub);
    REQUIRE(watched[0].delta.has_value());
    CHECK(watched[0].delta->changed.size() == 1);
}

namespace {

// Messages to the master, its replies to the replica, and the replica's
// answers to the master, until nothing is left to send. Every change the
// replica reported on the way is returned.
std::vector<ChangeEvent> drive(Master& master, Replica& replica,
                               std::vector<OutMessage> to_master) {
    std::vector<ChangeEvent> changes;
    for (int round = 0; round < 64 && !to_master.empty(); ++round) {
        std::vector<OutMessage> next;
        for (const auto& m : to_master) {
            for (const auto& reply : master.handle_message(m.msg)) {
                auto hr = replica.handle_message(reply.msg);
                changes.insert(changes.end(), hr.changes.begin(), hr.changes.end());
                next.insert(next.end(), hr.messages.begin(), hr.messages.end());
            }
        }
        to_master = std::move(next);
    }
    return changes;
}

// The handshake, then a round: a schema the replica adopts resets it to
// Init, and the round brings it Live.
std::vector<ChangeEvent> connect(Master& master, Replica& replica) {
    auto changes = drive(master, replica, {replica.hello()});
    auto more = drive(master, replica, replica.converge());
    changes.insert(changes.end(), more.begin(), more.end());
    return changes;
}

std::size_t schema_events(const std::vector<ChangeEvent>& changes, const std::string& table) {
    return static_cast<std::size_t>(std::count_if(
        changes.begin(), changes.end(), [&](const ChangeEvent& ev) {
            return ev.op == OpType::Schema && ev.table == table;
        }));
}

}  // namespace

TEST_CASE("database: a schema the replica adopts is a change, reported once") {
    // Adopting adds a column to t and writes no row, so `SELECT *` over t
    // changes shape with nothing for a row change to say. The result says
    // it instead, and the rule for a raw handle is the documented one:
    // notify when the result's changes are not empty.
    Database source(":memory:", "CREATE TABLE t (id INTEGER PRIMARY KEY, a TEXT, b TEXT)");
    Database target(":memory:", "CREATE TABLE t (id INTEGER PRIMARY KEY, a TEXT)");
    Master master(source.handle());
    ReplicaConfig config;
    config.schema_policy = SchemaPolicy::Adopt;
    Replica replica(target.handle(), config);

    QueryWatch watch(target.handle());
    watch.subscribe("SELECT * FROM t");
    watch.notify({});  // the initial result

    // The documented pattern, literally: notify when changes is not empty.
    std::vector<std::size_t> columns;
    std::vector<ChangeEvent> all;
    auto apply = [&](const Message& msg) {
        auto hr = replica.handle_message(msg);
        all.insert(all.end(), hr.changes.begin(), hr.changes.end());
        if (!hr.changes.empty()) {
            std::set<std::string> tables;
            for (const auto& ev : hr.changes) tables.insert(ev.table);
            for (const auto& r : watch.notify(tables)) columns.push_back(r.columns.size());
        }
        return hr.messages;
    };
    std::vector<OutMessage> to_master{replica.hello()};
    bool converged = false;
    for (int round = 0; round < 64 && !to_master.empty(); ++round) {
        std::vector<OutMessage> next;
        for (const auto& m : to_master) {
            for (const auto& reply : master.handle_message(m.msg)) {
                auto more = apply(reply.msg);
                next.insert(next.end(), more.begin(), more.end());
            }
        }
        to_master = std::move(next);
        if (to_master.empty() && !converged) {
            converged = true;  // adopting reset the replica to Init: a round
            to_master = replica.converge();
        }
    }

    CHECK(replica.state() == Replica::State::Live);
    CHECK(columns == std::vector<std::size_t>{3});  // the new column, told once
    CHECK(schema_events(all, "t") == 1);
    CHECK(all.size() == 1);  // and nothing else: no row was written
    for (const auto& ev : all) {
        CHECK(ev.pk_flags.empty());
        CHECK(ev.old_values.empty());
        CHECK(ev.new_values.empty());
    }
}

TEST_CASE("database: a replica that adopts a schema fires Database subscriptions") {
    Database source(":memory:", "CREATE TABLE t (id INTEGER PRIMARY KEY, a TEXT, b TEXT)");
    Database target(":memory:", "CREATE TABLE t (id INTEGER PRIMARY KEY, a TEXT)");
    Master master(source.handle());
    ReplicaConfig config;
    config.schema_policy = SchemaPolicy::Adopt;
    Replica replica = target.replica(config);

    std::vector<std::size_t> columns;
    auto sub = target.subscribe("SELECT * FROM t",
                                [&](const QueryResult& r) { columns.push_back(r.columns.size()); });
    REQUIRE(columns == std::vector<std::size_t>{2});

    const auto changes = connect(master, replica);
    CHECK(replica.state() == Replica::State::Live);
    CHECK(schema_events(changes, "t") == 1);
    CHECK(columns == std::vector<std::size_t>{2, 3});
}

TEST_CASE("database: a schema the application alters in on_schema_mismatch is reported too") {
    // The same fault by another road: the application, not the library,
    // makes the replica's table match. What it did is as observable.
    Database source(":memory:", "CREATE TABLE t (id INTEGER PRIMARY KEY, a TEXT, b TEXT)");
    Database target(":memory:", "CREATE TABLE t (id INTEGER PRIMARY KEY, a TEXT)");
    Master master(source.handle());
    ReplicaConfig config;
    config.on_schema_mismatch = [&](const SchemaVersion&, const SchemaVersion&,
                                    const std::string&) {
        target.exec("ALTER TABLE t ADD COLUMN b TEXT");
        return true;
    };
    Replica replica = target.replica(config);
    std::vector<std::size_t> columns;
    auto sub = target.subscribe("SELECT * FROM t",
                                [&](const QueryResult& r) { columns.push_back(r.columns.size()); });

    const auto changes = connect(master, replica);
    CHECK(replica.state() == Replica::State::Live);
    CHECK(schema_events(changes, "t") == 1);
    CHECK(columns == std::vector<std::size_t>{2, 3});
}

TEST_CASE("database: a schema the application changed itself is not reported by a round") {
    // The application altered t before the round and the master agrees with
    // it: the round changed nothing, so it reports nothing.
    Database source(":memory:", "CREATE TABLE t (id INTEGER PRIMARY KEY, a TEXT, b TEXT)");
    Database target(":memory:", "CREATE TABLE t (id INTEGER PRIMARY KEY, a TEXT)");
    Master master(source.handle());
    std::size_t told = 0;
    ReplicaConfig config;
    config.on_changes = [&](const std::set<std::string>&) { ++told; };
    Replica replica(target.handle(), config);
    target.exec("ALTER TABLE t ADD COLUMN b TEXT");

    const auto changes = connect(master, replica);
    CHECK(replica.state() == Replica::State::Live);
    CHECK(changes.empty());
    CHECK(told == 0);
}

TEST_CASE("database: a schema the application changed between messages is not a later message's") {
    // Both sides grew a column while the replica was Live. The messages that
    // follow report no schema change: the columns were the application's own
    // doing, not what a message changed.
    const char* before = "CREATE TABLE t (id INTEGER PRIMARY KEY, a TEXT)";
    Database source(":memory:", before);
    Database target(":memory:", before);
    Master master(source.handle());
    Replica replica(target.handle());
    sync_handshake(master, replica);
    REQUIRE(replica.state() == Replica::State::Live);

    source.exec("ALTER TABLE t ADD COLUMN b TEXT");
    target.exec("ALTER TABLE t ADD COLUMN b TEXT");
    source.exec("INSERT INTO t VALUES (1, 'a', 'b')");
    std::vector<ChangeEvent> changes;
    for (const auto& out : master.flush()) {
        auto hr = replica.handle_message(out.msg);
        changes.insert(changes.end(), hr.changes.begin(), hr.changes.end());
    }
    CHECK(schema_events(changes, "t") == 0);
}

TEST_CASE("database: a resync that finds nothing reports nothing") {
    Database source(":memory:", "CREATE TABLE t (id INTEGER PRIMARY KEY, val TEXT)");
    Database target(":memory:", "CREATE TABLE t (id INTEGER PRIMARY KEY, val TEXT)");
    source.exec("INSERT INTO t VALUES (1, 'one'), (2, 'two')");
    Master master(source.handle());
    std::size_t told = 0;
    ReplicaConfig config;
    config.on_changes = [&](const std::set<std::string>&) { ++told; };
    Replica replica = target.replica(config);
    std::size_t fired = 0;
    auto sub = target.subscribe("SELECT * FROM t", [&](const QueryResult&) { ++fired; });
    REQUIRE(fired == 1);  // the initial result

    // The first round brings the rows.
    CHECK(!connect(master, replica).empty());
    CHECK(replica.state() == Replica::State::Live);
    CHECK(told >= 1);
    CHECK(fired == 2);

    // An identical resync, however often: Live every time, nothing said.
    told = 0;
    fired = 0;
    for (int i = 0; i < 3; ++i) {
        CHECK(drive(master, replica, replica.converge()).empty());
        CHECK(replica.state() == Replica::State::Live);
    }
    CHECK(told == 0);
    CHECK(fired == 0);
}

TEST_CASE("database: an on_changes callback that converges the replica terminates") {
    // A callback that responds to a change by converging again must see its
    // own round end: a round that changed nothing calls nothing.
    Database source(":memory:", "CREATE TABLE t (id INTEGER PRIMARY KEY, val TEXT)");
    Database target(":memory:", "CREATE TABLE t (id INTEGER PRIMARY KEY, val TEXT)");
    source.exec("INSERT INTO t VALUES (1, 'one')");
    Master master(source.handle());
    bool reconverge = false;
    std::size_t told = 0;
    ReplicaConfig config;
    config.on_changes = [&](const std::set<std::string>&) {
        ++told;
        reconverge = true;
    };
    Replica replica(target.handle(), config);

    std::size_t rounds = 0;
    drive(master, replica, {replica.hello()});
    for (reconverge = true; reconverge && rounds < 16; ++rounds) {
        reconverge = false;
        drive(master, replica, replica.converge());
    }
    CHECK(rounds < 16);  // it ended: no round fed the next
    CHECK(!reconverge);
    CHECK(rounds <= 2);
    CHECK(told == 1);  // the row, once
}

TEST_CASE("database: a schema change made before on_schema_mismatch throws is still reported") {
    // The callback altered the table and then failed. The step is lost; what
    // it did to the table is not, and the next message's result says it,
    // though a converge(), whose result has no changes, comes between.
    Database source(":memory:", "CREATE TABLE t (id INTEGER PRIMARY KEY, a TEXT, b TEXT)");
    Database target(":memory:", "CREATE TABLE t (id INTEGER PRIMARY KEY, a TEXT)");
    Master master(source.handle());
    ReplicaConfig config;
    config.on_schema_mismatch = [&](const SchemaVersion&, const SchemaVersion&,
                                    const std::string&) -> bool {
        target.exec("ALTER TABLE t ADD COLUMN b TEXT");
        throw std::runtime_error("disk full");
    };
    Replica replica = target.replica(config);
    CHECK_THROWS_WITH(drive(master, replica, replica.converge()), "disk full");
    auto changes = drive(master, replica, replica.converge());
    CHECK(replica.state() == Replica::State::Live);
    CHECK(schema_events(changes, "t") == 1);
    CHECK(schema_events(drive(master, replica, replica.converge()), "t") == 0);
}

TEST_CASE("database: a schema mismatch says what to do") {
    Database source(":memory:", "CREATE TABLE t (id INTEGER PRIMARY KEY, a TEXT, b TEXT)");
    Database target(":memory:", "CREATE TABLE t (id INTEGER PRIMARY KEY, a TEXT)");
    Master master(source.handle());
    Replica replica = target.replica();
    std::string detail;
    for (const auto& m : replica.converge()) {
        for (const auto& reply : master.handle_message(m.msg)) {
            if (auto* e = std::get_if<ErrorMsg>(&reply.msg)) detail = e->detail;
        }
    }
    CHECK(detail.find("schema mismatch: replica=") == 0);
    CHECK(detail.find("the master's schema and converge again") != std::string::npos);
    CHECK(detail.find("Adopt") != std::string::npos);
}
