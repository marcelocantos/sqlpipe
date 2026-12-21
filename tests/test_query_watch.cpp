// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0
#include <doctest.h>
#include <sqlpipe.h>

#include <sqlite3.h>

#include <set>
#include <variant>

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

TEST_CASE("QueryWatch standalone — subscribe returns subscription id") {
    DB d;
    d.exec("CREATE TABLE items(id INTEGER PRIMARY KEY, name TEXT)");
    d.exec("INSERT INTO items VALUES(1, 'alpha')");
    d.exec("INSERT INTO items VALUES(2, 'beta')");

    QueryWatch w(d.db);
    auto sub_id = w.subscribe("SELECT name FROM items ORDER BY id");

    // Initial result arrives on next notify().
    CHECK(sub_id != 0);
    auto results = w.notify({"items"});
    REQUIRE(results.size() == 1);
    CHECK(results[0].columns == std::vector<std::string>{"name"});
    REQUIRE(results[0].rows.size() == 2);
    CHECK(std::get<std::string>(results[0].rows[0][0]) == "alpha");
    CHECK(std::get<std::string>(results[0].rows[1][0]) == "beta");
}

TEST_CASE("QueryWatch standalone — notify detects changes") {
    DB d;
    d.exec("CREATE TABLE items(id INTEGER PRIMARY KEY, name TEXT)");
    d.exec("INSERT INTO items VALUES(1, 'alpha')");

    QueryWatch w(d.db);
    w.subscribe("SELECT name FROM items ORDER BY id");

    // First notify delivers the initial result.
    auto initial = w.notify({"items"});
    REQUIRE(initial.size() == 1);
    CHECK(std::get<std::string>(initial[0].rows[0][0]) == "alpha");

    // No change yet — notify again returns nothing.
    auto unchanged = w.notify({"items"});
    CHECK(unchanged.empty());

    // Insert a row — notify should detect the change.
    d.exec("INSERT INTO items VALUES(2, 'beta')");
    auto changed = w.notify({"items"});
    REQUIRE(changed.size() == 1);
    REQUIRE(changed[0].rows.size() == 2);
    CHECK(std::get<std::string>(changed[0].rows[1][0]) == "beta");
}

TEST_CASE("QueryWatch standalone — unrelated table does not fire") {
    DB d;
    d.exec("CREATE TABLE items(id INTEGER PRIMARY KEY, name TEXT)");
    d.exec("CREATE TABLE other(id INTEGER PRIMARY KEY, val INT)");
    d.exec("INSERT INTO items VALUES(1, 'alpha')");

    QueryWatch w(d.db);
    w.subscribe("SELECT name FROM items ORDER BY id");

    // Drain the initial result delivery.
    w.notify({"items"});

    // Now an unrelated table change should not fire the items subscription.
    d.exec("INSERT INTO other VALUES(1, 42)");
    auto result = w.notify({"other"});
    CHECK(result.empty());
}

TEST_CASE("QueryWatch standalone — unsubscribe stops notifications") {
    DB d;
    d.exec("CREATE TABLE items(id INTEGER PRIMARY KEY, name TEXT)");
    d.exec("INSERT INTO items VALUES(1, 'alpha')");

    QueryWatch w(d.db);
    auto sub_id = w.subscribe("SELECT name FROM items ORDER BY id");
    w.unsubscribe(sub_id);

    d.exec("INSERT INTO items VALUES(2, 'beta')");
    auto changed = w.notify({"items"});
    CHECK(changed.empty());
    CHECK(w.empty());
}

TEST_CASE("QueryWatch standalone — multiple subscriptions on same table") {
    DB d;
    d.exec("CREATE TABLE items(id INTEGER PRIMARY KEY, name TEXT, active INT)");
    d.exec("INSERT INTO items VALUES(1, 'alpha', 1)");
    d.exec("INSERT INTO items VALUES(2, 'beta', 0)");

    QueryWatch w(d.db);
    w.subscribe("SELECT name FROM items ORDER BY id");
    w.subscribe("SELECT name FROM items WHERE active = 1");

    // Drain initial results for both subscriptions.
    w.notify({"items"});

    // Change that affects both queries.
    d.exec("UPDATE items SET active = 1 WHERE id = 2");
    auto changed = w.notify({"items"});
    // The first query's result (all rows) hasn't changed, only the second.
    REQUIRE(changed.size() == 1);
    REQUIRE(changed[0].rows.size() == 2);  // now both active
}

TEST_CASE("QueryWatch standalone — JOIN across tables") {
    DB d;
    d.exec("CREATE TABLE orders(id INTEGER PRIMARY KEY, item_id INT)");
    d.exec("CREATE TABLE items(id INTEGER PRIMARY KEY, name TEXT)");
    d.exec("INSERT INTO items VALUES(1, 'widget')");
    d.exec("INSERT INTO orders VALUES(1, 1)");

    QueryWatch w(d.db);
    w.subscribe(
        "SELECT o.id, i.name FROM orders o "
        "JOIN items i ON o.item_id = i.id ORDER BY o.id");

    // Change to items should fire the subscription.
    d.exec("UPDATE items SET name = 'gadget' WHERE id = 1");
    auto changed = w.notify({"items"});
    REQUIRE(changed.size() == 1);
    CHECK(std::get<std::string>(changed[0].rows[0][1]) == "gadget");

    // Change to orders should also fire.
    d.exec("INSERT INTO orders VALUES(2, 1)");
    changed = w.notify({"orders"});
    REQUIRE(changed.size() == 1);
    CHECK(changed[0].rows.size() == 2);
}

TEST_CASE("QueryWatch standalone — empty() reflects state") {
    DB d;
    d.exec("CREATE TABLE items(id INTEGER PRIMARY KEY, name TEXT)");

    QueryWatch w(d.db);
    CHECK(w.empty());

    auto sub_id = w.subscribe("SELECT * FROM items");
    CHECK_FALSE(w.empty());

    w.unsubscribe(sub_id);
    CHECK(w.empty());
}

TEST_CASE("query watch: row deltas by key") {
    // 🎯T114.
    sqlite3* db = nullptr;
    sqlite3_open(":memory:", &db);
    auto exec = [&](const char* sql) {
        REQUIRE(sqlite3_exec(db, sql, nullptr, nullptr, nullptr) == SQLITE_OK);
    };
    exec("CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT, score INTEGER)");
    exec("INSERT INTO t VALUES (1, 'a', 10), (2, 'b', 3)");

    using Row = std::vector<Value>;
    auto row = [](std::int64_t id, const char* name, std::int64_t score) {
        return Row{Value{id}, Value{std::string(name)}, Value{score}};
    };

    QueryWatch watch(db);
    SubscribeOptions keyed;
    keyed.deltas = true;
    keyed.key = {"id"};
    keyed.params = {Value{std::int64_t{5}}};
    auto id = watch.subscribe(
        "SELECT id, name, score FROM t WHERE score >= ? ORDER BY id", keyed);

    // First delivery: everything is added, and the full result is there too.
    auto first = watch.notify({"t"});
    REQUIRE(first.size() == 1);
    CHECK(first[0].id == id);
    CHECK(first[0].rows == std::vector<Row>{row(1, "a", 10)});
    REQUIRE(first[0].delta.has_value());
    CHECK(first[0].delta->added == std::vector<Row>{row(1, "a", 10)});
    CHECK(first[0].delta->removed.empty());
    CHECK(first[0].delta->changed.empty());

    // Insert a matching row; update one in place; move one into the filter.
    exec("INSERT INTO t VALUES (3, 'c', 7);"
         "UPDATE t SET name = 'A' WHERE id = 1;"
         "UPDATE t SET score = 6 WHERE id = 2");
    auto second = watch.notify({"t"});
    REQUIRE(second.size() == 1);
    REQUIRE(second[0].delta.has_value());
    CHECK(second[0].delta->added == std::vector<Row>{row(2, "b", 6), row(3, "c", 7)});
    CHECK(second[0].delta->removed.empty());
    REQUIRE(second[0].delta->changed.size() == 1);
    CHECK(second[0].delta->changed[0].first == row(1, "a", 10));
    CHECK(second[0].delta->changed[0].second == row(1, "A", 10));
    CHECK(second[0].rows.size() == 3);

    // Delete one; move one out of the filter.
    exec("DELETE FROM t WHERE id = 3; UPDATE t SET score = 1 WHERE id = 2");
    auto third = watch.notify({"t"});
    REQUIRE(third.size() == 1);
    CHECK(third[0].delta->added.empty());
    CHECK(third[0].delta->changed.empty());
    CHECK(third[0].delta->removed == std::vector<Row>{row(2, "b", 6), row(3, "c", 7)});

    // A write that leaves the result as it was delivers nothing.
    exec("UPDATE t SET score = 2 WHERE id = 2");
    CHECK(watch.notify({"t"}).empty());

    // Without a key a row's identity is the whole row: an update is a
    // removal and an addition.
    SubscribeOptions whole;
    whole.deltas = true;
    auto whole_id = watch.subscribe("SELECT id, name FROM t ORDER BY id", whole);
    for (const auto& r : watch.notify({"t"})) {
        if (r.id == whole_id) CHECK(r.delta->added.size() == 2);
    }
    exec("UPDATE t SET name = 'B' WHERE id = 2");
    for (const auto& r : watch.notify({"t"})) {
        if (r.id != whole_id) continue;
        CHECK(r.delta->changed.empty());
        CHECK(r.delta->removed == std::vector<Row>{{Value{std::int64_t{2}}, Value{std::string("b")}}});
        CHECK(r.delta->added == std::vector<Row>{{Value{std::int64_t{2}}, Value{std::string("B")}}});
    }

    // A subscription that did not ask for deltas gets none.
    auto plain = watch.subscribe("SELECT count(*) FROM t");
    for (const auto& r : watch.notify({"t"})) {
        if (r.id == plain) CHECK_FALSE(r.delta.has_value());
    }

    // A key that is not a result column is refused, and leaves nothing behind.
    SubscribeOptions bad;
    bad.deltas = true;
    bad.key = {"nope"};
    auto before = watch.subscription_count();
    CHECK_THROWS_AS(watch.subscribe("SELECT id FROM t", bad), Error);
    CHECK(watch.subscription_count() == before);
    sqlite3_close(db);
}

// 🎯T127. A changeset row that fails a comparison the query makes is
// skipped without re-running the query. That is only sound when failing
// the comparison means the row cannot matter, which these shapes break.
TEST_CASE("query watch: a row that fails a comparison can still change the result") {
    DB m, r;
    const char* schema =
        "CREATE TABLE customers (id INTEGER PRIMARY KEY, name TEXT, region TEXT);"
        "CREATE TABLE orders (id INTEGER PRIMARY KEY, customer_id INTEGER, total REAL);";
    m.exec(schema);
    r.exec(schema);
    m.exec("INSERT INTO customers VALUES (1, 'Ada', 'EU'), (2, 'Grace', 'US'), (3, 'Linus', 'EU')");
    Master master(m.db);
    Replica replica(r.db);
    sync_handshake(master, replica);

    struct Case {
        const char* what;
        const char* sql;
        const char* write;
    };
    for (const Case& c : {
            Case{"an anti-join: the inserted order fails `o.id IS NULL`",
                 "SELECT c.name FROM customers c LEFT JOIN orders o "
                 "ON o.customer_id = c.id WHERE o.id IS NULL ORDER BY c.id",
                 "INSERT INTO orders VALUES (NULL, 1, 9.0)"},
            Case{"a subquery reads the table again without the comparison",
                 "SELECT name FROM customers WHERE region = 'EU' AND "
                 "(SELECT count(*) FROM customers) > 3 ORDER BY id",
                 "INSERT INTO customers VALUES (NULL, 'Ken', 'APAC')"},
            Case{"a self-join: the other side is not restricted",
                 "SELECT b.name FROM customers a JOIN customers b "
                 "ON a.region = b.region WHERE a.id = 1 ORDER BY b.id",
                 "UPDATE customers SET region = 'US' WHERE id = 3"}}) {
        std::string what = c.what;
        CAPTURE(what);
        QueryWatch watch(r.db);
        auto id = watch.subscribe(c.sql);
        watch.notify({});  // the initial result
        // Apply what the master flushed, then notify the watch with the
        // changeset, as the replica's own notification did.
        auto apply = [&] {
            std::vector<QueryResult> out;
            for (auto& om : master.flush()) {
                auto hr = replica.handle_message(om.msg);
                std::set<std::string> tables;
                for (const auto& ev : hr.changes) tables.insert(ev.table);
                const auto* cs = std::get_if<ChangesetMsg>(&om.msg);
                auto results = cs ? watch.notify(tables, cs->data)
                                  : watch.notify(tables);
                out.insert(out.end(), results.begin(), results.end());
            }
            return out;
        };
        m.exec("UPDATE customers SET name = name WHERE id = 2");
        m.exec("INSERT INTO orders VALUES (NULL, NULL, 0.0)");
        apply();
        auto before = query(r.db, c.sql).rows;

        m.exec(c.write);
        std::vector<QueryResult> fired;
        for (auto& s : apply()) {
            if (s.id == id) fired.push_back(s);
        }
        auto after = query(r.db, c.sql).rows;
        REQUIRE(after != before);  // the write did change the answer
        CHECK(fired.size() == 1);
        if (fired.size() == 1) CHECK(fired[0].rows == after);
    }
}
