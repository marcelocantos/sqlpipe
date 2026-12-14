// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0
//
// Faults found in production by Jevons, 2026-12-14, each with the class of
// fault it belongs to. Principles: docs/principles.md.
#include <doctest.h>
#include <sqlpipe.h>

#include <cstdint>
#include <memory>
#include <sqlite3.h>
#include <string>
#include <vector>

using namespace sqlpipe;

namespace {

struct DB {
    sqlite3* db = nullptr;
    DB() { sqlite3_open(":memory:", &db); }
    ~DB() { if (db) sqlite3_close(db); }
    void exec(const std::string& sql) {
        char* err = nullptr;
        if (sqlite3_exec(db, sql.c_str(), nullptr, nullptr, &err) != SQLITE_OK) {
            std::string msg = err ? err : "error";
            sqlite3_free(err);
            throw std::runtime_error(msg + ": " + sql);
        }
    }
    std::int64_t count(const std::string& table, const std::string& where = "1") {
        auto r = query(db, "SELECT count(*) FROM " + table + " WHERE " + where);
        return std::get<std::int64_t>(r.rows[0][0]);
    }
    std::string text(const std::string& sql) {
        auto r = query(db, sql);
        if (r.rows.empty()) return {};
        if (auto* s = std::get_if<std::string>(&r.rows[0][0])) return *s;
        return {};
    }
};

// Hand messages across the wire format until both sides are quiet.
// Returns what the replica's handle_message threw, if it did.
std::string pump(Master& master, Replica& replica, std::vector<OutMessage> to_master) {
    for (int guard = 0; guard < 64 && !to_master.empty(); ++guard) {
        std::vector<OutMessage> to_replica;
        for (auto& out : to_master) {
            auto replies = master.handle_message(deserialize(serialize(out.msg)));
            to_replica.insert(to_replica.end(), replies.begin(), replies.end());
        }
        to_master.clear();
        for (auto& out : to_replica) {
            try {
                auto hr = replica.handle_message(deserialize(serialize(out.msg)));
                to_master.insert(to_master.end(), hr.messages.begin(), hr.messages.end());
            } catch (const Error& e) {
                return e.what();
            }
        }
    }
    REQUIRE(to_master.empty());
    return {};
}

std::string converge(Master& master, Replica& replica) {
    return pump(master, replica, replica.converge());
}

// Deliver a master flush to the replica and answer whatever it says.
std::string deliver_flush(Master& master, Replica& replica) {
    std::vector<OutMessage> to_master;
    for (auto& out : master.flush()) {
        try {
            auto hr = replica.handle_message(deserialize(serialize(out.msg)));
            to_master.insert(to_master.end(), hr.messages.begin(), hr.messages.end());
        } catch (const Error& e) {
            return e.what();
        }
    }
    return pump(master, replica, std::move(to_master));
}

// Refuse to prepare any SELECT on `db` past a budget, so work that grows
// with the span of the keys rather than the number of rows fails the test
// instead of hanging it. (A progress handler would not do: its count
// starts again with every statement, and each empty bucket is a short one.)
struct SelectBudget {
    sqlite3* db;
    long selects = 0;
    long limit;
    SelectBudget(sqlite3* d, long budget) : db(d), limit(budget) {
        sqlite3_set_authorizer(db, [](void* p, int action, const char*, const char*,
                                      const char*, const char*) -> int {
            auto* self = static_cast<SelectBudget*>(p);
            if (action != SQLITE_SELECT) return SQLITE_OK;
            return ++self->selects > self->limit ? SQLITE_DENY : SQLITE_OK;
        }, this);
    }
    ~SelectBudget() { sqlite3_set_authorizer(db, nullptr, nullptr); }
};

} // namespace

// Fault 1. Class: work that grows with the span of the keys rather than
// the number of rows. A row keyed near 2^52 hung the first sync, because
// bucket hashing stepped through every bucket between the smallest and the
// largest rowid. Rule: buckets are enumerated from the rows that exist.
TEST_CASE("field faults: a sparse rowid costs what its rows cost") {
    DB mdb, rdb;
    for (auto* d : {&mdb, &rdb}) d->exec("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)");
    mdb.exec("INSERT INTO t VALUES (1, 'low'), (4503599627370496, 'high'), "
             "(-4503599627370496, 'negative')");
    Master master(mdb.db);
    Replica replica(rdb.db);

    // A few hundred statements on each side: far more than three rows
    // need, and far fewer than 2^42 empty buckets.
    SelectBudget mb(mdb.db, 500), rb(rdb.db, 500);
    CHECK(converge(master, replica).empty());
    CHECK(replica.state() == Replica::State::Live);
    CHECK(rdb.count("t") == 3);

    // And again from a replica that already holds the sparse rows.
    mdb.exec("UPDATE t SET v = 'moved' WHERE id = 4503599627370496");
    CHECK(converge(master, replica).empty());
    CHECK(rdb.text("SELECT v FROM t WHERE id = 4503599627370496") == "moved");
}

// Fault 3. Class: a diff applied in an order whose intermediate states
// break a constraint the final state keeps. Jevons keyed topics by list
// position with UNIQUE(id); retiring one moved every later id to another
// row, the diff inserted before it deleted, and SQLite reported the
// collision as SQLITE_MISUSE ("not an error"). Rule: a diff first removes
// every row it deletes or rewrites, then inserts; a constraint the master's
// rows really break is reported with the table and the key.
TEST_CASE("field faults: a diff that moves a unique value between rows applies") {
    DB mdb, rdb;
    const char* schema = "CREATE TABLE topics (pk INTEGER PRIMARY KEY, id TEXT UNIQUE)";
    mdb.exec(schema);
    rdb.exec(schema);

    SUBCASE("a row retired from the middle") {
        rdb.exec("INSERT INTO topics VALUES (1, 'a'), (2, 'b'), (3, 'c')");
        mdb.exec("INSERT INTO topics VALUES (1, 'a'), (2, 'c')");
    }
    SUBCASE("two rows swap their values") {
        rdb.exec("INSERT INTO topics VALUES (1, 'a'), (2, 'b')");
        mdb.exec("INSERT INTO topics VALUES (1, 'b'), (2, 'a')");
    }
    Master master(mdb.db);
    Replica replica(rdb.db);
    CHECK(converge(master, replica).empty());
    CHECK(replica.state() == Replica::State::Live);
    for (auto* sql : {"SELECT group_concat(pk || id, ',') FROM (SELECT * FROM topics ORDER BY pk)"}) {
        CHECK(rdb.text(sql) == mdb.text(sql));
    }
}

TEST_CASE("field faults: a constraint the master's rows break is reported with its table and key") {
    DB mdb, rdb;
    // A column CHECK is outside the schema fingerprint, so the two sides
    // agree on the schema and disagree on what a row may hold.
    mdb.exec("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)");
    rdb.exec("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT CHECK (v != 'bad'))");
    mdb.exec("INSERT INTO t VALUES (1, 'good'), (5, 'bad')");
    Master master(mdb.db);
    Replica replica(rdb.db);
    auto err = converge(master, replica);
    INFO(err);
    CHECK(err.find("not an error") == std::string::npos);
    CHECK(err.find("'t'") != std::string::npos);
    CHECK(err.find("5") != std::string::npos);
    CHECK(err.find("CHECK constraint failed") != std::string::npos);
    CHECK(replica.state() == Replica::State::Error);
}
