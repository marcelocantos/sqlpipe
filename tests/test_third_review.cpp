// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0
//
// The third confirming review (Astra, at e9b20ea, 2026-12-14): each
// finding from the reviewer's own reproduction. The class most of them
// share, its rule and the differential oracle that holds the rule are in
// tests/test_sqlite_semantics.cpp. Principles: docs/principles.md.
#include <doctest.h>
#include <sqlpipe.h>

#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <new>
#include <set>
#include <sqlite3.h>
#include <string>
#include <vector>

using namespace sqlpipe;

// Finding 5's seam: every C++ allocation in this binary from the armed
// one onward fails, as when memory has run out. Disarmed, it is malloc.
namespace {
std::atomic<long> allocations_left{-1};
struct OutOfMemory {
    explicit OutOfMemory(long after) { allocations_left.store(after); }
    ~OutOfMemory() { allocations_left.store(-1); }
};
} // namespace

bool fail_subscription_test_allocation() noexcept;

void* operator new(std::size_t size) {
    if (fail_subscription_test_allocation()) throw std::bad_alloc();
    long left = allocations_left.load();
    if (left == 0) throw std::bad_alloc();
    if (left > 0) allocations_left.store(left - 1);
    if (void* p = std::malloc(size ? size : 1)) return p;
    throw std::bad_alloc();
}
// The whole unaligned family, so that what one of them allocates another
// of them frees (a sanitizer checks the pairing).
void* operator new[](std::size_t size) { return operator new(size); }
void* operator new(std::size_t size, const std::nothrow_t&) noexcept {
    try { return operator new(size); } catch (...) { return nullptr; }
}
void* operator new[](std::size_t size, const std::nothrow_t&) noexcept {
    try { return operator new(size); } catch (...) { return nullptr; }
}
void operator delete(void* p) noexcept { std::free(p); }
void operator delete[](void* p) noexcept { std::free(p); }
void operator delete(void* p, std::size_t) noexcept { std::free(p); }
void operator delete[](void* p, std::size_t) noexcept { std::free(p); }
void operator delete(void* p, const std::nothrow_t&) noexcept { std::free(p); }
void operator delete[](void* p, const std::nothrow_t&) noexcept { std::free(p); }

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
    std::int64_t count(const std::string& sql) {
        return static_cast<std::int64_t>(query(db, sql).rows.size());
    }
};

Message wire(const Message& m) { return deserialize(serialize(m)); }

// The subscriptions' results after a replica applies a message, as the
// replica once told them: a QueryWatch on its database is notified of the
// tables the message changed, with the changeset's rows when the message
// is a plain changeset.
std::vector<QueryResult> apply_and_notify(Replica& replica, QueryWatch& watch, const Message& msg,
                                          std::vector<OutMessage>* replies = nullptr) {
    auto hr = replica.handle_message(msg);
    if (replies) *replies = std::move(hr.messages);
    std::set<std::string> tables;
    for (const auto& ev : hr.changes) {
        if (!ev.table.empty()) tables.insert(ev.table);
    }
    if (tables.empty()) return {};
    const auto* cs = std::get_if<ChangesetMsg>(&msg);
    return cs && !cs->scoped ? watch.notify(tables, cs->data) : watch.notify(tables);
}

// A master and a replica with one schema, Live, and the subscriptions'
// results as a subscriber sees them.
struct Subscribed {
    DB mdb, rdb;
    Master master;
    Replica replica;
    QueryWatch watch;
    explicit Subscribed(const std::string& schema)
        : master((mdb.exec(schema), mdb.db)), replica((rdb.exec(schema), rdb.db)), watch(rdb.db) {
        std::vector<OutMessage> to_master = replica.converge();
        while (!to_master.empty()) {
            std::vector<OutMessage> next;
            for (auto& out : to_master) {
                for (auto& reply : master.handle_message(wire(out.msg))) {
                    auto hr = replica.handle_message(wire(reply.msg));
                    next.insert(next.end(), hr.messages.begin(), hr.messages.end());
                }
            }
            to_master = std::move(next);
        }
        REQUIRE(replica.state() == Replica::State::Live);
    }
    std::vector<QueryResult> write(const std::string& statement) {
        mdb.exec(statement);
        std::vector<QueryResult> told;
        for (auto& out : master.flush()) {
            auto results = apply_and_notify(replica, watch, wire(out.msg));
            told.insert(told.end(), results.begin(), results.end());
        }
        return told;
    }
};

} // namespace

// Finding 1, first half. `name` compares without regard to case, and the
// predicate VM compared bytes: the insert of BOB, which the query returns,
// was not told, nor its change to ROB, which the query no longer returns.
TEST_CASE("third review: a subscription on a NOCASE column is told what SQLite matches") {
    for (const char* sql : {"SELECT id FROM users WHERE name = 'bob'",
                            "SELECT ID FROM users WHERE Name='bob'",
                            "SELECT id FROM users WHERE name IN ('bob', 'al')",
                            "SELECT id FROM users WHERE name >= 'bob' AND name <= 'bob'"}) {
        CAPTURE(sql);
        Subscribed s("CREATE TABLE Users (id INTEGER PRIMARY KEY, name TEXT COLLATE NOCASE)");
        s.watch.subscribe(sql);
        REQUIRE(s.write("INSERT INTO Users (id, name) VALUES (9, 'other')").size() == 1);

        auto told = s.write("INSERT INTO Users (id, name) VALUES (1, 'BOB')");
        REQUIRE(told.size() == 1);  // e9b20ea: not told
        CHECK(told[0].rows.size() == 1);
        told = s.write("UPDATE Users SET name = 'ROB' WHERE id = 1");
        REQUIRE(told.size() == 1);  // e9b20ea: not told
        CHECK(told[0].rows.empty());
    }
}

// The same class by affinity: beside a numeric column SQLite reads '1' as
// the number, and beside a text column it reads 1 as the text.
TEST_CASE("third review: a subscription compares a literal as the column's affinity does") {
    struct Case { const char* schema; const char* sql; const char* insert; };
    for (const Case& c : {
             Case{"CREATE TABLE t (id INTEGER PRIMARY KEY, n INTEGER)",
                  "SELECT id FROM t WHERE n = '1'", "INSERT INTO t VALUES (1, 1)"},
             Case{"CREATE TABLE t (id INTEGER PRIMARY KEY, n TEXT)",
                  "SELECT id FROM t WHERE n = 1", "INSERT INTO t VALUES (1, '1')"},
             Case{"CREATE TABLE t (id INTEGER PRIMARY KEY, n REAL)",
                  "SELECT id FROM t WHERE n = 1", "INSERT INTO t VALUES (1, 1.0)"},
             Case{"CREATE TABLE t (id INTEGER PRIMARY KEY, n)",
                  "SELECT id FROM t WHERE n IN (1, 2)", "INSERT INTO t VALUES (1, 1.0)"},
             Case{"CREATE TABLE t (id INTEGER PRIMARY KEY, n)",
                  "SELECT id FROM t WHERE n IS NOT 5", "INSERT INTO t VALUES (1, NULL)"},
         }) {
        CAPTURE(c.sql);
        Subscribed s(c.schema);
        s.watch.subscribe(c.sql);
        REQUIRE(s.write("INSERT INTO t VALUES (9, 'zz')").size() == 1);
        auto told = s.write(c.insert);
        REQUIRE(told.size() == 1);
        CHECK(told[0].rows.size() == query(s.rdb.db, c.sql).rows.size());
    }
}

// Finding 1, second half. The query reads a generated column, and so
// every column it is computed from; the dependency analysis recorded
// neither.
TEST_CASE("third review: a subscription that reads a generated column is told when its inputs change") {
    for (const char* kind : {"VIRTUAL", "STORED"}) {
        CAPTURE(kind);
        Subscribed s(std::string("CREATE TABLE Users (id INTEGER PRIMARY KEY, name TEXT, "
                                 "upper_name TEXT GENERATED ALWAYS AS (upper(name)) ") +
                     kind + ")");
        const char* sql = "SELECT id, upper_name FROM users";
        s.watch.subscribe(sql);
        REQUIRE(s.write("INSERT INTO Users (id, name) VALUES (1, 'BOB')").size() == 1);
        auto told = s.write("UPDATE Users SET name = 'ROB' WHERE id = 1");
        REQUIRE(told.size() == 1);  // e9b20ea: not told
        CHECK(std::get<std::string>(told[0].rows.at(0).at(1)) == "ROB");
    }
}

// A changeset's columns are not the table's when a generated column sits
// among them, and a comparison on two columns read the row back by `*`.
TEST_CASE("third review: a two-column comparison reads the columns a changeset carries") {
    Subscribed s("CREATE TABLE t (id INTEGER PRIMARY KEY, a TEXT, "
                 "g TEXT GENERATED ALWAYS AS (a || '!') STORED, b TEXT)");
    const char* sql = "SELECT id FROM t WHERE a = 'x' AND b = 'y'";
    s.watch.subscribe(sql);
    REQUIRE(s.write("INSERT INTO t (id, a, b) VALUES (1, 'x', 'n')").size() == 1);
    auto told = s.write("UPDATE t SET b = 'y' WHERE id = 1");
    REQUIRE(told.size() == 1);
    CHECK(told[0].rows.size() == 1);
}

// Finding 2. Users.name joins without regard to case and Regions.label
// with it, so `a.name = 'bob'` beside `a.name = b.label` says nothing of
// `b.label = 'bob'`: SQLite joins BOB to BOB and returns the row.
TEST_CASE("third review: a comparison is not carried across a join that compares differently") {
    for (const char* sql : {
             "SELECT b.id FROM users a JOIN regions b ON a.NAME = b.LABEL WHERE A.name = 'bob'",
             "SELECT b.id FROM Users a JOIN Regions b ON a.name = b.label WHERE a.name = 'bob'",
             "SELECT b.id FROM Users a, Regions b WHERE a.name = b.label AND a.name = 'bob'"}) {
        CAPTURE(sql);
        DB mdb, rdb;
        for (DB* db : {&mdb, &rdb}) {
            db->exec("CREATE TABLE Users (id INTEGER PRIMARY KEY, name TEXT COLLATE NOCASE);"
                     "CREATE TABLE Regions (id INTEGER PRIMARY KEY, label TEXT)");
        }
        mdb.exec("INSERT INTO Users VALUES (1, 'BOB'); INSERT INTO Regions VALUES (1, 'BOB')");
        REQUIRE(mdb.count(sql) == 1);

        auto scope = scope_of_query(mdb.db, sql);
        for (const auto& t : scope.tables) {
            if (t.table != "Regions") continue;
            for (const auto& clause : t.any_of) CHECK(clause.terms.empty());  // e9b20ea: label = 'bob'
        }
        Master master(mdb.db);
        MasterView view(master);
        Replica replica(rdb.db);
        replica.set_scope(scope);
        std::vector<OutMessage> to_master = replica.converge();
        while (!to_master.empty()) {
            std::vector<OutMessage> next;
            for (auto& out : to_master) {
                for (auto& reply : view.handle_message(wire(out.msg))) {
                    auto hr = replica.handle_message(wire(reply.msg));
                    next.insert(next.end(), hr.messages.begin(), hr.messages.end());
                }
            }
            to_master = std::move(next);
        }
        REQUIRE(replica.state() == Replica::State::Live);
        CHECK(rdb.count(sql) == 1);  // e9b20ea: 0
    }

    // Where both sides compare alike the comparison is still carried.
    DB db;
    db.exec("CREATE TABLE Users (id INTEGER PRIMARY KEY, name TEXT);"
            "CREATE TABLE Regions (id INTEGER PRIMARY KEY, label TEXT)");
    auto scope = scope_of_query(
        db.db, "SELECT b.id FROM Users a JOIN Regions b ON a.name = b.label WHERE a.name = 'bob'");
    bool carried = false;
    for (const auto& t : scope.tables) {
        if (t.table == "Regions" && !t.any_of.empty() && !t.any_of[0].terms.empty()) carried = true;
    }
    CHECK(carried);
}

// Finding 7. `_` is any character to LIKE, so 'sqlite_%' took "SQLite
// Users" for one of SQLite's tables, and '_sqlpipe_%' took xsqlpipeData:
// each replicated no rows, and the replica was Live.
TEST_CASE("third review: a table that only looks reserved replicates") {
    const char* names[] = {"SQLite Users", "xsqlpipeData", "xsqliftData", "sqliteXrows"};
    const char* schema =
        "CREATE TABLE \"SQLite Users\" (id INTEGER PRIMARY KEY, v TEXT);"
        "CREATE TABLE \"xsqlpipeData\" (id INTEGER PRIMARY KEY, v TEXT);"
        "CREATE TABLE \"xsqliftData\" (id INTEGER PRIMARY KEY, v TEXT);"
        "CREATE TABLE \"sqliteXrows\" (id INTEGER PRIMARY KEY, v TEXT);";
    Subscribed s(schema);
    s.watch.subscribe("SELECT id FROM \"sqlite users\" WHERE v = 'a'");
    for (const char* name : names) {
        s.write("INSERT INTO \"" + std::string(name) + "\" VALUES (1, 'a')");
    }
    for (const char* name : names) {
        CAPTURE(name);
        CHECK(s.rdb.count("SELECT id FROM \"" + std::string(name) + "\"") == 1);  // e9b20ea: 0
    }
    auto told = s.write("UPDATE \"SQLite Users\" SET v = 'b' WHERE id = 1");
    REQUIRE(told.size() == 1);
    CHECK(told[0].rows.empty());

    // By a diff as well as by changesets, and under a filter that names them.
    DB rdb;
    rdb.exec(schema);
    ReplicaConfig rc;
    rc.table_filter = std::set<std::string>{"SQLite Users", "xsqlpipeData", "xsqliftData"};
    MasterConfig mc;
    mc.table_filter = rc.table_filter;
    DB mdb;
    mdb.exec(schema);
    mdb.exec("INSERT INTO \"SQLite Users\" VALUES (1, 'a');"
             "INSERT INTO \"xsqlpipeData\" VALUES (1, 'a');"
             "INSERT INTO \"xsqliftData\" VALUES (1, 'a')");
    Master master(mdb.db, mc);
    Replica replica(rdb.db, rc);
    std::vector<OutMessage> to_master = replica.converge();
    while (!to_master.empty()) {
        std::vector<OutMessage> next;
        for (auto& out : to_master) {
            for (auto& reply : master.handle_message(wire(out.msg))) {
                auto hr = replica.handle_message(wire(reply.msg));
                next.insert(next.end(), hr.messages.begin(), hr.messages.end());
            }
        }
        to_master = std::move(next);
    }
    REQUIRE(replica.state() == Replica::State::Live);
    for (const char* name : {"SQLite Users", "xsqlpipeData", "xsqliftData"}) {
        CAPTURE(name);
        CHECK(rdb.count("SELECT id FROM \"" + std::string(name) + "\"") == 1);  // e9b20ea: 0
    }
}

// The tables that are reserved still are, in any case SQLite takes for
// the same name.
TEST_CASE("third review: sqlpipe's own tables stay out of replication") {
    DB mdb;
    mdb.exec("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT);"
             "CREATE TABLE _SQLPIPE_notes (id INTEGER PRIMARY KEY, v TEXT);"
             "CREATE TABLE _sqlift_extra (id INTEGER PRIMARY KEY, v TEXT)");
    Master master(mdb.db);
    mdb.exec("INSERT INTO _SQLPIPE_notes VALUES (1, 'a'); INSERT INTO _sqlift_extra VALUES (1, 'a')");
    CHECK(master.flush().empty());
    mdb.exec("INSERT INTO t VALUES (1, 'a')");
    CHECK(master.flush().size() == 1);
}

// A scoped replica's share carries rows as they now stand and names the
// ones that left; it is not a record of what changed. Here one write moves
// row 1 out of the scope and touches row 2, which the subscription does
// not return: the share's rows say nothing of row 1, so a subscription
// narrowed by them is not told that its result lost a row.
TEST_CASE("third review: a scoped replica's subscription is told when a row leaves the scope") {
    const char* schema = "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT, w TEXT, u TEXT)";
    const char* sql = "SELECT id FROM t WHERE v = 'a'";
    DB mdb, rdb;
    mdb.exec(schema);
    rdb.exec(schema);
    mdb.exec("INSERT INTO t VALUES (1, 'a', 'x', ''), (2, 'b', 'x', ''), (3, 'a', 'x', '')");
    Master master(mdb.db);
    MasterView view(master);
    Replica replica(rdb.db);
    replica.set_scope(scope_of_query(mdb.db, "SELECT id FROM t WHERE w = 'x'"));
    QueryWatch watch(rdb.db);
    watch.subscribe(sql);
    std::vector<QueryResult> told;
    auto deliver = [&](std::vector<OutMessage> to_replica) {
        while (!to_replica.empty()) {
            std::vector<OutMessage> next;
            for (auto& out : to_replica) {
                std::vector<OutMessage> backs;
                auto results = apply_and_notify(replica, watch, wire(out.msg), &backs);
                told.insert(told.end(), results.begin(), results.end());
                for (auto& back : backs) {
                    auto replies = view.handle_message(wire(back.msg));
                    next.insert(next.end(), replies.begin(), replies.end());
                }
            }
            to_replica = std::move(next);
        }
    };
    std::vector<OutMessage> first;
    for (auto& out : replica.converge()) {
        auto replies = view.handle_message(wire(out.msg));
        first.insert(first.end(), replies.begin(), replies.end());
    }
    deliver(std::move(first));
    REQUIRE(replica.state() == Replica::State::Live);
    REQUIRE(query(rdb.db, sql).rows.size() == 2);

    mdb.exec("BEGIN; UPDATE t SET w = 'z' WHERE id = 1; UPDATE t SET u = 'n' WHERE id = 2; COMMIT");
    told.clear();
    deliver(view.filter(master.flush()));
    REQUIRE(told.size() == 1);
    CHECK(told[0].rows.size() == 1);
    CHECK(told[0].rows == query(rdb.db, sql).rows);
}

// Finding 5. sqlift's C entry points are called from Go and Swift, where
// a C++ exception ends the process. With memory gone, a refusal built its
// error in a std::string inside the handler for the failure, and
// sqlift_db_wrap_exec allocated outside any handler at all. Each call
// here is made with every C++ allocation from the nth onward failing, for
// each n until the call no longer notices: it must return, and say so
// when it did not do what was asked.
//
// Not covered, and STABILITY.md says so: an entry point that builds or
// reads JSON (a parse that succeeds, extract, diff, schema_hash). The
// bundled JSON library does not survive a failed allocation: it leaves a
// value half made and asserts in its destructor, or throws from a
// noexcept function. No handler in sqlift can catch either.
TEST_CASE("third review: a sqlift entry point returns when memory runs out") {
    struct Call {
        const char* name;
        bool (*run)(int* err_type);  // whether it did what was asked
    };
    const Call calls[] = {
        // Refused, with a message too long to sit inside a std::string.
        {"sqlift_parse, refused", [](int* err_type) {
             char* msg = nullptr;
             char* json = sqlift_parse(
                 "CREATE TABLE a_table_with_a_long_name (id INTEGER PRIMARY KEY);"
                 "CREATE TABLE a_table_with_a_long_name (id INTEGER PRIMARY KEY)",
                 err_type, &msg);
             bool refused = json == nullptr && msg != nullptr &&
                            std::strstr(msg, "a_table_with_a_long_name") != nullptr;
             sqlift_free(json);
             sqlift_free(msg);
             return refused;
         }},
        {"sqlift_db_wrap_exec", [](int* err_type) {
             sqlift_exec exec{};
             exec.exec = [](void*, const char*, char**) { return 0; };
             exec.query = [](void*, const char*, void (*)(void*, int, const char* const*),
                             void*, char**) { return 0; };
             char* msg = nullptr;
             sqlift_db* db = sqlift_db_wrap_exec(SQLIFT_ENGINE_POSTGRES, exec, err_type, &msg);
             bool ok = db != nullptr;
             sqlift_db_close(db);
             sqlift_free(msg);
             return ok;
         }},
    };
    for (const Call& call : calls) {
        const std::string name = call.name;
        CAPTURE(name);
        int err_type = SQLIFT_OK;
        REQUIRE(call.run(&err_type));
        int starved = 0;
        for (long n = 0; n < 100000; ++n) {
            bool threw = false;
            bool ok = false;
            long left = 0;
            err_type = SQLIFT_OK;
            {
                OutOfMemory oom(n);
                try {
                    ok = call.run(&err_type);
                } catch (...) {
                    threw = true;
                }
                left = allocations_left.load();
            }
            CAPTURE(n);
            REQUIRE_FALSE(threw);  // e9b20ea: std::bad_alloc, out of a C function
            if (left > 0) {
                // It finished without reaching the allocation that fails.
                CHECK(ok);
                break;
            }
            ++starved;
            // It ran out, and either did not need the rest or says it failed.
            if (!ok) CHECK(err_type != SQLIFT_OK);
        }
        CHECK(starved > 0);
    }
}
