// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0
//
// The fifth confirming review (Astra, at 466c056, 2026-12-15): each
// finding from the reviewer's own reproduction. The narrowing findings
// share the class of the four reviews before: a part of the query whose
// effect on the answer was taken on trust (the order of an index, what
// a function reads, what else has a table's name). The rule now is the
// smallest shape (AccountedShape in dist/sqlpipe.cpp); these cases are
// outside it by construction, and the first test pins where its edge is.
// The others are a notify's own faults: what it owes after a failure,
// and one schema per delivery. Principles: docs/principles.md.
#include <doctest.h>
#include <sqlpipe.h>

#include <cstdint>
#include <filesystem>
#include <functional>
#include <random>
#include <set>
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
};

Message wire(const Message& m) { return deserialize(serialize(m)); }

// The replica applies a message, and the QueryWatch on its database is
// notified of the tables the message changed, with the changeset's rows
// when the message is a plain changeset. What the watch told is returned.
std::vector<QueryResult> apply_and_notify(Replica& replica, QueryWatch& watch, const Message& msg) {
    auto hr = replica.handle_message(msg);
    // The documented rule, and only it: notify when changes is not empty.
    // Not a second guard on the tables: a result that changed something
    // must name a table, and if one did not, the watch should hear of it.
    if (hr.changes.empty()) return {};
    std::set<std::string> tables;
    for (const auto& ev : hr.changes) tables.insert(ev.table);
    const auto* cs = std::get_if<ChangesetMsg>(&msg);
    return cs && !cs->scoped ? watch.notify(tables, cs->data) : watch.notify(tables);
}

template <typename MasterSide>
void pump(MasterSide& master, Replica& replica, std::vector<OutMessage> to_master) {
    for (int round = 0; round < 32 && !to_master.empty(); ++round) {
        std::vector<OutMessage> next;
        for (auto& out : to_master) {
            for (auto& reply : master.handle_message(wire(out.msg))) {
                auto hr = replica.handle_message(wire(reply.msg));
                next.insert(next.end(), hr.messages.begin(), hr.messages.end());
            }
        }
        to_master = std::move(next);
    }
}

using Setup = std::function<void(sqlite3*)>;
const Setup kNoSetup = [](sqlite3*) {};

// A function that reads the database by itself: nothing in a query that
// calls it says what it depends on. Its answer is the first value of the
// query it was registered with.
void run_own_query(sqlite3_context* ctx, int, sqlite3_value**) {
    const auto answer = query(sqlite3_context_db_handle(ctx),
                              static_cast<const char*>(sqlite3_user_data(ctx)));
    if (answer.rows.empty()) {
        sqlite3_result_null(ctx);
    } else if (auto* text = std::get_if<std::string>(&answer.rows[0][0])) {
        sqlite3_result_text(ctx, text->c_str(), -1, SQLITE_TRANSIENT);
    } else if (auto* number = std::get_if<std::int64_t>(&answer.rows[0][0])) {
        sqlite3_result_int64(ctx, *number);
    } else {
        sqlite3_result_null(ctx);
    }
}

const Setup kOtherValue = [](sqlite3* db) {
    static char sql[] = "SELECT v FROM t WHERE id = 2";
    sqlite3_create_function(db, "other_value", 0, SQLITE_UTF8, sql, run_own_query,
                            nullptr, nullptr);
};

// Reads a table the calling query never names. The second claims to be
// deterministic, which says nothing of what it reads.
const Setup kRowsOfU = [](sqlite3* db) {
    static char sql[] = "SELECT count(*) FROM u";
    sqlite3_create_function(db, "rows_of_u", 0, SQLITE_UTF8, sql, run_own_query,
                            nullptr, nullptr);
    sqlite3_create_function(db, "steady_rows_of_u", 0, SQLITE_UTF8 | SQLITE_DETERMINISTIC,
                            sql, run_own_query, nullptr, nullptr);
};

struct Case {
    std::string label;
    std::string schema;
    std::string sql;
    std::vector<std::string> writes;
    Setup setup = kNoSetup;
};

// A watch on the replica's database, subscribed to the query, is told,
// after every write, what SQLite now answers: rows, in SQLite's order, and column names.
void subscription_is_told(const Case& c) {
    CAPTURE(c.label);
    CAPTURE(c.sql);
    DB m, r;
    for (DB* d : {&m, &r}) {
        c.setup(d->db);
        d->exec(c.schema);
    }
    Master master(m.db);
    Replica replica(r.db);
    pump(master, replica, replica.converge());
    REQUIRE(replica.state() == Replica::State::Live);
    QueryWatch watch(r.db);
    watch.subscribe(c.sql);
    QueryResult last;
    for (const auto& write : c.writes) {
        CAPTURE(write);
        m.exec(write);
        for (auto& out : master.flush()) {
            for (auto& result : apply_and_notify(replica, watch, wire(out.msg))) {
                last = result;
            }
        }
        const auto now = query(r.db, c.sql);
        CHECK(last.rows == now.rows);
        CHECK(last.columns == now.columns);
    }
}

// How often the replica runs the query for one write on the master.
int runs_for(const std::string& schema, const std::string& sql, const std::string& write,
             const Setup& setup = kNoSetup) {
    struct Runs {
        std::string sql;
        int count = 0;
    };
    DB m, r;
    for (DB* d : {&m, &r}) {
        setup(d->db);
        d->exec(schema);
    }
    m.exec("INSERT INTO t VALUES(1,'bob',1),(9,'other',9)");
    Master master(m.db);
    Replica replica(r.db);
    pump(master, replica, replica.converge());
    REQUIRE(replica.state() == Replica::State::Live);
    Runs runs{sql};
    QueryWatch watch(r.db);
    watch.subscribe(sql);
    m.exec("INSERT INTO t VALUES(2,'bob',2)");
    for (auto& out : master.flush()) apply_and_notify(replica, watch, wire(out.msg));
    sqlite3_trace_v2(r.db, SQLITE_TRACE_STMT,
        [](unsigned, void* ctx, void*, void* text) {
            auto& seen = *static_cast<Runs*>(ctx);
            if (seen.sql == static_cast<const char*>(text)) ++seen.count;
            return 0;
        }, &runs);
    m.exec(write);
    for (auto& out : master.flush()) apply_and_notify(replica, watch, wire(out.msg));
    sqlite3_trace_v2(r.db, 0, nullptr, nullptr);
    return runs.count;
}

const char* kTvh = "CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT, h INTEGER)";

} // namespace

// The whole of what is narrowed, and its nearest neighbours that are not.
// A write that cannot change the answer does not run a narrowed query; it
// runs every other.
TEST_CASE("fifth review: the narrowed shape, and what lies just outside it") {
    const std::string schema = std::string(kTvh) +
        ";CREATE TABLE u(uid INTEGER PRIMARY KEY, w TEXT)";
    const char* miss = "UPDATE t SET v='nobody' WHERE id=9";
    const char* hit = "UPDATE t SET v='bob' WHERE id=9";
    const char* unread = "UPDATE t SET h=5 WHERE id=1";
    for (const char* sql : {
            "SELECT id FROM t WHERE v='bob'",
            "SELECT * FROM t WHERE v='bob'",
            "SELECT t.* FROM t WHERE v='bob'",
            "SELECT id AS n, v FROM t WHERE v='bob'",
            "SELECT id FROM main.t WHERE v='bob'",
            "SELECT id FROM t WHERE v='bob' AND id BETWEEN 1 AND 100",
            "SELECT id FROM t WHERE v IN ('bob','al') AND id >= 1",
            "SELECT id FROM t WHERE v='bob' AND h IS NOT NULL",
            "SELECT id FROM t WHERE v='bob' AND NOT (id < -1 OR id > 100)",
            "SELECT id FROM t WHERE v='bob' ORDER BY id",
            "SELECT id FROM t WHERE v='bob' ORDER BY v, id DESC LIMIT 5",
            "SELECT id AS n FROM t WHERE v='bob' ORDER BY n LIMIT 5 OFFSET 0",
            "SELECT t.id FROM t JOIN u ON u.uid=t.id WHERE t.v='bob'",
            "SELECT a.id FROM t AS a, u WHERE a.v='bob' AND u.uid=a.id",
            "SELECT t.id, u.w FROM t CROSS JOIN u WHERE t.v='bob' AND u.uid=t.id"}) {
        CAPTURE(std::string(sql));
        CHECK(runs_for(schema, sql, miss) == 0);
        CHECK(runs_for(schema, sql, hit) == 1);
    }
    // A column the query does not read.
    CHECK(runs_for(schema, "SELECT id FROM t WHERE v='bob'", unread) == 0);
    CHECK(runs_for(schema, "SELECT id, h FROM t WHERE v='bob'", unread) == 1);

    for (const char* sql : {
            // A projection that is not a column.
            "SELECT 1 FROM t WHERE v='bob'",
            "SELECT id+0 FROM t WHERE v='bob'",
            "SELECT count(*) FROM t WHERE v='bob'",
            "SELECT group_concat(id) FROM t WHERE v='bob'",
            "SELECT DISTINCT v FROM t WHERE v='bob'",
            "SELECT id FROM t WHERE v='bob' GROUP BY id",
            // Functions and expressions in WHERE.
            "SELECT id FROM t WHERE v='bob' AND abs(id) > 0",
            "SELECT id FROM t WHERE v='bob' AND total_changes() >= 0",
            "SELECT id FROM t WHERE lower(v)='bob'",
            "SELECT id FROM t WHERE v='bob' AND id+1 > 0",
            "SELECT id FROM t WHERE v LIKE 'bob'",
            "SELECT id FROM t WHERE v='bob' COLLATE NOCASE",
            "SELECT id FROM t WHERE CAST(v AS TEXT)='bob'",
            "SELECT id FROM t WHERE v='bob' AND CASE WHEN id > 0 THEN 1 END",
            "SELECT id FROM t WHERE v='bob' AND id IN (SELECT uid FROM u)",
            "SELECT id FROM t WHERE v='bob' AND EXISTS (SELECT 1 FROM u)",
            // An index named, or refused.
            "SELECT id FROM t INDEXED BY ix WHERE v='bob'",
            "SELECT id FROM t NOT INDEXED WHERE v='bob'",
            // An order with ties, or none under a LIMIT.
            "SELECT id FROM t WHERE v='bob' ORDER BY v",
            "SELECT id FROM t WHERE v='bob' ORDER BY id, v",
            "SELECT id FROM t WHERE v='bob' ORDER BY v COLLATE NOCASE, id",
            "SELECT id FROM t WHERE v='bob' LIMIT 5",
            "SELECT t.id FROM t JOIN u ON u.uid=t.id WHERE t.v='bob' ORDER BY t.id",
            // An alias with a column's name: ORDER BY takes the alias.
            "SELECT v AS id FROM t WHERE v='bob' ORDER BY id LIMIT 5",
            "SELECT v AS id, t.id AS real_id FROM t WHERE v='bob' ORDER BY id LIMIT 1",
            "SELECT v AS rowid FROM t WHERE v='bob' ORDER BY rowid",
            // Joins other than on column equality, and hidden rowids.
            "SELECT t.id FROM t JOIN u ON u.uid=t.id AND t.h > 0 WHERE t.v='bob'",
            "SELECT t.id FROM t JOIN u ON u.uid < t.id WHERE t.v='bob'",
            "SELECT t.id FROM t LEFT JOIN u ON u.uid=t.id WHERE t.v='bob'",
            "SELECT t.id FROM t JOIN u USING(h) WHERE t.v='bob'",
            "SELECT a.id FROM t a JOIN t b ON a.id=b.id WHERE a.v='bob'",
            "SELECT rowid FROM t WHERE v='bob'",
            "SELECT id FROM t WHERE v='bob' UNION SELECT uid FROM u",
            "WITH w AS (SELECT id FROM t WHERE v='bob') SELECT id FROM w"}) {
        CAPTURE(std::string(sql));
        const std::string with_index = schema + ";CREATE INDEX ix ON t(v,h)" +
            (std::string(sql).find("USING(h)") != std::string::npos
                 ? ";ALTER TABLE u ADD COLUMN h INTEGER" : "");
        CHECK(runs_for(with_index, sql, miss) == 1);
    }
}

// Astra, finding 2. An aggregate, a group's representative, DISTINCT and
// an order with ties all follow the order of the index SQLite reads, and
// a write to a column the query never names moves a row in that index.
TEST_CASE("fifth review: an answer that follows an index is told when the index moves") {
    const std::string schema = std::string(kTvh) + ";CREATE INDEX ix ON t(v,h)";
    const std::vector<std::string> writes = {
        "INSERT INTO t VALUES(1,'a',1),(2,'a',2)", "UPDATE t SET h=0 WHERE id=2"};
    for (const char* sql : {"SELECT group_concat(id) FROM t INDEXED BY ix",
                            "SELECT group_concat(id) FROM t",
                            "SELECT id FROM t INDEXED BY ix GROUP BY v",
                            "SELECT id FROM t INDEXED BY ix GROUP BY v ORDER BY id LIMIT 1",
                            "SELECT id FROM t INDEXED BY ix ORDER BY v",
                            "SELECT id FROM t INDEXED BY ix ORDER BY v LIMIT 1",
                            "SELECT id FROM t INDEXED BY ix WHERE id=1"}) {
        subscription_is_told({"index order", schema, sql, writes});
    }
    const std::string nocase = std::string(kTvh) + ";CREATE INDEX ix ON t(v COLLATE NOCASE,h)";
    const std::vector<std::string> cased = {
        "INSERT INTO t VALUES(1,'a',1),(2,'A',2)", "UPDATE t SET h=0 WHERE id=2",
        "UPDATE t SET v='x' WHERE id=2"};
    for (const char* sql : {"SELECT DISTINCT v COLLATE NOCASE FROM t",
                            "SELECT id FROM t GROUP BY v COLLATE NOCASE",
                            "SELECT id FROM t GROUP BY v COLLATE NOCASE ORDER BY id LIMIT 1",
                            "SELECT group_concat(id) FROM t WHERE v COLLATE NOCASE='a'",
                            "SELECT id FROM t ORDER BY v COLLATE NOCASE",
                            "SELECT id FROM t ORDER BY v COLLATE NOCASE, id"}) {
        subscription_is_told({"index order, NOCASE", nocase, sql, cased});
    }
}

// The reviewer's alias case (cv 4001): ORDER BY id is the alias, v, whose
// ties the index breaks; the key is also projected, so the authorizer's
// columns agree with the text and only the alias rule refuses it.
TEST_CASE("fifth review: an alias that takes a column's name is not that column") {
    subscription_is_told({"alias shadow",
        std::string(kTvh) + ";CREATE INDEX ix ON t(v,h)",
        "SELECT v AS id, t.id AS real_id FROM t INDEXED BY ix WHERE v='bob' ORDER BY id LIMIT 1",
        {"INSERT INTO t VALUES(1,'bob',1),(2,'bob',2)", "UPDATE t SET h=0 WHERE id=2"}});
    subscription_is_told({"alias shadow, no hint",
        std::string(kTvh) + ";CREATE INDEX ix ON t(v,h)",
        "SELECT v AS id, t.id AS real_id FROM t WHERE v='bob' ORDER BY id LIMIT 1",
        {"INSERT INTO t VALUES(1,'bob',1),(2,'bob',2)", "UPDATE t SET h=0 WHERE id=2"}});
}

// Astra, finding 3. What a function reads is not in the query, and some
// answer differently each time they are asked.
TEST_CASE("fifth review: a query that calls a function is run on every change") {
    const std::vector<std::string> writes = {
        "INSERT INTO t VALUES(1,'a',1),(2,'A',2)", "UPDATE t SET v='x' WHERE id=2",
        "UPDATE t SET v='A' WHERE id=2"};
    subscription_is_told({"application function", kTvh,
        "SELECT id FROM t WHERE id = 1 AND other_value() = 'A'", writes, kOtherValue});

    // changes(), total_changes() and random() answer by what the
    // connection has done, so they are held to being asked, each write.
    const char* other_row = "UPDATE t SET h=7 WHERE id=9";
    for (const char* sql : {"SELECT changes() FROM t WHERE id=1",
                            "SELECT total_changes() FROM t WHERE id=1",
                            "SELECT random() FROM t WHERE id=1",
                            "SELECT id FROM t WHERE id=1 AND changes()=1",
                            "SELECT id FROM t WHERE id=1 AND other_value()='A'"}) {
        CAPTURE(std::string(sql));
        CHECK(runs_for(kTvh, sql, other_row, kOtherValue) == 1);
    }

    // The function reads another table, which no notify for t names.
    const std::string two = std::string(kTvh) + ";CREATE TABLE u(uid INTEGER PRIMARY KEY)";
    const std::string by_u = "SELECT id FROM t WHERE id <= rows_of_u()";
    subscription_is_told({"function reads another table", two, by_u,
        {"INSERT INTO t VALUES(1,'a',1),(2,'b',2),(3,'c',3)", "INSERT INTO u VALUES(1)",
         "INSERT INTO u VALUES(2)", "DELETE FROM u WHERE uid=1"}, kRowsOfU});
    // Whatever is not a pure built-in is asked again when any table
    // changes: an application's function, though it calls itself
    // deterministic, and SQLite's own that answer by the connection.
    for (const char* sql : {"SELECT id FROM t WHERE id <= steady_rows_of_u()",
                            "SELECT random() FROM t WHERE id=1",
                            "SELECT changes() FROM t WHERE id=1",
                            "SELECT last_insert_rowid() FROM t WHERE id=1"}) {
        CAPTURE(std::string(sql));
        CHECK(runs_for(two, sql, "INSERT INTO u VALUES(5)", kRowsOfU) == 1);
    }
    // A join under an ORDER BY is not narrowed: no one key orders it.
    CHECK(runs_for(two, "SELECT t.id FROM t JOIN u ON u.uid=t.id WHERE t.v='bob' ORDER BY t.id",
                   "UPDATE t SET v='nobody' WHERE id=9") == 1);
    // A pure built-in is still known by its tables: u is not t's affair.
    CHECK(runs_for(two, "SELECT id FROM t WHERE abs(id) = 1",
                   "INSERT INTO u VALUES(5)") == 0);
    CHECK(runs_for(two, "SELECT count(*) FROM t", "INSERT INTO u VALUES(5)") == 0);
    CHECK(runs_for(two, "SELECT count(*) FROM t", "UPDATE t SET h=7 WHERE id=9") == 1);
    // sqldeep's own functions, which a transpiled query calls, are pure
    // by name: such a query is still known by its tables.
    const Setup sqldeep = [](sqlite3* db) { sqldeep_register_sqlite(db); };
    const char* shaped = "SELECT sqldeep_json_object('id', id) FROM t WHERE v='bob'";
    CHECK(runs_for(two, shaped, "INSERT INTO u VALUES(5)", sqldeep) == 0);
    CHECK(runs_for(two, shaped, "UPDATE t SET h=7 WHERE id=9", sqldeep) == 1);

    // A scope derived from such a query takes every table, whole: the
    // rows the function reads are not ones the query names.
    struct Scoped {
        std::string schema, sql, rows;
        Setup setup;
        std::size_t answer;
    };
    for (const auto& c : {
            Scoped{kTvh, "SELECT id FROM t WHERE id = 1 AND other_value() = 'A'",
                   "INSERT INTO t VALUES(1,'a',1),(2,'A',2)", kOtherValue, 1},
            Scoped{two, by_u,
                   "INSERT INTO t VALUES(1,'a',1),(2,'b',2),(3,'c',3);"
                   "INSERT INTO u VALUES(1),(2)", kRowsOfU, 2}}) {
        CAPTURE(c.sql);
        DB m, r;
        for (DB* d : {&m, &r}) {
            c.setup(d->db);
            d->exec(c.schema);
        }
        m.exec(c.rows);
        Master master(m.db);
        MasterView view(master);
        Replica replica(r.db);
        const auto scope = scope_of_query(r.db, c.sql);
        CAPTURE(scope_to_json(scope));
        replica.set_scope(scope);
        pump(view, replica, replica.converge());
        REQUIRE(replica.state() == Replica::State::Live);
        CHECK(query(r.db, c.sql).rows == query(m.db, c.sql).rows);
        CHECK(query(r.db, c.sql).rows.size() == c.answer);
    }
}

// Astra, finding 1. A table that is there has rows, whatever else has its
// name. A temporary index named t made the scope of `main.t` empty, and
// the replica went Live without the row.
TEST_CASE("fifth review: a name another database also uses takes the table whole") {
    for (const char* shadow : {
            "CREATE TEMP TABLE t(id INTEGER PRIMARY KEY)",
            "CREATE TEMP TABLE aux(id INTEGER PRIMARY KEY, h INT);CREATE INDEX temp.t ON aux(h)",
            "CREATE TEMP VIEW t AS SELECT id FROM main.t",
            "CREATE TEMP TABLE aux(id INTEGER PRIMARY KEY);"
            "CREATE TEMP TRIGGER t AFTER INSERT ON aux BEGIN SELECT 1; END",
            "ATTACH ':memory:' AS other;CREATE TABLE other.t(id INTEGER PRIMARY KEY)",
            "ATTACH ':memory:' AS other;CREATE TABLE other.aux(id INTEGER PRIMARY KEY);"
            "CREATE INDEX other.t ON aux(id)"}) {
        CAPTURE(std::string(shadow));
        DB m, r;
        for (DB* d : {&m, &r}) d->exec("CREATE TABLE t(id INTEGER PRIMARY KEY)");
        m.exec("INSERT INTO t VALUES(1),(2)");
        Master master(m.db);
        MasterView view(master);
        Replica replica(r.db);
        r.exec(shadow);
        const std::string sql = "SELECT id FROM main.t WHERE id=1";
        const auto scope = scope_of_query(r.db, sql);
        CAPTURE(scope_to_json(scope));
        REQUIRE(scope.tables.size() == 1);
        CHECK(scope.tables[0].table == "t");
        // Whole: one clause with nothing in it.
        REQUIRE(scope.tables[0].any_of.size() == 1);
        CHECK(scope.tables[0].any_of[0].terms.empty());
        // A temporary view of a replicated table's name stops the
        // replica itself, aloud (its statements name the table without
        // its database; 🎯T142), and a replica refuses temporary
        // triggers. The scope is what is held for those.
        if (std::string(shadow).find("TEMP VIEW") != std::string::npos ||
            std::string(shadow).find("TEMP TRIGGER") != std::string::npos) {
            continue;
        }
        replica.set_scope(scope);
        pump(view, replica, replica.converge());
        REQUIRE(replica.state() == Replica::State::Live);
        CHECK(query(r.db, sql).rows == query(m.db, sql).rows);
        CHECK(query(r.db, "SELECT id FROM main.t").rows.size() == 2);
    }
    // Without the other name the same query is narrowed.
    DB d;
    d.exec("CREATE TABLE t(id INTEGER PRIMARY KEY)");
    const auto narrowed = scope_of_query(d.db, "SELECT id FROM main.t WHERE id=1");
    REQUIRE(narrowed.tables.size() == 1);
    CHECK(narrowed.tables[0].any_of[0].terms.size() == 1);

    // A subscription under such a name is run for every change.
    const std::string shadowed = std::string(kTvh) +
        ";CREATE TEMP TABLE aux(id INTEGER PRIMARY KEY, h INT);CREATE INDEX temp.t ON aux(h)";
    CHECK(runs_for(shadowed, "SELECT id FROM main.t WHERE v='bob'",
                   "UPDATE t SET v='nobody' WHERE id=9") == 1);
}

TEST_CASE("fifth review: a local query failure does not consume a schema publication") {
    DB d;
    d.exec("CREATE TABLE t(id INTEGER PRIMARY KEY);"
           "CREATE TABLE u(id INTEGER PRIMARY KEY, v INTEGER);"
           "INSERT INTO t VALUES(1); INSERT INTO u VALUES(2,1)");
    QueryWatch watch(d.db);
    const auto star = watch.subscribe("SELECT * FROM t");
    const auto failing = watch.subscribe("SELECT abs(v) FROM u");
    REQUIRE(watch.notify({"t", "u"}).size() == 2);

    d.exec("ALTER TABLE t ADD COLUMN note TEXT;"
           "UPDATE u SET v=-9223372036854775808");
    auto told = watch.notify({"t", "u"});
    REQUIRE(told.size() == 1);
    CHECK(told.front().id == star);
    CHECK(told.front().columns == std::vector<std::string>{"id", "note"});
    REQUIRE(watch.failures().size() == 1);
    CHECK(watch.failures().front().id == failing);

    CHECK(watch.notify({"t"}).empty());
    CHECK(watch.failures().empty());
    d.exec("UPDATE u SET v=1");
    // Same result as before the error, still delivered on recovery.
    told = watch.notify({"u"});
    REQUIRE(told.size() == 1);
    CHECK(told.front().id == failing);
    CHECK(told.front().rows == std::vector<std::vector<Value>>{{std::int64_t{1}}});
}

// Astra, finding 5. Another connection commits DDL and an update between
// this one's reading of the schema and its reading of the rows. What is
// delivered is of one moment: the old columns with the old rows, or the
// new with the new.
TEST_CASE("fifth review: a delivery is of one schema, with another connection writing") {
    // A name of this process's own: the suite runs beside itself.
    const auto path = std::filesystem::temp_directory_path() /
                      ("sqlpipe-generations-" + std::to_string(std::random_device{}()) + "-" +
                       std::to_string(std::random_device{}()) + ".db");
    struct Remove {
        std::filesystem::path path;
        ~Remove() {
            for (const char* suffix : {"", "-wal", "-shm"}) {
                std::filesystem::remove(path.string() + suffix);
            }
        }
    } remove{path};
    std::filesystem::remove(path);
    sqlite3* a = nullptr;
    sqlite3* b = nullptr;
    REQUIRE(sqlite3_open(path.string().c_str(), &a) == SQLITE_OK);
    REQUIRE(sqlite3_open(path.string().c_str(), &b) == SQLITE_OK);
    REQUIRE(sqlite3_exec(a, "PRAGMA journal_mode=WAL;"
                            "CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT);"
                            "INSERT INTO t VALUES(1,'old')",
                         nullptr, nullptr, nullptr) == SQLITE_OK);
    {
        QueryWatch watch(a);
        watch.subscribe("SELECT * FROM t");
        auto last = watch.notify({"t"}).at(0);
        REQUIRE(sqlite3_exec(b, "ALTER TABLE t ADD COLUMN y TEXT", nullptr, nullptr, nullptr) ==
                SQLITE_OK);
        struct Change {
            sqlite3* writer;
            int status = -1;
        } change{b};
        sqlite3_trace_v2(a, SQLITE_TRACE_STMT,
            [](unsigned, void* ctx, void*, void* sql) {
                auto& c = *static_cast<Change*>(ctx);
                if (c.status == -1 && std::string(static_cast<char*>(sql)) == "SELECT * FROM t") {
                    c.status = sqlite3_exec(c.writer,
                        "BEGIN;ALTER TABLE t RENAME COLUMN v TO val;"
                        "ALTER TABLE t ADD COLUMN z TEXT;"
                        "UPDATE t SET val='new', z='hey';COMMIT",
                        nullptr, nullptr, nullptr);
                }
                return 0;
            }, &change);
        for (auto& result : watch.notify({"t"})) last = result;
        sqlite3_trace_v2(a, 0, nullptr, nullptr);
        REQUIRE(change.status == SQLITE_OK);
        REQUIRE(last.rows.size() == 1);
        const auto value = std::get<std::string>(last.rows[0][1]);
        const bool before = last.columns == std::vector<std::string>{"id", "v", "y"} &&
                            value == "old";
        const bool after = last.columns == std::vector<std::string>{"id", "val", "y", "z"} &&
                           value == "new";
        CAPTURE(last.columns.size());
        CAPTURE(value);
        CHECK((before || after));
        // And the next notify brings what is there now.
        for (auto& result : watch.notify({"t"})) last = result;
        const auto now = query(a, "SELECT * FROM t");
        CHECK(last.columns == now.columns);
        CHECK(last.rows == now.rows);
    }
    sqlite3_close(a);
    sqlite3_close(b);
}

// Astra, finding 6. DDL in an attached database moved neither main's
// schema cookie nor temp's.
TEST_CASE("fifth review: a subscription follows the schema of an attached database") {
    DB d;
    d.exec("ATTACH ':memory:' AS other;"
           "CREATE TABLE other.t(id INTEGER PRIMARY KEY, v TEXT);"
           "INSERT INTO other.t VALUES(1,'a')");
    QueryWatch watch(d.db);
    const std::string sql = "SELECT * FROM other.t";
    watch.subscribe(sql);
    auto last = watch.notify({"t"}).at(0);
    d.exec("ALTER TABLE other.t ADD COLUMN note TEXT; UPDATE other.t SET note='x'");
    for (auto& result : watch.notify({"t"})) last = result;
    auto now = query(d.db, sql);
    CHECK(last.columns == now.columns);
    CHECK(last.rows == now.rows);

    // Another database under the same name is another schema, with
    // nothing to tell them apart: no file, and as many schema changes.
    for (const char* other : {"CREATE TABLE other.t(k INTEGER PRIMARY KEY);"
                              "CREATE INDEX other.i ON t(k); INSERT INTO other.t VALUES(7)",
                              "CREATE TABLE other.t(z TEXT);"
                              "CREATE INDEX other.i ON t(z); INSERT INTO other.t VALUES('z')"}) {
        d.exec(std::string("DETACH other; ATTACH ':memory:' AS other;") + other);
        for (auto& result : watch.notify({"t"})) last = result;
        now = query(d.db, sql);
        CHECK(last.columns == now.columns);
        CHECK(last.rows == now.rows);
    }
    // A read that names no column is of somewhere, too.
    // (A watch of its own: beside the query above it would be prepared
    // again on that one's account.)
    QueryWatch counting(d.db);
    const std::string counted = "SELECT count(*) FROM other.t";
    counting.subscribe(counted);
    last = counting.notify({"t"}).at(0);
    d.exec("DETACH other; ATTACH ':memory:' AS other;"
           "CREATE TABLE other.t(q); CREATE INDEX other.i ON t(q);"
           "INSERT INTO other.t VALUES(1),(2)");
    for (auto& result : counting.notify({"t"})) last = result;
    CHECK(last.rows == query(d.db, counted).rows);
}
