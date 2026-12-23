// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0
//
// Schema changes under a running Master and Replica (🎯T155.1).
//
// The Master sends what a SQLite session recorded. A session records rows
// written, by table name, and nothing of a schema change: rows that a DROP
// TABLE, a rebuild or a dropped column took with it are in no changeset, and
// some changes leave the session unable to answer at all. The rule tested
// here: when a schema change may have come between the rows and the session,
// every replica compares again, and what was captured for other tables still
// arrives.
#include <doctest.h>
#include <sqlpipe.h>

#include <cstdio>
#include <deque>
#include <functional>
#include <memory>
#include <optional>
#include <set>
#include <sqlite3.h>
#include <string>
#include <unistd.h>
#include <utility>
#include <vector>

using namespace sqlpipe;

namespace sqlpipe::detail {
bool auto_migrate_schema(sqlite3* db, const std::string& remote_schema_sql,
                         const std::set<std::string>* filter,
                         const LogCallback& on_log, bool tables_only = false,
                         const std::set<std::string>& shared = {},
                         const std::set<std::string>* stated_views = nullptr,
                         bool definer = false);
}

namespace {

struct DB {
    sqlite3* db = nullptr;
    explicit DB(const std::string& path = ":memory:") { sqlite3_open(path.c_str(), &db); }
    DB(const DB&) = delete;
    ~DB() { sqlite3_close(db); }
    operator sqlite3*() const { return db; }
    void exec(const std::string& sql) {
        char* err = nullptr;
        if (sqlite3_exec(db, sql.c_str(), nullptr, nullptr, &err) != SQLITE_OK) {
            std::string msg = err ? err : "error";
            sqlite3_free(err);
            throw std::runtime_error(msg + ": " + sql);
        }
    }
    std::string text(const std::string& sql) const {
        std::string out;
        sqlite3_stmt* stmt = nullptr;
        if (sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK) {
            return std::string("<") + sqlite3_errmsg(db) + ">";
        }
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            for (int i = 0; i < sqlite3_column_count(stmt); ++i) {
                auto* t = sqlite3_column_text(stmt, i);
                out += std::string(i ? "|" : "") + (t ? reinterpret_cast<const char*>(t) : "NULL");
            }
            out += "\n";
        }
        sqlite3_finalize(stmt);
        return out;
    }
    /// Every row of every table of the application's.
    std::string all() const {
        std::string out, names = text("SELECT name FROM sqlite_master WHERE type = 'table' AND "
                                      "name NOT GLOB '_sql*' AND name NOT GLOB 'sqlite_*' ORDER BY name");
        for (std::size_t at = 0; at < names.size();) {
            auto end = names.find('\n', at);
            auto name = names.substr(at, end - at);
            out += name + ":\n" + text("SELECT * FROM \"" + name + "\" ORDER BY rowid");
            at = end + 1;
        }
        return out;
    }
};

/// A Master and a Replica of it, with every message through the wire format.
struct Link {
    Master*  master;
    Replica* replica;
    int      rounds = 0;
    /// Called before the master is given the replica's row hashes.
    std::function<void()> mid_round;

    static Message wire(const Message& m) { return deserialize(serialize(m)); }
    void to_replica(const std::vector<OutMessage>& down) {
        std::deque<Message> queue;
        for (auto& m : down) queue.push_back(wire(m.msg));
        for (int steps = 0; !queue.empty(); ++steps) {
            REQUIRE(steps < 200);
            auto msg = std::move(queue.front());
            queue.pop_front();
            for (auto& up : replica->handle_message(msg).messages) {
                if (std::holds_alternative<BucketHashesMsg>(up.msg)) ++rounds;
                if (std::holds_alternative<RowHashesMsg>(up.msg) && mid_round) {
                    std::exchange(mid_round, nullptr)();
                }
                for (auto& m : master->handle_message(wire(up.msg))) queue.push_back(wire(m.msg));
            }
        }
    }
    void converge() {
        for (auto& up : replica->converge()) {
            ++rounds;
            to_replica(master->handle_message(wire(up.msg)));
        }
    }
    void flush() { to_replica(master->flush()); }
};

LogCallback keep_errors(std::string& to) {
    return [&to](LogLevel l, std::string_view m) {
        if (l == LogLevel::Error || l == LogLevel::Warn) to += std::string(m) + "\n";
    };
}

const std::string kTables =
    "CREATE TABLE a (id INTEGER PRIMARY KEY, v TEXT);"
    "CREATE TABLE t (id INTEGER PRIMARY KEY, x TEXT, y TEXT);"
    "CREATE INDEX t_x ON t (x);"
    "CREATE TABLE z (id INTEGER PRIMARY KEY, v TEXT);";
const std::string kT = "CREATE TABLE t (id INTEGER PRIMARY KEY, x TEXT, y TEXT)";
const std::string kRows =
    "INSERT INTO a VALUES (1, 'a1'); INSERT INTO z VALUES (1, 'z1');"
    "INSERT INTO t VALUES (1, 'x1', 'y1'), (2, 'x2', 'y2'), (3, 'x3', 'y3');";

struct Change {
    std::string name;
    std::string sql;
    /// The tables end as they began, so nothing about the schema says so.
    bool same = false;
};

const std::vector<Change> kChanges = {
    {"drop a column", "ALTER TABLE t DROP COLUMN y"},
    {"drop the table", "DROP TABLE t"},
    {"drop and make again", "DROP TABLE t; " + kT + "; CREATE INDEX t_x ON t (x)", true},
    {"drop and make again with rows",
     "DROP TABLE t; " + kT + "; CREATE INDEX t_x ON t (x); INSERT INTO t VALUES (2, 'new', 'new')", true},
    {"drop and make again as something else",
     "DROP TABLE t; CREATE TABLE t (id INTEGER PRIMARY KEY, w INTEGER, x TEXT); INSERT INTO t VALUES (9, 9, '9')"},
    {"replace by a rename",
     "CREATE TABLE n (id INTEGER PRIMARY KEY, x TEXT, y TEXT); INSERT INTO n SELECT id, x || '!', y FROM t WHERE id <> 1;"
     "DROP TABLE t; ALTER TABLE n RENAME TO t; CREATE INDEX t_x ON t (x)", true},
    {"A to B to A by column",
     "ALTER TABLE t DROP COLUMN y; ALTER TABLE t ADD COLUMN y TEXT", true},
    {"A to B to A by table",
     "ALTER TABLE t RENAME TO other; " + kT + "; INSERT INTO t VALUES (7, '7', '7');"
     "DROP TABLE t; DROP INDEX t_x; ALTER TABLE other RENAME TO t; CREATE INDEX t_x ON t (x);"
     "DELETE FROM t WHERE id = 3", true},
    {"drop and make again, then a new table",
     "DROP TABLE z; CREATE TABLE z (id INTEGER PRIMARY KEY, v TEXT); INSERT INTO z VALUES (5, 'z5');"
     "CREATE TABLE extra (id INTEGER PRIMARY KEY)"},
    {"every table made again in the old order",
     "DROP TABLE a; DROP TABLE t; DROP TABLE z;" + kTables + "INSERT INTO a VALUES (4, 'a4')", true},
    {"rename the table", "ALTER TABLE t RENAME TO t2"},
    {"rename a column", "ALTER TABLE t RENAME COLUMN y TO yy"},
    {"add a column", "ALTER TABLE t ADD COLUMN w TEXT DEFAULT 'w'; INSERT INTO t VALUES (8, '8', '8', '8')"},
    {"add a column with an expression default",
     "CREATE TABLE n (id INTEGER PRIMARY KEY, x TEXT, y TEXT, w TEXT NOT NULL DEFAULT (lower('W')));"
     "INSERT INTO n (id, x, y) SELECT * FROM t; DROP TABLE t; ALTER TABLE n RENAME TO t; CREATE INDEX t_x ON t (x)"},
    {"add a generated column", "ALTER TABLE t ADD COLUMN g TEXT AS (x || y); UPDATE t SET x = 'g' WHERE id = 2"},
    {"make a column generated",
     "CREATE TABLE n (id INTEGER PRIMARY KEY, x TEXT, y TEXT AS (x || '?') STORED);"
     "INSERT INTO n (id, x) SELECT id, x FROM t; DROP TABLE t; ALTER TABLE n RENAME TO t; CREATE INDEX t_x ON t (x)"},
    {"a trigger that writes another table",
     "CREATE TRIGGER t_ai AFTER INSERT ON t BEGIN INSERT INTO a (v) VALUES (new.x); END; INSERT INTO t VALUES (8, 'tr', '')"},
    {"undone: a column added and written in a savepoint",
     "SAVEPOINT s; ALTER TABLE t ADD COLUMN w TEXT; INSERT INTO t VALUES (8, '8', '8', '8'); ROLLBACK TO s; RELEASE s", true},
    {"undone: a column dropped and written in a transaction",
     "BEGIN; ALTER TABLE t DROP COLUMN y; UPDATE t SET x = 'no' WHERE id = 1; ROLLBACK", true},
    {"undone: the table made again in a transaction",
     "BEGIN; DROP TABLE t; CREATE TABLE t (id TEXT, k INTEGER PRIMARY KEY); INSERT INTO t VALUES ('q', 1); ROLLBACK", true},
    {"undone, then done",
     "BEGIN; DROP TABLE t; ROLLBACK; DROP TABLE t; " + kT + "; CREATE INDEX t_x ON t (x)", true},
};

/// What was captured before the schema changed.
const std::vector<std::pair<std::string, std::string>> kCaptured = {
    {"nothing", ""},
    {"an insert, deleted again", "INSERT INTO t VALUES (4, '4', '4'); DELETE FROM t WHERE id = 4;"},
    {"every kind of write", "INSERT INTO t VALUES (4, '4', '4'); UPDATE t SET y = 'u' WHERE id = 1; DELETE FROM t WHERE id = 2;"},
};

ReplicaConfig adopting(std::string* log = nullptr) {
    ReplicaConfig c;
    c.schema_policy = SchemaPolicy::Adopt;
    if (log) c.on_log = keep_errors(*log);
    return c;
}

}  // namespace

TEST_CASE("schema change: between two flushes, whatever was captured, the replica ends with the master's rows") {
    for (const auto& change : kChanges) {
        for (const auto& [what, captured] : kCaptured) {
            // A master and what it says are the same whatever hash cache
            // each side keeps; the other table's change must arrive too.
            CAPTURE(change.name);
            CAPTURE(what);
            DB m, r;
            for (auto* db : {&m, &r}) db->exec(kTables);
            m.exec(kRows);
            std::string log;
            Master master(m, {});
            Replica replica(r, adopting(&log));
            Link link{&master, &replica, 0, {}};
            link.converge();
            REQUIRE(r.all() == m.all());
            m.exec(captured);
            m.exec("UPDATE a SET v = 'other table' WHERE id = 1");
            m.exec(change.sql);
            m.exec("INSERT INTO a (v) VALUES ('after')");
            CHECK_NOTHROW(link.flush());
            CAPTURE(log);
            CAPTURE(m.all());
            CAPTURE(r.all());
            CHECK(replica.state() == Replica::State::Live);
            CHECK(replica.current_seq() == master.current_seq());
            CHECK(r.all() == m.all());
            // And from there on, as ever: by changeset, with no round.
            const int before = link.rounds;
            m.exec("INSERT INTO a (v) VALUES ('later')");
            CHECK_NOTHROW(link.flush());
            CHECK(r.all() == m.all());
            CHECK(replica.current_seq() == master.current_seq());
            CHECK(link.rounds == before);
        }
    }
}

TEST_CASE("schema change: across a restart of the master, and of both") {
    for (const auto& change : kChanges) {
        for (bool both : {false, true}) {
            CAPTURE(change.name);
            CAPTURE(both);
            DB m, r;
            for (auto* db : {&m, &r}) db->exec(kTables);
            m.exec(kRows);
            std::string log;
            auto master = std::make_unique<Master>(m, MasterConfig{});
            auto replica = std::make_unique<Replica>(r, adopting(&log));
            Link link{master.get(), replica.get(), 0, {}};
            link.converge();
            m.exec("INSERT INTO t VALUES (4, '4', '4'); INSERT INTO a (v) VALUES ('before')");
            master.reset();
            m.exec(change.sql);
            master = std::make_unique<Master>(m, MasterConfig{});
            if (both) {
                replica.reset();
                replica = std::make_unique<Replica>(r, adopting(&log));
            }
            link.master = master.get();
            link.replica = replica.get();
            link.converge();
            m.exec("INSERT INTO a (v) VALUES ('after')");
            link.flush();
            CAPTURE(log);
            CHECK(replica->state() == Replica::State::Live);
            CHECK(replica->current_seq() == master->current_seq());
            CHECK(r.all() == m.all());
        }
    }
}

TEST_CASE("schema change: a replica at the master's sequence that reconnects before the flush is not told it is in step") {
    for (const auto& change : kChanges) {
        for (bool by_hello : {true, false}) {
            CAPTURE(change.name);
            CAPTURE(by_hello);
            DB m, r;
            for (auto* db : {&m, &r}) db->exec(kTables);
            m.exec(kRows);
            std::string log;
            Master master(m, {});
            Replica replica(r, adopting(&log));
            Link link{&master, &replica, 0, {}};
            link.converge();
            // Past the mark a Master starts with, so its sequence is trusted.
            m.exec("INSERT INTO a (v) VALUES ('one')");
            link.flush();
            REQUIRE(replica.current_seq() == master.current_seq());
            m.exec(change.sql);
            replica.reset();
            if (by_hello) {
                link.to_replica(master.handle_message(Link::wire(replica.hello().msg)));
            } else {
                link.converge();
            }
            // An adoption during a handshake leaves the replica to ask again.
            if (replica.state() == Replica::State::Init) link.converge();
            CAPTURE(log);
            CHECK(replica.state() == Replica::State::Live);
            // Rows written the ordinary way come with the flush; what the
            // change did to rows, no flush would bring.
            if (change.name != "a trigger that writes another table") CHECK(r.all() == m.all());
            link.flush();
            CHECK(r.all() == m.all());
        }
    }
}

TEST_CASE("schema change: a flush inside a transaction that is then undone") {
    // The master looks at the schema while the change may still be undone.
    // After the rollback the same count of changes stands for others.
    const std::string again = "DROP TABLE t; " + kT + "; CREATE INDEX t_x ON t (x)";
    DB m, r;
    for (auto* db : {&m, &r}) db->exec(kTables);
    m.exec(kRows);
    Master master(m, {});
    Replica replica(r, adopting());
    Link link{&master, &replica, 0, {}};
    link.converge();
    m.exec("BEGIN; CREATE VIEW v1 AS SELECT 1; CREATE VIEW v2 AS SELECT 1; CREATE VIEW v3 AS SELECT 1");
    (void)master.flush();
    m.exec("ROLLBACK");
    m.exec(again);
    link.flush();
    CHECK(replica.state() == Replica::State::Live);
    CHECK(r.all() == m.all());
}

TEST_CASE("schema change: in the middle of a round") {
    for (const auto& change : kChanges) {
        CAPTURE(change.name);
        DB m, r;
        for (auto* db : {&m, &r}) db->exec(kTables + kRows);
        // One bucket differs, so the round asks for that one alone. What the
        // change does to the others, no row hash will say.
        r.exec("UPDATE a SET v = 'stale'");
        std::string log;
        Master master(m, {});
        Replica replica(r, adopting(&log));
        Link link{&master, &replica, 0, {}};
        link.mid_round = [&] {
            m.exec("UPDATE t SET x = 'since' WHERE id = 2");
            m.exec(change.sql);
        };
        CHECK_NOTHROW(link.converge());
        CAPTURE(log);
        CHECK(replica.state() == Replica::State::Live);
        // The master did not have to be flushed for the round to be right.
        CHECK(r.all() == m.all());
        CHECK_NOTHROW(link.flush());
        CHECK(r.all() == m.all());
        CHECK(replica.current_seq() == master.current_seq());
    }
}

TEST_CASE("schema change: made by another connection") {
    // Of this process alone: another checkout, or a part of the suite run
    // beside this one, must not remove it.
    const std::string own = "test_schema_change_other_" + std::to_string(::getpid()) + ".db";
    const char* path = own.c_str();
    for (bool resync : {true, false}) {
        for (const auto& change : kChanges) {
            CAPTURE(change.name);
            CAPTURE(resync);
            std::remove(path);
            {
                DB m(path), other(path), r;
                for (auto* db : {&m, &r}) db->exec(kTables);
                m.exec(kRows);
                std::string log;
                MasterConfig config;
                config.resync_on_foreign_commit = resync;
                Master master(m, config);
                Replica replica(r, adopting(&log));
                Link link{&master, &replica, 0, {}};
                link.converge();
                m.exec("INSERT INTO t VALUES (4, '4', '4'); DELETE FROM t WHERE id = 4");
                // Its schema alone, so only the schema can tell the master.
                other.exec(change.sql);
                CHECK_NOTHROW(link.flush());
                CAPTURE(log);
                CHECK(replica.state() == Replica::State::Live);
                CHECK(replica.current_seq() == master.current_seq());
                // A schema change by another connection is always noticed.
                // Rows it wrote are only looked for when the master is told
                // to, and a new trigger touches none itself.
                if (resync || change.name != "a trigger that writes another table") {
                    CHECK(r.all() == m.all());
                }
            }
            std::remove(path);
        }
    }
}

TEST_CASE("schema change: to tables a channel does not carry costs it nothing") {
    DB m, r;
    for (auto* db : {&m, &r}) db->exec(kTables);
    m.exec(kRows);
    MasterConfig out;
    out.table_filter = std::set<std::string>{"a", "t"};
    ReplicaConfig in = adopting();
    in.table_filter = out.table_filter;
    Master master(m, out);
    Replica replica(r, in);
    Link link{&master, &replica, 0, {}};
    link.converge();
    for (std::string sql : {"CREATE TABLE u (id INTEGER PRIMARY KEY, v TEXT UNIQUE)",
                            "CREATE INDEX u_v ON u (v)", "CREATE VIEW w AS SELECT * FROM t",
                            "ALTER TABLE u ADD COLUMN more TEXT", "DROP TABLE u",
                            "ALTER TABLE z RENAME TO z2",
                            // Of a table it carries, but not of its rows.
                            "CREATE INDEX t_y ON t (y)", "DROP INDEX t_y",
                            "CREATE TABLE u (id INTEGER PRIMARY KEY); CREATE TABLE u2 (id INTEGER PRIMARY KEY); "
                            "CREATE INDEX u2_i ON u2 (id)",
                            "CREATE TABLE u3 (id INTEGER PRIMARY KEY); ALTER TABLE u2 ADD COLUMN w TEXT"}) {
        CAPTURE(sql);
        const int before = link.rounds;
        const auto seq = master.current_seq();
        m.exec("INSERT INTO t (x) VALUES ('x')");
        m.exec(sql);
        m.exec("UPDATE t SET y = 'y' WHERE id = 1");
        link.flush();
        CHECK(link.rounds == before);
        CHECK(master.current_seq() == seq + 1);
        CHECK(r.text("SELECT * FROM t") == m.text("SELECT * FROM t"));
    }
}

TEST_CASE("schema change: inside the caller's transaction, whichever way it ends") {
    for (const char* end : {"COMMIT", "ROLLBACK"}) {
        CAPTURE(end);
        DB m, r;
        for (auto* db : {&m, &r}) db->exec(kTables);
        m.exec(kRows);
        Master master(m, {});
        Replica replica(r, adopting());
        Link link{&master, &replica, 0, {}};
        link.converge();
        m.exec("BEGIN; ALTER TABLE t DROP COLUMN y");
        // Asked for the schema while it may still be undone.
        (void)master.schema_version();
        m.exec(end);
        if (std::string(end) == "ROLLBACK") {
            // The same count of changes, and another one.
            m.exec("ALTER TABLE t ADD COLUMN w TEXT");
        }
        m.exec("INSERT INTO t (id, x) VALUES (6, '6')");
        link.flush();
        CHECK(replica.schema_version() == master.schema_version());
        CHECK(r.all() == m.all());
    }
}

// ── Adopting a schema more than once ────────────────────────────────

namespace {

const std::string kV1 = "CREATE TABLE t (id INTEGER PRIMARY KEY, x TEXT);";
const std::string kV2 = "CREATE TABLE t (id INTEGER PRIMARY KEY, x TEXT, y TEXT);";
/// A column in the middle, so that SQLite needs the table rebuilt.
const std::string kV3 = "CREATE TABLE t (id INTEGER PRIMARY KEY, w TEXT, x TEXT, y TEXT);";

/// Adopt `sql`, for the tables in `filter` or for all. What went wrong, or "".
std::string adopt(sqlite3* db, const std::string& sql, std::optional<std::set<std::string>> filter,
                  bool tables_only = false) {
    std::string log;
    const bool ok = detail::auto_migrate_schema(db, sql, filter ? &*filter : nullptr, keep_errors(log),
                                                tables_only);
    return ok ? "" : log.empty() ? "failed and did not say why" : log;
}

/// A virtual table with one column and no rows: the test build has no FTS5.
int nothing_connect(sqlite3* db, void*, int, const char* const*, sqlite3_vtab** out, char**) {
    *out = new sqlite3_vtab{};
    return sqlite3_declare_vtab(db, "CREATE TABLE x (v)");
}
int nothing_gone(sqlite3_vtab* t) { delete t; return SQLITE_OK; }
const sqlite3_module kNothing = [] {
    sqlite3_module m{};
    m.xCreate = m.xConnect = nothing_connect;
    m.xDisconnect = m.xDestroy = nothing_gone;
    m.xBestIndex = [](sqlite3_vtab*, sqlite3_index_info*) { return SQLITE_OK; };
    m.xOpen = [](sqlite3_vtab*, sqlite3_vtab_cursor** c) { *c = new sqlite3_vtab_cursor{}; return SQLITE_OK; };
    m.xClose = [](sqlite3_vtab_cursor* c) { delete c; return SQLITE_OK; };
    m.xFilter = [](sqlite3_vtab_cursor*, int, const char*, int, sqlite3_value**) { return SQLITE_OK; };
    m.xNext = [](sqlite3_vtab_cursor*) { return SQLITE_OK; };
    m.xEof = [](sqlite3_vtab_cursor*) { return 1; };
    m.xColumn = [](sqlite3_vtab_cursor*, sqlite3_context*, int) { return SQLITE_OK; };
    m.xRowid = [](sqlite3_vtab_cursor*, sqlite3_int64*) { return SQLITE_OK; };
    return m;
}();

std::string columns(const DB& db, const std::string& table) {
    return db.text("SELECT group_concat(name) FROM pragma_table_info('" + table + "')");
}

}  // namespace

TEST_CASE("schema change: what is done to a table the channel does not carry is no drift") {
    struct Local { std::string name, first, then; };
    const std::vector<Local> locals = {
        {"a table made", "", "CREATE TABLE mine (id INTEGER PRIMARY KEY, v TEXT); INSERT INTO mine VALUES (1, 'v')"},
        {"a table altered", "CREATE TABLE mine (id INTEGER PRIMARY KEY, v TEXT); INSERT INTO mine VALUES (1, 'v')",
         "ALTER TABLE mine ADD COLUMN w TEXT DEFAULT 'w'"},
        {"a table dropped", "CREATE TABLE mine (id INTEGER PRIMARY KEY)", "DROP TABLE mine"},
        {"a table with no key", "", "CREATE TABLE mine (v TEXT); INSERT INTO mine VALUES ('v')"},
        {"an index", "CREATE TABLE mine (id INTEGER PRIMARY KEY, v TEXT)", "CREATE INDEX mine_v ON mine (v)"},
        {"a view of the table", "", "CREATE VIEW seen AS SELECT id, x FROM t"},
        {"a trigger that reads the table", "CREATE TABLE mine (id INTEGER PRIMARY KEY, v TEXT)",
         "CREATE TRIGGER mine_ai AFTER INSERT ON mine BEGIN UPDATE mine SET v = (SELECT max(x) FROM t) WHERE id = new.id; END"},
        {"a table that refers to it", "",
         "CREATE TABLE mine (id INTEGER PRIMARY KEY, t INTEGER REFERENCES t (id) ON DELETE CASCADE); INSERT INTO mine VALUES (1, 1)"},
        {"a virtual table", "", "CREATE VIRTUAL TABLE mine USING empty_rows"},
        {"a table WITHOUT ROWID", "", "CREATE TABLE mine (k TEXT PRIMARY KEY) WITHOUT ROWID; INSERT INTO mine VALUES ('k')"},
    };
    const std::set<std::string> only{"t"};
    for (const auto& local : locals) {
        // By a first adoption that had something to do, and one that had not.
        for (bool had_it : {false, true}) {
            for (bool in_transaction : {false, true}) {
                CAPTURE(local.name);
                CAPTURE(had_it);
                CAPTURE(in_transaction);
                DB db;
                sqlite3_create_module(db, "empty_rows", &kNothing, nullptr);
                db.exec("PRAGMA foreign_keys = ON");
                db.exec(local.first);
                if (had_it) db.exec(kV1);
                REQUIRE(adopt(db, kV1, only) == "");
                db.exec("INSERT INTO t VALUES (1, 'x1')");
                db.exec(local.then);
                auto others = [&] {
                    return db.text("SELECT type, name, sql FROM sqlite_master WHERE tbl_name <> 't' AND "
                                   "name NOT GLOB '_sql*' AND name NOT GLOB 'sqlite_*' ORDER BY type, name");
                };
                const auto before = others();
                const auto rows = db.text("SELECT * FROM mine");
                // Rebuilding a table others refer to with ON DELETE takes
                // foreign keys off, which SQLite does not do in a transaction.
                const bool stuck = in_transaction && local.name == "a table that refers to it";
                for (const auto& [next, want] : {std::pair{kV2, "id,x,y\n"}, {kV3, "id,w,x,y\n"}}) {
                    if (in_transaction) db.exec("BEGIN");
                    const auto why = adopt(db, next, only);
                    if (in_transaction) db.exec("COMMIT");
                    if (stuck && next == kV3) {
                        CHECK(why.find("mine") != std::string::npos);
                        CHECK(columns(db, "t") == "id,x,y\n");
                    } else {
                        CHECK(why == "");
                        CHECK(columns(db, "t") == want);
                    }
                    CHECK(others() == before);
                    CHECK(db.text("SELECT * FROM mine") == rows);
                    CHECK(db.text("SELECT id, x FROM t") == "1|x1\n");
                    CHECK(db.text("PRAGMA foreign_keys") == "1\n");
                }
            }
        }
    }
}

TEST_CASE("schema change: channels that share a database adopt in any order") {
    DB db;
    const std::set<std::string> a{"t"}, b{"u"};
    const std::string u1 = "CREATE TABLE u (id INTEGER PRIMARY KEY);";
    const std::string u2 = "CREATE TABLE u (id INTEGER PRIMARY KEY, v TEXT); CREATE INDEX u_v ON u (v);";
    CHECK(adopt(db, kV1, a) == "");
    CHECK(adopt(db, u1, b) == "");
    db.exec("CREATE TABLE mine (id INTEGER PRIMARY KEY)");
    CHECK(adopt(db, kV2, a) == "");
    CHECK(adopt(db, u2, b) == "");
    CHECK(adopt(db, kV3, a) == "");
    // A table goes over to the other channel, and is known there still.
    db.exec("CREATE TABLE mine2 (id INTEGER PRIMARY KEY); ALTER TABLE t ADD COLUMN here TEXT");
    CHECK(adopt(db, kV2 + u2, std::set<std::string>{"t", "u"}).find("'t'") != std::string::npos);
    CHECK(columns(db, "t") == "id,w,x,y,here\n");
}

TEST_CASE("schema change: a carried table changed here is still refused, by name, and nothing is undone") {
    for (std::string drift : {"ALTER TABLE t ADD COLUMN here TEXT", "CREATE INDEX t_here ON t (x)",
                              "CREATE TRIGGER t_here AFTER INSERT ON t BEGIN SELECT 1; END",
                              "DROP TABLE t; CREATE TABLE t (id INTEGER PRIMARY KEY, x INTEGER)"}) {
        for (bool filtered : {true, false}) {
            CAPTURE(drift);
            CAPTURE(filtered);
            DB db;
            auto only = filtered ? std::optional(std::set<std::string>{"t"}) : std::nullopt;
            REQUIRE(adopt(db, kV1, only) == "");
            db.exec(drift);
            const auto before = db.text("SELECT name, sql FROM sqlite_master ORDER BY name");
            const auto why = adopt(db, kV2, only);
            CHECK(why.find("drift") != std::string::npos);
            CHECK(why.find("'t'") != std::string::npos);
            CHECK(db.text("SELECT name, sql FROM sqlite_master ORDER BY name") == before);
            // Again, and the same: being refused does not clear it.
            CHECK(adopt(db, kV2, only) == why);
        }
    }
    // Dropped here: there is nothing to undo, and it comes back.
    DB db;
    REQUIRE(adopt(db, kV1, std::set<std::string>{"t"}) == "");
    db.exec("DROP TABLE t; CREATE TABLE mine (id INTEGER PRIMARY KEY)");
    CHECK(adopt(db, kV2, std::set<std::string>{"t"}) == "");
    CHECK(columns(db, "t") == "id,x,y\n");
}

TEST_CASE("schema change: a replica of every table keeps what cannot be replicated, and names what can") {
    DB db;
    REQUIRE(adopt(db, kV1 + "CREATE VIEW s AS SELECT x FROM t;", std::nullopt) == "");
    db.exec("CREATE TABLE log (line TEXT); INSERT INTO log VALUES ('kept')");
    db.exec("CREATE VIEW mine AS SELECT id FROM t");
    CHECK(adopt(db, kV3 + "CREATE VIEW s AS SELECT x, y FROM t;", std::nullopt) == "");
    CHECK(columns(db, "t") == "id,w,x,y\n");
    CHECK(columns(db, "s") == "x,y\n");
    CHECK(db.text("SELECT * FROM log") == "kept\n");
    CHECK(columns(db, "mine") == "id\n");
    // The master drops its view, and the one here stays.
    CHECK(adopt(db, kV3 + "CREATE INDEX t_w ON t (w);", std::nullopt) == "");
    CHECK(columns(db, "s") == "NULL\n");
    CHECK(columns(db, "mine") == "id\n");
    // A table with a key is one it would take from the master, who has none:
    // it is not thrown away for that.
    db.exec("CREATE TABLE notes (id INTEGER PRIMARY KEY, v TEXT); INSERT INTO notes VALUES (1, 'only copy')");
    CHECK(adopt(db, kV2, std::nullopt).find("'notes'") != std::string::npos);
    CHECK(db.text("SELECT v FROM notes") == "only copy\n");
    CHECK(columns(db, "t") == "id,w,x,y\n");
}

TEST_CASE("schema change: an adoption that fails leaves the schema and its record, and works when its cause is gone") {
    DB db;
    const std::set<std::string> only{"t"};
    REQUIRE(adopt(db, kV2, only) == "");
    db.exec("INSERT INTO t VALUES (1, 'same', ''), (2, 'same', ''); CREATE TABLE mine (id INTEGER PRIMARY KEY)");
    const auto before = db.text("SELECT name, sql FROM sqlite_master ORDER BY name");
    const auto kept = db.text("SELECT * FROM _sqlpipe_meta ORDER BY key");
    const std::string next = kV3 + "CREATE UNIQUE INDEX t_one ON t (x);";
    CHECK(adopt(db, next, only).find("t_one") != std::string::npos);
    CHECK(db.text("SELECT name, sql FROM sqlite_master ORDER BY name") == before);
    CHECK(db.text("SELECT * FROM _sqlpipe_meta ORDER BY key") == kept);
    CHECK(sqlite3_get_autocommit(db) != 0);
    db.exec("DELETE FROM t WHERE id = 2");
    CHECK(adopt(db, next, only) == "");
    CHECK(columns(db, "t") == "id,w,x,y\n");
}

TEST_CASE("schema change: a store v0.42 adopted into, with a table made since, adopts again") {
    DB db;
    const std::set<std::string> only{"t"};
    REQUIRE(adopt(db, kV1, only) == "");
    db.exec("DELETE FROM _sqlpipe_meta WHERE key GLOB 'adopted*'");
    db.exec("CREATE TABLE mine (id INTEGER PRIMARY KEY)");
    CHECK(adopt(db, kV2, only) == "");
    CHECK(columns(db, "t") == "id,x,y\n");
}

TEST_CASE("schema change: a running replica adopts each version, whatever the application makes in between") {
    DB m, r;
    m.exec(kTables + kRows);
    MasterConfig out;
    out.table_filter = std::set<std::string>{"a", "t"};
    std::string log;
    ReplicaConfig in = adopting(&log);
    in.table_filter = out.table_filter;
    Master master(m, out);
    Replica replica(r, in);
    Link link{&master, &replica, 0, {}};
    link.converge();
    for (int n = 0; n < 4; ++n) {
        CAPTURE(n);
        const auto c = std::to_string(n);
        r.exec("CREATE TABLE local" + c + " (id INTEGER PRIMARY KEY); INSERT INTO local" + c + " VALUES (1)");
        m.exec("ALTER TABLE t ADD COLUMN c" + c + " TEXT DEFAULT 'd'; INSERT INTO t (x) VALUES ('" + c + "')");
        link.flush();
        CAPTURE(log);
        CHECK(replica.state() == Replica::State::Live);
        CHECK(r.text("SELECT * FROM t") == m.text("SELECT * FROM t"));
        CHECK(r.text("SELECT * FROM local" + c) == "1\n");
    }
}

TEST_CASE("schema change: a protocol-7 master, which names no index, view or trigger, costs the replica none of its own") {
    // The table is rebuilt, and what stands on it with it.
    DB db;
    db.exec(kV2 + "CREATE INDEX t_x ON t (x); CREATE INDEX t_y ON t (y); CREATE VIEW s AS SELECT x FROM t;"
            "CREATE TABLE seen (id INTEGER PRIMARY KEY, x TEXT);"
            "CREATE TRIGGER t_ai AFTER INSERT ON t BEGIN INSERT INTO seen (x) VALUES (new.x); END");
    CHECK(adopt(db, "CREATE TABLE t (id INTEGER PRIMARY KEY, w TEXT, x TEXT);", std::set<std::string>{"t"}, true) == "");
    CHECK(columns(db, "t") == "id,w,x\n");
    CHECK(db.text("SELECT name FROM sqlite_master WHERE name GLOB 't_*' ORDER BY name") == "t_ai\nt_x\n");
    db.exec("INSERT INTO t (x) VALUES ('new')");
    CHECK(db.text("SELECT x FROM s") == "new\n");
    CHECK(db.text("SELECT x FROM seen") == "new\n");
}

// ── Every way a Master is used ──────────────────────────────────────

namespace {

/// The changes after which the tables read as before: any replica, whatever
/// its policy, should go on.
std::vector<Change> same_again() {
    std::vector<Change> out;
    for (const auto& c : kChanges) if (c.same) out.push_back(c);
    return out;
}

}  // namespace

TEST_CASE("schema change: unseen in the schema, for a replica that refuses changes, a filter, a scope, small buckets, no hash cache") {
    for (std::string way : {"refuse", "filter", "scope", "small buckets", "no cache", "auto flush"}) {
        for (const auto& change : same_again()) {
            CAPTURE(way);
            CAPTURE(change.name);
            DB m, r;
            for (auto* db : {&m, &r}) db->exec(kTables);
            m.exec(kRows);
            MasterConfig out;
            ReplicaConfig in;
            std::deque<Message> pushed;
            if (way == "filter") out.table_filter = in.table_filter = std::set<std::string>{"a", "t"};
            if (way == "small buckets") out.bucket_size = in.bucket_size = 1;
            if (way == "no cache") out.incremental_hashes = in.incremental_hashes = false;
            if (way == "auto flush") {
                out.on_flush = [&](const std::vector<OutMessage>& msgs) {
                    for (auto& o : msgs) pushed.push_back(Link::wire(o.msg));
                };
            }
            Master master(m, out);
            MasterView view(master);
            Replica replica(r, in);
            const bool scoped = way == "scope";
            if (scoped) replica.set_scope(Scope{}.whole("a").whole("t").whole("z"));
            int rounds = 0;
            auto pump = [&](std::vector<OutMessage> down) {
                for (auto& d : down) pushed.push_back(Link::wire(d.msg));
                for (int steps = 0; !pushed.empty(); ++steps) {
                    REQUIRE(steps < 200);
                    auto msg = std::move(pushed.front());
                    pushed.pop_front();
                    for (auto& up : replica.handle_message(msg).messages) {
                        if (std::holds_alternative<BucketHashesMsg>(up.msg)) ++rounds;
                        auto answer = scoped ? view.handle_message(Link::wire(up.msg))
                                             : master.handle_message(Link::wire(up.msg));
                        for (auto& d : answer) pushed.push_back(Link::wire(d.msg));
                    }
                }
            };
            auto flush = [&] { auto f = master.flush(); pump(scoped ? view.filter(f) : f); };
            for (auto& up : replica.converge()) {
                pump(scoped ? view.handle_message(Link::wire(up.msg)) : master.handle_message(Link::wire(up.msg)));
            }
            auto agree = [&] {
                for (std::string t : {"a", "t", "z"}) {
                    if (t == "z" && way == "filter") continue;
                    CHECK(r.text("SELECT * FROM " + t) == m.text("SELECT * FROM " + t));
                }
                CHECK(replica.state() == Replica::State::Live);
                CHECK(replica.current_seq() == master.current_seq());
            };
            agree();
            m.exec("INSERT INTO t VALUES (4, '4', '4'); UPDATE a SET v = 'other' WHERE id = 1");
            m.exec(change.sql);
            if (way == "auto flush") {
                // Nobody calls flush: the next write through the Master does.
                master.exec("INSERT INTO a (v) VALUES ('after')");
                pump({});
            } else {
                m.exec("INSERT INTO a (v) VALUES ('after')");
                flush();
            }
            agree();
            const int before = rounds;
            if (way == "auto flush") { master.exec("DELETE FROM a WHERE v = 'after'"); pump({}); }
            else { m.exec("DELETE FROM a WHERE v = 'after'"); flush(); }
            agree();
            CHECK(rounds == before);
        }
    }
}

TEST_CASE("schema change: a partitioned table made again takes away what the master brought, and nothing of the replica's own") {
    const std::string table = "CREATE TABLE p (id INTEGER PRIMARY KEY, sqlpipe_origin TEXT NOT NULL, v TEXT)";
    for (const auto& change : std::vector<std::string>{"DROP TABLE p; " + table + "; INSERT INTO p VALUES (2, 'hub', 'new')",
                               "CREATE TABLE n (id INTEGER PRIMARY KEY, sqlpipe_origin TEXT NOT NULL, v TEXT);"
                               "INSERT INTO n SELECT * FROM p WHERE id = 1; DROP TABLE p; ALTER TABLE n RENAME TO p",
                               "ALTER TABLE p DROP COLUMN v; ALTER TABLE p ADD COLUMN v TEXT"}) {
        CAPTURE(change);
        DB m, r;
        for (auto* db : {&m, &r}) db->exec(table);
        m.exec("INSERT INTO p VALUES (1, 'hub', 'a'), (2, 'hub', 'b')");
        r.exec("INSERT INTO p VALUES (100, 'pad', 'mine')");
        ReplicaConfig in;
        in.origin = Origin::except("pad");
        Master master(m, {});
        Replica replica(r, in);
        Link link{&master, &replica, 0, {}};
        link.converge();
        const std::string hubs = "SELECT * FROM p WHERE sqlpipe_origin = 'hub' ORDER BY id";
        REQUIRE(r.text(hubs) == m.text(hubs));
        m.exec("INSERT INTO p VALUES (3, 'hub', 'c'); DELETE FROM p WHERE id = 3");
        m.exec(change);
        link.flush();
        CHECK(replica.state() == Replica::State::Live);
        CHECK(r.text(hubs) == m.text(hubs));
        CHECK(r.text("SELECT * FROM p WHERE id = 100") == "100|pad|mine\n");
    }
}

TEST_CASE("schema change: through a relay, to a sink that hears only what the relay forwards") {
    for (const auto& change : same_again()) {
        CAPTURE(change.name);
        DB m, mid, r;
        for (auto* db : {&m, &mid, &r}) db->exec(kTables);
        m.exec(kRows);
        Master master(m, {});
        Relay relay(mid);
        Replica sink(r, {});
        std::deque<Message> down;
        relay.add_sink([&](const OutMessage& o) { down.push_back(Link::wire(o.msg)); });
        auto drain = [&] {
            for (int steps = 0; !down.empty(); ++steps) {
                REQUIRE(steps < 200);
                auto msg = std::move(down.front());
                down.pop_front();
                for (auto& up : sink.handle_message(msg).messages)
                    for (auto& d : relay.handle_downstream(Link::wire(up.msg))) down.push_back(Link::wire(d.msg));
            }
        };
        std::function<void(const std::vector<OutMessage>&)> upstream = [&](const auto& msgs) {
            for (auto& o : msgs)
                for (auto& up : relay.handle_upstream(Link::wire(o.msg)))
                    upstream(master.handle_message(Link::wire(up.msg)));
        };
        upstream(master.handle_message(relay.hello().msg));
        for (auto& d : relay.handle_downstream(sink.hello().msg)) down.push_back(Link::wire(d.msg));
        drain();
        REQUIRE(r.all() == m.all());
        m.exec("INSERT INTO t VALUES (4, '4', '4')");
        m.exec(change.sql);
        m.exec("INSERT INTO a (v) VALUES ('after')");
        upstream(master.flush());
        CHECK(mid.all() == m.all());
        drain();
        CHECK(sink.state() == Replica::State::Live);
        CHECK(r.all() == m.all());
    }
}

TEST_CASE("schema change: on one side of a peer, whose other direction goes on") {
    for (const auto& change : same_again()) {
        CAPTURE(change.name);
        const std::string theirs = "CREATE TABLE s (id INTEGER PRIMARY KEY, v TEXT);";
        DB c, s;
        for (auto* db : {&c, &s}) db->exec(kTables + theirs);
        c.exec(kRows);
        PeerConfig cc, sc;
        cc.approve_any_ownership = true;  // the tests own both ends
        sc.approve_any_ownership = true;  // the tests own both ends
        cc.owned_tables = {"a", "t", "z"};
        sc.role = PeerRole::Server;
        sc.approve_ownership = [](const std::set<std::string>&) { return true; };
        Peer client(c, cc), server(s, sc);
        auto talk = [&](std::vector<PeerOutMessage> msgs, bool to_server) {
            for (int n = 0; !msgs.empty(); to_server = !to_server) {
                REQUIRE(++n < 200);
                std::vector<PeerOutMessage> next;
                for (auto& o : msgs)
                    for (auto& a : (to_server ? server : client).handle_message(o.msg).messages) next.push_back(a);
                msgs = std::move(next);
            }
        };
        talk(client.start(), true);
        REQUIRE(s.all() == c.all());
        c.exec("INSERT INTO t VALUES (4, '4', '4')");
        c.exec(change.sql);
        s.exec("INSERT INTO s VALUES (1, 'back')");
        talk(server.flush(), false);
        talk(client.flush(), true);
        CHECK(client.state() == Peer::State::Live);
        CHECK(server.state() == Peer::State::Live);
        CHECK(s.all() == c.all());
        CHECK(c.text("SELECT v FROM s") == "back\n");
    }
}

TEST_CASE("schema change: a table that cannot be replicated is refused by name, and once it is gone nothing was lost") {
    DB m, r;
    for (auto* db : {&m, &r}) db->exec(kTables);
    m.exec(kRows);
    Master master(m, {});
    Replica replica(r, adopting());
    Link link{&master, &replica, 0, {}};
    link.converge();
    m.exec("INSERT INTO t VALUES (4, '4', '4'); CREATE TABLE k (k TEXT PRIMARY KEY) WITHOUT ROWID; INSERT INTO k VALUES ('k')");
    for (int n = 0; n < 2; ++n) {
        try { link.flush(); FAIL("not refused"); }
        catch (const Error& e) { CHECK(std::string(e.what()).find("k") != std::string::npos); }
    }
    m.exec("DROP TABLE k; UPDATE t SET x = 'later' WHERE id = 1");
    CHECK_NOTHROW(link.flush());
    CHECK(replica.state() == Replica::State::Live);
    CHECK(r.all() == m.all());
}

TEST_CASE("schema change: a row of another origin is still refused when the session can no longer name it") {
    for (std::string change : {"DROP TABLE q", "BEGIN; ALTER TABLE p ADD COLUMN w TEXT; "
                               "INSERT INTO p VALUES (3, 'hub', 'x', 'y'); ROLLBACK"}) {
        CAPTURE(change);
        const std::string table = "CREATE TABLE p (id INTEGER PRIMARY KEY, sqlpipe_origin TEXT NOT NULL, v TEXT);";
        DB m, r;
        for (auto* db : {&m, &r}) db->exec(table + "CREATE TABLE q (id INTEGER PRIMARY KEY, sqlpipe_origin TEXT NOT NULL)");
        MasterConfig out;
        out.origin = Origin::fixed("hub");
        ReplicaConfig in = adopting();
        in.origin = Origin::fixed("hub");
        Master master(m, out);
        Replica replica(r, in);
        Link link{&master, &replica, 0, {}};
        link.converge();
        m.exec("INSERT INTO p VALUES (1, 'hub', 'mine'), (2, 'else', 'stray'); INSERT INTO q VALUES (1, 'hub')");
        m.exec(change);
        for (int n = 0; n < 2; ++n) {
            try { link.flush(); FAIL("not refused"); }
            catch (const Error& e) { CAPTURE(std::string(e.what())); CHECK(std::string(e.what()).find("else") != std::string::npos); }
        }
        m.exec("DELETE FROM p WHERE id = 2");
        CHECK_NOTHROW(link.flush());
        CHECK(replica.state() == Replica::State::Live);
        CHECK(r.text("SELECT * FROM p") == "1|hub|mine\n");
    }
}

TEST_CASE("schema change: the last index, trigger or view the master drops goes, and is not tried again") {
    // "None" is news from a master that names them, and no news from one on
    // protocol 7 (the test above).
    DB m, r;
    m.exec(kV2 + "CREATE INDEX t_x ON t (x); CREATE VIEW s AS SELECT x FROM t;"
           "CREATE TRIGGER t_ai AFTER INSERT ON t BEGIN SELECT 1; END; INSERT INTO t VALUES (1, 'x', 'y')");
    std::string log;
    Master master(m, {});
    Replica replica(r, adopting(&log));
    Link link{&master, &replica, 0, {}};
    link.converge();
    if (replica.state() != Replica::State::Live) link.converge();
    auto objects = [](const DB& db) {
        return db.text("SELECT type, name FROM sqlite_master WHERE name GLOB '[st]*' AND "
                       "name NOT GLOB 'sqlite*' ORDER BY name");
    };
    REQUIRE(objects(r) == objects(m));
    // The fingerprint is of the tables, so what stands on them travels with
    // the next change to one.
    for (std::string drop : {"DROP TRIGGER t_ai", "DROP VIEW s", "DROP INDEX t_x"}) {
        CAPTURE(drop);
        m.exec(drop + "; ALTER TABLE t ADD COLUMN more" + std::to_string(link.rounds) + " TEXT;"
               "INSERT INTO t (x) VALUES ('more')");
        const int before = link.rounds;
        link.flush();
        CAPTURE(log);
        CHECK(objects(r) == objects(m));
        CHECK(replica.state() == Replica::State::Live);
        CHECK(replica.schema_version() == master.schema_version());
        CHECK(link.rounds - before <= 1);
        m.exec("INSERT INTO t (x) VALUES ('and more')");
        const int settled = link.rounds;
        link.flush();
        CHECK(link.rounds == settled);
        CHECK(r.text("SELECT * FROM t") == m.text("SELECT * FROM t"));
    }
}

TEST_CASE("schema change: a default that says who or when is the master's to give, and in a shared table nobody's") {
    const std::string v1 = "CREATE TABLE t (id INTEGER PRIMARY KEY, sqlpipe_origin TEXT NOT NULL, v TEXT)";
    const std::string v2 = "CREATE TABLE t (id INTEGER PRIMARY KEY, sqlpipe_origin TEXT NOT NULL, v TEXT,"
                           " at TEXT NOT NULL DEFAULT (strftime('%Y', 'now') || 'here'))";
    for (bool shared : {false, true}) {
        CAPTURE(shared);
        DB m, r;
        for (auto* db : {&m, &r}) db->exec(v1);
        m.exec("INSERT INTO t VALUES (1, 'hub', 'a')");
        ReplicaConfig in = adopting();
        std::string log;
        in.on_log = keep_errors(log);
        if (shared) in.origin = Origin::except("pad");
        Master master(m, {});
        Replica replica(r, in);
        Link link{&master, &replica, 0, {}};
        link.converge();
        if (shared) r.exec("INSERT INTO t VALUES (100, 'pad', 'mine')");
        const auto before = r.all();
        m.exec("ALTER TABLE t RENAME TO old; " + v2 + "; INSERT INTO t SELECT *, 'the hub''s' FROM old; DROP TABLE old");
        try { link.flush(); } catch (const Error&) {}
        CAPTURE(log);
        if (shared) {
            CHECK(replica.state() == Replica::State::Error);
            CHECK(log.find("'at'") != std::string::npos);
            CHECK(r.all() == before);
        } else {
            CHECK(replica.state() == Replica::State::Live);
            CHECK(r.all() == m.all());
        }
    }
}

TEST_CASE("schema change: rows a table lost with it are found even when the notice is not delivered") {
    // The notice is for replicas that hear it. One that does not meets the
    // gap at the next changeset, as a protocol-7 replica always does.
    for (const auto& change : same_again()) {
        CAPTURE(change.name);
        DB m, r;
        for (auto* db : {&m, &r}) db->exec(kTables);
        m.exec(kRows);
        Master master(m, {});
        Replica replica(r, {});
        Link link{&master, &replica, 0, {}};
        link.converge();
        m.exec("INSERT INTO t VALUES (4, '4', '4')");
        m.exec(change.sql);
        m.exec("INSERT INTO a (v) VALUES ('after')");
        auto down = master.flush();
        std::erase_if(down, [](const OutMessage& o) { return std::holds_alternative<ErrorMsg>(o.msg); });
        link.to_replica(down);
        m.exec("INSERT INTO a (v) VALUES ('next')");
        link.flush();
        CHECK(r.all() == m.all());
        CHECK(replica.current_seq() == master.current_seq());
    }
}

TEST_CASE("a NeedBuckets that arrives twice in an open round is ignored") {
    DB m, r;
    for (auto* db : {&m, &r}) db->exec(kTables);
    m.exec(kRows);
    Master master(m, {});
    Replica replica(r, {});
    auto down = master.handle_message(replica.converge()[0].msg);
    REQUIRE(down.size() == 1);
    auto up = replica.handle_message(down[0].msg).messages;
    CHECK(up.size() == 1);
    CHECK(replica.handle_message(down[0].msg).messages.empty());
    CHECK(replica.state() == Replica::State::DiffRows);
    for (auto& d : master.handle_message(up[0].msg)) replica.handle_message(d.msg);
    CHECK(replica.state() == Replica::State::Live);
    CHECK(r.all() == m.all());
}

// ── A Master opened again (Jevons upgrade review, 2026-12-21) ───────

TEST_CASE("reopened master: a Live replica whose link stayed up is told at the next flush, not at the next write") {
    for (bool tracked_write : {false, true}) {
        CAPTURE(tracked_write);
        DB m, r;
        for (auto* db : {&m, &r}) db->exec(kTables);
        m.exec(kRows);
        std::optional<Master> master(std::in_place, m, MasterConfig{});
        Replica replica(r, {});
        Link link{&*master, &replica, 0, {}};
        link.converge();
        // Committed, and the process stops before it is flushed.
        m.exec("INSERT INTO t VALUES (4, 'unsent', '')");
        master.reset();
        master.emplace(m, MasterConfig{});
        link.master = &*master;
        if (tracked_write) m.exec("INSERT INTO a (v) VALUES ('next')");
        link.flush();
        CHECK(r.all() == m.all());
        CHECK(replica.state() == Replica::State::Live);
        CHECK(replica.current_seq() == master->current_seq());
        // Once.
        const int rounds = link.rounds;
        CHECK(master->flush().empty());
        m.exec("INSERT INTO a (v) VALUES ('later')");
        link.flush();
        CHECK(link.rounds == rounds);
    }
    // A replica that has compared with the new master meets no second round
    // when the first thing flushed is a write; and a first master says nothing.
    DB m, r;
    for (auto* db : {&m, &r}) db->exec(kTables);
    { Master first(m, {}); CHECK(first.flush().empty()); }
    Master master(m, {});
    Replica replica(r, {});
    Link link{&master, &replica, 0, {}};
    link.converge();
    const int rounds = link.rounds;
    m.exec(kRows);
    link.flush();
    CHECK(link.rounds == rounds);
    CHECK(r.all() == m.all());
}

// ── The receiver ────────────────────────────────────────────────────
//
// The same hole from the other side. A sequence says which of the master's
// changes were applied here, and a schema change takes rows away without
// touching it. So a Replica looks at the schema wherever it begins to work,
// and one whose rows may have moved compares.

namespace {

/// What another program, or this one, does to a table a Replica carries.
/// Each ends with the tables as they were.
std::vector<Change> on_the_receiver() {
    auto out = same_again();
    out.push_back({"drop and add a column alike",
                   "ALTER TABLE t DROP COLUMN y; ALTER TABLE t ADD COLUMN y TEXT", true});
    return out;
}

void reconnect(Link& link) {
    link.replica->reset();
    const auto hello = link.replica->hello();
    link.to_replica(link.master->handle_message(Link::wire(hello.msg)));
}

Seq claimed(Replica& replica) { return std::get<HelloMsg>(replica.hello().msg).last_seq; }

struct TempFile {
    std::string path;
    explicit TempFile(const std::string& name)
        : path("/tmp/sqlpipe_recv_" + std::to_string(::getpid()) + "_" + name + "_" + std::to_string(reinterpret_cast<std::uintptr_t>(this)) + ".db") { gone(); }
    ~TempFile() { gone(); }
    void gone() const { for (const char* s : {"", "-wal", "-shm", "-journal"}) std::remove((path + s).c_str()); }
};

}  // namespace

TEST_CASE("received schema change: under a Live replica, it ends with the master's rows and settles") {
    for (const auto& change : on_the_receiver()) {
        for (std::string then : {"a changeset", "a reconnect", "a comparison"}) {
            CAPTURE(change.name);
            CAPTURE(then);
            DB m, r;
            for (auto* db : {&m, &r}) db->exec(kTables);
            m.exec(kRows);
            Master master(m, {});
            Replica replica(r, {});
            Link link{&master, &replica, 0, {}};
            link.converge();
            m.exec("INSERT INTO a VALUES (2, 'a2')");
            link.flush();
            REQUIRE(r.all() == m.all());
            r.exec(change.sql);
            if (then == "a changeset") { m.exec("INSERT INTO a VALUES (3, 'a3')"); link.flush(); }
            if (then == "a reconnect") reconnect(link);
            if (then == "a comparison") link.converge();
            CHECK(replica.state() == Replica::State::Live);
            CHECK(r.all() == m.all());
            const int before = link.rounds;
            m.exec("UPDATE t SET x = 'later' WHERE id = 2");
            link.flush();
            reconnect(link);
            CHECK(link.rounds == before);
            CHECK(r.all() == m.all());
        }
    }
}

TEST_CASE("received schema change: by another program while this one was closed") {
    for (const auto& change : on_the_receiver()) {
        CAPTURE(change.name);
        TempFile file("closed");
        DB m;
        m.exec(kTables + kRows);
        Master master(m, {});
        {
            DB r(file.path);
            r.exec(kTables);
            Replica replica(r, {});
            Link link{&master, &replica, 0, {}};
            link.converge();
            m.exec("INSERT INTO a VALUES (2, 'a2')");
            link.flush();
            REQUIRE(r.all() == m.all());
        }
        { DB other(file.path); other.exec(change.sql); }
        for (int opened = 0; opened < 2; ++opened) {
            // Opened twice: the first closes again before it hears a word.
            DB r(file.path);
            Replica replica(r, {});
            // What was rolled back happened to nobody.
            CHECK(claimed(replica) == (change.name.starts_with("undone:") ? master.current_seq() : -1));
            if (opened == 0) continue;
            Link link{&master, &replica, 0, {}};
            reconnect(link);
            CHECK(replica.state() == Replica::State::Live);
            CHECK(r.all() == m.all());
        }
        DB r(file.path);
        Replica replica(r, {});
        CHECK(claimed(replica) == master.current_seq());
    }
}

TEST_CASE("received schema change: one that leaves the carried rows alone costs nothing, open or closed") {
    for (std::string change : {
             "CREATE TABLE mine (id INTEGER PRIMARY KEY, v TEXT); INSERT INTO mine VALUES (1, 'x')",
             "CREATE TABLE mine (id INTEGER PRIMARY KEY); DROP TABLE local",
             "CREATE VIEW seen AS SELECT x FROM t", "CREATE INDEX t_y ON t (y)", "DROP INDEX t_x",
             "ALTER TABLE local ADD COLUMN w TEXT", "ANALYZE",
             "BEGIN; DROP TABLE t; ROLLBACK", "CREATE TEMP TABLE t (id INTEGER PRIMARY KEY)"}) {
        for (bool closed : {false, true}) {
            CAPTURE(change);
            CAPTURE(closed);
            TempFile file("alone");
            DB m;
            m.exec(kTables + kRows);
            Master master(m, {});
            ReplicaConfig in;
            in.table_filter = std::set<std::string>{"a", "t", "z"};
            auto r = std::make_unique<DB>(file.path);
            r->exec(kTables + "CREATE TABLE local (id INTEGER PRIMARY KEY)");
            auto replica = std::make_unique<Replica>(*r, in);
            Link link{&master, replica.get(), 0, {}};
            link.converge();
            m.exec("INSERT INTO a VALUES (2, 'a2')");
            link.flush();
            REQUIRE(replica->state() == Replica::State::Live);
            const int before = link.rounds;
            if (closed) {
                replica.reset();
                r.reset();
                { DB other(file.path); other.exec(change); }
                r = std::make_unique<DB>(file.path);
                replica = std::make_unique<Replica>(*r, in);
                link.replica = replica.get();
                reconnect(link);
            } else {
                r->exec(change);
            }
            m.exec("INSERT INTO a VALUES (3, 'a3')");
            link.flush();
            CHECK(replica->state() == Replica::State::Live);
            CHECK(link.rounds == before);
            CHECK(replica->current_seq() == master.current_seq());
        }
    }
}

TEST_CASE("received schema change: in the middle of a round, and between a Hello and its answer") {
    for (const auto& change : on_the_receiver()) {
        for (int when = 0; when < 4; ++when) {
            CAPTURE(change.name);
            CAPTURE(when);
            DB m, r;
            for (auto* db : {&m, &r}) db->exec(kTables);
            m.exec(kRows);
            Master master(m, {});
            Replica replica(r, {});
            Link link{&master, &replica, 0, {}};
            link.converge();
            m.exec("INSERT INTO a VALUES (2, 'a2')");
            link.flush();
            if (when == 0) {
                // The master says "same sequence" to a Hello sent before.
                replica.reset();
                auto hello = replica.hello();
                auto answer = master.handle_message(Link::wire(hello.msg));
                r.exec(change.sql);
                link.to_replica(answer);
            } else if (when == 1) {
                auto ask = replica.converge();
                auto answer = master.handle_message(Link::wire(ask[0].msg));
                r.exec(change.sql);
                link.to_replica(answer);
            } else {
                r.exec("UPDATE t SET x = 'astray' WHERE id = 1");
                if (when == 2) link.mid_round = [&] { r.exec(change.sql); };
                else link.mid_round = [&] { m.exec("INSERT INTO t VALUES (5, '5', '5')"); r.exec(change.sql); };
                link.converge();
                link.flush();
            }
            CHECK(replica.state() == Replica::State::Live);
            CHECK(r.all() == m.all());
        }
    }
}

TEST_CASE("received schema change: inside a transaction, a prediction, or by another connection") {
    for (const auto& change : on_the_receiver()) {
        for (std::string way : {"committed", "undone", "undone, then the same count again", "savepoint",
                                "prediction", "opened inside", "another connection"}) {
            // A change that is itself a transaction cannot be in one.
            if (change.sql.find("BEGIN") != std::string::npos && way != "another connection") continue;
            CAPTURE(change.name);
            CAPTURE(way);
            TempFile file("within");
            DB m;
            m.exec(kTables + kRows);
            DB r(file.path);
            r.exec(kTables);
            Master master(m, {});
            auto replica = std::make_unique<Replica>(r, ReplicaConfig{});
            Link link{&master, replica.get(), 0, {}};
            link.converge();
            m.exec("INSERT INTO a VALUES (2, 'a2')");
            link.flush();
            REQUIRE(r.all() == m.all());
            const int before = link.rounds;
            if (way == "committed") r.exec("BEGIN;" + change.sql + "; COMMIT");
            if (way == "savepoint") r.exec("SAVEPOINT s;" + change.sql + "; RELEASE s");
            if (way == "undone" || way.starts_with("undone,")) {
                r.exec("BEGIN;" + change.sql);
                // A look at the schema as it is for now must not be taken:
                // hello() refuses inside a transaction.
                CHECK_THROWS_AS((void)replica->hello(), Error);
                r.exec("ROLLBACK");
                reconnect(link);
                if (way == "undone") CHECK(claimed(*replica) == master.current_seq());
                reconnect(link);
                if (way != "undone") r.exec("BEGIN;" + change.sql + "; COMMIT");
            }
            if (way == "prediction") {
                replica->begin_prediction();
                r.exec(change.sql);
                (void)replica->end_prediction();
            }
            if (way == "opened inside") {
                replica.reset();
                r.exec("BEGIN;" + change.sql);
                replica = std::make_unique<Replica>(r, ReplicaConfig{});
                r.exec("COMMIT");
                link.replica = replica.get();
                reconnect(link);
            }
            if (way == "another connection") { DB other(file.path); other.exec(change.sql); }
            m.exec("INSERT INTO a VALUES (3, 'a3')");
            link.flush();
            CHECK(replica->state() == Replica::State::Live);
            CHECK(r.all() == m.all());
            if (way == "prediction") CHECK(link.rounds == before);
        }
    }
}

TEST_CASE("received schema change: that leaves the table different is never Live without the master's rows") {
    for (const auto& change : kChanges) {
        for (bool adopt : {false, true}) {
            CAPTURE(change.name);
            CAPTURE(adopt);
            DB m, r;
            for (auto* db : {&m, &r}) db->exec(kTables);
            m.exec(kRows);
            Master master(m, {});
            Replica replica(r, adopt ? adopting() : ReplicaConfig{});
            Link link{&master, &replica, 0, {}};
            link.converge();
            REQUIRE(r.all() == m.all());
            r.exec(change.sql);
            m.exec("INSERT INTO a VALUES (2, 'a2')");
            // One of them also writes a row of its own where the master's goes.
            try { link.flush(); } catch (const Error&) { CHECK(!change.same); }
            CHECK((replica.state() != Replica::State::Live || r.all() == m.all()));
            if (change.same) CHECK(replica.state() == Replica::State::Live);
        }
    }
}

TEST_CASE("received schema change: on a partitioned table, the sender's next edit and delete are taken") {
    const std::string table = "CREATE TABLE p (id INTEGER PRIMARY KEY, sqlpipe_origin TEXT NOT NULL, v TEXT, w INTEGER DEFAULT 7)";
    for (const auto& change : std::vector<std::string>{
             "DROP TABLE p; " + table,
             "ALTER TABLE p DROP COLUMN w; ALTER TABLE p ADD COLUMN w INTEGER DEFAULT 7",
             "ALTER TABLE p DROP COLUMN w; ALTER TABLE p DROP COLUMN v; ALTER TABLE p ADD COLUMN v TEXT; ALTER TABLE p ADD COLUMN w INTEGER DEFAULT 7",
             "CREATE TABLE n (id INTEGER PRIMARY KEY, sqlpipe_origin TEXT NOT NULL, v TEXT, w INTEGER DEFAULT 7);"
             "INSERT INTO n SELECT * FROM p; DROP TABLE p; ALTER TABLE n RENAME TO p"}) {
        for (std::string kind : {"fixed", "learn", "except"}) {
            for (std::string when : {"open", "closed"}) {
                for (std::string next : {"DELETE FROM p WHERE id = 1", "UPDATE p SET v = 'new' WHERE id = 1",
                                         "DELETE FROM p", "INSERT INTO p VALUES (3, 'pad', 'c', 3)"}) {
                    CAPTURE(change);
                    CAPTURE(kind);
                    CAPTURE(when);
                    CAPTURE(next);
                    TempFile file("part");
                    DB m;
                    m.exec(table + "; INSERT INTO p VALUES (1, 'pad', 'a', 1), (2, 'pad', 'b', 2)");
                    auto r = std::make_unique<DB>(file.path);
                    r->exec(table + "; INSERT INTO p VALUES (100, 'hub', 'mine', 3)");
                    ReplicaConfig in;
                    in.origin = kind == "fixed" ? Origin::fixed("pad")
                              : kind == "learn" ? Origin::learn() : Origin::except("hub");
                    Master master(m, {});
                    auto replica = std::make_unique<Replica>(*r, in);
                    Link link{&master, replica.get(), 0, {}};
                    link.converge();
                    const std::string theirs = "SELECT * FROM p WHERE sqlpipe_origin = 'pad' ORDER BY id";
                    REQUIRE(r->text(theirs) == m.text(theirs));
                    if (when == "closed") {
                        replica.reset();
                        r.reset();
                        { DB other(file.path); other.exec(change); }
                        r = std::make_unique<DB>(file.path);
                        replica = std::make_unique<Replica>(*r, in);
                        link.replica = replica.get();
                    } else {
                        r->exec(change);
                    }
                    const auto own = r->text("SELECT * FROM p WHERE sqlpipe_origin = 'hub'");
                    // The sender writes before the two have compared.
                    m.exec(next);
                    if (when == "closed") { (void)master.flush(); reconnect(link); }
                    else CHECK_NOTHROW(link.flush());
                    CHECK(replica->state() == Replica::State::Live);
                    CHECK(r->text(theirs) == m.text(theirs));
                    m.exec("UPDATE p SET v = 'last'; DELETE FROM p WHERE id = 2");
                    CHECK_NOTHROW(link.flush());
                    CHECK(r->text(theirs) == m.text(theirs));
                    // What this database wrote itself is as the change left it.
                    CHECK(r->text("SELECT * FROM p WHERE sqlpipe_origin = 'hub'") == own);
                }
            }
        }
    }
}

TEST_CASE("received schema change: elsewhere, a row written here in the sender's part is still not the sender's to delete") {
    const std::string table = "CREATE TABLE p (id INTEGER PRIMARY KEY, sqlpipe_origin TEXT NOT NULL, v TEXT)";
    for (std::string change : {"", "CREATE TABLE mine (id INTEGER PRIMARY KEY)", "CREATE INDEX p_v ON p (v)",
                               "ALTER TABLE q ADD COLUMN w TEXT", "DROP TABLE q"}) {
        CAPTURE(change);
        DB m, r;
        for (auto* db : {&m, &r}) db->exec(table + "; CREATE TABLE q (id INTEGER PRIMARY KEY, sqlpipe_origin TEXT NOT NULL)");
        m.exec("INSERT INTO p VALUES (1, 'pad', 'a'), (2, 'pad', 'b')");
        ReplicaConfig in;
        in.origin = Origin::fixed("pad");
        in.table_filter = std::set<std::string>{"p", "q"};
        Master master(m, {});
        Replica replica(r, in);
        Link link{&master, &replica, 0, {}};
        link.converge();
        r.exec("UPDATE p SET v = 'written here' WHERE id = 1");
        r.exec(change);
        m.exec("DELETE FROM p WHERE id = 1");
        try { link.flush(); } catch (const Error&) {}
        CHECK(r.text("SELECT v FROM p WHERE id = 1") == "written here\n");
    }
}

TEST_CASE("received schema change: of channels that share a database, only the one whose table it was compares") {
    DB ma, mb, r;
    ma.exec("CREATE TABLE a (id INTEGER PRIMARY KEY, v TEXT); INSERT INTO a VALUES (1, 'a')");
    mb.exec("CREATE TABLE b (id INTEGER PRIMARY KEY, v TEXT); INSERT INTO b VALUES (1, 'b')");
    r.exec("CREATE TABLE a (id INTEGER PRIMARY KEY, v TEXT); CREATE TABLE b (id INTEGER PRIMARY KEY, v TEXT)");
    ReplicaConfig ca, cb;
    ca.table_filter = std::set<std::string>{"a"};
    cb.table_filter = std::set<std::string>{"b"};
    ca.seq_key = "seq_a";
    cb.seq_key = "seq_b";
    Master from_a(ma, {}), from_b(mb, {});
    Replica to_a(r, ca), to_b(r, cb);
    Link la{&from_a, &to_a, 0, {}}, lb{&from_b, &to_b, 0, {}};
    la.converge();
    lb.converge();
    // One statement more than can be seen, so nothing can be shown of either:
    // both compare. Seen in full, only a's table moved.
    r.exec("DROP TABLE a; CREATE TABLE aa (id INTEGER PRIMARY KEY); ALTER TABLE aa RENAME TO a; ALTER TABLE a ADD COLUMN v TEXT");
    ma.exec("INSERT INTO a VALUES (2, 'a2')");
    mb.exec("INSERT INTO b VALUES (2, 'b2')");
    la.flush();
    lb.flush();
    CHECK(la.rounds == 2);
    CHECK(r.text("SELECT * FROM a") == ma.text("SELECT * FROM a"));
    CHECK(r.text("SELECT * FROM b") == mb.text("SELECT * FROM b"));
    const int before_a = la.rounds, before_b = lb.rounds;
    r.exec("ALTER TABLE a ADD COLUMN w TEXT");
    mb.exec("INSERT INTO b VALUES (3, 'b3')");
    lb.flush();
    CHECK(lb.rounds == before_b);
    CHECK(to_b.state() == Replica::State::Live);
    ma.exec("INSERT INTO a VALUES (3, 'a3')");
    la.flush();
    CHECK(la.rounds == before_a + 1);
    CHECK(to_a.state() == Replica::State::Error);  // The tables differ, and this replica refuses changes.
}

TEST_CASE("received schema change: a store from before this was recorded compares once") {
    TempFile file("upgrade");
    DB m;
    m.exec(kTables + kRows);
    Master master(m, {});
    for (int opened = 0; opened < 4; ++opened) {
        DB r(file.path);
        if (opened == 0) r.exec(kTables);
        if (opened == 1) r.exec("DELETE FROM _sqlpipe_meta WHERE key LIKE '%_schema'");
        Replica replica(r, {});
        Link link{&master, &replica, 0, {}};
        const auto says = claimed(replica);
        CHECK(says == (opened == 0 ? 0 : opened == 1 ? -1 : master.current_seq()));
        reconnect(link);
        CHECK(replica.state() == Replica::State::Live);
        CHECK(link.rounds == (opened < 2 ? 1 : 0));
        CHECK(r.all() == m.all());
        m.exec("INSERT INTO a (v) VALUES ('more')");
        link.flush();
    }
}

TEST_CASE("received schema change: at either end of a peer, found at the next flush though the sender is quiet") {
    for (const auto& change : on_the_receiver()) {
        CAPTURE(change.name);
        const std::string theirs = "CREATE TABLE s (id INTEGER PRIMARY KEY, v TEXT);";
        DB c, s;
        for (auto* db : {&c, &s}) db->exec(kTables + theirs);
        c.exec(kRows);
        s.exec("INSERT INTO s VALUES (1, 'back')");
        PeerConfig cc, sc;
        cc.approve_any_ownership = true;  // the tests own both ends
        sc.approve_any_ownership = true;  // the tests own both ends
        cc.owned_tables = {"a", "t", "z"};
        sc.role = PeerRole::Server;
        sc.approve_ownership = [](const std::set<std::string>&) { return true; };
        Peer client(c, cc), server(s, sc);
        auto talk = [&](std::vector<PeerOutMessage> msgs, bool to_server) {
            for (int n = 0; !msgs.empty(); to_server = !to_server) {
                REQUIRE(++n < 200);
                std::vector<PeerOutMessage> next;
                for (auto& o : msgs)
                    for (auto& a : (to_server ? server : client).handle_message(o.msg).messages) next.push_back(a);
                msgs = std::move(next);
            }
        };
        talk(client.start(), true);
        REQUIRE(s.all() == c.all());
        s.exec(change.sql);
        c.exec("DROP TABLE s; " + theirs);
        talk(server.flush(), false);
        talk(client.flush(), true);
        CHECK(client.state() == Peer::State::Live);
        CHECK(server.state() == Peer::State::Live);
        CHECK(s.all() == c.all());
        CHECK(c.text("SELECT v FROM s") == "back\n");
        // And then there is nothing more to say.
        CHECK(server.flush().empty());
        CHECK(client.flush().empty());
    }
}

TEST_CASE("received schema change: on a relay, its sinks end with the master's rows too") {
    for (const auto& change : on_the_receiver()) {
        CAPTURE(change.name);
        DB m, mid, r;
        for (auto* db : {&m, &mid, &r}) db->exec(kTables);
        m.exec(kRows);
        Master master(m, {});
        Relay relay(mid);
        Replica sink(r, {});
        std::deque<Message> down;
        relay.add_sink([&](const OutMessage& o) { down.push_back(Link::wire(o.msg)); });
        auto drain = [&] {
            for (int steps = 0; !down.empty(); ++steps) {
                REQUIRE(steps < 200);
                auto msg = std::move(down.front());
                down.pop_front();
                for (auto& up : sink.handle_message(msg).messages)
                    for (auto& d : relay.handle_downstream(Link::wire(up.msg))) down.push_back(Link::wire(d.msg));
            }
        };
        std::function<void(const std::vector<OutMessage>&)> upstream = [&](const auto& msgs) {
            for (auto& o : msgs)
                for (auto& up : relay.handle_upstream(Link::wire(o.msg)))
                    upstream(master.handle_message(Link::wire(up.msg)));
        };
        upstream(master.handle_message(relay.hello().msg));
        for (auto& d : relay.handle_downstream(sink.hello().msg)) down.push_back(Link::wire(d.msg));
        drain();
        REQUIRE(r.all() == m.all());
        mid.exec(change.sql);
        m.exec("INSERT INTO a (v) VALUES ('after')");
        upstream(master.flush());
        CHECK(mid.all() == m.all());
        drain();
        CHECK(sink.state() == Replica::State::Live);
        CHECK(r.all() == m.all());
    }
}

TEST_CASE("received schema change: looking for one writes nothing while there is none") {
    DB m, r;
    for (auto* db : {&m, &r}) db->exec(kTables);
    m.exec(kRows);
    Master master(m, {});
    Replica replica(r, {});
    Link link{&master, &replica, 0, {}};
    link.converge();
    m.exec("INSERT INTO a VALUES (2, 'a2')");
    auto out = master.flush();
    link.to_replica(out);
    int commits = 0;
    sqlite3_commit_hook(r, [](void* n) -> int { ++*static_cast<int*>(n); return 0; }, &commits);
    link.to_replica(out);  // Had already.
    (void)replica.hello();
    replica.reset();
    CHECK(commits == 0);
}

TEST_CASE("received schema change: each way of asking the master looks first") {
    for (std::string way : {"hello", "converge", "reset, then hello"}) {
        CAPTURE(way);
        DB m, r;
        for (auto* db : {&m, &r}) db->exec(kTables);
        m.exec(kRows);
        Master master(m, {});
        Replica replica(r, {});
        Link link{&master, &replica, 0, {}};
        link.converge();
        m.exec("INSERT INTO a VALUES (2, 'a2')");
        link.flush();
        r.exec("DROP TABLE t; " + kT + "; CREATE INDEX t_x ON t (x)");
        if (way == "converge") {
            CHECK(std::get<BucketHashesMsg>(replica.converge().at(0).msg).last_seq == -1);
            continue;
        }
        if (way != "hello") replica.reset();
        CHECK(claimed(replica) == -1);
    }
}
