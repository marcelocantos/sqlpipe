// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0
//
// The sixth confirming review (Astra, at e5500ab, 2026-12-15): each
// finding from the reviewer's own reproduction, and the oracle for the
// class three of them share.
//
// The class: a notify changed what the subscriptions are held to be
// (their analysis, the schema it is of, who is owed an evaluation, what
// each was told) one piece at a time, between steps that can fail. The
// rule (QueryWatch::Impl::evaluate_invalidated in dist/sqlpipe.cpp): a
// notify stages everything, ends its read transaction and checks that,
// and only then publishes; a failure anywhere publishes nothing, rolls
// the read transaction back and leaves every subscription owed.
//
// The oracle ("a notify that fails loses nothing") does not list the
// steps that can fail. It runs a notify once with nothing armed and
// counts what SQLite did for it: every virtual-machine step (the
// progress handler), every statement started (the statement trace) and
// every call of an application function. Each count is a place a fault
// can be put. It then puts one at each in turn, and after each asks that
// every subscription be told what SQLite answers and that the connection
// be left out of any transaction. Principles: docs/principles.md.
#include <doctest.h>
#include <sqlpipe.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <map>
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
    explicit DB(const std::filesystem::path& file) { sqlite3_open(file.c_str(), &db); }
    ~DB() { if (db) sqlite3_close(db); }
    DB(const DB&) = delete;
    DB& operator=(const DB&) = delete;
    void exec(const std::string& sql) {
        char* err = nullptr;
        if (sqlite3_exec(db, sql.c_str(), nullptr, nullptr, &err) != SQLITE_OK) {
            std::string msg = err ? err : "error";
            sqlite3_free(err);
            throw std::runtime_error(msg + ": " + sql);
        }
    }
    bool tries(const std::string& sql) {
        return sqlite3_exec(db, sql.c_str(), nullptr, nullptr, nullptr) == SQLITE_OK;
    }
};

// A directory of this process's own, removed with it. Tests run in
// parallel processes, so a fixed name is two tests' file.
struct TempDir {
    std::filesystem::path path;
    TempDir() {
        std::random_device seed;
        path = std::filesystem::temp_directory_path() /
               ("sqlpipe-sixth-" + std::to_string(seed()) + "-" + std::to_string(seed()));
        std::filesystem::create_directories(path);
    }
    ~TempDir() {
        std::error_code ignored;
        std::filesystem::remove_all(path, ignored);
    }
};

Message wire(const Message& m) { return deserialize(serialize(m)); }

template <typename MasterSide>
std::string pump(MasterSide& master, Replica& replica, std::vector<OutMessage> to_master) {
    std::string refused;
    for (int round = 0; round < 32 && !to_master.empty(); ++round) {
        std::vector<OutMessage> next;
        for (auto& out : to_master) {
            for (auto& reply : master.handle_message(wire(out.msg))) {
                if (auto* error = std::get_if<ErrorMsg>(&reply.msg)) refused = error->detail;
                auto hr = replica.handle_message(wire(reply.msg));
                next.insert(next.end(), hr.messages.begin(), hr.messages.end());
            }
        }
        to_master = std::move(next);
    }
    return refused;
}

using Rows = std::vector<std::vector<Value>>;

Rows sorted(Rows rows) {
    std::sort(rows.begin(), rows.end());
    return rows;
}

// What a subscriber holds: the last result of each subscription, and for
// one that asked for deltas, the rows it has patched together from them.
struct Told {
    std::map<SubscriptionId, QueryResult> last;
    std::map<SubscriptionId, Rows> patched;

    void take(std::vector<QueryResult> results) {
        for (auto& result : results) {
            if (result.delta) {
                auto& rows = patched[result.id];
                auto drop = [&](const std::vector<Value>& row) {
                    auto at = std::find(rows.begin(), rows.end(), row);
                    if (at != rows.end()) rows.erase(at);
                };
                for (const auto& row : result.delta->removed) drop(row);
                for (const auto& [before, after] : result.delta->changed) {
                    drop(before);
                    rows.push_back(after);
                }
                for (const auto& row : result.delta->added) rows.push_back(row);
            }
            last[result.id] = std::move(result);
        }
    }
};

// ── Finding 1: a COMMIT that did not happen ─────────────────────

TEST_CASE("sixth review: a notify whose COMMIT is interrupted leaves no transaction") {
    // The reviewer's reproduction: two connections to one WAL database;
    // the notify's own COMMIT is interrupted; the other connection then
    // writes. The subscriber read the old snapshot from then on.
    for (bool evaluation_fails : {false, true}) {
        CAPTURE(evaluation_fails);
        TempDir dir;
        DB a(dir.path / "wal.db"), b(dir.path / "wal.db");
        a.exec("PRAGMA journal_mode=WAL; "
               "CREATE TABLE t(id INTEGER PRIMARY KEY, v INTEGER); INSERT INTO t VALUES(1, 1)");
        QueryWatch watch(a.db);
        const auto plain = watch.subscribe("SELECT v FROM t WHERE id = 1");
        const auto failing = watch.subscribe("SELECT abs(v) FROM t");
        Told told;
        told.take(watch.notify({"t"}));

        a.exec(evaluation_fails ? "UPDATE t SET v = -9223372036854775808" : "UPDATE t SET v = 2");
        bool in_commit = false;
        sqlite3_trace_v2(a.db, SQLITE_TRACE_STMT,
            [](unsigned, void* flag, void*, void* sql) {
                *static_cast<bool*>(flag) =
                    std::string(static_cast<const char*>(sql)) == "COMMIT";
                return 0;
            }, &in_commit);
        sqlite3_progress_handler(a.db, 1,
            [](void* flag) -> int { return *static_cast<bool*>(flag) ? 1 : 0; }, &in_commit);
        // The interrupted COMMIT is reported, whatever else failed.
        CHECK_THROWS_AS(told.take(watch.notify({"t"})), Error);
        sqlite3_trace_v2(a.db, 0, nullptr, nullptr);
        sqlite3_progress_handler(a.db, 0, nullptr, nullptr);
        CHECK(sqlite3_get_autocommit(a.db) == 1);

        watch.unsubscribe(failing);
        b.exec("UPDATE t SET v = 3");
        told.take(watch.notify({"t"}));
        CHECK(sqlite3_get_autocommit(a.db) == 1);
        CHECK(told.last.at(plain).rows == query(b.db, "SELECT v FROM t WHERE id = 1").rows);
        // In a rollback journal the leaked reading locked writers out.
        CHECK(b.tries("UPDATE t SET v = 4"));
    }
}

TEST_CASE("sixth review: a read transaction that cannot be ended is ended by the next notify") {
    // An interrupt that goes on, as a cancel flag does, stops the
    // ROLLBACK too. The watch says so, and ends it when it next can,
    // keeping what the application wrote meanwhile.
    DB a;
    a.exec("CREATE TABLE t(id INTEGER PRIMARY KEY, v INTEGER); INSERT INTO t VALUES(1, 1)");
    QueryWatch watch(a.db);
    const auto id = watch.subscribe("SELECT v FROM t WHERE id = 1");
    Told told;
    told.take(watch.notify({"t"}));
    a.exec("UPDATE t SET v = 2");

    struct Cancel { bool armed = false; bool on = false; } cancel;
    sqlite3_trace_v2(a.db, SQLITE_TRACE_STMT,
        [](unsigned, void* p, void*, void* sql) {
            auto& c = *static_cast<Cancel*>(p);
            if (c.armed && std::string(static_cast<const char*>(sql)) == "COMMIT") c.on = true;
            return 0;
        }, &cancel);
    sqlite3_progress_handler(a.db, 1,
        [](void* p) -> int { return static_cast<Cancel*>(p)->on ? 1 : 0; }, &cancel);
    cancel.armed = true;
    std::string error;
    try {
        told.take(watch.notify({"t"}));
    } catch (const Error& e) {
        error = e.what();
    }
    cancel = {};
    CAPTURE(error);
    CHECK(error.find("could not be ended") != std::string::npos);
    CHECK(sqlite3_get_autocommit(a.db) == 0);

    // The application, knowing nothing of it, writes.
    a.exec("UPDATE t SET v = 3");
    told.take(watch.notify({"t"}));
    CHECK(sqlite3_get_autocommit(a.db) == 1);
    CHECK(told.last.at(id).rows == query(a.db, "SELECT v FROM t WHERE id = 1").rows);
    CHECK(std::get<std::int64_t>(told.last.at(id).rows.at(0).at(0)) == 3);
    sqlite3_trace_v2(a.db, 0, nullptr, nullptr);
    sqlite3_progress_handler(a.db, 0, nullptr, nullptr);
}

// ── Finding 2: a rebuild installed, then rolled back ────────────

TEST_CASE("sixth review: a schema change that fails to deliver and is rolled back") {
    for (std::string alter : {"ADD COLUMN note TEXT", "RENAME COLUMN v TO val", "DROP COLUMN v"}) {
        CAPTURE(alter);
        DB d;
        d.exec("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT); INSERT INTO t VALUES(1, 'old'); "
               "CREATE TABLE u(id INTEGER PRIMARY KEY, v INTEGER); INSERT INTO u VALUES(1, 1)");
        QueryWatch watch(d.db);
        const std::string sql = "SELECT * FROM t";
        const auto id = watch.subscribe(sql);
        watch.subscribe("SELECT abs(v) FROM u");
        Told told;
        told.take(watch.notify({"t", "u"}));

        d.exec("BEGIN; ALTER TABLE t " + alter + "; UPDATE u SET v = -9223372036854775808");
        CHECK_THROWS_AS(watch.notify({"t", "u"}), Error);
        // The transaction is the application's, and still open.
        CHECK(sqlite3_get_autocommit(d.db) == 0);
        d.exec("ROLLBACK; UPDATE t SET v = 'new' WHERE id = 1");
        for (std::string next : {"SELECT 1", "UPDATE t SET v = 'later'"}) {
            CAPTURE(next);
            d.exec(next);
            told.take(watch.notify({"t"}));
            CHECK(told.last.at(id).columns == query(d.db, sql).columns);
            CHECK(told.last.at(id).rows == query(d.db, sql).rows);
        }
    }
}

TEST_CASE("sixth review: a schema number SQLite gives out twice is two schemas") {
    // A schema change rolled back gives its number to the next one. The
    // notify inside the transaction succeeds here, so the analysis it
    // installed is of a schema that then never was.
    for (bool subscribed_inside : {false, true}) {
        CAPTURE(subscribed_inside);
        DB d;
        d.exec("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT); INSERT INTO t VALUES(1, 'old')");
        QueryWatch watch(d.db);
        const std::string sql = "SELECT * FROM t";
        Told told;
        SubscriptionId id = 0;
        if (!subscribed_inside) {
            id = watch.subscribe(sql);
            told.take(watch.notify({"t"}));
        }
        d.exec("BEGIN; ALTER TABLE t ADD COLUMN ghost TEXT");
        if (subscribed_inside) id = watch.subscribe(sql);
        told.take(watch.notify({"t"}));
        CHECK(told.last.at(id).columns == std::vector<std::string>{"id", "v", "ghost"});
        d.exec("ROLLBACK; ALTER TABLE t ADD COLUMN real TEXT");
        // No row changed, and the schema's number is the ghost's.
        told.take(watch.notify({}));
        CHECK(told.last.at(id).columns == query(d.db, sql).columns);
        CHECK(told.last.at(id).rows == query(d.db, sql).rows);
        // Settled: the next notify, with nothing changed, tells nothing.
        CHECK(watch.notify({}).empty());
    }
}

// ── Finding 3: the catalogue under an application's name ────────

TEST_CASE("sixth review: a table named as a pragma's table form hides no catalogue") {
    // SQLite offers each pragma as a table, and an application table of
    // that name is what a query then reads. The scope of an ordinary
    // query came out empty with a table named pragma_table_list.
    for (std::string name : {"", "pragma_table_list", "pragma_table_xinfo", "pragma_index_list",
                             "pragma_index_xinfo", "pragma_foreign_key_list",
                             "pragma_function_list", "pragma_database_list"}) {
        CAPTURE(name);
        DB m, r;
        for (DB* d : {&m, &r}) {
            d->exec("CREATE TABLE p(id INTEGER PRIMARY KEY); "
                    "CREATE TABLE t(id INTEGER PRIMARY KEY, p INTEGER REFERENCES p(id), v TEXT)");
            if (!name.empty()) {
                d->exec("CREATE TABLE " + name +
                        "(id INTEGER PRIMARY KEY, name, schema, type, strict)");
            }
        }
        m.exec("INSERT INTO p VALUES(1); INSERT INTO t VALUES(1, 1, 'a'), (2, 1, 'b')");
        Master master(m.db);
        MasterView view(master);
        ReplicaConfig config;
        config.scope_from_subscriptions = true;
        Replica replica(r.db, config);
        replica.subscribe("SELECT id, v FROM t WHERE id = 1");
        auto to_master = replica.converge();
        REQUIRE(replica.scope());
        // One table, narrowed to the row: {"tables":[{"table":"t",...id = 1}]}.
        Scope wanted;
        wanted.tables.push_back({"t", {ScopeClause{{{"id", ScopeOp::Eq, {Value{std::int64_t{1}}}}}, {}}}});
        CHECK(scope_to_json(*replica.scope()) == scope_to_json(wanted));
        CHECK(pump(view, replica, std::move(to_master)).empty());
        CHECK(replica.state() == Replica::State::Live);
        CHECK(query(r.db, "SELECT id FROM t").rows ==
              query(m.db, "SELECT id FROM t WHERE id = 1").rows);
        // A function of SQLite's own that answers from its arguments is
        // still known for one: the query's table, and no other.
        CHECK(scope_of_query(r.db, "SELECT upper(v) FROM t").tables.size() == 1);
    }
}

// ── Finding 4: a scope names what the replica replicates ────────

TEST_CASE("sixth review: a derived scope names only tables the replica replicates") {
    struct Query { std::string label, sql; };
    const std::vector<Query> queries = {
        {"a function that may read anything",
         "SELECT id FROM t WHERE id = 1 AND randomblob(1) IS NOT NULL"},
        {"a query that reads the replica's own table",
         "SELECT id FROM t WHERE id = 1 AND (SELECT count(*) FROM local) >= 0"},
    };
    for (std::string local : {"", "CREATE TABLE local(id INTEGER PRIMARY KEY)",
                              "CREATE TABLE local(k TEXT PRIMARY KEY)",
                              "CREATE TABLE local(k)"}) {
        for (const auto& q : queries) {
            if (local.empty() && q.sql.find("local") != std::string::npos) continue;
            CAPTURE(local);
            CAPTURE(q.label);
            DB m, r;
            for (DB* d : {&m, &r}) d->exec("CREATE TABLE t(id INTEGER PRIMARY KEY)");
            if (!local.empty()) r.exec(local);
            m.exec("INSERT INTO t VALUES(1), (2)");
            Master master(m.db);
            MasterView view(master);
            ReplicaConfig config;
            config.table_filter = std::set<std::string>{"t"};
            config.scope_from_subscriptions = true;
            Replica replica(r.db, config);
            REQUIRE_NOTHROW(replica.subscribe(q.sql));
            auto to_master = replica.converge();
            REQUIRE(replica.scope());
            for (const auto& table : replica.scope()->tables) CHECK(table.table == "t");
            CHECK(pump(view, replica, std::move(to_master)).empty());
            CHECK(replica.state() == Replica::State::Live);
            CHECK(query(r.db, "SELECT count(*) FROM t WHERE id = 1").rows ==
                  query(m.db, "SELECT count(*) FROM t WHERE id = 1").rows);
        }
    }
}

TEST_CASE("sixth review: a subscribe whose scope cannot be derived registers nothing") {
    // No filter, and a table that cannot be replicated arrives after the
    // replica was made: what the replica replicates cannot be said.
    DB r;
    r.exec("CREATE TABLE t(id INTEGER PRIMARY KEY)");
    ReplicaConfig config;
    config.scope_from_subscriptions = true;
    Replica replica(r.db, config);
    replica.subscribe("SELECT id FROM t");
    r.exec("CREATE TABLE odd(k TEXT PRIMARY KEY)");
    CHECK_THROWS_AS(replica.subscribe("SELECT id FROM t WHERE randomblob(1) IS NOT NULL"), Error);
    CHECK(replica.subscription_count() == 1);
    r.exec("DROP TABLE odd");
    CHECK_NOTHROW(replica.subscribe("SELECT id FROM t WHERE randomblob(1) IS NOT NULL"));
    CHECK(replica.subscription_count() == 2);
}

TEST_CASE("sixth review: a scope derived inside a transaction is derived again") {
    // The schema number again: a scope names columns of a schema that
    // was rolled back, and the next schema has its number.
    DB r;
    r.exec("CREATE TABLE t(id INTEGER PRIMARY KEY)");
    ReplicaConfig config;
    config.scope_from_subscriptions = true;
    Replica replica(r.db, config);
    r.exec("BEGIN; ALTER TABLE t ADD COLUMN ghost INTEGER");
    replica.subscribe("SELECT id FROM t WHERE ghost = 1");
    r.exec("ROLLBACK; ALTER TABLE t ADD COLUMN real INTEGER");
    replica.converge();
    REQUIRE(replica.scope());
    // The query no longer prepares: its table, whole.
    Scope whole;
    whole.tables.push_back({"t", {ScopeClause{}}});
    CHECK(scope_to_json(*replica.scope()) == scope_to_json(whole));
}

// ── Finding 5: a failure before anyone was marked owed ──────────

TEST_CASE("sixth review: a notify that cannot read the schema still owes its deliveries") {
    for (bool attached : {true, false}) {
        CAPTURE(attached);
        TempDir dir;
        const auto file = dir.path / (attached ? "attached.db" : "main.db");
        DB memory, on_file(file), b(file);
        DB& a = attached ? memory : on_file;
        if (attached) a.exec("ATTACH '" + file.string() + "' AS other");
        a.exec("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT); INSERT INTO t VALUES(1, 'old')");
        QueryWatch watch(a.db);
        const std::string sql = "SELECT v FROM t WHERE id = 1";
        const auto id = watch.subscribe(sql);
        Told told;
        told.take(watch.notify({"t"}));

        a.exec("UPDATE t SET v = 'new' WHERE id = 1");
        b.exec("BEGIN EXCLUSIVE");
        CHECK_THROWS_AS(told.take(watch.notify({"t"})), Error);
        CHECK(sqlite3_get_autocommit(a.db) == 1);
        b.exec("COMMIT");
        told.take(watch.notify({}));
        CHECK(told.last.at(id).rows == query(a.db, sql).rows);
        CHECK(sqlite3_get_autocommit(a.db) == 1);
    }
}

TEST_CASE("sixth review: a subscriber that throws costs no other its delivery") {
    // The same class one layer up: the watch has published the results,
    // and handing them over is a step that can fail.
    Database db(":memory:", "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)");
    db.exec("INSERT INTO t VALUES (1, 'old')");
    bool fail = false;
    std::string second;
    auto a = db.subscribe("SELECT v FROM t", [&](const QueryResult&) {
        if (fail) throw std::runtime_error("subscriber failed");
    });
    auto b = db.subscribe("SELECT v FROM t WHERE id = 1", [&](const QueryResult& result) {
        second = std::get<std::string>(result.rows.at(0).at(0));
    });
    fail = true;
    CHECK_THROWS(db.exec("UPDATE t SET v = 'new' WHERE id = 1"));
    CHECK(second == "new");
}

// ── Follow-up: the clock ────────────────────────────────────────

TEST_CASE("sixth review: a query that may read the clock depends on more than its tables") {
    DB d;
    d.exec("CREATE TABLE t(id INTEGER PRIMARY KEY, at TEXT); INSERT INTO t VALUES(1, '2026-01-01'); "
           "CREATE TABLE u(id INTEGER PRIMARY KEY)");
    // By scope: such a query takes every table, as any query does whose
    // functions may read what its tables do not say.
    for (std::string call : {"date('now')", "time()", "datetime(at)", "julianday(at, 'now')",
                             "unixepoch()", "strftime('%f', 'now')", "timediff('now', at)",
                             "current_date", "current_time", "current_timestamp"}) {
        CAPTURE(call);
        const auto scope = scope_of_query(d.db, "SELECT id FROM t WHERE id = 1 AND " + call +
                                                " IS NOT NULL");
        CHECK(scope.tables.size() == 2);
    }
    CHECK(scope_of_query(d.db, "SELECT id FROM t WHERE id = 1 AND length(at) > 0").tables.size() == 1);

    // And by delivery (the reviewer's reproduction): the clock moves, a
    // notify names another table, and the subscriber is told.
    QueryWatch watch(d.db);
    const std::string sql = "SELECT strftime('%f', 'now') FROM t";
    watch.subscribe(sql);
    Told told;
    told.take(watch.notify({"t"}));
    const auto first = told.last.begin()->second.rows;
    const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (query(d.db, sql).rows == first && std::chrono::steady_clock::now() < until) {}
    d.exec("INSERT INTO u DEFAULT VALUES");
    CHECK(watch.notify({"u"}).size() == 1);
}

// ── The oracle: a notify that fails loses nothing ───────────────

// What SQLite did for a notify, counted, and one fault put at a count.
struct Probe {
    enum class Kind {
        None,
        Interrupt,   // the progress handler says stop, once, at a step
        Cancel,      // and goes on saying so until the notify returns
        Throw,       // an application function fails at a call
        LockMain,    // another connection locks the main file at a statement
        LockOther,   // or the attached one
    };
    Kind kind = Kind::None;
    long at = -1;

    bool active = false;
    long steps = 0;
    long calls = 0;
    std::vector<std::string> statements;   // each statement started, in order
    std::vector<long> started_at;          // the step count when it started
    bool fired = false;
    long fired_in = -1;                    // the statement a step fault fell in
    sqlite3* locker = nullptr;
    bool locked = false;

    static int on_step(void* p) {
        auto& probe = *static_cast<Probe*>(p);
        if (!probe.active) return 0;
        const long step = probe.steps++;
        const bool stop = (probe.kind == Kind::Interrupt && step == probe.at) ||
                          (probe.kind == Kind::Cancel && step >= probe.at);
        if (stop && !probe.fired) {
            probe.fired = true;
            probe.fired_in = static_cast<long>(probe.statements.size()) - 1;
        }
        return stop ? 1 : 0;
    }
    static int on_statement(unsigned, void* p, void*, void* sql) {
        auto& probe = *static_cast<Probe*>(p);
        if (!probe.active) return 0;
        const long index = static_cast<long>(probe.statements.size());
        probe.statements.emplace_back(static_cast<const char*>(sql));
        probe.started_at.push_back(probe.steps);
        if ((probe.kind == Kind::LockMain || probe.kind == Kind::LockOther) &&
            index == probe.at) {
            probe.lock();
        }
        return 0;
    }
    static void on_call(sqlite3_context* ctx, int, sqlite3_value** args) {
        auto& probe = *static_cast<Probe*>(sqlite3_user_data(ctx));
        if (probe.active) {
            const long call = probe.calls++;
            if (probe.kind == Kind::Throw && call == probe.at) {
                probe.fired = true;
                sqlite3_result_error(ctx, "fault", -1);
                return;
            }
        }
        sqlite3_result_value(ctx, args[0]);
    }
    void lock() {
        locked = sqlite3_exec(locker, "BEGIN EXCLUSIVE", nullptr, nullptr, nullptr) == SQLITE_OK;
        fired = fired || locked;
    }
    void arm(Kind k, long where) {
        kind = k;
        at = where;
        active = true;
        steps = calls = 0;
        statements.clear();
        started_at.clear();
        fired = locked = false;
        fired_in = -1;
        if ((kind == Kind::LockMain || kind == Kind::LockOther) && at < 0) lock();
    }
    void disarm() {
        active = false;
        kind = Kind::None;
        if (locked) sqlite3_exec(locker, "COMMIT", nullptr, nullptr, nullptr);
        locked = false;
    }
};

// What the application does before a notify, and around it.
enum class Step {
    Rows,       // rows change
    Schema,     // and a column comes or goes
    RolledBack, // in a transaction that is rolled back after the notify
    Redone,     // and then another schema change takes the lost one's number
};

struct World {
    struct Options {
        bool files = false;     // on disk, with a second connection to each file
        bool wal = false;
        bool attached = false;  // a second database, and a subscription that reads it
        bool unread = false;    // or none that does: its schema is still asked for
        bool changesets = false;  // notify with the changeset of the rows changed
    };
    Options options;
    TempDir dir;
    std::unique_ptr<DB> a, b, c;  // the watched connection; main's other; the attached file's
    std::unique_ptr<QueryWatch> watch;
    Probe probe;
    Told told;
    struct Sub { SubscriptionId id; std::string sql; bool deltas; bool main_only; };
    std::vector<Sub> subs;
    int n = 0;

    explicit World(Options o) : options(o) {
        if (options.files) {
            a = std::make_unique<DB>(dir.path / "main.db");
            b = std::make_unique<DB>(dir.path / "main.db");
            c = std::make_unique<DB>(dir.path / "other.db");
        } else {
            a = std::make_unique<DB>();
        }
        if (options.wal) a->exec("PRAGMA journal_mode=WAL");
        a->exec("PRAGMA synchronous=OFF");
        a->exec("CREATE TABLE t(id INTEGER PRIMARY KEY, v INTEGER); "
                "INSERT INTO t VALUES(1, 0), (2, 0); "
                "CREATE TABLE u(id INTEGER PRIMARY KEY, v INTEGER); "
                "INSERT INTO u VALUES(1, 0), (2, 0), (3, 0)");
        if (options.attached) {
            a->exec("ATTACH '" + (options.files ? (dir.path / "other.db").string()
                                                : std::string(":memory:")) + "' AS other");
            a->exec("CREATE TABLE other.x(id INTEGER PRIMARY KEY, v INTEGER); "
                    "INSERT INTO other.x VALUES(1, 0)");
        }
        sqlite3_create_function(a->db, "fault", 1, SQLITE_UTF8, &probe, Probe::on_call,
                                nullptr, nullptr);
        sqlite3_trace_v2(a->db, SQLITE_TRACE_STMT, Probe::on_statement, &probe);
        sqlite3_progress_handler(a->db, 1, Probe::on_step, &probe);

        watch = std::make_unique<QueryWatch>(a->db);
        auto subscribe = [&](const std::string& sql, bool main_only, SubscribeOptions how = {}) {
            const bool deltas = how.deltas;
            subs.push_back({watch->subscribe(sql, std::move(how)), sql, deltas, main_only});
        };
        subscribe("SELECT v FROM t WHERE id = 1", true);           // the narrowed shape
        subscribe("SELECT * FROM t", true);                        // names from the schema
        subscribe("SELECT count(*), sum(v) FROM t", true);         // any change to its table
        SubscribeOptions keyed;
        keyed.deltas = true;
        keyed.key = {"id"};
        subscribe("SELECT id, v FROM u ORDER BY id", true, keyed); // patched from deltas
        subscribe("SELECT fault(v) FROM u", false);                // every notify; can fail
        if (options.attached && !options.unread) {
            subscribe("SELECT v FROM other.x", false);             // analysed every notify
        }
        told.take(watch->notify({"t", "u"}));
    }

    ~World() {
        sqlite3_trace_v2(a->db, 0, nullptr, nullptr);
        sqlite3_progress_handler(a->db, 0, nullptr, nullptr);
        watch.reset();
    }

    // Every subscription is told what SQLite answers, on this connection
    // and (for a query of main's tables alone) on the other.
    std::string mismatch() {
        for (const auto& sub : subs) {
            const auto now = query(a->db, sub.sql);
            const auto held = told.last.find(sub.id);
            if (held == told.last.end()) return "never told: " + sub.sql;
            if (held->second.columns != now.columns) return "column names: " + sub.sql;
            if (held->second.rows != now.rows) return "rows: " + sub.sql;
            if (sub.deltas && sorted(told.patched[sub.id]) != sorted(now.rows)) {
                return "rows patched from deltas: " + sub.sql;
            }
            if (b && sub.main_only && sqlite3_get_autocommit(a->db) != 0 &&
                held->second.rows != query(b->db, sub.sql).rows) {
                return "rows as another connection reads them: " + sub.sql;
            }
        }
        return {};
    }

    // One step with one fault. Returns what went wrong, or nothing.
    struct Outcome {
        std::string wrong;
        bool fired = false;
        bool threw = false;
        std::string error;
    };
    Outcome run(Step step, Probe::Kind kind, long at) {
        Outcome out;
        ++n;
        const bool in_transaction = step == Step::RolledBack || step == Step::Redone;
        sqlite3_session* session = nullptr;
        if (options.changesets && step == Step::Rows) {
            sqlite3session_create(a->db, "main", &session);
            sqlite3session_attach(session, nullptr);
        }
        const std::string to = std::to_string(n);
        if (in_transaction) a->exec("BEGIN; ALTER TABLE t ADD COLUMN ghost");
        if (step == Step::Schema) {
            a->exec(n % 2 ? "ALTER TABLE t ADD COLUMN note" : "ALTER TABLE t DROP COLUMN note");
        }
        a->exec("UPDATE t SET v = " + to + " WHERE id = 1; UPDATE u SET v = v + " + to);
        if (options.attached) a->exec("UPDATE other.x SET v = " + to);
        Changeset changes;
        if (session) {
            int size = 0;
            void* bytes = nullptr;
            sqlite3session_changeset(session, &size, &bytes);
            changes.assign(static_cast<std::uint8_t*>(bytes),
                           static_cast<std::uint8_t*>(bytes) + size);
            sqlite3_free(bytes);
            sqlite3session_delete(session);
        }

        probe.locker = kind == Probe::Kind::LockOther ? (c ? c->db : nullptr)
                                                      : (b ? b->db : nullptr);
        probe.arm(kind, at);
        try {
            told.take(session ? watch->notify({"t", "u"}, changes) : watch->notify({"t", "u"}));
        } catch (const Error& e) {
            out.threw = true;
            out.error = e.what();
        }
        out.fired = probe.fired;
        probe.disarm();

        if (in_transaction) {
            // The transaction is the application's: a notify that fails
            // must not end it, nor lose what it wrote.
            if (sqlite3_get_autocommit(a->db) != 0) {
                out.wrong = "the notify ended the application's transaction";
                return out;
            }
        } else if (kind != Probe::Kind::Cancel && sqlite3_get_autocommit(a->db) == 0) {
            out.wrong = "the notify left a transaction open";
            return out;
        }
        // A notify that returned has told every subscription.
        if (!out.threw) {
            if (auto wrong = mismatch(); !wrong.empty()) {
                out.wrong = "after a notify that returned, " + wrong;
                return out;
            }
        }
        if (in_transaction) a->exec("ROLLBACK");
        if (step == Step::Redone) {
            a->exec(n % 2 ? "ALTER TABLE t ADD COLUMN note" : "ALTER TABLE t DROP COLUMN note");
        }

        // The fault is cleared. A notify that names nothing must repair
        // whatever the failed one owed.
        try {
            told.take(watch->notify({}));
        } catch (const Error& e) {
            out.wrong = std::string("the notify after the fault failed: ") + e.what();
            return out;
        }
        if (sqlite3_get_autocommit(a->db) == 0) {
            out.wrong = "a transaction is open after the notify that follows the fault";
            return out;
        }
        if (auto wrong = mismatch(); !wrong.empty()) {
            out.wrong = "after the notify that follows the fault, " + wrong;
            return out;
        }
        if (b) {
            // Nothing of the watch's keeps another connection out or
            // reads past what it then writes.
            if (!b->tries("UPDATE t SET v = v + 1000 WHERE id = 2")) {
                out.wrong = "another connection cannot write after the notify";
                return out;
            }
            told.take(watch->notify({"t"}));
            if (auto wrong = mismatch(); !wrong.empty()) {
                out.wrong = "after another connection's write, " + wrong;
                return out;
            }
        }
        return out;
    }
};

const char* name_of(Step step) {
    switch (step) {
        case Step::Rows: return "rows change";
        case Step::Schema: return "schema changes";
        case Step::RolledBack: return "schema change rolled back";
        case Step::Redone: return "schema change rolled back and another made";
    }
    return "";
}

// A statement's kind, for saying where faults fell: its text without
// what varies from one to the next.
std::string kind_of(const std::string& statement) {
    if (statement.rfind("PRAGMA", 0) == 0) {
        auto paren = statement.find('(');
        return statement.substr(0, paren);
    }
    return statement;
}

struct Inventory {
    long step_points = 0, step_faults = 0, step_throws = 0;
    long cancel_points = 0;
    long call_points = 0, call_throws = 0;
    long statement_points = 0, lock_faults = 0, lock_throws = 0;
    std::map<std::string, long> failed_in;  // statement kind -> step faults that fell in it
    std::map<std::string, long> unreported_in;  // and those the notify did not report
};

// Puts a fault at every place of `kind` in one world, one step after
// another, until a notify runs past the place asked for.
void inject_each(World& world, Step step, Probe::Kind kind, Inventory& inventory) {
    const std::string doing = name_of(step);
    CAPTURE(doing);
    // With nothing armed, the property itself.
    for (int clean = 0; clean < 3; ++clean) {
        const auto out = world.run(step, Probe::Kind::None, -1);
        REQUIRE_MESSAGE(out.wrong.empty(), out.wrong);
        REQUIRE_FALSE(out.threw);
    }
    const bool locks = kind == Probe::Kind::LockMain || kind == Probe::Kind::LockOther;
    // A lock is tried at every statement of a notify, and before it. A
    // notify that fails runs fewer statements, so the count is taken
    // from one that does not.
    long statements = 0;
    if (locks) {
        world.run(step, Probe::Kind::None, -1);
        // run() ends with other notifies; the armed one's count is what
        // the probe held when it was disarmed, which a clean arm repeats.
        world.probe.arm(Probe::Kind::None, -1);
        world.told.take(world.watch->notify({"t", "u"}));
        statements = static_cast<long>(world.probe.statements.size());
        world.probe.disarm();
        inventory.statement_points += statements + 1;
    }
    for (long at = locks ? -1 : 0;; ++at) {
        if (locks && at >= statements) break;
        const auto out = world.run(step, kind, at);
        INFO("fault at " << at << (out.threw ? ", notify threw: " + out.error
                                             : std::string(", notify returned")));
        REQUIRE_MESSAGE(out.wrong.empty(), out.wrong);
        if (!locks && !out.fired) break;  // past the last place
        switch (kind) {
            case Probe::Kind::Interrupt:
                ++inventory.step_points;
                ++inventory.step_faults;
                if (out.threw) ++inventory.step_throws;
                if (world.probe.fired_in >= 0 &&
                    world.probe.fired_in < static_cast<long>(world.probe.statements.size())) {
                    const auto in = kind_of(world.probe.statements[
                        static_cast<std::size_t>(world.probe.fired_in)]);
                    ++inventory.failed_in[in];
                    if (!out.threw) ++inventory.unreported_in[in];
                }
                break;
            case Probe::Kind::Cancel:
                ++inventory.cancel_points;
                break;
            case Probe::Kind::Throw:
                ++inventory.call_points;
                if (out.threw) ++inventory.call_throws;
                break;
            case Probe::Kind::LockMain:
            case Probe::Kind::LockOther:
                if (out.fired) ++inventory.lock_faults;
                if (out.threw) ++inventory.lock_throws;
                break;
            case Probe::Kind::None:
                break;
        }
    }
}

TEST_CASE("sixth review: a notify that fails loses nothing, at every step SQLite takes") {
    // Every virtual-machine step of a notify, interrupted: once, and as
    // a cancel flag that stays up (which stops the ROLLBACK too).
    Inventory inventory;
    for (bool attached : {false, true}) {
        for (bool changesets : {false, true}) {
            for (Step step : {Step::Rows, Step::Schema, Step::RolledBack, Step::Redone}) {
                if (changesets && step != Step::Rows) continue;
                for (auto kind : {Probe::Kind::Interrupt, Probe::Kind::Cancel}) {
                    CAPTURE(attached);
                    CAPTURE(changesets);
                    CAPTURE(kind == Probe::Kind::Cancel);
                    World world({.attached = attached, .changesets = changesets});
                    inject_each(world, step, kind, inventory);
                }
            }
        }
    }
    // The enumeration reached what it is for. Each of these is a step
    // the reviews found a fault at.
    CHECK(inventory.step_points > 1000);
    CHECK(inventory.cancel_points > 1000);
    // An interrupt is reported, except where the library reads a number
    // out of the query's own text (`SELECT 1`): unread is unknown there,
    // and the query is then not narrowed by it, which is the wide answer.
    for (const auto& [statement, faults] : inventory.unreported_in) {
        CAPTURE(statement);
        CHECK(statement == "SELECT 1");
    }
    for (const char* statement : {"BEGIN", "COMMIT", "PRAGMA database_list",
                                  "PRAGMA \"main\".schema_version", "PRAGMA main.table_list",
                                  "SELECT v FROM t WHERE id = 1", "SELECT * FROM t",
                                  "SELECT fault(v) FROM u", "SELECT v FROM other.x"}) {
        CAPTURE(statement);
        CHECK(inventory.failed_in[statement] > 0);
    }
    std::string where;
    for (const auto& [statement, faults] : inventory.failed_in) {
        where += "\n  " + std::to_string(faults) + "  " + statement;
    }
    for (const auto& [statement, faults] : inventory.unreported_in) {
        where += "\n  unreported: " + std::to_string(faults) + "  " + statement;
    }
    MESSAGE("interrupts injected: " << inventory.step_points << " single, "
            << inventory.cancel_points << " held; by the statement they fell in:" << where);
}

TEST_CASE("sixth review: a notify that fails loses nothing, at every call of a function") {
    Inventory inventory;
    for (bool attached : {false, true}) {
        for (Step step : {Step::Rows, Step::Schema, Step::RolledBack, Step::Redone}) {
            CAPTURE(attached);
            World world({.attached = attached});
            inject_each(world, step, Probe::Kind::Throw, inventory);
        }
    }
    CHECK(inventory.call_points > 0);
    CHECK(inventory.call_throws == inventory.call_points);
    MESSAGE("function failures injected: " << inventory.call_points);
}

TEST_CASE("sixth review: a notify that fails loses nothing, with a file locked at any statement") {
    // Another connection takes a file whole (BEGIN EXCLUSIVE) before the
    // notify, or as any statement of it starts, and lets go after. It
    // gets the lock only while the notify has not yet read that file.
    Inventory inventory;
    for (bool wal : {false, true}) {
        for (bool unread : {false, true}) {
            for (auto kind : {Probe::Kind::LockMain, Probe::Kind::LockOther}) {
                for (Step step : {Step::Rows, Step::Schema, Step::RolledBack, Step::Redone}) {
                    CAPTURE(wal);
                    CAPTURE(unread);
                    CAPTURE(kind == Probe::Kind::LockOther);
                    World world({.files = true, .wal = wal, .attached = true, .unread = unread});
                    inject_each(world, step, kind, inventory);
                }
            }
        }
    }
    CHECK(inventory.lock_faults > 0);
    CHECK(inventory.lock_throws > 0);
    MESSAGE("locks tried at " << inventory.statement_points << " statements, taken at "
            << inventory.lock_faults << ", failing " << inventory.lock_throws << " notifies");
}

TEST_CASE("sixth review: a notify that fails loses nothing, interrupted on files") {
    // The interrupts again where a second connection can tell: a
    // transaction left open is a snapshot that never moves (WAL) or a
    // lock nobody else gets past (a rollback journal).
    Inventory inventory;
    for (bool wal : {false, true}) {
        for (auto kind : {Probe::Kind::Interrupt, Probe::Kind::Cancel}) {
            CAPTURE(wal);
            CAPTURE(kind == Probe::Kind::Cancel);
            World world({.files = true, .wal = wal, .attached = true});
            inject_each(world, Step::Rows, kind, inventory);
        }
    }
    CHECK(inventory.failed_in["COMMIT"] > 0);
}

}  // namespace
