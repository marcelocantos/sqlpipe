// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0
//
// The fourth confirming review (Astra, at b008dc2, 2026-12-15): each
// finding from the reviewer's own reproduction. Most share one class: a
// query that narrowing had not accounted for and did not know it had not.
// The rule (narrowing is for the queries it positively recognises, and
// for no other) is at AccountedShape in dist/sqlpipe.cpp, and the
// differential oracle that holds it is tests/test_sqlite_semantics.cpp.
// Principles: docs/principles.md.
#include <doctest.h>
#include <sqlpipe.h>

#include <cstdint>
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
    std::int64_t count(const std::string& sql) {
        return static_cast<std::int64_t>(query(db, sql).rows.size());
    }
};

Message wire(const Message& m) { return deserialize(serialize(m)); }

// The replica applies a message, and a QueryWatch on its database, if
// there is one, is notified of the tables the message changed, with the
// changeset's rows when the message is a plain changeset. What the watch
// told is returned; the replica's replies go to `replies`.
std::vector<QueryResult> apply_and_notify(Replica& replica, QueryWatch* watch, const Message& msg,
                                          std::vector<OutMessage>* replies = nullptr) {
    const auto was_live = replica.state() == Replica::State::Live;
    auto hr = replica.handle_message(msg);
    if (replies) replies->insert(replies->end(), hr.messages.begin(), hr.messages.end());
    if (!watch) return {};
    std::set<std::string> tables;
    for (const auto& ev : hr.changes) {
        if (!ev.table.empty()) tables.insert(ev.table);
    }
    // Live again with no row changed (a schema adopted, a diff that found
    // nothing): what is owed is evaluated.
    if (tables.empty()) {
        return !was_live && replica.state() == Replica::State::Live ? watch->notify({}) : std::vector<QueryResult>{};
    }
    const auto* cs = std::get_if<ChangesetMsg>(&msg);
    return cs && !cs->scoped ? watch->notify(tables, cs->data) : watch->notify(tables);
}

// Everything the replica asks goes to the master, and everything the
// master answers goes back, until neither has more to say. What the
// watch on the replica's database told on the way is returned.
template <typename MasterSide>
std::vector<QueryResult> pump(MasterSide& master, Replica& replica,
                              std::vector<OutMessage> to_master, QueryWatch* watch = nullptr) {
    std::vector<QueryResult> told;
    for (int round = 0; round < 32 && !to_master.empty(); ++round) {
        std::vector<OutMessage> next;
        for (auto& out : to_master) {
            for (auto& reply : master.handle_message(wire(out.msg))) {
                auto results = apply_and_notify(replica, watch, wire(reply.msg), &next);
                told.insert(told.end(), results.begin(), results.end());
            }
        }
        to_master = std::move(next);
    }
    return told;
}

// One of the reviewer's cases: a schema, a query, and writes made on the
// master one at a time.
struct Case {
    std::string label;
    std::string schema;
    std::string sql;
    std::vector<std::string> writes;
};

// A watch on the replica's database, subscribed to the query, is told,
// after every write, what SQLite now answers: rows and column names both.
void subscription_is_told(const Case& c) {
    CAPTURE(c.label);
    CAPTURE(c.sql);
    DB m, r;
    m.exec(c.schema);
    r.exec(c.schema);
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
            for (auto& result : apply_and_notify(replica, &watch, wire(out.msg))) {
                last = result;
            }
        }
        const auto on_master = query(m.db, c.sql);
        const auto on_replica = query(r.db, c.sql);
        CHECK(on_replica.rows == on_master.rows);
        CHECK(last.rows == on_replica.rows);
        CHECK(last.columns == on_replica.columns);
    }
}

// A replica scoped by the query answers it as the master does.
void scope_holds_the_answer(const Case& c) {
    CAPTURE(c.label);
    CAPTURE(c.sql);
    DB m, r;
    m.exec(c.schema);
    r.exec(c.schema);
    Master master(m.db);
    MasterView view(master);
    Replica replica(r.db);
    for (const auto& write : c.writes) m.exec(write);
    const auto scope = scope_of_query(r.db, c.sql);
    CAPTURE(scope_to_json(scope));
    replica.set_scope(scope);
    pump(view, replica, replica.converge());
    REQUIRE(replica.state() == Replica::State::Live);
    CHECK(query(r.db, c.sql).rows == query(m.db, c.sql).rows);
}

const char* kT = "CREATE TABLE t(id INTEGER PRIMARY KEY)";
const char* kTU = "CREATE TABLE t(id INTEGER PRIMARY KEY);"
                  "CREATE TABLE u(id INTEGER PRIMARY KEY)";
const char* kTv = "CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)";
const char* kTvU = "CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT);"
                   "CREATE TABLE u(uid INTEGER PRIMARY KEY, v TEXT)";

std::vector<std::string> join_writes() {
    return {"INSERT INTO t VALUES(1,'a'); INSERT INTO u VALUES(2,'b')",
            "UPDATE u SET v='a'", "UPDATE t SET v='c'", "UPDATE u SET v='c'"};
}

} // namespace

// The authorizer reports t.id and u.uid for these joins and never the
// column they join on, and its list was taken for every column read: an
// UPDATE of v was held to touch nothing the query reads.
TEST_CASE("fourth review: a join by USING or NATURAL is told when its join column changes") {
    subscription_is_told({"USING", kTvU, "SELECT t.id,u.uid FROM t JOIN u USING(v)",
                          join_writes()});
    subscription_is_told({"NATURAL", kTvU, "SELECT t.id,u.uid FROM t NATURAL JOIN u",
                          join_writes()});
    // The form that is narrowed, to the same answers.
    subscription_is_told({"ON", kTvU, "SELECT t.id,u.uid FROM t JOIN u ON t.v=u.v",
                          join_writes()});
}

// "" is also how the authorizer says "no column in particular", and it
// was skipped as that.
TEST_CASE("fourth review: a column with the empty name is a column") {
    subscription_is_told({"empty column name",
                          R"(CREATE TABLE t(id INTEGER PRIMARY KEY, "" TEXT))",
                          R"(SELECT id, "" FROM t)",
                          {"INSERT INTO t VALUES(1,'abc')", R"(UPDATE t SET ""='xyz')"}});
}

// `2 IN t` reads t a second time with no SELECT in its text, and a view
// is scans behind a name: the count of SELECTs in the text said neither.
TEST_CASE("fourth review: a table read a second time out of sight is not narrowed") {
    const std::vector<std::string> two = {"INSERT INTO t VALUES(1)", "INSERT INTO t VALUES(2)"};
    const std::string view = std::string(kT) + "; CREATE VIEW vv AS SELECT id FROM t";
    for (const Case& c : {
            Case{"IN table", kT, "SELECT id FROM t WHERE id=1 AND 2 IN t", two},
            Case{"NOT IN table", kT, "SELECT id FROM t WHERE id=1 AND 2 NOT IN t",
                 {"INSERT INTO t VALUES(1)", "INSERT INTO t VALUES(2)", "DELETE FROM t WHERE id=2"}},
            Case{"view beside its table", view,
                 "SELECT b.id FROM t a CROSS JOIN vv b WHERE a.id=1", two},
            Case{"view alone", view, "SELECT id FROM vv WHERE id=2", two}}) {
        subscription_is_told(c);
        scope_holds_the_answer(c);
    }
}

// One scan's comparison was carried to another scan of the same table,
// and a compound query's branch was narrowed by its sibling's.
TEST_CASE("fourth review: a repeated scan and a compound query take their tables whole") {
    for (const Case& c : {
            Case{"scan, join, scan again", kTU,
                 "SELECT u.id FROM t a JOIN u ON a.id=u.id CROSS JOIN t b WHERE b.id=1",
                 {"INSERT INTO t VALUES(1),(2)", "INSERT INTO u VALUES(2)"}},
            Case{"scan again by inequality", kTU,
                 "SELECT u.id FROM t a JOIN u ON a.id=u.id JOIN t b ON b.id<>u.id WHERE b.id=1",
                 {"INSERT INTO t VALUES(1),(2)", "INSERT INTO u VALUES(2)"}},
            Case{"UNION ALL", kTU,
                 "SELECT id FROM t WHERE id=1 UNION ALL SELECT u.id FROM u JOIN t ON u.id=t.id",
                 {"INSERT INTO t VALUES(1); INSERT INTO u VALUES(2)", "INSERT INTO t VALUES(2)"}}}) {
        subscription_is_told(c);
        scope_holds_the_answer(c);
    }
}

// The row an UPDATE changed was looked up by the changeset's first
// column, read as a rowid.
TEST_CASE("fourth review: an updated row is found by its key, wherever the key is declared") {
    subscription_is_told({"key in the second column",
                          "CREATE TABLE t(k INTEGER, id INTEGER PRIMARY KEY, v INTEGER)",
                          "SELECT id FROM t WHERE k=2 AND v=1",
                          {"INSERT INTO t VALUES(2,1,1),(5,2,0)", "UPDATE t SET k=3 WHERE id=1",
                           "UPDATE t SET k=2 WHERE id=1", "UPDATE t SET v=0 WHERE id=1"}});
    subscription_is_told({"key in the second column, row not yet matching",
                          "CREATE TABLE t(k INTEGER, id INTEGER PRIMARY KEY, v INTEGER)",
                          "SELECT id FROM t WHERE k=2 AND v=1",
                          {"INSERT INTO t VALUES(2,1,0),(5,2,0)", "UPDATE t SET v=1 WHERE id=1"}});
    subscription_is_told({"generated column ahead of the key",
                          "CREATE TABLE t(v TEXT GENERATED ALWAYS AS (upper(s)) VIRTUAL,"
                          " id INTEGER PRIMARY KEY, s TEXT)",
                          "SELECT id,v FROM t WHERE s='BOB'",
                          {"INSERT INTO t(id,s) VALUES(1,'no')", "UPDATE t SET s='BOB'"}});
}

// 1e999 is infinity, which a scope's JSON form and its wire form cannot say.
TEST_CASE("fourth review: a comparison with a literal that is not finite widens the scope") {
    const std::vector<std::string> two = {"INSERT INTO t VALUES(1)", "INSERT INTO t VALUES(2)"};
    for (const Case& c : {Case{"infinity", kT, "SELECT id FROM t WHERE id<1e999", two},
                          Case{"underflow", kT, "SELECT id FROM t WHERE id>1e-999", two}}) {
        subscription_is_told(c);
        scope_holds_the_answer(c);
    }
    DB d;
    d.exec(kT);
    const auto scope = scope_of_query(d.db, "SELECT id FROM t WHERE id<1e999");
    REQUIRE(scope.tables.size() == 1);
    REQUIRE(scope.tables[0].any_of.size() == 1);
    CHECK(scope.tables[0].any_of[0].terms.empty());
    // What the scope does say goes to JSON and back.
    CHECK_NOTHROW(scope_from_json(scope_to_json(scope)));
}

// What is recognised is still narrowed: an update that cannot change the
// answer does not run the query, and one that can does.
TEST_CASE("fourth review: a recognised query is narrowed, and one that is not is run again") {
    struct Runs {
        std::string sql;
        int count = 0;
    };
    auto runs_for = [](const std::string& schema, const std::string& sql,
                       const std::string& write) {
        DB m, r;
        m.exec(schema);
        r.exec(schema);
        m.exec("INSERT INTO t VALUES(1,'bob'),(9,'other')");
        Master master(m.db);
        Replica replica(r.db);
        pump(master, replica, replica.converge());
        REQUIRE(replica.state() == Replica::State::Live);
        Runs runs{sql};
        QueryWatch watch(r.db);
        watch.subscribe(sql);
        m.exec("INSERT INTO t VALUES(2,'bob')");
        for (auto& out : master.flush()) apply_and_notify(replica, &watch, wire(out.msg));
        sqlite3_trace_v2(r.db, SQLITE_TRACE_STMT,
            [](unsigned, void* ctx, void*, void* text) {
                auto& seen = *static_cast<Runs*>(ctx);
                if (seen.sql == static_cast<const char*>(text)) ++seen.count;
                return 0;
            }, &runs);
        m.exec(write);
        for (auto& out : master.flush()) apply_and_notify(replica, &watch, wire(out.msg));
        sqlite3_trace_v2(r.db, 0, nullptr, nullptr);
        return runs.count;
    };
    const std::string schema = std::string(kTv) + ";CREATE TABLE u(uid INTEGER PRIMARY KEY, v TEXT)";
    const char* miss = "UPDATE t SET v='nobody' WHERE id=9";
    const char* hit = "UPDATE t SET v='bob' WHERE id=9";
    // Recognised: one SELECT, stored tables, explicit references.
    // (The shape has since been made smaller, and its edge is pinned in
    // tests/test_fifth_review.cpp.)
    for (const char* sql : {"SELECT id FROM t WHERE v='bob'",
                            "SELECT t.id FROM t JOIN u ON u.uid=t.id WHERE t.v='bob'",
                            "SELECT a.id FROM t AS a, u WHERE a.v IN ('bob','al') AND u.uid=a.id",
                            "SELECT * FROM t WHERE v='bob' AND id BETWEEN 1 AND 100",
                            "SELECT * FROM t WHERE v='bob' ORDER BY id LIMIT 5",
                            "SELECT id AS n FROM t WHERE v='bob' ORDER BY n DESC LIMIT 5",
                            "SELECT id, v AS id2 FROM t WHERE v='bob' AND id > 0"}) {
        CAPTURE(std::string(sql));
        CHECK(runs_for(schema, sql, miss) == 0);
        CHECK(runs_for(schema, sql, hit) == 1);
    }
    // Not recognised: the same answers, by running the query.
    for (const char* sql : {"SELECT id AS n, count(*) FROM t WHERE v='bob' GROUP BY id ORDER BY n",
                            "SELECT id, v AS id2 FROM t WHERE v='bob' AND CASE WHEN id > 0 THEN 1 END",
                            "SELECT id FROM t WHERE v='bob' AND id IN (SELECT uid FROM u)",
                            "SELECT t.id FROM t JOIN u USING(v) WHERE t.v='bob'",
                            "SELECT id FROM t WHERE v='bob' UNION SELECT uid FROM u",
                            "SELECT a.id FROM t a JOIN t b ON a.id=b.id WHERE a.v='bob'",
                            "SELECT t.id FROM t LEFT JOIN u ON u.uid=t.id WHERE t.v='bob'",
                            "WITH w AS (SELECT id FROM t WHERE v='bob') SELECT id FROM w",
                            // LIMIT with ties in the order: which rows are kept
                            // depends on the plan, which any write can change.
                            "SELECT * FROM t WHERE v='bob' LIMIT 5",
                            "SELECT * FROM t WHERE v='bob' ORDER BY v LIMIT 5",
                            // ORDER BY takes the alias, not the key it is named for.
                            "SELECT v AS id FROM t WHERE v='bob' ORDER BY id LIMIT 5",
                            "SELECT t.id FROM t, u WHERE t.v='bob' ORDER BY t.id LIMIT 5",
                            "SELECT id FROM t WHERE v='bob' AND EXISTS (SELECT 1 FROM u)",
                            "SELECT id, (SELECT count(*) FROM u) FROM t WHERE v='bob'"}) {
        CAPTURE(std::string(sql));
        CHECK(runs_for(schema, sql, miss) == 1);
    }
}

// ALTER TABLE left a subscription with the columns, statement and
// comparisons of the schema it was made under.
TEST_CASE("fourth review: a subscription follows a schema its replica adopts") {
    for (const std::string alter : {"ALTER TABLE t ADD COLUMN note TEXT",
                                    "ALTER TABLE t RENAME COLUMN v TO value"}) {
        CAPTURE(alter);
        DB m, r;
        m.exec(kTv);
        r.exec(kTv);
        Master master(m.db);
        ReplicaConfig config;
        config.schema_policy = SchemaPolicy::Adopt;
        Replica replica(r.db, config);
        pump(master, replica, replica.converge());
        const std::string sql = "SELECT * FROM t";
        QueryWatch watch(r.db);
        watch.subscribe(sql);
        QueryResult last;
        auto send = [&](const std::string& statement) {
            CAPTURE(statement);
            m.exec(statement);
            for (auto& result : pump(master, replica, [&] {
                    std::vector<OutMessage> to_master;
                    for (auto& out : master.flush()) {
                        for (auto& s : apply_and_notify(replica, &watch, wire(out.msg), &to_master)) {
                            last = s;
                        }
                    }
                    return to_master;
                }(), &watch)) {
                last = result;
            }
            const auto actual = query(r.db, sql);
            CHECK(replica.state() == Replica::State::Live);
            CHECK(last.columns == actual.columns);
            CHECK(last.rows == actual.rows);
            CHECK(actual.rows == query(m.db, sql).rows);
        };
        send("INSERT INTO t VALUES(1,'one')");
        send(alter);
        send(alter.find("ADD") != std::string::npos ? "UPDATE t SET note='hey'"
                                                     : "UPDATE t SET value='two'");
        send("INSERT INTO t(id) VALUES(2)");
    }
}

TEST_CASE("fourth review: a schema change rebuilds every subscription, or says which cannot be") {
    DB d;
    d.exec(kTv);
    d.exec("INSERT INTO t VALUES(1,'one')");
    QueryWatch watch(d.db);
    SubscribeOptions keyed;
    keyed.deltas = true;
    keyed.key = {"id"};
    const auto star = watch.subscribe("SELECT * FROM t", keyed);
    const auto narrowed = watch.subscribe("SELECT id FROM t WHERE v='one'");
    CHECK(watch.notify({"t"}).size() == 2);

    // A column added: the same rows under more names are another result,
    // and nothing was written to say so but the DDL.
    d.exec("ALTER TABLE t ADD COLUMN note TEXT");
    auto told = watch.notify(std::set<std::string>{});
    REQUIRE(told.size() == 1);
    CHECK(told[0].id == star);
    CHECK(told[0].columns == std::vector<std::string>{"id", "v", "note"});
    REQUIRE(told[0].delta);
    CHECK(told[0].delta->removed.size() == 1);
    CHECK(told[0].delta->added.size() == 1);
    CHECK(told[0].delta->added[0].size() == 3);

    // A column moved: the comparison on v is now on another place in a
    // changeset, and still decides.
    d.exec("ALTER TABLE t ADD COLUMN w TEXT; ALTER TABLE t DROP COLUMN note");
    d.exec("UPDATE t SET v='two' WHERE id=1");
    told = watch.notify({"t"});
    CHECK(told.size() == 2);

    // A query the schema no longer runs is an error at every notify, not
    // a subscription that goes quiet, until it is unsubscribed.
    d.exec("ALTER TABLE t RENAME COLUMN v TO value");
    for (int i = 0; i < 2; ++i) {
        try {
            watch.notify({"t"});
            FAIL("notify returned with a subscription that cannot run");
        } catch (const Error& e) {
            CHECK(e.code() == ErrorCode::QueryFailed);
            CHECK(std::string(e.what()).find("SELECT id FROM t WHERE v='one'") !=
                  std::string::npos);
        }
    }
    watch.unsubscribe(narrowed);
    told = watch.notify({"t"});
    REQUIRE(told.size() == 1);
    CHECK(told[0].columns == std::vector<std::string>{"id", "value", "w"});
}

TEST_CASE("fourth review: a scope derived from queries follows the schema") {
    const char* schema = "CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT);"
                         "CREATE TABLE u(id INTEGER PRIMARY KEY, v TEXT);"
                         "CREATE VIEW vv AS SELECT id FROM t WHERE v='a'";
    DB m, r;
    m.exec(schema);
    r.exec(schema);
    m.exec("INSERT INTO t VALUES(1,'a'),(2,'b'); INSERT INTO u VALUES(7,'a'),(8,'a')");
    const std::string sql = "SELECT id FROM vv";
    Replica replica(r.db);
    replica.set_scope_queries({sql});
    {
        Master master(m.db);
        MasterView view(master);
        pump(view, replica, replica.converge());
        REQUIRE(replica.state() == Replica::State::Live);
        CHECK(query(r.db, sql).rows == query(m.db, sql).rows);
        // The view reads t, so t is what the replica holds.
        CHECK(r.count("SELECT 1 FROM t") == 2);
        CHECK(r.count("SELECT 1 FROM u") == 0);
    }
    // The application changes what the view reads, on both sides, and
    // reconnects. The query's text is the same, and it reads another
    // table: the scope asked for is derived again.
    for (DB* d : {&m, &r}) {
        d->exec("DROP VIEW vv; CREATE VIEW vv AS SELECT id FROM u WHERE v='a'");
    }
    Master master(m.db);
    MasterView view(master);
    pump(view, replica, replica.converge());
    CHECK(replica.state() == Replica::State::Live);
    CHECK(query(r.db, sql).rows == query(m.db, sql).rows);
    CHECK(r.count("SELECT 1 FROM u") == 2);
}

// ── Upgrades ────────────────────────────────────────────────────
//
// A release before 0.40 neither sends "SQLite Users" nor counts it in
// its schema. A replica of this release that has the table read such a
// master's schema as "the master has no such table", and under
// SchemaPolicy::Adopt dropped its own, rows and all.

namespace {

const char* kOrdinary = "CREATE TABLE t(id INTEGER PRIMARY KEY);";
const char* kHidden = R"(CREATE TABLE "SQLite Users"(id INTEGER PRIMARY KEY, v TEXT);)";

// What a master that does not count "SQLite Users" answers a replica
// that does: its fingerprint (of the tables it counts, under the id every
// release computes) and their SQL.
ErrorMsg mismatch_from_a_master_without_the_table() {
    DB plain;
    plain.exec(kOrdinary);
    Master master(plain.db);
    return ErrorMsg{ErrorCode::SchemaMismatch, "schema mismatch",
                    master.schema_version(), "CREATE TABLE t(id INTEGER PRIMARY KEY);"};
}

} // namespace

TEST_CASE("fourth review: a replica does not drop a table an older master hides") {
    DB r;
    r.exec(std::string(kOrdinary) + kHidden);
    r.exec(R"(INSERT INTO "SQLite Users" VALUES(1,'kept'))");
    std::vector<std::string> errors;
    ReplicaConfig config;
    config.schema_policy = SchemaPolicy::Adopt;
    config.on_log = [&](LogLevel level, std::string_view text) {
        if (level >= LogLevel::Error) errors.emplace_back(text);
    };
    Replica replica(r.db, config);
    replica.converge();
    const auto reply = mismatch_from_a_master_without_the_table();
    REQUIRE(reply.remote_schema_version != replica.schema_version());
    try {
        replica.handle_message(wire(Message{reply}));
    } catch (const Error&) {
        // A refusal may be thrown or held as the Error state; either is said.
    }
    CHECK(replica.state() == Replica::State::Error);
    CHECK(r.count(R"(SELECT 1 FROM "SQLite Users" WHERE v='kept')") == 1);
    bool said = false;
    for (const auto& line : errors) said = said || line.find("SQLite Users") != std::string::npos;
    CHECK(said);
}

TEST_CASE("fourth review: a schema with a table older releases hid says so in its fingerprint") {
    DB plain, hidden;
    plain.exec(kOrdinary);
    hidden.exec(std::string(kOrdinary) + kHidden);
    Master a(plain.db), b(hidden.db);
    // Every other schema keeps the id older releases compute, and so
    // still matches them.
    REQUIRE(!a.schema_version().empty());
    CHECK(a.schema_version()[0] == static_cast<std::uint8_t>(SchemaFingerprintAlgo::SqliftSha256));
    CHECK(b.schema_version()[0] ==
          static_cast<std::uint8_t>(SchemaFingerprintAlgo::SqliftSha256LiteralNames));
    // sqlpipe's own tables and SQLite's are not the application's under
    // either rule.
    DB own;
    own.exec(std::string(kOrdinary) + "CREATE TABLE _sqlpipe_local(id INTEGER PRIMARY KEY)");
    Master c(own.db);
    CHECK(c.schema_version() == a.schema_version());
}

TEST_CASE("fourth review: a replica adopts such a table's schema from a master that counts it") {
    DB m, r;
    m.exec(std::string(kOrdinary) +
           R"(CREATE TABLE "SQLite Users"(id INTEGER PRIMARY KEY, v TEXT, w TEXT);)");
    m.exec(R"(INSERT INTO "SQLite Users" VALUES(1,'from master','w'))");
    r.exec(std::string(kOrdinary) + kHidden);
    Master master(m.db);
    ReplicaConfig config;
    config.schema_policy = SchemaPolicy::Adopt;
    Replica replica(r.db, config);
    pump(master, replica, replica.converge());
    CHECK(replica.state() == Replica::State::Live);
    CHECK(r.count(R"(SELECT 1 FROM "SQLite Users" WHERE w='w')") == 1);
}

// A schema sqlift cannot read in a database of its own (a collation only
// the application's connection has) stops the endpoint where it is made.
TEST_CASE("fourth review: a table with an application's collation is refused aloud") {
    DB d;
    sqlite3_create_collation(d.db, "bylen", SQLITE_UTF8, nullptr,
        [](void*, int n, const void*, int m, const void*) { return n - m; });
    d.exec("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT COLLATE bylen)");
    try {
        Master master(d.db);
        master.schema_version();
        FAIL("a master was made over a schema it cannot fingerprint");
    } catch (const Error& e) {
        CHECK(std::string(e.what()).find("bylen") != std::string::npos);
    }
    // A subscription on such a column, on a connection that has the
    // collation, compares as SQLite does: by running the query.
    QueryWatch watch(d.db);
    d.exec("INSERT INTO t VALUES(1,'other')");
    const auto id = watch.subscribe("SELECT id FROM t WHERE v='abc'");
    CHECK(watch.notify({"t"}).size() == 1);
    d.exec("UPDATE t SET v='xyz' WHERE id=1");
    auto told = watch.notify({"t"});
    REQUIRE(told.size() == 1);
    CHECK(told[0].id == id);
    CHECK(told[0].rows.size() == 1);
}
