// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0
//
// Named schemas on one database (🎯T155.2; docs/schema-as-rows.md section 4,
// and docs/principles.md). A database's tables belong to named schemas, each
// with its own definer, policy and channels: what happens to one (a
// mismatch, a failed migration, a refused row, DDL) leaves the others Live
// and costs them nothing, not one row rehashed. Migrating a schema is one
// transaction. No wire change: the definitions a follower takes up arrive as
// v0.42.0 sends them, or are handed to migrate_schema by the application.
#include <doctest.h>
#include <sqlpipe.h>

#include <cstdio>
#include <deque>
#include <filesystem>
#include <functional>
#include <memory>
#include <random>
#include <set>
#include <sqlite3.h>
#include <string>
#include <utility>
#include <vector>

using namespace sqlpipe;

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
    /// The schema of the main database: every object's SQL, in order.
    std::string schema() const { return text("SELECT type, name, sql FROM sqlite_master ORDER BY type, name"); }
};

/// A Master and a Replica of it, with every message through the wire format.
struct Link {
    Master*  master;
    Replica* replica;
    int      rounds = 0;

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
    bool live() const { return replica->state() == Replica::State::Live; }
};

LogCallback keep(std::string& to) {
    return [&to](LogLevel l, std::string_view m) {
        if (l == LogLevel::Error || l == LogLevel::Warn) to += std::string(m) + "\n";
    };
}

std::size_t count(const std::string& in, const std::string& what) {
    std::size_t n = 0;
    for (auto at = in.find(what); at != std::string::npos; at = in.find(what, at + 1)) ++n;
    return n;
}

std::string seq_of(DB& db, const std::string& key) {
    return db.text("SELECT value FROM _sqlpipe_meta WHERE key = '" + key + "'");
}

MasterConfig sends(const std::string& schema) {
    MasterConfig c;
    c.schema = schema;
    c.seq_key = schema;
    return c;
}
ReplicaConfig takes(const std::string& schema, SchemaRole role = {}, std::string* log = nullptr) {
    ReplicaConfig c;
    c.schema = schema;
    c.seq_key = schema + "<hub";
    c.schema_role = std::move(role);
    c.schema_policy = SchemaPolicy::Adopt;
    if (log) c.on_log = keep(*log);
    return c;
}

const std::string kA = "CREATE TABLE a1 (id INTEGER PRIMARY KEY, v TEXT);";
/// A column more, and an index the copy's own rows may break. (v0.42.0's
/// fingerprint does not see an index by itself.)
const std::string kUniqueA = "CREATE TABLE a1 (id INTEGER PRIMARY KEY, v TEXT, n INTEGER); CREATE UNIQUE INDEX one_v ON a1 (v);";
const std::string kB = "CREATE TABLE b1 (id INTEGER PRIMARY KEY, w TEXT); CREATE INDEX b1_w ON b1 (w);";

/// A hub that defines `a` and `b`, a copy that follows both, and a link for
/// each schema, every one Live.
struct TwoSchemas {
    DB hub, copy;
    std::string log;
    std::unique_ptr<Master> ma, mb;
    std::unique_ptr<Replica> ra, rb;
    Link la{nullptr, nullptr}, lb{nullptr, nullptr};

    explicit TwoSchemas(SchemaRole copy_role = {}, SchemaPolicy a_policy = SchemaPolicy::Adopt,
                        std::optional<Origin> a_origin = {}) {
        define(hub, "a", a_origin ? "CREATE TABLE a1 (id INTEGER PRIMARY KEY, sqlpipe_origin TEXT, v TEXT);" : kA);
        define(hub, "b", kB);
        if (a_origin) hub.exec("INSERT INTO a1 VALUES (1, 'hub', 'one'), (2, 'hub', 'two')");
        else hub.exec("INSERT INTO a1 VALUES (1, 'one'), (2, 'two')");
        hub.exec("INSERT INTO b1 VALUES (1, 'x'), (2, 'y'), (3, 'z')");
        ma = std::make_unique<Master>(hub, sends("a"));
        // One row to a bucket, so the rows rehashed are the rows written.
        auto cb = sends("b");
        cb.bucket_size = 1;
        mb = std::make_unique<Master>(hub, cb);
        auto ca = takes("a", copy_role, &log);
        ca.schema_policy = a_policy;
        ca.origin = a_origin;
        // A Refuse copy is given the definition by its application.
        if (a_policy == SchemaPolicy::Refuse) migrate_schema(copy, "a", schema_sql(hub, "a"), copy_role);
        ra = std::make_unique<Replica>(copy, ca);
        auto rcb = takes("b", copy_role, &log);
        rcb.bucket_size = 1;
        rb = std::make_unique<Replica>(copy, rcb);
        la = {ma.get(), ra.get()};
        lb = {mb.get(), rb.get()};
        la.converge();
        lb.converge();
        REQUIRE(la.live());
        REQUIRE(lb.live());
        REQUIRE(copy.text("SELECT * FROM b1") == "1|x\n2|y\n3|z\n");
        // Both have hashed b once; from here on only what is written is.
        lb.converge();
    }
    struct Cost { std::uint64_t master, replica; };
    Cost b_hashed() const { return {mb->hash_stats().rows_hashed, rb->hash_stats().rows_hashed}; }
    /// `b` goes on: a write, a flush and a round, all as before.
    void b_goes_on(const Cost& before) {
        hub.exec("INSERT INTO b1 VALUES (4, 'w')");
        lb.flush();
        CHECK(lb.live());
        CHECK(copy.text("SELECT * FROM b1 WHERE id = 4") == "4|w\n");
        lb.converge();
        CHECK(lb.live());
        const auto after = b_hashed();
        // The row written is the only one rehashed, on each side.
        CHECK(after.master - before.master <= 1);
        CHECK(after.replica - before.replica <= 1);
    }
};

}  // namespace

TEST_CASE("named schemas: a mismatch in one leaves the other Live, with no row rehashed") {
    TwoSchemas t({}, SchemaPolicy::Refuse);
    const auto before = t.b_hashed();
    const auto b_seq = seq_of(t.hub, "b");
    define(t.hub, "a", "CREATE TABLE a1 (id INTEGER PRIMARY KEY, v TEXT, mood TEXT);");
    t.la.flush();
    CHECK(t.ra->state() == Replica::State::Error);
    CHECK(seq_of(t.hub, "b") == b_seq);  // No mark on `b`.
    t.b_goes_on(before);
}

TEST_CASE("named schemas: a failed migration in one leaves the other Live, with no row rehashed") {
    // The copy writes rows of `a` itself (it sends), so its rows are not the
    // hub's to fetch again: it is held, every table as it was.
    TwoSchemas t({.sends = true});
    t.copy.exec("INSERT INTO a1 VALUES (3, 'two')");
    const auto before = t.b_hashed();
    const auto had = t.copy.schema();
    define(t.hub, "a", kUniqueA);
    t.la.flush();
    CHECK(t.ra->state() == Replica::State::Error);
    CHECK(t.copy.schema() == had);
    CHECK(count(t.log, "schema 'a': ") >= 1);
    CHECK(t.log.find("UNIQUE") != std::string::npos);
    t.b_goes_on(before);
}

TEST_CASE("named schemas: a refused row in one leaves the other Live, with no row rehashed") {
    TwoSchemas t({}, SchemaPolicy::Adopt, Origin::fixed("hub"));
    const auto before = t.b_hashed();
    // A row the copy's channel for `a` does not own.
    t.hub.exec("INSERT INTO a1 VALUES (3, 'stranger', 'three')");
    CHECK_THROWS(t.la.flush());
    CHECK(t.copy.text("SELECT count(*) FROM a1") == "2\n");
    t.b_goes_on(before);
}

TEST_CASE("named schemas: DDL outside define() costs only the schema it touched") {
    TwoSchemas t;
    t.lb.converge();
    const auto before = t.b_hashed();
    const auto b_seq = seq_of(t.hub, "b");
    const auto a_seq = seq_of(t.hub, "a");
    SUBCASE("on the sender: a column added, which SchemaMark can vouch left `b` alone") {
        t.hub.exec("ALTER TABLE a1 ADD COLUMN n INTEGER; INSERT INTO a1 VALUES (3, 'three', 3)");
        t.la.flush();
        t.la.converge();
        CHECK(t.la.live());
        CHECK(t.copy.text("SELECT * FROM a1") == "1|one|NULL\n2|two|NULL\n3|three|3\n");
        CHECK(seq_of(t.hub, "b") == b_seq);
        t.b_goes_on(before);
    }
    SUBCASE("on the receiver: a column added, which it can vouch left `b` alone") {
        // `a` differs from its sender now, by a change made here that an
        // adoption would undo: held, by name (T155.1), and `b` goes on.
        t.copy.exec("ALTER TABLE a1 ADD COLUMN n INTEGER");
        t.la.converge();
        CHECK_FALSE(t.la.live());
        CHECK(t.log.find("schema drift") != std::string::npos);
        CHECK(t.copy.text("SELECT * FROM a1") == "1|one|NULL\n2|two|NULL\n");
        t.b_goes_on(before);
    }
    // A table dropped and made again alike moves the count by more than the
    // schema shows, so SchemaMark cannot say which table it was: every
    // channel compares. `b` costs a rehash then, and is still right.
    SUBCASE("on the sender: the table made again alike, with other rows") {
        t.hub.exec("DROP TABLE a1; " + kA + " INSERT INTO a1 VALUES (7, 'seven')");
        t.la.flush();
        CHECK(seq_of(t.hub, "a") != a_seq);  // A mark: the rows went with no changeset.
        t.la.converge();
        CHECK(t.la.live());
        CHECK(t.copy.text("SELECT * FROM a1") == "7|seven\n");
        t.lb.flush();
        t.lb.converge();
        CHECK(t.lb.live());
        CHECK(t.copy.text("SELECT * FROM b1") == "1|x\n2|y\n3|z\n");
    }
    SUBCASE("on the receiver: the table made again alike, empty") {
        t.copy.exec("DROP TABLE a1; " + kA);
        t.la.converge();
        CHECK(t.la.live());
        CHECK(t.copy.text("SELECT * FROM a1") == "1|one\n2|two\n");
        t.lb.converge();
        CHECK(t.lb.live());
        CHECK(t.copy.text("SELECT * FROM b1") == "1|x\n2|y\n3|z\n");
    }
}

TEST_CASE("named schemas: migration is one transaction, and a refusal names the table") {
    DB hub;
    define(hub, "a", "CREATE TABLE t1 (id INTEGER PRIMARY KEY, v TEXT); CREATE TABLE t2 (id INTEGER PRIMARY KEY, w TEXT);");
    hub.exec("INSERT INTO t1 VALUES (1, 'x'); INSERT INTO t2 VALUES (1, 'same'), (2, 'same')");
    const auto schema = hub.schema();
    const auto members = hub.text("SELECT * FROM _sqlpipe_member ORDER BY tbl");
    const auto meta = hub.text("SELECT * FROM _sqlpipe_meta ORDER BY key");
    std::string why;
    try {
        define(hub, "a", "CREATE TABLE t1 (id INTEGER PRIMARY KEY, v TEXT, added TEXT DEFAULT 'd');"
                         "CREATE TABLE t2 (id INTEGER PRIMARY KEY, w TEXT); CREATE UNIQUE INDEX one_w ON t2 (w);"
                         "CREATE TABLE t3 (id INTEGER PRIMARY KEY);");
    } catch (const Error& e) {
        CHECK(e.code() == ErrorCode::SchemaMismatch);
        why = e.what();
    }
    CHECK(why.find("t2") != std::string::npos);
    CHECK(why.find("schema 'a'") != std::string::npos);
    CHECK(hub.schema() == schema);
    CHECK(hub.text("SELECT * FROM _sqlpipe_member ORDER BY tbl") == members);
    CHECK(hub.text("SELECT * FROM _sqlpipe_meta ORDER BY key") == meta);
    CHECK(hub.text("SELECT * FROM t2") == "1|same\n2|same\n");

    // A follower that sends: what it set aside of a column that goes is
    // taken back with the rest.
    DB pad;
    migrate_schema(pad, "a", "CREATE TABLE t1 (id INTEGER PRIMARY KEY, v TEXT, mood TEXT);"
                             "CREATE TABLE t2 (id INTEGER PRIMARY KEY, w TEXT);", {.sends = true});
    pad.exec("INSERT INTO t1 VALUES (1, 'x', 'calm'); INSERT INTO t2 VALUES (1, 'same'), (2, 'same')");
    const auto pad_schema = pad.schema();
    CHECK_THROWS_WITH_AS(migrate_schema(pad, "a", "CREATE TABLE t1 (id INTEGER PRIMARY KEY, v TEXT);"
                                                  "CREATE TABLE t2 (id INTEGER PRIMARY KEY, w TEXT);"
                                                  "CREATE UNIQUE INDEX one_w ON t2 (w);", {.sends = true}),
                         doctest::Contains("t2"), Error);
    CHECK(pad.schema() == pad_schema);
    CHECK(pad.text("SELECT count(*) FROM _sqlpipe_kept") == "0\n");
    CHECK(pad.text("SELECT * FROM t1") == "1|x|calm\n");
}

TEST_CASE("named schemas: what is refused, by name, where a schema is declared") {
    DB db;
    db.exec("CREATE TABLE outside (id INTEGER PRIMARY KEY, v TEXT); CREATE TABLE _sqlpipe_meta (key TEXT PRIMARY KEY, value)");
    define(db, "other", "CREATE TABLE theirs (id INTEGER PRIMARY KEY)");
    const std::string a = "CREATE TABLE a (id INTEGER PRIMARY KEY, name TEXT, big TEXT AS (upper(name)));";
    auto refusal = [&](const std::string& sql) {
        const auto schema = db.schema();
        try {
            define(db, "s", sql);
        } catch (const Error& e) {
            CHECK(db.schema() == schema);
            return std::string(e.what());
        }
        return std::string("accepted");
    };
    // A generated column is not written, and is no refusal.
    CHECK(refusal(a + "CREATE TABLE b (id INTEGER PRIMARY KEY, a_id INTEGER REFERENCES a (id))") == "accepted");
    db.exec("DROP TABLE a; DROP TABLE b; DELETE FROM _sqlpipe_member WHERE schema = 's'");
    CHECK(refusal(a + "CREATE TABLE c (id INTEGER PRIMARY KEY, o INTEGER REFERENCES outside (id))")
              .find("table 'c' has a foreign key to 'outside'") != std::string::npos);
    CHECK(refusal(a + "CREATE TRIGGER x AFTER UPDATE OF name ON a BEGIN INSERT INTO outside (v) VALUES (new.name); END")
              .find("reaches 'outside'") != std::string::npos);
    CHECK(refusal(a + "CREATE TRIGGER x AFTER INSERT ON a BEGIN DELETE FROM _sqlpipe_meta; END")
              .find("reaches '_sqlpipe_meta'") != std::string::npos);
    CHECK(refusal(a + "CREATE TRIGGER x AFTER DELETE ON a BEGIN SELECT count(*) FROM sqlite_master; END")
              .find("reaches 'sqlite_master'") != std::string::npos);
    CHECK(refusal(a + "CREATE VIEW w AS SELECT a.id, outside.v FROM a, outside")
              .find("view 'w' reaches 'outside'") != std::string::npos);
    CHECK(refusal(a + "CREATE VIEW w AS SELECT * FROM a; CREATE TRIGGER x INSTEAD OF DELETE ON w BEGIN DELETE FROM outside; END") ==
          "schema 's': it reaches outside itself: view 'w' reaches 'outside'");
    CHECK(refusal(a + "CREATE TRIGGER x AFTER INSERT ON a BEGIN DELETE FROM gone; END")
              .find("does not compile") != std::string::npos);
    CHECK(refusal("CREATE TABLE theirs (id INTEGER PRIMARY KEY)").find("in schema 'other'") != std::string::npos);
    CHECK(refusal("CREATE TABLE _sqlpipe_x (id INTEGER PRIMARY KEY)").find("of SQLite's or sqlpipe's own") != std::string::npos);
    CHECK(refusal("CREATE TABLE k (v TEXT)").find("no INTEGER PRIMARY KEY") != std::string::npos);
    CHECK_THROWS_WITH_AS(define(db, "main", a), doctest::Contains("not 'main'"), Error);
    // A channel names a schema or a filter, not both.
    MasterConfig m = sends("other");
    m.table_filter = std::set<std::string>{"theirs"};
    CHECK_THROWS_AS(Master(db, m), Error);
    ReplicaConfig r = takes("other");
    r.table_filter = std::set<std::string>{"theirs"};
    CHECK_THROWS_AS(Replica(db, r), Error);
}

TEST_CASE("named schemas: a table that leaves the definition stays, with its rows, in no schema") {
    DB hub, copy;
    define(hub, "a", kA + "CREATE TABLE a2 (id INTEGER PRIMARY KEY, v TEXT);");
    hub.exec("CREATE TABLE plain (id INTEGER PRIMARY KEY, v TEXT); INSERT INTO plain VALUES (1, 'main');"
             "INSERT INTO a1 VALUES (1, 'x'); INSERT INTO a2 VALUES (1, 'y')");
    Master ma(hub, sends("a"));
    Replica ra(copy, takes("a"));
    Link la{&ma, &ra};
    la.converge();
    REQUIRE(la.live());
    REQUIRE(copy.text("SELECT * FROM a2") == "1|y\n");

    define(hub, "a", kA);
    CHECK(schema_tables(hub, "a") == std::set<std::string>{"a1"});
    CHECK(hub.text("SELECT schema FROM _sqlpipe_member WHERE tbl = 'a2'") == "\n");
    CHECK(hub.text("SELECT * FROM a2") == "1|y\n");
    hub.exec("INSERT INTO a2 VALUES (2, 'unsent'); INSERT INTO a1 VALUES (2, 'sent')");
    la.flush();
    la.converge();
    CHECK(la.live());
    CHECK(copy.text("SELECT * FROM a1") == "1|x\n2|sent\n");
    // On the copy too it stays, with what it had, and goes nowhere.
    CHECK(copy.text("SELECT * FROM a2") == "1|y\n");
    CHECK(copy.text("SELECT schema FROM _sqlpipe_member WHERE tbl = 'a2'") == "\n");

    // It is not in `main` either: a channel of no schema leaves it out.
    DB other;
    Master all(hub, [] { MasterConfig c; c.seq_key = "all"; return c; }());
    Replica every(other, [] { ReplicaConfig c; c.schema_policy = SchemaPolicy::Adopt; return c; }());
    Link l{&all, &every};
    l.converge();
    CHECK(l.live());
    CHECK(other.text("SELECT * FROM plain") == "1|main\n");
    CHECK(other.text("SELECT name FROM sqlite_master WHERE name IN ('a1', 'a2')") == "");
}

TEST_CASE("named schemas: a follower that only receives clears rows that are in the way; one that sends is held") {
    for (bool sends_too : {false, true}) {
        CAPTURE(sends_too);
        DB hub, copy;
        std::string log;
        define(hub, "a", kA);
        hub.exec("INSERT INTO a1 VALUES (1, 'same'), (2, 'same')");
        Master ma(hub, sends("a"));
        Replica ra(copy, takes("a", {.sends = sends_too}, &log));
        Link la{&ma, &ra};
        la.converge();
        REQUIRE(la.live());
        // The hub's rows now fit an index the copy's rows break.
        hub.exec("UPDATE a1 SET v = 'other' WHERE id = 2");
        define(hub, "a", kUniqueA);
        const auto had = copy.schema();
        la.flush();
        if (!sends_too) {
            CHECK(log.find("cleared, to be fetched again") != std::string::npos);
            CHECK(la.live());
            CHECK(copy.text("SELECT * FROM a1") == "1|same|NULL\n2|other|NULL\n");
            CHECK(copy.text("SELECT name FROM sqlite_master WHERE name = 'one_v'") == "one_v\n");
        } else {
            CHECK(ra.state() == Replica::State::Error);
            CHECK(log.find("schema 'a': ") != std::string::npos);
            CHECK(copy.schema() == had);
            CHECK(copy.text("SELECT * FROM a1") == "1|same\n2|same\n");
        }
    }
}

TEST_CASE("named schemas: a migration that failed is tried once for each definition, and again when made again") {
    DB hub, copy;
    std::string log;
    define(hub, "a", kA);
    hub.exec("INSERT INTO a1 VALUES (1, 'x')");
    // The copy defines a schema of its own and sends it.
    define(copy, "mine", "CREATE TABLE m (id INTEGER PRIMARY KEY, v TEXT)");
    copy.exec("INSERT INTO m VALUES (1, 'm')");
    Master mine(copy, sends("mine"));
    (void)mine.flush();
    const auto mine_seq = seq_of(copy, "mine");

    Master ma(hub, sends("a"));
    auto ra = std::make_unique<Replica>(copy, takes("a", {.sends = true}, &log));
    Link la{&ma, ra.get()};
    la.converge();
    REQUIRE(la.live());
    copy.exec("INSERT INTO a1 VALUES (2, 'x')");  // In the way of what follows.
    define(hub, "a", kUniqueA);
    la.flush();
    REQUIRE(ra->state() == Replica::State::Error);
    const auto tried = [&] { return count(log, "adopt schema: migration failed"); };
    CHECK(tried() == 1);
    for (int i = 0; i < 3; ++i) {
        ra->reset();
        la.converge();
        CHECK(ra->state() == Replica::State::Error);
    }
    CHECK(tried() == 1);
    CHECK(count(log, "schema 'a' is held") == 3);
    // The held schema took no sequence number from the one beside it.
    CHECK(mine.flush().empty());
    CHECK(seq_of(copy, "mine") == mine_seq);

    // Made again (a restart), it tries once more.
    ra = std::make_unique<Replica>(copy, takes("a", {.sends = true}, &log));
    la.replica = ra.get();
    la.converge();
    CHECK(tried() == 2);
    // So it does for another definition; this one it can take.
    copy.exec("DELETE FROM a1 WHERE id = 2");
    define(hub, "a", "CREATE TABLE a1 (id INTEGER PRIMARY KEY, v TEXT, n INTEGER, m INTEGER);"
                     "CREATE UNIQUE INDEX one_v ON a1 (v); CREATE INDEX v_again ON a1 (v, id);");
    ra->reset();
    la.converge();
    CHECK(la.live());
    CHECK(copy.text("SELECT name FROM sqlite_master WHERE name = 'v_again'") == "v_again\n");
}

TEST_CASE("named schemas: a hub that drops a column takes a returning pad's offline edit and delete") {
    for (bool by_define : {true, false}) {
        CAPTURE(by_define);
        DB hub, pad;
        std::string log;
        define(hub, "talk", "CREATE TABLE note (id INTEGER PRIMARY KEY, v TEXT, mood TEXT)");
        // The pad takes the definition up (in protocol 10 the system channel
        // brings it) and sends the schema's rows, all of them its own.
        migrate_schema(pad, "talk", schema_sql(hub, "talk"), {.sends = true});
        pad.exec("INSERT INTO note VALUES (1, 'one', 'calm'), (2, 'two', 'glad'), (3, 'three', NULL)");
        auto mp = std::make_unique<Master>(pad, sends("talk"));
        ReplicaConfig rc = takes("talk", {.defines = true}, &log);
        rc.seq_key = "talk<pad";
        Replica rh(hub, rc);
        Link link{mp.get(), &rh};
        link.converge();
        REQUIRE(link.live());
        REQUIRE(hub.text("SELECT * FROM note") == pad.text("SELECT * FROM note"));

        // Offline: an edit and a delete on the pad, the column gone on the hub.
        pad.exec("UPDATE note SET v = 'edited', mood = 'cross' WHERE id = 1; DELETE FROM note WHERE id = 2");
        if (by_define) define(hub, "talk", "CREATE TABLE note (id INTEGER PRIMARY KEY, v TEXT)");
        else hub.exec("ALTER TABLE note DROP COLUMN mood");

        // Back, before the pad has the new definition: the hub does not take
        // the pad's, and nothing of the pad's is lost.
        rh.reset();
        link.converge();
        CHECK_FALSE(link.live());
        CHECK(pad.text("SELECT * FROM note") == "1|edited|cross\n3|three|NULL\n");

        // The pad takes it up: the values only it had are set aside.
        migrate_schema(pad, "talk", schema_sql(hub, "talk"), {.sends = true});
        CHECK(pad.text("SELECT tbl, key, col, value FROM _sqlpipe_kept ORDER BY key") ==
              "note|1|mood|cross\n");
        rh.reset();
        link.flush();
        link.converge();
        CHECK(link.live());
        CHECK(hub.text("SELECT * FROM note") == "1|edited\n3|three\n");
        CHECK(hub.text("SELECT * FROM note") == pad.text("SELECT * FROM note"));
    }
}

TEST_CASE("named schemas: what a partitioned sender sets aside is its own rows' only") {
    DB pad;
    define(pad, "talk", "CREATE TABLE note (id INTEGER PRIMARY KEY, sqlpipe_origin TEXT, v TEXT, mood TEXT)");
    pad.exec("DELETE FROM _sqlpipe_member");  // As a follower: only the rows say who it is.
    migrate_schema(pad, "talk", "CREATE TABLE note (id INTEGER PRIMARY KEY, sqlpipe_origin TEXT, v TEXT, mood TEXT)",
                   {.sends = true, .part = "pad"});
    pad.exec("INSERT INTO note VALUES (1, 'pad', 'mine', 'm'), (2, 'other', 'theirs', 't')");
    migrate_schema(pad, "talk", "CREATE TABLE note (id INTEGER PRIMARY KEY, sqlpipe_origin TEXT, v TEXT)",
                   {.sends = true, .part = "pad"});
    CHECK(pad.text("SELECT key, col, value FROM _sqlpipe_kept") == "1|mood|m\n");
}

TEST_CASE("named schemas: a migration reads no table into memory") {
    const auto dir = std::filesystem::temp_directory_path() /
                     ("sqlpipe-named-" + std::to_string(std::random_device{}()));
    std::filesystem::create_directories(dir);
    {
        DB pad((dir / "pad.db").string());
        pad.exec("PRAGMA cache_size = -2000");
        migrate_schema(pad, "talk", "CREATE TABLE note (id INTEGER PRIMARY KEY, v TEXT, big TEXT)", {.sends = true});
        pad.exec("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 400) "
                 "INSERT INTO note SELECT i, 'v', randomblob(100000) FROM n");  // 40 MB
        // What the migration itself adds: the counter is the process's, and
        // what came before (another test's) is not this migration's. After
        // a session changeset larger than 1 GiB, SQLite's count stays 4 GiB
        // (2^32) above what is allocated.
        sqlite3_int64 before = 0, high = 0, now = 0;
        sqlite3_status64(SQLITE_STATUS_MEMORY_USED, &before, &high, 1);
        migrate_schema(pad, "talk", "CREATE TABLE note (id INTEGER PRIMARY KEY, v TEXT)", {.sends = true});
        sqlite3_status64(SQLITE_STATUS_MEMORY_USED, &now, &high, 0);
        CHECK(pad.text("SELECT count(*) FROM _sqlpipe_kept") == "400\n");
        MESSAGE("SQLite's memory at most " << (high - before) / 1024
                << " KiB above where it was, during the migration");
        CHECK(high - before < 16 * 1024 * 1024);
    }
    std::filesystem::remove_all(dir);
}

TEST_CASE("named schemas: a definer's Master takes the tables define() adds, and its replicas follow") {
    DB hub, copy;
    define(hub, "a", kA);
    hub.exec("INSERT INTO a1 VALUES (1, 'x')");
    Master ma(hub, sends("a"));
    Replica ra(copy, takes("a"));
    Link la{&ma, &ra};
    la.converge();
    REQUIRE(la.live());
    // A table the application already had, declared into the schema: no
    // DDL at all, only the membership.
    hub.exec("CREATE TABLE a2 (id INTEGER PRIMARY KEY, v TEXT); INSERT INTO a2 VALUES (1, 'y')");
    la.flush();
    define(hub, "a", kA + "CREATE TABLE a2 (id INTEGER PRIMARY KEY, v TEXT);");
    la.flush();
    la.converge();
    CHECK(la.live());
    CHECK(copy.text("SELECT * FROM a2") == "1|y\n");
    hub.exec("INSERT INTO a2 VALUES (2, 'z')");
    la.flush();
    CHECK(copy.text("SELECT * FROM a2") == "1|y\n2|z\n");
}

TEST_CASE("named schemas: a table that joins a receiver's schema with no DDL is compared, not trusted") {
    // The hub defines `a` and receives it from a pad whose Master keeps
    // running. Both already have a2, outside any schema, with rows that
    // differ. While the hub's Replica is closed, both declare a2 into `a`: no
    // DDL on either side, and a Master that was not reopened. Only the
    // membership says its sequence knows nothing of a2's rows. (Today the
    // pad's Master moves its own sequence when its tables change, which also
    // forces the compare; the hub's own record does not rely on that.)
    const std::string a2 = "CREATE TABLE a2 (id INTEGER PRIMARY KEY, v TEXT);";
    DB hub, pad;
    define(hub, "a", kA);
    migrate_schema(pad, "a", kA, {.sends = true});
    hub.exec(a2 + "INSERT INTO a2 VALUES (1, 'stale')");
    pad.exec(a2 + "INSERT INTO a2 VALUES (1, 'new'), (2, 'more')");
    pad.exec("INSERT INTO a1 VALUES (1, 'x')");
    Master m(pad, sends("a"));
    {
        Replica r(hub, takes("a", {.defines = true}));
        Link l{&m, &r};
        l.converge();
        REQUIRE(l.live());
        pad.exec("INSERT INTO a1 VALUES (2, 'y')");
        l.flush();
        REQUIRE(hub.text("SELECT * FROM a1") == "1|x\n2|y\n");
    }
    const auto hub_schema = hub.schema();
    define(hub, "a", kA + a2);
    migrate_schema(pad, "a", kA + a2, {.sends = true});
    REQUIRE(hub.schema() == hub_schema);
    REQUIRE(hub.schema() == pad.schema());
    (void)m.flush();

    std::string log;
    Replica r(hub, takes("a", {.defines = true}, &log));
    Link l{&m, &r};
    l.converge();
    CHECK(l.live());
    CHECK(hub.text("SELECT * FROM a2") == "1|new\n2|more\n");
    CHECK(hub.text("SELECT * FROM a1") == "1|x\n2|y\n");
    CHECK(log.empty());
}

// ── Grok review, round 1 (2026-12-22) ───────────────────────────────

namespace {

/// A path in the temporary directory that does not exist yet.
std::filesystem::path fresh_file(const std::string& stem) {
    auto p = std::filesystem::temp_directory_path() /
             ("sqlpipe-t155-" + stem + "-" + std::to_string(std::random_device{}()) + ".db");
    std::filesystem::remove(p);
    return p;
}

bool refused(const std::function<void()>& f, std::string* why = nullptr) {
    try {
        f();
    } catch (const Error& e) {
        if (why) *why = e.what();
        return true;
    }
    return false;
}

}  // namespace

TEST_CASE("named schemas: a definition runs where it can reach no file") {
    const auto attached = fresh_file("attach"), vacuumed = fresh_file("vacuum");
    DB db;
    CHECK(refused([&] {
        migrate_schema(db, "a", kA + "ATTACH DATABASE '" + attached.string() +
                                "' AS side; CREATE TABLE side.pwned (x);", {});
    }));
    CHECK_FALSE(std::filesystem::exists(attached));
    CHECK(refused([&] { migrate_schema(db, "a", kA + "VACUUM INTO '" + vacuumed.string() + "';", {}); }));
    CHECK_FALSE(std::filesystem::exists(vacuumed));
    CHECK(refused([&] { migrate_schema(db, "a", kA + "PRAGMA temp_store_directory = '/tmp';", {}); }));
    CHECK(db.text("SELECT name FROM sqlite_master") == "");
}

TEST_CASE("named schemas: a definition that would never finish ends") {
    DB db;
    CHECK(refused([&] {
        migrate_schema(db, "a", kA + "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) "
                                     "SELECT count(*) FROM c;", {});
    }));
    CHECK(db.text("SELECT name FROM sqlite_master") == "");
}

TEST_CASE("named schemas: a sender's schema text runs where it can reach no file, named or not") {
    for (bool named : {true, false}) {
        CAPTURE(named);
        const auto attached = fresh_file("wire");
        DB hub, copy;
        define(hub, "a", kA);
        hub.exec("INSERT INTO a1 VALUES (1, 'x')");
        Master ma(hub, sends("a"));
        auto rc = takes("a");
        if (!named) {
            rc.schema.clear();
            rc.table_filter = std::set<std::string>{"a1"};
        }
        Replica ra(copy, rc);
        // The copy's first hello meets a mismatch; the sender's text is
        // replaced with what a hostile sender could send.
        bool tampered = false;
        std::deque<Message> queue;
        for (auto& up : ra.converge()) {
            for (auto& m : ma.handle_message(Link::wire(up.msg))) queue.push_back(Link::wire(m.msg));
        }
        for (int steps = 0; !queue.empty() && steps < 50; ++steps) {
            auto msg = std::move(queue.front());
            queue.pop_front();
            if (auto* e = std::get_if<ErrorMsg>(&msg); e && !e->remote_schema_sql.empty()) {
                e->remote_schema_sql = "ATTACH DATABASE '" + attached.string() +
                                       "' AS side; CREATE TABLE side.pwned (x); " +
                                       e->remote_schema_sql;
                tampered = true;
            }
            for (auto& up : ra.handle_message(msg).messages) {
                for (auto& m : ma.handle_message(Link::wire(up.msg))) queue.push_back(Link::wire(m.msg));
            }
        }
        CHECK(tampered);
        CHECK_FALSE(std::filesystem::exists(attached));
    }
}

TEST_CASE("named schemas: clearing a receiver's rows runs no trigger of the definition's") {
    // The definition's own trigger keeps a1's rows from being deleted, as an
    // application may. The clear is sqlpipe's, as an apply is: it runs none.
    const std::string keep = "CREATE TRIGGER a1_keep BEFORE DELETE ON a1 BEGIN "
                             "SELECT RAISE(ABORT, 'a1 rows are kept'); END;";
    DB hub, copy;
    std::string log;
    define(hub, "a", kA + keep);
    hub.exec("INSERT INTO a1 VALUES (1, 'same'), (2, 'same')");
    Master ma(hub, sends("a"));
    Replica ra(copy, takes("a", {}, &log));
    Link la{&ma, &ra};
    la.converge();
    REQUIRE(la.live());
    hub.exec("UPDATE a1 SET v = 'other' WHERE id = 2");
    define(hub, "a", kUniqueA + keep);
    la.flush();
    INFO(log);
    CHECK(log.find("cleared, to be fetched again") != std::string::npos);
    CHECK(la.live());
    CHECK(copy.text("SELECT * FROM a1") == "1|same|NULL\n2|other|NULL\n");
}

TEST_CASE("named schemas: inside the caller's transaction, a clear cascades to nothing outside") {
    const std::string p0 = "CREATE TABLE a_parent (id INTEGER PRIMARY KEY);"
                           "CREATE TABLE b_child (id INTEGER PRIMARY KEY, "
                           "p INTEGER REFERENCES a_parent (id), v TEXT);";
    const std::string p1 = p0 + "CREATE UNIQUE INDEX one_v ON b_child (v);";
    SUBCASE("a child outside the schema: not cleared, and its rows stay") {
        const std::string q0 = "CREATE TABLE a_parent (id INTEGER PRIMARY KEY, v TEXT);";
        DB copy;
        migrate_schema(copy, "a", q0, {});
        copy.exec("CREATE TABLE note (id INTEGER PRIMARY KEY, "
                  "p INTEGER REFERENCES a_parent (id) ON DELETE CASCADE);"
                  "INSERT INTO a_parent VALUES (1, 'same'), (2, 'same');"
                  "INSERT INTO note VALUES (1, 1); PRAGMA foreign_keys = ON; BEGIN;");
        std::string why;
        CHECK(refused([&] {
            migrate_schema(copy, "a", q0 + "CREATE UNIQUE INDEX one_v ON a_parent (v);", {});
        }, &why));
        CHECK(why.find("'note'") != std::string::npos);
        copy.exec("COMMIT");
        CHECK(copy.text("SELECT * FROM note") == "1|1\n");
        CHECK(copy.text("SELECT count(*) FROM a_parent") == "2\n");
    }
    SUBCASE("children in the schema go before their parents") {
        DB copy;
        migrate_schema(copy, "a", p0, {});
        copy.exec("INSERT INTO a_parent VALUES (1); INSERT INTO b_child VALUES (1, 1, 'same'), (2, 1, 'same');"
                  "PRAGMA foreign_keys = ON; BEGIN;");
        CHECK_FALSE(refused([&] { migrate_schema(copy, "a", p1, {}); }));
        copy.exec("COMMIT");
        CHECK(copy.text("SELECT count(*) FROM a_parent") == "0\n");
        CHECK(copy.text("SELECT name FROM sqlite_master WHERE name = 'one_v'") == "one_v\n");
    }
}

TEST_CASE("named schemas: a definition the caller rolls back leaves a live Master's members as they were") {
    const std::string a2 = "CREATE TABLE a2 (id INTEGER PRIMARY KEY, v TEXT);";
    DB hub, copy;
    define(hub, "a", kA);
    hub.exec(a2 + "INSERT INTO a1 VALUES (1, 'x'); INSERT INTO a2 VALUES (1, 'outside')");
    Master ma(hub, sends("a"));
    Replica ra(copy, takes("a"));
    Link la{&ma, &ra};
    la.converge();
    REQUIRE(la.live());
    hub.exec("BEGIN");
    define(hub, "a", kA + a2);
    (void)ma.flush();  // The Master reads its members inside the transaction.
    hub.exec("ROLLBACK");
    REQUIRE(schema_tables(hub, "a") == std::set<std::string>{"a1"});
    hub.exec("INSERT INTO a1 VALUES (2, 'y'); INSERT INTO a2 VALUES (2, 'outside too')");
    la.flush();
    la.converge();
    CHECK(la.live());
    CHECK(copy.text("SELECT * FROM a1") == "1|x\n2|y\n");
    CHECK(copy.text("SELECT name FROM sqlite_master WHERE name = 'a2'") == "");
}

namespace {

/// An application's authorizer: no reading of table `secret`.
int no_secret(void*, int action, const char* table, const char*, const char*, const char*) {
    return action == SQLITE_READ && table && std::string(table) == "secret" ? SQLITE_DENY : SQLITE_OK;
}

bool secret_readable(DB& db) {
    sqlite3_stmt* stmt = nullptr;
    const int rc = sqlite3_prepare_v2(db, "SELECT * FROM secret", -1, &stmt, nullptr);
    sqlite3_finalize(stmt);
    return rc == SQLITE_OK;
}

}  // namespace

TEST_CASE("named schemas: the application's authorizer is put back") {
    DB db;
    db.exec("CREATE TABLE secret (id INTEGER PRIMARY KEY, v TEXT)");
    set_authorizer(db, no_secret, nullptr);
    REQUIRE_FALSE(secret_readable(db));
    define(db, "a", kA);  // reads what the schema's triggers and views reach
    CHECK_FALSE(secret_readable(db));
    {
        QueryWatch watch(db);
        (void)watch.subscribe("SELECT * FROM a1");  // reads what the query reaches
    }
    CHECK_FALSE(secret_readable(db));
    set_authorizer(db, nullptr, nullptr);
    CHECK(secret_readable(db));
}

TEST_CASE("named schemas: a write a trigger makes to a temporary table of a member's name reaches outside") {
    const std::string a2 = "CREATE TABLE a2 (id INTEGER PRIMARY KEY, v TEXT);";
    DB db;
    define(db, "a", kA + a2);
    db.exec("CREATE TEMP TABLE a2 (id INTEGER PRIMARY KEY, v TEXT);"
            "CREATE TEMP TRIGGER copy_out AFTER INSERT ON main.a1 BEGIN "
            "INSERT INTO a2 (v) VALUES (new.v); END;");
    std::string why;
    CHECK(refused([&] { define(db, "a", kA + a2); }, &why));
    CHECK(why.find("temp.a2") != std::string::npos);
}

TEST_CASE("named schemas: a membership change alone, with sequences that match, is compared at the next hello") {
    // As the case above, with no flush of the sender after the change: its
    // sequence does not move, so the receiver's hello matches it, and the
    // receiver's record that its members changed makes it compare.
    const std::string a2 = "CREATE TABLE a2 (id INTEGER PRIMARY KEY, v TEXT);";
    DB hub, pad;
    define(hub, "a", kA);
    migrate_schema(pad, "a", kA, {.sends = true});
    hub.exec(a2 + "INSERT INTO a2 VALUES (1, 'stale')");
    pad.exec(a2 + "INSERT INTO a2 VALUES (1, 'new'), (2, 'more')");
    pad.exec("INSERT INTO a1 VALUES (1, 'x')");
    Master m(pad, sends("a"));
    {
        Replica r(hub, takes("a", {.defines = true}));
        Link l{&m, &r};
        l.converge();
        REQUIRE(l.live());
        // A sequence above zero: only then may a hello skip the compare.
        pad.exec("INSERT INTO a1 VALUES (2, 'y')");
        l.flush();
        REQUIRE(hub.text("SELECT * FROM a1") == "1|x\n2|y\n");
    }
    define(hub, "a", kA + a2);
    migrate_schema(pad, "a", kA + a2, {.sends = true});
    const auto seq = m.current_seq();
    REQUIRE(seq > 0);
    std::string log;
    Replica r(hub, takes("a", {.defines = true}, &log));
    Link l{&m, &r};
    // hello(), not converge(), which compares whatever the sequences say.
    // The sender distrusts every sequence while its own schema differs from
    // what it last flushed, and says so (-1). A sender that answers from the
    // sequence (its record says nothing of the change) is what the
    // receiver's own record is for: its answer is made so here.
    auto down = m.handle_message(Link::wire(r.hello().msg));
    bool answered = false;
    for (auto& o : down) {
        if (auto* h = std::get_if<HelloMsg>(&o.msg)) {
            CHECK(h->last_seq == -1);
            h->last_seq = seq;
            answered = true;
        }
    }
    REQUIRE(answered);
    l.to_replica(down);
    CHECK(m.current_seq() == seq);
    CHECK(l.live());
    CHECK(hub.text("SELECT * FROM a2") == "1|new\n2|more\n");
}

// ── Grok review, round 2 (2026-12-22) ───────────────────────────────

TEST_CASE("named schemas: a temporary trigger that reads a temporary table of a member's name for its rows alone reaches outside") {
    // SQLite names no database for a table read for its rows alone
    // (count(*), SELECT 1 FROM ...), and a temporary trigger's names are
    // placed when it runs: temp first. So `a2` here is temp.a2.
    const std::string a = "CREATE TABLE a1 (id INTEGER PRIMARY KEY, v TEXT, n INTEGER);"
                          "CREATE TABLE a2 (id INTEGER PRIMARY KEY, v TEXT);";
    for (const std::string read : {"(SELECT count(*) FROM a2)", "(SELECT 1 FROM a2 LIMIT 1)",
                                   "EXISTS (SELECT 1 FROM a2)", "(SELECT count(*) FROM A2)"}) {
        CAPTURE(read);
        DB db;
        define(db, "a", a);
        db.exec("CREATE TEMP TABLE a2 (id INTEGER PRIMARY KEY, v TEXT);"
                "CREATE TEMP TRIGGER t AFTER INSERT ON main.a1 BEGIN "
                "UPDATE a1 SET n = " + read + " WHERE id = new.id; END;");
        std::string why;
        CHECK(refused([&] { define(db, "a", a); }, &why));
        CHECK(why.find("temp.a2") != std::string::npos);
    }
}

TEST_CASE("named schemas: a temporary trigger that counts a member's rows stays inside") {
    const std::string a = "CREATE TABLE a1 (id INTEGER PRIMARY KEY, v TEXT, n INTEGER);"
                          "CREATE TABLE a2 (id INTEGER PRIMARY KEY, v TEXT);";
    DB db;
    define(db, "a", a);
    db.exec("INSERT INTO a2 VALUES (1, 'x'), (2, 'y');"
            "CREATE TEMP TABLE other (id INTEGER PRIMARY KEY);"
            "CREATE TEMP TRIGGER t AFTER INSERT ON main.a1 BEGIN "
            "UPDATE a1 SET n = (SELECT count(*) FROM a2) WHERE id = new.id; END;");
    std::string why;
    CHECK_FALSE(refused([&] { define(db, "a", a); }, &why));
    CHECK(why.empty());
    db.exec("INSERT INTO a1 (id, v) VALUES (1, 'z')");
    CHECK(db.text("SELECT n FROM a1") == "2\n");
}

TEST_CASE("named schemas: a common table expression a trigger counts is no table") {
    // The name a WITH gives is read for its rows alone, with no database:
    // it is not a table, of the schema or outside it.
    DB db;
    std::string why;
    CHECK_FALSE(refused([&] {
        define(db, "a", "CREATE TABLE a1 (id INTEGER PRIMARY KEY, v TEXT, n INTEGER);"
                        "CREATE TABLE a2 (id INTEGER PRIMARY KEY, v TEXT);"
                        "CREATE TRIGGER t AFTER INSERT ON a1 BEGIN UPDATE a1 SET n = "
                        "(WITH c AS (SELECT id FROM a2) SELECT count(*) FROM c) "
                        "WHERE id = new.id; END;");
    }, &why));
    CHECK(why.empty());
}

TEST_CASE("named schemas: a definition taken up that still differs is held until a side changes") {
    // The sender's text makes a schema other than the one it states (here,
    // as a sender that lies would): the copy migrates once, finds the
    // schemas still differ, and does not migrate again for the same pair.
    DB hub, copy;
    std::string log;
    define(hub, "a", kA);
    hub.exec("INSERT INTO a1 VALUES (1, 'x')");
    Master ma(hub, sends("a"));
    Replica ra(copy, takes("a", {}, &log));
    const std::string other = "CREATE TABLE a1 (id INTEGER PRIMARY KEY, v TEXT, n INTEGER);";
    auto run = [&](std::vector<OutMessage> up) {
        std::deque<Message> queue;
        for (auto& u : up) {
            for (auto& m : ma.handle_message(Link::wire(u.msg))) queue.push_back(Link::wire(m.msg));
        }
        for (int steps = 0; !queue.empty() && steps < 50; ++steps) {
            auto msg = std::move(queue.front());
            queue.pop_front();
            if (auto* e = std::get_if<ErrorMsg>(&msg); e && !e->remote_schema_sql.empty()) {
                e->remote_schema_sql = other;
            }
            for (auto& u : ra.handle_message(msg).messages) {
                for (auto& m : ma.handle_message(Link::wire(u.msg))) queue.push_back(Link::wire(m.msg));
            }
        }
    };
    run(ra.converge());
    CHECK(ra.state() == Replica::State::Error);
    CHECK(count(log, "schema 'a': took up") == 1);
    const auto migrated = copy.schema();
    CHECK(migrated.find("n INTEGER") != std::string::npos);
    for (int i = 0; i < 3; ++i) {
        ra.reset();
        run(ra.converge());
        CHECK(ra.state() == Replica::State::Error);
    }
    CHECK(count(log, "schema 'a': took up") == 1);
    CHECK(count(log, "schema 'a' is held") == 3);
    CHECK(copy.schema() == migrated);
    // The sender changes (here, to what its text made): the pair is new,
    // and the copy, already there, is Live.
    define(hub, "a", other);
    ra.reset();
    Link l{&ma, &ra};
    l.converge();
    CHECK(l.live());
    CHECK(copy.text("SELECT id, v FROM a1") == "1|x\n");
}

TEST_CASE("named schemas: a definition holds no value over 8 MiB") {
    // SQLite's own bound is a gigabyte, which zeroblob() reaches unasked.
    DB db;
    CHECK(refused([&] { migrate_schema(db, "a", kA + "SELECT zeroblob(1000000000);", {}); }));
    CHECK(refused([&] {
        migrate_schema(db, "a", kA + "INSERT INTO a1 (v) VALUES (zeroblob(9000000));", {});
    }));
    CHECK(db.text("SELECT name FROM sqlite_master") == "");
    // A long statement, of a long default, is far short of it.
    define(db, "a", "CREATE TABLE a1 (id INTEGER PRIMARY KEY, v TEXT DEFAULT '" +
                        std::string(1 << 20, 'x') + "');");
    CHECK(schema_tables(db, "a") == std::set<std::string>{"a1"});
    db.exec("INSERT INTO a1 (id) VALUES (1)");
    CHECK(db.text("SELECT length(v) FROM a1") == "1048576\n");
}

namespace {

void app_function(sqlite3_context* ctx, int, sqlite3_value**) { sqlite3_result_int(ctx, 1); }

// As an application's auto-extension would: one function that says it is
// innocuous, and one that does not (as readfile, writefile and edit do not).
int register_app_functions(sqlite3* db, char**, const sqlite3_api_routines*) {
    sqlite3_create_function(db, "app_pure", 0, SQLITE_UTF8 | SQLITE_INNOCUOUS | SQLITE_DETERMINISTIC,
                            nullptr, app_function, nullptr, nullptr);
    sqlite3_create_function(db, "app_effect", 0, SQLITE_UTF8, nullptr, app_function, nullptr, nullptr);
    return SQLITE_OK;
}

}  // namespace

TEST_CASE("named schemas: a definition calls only what an untrusted schema could") {
    using Entry = void (*)();
    const auto entry = reinterpret_cast<Entry>(register_app_functions);
    REQUIRE(sqlite3_auto_extension(entry) == SQLITE_OK);
    DB db;
    std::string why;
    const bool effect = refused([&] { migrate_schema(db, "a", kA + "SELECT app_effect();", {}); }, &why);
    const bool pure = refused([&] { migrate_schema(db, "a", kA + "SELECT app_pure();", {}); });
    sqlite3_cancel_auto_extension(entry);
    CHECK(effect);
    CHECK(why.find("not authorized") != std::string::npos);
    CHECK_FALSE(pure);
    CHECK(refused([&] { migrate_schema(db, "b", "CREATE TABLE b1 (x); SELECT load_extension('x');", {}); }));
}
