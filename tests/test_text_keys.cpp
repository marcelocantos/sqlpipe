// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0
//
// Tables keyed by anything but an INTEGER PRIMARY KEY rowid alias: a text
// key, a composite key, a descending integer key. A row's identity is its
// primary key, never its rowid, which each database assigns for itself.
// Diff sync places such a row by a hash of its key, so what the keys look
// like never changes what a sync costs. Rowid-aliased tables keep their
// rowid ranges. Principles: docs/principles.md (stable identity).
#include <doctest.h>
#include <sqlpipe.h>

#include <cstdint>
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
    std::string text(const std::string& sql) {
        auto r = query(db, sql);
        if (r.rows.empty()) return {};
        if (auto* s = std::get_if<std::string>(&r.rows[0][0])) return *s;
        return {};
    }
};

std::string pump(Master& master, Replica& replica, std::vector<OutMessage> to_master) {
    for (int guard = 0; guard < 256 && !to_master.empty(); ++guard) {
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

// Every row of `table`, by key, as one string.
std::string rows(DB& d, const std::string& table, const std::string& key) {
    return d.text("SELECT coalesce(group_concat(r, '|'), '') FROM (SELECT quote(" +
                  key + ") || '=' || quote(v) AS r FROM " + table +
                  " ORDER BY " + key + ")");
}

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

TEST_CASE("text keys: a replica converges on a text-keyed table and follows it live") {
    DB m, r;
    for (auto* d : {&m, &r}) {
        d->exec("CREATE TABLE topics (id TEXT PRIMARY KEY NOT NULL, v TEXT)");
    }
    // The same keys in a different insertion order give different rowids
    // on each side: identity must come from the key.
    m.exec("INSERT INTO topics VALUES ('alpha','1'),('bravo','2'),('charlie','3'),"
           "('delta','4')");
    r.exec("INSERT INTO topics VALUES ('delta','4'),('charlie','old'),('zulu','gone')");

    Master master(m.db);
    Replica replica(r.db);
    CHECK(converge(master, replica).empty());
    CHECK(replica.state() == Replica::State::Live);
    CHECK(rows(r, "topics", "id") == rows(m, "topics", "id"));

    m.exec("INSERT INTO topics VALUES ('echo','5')");
    m.exec("UPDATE topics SET v = 'two' WHERE id = 'bravo'");
    m.exec("DELETE FROM topics WHERE id = 'alpha'");
    CHECK(deliver_flush(master, replica).empty());
    CHECK(rows(r, "topics", "id") == rows(m, "topics", "id"));

    // A replica that drifted while away converges by diff.
    r.exec("DELETE FROM topics WHERE id = 'echo'");
    r.exec("UPDATE topics SET v = 'stale' WHERE id = 'delta'");
    r.exec("INSERT INTO topics VALUES ('yankee','extra')");
    Replica again(r.db);
    CHECK(converge(master, again).empty());
    CHECK(again.state() == Replica::State::Live);
    CHECK(rows(r, "topics", "id") == rows(m, "topics", "id"));
}

TEST_CASE("text keys: composite and descending keys are identified by their values") {
    struct Shape { const char* ddl; const char* key; const char* rows; };
    for (const Shape& s : {
            Shape{"CREATE TABLE t (a INTEGER NOT NULL, b TEXT NOT NULL, v TEXT, "
                  "PRIMARY KEY (a, b))",
                  "a || '/' || b",
                  "(1,'x','p'),(1,'y','q'),(2,'x','r')"},
            Shape{"CREATE TABLE t (id INTEGER NOT NULL PRIMARY KEY DESC, v TEXT)", "id",
                  "(5,'p'),(9,'q'),(-3,'r')"},
            Shape{"CREATE TABLE t (id INT PRIMARY KEY NOT NULL, v TEXT)", "id",
                  "(5,'p'),(9,'q'),(-3,'r')"},
            Shape{"CREATE TABLE t (id BLOB PRIMARY KEY NOT NULL, v TEXT)", "hex(id)",
                  "(x'00ff','p'),(x'01','q'),(randomblob(16),'r')"}}) {
        CAPTURE(s.ddl);
        DB m, r;
        m.exec(s.ddl);
        r.exec(s.ddl);
        m.exec(std::string("INSERT INTO t VALUES ") + s.rows);
        Master master(m.db);
        Replica replica(r.db);
        CHECK(converge(master, replica).empty());
        CHECK(replica.state() == Replica::State::Live);
        CHECK(rows(r, "t", s.key) == rows(m, "t", s.key));

        m.exec("UPDATE t SET v = v || '!'");
        CHECK(deliver_flush(master, replica).empty());
        CHECK(rows(r, "t", s.key) == rows(m, "t", s.key));

        r.exec("DELETE FROM t WHERE rowid IN (SELECT rowid FROM t LIMIT 1)");
        r.exec("UPDATE t SET v = 'drift'");
        Replica again(r.db);
        CHECK(converge(master, again).empty());
        CHECK(rows(r, "t", s.key) == rows(m, "t", s.key));
    }
}

TEST_CASE("text keys: a large diff arrives in parts") {
    DB m, r;
    for (auto* d : {&m, &r}) {
        d->exec("CREATE TABLE t (id TEXT PRIMARY KEY NOT NULL, v BLOB)");
    }
    m.exec("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 300) "
           "INSERT INTO t SELECT 'key-' || i, randomblob(2048) FROM n");
    MasterConfig mc;
    mc.diff_chunk_bytes = 64 * 1024;
    Master master(m.db, mc);
    Replica replica(r.db);
    CHECK(converge(master, replica).empty());
    CHECK(replica.state() == Replica::State::Live);
    CHECK(r.text("SELECT count(*) || ':' || sum(length(v)) FROM t") ==
          m.text("SELECT count(*) || ':' || sum(length(v)) FROM t"));
    CHECK(r.text("SELECT group_concat(id || hex(substr(v,1,8)), ',') FROM "
                 "(SELECT * FROM t ORDER BY id)") ==
          m.text("SELECT group_concat(id || hex(substr(v,1,8)), ',') FROM "
                 "(SELECT * FROM t ORDER BY id)"));
}

// The cost of a sync follows the number of rows, never what the keys look
// like. A hashed key spreads rows over the whole 64-bit space; hashing
// them a bucket at a time, or diffing a range at a time with a scan each,
// would cost a statement per row or a scan per bucket.
TEST_CASE("text keys: what the keys look like never changes what a sync costs") {
    DB m, r;
    for (auto* d : {&m, &r}) {
        d->exec("CREATE TABLE t (id TEXT PRIMARY KEY NOT NULL, v TEXT)");
    }
    m.exec("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 5000) "
           "INSERT INTO t SELECT hex(randomblob(12)), i FROM n");
    Master master(m.db);
    Replica replica(r.db);
    {
        SelectBudget mb(m.db, 300), rb(r.db, 300);
        CHECK(converge(master, replica).empty());
    }
    CHECK(replica.state() == Replica::State::Live);
    CHECK(r.text("SELECT CAST(count(*) AS TEXT) FROM t") == "5000");

    // A second converge with a few rows drifted is still bounded.
    r.exec("UPDATE t SET v = 'drift' WHERE rowid IN (SELECT rowid FROM t LIMIT 7)");
    r.exec("DELETE FROM t WHERE rowid IN (SELECT rowid FROM t LIMIT 3 OFFSET 100)");
    Replica again(r.db);
    {
        SelectBudget mb(m.db, 300), rb(r.db, 300);
        CHECK(converge(master, again).empty());
    }
    CHECK(rows(r, "t", "id") == rows(m, "t", "id"));
}

TEST_CASE("text keys: a key column that may hold NULL is refused, saying why") {
    for (const char* ddl : {
            "CREATE TABLE t (id TEXT PRIMARY KEY, v TEXT)",
            "CREATE TABLE t (a INTEGER NOT NULL, b TEXT, v TEXT, PRIMARY KEY (a, b))"}) {
        CAPTURE(ddl);
        DB d;
        d.exec(ddl);
        try {
            Master master(d.db);
            FAIL("a nullable key was tracked");
        } catch (const Error& e) {
            CHECK(e.code() == ErrorCode::WithoutRowidTable);
            CHECK(std::string(e.what()).find("NOT NULL") != std::string::npos);
        }
    }
}

TEST_CASE("text keys: WITHOUT ROWID is still refused") {
    DB d;
    d.exec("CREATE TABLE t (id TEXT PRIMARY KEY NOT NULL, v TEXT) WITHOUT ROWID");
    CHECK_THROWS_AS(Master(d.db), Error);
}

TEST_CASE("text keys: an integer-keyed table keeps rowid buckets") {
    // A rowid table's buckets stay rowid ranges of bucket_size: the
    // replica's bucket hashes name them, and a reader of the wire can
    // tell. (Rowid tables are the fast path; key hashing must not touch
    // them.)
    DB r;
    r.exec("CREATE TABLE n (id INTEGER PRIMARY KEY, v TEXT)");
    r.exec("CREATE TABLE s (id TEXT PRIMARY KEY NOT NULL, v TEXT)");
    r.exec("INSERT INTO n VALUES (1,'a'),(5000,'b')");
    r.exec("INSERT INTO s VALUES ('a','a')");
    Replica replica(r.db);
    auto out = replica.converge();
    REQUIRE(out.size() == 1);
    auto* bh = std::get_if<BucketHashesMsg>(&out[0].msg);
    REQUIRE(bh);
    int n_buckets = 0;
    for (const auto& b : bh->buckets) {
        if (b.table != "n") continue;
        ++n_buckets;
        CHECK(b.bucket_hi - b.bucket_lo + 1 == kDefaultBucketSize);
    }
    CHECK(n_buckets == 2);
}

TEST_CASE("text keys: subscriptions see updates to text-keyed rows") {
    DB m, r;
    for (auto* d : {&m, &r}) {
        d->exec("CREATE TABLE t (id TEXT PRIMARY KEY NOT NULL, owner TEXT, v TEXT)");
    }
    m.exec("INSERT INTO t VALUES ('a','me','1'),('b','you','2')");
    Master master(m.db);
    Replica replica(r.db);
    CHECK(converge(master, replica).empty());
    auto sub = replica.subscribe("SELECT id, v FROM t WHERE owner = 'me' AND v != 'x'");
    (void)sub;
    m.exec("UPDATE t SET v = 'changed' WHERE id = 'a'");
    bool fired = false;
    for (auto& out : master.flush()) {
        auto hr = replica.handle_message(deserialize(serialize(out.msg)));
        for (const auto& q : hr.subscriptions) {
            for (const auto& row : q.rows) {
                if (auto* s = std::get_if<std::string>(&row[1]); s && *s == "changed") {
                    fired = true;
                }
            }
        }
    }
    CHECK(fired);
}
