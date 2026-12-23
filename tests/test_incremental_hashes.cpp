// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0
//
// 🎯T112: bucket hashes are kept between converges and only the buckets
// written since are rehashed. The cache is derived state: every case here
// compares it with a replica that hashes every row every time.
#include <doctest.h>
#include <sqlpipe.h>

#include <cstdint>
#include <cstdio>
#include <random>
#include <sqlite3.h>
#include <string>
#include <unistd.h>
#include <vector>

using namespace sqlpipe;

namespace {

struct DB {
    sqlite3* db = nullptr;
    DB() { sqlite3_open(":memory:", &db); }
    explicit DB(const std::string& path) { sqlite3_open(path.c_str(), &db); }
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

const char* kSchema =
    "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT);"
    "CREATE TABLE u (id INTEGER PRIMARY KEY, n INTEGER);";

constexpr std::int64_t kBucket = 64;

ReplicaConfig replica_config(bool incremental) {
    ReplicaConfig c;
    c.bucket_size = kBucket;
    c.incremental_hashes = incremental;
    return c;
}

std::vector<BucketHashEntry> buckets_of(Replica& r) {
    auto out = r.converge();
    REQUIRE(out.size() == 1);
    return std::get<BucketHashesMsg>(out[0].msg).buckets;
}

// The cached replica and one that rehashes everything, on one connection,
// must report the same buckets.
void check_same(Replica& cached, Replica& plain) {
    auto a = buckets_of(cached);
    auto b = buckets_of(plain);
    REQUIRE(a.size() == b.size());
    for (std::size_t i = 0; i < a.size(); ++i) {
        CAPTURE(i);
        CHECK(a[i].table == b[i].table);
        CHECK(a[i].bucket_lo == b[i].bucket_lo);
        CHECK(a[i].bucket_hi == b[i].bucket_hi);
        CHECK(a[i].hash == b[i].hash);
        CHECK(a[i].row_count == b[i].row_count);
    }
}

void fill(DB& d, int rows) {
    d.exec("BEGIN");
    for (int i = 1; i <= rows; ++i) {
        d.exec("INSERT INTO t VALUES (" + std::to_string(i) + ", 'v" +
               std::to_string(i) + "')");
    }
    d.exec("COMMIT");
}

void pump(Master& master, Replica& replica, std::vector<OutMessage> to_master) {
    while (!to_master.empty()) {
        std::vector<OutMessage> next;
        for (auto& out : to_master) {
            for (auto& reply : master.handle_message(out.msg)) {
                auto hr = replica.handle_message(reply.msg);
                next.insert(next.end(), hr.messages.begin(), hr.messages.end());
            }
        }
        to_master = std::move(next);
    }
}

}  // namespace

TEST_CASE("incremental hashes: a converge with nothing changed reads no rows") {
    DB m, r;
    m.exec(kSchema);
    r.exec(kSchema);
    fill(m, 5000);

    MasterConfig mc;
    mc.bucket_size = kBucket;
    Master master(m.db, mc);
    Replica replica(r.db, replica_config(true));

    pump(master, replica, replica.converge());
    REQUIRE(replica.state() == Replica::State::Live);
    // The diff itself wrote 5000 rows on the replica; one more converge
    // settles its cache.
    pump(master, replica, replica.converge());

    auto m0 = master.hash_stats();
    auto r0 = replica.hash_stats();
    pump(master, replica, replica.converge());
    CHECK(replica.state() == Replica::State::Live);
    CHECK(master.hash_stats().rows_hashed == m0.rows_hashed);
    CHECK(replica.hash_stats().rows_hashed == r0.rows_hashed);
    CHECK(master.hash_stats().full_scans == m0.full_scans);
    CHECK(replica.hash_stats().full_scans == r0.full_scans);

    SUBCASE("a live change rehashes one bucket on each side") {
        m.exec("UPDATE t SET v = 'changed' WHERE id = 1234");
        for (auto& out : master.flush()) replica.handle_message(out.msg);
        pump(master, replica, replica.converge());
        CHECK(replica.state() == Replica::State::Live);
        auto md = master.hash_stats().rows_hashed - m0.rows_hashed;
        auto rd = replica.hash_stats().rows_hashed - r0.rows_hashed;
        CHECK(md > 0);
        CHECK(md <= static_cast<std::uint64_t>(kBucket));
        CHECK(rd > 0);
        CHECK(rd <= static_cast<std::uint64_t>(kBucket));
        CHECK(master.hash_stats().full_scans == m0.full_scans);
    }

    SUBCASE("a row the replica lost is found and repaired") {
        // Written on the replica's own connection, so its tracker sees it.
        r.exec("DELETE FROM t WHERE id = 77");
        pump(master, replica, replica.converge());
        CHECK(replica.state() == Replica::State::Live);
        CHECK(query(r.db, "SELECT count(*) FROM t WHERE id = 77").rows[0][0] ==
              Value{std::int64_t{1}});
        CHECK(replica.hash_stats().full_scans == r0.full_scans);
    }

    SUBCASE("turned off, every converge reads every row") {
        MasterConfig off = mc;
        off.incremental_hashes = false;
        off.seq_key = "seq_off";
        Master plain(m.db, off);
        Replica plain_replica(r.db, replica_config(false));
        pump(plain, plain_replica, plain_replica.converge());
        auto before = plain.hash_stats();
        pump(plain, plain_replica, plain_replica.converge());
        CHECK(plain.hash_stats().rows_hashed - before.rows_hashed == 5000);
        CHECK(plain.hash_stats().full_scans == before.full_scans + 1);
    }
}

TEST_CASE("incremental hashes: random writes give the hashes a full scan gives") {
    DB d;
    d.exec(kSchema);
    fill(d, 500);
    Replica cached(d.db, replica_config(true));
    Replica plain(d.db, replica_config(false));
    check_same(cached, plain);

    std::mt19937 rng(20261211);
    auto pick = [&](int n) { return static_cast<int>(rng() % n); };
    std::uint64_t scans_before = cached.hash_stats().full_scans;
    for (int step = 0; step < 300; ++step) {
        CAPTURE(step);
        int id = 1 + pick(900);
        switch (pick(9)) {
        case 0:
            d.exec("INSERT OR IGNORE INTO t VALUES (" + std::to_string(id) + ", 'new')");
            break;
        case 1:
            d.exec("UPDATE t SET v = v || 'x' WHERE id = " + std::to_string(id));
            break;
        case 2:
            d.exec("DELETE FROM t WHERE id = " + std::to_string(id));
            break;
        case 3:  // the rowid itself moves, possibly to another bucket
            d.exec("UPDATE OR IGNORE t SET id = " + std::to_string(1 + pick(2000)) +
                   " WHERE id = " + std::to_string(id));
            break;
        case 4:  // a conflict delete, which fires no trigger
            d.exec("INSERT OR REPLACE INTO t VALUES (" + std::to_string(id) + ", 'replaced')");
            break;
        case 5:  // written and rolled back
            d.exec("BEGIN; UPDATE t SET v = 'gone' WHERE id < " + std::to_string(id) +
                   "; DELETE FROM u; ROLLBACK");
            break;
        case 6:
            d.exec("INSERT OR REPLACE INTO u VALUES (" + std::to_string(id) + ", " +
                   std::to_string(pick(5)) + ")");
            break;
        case 7:  // a range that crosses buckets
            d.exec("UPDATE t SET v = 'r' WHERE id BETWEEN " + std::to_string(id) +
                   " AND " + std::to_string(id + 100));
            break;
        case 8:  // negative rowids sit in buckets below zero
            d.exec("INSERT OR REPLACE INTO t VALUES (" + std::to_string(-id) + ", 'neg')");
            break;
        }
        if (step % 3 == 0) check_same(cached, plain);
    }
    // No WHERE clause: SQLite would truncate the table without reporting
    // rows, were a session not attached.
    d.exec("DELETE FROM u");
    check_same(cached, plain);
    d.exec("DELETE FROM t");
    check_same(cached, plain);
    CHECK(buckets_of(cached).empty());
    // None of that needed a full scan.
    CHECK(cached.hash_stats().full_scans == scans_before);
}

TEST_CASE("incremental hashes: what the tracker cannot see drops the cache") {
    std::string path = "/tmp/sqlpipe_incremental_" + std::to_string(::getpid()) + ".db";
    std::remove(path.c_str());
    {
        DB d(path);
        d.exec("PRAGMA journal_mode=WAL");
        d.exec(kSchema);
        fill(d, 500);
        Replica cached(d.db, replica_config(true));
        Replica plain(d.db, replica_config(false));
        check_same(cached, plain);
        auto scans = [&] { return cached.hash_stats().full_scans; };
        auto base = scans();
        check_same(cached, plain);
        REQUIRE(scans() == base);

        SUBCASE("a commit by another connection") {
            {
                DB other(path);
                other.exec("UPDATE t SET v = 'foreign' WHERE id = 10");
            }
            check_same(cached, plain);
            CHECK(scans() == base + 1);
            check_same(cached, plain);
            CHECK(scans() == base + 1);
        }

        SUBCASE("a schema change") {
            d.exec("ALTER TABLE t ADD COLUMN extra TEXT DEFAULT 'e'");
            check_same(cached, plain);
            CHECK(scans() == base + 1);
        }

        SUBCASE("a new table") {
            d.exec("CREATE TABLE w (id INTEGER PRIMARY KEY, x)");
            d.exec("INSERT INTO w VALUES (1, 'a')");
            check_same(cached, plain);
            CHECK(scans() == base + 1);
            d.exec("INSERT INTO w VALUES (2, 'b')");
            check_same(cached, plain);
            CHECK(scans() == base + 1);
        }

        // Hashes of rows that may yet be rolled back would tell the master
        // the replica holds rows it may never keep: converge() refuses
        // inside a transaction ("Threads" in sqlpipe.h), reads nothing and
        // keeps nothing, and works as ever once it ends.
        SUBCASE("a computation inside a transaction that is rolled back") {
            d.exec("BEGIN");
            d.exec("UPDATE t SET v = 'uncommitted' WHERE id = 20");
            CHECK_THROWS_AS(cached.converge(), Error);
            CHECK(scans() == base);
            d.exec("ROLLBACK");
            check_same(cached, plain);
            // Nothing was read under the transaction, so nothing need be
            // read again.
            CHECK(scans() == base);
        }

        SUBCASE("a computation inside a transaction that commits") {
            d.exec("BEGIN");
            d.exec("UPDATE t SET v = 'committed' WHERE id = 20");
            CHECK_THROWS_AS(cached.converge(), Error);
            d.exec("COMMIT");
            check_same(cached, plain);
            // A commit on this connection is one the tracker saw.
            CHECK(scans() == base);
        }

        SUBCASE("a restart") {
            Replica again(d.db, replica_config(true));
            check_same(again, plain);
            CHECK(again.hash_stats().full_scans == 1);
        }

        SUBCASE("more writes than the tracker is allowed to hold") {
            std::string big(64 * 1024, 'x');
            d.exec("BEGIN");
            for (int i = 0; i < 200; ++i) {
                d.exec("INSERT OR REPLACE INTO t VALUES (" + std::to_string(5000 + i) +
                       ", '" + big + "')");
            }
            d.exec("COMMIT");
            MasterConfig mc;
            mc.bucket_size = kBucket;
            // Its own key: the replicas on this connection hold "seq".
            mc.seq_key = "master_seq";
            Master master(d.db, mc);
            auto compare = [&] {
                auto replies = master.handle_message(plain.converge()[0].msg);
                REQUIRE(!replies.empty());
                // The replica is the same database: nothing to send.
                CHECK(std::get<NeedBucketsMsg>(replies[0].msg).ranges.empty());
            };
            compare();
            compare();
            REQUIRE(master.hash_stats().full_scans == 1);
            // 200 rows of 64 KiB each: the tracker keeps the old value of
            // every row it sees overwritten, past what it may hold.
            d.exec("UPDATE t SET v = v || 'y' WHERE id >= 5000");
            master.flush();  // where a master looks at the tracker's size
            compare();
            CHECK(master.hash_stats().full_scans == 2);
            compare();
            CHECK(master.hash_stats().full_scans == 2);
        }
    }
    std::remove(path.c_str());
    std::remove((path + "-wal").c_str());
    std::remove((path + "-shm").c_str());
}

// The benchmark ratchet (🎯T112, 🎯T120). Counted in rows read, so it means
// the same thing on any machine: converge cost follows the rows changed,
// not the size of the table.
TEST_CASE("incremental hashes: converge cost does not grow with the table") {
    for (int rows : {2000, 20000}) {
        CAPTURE(rows);
        DB m, r;
        m.exec(kSchema);
        r.exec(kSchema);
        fill(m, rows);
        fill(r, rows);

        MasterConfig mc;
        mc.bucket_size = kBucket;
        Master master(m.db, mc);
        Replica replica(r.db, replica_config(true));
        pump(master, replica, replica.converge());
        REQUIRE(replica.state() == Replica::State::Live);

        auto m0 = master.hash_stats().rows_hashed;
        auto r0 = replica.hash_stats().rows_hashed;
        pump(master, replica, replica.converge());
        CHECK(master.hash_stats().rows_hashed - m0 == 0);
        CHECK(replica.hash_stats().rows_hashed - r0 == 0);

        // Ten rows in ten different buckets.
        for (int i = 0; i < 10; ++i) {
            m.exec("UPDATE t SET v = 'c' WHERE id = " + std::to_string(1 + i * 150));
        }
        for (auto& out : master.flush()) replica.handle_message(out.msg);
        pump(master, replica, replica.converge());
        CHECK(master.hash_stats().rows_hashed - m0 <= 10u * kBucket);
        CHECK(replica.hash_stats().rows_hashed - r0 <= 10u * kBucket);
    }
}
