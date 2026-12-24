// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0
//
// 🎯T107: a difference larger than one message is sent over several rounds
// as partial diffs. 🎯T115: which only a peer that offered protocol 9 sees.
#include <doctest.h>
#include <sqlpipe.h>

#include <algorithm>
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
            throw std::runtime_error(msg);
        }
    }
    std::string one(const std::string& sql) {
        auto r = query(db, sql);
        if (r.rows.empty()) return {};
        auto& v = r.rows[0][0];
        if (auto* s = std::get_if<std::string>(&v)) return *s;
        if (auto* i = std::get_if<std::int64_t>(&v)) return std::to_string(*i);
        return {};
    }
};

// What the wire saw during a converge driven through serialize/deserialize.
struct Trace {
    std::size_t largest_message = 0;
    int partial_diffs = 0;
    int complete_diffs = 0;
    int rounds = 0;  // BucketHashes sent by the replica
};

// Pump messages between replica and master until neither has more to say,
// or `stop_after_partials` partial diffs have been applied.
Trace pump(Master& master, Replica& replica, std::vector<OutMessage> to_master,
           int stop_after_partials = -1) {
    Trace t;
    auto wire = [&](const Message& m) {
        auto bytes = serialize(m);
        t.largest_message = std::max(t.largest_message, bytes.size());
        return deserialize(bytes);
    };
    while (!to_master.empty()) {
        std::vector<OutMessage> next;
        for (auto& out : to_master) {
            if (std::holds_alternative<BucketHashesMsg>(out.msg)) ++t.rounds;
            for (auto& reply : master.handle_message(wire(out.msg))) {
                if (auto* d = std::get_if<DiffReadyMsg>(&reply.msg)) {
                    d->partial ? ++t.partial_diffs : ++t.complete_diffs;
                }
                auto hr = replica.handle_message(wire(reply.msg));
                if (stop_after_partials >= 0 &&
                    t.partial_diffs >= stop_after_partials) {
                    return t;  // the link drops here
                }
                next.insert(next.end(), hr.messages.begin(), hr.messages.end());
            }
        }
        to_master = std::move(next);
    }
    return t;
}

const char* kSchema = "CREATE TABLE big (id INTEGER PRIMARY KEY, b BLOB);"
                      "CREATE TABLE small (id INTEGER PRIMARY KEY, v TEXT)";

void fill(DB& db, int rows, int bytes_per_row) {
    db.exec("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<" +
            std::to_string(rows) + ") INSERT INTO big SELECT i, randomblob(" +
            std::to_string(bytes_per_row) + ") FROM n");
}

std::string digest(DB& db) {
    return db.one("SELECT count(*) || ':' || coalesce(sum(length(b)), 0) || ':' || "
                  "coalesce(hex(max(substr(b, 1, 8))), '') FROM big");
}

} // namespace

TEST_CASE("chunked diff: more than kMaxMessageSize of rows converges") {
    constexpr int kRows = 80;
    constexpr int kRowBytes = 1024 * 1024;
    DB m, r;
    m.exec(kSchema);
    r.exec(kSchema);
    fill(m, kRows, kRowBytes);  // 80 MiB of incompressible data
    m.exec("INSERT INTO small VALUES (1, 'x')");
    REQUIRE(static_cast<std::size_t>(kRows) * kRowBytes > kMaxMessageSize);

    Master master(m.db);
    Replica replica(r.db);
    auto t = pump(master, replica, replica.converge());

    CHECK(replica.state() == Replica::State::Live);
    CHECK(digest(r) == digest(m));
    CHECK(r.one("SELECT v FROM small") == "x");
    CHECK(replica.current_seq() == master.current_seq());
    // Bounded by the chunk size plus one batch, far below the limit.
    CHECK(t.largest_message < 2 * kDefaultDiffChunkBytes + 2 * kRowBytes);
    CHECK(t.largest_message < kMaxMessageSize);
    CHECK(t.partial_diffs >= 4);
    CHECK(t.complete_diffs == 1);

    // Live streaming continues from the adopted sequence.
    m.exec("INSERT INTO small VALUES (2, 'y')");
    for (auto& out : master.flush()) replica.handle_message(out.msg);
    CHECK(r.one("SELECT count(*) FROM small") == "2");
}

TEST_CASE("chunked diff: an interrupted run is behind, not Live, and resumes") {
    DB m, r;
    m.exec(kSchema);
    r.exec(kSchema);
    fill(m, 200, 4096);
    MasterConfig mc;
    mc.diff_chunk_bytes = 64 * 1024;
    Master master(m.db, mc);
    {
        Replica replica(r.db);
        auto t = pump(master, replica, replica.converge(), /*stop_after_partials=*/2);
        CHECK(t.partial_diffs == 2);
        CHECK(replica.state() != Replica::State::Live);
        CHECK(replica.current_seq() == 0);
    }
    // Some rows landed, not all, and the stored sequence did not move.
    auto partway = std::stoi(r.one("SELECT count(*) FROM big"));
    CHECK(partway > 0);
    CHECK(partway < 200);

    // A new replica object on the same file picks up from what it holds.
    Replica replica(r.db);
    CHECK(replica.current_seq() == 0);
    auto t = pump(master, replica, replica.converge());
    CHECK(replica.state() == Replica::State::Live);
    CHECK(digest(r) == digest(m));
    CHECK(t.complete_diffs == 1);
}

TEST_CASE("chunked diff: updates and deletes span rounds; writes during the run are kept") {
    DB m, r;
    m.exec(kSchema);
    r.exec(kSchema);
    fill(m, 300, 2048);
    // The replica starts with different content: stale rows and extra rows.
    r.exec("INSERT INTO big SELECT id, randomblob(2048) FROM "
           "(WITH RECURSIVE n(id) AS (SELECT 200 UNION ALL SELECT id+1 FROM n WHERE id<400) "
           " SELECT id FROM n)");
    MasterConfig mc;
    mc.diff_chunk_bytes = 32 * 1024;
    Master master(m.db, mc);
    Replica replica(r.db);

    // Stop after the first partial diff, write on the master, then go on.
    auto t = pump(master, replica, replica.converge(), 1);
    REQUIRE(t.partial_diffs == 1);
    m.exec("UPDATE big SET b = randomblob(2048) WHERE id IN (1, 150, 300);"
           "DELETE FROM big WHERE id = 2;"
           "INSERT INTO small VALUES (7, 'during')");
    auto flushed = master.flush();
    for (auto& out : flushed) replica.handle_message(out.msg);  // early: refused, not fatal

    pump(master, replica, replica.converge());
    CHECK(replica.state() == Replica::State::Live);
    CHECK(digest(r) == digest(m));
    CHECK(r.one("SELECT count(*) FROM big WHERE id = 2") == "0");
    CHECK(r.one("SELECT v FROM small WHERE id = 7") == "during");
    CHECK(r.one("SELECT count(*) FROM big WHERE id > 300") == "0");
    CHECK(replica.current_seq() == master.current_seq());
}

TEST_CASE("chunked diff: a replica that offers protocol 7 gets one complete diff") {
    DB m, r;
    m.exec(kSchema);
    r.exec(kSchema);
    fill(m, 200, 4096);
    MasterConfig mc;
    mc.diff_chunk_bytes = 64 * 1024;
    Master master(m.db, mc);
    ReplicaConfig rc;
    rc.protocol_version = kBaseProtocolVersion;
    Replica replica(r.db, rc);
    auto t = pump(master, replica, replica.converge());
    CHECK(replica.state() == Replica::State::Live);
    CHECK(digest(r) == digest(m));
    CHECK(t.partial_diffs == 0);
    CHECK(t.complete_diffs == 1);
    CHECK(t.rounds == 1);
}

TEST_CASE("negotiation: a replica refused at 9 offers 7 without being asked") {
    DB r;
    r.exec(kSchema);
    // What a protocol-7 master answers to an offer it does not know.
    const Message refusal = ErrorMsg{ErrorCode::ProtocolError,
                                     "unsupported protocol version: 9"};
    ReplicaConfig at9;
    at9.protocol_version = kPartialDiffProtocolVersion;
    SUBCASE("converge") {
        Replica replica(r.db, at9);
        auto first = replica.converge();
        REQUIRE(std::get<BucketHashesMsg>(first.at(0).msg).protocol_version == 9);
        auto hr = replica.handle_message(refusal);
        REQUIRE(hr.messages.size() == 1);
        CHECK(std::get<BucketHashesMsg>(hr.messages[0].msg).protocol_version == 7);
        CHECK(replica.state() == Replica::State::DiffBuckets);
        // Refused again at the base version: nothing left to offer.
        replica.handle_message(Message{ErrorMsg{ErrorCode::ProtocolError,
                                                "unsupported protocol version: 7"}});
        CHECK(replica.state() == Replica::State::Error);
    }
    SUBCASE("hello") {
        Replica replica(r.db, at9);
        REQUIRE(std::get<HelloMsg>(replica.hello().msg).protocol_version == 9);
        auto hr = replica.handle_message(refusal);
        REQUIRE(hr.messages.size() == 1);
        CHECK(std::get<HelloMsg>(hr.messages[0].msg).protocol_version == 7);
        CHECK(replica.state() == Replica::State::Handshake);
        // The old master now answers at 7 and the handshake goes on.
        hr = replica.handle_message(Message{HelloMsg{7, {}, {}, -1}});
        CHECK(replica.state() == Replica::State::DiffBuckets);
    }
    SUBCASE("an unrelated protocol error still stops the replica") {
        Replica replica(r.db);
        replica.converge();
        replica.handle_message(Message{ErrorMsg{ErrorCode::ProtocolError, "bad frame"}});
        CHECK(replica.state() == Replica::State::Error);
    }
}

TEST_CASE("chunked diff: a partial diff outside a row-hash round is ignored") {
    DB m, r;
    m.exec(kSchema);
    r.exec(kSchema);
    m.exec("INSERT INTO small VALUES (1, 'new')");
    r.exec("INSERT INTO small VALUES (1, 'new')");
    Master master(m.db);
    Replica replica(r.db);
    pump(master, replica, replica.converge());
    REQUIRE(replica.state() == Replica::State::Live);

    // A late duplicate from a finished round, carrying an older row.
    DB old;
    old.exec(kSchema);
    Master old_master(old.db);
    old.exec("INSERT INTO small VALUES (1, 'old')");
    auto cs = std::get<ChangesetMsg>(old_master.flush().at(0).msg).data;
    // A diff carries a patchset of inserts: an insert is written the same
    // in both forms, so the changeset's header is all that changes.
    REQUIRE(cs.at(0) == 'T');
    cs[0] = 'P';
    DiffReadyMsg late{master.current_seq(), cs, {}, true};
    auto hr = replica.handle_message(Message{late});
    CHECK(hr.messages.empty());
    CHECK(r.one("SELECT v FROM small WHERE id = 1") == "new");
    CHECK(replica.state() == Replica::State::Live);
}

TEST_CASE("chunked diff: after a partial diff the replica stops claiming its sequence") {
    // Found by TLC (formal/Sync.tla). A replica at sequence s applied a
    // partial diff, which moves its rows and not its sequence. Its next
    // BucketHashes still said s, and a master whose queue reached back to
    // s answered with an empty diff at s and the queued changesets: the
    // replica went Live at s holding rows that were already past s.
    DB m, r;
    m.exec(kSchema);
    r.exec(kSchema);
    MasterConfig mc;
    mc.diff_chunk_bytes = 32 * 1024;
    Master master(m.db, mc);
    Replica replica(r.db);

    // Bring the replica to a non-zero sequence.
    m.exec("INSERT INTO small VALUES (1, 'one')");
    pump(master, replica, replica.converge());
    REQUIRE(replica.state() == Replica::State::Live);
    const Seq synced = replica.current_seq();
    REQUIRE(synced > 0);

    // The master changes a lot without flushing, so the next round's diff
    // is partial; then it flushes, so its queue now reaches back to
    // `synced`.
    fill(m, 100, 4096);
    m.exec("UPDATE small SET v = 'two' WHERE id = 1");
    auto t = pump(master, replica, replica.converge(), /*stop_after_partials=*/1);
    REQUIRE(t.partial_diffs == 1);
    REQUIRE(replica.current_seq() == synced);
    for (const auto& out : master.flush()) (void)out;  // the link is down

    // The next round must not offer `synced` as a place to resume from.
    auto probe = replica.converge();
    CHECK(std::get<BucketHashesMsg>(probe.at(0).msg).last_seq == -1);
    pump(master, replica, probe);
    CHECK(replica.state() == Replica::State::Live);
    CHECK(digest(r) == digest(m));
    CHECK(r.one("SELECT v FROM small WHERE id = 1") == "two");
    CHECK(replica.current_seq() == master.current_seq());

    // A complete diff restores the claim.
    CHECK(std::get<BucketHashesMsg>(replica.converge().at(0).msg).last_seq ==
          master.current_seq());
}

TEST_CASE("chunked diff: a replica restarted after a partial diff does not claim its sequence") {
    // Found by TLC (formal/Sync.tla, SyncCrash). The same hazard as the
    // case above, reached through a process restart: the rows a partial
    // diff committed survive it, and what the replica knew about them
    // must too.
    DB m, r;
    m.exec(kSchema);
    r.exec(kSchema);
    MasterConfig mc;
    mc.diff_chunk_bytes = 32 * 1024;
    Master master(m.db, mc);
    Seq synced = 0;
    {
        Replica replica(r.db);
        m.exec("INSERT INTO small VALUES (1, 'one')");
        pump(master, replica, replica.converge());
        REQUIRE(replica.state() == Replica::State::Live);
        synced = replica.current_seq();
        REQUIRE(synced > 0);

        fill(m, 100, 4096);
        m.exec("UPDATE small SET v = 'two' WHERE id = 1");
        auto t = pump(master, replica, replica.converge(), /*stop_after_partials=*/1);
        REQUIRE(t.partial_diffs == 1);
        REQUIRE(replica.current_seq() == synced);
    }
    for (const auto& out : master.flush()) (void)out;  // the link is down

    // A new process on the same database.
    Replica replica(r.db);
    CHECK(replica.current_seq() == synced);
    auto probe = replica.converge();
    CHECK(std::get<BucketHashesMsg>(probe.at(0).msg).last_seq == -1);
    pump(master, replica, probe);
    CHECK(replica.state() == Replica::State::Live);
    CHECK(digest(r) == digest(m));
    CHECK(r.one("SELECT v FROM small WHERE id = 1") == "two");
    CHECK(replica.current_seq() == master.current_seq());

    // A complete diff restores the claim, and that survives a restart too.
    Replica again(r.db);
    CHECK(std::get<BucketHashesMsg>(again.converge().at(0).msg).last_seq ==
          master.current_seq());
}

TEST_CASE("chunked diff: a Hello naming the sequence does not make a replica Live on partial rows") {
    // Found by TLC (formal/ReplicaAny.tla). After a partial diff the rows
    // have moved and the sequence has not. A Hello that names that
    // sequence (a late one, sent before the diff) took the fast path
    // straight to Live.
    DB m, r;
    m.exec(kSchema);
    r.exec(kSchema);
    MasterConfig mc;
    mc.diff_chunk_bytes = 32 * 1024;
    Master master(m.db, mc);
    Replica replica(r.db);
    m.exec("INSERT INTO small VALUES (1, 'one')");
    pump(master, replica, replica.converge());
    REQUIRE(replica.state() == Replica::State::Live);
    const Seq synced = replica.current_seq();
    REQUIRE(synced > 0);

    fill(m, 100, 4096);
    auto t = pump(master, replica, replica.converge(), /*stop_after_partials=*/1);
    REQUIRE(t.partial_diffs == 1);
    REQUIRE(replica.current_seq() == synced);

    (void)replica.hello();
    auto out = replica.handle_message(
        Message{HelloMsg{kProtocolVersion, {}, {}, synced}});
    CHECK(replica.state() == Replica::State::DiffBuckets);
    REQUIRE(out.messages.size() == 1);
    CHECK(std::get<BucketHashesMsg>(out.messages[0].msg).last_seq == -1);
}
