// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0
//
// Design principles: docs/principles.md. Large values and the faults the
// blobbench spike found (docs/design/large-values.md):
//
// - No single row can stop replication, and none stops reads: rows of any
//   size are written and read as SQLite allows; no message the core makes
//   is larger than kMaxMessageSize; a row no message carries is left out,
//   logged and counted (Master::rows_too_large).
// - A flush larger than one message goes as parts of one changeset, and
//   the replica applies them as one transaction.
// - Replica and Peer calls inside an open transaction are refused, as the
//   Master's handle_message is.
// - MasterConfig::diff_chunk_bytes bounds a diff round, however large the
//   rows (one row per round at least).
// - A write on another thread while Master::flush runs is never lost.
#include <doctest.h>
#include <sqlpipe.h>

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <functional>
#include <limits>
#include <optional>
#include <set>
#include <cstdint>
#include <sqlite3.h>
#include <string>
#include <thread>
#include <unistd.h>
#include <vector>

using namespace sqlpipe;

namespace {

struct DB {
    sqlite3* db = nullptr;
    DB() { sqlite3_open(":memory:", &db); }
    explicit DB(const std::string& path) { sqlite3_open(path.c_str(), &db); }
    ~DB() { if (db) sqlite3_close(db); }
    int try_exec(const std::string& sql) {
        return sqlite3_exec(db, sql.c_str(), nullptr, nullptr, nullptr);
    }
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

/// Everything the wire carries, through serialize and deserialize, as a
/// real transport would: a message the core makes that the wire cannot
/// carry fails here, as it fails on a socket.
struct Wire {
    std::size_t largest = 0;
    Message pass(const Message& m) {
        auto bytes = serialize(m);
        largest = std::max(largest, bytes.size());
        return deserialize(bytes);
    }
};

/// Run messages between replica and master until neither has more to say.
void pump(Master& master, Replica& replica, std::vector<OutMessage> to_master,
          Wire& wire) {
    while (!to_master.empty()) {
        std::vector<OutMessage> next;
        for (auto& out : to_master) {
            for (auto& reply : master.handle_message(wire.pass(out.msg))) {
                auto hr = replica.handle_message(wire.pass(reply.msg));
                next.insert(next.end(), hr.messages.begin(), hr.messages.end());
            }
        }
        to_master = std::move(next);
    }
}

void deliver(Replica& replica, const std::vector<OutMessage>& msgs, Wire& wire) {
    for (auto& out : msgs) {
        auto hr = replica.handle_message(wire.pass(out.msg));
        for (auto& m : hr.messages) {
            if (auto* e = std::get_if<ErrorMsg>(&m.msg)) FAIL("replica: " << e->detail);
        }
    }
}

const char* kSchema =
    "CREATE TABLE t (id INTEGER PRIMARY KEY, v BLOB);"
    "CREATE TABLE notes (id INTEGER PRIMARY KEY, v INTEGER)";

std::string digest(DB& db, const char* table) {
    return db.one(std::string("SELECT count(*) || ':' || coalesce(sum(id), 0) || ':' || "
                              "coalesce(sum(length(v)), 0) FROM ") + table);
}

} // namespace

// ── Fault 3: a commit landing while flush() runs ──────────────────────

// One thread writes, in autocommit and in explicit transactions (some
// rolled back), while another flushes as fast as it can. Every committed
// row must reach the replica and no rolled-back one may. The race this
// guards: flush took the session's changeset and then replaced the
// session, and a commit between the two was recorded in the session that
// was then thrown away; the replica stayed Live without the row.
TEST_CASE("large values: a write on another thread while flush runs is never lost") {
    constexpr int kRounds = 4;
    constexpr int kWrites = 1500;
    for (int round = 0; round < kRounds; ++round) {
        DB m, r;
        m.exec(kSchema);
        r.exec(kSchema);
        Master master(m.db);
        Replica replica(r.db);
        Wire wire;
        pump(master, replica, replica.converge(), wire);
        REQUIRE(replica.state() == Replica::State::Live);

        std::atomic<bool> done{false};
        std::thread writer([&] {
            for (int i = 1; i <= kWrites; ++i) {
                switch (i % 4) {
                case 0:  // two statements in one transaction
                    m.try_exec("BEGIN");
                    m.try_exec("INSERT INTO t VALUES (" + std::to_string(i) + ", zeroblob(64))");
                    m.try_exec("INSERT INTO notes VALUES (" + std::to_string(i) + ", 1)");
                    m.try_exec("COMMIT");
                    break;
                case 1:  // a transaction that is rolled back
                    m.try_exec("BEGIN");
                    m.try_exec("INSERT INTO t VALUES (" + std::to_string(-i) + ", zeroblob(64))");
                    m.try_exec("ROLLBACK");
                    break;
                default:
                    m.try_exec("INSERT INTO t VALUES (" + std::to_string(i) + ", zeroblob(64))");
                }
            }
            done = true;
        });
        std::vector<OutMessage> sent;
        while (!done) {
            auto msgs = master.flush();
            sent.insert(sent.end(), msgs.begin(), msgs.end());
        }
        writer.join();
        auto last = master.flush();
        sent.insert(sent.end(), last.begin(), last.end());
        deliver(replica, sent, wire);

        INFO("round " << round);
        CHECK(replica.state() == Replica::State::Live);
        CHECK(digest(r, "t") == digest(m, "t"));
        CHECK(digest(r, "notes") == digest(m, "notes"));
        CHECK(r.one("SELECT count(*) FROM t WHERE id < 0") == "0");
        CHECK(replica.current_seq() == master.current_seq());
    }
}

// ── Fault 2: the diff byte budget is authoritative ───────────────────

namespace {

/// The largest diff patchset a converge from empty sends, and the rounds.
struct DiffTrace {
    std::size_t largest_patchset = 0;
    int diffs = 0;
};

DiffTrace converge_from_empty(DB& m, DB& r, std::size_t budget) {
    MasterConfig mc;
    mc.diff_chunk_bytes = budget;
    Master master(m.db, mc);
    Replica replica(r.db);
    Wire wire;
    DiffTrace t;
    std::vector<OutMessage> to_master = replica.converge();
    while (!to_master.empty()) {
        std::vector<OutMessage> next;
        for (auto& out : to_master) {
            for (auto& reply : master.handle_message(wire.pass(out.msg))) {
                if (auto* d = std::get_if<DiffReadyMsg>(&reply.msg)) {
                    ++t.diffs;
                    t.largest_patchset = std::max(t.largest_patchset, d->patchset.size());
                }
                auto hr = replica.handle_message(wire.pass(reply.msg));
                next.insert(next.end(), hr.messages.begin(), hr.messages.end());
            }
        }
        to_master = std::move(next);
    }
    CHECK(replica.state() == Replica::State::Live);
    CHECK(digest(r, "t") == digest(m, "t"));
    return t;
}

void fill(DB& db, int rows, int bytes) {
    db.exec("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<" +
            std::to_string(rows) + ") INSERT INTO t SELECT i, randomblob(" +
            std::to_string(bytes) + ") FROM n");
}

} // namespace

// Rows larger than the budget: one row per round, never sixteen. Before,
// the first batch of a round was 16 rows whatever the budget, so 256 KiB
// rows made 4 MiB rounds against a 64 KiB budget.
TEST_CASE("large values: a diff round of rows larger than the budget holds one row") {
    constexpr int kRowBytes = 256 * 1024;
    DB m, r;
    m.exec(kSchema);
    r.exec(kSchema);
    fill(m, 24, kRowBytes);
    auto t = converge_from_empty(m, r, 64 * 1024);
    CHECK(t.largest_patchset < 2 * kRowBytes);
    CHECK(t.diffs >= 24);
}

// Rows smaller than the budget: a round never passes the budget.
TEST_CASE("large values: a diff round of small rows stays within the budget") {
    constexpr std::size_t kBudget = 64 * 1024;
    DB m, r;
    m.exec(kSchema);
    r.exec(kSchema);
    // Uneven sizes, so a batch sized from the average overshoots, and a
    // first batch of sixteen rows (as before) is past the budget by itself.
    m.exec("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<400) "
           "INSERT INTO t SELECT i, randomblob(CASE WHEN i % 3 = 0 THEN 20000 ELSE 500 END) FROM n");
    auto t = converge_from_empty(m, r, kBudget);
    CHECK(t.largest_patchset <= kBudget);
    CHECK(t.diffs >= 4);
}

// ── Fault 1: no single row can stop replication, or reads ────────────

namespace {

struct Logged {
    std::vector<std::string> errors;
    LogCallback callback() {
        return [this](LogLevel level, std::string_view msg) {
            if (level == LogLevel::Error) errors.emplace_back(msg);
        };
    }
};

/// A blob of `bytes` random bytes, as SQL.
std::string random_blob(std::size_t bytes) {
    return "randomblob(" + std::to_string(bytes) + ")";
}

/// A fingerprint of every row's value that reads all of it.
std::string values(DB& db, const char* table = "t") {
    return db.one(std::string("SELECT group_concat(id || ':' || length(v) || ':' || "
                              "hex(substr(v, 1, 16)) || hex(substr(v, -16)), ',') FROM "
                              "(SELECT * FROM ") + table + " ORDER BY id)");
}

/// The replica converges from where it is until neither side has more.
void converge(Master& master, Replica& replica, Wire& wire) {
    pump(master, replica, replica.converge(), wire);
}

constexpr std::size_t kMiB = 1024 * 1024;

} // namespace

// A Master leaves its connection's limits alone. Before, it lowered
// SQLITE_LIMIT_LENGTH to 31.5 MiB for good: a 40 MiB value already in any
// table could no longer be read on that connection (SQLITE_TOOBIG), not by
// the application and not by the Master's own diff, which threw on every
// round, so a replica converging from empty never got past it.
TEST_CASE("large values: a Master does not stop its connection reading or writing large rows") {
    DB m, r;
    m.exec(kSchema);
    r.exec(kSchema);
    m.exec("INSERT INTO t VALUES (1, " + random_blob(40 * kMiB) + ")");
    m.exec("CREATE TABLE local (id INTEGER PRIMARY KEY, v BLOB)");
    m.exec("INSERT INTO local VALUES (1, " + random_blob(40 * kMiB) + ")");
    MasterConfig mc;
    mc.table_filter = std::set<std::string>{"t", "notes"};
    Master master(m.db, mc);
    CHECK(m.one("SELECT length(v) FROM t") == std::to_string(40 * kMiB));
    CHECK(m.try_exec("SELECT v FROM local") == SQLITE_OK);
    CHECK(m.try_exec("INSERT INTO local VALUES (2, " + random_blob(40 * kMiB) + ")") ==
          SQLITE_OK);

    // The row in the replicated table reaches a replica by diff.
    ReplicaConfig rc;
    rc.table_filter = std::set<std::string>{"t", "notes"};
    Replica replica(r.db, rc);
    Wire wire;
    REQUIRE_NOTHROW(converge(master, replica, wire));
    CHECK(replica.state() == Replica::State::Live);
    CHECK(values(r) == values(m));
    CHECK(wire.largest <= kMaxMessageSize + 4);
    CHECK(master.rows_too_large() == 0);
}

// A row whose update is too large for one message (its changeset holds the
// old value and the new) still reaches the replica: the change is left out
// of the changeset, the replica is asked to converge, and the diff carries
// the row as it now stands.
TEST_CASE("large values: an update too large for one message reaches the replica by diff") {
    DB m, r;
    m.exec(kSchema);
    r.exec(kSchema);
    Master master(m.db);
    Replica replica(r.db);
    Wire wire;
    converge(master, replica, wire);
    m.exec("INSERT INTO t VALUES (1, " + random_blob(40 * kMiB) + ")");
    deliver(replica, master.flush(), wire);
    CHECK(values(r) == values(m));

    m.exec("UPDATE t SET v = " + random_blob(40 * kMiB) + " WHERE id = 1");
    m.exec("INSERT INTO notes VALUES (1, 1)");
    std::vector<OutMessage> to_master;
    for (auto& out : master.flush()) {
        auto hr = replica.handle_message(wire.pass(out.msg));
        to_master.insert(to_master.end(), hr.messages.begin(), hr.messages.end());
    }
    REQUIRE_FALSE(to_master.empty());  // the replica converges by itself
    pump(master, replica, std::move(to_master), wire);
    CHECK(replica.state() == Replica::State::Live);
    CHECK(values(r) == values(m));
    CHECK(r.one("SELECT count(*) FROM notes") == "1");
    CHECK(master.rows_too_large() == 0);
    CHECK(wire.largest <= kMaxMessageSize + 4);
}

// A database file that two connections can open, removed afterwards.
struct TempFile {
    std::string path;
    explicit TempFile(const char* tag)
        : path("/tmp/sqlpipe_lv_" + std::string(tag) + "_" +
               std::to_string(::getpid()) + ".db") { remove(); }
    ~TempFile() { remove(); }
    void remove() {
        for (const char* suffix : {"", "-wal", "-shm", "-journal"}) {
            std::remove((path + suffix).c_str());
        }
    }
};

// A row too large for any message that the Master's connection never wrote
// (there before the Master started, or committed by another connection) is
// left out of every changeset and diff: logged at Error, counted on both
// sides, and every other row flows.
TEST_CASE("large values: a row no message carries is reported, counted, and the rest flows") {
    TempFile file("toolarge");
    DB m(file.path), other(file.path), r;
    m.exec(kSchema);
    r.exec(kSchema);
    // One there before the Master.
    m.exec("INSERT INTO t VALUES (10, " + random_blob(kMaxMessageSize + 1024) + ")");
    m.exec("INSERT INTO t VALUES (11, x'01')");
    Logged log, rlog;
    MasterConfig mc;
    mc.on_log = log.callback();
    Master master(m.db, mc);
    ReplicaConfig rc;
    rc.on_log = rlog.callback();
    Replica replica(r.db, rc);
    Wire wire;
    REQUIRE_NOTHROW(converge(master, replica, wire));
    CHECK(replica.state() == Replica::State::Live);
    CHECK(r.one("SELECT group_concat(id) FROM t") == "11");
    CHECK(master.rows_too_large() == 1);
    CHECK(replica.rows_withheld() == 1);
    CHECK_FALSE(log.errors.empty());
    CHECK_FALSE(rlog.errors.empty());

    // One committed by another connection, with others in its transaction.
    log.errors.clear();
    other.exec("BEGIN");
    other.exec("INSERT INTO t VALUES (1, " + random_blob(kMaxMessageSize + 1024) + ")");
    other.exec("INSERT INTO t VALUES (2, x'00')");
    other.exec("INSERT INTO notes VALUES (1, 1)");
    other.exec("COMMIT");
    std::vector<OutMessage> msgs;
    REQUIRE_NOTHROW(msgs = master.flush());
    // The replica is told to converge, and does, with every row but those.
    std::vector<OutMessage> to_master;
    for (auto& out : msgs) {
        auto hr = replica.handle_message(wire.pass(out.msg));
        to_master.insert(to_master.end(), hr.messages.begin(), hr.messages.end());
    }
    REQUIRE_FALSE(to_master.empty());
    pump(master, replica, std::move(to_master), wire);
    CHECK(replica.state() == Replica::State::Live);
    CHECK(r.one("SELECT group_concat(id) FROM (SELECT id FROM t ORDER BY id)") == "2,11");
    CHECK(r.one("SELECT count(*) FROM notes") == "1");
    CHECK(master.rows_too_large() >= 3);
    CHECK(replica.rows_withheld() == 2);
    CHECK_FALSE(log.errors.empty());
    CHECK(wire.largest <= kMaxMessageSize + 4);

    // Later writes flow as ever.
    m.exec("INSERT INTO notes VALUES (2, 1)");
    deliver(replica, master.flush(), wire);
    CHECK(r.one("SELECT count(*) FROM notes") == "2");

    // Once the rows are gone, a diff says the replica holds everything,
    // and a new Replica on the database reads what the last diff said.
    m.exec("DELETE FROM t WHERE id IN (1, 10)");
    to_master.clear();
    for (auto& out : master.flush()) {
        auto hr = replica.handle_message(wire.pass(out.msg));
        to_master.insert(to_master.end(), hr.messages.begin(), hr.messages.end());
    }
    pump(master, replica, std::move(to_master), wire);
    converge(master, replica, wire);
    CHECK(replica.state() == Replica::State::Live);
    CHECK(replica.rows_withheld() == 0);
    CHECK(Replica(r.db, rc).rows_withheld() == 0);
}

// The Master refuses, at the write, a row that no message could carry, in
// a table it publishes: the application sees SQLITE_TOOBIG and the row
// never exists to be withheld. Before, the write was accepted, and the row
// was left out of every changeset and diff for ever.
TEST_CASE("large values: the master refuses a write no message could carry") {
    DB m, r;
    m.exec(kSchema);
    m.exec("CREATE TABLE local (id INTEGER PRIMARY KEY, v BLOB)");
    r.exec(kSchema);
    MasterConfig mc;
    mc.table_filter = std::set<std::string>{"t", "notes"};
    auto master = std::make_unique<Master>(m.db, mc);
    const auto big = random_blob(kMaxMessageSize + 1024);

    CHECK(m.try_exec("INSERT INTO t VALUES (1, " + big + ")") == SQLITE_TOOBIG);
    CHECK(std::string(sqlite3_errmsg(m.db)).find("could never be replicated") !=
          std::string::npos);
    CHECK(m.one("SELECT count(*) FROM t") == "0");
    // An update that makes a row that large, likewise.
    m.exec("INSERT INTO t VALUES (2, x'00')");
    CHECK(m.try_exec("UPDATE t SET v = " + big + " WHERE id = 2") == SQLITE_TOOBIG);
    CHECK(m.one("SELECT length(v) FROM t WHERE id = 2") == "1");
    // Inside a transaction the statement fails and the transaction goes on.
    m.exec("BEGIN");
    m.exec("INSERT INTO notes VALUES (1, 1)");
    CHECK(m.try_exec("INSERT INTO t VALUES (3, " + big + ")") == SQLITE_TOOBIG);
    m.exec("INSERT INTO t VALUES (4, " + random_blob(40 * kMiB) + ")");
    m.exec("COMMIT");
    // A table the Master does not publish takes any row.
    CHECK(m.try_exec("INSERT INTO local VALUES (1, " + big + ")") == SQLITE_OK);

    Replica replica(r.db);
    Wire wire;
    (void)master->flush();
    converge(*master, replica, wire);
    CHECK(replica.state() == Replica::State::Live);
    CHECK(values(r) == values(m));
    CHECK(r.one("SELECT count(*) FROM notes") == "1");
    CHECK(master->rows_too_large() == 0);
    CHECK(replica.rows_withheld() == 0);

    // The checks name no column: the application's DDL never meets them,
    // and after it the Master makes them again for the table as it is.
    m.exec("ALTER TABLE t ADD COLUMN w BLOB");
    m.exec("ALTER TABLE t DROP COLUMN w");
    m.exec("ALTER TABLE notes RENAME TO notes2");
    m.exec("ALTER TABLE notes2 RENAME TO notes");
    (void)master->flush();
    CHECK(m.try_exec("INSERT INTO t VALUES (5, " + big + ")") == SQLITE_TOOBIG);
    // Once the Master is gone they refuse nothing, and a Master of the same
    // seq_key makes them again rather than beside the old ones.
    const auto triggers = m.one("SELECT count(*) FROM sqlite_temp_master");
    master.reset();
    CHECK(m.try_exec("INSERT INTO t VALUES (5, " + big + ")") == SQLITE_OK);
    m.exec("DELETE FROM t WHERE id = 5");
    master = std::make_unique<Master>(m.db, mc);
    CHECK(m.one("SELECT count(*) FROM sqlite_temp_master") == triggers);
    CHECK(m.try_exec("INSERT INTO t VALUES (5, " + big + ")") == SQLITE_TOOBIG);
}

// A parent that no message carries, and a child that refers to it, on a
// replica that enforces foreign keys. The replica holds every other row and
// stays Live, reporting what it lacks (rows_withheld). Before, the complete diff failed the
// foreign key check, the replica cleared every replicated row and tried
// again, met the same diff, and stopped in Error with nothing.
TEST_CASE("large values: a parent no message carries leaves the replica Live, incomplete, not cleared") {
    const char* schema =
        "CREATE TABLE parent (id INTEGER PRIMARY KEY, v BLOB);"
        "CREATE TABLE child (id INTEGER PRIMARY KEY, p INTEGER REFERENCES parent(id));"
        "CREATE TABLE notes (id INTEGER PRIMARY KEY, v INTEGER)";
    // From 10 the master says how many rows it left out. A replica at 9 is
    // not told, and its foreign keys decide as they did before.
    for (std::uint32_t version : {kProtocolVersion}) {
        CAPTURE(version);
        DB m, r;
        m.exec(schema);
        r.exec(schema);
        r.exec("PRAGMA foreign_keys = ON");
        // There before the Master, which would refuse it now.
        m.exec("INSERT INTO parent VALUES (1, " + random_blob(kMaxMessageSize + 1024) + ")");
        m.exec("INSERT INTO parent VALUES (2, x'02')");
        m.exec("INSERT INTO child VALUES (1, 1), (2, 2)");
        m.exec("INSERT INTO notes VALUES (1, 1)");
        Master master(m.db);
        Logged rlog;
        ReplicaConfig rc;
        rc.on_log = rlog.callback();
        rc.protocol_version = version;
        Replica replica(r.db, rc);
        Wire wire;
        REQUIRE_NOTHROW(converge(master, replica, wire));
        CHECK(replica.state() == Replica::State::Live);
        CHECK(r.one("SELECT group_concat(id) FROM parent") == "2");
        CHECK(r.one("SELECT group_concat(id) FROM (SELECT id FROM child ORDER BY id)") == "1,2");
        CHECK(r.one("SELECT count(*) FROM notes") == "1");
        CHECK(replica.rows_withheld() == 1);
        CHECK(replica.current_seq() == master.current_seq());
        CHECK_FALSE(rlog.errors.empty());

        // It stays Live and takes what follows.
        m.exec("INSERT INTO notes VALUES (2, 2)");
        deliver(replica, master.flush(), wire);
        CHECK(replica.state() == Replica::State::Live);
        CHECK(r.one("SELECT count(*) FROM notes") == "2");
    }
}

// ── Mixed versions ────────────────────────────────────────────────────

// A session at a version that takes no parts is never sent them: its share
// of the flush leaves the commit out, and it converges for it, applying the
// commit as a diff rather than in pieces. Before, a master that had served
// such a replica sent every large commit as consecutive sequence numbers.
TEST_CASE("large values: a replica that takes no parts gets a large commit by diff") {
    for (std::uint32_t version : {kPartialDiffProtocolVersion, kBaseProtocolVersion}) {
        CAPTURE(version);
        DB m, r;
        m.exec(kSchema);
        r.exec(kSchema);
        Master master(m.db);
        ReplicaConfig rc;
        rc.protocol_version = version;
        Replica replica(r.db, rc);
        Wire wire;
        auto hello = replica.hello();
        const auto session = session_version(hello.msg, 0);
        CHECK(session == version);
        pump(master, replica, {hello}, wire);
        REQUIRE(replica.state() == Replica::State::Live);
        m.exec("BEGIN");
        for (int i = 1; i <= 5; ++i) {
            m.exec("INSERT INTO t VALUES (" + std::to_string(i) + ", " +
                   random_blob(20 * kMiB) + ")");
        }
        m.exec("INSERT INTO notes VALUES (1, 1)");
        m.exec("COMMIT");
        auto msgs = master.flush();
        REQUIRE(msgs.size() >= 2);
        auto share = share_for_version(msgs, session);
        bool asked = false;
        for (auto& out : share) {
            if (auto* cs = std::get_if<ChangesetMsg>(&out.msg)) CHECK(cs->parts <= 1);
            if (auto* e = std::get_if<ErrorMsg>(&out.msg)) {
                asked = asked || e->code == ErrorCode::ResyncNeeded;
            }
        }
        // 9 is asked to converge now; 7, which a notice would stop, meets
        // the gap at the next changeset.
        CHECK(asked == (version == kPartialDiffProtocolVersion));
        std::vector<OutMessage> back;
        auto take = [&](const std::vector<OutMessage>& out) {
            for (auto& om : out) {
                auto hr = replica.handle_message(wire.pass(om.msg));
                back.insert(back.end(), hr.messages.begin(), hr.messages.end());
            }
        };
        take(share);
        m.exec("INSERT INTO notes VALUES (2, 2)");
        take(share_for_version(master.flush(), session));
        REQUIRE_FALSE(back.empty());
        pump(master, replica, std::move(back), wire);
        CHECK(replica.state() == Replica::State::Live);
        CHECK(replica.current_seq() == master.current_seq());
        CHECK(digest(r, "t") == digest(m, "t"));
        CHECK(r.one("SELECT count(*) FROM notes") == "2");
    }
}

// A replica a master refuses offers the version before its own on the same
// engine, then the base version: 10, 9, 7. A replica of this build is then
// served by a v0.44.0 master at 9, with partial diffs, not at 7. Before,
// it fell from its own version straight to 7.
TEST_CASE("large values: a refused replica offers the version before its own") {
    DB r;
    r.exec(kSchema);
    Replica replica(r.db);
    auto offered = [](const OutMessage& out) {
        return std::get<HelloMsg>(out.msg).protocol_version;
    };
    auto hello = replica.hello();
    CHECK(offered(hello) == kProtocolVersion);
    auto refuse = [&](std::uint32_t v) {
        return replica.handle_message(Message{ErrorMsg{ErrorCode::ProtocolError,
            "unsupported protocol version: " + std::to_string(v) +
            " (this side speaks 7 and 9)"}});
    };
    auto hr = refuse(kProtocolVersion);
    REQUIRE(hr.messages.size() == 1);
    CHECK(offered(hr.messages[0]) == kPartialDiffProtocolVersion);
    hr = refuse(kPartialDiffProtocolVersion);
    REQUIRE(hr.messages.size() == 1);
    CHECK(offered(hr.messages[0]) == kBaseProtocolVersion);
    hr = refuse(kBaseProtocolVersion);
    CHECK(replica.state() == Replica::State::Error);
}

// kMessageOverheadBytes is enough: the largest changeset a Master sends, as
// a part of a scoped changeset with deletes, and the largest diff, each
// serialize within kMaxMessageSize, however little their bytes compress.
TEST_CASE("large values: the largest changeset and diff fit one message") {
    Changeset data(kMaxChangesetBytes);
    std::uint64_t x = 0x9E3779B97F4A7C15ULL;
    for (auto& b : data) {  // incompressible
        x ^= x << 13; x ^= x >> 7; x ^= x << 17;
        b = static_cast<std::uint8_t>(x);
    }
    ChangesetMsg part{std::numeric_limits<Seq>::max(), data};
    part.part = 1;
    part.parts = 2;
    part.scoped = true;
    part.deletes = {TableDeletes{std::string(255, 't'), std::vector<std::int64_t>(1000, -1)}};
    CHECK(serialize(Message{part}).size() <= kMaxMessageSize + 4);
    DiffReadyMsg diff{std::numeric_limits<Seq>::max(), data, {}, true, ~RoundId{0}};
    diff.scoped = true;
    diff.withheld = ~std::uint64_t{0};
    CHECK(serialize(Message{diff}).size() <= kMaxMessageSize + 4);
    auto back = std::get<DiffReadyMsg>(deserialize(serialize(Message{diff})));
    CHECK(back.withheld == diff.withheld);
    CHECK(back.partial);
    CHECK(back.scoped);
}

// ── Fault 4: one commit is one transaction on the replica ─────────────

namespace {

/// A flush of `rows` rows of `bytes` each, in one transaction, and the
/// messages it made. Every one is a part of one changeset.
std::vector<OutMessage> big_flush(DB& m, Master& master, int rows, std::size_t bytes) {
    m.exec("BEGIN");
    for (int i = 1; i <= rows; ++i) {
        m.exec("INSERT INTO t VALUES (" + std::to_string(i) + ", " + random_blob(bytes) + ")");
    }
    m.exec("INSERT INTO notes VALUES (1, 1)");
    m.exec("COMMIT");
    return master.flush();
}

/// A flush of one commit in n parts: the n - 1 empty changesets that hold
/// its first sequence numbers after `before`, and the parts, under the last.
struct Split {
    std::vector<OutMessage> empties, parts;
    Seq last = 0;
};

Split split_of(const std::vector<OutMessage>& msgs, Seq before) {
    Split s;
    for (auto& out : msgs) {
        auto* cs = std::get_if<ChangesetMsg>(&out.msg);
        REQUIRE(cs);
        (cs->parts > 1 ? s.parts : s.empties).push_back(out);
    }
    const auto n = s.parts.size();
    REQUIRE(n >= 2);
    REQUIRE(s.empties.size() == n - 1);
    s.last = before + static_cast<Seq>(n);
    for (std::size_t i = 0; i < s.empties.size(); ++i) {
        auto& cs = std::get<ChangesetMsg>(s.empties[i].msg);
        CHECK(cs.seq == before + 1 + static_cast<Seq>(i));
        CHECK(cs.data.empty());
    }
    for (std::size_t i = 0; i < n; ++i) {
        auto& cs = std::get<ChangesetMsg>(s.parts[i].msg);
        CHECK(cs.seq == s.last);
        CHECK(cs.part == i);
        CHECK(cs.parts == n);
    }
    return s;
}

} // namespace

// A flush of more than one message carries goes as parts of one changeset,
// under one sequence number, and the replica applies none of it until it
// has every part, then all of it in one transaction. Before, the parts were
// separate changesets, each committed by itself: a reader on the replica
// saw part of the master's transaction.
TEST_CASE("large values: the parts of a flush are applied together, never one by one") {
    DB m, r;
    m.exec(kSchema);
    r.exec(kSchema);
    Master master(m.db);
    Replica replica(r.db);
    Wire wire;
    converge(master, replica, wire);
    const Seq before = master.current_seq();
    auto msgs = big_flush(m, master, 5, 20 * kMiB);
    auto split = split_of(msgs, before);
    CHECK(master.current_seq() == split.last);
    for (auto& out : msgs) CHECK(serialize(out.msg).size() <= kMaxMessageSize + 4);
    // The empty changesets that hold the numbers change nothing.
    deliver(replica, split.empties, wire);
    CHECK(replica.current_seq() == split.last - 1);
    for (std::size_t i = 0; i < split.parts.size(); ++i) {
        auto hr = replica.handle_message(wire.pass(split.parts[i].msg));
        if (i + 1 < split.parts.size()) {
            // Nothing yet: no reader sees part of the commit.
            CHECK(r.one("SELECT count(*) FROM t") == "0");
            CHECK(r.one("SELECT count(*) FROM notes") == "0");
            CHECK(replica.current_seq() == split.last - 1);
            CHECK(hr.messages.empty());
        }
    }
    CHECK(replica.state() == Replica::State::Live);
    CHECK(replica.current_seq() == master.current_seq());
    CHECK(digest(r, "t") == digest(m, "t"));
    CHECK(r.one("SELECT count(*) FROM notes") == "1");
}

// Foreign keys hold at the end of the master's transaction, not at the end
// of each part. Here the children come first in the changeset and their
// parents in a later part. Before, the first part was applied by itself and
// refused (a foreign key constraint failed), and the replica stopped.
TEST_CASE("large values: foreign keys are checked once, after the last part") {
    const char* schema =
        "CREATE TABLE child (id INTEGER PRIMARY KEY, p INTEGER REFERENCES parent(id), v BLOB);"
        "CREATE TABLE parent (id INTEGER PRIMARY KEY, v BLOB);";
    DB m, r;
    m.exec(schema);
    r.exec(schema);
    r.exec("PRAGMA foreign_keys = ON");
    Master master(m.db);
    Replica replica(r.db);
    Wire wire;
    pump(master, replica, replica.converge(), wire);
    m.exec("BEGIN");
    for (int i = 1; i <= 4; ++i) {
        m.exec("INSERT INTO child VALUES (" + std::to_string(i) + ", " + std::to_string(i) +
               ", " + random_blob(20 * kMiB) + ")");
    }
    for (int i = 1; i <= 4; ++i) {
        m.exec("INSERT INTO parent VALUES (" + std::to_string(i) + ", " +
               random_blob(20 * kMiB) + ")");
    }
    m.exec("COMMIT");
    auto msgs = master.flush();
    REQUIRE(msgs.size() >= 2);
    REQUIRE_NOTHROW(deliver(replica, msgs, wire));
    CHECK(replica.state() == Replica::State::Live);
    CHECK(replica.current_seq() == master.current_seq());
    CHECK(r.one("SELECT count(*) FROM child") == "4");
    CHECK(r.one("SELECT count(*) FROM parent") == "4");
    CHECK(r.one("SELECT count(*) FROM pragma_foreign_key_check") == "0");
}

// A scoped replica's share of a split flush is in parts too, gathered and
// applied as one. Before, each part's share went as a whole changeset
// under the same sequence number: the replica applied the first and took
// the rest for duplicates, and was Live without their rows.
TEST_CASE("large values: a scoped replica's share of a split flush is applied whole") {
    const char* schema = "CREATE TABLE t (id INTEGER PRIMARY KEY, region TEXT, v BLOB)";
    DB m, r;
    m.exec(schema);
    r.exec(schema);
    MasterConfig mc;
    mc.diff_chunk_bytes = kMaxChangesetBytes;
    Master master(m.db, mc);
    MasterView view(master);
    Replica replica(r.db);
    Scope eu;
    eu.where("t", {ScopeTerm{"region", ScopeOp::Eq, {std::string("EU")}}});
    replica.set_scope(eu);
    Wire wire;
    auto pump_view = [&](std::vector<OutMessage> to_master) {
        while (!to_master.empty()) {
            std::vector<OutMessage> next;
            for (auto& out : to_master) {
                for (auto& reply : view.handle_message(wire.pass(out.msg))) {
                    auto hr = replica.handle_message(wire.pass(reply.msg));
                    next.insert(next.end(), hr.messages.begin(), hr.messages.end());
                }
            }
            to_master = std::move(next);
        }
    };
    pump_view(replica.converge());
    REQUIRE(replica.state() == Replica::State::Live);

    m.exec("BEGIN");
    for (int i = 1; i <= 6; ++i) {
        m.exec("INSERT INTO t VALUES (" + std::to_string(i) + ", '" + (i % 2 ? "EU" : "US") +
               "', " + random_blob(20 * kMiB) + ")");
    }
    m.exec("COMMIT");
    auto shares = view.filter(master.flush());
    REQUIRE(shares.size() >= 2);
    const auto parts = static_cast<std::size_t>(std::ranges::count_if(shares, [](auto& out) {
        return std::get<ChangesetMsg>(out.msg).parts > 1;
    }));
    REQUIRE(parts >= 2);
    std::vector<OutMessage> back;
    for (std::size_t i = 0; i < shares.size(); ++i) {
        auto* cs = std::get_if<ChangesetMsg>(&shares[i].msg);
        REQUIRE(cs);
        CHECK(cs->scoped);
        // The empty changesets that hold the numbers, then the parts.
        CHECK(cs->parts == (i + parts < shares.size() ? 1 : parts));
        auto hr = replica.handle_message(wire.pass(shares[i].msg));
        back.insert(back.end(), hr.messages.begin(), hr.messages.end());
        if (i + 1 < shares.size()) CHECK(r.one("SELECT count(*) FROM t") == "0");
    }
    pump_view(std::move(back));
    CHECK(replica.state() == Replica::State::Live);
    CHECK(replica.current_seq() == master.current_seq());
    CHECK(r.one("SELECT group_concat(id) FROM (SELECT id FROM t ORDER BY id)") == "1,3,5");
    const char* eu_rows = "SELECT group_concat(id || ':' || hex(substr(v, 1, 16)) || "
                          "hex(substr(v, -16)), ',') FROM (SELECT * FROM t WHERE region = 'EU' "
                          "ORDER BY id)";
    CHECK(r.one(eu_rows) == m.one(eu_rows));
    CHECK(r.one("SELECT sum(length(v)) FROM t") == std::to_string(3 * 20 * kMiB));
}

// A part that comes without the parts before it is not applied, and the
// replica converges past the sequence number it never took.
TEST_CASE("large values: a part out of order is never applied; the replica converges") {
    DB m, r;
    m.exec(kSchema);
    r.exec(kSchema);
    Master master(m.db);
    Replica replica(r.db);
    Wire wire;
    converge(master, replica, wire);
    const Seq before = master.current_seq();
    auto split = split_of(big_flush(m, master, 8, 20 * kMiB), before);
    REQUIRE(split.parts.size() >= 3);
    deliver(replica, split.empties, wire);
    replica.handle_message(wire.pass(split.parts[0].msg));
    auto hr = replica.handle_message(wire.pass(split.parts[2].msg));  // part 1 is lost
    CHECK(r.one("SELECT count(*) FROM t") == "0");
    REQUIRE_FALSE(hr.messages.empty());  // it asks to converge
    pump(master, replica, std::move(hr.messages), wire);
    CHECK(replica.state() == Replica::State::Live);
    CHECK(digest(r, "t") == digest(m, "t"));
    CHECK(replica.current_seq() == master.current_seq());
}

// A replica that missed the parts entirely is never answered from the
// changeset queue across them (a replica that predates parts would refuse
// them for ever): it gets the rows by diff when it dials again.
TEST_CASE("large values: parts are never replayed from the changeset queue") {
    DB m, r;
    m.exec(kSchema);
    r.exec(kSchema);
    Master master(m.db);
    Wire wire;
    {
        Replica replica(r.db);
        converge(master, replica, wire);
    }
    big_flush(m, master, 5, 20 * kMiB);  // never delivered
    m.exec("INSERT INTO notes VALUES (2, 2)");
    master.flush();  // never delivered

    Replica replica(r.db);
    std::vector<OutMessage> hello{replica.hello()};
    bool saw_parts = false;
    std::vector<OutMessage> to_master = std::move(hello);
    while (!to_master.empty()) {
        std::vector<OutMessage> next;
        for (auto& out : to_master) {
            for (auto& reply : master.handle_message(wire.pass(out.msg))) {
                if (auto* cs = std::get_if<ChangesetMsg>(&reply.msg); cs && cs->parts > 1) {
                    saw_parts = true;
                }
                auto hr = replica.handle_message(wire.pass(reply.msg));
                next.insert(next.end(), hr.messages.begin(), hr.messages.end());
            }
        }
        to_master = std::move(next);
    }
    CHECK_FALSE(saw_parts);
    CHECK(replica.state() == Replica::State::Live);
    CHECK(digest(r, "t") == digest(m, "t"));
    CHECK(r.one("SELECT count(*) FROM notes") == "2");
}

// The part and count of parts travel on the wire; a whole changeset keeps
// its encoding.
TEST_CASE("large values: a changeset's parts round-trip through serialize") {
    ChangesetMsg whole{7, {1, 2, 3}};
    auto plain = serialize(Message{whole});
    ChangesetMsg part = whole;
    part.part = 1;
    part.parts = 3;
    auto bytes = serialize(Message{part});
    CHECK(bytes.size() == plain.size() + 9);
    auto back = std::get<ChangesetMsg>(deserialize(bytes));
    CHECK(back.seq == 7);
    CHECK(back.part == 1);
    CHECK(back.parts == 3);
    CHECK(back.data == whole.data);
    part.scoped = true;
    part.deletes = {TableDeletes{"t", {4}}};
    auto scoped = std::get<ChangesetMsg>(deserialize(serialize(Message{part})));
    CHECK(scoped.scoped);
    CHECK(scoped.part == 1);
    CHECK(scoped.deletes.size() == 1);
    // A part number past the count is malformed.
    part.part = 3;
    CHECK_THROWS_AS(deserialize(serialize(Message{part})), Error);
}

// ── Fault 5: the replica keeps the Master's rule on open transactions ──

namespace {

ErrorCode code_of(const std::function<void()>& call) {
    try {
        call();
    } catch (const Error& e) {
        return e.code();
    }
    return ErrorCode::Ok;
}

} // namespace

// A call that reads or writes replicated rows runs only between
// transactions on the replica's connection, as on the master. Before,
// converge() hashed the open transaction's uncommitted rows into its bucket
// hashes, and handle_message() failed inside the apply ("cannot start a
// transaction within a transaction"), which put the replica in Error, so the
// same message failed again after the transaction ended.
TEST_CASE("large values: a replica refuses calls inside an open transaction, and resumes") {
    DB m, r;
    m.exec(kSchema);
    r.exec(kSchema);
    Master master(m.db);
    Replica replica(r.db);
    Wire wire;
    converge(master, replica, wire);
    m.exec("INSERT INTO notes VALUES (1, 1)");
    auto msgs = master.flush();
    REQUIRE(msgs.size() == 1);

    r.exec("BEGIN");
    r.exec("INSERT INTO notes VALUES (99, 99)");
    CHECK(code_of([&] { replica.handle_message(wire.pass(msgs[0].msg)); }) ==
          ErrorCode::InvalidState);
    CHECK(code_of([&] { replica.converge(); }) == ErrorCode::InvalidState);
    CHECK(code_of([&] { replica.hello(); }) == ErrorCode::InvalidState);
    r.exec("ROLLBACK");

    CHECK(replica.state() == Replica::State::Live);
    deliver(replica, msgs, wire);
    CHECK(replica.state() == Replica::State::Live);
    CHECK(r.one("SELECT group_concat(id) FROM notes") == "1");
    CHECK(replica.current_seq() == master.current_seq());
}

// A Peer keeps the same rule: start and handle_message refuse, flush
// defers what is recorded until the transaction ends.
TEST_CASE("large values: a peer refuses inside an open transaction and flushes after it") {
    DB a, b;
    a.exec(kSchema);
    b.exec(kSchema);
    PeerConfig ca;
    ca.approve_any_ownership = true;  // the tests own both ends
    ca.owned_tables = {"t"};
    PeerConfig cb;
    cb.approve_any_ownership = true;  // the tests own both ends
    cb.owned_tables = {"notes"};
    Peer pa(a.db, ca);
    Peer pb(b.db, cb);

    a.exec("BEGIN");
    CHECK(code_of([&] { pa.start(); }) == ErrorCode::InvalidState);
    a.exec("COMMIT");

    // Run the handshake to Live.
    auto to_b = pa.start();
    std::vector<PeerOutMessage> to_a;
    for (int i = 0; i < 20 && (!to_a.empty() || !to_b.empty()); ++i) {
        std::vector<PeerOutMessage> next_a, next_b;
        for (auto& m : to_b) {
            auto r = pb.handle_message(m.msg);
            next_a.insert(next_a.end(), r.messages.begin(), r.messages.end());
        }
        for (auto& m : to_a) {
            auto r = pa.handle_message(m.msg);
            next_b.insert(next_b.end(), r.messages.begin(), r.messages.end());
        }
        to_a = std::move(next_a);
        to_b = std::move(next_b);
    }
    REQUIRE(pa.state() == Peer::State::Live);
    REQUIRE(pb.state() == Peer::State::Live);

    a.exec("BEGIN");
    a.exec("INSERT INTO t VALUES (1, x'01')");
    CHECK(pa.flush().empty());
    b.exec("BEGIN");
    b.exec("INSERT INTO notes VALUES (1, 1)");
    auto from_b_inside = pb.flush();
    CHECK(from_b_inside.empty());
    b.exec("COMMIT");
    auto from_b = pb.flush();
    REQUIRE_FALSE(from_b.empty());
    CHECK(code_of([&] { pa.handle_message(from_b.front().msg); }) == ErrorCode::InvalidState);
    a.exec("COMMIT");
    for (auto& m : from_b) pa.handle_message(m.msg);
    CHECK(a.one("SELECT count(*) FROM notes") == "1");
    for (auto& m : pa.flush()) pb.handle_message(m.msg);
    CHECK(b.one("SELECT count(*) FROM t") == "1");
}

// ── Bounds and leftovers ──────────────────────────────────────────────

// What a replica gathers before it applies a changeset in parts is bounded,
// whatever the sender claims: no more than kMaxChangesetParts parts (the
// wire refuses more) and kMaxGatheredChangesetBytes. Past either, nothing is
// applied and the replica converges. Before, a peer could claim 2^32-1
// parts and send 64 MiB messages until the replica ran out of memory.
TEST_CASE("large values: a replica gathers no more parts than the bound") {
    // A well-formed part (an insert into t of key 1): a malformed one is
    // refused before anything gathers it (test_peer_input.cpp).
    ChangesetMsg claim{5, {0x54, 1, 1, 't', 0, SQLITE_INSERT, 0, SQLITE_INTEGER,
                           0, 0, 0, 0, 0, 0, 0, 1}};
    claim.part = 0;
    claim.parts = kMaxChangesetParts + 1;
    CHECK_THROWS_AS(deserialize(serialize(Message{claim})), Error);
    claim.parts = 0xFFFFFFFFu;
    CHECK_THROWS_AS(deserialize(serialize(Message{claim})), Error);

    DB m, r;
    m.exec(kSchema);
    r.exec(kSchema);
    Master master(m.db);
    Logged rlog;
    ReplicaConfig rc;
    rc.on_log = rlog.callback();
    Replica replica(r.db, rc);
    Wire wire;
    converge(master, replica, wire);
    // Straight to the replica, as a transport that skipped deserialize.
    auto hr = replica.handle_message(Message{claim});
    CHECK_FALSE(rlog.errors.empty());
    REQUIRE_FALSE(hr.messages.empty());  // it converges
    pump(master, replica, std::move(hr.messages), wire);
    CHECK(replica.state() == Replica::State::Live);
}

// A converge the replica starts by itself (a gap, ResyncNeeded, a schema
// change) drops the parts it had gathered, as hello() and converge() do: a
// later part of the same changeset is never joined to them. Before, the
// parts gathered before the converge were kept.
TEST_CASE("large values: a converge the replica starts drops the parts it gathered") {
    DB m, r;
    m.exec(kSchema);
    r.exec(kSchema);
    Master master(m.db);
    std::vector<std::string> said;
    ReplicaConfig rc;
    rc.on_log = [&](LogLevel, std::string_view msg) { said.emplace_back(msg); };
    Replica replica(r.db, rc);
    Wire wire;
    converge(master, replica, wire);
    const Seq before = master.current_seq();
    auto split = split_of(big_flush(m, master, 5, 20 * kMiB), before);
    deliver(replica, split.empties, wire);
    replica.handle_message(wire.pass(split.parts[0].msg));
    auto hr = replica.handle_message(Message{ErrorMsg{
        ErrorCode::ResyncNeeded, "rows changed outside change capture", {}, {}}});
    REQUIRE_FALSE(hr.messages.empty());  // a round starts
    said.clear();
    replica.handle_message(wire.pass(split.parts[1].msg));
    CHECK(std::ranges::any_of(said, [](const std::string& s) {
        return s.find("came without the parts before it") != std::string::npos;
    }));
    pump(master, replica, std::move(hr.messages), wire);
    converge(master, replica, wire);
    CHECK(replica.state() == Replica::State::Live);
    CHECK(digest(r, "t") == digest(m, "t"));
}

// A prediction is the replica's own transaction. Begun inside the
// caller's, its savepoint was released by the caller's COMMIT while the
// replica still held it a draft; now it is refused.
TEST_CASE("large values: a prediction is not begun inside the caller's transaction") {
    DB r;
    r.exec(kSchema);
    Replica replica(r.db);
    r.exec("BEGIN");
    CHECK(code_of([&] { replica.begin_prediction(); }) == ErrorCode::InvalidState);
    r.exec("COMMIT");
    REQUIRE_NOTHROW(replica.begin_prediction());
    replica.rollback_prediction();
}

// Peer::reset is refused inside an open transaction, as every other call
// that writes is. (schema_version inside one is allowed, and answers for
// whichever way it ends: "schema change: inside the caller's transaction".)
TEST_CASE("large values: Peer::reset refuses an open transaction") {
    DB p;
    p.exec(kSchema);
    PeerConfig pc;
    pc.approve_any_ownership = true;  // the tests own both ends
    pc.owned_tables = {"t"};
    Peer peer(p.db, pc);
    p.exec("BEGIN");
    CHECK(code_of([&] { peer.reset(); }) == ErrorCode::InvalidState);
    p.exec("COMMIT");
    CHECK_NOTHROW(peer.reset());
}

namespace {

/// Two Peers' messages back and forth until neither has more to say.
void peer_pump(Peer& from, Peer& to, std::vector<PeerOutMessage> msgs) {
    Peer* sender = &from;
    Peer* receiver = &to;
    for (int n = 0; n < 200 && !msgs.empty(); ++n) {
        std::vector<PeerOutMessage> back;
        for (auto& x : msgs) {
            for (auto& y : receiver->handle_message(deserialize_peer(serialize(x.msg))).messages) {
                back.push_back(y);
            }
        }
        msgs = std::move(back);
        std::swap(sender, receiver);
    }
    CHECK(msgs.empty());
}

} // namespace

// A Peer stops on any error in its link, a refused version included, so it
// offers 9, which every Peer since v0.38.0 speaks, and not 10: a Peer of this
// build and one of v0.44.0 still meet (scripts/check-upgrade.py runs the two
// releases). A commit larger than one message reaches the other Peer by
// diff, as at any version that takes no parts.
TEST_CASE("large values: a Peer offers 9 and its large commit reaches the other Peer by diff") {
    DB a, b;
    a.exec(kSchema);
    b.exec(kSchema);
    PeerConfig ac, bc;
    ac.approve_any_ownership = true;  // the tests own both ends
    bc.approve_any_ownership = true;  // the tests own both ends
    ac.owned_tables = {"t"};
    bc.owned_tables = {"notes"};
    Peer client(a.db, ac), server(b.db, bc);
    auto up = client.start();
    REQUIRE_FALSE(up.empty());
    auto* hello = std::get_if<HelloMsg>(&up.front().msg.payload);
    REQUIRE(hello);
    CHECK(hello->protocol_version == kPartialDiffProtocolVersion);
    for (int n = 0; n < 20 && !up.empty(); ++n) {
        std::vector<PeerOutMessage> down;
        for (auto& x : up) for (auto& y : server.handle_message(x.msg).messages) down.push_back(y);
        up.clear();
        for (auto& x : down) for (auto& y : client.handle_message(x.msg).messages) up.push_back(y);
    }
    REQUIRE(client.state() == Peer::State::Live);
    a.exec("BEGIN");
    for (int i = 1; i <= 4; ++i) {
        a.exec("INSERT INTO t VALUES (" + std::to_string(i) + ", " + random_blob(20 * kMiB) + ")");
    }
    a.exec("COMMIT");
    auto msgs = client.flush();
    REQUIRE_FALSE(msgs.empty());
    for (auto& out : msgs) {
        if (auto* cs = std::get_if<ChangesetMsg>(&out.msg.payload)) CHECK(cs->parts <= 1);
        CHECK(serialize(out.msg).size() <= kMaxMessageSize + 5);
    }
    peer_pump(client, server, std::move(msgs));
    CHECK(client.state() == Peer::State::Live);
    CHECK(server.state() == Peer::State::Live);
    CHECK(digest(b, "t") == digest(a, "t"));
}

// ── One encoding for every replica; versions decided per session ───────

namespace {

/// Hand `msgs` to the replica and gather what it says back.
std::vector<OutMessage> take(Replica& replica, const std::vector<OutMessage>& msgs, Wire& wire) {
    std::vector<OutMessage> back;
    for (auto& out : msgs) {
        auto hr = replica.handle_message(wire.pass(out.msg));
        back.insert(back.end(), hr.messages.begin(), hr.messages.end());
    }
    return back;
}

/// Deliver the parts of one commit to a replica that takes them, and check
/// that no reader sees any of it before the last.
void apply_parts_as_one(Replica& replica, DB& r, const std::vector<OutMessage>& msgs,
                        Wire& wire) {
    const auto rows_before = r.one("SELECT count(*) FROM t");
    auto split = split_of(msgs, replica.current_seq());
    for (auto& out : split.empties) {
        replica.handle_message(wire.pass(out.msg));
        CHECK(r.one("SELECT count(*) FROM t") == rows_before);
    }
    for (std::size_t i = 0; i < split.parts.size(); ++i) {
        replica.handle_message(wire.pass(split.parts[i].msg));
        if (i + 1 < split.parts.size()) {
            CHECK(r.one("SELECT count(*) FROM t") == rows_before);
            CHECK(replica.current_seq() == split.last - 1);
        }
    }
    CHECK(replica.current_seq() == split.last);
}

} // namespace

// A replica at 9 and one at 10 on one master. The commit goes once, as
// parts: the replica at 10 applies it as one transaction, and the one at 9
// is left out of the parts (share_for_version) and converges for it. When
// the older session has gone, the newer one still gets parts. Before, the
// first hello at 9 made the master send every large commit, to every
// replica, for the rest of its life, as consecutive sequence numbers that
// each replica applied one by one.
TEST_CASE("large values: in a mixed fleet the replica at 10 applies a large commit as one") {
    DB m, r10, r9;
    m.exec(kSchema);
    r10.exec(kSchema);
    r9.exec(kSchema);
    Master master(m.db);
    Wire wire;
    Replica newer(r10.db);
    pump(master, newer, {newer.hello()}, wire);
    REQUIRE(newer.state() == Replica::State::Live);
    {
        ReplicaConfig rc;
        rc.protocol_version = kPartialDiffProtocolVersion;
        Replica older(r9.db, rc);
        auto hello = older.hello();
        const auto v9 = session_version(hello.msg, 0);
        REQUIRE(v9 == kPartialDiffProtocolVersion);
        pump(master, older, {hello}, wire);
        REQUIRE(older.state() == Replica::State::Live);

        auto msgs = big_flush(m, master, 5, 20 * kMiB);
        apply_parts_as_one(newer, r10, msgs, wire);
        CHECK(newer.state() == Replica::State::Live);
        CHECK(digest(r10, "t") == digest(m, "t"));

        auto share = share_for_version(msgs, v9);
        for (auto& out : share) {
            if (auto* cs = std::get_if<ChangesetMsg>(&out.msg)) CHECK(cs->parts <= 1);
        }
        auto back = take(older, share, wire);
        REQUIRE_FALSE(back.empty());  // it converges
        pump(master, older, std::move(back), wire);
        CHECK(older.state() == Replica::State::Live);
        CHECK(older.current_seq() == master.current_seq());
        CHECK(digest(r9, "t") == digest(m, "t"));
        CHECK(r9.one("SELECT count(*) FROM notes") == "1");
    }
    // The older session has gone.
    m.exec("DELETE FROM t");
    m.exec("DELETE FROM notes");
    deliver(newer, master.flush(), wire);
    auto msgs = big_flush(m, master, 5, 20 * kMiB);
    apply_parts_as_one(newer, r10, msgs, wire);
    CHECK(newer.state() == Replica::State::Live);
    CHECK(digest(r10, "t") == digest(m, "t"));
}

// Children ahead of their parents in a commit larger than one message, on
// a replica that checks foreign keys. A replica at 9 and a Peer (which runs
// at 9) take no parts: they get the commit by diff, applied with its
// foreign keys checked once. Before, it went to them as consecutive
// sequence numbers, the children's first: that changeset was refused (a
// foreign key constraint failed), and the replica stopped in Error.
TEST_CASE("large values: a foreign key across the split reaches a replica at 9 and a Peer") {
    const char* schema =
        "CREATE TABLE child (id INTEGER PRIMARY KEY, p INTEGER REFERENCES parent(id), v BLOB);"
        "CREATE TABLE parent (id INTEGER PRIMARY KEY, v BLOB);"
        "CREATE TABLE notes (id INTEGER PRIMARY KEY, v INTEGER);";
    auto commit = [](DB& db) {
        db.exec("BEGIN");
        for (int i = 1; i <= 4; ++i) {
            db.exec("INSERT INTO child VALUES (" + std::to_string(i) + ", " + std::to_string(i) +
                    ", " + random_blob(20 * kMiB) + ")");
        }
        for (int i = 1; i <= 4; ++i) {
            db.exec("INSERT INTO parent VALUES (" + std::to_string(i) + ", " +
                    random_blob(20 * kMiB) + ")");
        }
        db.exec("COMMIT");
    };
    auto holds_all = [](DB& db) {
        CHECK(db.one("SELECT count(*) FROM child") == "4");
        CHECK(db.one("SELECT count(*) FROM parent") == "4");
        CHECK(db.one("SELECT count(*) FROM pragma_foreign_key_check") == "0");
    };

    SUBCASE("a replica at 9") {
        DB m, r;
        m.exec(schema);
        r.exec(schema);
        r.exec("PRAGMA foreign_keys = ON");
        Master master(m.db);
        ReplicaConfig rc;
        rc.protocol_version = kPartialDiffProtocolVersion;
        Replica replica(r.db, rc);
        Wire wire;
        auto hello = replica.hello();
        const auto v = session_version(hello.msg, 0);
        pump(master, replica, {hello}, wire);
        REQUIRE(replica.state() == Replica::State::Live);
        commit(m);
        auto back = take(replica, share_for_version(master.flush(), v), wire);
        pump(master, replica, std::move(back), wire);
        CHECK(replica.state() == Replica::State::Live);
        CHECK(replica.current_seq() == master.current_seq());
        holds_all(r);
    }
    SUBCASE("a Peer") {
        DB a, b;
        a.exec(schema);
        b.exec(schema);
        b.exec("PRAGMA foreign_keys = ON");
        PeerConfig ac, bc;
        ac.approve_any_ownership = true;  // the tests own both ends
        bc.approve_any_ownership = true;  // the tests own both ends
        ac.owned_tables = {"child", "parent"};
        bc.owned_tables = {"notes"};
        Peer client(a.db, ac), server(b.db, bc);
        peer_pump(client, server, client.start());
        REQUIRE(client.state() == Peer::State::Live);
        REQUIRE(server.state() == Peer::State::Live);
        commit(a);
        peer_pump(client, server, client.flush());
        CHECK(client.state() == Peer::State::Live);
        CHECK(server.state() == Peer::State::Live);
        holds_all(b);
    }
}

// A commit larger than a replica gathers (kMaxGatheredChangesetBytes) goes
// by diff to every replica, whatever versions the master has served.
// Before, once a replica at 9 had said hello, the commit went as
// consecutive sequence numbers, past the bound, and never by diff.
TEST_CASE("large values: a commit larger than a replica gathers goes by diff at every version") {
    DB m, r;
    m.exec(kSchema);
    r.exec(kSchema);
    Logged log;
    MasterConfig mc;
    mc.on_log = [&](LogLevel level, std::string_view msg) {
        if (level == LogLevel::Warn) log.errors.emplace_back(msg);
    };
    Master master(m.db, mc);
    Replica replica(r.db);
    Wire wire;
    pump(master, replica, {replica.hello()}, wire);
    REQUIRE(replica.state() == Replica::State::Live);
    // A replica at 9 says hello.
    auto answer = master.handle_message(
        HelloMsg{kPartialDiffProtocolVersion, master.schema_version(), {}, -1});
    REQUIRE(std::holds_alternative<HelloMsg>(answer.at(0).msg));

    // 18 rows of 60 MiB: one a part, past the bound in bytes.
    constexpr std::size_t kRow = 60 * kMiB;
    constexpr int kRows = static_cast<int>(kMaxGatheredChangesetBytes / kRow) + 1;
    const Seq before = master.current_seq();
    m.exec("BEGIN");
    for (int i = 1; i <= kRows; ++i) {
        m.exec("INSERT INTO t VALUES (" + std::to_string(i) + ", zeroblob(" +
               std::to_string(kRow) + "))");
    }
    m.exec("COMMIT");
    auto msgs = master.flush();
    for (auto& out : msgs) CHECK_FALSE(std::holds_alternative<ChangesetMsg>(out.msg));
    CHECK(master.current_seq() > before);
    bool asked = false;
    for (auto& out : msgs) {
        if (auto* e = std::get_if<ErrorMsg>(&out.msg)) asked = e->code == ErrorCode::ResyncNeeded;
    }
    CHECK(asked);
    CHECK_FALSE(log.errors.empty());
    // The replica at 10 converges for it.
    pump(master, replica, take(replica, msgs, wire), wire);
    CHECK(replica.state() == Replica::State::Live);
    CHECK(replica.current_seq() == master.current_seq());
    CHECK(r.one("SELECT count(*) FROM t") == std::to_string(kRows));
}

// Two Masters on one connection, each publishing its own table. Once one is
// destroyed, its size checks refuse nothing: the table it published takes
// rows of any size, while the other Master's table still refuses them.
// Before, its triggers called the function the live Master kept, and went on
// refusing rows in a table no Master publishes.
TEST_CASE("large values: the size checks of a Master that is gone refuse nothing") {
    DB db;
    db.exec("CREATE TABLE a (id INTEGER PRIMARY KEY, v BLOB);"
            "CREATE TABLE b (id INTEGER PRIMARY KEY, v BLOB)");
    const auto big = "zeroblob(" + std::to_string(kMaxMessageSize + 1024) + ")";
    MasterConfig bc;
    bc.table_filter = std::set<std::string>{"b"};
    bc.seq_key = "b";
    Master keeps(db.db, bc);
    {
        MasterConfig ac;
        ac.table_filter = std::set<std::string>{"a"};
        ac.seq_key = "a";
        Master goes(db.db, ac);
        CHECK(db.try_exec("INSERT INTO a VALUES (1, " + big + ")") == SQLITE_TOOBIG);
    }
    CHECK(db.try_exec("INSERT INTO a VALUES (1, " + big + ")") == SQLITE_OK);
    CHECK(db.try_exec("INSERT INTO b VALUES (1, " + big + ")") == SQLITE_TOOBIG);
    CHECK(db.one("SELECT count(*) FROM b") == "0");
}

// A Master is made only between transactions, as its calls are. Before, one
// made inside the caller's transaction put its size checks in it: a rollback
// took them, the Master went on believing them there, and a row no message
// carries was written and then withheld for ever.
TEST_CASE("large values: a Master is not made inside an open transaction") {
    DB m;
    m.exec(kSchema);
    std::optional<Master> master;
    m.exec("BEGIN");
    CHECK(code_of([&] { master.emplace(m.db); }) == ErrorCode::InvalidState);
    m.exec("ROLLBACK");
    if (!master) master.emplace(m.db);
    CHECK(m.try_exec("INSERT INTO t VALUES (1, zeroblob(" +
                     std::to_string(kMaxMessageSize + 1024) + "))") == SQLITE_TOOBIG);
    CHECK(m.one("SELECT count(*) FROM t") == "0");
}

// A count of withheld rows that cannot be read is an error, never zero:
// zero says the replica holds everything. Before, any failure, a locked
// database included, read as zero.
TEST_CASE("large values: rows_withheld reports a failure to read it") {
    TempFile file("withheld");
    DB r(file.path), other(file.path);
    r.exec(kSchema);
    Replica replica(r.db);
    other.exec("BEGIN EXCLUSIVE");
    CHECK_THROWS_AS((void)replica.rows_withheld(), Error);
    other.exec("ROLLBACK");
    CHECK(replica.rows_withheld() == 0);
}
