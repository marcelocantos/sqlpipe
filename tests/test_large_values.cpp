// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0
//
// Design principles: docs/principles.md. Large values and the faults the
// blobbench spike found (docs/design/large-values.md):
//
// - No single row can stop replication: a row too large for one message
//   is refused when it is written, and no message the core makes is larger
//   than kMaxMessageSize.
// - MasterConfig::diff_chunk_bytes bounds a diff round, however large the
//   rows (one row per round at least).
// - A write on another thread while Master::flush runs is never lost.
#include <doctest.h>
#include <sqlpipe.h>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <sqlite3.h>
#include <string>
#include <thread>
#include <vector>

using namespace sqlpipe;

namespace {

struct DB {
    sqlite3* db = nullptr;
    DB() { sqlite3_open(":memory:", &db); }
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
    // Uneven sizes, so a batch sized from the average overshoots.
    m.exec("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<400) "
           "INSERT INTO t SELECT i, randomblob(CASE WHEN i % 7 = 0 THEN 20000 ELSE 500 END) FROM n");
    auto t = converge_from_empty(m, r, kBudget);
    CHECK(t.largest_patchset <= kBudget);
    CHECK(t.diffs >= 4);
}

// ── Fault 1: no single row can stop replication ──────────────────────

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

} // namespace

// The write that could not be sent is refused where the application makes
// it, and everything after it flows. Before, a 64 MiB value was accepted,
// every flush after it failed ("message exceeds maximum size") and the
// replica reconnected for ever.
TEST_CASE("large values: a row larger than kMaxRowBytes is refused at the write") {
    DB m, r;
    m.exec(kSchema);
    r.exec(kSchema);
    Master master(m.db);
    Replica replica(r.db);
    Wire wire;
    pump(master, replica, replica.converge(), wire);

    CHECK(m.try_exec("INSERT INTO t VALUES (1, " + random_blob(kMaxRowBytes + 1) + ")") ==
          SQLITE_TOOBIG);
    CHECK(std::string(sqlite3_errmsg(m.db)).find("too big") != std::string::npos);
    // Two columns that together pass the limit: the row is what counts.
    CHECK(m.try_exec("INSERT INTO t VALUES (2, " + random_blob(kMaxRowBytes / 2) + " || " +
                     random_blob(kMaxRowBytes / 2 + 16) + ")") == SQLITE_TOOBIG);
    m.exec("INSERT INTO notes VALUES (1, 1)");
    deliver(replica, master.flush(), wire);
    CHECK(r.one("SELECT count(*) FROM notes") == "1");
    CHECK(r.one("SELECT count(*) FROM t") == "0");
}

// The largest row the master accepts travels, and so does an update that
// replaces all of it (its changeset carries the old value and the new).
TEST_CASE("large values: a row of kMaxRowBytes, and an update replacing it, each travel") {
    DB m, r;
    m.exec(kSchema);
    r.exec(kSchema);
    Master master(m.db);
    Replica replica(r.db);
    Wire wire;
    pump(master, replica, replica.converge(), wire);
    // The record holds the rowid and a header besides the value.
    const std::size_t value = kMaxRowBytes - 64;
    m.exec("INSERT INTO t VALUES (1, " + random_blob(value) + ")");
    deliver(replica, master.flush(), wire);
    m.exec("UPDATE t SET v = " + random_blob(value) + " WHERE id = 1");
    deliver(replica, master.flush(), wire);
    CHECK(wire.largest <= kMaxMessageSize);
    CHECK(replica.state() == Replica::State::Live);
    CHECK(r.one("SELECT length(v) || hex(substr(v, 1, 32)) || hex(substr(v, -32)) FROM t") == m.one("SELECT length(v) || hex(substr(v, 1, 32)) || hex(substr(v, -32)) FROM t"));
}

// A flush of more rows than one message carries goes as several
// changesets. Before, it was one message larger than kMaxMessageSize,
// which no receiver accepts.
TEST_CASE("large values: a flush larger than one message goes as several") {
    DB m, r;
    m.exec(kSchema);
    r.exec(kSchema);
    Master master(m.db);
    Replica replica(r.db);
    Wire wire;
    pump(master, replica, replica.converge(), wire);
    m.exec("BEGIN");
    for (int i = 1; i <= 5; ++i) {
        m.exec("INSERT INTO t VALUES (" + std::to_string(i) + ", " + random_blob(20u << 20) + ")");
    }
    m.exec("INSERT INTO notes VALUES (1, 1)");
    m.exec("COMMIT");
    auto msgs = master.flush();
    CHECK(msgs.size() >= 2);
    for (auto& out : msgs) CHECK(serialize(out.msg).size() <= kMaxMessageSize);
    deliver(replica, msgs, wire);
    CHECK(replica.state() == Replica::State::Live);
    CHECK(replica.current_seq() == master.current_seq());
    CHECK(digest(r, "t") == digest(m, "t"));
    CHECK(r.one("SELECT count(*) FROM notes") == "1");
}

// A row too large for any message that got in anyway (here the
// application raised the connection's limit again) is logged and left
// out; nothing else stops. The replicas converge and hold every other row.
TEST_CASE("large values: a row no message carries is reported and the rest flows") {
    DB m, r;
    m.exec(kSchema);
    r.exec(kSchema);
    Logged log;
    MasterConfig mc;
    mc.on_log = log.callback();
    Master master(m.db, mc);
    Replica replica(r.db);
    Wire wire;
    pump(master, replica, replica.converge(), wire);

    sqlite3_limit(m.db, SQLITE_LIMIT_LENGTH, 1'000'000'000);
    m.exec("BEGIN");
    m.exec("INSERT INTO t VALUES (1, " + random_blob(kMaxMessageSize + 1024) + ")");
    m.exec("INSERT INTO t VALUES (2, x'00')");
    m.exec("INSERT INTO notes VALUES (1, 1)");
    m.exec("COMMIT");
    std::vector<OutMessage> msgs;
    REQUIRE_NOTHROW(msgs = master.flush());
    CHECK_FALSE(log.errors.empty());
    // The replica is told to converge, and does, with every row but one.
    std::vector<OutMessage> to_master;
    for (auto& out : msgs) {
        CHECK(serialize(out.msg).size() <= kMaxMessageSize);
        auto hr = replica.handle_message(wire.pass(out.msg));
        to_master.insert(to_master.end(), hr.messages.begin(), hr.messages.end());
    }
    if (to_master.empty()) to_master = replica.converge();
    pump(master, replica, std::move(to_master), wire);
    CHECK(replica.state() == Replica::State::Live);
    CHECK(r.one("SELECT group_concat(id) FROM t") == "2");
    CHECK(r.one("SELECT count(*) FROM notes") == "1");

    // Later writes flow as ever.
    m.exec("INSERT INTO notes VALUES (2, 1)");
    deliver(replica, master.flush(), wire);
    CHECK(r.one("SELECT count(*) FROM notes") == "2");
}
