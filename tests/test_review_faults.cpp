// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0
//
// Faults the Astra review of the replica-faults work found (2026-12-14),
// each from the reviewer's own probe, with its class and the rule that
// closes it. Principles: docs/principles.md.
#include <doctest.h>
#include <sqlpipe.h>

#include <cstring>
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
    std::string text(const std::string& sql) {
        auto r = query(db, sql);
        if (r.rows.empty()) return {};
        if (auto* s = std::get_if<std::string>(&r.rows[0][0])) return *s;
        return {};
    }
};

Message wire(const Message& m) { return deserialize(serialize(m)); }

// Hand messages across the wire format until both sides are quiet. Returns
// what the replica threw, if it did. `Upstream` is a Master or MasterView.
template <class Upstream>
std::string pump(Upstream& master, Replica& replica, std::vector<OutMessage> to_master) {
    for (int guard = 0; guard < 64 && !to_master.empty(); ++guard) {
        std::vector<OutMessage> to_replica;
        for (auto& out : to_master) {
            auto replies = master.handle_message(wire(out.msg));
            to_replica.insert(to_replica.end(), replies.begin(), replies.end());
        }
        to_master.clear();
        for (auto& out : to_replica) {
            try {
                auto hr = replica.handle_message(wire(out.msg));
                to_master.insert(to_master.end(), hr.messages.begin(), hr.messages.end());
            } catch (const Error& e) {
                return e.what();
            }
        }
    }
    REQUIRE(to_master.empty());
    return {};
}

struct Logs {
    std::vector<std::pair<LogLevel, std::string>> lines;
    LogCallback callback() {
        return [this](LogLevel level, std::string_view text) {
            lines.emplace_back(level, std::string(text));
        };
    }
    int count(LogLevel at_least, const std::string& part) const {
        int n = 0;
        for (const auto& [level, text] : lines) {
            if (level >= at_least && text.find(part) != std::string::npos) ++n;
        }
        return n;
    }
};

const char* kRows = "SELECT coalesce(group_concat(id, ','), 'empty') FROM (SELECT id FROM t ORDER BY id)";

} // namespace

// Class: a step whose state is installed only after it sends. The effects
// of a step commit as they run; if building a message then throws, the
// state must still say what the database now holds. Rule: the executor
// installs the step's state before any command (formal/Sync.tla,
// InstallsBeforeSending; mutant dispatch-sends-before-installing).
//
// Probe 3763: a diff the replica's tables refuse clears them, and the
// bucket hashes for the next round throw. The replica held its old
// sequence over empty tables, and the master answered it from its queue:
// Live with only the newest row.
TEST_CASE("review faults: a send that throws after the tables were cleared leaves the replica dirty") {
    DB mdb, rdb;
    const char* schema = "CREATE TABLE t (id INTEGER PRIMARY KEY, k TEXT UNIQUE, pad BLOB)";
    mdb.exec(schema);
    rdb.exec(schema);
    const char* fill =
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 200) "
        "INSERT INTO t SELECT i, 'k' || (i + 1), randomblob(4096) FROM n";
    mdb.exec(fill);
    MasterConfig mc;
    mc.diff_chunk_bytes = 64 * 1024;
    Master master(mdb.db, mc);
    Logs logs;
    bool cleared = false, thrown = false;
    ReplicaConfig rc;
    rc.on_log = [&](LogLevel level, std::string_view text) {
        if (text.find("converging from empty") != std::string_view::npos) cleared = true;
        logs.callback()(level, text);
    };
    rc.on_progress = [&](const DiffProgress& p) {
        if (cleared && !thrown && p.phase == DiffPhase::ComputingBuckets) {
            thrown = true;
            throw Error(ErrorCode::InvalidState, "progress callback threw");
        }
    };
    Replica replica(rdb.db, rc);
    CHECK(pump(master, replica, replica.converge()).empty());
    REQUIRE(replica.state() == Replica::State::Live);

    // The replica's own rows drift: every key moves one row down. The diff
    // that puts them back comes in chunks, and the first chunk collides
    // with a key the next chunk has not yet moved.
    rdb.exec("UPDATE t SET k = 'x' || id; UPDATE t SET k = 'k' || id");
    CHECK(pump(master, replica, replica.converge()) == "progress callback threw");
    CHECK(cleared);
    CHECK(thrown);
    CHECK(rdb.text(kRows) == "empty");

    // The master moves on, and its queue holds the changeset.
    mdb.exec("INSERT INTO t VALUES (1000, 'new', x'00')");
    master.flush();
    auto retry = replica.converge();
    REQUIRE(retry.size() == 1);
    CHECK(std::get<BucketHashesMsg>(retry[0].msg).last_seq == -1);
    CHECK(pump(master, replica, retry).empty());
    CHECK(replica.state() == Replica::State::Live);
    CHECK(rdb.text(kRows) == mdb.text(kRows));
}

// The same class through a changeset gap: the round it starts cannot send
// its hashes. The replica stayed Live with the changeset held past the gap.
TEST_CASE("review faults: a gap whose round cannot send leaves the replica converging") {
    DB mdb, rdb;
    mdb.exec("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)");
    rdb.exec("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)");
    Master master(mdb.db);
    bool fail = false;
    ReplicaConfig rc;
    rc.on_progress = [&](const DiffProgress& p) {
        if (fail && p.phase == DiffPhase::ComputingBuckets) {
            fail = false;
            throw Error(ErrorCode::InvalidState, "progress callback threw");
        }
    };
    Replica replica(rdb.db, rc);
    CHECK(pump(master, replica, replica.converge()).empty());
    mdb.exec("INSERT INTO t VALUES (1, 'lost')");
    master.flush();  // never delivered
    mdb.exec("INSERT INTO t VALUES (2, 'next')");
    auto next = master.flush();
    fail = true;
    CHECK_THROWS_WITH(replica.handle_message(wire(next.at(0).msg)), "progress callback threw");
    CHECK(replica.state() == Replica::State::DiffBuckets);
    CHECK(pump(master, replica, replica.converge()).empty());
    CHECK(replica.state() == Replica::State::Live);
    CHECK(rdb.text(kRows) == "1,2");
}

// Class: a changeset kept in part. A held changeset was kept as its blob
// alone, and a scoped one lost its deletes and its patchset flag on
// release. Rule: the replica holds the whole message.
//
// Class: a gap that waits for news. A replica that went Live with a
// changeset held past a gap waited for the next live changeset to report
// it; from a quiet master none came. Rule: the held changeset starts a
// round when it is released (machines/replica.yaml, held_gap; mutant
// held-gap-waits; LiveHoldsNothing).
//
// Probe 3757: a scoped replica mid-diff receives a delete, with and
// without a changeset lost before it.
TEST_CASE("review faults: a scoped delete held during a diff is applied, gap or not") {
    for (bool gap : {false, true}) {
        CAPTURE(gap);
        DB mdb, rdb;
        const char* ddl = "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT); INSERT INTO t VALUES (1, 'one')";
        mdb.exec(ddl);
        rdb.exec(ddl);
        Master master(mdb.db);
        MasterView view(master);
        Replica replica(rdb.db);
        Scope scope;
        scope.whole("t");
        replica.set_scope(scope);
        CHECK(pump(view, replica, replica.converge()).empty());

        auto flush = [&](const char* sql) {
            mdb.exec(sql);
            return view.filter(master.flush());
        };
        flush("INSERT INTO t VALUES (2, 'two')");  // never delivered
        auto skip = flush("INSERT INTO t VALUES (3, 'three')");
        auto reopen = replica.handle_message(wire(skip.at(0).msg)).messages;
        auto need = view.handle_message(wire(reopen.at(0).msg));
        auto hashes = replica.handle_message(wire(need.at(0).msg)).messages;
        auto diff = view.handle_message(wire(hashes.at(0).msg));
        if (gap) flush("INSERT INTO t VALUES (4, 'four')");  // never delivered
        auto gone = flush("DELETE FROM t WHERE id = 1");
        REQUIRE(std::get<ChangesetMsg>(gone.at(0).msg).scoped);
        CHECK(replica.handle_message(wire(gone.at(0).msg)).messages.empty());
        auto after = replica.handle_message(wire(diff.at(0).msg)).messages;
        CHECK(pump(view, replica, after).empty());
        CHECK(replica.state() == Replica::State::Live);
        CHECK(replica.current_seq() == master.current_seq());
        CHECK(rdb.text(kRows) == mdb.text(kRows));
    }
}

// Two changesets held past a gap when the replica goes Live: the first
// starts the round, and the round's answer brings both back. Neither is
// kept through it (tests/test_confirming_review.cpp has why).
TEST_CASE("review faults: changesets held past a gap start one round") {
    DB mdb, rdb;
    mdb.exec("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)");
    rdb.exec("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)");
    mdb.exec("INSERT INTO t VALUES (1, 'one')");
    Master master(mdb.db);
    Replica replica(rdb.db);
    auto hashes = replica.converge();
    auto need = master.handle_message(wire(hashes.at(0).msg));
    auto rows = replica.handle_message(wire(need.at(0).msg)).messages;
    auto diff = master.handle_message(wire(rows.at(0).msg));
    mdb.exec("INSERT INTO t VALUES (2, 'lost')");
    master.flush();  // never delivered
    std::vector<OutMessage> later;
    for (const char* sql : {"INSERT INTO t VALUES (3, 'three')", "INSERT INTO t VALUES (4, 'four')"}) {
        mdb.exec(sql);
        for (auto& out : master.flush()) {
            CHECK(replica.handle_message(wire(out.msg)).messages.empty());
        }
    }
    std::vector<OutMessage> after;
    for (auto& out : diff) {
        auto hr = replica.handle_message(wire(out.msg));
        after.insert(after.end(), hr.messages.begin(), hr.messages.end());
    }
    CHECK(replica.state() == Replica::State::DiffBuckets);
    CHECK(pump(master, replica, after).empty());
    CHECK(replica.state() == Replica::State::Live);
    CHECK(replica.current_seq() == master.current_seq());
    CHECK(rdb.text(kRows) == "1,2,3,4");
}

// Class: destructive recovery on a failure that says nothing about the
// rows. Any failed diff emptied the replicated tables; a commit hook's
// veto, an interrupt or an I/O error is not the rows' fault. Rule: only
// rows the replica's tables refuse clear them (the `rejected` outcome;
// ClearsOnlyForARejectedRow; mutant clears-for-any-failure), and a clear
// that would leave a local table's foreign key without its row does not
// happen.
//
// Probe 3757, second part: a commit hook vetoes the diff once.
TEST_CASE("review faults: a diff that fails for a reason not in its rows keeps the rows") {
    DB mdb, rdb;
    const char* schema =
        "PRAGMA foreign_keys = ON;"
        "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT); INSERT INTO t VALUES (1, 'old');"
        "CREATE TABLE u (id INTEGER PRIMARY KEY); INSERT INTO u VALUES (5)";
    mdb.exec(schema);
    rdb.exec(schema);
    rdb.exec("CREATE TABLE local (id INTEGER PRIMARY KEY REFERENCES u(id)); INSERT INTO local VALUES (5)");
    mdb.exec("UPDATE t SET v = 'new'");
    Master master(mdb.db);
    Logs logs;
    ReplicaConfig rc;
    rc.table_filter = std::set<std::string>{"t", "u"};
    rc.on_log = logs.callback();
    Replica replica(rdb.db, rc);

    int commits = 0;
    sqlite3_commit_hook(rdb.db, [](void* p) -> int { return ++*static_cast<int*>(p) == 1; }, &commits);
    auto err = pump(master, replica, replica.converge());
    sqlite3_commit_hook(rdb.db, nullptr, nullptr);
    CHECK(err.find("constraint failed") != std::string::npos);
    CHECK(replica.state() == Replica::State::Error);
    CHECK(logs.count(LogLevel::Warn, "converging from empty") == 0);
    CHECK(rdb.text("SELECT v FROM t") == "old");
    CHECK(rdb.text("SELECT CAST(count(*) AS TEXT) FROM u") == "1");
    CHECK(rdb.text("SELECT CAST(count(*) AS TEXT) FROM local") == "1");

    // The application converges again and the diff applies.
    CHECK(pump(master, replica, replica.converge()).empty());
    CHECK(replica.state() == Replica::State::Live);
    CHECK(rdb.text("SELECT v FROM t") == "new");
}

TEST_CASE("review faults: rows refused do not clear tables a local foreign key needs") {
    DB mdb, rdb;
    mdb.exec("PRAGMA foreign_keys = ON; CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)");
    rdb.exec("PRAGMA foreign_keys = ON; CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT CHECK (v != 'bad'))");
    mdb.exec("INSERT INTO t VALUES (1, 'good'), (5, 'bad')");
    rdb.exec("INSERT INTO t VALUES (1, 'old')");
    rdb.exec("CREATE TABLE local (id INTEGER PRIMARY KEY, t_id INTEGER REFERENCES t(id)); INSERT INTO local VALUES (1, 1)");
    Master master(mdb.db);
    Logs logs;
    ReplicaConfig rc;
    rc.table_filter = std::set<std::string>{"t"};
    rc.on_log = logs.callback();
    Replica replica(rdb.db, rc);

    auto err = pump(master, replica, replica.converge());
    CHECK(err.find("CHECK constraint failed") != std::string::npos);
    CHECK(replica.state() == Replica::State::Error);
    CHECK(logs.count(LogLevel::Warn, "converging from empty") == 0);
    CHECK(logs.count(LogLevel::Error, "without their parent in 't'") == 1);
    CHECK(rdb.text("SELECT v FROM t") == "old");
    CHECK(rdb.text("SELECT CAST(count(*) AS TEXT) FROM local") == "1");
}

// Class: a failed step taken for the end of the rows. A bucket seek that
// SQLite interrupted read as a table that ends there, and the master
// answered as if the rows past it did not exist. Rule: every read of rows
// steps through detail::step_row, which throws on anything but a row or
// the end; scripts/check-code.py keeps it so.
//
// Probe 3760, first part.
TEST_CASE("review faults: an interrupted bucket scan is an error, not a short table") {
    DB mdb, rdb;
    mdb.exec("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)");
    rdb.exec("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)");
    mdb.exec("INSERT INTO t VALUES (1, 'abc'), (5000, 'def')");
    Master master(mdb.db);
    Replica replica(rdb.db);
    struct Trace { sqlite3* db; int seeks = 0; } trace{mdb.db};
    sqlite3_trace_v2(mdb.db, SQLITE_TRACE_STMT, [](unsigned, void* p, void*, void* sql) -> int {
        auto& t = *static_cast<Trace*>(p);
        auto* text = static_cast<const char*>(sql);
        if (std::strstr(text, "SELECT MIN(rowid)") && std::strstr(text, "WHERE rowid >") &&
            ++t.seeks == 1) {
            sqlite3_interrupt(t.db);
        }
        return 0;
    }, &trace);
    CHECK_THROWS_WITH(pump(master, replica, replica.converge()), doctest::Contains("interrupted"));
    sqlite3_trace_v2(mdb.db, 0, nullptr, nullptr);
    CHECK(trace.seeks == 1);
    CHECK(replica.state() != Replica::State::Live);

    CHECK(pump(master, replica, replica.converge()).empty());
    CHECK(replica.state() == Replica::State::Live);
    CHECK(rdb.text(kRows) == "1,5000");
}

// Class: a name that hides the rowid. A column named rowid makes `SELECT
// rowid` read the column, and every hash, delete and seek by rowid read
// the wrong thing. Rule: such a table is refused, unless the column is the
// INTEGER PRIMARY KEY, which is then the rowid.
//
// Probe 3760, second part.
TEST_CASE("review faults: a column named rowid that is not the key is refused") {
    DB db;
    db.exec("CREATE TABLE t (id INTEGER PRIMARY KEY, RowId TEXT)");
    CHECK_THROWS_WITH_AS(Master(db.db),
                         doctest::Contains("has a column named rowid"), Error);
    CHECK_THROWS_AS(Replica(db.db), Error);

    DB ok;
    ok.exec("CREATE TABLE t (rowid INTEGER PRIMARY KEY, v TEXT)");
    CHECK_NOTHROW(Master(ok.db));
}
