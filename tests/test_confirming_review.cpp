// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0
//
// Faults the Gemini confirming review of the replica-faults work found
// (2026-12-14), each from the reviewer's own reproduction at 8493b55, with
// its class and the rule that closes it. Principles: docs/principles.md.
#include <doctest.h>
#include <sqlpipe.h>

#include <nlohmann/json.hpp>
#include <set>
#include <sqlite3.h>
#include <string>
#include <vector>

using namespace sqlpipe;

// Seams the library keeps for its tests.
namespace sqlpipe::detail {
extern bool world_probes;
std::string probe_replica(sqlite3* db);
std::string get_adoptable_schema_sql(sqlite3* db, const std::set<std::string>* filter);
}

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

// What one recovery cost.
struct Cost {
    int rounds = 0;      // bucket hashes the replica sent: one for each round
    int changesets = 0;  // changesets the master sent in answer
    std::string error;   // what the replica threw, if it did
};

// A link that delivers in order, as a WebSocket does: everything the
// master answers reaches the replica in the order it was sent, and what
// the replica says in return goes back after it. Stops after `max_rounds`.
Cost pump(Master& master, Replica& replica, std::vector<OutMessage> to_master,
          int max_rounds = 8) {
    Cost cost;
    while (!to_master.empty()) {
        std::vector<OutMessage> to_replica;
        for (auto& out : to_master) {
            if (std::holds_alternative<BucketHashesMsg>(out.msg) &&
                ++cost.rounds > max_rounds) {
                return cost;
            }
            auto replies = master.handle_message(wire(out.msg));
            to_replica.insert(to_replica.end(), replies.begin(), replies.end());
        }
        to_master.clear();
        for (auto& out : to_replica) {
            if (std::holds_alternative<ChangesetMsg>(out.msg)) ++cost.changesets;
            try {
                auto hr = replica.handle_message(wire(out.msg));
                to_master.insert(to_master.end(), hr.messages.begin(), hr.messages.end());
            } catch (const Error& e) {
                cost.error = e.what();
                return cost;
            }
        }
    }
    return cost;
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

// A master and a replica that agree at sequence 1. The master replays from
// its queue only for a replica that has applied a changeset of this
// session, so every scenario starts from here.
struct Pair {
    DB mdb, rdb;
    Master master;
    Replica replica;
    explicit Pair(MasterConfig mc = {}, ReplicaConfig rc = {})
        : master((mdb.exec("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)"), mdb.db), mc),
          replica((rdb.exec("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)"), rdb.db), rc) {
        REQUIRE(pump(master, replica, replica.converge()).error.empty());
        for (auto& out : write(1)) replica.handle_message(wire(out.msg));
        REQUIRE(replica.state() == Replica::State::Live);
        REQUIRE(replica.current_seq() == 1);
    }
    // One row, one changeset.
    std::vector<OutMessage> write(int id) {
        mdb.exec("INSERT INTO t VALUES (" + std::to_string(id) + ", 'v')");
        return master.flush();
    }
};

} // namespace

// Class: a bounded resource the model did not bound. The replica holds at
// most 64 changesets while it is not Live, and Sync.tla held any number,
// so nothing asked what a full buffer does. Rule: the model has the bound
// (MaxHeld) and the policy (Hold), and a configuration where it bites
// (formal/SyncLiveOrdered.cfg; mutants full-buffer-turns-away-the-gap and
// bounded-buffer-any-order).
//
// Class: recovery that starts over what it already asked for. A changeset
// past a gap was held across the round the gap started. The master answers
// such a round with a diff and then the changesets since, so the diff
// arrived while the gap was still open, what was held read as a new gap,
// and every gap cost two rounds and two replays. Rule: a round answers for
// everything before it, so starting one drops what is held
// (formal/Sync.tla, RoundStartsHoldingNothing; mutant
// round-keeps-what-is-held).
//
// The reviewer's first reproduction: one changeset lost on a link that
// delivers in order, with the default queue.
TEST_CASE("confirming review: one lost changeset costs one round and one replay") {
    Pair p;
    p.write(2);  // never delivered
    auto next = p.write(3);
    auto reopen = p.replica.handle_message(wire(next.at(0).msg)).messages;
    REQUIRE(reopen.size() == 1);
    REQUIRE(std::holds_alternative<BucketHashesMsg>(reopen[0].msg));

    auto cost = pump(p.master, p.replica, reopen);
    CHECK(cost.error.empty());
    CHECK(cost.rounds == 1);      // 8493b55: 2
    CHECK(cost.changesets == 2);  // 8493b55: 4, the same two sent twice
    CHECK(p.replica.state() == Replica::State::Live);
    CHECK(p.replica.current_seq() == p.master.current_seq());
    CHECK(p.rdb.text(kRows) == "1,2,3");
}

// The reviewer's second reproduction: a master whose queue is longer than
// the replica's buffer. The changesets past the gap filled the buffer,
// the one that closed the gap was turned away because the buffer was
// full, and the next round began with the same buffer: no round ever got
// further. A full buffer now sheds its highest changeset, and a round
// starts with the buffer empty.
TEST_CASE("confirming review: a master queue longer than the replica's buffer still converges") {
    MasterConfig mc;
    mc.changeset_queue_size = 100;
    Pair p(mc);
    p.write(2);  // never delivered
    // The master writes on while the replica's round is on its way: its
    // changesets reach the replica before its answer to the round does.
    std::vector<OutMessage> round;
    for (int id = 3; id <= 70; ++id) {
        for (auto& out : p.write(id)) {
            auto hr = p.replica.handle_message(wire(out.msg));
            round.insert(round.end(), hr.messages.begin(), hr.messages.end());
        }
    }
    REQUIRE(round.size() == 1);

    auto cost = pump(p.master, p.replica, round);
    CHECK(cost.error.empty());
    // The first round's diff arrives ahead of the replay, and what was
    // held then is past the gap; the second starts empty and ends Live.
    CHECK(cost.rounds == 2);  // 8493b55: never ends
    CHECK(p.replica.state() == Replica::State::Live);
    CHECK(p.replica.current_seq() == p.master.current_seq());
    CHECK(p.rdb.text("SELECT CAST(count(*) AS TEXT) FROM t") == "70");
}

TEST_CASE("confirming review: a full buffer keeps the lowest changesets and says so once") {
    // A replica made while this is set can be asked what it holds.
    struct Probes {
        Probes() { detail::world_probes = true; }
        ~Probes() { detail::world_probes = false; }
    } probes;
    Logs logs;
    ReplicaConfig rc;
    rc.on_log = logs.callback();
    MasterConfig mc;
    mc.changeset_queue_size = 100;
    Pair p(mc, rc);
    // Not Live: a round is open and unanswered.
    REQUIRE(p.replica.converge().size() == 1);
    for (int id = 70; id >= 2; --id) {
        for (auto& out : p.write(id)) p.replica.handle_message(wire(out.msg));
    }
    auto held = nlohmann::json::parse(detail::probe_replica(p.rdb.db))["held"];
    REQUIRE(held.size() == 64);
    CHECK(held.front().get<Seq>() == 2);
    CHECK(held.back().get<Seq>() == 65);
    CHECK(logs.count(LogLevel::Warn, "shedding the highest") == 1);

    // The next round starts with nothing held.
    REQUIRE(p.replica.converge().size() == 1);
    CHECK(nlohmann::json::parse(detail::probe_replica(p.rdb.db))["held"].empty());
}

// Class: two spellings of one name compared byte for byte. SQLite takes
// Users and USERS for one table, and reports a foreign key's parent as the
// REFERENCES clause spelled it. Rule: a name is compared with
// detail::same_name or looked up in a detail::NameSet, and the catalogue
// reads that return other spellings live in three helpers
// (scripts/check-code.py keeps them there).
//
// The reviewer's reproduction: the guard that keeps a clear from leaving a
// local row without its parent, with the parent named in another case.
TEST_CASE("confirming review: a parent named in another case still stops a clear") {
    DB mdb, rdb;
    mdb.exec("PRAGMA foreign_keys = ON; CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)");
    rdb.exec("PRAGMA foreign_keys = ON; CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT CHECK (v != 'bad'))");
    mdb.exec("INSERT INTO t VALUES (1, 'good'), (5, 'bad')");
    rdb.exec("INSERT INTO t VALUES (1, 'old')");
    rdb.exec("CREATE TABLE local (id INTEGER PRIMARY KEY, t_id INTEGER REFERENCES T(ID)); INSERT INTO local VALUES (1, 1)");
    Master master(mdb.db);
    Logs logs;
    ReplicaConfig rc;
    rc.table_filter = std::set<std::string>{"t"};
    rc.on_log = logs.callback();
    Replica replica(rdb.db, rc);

    auto cost = pump(master, replica, replica.converge());
    CHECK(cost.error.find("CHECK constraint failed") != std::string::npos);
    CHECK(replica.state() == Replica::State::Error);
    CHECK(logs.count(LogLevel::Warn, "converging from empty") == 0);
    CHECK(logs.count(LogLevel::Error, "without their parent in 'T'") == 1);
    CHECK(rdb.text("SELECT v FROM t") == "old");  // 8493b55: emptied
    CHECK(rdb.text("SELECT CAST(count(*) AS TEXT) FROM local") == "1");
}

// The same class, wherever a name comes from outside the catalogue.
TEST_CASE("confirming review: a table filter names a table in any case") {
    DB mdb, rdb;
    mdb.exec("CREATE TABLE Users (id INTEGER PRIMARY KEY, v TEXT); INSERT INTO Users VALUES (1, 'a')");
    rdb.exec("CREATE TABLE Users (id INTEGER PRIMARY KEY, v TEXT)");
    MasterConfig mc;
    mc.table_filter = std::set<std::string>{"users"};
    ReplicaConfig rc;
    rc.table_filter = std::set<std::string>{"USERS"};
    Master master(mdb.db, mc);
    Replica replica(rdb.db, rc);
    CHECK(pump(master, replica, replica.converge()).error.empty());
    CHECK(replica.state() == Replica::State::Live);
    // 8493b55: neither side replicated the table, and said nothing.
    CHECK(rdb.text("SELECT v FROM Users") == "a");

    mdb.exec("INSERT INTO users VALUES (2, 'b')");
    for (auto& out : master.flush()) replica.handle_message(wire(out.msg));
    CHECK(rdb.text("SELECT CAST(count(*) AS TEXT) FROM Users") == "2");
}

TEST_CASE("confirming review: a trigger travels with its table however it spelled the name") {
    DB db;
    db.exec("CREATE TABLE Users (id INTEGER PRIMARY KEY, v TEXT);"
            "CREATE TABLE audit (id INTEGER PRIMARY KEY, v TEXT);"
            "CREATE TRIGGER users_audit AFTER INSERT ON USERS BEGIN INSERT INTO audit(v) VALUES (new.v); END");
    auto sql = detail::get_adoptable_schema_sql(db.db, nullptr);
    CHECK(sql.find("CREATE TRIGGER users_audit") != std::string::npos);  // 8493b55: left out
    std::set<std::string> filter{"users"};
    sql = detail::get_adoptable_schema_sql(db.db, &filter);
    CHECK(sql.find("CREATE TABLE Users") != std::string::npos);
    CHECK(sql.find("CREATE TRIGGER users_audit") != std::string::npos);
    CHECK(sql.find("CREATE TABLE audit") == std::string::npos);
}

TEST_CASE("confirming review: a scope names tables and columns in any case") {
    DB mdb, rdb;
    const char* ddl =
        "CREATE TABLE Rooms (id INTEGER PRIMARY KEY, Owner TEXT);"
        "CREATE TABLE Notes (id INTEGER PRIMARY KEY, Room_Id INTEGER REFERENCES Rooms(id), v TEXT)";
    mdb.exec(ddl);
    rdb.exec(ddl);
    mdb.exec("INSERT INTO Rooms VALUES (1, 'ann'), (2, 'bob');"
             "INSERT INTO Notes VALUES (10, 1, 'hers'), (20, 2, 'his')");
    Master master(mdb.db);
    MasterView view(master);
    Replica replica(rdb.db);
    Scope scope;
    scope.where("ROOMS", {{"OWNER", ScopeOp::Eq, {std::string("ann")}}});
    scope.where("notes", {}, {{"room_id", "rooms"}});
    replica.set_scope(scope);

    std::vector<OutMessage> to_master = replica.converge();
    for (int guard = 0; guard < 16 && !to_master.empty(); ++guard) {
        std::vector<OutMessage> to_replica;
        for (auto& out : to_master) {
            auto replies = view.handle_message(wire(out.msg));
            to_replica.insert(to_replica.end(), replies.begin(), replies.end());
        }
        to_master.clear();
        for (auto& out : to_replica) {
            // 8493b55: "scope names a table that is not replicated: ROOMS"
            auto hr = replica.handle_message(wire(out.msg));
            to_master.insert(to_master.end(), hr.messages.begin(), hr.messages.end());
        }
    }
    CHECK(replica.state() == Replica::State::Live);
    CHECK(rdb.text("SELECT group_concat(id) FROM Rooms") == "1");
    CHECK(rdb.text("SELECT group_concat(id) FROM Notes") == "10");

    // A write that moves a row into scope is seen through the column the
    // scope spelled its own way.
    mdb.exec("UPDATE Notes SET Room_Id = 1 WHERE id = 20");
    for (auto& out : view.filter(master.flush())) replica.handle_message(wire(out.msg));
    CHECK(rdb.text("SELECT group_concat(id) FROM (SELECT id FROM Notes ORDER BY id)") == "10,20");
}

TEST_CASE("confirming review: a subscription sees writes however its query spells the table") {
    Database db(":memory:", "CREATE TABLE Users (id INTEGER PRIMARY KEY, Name TEXT, age INTEGER)");
    int all = 0, adults = 0;
    auto s1 = db.subscribe("SELECT * FROM USERS", [&](const QueryResult&) { ++all; });
    auto s2 = db.subscribe("SELECT NAME FROM users u WHERE U.AGE > 17",
                           [&](const QueryResult&) { ++adults; });
    REQUIRE(all == 1);
    REQUIRE(adults == 1);
    db.exec("INSERT INTO users VALUES (1, 'ann', 30)");
    CHECK(all == 2);
    CHECK(adults == 2);
    db.exec("UPDATE USERS SET age = 12 WHERE id = 1");
    CHECK(all == 3);
    CHECK(adults == 3);
}

// Class: a check made over a list that leaves things out. PRAGMA
// table_info lists no generated column, so a generated column named rowid
// passed the check for columns that hide the rowid, and the bucket scan
// then read the column where it asked for the rowid and never ended. Rule:
// a table's columns are read in one place, detail::table_columns, which
// lists them all and says which are generated.
TEST_CASE("confirming review: a generated column named rowid is refused") {
    for (const char* kind : {"VIRTUAL", "STORED"}) {
        CAPTURE(kind);
        DB db;
        db.exec(std::string("CREATE TABLE t (id INTEGER PRIMARY KEY, a INTEGER, "
                            "rowid INTEGER GENERATED ALWAYS AS (a + 1) ") + kind + ");"
                "INSERT INTO t (id, a) VALUES (1, 10), (2, 20)");
        // 8493b55: both are accepted, and the first bucket scan does not end.
        CHECK_THROWS_WITH_AS(Master(db.db),
                             doctest::Contains("has a column named rowid"), Error);
        CHECK_THROWS_WITH_AS(Replica(db.db),
                             doctest::Contains("has a column named rowid"), Error);
    }
}

TEST_CASE("confirming review: a table with generated columns replicates") {
    DB mdb, rdb;
    // The key comes after a generated column, so its place in the table
    // is not its place in a changeset.
    const char* ddl =
        "CREATE TABLE t (twice INTEGER GENERATED ALWAYS AS (a * 2) VIRTUAL, "
        "id INTEGER PRIMARY KEY, a INTEGER, k TEXT UNIQUE, "
        "next INTEGER GENERATED ALWAYS AS (a + 1) STORED)";
    mdb.exec(ddl);
    rdb.exec(ddl);
    mdb.exec("INSERT INTO t (id, a, k) VALUES (1, 10, 'x'), (2, 20, 'y')");
    rdb.exec("INSERT INTO t (id, a, k) VALUES (1, 11, 'y'), (3, 30, 'z')");
    Master master(mdb.db);
    Replica replica(rdb.db);
    CHECK(pump(master, replica, replica.converge()).error.empty());
    REQUIRE(replica.state() == Replica::State::Live);
    const char* rows = "SELECT group_concat(id || ':' || a || ':' || k || ':' || twice || ':' || next) "
                       "FROM (SELECT * FROM t ORDER BY id)";
    CHECK(rdb.text(rows) == "1:10:x:20:11,2:20:y:40:21");

    mdb.exec("UPDATE t SET a = 12 WHERE id = 1; DELETE FROM t WHERE id = 2");
    for (auto& out : master.flush()) replica.handle_message(wire(out.msg));
    CHECK(rdb.text(rows) == "1:12:x:24:13");
}

// A diff row the replica's tables refuse is reported with SQLite's own
// reason, which comes from inserting the row again. With a generated
// column in the table the reason has to be the constraint, not the shape
// of that insert.
TEST_CASE("confirming review: a refused diff row of a table with generated columns names the constraint") {
    DB mdb, rdb;
    mdb.exec("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT, "
             "len INTEGER GENERATED ALWAYS AS (length(v)) VIRTUAL)");
    rdb.exec("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT CHECK (v != 'bad'), "
             "len INTEGER GENERATED ALWAYS AS (length(v)) VIRTUAL)");
    mdb.exec("INSERT INTO t (id, v) VALUES (1, 'good'), (5, 'bad')");
    Master master(mdb.db);
    Logs logs;
    ReplicaConfig rc;
    rc.on_log = logs.callback();
    Replica replica(rdb.db, rc);
    auto cost = pump(master, replica, replica.converge());
    CAPTURE(cost.error);
    CHECK(cost.error.find("CHECK constraint failed") != std::string::npos);
    CHECK(cost.error.find("with key 5") != std::string::npos);
}

// Class: a diff blamed for what it did not write. A complete diff must
// leave foreign keys valid, and any violation in the database was read as
// the diff's rows being refused, which empties the replicated tables. Two
// of the application's own tables that disagree with each other are not
// the diff's doing. Rule: a violation counts against a diff only when it
// involves a replicated table.
TEST_CASE("confirming review: local tables that disagree do not get the replicated rows cleared") {
    DB mdb, rdb;
    mdb.exec("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT); INSERT INTO t VALUES (1, 'new')");
    rdb.exec("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT); INSERT INTO t VALUES (1, 'old'), (2, 'mine');"
             "CREATE TABLE owner (id INTEGER PRIMARY KEY);"
             "CREATE TABLE pet (id INTEGER PRIMARY KEY, owner_id INTEGER REFERENCES owner(id));"
             "INSERT INTO pet VALUES (1, 99);"  // no such owner: foreign keys were off
             "PRAGMA foreign_keys = ON");
    Master master(mdb.db);
    Logs logs;
    ReplicaConfig rc;
    rc.table_filter = std::set<std::string>{"t"};
    rc.on_log = logs.callback();
    Replica replica(rdb.db, rc);
    auto cost = pump(master, replica, replica.converge());
    CHECK(cost.error.empty());
    CHECK(cost.rounds == 1);  // 8493b55: cleared, and refused again from empty
    CHECK(logs.count(LogLevel::Warn, "converging from empty") == 0);
    CHECK(replica.state() == Replica::State::Live);
    CHECK(rdb.text("SELECT group_concat(v) FROM t") == "new");
    CHECK(rdb.text("SELECT CAST(count(*) AS TEXT) FROM pet") == "1");
}
