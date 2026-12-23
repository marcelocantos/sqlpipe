// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0
//
// Faults the confirming reviews of the replica-faults work found, each
// from the reviewer's own reproduction, with its class and the rule that
// closes it: first Gemini's at 8493b55, then (from "second review" on)
// Astra's at b9b2415, both 2026-12-14. Principles: docs/principles.md.
#include <doctest.h>
#include <sqlpipe.h>

#include <cstdlib>
#include <filesystem>
#include <nlohmann/json.hpp>
#include <set>
#include <sqlite3.h>
#include <string>
#include <unistd.h>
#include <vector>

using namespace sqlpipe;

// Seams the library keeps for its tests.
namespace sqlpipe::detail {
extern bool world_probes;
std::string probe_replica(sqlite3* db);
std::string get_adoptable_schema_sql(sqlite3* db, const std::set<std::string>* filter);
}

// The entry point the Go wrapper's Migrate calls.
extern "C" int sqlpipe_reconcile_schema_hash(sqlite3* db, char** err_msg);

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

// A replica made while one of these lives can be asked what it holds.
struct Probes {
    Probes() { detail::world_probes = true; }
    ~Probes() { detail::world_probes = false; }
};

nlohmann::json probe(sqlite3* db) {
    return nlohmann::json::parse(detail::probe_replica(db));
}

// The same link as pump, to a master seen through a view.
void pump_view(MasterView& view, Replica& replica, std::vector<OutMessage> to_master) {
    for (int exchange = 0; exchange < 16 && !to_master.empty(); ++exchange) {
        std::vector<OutMessage> to_replica;
        for (auto& out : to_master) {
            auto replies = view.handle_message(wire(out.msg));
            to_replica.insert(to_replica.end(), replies.begin(), replies.end());
        }
        to_master.clear();
        for (auto& out : to_replica) {
            auto hr = replica.handle_message(wire(out.msg));
            to_master.insert(to_master.end(), hr.messages.begin(), hr.messages.end());
        }
    }
}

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
    // held then is past the gap; the second starts empty. Its replay is
    // longer than the buffer, so the replica goes Live below a changeset
    // it shed and cannot tell that the same replay is about to deliver it:
    // a third round brings the rest. (b9b2415 ended in two, by forgetting
    // what it shed, which left a replica stale when nothing was on its
    // way: see "second review: a replica that shed a changeset" below.
    // 8493b55 never ended.) A queue no longer than the buffer, as by
    // default, never sheds on a link that delivers in order.
    CHECK(cost.rounds == 3);
    CHECK(p.replica.state() == Replica::State::Live);
    CHECK(p.replica.current_seq() == p.master.current_seq());
    CHECK(p.rdb.text("SELECT CAST(count(*) AS TEXT) FROM t") == "70");
}

// Third review, finding 4: what that costs as the replay grows. One
// changeset is lost and the master writes on through `last` while the
// round is on its way. A round's answer is a diff and then every queued
// changeset past the replica's sequence. Whatever is held when the diff
// lands is past the gap, so a second round starts with the buffer empty
// while the first replay is still arriving; from there each round takes
// in the 64 lowest changesets it has not got and asks again:
//
//     rounds = 2 + (last - 2) / 64        (whole division)
//
// and each round's replay is the whole queue from where the replica then
// stands, so the changesets sent grow with the square of the replay. With
// the default queue of 64 the master cannot replay past 64 and answers
// with a diff: one round, nothing replayed. These are measurements, held
// in both directions: a change that costs more fails here, and so does
// one that costs less without saying so. Making it cost less needs the
// replica to know how far the replay behind a diff reaches (🎯T138).
TEST_CASE("third review: what a replay longer than the replica's buffer costs") {
    struct Row { std::size_t queue; int last; int rounds; int changesets; };
    for (const Row& row : {
             Row{64, 40, 2, 78},      Row{64, 70, 1, 0},       Row{64, 522, 1, 0},
             Row{600, 40, 2, 78},     Row{600, 66, 3, 131},    Row{600, 70, 3, 143},
             Row{600, 130, 4, 324},   Row{600, 131, 4, 328},   Row{600, 196, 5, 591},
             Row{600, 261, 6, 920},   Row{600, 522, 10, 2906}, Row{600, 600, 11, 3709},
         }) {
        CAPTURE(row.queue);
        CAPTURE(row.last);
        MasterConfig mc;
        mc.changeset_queue_size = row.queue;
        Pair p(mc);
        p.write(2);  // never delivered
        std::vector<OutMessage> round;
        for (int id = 3; id <= row.last; ++id) {
            for (auto& out : p.write(id)) {
                auto hr = p.replica.handle_message(wire(out.msg));
                round.insert(round.end(), hr.messages.begin(), hr.messages.end());
            }
        }
        REQUIRE(round.size() == 1);
        auto cost = pump(p.master, p.replica, round, 64);
        CHECK(cost.error.empty());
        CHECK(cost.rounds == row.rounds);
        CHECK(cost.changesets == row.changesets);
        if (row.queue > 64) CHECK(cost.rounds == 2 + (row.last - 2) / 64);
        CHECK(p.replica.state() == Replica::State::Live);
        CHECK(p.replica.current_seq() == p.master.current_seq());
        CHECK(p.rdb.text("SELECT CAST(count(*) AS TEXT) FROM t") == std::to_string(row.last));
    }
}

TEST_CASE("confirming review: a full buffer keeps the lowest changesets and says so once") {
    Probes probes;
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
    auto held = probe(p.rdb.db)["held"];
    REQUIRE(held.size() == 64);
    CHECK(held.front().get<Seq>() == 2);
    CHECK(held.back().get<Seq>() == 65);
    CHECK(probe(p.rdb.db)["shed"].get<Seq>() == 70);  // the highest it shed
    CHECK(logs.count(LogLevel::Warn, "shedding the highest") == 1);

    // The next round starts with nothing held, and answers for what was shed.
    REQUIRE(p.replica.converge().size() == 1);
    CHECK(probe(p.rdb.db)["held"].empty());
    CHECK(probe(p.rdb.db)["shed"].get<Seq>() == 0);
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

    // 8493b55: "scope names a table that is not replicated: ROOMS"
    pump_view(view, replica, replica.converge());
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

// ── The second review (Astra, at b9b2415) ───────────────────────────

// Class: a bounded buffer that forgets what it turned away. A full buffer
// sheds its highest changeset, which is right only while something will
// send it again. On a link that does not keep order, the only copy may be
// the one shed: the replica applied what it kept, went Live below the
// master, and nothing told either side. Rule: the replica remembers the
// highest sequence it shed, and a replica that is Live below that mark
// starts a round (machines/replica.yaml, shed_behind; formal/Sync.tla,
// LiveKnowsItIsBehind; mutants shed-forgotten and shed-behind-waits). The
// master does nothing new: the replica reacts to what it knows.
//
// The reviewer's reproduction: the answer to a round is delayed, and the
// changesets written meanwhile arrive in reverse.
TEST_CASE("second review: a replica that shed a changeset does not go Live without it") {
    Probes probes;
    Pair p;  // the default queue
    auto round = p.replica.converge();
    REQUIRE(round.size() == 1);
    auto answer = p.master.handle_message(wire(round[0].msg));  // delayed
    std::vector<OutMessage> written;
    for (int id = 2; id <= 66; ++id) {
        for (auto& out : p.write(id)) written.push_back(out);
    }
    for (auto it = written.rbegin(); it != written.rend(); ++it) {
        CHECK(p.replica.handle_message(wire(it->msg)).messages.empty());
    }
    CHECK(probe(p.rdb.db)["shed"].get<Seq>() == 66);

    std::vector<OutMessage> to_master;
    for (auto& out : answer) {
        auto hr = p.replica.handle_message(wire(out.msg));
        to_master.insert(to_master.end(), hr.messages.begin(), hr.messages.end());
    }
    // What it says in return is an ack for each changeset it applied and,
    // being Live below what it shed, one round. b9b2415: Live at 65, no
    // round, and it stayed there.
    auto cost = pump(p.master, p.replica, to_master);
    CHECK(cost.error.empty());
    CHECK(cost.rounds == 1);
    CHECK(p.replica.state() == Replica::State::Live);
    CHECK(p.replica.current_seq() == p.master.current_seq());
    CHECK(p.rdb.text("SELECT CAST(count(*) AS TEXT) FROM t") == "66");
    CHECK(probe(p.rdb.db)["shed"].get<Seq>() == 0);
}

// The mark costs nothing when the round's own answer covers what was
// shed: the replica is Live at or past the mark and starts no round.
TEST_CASE("second review: a shed changeset the round already answered for costs no round") {
    Probes probes;
    Pair p;
    // The replica's round is on its way while the master writes, and the
    // master's changesets reach the replica first.
    auto round = p.replica.converge();
    REQUIRE(round.size() == 1);
    for (int id = 2; id <= 70; ++id) {
        for (auto& out : p.write(id)) {
            CHECK(p.replica.handle_message(wire(out.msg)).messages.empty());
        }
    }
    CHECK(probe(p.rdb.db)["shed"].get<Seq>() == 70);

    // The master answers at 70, past its queue of 64: a diff.
    auto cost = pump(p.master, p.replica, round);
    CHECK(cost.error.empty());
    CHECK(cost.rounds == 1);
    CHECK(p.replica.state() == Replica::State::Live);
    CHECK(p.replica.current_seq() == p.master.current_seq());
    CHECK(p.rdb.text("SELECT CAST(count(*) AS TEXT) FROM t") == "70");
    CHECK(probe(p.rdb.db)["shed"].get<Seq>() == 0);
}

// Class: a C++ exception leaving through a boundary that cannot carry it.
// Go, Swift and JavaScript call functions with C linkage; an exception
// that leaves one ends the process. reconcile_schema_hash began to throw
// (its write is checked, as it should be) behind an entry point written
// as a bare call. Rule: every entry point is one of three forms (see "The
// foreign boundary" in sqlpipe.h), and scripts/check-code.py refuses one
// that is not. The reproduction that ends a Go process is
// TestMigrateReportsAFailedReconciliation in go/sqlpipe.
TEST_CASE("second review: nothing thrown leaves an entry point") {
    auto said = detail::guard([] { throw Error(ErrorCode::InvalidState, "said so"); });
    CHECK(said.code == static_cast<int>(ErrorCode::InvalidState));
    REQUIRE(said.msg != nullptr);
    CHECK(std::string(said.msg) == "said so");
    std::free(said.msg);

    // Not a std::exception at all.
    auto odd = detail::guard([] { throw 42; });
    CHECK(odd.code == static_cast<int>(ErrorCode::SqliteError));
    REQUIRE(odd.msg != nullptr);
    std::free(odd.msg);

    // An Error that says Ok has still failed.
    auto ok_error = detail::guard([] { throw Error(ErrorCode::Ok, "not ok"); });
    CHECK(ok_error.code != 0);
    std::free(ok_error.msg);

    auto fine = detail::guard([] {});
    CHECK(fine.code == 0);
    CHECK(fine.msg == nullptr);
}

TEST_CASE("second review: a reconciliation that cannot write is an error code") {
    auto path = std::filesystem::temp_directory_path() /
                ("sqlpipe-reconcile-" + std::to_string(::getpid()) + ".db");
    std::filesystem::remove(path);
    struct Remove {
        std::filesystem::path path;
        ~Remove() { std::filesystem::remove(path); }
    } remove{path};
    {
        // Migrated once, then given a Master: _sqlpipe_meta is not in the
        // hash the migration recorded, so the next one has to reconcile.
        Database db(path.string(), "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)");
        Master master(db.handle());
    }
    sqlite3* db = nullptr;
    REQUIRE(sqlite3_open(path.string().c_str(), &db) == SQLITE_OK);
    REQUIRE(sqlite3_exec(db, "PRAGMA query_only = ON", nullptr, nullptr, nullptr) == SQLITE_OK);
    char* msg = nullptr;
    int code = 0;
    // b9b2415: throws, through a function Go calls.
    CHECK_NOTHROW(code = sqlpipe_reconcile_schema_hash(db, &msg));
    CHECK(code == static_cast<int>(ErrorCode::SqliteError));
    REQUIRE(msg != nullptr);
    CHECK(std::string(msg).find("readonly") != std::string::npos);
    std::free(msg);
    sqlite3_close(db);
}

// Class: two spellings of one name, again, where names are counted. The
// first review's rule covered comparing names; this fault was in counting
// them. `users a JOIN USERS b` was two tables, each scanned once, so a
// comparison on one scan was taken to hold for every row the query reads
// of that table. Rule: a query's names are turned into the catalogue's
// spelling where the parser hands them over (catalogue_table and
// catalogue_column in dist/sqlpipe.cpp), and what is keyed by a name is a
// detail::NameMap.
//
// The reviewer's reproduction, as an ordinary subscription on a QueryWatch
// over the replica's database, notified as the replica applies:
// each write changes the result and touches no row with id 1.
TEST_CASE("second review: a table joined to itself under two spellings is one table") {
    const char* sql = "SELECT b.id FROM users a JOIN USERS b ON a.region = b.region "
                      "WHERE a.ID = 1 ORDER BY b.id";
    for (const char* write : {"UPDATE users SET region = 'eu' WHERE id = 3",
                              "INSERT INTO users VALUES (4, 'eu')",
                              "DELETE FROM users WHERE id = 2",
                              "UPDATE users SET region = 'us' WHERE id = 2"}) {
        CAPTURE(write);
        DB mdb, rdb;
        for (DB* db : {&mdb, &rdb}) db->exec("CREATE TABLE users (id INTEGER PRIMARY KEY, region TEXT)");
        Master master(mdb.db);
        Replica replica(rdb.db);
        REQUIRE(pump(master, replica, replica.converge()).error.empty());
        QueryWatch watch(rdb.db);
        auto deliver = [&](const std::string& statement) {
            mdb.exec(statement);
            std::vector<QueryResult> told;
            for (auto& out : master.flush()) {
                const Message msg = wire(out.msg);
                auto hr = replica.handle_message(msg);
                std::set<std::string> tables;
                for (const auto& ev : hr.changes) tables.insert(ev.table);
                if (tables.empty()) continue;
                const auto* cs = std::get_if<ChangesetMsg>(&msg);
                auto results = cs && !cs->scoped ? watch.notify(tables, cs->data) : watch.notify(tables);
                told.insert(told.end(), results.begin(), results.end());
            }
            return told;
        };
        deliver("INSERT INTO users VALUES (1, 'eu'), (2, 'eu'), (3, 'us')");
        watch.subscribe(sql);
        // The first changeset after subscribing brings the first result.
        REQUIRE(deliver("INSERT INTO users VALUES (9, 'zz')").size() == 1);

        auto told = deliver(write);
        REQUIRE(told.size() == 1);  // b9b2415: not told
        CHECK(told[0].rows.size() == query(rdb.db, sql).rows.size());
    }

    // And as a scope: a table read twice is held whole.
    DB db;
    db.exec("CREATE TABLE users (id INTEGER PRIMARY KEY, region TEXT)");
    auto scope = scope_of_query(db.db, sql);
    REQUIRE(scope.tables.size() == 1);
    CHECK(scope.tables[0].table == "users");
    for (const auto& clause : scope.tables[0].any_of) {
        CHECK(clause.terms.empty());  // b9b2415: narrowed to id 1
        CHECK(clause.follows.empty());
    }
}

// The reviewer's reproduction end to end: a replica scoped by that query
// went Live holding one row of the two its query returns.
TEST_CASE("second review: a replica scoped by a mixed-case self-join holds its query's rows") {
    const char* sql = "SELECT b.id FROM users a JOIN USERS b ON a.region = b.region "
                      "WHERE a.ID = 1 ORDER BY b.id";
    DB mdb, rdb;
    for (DB* db : {&mdb, &rdb}) db->exec("CREATE TABLE users (id INTEGER PRIMARY KEY, region TEXT)");
    mdb.exec("INSERT INTO users VALUES (1, 'eu'), (2, 'eu'), (3, 'us')");
    Master master(mdb.db);
    MasterView view(master);
    Replica replica(rdb.db);
    replica.set_scope(scope_of_query(mdb.db, sql));
    pump_view(view, replica, replica.converge());
    REQUIRE(replica.state() == Replica::State::Live);
    auto ids = [&](DB& db) {
        std::string out;
        for (const auto& row : query(db.db, sql).rows) {
            out += std::to_string(std::get<std::int64_t>(row[0])) + " ";
        }
        return out;
    };
    CHECK(ids(rdb) == ids(mdb));  // b9b2415: "1 " against "1 2 "
}

// Class: a fix for one spelling of a name that changed what another
// means. Folding case in an ownership pattern went through SQL's LIKE-free
// route by lowering both sides, which turned the GLOB `log[ab]` into a
// pattern that also matched a table literally named `log[ab]`. Rule: a
// pattern with a GLOB character is a GLOB and nothing else; a pattern
// without one is a name, compared as SQLite compares names.
TEST_CASE("second review: an ownership pattern is a GLOB or a name, never both") {
    auto owned = [](std::set<std::string> patterns) {
        DB db;
        db.exec("CREATE TABLE loga (id INTEGER PRIMARY KEY);"
                "CREATE TABLE \"log[ab]\" (id INTEGER PRIMARY KEY);"
                "CREATE TABLE Users (id INTEGER PRIMARY KEY)");
        PeerConfig cfg;
        cfg.approve_any_ownership = true;  // the tests own both ends
        cfg.owned_tables = std::move(patterns);
        Peer client(db.db, cfg);
        client.start();
        return client.owned_tables();
    };
    // b9b2415: both loga and log[ab].
    CHECK(owned({"log[ab]"}) == std::set<std::string>{"loga"});
    CHECK(owned({"log*"}) == std::set<std::string>{"loga", "log[ab]"});
    // A name owns its table in any case; a GLOB keeps GLOB's case.
    CHECK(owned({"USERS"}) == std::set<std::string>{"Users"});
    CHECK(owned({"LOGA", "users"}) == std::set<std::string>{"Users", "loga"});
    CHECK_THROWS_AS(owned({"LOG*"}), Error);
}

// The same class as the self-join, in merging scopes: two scopes for one
// database need not spell its tables alike. `Orders` following `Customers`
// in one and `customers` following `orders` in the other were four tables
// and no cycle, and the master refused the union.
TEST_CASE("second review: a union of scopes sees a cycle however they spell the tables") {
    DB mdb, rdb;
    const char* ddl =
        "CREATE TABLE customers (id INTEGER PRIMARY KEY, region TEXT, last_order INTEGER);"
        "CREATE TABLE orders (id INTEGER PRIMARY KEY, customer_id INTEGER, total REAL)";
    mdb.exec(ddl);
    rdb.exec(ddl);
    mdb.exec("INSERT INTO customers VALUES (1, 'EU', NULL), (2, 'US', 13), (3, 'US', NULL);"
             "INSERT INTO orders VALUES (11, 1, 1.0), (12, 3, 2.0), (13, 3, 9.0)");
    Scope a, b;
    a.where("Customers", {{"region", ScopeOp::Eq, {std::string("EU")}}});
    a.where("Orders", {}, {{"customer_id", "Customers"}});
    b.where("orders", {{"total", ScopeOp::Gt, {7.5}}});
    b.where("customers", {}, {{"last_order", "orders"}});

    auto both = scope_union(a, b);
    CHECK(both.tables.size() == 2);  // b9b2415: 4
    std::size_t follows = 0;
    for (const auto& t : both.tables) {
        for (const auto& clause : t.any_of) follows += clause.follows.size();
    }
    CHECK(follows < 2);  // b9b2415: both kept, which is a cycle

    Master master(mdb.db);
    MasterView view(master);
    Replica replica(rdb.db);
    replica.set_scope(both);
    // b9b2415: the master refuses the scope.
    CHECK_NOTHROW(pump_view(view, replica, replica.converge()));
    REQUIRE(replica.state() == Replica::State::Live);
    // Everything either scope admits is there.
    CHECK(rdb.text("SELECT group_concat(id) FROM (SELECT id FROM customers ORDER BY id)")
              .find("1") != std::string::npos);
    CHECK(rdb.text("SELECT group_concat(id) FROM orders WHERE total > 7.5") == "13");
    CHECK(rdb.text("SELECT group_concat(id) FROM orders WHERE customer_id = 1") == "11");
}
