// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0
//
// Pipes (T135). A pipe is shared converging state between a cluster of
// tables in one database and the same cluster in another. One database
// can carry any number of pipes, in either role, each keyed by its own
// seq_key: one pipe's restart, refusal or rebuild never disturbs another,
// and a table one pipe replicates in can be mastered out by another (a
// relay, A→B→C). Principles: docs/principles.md (convergence is the
// delivery).
#include <doctest.h>
#include <sqlpipe.h>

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
    std::string rows(const std::string& table) {
        return text("SELECT coalesce(group_concat(id || '=' || v, ','), '') FROM "
                    "(SELECT * FROM " + table + " ORDER BY id)");
    }
};

// Hand messages across the wire format until both sides are quiet.
void pump(Master& master, Replica& replica, std::vector<OutMessage> to_master) {
    for (int guard = 0; guard < 64 && !to_master.empty(); ++guard) {
        std::vector<OutMessage> to_replica;
        for (auto& out : to_master) {
            auto replies = master.handle_message(deserialize(serialize(out.msg)));
            to_replica.insert(to_replica.end(), replies.begin(), replies.end());
        }
        to_master.clear();
        for (auto& out : to_replica) {
            auto hr = replica.handle_message(deserialize(serialize(out.msg)));
            to_master.insert(to_master.end(), hr.messages.begin(), hr.messages.end());
        }
    }
    REQUIRE(to_master.empty());
}

void converge(Master& master, Replica& replica) { pump(master, replica, replica.converge()); }

void deliver(const std::vector<OutMessage>& flushed, Master& master, Replica& replica) {
    std::vector<OutMessage> to_master;
    for (auto& out : flushed) {
        auto hr = replica.handle_message(deserialize(serialize(out.msg)));
        to_master.insert(to_master.end(), hr.messages.begin(), hr.messages.end());
    }
    pump(master, replica, std::move(to_master));
}

MasterConfig master_of(std::set<std::string> tables, std::string key) {
    MasterConfig c;
    c.table_filter = std::move(tables);
    c.seq_key = std::move(key);
    return c;
}

ReplicaConfig replica_of(std::set<std::string> tables, std::string key) {
    ReplicaConfig c;
    c.table_filter = std::move(tables);
    c.seq_key = std::move(key);
    return c;
}

} // namespace

TEST_CASE("pipes: two databases carry pipes in both directions, and one restarts alone") {
    DB a, b;
    for (auto* d : {&a, &b}) {
        d->exec("CREATE TABLE x (id INTEGER PRIMARY KEY, v TEXT)");
        d->exec("CREATE TABLE y (id INTEGER PRIMARY KEY, v TEXT)");
    }
    a.exec("INSERT INTO x VALUES (1, 'a1')");
    b.exec("INSERT INTO y VALUES (1, 'b1')");

    // x flows a → b; y flows b → a.
    auto x_out = std::make_unique<Master>(a.db, master_of({"x"}, "x_out"));
    Replica y_in(a.db, replica_of({"y"}, "y_in"));
    Replica x_in(b.db, replica_of({"x"}, "x_in"));
    Master y_out(b.db, master_of({"y"}, "y_out"));
    converge(*x_out, x_in);
    converge(y_out, y_in);
    CHECK(x_in.state() == Replica::State::Live);
    CHECK(y_in.state() == Replica::State::Live);
    CHECK(b.rows("x") == "1=a1");
    CHECK(a.rows("y") == "1=b1");

    // Both directions live at once.
    a.exec("INSERT INTO x VALUES (2, 'a2')");
    b.exec("INSERT INTO y VALUES (2, 'b2')");
    deliver(x_out->flush(), *x_out, x_in);
    deliver(y_out.flush(), y_out, y_in);
    CHECK(b.rows("x") == "1=a1,2=a2");
    CHECK(a.rows("y") == "1=b1,2=b2");
    auto y_seq = y_in.current_seq();

    // Restart the x pipe on a: its master goes away, x changes with no
    // one capturing it, and a new master comes up on the same key.
    x_out.reset();
    a.exec("UPDATE x SET v = 'restarted' WHERE id = 1");
    a.exec("INSERT INTO x VALUES (3, 'a3')");
    x_out = std::make_unique<Master>(a.db, master_of({"x"}, "x_out"));
    a.exec("INSERT INTO x VALUES (4, 'a4')");
    deliver(x_out->flush(), *x_out, x_in);
    CHECK(x_in.state() == Replica::State::Live);
    CHECK(b.rows("x") == a.rows("x"));

    // The y pipe never noticed.
    CHECK(y_in.state() == Replica::State::Live);
    CHECK(y_in.current_seq() == y_seq);
    b.exec("INSERT INTO y VALUES (3, 'b3')");
    deliver(y_out.flush(), y_out, y_in);
    CHECK(a.rows("y") == "1=b1,2=b2,3=b3");
}

TEST_CASE("pipes: several masters on one connection each flush on commit") {
    DB a, b;
    for (auto* d : {&a, &b}) {
        d->exec("CREATE TABLE x (id INTEGER PRIMARY KEY, v TEXT)");
        d->exec("CREATE TABLE y (id INTEGER PRIMARY KEY, v TEXT)");
    }
    std::vector<OutMessage> x_sent, y_sent;
    auto xc = master_of({"x"}, "x_out");
    xc.on_flush = [&](const std::vector<OutMessage>& m) {
        x_sent.insert(x_sent.end(), m.begin(), m.end());
    };
    auto yc = master_of({"y"}, "y_out");
    yc.on_flush = [&](const std::vector<OutMessage>& m) {
        y_sent.insert(y_sent.end(), m.begin(), m.end());
    };
    auto x_out = std::make_unique<Master>(a.db, xc);
    Master y_out(a.db, yc);
    Replica x_in(b.db, replica_of({"x"}, "x_in"));
    Replica y_in(b.db, replica_of({"y"}, "y_in"));
    converge(*x_out, x_in);
    converge(y_out, y_in);

    x_out->exec("INSERT INTO x VALUES (1, 'x1')");
    y_out.exec("INSERT INTO y VALUES (1, 'y1')");
    CHECK(x_sent.size() == 1);
    CHECK(y_sent.size() == 1);
    deliver(x_sent, *x_out, x_in);
    deliver(y_sent, y_out, y_in);
    CHECK(b.rows("x") == "1=x1");
    CHECK(b.rows("y") == "1=y1");

    // Closing one pipe leaves the other's commit hook in place.
    x_out.reset();
    y_sent.clear();
    y_out.exec("INSERT INTO y VALUES (2, 'y2')");
    CHECK(y_sent.size() == 1);
}

TEST_CASE("pipes: a relay carries a table A to B to C, through a rebuild upstream") {
    DB a, b, c;
    for (auto* d : {&a, &b, &c}) {
        d->exec("CREATE TABLE usage (id INTEGER PRIMARY KEY, v TEXT)");
    }
    a.exec("INSERT INTO usage VALUES (1, 'u1'), (2, 'u2')");

    auto a_out = std::make_unique<Master>(a.db);
    // B takes usage in from A and masters it out to C, on one connection:
    // what B's replica applies, B's master captures.
    Replica b_in(b.db, replica_of({"usage"}, "from_a"));
    Master b_out(b.db, master_of({"usage"}, "to_c"));
    Replica c_in(c.db);

    converge(*a_out, b_in);
    deliver(b_out.flush(), b_out, c_in);
    converge(b_out, c_in);
    CHECK(c_in.state() == Replica::State::Live);
    CHECK(c.rows("usage") == "1=u1,2=u2");

    // Live: A's change reaches C through B.
    a.exec("UPDATE usage SET v = 'u2b' WHERE id = 2");
    deliver(a_out->flush(), *a_out, b_in);
    deliver(b_out.flush(), b_out, c_in);
    CHECK(c.rows("usage") == "1=u1,2=u2b");

    // A rebuilds: its master goes away, the table is rewritten from
    // scratch, and a new master comes up. Nobody does anything by hand.
    a_out.reset();
    a.exec("DELETE FROM usage");
    a.exec("INSERT INTO usage VALUES (2, 'fresh2'), (7, 'fresh7')");
    a_out = std::make_unique<Master>(a.db);
    a.exec("INSERT INTO usage VALUES (8, 'fresh8')");
    deliver(a_out->flush(), *a_out, b_in);
    CHECK(b_in.state() == Replica::State::Live);
    CHECK(b.rows("usage") == a.rows("usage"));
    deliver(b_out.flush(), b_out, c_in);
    CHECK(c_in.state() == Replica::State::Live);
    CHECK(c.rows("usage") == a.rows("usage"));
}

TEST_CASE("pipes: pipes that would share state or fight over a table are refused") {
    DB d;
    d.exec("CREATE TABLE x (id INTEGER PRIMARY KEY, v TEXT)");
    d.exec("CREATE TABLE y (id INTEGER PRIMARY KEY, v TEXT)");

    auto refused = [](auto&& make, const char* says) {
        try {
            make();
            FAIL("not refused");
        } catch (const Error& e) {
            CHECK(e.code() == ErrorCode::InvalidState);
            CHECK(std::string(e.what()).find(says) != std::string::npos);
        }
    };

    SUBCASE("two pipes on one seq_key") {
        Master m(d.db, master_of({"x"}, "k"));
        refused([&] { Replica r(d.db, replica_of({"y"}, "k")); }, "seq_key 'k'");
        refused([&] { Master other(d.db, master_of({"y"}, "k")); }, "seq_key 'k'");
        // The default key is a key like any other.
        Master plain(d.db, master_of({"y"}, "seq"));
        refused([&] { Replica r(d.db, replica_of({"y"}, "seq")); }, "seq_key 'seq'");
    }
    SUBCASE("the same pipe made again is a restart, not a second pipe") {
        Replica r(d.db, replica_of({"y"}, "k"));
        Replica again(d.db, replica_of({"y"}, "k"));
        // The newest holds the table: another key still may not write it.
        refused([&] { Replica third(d.db, replica_of({"y"}, "other")); }, "table 'y'");
    }
    SUBCASE("masters only read, so several may master one table") {
        Master m(d.db, master_of({"x"}, "one"));
        CHECK_NOTHROW(Master(d.db, master_of({"x", "y"}, "two")));
    }
    SUBCASE("two replicas writing one table") {
        Replica r(d.db, replica_of({"y"}, "one"));
        refused([&] { Replica again(d.db, replica_of({"y"}, "two")); }, "table 'y'");
    }
    SUBCASE("a key and a table are free again once their pipe closes") {
        { Master m(d.db, master_of({"x"}, "k")); }
        CHECK_NOTHROW(Master(d.db, master_of({"x"}, "k")));
    }
    SUBCASE("a relay masters out what it replicates in") {
        Replica in(d.db, replica_of({"x"}, "in"));
        CHECK_NOTHROW(Master(d.db, master_of({"x"}, "out")));
    }
    SUBCASE("the same tables on two connections are two databases' business") {
        DB other;
        other.exec("CREATE TABLE x (id INTEGER PRIMARY KEY, v TEXT)");
        Master m(d.db, master_of({"x"}, "k"));
        CHECK_NOTHROW(Master(other.db, master_of({"x"}, "k")));
    }
}
