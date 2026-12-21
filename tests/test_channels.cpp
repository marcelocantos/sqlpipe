// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

// Channels and subscriptions on one database (🎯T151, 🎯T135).
// Principles (docs/principles.md): a subscription reads the database's
// facts, whichever channel or local write produced them; the schema is not
// shaped around the flows.
//
// A hub database has two incoming channels (one Replica per source) and
// two outgoing channels (one Master per downstream). A subscription made on
// the Database, not on any channel, joins a table each incoming channel
// brings in with a table the hub writes and publishes, and fires for a
// change from either side.

#include <doctest.h>
#include <sqlite3.h>
#include <sqlpipe.h>

#include <optional>
#include <stdexcept>

#include <set>
#include <string>
#include <vector>

using namespace sqlpipe;

namespace {

constexpr const char* kAck = "CREATE TABLE ack (id INTEGER PRIMARY KEY, status TEXT NOT NULL)";
constexpr const char* kPrice = "CREATE TABLE price (id INTEGER PRIMARY KEY, item TEXT NOT NULL UNIQUE, amount INTEGER NOT NULL)";
constexpr const char* kRequest = "CREATE TABLE request (id INTEGER PRIMARY KEY, item TEXT NOT NULL)";
constexpr const char* kCart = "CREATE TABLE cart (id INTEGER PRIMARY KEY, n INTEGER NOT NULL)";

std::string ddl(std::initializer_list<const char*> tables) {
    std::string out;
    for (const char* t : tables) out += std::string(t) + ";\n";
    return out;
}

ReplicaConfig in(const std::string& key, std::set<std::string> tables) {
    ReplicaConfig rc;
    rc.seq_key = key;
    rc.table_filter = std::move(tables);
    return rc;
}

MasterConfig out(const std::string& key, std::set<std::string> tables) {
    MasterConfig mc;
    mc.seq_key = key;
    mc.table_filter = std::move(tables);
    return mc;
}

void deliver(Master& from, Replica& to) {
    for (const auto& m : from.flush()) to.handle_message(m.msg);
}

std::string text(const Value& v) {
    if (std::holds_alternative<std::monostate>(v)) return "-";
    if (auto* i = std::get_if<std::int64_t>(&v)) return std::to_string(*i);
    if (auto* s = std::get_if<std::string>(&v)) return *s;
    return "?";
}

std::string render(const QueryResult& r) {
    std::string s;
    for (const auto& row : r.rows) {
        for (std::size_t i = 0; i < row.size(); ++i) s += (i ? "," : "") + text(row[i]);
        s += ";";
    }
    return s;
}

// The hub and the four channels around it.
struct Hub {
    // Sources feeding the hub.
    Database src_a{":memory:", ddl({kAck})};
    Database src_b{":memory:", ddl({kPrice})};
    Master master_a{src_a.handle(), MasterConfig{}};
    Master master_b{src_b.handle(), MasterConfig{}};

    // The hub: two incoming tables, two of its own, one more of its own
    // that it never publishes (cart is published by out_1 only).
    Database hub{":memory:", ddl({kAck, kPrice, kRequest, kCart})};
    Replica in_a = hub.replica(in("in_a", {"ack"}));
    Replica in_b = hub.replica(in("in_b", {"price"}));
    // Outgoing channels publish overlapping tables, and out_2 republishes
    // what in_a brings in (a relay).
    Master out_1{hub.handle(), out("out_1", {"request", "cart"})};
    Master out_2{hub.handle(), out("out_2", {"request", "ack"})};

    // Downstream of the hub.
    Database down_1{":memory:", ddl({kRequest, kCart})};
    Database down_2{":memory:", ddl({kRequest, kAck})};
    Replica r1 = down_1.replica();
    Replica r2 = down_2.replica();

    Hub() {
        sync_handshake(master_a, in_a);
        sync_handshake(master_b, in_b);
        sync_handshake(out_1, r1);
        sync_handshake(out_2, r2);
        REQUIRE(in_a.state() == Replica::State::Live);
        REQUIRE(in_b.state() == Replica::State::Live);
        REQUIRE(r1.state() == Replica::State::Live);
        REQUIRE(r2.state() == Replica::State::Live);
    }
};

constexpr const char* kSpanning =
    "SELECT r.id, r.item, a.status, p.amount FROM request r "
    "LEFT JOIN ack a ON a.id = r.id "
    "LEFT JOIN price p ON p.item = r.item ORDER BY r.id";

} // namespace

TEST_CASE("channels: a database subscription spans incoming and outgoing tables") {
    Hub h;
    std::vector<std::string> seen;
    auto sub = h.hub.subscribe(kSpanning, [&](const QueryResult& r) {
        seen.push_back(render(r));
    });
    REQUIRE(seen == std::vector<std::string>{""});

    // A local write to a table two outgoing channels publish.
    h.hub.exec("INSERT INTO request VALUES (1, 'tea'), (2, 'cake')");
    REQUIRE(seen.size() == 2);
    CHECK(seen.back() == "1,tea,-,-;2,cake,-,-;");

    // The first incoming channel acknowledges one request.
    h.src_a.exec("INSERT INTO ack VALUES (1, 'done')");
    deliver(h.master_a, h.in_a);
    REQUIRE(seen.size() == 3);
    CHECK(seen.back() == "1,tea,done,-;2,cake,-,-;");

    // The second incoming channel prices both items in one transaction:
    // one notification, holding the whole transaction.
    h.src_b.exec("BEGIN; INSERT INTO price VALUES (1, 'tea', 3); "
                 "INSERT INTO price VALUES (2, 'cake', 5); COMMIT");
    deliver(h.master_b, h.in_b);
    REQUIRE(seen.size() == 4);
    CHECK(seen.back() == "1,tea,done,3;2,cake,-,5;");

    // Both incoming channels change in one burst, then a local write:
    // each change is seen, and the last result holds all of them.
    h.src_a.exec("UPDATE ack SET status = 'shipped' WHERE id = 1");
    h.src_b.exec("UPDATE price SET amount = 4 WHERE item = 'tea'");
    deliver(h.master_a, h.in_a);
    deliver(h.master_b, h.in_b);
    h.hub.exec("UPDATE request SET item = 'cake' WHERE id = 1");
    REQUIRE(seen.size() == 7);
    CHECK(seen[4] == "1,tea,shipped,3;2,cake,-,5;");
    CHECK(seen[5] == "1,tea,shipped,4;2,cake,-,5;");
    CHECK(seen[6] == "1,cake,shipped,5;2,cake,-,5;");

    // A write to a table the query does not read fires nothing.
    h.hub.exec("INSERT INTO cart VALUES (1, 2)");
    CHECK(seen.size() == 7);

    // The outgoing channels carry what they publish, overlap included,
    // and out_2 relays what in_a brought in.
    deliver(h.out_1, h.r1);
    deliver(h.out_2, h.r2);
    CHECK(render(h.down_1.query("SELECT id, item FROM request ORDER BY id")) ==
          "1,cake;2,cake;");
    CHECK(render(h.down_1.query("SELECT id, n FROM cart")) == "1,2;");
    CHECK(render(h.down_2.query("SELECT id, item FROM request ORDER BY id")) ==
          "1,cake;2,cake;");
    CHECK(render(h.down_2.query("SELECT id, status FROM ack")) == "1,shipped;");
}

TEST_CASE("channels: a subscription made before sync sees each channel catch up") {
    // Rows that arrive by a diff (not a live changeset) fire it too.
    Database src_a(":memory:", ddl({kAck}));
    Database src_b(":memory:", ddl({kPrice}));
    src_a.exec("INSERT INTO ack VALUES (7, 'done')");
    src_b.exec("INSERT INTO price VALUES (1, 'tea', 3)");
    Master master_a(src_a.handle());
    Master master_b(src_b.handle());
    Database hub(":memory:", ddl({kAck, kPrice, kRequest}));
    hub.exec("INSERT INTO request VALUES (7, 'tea')");
    Replica in_a = hub.replica(in("in_a", {"ack"}));
    Replica in_b = hub.replica(in("in_b", {"price"}));

    std::vector<std::string> seen;
    auto sub = hub.subscribe(kSpanning, [&](const QueryResult& r) {
        seen.push_back(render(r));
    });
    CHECK(seen.back() == "7,tea,-,-;");
    sync_handshake(master_a, in_a);
    CHECK(seen.back() == "7,tea,done,-;");
    sync_handshake(master_b, in_b);
    CHECK(seen.back() == "7,tea,done,3;");
}

TEST_CASE("channels: a table is written by at most one incoming channel") {
    Database hub(":memory:", ddl({kAck, kPrice, kRequest}));
    Replica in_a(hub.handle(), in("in_a", {"ack"}));

    SUBCASE("a second incoming channel naming the table is refused") {
        try {
            Replica twice(hub.handle(), in("in_b", {"price", "ack"}));
            FAIL("a second writer of ack was allowed");
        } catch (const Error& e) {
            CHECK(e.code() == ErrorCode::InvalidState);
            std::string what = e.what();
            CHECK(what.find("'ack'") != std::string::npos);
            CHECK(what.find("in_a") != std::string::npos);
            CHECK(what.find("in_b") != std::string::npos);
        }
    }

    SUBCASE("whatever the case of the name") {
        CHECK_THROWS_AS(Replica(hub.handle(), in("in_b", {"ACK"})), Error);
    }

    SUBCASE("so is one with no table_filter, which writes every table") {
        ReplicaConfig rc;
        rc.seq_key = "everything";
        CHECK_THROWS_AS(Replica(hub.handle(), rc), Error);
    }

    SUBCASE("a table named before it exists is claimed too") {
        Replica later(hub.handle(), in("in_c", {"not_yet"}));
        CHECK_THROWS_AS(Replica(hub.handle(), in("in_d", {"not_yet"})), Error);
    }

    SUBCASE("disjoint incoming channels are allowed") {
        Replica in_b(hub.handle(), in("in_b", {"price"}));
        CHECK(in_b.state() == Replica::State::Init);
    }

    SUBCASE("any number of outgoing channels may publish it, overlapping") {
        Master one(hub.handle(), out("out_1", {"ack", "request"}));
        Master two(hub.handle(), out("out_2", {"ack", "request"}));
        MasterConfig every;  // no table_filter: every table
        every.seq_key = "out_3";
        Master all(hub.handle(), every);
        all.flush();
    }

    SUBCASE("the claim ends with the channel") {
        {
            Replica in_b(hub.handle(), in("in_b", {"price"}));
        }
        Replica in_c(hub.handle(), in("in_c", {"price"}));
        CHECK(in_c.state() == Replica::State::Init);
    }

    SUBCASE("the same channel made again takes over (a restart)") {
        Replica again(hub.handle(), in("in_a", {"ack"}));
        CHECK(again.state() == Replica::State::Init);
        // The old object going away does not release the new one's claim.
        { Replica third(hub.handle(), in("in_a", {"ack"})); }
        CHECK_THROWS_AS(Replica(hub.handle(), in("in_x", {"ack"})), Error);
    }

    SUBCASE("a seq_key belongs to one channel") {
        CHECK_THROWS_AS(Master(hub.handle(), out("in_a", {"request"})), Error);
        CHECK_THROWS_AS(Replica(hub.handle(), in("in_a", {"price"})), Error);
    }

    SUBCASE("another connection is another set of claims") {
        Database other(":memory:", ddl({kAck}));
        Replica elsewhere(other.handle(), in("in_b", {"ack"}));
        CHECK(elsewhere.state() == Replica::State::Init);
    }
}

TEST_CASE("channels: every auto-flushing outgoing channel hears the commit") {
    // SQLite has one commit hook per connection. Two Masters with on_flush
    // share it, and one going away leaves the other's in place.
    Database hub(":memory:", ddl({kRequest, kCart}));
    int flushed_1 = 0, flushed_2 = 0;
    MasterConfig c1 = out("out_1", {"request"});
    c1.on_flush = [&](const std::vector<OutMessage>& m) { flushed_1 += static_cast<int>(m.size()); };
    MasterConfig c2 = out("out_2", {"request", "cart"});
    c2.on_flush = [&](const std::vector<OutMessage>& m) { flushed_2 += static_cast<int>(m.size()); };
    auto one = std::make_unique<Master>(hub.handle(), c1);
    Master two(hub.handle(), c2);

    // Both publish request: the commit one makes reaches both, at once.
    one->exec("INSERT INTO request VALUES (1, 'tea')");
    CHECK(flushed_1 == 1);
    CHECK(flushed_2 == 1);
    // Only the second publishes cart.
    two.exec("INSERT INTO cart VALUES (1, 2)");
    CHECK(flushed_1 == 1);
    CHECK(flushed_2 == 2);

    // The first going away leaves the second's hook in place.
    one.reset();
    two.exec("INSERT INTO cart VALUES (2, 3)");
    CHECK(flushed_2 == 3);
}

TEST_CASE("channels: an auto-flushing Master delivers whichever channel or local write commits") {
    // on_flush promises delivery after each write transaction, not only
    // after the Master's own exec: a relay publishes what an incoming
    // channel brings in, and the hub's own writes.
    Database src(":memory:", ddl({kAck}));
    Master upstream(src.handle(), MasterConfig{});
    Database hub(":memory:", ddl({kAck, kRequest}));
    Replica in_a = hub.replica(in("in_a", {"ack"}));
    std::vector<std::string> sent;  // which tables each delivery carried
    MasterConfig relay_cfg = out("relay", {"ack", "request"});
    relay_cfg.on_flush = [&](const std::vector<OutMessage>& m) {
        for (const auto& o : m) {
            if (std::holds_alternative<ChangesetMsg>(o.msg)) sent.push_back("cs");
        }
    };
    Master relay(hub.handle(), relay_cfg);
    sync_handshake(upstream, in_a);
    REQUIRE(in_a.state() == Replica::State::Live);
    sent.clear();

    // A change the incoming channel applies goes straight out.
    src.exec("INSERT INTO ack VALUES (1, 'done')");
    deliver(upstream, in_a);
    CHECK(sent.size() == 1);

    // So does a local write made through the Database.
    hub.exec("INSERT INTO request VALUES (1, 'tea')");
    CHECK(sent.size() == 2);

    // And a downstream replica of the relay converges on both.
    Database down(":memory:", ddl({kAck, kRequest}));
    Replica r = down.replica();
    sync_handshake(relay, r);
    CHECK(render(down.query("SELECT id, status FROM ack")) == "1,done;");
    CHECK(render(down.query("SELECT id, item FROM request")) == "1,tea;");

    // Inside a transaction nothing goes out until it commits.
    hub.exec("BEGIN");
    hub.exec("INSERT INTO request VALUES (2, 'cake')");
    CHECK(sent.size() == 2);
    hub.exec("COMMIT");
    CHECK(sent.size() == 3);
}

namespace {

std::size_t g_app_hook_calls = 0;
int app_commit_hook(void*) {
    ++g_app_hook_calls;
    return 0;
}

// Close db and open connections until SQLite gives one at the same
// address, so state a closed connection left behind would be found again.
// Returns the new connection; reused says whether the address repeated.
// This is best-effort: the allocator decides, and under ASan (which holds
// freed memory back) the address never repeats, so the check that uses it
// then runs on a fresh address and proves nothing about reuse. The state
// in question is the connection's own (sqlite3_set_clientdata), which a
// new connection cannot inherit whatever its address.
sqlite3* reopen_at_same_address(sqlite3* db, bool& reused) {
    sqlite3* const old = db;
    sqlite3_close(db);
    std::vector<sqlite3*> spare;
    sqlite3* next = nullptr;
    reused = false;
    for (int i = 0; i < 64; ++i) {
        REQUIRE(sqlite3_open(":memory:", &next) == SQLITE_OK);
        if (next == old) {
            reused = true;
            break;
        }
        spare.push_back(next);
    }
    for (auto* s : spare) sqlite3_close(s);
    if (!reused) {
        sqlite3_open(":memory:", &next);
        MESSAGE("best-effort reuse check skipped: the allocator gave the new "
                "connection a different address (always so under ASan)");
    }
    return next;
}

} // namespace

TEST_CASE("channels: a Master leaves nothing on its connection, however it goes") {
    // Whatever destroys a Master (a move-assignment over it, a constructor
    // that throws after joining the commit hook) takes it off the
    // connection. Left behind, it would be called after it was freed, and
    // a connection that closed with it could hand its state to the next
    // connection SQLite makes at the same address.
    sqlite3* db = nullptr;
    REQUIRE(sqlite3_open(":memory:", &db) == SQLITE_OK);
    REQUIRE(sqlite3_exec(db, kRequest, nullptr, nullptr, nullptr) == SQLITE_OK);
    int flushed = 0;
    MasterConfig flushing = out("out_1", {"request"});
    flushing.on_flush = [&](const std::vector<OutMessage>&) { ++flushed; };

    SUBCASE("an on_log that throws at every line") {
        // Logging never throws (SQLPIPE_LOG): the Master is made, and
        // works, whatever its log sink does.
        MasterConfig failing = flushing;
        failing.on_log = [](LogLevel, std::string_view) {
            throw std::runtime_error("log sink down");
        };
        {
            Master m(db, failing);
            m.exec("INSERT INTO request VALUES (10, 'tea')");
            CHECK(flushed == 1);
        }
        flushed = 0;
    }

    SUBCASE("a move-assignment over it") {
        Master first(db, flushing);
        first = Master(db, out("out_2", {"request"}));  // no on_flush
        first.exec("INSERT INTO request VALUES (1, 'tea')");
        CHECK(flushed == 0);
    }

    // The next connection at this address starts clean: an auto-flushing
    // Master on it hears its commits.
    bool reused = false;
    db = reopen_at_same_address(db, reused);
    REQUIRE(sqlite3_exec(db, kRequest, nullptr, nullptr, nullptr) == SQLITE_OK);
    {
        Master fresh(db, flushing);
        fresh.exec("INSERT INTO request VALUES (2, 'cake')");
        CHECK(flushed == 1);
    }
    sqlite3_close(db);
}

TEST_CASE("channels: sqlpipe never clears a commit hook the application set") {
    Database hub(":memory:", ddl({kRequest}));
    MasterConfig c = out("out_1", {"request"});
    c.on_flush = [](const std::vector<OutMessage>&) {};
    std::vector<std::string> warnings;
    c.on_log = [&](LogLevel level, std::string_view m) {
        if (level == LogLevel::Warn) warnings.emplace_back(m);
    };
    g_app_hook_calls = 0;

    SUBCASE("one set after an auto-flushing Master outlives it") {
        {
            Master m(hub.handle(), c);
            sqlite3_commit_hook(hub.handle(), &app_commit_hook, &g_app_hook_calls);
        }
        hub.exec("INSERT INTO request VALUES (1, 'tea')");
        CHECK(g_app_hook_calls == 1);
    }

    SUBCASE("one set before is replaced, and that is logged") {
        // SQLite's API returns only the replaced hook's argument, so it
        // cannot be chained; the replacement is not silent.
        sqlite3_commit_hook(hub.handle(), &app_commit_hook, &g_app_hook_calls);
        Master m(hub.handle(), c);
        REQUIRE(warnings.size() == 1);
        CHECK(warnings[0].find("commit hook") != std::string::npos);
    }
}

TEST_CASE("channels: a Replica with no table_filter writes, and claims, tables made later") {
    // It writes every table it finds when it applies a change, so its
    // claim covers tables that do not exist yet: a filtered Replica made
    // later on such a table would write it too, and the two would fight.
    Database src(":memory:", ddl({kAck, kPrice}));
    src.exec("INSERT INTO price VALUES (1, 'tea', 3)");
    Master upstream(src.handle(), MasterConfig{});

    Database hub(":memory:", ddl({kAck}));
    ReplicaConfig every;
    every.seq_key = "every";
    std::optional<Replica> all;
    all.emplace(hub.replica(every));
    hub.exec(kPrice);  // made after the Replica

    try {
        Replica late(hub.handle(), in("late", {"price"}));
        FAIL("a second writer of price was allowed");
    } catch (const Error& e) {
        CHECK(e.code() == ErrorCode::InvalidState);
        std::string what = e.what();
        CHECK(what.find("'price'") != std::string::npos);
        CHECK(what.find("'every'") != std::string::npos);
        CHECK(what.find("'late'") != std::string::npos);
    }

    // The unfiltered Replica does write the later table.
    sync_handshake(upstream, *all);
    REQUIRE(all->state() == Replica::State::Live);
    CHECK(render(hub.query("SELECT id, item, amount FROM price")) == "1,tea,3;");

    // And once it is gone the table is free.
    all.reset();
    Replica late(hub.handle(), in("late", {"price"}));
    CHECK(late.state() == Replica::State::Init);
}

TEST_CASE("channels: a restart matches table names as SQLite does, ignoring case") {
    Database hub(":memory:", ddl({kAck}));
    Replica first(hub.handle(), in("in_a", {"ack"}));
    Replica again(hub.handle(), in("in_a", {"ACK"}));
    CHECK(again.state() == Replica::State::Init);
}

TEST_CASE("channels: the agents guide's replication snippet runs") {
    // dist/sqlpipe-agents-guide.md shows the lines between the markers,
    // dedented, exactly (scripts/check-docs.py), so the guide's block
    // compiles and runs as pasted.
    {
        // guide-replication:begin
        Database db(":memory:", "CREATE TABLE t (id INTEGER PRIMARY KEY, val TEXT);\n"
                                "CREATE TABLE inbox (id INTEGER PRIMARY KEY, body TEXT)");
        MasterConfig out;
        out.seq_key = "out";
        out.table_filter = {"t"};                // publishes t
        Master master(db.handle(), out);         // local writes already fire them
        ReplicaConfig in;
        in.seq_key = "in";
        in.table_filter = {"inbox"};             // brings in inbox, nothing else
        Replica replica = db.replica(in);
        // A Peer is two channels, on "master_seq" and "replica_seq"; its incoming
        // tables must not overlap another Replica's, so give it its own database
        // or tables:
        Database other_db(":memory:", "CREATE TABLE t (id INTEGER PRIMARY KEY, val TEXT)");
        PeerConfig peer_config;
        peer_config.owned_tables = {"t"};
        Peer peer = other_db.peer(peer_config);
        // Only a Replica or Peer you construct yourself on db.handle() needs:
        db.notify();           // scan all tracked tables
        db.notify({"t"});      // specific tables only
        // guide-replication:end
        db.exec("INSERT INTO t VALUES (1, 'one')");
        CHECK(master.flush().size() == 1);
    }

    // The rule the snippet avoids: both on the default key.
    Database plain(":memory:", "CREATE TABLE t (id INTEGER PRIMARY KEY, val TEXT)");
    Master first(plain.handle());
    CHECK_THROWS_AS(plain.replica(), Error);
}

TEST_CASE("channels: a log sink that throws while the commit hook is replaced leaves nothing behind") {
    // The Master joins the hook, then logs that it replaced the
    // application's. Were that log line's exception let through, the
    // constructor would unwind with the Master still on the hook, and
    // the next commit would call it after it was freed.
    sqlite3* db = nullptr;
    REQUIRE(sqlite3_open(":memory:", &db) == SQLITE_OK);
    REQUIRE(sqlite3_exec(db, kRequest, nullptr, nullptr, nullptr) == SQLITE_OK);
    g_app_hook_calls = 0;
    sqlite3_commit_hook(db, &app_commit_hook, &g_app_hook_calls);
    int flushed = 0;
    MasterConfig c = out("out_1", {"request"});
    c.on_flush = [&](const std::vector<OutMessage>&) { ++flushed; };
    c.on_log = [](LogLevel level, std::string_view) {
        if (level == LogLevel::Warn) throw std::runtime_error("log sink down");
    };
    {
        std::optional<Master> m;
        CHECK_NOTHROW(m.emplace(db, c));
        if (m) {
            m->exec("INSERT INTO request VALUES (1, 'tea')");
            CHECK(flushed == 1);
        }
    }
    // The Master is gone: a commit on the handle reaches nothing of it.
    REQUIRE(sqlite3_exec(db, "INSERT INTO request VALUES (2, 'cake')",
                         nullptr, nullptr, nullptr) == SQLITE_OK);
    CHECK(flushed == 1);
    sqlite3_close(db);
}

TEST_CASE("channels: a Master waits while another's on_flush holds a transaction open") {
    // The first Master's on_flush opens a transaction and returns inside
    // it. The second delivering there would write its sequence inside
    // that transaction, and a ROLLBACK would take the sequence back while
    // its changeset had gone out. It waits, and delivers once the
    // transaction ends.
    Database hub(":memory:", ddl({kRequest}));
    int a_sent = 0, b_sent = 0;
    bool opened = false;
    MasterConfig ca = out("out_a", {"request"});
    ca.on_flush = [&](const std::vector<OutMessage>& m) {
        a_sent += static_cast<int>(m.size());
        if (!opened) {
            opened = true;
            REQUIRE(sqlite3_exec(hub.handle(), "BEGIN", nullptr, nullptr, nullptr) == SQLITE_OK);
        }
    };
    MasterConfig cb = out("out_b", {"request"});
    cb.on_flush = [&](const std::vector<OutMessage>& m) { b_sent += static_cast<int>(m.size()); };
    Master a(hub.handle(), ca);
    Master b(hub.handle(), cb);

    hub.exec("INSERT INTO request VALUES (1, 'tea')");
    CHECK(a_sent == 1);
    CHECK(b_sent == 0);
    CHECK(sqlite3_get_autocommit(hub.handle()) == 0);
    hub.exec("ROLLBACK");
    CHECK(b_sent == 1);

    // What b sent is what its database records: a restart resumes there.
    auto persisted = hub.query("SELECT value FROM _sqlpipe_meta WHERE key = 'out_b'");
    REQUIRE(persisted.rows.size() == 1);
    CHECK(text(persisted.rows[0][0]) == std::to_string(b.current_seq()));
}

TEST_CASE("channels: a replica's call returns when on_flush and on_log both throw") {
    // A relay's on_flush fails after a commit the replica made; the
    // failure goes to the relay's log, and the log sink throws too. The
    // report path is noexcept: had the log's exception got out, the
    // process would end.
    Database src(":memory:", ddl({kAck}));
    Master upstream(src.handle(), MasterConfig{});
    Database hub(":memory:", ddl({kAck}));
    Replica in_a = hub.replica(in("in_a", {"ack"}));
    bool armed = false;
    int errors_seen = 0;
    MasterConfig relay_cfg = out("relay", {"ack"});
    relay_cfg.on_flush = [&](const std::vector<OutMessage>&) {
        if (armed) throw std::runtime_error("downstream gone");
    };
    relay_cfg.on_log = [&](LogLevel level, std::string_view) {
        if (level == LogLevel::Error) {
            ++errors_seen;
            throw std::runtime_error("log sink down");
        }
    };
    Master relay(hub.handle(), relay_cfg);
    sync_handshake(upstream, in_a);
    REQUIRE(in_a.state() == Replica::State::Live);

    armed = true;
    src.exec("INSERT INTO ack VALUES (1, 'done')");
    CHECK_NOTHROW(deliver(upstream, in_a));
    CHECK(errors_seen == 1);
    CHECK(render(hub.query("SELECT id, status FROM ack")) == "1,done;");
}

TEST_CASE("channels: an on_conflict that throws rolls the apply back and reaches the caller") {
    // on_conflict runs inside SQLite's changeset apply, which an
    // exception must not cross: it is kept, the apply aborted and rolled
    // back, and rethrown when SQLite has returned.
    Database src(":memory:", ddl({kAck}));
    Master upstream(src.handle(), MasterConfig{});
    Database dst(":memory:", ddl({kAck}));
    bool throwing = true;
    ReplicaConfig rc;
    rc.on_conflict = [&](ConflictType, const ChangeEvent&) {
        if (throwing) throw std::runtime_error("resolver down");
        return ConflictAction::Replace;
    };
    Replica r = dst.replica(rc);
    sync_handshake(upstream, r);
    REQUIRE(r.state() == Replica::State::Live);
    const auto before = r.current_seq();
    // An exception that crossed SQLite would leave the apply's statements
    // unfinalized (and its savepoint and iterator), so the connection
    // could not close cleanly.
    auto open_statements = [&] {
        int n = 0;
        for (auto* s = sqlite3_next_stmt(dst.handle(), nullptr); s;
             s = sqlite3_next_stmt(dst.handle(), s)) ++n;
        return n;
    };

    // A local row in the way of the incoming one.
    dst.exec("INSERT INTO ack VALUES (1, 'mine')");
    // Counted here: the Database keeps a few statements of its own from its
    // first write.
    const int statements_before = open_statements();
    src.exec("INSERT INTO ack VALUES (2, 'two')");
    src.exec("INSERT INTO ack VALUES (1, 'theirs')");
    auto msgs = upstream.flush();
    REQUIRE(!msgs.empty());
    CHECK_THROWS_WITH_AS(r.handle_message(msgs[0].msg), "resolver down", std::runtime_error);
    CHECK(r.current_seq() == before);
    CHECK(render(dst.query("SELECT id, status FROM ack ORDER BY id")) == "1,mine;");
    CHECK(sqlite3_get_autocommit(dst.handle()) != 0);
    CHECK(open_statements() == statements_before);

    // As any failed apply, it leaves the replica in Error, to be reset.
    CHECK(r.state() == Replica::State::Error);
}

TEST_CASE("channels: an exec that commits and then throws still delivers the commit") {
    // The row is in the database whatever failed after it, so on_flush
    // hears it from that call, not from some later one.
    Database hub(":memory:", ddl({kRequest}));
    int sent = 0;
    MasterConfig c = out("out_1", {"request"});
    c.on_flush = [&](const std::vector<OutMessage>& m) { sent += static_cast<int>(m.size()); };
    Master m(hub.handle(), c);

    SUBCASE("a subscription callback throws") {
        bool throwing = false;
        auto sub = hub.subscribe("SELECT id FROM request", [&](const QueryResult&) {
            if (throwing) throw std::runtime_error("view down");
        });
        throwing = true;
        CHECK_THROWS_WITH_AS(hub.exec("INSERT INTO request VALUES (1, 'tea')"),
                             "view down", std::runtime_error);
        CHECK(sent == 1);
        CHECK_THROWS_WITH_AS(hub.exec("INSERT INTO request VALUES (?, 'cake')",
                                      {Value{std::int64_t{2}}}),
                             "view down", std::runtime_error);
        CHECK(sent == 2);
    }
    SUBCASE("a later statement fails, through the Database") {
        CHECK_THROWS_AS(hub.exec("INSERT INTO request VALUES (1, 'tea'); "
                                 "INSERT INTO request VALUES (1, 'again')"), Error);
        CHECK(sent == 1);
    }
    SUBCASE("a later statement fails, through the Master") {
        CHECK_THROWS_AS(m.exec("INSERT INTO request VALUES (1, 'tea'); "
                               "INSERT INTO request VALUES (1, 'again')"), Error);
        CHECK(sent == 1);
    }
}
