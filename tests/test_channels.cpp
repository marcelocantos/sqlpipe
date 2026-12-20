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
#include <sqlpipe.h>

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

    // The first master made still hears its commit.
    one->exec("INSERT INTO request VALUES (1, 'tea')");
    CHECK(flushed_1 == 1);
    two.exec("INSERT INTO cart VALUES (1, 2)");
    CHECK(flushed_2 == 1);

    // The first going away leaves the second's hook in place.
    one.reset();
    two.exec("INSERT INTO cart VALUES (2, 3)");
    CHECK(flushed_2 == 2);
}
