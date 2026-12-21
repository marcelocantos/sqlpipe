// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

// Row-partitioned shared tables (🎯T152).
// Principles (docs/principles.md): the origin column is a fact of the shared
// schema (who said this row), not a column the receiver adds; each channel
// owns the rows of its origin and a diff round converges only those.
//
// A hub (the Mac) takes one table, pad_state, from two pads (the Fold and
// Pippa) over two incoming channels. Each pad writes its own rows, tagged in
// sqlpipe_origin_device. The Fold's channel is bound to "fold" by
// configuration; Pippa's learns "pippa" from the first rows it sends.

#include <doctest.h>
#include <sqlpipe.h>

#include <filesystem>
#include <functional>
#include <optional>
#include <random>
#include <set>
#include <string>
#include <utility>
#include <vector>

using namespace sqlpipe;

namespace {

constexpr const char* kPadState =
    "CREATE TABLE pad_state (id INTEGER PRIMARY KEY, "
    "sqlpipe_origin_device TEXT NOT NULL, page TEXT NOT NULL);"
    "CREATE TABLE note (id INTEGER PRIMARY KEY, body TEXT NOT NULL);";

ReplicaConfig channel(const std::string& key, Origin origin,
                      std::set<std::string> tables = {"pad_state"}) {
    ReplicaConfig rc;
    rc.seq_key = key;
    rc.table_filter = std::move(tables);
    rc.origin = std::move(origin);
    return rc;
}

MasterConfig publish(std::set<std::string> tables = {"pad_state"}) {
    MasterConfig mc;
    mc.table_filter = std::move(tables);
    // No changeset queue: a reconnect is always a diff round (a snapshot),
    // which is what these tests are about.
    mc.changeset_queue_size = 0;
    return mc;
}

using Serve = std::function<std::vector<OutMessage>(const Message&)>;

/// Replica messages go to `serve`, its answers back, until both are quiet.
/// Every message the master side sends is passed to `seen`.
void pump(std::vector<OutMessage> to_master, Replica& r, const Serve& serve,
          const std::function<void(const Message&)>& seen = {}) {
    for (int guard = 0; !to_master.empty() && guard < 100; ++guard) {
        std::vector<OutMessage> next;
        for (const auto& m : to_master) {
            for (const auto& reply : serve(m.msg)) {
                if (seen) seen(reply.msg);
                auto hr = r.handle_message(reply.msg);
                next.insert(next.end(), hr.messages.begin(), hr.messages.end());
            }
        }
        to_master = std::move(next);
    }
}

Serve direct(Master& m) {
    return [&m](const Message& msg) { return m.handle_message(msg); };
}

void deliver(Master& from, Replica& to) {
    for (const auto& m : from.flush()) to.handle_message(m.msg);
}

std::string rows(Database& db) {
    std::string s;
    for (const auto& row : db.query(
             "SELECT id, sqlpipe_origin_device, page FROM pad_state ORDER BY id").rows) {
        s += std::to_string(std::get<std::int64_t>(row[0])) + ":" +
             std::get<std::string>(row[1]) + ":" + std::get<std::string>(row[2]) + ";";
    }
    return s;
}

struct Pads {
    Database fold{":memory:", kPadState};
    Database pippa{":memory:", kPadState};
    Database mac{":memory:", kPadState};
    Master from_fold{fold.handle(), publish()};
    Master from_pippa{pippa.handle(), publish()};
    Replica in_fold = mac.replica(channel("fold", Origin::fixed("fold")));
    Replica in_pippa = mac.replica(channel("pippa", Origin::learn()));

    Pads() {
        // Ids are the rows' own identity, unique across pads (here: ranges).
        fold.exec("INSERT INTO pad_state VALUES (1, 'fold', 'a'), (2, 'fold', 'b'), (3, 'fold', 'c')");
        pippa.exec("INSERT INTO pad_state VALUES (101, 'pippa', 'x'), (102, 'pippa', 'y')");
        pump({in_fold.hello()}, in_fold, direct(from_fold));
        pump({in_pippa.hello()}, in_pippa, direct(from_pippa));
        REQUIRE(in_fold.state() == Replica::State::Live);
        REQUIRE(in_pippa.state() == Replica::State::Live);
    }
};

const std::string kBoth =
    "1:fold:a;2:fold:b;3:fold:c;101:pippa:x;102:pippa:y;";

} // namespace

TEST_CASE("origins: two incoming channels share one table, each its own rows") {
    Pads p;
    CHECK(rows(p.mac) == kBoth);

    // Live changes from each side land beside the other's.
    p.fold.exec("UPDATE pad_state SET page = 'a2' WHERE id = 1");
    p.pippa.exec("INSERT INTO pad_state VALUES (103, 'pippa', 'z')");
    p.pippa.exec("DELETE FROM pad_state WHERE id = 101");
    deliver(p.from_fold, p.in_fold);
    deliver(p.from_pippa, p.in_pippa);
    CHECK(rows(p.mac) == "1:fold:a2;2:fold:b;3:fold:c;102:pippa:y;103:pippa:z;");
}

TEST_CASE("origins: a change of another origin is refused whole, and nothing moves") {
    Pads p;
    auto seq = p.in_fold.current_seq();
    // One transaction: a good row and a row tagged as Pippa's.
    p.fold.exec("BEGIN");
    p.fold.exec("INSERT INTO pad_state VALUES (4, 'fold', 'd')");
    p.fold.exec("INSERT INTO pad_state VALUES (5, 'pippa', 'forged')");
    p.fold.exec("COMMIT");
    std::string error;
    try {
        deliver(p.from_fold, p.in_fold);
    } catch (const Error& e) {
        error = e.what();
    }
    CHECK(error.find("sqlpipe_origin_device = 'pippa'") != std::string::npos);
    CHECK(error.find("owns origin 'fold'") != std::string::npos);
    CHECK(rows(p.mac) == kBoth);
    CHECK(p.in_fold.current_seq() == seq);
}

TEST_CASE("origins: a change that would overwrite another channel's row is refused") {
    Pads p;
    // The Fold reuses Pippa's id with its own tag: the row is not the Fold's
    // to replace.
    p.fold.exec("INSERT INTO pad_state VALUES (101, 'fold', 'clash')");
    std::string error;
    try {
        deliver(p.from_fold, p.in_fold);
    } catch (const Error& e) {
        error = e.what();
    }
    CHECK(error.find("would replace a row with sqlpipe_origin_device = 'pippa'") !=
          std::string::npos);
    CHECK(rows(p.mac) == kBoth);
}

TEST_CASE("origins: a resync from one channel replaces only its own rows") {
    Pads p;
    // The Fold changes while its messages are lost.
    p.fold.exec("DELETE FROM pad_state WHERE id = 1");
    p.fold.exec("UPDATE pad_state SET page = 'b2' WHERE id = 2");
    p.fold.exec("INSERT INTO pad_state VALUES (4, 'fold', 'd')");
    (void)p.from_fold.flush();

    // A full round: the diff names no row of Pippa's, and leaves them all.
    std::vector<std::int64_t> deleted;
    pump(p.in_fold.converge(), p.in_fold, direct(p.from_fold), [&](const Message& m) {
        if (auto* d = std::get_if<DiffReadyMsg>(&m)) {
            for (const auto& td : d->deletes) {
                deleted.insert(deleted.end(), td.rowids.begin(), td.rowids.end());
            }
        }
    });
    CHECK(p.in_fold.state() == Replica::State::Live);
    CHECK(deleted == std::vector<std::int64_t>{1});
    CHECK(rows(p.mac) == "2:fold:b2;3:fold:c;4:fold:d;101:pippa:x;102:pippa:y;");

    // Converged, the Fold's next round asks for no rows: its buckets cover
    // only its own rows, so Pippa's never look like a difference.
    std::size_t asked = 0;
    pump(p.in_fold.converge(), p.in_fold, direct(p.from_fold), [&](const Message& m) {
        if (auto* n = std::get_if<NeedBucketsMsg>(&m)) asked += n->ranges.size();
    });
    CHECK(asked == 0);

    // And Pippa's own round after it finds nothing to do.
    deleted.clear();
    pump(p.in_pippa.converge(), p.in_pippa, direct(p.from_pippa), [&](const Message& m) {
        if (auto* d = std::get_if<DiffReadyMsg>(&m)) {
            for (const auto& td : d->deletes) {
                deleted.insert(deleted.end(), td.rowids.begin(), td.rowids.end());
            }
        }
    });
    CHECK(deleted.empty());
    CHECK(rows(p.mac) == "2:fold:b2;3:fold:c;4:fold:d;101:pippa:x;102:pippa:y;");
}

TEST_CASE("origins: a sender holding several origins is narrowed by its MasterView") {
    // The Fold relays Pippa's rows too. Served through a MasterView, the
    // Mac's Fold channel asks for its partition and gets only it.
    Database fold{":memory:", kPadState};
    Database pippa{":memory:", kPadState};
    Database mac{":memory:", kPadState};
    fold.exec("INSERT INTO pad_state VALUES (1, 'fold', 'a'), (101, 'pippa', 'x')");
    pippa.exec("INSERT INTO pad_state VALUES (101, 'pippa', 'x')");
    Master m{fold.handle(), publish()};
    Master from_pippa{pippa.handle(), publish()};
    MasterView view{m, {}};
    auto in_pippa = mac.replica(channel("pippa", Origin::fixed("pippa")));
    pump({in_pippa.hello()}, in_pippa, direct(from_pippa));
    auto in_fold = mac.replica(channel("fold", Origin::fixed("fold")));
    pump({in_fold.hello()}, in_fold,
         [&](const Message& msg) { return view.handle_message(msg); });
    CHECK(in_fold.state() == Replica::State::Live);
    CHECK(rows(mac) == "1:fold:a;101:pippa:x;");

    // The Fold's relayed copy of Pippa's row changes. The view names it as
    // gone from the Fold channel's scope: that must not delete the row the
    // Pippa channel brought in.
    fold.exec("UPDATE pad_state SET page = 'x2' WHERE id = 101");
    fold.exec("UPDATE pad_state SET page = 'a2' WHERE id = 1");
    for (const auto& msg : view.filter(m.flush())) in_fold.handle_message(msg.msg);
    CHECK(rows(mac) == "1:fold:a2;101:pippa:x;");
}

TEST_CASE("origins: rows a channel's tables refuse clear only that channel's rows") {
    // page is unique across the table. The Fold sends a page Pippa already
    // has: the Mac's tables refuse the diff, and clearing to start again
    // must leave Pippa's rows.
    constexpr const char* kUnique =
        "CREATE TABLE pad_state (id INTEGER PRIMARY KEY, "
        "sqlpipe_origin_device TEXT NOT NULL, page TEXT NOT NULL UNIQUE);";
    Database fold{":memory:", kUnique};
    Database pippa{":memory:", kUnique};
    Database mac{":memory:", kUnique};
    pippa.exec("INSERT INTO pad_state VALUES (101, 'pippa', 'x')");
    fold.exec("INSERT INTO pad_state VALUES (1, 'fold', 'x')");
    Master from_fold{fold.handle(), publish()};
    Master from_pippa{pippa.handle(), publish()};
    auto in_pippa = mac.replica(channel("pippa", Origin::fixed("pippa")));
    auto in_fold = mac.replica(channel("fold", Origin::fixed("fold")));
    pump({in_pippa.hello()}, in_pippa, direct(from_pippa));
    std::string error;
    try {
        pump({in_fold.hello()}, in_fold, direct(from_fold));
    } catch (const Error& e) {
        error = e.what();
    }
    CHECK(error.find("UNIQUE") != std::string::npos);
    CHECK(rows(mac) == "101:pippa:x;");
}

TEST_CASE("origins: claims on a shared table") {
    Database mac{":memory:", kPadState};
    auto a = mac.replica(channel("a", Origin::fixed("fold")));

    auto refused = [&](ReplicaConfig rc) {
        try {
            auto r = mac.replica(std::move(rc));
        } catch (const Error& e) {
            return std::string(e.what());
        }
        return std::string();
    };
    // A whole-table writer beside a partitioned one.
    ReplicaConfig whole;
    whole.seq_key = "w";
    whole.table_filter = std::set<std::string>{"pad_state"};
    CHECK(refused(whole).find("brought in whole") != std::string::npos);
    // The same origin twice.
    CHECK(refused(channel("b", Origin::fixed("fold"))).find("must not overlap") !=
          std::string::npos);
    // Everything but the Fold overlaps nothing the Fold owns.
    auto relay = mac.replica(channel("c", Origin::except("fold")));
    // ...but a second partition beside both does.
    CHECK(refused(channel("d", Origin::fixed("pippa"))).find("must not overlap") !=
          std::string::npos);
    // Rows partitioned by another column.
    Database two{":memory:", "CREATE TABLE t (id INTEGER PRIMARY KEY, x TEXT, y TEXT);"};
    auto by = [&](const std::string& key, const std::string& column) {
        auto rc = channel(key, Origin::fixed(key), {"t"});
        rc.origin_columns = {{"t", column}};
        return two.replica(rc);
    };
    auto by_x = by("a", "x");
    try {
        by("b", "y");
        CHECK(false);
    } catch (const Error& e) {
        CHECK(std::string(e.what()).find("partitioned on column 'x'") != std::string::npos);
    }
    // No origin column in the channel's tables.
    CHECK(refused(channel("e", Origin::fixed("x"), {"note"})).find("no table") !=
          std::string::npos);
}

TEST_CASE("origins: a learned origin is kept, and no other channel may take it") {
    Database pippa{":memory:", kPadState};
    Database mac{":memory:", kPadState};
    pippa.exec("INSERT INTO pad_state VALUES (101, 'pippa', 'x')");
    Master m{pippa.handle(), publish()};
    {
        auto in = mac.replica(channel("pippa", Origin::learn()));
        pump({in.hello()}, in, direct(m));
        REQUIRE(in.state() == Replica::State::Live);
    }
    // Offline, the binding stays: another channel cannot claim the value.
    std::string error;
    try {
        auto other = mac.replica(channel("imposter", Origin::fixed("pippa")));
    } catch (const Error& e) {
        error = e.what();
    }
    CHECK(error.find("bound to the channel on seq_key 'pippa'") != std::string::npos);

    // Restarted, the channel still owns "pippa" and only "pippa".
    auto in = mac.replica(channel("pippa", Origin::learn()));
    pump({in.hello()}, in, direct(m));
    REQUIRE(in.state() == Replica::State::Live);
    pippa.exec("INSERT INTO pad_state VALUES (102, 'fold', 'forged')");
    error.clear();
    try {
        deliver(m, in);
    } catch (const Error& e) {
        error = e.what();
    }
    CHECK(error.find("owns origin 'pippa'") != std::string::npos);
    CHECK(rows(mac) == "101:pippa:x;");
}

// ── The sender's half, claims and grants ─────────────────────────────

namespace {

std::string thrown(const std::function<void()>& f) {
    try {
        f();
    } catch (const Error& e) {
        return e.what();
    }
    return {};
}

bool has(const std::string& text, const std::string& part) {
    return text.find(part) != std::string::npos;
}

std::string text(Database& db, const std::string& sql) {
    std::string s;
    for (const auto& row : db.query(sql).rows) {
        for (std::size_t i = 0; i < row.size(); ++i) {
            if (i) s += "|";
            if (auto* t = std::get_if<std::string>(&row[i])) s += *t;
            else if (auto* n = std::get_if<std::int64_t>(&row[i])) s += std::to_string(*n);
        }
        s += ";";
    }
    return s;
}

std::string grants(Database& db) {
    return text(db, "SELECT sqlpipe_origin, channel, tbl, origin, state "
                    "FROM sqlpipe_origin_grant ORDER BY channel, tbl, origin");
}

/// The Jevons shape: one schema on every device.
const std::string kShared = std::string(
    "CREATE TABLE pad_state (id INTEGER PRIMARY KEY, sqlpipe_origin_device TEXT NOT NULL, "
    "slot TEXT NOT NULL, value TEXT, UNIQUE (sqlpipe_origin_device, slot));") +
    origin_tables_sql();
const std::set<std::string> kUp = {"pad_state", "sqlpipe_origin_claim"};
const std::set<std::string> kDown = {"pad_state", "sqlpipe_origin_claim", "sqlpipe_origin_grant"};

MasterConfig sender(Origin origin, std::string key = "up", std::set<std::string> tables = kUp) {
    MasterConfig mc;
    mc.seq_key = std::move(key);
    mc.table_filter = std::move(tables);
    mc.origin = std::move(origin);
    return mc;
}

ReplicaConfig receiver(const std::string& key, Origin origin,
                       std::set<std::string> tables = kUp) {
    auto rc = channel(key, std::move(origin), std::move(tables));
    rc.receiver = "mac";
    return rc;
}

/// A device that writes its own rows, sends them up, and takes everyone
/// else's back.
struct Pad {
    std::string name;
    Database db{":memory:", kShared};
    Master up;
    Replica down;

    explicit Pad(std::string n)
        : name(std::move(n)), up(db.handle(), sender(Origin::fixed(name))),
          down(db.replica(channel("down", Origin::except(name), kDown))) {}

    void set(const std::string& slot, const std::string& value) {
        db.exec("INSERT INTO pad_state VALUES (" +
                std::to_string(stable_row_id({name, slot})) + ", '" + name + "', '" + slot +
                "', '" + value + "') ON CONFLICT (id) DO UPDATE SET value = excluded.value");
    }
};

/// The hub's end of one pad: a channel in, and a view of what goes back.
struct Link {
    Pad& pad;
    Replica in;
    MasterView back;

    Link(Pad& p, Database& hub, Master& out, Origin origin)
        : pad(p), in(hub.replica(receiver("in_" + p.name, std::move(origin)))), back(out, {}) {}
    void connect() {
        pump(in.converge(), in, direct(pad.up));
        pump(pad.down.converge(), pad.down,
             [&](const Message& m) { return back.handle_message(m); });
    }
};

/// A hub's Master on every table a pad takes back.
MasterConfig hub_out() {
    MasterConfig mc;
    mc.seq_key = "out";
    mc.table_filter = kDown;
    return mc;
}

void round(Replica& r, MasterView& v) {
    pump(r.converge(), r, [&](const Message& m) { return v.handle_message(m); });
}

const char* const kSlots = "SELECT sqlpipe_origin_device, slot, value FROM pad_state "
                           "ORDER BY sqlpipe_origin_device, slot";

} // namespace

TEST_CASE("origins: the Jevons shape: two pads and a hub share one table both ways") {
    Database mac{":memory:", kShared};
    MasterConfig mc;
    mc.seq_key = "out";
    mc.table_filter = kDown;
    Master out{mac.handle(), mc};
    Pad fold{"fold"}, pippa{"pippa"};
    Link f{fold, mac, out, Origin::learn()}, p{pippa, mac, out, Origin::learn()};

    // Live changes both ways, until nothing more is said.
    std::size_t echoed = 0;
    auto settle = [&] {
        for (bool moved = true; moved;) {
            moved = false;
            for (auto* link : {&f, &p}) {
                for (const auto& m : link->pad.up.flush()) {
                    echoed += std::holds_alternative<ChangesetMsg>(m.msg);
                    link->in.handle_message(m.msg);
                    moved = true;
                }
            }
            auto flushed = out.flush();
            for (auto* link : {&f, &p}) {
                for (const auto& m : link->back.filter(flushed)) {
                    link->pad.down.handle_message(m.msg);
                }
            }
            moved |= !flushed.empty();
        }
    };

    fold.set("dictation", "on");
    pippa.set("page", "3");
    // A subscription over the one table sees every device.
    std::string cockpit;
    auto sub = mac.subscribe(kSlots, [&](const QueryResult& r) {
        cockpit.clear();
        for (const auto& row : r.rows) {
            cockpit += std::get<std::string>(row[0]) + "/" + std::get<std::string>(row[1]) + "=" +
                       std::get<std::string>(row[2]) + ";";
        }
    });
    f.connect();
    p.connect();
    settle();
    const std::string first = "fold|dictation|on;pippa|page|3;";
    CHECK(text(mac, kSlots) == first);
    CHECK(text(fold.db, kSlots) == first);
    CHECK(text(pippa.db, kSlots) == first);
    CHECK(cockpit == "fold/dictation=on;pippa/page=3;");

    echoed = 0;
    fold.set("dictation", "off");
    pippa.set("page", "4");
    pippa.set("zoom", "2");
    settle();
    const std::string second = "fold|dictation|off;pippa|page|4;pippa|zoom|2;";
    CHECK(text(mac, kSlots) == second);
    CHECK(text(fold.db, kSlots) == second);
    CHECK(text(pippa.db, kSlots) == second);
    // One changeset from each pad: what came down is not sent up again.
    CHECK(echoed == 2);

    // Everyone knows who writes what, and who owns it on the hub.
    const std::string owned = "mac|in_fold|pad_state|fold|bound;mac|in_pippa|pad_state|pippa|bound;";
    CHECK(grants(mac) == owned);
    CHECK(grants(fold.db) == owned);
    CHECK(grants(pippa.db) == owned);
    CHECK(text(fold.db, "SELECT sqlpipe_origin, tbl, col FROM sqlpipe_origin_claim "
                        "ORDER BY sqlpipe_origin") ==
          "fold|pad_state|sqlpipe_origin_device;pippa|pad_state|sqlpipe_origin_device;");

    // Offline writes on both, then a reconnect: each side's rows stand.
    fold.set("page", "9");
    pippa.db.exec("DELETE FROM pad_state WHERE slot = 'zoom' AND sqlpipe_origin_device = 'pippa'");
    f.connect();
    p.connect();
    settle();
    const std::string third = "fold|dictation|off;fold|page|9;pippa|page|4;";
    CHECK(text(mac, kSlots) == third);
    CHECK(text(fold.db, kSlots) == third);
    CHECK(text(pippa.db, kSlots) == third);
}

TEST_CASE("origins: a sender refuses to flush a row that is not its own") {
    Pad fold{"fold"};
    Database mac{":memory:", kShared};
    auto in = mac.replica(receiver("in", Origin::fixed("fold")));
    pump(in.converge(), in, direct(fold.up));
    deliver(fold.up, in);

    fold.set("page", "1");
    fold.db.exec("INSERT INTO pad_state VALUES (7, 'pippa', 'page', 'forged')");
    const auto seq = fold.up.current_seq();
    auto error = thrown([&] { fold.up.flush(); });
    CHECK(has(error, "nothing sent"));
    CHECK(has(error, "'pippa'"));
    CHECK(has(error, "key 7"));
    CHECK(has(error, "'fold'"));
    CHECK(fold.up.current_seq() == seq);
    // It stays refused, and a round meanwhile does not carry the row.
    CHECK(has(thrown([&] { fold.up.flush(); }), "nothing sent"));
    pump(in.converge(), in, direct(fold.up));
    CHECK(text(mac, kSlots) == "fold|page|1;");
    CHECK(has(thrown([&] { fold.up.flush(); }), "nothing sent"));

    // Put right, everything goes, the corrected row included.
    fold.db.exec("UPDATE pad_state SET sqlpipe_origin_device = 'fold', slot = 'zoom' WHERE id = 7");
    deliver(fold.up, in);
    CHECK(in.state() == Replica::State::Live);
    CHECK(text(mac, kSlots) == "fold|page|1;fold|zoom|forged;");

    // The other way round: its own row re-tagged as another's, seen by a
    // round, and put back.
    fold.db.exec("UPDATE pad_state SET sqlpipe_origin_device = 'pippa' WHERE id = 7");
    pump(in.converge(), in, direct(fold.up));
    CHECK(text(mac, kSlots) == "fold|page|1;");
    fold.db.exec("UPDATE pad_state SET sqlpipe_origin_device = 'fold' WHERE id = 7");
    deliver(fold.up, in);
    CHECK(text(mac, kSlots) == "fold|page|1;fold|zoom|forged;");
}

TEST_CASE("origins: an auto-flushing sender fails the write that strayed") {
    Database fold{":memory:", kShared};
    std::size_t sent = 0;
    auto mc = sender(Origin::fixed("fold"));
    mc.on_flush = [&](const std::vector<OutMessage>& msgs) { sent += msgs.size(); };
    Master up{fold.handle(), mc};
    CHECK(has(thrown([&] {
        up.exec("INSERT INTO pad_state VALUES (1, 'pippa', 'page', 'x')"); }), "nothing sent"));
    CHECK(sent == 0);
    up.exec("DELETE FROM pad_state WHERE id = 1");
    up.exec("INSERT INTO pad_state VALUES (1, 'fold', 'page', 'x')");
    CHECK(sent > 0);
}

TEST_CASE("origins: a sender may not change or delete what a channel brought in") {
    Database mac{":memory:", kShared};
    MasterConfig mc;
    mc.seq_key = "out";
    mc.table_filter = kDown;
    Master out{mac.handle(), mc};
    mac.exec("INSERT INTO pad_state VALUES (101, 'pippa', 'page', '3')");
    Pad fold{"fold"};
    MasterView back{out, {}};
    auto down = [&] {
        pump(fold.down.converge(), fold.down,
             [&](const Message& m) { return back.handle_message(m); });
    };
    down();
    // What came down is no stray.
    CHECK(thrown([&] { fold.up.flush(); }) == "");
    fold.db.exec("DELETE FROM pad_state WHERE id = 101");
    CHECK(has(thrown([&] { fold.up.flush(); }), "deleted the row with key 101"));
    // Converging puts the row back, and with it the sender.
    down();
    CHECK(text(fold.db, kSlots) == "pippa|page|3;");
    CHECK(thrown([&] { fold.up.flush(); }) == "");
    fold.db.exec("UPDATE pad_state SET sqlpipe_origin_device = 'fold' WHERE id = 101");
    CHECK(has(thrown([&] { fold.up.flush(); }), "took over the row with key 101"));
    fold.db.exec("UPDATE pad_state SET sqlpipe_origin_device = 'pippa' WHERE id = 101");
    CHECK(thrown([&] { fold.up.flush(); }) == "");
    // The channel writes the row again later: still the channel's.
    fold.db.exec("UPDATE pad_state SET value = 'mine' WHERE id = 101");
    CHECK(has(thrown([&] { fold.up.flush(); }), "changed the row with key 101"));
    mac.exec("UPDATE pad_state SET value = '5' WHERE id = 101");
    CHECK(has(thrown(down), "key 101"));
    CHECK(text(fold.db, kSlots) == "pippa|page|mine;");
    fold.db.exec("DELETE FROM pad_state WHERE id = 101");
    down();
    CHECK(text(fold.db, kSlots) == "pippa|page|5;");
    CHECK(thrown([&] { fold.up.flush(); }) == "");
}

TEST_CASE("origins: a sender publishes only its origin, by diff, changeset and replay") {
    // No incoming channel here: another process's rows are in the table.
    Database fold{":memory:", kShared};
    fold.exec("INSERT INTO pad_state VALUES (1, 'fold', 'page', 'a'), (2, 'pippa', 'page', 'x')");
    Master up{fold.handle(), sender(Origin::fixed("fold"))};
    Database whole{":memory:", kShared};
    // A replica that owns the table whole takes what the sender publishes,
    // whatever version it speaks.
    ReplicaConfig rc;
    rc.table_filter = kUp;
    SUBCASE("protocol 9") {}
    SUBCASE("protocol 7") { rc.protocol_version = 7; }
    auto in = whole.replica(rc);
    pump({in.hello()}, in, direct(up));
    REQUIRE(in.state() == Replica::State::Live);
    CHECK(text(whole, kSlots) == "fold|page|a;");
    deliver(up, in);

    // A changeset the sender did not bring here itself: narrowed.
    fold.exec("UPDATE pad_state SET value = 'b' WHERE id = 1");
    auto flushed = up.flush();
    CHECK(flushed.size() == 1);
    // Lost: the replica reconnects and is answered from the queue.
    std::size_t changesets = 0, asked = 0;
    pump({in.hello()}, in, direct(up), [&](const Message& m) {
        changesets += std::holds_alternative<ChangesetMsg>(m);
        asked += std::holds_alternative<NeedBucketsMsg>(m);
    });
    CHECK(changesets == 1);
    CHECK(asked == 0);
    CHECK(text(whole, kSlots) == "fold|page|b;");
}

TEST_CASE("origins: the rows a sender writes may not also come in") {
    Database fold{":memory:", kShared};
    ReplicaConfig whole;
    whole.seq_key = "down";
    whole.table_filter = std::set<std::string>{"pad_state"};
    {
        Master up{fold.handle(), sender(Origin::fixed("fold"))};
        CHECK(has(thrown([&] { fold.replica(whole); }), "brought in whole"));
        CHECK(has(thrown([&] { fold.replica(channel("down", Origin::fixed("fold"))); }),
                  "must not overlap"));
        CHECK(has(thrown([&] { fold.replica(channel("down", Origin::except("pippa"))); }),
                  "must not overlap"));
        whole.table_filter.reset();
        CHECK(has(thrown([&] { fold.replica(whole); }), "brought in whole"));
        CHECK(thrown([&] { fold.replica(channel("down", Origin::except("fold"))); }) == "");
        // One database is one origin of a table.
        CHECK(has(thrown([&] { Master{fold.handle(), sender(Origin::fixed("x"), "up2")}; }),
                  "one origin of a table"));
    }
    // In the other order.
    auto down = fold.replica(whole);
    CHECK(has(thrown([&] { Master{fold.handle(), sender(Origin::fixed("fold"))}; }),
              "brought in whole"));
}

TEST_CASE("origins: a replica with an origin and no table_filter is still alone") {
    Database mac{":memory:", kPadState};
    ReplicaConfig all;
    all.seq_key = "all";
    all.origin = Origin::fixed("fold");
    auto r = mac.replica(all);
    CHECK(has(thrown([&] { mac.replica(channel("b", Origin::fixed("pippa"))); }),
              "only one on its connection"));
    all.seq_key = "b";
    all.origin = Origin::fixed("pippa");
    CHECK(has(thrown([&] { mac.replica(all); }), "only one on its connection"));
}

TEST_CASE("origins: a table created after the channels is partitioned too") {
    const std::set<std::string> tables = {"pad_state", "pad_log"};
    Database fold{":memory:", kPadState}, pippa{":memory:", kPadState}, mac{":memory:", kPadState};
    Master from_fold{fold.handle(), sender(Origin::fixed("fold"), "up", tables)};
    Master from_pippa{pippa.handle(), sender(Origin::fixed("pippa"), "up", tables)};
    auto in_fold = mac.replica(channel("fold", Origin::fixed("fold"), tables));
    auto in_pippa = mac.replica(channel("pippa", Origin::learn(), tables));
    pippa.exec("INSERT INTO pad_state VALUES (101, 'pippa', 'x')");
    pump({in_fold.hello()}, in_fold, direct(from_fold));
    pump({in_pippa.hello()}, in_pippa, direct(from_pippa));

    const std::string log = "SELECT id, sqlpipe_origin, line FROM pad_log ORDER BY id";
    SUBCASE("with an origin column") {
        for (auto* db : {&fold, &pippa, &mac}) {
            db->exec("CREATE TABLE pad_log (id INTEGER PRIMARY KEY, "
                     "sqlpipe_origin TEXT NOT NULL, line TEXT)");
        }
        fold.exec("INSERT INTO pad_log VALUES (1, 'fold', 'a')");
        pippa.exec("INSERT INTO pad_log VALUES (2, 'pippa', 'b')");
        for (int i = 0; i < 2; ++i) {
            // Each round would delete the other's rows were they not hidden.
            pump(in_fold.converge(), in_fold, direct(from_fold));
            pump(in_pippa.converge(), in_pippa, direct(from_pippa));
        }
        CHECK(text(mac, log) == "1|fold|a;2|pippa|b;");
        // Live, a changeset of the wrong origin is refused in the new table.
        Master plain{fold.handle(), [&] { auto c = publish(tables); c.seq_key = "p"; return c; }()};
        pump(in_fold.converge(), in_fold, direct(plain));
        fold.exec("INSERT INTO pad_log VALUES (3, 'pippa', 'forged')");
        CHECK(has(thrown([&] { deliver(plain, in_fold); }), "owns origin 'fold'"));
        CHECK(text(mac, log) == "1|fold|a;2|pippa|b;");
    }
    SUBCASE("the sender judges what was written before it first looked") {
        fold.exec("CREATE TABLE pad_log (id INTEGER PRIMARY KEY, "
                  "sqlpipe_origin TEXT NOT NULL, line TEXT)");
        fold.exec("INSERT INTO pad_log VALUES (3, 'pippa', 'forged')");
        CHECK(has(thrown([&] { from_fold.flush(); }), "'pad_log'"));
        fold.exec("DELETE FROM pad_log");
        CHECK(thrown([&] { from_fold.flush(); }) == "");
    }
    SUBCASE("without one, both channels would own it whole: refused") {
        for (auto* db : {&fold, &pippa, &mac}) {
            db->exec("CREATE TABLE pad_log (id INTEGER PRIMARY KEY, line TEXT)");
        }
        for (int i = 0; i < 2; ++i) {
            CHECK(has(thrown([&] { in_fold.converge(); }), "'pad_log' is brought in whole"));
        }
        // Altered to say who owns what, it is taken.
        for (auto* db : {&fold, &pippa, &mac}) {
            db->exec("ALTER TABLE pad_log ADD COLUMN sqlpipe_origin TEXT NOT NULL DEFAULT ''");
        }
        fold.exec("INSERT INTO pad_log VALUES (1, 'a', 'fold')");
        pump(in_fold.converge(), in_fold, direct(from_fold));
        CHECK(in_fold.state() == Replica::State::Live);
        CHECK(text(mac, log) == "1|fold|a;");
    }
}

TEST_CASE("origins: grants say what is bound, and what is refused and why") {
    Database mac{":memory:", kShared};
    Pad fold{"fold"}, imposter{"fold"};
    fold.set("page", "1");
    imposter.set("page", "2");
    auto in_fold = mac.replica(receiver("in_fold", Origin::learn()));
    auto in_new = mac.replica(receiver("in_new", Origin::learn()));
    // Nothing is known of either yet.
    CHECK(grants(mac) == "");
    pump(in_fold.converge(), in_fold, direct(fold.up));
    CHECK(grants(mac) == "mac|in_fold|pad_state|fold|bound;");

    // The same key again, on another channel: refused, and the table says so
    // to anyone who can read it, a subscriber included.
    int told = 0;
    auto sub = mac.subscribe("SELECT * FROM sqlpipe_origin_grant WHERE state = 'refused'",
                             [&](const QueryResult& r) { told = static_cast<int>(r.rows.size()); });
    CHECK(has(thrown([&] { pump(in_new.converge(), in_new, direct(imposter.up)); }),
              "bound to the channel on seq_key 'in_fold'"));
    CHECK(has(grants(mac), "mac|in_fold|pad_state|fold|bound;"));
    CHECK(has(grants(mac), "|in_new|"));
    CHECK(told == 1);
    CHECK(has(text(mac, "SELECT reason FROM sqlpipe_origin_grant WHERE state = 'refused'"),
              "in_fold"));
    CHECK(text(mac, kSlots) == "fold|page|1;");

    // The device takes a key of its own; the refusal goes with its cause.
    Pad fixed{"pippa"};
    fixed.set("page", "2");
    pump(in_new.converge(), in_new, direct(fixed.up));
    CHECK(grants(mac) == "mac|in_fold|pad_state|fold|bound;mac|in_new|pad_state|pippa|bound;");
    CHECK(told == 0);

    // A second channel of the same device, for other tables, is no imposter.
    mac.exec("CREATE TABLE pad_log (id INTEGER PRIMARY KEY, sqlpipe_origin TEXT, line TEXT)");
    CHECK(thrown([&] {
        mac.replica(receiver("log_fold", Origin::fixed("fold"), {"pad_log"})); }) == "");

    // A restart finds the grants as they are and writes nothing.
    MasterConfig mc;
    mc.seq_key = "out";
    mc.table_filter = kDown;
    Master out{mac.handle(), mc};
    { auto again = mac.replica(receiver("in_fold", Origin::learn())); }
    CHECK(out.flush().empty());
}

TEST_CASE("origins: a claim of another column is refused in the grant") {
    const std::string two = std::string(
        "CREATE TABLE t (id INTEGER PRIMARY KEY, a TEXT NOT NULL, b TEXT NOT NULL);") +
        origin_tables_sql();
    Database pad{":memory:", two}, mac{":memory:", two};
    auto mc = sender(Origin::fixed("fold"), "up", {"t", "sqlpipe_origin_claim"});
    mc.origin_columns = {{"t", "a"}};
    Master up{pad.handle(), mc};
    auto rc = receiver("in", Origin::learn(), {"t", "sqlpipe_origin_claim"});
    rc.origin_columns = {{"t", "b"}};
    auto in = mac.replica(rc);
    pump(in.converge(), in, direct(up));
    CHECK(grants(mac) == "mac|in|t|fold|refused;");
    CHECK(has(text(mac, "SELECT reason FROM sqlpipe_origin_grant"), "stamps column 'a'"));
}

TEST_CASE("origins: a sender with no key of its own takes the one it is offered") {
    Database mac{":memory:", kShared};
    MasterConfig mc;
    mc.seq_key = "out";
    mc.table_filter = kDown;
    Master out{mac.handle(), mc};
    auto in = mac.replica(receiver("in_7", Origin::allocate()));
    const std::string offered = text(mac, "SELECT origin FROM sqlpipe_origin_grant");
    CHECK(offered.size() == 37);  // a UUID and ';'
    CHECK(has(grants(mac), "|offered;"));

    Database pad{":memory:", kShared};
    Master up{pad.handle(), sender(Origin::granted("in_7"))};
    auto down = pad.replica(channel("down", Origin::except_granted("in_7"), kDown));
    CHECK(!up.origin());
    // With no origin it can say nothing.
    pad.exec("INSERT INTO pad_state VALUES (1, 'me', 'page', 'x')");
    CHECK(has(thrown([&] { up.flush(); }), "has no origin yet"));
    pad.exec("DELETE FROM pad_state");

    MasterView back{out, {}};
    pump(down.converge(), down, [&](const Message& m) { return back.handle_message(m); });
    REQUIRE(up.origin());
    const auto mine = *up.origin();
    CHECK(mine + ";" == offered);
    pad.exec("INSERT INTO pad_state VALUES (1, '" + mine + "', 'page', 'x')");
    pump(in.converge(), in, direct(up));
    CHECK(text(mac, "SELECT value FROM pad_state") == "x;");
    CHECK(grants(mac) == "mac|in_7|pad_state|" + mine + "|bound;");
    // Its own row coming back does not overwrite what it writes next.
    pad.exec("UPDATE pad_state SET value = 'y'");
    pump(down.converge(), down, [&](const Message& m) { return back.handle_message(m); });
    CHECK(text(pad, "SELECT value FROM pad_state") == "y;");

    // The receiver loses its database. The device keeps the identity its
    // rows carry, and the new receiver takes it over its own offer.
    Database mac2{":memory:", kShared};
    auto in2 = mac2.replica(receiver("in_7", Origin::allocate()));
    CHECK(!has(grants(mac2), mine));
    pump(in2.converge(), in2, direct(up));
    CHECK(grants(mac2) == "mac|in_7|pad_state|" + mine + "|bound;");
    CHECK(text(mac2, "SELECT value FROM pad_state") == "y;");
}

TEST_CASE("origins: configurations that cannot work say so") {
    Database db{":memory:", kShared};
    auto master = [&](Origin o) { return thrown([&] { Master{db.handle(), sender(o)}; }); };
    CHECK(has(master(Origin::learn()), "one origin this database writes"));
    CHECK(has(master(Origin::fixed("")), "not empty"));
    CHECK(has(thrown([&] { db.replica(channel("a", Origin::granted("x"))); }), "except_granted"));
    CHECK(has(thrown([&] { db.replica(channel("a", Origin::allocate())); }),
              "set ReplicaConfig::receiver"));
    // sqlpipe's own table in another shape.
    Database odd{":memory:", "CREATE TABLE sqlpipe_origin_claim (id INTEGER PRIMARY KEY, x TEXT);"};
    CHECK(has(thrown([&] { Master{odd.handle(), sender(Origin::fixed("a"), "up",
                                                       {"sqlpipe_origin_claim"})}; }),
              "origin_tables_sql()"));
    // A column that compares origins loosely would call two of them one.
    Database loose{":memory:", "CREATE TABLE t (id INTEGER PRIMARY KEY, "
                               "sqlpipe_origin TEXT COLLATE NOCASE);"};
    CHECK(has(thrown([&] { loose.replica(channel("a", Origin::fixed("x"), {"t"})); }),
              "no collation"));
    // On Postgres, or in a build without it, an origin is an error.
    for (const auto& why : {
             thrown([] { Master(static_cast<PGconn*>(nullptr), sender(Origin::fixed("a"))); }),
             thrown([] { Replica(static_cast<PGconn*>(nullptr),
                                 channel("a", Origin::learn())); })}) {
        CAPTURE(why);
        CHECK((has(why, "not supported on the Postgres engine") ||
               has(why, "without Postgres support")));
    }
    // The grants a receiver signs are its own rows: no sender may be it.
    CHECK(has(thrown([&] { db.replica(receiver("a", Origin::fixed("mac"), kDown)); }),
              "must not overlap"));
}

TEST_CASE("origins: stable_row_id is the same everywhere") {
    // Other languages work these out for themselves: the values are fixed.
    CHECK(stable_row_id({}) == 5472609002491880229);
    CHECK(stable_row_id({"fold", "dictation"}) != stable_row_id({"folddictation"}));
    CHECK(stable_row_id({"fold", "dictation"}) != stable_row_id({"foldd", "ictation"}));
    CHECK(stable_row_id({"fold", "dictation"}) == 2585921361421512308);
}

TEST_CASE("origins: the origin column changes under unflushed writes") {
    Pad fold{"fold"};
    Database mac{":memory:", kShared};
    auto in = mac.replica(receiver("in", Origin::fixed("fold")));
    pump(in.converge(), in, direct(fold.up));
    fold.set("page", "1");
    std::string column = "sqlpipe_origin_device";
    SUBCASE("renamed") {
        column = "sqlpipe_origin_dev";
        for (auto* db : {&fold.db, &mac}) {
            db->exec("ALTER TABLE pad_state RENAME COLUMN sqlpipe_origin_device TO " + column);
        }
    }
    SUBCASE("moved in the table") {
        for (auto* db : {&fold.db, &mac}) {
            db->exec("DROP TABLE pad_state; CREATE TABLE pad_state (id INTEGER PRIMARY KEY, "
                     "value TEXT, slot TEXT NOT NULL, sqlpipe_origin_device TEXT NOT NULL)");
        }
        fold.db.exec("INSERT INTO pad_state VALUES (1, '1', 'page', 'fold')");
    }
    CHECK(thrown([&] { fold.up.flush(); }) == "");
    pump(in.converge(), in, direct(fold.up));
    const std::string rows = "SELECT " + column + ", slot, value FROM pad_state";
    CHECK(text(mac, rows) == "fold|page|1;");
    CHECK(text(mac, "SELECT tbl, col FROM sqlpipe_origin_claim") == "pad_state|" + column + ";");
    // Judged, sent and owned by the column as it is now.
    fold.db.exec("INSERT INTO pad_state (id, slot, value, " + column +
                 ") VALUES (9, 'zoom', '1', 'pippa')");
    CHECK(has(thrown([&] { fold.up.flush(); }), "key 9"));
    fold.db.exec("UPDATE pad_state SET " + column + " = 'fold' WHERE id = 9");
    deliver(fold.up, in);
    CHECK(text(mac, rows + " ORDER BY slot") == "fold|page|1;fold|zoom|1;");
}

TEST_CASE("origins: a schema change does not lose sight of a row that strayed") {
    // No incoming channel: with one that may own the row, it is taken for
    // that channel's once what was written can no longer be read. It is
    // not sent either way.
    Database fold{":memory:", kShared};
    Master up{fold.handle(), sender(Origin::fixed("fold"))};
    up.flush();
    fold.exec("INSERT INTO pad_state VALUES (9, 'pippa', 'zoom', '1');"
                 "ALTER TABLE pad_state RENAME COLUMN sqlpipe_origin_device TO sqlpipe_origin_dev");
    CHECK(has(thrown([&] { up.flush(); }), "key 9"));
    CHECK(has(thrown([&] { up.flush(); }), "key 9"));
}

TEST_CASE("origins: a learning channel refuses a sender of several origins, and says so") {
    Database mac{":memory:", kShared}, both{":memory:", kShared};
    both.exec("INSERT INTO pad_state VALUES (1, 'a', 'page', '1'), (2, 'b', 'page', '2')");
    MasterConfig mc;
    mc.table_filter = kUp;
    Master from{both.handle(), mc};
    auto in = mac.replica(receiver("in", Origin::learn()));
    CHECK(has(thrown([&] { pump(in.converge(), in, direct(from)); }), "carries one origin"));
    CHECK(text(mac, kSlots) == "");
    CHECK(has(text(mac, "SELECT reason FROM sqlpipe_origin_grant"), "several origins"));
}

TEST_CASE("origins: a view of a sender shows no more than the sender's origin") {
    Database relay{":memory:", kShared};
    relay.exec("INSERT INTO pad_state VALUES (1, 'fold', 'page', 'a'), (2, 'pippa', 'page', 'x')");
    Master up{relay.handle(), sender(Origin::fixed("fold"))};
    Database whole{":memory:", kShared};
    ReplicaConfig rc;
    rc.table_filter = kUp;
    auto in = whole.replica(rc);
    // What the replica asks for is narrowed, not widened, by being asked.
    Scope wanted;
    wanted.whole("pad_state");
    in.set_scope(wanted);
    MasterView view{up, {}};
    pump(in.converge(), in, [&](const Message& m) { return view.handle_message(m); });
    CHECK(text(whole, kSlots) == "fold|page|a;");
    relay.exec("UPDATE pad_state SET value = 'b' WHERE id = 1");
    for (const auto& m : view.filter(up.flush())) in.handle_message(m.msg);
    CHECK(text(whole, kSlots) == "fold|page|b;");
}

TEST_CASE("origins: a granted origin is kept, and publishes the rows already here") {
    Database mac{":memory:", kShared}, pad{":memory:", kShared};
    MasterConfig mc;
    mc.seq_key = "out";
    mc.table_filter = kDown;
    Master out{mac.handle(), mc};
    // With no claims to send, nothing but the notice says rows were there.
    auto tables = kUp;
    SUBCASE("claiming") {}
    SUBCASE("not claiming") { tables = {"pad_state"}; }
    auto in = mac.replica(receiver("in_7", Origin::allocate(), tables));
    auto uuid = text(mac, "SELECT origin FROM sqlpipe_origin_grant");
    uuid.pop_back();
    // Rows from before the device knew who it is.
    pad.exec("INSERT INTO pad_state VALUES (1, '" + uuid + "', 'page', 'x')");
    MasterView back{out, {}};
    {
        Master up{pad.handle(), sender(Origin::granted("in_7"), "up", tables)};
        auto down = pad.replica(channel("down", Origin::except_granted("in_7"), kDown));
        pump(in.converge(), in, direct(up));
        CHECK(in.state() == Replica::State::Live);
        CHECK(text(mac, kSlots) == "");
        // A return path that brings no grant does not know which rows are
        // this device's, and drops none.
        SUBCASE("told at once") {}
        SUBCASE("told late") {
            // One of these came from another device and is gone from the hub
            // since; one came from nowhere.
            mac.exec("UPDATE sqlpipe_origin_grant SET channel = 'later'");
            mac.exec("INSERT INTO pad_state VALUES (2, 'gone', 'page', 'old')");
            round(down, back);
            CHECK(text(pad, "SELECT value FROM pad_state") == "x;old;");
            pad.exec("INSERT INTO pad_state VALUES (3, 'pippa', 'draft', 'only copy')");
            mac.exec("DELETE FROM pad_state WHERE id = 2");
            round(down, back);
            CHECK(down.state() == Replica::State::Live);
            CHECK(!up.origin());
            CHECK(text(pad, "SELECT value FROM pad_state") == "x;only copy;");
            mac.exec("UPDATE sqlpipe_origin_grant SET channel = 'in_7'");
            CHECK(has(thrown([&] { round(down, back); }), "key 3"));
            pad.exec("DELETE FROM pad_state WHERE id = 3");
        }
        round(down, back);
        CHECK(text(pad, "SELECT value FROM pad_state") == "x;");
        // The hub, live, is told there is more than changesets will bring.
        for (const auto& m : up.flush()) {
            auto hr = in.handle_message(m.msg);
            pump(hr.messages, in, direct(up));
        }
        CHECK(text(mac, "SELECT value FROM pad_state") == "x;");
    }
    // The hub forgets and offers another. The device is who it was.
    pad.exec("UPDATE sqlpipe_origin_grant SET origin = 'someone-else'");
    Master up{pad.handle(), sender(Origin::granted("in_7"))};
    CHECK(up.origin() == uuid);
}

// ── What a channel can prove (Grok round 1) ──────────────────────────
// A round removes a row because the master does not have it. That means
// "deleted" only of a row a channel brought here.

namespace {

ReplicaConfig logged(ReplicaConfig rc, std::string& log) {
    rc.on_log = [&log](LogLevel level, std::string_view line) {
        if (level >= LogLevel::Warn) log += std::string(line) + "\n";
    };
    return rc;
}

/// A database file two connections can open.
struct TempDb {
    std::string path = (std::filesystem::temp_directory_path() /
        ("sqlpipe_origins_" + std::to_string(std::random_device{}()) + ".db")).string();
    ~TempDb() {
        std::error_code ignored;
        for (const char* end : {"", "-wal", "-shm", "-journal"}) {
            std::filesystem::remove(path + end, ignored);
        }
    }
};

} // namespace

TEST_CASE("origins: a round does not delete a row no channel brought in") {
    Database mac{":memory:", kShared};
    mac.exec("INSERT INTO pad_state VALUES (101, 'pippa', 'page', '3')");
    Master out{mac.handle(), hub_out()};
    MasterView back{out, {}};
    TempDb file;
    Database pad{file.path, kShared};
    const std::string stray = "INSERT INTO pad_state VALUES (7, 'pippa', 'draft', 'only copy')";
    // The two ways the sender's own check never sees it.
    SUBCASE("written before the Master was made") { pad.exec(stray); }
    SUBCASE("written on another connection") {}
    std::string log;
    auto mc = sender(Origin::fixed("fold"));
    mc.on_log = [&](LogLevel level, std::string_view line) {
        if (level >= LogLevel::Warn) log += std::string(line) + "\n";
    };
    Master up{pad.handle(), mc};
    auto down = pad.replica(channel("down", Origin::except("fold"), kDown));
    Database(file.path).exec("INSERT OR IGNORE" + stray.substr(6));

    // The sender sends what is its own, and names what it does not.
    CHECK(thrown([&] { up.flush(); }) == "");
    CHECK(has(log, "key 7"));
    CHECK(has(log, "'pippa'"));
    Database(file.path).exec("INSERT INTO pad_state VALUES (8, 'pippa', 'other', 'x')");
    up.flush();
    CHECK(has(log, "2 rows"));
    pad.exec("DELETE FROM pad_state WHERE id = 8");

    auto error = thrown([&] { round(down, back); });
    CHECK(has(error, "pad_state"));
    CHECK(has(error, "key 7"));
    CHECK(has(error, "'pippa'"));
    CHECK(down.state() != Replica::State::Live);
    CHECK(text(pad, "SELECT value FROM pad_state WHERE id = 7") == "only copy;");
    // It stays refused, by a replica made again too.
    {
        auto again = pad.replica(channel("down", Origin::except("fold"), kDown));
        CHECK(has(thrown([&] { round(again, back); }), "key 7"));
    }
    CHECK(text(pad, "SELECT value FROM pad_state WHERE id = 7") == "only copy;");

    // Put right, the round completes and the row goes up.
    pad.exec("UPDATE pad_state SET sqlpipe_origin_device = 'fold' WHERE id = 7");
    round(down, back);
    CHECK(down.state() == Replica::State::Live);
    CHECK(text(pad, kSlots) == "fold|draft|only copy;pippa|page|3;");
    auto in = mac.replica(receiver("in", Origin::fixed("fold")));
    pump(in.converge(), in, direct(up));
    CHECK(text(mac, kSlots) == "fold|draft|only copy;pippa|page|3;");
}

TEST_CASE("origins: rows a channel brought go when the hub drops them, after a restart too") {
    Database mac{":memory:", kShared}, pad{":memory:", kShared};
    mac.exec("INSERT INTO pad_state VALUES (101, 'pippa', 'page', '3'), (102, 'pippa', 'zoom', '1'), "
             "(103, 'pippa', 'tab', '1')");
    // 102 is here already, as the hub has it: what a round finds the same
    // the hub has too, so it is no only copy.
    pad.exec("INSERT INTO pad_state VALUES (102, 'pippa', 'zoom', '1')");
    Master out{mac.handle(), hub_out()};
    MasterView back{out, {}};
    {
        auto down = pad.replica(channel("down", Origin::except("fold"), kDown));
        round(down, back);
        CHECK(down.state() == Replica::State::Live);
        // Live, a row comes and a row goes.
        mac.exec("INSERT INTO pad_state VALUES (104, 'pippa', 'new', '1')");
        mac.exec("DELETE FROM pad_state WHERE id = 103");
        for (const auto& m : back.filter(out.flush())) down.handle_message(m.msg);
        CHECK(text(pad, "SELECT id FROM pad_state ORDER BY id") == "101;102;104;");
    }
    mac.exec("DELETE FROM pad_state WHERE id IN (101, 102, 104)");
    // Deleted here as well, and its key then used for a row of this side's:
    // what was brought is gone, and the round before notices.
    auto down = pad.replica(channel("down", Origin::except("fold"), kDown));
    pad.exec("DELETE FROM pad_state WHERE id = 101");
    round(down, back);
    CHECK(down.state() == Replica::State::Live);
    CHECK(text(pad, kSlots) == "");
    pad.exec("INSERT INTO pad_state VALUES (101, 'pippa', 'page', 'draft')");
    CHECK(has(thrown([&] { round(down, back); }), "key 101"));
    CHECK(text(pad, "SELECT value FROM pad_state") == "draft;");
}

TEST_CASE("origins: a row written while a round is under way is not taken for the hub's") {
    Database mac{":memory:", kShared}, pad{":memory:", kShared};
    mac.exec("INSERT INTO pad_state VALUES (101, 'pippa', 'page', '3')");
    Master out{mac.handle(), hub_out()};
    MasterView back{out, {}};
    auto down = pad.replica(channel("down", Origin::except("fold"), kDown));
    pump(down.converge(), down, [&](const Message& m) { return back.handle_message(m); },
         [&](const Message& m) {
             if (std::holds_alternative<DiffReadyMsg>(m)) {
                 pad.exec("INSERT INTO pad_state VALUES (7, 'pippa', 'draft', 'only copy')");
             }
         });
    REQUIRE(down.state() == Replica::State::Live);
    CHECK(has(thrown([&] { round(down, back); }), "key 7"));
    CHECK(text(pad, "SELECT value FROM pad_state WHERE id = 7") == "only copy;");
}

TEST_CASE("origins: a hub's own row is not a pad's to drop") {
    // The class, on the receiving side: the Mac wrote a row under the Fold's
    // name, and the Fold does not have it.
    Pads p;
    p.mac.exec("INSERT INTO pad_state VALUES (9, 'fold', 'only copy')");
    CHECK(has(thrown([&] {
        pump(p.in_fold.converge(), p.in_fold, direct(p.from_fold)); }), "key 9"));
    CHECK(rows(p.mac) == "1:fold:a;2:fold:b;3:fold:c;9:fold:only copy;101:pippa:x;102:pippa:y;");
    // One the Fold did send still goes.
    p.mac.exec("DELETE FROM pad_state WHERE id = 9");
    p.fold.exec("DELETE FROM pad_state WHERE id = 1");
    (void)p.from_fold.flush();
    pump(p.in_fold.converge(), p.in_fold, direct(p.from_fold));
    CHECK(rows(p.mac) == "2:fold:b;3:fold:c;101:pippa:x;102:pippa:y;");
}

TEST_CASE("origins: clearing after a refused diff keeps the rows no channel brought in") {
    // The row that clashes with the hub's is this side's only copy: clearing
    // makes no room for the hub's by dropping it.
    Database mac{":memory:", kShared}, pad{":memory:", kShared};
    mac.exec("INSERT INTO pad_state VALUES (101, 'pippa', 'page', '3')");
    Master out{mac.handle(), hub_out()};
    MasterView back{out, {}};
    auto down = pad.replica(channel("down", Origin::except("fold"), kDown));
    auto error = thrown([&] {
        pump(down.converge(), down, [&](const Message& m) { return back.handle_message(m); },
             [&, once = false](const Message& m) mutable {
                 if (std::holds_alternative<DiffReadyMsg>(m) && !std::exchange(once, true)) {
                     pad.exec("INSERT INTO pad_state VALUES (7, 'pippa', 'page', 'only copy')");
                 }
             });
    });
    CHECK(has(error, "key 7"));
    CHECK(text(pad, "SELECT id, value FROM pad_state") == "7|only copy;");
}

TEST_CASE("origins: the hub's row does not take the place of one it did not bring") {
    Database mac{":memory:", kShared}, pad{":memory:", kShared};
    mac.exec("INSERT INTO pad_state VALUES (101, 'pippa', 'page', '3')");
    pad.exec("INSERT INTO pad_state VALUES (101, 'pippa', 'page', 'mine')");
    Master out{mac.handle(), hub_out()};
    MasterView back{out, {}};
    std::string log;
    auto down = pad.replica(logged(channel("down", Origin::except("fold"), kDown), log));
    auto error = thrown([&] { round(down, back); });
    CHECK(has(error, "another version"));
    CHECK(has(error, "key 101"));
    CHECK(has(error, "'pippa'"));
    CHECK(down.state() != Replica::State::Live);
    CHECK(text(pad, kSlots) == "pippa|page|mine;");
    pad.exec("DELETE FROM pad_state WHERE id = 101");
    round(down, back);
    CHECK(text(pad, kSlots) == "pippa|page|3;");
    // One it brought is replaced without a word.
    log.clear();
    mac.exec("UPDATE pad_state SET value = '4' WHERE id = 101");
    round(down, back);
    CHECK(text(pad, kSlots) == "pippa|page|4;");
    CHECK(log == "");
}

TEST_CASE("origins: a grant is learned beside rows of the origin it grants") {
    // The device sent rows, then lost its database. The hub offers what it
    // always did, and holds those rows.
    Database mac{":memory:", kShared}, pad{":memory:", kShared};
    Master out{mac.handle(), hub_out()};
    auto in = mac.replica(receiver("in_7", Origin::allocate()));
    auto uuid = text(mac, "SELECT origin FROM sqlpipe_origin_grant");
    uuid.pop_back();
    mac.exec("INSERT INTO pad_state VALUES (1, '" + uuid + "', 'page', 'x'), "
             "(101, 'pippa', 'page', '3')");
    MasterView back{out, {}};
    const auto rc = channel("down", Origin::except_granted("in_7"), kDown);
    {
        auto down = pad.replica(rc);
        CHECK(thrown([&] { round(down, back); }) == "");
        CHECK(down.state() == Replica::State::Live);
        CHECK(text(pad, "SELECT id, value FROM pad_state") == "101|3;");
        // Live, on a view that was not told which rows to leave out.
        mac.exec("UPDATE pad_state SET value = 'echo' WHERE id = 1");
        mac.exec("UPDATE pad_state SET value = '4' WHERE id = 101");
        CHECK(thrown([&] {
            for (const auto& m : back.filter(out.flush())) down.handle_message(m.msg); }) == "");
        CHECK(text(pad, "SELECT id, value FROM pad_state") == "101|4;");
    }
    // Kept: a replica made again knows it before the hub says anything, and
    // so does the Master.
    CHECK(has(text(pad, "SELECT value FROM _sqlpipe_meta"), uuid));
    auto again = pad.replica(rc);
    std::size_t own = 0;
    pump(again.converge(), again, [&](const Message& m) { return back.handle_message(m); },
         [&](const Message& m) {
             if (auto* d = std::get_if<DiffReadyMsg>(&m)) own += !d->patchset.empty();
         });
    CHECK(again.state() == Replica::State::Live);
    CHECK(own == 0);
    Master up{pad.handle(), sender(Origin::granted("in_7"))};
    CHECK(up.origin() == uuid);
}

TEST_CASE("origins: before its grant a return path writes over nothing it did not bring") {
    Database mac{":memory:", kShared}, pad{":memory:", kShared};
    Master out{mac.handle(), hub_out()};
    MasterView back{out, {}};
    // The hub has an older copy of what may be this device's own row.
    mac.exec("INSERT INTO pad_state VALUES (1, 'u', 'page', 'old'), (2, 'v', 'page', 'v1')");
    pad.exec("INSERT INTO pad_state VALUES (1, 'u', 'page', 'new')");
    const auto rc = channel("down", Origin::except_granted("in_7"), kDown);
    auto down = pad.replica(rc);
    auto error = thrown([&] { round(down, back); });
    CHECK(has(error, "key 1"));
    CHECK(has(error, "in_7"));
    CHECK(text(pad, "SELECT value FROM pad_state") == "new;");
    // The grant says it is: the round completes and leaves it.
    mac.exec("INSERT INTO sqlpipe_origin_grant VALUES (5, 'mac', 'in_7', 'pad_state', "
             "'sqlpipe_origin_device', 'u', 'offered', '')");
    round(down, back);
    CHECK(down.state() == Replica::State::Live);
    CHECK(text(pad, "SELECT value FROM pad_state ORDER BY id") == "new;v1;");
}

TEST_CASE("origins: a binding commits with the rows that made it, or not at all") {
    Database mac{":memory:", kShared}, pad{":memory:", kShared}, other{":memory:", kShared};
    // The hub's tables refuse the sender's rows: (origin, slot) is taken by
    // a row of the same name nobody brought.
    mac.exec("INSERT INTO pad_state VALUES (9, 'fold', 'page', 'local')");
    pad.exec("INSERT INTO pad_state VALUES (1, 'fold', 'page', 'x')");
    MasterConfig mc;
    mc.table_filter = kUp;
    Master from{pad.handle(), mc};
    auto in = mac.replica(receiver("in", Origin::learn()));
    CHECK(has(thrown([&] { pump(in.converge(), in, direct(from)); }), "UNIQUE"));
    CHECK(text(mac, "SELECT value FROM pad_state") == "local;");
    CHECK(text(mac, "SELECT key FROM _sqlpipe_meta WHERE key LIKE 'origin%'") == "");
    CHECK(grants(mac) == "");
    // Nothing holds the name: another channel may have it.
    mac.exec("DELETE FROM pad_state");
    auto next = mac.replica(receiver("next", Origin::learn()));
    pump(next.converge(), next, direct(from));
    CHECK(next.state() == Replica::State::Live);
    CHECK(text(mac, "SELECT value FROM pad_state") == "x;");
}

TEST_CASE("origins: a sender does not learn its way over rows already here") {
    // The hub writes as 'mac' without a Master that claims it. A sender that
    // says it is 'mac' too, with the same key, is refused.
    Database mac{":memory:", kShared}, pad{":memory:", kShared};
    mac.exec("INSERT INTO pad_state VALUES (1, 'mac', 'page', 'local')");
    pad.exec("INSERT INTO pad_state VALUES (1, 'mac', 'page', 'x')");
    MasterConfig mc;
    mc.table_filter = kUp;
    Master from{pad.handle(), mc};
    auto in = mac.replica(receiver("in", Origin::learn()));
    CHECK(has(thrown([&] { pump(in.converge(), in, direct(from)); }), "key 1"));
    CHECK(text(mac, "SELECT value FROM pad_state") == "local;");
}

TEST_CASE("origins: a claim goes with the column it names") {
    Pad fold{"fold"};
    const std::string claims = "SELECT tbl, col FROM sqlpipe_origin_claim";
    CHECK(text(fold.db, claims) == "pad_state|sqlpipe_origin_device;");
    fold.db.exec("DROP TABLE pad_state; CREATE TABLE pad_state (id INTEGER PRIMARY KEY, v TEXT)");
    fold.up.flush();
    CHECK(text(fold.db, claims) == "");
}

TEST_CASE("origins: a row with no origin is named, not passed over") {
    const std::string nullable =
        "CREATE TABLE pad_state (id INTEGER PRIMARY KEY, sqlpipe_origin_device TEXT, page TEXT);";
    Database pad{":memory:", nullable}, mac{":memory:", nullable};
    pad.exec("INSERT INTO pad_state VALUES (1, 'fold', 'a'), (2, NULL, 'b'), (3, NULL, 'c')");
    std::string log;
    auto mc = sender(Origin::fixed("fold"), "up", {"pad_state"});
    mc.on_log = [&](LogLevel level, std::string_view line) {
        if (level >= LogLevel::Warn) log += std::string(line) + "\n";
    };
    Master up{pad.handle(), mc};
    CHECK(has(log, "key 2"));
    CHECK(has(log, "2 rows"));
    CHECK(has(log, "NULL"));
    // On the receiving side too, once and not every round.
    mac.exec("INSERT INTO pad_state VALUES (5, NULL, 'x')");
    std::string hub;
    auto in = mac.replica(logged(channel("in", Origin::fixed("fold")), hub));
    pump(in.converge(), in, direct(up));
    CHECK(has(hub, "key 5"));
    hub.clear();
    pump(in.converge(), in, direct(up));
    CHECK(hub == "");
    CHECK(text(mac, "SELECT id FROM pad_state ORDER BY id") == "1;5;");
}

TEST_CASE("origins: a grant two receivers dispute is not taken from either") {
    Database mac{":memory:", kShared}, pad{":memory:", kShared};
    mac.exec("INSERT INTO sqlpipe_origin_grant VALUES "
             "(5, 'mac', 'in_7', 'pad_state', 'sqlpipe_origin_device', 'u', 'offered', ''), "
             "(6, 'nas', 'in_7', 'pad_state', 'sqlpipe_origin_device', 'v', 'offered', '')");
    Master out{mac.handle(), hub_out()};
    MasterView back{out, {}};
    auto down = pad.replica(channel("down", Origin::except_granted("in_7"), kDown));
    CHECK(has(thrown([&] { round(down, back); }), "name the channels apart"));
}

TEST_CASE("origins: a live row is one the channel brought, and goes when its sender drops it") {
    // Over a plain Master, whose changesets are not a view's shares.
    Pads p;
    p.fold.exec("INSERT INTO pad_state VALUES (4, 'fold', 'd')");
    deliver(p.from_fold, p.in_fold);
    p.fold.exec("DELETE FROM pad_state WHERE id = 4");
    (void)p.from_fold.flush();
    CHECK(thrown([&] { pump(p.in_fold.converge(), p.in_fold, direct(p.from_fold)); }) == "");
    CHECK(rows(p.mac) == kBoth);
}

TEST_CASE("origins: a later round looks at what was written since the last") {
    // The same Replica, whose kept hashes let it read only what changed.
    Database mac{":memory:", kShared}, pad{":memory:", kShared};
    mac.exec("INSERT INTO pad_state VALUES (101, 'pippa', 'page', '3')");
    Master out{mac.handle(), hub_out()};
    MasterView back{out, {}};
    auto down = pad.replica(channel("down", Origin::except("fold"), kDown));
    round(down, back);
    // A row both sides came by apart is the hub's too: it goes when the hub
    // drops it.
    const std::string both = "INSERT INTO pad_state VALUES (102, 'pippa', 'zoom', '1')";
    mac.exec(both);
    pad.exec(both);
    round(down, back);
    CHECK(text(pad, "SELECT id FROM pad_state ORDER BY id") == "101;102;");
    mac.exec("DELETE FROM pad_state");
    pad.exec("DELETE FROM pad_state WHERE id = 101");
    CHECK(thrown([&] { round(down, back); }) == "");
    CHECK(text(pad, kSlots) == "");
    // 101 went on both sides before that round, which forgot it.
    pad.exec("INSERT INTO pad_state VALUES (101, 'pippa', 'page', 'draft')");
    CHECK(has(thrown([&] { round(down, back); }), "key 101"));
    CHECK(text(pad, "SELECT value FROM pad_state") == "draft;");
}

// ── The proof is of the row, not of its key (Grok round 2) ───────────
// What a channel brought is known by its content. A row that has taken the
// key since, however it came there, is not what the sender had.

namespace {

/// A hub with two of Pippa's rows, and a pad that has taken both.
struct Mirror {
    Database mac{":memory:", kShared};
    Master out{mac.handle(), hub_out()};
    MasterView back{out, {}};
    TempDb file;
    std::optional<Database> pad;
    std::optional<Replica> down;

    Mirror() {
        mac.exec("INSERT INTO pad_state VALUES (101, 'pippa', 'page', '3'), (102, 'pippa', 'zoom', '1')");
        pad.emplace(file.path, kShared);
        open();
        converge();
        REQUIRE(down->state() == Replica::State::Live);
    }
    void open(Origin origin = Origin::except("fold"), const std::string& key = "down",
              std::set<std::string> tables = kDown) {
        down.reset();
        down.emplace(pad->replica(channel(key, std::move(origin), std::move(tables))));
    }
    void converge() { round(*down, back); }
    std::string held() { return text(*pad, "SELECT id, value FROM pad_state ORDER BY id"); }
    std::string records() {
        return text(*pad, "SELECT tbl, key FROM _sqlpipe_brought ORDER BY tbl, key");
    }
    /// The round refuses, by name, and `row` is still there.
    void refuses(int key, const std::string& value) {
        const auto error = thrown([&] { converge(); });
        CHECK(has(error, "'pad_state'"));
        CHECK(has(error, "key " + std::to_string(key)));
        CHECK(has(error, "'pippa'"));
        CHECK(down->state() != Replica::State::Live);
        CHECK(text(*pad, "SELECT value FROM pad_state WHERE id = " + std::to_string(key)) ==
              value + ";");
    }
};

} // namespace

TEST_CASE("origins: a row that took the key of one brought here is not the sender's") {
    const std::string kDraft = "INSERT INTO pad_state VALUES (101, 'pippa', 'page', 'draft');";
    const std::string kRest = "INSERT INTO pad_state VALUES (102, 'pippa', 'zoom', '1');";
    auto create = std::string(kShared).substr(kShared.find("CREATE TABLE pad_state"));
    create = create.substr(0, create.find(';') + 1);
    const std::string swap = "BEGIN; DELETE FROM pad_state WHERE id = 101;" + kDraft + "COMMIT;";
    using Do = std::function<void(Mirror&)>;
    const std::vector<std::pair<std::string, Do>> hows = {
        {"replaced in one transaction", [&](Mirror& m) { m.pad->exec(swap); }},
        {"replaced on another connection", [&](Mirror& m) { Database(m.file.path).exec(swap); }},
        {"REPLACE", [&](Mirror& m) { m.pad->exec("INSERT OR REPLACE" + kDraft.substr(6)); }},
        {"edited", [&](Mirror& m) {
            m.pad->exec("UPDATE pad_state SET value = 'draft' WHERE id = 101"); }},
        {"table dropped and made again", [&](Mirror& m) {
            m.pad->exec("DROP TABLE pad_state;" + create + kDraft + kRest); }},
        {"table renamed and made again", [&](Mirror& m) {
            m.pad->exec("ALTER TABLE pad_state RENAME TO pad_old;" + create + kDraft + kRest); }},
    };
    const std::vector<std::pair<std::string, Do>> thens = {
        {"the same replica", [](Mirror&) {}},
        {"reopened", [](Mirror& m) {
            m.down.reset(); m.pad.reset(); m.pad.emplace(m.file.path); m.open(); }},
        {"out of the filter for a while", [](Mirror& m) {
            m.open(Origin::except("fold"), "down", {"sqlpipe_origin_claim", "sqlpipe_origin_grant"});
            m.open(); }},
        {"another channel", [](Mirror& m) { m.open(Origin::fixed("pippa"), "pippa"); }},
    };
    for (const auto& [how, replace] : hows) {
        for (const auto& [then, reopen] : thens) {
            for (const bool dropped : {true, false}) {
                CAPTURE(how);
                CAPTURE(then);
                CAPTURE(dropped);
                Mirror m;
                replace(m);
                reopen(m);
                m.mac.exec(dropped ? "DELETE FROM pad_state WHERE id = 101"
                                   : "UPDATE pad_state SET value = '4' WHERE id = 101");
                m.refuses(101, "draft");
                m.refuses(101, "draft");
                // Put right, the round completes, and the other row was
                // the sender's all along.
                m.pad->exec("DELETE FROM pad_state WHERE id = 101");
                m.mac.exec("DELETE FROM pad_state WHERE id = 102");
                CHECK(thrown([&] { m.converge(); }) == "");
                CHECK(m.down->state() == Replica::State::Live);
                CHECK(m.held() == (dropped ? "" : "101|4;"));
            }
        }
    }
}

TEST_CASE("origins: a row edited and put back as it was brought is the sender's again") {
    Mirror m;
    m.pad->exec("UPDATE pad_state SET value = 'draft' WHERE id = 101");
    m.mac.exec("DELETE FROM pad_state WHERE id = 101");
    m.refuses(101, "draft");
    m.pad->exec("UPDATE pad_state SET value = '3' WHERE id = 101");
    m.converge();
    CHECK(m.held() == "102|1;");
}

TEST_CASE("origins: a hub's row in the place of one pad's is not another pad's to drop") {
    Pads p;
    p.mac.exec("BEGIN; DELETE FROM pad_state WHERE id = 2;"
               "INSERT INTO pad_state VALUES (2, 'pippa', 'draft'); COMMIT");
    auto error = thrown([&] { pump(p.in_pippa.converge(), p.in_pippa, direct(p.from_pippa)); });
    CHECK(has(error, "key 2"));
    CHECK(has(error, "'pippa'"));
    CHECK(rows(p.mac) == "1:fold:a;2:pippa:draft;3:fold:c;101:pippa:x;102:pippa:y;");
}

TEST_CASE("origins: clearing keeps a row that took the key of one brought here") {
    Mirror m;
    m.mac.exec("INSERT INTO pad_state VALUES (103, 'pippa', 'new', 'x')");
    // After the hashes are taken, so that the round does not name it: the
    // hub's row clashes with it, and the tables are cleared.
    auto error = thrown([&] {
        pump(m.down->converge(), *m.down, [&](const Message& q) { return m.back.handle_message(q); },
             [&, once = false](const Message& a) mutable {
                 if (std::holds_alternative<DiffReadyMsg>(a) && !std::exchange(once, true)) {
                     m.pad->exec("UPDATE pad_state SET slot = 'new', value = 'draft' WHERE id = 102");
                 }
             });
    });
    CHECK(has(error, "key 102"));
    CHECK(m.held() == "102|draft;");
}

TEST_CASE("origins: a round proves the rows it compared, not those there when it ends") {
    Database mac{":memory:", kShared}, pad{":memory:", kShared};
    mac.exec("INSERT INTO pad_state VALUES (102, 'pippa', 'zoom', '1')");
    pad.exec("INSERT INTO pad_state VALUES (102, 'pippa', 'zoom', '1')");
    Master out{mac.handle(), hub_out()};
    MasterView back{out, {}};
    auto down = pad.replica(channel("down", Origin::except("fold"), kDown));
    const auto serve = [&](const Message& m) { return back.handle_message(m); };
    SUBCASE("edited after the hashes went") {
        pump(down.converge(), down, serve, [&](const Message& m) {
            if (std::holds_alternative<DiffReadyMsg>(m)) {
                pad.exec("UPDATE pad_state SET value = 'draft' WHERE id = 102");
            }
        });
    }
    SUBCASE("what the first hashes said, the second took back") {
        pad.exec("UPDATE pad_state SET value = 'draft' WHERE id = 102");
        pump(down.converge(), down, serve, [&](const Message& m) {
            if (std::holds_alternative<NeedBucketsMsg>(m)) {
                pad.exec("UPDATE pad_state SET value = '1' WHERE id = 102");
            }
        });
        pad.exec("UPDATE pad_state SET value = 'draft' WHERE id = 102");
    }
    REQUIRE(down.state() == Replica::State::Live);
    mac.exec("DELETE FROM pad_state WHERE id = 102");
    CHECK(has(thrown([&] { round(down, back); }), "key 102"));
    CHECK(text(pad, "SELECT value FROM pad_state") == "draft;");
}

TEST_CASE("origins: a live change proves only the row the sender has") {
    // Over a plain Master, whose changesets say only what changed.
    Database pippa{":memory:", kPadState}, mac{":memory:", kPadState};
    pippa.exec("INSERT INTO pad_state VALUES (101, 'pippa', 'x'), (102, 'pippa', 'y')");
    mac.exec("ALTER TABLE pad_state ADD COLUMN note TEXT");
    pippa.exec("ALTER TABLE pad_state ADD COLUMN note TEXT");
    Master from{pippa.handle(), publish()};
    auto rc = channel("in", Origin::fixed("pippa"));
    rc.on_conflict = [](ConflictType, const ChangeEvent&) { return ConflictAction::Omit; };
    auto in = mac.replica(rc);
    pump(in.converge(), in, direct(from));
    const std::string all = "SELECT id, page, note FROM pad_state ORDER BY id";

    // As brought, and updated: it is the sender's to drop.
    pippa.exec("UPDATE pad_state SET page = 'y2' WHERE id = 102");
    deliver(from, in);
    pippa.exec("DELETE FROM pad_state WHERE id = 102");
    (void)from.flush();
    pump(in.converge(), in, direct(from));
    CHECK(text(mac, all) == "101|x|;");

    SUBCASE("an update beside a local edit") {
        mac.exec("UPDATE pad_state SET note = 'draft' WHERE id = 101");
        pippa.exec("UPDATE pad_state SET page = 'x2' WHERE id = 101");
        deliver(from, in);
        CHECK(text(mac, all) == "101|x2|draft;");
        pippa.exec("DELETE FROM pad_state WHERE id = 101");
    }
    SUBCASE("an insert left out for the row in its place") {
        mac.exec("INSERT INTO pad_state VALUES (103, 'pippa', 'mine', 'draft')");
        pippa.exec("INSERT INTO pad_state VALUES (103, 'pippa', 'z', NULL)");
        deliver(from, in);
        CHECK(in.state() == Replica::State::Live);
        CHECK(text(mac, all) == "101|x|;103|mine|draft;");
        pippa.exec("DELETE FROM pad_state WHERE id = 103");
    }
    (void)from.flush();
    const auto before = text(mac, all);
    CHECK(has(thrown([&] { pump(in.converge(), in, direct(from)); }), "does not have the row"));
    CHECK(text(mac, all) == before);
}

TEST_CASE("origins: a row both sides came by apart, sent again, is taken") {
    Mirror m;
    const std::string both = "INSERT INTO pad_state VALUES (103, 'pippa', 'new', 'x')";
    m.pad->exec(both);
    m.mac.exec(both);
    CHECK(thrown([&] {
        for (const auto& o : m.back.filter(m.out.flush())) m.down->handle_message(o.msg); }) == "");
    CHECK(m.down->state() == Replica::State::Live);
    m.mac.exec("DELETE FROM pad_state WHERE id = 103");
    m.converge();
    CHECK(m.held() == "101|3;102|1;");
}

TEST_CASE("origins: what was brought is still known when both sides change the schema") {
    Mirror m;
    m.mac.exec("INSERT INTO pad_state VALUES (103, 'pippa', 'tab', '1'), (104, 'pippa', 'new', '1')");
    m.converge();
    const auto both = [&](const std::string& ddl) { m.mac.exec(ddl); m.pad->exec(ddl); };
    SUBCASE("a column added") {
        // While the pad is away, as when an application is upgraded.
        m.down.reset();
        both("ALTER TABLE pad_state ADD COLUMN size INTEGER NOT NULL DEFAULT 7;"
             "ALTER TABLE pad_state ADD COLUMN hint TEXT DEFAULT 'a';"
             "ALTER TABLE pad_state ADD COLUMN more");
        m.pad->exec("UPDATE pad_state SET hint = 'A' WHERE id = 103");
        m.pad->exec("UPDATE pad_state SET value = 'draft' WHERE id = 104");
        m.open();
    }
    SUBCASE("a column added while the replica lives") {
        both("ALTER TABLE pad_state ADD COLUMN size INTEGER NOT NULL DEFAULT 7");
        m.pad->exec("UPDATE pad_state SET size = 8 WHERE id = 103");
        m.pad->exec("UPDATE pad_state SET value = 'draft' WHERE id = 104");
    }
    SUBCASE("a column dropped: the next round proves again what is the same") {
        both("ALTER TABLE pad_state ADD COLUMN size INTEGER");
        m.converge();
        both("ALTER TABLE pad_state DROP COLUMN size");
        m.converge();
        REQUIRE(m.down->state() == Replica::State::Live);
        m.mac.exec("DELETE FROM pad_state WHERE id = 102");
        m.converge();
        CHECK(m.held() == "101|3;103|1;104|1;");
        m.pad->exec("UPDATE pad_state SET value = 'draft' WHERE id IN (103, 104)");
    }
    // What this side made different is not covered by it. The rest goes when
    // the hub, before the first round on the new schema, drops it.
    m.mac.exec("DELETE FROM pad_state WHERE id <> 101");
    const auto error = thrown([&] { m.converge(); });
    CHECK(has(error, "2 rows"));
    CHECK(has(error, "key 103"));
    CHECK(has(error, "key 104"));
    m.pad->exec("DELETE FROM pad_state WHERE id IN (103, 104)");
    CHECK(thrown([&] { m.converge(); }) == "");
    CHECK(m.down->state() == Replica::State::Live);
    CHECK(m.held() == "101|3;");
}

TEST_CASE("origins: a default the row's hash tells from the row's value is not the hub's") {
    // SQL calls these equal; the hash, which is what proves a row, does not.
    // `mine` is what this side wrote in a column both sides had just added.
    struct Added { std::string column, mine, type; };
    for (const Added& a : {
             Added{"extra DEFAULT 1", "1.0", "real"},
             Added{"extra BLOB DEFAULT 1", "1.0", "real"},
             Added{"extra DEFAULT 0", "-0.0", "real"},
             Added{"extra DEFAULT 0.0", "-0.0", "real"},
             Added{"extra DEFAULT 1.0", "1", "integer"},
             Added{"extra DEFAULT 9007199254740992", "9007199254740992.0", "real"}}) {
        for (const bool live : {true, false}) {
            for (const std::string hub : {"", "UPDATE pad_state SET value = '4' WHERE id = 101",
                                          "DELETE FROM pad_state WHERE id = 101"}) {
                CAPTURE(a.column);
                CAPTURE(a.mine);
                CAPTURE(live);
                CAPTURE(hub);
                Mirror m;
                if (!live) m.down.reset();
                const auto ddl = "ALTER TABLE pad_state ADD COLUMN " + a.column;
                m.mac.exec(ddl);
                m.pad->exec(ddl);
                m.pad->exec("UPDATE pad_state SET extra = " + a.mine + " WHERE id = 101");
                if (!live) m.open();
                const auto held = "SELECT value, typeof(extra), hex(extra), 1 / extra "
                                  "FROM pad_state WHERE id = 101";
                const auto before = text(*m.pad, held);
                REQUIRE(has(before, "3|" + a.type));
                if (!hub.empty()) m.mac.exec(hub);
                m.refuses(101, "3");
                m.refuses(101, "3");
                CHECK(text(*m.pad, held) == before);
                // The row beside it, left alone, is still the hub's to change
                // and to drop, through the same records.
                m.pad->exec("DELETE FROM pad_state WHERE id = 101");
                m.mac.exec("UPDATE pad_state SET value = '2' WHERE id = 102");
                CHECK(thrown([&] { m.converge(); }) == "");
                CHECK(text(*m.pad, "SELECT value FROM pad_state WHERE id = 102") == "2;");
                m.mac.exec("DELETE FROM pad_state");
                CHECK(thrown([&] { m.converge(); }) == "");
                CHECK(m.held() == "");
            }
        }
    }
}

TEST_CASE("origins: a column added with any default leaves the rest the hub's") {
    // The default is recorded as the table stores it, whether the column was
    // added in place or the table made again round it. The hub changes both
    // rows before the first round on the new schema: only the records say
    // they are its own.
    const auto create = [] {
        const std::string all = kShared;
        const auto at = all.find("CREATE TABLE pad_state");
        return all.substr(at, all.find(';', at) - at);
    }();
    for (const std::string column : {
             "extra", "extra DEFAULT 1", "extra REAL DEFAULT 1", "extra INTEGER DEFAULT 1.0",
             "extra TEXT DEFAULT 5", "extra NUMERIC DEFAULT '7'", "extra ANY DEFAULT '7'",
             "extra VARCHAR(10) DEFAULT 5", "extra BLOB DEFAULT x'00ff'", "extra DEFAULT -0.0",
             "extra REAL DEFAULT -0.0", "extra DEFAULT (1 + 1)", "extra TEXT DEFAULT word",
             "extra DEFAULT true", "extra TEXT DEFAULT 'it''s'", "extra TEXT DEFAULT ''",
             "extra DEFAULT NULL", "extra INTEGER DEFAULT -9223372036854775808",
             "extra \"odd type\" DEFAULT 3"}) {
        for (const bool rebuilt : {false, true}) {
            if (!rebuilt && has(column, "(1 + 1)")) continue;  // ADD COLUMN refuses it
            for (const bool dropped : {true, false}) {
                CAPTURE(column);
                CAPTURE(rebuilt);
                CAPTURE(dropped);
                Mirror m;
                auto ddl = "ALTER TABLE pad_state ADD COLUMN " + column;
                if (rebuilt) {
                    const auto cols = "id, sqlpipe_origin_device, slot, value";
                    ddl = "ALTER TABLE pad_state RENAME TO old;" +
                          create.substr(0, create.find("UNIQUE")) + column + ", " +
                          create.substr(create.find("UNIQUE")) + ";" +
                          "INSERT INTO pad_state (" + cols + ") SELECT " + cols + " FROM old;"
                          "DROP TABLE old;";
                }
                // Not through exec, whose SQL dialect reads a bare word as a column.
                for (sqlite3* db : {m.mac.handle(), m.pad->handle()}) {
                    REQUIRE(sqlite3_exec(db, ddl.c_str(), nullptr, nullptr, nullptr) == SQLITE_OK);
                }
                m.mac.exec(dropped ? "DELETE FROM pad_state" : "UPDATE pad_state SET value = 'new'");
                CHECK(thrown([&] { m.converge(); }) == "");
                CHECK(m.held() == (dropped ? "" : "101|new;102|new;"));
            }
        }
    }
}

TEST_CASE("origins: a default in a STRICT table is as that table stores it") {
    const std::string strict =
        "CREATE TABLE pad_state (id INTEGER PRIMARY KEY, "
        "sqlpipe_origin_device TEXT NOT NULL, page TEXT NOT NULL) STRICT;";
    for (const std::string column : {"extra ANY DEFAULT '7'", "extra REAL DEFAULT 1"}) {
        CAPTURE(column);
        Database pippa{":memory:", strict}, mac{":memory:", strict};
        pippa.exec("INSERT INTO pad_state VALUES (101, 'pippa', 'x')");
        Master from{pippa.handle(), publish()};
        auto in = mac.replica(channel("in", Origin::fixed("pippa")));
        pump(in.converge(), in, direct(from));
        const auto ddl = "ALTER TABLE pad_state ADD COLUMN " + column;
        pippa.exec(ddl);
        mac.exec(ddl);
        pippa.exec("DELETE FROM pad_state");
        (void)from.flush();
        CHECK(thrown([&] { pump(in.converge(), in, direct(from)); }) == "");
        CHECK(text(mac, "SELECT id FROM pad_state") == "");
    }
}

TEST_CASE("origins: records of what is gone are dropped") {
    Mirror m;
    CHECK(m.records() == "pad_state|101;pad_state|102;");
    m.pad->exec("DELETE FROM pad_state WHERE id = 101");
    m.mac.exec("DELETE FROM pad_state WHERE id = 101");
    m.converge();
    CHECK(m.records() == "pad_state|102;");
    m.pad->exec("DROP TABLE pad_state");
    m.open();
    CHECK(m.records() == "");
    CHECK(text(*m.pad, "SELECT key FROM _sqlpipe_meta WHERE key = 'brought:pad_state'") == "");
}

TEST_CASE("origins: a refusal names how many rows, and the first few") {
    Mirror m;
    for (int id = 1; id <= 7; ++id) {
        m.pad->exec("INSERT INTO pad_state VALUES (" + std::to_string(id) + ", 'pippa', 's" +
                    std::to_string(id) + "', 'mine')");
    }
    m.pad->exec("UPDATE pad_state SET value = 'mine' WHERE id = 102");
    const auto error = thrown([&] { m.converge(); });
    CHECK(has(error, "does not have 7 rows"));
    CHECK(has(error, "key 1,"));
    CHECK(has(error, "key 5,"));
    CHECK(!has(error, "key 6,"));
    CHECK(has(error, "and 2 more"));
    CHECK(has(error, "another version of the row held here (key 102"));
}

// ── With what a result reports (🎯T153) ──────────────────────────────

namespace {

/// What a channel told the application, by result and by on_changes.
struct Told {
    std::vector<ChangeEvent> events;
    std::vector<std::set<std::string>> tables;

    ReplicaConfig config(ReplicaConfig rc) {
        rc.on_changes = [this](const std::set<std::string>& t) { tables.push_back(t); };
        return rc;
    }
    void round(Replica& r, MasterView& v) {
        drive(r, v, r.converge());
    }
    void drive(Replica& r, MasterView& v, std::vector<OutMessage> to_master) {
        for (int guard = 0; !to_master.empty() && guard < 100; ++guard) {
            std::vector<OutMessage> next;
            for (const auto& m : to_master) {
                for (const auto& reply : v.handle_message(m.msg)) take(r, reply.msg, next);
            }
            to_master = std::move(next);
        }
    }
    void take(Replica& r, const Message& m, std::vector<OutMessage>& next) {
        auto hr = r.handle_message(m);
        events.insert(events.end(), hr.changes.begin(), hr.changes.end());
        next.insert(next.end(), hr.messages.begin(), hr.messages.end());
    }
    std::string said() const {
        std::string out;
        for (const auto& ev : events) {
            out += ev.table + (ev.op == OpType::Schema ? ":schema;" : ":row;");
        }
        return out;
    }
    void clear() { events.clear(); tables.clear(); }
};

} // namespace

TEST_CASE("origins: a refused round reports nothing, and what follows reports only itself") {
    Database mac{":memory:", kShared}, pad{":memory:", kShared};
    mac.exec("INSERT INTO pad_state VALUES (101, 'pippa', 'page', '3'), (102, 'pippa', 'zoom', '1')");
    Master out{mac.handle(), hub_out()};
    MasterView back{out, {}};
    Told told;
    auto down = pad.replica(told.config(channel("down", Origin::except("fold"), kDown)));
    told.round(down, back);
    REQUIRE(told.said() == "pad_state:row;pad_state:row;");
    int fired = 0;
    auto sub = pad.subscribe("SELECT * FROM pad_state", [&](const QueryResult&) { ++fired; });
    pad.exec("UPDATE pad_state SET value = 'draft' WHERE id = 101");
    told.clear();
    fired = 0;

    // The round would drop 101, change 102 and add 103; 101 may be the only
    // copy of what it says, so none of it happens and none of it is said.
    mac.exec("DELETE FROM pad_state WHERE id = 101; UPDATE pad_state SET value = '2' WHERE id = 102;"
             "INSERT INTO pad_state VALUES (103, 'pippa', 'tab', '1')");
    for (int i = 0; i < 2; ++i) {
        CHECK(has(thrown([&] { told.round(down, back); }), "key 101"));
        CHECK(told.said() == "");
        CHECK(told.tables.empty());
        CHECK(fired == 0);
        CHECK(text(pad, "SELECT id, value FROM pad_state ORDER BY id") == "101|draft;102|1;");
    }
    pad.exec("DELETE FROM pad_state WHERE id = 101");
    fired = 0;
    told.round(down, back);
    CHECK(told.said() == "pad_state:row;pad_state:row;");
    CHECK(told.tables == std::vector<std::set<std::string>>{{"pad_state"}});
    CHECK(fired == 1);
}

TEST_CASE("origins: a schema adopted on a partitioned channel is reported, and proofs hold") {
    // The hub adds columns, one in the middle of the table; the pad adopts.
    const std::string rebuilt =
        "CREATE TABLE n (id INTEGER PRIMARY KEY, sqlpipe_origin_device TEXT NOT NULL, "
        "slot TEXT NOT NULL, hue REAL DEFAULT 1, value TEXT, "
        "UNIQUE (sqlpipe_origin_device, slot));"
        "INSERT INTO n (id, sqlpipe_origin_device, slot, value) SELECT * FROM pad_state;"
        "DROP TABLE pad_state; ALTER TABLE n RENAME TO pad_state;";
    const std::string added = "ALTER TABLE pad_state ADD COLUMN hue DEFAULT 1;";
    for (const auto& ddl : {added, rebuilt}) {
        for (const bool live : {true, false}) {
            for (const bool own : {false, true}) {
                CAPTURE(ddl);
                CAPTURE(live);
                CAPTURE(own);
                Database mac{":memory:", kShared}, pad{":memory:", kShared};
                mac.exec("INSERT INTO pad_state VALUES (101, 'pippa', 'page', '3'), "
                         "(102, 'pippa', 'zoom', '1'), (103, 'pippa', 'tab', '1')");
                Master out{mac.handle(), hub_out()};
                MasterView back{out, {}};
                Told told;
                auto rc = told.config(channel("down", Origin::except("fold"), kDown));
                rc.schema_policy = SchemaPolicy::Adopt;
                auto down = pad.replica(rc);
                told.round(down, back);
                REQUIRE(down.state() == Replica::State::Live);
                if (own) pad.exec("UPDATE pad_state SET value = 'draft' WHERE id = 103");
                told.clear();

                // With the change, before any round on the new schema.
                mac.exec(ddl);
                mac.exec("DELETE FROM pad_state WHERE id = 101;"
                         "UPDATE pad_state SET value = '2' WHERE id = 102;"
                         "DELETE FROM pad_state WHERE id = 103");
                const auto error = thrown([&] {
                    if (live) {
                        std::vector<OutMessage> next;
                        for (const auto& m : back.filter(out.flush())) told.take(down, m.msg, next);
                        told.drive(down, back, std::move(next));
                    } else {
                        (void)out.flush();
                        told.round(down, back);  // adopts, and stops in Init
                        told.round(down, back);
                    }
                });
                const auto rows = text(pad, "SELECT id, value FROM pad_state ORDER BY id");
                std::size_t schema = 0, changed = 0;
                for (const auto& ev : told.events) {
                    CHECK(ev.table == "pad_state");
                    ++(ev.op == OpType::Schema ? schema : changed);
                }
                CHECK(schema == 1);  // it was adopted, whatever the round did
                CHECK(text(pad, "SELECT count(*) FROM pragma_table_info('pad_state') "
                                "WHERE name = 'hue'") == "1;");
                if (own) {
                    CHECK(has(error, "key 103"));
                    CHECK(!has(error, "key 101"));
                    CHECK(!has(error, "key 102"));
                    CHECK(changed == 0);
                    CHECK(rows == "101|3;102|1;103|draft;");
                    CHECK(told.tables == std::vector<std::set<std::string>>{{"pad_state"}});
                } else {
                    CHECK(error == "");
                    CHECK(down.state() == Replica::State::Live);
                    CHECK(changed == 3);
                    CHECK(rows == "102|2;");
                }
            }
        }
    }
}
