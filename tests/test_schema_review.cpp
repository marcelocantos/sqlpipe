// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0
//
// What the review of the schema-change work found (🎯T155.1): a round freed
// under the step that was reading it, and a schema counter taken as proof that
// nothing had changed. The first kind is seen by the address sanitizer
// (`cv test-sanitize`) as well as by the answers.
#include <doctest.h>
#include <sqlpipe.h>

#include <deque>
#include <functional>
#include <memory>
#include <sqlite3.h>
#include <string>
#include <unistd.h>
#include <utility>
#include <vector>

using namespace sqlpipe;

namespace {

struct DB {
    sqlite3* db = nullptr;
    explicit DB(const std::string& path = ":memory:") { sqlite3_open(path.c_str(), &db); }
    DB(const DB&) = delete;
    ~DB() { CHECK(sqlite3_close(db) == SQLITE_OK); }
    operator sqlite3*() const { return db; }
    void exec(const std::string& sql) {
        char* err = nullptr;
        if (sqlite3_exec(db, sql.c_str(), nullptr, nullptr, &err) != SQLITE_OK) {
            std::string msg = err ? err : "error";
            sqlite3_free(err);
            throw std::runtime_error(msg + ": " + sql);
        }
    }
    std::string text(const std::string& sql) const {
        std::string out;
        sqlite3_stmt* stmt = nullptr;
        if (sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK) {
            return std::string("<") + sqlite3_errmsg(db) + ">";
        }
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            for (int i = 0; i < sqlite3_column_count(stmt); ++i) {
                auto* t = sqlite3_column_text(stmt, i);
                out += std::string(i ? "|" : "") + (t ? reinterpret_cast<const char*>(t) : "NULL");
            }
            out += "\n";
        }
        sqlite3_finalize(stmt);
        return out;
    }
    std::string count() const { return text("PRAGMA schema_version"); }
};

struct File {
    std::string path;
    explicit File(const std::string& name)
        : path("/tmp/sqlpipe_review_" + std::to_string(getpid()) + "_" + name) { gone(); }
    ~File() { gone(); }
    void gone() const {
        for (const char* tail : {"", "-wal", "-shm", "-journal"}) std::remove((path + tail).c_str());
    }
};

void pump(Master& master, Replica& replica, const std::vector<OutMessage>& down) {
    std::deque<Message> queue;
    for (auto& m : down) queue.push_back(m.msg);
    for (int steps = 0; !queue.empty(); ++steps) {
        REQUIRE(steps < 200);
        auto msg = std::move(queue.front());
        queue.pop_front();
        for (auto& up : replica.handle_message(msg).messages) {
            for (auto& m : master.handle_message(up.msg)) queue.push_back(m.msg);
        }
    }
}
void converge(Master& master, Replica& replica) {
    for (auto& up : replica.converge()) pump(master, replica, master.handle_message(up.msg));
}

const std::string kTwo = "CREATE TABLE t (id INTEGER PRIMARY KEY, x TEXT, y TEXT);"
                         "CREATE TABLE u (id INTEGER PRIMARY KEY, x TEXT);";

/// A master with an open round 0, which a protocol-7 replica opened, and rows
/// captured that a dropped column makes the session unable to report.
struct OpenRound {
    DB db;
    std::unique_ptr<Master> master;
    SchemaVersion opened_under;
    std::function<void(Master&)> in_mismatch, in_progress;

    explicit OpenRound(MasterConfig config = {}) {
        db.exec(kTwo + "INSERT INTO t VALUES (1, 'a', 'b'); INSERT INTO u VALUES (1, 'u')");
        config.on_schema_mismatch = [this](auto&, auto&, auto&) {
            if (in_mismatch) in_mismatch(*master);
            return true;
        };
        config.on_progress = [this](const DiffProgress&) {
            if (auto f = std::exchange(in_progress, nullptr)) f(*master);
        };
        master = std::make_unique<Master>(db, config);
        opened_under = master->schema_version();
        const auto out = master->handle_message(ask());
        REQUIRE(out.size() == 1);
        REQUIRE(std::get<NeedBucketsMsg>(out[0].msg).ranges.size() == 2);
    }
    BucketHashesMsg ask(RoundId round = 0) const {
        BucketHashesMsg m;
        m.protocol_version = round ? kProtocolVersion : kBaseProtocolVersion;
        m.schema_version = opened_under;
        m.round = round;
        return m;
    }
    /// A schema change that leaves what was captured unreadable.
    void lose_capture() {
        db.exec("INSERT INTO t VALUES (2, 'c', 'd'); ALTER TABLE t DROP COLUMN y");
    }
    /// Every row of what the replica was asked for: none.
    RowHashesMsg none(RoundId round = 0) const {
        RowHashesMsg m;
        m.round = round;
        for (auto* table : {"t", "u"}) {
            RowHashesEntry e;
            e.table = table;
            e.lo = 0;
            e.hi = 1023;
            m.entries.push_back(e);
        }
        return m;
    }
};

}  // namespace

// ── Rounds dropped under the step that reads them ───────────────────

TEST_CASE("schema review: a callback that loses the capture drops the round the message is stepped on") {
    SUBCASE("a Hello, which belongs to no round and is stepped on round 0") {
        OpenRound m;
        m.in_mismatch = [&](Master&) { m.lose_capture(); };
        HelloMsg hello;
        hello.protocol_version = kBaseProtocolVersion;
        hello.schema_version = SchemaVersion(m.opened_under.size(), 7);
        const auto out = m.master->handle_message(hello);
        REQUIRE(out.size() == 1);
        CHECK(std::get<ErrorMsg>(out[0].msg).remote_schema_version == m.master->schema_version());
        // The round went, and the step did not bring it back without its ranges.
        const auto late = m.master->handle_message(m.none());
        REQUIRE(late.size() == 1);
        CHECK(std::get<ErrorMsg>(late[0].msg).code == ErrorCode::InvalidState);
    }
    SUBCASE("a BucketHashes that starts round 0 over") {
        OpenRound m;
        auto wanted = m.ask();
        // The schema the callback will make.
        DB after;
        after.exec("CREATE TABLE t (id INTEGER PRIMARY KEY, x TEXT);"
                   "CREATE TABLE u (id INTEGER PRIMARY KEY, x TEXT);");
        wanted.schema_version = Master(after).schema_version();
        m.in_mismatch = [&](Master&) { m.lose_capture(); };
        const auto out = m.master->handle_message(wanted);
        REQUIRE(out.size() == 1);
        CHECK(std::get<NeedBucketsMsg>(out[0].msg).ranges.size() == 2);
        // This round was compared after the change, and stands.
        const auto diff = m.master->handle_message(m.none());
        REQUIRE(diff.size() == 1);
        CHECK_FALSE(std::get<DiffReadyMsg>(diff[0].msg).patchset.empty());
    }
}

TEST_CASE("schema review: a callback may flush in the middle of a round, and what it drops is not used again") {
    for (const bool lost : {false, true}) {
        for (const RoundId round : {RoundId{0}, RoundId{5}}) {
            for (const bool building : {false, true}) {
                CAPTURE(lost);
                CAPTURE(round);
                CAPTURE(building);
                OpenRound m;
                if (round) REQUIRE(m.master->handle_message(m.ask(round)).size() == 1);
                const auto before = m.master->current_seq();
                m.in_progress = [&](Master& master) {
                    if (lost) m.lose_capture();
                    (void)master.flush();
                };
                if (building) {
                    // Reads the round while the diff is built.
                    (void)m.master->handle_message(m.none(round));
                } else {
                    (void)m.master->handle_message(m.ask(round ? 6 : 0));
                }
                // The mark that no replica passes without a comparison.
                if (lost) CHECK(m.master->current_seq() > before);
                m.in_progress = nullptr;
                // Nothing of a dropped round is left to answer from.
                const auto late = m.master->handle_message(m.none(round && !building ? 6 : round));
                if (lost) {
                    for (auto& o : late) CHECK_FALSE(std::holds_alternative<DiffReadyMsg>(o.msg));
                }
            }
        }
    }
}

TEST_CASE("schema review: a callback may handle another replica's message in the middle of a step") {
    // The scope and the round of the outer message are its own again after.
    OpenRound m;
    m.in_progress = [&](Master& master) { (void)master.handle_message(m.ask()); };
    const auto out = m.master->handle_message(m.none());
    REQUIRE_FALSE(out.empty());

    DB db;
    db.exec("CREATE TABLE n (id INTEGER PRIMARY KEY, sqlpipe_origin TEXT NOT NULL, v TEXT);"
            "INSERT INTO n VALUES (1, 'mine', 'a'), (2, 'other', 'secret')");
    std::unique_ptr<Master> master;
    MasterConfig config;
    config.origin = Origin::fixed("mine");
    std::function<void()> once;
    config.on_progress = [&](const DiffProgress&) {
        if (auto f = std::exchange(once, nullptr)) f();
    };
    master = std::make_unique<Master>(db, config);
    BucketHashesMsg ask;
    ask.protocol_version = kProtocolVersion;
    ask.schema_version = master->schema_version();
    ask.round = 1;
    once = [&] { (void)master->handle_message(AckMsg{1}); };
    REQUIRE(std::get<NeedBucketsMsg>(master->handle_message(ask).at(0).msg).ranges.size() == 1);
    RowHashesMsg none;
    none.round = 1;
    RowHashesEntry e;
    e.table = "n";
    e.lo = 0;
    e.hi = 1023;
    none.entries.push_back(e);
    const auto diff = std::get<DiffReadyMsg>(master->handle_message(none).at(0).msg);
    const std::string sent(diff.patchset.begin(), diff.patchset.end());
    CHECK(sent.find("mine") != std::string::npos);
    CHECK(sent.find("secret") == std::string::npos);
}

TEST_CASE("schema review: a log callback may flush") {
    DB db;
    db.exec(kTwo);
    std::unique_ptr<Master> master;
    int depth = 0, sent = 0;
    MasterConfig config;
    config.on_log = [&](LogLevel, std::string_view) {
        if (!master || depth > 0) return;
        ++depth;
        for (auto& o : master->flush()) sent += std::holds_alternative<ChangesetMsg>(o.msg);
        --depth;
    };
    master = std::make_unique<Master>(db, config);
    // Two changesets wait: one is closed when another replica's diff is built.
    db.exec("INSERT INTO t VALUES (1, 'a', 'b')");
    BucketHashesMsg ask;
    ask.protocol_version = kProtocolVersion;
    ask.schema_version = master->schema_version();
    ask.round = 1;
    (void)master->handle_message(ask);
    db.exec("INSERT INTO t VALUES (2, 'a', 'b')");
    for (auto& o : master->flush()) sent += std::holds_alternative<ChangesetMsg>(o.msg);
    db.exec("INSERT INTO t VALUES (3, 'a', 'b')");
    for (auto& o : master->flush()) sent += std::holds_alternative<ChangesetMsg>(o.msg);
    CHECK(master->current_seq() == sent);
}

TEST_CASE("schema review: a peer is not taken apart by its own callback") {
    DB a, b;
    for (auto* d : {&a, &b}) d->exec("CREATE TABLE m (id INTEGER PRIMARY KEY, v TEXT);"
                                     "CREATE TABLE r (id INTEGER PRIMARY KEY, v TEXT);");
    b.exec("INSERT INTO r VALUES (1, 'r')");
    std::unique_ptr<Peer> client, server;
    std::string why;
    PeerConfig cc;
    cc.approve_any_ownership = true;  // the tests own both ends
    cc.role = PeerRole::Client;
    cc.owned_tables = {"m"};
    cc.on_changes = [&](const auto&) {
        try { client->reset(); } catch (const Error& e) { why = e.what(); }
    };
    PeerConfig sc;
    sc.approve_any_ownership = true;  // the tests own both ends
    sc.role = PeerRole::Server;
    client = std::make_unique<Peer>(a, cc);
    server = std::make_unique<Peer>(b, sc);
    std::deque<std::pair<bool, PeerMessage>> queue;
    for (auto& m : client->start()) queue.emplace_back(true, m.msg);
    for (int steps = 0; !queue.empty() && steps < 100; ++steps) {
        auto [up, msg] = queue.front();
        queue.pop_front();
        for (auto& m : (up ? server : client)->handle_message(msg).messages) {
            queue.emplace_back(!up, m.msg);
        }
    }
    CHECK(why.find("callback") != std::string::npos);
    CHECK(client->state() == Peer::State::Live);
    CHECK(a.text("SELECT * FROM r") == "1|r\n");
}

// ── The schema counter set back by hand ─────────────────────────────

namespace {
/// Make table t again as something else, with a row, and give the database
/// back the count it had.
void change_and_restore(DB& db, const std::string& change =
        "DROP TABLE t; CREATE TABLE t (id INTEGER PRIMARY KEY, z TEXT, w TEXT);"
        "INSERT INTO t VALUES (9, 'new', 'new');") {
    const auto was = db.count();
    db.exec(change + "PRAGMA schema_version = " + was);
    REQUIRE(db.count() == was);
}
}  // namespace

TEST_CASE("schema review: a master whose schema counter was set back sends no replica past the change") {
    for (const bool other_connection : {false, true}) {
        CAPTURE(other_connection);
        File file("m.db");
        DB m(file.path), r;
        for (auto* d : {&m, &r}) d->exec(kTwo);
        m.exec("INSERT INTO t VALUES (1, 'a', 'b'), (2, 'c', 'd'); INSERT INTO u VALUES (1, 'u')");
        Master master(m);
        ReplicaConfig rc;
        rc.schema_policy = SchemaPolicy::Adopt;
        Replica replica(r, rc);
        converge(master, replica);
        REQUIRE(replica.state() == Replica::State::Live);
        const auto before = master.schema_version();
        if (other_connection) {
            DB other(file.path);
            change_and_restore(other);
        } else {
            change_and_restore(m);
        }
        // Not told it is in step by a Hello that comes first either.
        auto hello = std::get<HelloMsg>(replica.hello().msg);
        for (auto& o : master.handle_message(hello)) {
            if (auto* h = std::get_if<HelloMsg>(&o.msg)) CHECK(h->last_seq == -1);
        }
        pump(master, replica, master.flush());
        converge(master, replica);
        CHECK(master.schema_version() != before);
        CHECK(replica.state() == Replica::State::Live);
        CHECK(r.text("SELECT * FROM t") == "9|new|new\n");
        CHECK(r.text("SELECT * FROM t") == m.text("SELECT * FROM t"));
    }
}

TEST_CASE("schema review: a table made again alike with the counter set back is compared, if its place shows it") {
    DB m, r;
    for (auto* d : {&m, &r}) d->exec(kTwo);
    m.exec("INSERT INTO t VALUES (1, 'a', 'b'), (2, 'c', 'd')");
    Master master(m);
    Replica replica(r);
    converge(master, replica);
    // The same definition, in another place in the catalogue.
    change_and_restore(m, "DROP TABLE t; CREATE TABLE t (id INTEGER PRIMARY KEY, x TEXT, y TEXT);"
                          "INSERT INTO t VALUES (9, 'n', 'n');");
    pump(master, replica, master.flush());
    CHECK(replica.state() == Replica::State::Live);
    CHECK(r.text("SELECT * FROM t") == "9|n|n\n");
}

TEST_CASE("schema review: a replica whose schema counter was set back is never Live on the wrong rows") {
    const std::string alike = "DROP TABLE t; CREATE TABLE t (id INTEGER PRIMARY KEY, x TEXT, y TEXT);"
                              "INSERT INTO t VALUES (9, 'n', 'n');";
    const std::string other = "DROP TABLE t; CREATE TABLE t (id INTEGER PRIMARY KEY, z TEXT, w TEXT);"
                              "INSERT INTO t VALUES (9, 'n', 'n');";
    for (const auto& change : {alike, other}) {
        for (const bool reopened : {false, true}) {
            CAPTURE(change);
            CAPTURE(reopened);
            File file("r.db");
            DB m;
            m.exec(kTwo + "INSERT INTO t VALUES (1, 'a', 'b'), (2, 'c', 'd')");
            Master master(m);
            auto r = std::make_unique<DB>(file.path);
            r->exec(kTwo);
            ReplicaConfig rc;
            rc.schema_policy = SchemaPolicy::Adopt;
            auto replica = std::make_unique<Replica>(*r, rc);
            converge(master, *replica);
            if (reopened) replica.reset();
            change_and_restore(*r, change);
            if (reopened) {
                r = std::make_unique<DB>(file.path);
                replica = std::make_unique<Replica>(*r, rc);
                pump(master, *replica, master.handle_message(replica->hello().msg));
                // An adoption leaves the replica to be connected again.
                if (replica->state() != Replica::State::Live) converge(master, *replica);
            } else {
                m.exec("INSERT INTO u VALUES (5, 'u')");
                pump(master, *replica, master.flush());
            }
            CHECK(replica->state() == Replica::State::Live);
            CHECK(r->text("SELECT * FROM t") == "1|a|b\n2|c|d\n");
            replica.reset();
        }
    }
}

TEST_CASE("schema review: the hash cache and a subscription see a change the counter does not") {
    DB m, r;
    for (auto* d : {&m, &r}) d->exec(kTwo);
    m.exec("INSERT INTO t VALUES (1, 'a', 'b')");
    Master master(m);
    Replica replica(r);
    converge(master, replica);
    converge(master, replica);
    QueryWatch watch(m);
    watch.subscribe("SELECT * FROM t");
    REQUIRE(watch.notify({"t"}).size() == 1);
    change_and_restore(m);
    const auto told = watch.notify({"u"});
    REQUIRE(told.size() == 1);
    CHECK(told[0].columns == std::vector<std::string>{"id", "z", "w"});

    // A subscription alone on its connection, with a change by another.
    File file("w.db");
    DB one(file.path), two(file.path);
    one.exec(kTwo);
    QueryWatch far(one);
    far.subscribe("SELECT * FROM t");
    (void)far.notify({"t"});
    change_and_restore(two);
    const auto then = far.notify({"u"});
    REQUIRE(then.size() == 1);
    CHECK(then[0].columns == std::vector<std::string>{"id", "z", "w"});
}

TEST_CASE("schema review: writes do not read the catalogue again") {
    // Every write asks whether the schema changed. A trace shows that the
    // answer is had without reading its entries, on either side.
    DB m, r;
    for (auto* db : {&m, &r}) {
        for (int i = 0; i < 20; ++i) {
            db->exec("CREATE TABLE t" + std::to_string(i) + " (id INTEGER PRIMARY KEY, v)");
        }
    }
    Master master(m);
    Replica replica(r);
    sync_handshake(master, replica);
    auto write = [&](int i) {
        m.exec("INSERT INTO t3 VALUES (" + std::to_string(i) + ", 'x')");
        for (const auto& out : master.flush()) replica.handle_message(out.msg);
    };
    write(1);
    int scans = 0;
    for (auto* db : {&m, &r}) {
        sqlite3_trace_v2(*db, SQLITE_TRACE_STMT, [](unsigned, void* ctx, void*, void* sql) -> int {
            if (std::string(static_cast<const char*>(sql)).find("tbl_name, sql, rowid") !=
                std::string::npos) ++*static_cast<int*>(ctx);
            return 0;
        }, &scans);
    }
    for (int i = 2; i < 30; ++i) write(i);
    CHECK(scans == 0);
    CHECK(r.text("SELECT count(*) FROM t3") == "29\n");
    // And that it is had: the trace does see one when there is a change.
    m.exec("CREATE INDEX i3 ON t3(v)");
    write(30);
    CHECK(scans > 0);
    for (auto* db : {&m, &r}) sqlite3_trace_v2(*db, 0, nullptr, nullptr);
}

TEST_CASE("schema review: adopting a rebuilt table leaves what the application built on it") {
    // SQLite refused the rebuild's rename for any view or trigger it could not
    // make sense of at that moment, and then no migration ever completed.
    for (const char* own : {
            "CREATE VIEW x AS SELECT id FROM t",
            "CREATE VIEW x AS SELECT id FROM T",
            "CREATE VIEW x AS SELECT id FROM nowhere",
            "CREATE TEMP VIEW x AS SELECT id FROM t",
            "CREATE VIEW v AS SELECT id FROM t;"
            "CREATE TRIGGER x INSTEAD OF INSERT ON V BEGIN SELECT 1; END",
            "CREATE TRIGGER x AFTER INSERT ON own BEGIN DELETE FROM T WHERE id < 0; END"}) {
        for (bool filtered : {false, true}) {
            CAPTURE(own);
            CAPTURE(filtered);
            DB m, r;
            m.exec("CREATE TABLE t (id INTEGER PRIMARY KEY AUTOINCREMENT, v BLOB); INSERT INTO t VALUES (1, 'one')");
            r.exec("CREATE TABLE t (id INTEGER PRIMARY KEY AUTOINCREMENT, v TEXT);"
                   "CREATE TABLE own (id INTEGER PRIMARY KEY);"
                   "INSERT INTO t VALUES (1, 'one'), (5, 'five'); DELETE FROM t WHERE id = 5");
            r.exec(own);
            const std::string object = "SELECT name, sql FROM (SELECT * FROM sqlite_master UNION ALL "
                                       "SELECT * FROM sqlite_temp_master) WHERE name = 'x'";
            const auto before = r.text(object);
            MasterConfig mc;
            ReplicaConfig rc;
            if (filtered) mc.table_filter = rc.table_filter = std::set<std::string>{"t"};
            else r.exec("DROP TABLE own");
            if (!filtered && r.text(object) != before) continue;  // It was on that table.
            rc.schema_policy = SchemaPolicy::Adopt;
            Master master(m, mc);
            Replica replica(r, rc);
            sync_handshake(master, replica);
            sync_handshake(master, replica);
            CHECK(replica.state() == Replica::State::Live);
            CHECK(r.text("SELECT type FROM pragma_table_info('t') WHERE name = 'v'") == "BLOB\n");
            CHECK(r.text(object) == before);
            // An id this side once gave out is not given out again.
            CHECK(r.text("SELECT seq FROM sqlite_sequence WHERE name = 't'") == "5\n");
        }
    }
}
