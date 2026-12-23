// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0
//
// 🎯T116, 🎯T53: rows that reach the master's database without passing
// through its change capture. Another connection commits, or the process
// stops between a commit and the flush. No changeset carries such rows, so
// the master asks for a diff: it tells live replicas to converge, and it
// stops trusting the sequence of a replica that connects later.
#include <doctest.h>
#include <sqlpipe.h>

#include <cstdint>
#include <cstdio>
#include <memory>
#include <sqlite3.h>
#include <string>
#include <unistd.h>
#include <vector>

using namespace sqlpipe;

namespace {

struct DB {
    sqlite3* db = nullptr;
    DB() { sqlite3_open(":memory:", &db); }
    explicit DB(const std::string& path) { sqlite3_open(path.c_str(), &db); }
    ~DB() { if (db) sqlite3_close(db); }
    void exec(const std::string& sql) {
        char* err = nullptr;
        if (sqlite3_exec(db, sql.c_str(), nullptr, nullptr, &err) != SQLITE_OK) {
            std::string msg = err ? err : "error";
            sqlite3_free(err);
            throw std::runtime_error(msg + ": " + sql);
        }
    }
    std::int64_t count(const std::string& table, const std::string& where = "1") {
        auto r = query(db, "SELECT count(*) FROM " + table + " WHERE " + where);
        return std::get<std::int64_t>(r.rows[0][0]);
    }
};

// A database file that two connections can open, removed afterwards.
struct TempFile {
    std::string path;
    explicit TempFile(const char* tag)
        : path("/tmp/sqlpipe_" + std::string(tag) + "_" +
               std::to_string(::getpid()) + ".db") { remove(); }
    ~TempFile() { remove(); }
    void remove() {
        for (const char* suffix : {"", "-wal", "-shm", "-journal"}) {
            std::remove((path + suffix).c_str());
        }
    }
};

const char* kSchema = "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)";

bool is_resync(const OutMessage& m) {
    auto* e = std::get_if<ErrorMsg>(&m.msg);
    return e && e->code == ErrorCode::ResyncNeeded;
}

// The normal pump: hand the master's messages to the replica, and whatever
// each side answers to the other, until both are quiet. Messages cross the
// wire format on the way.
void pump(Master& master, Replica& replica, std::vector<OutMessage> to_replica) {
    while (!to_replica.empty()) {
        std::vector<OutMessage> next;
        for (auto& out : to_replica) {
            auto hr = replica.handle_message(deserialize(serialize(out.msg)));
            for (auto& back : hr.messages) {
                auto replies = master.handle_message(deserialize(serialize(back.msg)));
                next.insert(next.end(), replies.begin(), replies.end());
            }
        }
        to_replica = std::move(next);
    }
}

}  // namespace

TEST_CASE("foreign writes: a commit by another connection reaches a live replica") {
    TempFile file("foreign");
    DB m(file.path), r;
    m.exec("PRAGMA journal_mode=WAL");
    m.exec(kSchema);
    r.exec(kSchema);
    Master master(m.db);
    Replica replica(r.db);
    sync_handshake(master, replica);
    m.exec("INSERT INTO t VALUES (1, 'own')");
    pump(master, replica, master.flush());
    REQUIRE(replica.state() == Replica::State::Live);
    REQUIRE(r.count("t") == 1);
    // Nothing foreign so far: a flush says nothing.
    CHECK(master.flush().empty());

    DB other(file.path);

    SUBCASE("alone") {
        other.exec("INSERT INTO t VALUES (2, 'foreign')");
        auto out = master.flush();
        REQUIRE(out.size() == 1);
        CHECK(is_resync(out[0]));
        pump(master, replica, out);
        CHECK(replica.state() == Replica::State::Live);
        CHECK(r.count("t", "id = 2 AND v = 'foreign'") == 1);
        // Said once.
        CHECK(master.flush().empty());
    }

    SUBCASE("with a write of the master's own in the same flush") {
        other.exec("UPDATE t SET v = 'foreign' WHERE id = 1");
        other.exec("INSERT INTO t VALUES (2, 'foreign')");
        m.exec("INSERT INTO t VALUES (3, 'own')");
        auto out = master.flush();
        REQUIRE(out.size() == 2);
        // The notice goes first, so a replica is in a round, holding
        // what follows, before the changeset reaches it.
        CHECK(is_resync(out[0]));
        CHECK(std::holds_alternative<ChangesetMsg>(out[1].msg));
        pump(master, replica, out);
        CHECK(replica.state() == Replica::State::Live);
        CHECK(r.count("t") == 3);
        CHECK(r.count("t", "v = 'foreign'") == 2);
        CHECK(replica.current_seq() == master.current_seq());
        // Live streaming carries on.
        m.exec("INSERT INTO t VALUES (4, 'own')");
        pump(master, replica, master.flush());
        CHECK(r.count("t") == 4);
    }

    SUBCASE("a delete") {
        other.exec("DELETE FROM t WHERE id = 1");
        pump(master, replica, master.flush());
        CHECK(replica.state() == Replica::State::Live);
        CHECK(r.count("t") == 0);
    }

    SUBCASE("a replica that missed the notice diffs when it reconnects") {
        other.exec("INSERT INTO t VALUES (2, 'foreign')");
        auto lost = master.flush();
        REQUIRE(lost.size() == 1);
        // The link was down. The master has taken a sequence number for
        // the commit that no changeset fills, so the replica is behind it.
        REQUIRE(replica.current_seq() + 1 == master.current_seq());
        Replica again(r.db);
        auto answer = master.handle_message(again.hello().msg);
        REQUIRE(answer.size() == 1);
        // Not the "you are already there" hello.
        CHECK(std::get<HelloMsg>(answer[0].msg).last_seq != master.current_seq());
        pump(master, again, answer);
        CHECK(again.state() == Replica::State::Live);
        CHECK(r.count("t") == 2);
    }

    SUBCASE("a replica that missed the notice is not served from the queue") {
        Replica behind(r.db);  // stays at the sequence it has now
        other.exec("INSERT INTO t VALUES (2, 'foreign')");
        m.exec("INSERT INTO t VALUES (3, 'own')");
        (void)master.flush();  // lost
        // The queue holds the changeset after `behind`'s sequence, but
        // replaying it would leave row 2 out.
        pump(master, behind, master.handle_message(behind.converge()[0].msg));
        CHECK(behind.state() == Replica::State::Live);
        CHECK(r.count("t") == 3);
    }

    SUBCASE("a notice during a round starts the round again") {
        m.exec("INSERT INTO t VALUES (5, 'own')");
        (void)master.flush();  // lost: the replica is now behind
        auto first = replica.converge();
        REQUIRE(replica.state() == Replica::State::DiffBuckets);
        other.exec("INSERT INTO t VALUES (2, 'foreign')");
        auto notice = master.flush();
        REQUIRE(notice.size() == 1);
        auto hr = replica.handle_message(notice[0].msg);
        CHECK(replica.state() == Replica::State::DiffBuckets);
        REQUIRE(hr.messages.size() == 1);
        auto& second = std::get<BucketHashesMsg>(hr.messages[0].msg);
        CHECK(second.round != std::get<BucketHashesMsg>(first[0].msg).round);
        // Both rounds reach the master; the replica ends with every row.
        auto to_replica = master.handle_message(first[0].msg);
        auto more = master.handle_message(hr.messages[0].msg);
        to_replica.insert(to_replica.end(), more.begin(), more.end());
        pump(master, replica, to_replica);
        CHECK(replica.state() == Replica::State::Live);
        CHECK(r.count("t") == 3);
    }

    SUBCASE("a replica that is not syncing ignores the notice") {
        Replica idle(r.db);
        auto hr = idle.handle_message(
            ErrorMsg{ErrorCode::ResyncNeeded, "rows changed outside change capture"});
        CHECK(idle.state() == Replica::State::Init);
        CHECK(hr.messages.empty());
    }

    SUBCASE("a commit to a table that is not replicated still counts") {
        other.exec("CREATE TABLE IF NOT EXISTS scratch (x)");
        // That changed the schema, which has a notice of its own; settle it.
        (void)master.flush();
        other.exec("INSERT INTO scratch VALUES (1)");
        auto out = master.flush();
        REQUIRE(out.size() == 1);
        CHECK(is_resync(out[0]));
    }
}

TEST_CASE("foreign writes: the notice can be turned off, and is kept from protocol 7") {
    TempFile file("foreign_off");
    DB m(file.path), r;
    m.exec(kSchema);
    r.exec(kSchema);
    DB other(file.path);

    SUBCASE("resync_on_foreign_commit = false") {
        MasterConfig mc;
        mc.resync_on_foreign_commit = false;
        Master master(m.db, mc);
        Replica replica(r.db);
        sync_handshake(master, replica);
        other.exec("INSERT INTO t VALUES (2, 'foreign')");
        CHECK(master.flush().empty());
        // The application's own converge still finds the row.
        pump(master, replica, master.handle_message(replica.converge()[0].msg));
        CHECK(r.count("t") == 1);
    }

    SUBCASE("a protocol-7 replica would stop on a code it does not know") {
        Master master(m.db);
        ReplicaConfig rc;
        rc.protocol_version = kBaseProtocolVersion;
        Replica replica(r.db, rc);
        sync_handshake(master, replica);
        other.exec("INSERT INTO t VALUES (2, 'foreign')");
        CHECK(master.flush().empty());
        // It is still not trusted on its sequence when it reconnects.
        Replica again(r.db, rc);
        pump(master, again, master.handle_message(again.hello().msg));
        CHECK(again.state() == Replica::State::Live);
        CHECK(r.count("t") == 1);
    }
}

// 🎯T53.
TEST_CASE("foreign writes: a row committed and never flushed survives a restart") {
    TempFile mfile("unflushed_m"), rfile("unflushed_r");
    {
        DB m(mfile.path), r(rfile.path);
        m.exec(kSchema);
        r.exec(kSchema);
        Master master(m.db);
        Replica replica(r.db);
        sync_handshake(master, replica);
        m.exec("INSERT INTO t VALUES (1, 'flushed')");
        pump(master, replica, master.flush());
        REQUIRE(r.count("t") == 1);
        m.exec("INSERT INTO t VALUES (2, 'committed, never flushed')");
        // The process stops here.
    }
    DB m(mfile.path), r(rfile.path);
    Master master(m.db);
    Replica replica(r.db);
    // The new process cannot know whether the last one stopped with rows
    // unflushed, so it takes a sequence number that no changeset fills.
    REQUIRE(master.current_seq() == replica.current_seq() + 1);
    REQUIRE(r.count("t") == 1);

    SUBCASE("hello") {
        pump(master, replica, master.handle_message(replica.hello().msg));
    }
    SUBCASE("converge") {
        pump(master, replica, master.handle_message(replica.converge()[0].msg));
    }
    CHECK(replica.state() == Replica::State::Live);
    CHECK(r.count("t") == 2);
    // A subsequent live write also arrives.
    m.exec("INSERT INTO t VALUES (3, 'live')");
    pump(master, replica, master.flush());
    CHECK(r.count("t") == 3);
    // And the same master, having handed out a sequence since it started,
    // is trusted on it again.
    Replica again(r.db);
    auto answer = master.handle_message(again.hello().msg);
    REQUIRE(answer.size() == 1);
    CHECK(std::get<HelloMsg>(answer[0].msg).last_seq == master.current_seq());
}

TEST_CASE("foreign writes: later changesets do not carry a replica past a commit it never got") {
    // Found by TLC (formal/Sync.tla, SyncForeign). The master used to
    // remember only the sequence at which it noticed the commit. A replica
    // whose notice was slow applied the changesets that followed, passed
    // that sequence on rows that never had the commit, and was then served
    // from the changeset queue: the foreign row never reached it.
    TempFile file("foreign_late");
    DB m(file.path), r;
    m.exec("PRAGMA journal_mode=WAL");
    m.exec(kSchema);
    r.exec(kSchema);
    Master master(m.db);
    Replica replica(r.db);
    sync_handshake(master, replica);
    m.exec("INSERT INTO t VALUES (1, 'own')");
    pump(master, replica, master.flush());
    REQUIRE(replica.state() == Replica::State::Live);

    DB other(file.path);
    other.exec("INSERT INTO t VALUES (2, 'foreign')");
    m.exec("INSERT INTO t VALUES (3, 'own')");
    auto first = master.flush();  // the notice, then a changeset
    REQUIRE(first.size() == 2);
    REQUIRE(is_resync(first[0]));
    m.exec("INSERT INTO t VALUES (4, 'own')");
    auto second = master.flush();
    REQUIRE(second.size() == 1);

    // The transport delivers both changesets before the notice. Neither
    // follows the replica's sequence: the commit took the number between.
    // The first starts a round; both are held, not applied.
    CHECK_NOTHROW(replica.handle_message(first[1].msg));
    CHECK_NOTHROW(replica.handle_message(second[0].msg));
    CHECK(replica.state() == Replica::State::DiffBuckets);
    CHECK(r.count("t", "id = 3") == 0);
    CHECK(r.count("t", "id = 4") == 0);

    // The master moves on before the replica's round reaches it.
    auto round = replica.handle_message(first[0].msg).messages;
    REQUIRE(round.size() == 1);
    m.exec("INSERT INTO t VALUES (5, 'own')");
    auto third = master.flush();
    pump(master, replica, master.handle_message(round[0].msg));
    pump(master, replica, third);
    CHECK(replica.state() == Replica::State::Live);
    CHECK(r.count("t") == 5);
    CHECK(r.count("t", "v = 'foreign'") == 1);
    CHECK(replica.current_seq() == master.current_seq());
}

TEST_CASE("foreign writes: a notice drops the rounds the master had open") {
    // Found by TLC. A round that compared its buckets before the commit was
    // noticed would answer with a diff that leaves the foreign row out, at
    // a sequence above the mark.
    TempFile file("foreign_round");
    DB m(file.path), r;
    m.exec("PRAGMA journal_mode=WAL");
    m.exec(kSchema);
    r.exec(kSchema);
    Master master(m.db);
    Replica replica(r.db);
    m.exec("INSERT INTO t VALUES (1, 'own')");
    auto need = master.handle_message(replica.converge()[0].msg);
    REQUIRE(need.size() == 1);
    auto rows = replica.handle_message(need[0].msg).messages;
    REQUIRE(rows.size() == 1);

    DB other(file.path);
    other.exec("INSERT INTO t VALUES (2, 'foreign')");
    auto notice = master.flush();
    REQUIRE(is_resync(notice.front()));

    // The row hashes answer a round that is gone.
    CHECK(master.handle_message(rows[0].msg).empty());
    pump(master, replica, notice);
    CHECK(replica.state() == Replica::State::Live);
    CHECK(r.count("t") == 2);
}

TEST_CASE("foreign writes: a replica that streams on after a master restart sees a gap") {
    // Found by TLC (SyncRestart). A master that restarts with rows committed
    // and never flushed has no changeset for them. A replica that went on
    // applying the new process's changesets, without converging first,
    // used to end up at the master's sequence without those rows.
    TempFile mfile("restart_stream");
    DB r;
    r.exec(kSchema);
    Replica replica(r.db);
    {
        DB m(mfile.path);
        m.exec(kSchema);
        Master master(m.db);
        sync_handshake(master, replica);
        m.exec("INSERT INTO t VALUES (1, 'flushed')");
        pump(master, replica, master.flush());
        m.exec("INSERT INTO t VALUES (2, 'committed, never flushed')");
    }
    DB m(mfile.path);
    Master master(m.db);
    m.exec("INSERT INTO t VALUES (3, 'after the restart')");
    auto out = master.flush();
    REQUIRE(out.size() == 1);
    // The restart's mark took a sequence number: the replica converges.
    CHECK_NOTHROW(replica.handle_message(out[0].msg));
    CHECK(replica.state() == Replica::State::DiffBuckets);
    CHECK(r.count("t") == 1);

    pump(master, replica, master.handle_message(replica.converge()[0].msg));
    CHECK(replica.state() == Replica::State::Live);
    CHECK(r.count("t") == 3);
    CHECK(replica.current_seq() == master.current_seq());
}

TEST_CASE("foreign writes: the first master on a database takes no sequence number") {
    DB m;
    m.exec(kSchema);
    {
        Master master(m.db);
        CHECK(master.current_seq() == 0);
    }
    Master master(m.db);
    CHECK(master.current_seq() == 1);
}

TEST_CASE("foreign writes: a peer's partner gets rows another connection wrote") {
    TempFile file("foreign_peer");
    DB a(file.path), b;
    const char* schema =
        "CREATE TABLE mine (id INTEGER PRIMARY KEY, v TEXT);"
        "CREATE TABLE theirs (id INTEGER PRIMARY KEY, v TEXT);";
    a.exec(schema);
    b.exec(schema);

    PeerConfig ca;
    ca.approve_any_ownership = true;  // the tests own both ends
    ca.owned_tables = {"mine"};
    Peer client(a.db, ca);
    PeerConfig cb;
    cb.approve_any_ownership = true;  // the tests own both ends
    cb.role = PeerRole::Server;
    Peer server(b.db, cb);

    auto exchange = [&](std::vector<PeerOutMessage> to_server) {
        while (!to_server.empty()) {
            std::vector<PeerOutMessage> next;
            for (auto& out : to_server) {
                for (auto& reply : server.handle_message(out.msg).messages) {
                    auto hr = client.handle_message(reply.msg);
                    next.insert(next.end(), hr.messages.begin(), hr.messages.end());
                }
            }
            to_server = std::move(next);
        }
    };
    exchange(client.start());
    REQUIRE(client.state() == Peer::State::Live);
    REQUIRE(server.state() == Peer::State::Live);

    DB other(file.path);
    other.exec("INSERT INTO mine VALUES (1, 'foreign')");
    exchange(client.flush());
    CHECK(client.state() == Peer::State::Live);
    CHECK(server.state() == Peer::State::Live);
    CHECK(b.count("mine", "v = 'foreign'") == 1);

    // Still streaming both ways.
    a.exec("INSERT INTO mine VALUES (2, 'own')");
    exchange(client.flush());
    CHECK(b.count("mine") == 2);
}
