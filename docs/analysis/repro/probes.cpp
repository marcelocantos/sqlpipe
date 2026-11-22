// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0
//
// Analysis-only reproductions for docs/analysis/replication-protocol-2026-11-22.md.
// Each case prints one line "CASE <name> reproduced=<0|1> ..." and the exit
// status is the number of cases that did NOT reproduce. Run in an empty
// temporary directory: the restart cases create files in the working
// directory. Not part of the build or of `cv test`.

#include "sqlpipe.h"

#include <cstdio>
#include <functional>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

using namespace sqlpipe;

namespace {

struct Db {
    sqlite3* p = nullptr;
    explicit Db(const std::string& path = ":memory:") {
        if (sqlite3_open(path.c_str(), &p) != SQLITE_OK) throw std::runtime_error("open " + path);
    }
    ~Db() { sqlite3_close(p); }
    Db(const Db&) = delete;
    Db& operator=(const Db&) = delete;
    void exec(const std::string& sql) {
        char* error = nullptr;
        if (sqlite3_exec(p, sql.c_str(), nullptr, nullptr, &error) != SQLITE_OK) {
            std::string message = error ? error : "exec";
            sqlite3_free(error);
            throw std::runtime_error(message + " in: " + sql);
        }
    }
    // Rows of one table as "id=val,id=val", or "<no table>".
    std::string rows(const std::string& table) {
        sqlite3_stmt* s = nullptr;
        std::string sql = "SELECT id, val FROM " + table + " ORDER BY id";
        if (sqlite3_prepare_v2(p, sql.c_str(), -1, &s, nullptr) != SQLITE_OK) {
            sqlite3_finalize(s);
            return "<no table>";
        }
        std::string out;
        while (sqlite3_step(s) == SQLITE_ROW) {
            if (!out.empty()) out += ",";
            out += std::to_string(sqlite3_column_int64(s, 0)) + "=";
            auto* t = sqlite3_column_text(s, 1);
            out += t ? reinterpret_cast<const char*>(t) : "null";
        }
        sqlite3_finalize(s);
        return out;
    }
    std::string meta(const std::string& key) {
        sqlite3_stmt* s = nullptr;
        sqlite3_prepare_v2(p, "SELECT value FROM _sqlpipe_meta WHERE key = ?", -1, &s, nullptr);
        sqlite3_bind_text(s, 1, key.c_str(), -1, SQLITE_TRANSIENT);
        std::string out = "<none>";
        if (sqlite3_step(s) == SQLITE_ROW) out = reinterpret_cast<const char*>(sqlite3_column_text(s, 0));
        sqlite3_finalize(s);
        return out;
    }
};

const char* kSchema = "CREATE TABLE t (id INTEGER PRIMARY KEY, val TEXT)";

const char* state_name(Replica::State s) {
    switch (s) {
    case Replica::State::Init: return "Init";
    case Replica::State::Handshake: return "Handshake";
    case Replica::State::DiffBuckets: return "DiffBuckets";
    case Replica::State::DiffRows: return "DiffRows";
    case Replica::State::Live: return "Live";
    case Replica::State::Error: return "Error";
    }
    return "?";
}

void deliver_all(Replica& replica, const std::vector<OutMessage>& msgs) {
    for (const auto& m : msgs) replica.handle_message(m.msg);
}

int failures = 0;
void report(const std::string& name, bool reproduced, const std::string& detail) {
    std::cout << "CASE " << name << " reproduced=" << reproduced << " " << detail << "\n";
    if (!reproduced) ++failures;
}

// T53. The master commits a row, does not flush, and restarts. Reconnect by
// hello: both sides are at the same sequence, so the fast path skips the row.
void restart_skips_unflushed_row() {
    std::remove("r53-src.db");
    std::remove("r53-dst.db");
    Db src("r53-src.db"), dst("r53-dst.db");
    src.exec(kSchema);
    dst.exec(kSchema);
    {
        Master master(src.p);
        Replica replica(dst.p);
        sync_handshake(master, replica);
        src.exec("INSERT INTO t VALUES (1, 'flushed')");
        deliver_all(replica, master.flush());
        src.exec("INSERT INTO t VALUES (2, 'unflushed')");
        // Process ends here: the row is committed, the session is gone.
    }
    Master master(src.p);
    Replica replica(dst.p);
    sync_handshake(master, replica);
    std::string after_hello = dst.rows("t");
    src.exec("INSERT INTO t VALUES (3, 'later')");
    deliver_all(replica, master.flush());
    std::string after_live = dst.rows("t");
    bool reproduced = after_live == "1=flushed,3=later" && replica.state() == Replica::State::Live;
    report("t53-restart-skips-unflushed-row", reproduced,
           "master=" + src.rows("t") + " replica=" + after_live + " (after hello " + after_hello +
           ") state=" + state_name(replica.state()) + " seq=" + std::to_string(replica.current_seq()));
}

// New: a row written to a table created after the last scan is in no session.
// Manual flush: CREATE TABLE and INSERT, then flush. The flush rescans, but the
// row was committed before the new session existed.
void new_table_row_before_rescan() {
    Db src, dst;
    src.exec(kSchema);
    dst.exec(kSchema);
    Master master(src.p);
    Replica replica(dst.p);
    sync_handshake(master, replica);
    src.exec("INSERT INTO t VALUES (1, 'a')");
    deliver_all(replica, master.flush());
    src.exec("CREATE TABLE added (id INTEGER PRIMARY KEY, val TEXT)");
    src.exec("INSERT INTO added VALUES (1, 'new-table-row')");
    auto emitted = master.flush();
    deliver_all(replica, emitted);
    // The replica adopts the schema the ordinary way: a hello reports the
    // mismatch, the replica auto-migrates and returns to Init, and the next
    // hello is at the same sequence as the master.
    sync_handshake(master, replica);
    sync_handshake(master, replica);
    std::string after_hello = dst.rows("added");
    bool lost = after_hello.empty() && replica.state() == Replica::State::Live &&
                replica.current_seq() == master.current_seq();
    // The next write to that row is an UPDATE of a row the replica lacks.
    src.exec("UPDATE added SET val = 'updated' WHERE id = 1");
    std::string error;
    try {
        deliver_all(replica, master.flush());
    } catch (const std::exception& e) {
        error = e.what();
    }
    report("new-table-row-before-rescan", lost,
           "emitted=" + std::to_string(emitted.size()) + " master.added=" + src.rows("added") +
           " replica.added=" + after_hello + " seq m/r=" + std::to_string(master.current_seq()) +
           "/" + std::to_string(replica.current_seq()) + " state=" + state_name(replica.state()) +
           " next-update-error=\"" + error + "\"");
}

// The same with auto-flush and one Master::exec carrying both statements.
void new_table_row_auto_flush() {
    Db src, dst;
    src.exec(kSchema);
    dst.exec(kSchema);
    std::vector<OutMessage> sent;
    MasterConfig cfg;
    cfg.on_flush = [&](const std::vector<OutMessage>& msgs) {
        sent.insert(sent.end(), msgs.begin(), msgs.end());
    };
    Master master(src.p, cfg);
    Replica replica(dst.p);
    sync_handshake(master, replica);
    master.exec("INSERT INTO t VALUES (1, 'a')");
    deliver_all(replica, sent);
    sent.clear();
    master.exec("CREATE TABLE added (id INTEGER PRIMARY KEY, val TEXT);"
                "INSERT INTO added VALUES (1, 'new-table-row')");
    std::size_t emitted = sent.size();
    deliver_all(replica, sent);
    sent.clear();
    sync_handshake(master, replica);
    sync_handshake(master, replica);
    bool lost = dst.rows("added").empty() && replica.state() == Replica::State::Live &&
                replica.current_seq() == master.current_seq();
    report("new-table-row-auto-flush-one-exec", lost,
           "emitted=" + std::to_string(emitted) + " master.added=" + src.rows("added") +
           " replica.added=" + dst.rows("added") + " state=" + state_name(replica.state()));
}

// New: a changeset for a table the replica does not have yet is applied
// without error and the sequence advances; the rows are skipped. After the
// replica migrates, hello takes the fast path and never sends them.
void changeset_for_missing_table() {
    Db src, dst;
    src.exec(kSchema);
    dst.exec(kSchema);
    Master master(src.p);
    Replica replica(dst.p);
    sync_handshake(master, replica);
    src.exec("CREATE TABLE added (id INTEGER PRIMARY KEY, val TEXT)");
    deliver_all(replica, master.flush());  // rescans; nothing to send
    src.exec("INSERT INTO added VALUES (7, 'seven')");
    auto msgs = master.flush();
    std::string error;
    try {
        deliver_all(replica, msgs);
    } catch (const std::exception& e) {
        error = e.what();
    }
    Seq seq_after_apply = replica.current_seq();
    sync_handshake(master, replica);  // schema mismatch, auto-migrate, Init
    sync_handshake(master, replica);  // same sequence: fast path
    bool lost = error.empty() && seq_after_apply == master.current_seq() &&
                dst.rows("added").empty() && replica.state() == Replica::State::Live;
    report("changeset-for-missing-table-skipped", lost,
           "changesets=" + std::to_string(msgs.size()) + " apply-error=\"" + error +
           "\" replica-seq-after-apply=" + std::to_string(seq_after_apply) +
           " master-seq=" + std::to_string(master.current_seq()) + " replica.added=\"" +
           dst.rows("added") + "\" master.added=" + src.rows("added") +
           " state=" + state_name(replica.state()));
}

// New: Relay's internal Master and Replica both use the "seq" key. After the
// relay's master flushes, the persisted value is the master's, and a reset of
// the relay's replica (the documented reconnect) reads it back.
void relay_shares_sequence_key() {
    Db source_db, relay_db, sink_db;
    source_db.exec(kSchema);
    relay_db.exec(kSchema);
    sink_db.exec(kSchema);
    Master source(source_db.p);
    // Upstream history before the relay connects: an insert and two updates.
    source_db.exec("INSERT INTO t VALUES (1, 'v1')");
    (void)source.flush();
    source_db.exec("UPDATE t SET val = 'v2' WHERE id = 1");
    (void)source.flush();
    source_db.exec("UPDATE t SET val = 'v3' WHERE id = 1");
    (void)source.flush();
    Relay relay(relay_db.p);
    std::vector<OutMessage> downstream;
    relay.add_sink([&](const OutMessage& m) { downstream.push_back(m); });
    sync_handshake(source, relay);
    std::string key_after_handshake = relay_db.meta("seq");
    // Reconnect upstream.
    relay.reset();
    std::string error;
    try {
        sync_handshake(source, relay);
    } catch (const std::exception& e) {
        error = e.what();
    }
    // One more upstream write.
    source_db.exec("UPDATE t SET val = 'v4' WHERE id = 1");
    std::string live_error;
    try {
        for (const auto& m : source.flush()) relay.handle_upstream(m.msg);
    } catch (const std::exception& e) {
        live_error = e.what();
    }
    bool reproduced = key_after_handshake != std::to_string(source.current_seq()) &&
                      (!error.empty() || !live_error.empty() || relay_db.rows("t") != "1=v4");
    report("relay-shares-sequence-key", reproduced,
           "source-seq=" + std::to_string(source.current_seq()) +
           " relay-key-after-handshake=" + key_after_handshake +
           " reconnect-error=\"" + error + "\" live-error=\"" + live_error +
           "\" relay.t=" + relay_db.rows("t") + " source.t=" + source_db.rows("t"));
}

// New: a changeset that arrives during converge makes the replica answer with
// ErrorMsg(InvalidState). A transport that forwards everything the replica
// returns (sync_handshake does) delivers it to the master, whose answer to any
// ErrorMsg is ErrorMsg(InvalidState), and that latches the replica in Error.
void early_changeset_error_echo() {
    Db src, dst;
    src.exec(kSchema);
    dst.exec(kSchema);
    Master master(src.p);
    Replica replica(dst.p);
    sync_handshake(master, replica);
    src.exec("INSERT INTO t VALUES (1, 'a')");
    auto live = master.flush();
    auto round = replica.converge();  // DiffBuckets
    std::vector<OutMessage> to_master;
    for (const auto& m : live) {
        auto r = replica.handle_message(m.msg);  // early changeset
        to_master.insert(to_master.end(), r.messages.begin(), r.messages.end());
    }
    std::vector<OutMessage> to_replica;
    for (const auto& m : to_master) {
        auto r = master.handle_message(m.msg);
        to_replica.insert(to_replica.end(), r.begin(), r.end());
    }
    for (const auto& m : to_replica) replica.handle_message(m.msg);
    auto after_echo = replica.state();
    // Finish the round that was in flight.
    std::vector<OutMessage> pending;
    for (const auto& m : round) {
        auto r = master.handle_message(m.msg);
        pending.insert(pending.end(), r.begin(), r.end());
    }
    for (int step = 0; step < 6 && !pending.empty(); ++step) {
        std::vector<OutMessage> next;
        for (const auto& m : pending) {
            if (step % 2 == 0) {
                auto r = replica.handle_message(m.msg);
                next.insert(next.end(), r.messages.begin(), r.messages.end());
            } else {
                auto r = master.handle_message(m.msg);
                next.insert(next.end(), r.begin(), r.end());
            }
        }
        pending.swap(next);
    }
    bool reproduced = after_echo == Replica::State::Error && replica.state() == Replica::State::Error;
    report("early-changeset-error-echo-latches-error", reproduced,
           std::string("after-echo=") + state_name(after_echo) + " after-round=" +
           state_name(replica.state()) + " replica.t=" + dst.rows("t"));
}

// New: a RowHashes from an earlier round answers the current round. The master
// treats every pending range the old message does not cover as empty on the
// replica, so a row the replica holds there is never deleted. The current
// round's NeedBuckets is best-effort; when it is lost the replica stays Live
// at the master's sequence with a row the master deleted.
void stale_row_hashes_miss_delete() {
    Db src, dst;
    src.exec(kSchema);
    dst.exec(kSchema);
    MasterConfig cfg;
    cfg.changeset_queue_size = 0;
    Master master(src.p, cfg);
    Replica replica(dst.p);
    // Rows far apart so they fall in different buckets.
    src.exec("INSERT INTO t VALUES (1, 'a'), (5000, 'b')");
    sync_handshake(master, replica);
    // Round 1 starts (a periodic convergence check).
    auto bh1 = replica.converge();
    // Master deletes row 1. The changeset reaches the replica, which is in
    // DiffBuckets and refuses it (InvalidState); nothing is lost in transit.
    src.exec("DELETE FROM t WHERE id = 1");
    std::size_t refused = 0;
    for (const auto& m : master.flush()) {
        auto r = replica.handle_message(m.msg);
        if (!r.messages.empty() && std::holds_alternative<ErrorMsg>(r.messages.front().msg)) ++refused;
    }
    auto nb1 = master.handle_message(bh1.front().msg);   // NeedBuckets: row 1's bucket
    auto rh1 = replica.handle_message(nb1.front().msg);  // RowHashes for that bucket
    // Master deletes row 5000; the replica (DiffRows) refuses that changeset too.
    src.exec("DELETE FROM t WHERE id = 5000");
    for (const auto& m : master.flush()) {
        auto r = replica.handle_message(m.msg);
        if (!r.messages.empty() && std::holds_alternative<ErrorMsg>(r.messages.front().msg)) ++refused;
    }
    // Round 2 starts before round 1's RowHashes reaches the master.
    auto bh2 = replica.converge();
    auto nb2 = master.handle_message(bh2.front().msg);  // NeedBuckets for both buckets
    // Round 1's RowHashes arrives now and is answered with a DiffReady that
    // deletes row 1 only.
    auto ready = master.handle_message(rh1.messages.front().msg);
    for (const auto& m : ready) replica.handle_message(m.msg);
    // nb2 is best effort and is lost.
    (void)nb2;
    bool reproduced = refused >= 2 && replica.state() == Replica::State::Live &&
                      replica.current_seq() == master.current_seq() &&
                      dst.rows("t") != src.rows("t");
    // A hello now takes the fast path and keeps the divergence.
    replica.reset();
    sync_handshake(master, replica);
    reproduced = reproduced && dst.rows("t") != src.rows("t") &&
                 replica.state() == Replica::State::Live;
    report("stale-row-hashes-miss-delete", reproduced,
           "refused=" + std::to_string(refused) + " master.t=\"" + src.rows("t") + "\" replica.t=\"" + dst.rows("t") + "\" seq m/r=" +
           std::to_string(master.current_seq()) + "/" + std::to_string(replica.current_seq()) +
           " state=" + state_name(replica.state()));
}

// T54. Two Peer links on one server database share "master_seq". The link
// with fewer writes overwrites the counter; when the busier link is recreated
// it starts from the other link's value.
void peers_share_master_seq() {
    const char* schema =
        "CREATE TABLE s (id INTEGER PRIMARY KEY, val TEXT);"
        "CREATE TABLE a (id INTEGER PRIMARY KEY, val TEXT);"
        "CREATE TABLE b (id INTEGER PRIMARY KEY, val TEXT)";
    Db server_db, a_db, b_db;
    server_db.exec(schema);
    a_db.exec(schema);
    b_db.exec(schema);
    auto make_server = [&]() {
        PeerConfig c;
        c.role = PeerRole::Server;
        return std::make_unique<Peer>(server_db.p, c);
    };
    auto make_client = [&](Db& db, const char* table) {
        PeerConfig c;
        c.role = PeerRole::Client;
        c.owned_tables = {table};
        return std::make_unique<Peer>(db.p, c);
    };
    auto server_a = make_server();
    auto server_b = make_server();
    auto client_a = make_client(a_db, "a");
    auto client_b = make_client(b_db, "b");
    sync_handshake(*client_a, *server_a);
    sync_handshake(*client_b, *server_b);
    auto pump = [](Peer& from, Peer& to) {
        for (const auto& m : from.flush()) to.handle_message(m.msg);
    };
    // Five server writes, each flushed to A only (B is slow to flush).
    for (int i = 1; i <= 5; ++i) {
        server_db.exec("INSERT INTO s VALUES (" + std::to_string(i) + ", 's" + std::to_string(i) + "')");
        pump(*server_a, *client_a);
    }
    // B's link now flushes once: its Master was at seq 0, writes 1 under the shared key.
    pump(*server_b, *client_b);
    std::string key = server_db.meta("master_seq");
    // A reconnects: both sides recreate their link objects.
    server_a = make_server();
    client_a->reset();
    std::string error;
    try {
        sync_handshake(*client_a, *server_a);
    } catch (const std::exception& e) {
        error = e.what();
    }
    for (int i = 6; i <= 7; ++i) {
        server_db.exec("INSERT INTO s VALUES (" + std::to_string(i) + ", 's" + std::to_string(i) + "')");
        try {
            pump(*server_a, *client_a);
        } catch (const std::exception& e) {
            error += std::string(" live: ") + e.what();
        }
    }
    bool reproduced = a_db.rows("s") != server_db.rows("s");
    report("t54-peers-share-master-seq", reproduced,
           "shared-key=" + key + " client_a.s=\"" + a_db.rows("s") + "\" server.s=\"" +
           server_db.rows("s") + "\" client_a-state=" +
           std::to_string(static_cast<int>(client_a->state())) + " error=\"" + error + "\"");
}

// New, found by TLC (cfg/fanout-reliable, section 5 trace F1). One replica,
// a reliable ordered transport, no loss and no duplicate: the replica calls
// converge() a second time while its first round is in flight. Round 1's
// DiffReady is applied after round 2's BucketHashes was taken, so round 2
// compares the master with an older snapshot, finds every bucket equal, and
// answers with a DiffReady at a newer sequence that carries no rows. The
// changeset that deletes the row has that sequence and is skipped as a
// duplicate.
void overlapping_rounds_skip_delete() {
    Db src, dst;
    src.exec(kSchema);
    dst.exec(kSchema);
    Master master(src.p);
    Replica replica(dst.p);
    sync_handshake(master, replica);
    src.exec("INSERT INTO t VALUES (1, 'a')");              // not flushed yet
    auto bh1 = replica.converge();
    auto nb1 = master.handle_message(bh1.front().msg);      // bucket of row 1 differs
    auto rh1 = replica.handle_message(nb1.front().msg);
    auto bh2 = replica.converge();                          // snapshot: no rows
    auto dr1 = master.handle_message(rh1.messages.front().msg);  // DiffReady(1) with row 1
    src.exec("DELETE FROM t WHERE id = 1");                 // not flushed yet
    deliver_all(replica, dr1);                              // replica: row 1, seq 1, Live
    auto round2 = master.handle_message(bh2.front().msg);   // all buckets match: NB{}, DiffReady(2)
    auto live = master.flush();                             // C(1) insert, C(2) delete
    deliver_all(replica, round2);
    std::string error;
    try {
        deliver_all(replica, live);
    } catch (const std::exception& e) {
        error = e.what();
    }
    bool reproduced = replica.state() == Replica::State::Live &&
                      replica.current_seq() == master.current_seq() &&
                      src.rows("t").empty() && dst.rows("t") == "1=a";
    replica.reset();
    sync_handshake(master, replica);  // hello: same sequence, fast path
    reproduced = reproduced && dst.rows("t") == "1=a";
    report("overlapping-rounds-skip-delete", reproduced,
           "master.t=\"" + src.rows("t") + "\" replica.t=\"" + dst.rows("t") + "\" seq m/r=" +
           std::to_string(master.current_seq()) + "/" + std::to_string(replica.current_seq()) +
           " state=" + state_name(replica.state()) + " error=\"" + error + "\"");

    // G1: once the rows and the sequence disagree, converge() cannot repair
    // them while the changeset queue covers the replica. The master writes
    // row 1 again; the changeset conflicts with the ghost row and aborts, so
    // the replica stays one behind; every converge() then takes the queue
    // replay path (1977-2002) instead of comparing data, and replays the
    // same conflicting changeset.
    src.exec("INSERT INTO t VALUES (1, 'b')");
    std::string live_error;
    try {
        deliver_all(replica, master.flush());
    } catch (const std::exception& e) {
        live_error = e.what();
    }
    int repairs_failed = 0;
    std::string repair_error;
    for (int attempt = 0; attempt < 3; ++attempt) {
        try {
            for (const auto& bh : replica.converge()) {
                for (const auto& out : master.handle_message(bh.msg)) {
                    for (const auto& back : replica.handle_message(out.msg).messages) {
                        for (const auto& out2 : master.handle_message(back.msg)) {
                            replica.handle_message(out2.msg);
                        }
                    }
                }
            }
        } catch (const std::exception& e) {
            repair_error = e.what();
            ++repairs_failed;
        }
    }
    bool stuck = !live_error.empty() && repairs_failed == 3 && dst.rows("t") == "1=a" &&
                 src.rows("t") == "1=b";
    report("converge-cannot-repair-inside-queue", stuck,
           "live-error=\"" + live_error + "\" converge-failures=" + std::to_string(repairs_failed) +
           "/3 last=\"" + repair_error + "\" master.t=\"" + src.rows("t") + "\" replica.t=\"" +
           dst.rows("t") + "\" seq m/r=" + std::to_string(master.current_seq()) + "/" +
           std::to_string(replica.current_seq()));
}

// U1. stash_session restarts the session and increments the sequence before
// write_seq persists it (1728-1733). If write_seq fails (here SQLITE_BUSY
// from a second connection's write lock), the changeset is in neither the
// session nor the withheld list, and memory is ahead of disk. After a
// restart the row is committed and in no changeset, and hello takes the
// fast path.
void write_seq_failure_drops_changeset() {
    std::remove("u1-src.db");
    std::remove("u1-src.db-journal");
    Db src("u1-src.db"), dst;
    src.exec(kSchema);
    dst.exec(kSchema);
    std::string error;
    Seq memory_seq = 0;
    std::string disk_seq;
    std::size_t second_flush = 0;
    {
        Master master(src.p);
        Replica replica(dst.p);
        sync_handshake(master, replica);
        src.exec("INSERT INTO t VALUES (1, 'one')");
        deliver_all(replica, master.flush());  // seq 1 everywhere
        src.exec("INSERT INTO t VALUES (2, 'two')");
        Db other("u1-src.db");
        other.exec("BEGIN IMMEDIATE");  // holds the write lock
        try {
            (void)master.flush();
        } catch (const std::exception& e) {
            error = e.what();
        }
        other.exec("ROLLBACK");
        auto again = master.flush();  // nothing left to send
        second_flush = again.size();
        deliver_all(replica, again);
        memory_seq = master.current_seq();
        disk_seq = src.meta("seq");
    }
    Master master(src.p);  // restart
    Replica replica(dst.p);
    sync_handshake(master, replica);
    bool reproduced = !error.empty() && second_flush == 0 && dst.rows("t") == "1=one" &&
                      src.rows("t") == "1=one,2=two" && replica.state() == Replica::State::Live;
    report("u1-write-seq-failure-drops-changeset", reproduced,
           "flush-error=\"" + error + "\" second-flush=" + std::to_string(second_flush) +
           " memory-seq=" + std::to_string(memory_seq) + " disk-seq=" + disk_seq +
           " after-restart master.t=\"" + src.rows("t") + "\" replica.t=\"" + dst.rows("t") +
           "\" state=" + state_name(replica.state()));
}

// T54, replica side. Two client links on one server: the server's Replica
// for each client persists under the same "replica_seq". Client A's five
// changesets put the key at 5; client B's one leaves its link at 1, but a
// recreated server link for B reads 5, refuses B's DiffReady(1) as stale and
// never takes B's later rows.
void peers_share_replica_seq() {
    const char* schema =
        "CREATE TABLE s (id INTEGER PRIMARY KEY, val TEXT);"
        "CREATE TABLE a (id INTEGER PRIMARY KEY, val TEXT);"
        "CREATE TABLE b (id INTEGER PRIMARY KEY, val TEXT)";
    Db server_db, a_db, b_db;
    server_db.exec(schema);
    a_db.exec(schema);
    b_db.exec(schema);
    auto make_server = [&]() {
        PeerConfig c;
        c.role = PeerRole::Server;
        return std::make_unique<Peer>(server_db.p, c);
    };
    auto make_client = [&](Db& db, const char* table) {
        PeerConfig c;
        c.role = PeerRole::Client;
        c.owned_tables = {table};
        return std::make_unique<Peer>(db.p, c);
    };
    auto server_a = make_server();
    auto server_b = make_server();
    auto client_a = make_client(a_db, "a");
    auto client_b = make_client(b_db, "b");
    sync_handshake(*client_a, *server_a);
    sync_handshake(*client_b, *server_b);
    auto pump = [](Peer& from, Peer& to) {
        for (const auto& m : from.flush()) to.handle_message(m.msg);
    };
    b_db.exec("INSERT INTO b VALUES (1, 'b1')");
    pump(*client_b, *server_b);  // server replica for B at 1
    for (int i = 1; i <= 5; ++i) {
        a_db.exec("INSERT INTO a VALUES (" + std::to_string(i) + ", 'a" + std::to_string(i) + "')");
        pump(*client_a, *server_a);  // shared key ends at 5
    }
    std::string key = server_db.meta("replica_seq");
    // B reconnects.
    server_b = make_server();
    client_b->reset();
    std::string error;
    try {
        sync_handshake(*client_b, *server_b);
    } catch (const std::exception& e) {
        error = e.what();
    }
    for (int i = 2; i <= 3; ++i) {
        b_db.exec("INSERT INTO b VALUES (" + std::to_string(i) + ", 'b" + std::to_string(i) + "')");
        try {
            pump(*client_b, *server_b);
        } catch (const std::exception& e) {
            error += std::string(" live: ") + e.what();
        }
    }
    bool reproduced = server_db.rows("b") != b_db.rows("b");
    report("t54-peers-share-replica-seq", reproduced,
           "shared-key=" + key + " server.b=\"" + server_db.rows("b") + "\" client_b.b=\"" +
           b_db.rows("b") + "\" server_b-state=" +
           std::to_string(static_cast<int>(server_b->state())) + " error=\"" + error + "\"");
}

// get_tracked_tables excludes names LIKE '_sqlpipe_%', '_sqlift_%' and
// 'sqlite_%' (874-878). In LIKE, '_' matches any one character, so user
// tables such as "sqlite3_cache" or "xsqlpipe_jobs" are silently not
// replicated.
void like_wildcard_untracks_user_tables() {
    Db src, dst;
    const char* schema =
        "CREATE TABLE sqlite3_cache (id INTEGER PRIMARY KEY, val TEXT);"
        "CREATE TABLE xsqlpipe_jobs (id INTEGER PRIMARY KEY, val TEXT);"
        "CREATE TABLE plain (id INTEGER PRIMARY KEY, val TEXT)";
    src.exec(schema);
    dst.exec(schema);
    Master master(src.p);
    Replica replica(dst.p);
    sync_handshake(master, replica);
    src.exec("INSERT INTO sqlite3_cache VALUES (1, 'c');"
             "INSERT INTO xsqlpipe_jobs VALUES (1, 'j');"
             "INSERT INTO plain VALUES (1, 'p')");
    deliver_all(replica, master.flush());
    replica.reset();
    for (const auto& m : replica.converge()) {
        for (const auto& r : master.handle_message(m.msg)) {
            auto back = replica.handle_message(r.msg);
            for (const auto& b : back.messages) {
                for (const auto& r2 : master.handle_message(b.msg)) replica.handle_message(r2.msg);
            }
        }
    }
    bool reproduced = dst.rows("plain") == "1=p" && dst.rows("sqlite3_cache").empty() &&
                      dst.rows("xsqlpipe_jobs").empty();
    report("like-wildcard-untracks-user-tables", reproduced,
           "replica plain=\"" + dst.rows("plain") + "\" sqlite3_cache=\"" +
           dst.rows("sqlite3_cache") + "\" xsqlpipe_jobs=\"" + dst.rows("xsqlpipe_jobs") +
           "\" (master has one row in each) state=" + state_name(replica.state()));
}

}  // namespace

int main() {
    const std::vector<std::pair<const char*, std::function<void()>>> cases = {
        {"like", like_wildcard_untracks_user_tables},
        {"u1", write_seq_failure_drops_changeset},
        {"t54-replica", peers_share_replica_seq},
        {"overlap", overlapping_rounds_skip_delete},
        {"t53", restart_skips_unflushed_row},
        {"newtable", new_table_row_before_rescan},
        {"newtable-auto", new_table_row_auto_flush},
        {"missing-table", changeset_for_missing_table},
        {"relay", relay_shares_sequence_key},
        {"echo", early_changeset_error_echo},
        {"stale-rowhashes", stale_row_hashes_miss_delete},
        {"t54", peers_share_master_seq},
    };
    for (const auto& [name, fn] : cases) {
        try {
            fn();
        } catch (const std::exception& e) {
            report(name, false, std::string("threw: ") + e.what());
        }
    }
    return failures;
}
