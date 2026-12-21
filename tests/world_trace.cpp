// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0
//
// Records runs of a real Master and two Replicas in the variables of
// formal/Sync.tla, for TLC to check as behaviours of that model
// (formal/SyncTrace.tla, scripts/check-traces.sh).
//
// The harness plays the model's environment. It holds the messages in
// flight and, on a seeded schedule, does one of the things the model's
// Next allows: a write, a commit from another connection, flush(), a
// master restart, converge(), reset(), a replica restart, or delivering,
// duplicating or dropping a message. After each it writes the state down.
// What the code holds in memory it reads through the library's test seam
// (detail::probe_master, detail::probe_replica); rows it reads from the
// databases; messages it reads off the wire types.
//
// A few of the model's variables have no counterpart to read: which rows
// a capture session has seen written, as opposed to what it would send,
// and the history kept for the model's properties. The harness keeps
// those itself by the model's rule. They are compared with the code all
// the same, where the code acts on them: a changeset's or a diff's
// content is read from the message the code built, and TLC compares it
// with what the model builds from those variables.
//
// The table has a key and no other column, as the model's rows have no
// values, and one bucket per row. The schema never changes here, so every
// schema in the record is the first.
//
//   world_trace <traces> <steps> <first seed> <out.tla>
#include <sqlpipe.h>

#include <nlohmann/json.hpp>
#include <sqlite3.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <map>
#include <optional>
#include <random>
#include <set>
#include <sstream>
#include <string>
#include <unistd.h>
#include <vector>

// The library's test seam (dist/sqlpipe.cpp). Not in sqlpipe.h.
namespace sqlpipe::detail {
extern void (*machine_trace)(const char* machine, const std::string& record);
extern bool world_probes;
std::string probe_master(sqlite3* db);
std::string probe_replica(sqlite3* db);
}

using namespace sqlpipe;
using json = nlohmann::json;

namespace {

constexpr int kReplicas = 2;
constexpr int kRows = 3;           // row ids 1..kRows
constexpr int kQueueLen = 2;       // QueueLen in formal/SyncTrace.cfg
constexpr int kMaxRounds = 60;     // MaxRounds there, per replica
constexpr const char* kTable = "t";

using Rows = std::set<int>;

// Which transitions the runs took, to say how much of the machines they
// reached.
std::map<std::string, std::map<std::string, int>> g_taken;
void count_transition(const char* machine, const std::string& record) {
    const std::string key = "transition |-> \"";
    auto at = record.rfind(key);
    if (at == std::string::npos) return;
    at += key.size();
    ++g_taken[machine][record.substr(at, record.find('"', at) - at)];
}

[[noreturn]] void die(const std::string& what) {
    std::cerr << "world_trace: " << what << "\n";
    std::exit(2);
}

void exec(sqlite3* db, const std::string& sql) {
    char* err = nullptr;
    if (sqlite3_exec(db, sql.c_str(), nullptr, nullptr, &err) != SQLITE_OK) {
        std::string msg = err ? err : "error";
        sqlite3_free(err);
        die(msg + ": " + sql);
    }
}

sqlite3* open_db(const std::string& path) {
    sqlite3* db = nullptr;
    if (sqlite3_open(path.c_str(), &db) != SQLITE_OK) die("cannot open " + path);
    sqlite3_busy_timeout(db, 5000);
    return db;
}

Rows rows_of(sqlite3* db) {
    Rows out;
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db, "SELECT id FROM t", -1, &stmt, nullptr) != SQLITE_OK) {
        die(sqlite3_errmsg(db));
    }
    while (sqlite3_step(stmt) == SQLITE_ROW) out.insert(sqlite3_column_int(stmt, 0));
    sqlite3_finalize(stmt);
    return out;
}

// The rows a changeset or patchset writes and deletes.
std::pair<Rows, Rows> blob_rows(const Changeset& data) {
    Rows adds, dels;
    if (data.empty()) return {adds, dels};
    sqlite3_changeset_iter* it = nullptr;
    if (sqlite3changeset_start(&it, static_cast<int>(data.size()),
            const_cast<void*>(static_cast<const void*>(data.data()))) != SQLITE_OK) {
        die("sqlite3changeset_start");
    }
    while (sqlite3changeset_next(it) == SQLITE_ROW) {
        const char* table = nullptr;
        int ncol = 0, op = 0, indirect = 0;
        sqlite3changeset_op(it, &table, &ncol, &op, &indirect);
        if (std::string(table ? table : "") != kTable) die("a change to another table");
        sqlite3_value* v = nullptr;
        if (op == SQLITE_INSERT) sqlite3changeset_new(it, 0, &v);
        else sqlite3changeset_old(it, 0, &v);
        if (!v) die("a change with no key");
        int id = sqlite3_value_int(v);
        if (op == SQLITE_INSERT) adds.insert(id);
        else if (op == SQLITE_DELETE) dels.insert(id);
        else die("an update: the table has only its key");
    }
    sqlite3changeset_finalize(it);
    return {adds, dels};
}

// ── TLA+ text ───────────────────────────────────────────────────────

std::string tla(const Rows& rows) {
    std::string out = "{";
    for (int x : rows) out += (out.size() > 1 ? ", " : "") + std::to_string(x);
    return out + "}";
}
std::string tla(bool b) { return b ? "TRUE" : "FALSE"; }
std::string replica_name(int r) { return "\"r" + std::to_string(r + 1) + "\""; }

// A message in flight: the model's record for it, and the message itself.
struct Flight {
    std::string record;  // TLA+ text; also what makes two messages the same
    int to = -1;         // replica index, or -1 for the master
    int from = -1;       // the replica that sent it, when to the master
    Message msg;
};

// ── The world ───────────────────────────────────────────────────────

struct World {
    std::mt19937 rng;
    std::string dir;
    std::string mpath;
    std::string rpath[kReplicas];
    sqlite3* mdb = nullptr;
    sqlite3* other = nullptr;  // another connection to the master's database
    sqlite3* rdb[kReplicas] = {};
    std::optional<Master> master;
    std::optional<Replica> replica[kReplicas];
    MasterConfig mc;

    // The model's variables that have nothing in the code to be read from.
    Rows session, fresh;                              // m_session, m_fresh
    std::map<Seq, Rows> hist;                         // m_hist
    std::map<Seq, std::pair<Rows, Rows>> changesets;  // m_cs
    int writes = 0;
    bool unnoticed = false, reopened = false;
    Rows escaped, escaped_ever;
    struct RoundGhost { Rows seen, fresh; };
    std::map<std::uint64_t, RoundGhost> round_ghost;  // by the code's round id
    int used[kReplicas] = {};
    bool alarm[kReplicas] = {};
    std::map<std::string, int> adv = {
        {"dups", 0}, {"losses", 0}, {"faults", 0}, {"resets", 0},
        {"crashes", 0}, {"restarts", 0}, {"foreign", 0}, {"ddl", 0}, {"misses", 0}, {"schema", 0}};

    // The code's round ids, as the model numbers them.
    std::map<std::uint64_t, int> round_alias;
    std::map<std::string, Flight> net;
    std::vector<std::string> states;  // one TLA+ record per state
    std::vector<std::string> notes;   // what led to each

    World(unsigned seed, const std::string& scratch) : rng(seed), dir(scratch) {
        mpath = dir + "/m.db";
        for (int r = 0; r < kReplicas; ++r) rpath[r] = dir + "/r" + std::to_string(r) + ".db";
        for (const auto& path : {mpath, rpath[0], rpath[1]}) {
            for (const char* suffix : {"", "-wal", "-shm", "-journal"}) {
                std::remove((path + suffix).c_str());
            }
        }
        const std::string schema = "CREATE TABLE t (id INTEGER PRIMARY KEY)";
        mdb = open_db(mpath);
        exec(mdb, "PRAGMA journal_mode=WAL");
        exec(mdb, schema);
        other = open_db(mpath);
        for (int r = 0; r < kReplicas; ++r) {
            rdb[r] = open_db(rpath[r]);
            exec(rdb[r], schema);
            // StartEmpty = FALSE: a replica begins with any rows.
            for (int x = 1; x <= kRows; ++x) {
                if (rng() % 2) exec(rdb[r], "INSERT INTO t VALUES (" + std::to_string(x) + ")");
            }
        }
        mc.bucket_size = 1;
        mc.changeset_queue_size = kQueueLen;
        // Half the runs get partial diffs: a budget of one byte splits
        // every diff that can be split.
        if (rng() % 2) mc.diff_chunk_bytes = 1;
        hist[0] = {};
        master.emplace(mdb, mc);
        for (int r = 0; r < kReplicas; ++r) open_replica(r);
        record("start");
    }

    ~World() {
        for (auto& r : replica) r.reset();
        master.reset();
        for (auto* db : rdb) sqlite3_close(db);
        sqlite3_close(other);
        sqlite3_close(mdb);
    }

    void open_replica(int r) {
        ReplicaConfig rc;
        rc.bucket_size = 1;
        replica[r].emplace(rdb[r], rc);
    }

    json mprobe() { return json::parse(detail::probe_master(mdb)); }
    json rprobe(int r) { return json::parse(detail::probe_replica(rdb[r])); }

    // What the master's own session would send now, by the model's rule.
    Rows session_adds(const Rows& now) const {
        Rows out;
        for (int x : fresh) if (now.contains(x)) out.insert(x);
        return out;
    }
    Rows session_dels(const Rows& now) const {
        Rows out;
        for (int x : session) if (!fresh.contains(x) && !now.contains(x)) out.insert(x);
        return out;
    }

    int alias(std::uint64_t id) {
        if (id == 0) return 0;
        auto it = round_alias.find(id);
        if (it == round_alias.end()) die("a round id no replica announced");
        return it->second;
    }

    // ── Messages ────────────────────────────────────────────────────

    Rows range_rows(std::int64_t lo, std::int64_t hi) {
        Rows out;
        for (int x = 1; x <= kRows; ++x) if (x >= lo && x <= hi) out.insert(x);
        return out;
    }

    void send(Flight f) { net[f.record] = std::move(f); }

    // A message the master sent to replica r.
    void to_replica(int r, const Message& msg) {
        Flight f;
        f.to = r;
        f.msg = msg;
        std::ostringstream o;
        if (auto* need = std::get_if<NeedBucketsMsg>(&msg)) {
            Rows rows;
            for (const auto& range : need->ranges) rows.merge(range_rows(range.lo, range.hi));
            o << "[type |-> \"NeedBuckets\", to |-> " << replica_name(r) << ", round |-> "
              << alias(need->round) << ", need |-> " << tla(rows) << "]";
        } else if (auto* diff = std::get_if<DiffReadyMsg>(&msg)) {
            auto [adds, ignored] = blob_rows(diff->patchset);
            Rows dels;
            for (const auto& td : diff->deletes) dels.insert(td.rowids.begin(), td.rowids.end());
            o << "[type |-> \"DiffReady\", to |-> " << replica_name(r) << ", round |-> "
              << alias(diff->round) << ", seq |-> " << diff->seq << ", adds |-> " << tla(adds)
              << ", dels |-> " << tla(dels) << ", partial |-> " << tla(diff->partial)
              << ", schema |-> 0]";
        } else if (auto* cs = std::get_if<ChangesetMsg>(&msg)) {
            auto [adds, dels] = blob_rows(cs->data);
            o << "[type |-> \"Changeset\", to |-> " << replica_name(r) << ", seq |-> " << cs->seq
              << ", adds |-> " << tla(adds) << ", dels |-> " << tla(dels) << ", schema |-> 0]";
        } else if (auto* err = std::get_if<ErrorMsg>(&msg)) {
            if (err->code == ErrorCode::SchemaMismatch) die("a schema mismatch: the schema never changes here");
            o << "[type |-> \"Error\", to |-> " << replica_name(r) << ", round |-> "
              << alias(err->round) << ", code |-> \""
              << (err->code == ErrorCode::ResyncNeeded ? "resync" : "fatal")
              << "\", schema |-> 0]";
        } else {
            die("the master sent a message the model has no record for");
        }
        f.record = o.str();
        send(std::move(f));
    }

    // What replica r answered. An AckMsg is not modelled and goes nowhere.
    void from_replica(int r, const std::vector<OutMessage>& out) {
        for (const auto& om : out) {
            Flight f;
            f.from = r;
            f.msg = om.msg;
            std::ostringstream o;
            if (auto* b = std::get_if<BucketHashesMsg>(&om.msg)) {
                // A new round: the model numbers it by how many the
                // replica has started.
                ++used[r];
                round_alias[b->round] = (r + 1) * 100 + used[r];
                alarm[r] = false;
                o << "[type |-> \"BucketHashes\", to |-> \"master\", from |-> " << replica_name(r)
                  << ", round |-> " << alias(b->round) << ", seq |-> " << b->last_seq
                  << ", rows |-> " << tla(rows_of(rdb[r])) << ", schema |-> 0]";
            } else if (auto* rh = std::get_if<RowHashesMsg>(&om.msg)) {
                Rows asked, rows;
                for (const auto& e : rh->entries) {
                    asked.merge(range_rows(e.lo, e.hi));
                    for (const auto& run : e.runs) {
                        for (std::int64_t i = 0; i < run.count; ++i) {
                            rows.insert(static_cast<int>(run.start_rowid + i));
                        }
                    }
                }
                o << "[type |-> \"RowHashes\", to |-> \"master\", from |-> " << replica_name(r)
                  << ", round |-> " << alias(rh->round) << ", asked |-> " << tla(asked)
                  << ", rows |-> " << tla(rows) << "]";
            } else if (std::holds_alternative<ErrorMsg>(om.msg)) {
                o << "[type |-> \"Error\", to |-> \"master\", from |-> " << replica_name(r) << "]";
            } else if (std::holds_alternative<AckMsg>(om.msg)) {
                continue;
            } else {
                die("a replica sent a message the model has no record for");
            }
            f.record = o.str();
            send(std::move(f));
        }
    }

    // ── What follows a call into the master ─────────────────────────

    // The master's sequence may have moved and its session may have been
    // closed. `before` is the sequence before the call, `adds` and `dels`
    // what the session would have sent then, and `marked` whether the call
    // had a mark to make first (which takes the sequence number before the
    // changeset's).
    void after_master(Seq before, const Rows& adds, const Rows& dels, bool marked) {
        auto probe = mprobe();
        const Seq now = probe["seq"].get<Seq>();
        const Rows rows = rows_of(mdb);
        const bool had = !adds.empty() || !dels.empty();
        const bool closed = had && probe["session"].empty();
        if (closed) {
            changesets[before + (marked ? 2 : 1)] = {adds, dels};
            session.clear();
            fresh.clear();
        }
        for (Seq s = before + 1; s <= now; ++s) hist[s] = rows;
        // A round the master no longer holds takes its session with it.
        std::set<std::uint64_t> open;
        for (const auto& round : probe["rounds"]) {
            auto id = std::stoull(round["id"].get<std::string>());
            open.insert(id);
            round_ghost.try_emplace(id);
        }
        std::erase_if(round_ghost, [&](const auto& kv) { return !open.contains(kv.first); });
    }

    // ── Actions ─────────────────────────────────────────────────────

    void write(int x) {
        const Rows rows = rows_of(mdb);
        const bool there = rows.contains(x);
        exec(mdb, there ? "DELETE FROM t WHERE id = " + std::to_string(x)
                        : "INSERT INTO t VALUES (" + std::to_string(x) + ")");
        ++writes;
        if (!session.contains(x)) {
            session.insert(x);
            if (!there) fresh.insert(x);
        }
        for (auto& [id, ghost] : round_ghost) {
            if (ghost.seen.insert(x).second && !there) ghost.fresh.insert(x);
        }
        record("write " + std::to_string(x));
    }

    void foreign_write(int x) {
        const bool there = rows_of(mdb).contains(x);
        exec(other, there ? "DELETE FROM t WHERE id = " + std::to_string(x)
                          : "INSERT INTO t VALUES (" + std::to_string(x) + ")");
        ++adv["foreign"];
        unnoticed = true;
        escaped.insert(x);
        escaped_ever.insert(x);
        record("another connection writes " + std::to_string(x));
    }

    bool flush_enabled() {
        const Rows rows = rows_of(mdb);
        return !session_adds(rows).empty() || !session_dels(rows).empty() ||
               !mprobe()["withheld"].empty() || unnoticed || reopened;
    }

    void flush() {
        const Rows rows = rows_of(mdb);
        const Rows adds = session_adds(rows), dels = session_dels(rows);
        const Seq before = master->current_seq();
        auto out = master->flush();
        // Which replicas are connected for this broadcast.
        std::string who;
        for (int r = 0; r < kReplicas; ++r) {
            if (rng() % 8 == 0) {
                ++adv["misses"];
                alarm[r] = true;  // its link is down, and the application sees that
                who += " (r" + std::to_string(r + 1) + " not connected)";
                continue;
            }
            for (const auto& om : out) to_replica(r, om.msg);
        }
        const bool marked = unnoticed;
        if (unnoticed) escaped.clear();
        unnoticed = reopened = false;
        after_master(before, adds, dels, marked);
        record("flush" + who);
    }

    void master_restart() {
        const Seq before = master->current_seq();
        master.reset();
        sqlite3_close(mdb);
        mdb = open_db(mpath);
        master.emplace(mdb, mc);
        ++adv["restarts"];
        escaped_ever.insert(session.begin(), session.end());
        escaped_ever.insert(escaped.begin(), escaped.end());
        escaped.clear();
        session.clear();
        fresh.clear();
        unnoticed = false;
        reopened = true;
        round_ghost.clear();
        const Rows rows = rows_of(mdb);
        for (Seq s = before + 1; s <= master->current_seq(); ++s) hist[s] = rows;
        record("the master restarts");
    }

    void converge(int r) {
        from_replica(r, replica[r]->converge());
        record("r" + std::to_string(r + 1) + " converges");
    }

    void reset(int r) {
        replica[r]->reset();
        ++adv["resets"];
        record("r" + std::to_string(r + 1) + " resets");
    }

    void crash(int r) {
        replica[r].reset();
        sqlite3_close(rdb[r]);
        rdb[r] = open_db(rpath[r]);
        open_replica(r);
        ++adv["crashes"];
        alarm[r] = false;
        record("r" + std::to_string(r + 1) + " restarts");
    }

    // Hand a message to whoever it is for. `keep` leaves it in flight (a
    // duplicate delivery).
    void deliver(const std::string& key, bool keep) {
        Flight f = net.at(key);
        if (keep) ++adv["dups"];
        else net.erase(key);
        if (f.to < 0) {
            const Rows rows = rows_of(mdb);
            const Rows adds = session_adds(rows), dels = session_dels(rows);
            const Seq before = master->current_seq();
            for (const auto& om : master->handle_message(f.msg)) to_replica(f.from, om.msg);
            after_master(before, adds, dels, /*marked=*/false);
        } else {
            try {
                from_replica(f.to, replica[f.to]->handle_message(f.msg).messages);
            } catch (const Error&) {
                alarm[f.to] = true;
            }
        }
        record(std::string(keep ? "duplicate " : "deliver ") + key);
    }

    void lose(const std::string& key) {
        // A transport that keeps order loses a message only by dropping the
        // link, and the application sees that (Sync.tla, LinkOf).
        const Flight& f = net.at(key);
        alarm[f.to < 0 ? f.from : f.to] = true;
        net.erase(key);
        ++adv["losses"];
        record("lose " + key);
    }

    // ── The state, in the model's variables ─────────────────────────

    void record(const std::string& note) {
        auto mp = mprobe();
        std::ostringstream o;
        o << "[m_rows |-> " << tla(rows_of(mdb)) << ", m_seq |-> " << mp["seq"].get<Seq>()
          << ", m_session |-> " << tla(session) << ", m_fresh |-> " << tla(fresh)
          << ", m_hist |-> ";
        for (auto it = hist.begin(); it != hist.end(); ++it) {
            o << (it == hist.begin() ? "" : " @@ ") << "(" << it->first << " :> " << tla(it->second) << ")";
        }
        o << ", m_cs |-> ";
        if (changesets.empty()) o << "<<>>";
        for (auto it = changesets.begin(); it != changesets.end(); ++it) {
            o << (it == changesets.begin() ? "" : " @@ ") << "(" << it->first << " :> [adds |-> "
              << tla(it->second.first) << ", dels |-> " << tla(it->second.second)
              << ", schema |-> 0])";
        }
        Rows withheld;
        for (const auto& s : mp["withheld"]) withheld.insert(s.get<int>());
        o << ", m_withheld |-> " << tla(withheld) << ", m_rounds |-> ";
        for (const auto& round : mp["rounds"]) {
            auto id = std::stoull(round["id"].get<std::string>());
            Rows need;
            for (const auto& range : round["need"]) {
                need.merge(range_rows(range[0].get<std::int64_t>(), range[1].get<std::int64_t>()));
            }
            const auto& ghost = round_ghost[id];
            o << "(" << alias(id) << " :> [state |-> \"" << round["state"].get<std::string>()
              << "\", vars |-> [version |-> " << round["version"].get<int>() << "], need |-> "
              << tla(need) << ", seen |-> " << tla(ghost.seen) << ", fresh |-> "
              << tla(ghost.fresh) << ", schema |-> 0]) @@ ";
        }
        o << "[id \\in AllRounds |-> IdleRound]";
        const Seq mark = mp["untrusted"].get<Seq>();
        o << ", m_writes |-> " << writes << ", m_qfloor |-> " << mark << ", m_untrusted |-> " << mark
          << ", m_unnoticed |-> " << tla(unnoticed) << ", m_reopened |-> " << tla(reopened) << ", m_escaped |-> " << tla(escaped)
          << ", m_escaped_ever |-> " << tla(escaped_ever) << ", m_schema |-> 0, m_cached |-> 0";

        std::string state, vars, rows, usedv, held, sheds, alarms, schemas, ords;
        for (int r = 0; r < kReplicas; ++r) {
            auto rp = rprobe(r);
            const std::string name = replica_name(r);
            const std::string sep = r ? " @@ " : "";
            state += sep + "(" + name + " :> \"" + rp["state"].get<std::string>() + "\")";
            std::ostringstream v;
            v << "[seq |-> " << rp["seq"].get<Seq>() << ", round |-> "
              << alias(std::stoull(rp["round"].get<std::string>())) << ", round_open |-> "
              << tla(rp["round_open"].get<bool>()) << ", wire_version |-> "
              << rp["wire_version"].get<int>() << ", dirty |-> " << tla(rp["dirty"].get<bool>())
              << ", unpaired |-> " << rp["unpaired"].get<int>()
              << ", cleared |-> " << tla(rp["cleared"].get<bool>()) << "]";
            vars += sep + "(" + name + " :> " + v.str() + ")";
            rows += sep + "(" + name + " :> " + tla(rows_of(rdb[r])) + ")";
            usedv += sep + "(" + name + " :> " + std::to_string(used[r]) + ")";
            std::string h = "{";
            for (const auto& s : rp["held"]) {
                // A held changeset is the message that carried it.
                const Seq seq = s.get<Seq>();
                auto it = changesets.find(seq);
                if (it == changesets.end()) die("a replica holds a changeset that was never made");
                h += std::string(h.size() > 1 ? ", " : "") + "[type |-> \"Held\", to |-> " + name +
                     ", seq |-> " + std::to_string(seq) + ", adds |-> " + tla(it->second.first) +
                     ", dels |-> " + tla(it->second.second) + ", schema |-> 0]";
            }
            held += sep + "(" + name + " :> " + h + "})";
            sheds += sep + "(" + name + " :> " + std::to_string(rp["shed"].get<Seq>()) + ")";
            alarms += sep + "(" + name + " :> " + tla(alarm[r]) + ")";
            schemas += sep + "(" + name + " :> 0)";
            // Ordered = FALSE: the links here deliver in any order, and
            // nothing is stamped with its place.
            ords += sep + "(" + name + " :> 0)";
        }
        o << ", r_state |-> " << state << ", r_vars |-> " << vars << ", r_rows |-> " << rows
          << ", r_used |-> " << usedv << ", r_held |-> " << held << ", r_shed |-> " << sheds
          << ", r_alarm |-> " << alarms
          << ", r_schema |-> " << schemas << ", m_ord |-> " << ords << ", net |-> {";
        for (auto it = net.begin(); it != net.end(); ++it) {
            o << (it == net.begin() ? "" : ", ") << it->second.record;
        }
        o << "}, adv |-> [";
        for (auto it = adv.begin(); it != adv.end(); ++it) {
            o << (it == adv.begin() ? "" : ", ") << it->first << " |-> " << it->second;
        }
        o << "]]";
        states.push_back(o.str());
        notes.push_back(note);
    }

    // One action, chosen by the schedule. False when the run must end.
    bool step() {
        for (int r = 0; r < kReplicas; ++r) {
            // An answer can start a round too, so stop short of the bound.
            if (used[r] >= kMaxRounds - 4) return false;
        }
        std::vector<std::string> keys;
        for (const auto& [key, f] : net) keys.push_back(key);
        const int r = static_cast<int>(rng() % kReplicas);
        const int x = 1 + static_cast<int>(rng() % kRows);
        // Mostly the ordinary life of a link: messages arrive, the master
        // writes and flushes, a replica converges now and then. The rest
        // is rare, as it is in life, so that replicas spend time Live.
        const unsigned pick = rng() % 200;
        if (!keys.empty() && pick < 120) {
            const auto& key = keys[rng() % keys.size()];
            const unsigned how = rng() % 30;
            if (how == 0) lose(key);
            else deliver(key, /*keep=*/how == 1);
        } else if (pick < 145) {
            write(x);
        } else if (pick < 170) {
            if (flush_enabled()) flush();
            else write(x);
        } else if (pick < 190) {
            converge(r);
        } else if (pick < 193) {
            foreign_write(x);
        } else if (pick < 196) {
            reset(r);
        } else if (pick < 198) {
            crash(r);
        } else if (pick < 199) {
            master_restart();
        } else {
            converge(r);
        }
        return true;
    }
};

}  // namespace

int main(int argc, char** argv) {
    if (argc != 5) {
        std::cerr << "usage: world_trace <traces> <steps> <first seed> <out.tla>\n";
        return 2;
    }
    const int traces = std::atoi(argv[1]);
    const int steps = std::atoi(argv[2]);
    const unsigned first = static_cast<unsigned>(std::atoi(argv[3]));
    detail::world_probes = true;
    detail::machine_trace = count_transition;

    std::string scratch = "/tmp/sqlpipe_world_" + std::to_string(::getpid());
    if (std::system(("mkdir -p " + scratch).c_str()) != 0) return 2;

    std::ofstream out(argv[4]);
    out << "---- MODULE SyncTraces ----\n"
        << "\\* Runs of the C++ Master and Replicas, recorded by tests/world_trace.cpp\n"
        << "\\* in the variables of Sync.tla. Checked by SyncTrace.tla.\n"
        << "EXTENDS Sync\n\nTraces == <<\n";
    std::size_t total = 0;
    for (int n = 0; n < traces; ++n) {
        World world(first + static_cast<unsigned>(n), scratch);
        for (int s = 0; s < steps && world.step(); ++s) {}
        out << (n ? ", " : "  ") << "<< \\* trace " << n + 1 << ", seed " << first + n << "\n";
        for (std::size_t i = 0; i < world.states.size(); ++i) {
            out << "     \\* " << i + 1 << ": " << world.notes[i] << "\n"
                << (i ? "   , " : "     ") << world.states[i] << "\n";
        }
        out << "  >>\n";
        total += world.states.size();
    }
    out << ">>\n====\n";
    if (!out.flush()) return 1;
    if (std::system(("rm -rf " + scratch).c_str()) != 0) return 2;
    std::cout << "world_trace: " << traces << " runs, " << total << " states\n";
    for (const auto& [machine, taken] : g_taken) {
        std::cout << "world_trace: " << machine << " took " << taken.size() << " transitions:";
        for (const auto& [name, count] : taken) std::cout << " " << name << "=" << count;
        std::cout << "\n";
    }
    return 0;
}
