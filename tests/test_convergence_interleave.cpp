// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0

// One master and two replicas. Writes, schema changes, flushes and
// resyncs are interleaved, and the messages between them are reordered,
// duplicated and held back. When every message has been delivered, the
// replicas must hold the master's rows and schema, and no sequence
// number may have moved backwards.
//
// The opening motifs are the three cases: a schema change with rows
// still unflushed, a resync that is followed by a flush of those same
// rows, and a DiffReady delivered after a newer update. The seeded
// loop then mixes the same operations with a lossy network.

#include <doctest.h>
#include <sqlpipe.h>

#include <sqlite3.h>

#include <bit>
#include <cstdint>
#include <memory>
#include <optional>
#include <random>
#include <set>
#include <string>
#include <utility>
#include <vector>

using namespace sqlpipe;

namespace {

struct DB {
    sqlite3* db = nullptr;
    DB() { sqlite3_open(":memory:", &db); }
    ~DB() { if (db) sqlite3_close(db); }
    DB(const DB&) = delete;
    DB& operator=(const DB&) = delete;
    void exec(const std::string& sql) {
        char* err = nullptr;
        int rc = sqlite3_exec(db, sql.c_str(), nullptr, nullptr, &err);
        if (rc != SQLITE_OK) {
            std::string msg = err ? err : "error";
            sqlite3_free(err);
            throw std::runtime_error(msg);
        }
    }
};

std::string quote_ident(const std::string& name) {
    std::string out = "\"";
    for (char c : name) {
        if (c == '"') out.push_back('"');
        out.push_back(c);
    }
    out.push_back('"');
    return out;
}

std::string cell(sqlite3_stmt* stmt, int col) {
    switch (sqlite3_column_type(stmt, col)) {
    case SQLITE_NULL:
        return "null";
    case SQLITE_INTEGER:
        return "i:" + std::to_string(sqlite3_column_int64(stmt, col));
    case SQLITE_FLOAT:
        return "f:" + std::to_string(
            std::bit_cast<std::uint64_t>(sqlite3_column_double(stmt, col)));
    case SQLITE_TEXT: {
        auto* text = sqlite3_column_text(stmt, col);
        return std::string("t:") + (text ? reinterpret_cast<const char*>(text) : "");
    }
    case SQLITE_BLOB:
        return "b:" + std::to_string(sqlite3_column_bytes(stmt, col));
    default:
        return "?";
    }
}

// User tables and their rows, in a stable order. Internal sqlpipe tables
// are bookkeeping and are not part of the replicated data.
std::string snapshot(sqlite3* db) {
    sqlite3_stmt* master = nullptr;
    sqlite3_prepare_v2(db,
        "SELECT name, sql FROM sqlite_master "
        "WHERE type = 'table' "
        "  AND name NOT LIKE '\\_sqlpipe\\_%' ESCAPE '\\' "
        "  AND name NOT LIKE '\\_sqlift\\_%' ESCAPE '\\' "
        "  AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\' "
        "ORDER BY name",
        -1, &master, nullptr);
    std::string out;
    while (master && sqlite3_step(master) == SQLITE_ROW) {
        std::string name = reinterpret_cast<const char*>(sqlite3_column_text(master, 0));
        auto* sql = sqlite3_column_text(master, 1);
        out += name;
        out += " ";
        out += sql ? reinterpret_cast<const char*>(sql) : "";
        out += "\n";
        std::string query = "SELECT rowid, * FROM " + quote_ident(name) + " ORDER BY rowid";
        sqlite3_stmt* rows = nullptr;
        if (sqlite3_prepare_v2(db, query.c_str(), -1, &rows, nullptr) != SQLITE_OK) {
            out += "  <unreadable>\n";
            sqlite3_finalize(rows);
            continue;
        }
        while (sqlite3_step(rows) == SQLITE_ROW) {
            out += "  ";
            int ncol = sqlite3_column_count(rows);
            for (int c = 0; c < ncol; ++c) {
                if (c) out += "|";
                out += cell(rows, c);
            }
            out += "\n";
        }
        sqlite3_finalize(rows);
    }
    sqlite3_finalize(master);
    return out;
}

struct Packet {
    bool to_master = false;
    int replica = 0;
    Message msg;
};

struct World {
    static constexpr int kReplicas = 2;
    static constexpr std::uint32_t kSeed = 20261120;
    // Row ids step by this much, so rows fall in several of the default
    // 1024-rowid buckets and a diff has buckets that match as well as
    // buckets that differ.
    static constexpr int kRowSpread = 613;

    DB master_db;
    DB replica_db[kReplicas];
    Master master;
    std::unique_ptr<Replica> replica[kReplicas];
    std::vector<Packet> queue;
    Seq high[kReplicas]{};
    Seq master_high = 0;
    bool seq_went_backwards = false;
    int next_id = 1;
    int extra_tables = 0;
    std::vector<int> live_ids;
    std::mt19937 rng{kSeed};

    // The session attaches during Master construction, so the table has
    // to exist first. Creating it afterwards leaves the insert untracked
    // and an empty flush no longer means the schema change dropped it.
    sqlite3* create_schema() {
        const char* schema = "PRAGMA foreign_keys = ON;"
            "CREATE TABLE parent (id INTEGER PRIMARY KEY);"
            "INSERT INTO parent VALUES (1), (2);"
            "CREATE TABLE t (size INTEGER GENERATED ALWAYS AS (length(val)) STORED, "
            "id INTEGER PRIMARY KEY, val TEXT, measure, "
            "parent_id INTEGER REFERENCES parent (id))";
        master_db.exec(schema);
        for (auto& db : replica_db) db.exec(schema);
        return master_db.db;
    }

    explicit World(std::uint32_t seed = kSeed) : master(create_schema(), master_config()), rng(seed) {
        for (int i = 0; i < kReplicas; ++i) {
            // The master changes its schema during these runs, and the
            // replicas are meant to follow it.
            ReplicaConfig follow;
            follow.schema_policy = SchemaPolicy::Adopt;
            replica[i] = std::make_unique<Replica>(replica_db[i].db, follow);
            sync_handshake(master, *replica[i]);
        }
    }

    static MasterConfig master_config() {
        MasterConfig cfg;
        cfg.exclusive_replica = false;
        // No changeset queue: a resync is a real diff, which is the path
        // that resends a row the replica already applied.
        cfg.changeset_queue_size = 0;
        return cfg;
    }

    int roll(int n) { return std::uniform_int_distribution<int>(0, n - 1)(rng); }

    void note_master() {
        Seq seq = master.current_seq();
        if (seq < master_high) seq_went_backwards = true;
        master_high = seq;
    }

    void note_replica(int i) {
        Seq seq = replica[i]->current_seq();
        if (seq < high[i]) seq_went_backwards = true;
        high[i] = seq;
    }

    void enqueue_flush(const std::vector<OutMessage>& msgs) {
        for (const auto& om : msgs) {
            for (int i = 0; i < kReplicas; ++i) {
                queue.push_back(Packet{false, i, om.msg});
            }
        }
        note_master();
    }

    int insert_row() {
        int id = kRowSpread * next_id++;
        const char* measure = id % 2 != 0 ? "-0.0" : "0.0";
        const char* parent = id % 2 != 0 ? "1" : "2";
        master_db.exec("INSERT INTO t (id, val, measure, parent_id) VALUES (" +
                       std::to_string(id) + ", 'v" + std::to_string(id) + "', " +
                       measure + ", " + parent + ")");
        live_ids.push_back(id);
        return id;
    }

    void write() {
        int kind = roll(5);
        if (live_ids.empty() || kind < 3) {
            insert_row();
            return;
        }
        int id = live_ids[static_cast<std::size_t>(roll(static_cast<int>(live_ids.size())))];
        if (kind == 3) {
            master_db.exec("UPDATE t SET val = 'u" + std::to_string(roll(10000)) +
                           "' WHERE id = " + std::to_string(id));
            return;
        }
        master_db.exec("DELETE FROM t WHERE id = " + std::to_string(id));
        std::erase(live_ids, id);
    }

    void schema_change() {
        ++extra_tables;
        master_db.exec("CREATE TABLE extra" + std::to_string(extra_tables) +
                       " (id INTEGER PRIMARY KEY, val TEXT)");
    }

    void flush() { enqueue_flush(master.flush()); }

    // Rounds carry ids, so replicas start them whenever they like: while
    // another replica is mid-round, and while their own earlier round is
    // still in flight (T50, T51).
    void converge(int i) {
        for (const auto& om : replica[i]->converge()) {
            queue.push_back(Packet{true, i, om.msg});
        }
    }

    // true when the packet was accepted. A refusal leaves the packet queued
    // so a later attempt can deliver it once the replica can apply it.
    bool deliver(const Packet& packet) {
        try {
            if (packet.to_master) {
                auto resp = master.handle_message(packet.msg);
                note_master();
                for (const auto& om : resp) {
                    queue.push_back(Packet{false, packet.replica, om.msg});
                }
                return true;
            }
            Seq before = replica[packet.replica]->current_seq();
            auto result = replica[packet.replica]->handle_message(packet.msg);
            note_replica(packet.replica);
            if (replica[packet.replica]->current_seq() < before) seq_went_backwards = true;
            bool refused = false;
            for (const auto& om : result.messages) {
                if (auto* err = std::get_if<ErrorMsg>(&om.msg)) {
                    if (err->code == ErrorCode::InvalidState) refused = true;
                    continue;
                }
                queue.push_back(Packet{true, packet.replica, om.msg});
            }
            return !refused;
        } catch (const std::exception&) {
            return false;
        }
    }

    void deliver_random() {
        if (queue.empty()) return;
        int index = roll(static_cast<int>(queue.size()));
        int fate = roll(10);
        if (fate == 0) {
            // Duplicate: a second copy stays behind this one.
            queue.push_back(queue[static_cast<std::size_t>(index)]);
        } else if (fate == 1) {
            // Drop this attempt. The packet stays queued.
            return;
        }
        Packet packet = queue[static_cast<std::size_t>(index)];
        queue.erase(queue.begin() + index);
        if (!deliver(packet)) queue.push_back(std::move(packet));
    }

    bool drain() {
        bool progress = true;
        while (progress) {
            progress = false;
            std::vector<Packet> deferred;
            std::vector<Packet> pending;
            pending.swap(queue);
            for (const auto& packet : pending) {
                if (deliver(packet)) progress = true;
                else deferred.push_back(packet);
            }
            queue.insert(queue.end(), deferred.begin(), deferred.end());
        }
        return queue.empty();
    }

    // Drive converge until every replica is Live again. A diff copies rows
    // out of the master's database, so this hides a flush that dropped them.
    // Call it only after a check that had to pass without it.
    void repair() {
        // Always start a diff, including from Live: that is how a new
        // table reaches a replica that already applied the preceding
        // rows. A schema mismatch consumes that round and returns to
        // Init, so the following round is the one that finishes.
        for (int round = 0; round < 8; ++round) {
            bool drained = true;
            for (int i = 0; i < kReplicas; ++i) {
                converge(i);
                if (!drain()) drained = false;
            }
            if (!drained) continue;
            bool all_live = true;
            for (int i = 0; i < kReplicas; ++i) {
                if (replica[i]->state() != Replica::State::Live) all_live = false;
            }
            if (all_live && queue.empty()) return;
        }
    }

    bool has_row(int replica_index, int id) {
        return snapshot(replica_db[replica_index].db).find("i:" + std::to_string(id) + "|") !=
               std::string::npos;
    }

    std::string val_of(int replica_index, int id) {
        sqlite3_stmt* stmt = nullptr;
        std::string sql = "SELECT val FROM t WHERE id = " + std::to_string(id);
        if (sqlite3_prepare_v2(replica_db[replica_index].db, sql.c_str(), -1, &stmt, nullptr) !=
            SQLITE_OK) {
            sqlite3_finalize(stmt);
            return {};
        }
        std::string val;
        if (sqlite3_step(stmt) == SQLITE_ROW && sqlite3_column_text(stmt, 0)) {
            val = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 0));
        }
        sqlite3_finalize(stmt);
        return val;
    }

    // Converge `behind` against the master and return the DiffReady without
    // applying it anywhere else. `behind` is not one of the live replicas.
    std::optional<DiffReadyMsg> capture_diff(Replica& behind) {
        std::vector<Message> pending;
        for (const auto& om : behind.converge()) pending.push_back(om.msg);
        bool to_master = true;
        for (int step = 0; step < 8 && !pending.empty(); ++step) {
            std::vector<Message> next;
            for (const auto& msg : pending) {
                if (!to_master && std::holds_alternative<DiffReadyMsg>(msg)) {
                    return std::get<DiffReadyMsg>(msg);
                }
                try {
                    if (to_master) {
                        for (const auto& om : master.handle_message(msg)) next.push_back(om.msg);
                    } else {
                        auto result = behind.handle_message(msg);
                        for (const auto& om : result.messages) next.push_back(om.msg);
                    }
                } catch (const std::exception&) {
                    return std::nullopt;
                }
            }
            pending.swap(next);
            to_master = !to_master;
        }
        return std::nullopt;
    }
};

} // namespace

std::string user_schema(sqlite3* db) {
    sqlite3_stmt* stmt = nullptr;
    sqlite3_prepare_v2(db,
        "SELECT sql FROM sqlite_master "
        "WHERE type = 'table' "
        "  AND name NOT LIKE '\\_sqlpipe\\_%' ESCAPE '\\' "
        "  AND name NOT LIKE '\\_sqlift\\_%' ESCAPE '\\' "
        "  AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\' "
        "ORDER BY name",
        -1, &stmt, nullptr);
    std::string sql;
    while (stmt && sqlite3_step(stmt) == SQLITE_ROW) {
        auto* text = sqlite3_column_text(stmt, 0);
        if (!text) continue;
        if (!sql.empty()) sql += ";\n";
        sql += reinterpret_cast<const char*>(text);
    }
    sqlite3_finalize(stmt);
    if (!sql.empty()) sql += ";";
    return sql;
}

// Rows of the replicated table t. Extra tables a schema change added
// reach a replica only through a resync, so they are not compared here.
static std::string rows_of_t(sqlite3* db) {
    sqlite3_stmt* stmt = nullptr;
    sqlite3_prepare_v2(db, "SELECT id, val, measure, parent_id, size FROM t ORDER BY id",
                       -1, &stmt, nullptr);
    std::string out;
    while (stmt && sqlite3_step(stmt) == SQLITE_ROW) {
        out += cell(stmt, 0) + "|" + cell(stmt, 1) + "|" + cell(stmt, 2) +
               "|" + cell(stmt, 3) + "|" + cell(stmt, 4) + "\n";
    }
    sqlite3_finalize(stmt);
    return out;
}

// Writes, schema changes, flushes and resyncs, with the network
// reordering, duplicating and holding messages.
static void lossy_steps(World& world) {
    enum class Act { Write, Schema, Flush, Converge, Deliver };
    const Act acts[] = {
        Act::Write, Act::Write, Act::Write, Act::Write,
        Act::Schema,
        Act::Flush, Act::Flush, Act::Flush,
        Act::Converge, Act::Converge,
        Act::Deliver, Act::Deliver, Act::Deliver, Act::Deliver,
        Act::Deliver, Act::Deliver,
    };
    for (int step = 0; step < 80; ++step) {
        switch (acts[static_cast<std::size_t>(world.roll(static_cast<int>(std::size(acts))))]) {
        case Act::Write: world.write(); break;
        case Act::Schema: world.schema_change(); break;
        case Act::Flush: world.flush(); break;
        case Act::Converge: world.converge(world.roll(World::kReplicas)); break;
        case Act::Deliver: world.deliver_random(); break;
        }
    }
}

static void check_all_match(World& world) {
    CHECK_FALSE(world.seq_went_backwards);
    CHECK(world.queue.empty());
    const std::string want = snapshot(world.master_db.db);
    for (int i = 0; i < World::kReplicas; ++i) {
        INFO("replica ", i, " state=", static_cast<int>(world.replica[i]->state()),
             " seq=", world.replica[i]->current_seq());
        CHECK(world.replica[i]->state() == Replica::State::Live);
        CHECK(world.replica[i]->current_seq() == world.master.current_seq());
        CHECK(snapshot(world.replica_db[i].db) == want);
    }
}

static void check_after_lossy_run(World& world, std::uint32_t seed) {
    INFO("seed=", seed, " master_seq=", world.master.current_seq());

    // Every message is eventually delivered, so a replica that is Live has
    // every changeset and must hold the master's rows already. This runs
    // before repair, which copies rows out of the master and would hide a
    // changeset that dropped or refused them.
    world.flush();
    world.drain();
    CHECK_FALSE(world.seq_went_backwards);
    const std::string want_rows = rows_of_t(world.master_db.db);
    for (int i = 0; i < World::kReplicas; ++i) {
        if (world.replica[i]->state() != Replica::State::Live) continue;
        INFO("replica ", i, " seq=", world.replica[i]->current_seq());
        bool stuck = false;
        for (const auto& packet : world.queue) {
            if (!packet.to_master && packet.replica == i) stuck = true;
        }
        CHECK_FALSE(stuck);
        CHECK(world.replica[i]->current_seq() == world.master.current_seq());
        CHECK(rows_of_t(world.replica_db[i].db) == want_rows);
    }

    world.repair();
    check_all_match(world);

    // After the resync, new writes stream with no further resync.
    world.master_db.exec("INSERT INTO t (id, val) VALUES (999999, 'tail')");
    world.master_db.exec("UPDATE t SET val = 'tail-update' WHERE id = (SELECT MIN(id) FROM t)");
    world.flush();
    world.drain();
    check_all_match(world);
}

TEST_CASE("convergence: interleaved writes schema changes and lossy resync") {
    World world;

    // Schema change between a committed row and flush. The row was written
    // under the old schema and must still be sent: the flush carries it in
    // a changeset, behind the announcement of the schema change. A replica
    // that adopts the change converges at once and holds the changeset
    // until it is Live again, so the row is checked once that has settled.
    const int kept_id = world.insert_row();
    world.schema_change();
    auto schema_flush = world.master.flush();
    world.note_master();
    REQUIRE(schema_flush.size() >= 2);
    CHECK(std::holds_alternative<ErrorMsg>(schema_flush.front().msg));
    CHECK(std::holds_alternative<ChangesetMsg>(schema_flush.back().msg));
    world.enqueue_flush(schema_flush);
    CHECK(world.drain());
    bool schema_row_applied = true;
    for (int i = 0; i < World::kReplicas; ++i) {
        CHECK(world.replica[i]->state() == Replica::State::Live);
        if (!world.has_row(i, kept_id)) schema_row_applied = false;
    }
    CHECK(schema_row_applied);

    // The new table follows the row, through the ordinary schema mismatch
    // that a resync already carries. This is after the row check above.
    world.repair();

    // A resync while a row is committed but not flushed. The next flush
    // resends it. The replica already has it; that resend must not abort
    // the stream, or the row written after it never arrives.
    const int resent_id = world.insert_row();
    world.converge(0);
    CHECK(world.drain());
    CHECK(world.replica[0]->state() == Replica::State::Live);
    CHECK(world.has_row(0, resent_id));
    auto resent = world.master.flush();
    world.note_master();
    const int after_id = world.insert_row();
    auto after = world.master.flush();
    world.note_master();
    bool resend_ok = true;
    try {
        for (const auto& om : resent) world.replica[0]->handle_message(om.msg);
        world.note_replica(0);
        for (const auto& om : after) world.replica[0]->handle_message(om.msg);
        world.note_replica(0);
    } catch (const std::exception&) {
        resend_ok = false;
    }
    CHECK(resend_ok);
    CHECK(world.has_row(0, after_id));
    // The other replica did not resync, so the same changesets are its
    // first copy of these rows.
    try {
        for (const auto& om : resent) world.replica[1]->handle_message(om.msg);
        world.note_replica(1);
        for (const auto& om : after) world.replica[1]->handle_message(om.msg);
        world.note_replica(1);
    } catch (const std::exception&) {
        resend_ok = false;
    }
    CHECK(world.has_row(1, after_id));

    // An older resync, captured before a live update, is delivered after
    // that update. It must not put the old value back or move the sequence
    // backwards.
    if (world.live_ids.empty()) world.insert_row();
    const int stale_id = world.live_ids.front();
    world.master_db.exec("UPDATE t SET val = 'before-stale' WHERE id = " +
                         std::to_string(stale_id));
    auto before = world.master.flush();
    world.note_master();
    for (int i = 0; i < World::kReplicas; ++i) {
        for (const auto& om : before) {
            try {
                world.replica[i]->handle_message(om.msg);
                world.note_replica(i);
            } catch (const std::exception&) {
            }
        }
    }
    DB behind_db;
    behind_db.exec(user_schema(world.master_db.db));
    behind_db.exec("INSERT INTO parent VALUES (1), (2)");
    ReplicaConfig follow;
    follow.schema_policy = SchemaPolicy::Adopt;
    Replica behind(behind_db.db, follow);
    auto stale = world.capture_diff(behind);
    REQUIRE(stale.has_value());
    world.master_db.exec("UPDATE t SET val = 'after-stale' WHERE id = " +
                         std::to_string(stale_id));
    auto newer = world.master.flush();
    world.note_master();
    bool newer_applied = true;
    try {
        for (const auto& om : newer) {
            world.replica[1]->handle_message(om.msg);
            world.note_replica(1);
        }
    } catch (const std::exception&) {
        newer_applied = false;
    }
    CHECK(newer_applied);
    Seq seq_before_stale = world.replica[1]->current_seq();
    try {
        world.replica[1]->handle_message(Message{*stale});
        world.note_replica(1);
    } catch (const std::exception&) {
        newer_applied = false;
    }
    CHECK(world.replica[1]->current_seq() >= seq_before_stale);
    CHECK(world.val_of(1, stale_id) == "after-stale");

    lossy_steps(world);
    check_after_lossy_run(world, World::kSeed);
}

// A resync copies rows the master has not flushed yet. The flush after it
// must not carry those rows to that replica a second time in an older form:
// a later update made the resent insert conflict and abort, and a later
// delete cancelled the insert inside the session, so the copied row was
// never removed. The replica that did not resync must still get both.
TEST_CASE("convergence: a row changed after a resync copied it, before flush") {
    for (const bool delete_it : {false, true}) {
        CAPTURE(delete_it);
        World world;
        const int id = world.insert_row();
        world.converge(0);
        REQUIRE(world.drain());
        REQUIRE(world.replica[0]->state() == Replica::State::Live);
        REQUIRE(world.has_row(0, id));

        if (delete_it) {
            world.master_db.exec("DELETE FROM t WHERE id = " + std::to_string(id));
        } else {
            world.master_db.exec("UPDATE t SET val = 'after-diff' WHERE id = " +
                                 std::to_string(id));
        }
        world.flush();
        const int later = world.insert_row();
        world.flush();
        CHECK(world.drain());

        const std::string want = snapshot(world.master_db.db);
        for (int i = 0; i < World::kReplicas; ++i) {
            CAPTURE(i);
            CHECK(world.replica[i]->state() == Replica::State::Live);
            CHECK(world.replica[i]->current_seq() == world.master.current_seq());
            CHECK(world.has_row(i, later));
            CHECK(snapshot(world.replica_db[i].db) == want);
        }
        CHECK_FALSE(world.seq_went_backwards);
    }
}

// The same lossy run from more starting points than the one above.
// 🎯T59 keeps this at 1,024 seeds (20261121–20262144).
TEST_CASE("convergence: lossy runs over several seeds") {
    constexpr int kSeeds = 1024;
    for (std::uint32_t seed = World::kSeed + 1; seed <= World::kSeed + kSeeds; ++seed) {
        World world(seed);
        lossy_steps(world);
        check_after_lossy_run(world, seed);
    }
}

// Named wedge from the 1,024-seed run. A duplicated empty NeedBuckets
// arrives after that round's DiffReady has already reached Live. It must
// not re-enter DiffRows, or later changesets stay queued and repair cannot
// start another round.
TEST_CASE("convergence: lossy seed 20262079") {
    constexpr std::uint32_t seed = 20262079;
    World world(seed);
    lossy_steps(world);
    check_after_lossy_run(world, seed);
}

// 🎯T129.4. A change of schema is something a changeset cannot carry a
// replica across: on the old schema it applies what still fits its tables
// and silently skips the rest, and its sequence moves all the same. Found
// by modelling it (formal/Sync.tla, SyncSchema) and confirmed here.
namespace {

const char* kSchemaT = "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)";

std::string cells(sqlite3* db, const char* sql) {
    std::string out;
    for (const auto& row : query(db, sql).rows) {
        for (const auto& v : row) {
            if (auto* s = std::get_if<std::string>(&v)) out += *s;
            else if (auto* i = std::get_if<std::int64_t>(&v)) out += std::to_string(*i);
            else out += "null";
            out += ",";
        }
        out += ";";
    }
    return out;
}

bool is_schema_notice(const OutMessage& m) {
    auto* e = std::get_if<ErrorMsg>(&m.msg);
    return e && e->code == ErrorCode::SchemaMismatch;
}

// Hand the master's messages to the replica and each side's answers to the
// other, until both are quiet.
void settle(Master& master, Replica& replica, std::vector<OutMessage> to_replica) {
    while (!to_replica.empty()) {
        std::vector<OutMessage> next;
        for (auto& out : to_replica) {
            for (auto& back : replica.handle_message(out.msg).messages) {
                auto replies = master.handle_message(back.msg);
                next.insert(next.end(), replies.begin(), replies.end());
            }
        }
        to_replica = std::move(next);
    }
}

}  // namespace

TEST_CASE("schema change: a changeset under the new schema does not carry a replica past it") {
    DB m, r;
    m.exec(kSchemaT);
    r.exec(kSchemaT);
    Master master(m.db);
    ReplicaConfig rc;
    SUBCASE("a replica that refuses") { rc.schema_policy = SchemaPolicy::Refuse; }
    SUBCASE("a replica that adopts") { rc.schema_policy = SchemaPolicy::Adopt; }
    Replica replica(r.db, rc);
    sync_handshake(master, replica);
    m.exec("INSERT INTO t VALUES (1, 'a')");
    settle(master, replica, master.flush());
    REQUIRE(replica.state() == Replica::State::Live);
    const Seq before = replica.current_seq();

    m.exec("ALTER TABLE t ADD COLUMN w TEXT");
    m.exec("INSERT INTO t VALUES (2, 'b', 'W')");
    auto out = master.flush();
    REQUIRE(out.size() == 2);
    REQUIRE(is_schema_notice(out[0]));
    REQUIRE(std::holds_alternative<ChangesetMsg>(out[1].msg));

    // The transport delivers the changeset first. It used to be "applied":
    // the sequence moved and row 2 was skipped. Now the mark before it is a
    // gap: the replica holds it and converges, applying nothing.
    CHECK_NOTHROW(replica.handle_message(out[1].msg));
    CHECK(replica.state() == Replica::State::DiffBuckets);
    CHECK(replica.current_seq() == before);
    CHECK(cells(r.db, "SELECT id FROM t ORDER BY id") == "1,;");

    if (rc.schema_policy == SchemaPolicy::Refuse) {
        replica.handle_message(out[0].msg);
        CHECK(replica.state() == Replica::State::Error);
        // Stopped with its data as it was, and at the sequence it had.
        CHECK(replica.current_seq() == before);
        CHECK(cells(r.db, "SELECT * FROM t ORDER BY id") == "1,a,;");
    } else {
        settle(master, replica, {out[0]});
        CHECK(replica.state() == Replica::State::Live);
        CHECK(cells(r.db, "SELECT * FROM t ORDER BY id") ==
              cells(m.db, "SELECT * FROM t ORDER BY id"));
        CHECK(replica.current_seq() == master.current_seq());
    }
}

TEST_CASE("schema change: a notice naming the schema a replica already has is not a refusal") {
    // The application migrates both sides itself and leaves the policy at
    // Refuse. The master's announcement then names the replica's own
    // schema: there is nothing to adopt and nothing to refuse.
    DB m, r;
    m.exec(kSchemaT);
    r.exec(kSchemaT);
    Master master(m.db);
    Replica replica(r.db);
    sync_handshake(master, replica);
    REQUIRE(replica.state() == Replica::State::Live);

    m.exec("ALTER TABLE t ADD COLUMN w TEXT");
    r.exec("ALTER TABLE t ADD COLUMN w TEXT");
    m.exec("INSERT INTO t VALUES (1, 'a', 'W')");
    auto out = master.flush();
    REQUIRE(is_schema_notice(out.front()));
    settle(master, replica, out);
    CHECK(replica.state() == Replica::State::Live);
    CHECK(cells(r.db, "SELECT * FROM t") == "1,a,W,;");
}

TEST_CASE("schema change: row hashes for a round opened under the old schema get no diff") {
    // The replica's schema is checked when a round opens. If the master's
    // schema changes before the diff is built, the diff would be applied to
    // tables that are not the master's.
    DB m, r;
    m.exec(kSchemaT);
    r.exec(kSchemaT);
    m.exec("INSERT INTO t VALUES (1, 'a')");
    Master master(m.db);
    Replica replica(r.db);
    auto need = master.handle_message(replica.converge()[0].msg);
    REQUIRE(need.size() == 1);
    auto rows = replica.handle_message(need[0].msg).messages;
    REQUIRE(rows.size() == 1);

    m.exec("ALTER TABLE t ADD COLUMN w TEXT");
    m.exec("INSERT INTO t VALUES (2, 'b', 'W')");
    auto answer = master.handle_message(rows[0].msg);
    REQUIRE(answer.size() == 1);
    CHECK(is_schema_notice(answer[0]));
    replica.handle_message(answer[0].msg);
    CHECK(replica.state() == Replica::State::Error);
    CHECK(cells(r.db, "SELECT count(*) FROM t") == "0,;");
}

TEST_CASE("schema change: a master with an unflushed schema change does not answer from its queue") {
    // Found by TLC (SyncSchema). The queue holds changesets read under the
    // old schema. A replica already on the new one, behind by what the
    // queue holds, was sent them.
    DB m, r;
    m.exec(kSchemaT);
    r.exec(kSchemaT);
    Master master(m.db);
    Replica replica(r.db);
    sync_handshake(master, replica);
    m.exec("INSERT INTO t VALUES (1, 'a')");
    settle(master, replica, master.flush());
    REQUIRE(replica.state() == Replica::State::Live);
    m.exec("INSERT INTO t VALUES (2, 'b')");
    (void)master.flush();  // lost: the replica is one changeset behind

    // The application migrates both sides. The master has not flushed since.
    m.exec("ALTER TABLE t DROP COLUMN v");
    r.exec("ALTER TABLE t DROP COLUMN v");
    auto answer = master.handle_message(replica.converge()[0].msg);
    REQUIRE(answer.size() == 1);
    // A bucket comparison, not an empty diff followed by the queue.
    CHECK(!std::get<NeedBucketsMsg>(answer[0].msg).ranges.empty());
    settle(master, replica, answer);
    settle(master, replica, master.flush());
    CHECK(replica.state() == Replica::State::Live);
    CHECK(cells(r.db, "SELECT * FROM t ORDER BY id") == "1,;2,;");
}
