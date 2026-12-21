// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0
//
// Prototype for docs/schema-as-rows.md, first round (the table layout is an
// older one; tests/test_two_pads.cpp has the present one): a system channel of a fixed layout
// that carries the definitions of named schemas as rows, and a data channel
// for each schema, travelling apart from it.
//
// Every channel is a real Master and Replica of the library, unchanged.
// `Node` is what a build of the design would add, written here as a wrapper
// on the wire: it states this side's definitions, brings this side's tables
// to the ones stated by the other, and decides which data channels run.
// Every message crosses the wire format, and every line of schema SQL is
// removed from it, so a run that converges did so on the rows. What stays is
// the fingerprint a round names: the version of the schema its rows need.
#include <doctest.h>
#include <sqlpipe.h>

#include <cstdlib>
#include <deque>
#include <map>
#include <optional>
#include <random>
#include <set>
#include <sqlite3.h>
#include <string>
#include <vector>

using namespace sqlpipe;

// The library's own SchemaPolicy::Adopt migration (dist/sqlpipe.cpp).
namespace sqlpipe::detail {
bool auto_migrate_schema(sqlite3* db, const std::string& remote_schema_sql,
                         const std::set<std::string>* filter,
                         const LogCallback& on_log);
std::uint64_t hash_values(const std::vector<Value>& values);
}

namespace {

struct DB {
    sqlite3* db = nullptr;
    DB() { sqlite3_open(":memory:", &db); }
    DB(const DB&) = delete;
    ~DB() { sqlite3_close(db); }
    operator sqlite3*() const { return db; }
    void exec(const std::string& sql) {
        char* err = nullptr;
        if (sqlite3_exec(db, sql.c_str(), nullptr, nullptr, &err) != SQLITE_OK) {
            std::string msg = err ? err : "error";
            sqlite3_free(err);
            throw std::runtime_error(msg + ": " + sql);
        }
    }
    std::vector<std::vector<std::string>> rows(const std::string& sql) const {
        std::vector<std::vector<std::string>> out;
        for (const auto& row : query(db, sql).rows) {
            out.emplace_back();
            for (const auto& v : row) {
                if (auto* i = std::get_if<std::int64_t>(&v)) out.back().push_back(std::to_string(*i));
                else if (auto* d = std::get_if<double>(&v)) out.back().push_back(std::to_string(*d));
                else if (auto* s = std::get_if<std::string>(&v)) out.back().push_back(*s);
                else out.back().push_back("NULL");
            }
        }
        return out;
    }
    std::string dump(const std::string& table) const {
        std::string out;
        for (const auto& r : rows("SELECT * FROM \"" + table + "\" ORDER BY id")) {
            for (const auto& v : r) out += v + "|";
            out += "\n";
        }
        return out;
    }
};

std::string lit(const std::string& s) {
    char* q = sqlite3_mprintf("%Q", s.c_str());
    std::string out(q);
    sqlite3_free(q);
    return out;
}

// What the wire's fingerprint covers: the columns, not UNIQUE or indexes.
std::string layout(const std::string& ddl) {
    int et = 0;
    char* em = nullptr;
    char* json = sqlift_parse(ddl.c_str(), &et, &em);
    if (!json) { sqlift_free(em); return "unreadable"; }
    char* hex = sqlift_schema_hash_v1(json, &et, &em);
    sqlift_free(json);
    std::string out = hex ? hex : "unreadable";
    sqlift_free(hex);
    return out;
}
// The full structural hash, UNIQUE and column CHECKs included. The one on
// the wire today must stay blind to them (protocol 7); this one is local.
std::string shape(const std::string& ddl) {
    if (ddl.empty()) return {};
    int et = 0;
    char* em = nullptr;
    char* json = sqlift_parse(ddl.c_str(), &et, &em);
    if (!json) { sqlift_free(em); return "unreadable"; }
    char* hex = sqlift_schema_hash(json, &et, &em);
    sqlift_free(json);
    std::string out = hex ? hex : "unreadable";
    sqlift_free(hex);
    return out;
}


// ── The system schema ───────────────────────────────────────────────
// Compiled in, the same on every side, never described by its own rows.
// (A build would name it `_sqlpipe_...`, which every release already leaves
// out of the application's tables and fingerprints.)
const std::set<std::string> kSystem{"sys_object", "sys_param"};
void make_system(DB& db) {
    db.exec("CREATE TABLE IF NOT EXISTS sys_object ("
            " id INTEGER PRIMARY KEY, sqlpipe_origin TEXT NOT NULL, schema TEXT NOT NULL,"
            " tbl TEXT NOT NULL, type TEXT NOT NULL, name TEXT NOT NULL, sql TEXT NOT NULL);"
            // One value of one thing: "about `about` (a schema here, or
            // everything when empty), I say `name` is `value`". `must`: a
            // side that does not know the name may not read the rows.
            "CREATE TABLE IF NOT EXISTS sys_param ("
            " id INTEGER PRIMARY KEY, sqlpipe_origin TEXT NOT NULL, about TEXT NOT NULL,"
            " name TEXT NOT NULL, value TEXT NOT NULL, must INTEGER NOT NULL)");
}

// The prototype's membership rule: `a_items` belongs to schema `a`. A build
// would keep membership as rows.
std::string schema_of(const std::string& table) { return table.substr(0, table.find('_')); }

using Tables = std::map<std::string, std::set<std::string>>;  ///< Schema → its tables.

Tables user_tables(const DB& db) {
    Tables out;
    for (auto& r : db.rows("SELECT name FROM sqlite_master WHERE type = 'table'")) {
        if (r[0][0] == '_' || r[0].starts_with("sys_") || r[0].starts_with("sqlite")) continue;
        out[schema_of(r[0])].insert(r[0]);
    }
    return out;
}

std::string joined(const DB& db, const std::string& sql) {
    std::string out;
    for (auto& r : db.rows(sql)) out += r[0] + ";\n";
    return out;
}
// A table with its indexes and triggers: as stated, and as it is.
std::string stated(const DB& db, const std::string& who, const std::string& t) {
    return joined(db, "SELECT sql FROM sys_object WHERE sqlpipe_origin = " + lit(who) +
                          " AND tbl = " + lit(t) + " ORDER BY type <> 'table', name");
}
std::string actual(const DB& db, const std::string& t) {
    return joined(db, "SELECT sql FROM sqlite_master WHERE sql IS NOT NULL AND tbl_name = " +
                          lit(t) + " ORDER BY type <> 'table', name");
}

bool same_columns(const DB& db, const std::string& who, const std::string& t) {
    return layout(joined(db, "SELECT sql FROM sys_object WHERE type = 'table' AND sqlpipe_origin = " +
                                 lit(who) + " AND tbl = " + lit(t))) ==
           layout(joined(db, "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = " + lit(t)));
}

Message wire(const Message& m) { return deserialize(serialize(m)); }

const std::string kSys = "system";

struct Packet {
    std::string channel;  ///< "system", or the name of a schema.
    bool        to_master;
    Message     msg;
};
using Packets = std::vector<Packet>;

enum class Fault { None, NoStamp, KeepStreaming };

/// What another side's schema is to this one.
struct Incoming {
    std::set<std::string>  tables;
    std::optional<Replica> replica;  ///< Runs only while the definitions agree.
    bool                   agreed = false;
    std::string            why;      ///< Why it is held back, if it is.
    std::string            must;     ///< Parameters its rows need understood.
};

struct Node {
    DB&         db;
    std::string me, peer;
    std::set<std::string> publishes;                 ///< Schemas this side writes.
    std::map<std::string, SchemaPolicy> takes;       ///< Schemas it wants of the peer's.
    Fault       fault = Fault::None;
    std::set<std::string> knows{"compression"};      ///< Parameters this release understands.

    std::optional<Master>         sys_out;
    std::optional<Replica>        sys_in;
    struct Outgoing { std::set<std::string> tables; std::string must; std::unique_ptr<Master> master; };
    std::map<std::string, Outgoing> out;
    std::map<std::string, Incoming> in;
    std::map<std::string, int>      rounds;

    Node(DB& d, std::string me_, std::string peer_, std::set<std::string> pub,
         std::map<std::string, SchemaPolicy> take)
        : db(d), me(std::move(me_)), peer(std::move(peer_)),
          publishes(std::move(pub)), takes(std::move(take)) {
        make_system(db);
        start();
    }
    void start() {
        out.clear();
        in.clear();
        sys_in.reset();
        sys_out.reset();
        MasterConfig m;
        m.table_filter = kSystem; m.seq_key = "sys_out"; m.origin = Origin::fixed(me);
        ReplicaConfig r;
        r.table_filter = kSystem; r.seq_key = "sys_in"; r.origin = Origin::fixed(peer);
        state();
        sys_out.emplace(db, m);
        sys_in.emplace(db, r);
        open_masters();
        settle();
    }

    // ── What this side says ─────────────────────────────────────────
    /// Bring sys_object to what sqlite_master holds. Worked out from the
    /// database each time, so it is put right by the next call whatever
    /// stopped the last one.
    void state() {
        if (!sqlite3_get_autocommit(db)) return;
        std::map<std::string, std::vector<std::string>> want, have;
        for (auto& r : db.rows("SELECT tbl_name, type, name, sql FROM sqlite_master"
                               " WHERE sql IS NOT NULL AND type <> 'view'")) {
            if (publishes.contains(schema_of(r[0])))
                want[std::to_string(stable_row_id({me, r[1], r[2]}))] = r;
        }
        for (auto& r : db.rows("SELECT id, tbl, type, name, sql FROM sys_object"
                               " WHERE sqlpipe_origin = " + lit(me)))
            have[r[0]] = {r[1], r[2], r[3], r[4]};
        if (want == have) return;
        std::string sql = "BEGIN;";
        for (auto& [id, r] : have)
            if (!want.contains(id)) sql += "DELETE FROM sys_object WHERE id = " + id + ";";
        for (auto& [id, r] : want)
            if (!have.contains(id) || have[id] != r)
                sql += "INSERT OR REPLACE INTO sys_object VALUES (" + id + "," + lit(me) + "," +
                       lit(schema_of(r[0])) + "," + lit(r[0]) + "," + lit(r[1]) + "," +
                       lit(r[2]) + "," + lit(r[3]) + ");";
        db.exec(sql + "COMMIT;");
    }
    /// One Master per schema. Its table list follows the schema's; a new
    /// Master on the same key marks its sequence, so replicas compare.
    void open_masters() {
        auto now = user_tables(db);
        for (auto& s : publishes) {
            auto& [tables, must, master] = out[s];
            if (master && tables == now[s] && must == musts(me, s)) continue;
            tables = now[s];
            must = musts(me, s);
            master.reset();
            MasterConfig c;
            c.table_filter = tables; c.seq_key = "out:" + s;
            master = std::make_unique<Master>(db, c);
        }
    }

    void set(const std::string& about, const std::string& name, const std::string& value, bool must) {
        db.exec("INSERT OR REPLACE INTO sys_param VALUES (" +
                std::to_string(stable_row_id({me, about, name})) + "," + lit(me) + "," + lit(about) +
                "," + lit(name) + "," + lit(value) + "," + (must ? "1" : "0") + ")");
    }
    /// The parameters `who` says must be understood to read a schema's
    /// rows. They are part of the version of the schema, like its columns.
    std::string musts(const std::string& who, const std::string& schema) const {
        return joined(db, "SELECT name || '=' || value FROM sys_param WHERE must AND sqlpipe_origin = " +
                              lit(who) + " AND about IN ('', " + lit(schema) + ") ORDER BY about, name");
    }

    // ── What the other side says ────────────────────────────────────
    /// Bring this side's schemas to the ones stated, each by itself. A data
    /// channel runs only while its schema agrees, and starts with a round:
    /// that round answers for whatever was sent before it.
    Packets settle(bool retry = false) {
        Packets send;
        Tables theirs;
        for (auto& r : db.rows("SELECT schema, tbl FROM sys_object WHERE type = 'table' AND"
                               " sqlpipe_origin = " + lit(peer)))
            theirs[r[0]].insert(r[1]);
        for (auto& [s, policy] : takes) {
            if (!theirs.contains(s)) { in.erase(s); continue; }
            auto& i = in[s];
            bool changed = !i.agreed || i.must != musts(peer, s);
            i.must = musts(peer, s);
            std::string why;
            for (auto& p : db.rows("SELECT name FROM sys_param WHERE must AND sqlpipe_origin = " +
                                   lit(peer) + " AND about IN ('', " + lit(s) + ")"))
                if (!knows.contains(p[0])) why = "needs '" + p[0] + "', which this release does not know";
            if (!why.empty()) {
                i.why = why;
                i.agreed = false;
                i.replica.reset();
                continue;
            }
            bool readable = true;
            for (auto& t : theirs[s]) {
                const auto want = stated(db, peer, t);
                if (shape(want) == shape(actual(db, t))) continue;
                changed = changed || !retry;
                if (policy == SchemaPolicy::Refuse) {
                    why = t + " is not as " + peer + " has it";
                    break;
                }
                std::set<std::string> one{t};
                // v0.42.0 refuses to migrate one table once any other has
                // been altered by hand ("schema drift"): forget the record.
                try { db.exec("DELETE FROM _sqlift_state"); } catch (const std::exception&) {}
                detail::auto_migrate_schema(db, want, &one, [&](LogLevel l, std::string_view w) {
                    if (l == LogLevel::Error) why = w.substr(0, 160);
                });
                if (why.empty() && shape(want) != shape(actual(db, t))) why = t + " still differs";
                // Rows stand in the way of a constraint, and the columns
                // agree: the rows that cure it are on their way. Take
                // them, and try again when the channel is Live.
                readable = readable && same_columns(db, peer, t);
            }
            i.why = why;
            i.agreed = why.empty() || (policy == SchemaPolicy::Adopt && readable);
            if (!i.agreed) { i.replica.reset(); continue; }
            if (!i.replica || i.tables != theirs[s]) {
                changed = true;
                i.replica.reset();
                i.tables = theirs[s];
                ReplicaConfig c;
                c.table_filter = i.tables; c.seq_key = "in:" + s;
                i.replica.emplace(db, c);
            }
            if (changed && fault != Fault::KeepStreaming) add(send, converge(s));
        }
        return send;
    }

    Packets converge(const std::string& s) {
        ++rounds[s];
        auto& r = s == kSys ? *sys_in : *in[s].replica;
        return pack(s, true, r.converge());
    }

    // ── Messages ────────────────────────────────────────────────────
    static void add(Packets& to, Packets from) {
        for (auto& p : from) to.push_back(std::move(p));
    }
    Packets pack(const std::string& channel, bool to_master, const std::vector<OutMessage>& ms) const {
        Packets result;
        for (auto& m : ms) {
            Message msg = m.msg;
            if (auto* e = std::get_if<ErrorMsg>(&msg)) e->remote_schema_sql.clear();
            if (auto* b = std::get_if<BucketHashesMsg>(&msg); b && fault == Fault::NoStamp && channel != kSys)
                b->schema_version = {};
            else if (b && channel != kSys) b->schema_version = version(channel, *b);
            result.push_back({channel, to_master, wire(msg)});
        }
        return result;
    }
    /// The version a round names: the columns, and what must be understood.
    /// (A build has one digest over both.)
    SchemaVersion version(const std::string& s, const BucketHashesMsg& b) const {
        auto v = b.schema_version;
        for (char c : in.at(s).must) v.push_back(static_cast<std::uint8_t>(c));
        return v;
    }
    /// v0.42.0: a column or table dropped under rows its capture session has
    /// seen leaves a Master unable to read that session, for good. A new one
    /// marks its sequence, so replicas compare: what the fix would do.
    template <typename Call>
    std::vector<OutMessage> asking(const std::string& s, Call call) {
        try {
            return call(*out[s].master);
        } catch (const Error&) {
            ++reopened;
            out[s].master.reset();
            open_masters();
            return call(*out[s].master);
        }
    }
    int reopened = 0;
    Packets connect() {
        sys_in->reset();
        auto send = converge(kSys);
        // The data channels need not wait: each round names its schema.
        for (auto& [s, i] : in) {
            if (!i.replica) continue;
            i.replica->reset();
            add(send, converge(s));
        }
        return send;
    }
    Packets flush() {
        state();
        open_masters();
        auto send = pack(kSys, false, sys_out->flush());
        for (auto& [s, m] : out) add(send, pack(s, false, asking(s, [](Master& to) { return to.flush(); })));
        return send;
    }
    Packets recv(const Packet& p) {
        if (p.to_master) {
            state();
            open_masters();
            if (p.channel == kSys) return pack(kSys, false, sys_out->handle_message(p.msg));
            auto it = out.find(p.channel);
            if (it == out.end()) return {};
            Message msg = p.msg;
            auto& o = it->second;
            if (auto* b = std::get_if<BucketHashesMsg>(&msg); b && !b->schema_version.empty()) {
                auto want = o.master->schema_version();
                for (char c : o.must) want.push_back(static_cast<std::uint8_t>(c));
                if (b->schema_version != want) {
                    ErrorMsg e{ErrorCode::SchemaMismatch, "another version", want};
                    e.round = b->round;
                    return pack(p.channel, false, {tagged(Message{e})});
                }
                b->schema_version = o.master->schema_version();
            }
            return pack(p.channel, false, asking(p.channel, [&](Master& to) { return to.handle_message(msg); }));
        }
        if (p.channel == kSys) {
            auto send = pack(kSys, true, sys_in->handle_message(p.msg).messages);
            // Definitions are read whole or not at all: from a Live channel.
            if (sys_in->state() == Replica::State::Live) add(send, settle());
            return send;
        }
        auto it = in.find(p.channel);
        // Held back: the round that starts once the schema agrees answers
        // for this.
        if (it == in.end() || !it->second.replica) return {};
        auto& r = *it->second.replica;
        if (auto* e = std::get_if<ErrorMsg>(&p.msg); e && e->code == ErrorCode::SchemaMismatch) {
            // The rows need a version this side does not have. If the
            // definitions got here first there is nothing to wait for;
            // otherwise ask for them, and stop until they come.
            BucketHashesMsg mine;
            mine.schema_version = r.schema_version();
            const auto have = version(p.channel, mine);
            // A notice a Master sends by itself names the columns only.
            if (e->remote_schema_version == have ||
                e->remote_schema_version == mine.schema_version) return converge(p.channel);
            it->second.agreed = false;
            it->second.why = "waiting for its definition";
            it->second.replica.reset();
            return converge(kSys);
        }
        auto send = pack(p.channel, true, r.handle_message(p.msg).messages);
        if (!it->second.why.empty() && live(p.channel)) add(send, settle(true));
        return send;
    }
    bool live(const std::string& s) const {
        auto it = in.find(s);
        return it != in.end() && it->second.replica && it->second.replica->state() == Replica::State::Live;
    }
    std::string why(const std::string& s) const {
        auto it = in.find(s);
        return it == in.end() ? "never stated" : it->second.why;
    }
};

/// Two nodes and a pipe per channel and direction. Each pipe keeps its
/// order; nothing orders one against another.
struct Link {
    Node &a, &b;
    std::map<std::pair<std::string, Node*>, std::deque<Packet>> pipes;  ///< (channel, to).
    void give(Node& to, Packets ps) {
        for (auto& p : ps) pipes[{p.channel, &to}].push_back(std::move(p));
    }
    Node& other(Node& n) { return &n == &a ? b : a; }
    std::vector<std::deque<Packet>*> busy;
    bool step(std::size_t which) {
        std::vector<std::pair<std::string, Node*>> ready;
        for (auto& [k, q] : pipes) if (!q.empty()) ready.push_back(k);
        if (ready.empty()) return false;
        auto k = ready[which % ready.size()];
        auto p = std::move(pipes[k].front());
        pipes[k].pop_front();
        give(other(*k.second), k.second->recv(p));
        return true;
    }
    /// Deliver only one channel, for as long as it has anything.
    void only(const std::string& channel) {
        for (bool any = true; any;) {
            any = false;
            for (Node* n : {&a, &b}) {
                auto& q = pipes[{channel, n}];
                if (q.empty()) continue;
                auto p = std::move(q.front());
                q.pop_front();
                give(other(*n), n->recv(p));
                any = true;
            }
        }
    }
    void run() {
        int n = 0;
        while (step(0)) REQUIRE_MESSAGE(++n < 1000, "the two sides never settle");
    }
    void cut() { pipes.clear(); }
    void connect() { cut(); give(b, a.connect()); give(a, b.connect()); }
    void flush() { give(b, a.flush()); give(a, b.flush()); }
};

/// Every table of a schema, with its definition and its rows.
std::string difference(const DB& hub, const DB& pad, const std::string& schema) {
    for (const auto& t : user_tables(hub)[schema]) {
        if (shape(actual(hub, t)) != shape(actual(pad, t)))
            return t + ": hub has\n" + actual(hub, t) + "pad has\n" + actual(pad, t);
        if (hub.dump(t) != pad.dump(t))
            return t + ": hub has\n" + hub.dump(t) + "pad has\n" + pad.dump(t);
    }
    return {};
}

const auto Adopt = SchemaPolicy::Adopt;
const auto Refuse = SchemaPolicy::Refuse;

const char* kTwoSchemas =
    "CREATE TABLE a_items (id INTEGER PRIMARY KEY, name TEXT);"
    "CREATE TABLE b_notes (id INTEGER PRIMARY KEY, body TEXT UNIQUE);"
    "INSERT INTO a_items VALUES (1, 'x'), (2, 'y'); INSERT INTO b_notes VALUES (1, 'n');";

}  // namespace

TEST_CASE("system channel: an empty replica learns each schema, then its rows, with no schema SQL in any message") {
    DB m, r;
    m.exec(kTwoSchemas);
    m.exec("CREATE INDEX a_by_name ON a_items (name)");
    Node hub(m, "hub", "pad", {"a", "b"}, {});
    Node pad(r, "pad", "hub", {}, {{"a", Adopt}, {"b", Adopt}});
    Link link{hub, pad, {}, {}};
    link.connect();
    link.run();
    CHECK(pad.live("a"));
    CHECK(pad.live("b"));
    CHECK(difference(m, r, "a") == "");
    CHECK(difference(m, r, "b") == "");
    // A reconnect with nothing changed: one round a channel, side by side.
    pad.rounds.clear();
    link.connect();
    link.run();
    CHECK(pad.rounds == std::map<std::string, int>{{"system", 1}, {"a", 1}, {"b", 1}});
}

TEST_CASE("system channel: rows and the definition they need, in one transaction, whichever arrives first") {
    for (bool rows_first : {true, false}) {
        for (bool cut : {false, true}) {
            CAPTURE(rows_first);
            CAPTURE(cut);
            DB m, r;
            m.exec(kTwoSchemas);
            Node hub(m, "hub", "pad", {"a", "b"}, {});
            Node pad(r, "pad", "hub", {}, {{"a", Adopt}, {"b", Adopt}});
            Link link{hub, pad, {}, {}};
            link.connect();
            link.run();
            m.exec("BEGIN; INSERT INTO a_items VALUES (3, 'old shape');"
                   "ALTER TABLE a_items ADD COLUMN size INTEGER DEFAULT 4;"
                   "UPDATE a_items SET size = 9 WHERE id = 1;"
                   "INSERT INTO a_items VALUES (5, 'new shape', 6);"
                   "INSERT INTO b_notes VALUES (2, 'other'); COMMIT;");
            link.flush();
            link.only(rows_first ? "a" : "system");
            // Rows ahead of their definition are not applied, and the
            // channel says what it waits for. Schema b is not concerned.
            if (rows_first) {
                CHECK(!pad.live("a"));
                CHECK(pad.why("a") == "waiting for its definition");
                CHECK(r.dump("a_items") == "1|x|\n2|y|\n");
            }
            link.only("b");
            CHECK(pad.live("b"));
            CHECK(difference(m, r, "b") == "");
            if (cut) link.connect();  // Between the two.
            link.run();
            CHECK(pad.live("a"));
            CHECK(difference(m, r, "a") == "");
            m.exec("BEGIN; CREATE TABLE a_tags (id INTEGER PRIMARY KEY, tag TEXT);"
                   "INSERT INTO a_tags VALUES (1, 't'); COMMIT;");
            link.flush();
            link.only(rows_first ? "a" : "system");
            link.run();
            CHECK(difference(m, r, "a") == "");
        }
    }
}

TEST_CASE("system channel: without the version on the round, rows are lost and nothing says so") {
    DB m, r;
    m.exec(kTwoSchemas);
    Node hub(m, "hub", "pad", {"a"}, {});
    Node pad(r, "pad", "hub", {}, {{"a", Adopt}});
    pad.fault = Fault::NoStamp;
    Link link{hub, pad, {}, {}};
    link.connect();
    link.run();
    m.exec("ALTER TABLE a_items ADD COLUMN size INTEGER; INSERT INTO a_items VALUES (3, 'z', 5)");
    hub.out["a"].master->flush();
    link.give(hub, pad.converge("a"));
    link.only("a");
    // Live, at the hub's sequence, and all its rows gone or short: SQLite's
    // changeset apply skips a table with too few columns and reports success.
    CHECK(pad.live("a"));
    CHECK(pad.in["a"].replica->current_seq() == hub.out["a"].master->current_seq());
    CHECK(r.rows("SELECT count(*) FROM a_items")[0][0] != "3");
}

TEST_CASE("system channel: a schema that differs or cannot be migrated stops by itself, and says why") {
    DB m, r;
    m.exec(kTwoSchemas);
    m.exec("CREATE TABLE c_x (id INTEGER PRIMARY KEY, v TEXT, extra TEXT); INSERT INTO c_x VALUES (1, 'y', 'z');");
    r.exec("CREATE TABLE c_x (id INTEGER PRIMARY KEY, v TEXT); INSERT INTO c_x VALUES (9, 'mine');");
    Node hub(m, "hub", "pad", {"a", "b", "c"}, {});
    Node pad(r, "pad", "hub", {}, {{"a", Adopt}, {"b", Adopt}, {"c", Refuse}});
    Link link{hub, pad, {}, {}};
    link.connect();
    link.run();
    CHECK(pad.live("a"));
    CHECK(!pad.live("c"));
    CHECK(pad.why("c") == "c_x is not as hub has it");
    CHECK(r.dump("c_x") == "9|mine|\n");  // Neither altered nor written.

    // The hub makes names unique after changing its rows. The definition
    // gets here first, and the rows here break the index. The columns
    // agree, so the rows come, and then the index does.
    m.exec("INSERT INTO a_items VALUES (3, 'x')");
    link.flush();
    link.run();
    m.exec("UPDATE a_items SET name = 'z' WHERE id = 3; CREATE UNIQUE INDEX a_one ON a_items (name)");
    link.flush();
    link.only("system");
    CHECK(pad.why("a").find("a_one") != std::string::npos);
    link.run();
    CHECK(pad.live("a"));
    CHECK(pad.why("a") == "");
    CHECK(difference(m, r, "a") == "");

    // A column the pad's rows can have no value for. This cannot be
    // applied: the schema stops, by name, with its rows as they were.
    const auto kept = r.dump("a_items");
    m.exec("CREATE TABLE a_new (id INTEGER PRIMARY KEY, name TEXT, owner TEXT NOT NULL);"
           "INSERT INTO a_new SELECT id, name, 'o' FROM a_items; DROP TABLE a_items;"
           "ALTER TABLE a_new RENAME TO a_items; INSERT INTO b_notes VALUES (2, 'still here')");
    link.flush();
    link.run();
    CHECK(!pad.live("a"));
    MESSAGE(pad.why("a"));
    CHECK(pad.why("a").find("a_items") != std::string::npos);
    CHECK(r.dump("a_items") == kept);
    CHECK(pad.live("b"));
    CHECK(difference(m, r, "b") == "");

    // The application is updated, and the held schema is taken up.
    r.exec("ALTER TABLE c_x ADD COLUMN extra TEXT");
    link.connect();
    link.run();
    CHECK(pad.live("c"));
    CHECK(difference(m, r, "c") == "");
}

TEST_CASE("system channel: a replica of some schemas keeps syncing when the master gains tables (T136)") {
    DB m, r;
    m.exec(kTwoSchemas);
    Node hub(m, "hub", "pad", {"a", "b", "d"}, {});
    Node pad(r, "pad", "hub", {}, {{"a", Adopt}});
    Link link{hub, pad, {}, {}};
    link.connect();
    link.run();
    pad.rounds.clear();
    const auto seq = hub.out["a"].master->current_seq();
    m.exec("CREATE TABLE d_new (id INTEGER PRIMARY KEY); INSERT INTO d_new VALUES (1);"
           "ALTER TABLE b_notes ADD COLUMN more TEXT; INSERT INTO a_items VALUES (3, 'live')");
    link.flush();
    link.run();
    CHECK(pad.live("a"));
    CHECK(difference(m, r, "a") == "");
    CHECK(user_tables(r).size() == 1);
    // Schema a's channel did not so much as start a round.
    CHECK(pad.rounds["a"] == 0);
    CHECK(hub.out["a"].master->current_seq() == seq + 1);
}

TEST_CASE("system channel: today, another schema's change costs a full rescan of this one") {
    // PRAGMA schema_version is the whole file's, and the bucket cache is
    // dropped when it moves. Independent in outcome, not yet in cost.
    DB m, r;
    m.exec(kTwoSchemas);
    Node hub(m, "hub", "pad", {"a", "b"}, {});
    Node pad(r, "pad", "hub", {}, {{"a", Adopt}, {"b", Adopt}});
    Link link{hub, pad, {}, {}};
    link.connect();
    link.run();
    link.connect();
    link.run();
    const auto before = hub.out["a"].master->hash_stats().full_scans;
    link.connect();
    link.run();
    CHECK(hub.out["a"].master->hash_stats().full_scans == before);
    m.exec("ALTER TABLE b_notes ADD COLUMN more TEXT");
    link.connect();
    link.run();
    CHECK(hub.out["a"].master->hash_stats().full_scans == before + 1);
}

TEST_CASE("system channel: each side writes a schema and states its own") {
    DB x, y;
    x.exec("CREATE TABLE a_t (id INTEGER PRIMARY KEY, v TEXT); INSERT INTO a_t VALUES (1, 'from x')");
    y.exec("CREATE TABLE b_t (id INTEGER PRIMARY KEY, v TEXT); INSERT INTO b_t VALUES (1, 'from y')");
    Node nx(x, "x", "y", {"a"}, {{"b", Adopt}});
    Node ny(y, "y", "x", {"b"}, {{"a", Adopt}});
    Link link{nx, ny, {}, {}};
    link.connect();
    link.run();
    CHECK(difference(x, y, "a") == "");
    CHECK(difference(y, x, "b") == "");
    CHECK(x.dump("sys_object") == y.dump("sys_object"));
    x.exec("ALTER TABLE a_t ADD COLUMN n INTEGER DEFAULT 2; INSERT INTO a_t VALUES (2, 'w', 3)");
    y.exec("ALTER TABLE b_t ADD COLUMN k TEXT; UPDATE b_t SET k = 'k'");
    link.flush();
    link.run();
    CHECK(difference(x, y, "a") == "");
    CHECK(difference(y, x, "b") == "");
}

TEST_CASE("system channel: a table an older side does not know is asked for by nobody") {
    // The rule for a later sqlpipe: a new fact is a new table, never a new
    // column. Each side asks for the system tables it knows.
    DB m, r;
    for (auto* db : {&m, &r}) make_system(*db);
    m.exec("CREATE TABLE sys_later (id INTEGER PRIMARY KEY, v TEXT); INSERT INTO sys_later VALUES (1, 'news');"
           "INSERT INTO sys_object VALUES (1, 'hub', 'a', 'a_t', 'table', 'a_t', 'CREATE TABLE a_t (id INTEGER PRIMARY KEY)')");
    Master newer(m, {});
    MasterView view(newer);
    Replica older(r, {});
    older.set_scope(Scope{}.whole("sys_object"));
    int messages = 0;
    auto pump = [&](std::vector<OutMessage> down, std::vector<OutMessage> up) {
        while (!up.empty() || !down.empty()) {
            REQUIRE(++messages < 30);
            for (auto& u : up) {
                Message msg = u.msg;
                // The protocol version vouches for the layout.
                if (auto* b = std::get_if<BucketHashesMsg>(&msg)) b->schema_version = {};
                for (auto& d : view.handle_message(wire(msg))) down.push_back(d);
            }
            up.clear();
            for (auto& d : down)
                for (auto& u : older.handle_message(wire(d.msg)).messages) up.push_back(u);
            down.clear();
        }
    };
    pump({}, older.converge());
    CHECK(older.state() == Replica::State::Live);
    CHECK(r.dump("sys_object") == m.dump("sys_object"));
    m.exec("INSERT INTO sys_later VALUES (2, 'more'); DELETE FROM sys_object");
    pump(view.filter(newer.flush()), {});
    CHECK(older.state() == Replica::State::Live);
    CHECK(r.dump("sys_object") == "");

    // The other way about needs a change: v0.42.0 answers a scope that
    // names a table it lacks with an error, where "no rows" is wanted.
    Master old_master(r, {.seq_key = "other"});
    MasterView old_view(old_master);
    Replica newer_replica(m, {.seq_key = "other"});
    newer_replica.set_scope(Scope{}.whole("sys_object").whole("sys_later"));
    Message ask = newer_replica.converge()[0].msg;
    std::get<BucketHashesMsg>(ask).schema_version = {};
    auto answer = old_view.handle_message(wire(ask));
    REQUIRE(answer.size() == 1);
    CHECK(std::holds_alternative<ErrorMsg>(answer[0].msg));

    // And a new column is no way to add a fact: an older side skips every
    // row of the table, and goes Live.
    DB wide;
    wide.exec("CREATE TABLE sys_object (id INTEGER PRIMARY KEY, sqlpipe_origin TEXT, schema TEXT,"
              " tbl TEXT, type TEXT, name TEXT, sql TEXT, added TEXT);"
              "INSERT INTO sys_object VALUES (1, 'hub', 'a', 'a_t', 'table', 'a_t', 'x', 'y')");
    Master widened(wide, {});
    MasterView wide_view(widened);
    DB old_db;
    make_system(old_db);
    Replica narrow(old_db, {});
    std::vector<OutMessage> up = narrow.converge();
    while (!up.empty()) {
        std::vector<OutMessage> next;
        for (auto& u : up) {
            Message msg = u.msg;
            if (auto* b = std::get_if<BucketHashesMsg>(&msg)) b->schema_version = {};
            for (auto& d : wide_view.handle_message(wire(msg)))
                for (auto& n : narrow.handle_message(wire(d.msg)).messages) next.push_back(n);
        }
        up = std::move(next);
    }
    CHECK(narrow.state() == Replica::State::Live);
    CHECK(old_db.dump("sys_object") == "");
}

TEST_CASE("system channel: a parameter an older side does not know is ignored, unless it must be understood") {
    DB m, r;
    m.exec(kTwoSchemas);
    Node hub(m, "hub", "pad", {"a", "b"}, {});
    Node pad(r, "pad", "hub", {}, {{"a", Adopt}, {"b", Adopt}});
    Link link{hub, pad, {}, {}};
    link.connect();
    link.run();
    hub.set("", "build", "{\"release\": \"9.9\"}", false);
    link.flush();
    link.run();
    CHECK(pad.live("a"));
    CHECK(pad.live("b"));

    // Rows of `a` are written another way from here on. They are on the
    // way first; the version their round names covers the parameter.
    hub.set("a", "sealed", "{\"key\": 7}", true);
    m.exec("INSERT INTO a_items VALUES (3, 'cipher'); INSERT INTO b_notes VALUES (2, 'plain')");
    link.flush();
    link.give(hub, pad.converge("a"));
    link.only("a");
    CHECK(r.dump("a_items") == "1|x|\n2|y|\n");
    link.run();
    CHECK(!pad.live("a"));
    CHECK(pad.why("a") == "needs 'sealed', which this release does not know");
    CHECK(r.dump("a_items") == "1|x|\n2|y|\n");
    CHECK(pad.live("b"));
    CHECK(difference(m, r, "b") == "");

    // The pad is upgraded.
    pad.knows.insert("sealed");
    link.give(hub, pad.settle());
    link.run();
    CHECK(pad.live("a"));
    CHECK(difference(m, r, "a") == "");
}

namespace {

/// The tables that compiling a write to `table` touches: the ones its
/// triggers name. SQLite's own compiler reports them to an authorizer, so
/// no trigger body is parsed here.
std::set<std::string> trigger_reach(DB& db, const std::string& table) {
    std::set<std::string> out;
    sqlite3_set_authorizer(db, [](void* ctx, int, const char* a, const char*, const char*,
                                  const char* inside) -> int {
        if (inside && a) static_cast<std::set<std::string>*>(ctx)->insert(a);
        return SQLITE_OK;
    }, &out);
    std::string cols;
    for (auto verb : {"INSERT INTO " + table + " DEFAULT VALUES", "DELETE FROM " + table,
                      "UPDATE " + table + " SET id = id"}) {
        sqlite3_stmt* s = nullptr;
        sqlite3_prepare_v2(db, verb.c_str(), -1, &s, nullptr);
        sqlite3_finalize(s);
    }
    sqlite3_set_authorizer(db, nullptr, nullptr);
    return out;
}

}  // namespace

TEST_CASE("system channel: a trigger or foreign key that leaves its schema can be found and refused") {
    DB m;
    m.exec(kTwoSchemas);
    m.exec("CREATE TRIGGER a_spill AFTER INSERT ON a_items BEGIN"
           " INSERT INTO b_notes (body) SELECT 'made by ' || new.name; END;"
           "CREATE TABLE a_child (id INTEGER PRIMARY KEY, note INTEGER REFERENCES b_notes(id));");
    CHECK(trigger_reach(m, "a_items").contains("b_notes"));
    CHECK(trigger_reach(m, "b_notes").empty());
    CHECK(m.rows("SELECT \"table\" FROM pragma_foreign_key_list('a_child')")[0][0] == "b_notes");
}

namespace {

struct Tally { int changes = 0; int early = 0; int reopened = 0; };

/// Random writes and schema changes in two schemas on a hub, a pipe per
/// channel with no order between them, losses, cut links and restarts.
/// Returns what went wrong, or "".
std::string random_run(unsigned seed, Fault fault, Tally* tally = nullptr) {
    std::mt19937 rng(seed);
    auto pick = [&](int n) { return static_cast<int>(rng() % static_cast<unsigned>(n)); };
    DB m, r;
    for (std::string s : {"a", "b"})
        m.exec("CREATE TABLE " + s + "_0 (id INTEGER PRIMARY KEY, p INTEGER, q INTEGER);"
               "INSERT INTO " + s + "_0 VALUES (1, 1, 1), (2, 2, 2), (3, 3, 3)");
    Node hub(m, "hub", "pad", {"a", "b"}, {});
    Node pad(r, "pad", "hub", {}, {{"a", Adopt}, {"b", Adopt}});
    pad.fault = fault;
    Link link{hub, pad, {}, {}};
    // What the hub has held at each sequence. A schema that is Live must
    // hold one of the states the hub had at the sequence it claims.
    auto picture = [](const DB& db, const std::string& s) {
        std::string out;
        for (auto& t : user_tables(db)[s]) {
            for (auto& c : db.rows("SELECT name FROM pragma_table_info(" + lit(t) + ")")) out += c[0] + ",";
            out += t + "\n" + db.dump(t);
        }
        return out;
    };
    std::map<std::string, std::map<Seq, std::set<std::string>>> history;
    std::string broken;
    auto look = [&] {
        for (std::string s : {"a", "b"}) {
            history[s][hub.out[s].master->current_seq()].insert(picture(m, s));
            if (!broken.empty() || !pad.live(s)) continue;
            const auto seq = pad.in[s].replica->current_seq();
            // Tables the hub dropped stay on the pad and are not its claim.
            DB& db = r;
            std::string held;
            for (auto& t : pad.in[s].tables) {
                for (auto& c : db.rows("SELECT name FROM pragma_table_info(" + lit(t) + ")")) held += c[0] + ",";
                held += t + "\n" + db.dump(t);
            }
            if (!history[s][seq].contains(held))
                broken = s + " is Live at " + std::to_string(seq) + " with what the hub never had:\n" + held;
        }
    };
    link.connect();
    look();
    int made = 1;
    auto table = [&] {
        auto all = user_tables(m)[pick(2) ? "a" : "b"];
        auto it = all.begin();
        std::advance(it, pick(static_cast<int>(all.size())));
        return *it;
    };
    auto columns = [&](const std::string& t) {
        std::vector<std::string> out;
        for (auto& c : m.rows("SELECT name FROM pragma_table_info(" + lit(t) + ") WHERE name <> 'id'"))
            out.push_back(c[0]);
        return out;
    };
    auto some = [&](const std::vector<std::string>& v) { return v[static_cast<std::size_t>(pick(static_cast<int>(v.size())))]; };
    auto write = [&](const std::string& t) {
        auto cols = columns(t);
        auto id = std::to_string(1 + pick(12));
        const int what = pick(4);
        if (what == 0) return m.exec("DELETE FROM " + t + " WHERE id = " + id);
        if (what == 1 && !cols.empty())
            return m.exec("UPDATE " + t + " SET " + some(cols) + " = " + std::to_string(pick(4)) + " WHERE id = " + id);
        std::string names = "id", values = id;
        for (auto& c : cols) { names += "," + c; values += "," + std::to_string(pick(4)); }
        m.exec("INSERT OR REPLACE INTO " + t + " (" + names + ") VALUES (" + values + ")");
    };
    auto change = [&] {
        if (tally) ++tally->changes;
        auto t = table();
        auto cols = columns(t);
        auto fresh = std::to_string(made++);
        switch (pick(6)) {
        case 0: m.exec("ALTER TABLE " + t + " ADD COLUMN c" + fresh + " INTEGER DEFAULT " + std::to_string(pick(4))); break;
        case 1: if (!cols.empty()) m.exec("ALTER TABLE " + t + " RENAME COLUMN " + some(cols) + " TO c" + fresh); break;
        case 2:
            t = schema_of(t) + "_" + fresh;
            m.exec("CREATE TABLE " + t + " (id INTEGER PRIMARY KEY, p INTEGER, q INTEGER)");
            break;
        case 3: m.exec("CREATE INDEX i" + fresh + " ON " + t + " (id)"); break;
        case 4: if (cols.size() > 1) m.exec("ALTER TABLE " + t + " DROP COLUMN " + cols[0]); break;
        case 5: if (user_tables(m)[schema_of(t)].size() > 1) { m.exec("DROP TABLE " + t); return; }
        }
        write(t);
        write(t);
    };
    for (int i = 0; i < 80; ++i) {
        switch (pick(15)) {
        case 0: case 1: write(table()); break;
        case 2: change(); break;
        case 3:
            m.exec("BEGIN"); write(table()); change(); write(table()); m.exec("COMMIT");
            break;
        case 4: link.give(pad, hub.flush()); break;
        case 5:
            for (auto& [k, q] : link.pipes) if (!q.empty() && pick(3) == 0) q.pop_front();  // Lost.
            break;
        case 6: link.connect(); break;
        case 13:
            // A transport that does not keep order within a channel either.
            for (auto& [k, q] : link.pipes) if (q.size() > 1) std::swap(q[0], q[static_cast<std::size_t>(pick(static_cast<int>(q.size())))]);
            break;
        case 7:
            if (pick(2)) { pad.start(); } else { hub.start(); }
            link.connect();
            break;
        default: link.step(static_cast<std::size_t>(pick(1000)));
        }
        look();
        if (tally) for (auto& [s, in] : pad.in) tally->early += in.why == "waiting for its definition";
    }
    link.give(pad, hub.flush());
    look();
    for (int n = 0; link.step(0); look()) if (++n > 1000) return "never settles";
    link.connect();
    for (int n = 0; link.step(0); look()) if (++n > 1000) return "never settles";
    if (tally) tally->reopened += hub.reopened;
    if (!broken.empty()) return broken;
    for (std::string s : {"a", "b"}) {
        if (!pad.live(s)) return s + " is not live: " + pad.why(s);
        if (auto d = difference(m, r, s); !d.empty()) return d;
    }
    return {};
}

int wrong_runs(Fault fault, int n) {
    int wrong = 0;
    for (int seed = 1; seed <= n; ++seed) {
        try {
            wrong += !random_run(static_cast<unsigned>(seed), fault).empty();
        } catch (const std::exception&) {
            ++wrong;
        }
    }
    return wrong;
}

}  // namespace

TEST_CASE("system channel: random schema changes, writes, losses and restarts converge, whatever order the channels run in") {
    Tally tally;
    // SCHEMA_SEEDS=2000 for a longer look.
    const char* more = std::getenv("SCHEMA_SEEDS");
    const unsigned seeds = more ? static_cast<unsigned>(std::atoi(more)) : 120;
    for (unsigned seed = 1; seed <= seeds; ++seed) {
        std::string wrong;
        try {
            wrong = random_run(seed, Fault::None, &tally);
        } catch (const std::exception& e) {
            wrong = std::string("threw: ") + e.what();
        }
        REQUIRE_MESSAGE(wrong == "", "seed " << seed << ": " << wrong);
    }
    MESSAGE("schema changes: " << tally.changes << "; steps spent waiting for a definition: " << tally.early
            << "; masters reopened after a drop: " << tally.reopened);
    CHECK(tally.early > 0);
}

TEST_CASE("system channel: the same runs find a missing version, and a schema adopted without a round") {
    const int none = wrong_runs(Fault::NoStamp, 50);
    const int streaming = wrong_runs(Fault::KeepStreaming, 150);
    MESSAGE("wrong without the version: " << none << " of 50; without the round: " << streaming << " of 150");
    CHECK(none > 0);
    CHECK(streaming > 0);
}

// ── Defaults that come from a parameter ─────────────────────────────
// `DEFAULT (sqlpipe_param('origin'))`: a producer's rows say who wrote them
// without the application stamping them. The function is a stand-in for the
// one a build would register on every connection it is given.

namespace {

struct Param { std::optional<std::string> value; };

void register_param(sqlite3* db, Param& p, int flags = SQLITE_INNOCUOUS) {
    REQUIRE(sqlite3_create_function_v2(db, "sqlpipe_param", 1, SQLITE_UTF8 | flags, &p,
        [](sqlite3_context* c, int, sqlite3_value** v) {
            auto& param = *static_cast<Param*>(sqlite3_user_data(c));
            if (!param.value) {
                const std::string name = reinterpret_cast<const char*>(sqlite3_value_text(v[0]));
                sqlite3_result_error(c, ("sqlpipe parameter '" + name + "' is not set").c_str(), -1);
                return;
            }
            sqlite3_result_text(c, param.value->c_str(), -1, SQLITE_TRANSIENT);
        }, nullptr, nullptr, nullptr) == SQLITE_OK);
}

std::string error_of(DB& db, const std::string& sql) {
    try { db.exec(sql); } catch (const std::exception& e) { return e.what(); }
    return {};
}

const char* kStamped = "CREATE TABLE log (id INTEGER PRIMARY KEY,"
                       " sqlpipe_origin TEXT NOT NULL DEFAULT (sqlpipe_param('origin')), v TEXT)";

void talk(Master& m, Replica& r, std::vector<OutMessage> up) {
    while (!up.empty()) {
        std::vector<OutMessage> next;
        for (auto& u : up)
            for (auto& d : m.handle_message(wire(u.msg)))
                for (auto& n : r.handle_message(wire(d.msg)).messages) next.push_back(n);
        up = std::move(next);
    }
}

}  // namespace

TEST_CASE("parameter default: filled in at the insert, refused by name when not set, and no schema change") {
    for (std::string strict : {"", " STRICT"}) {
        DB db;
        Param origin;
        register_param(db, origin);
        db.exec(kStamped + strict);
        CHECK(error_of(db, "INSERT INTO log (id, v) VALUES (1, 'x')").find("'origin' is not set") != std::string::npos);
        CHECK(db.dump("log") == "");
        auto version = [&] { return db.rows("PRAGMA schema_version")[0][0]; };
        const auto before = version();
        origin.value = "fold";
        db.exec("INSERT INTO log (id, v) VALUES (1, 'x')");
        origin.value = "pippa";
        db.exec("INSERT INTO log (id, v) VALUES (2, 'y'); INSERT INTO log VALUES (3, 'given', 'z')");
        CHECK(db.dump("log") == "1|fold|x|\n2|pippa|y|\n3|given|z|\n");
        CHECK(version() == before);
        // The column says nothing for the key, which every producer must
        // still choose: this one takes the next number, as another would.
        db.exec("INSERT INTO log (v) VALUES ('no id')");
        CHECK(db.rows("SELECT max(id) FROM log")[0][0] == "4");
    }
}

TEST_CASE("parameter default: a connection that does not trust its schema needs the function marked innocuous") {
    for (int flags : {0, SQLITE_INNOCUOUS}) {
        DB db;
        Param origin{"fold"};
        register_param(db, origin, flags);
        db.exec(kStamped);
        db.exec("PRAGMA trusted_schema = OFF");
        CHECK(error_of(db, "INSERT INTO log (id, v) VALUES (1, 'x')").empty() == (flags != 0));
    }
    // A connection without the function: it reads, and writes what it names.
    DB plain;
    plain.exec(kStamped);
    CHECK(error_of(plain, "INSERT INTO log VALUES (1, 'shell', 'x')") == "");
    CHECK(error_of(plain, "INSERT INTO log (id, v) VALUES (2, 'x')").find("sqlpipe_param") != std::string::npos);
}

TEST_CASE("parameter default: one definition on every side, and rows keep the sender's value") {
    DB fold, mac;
    Param on_fold{"fold"}, on_mac{"mac"};
    register_param(fold, on_fold);
    register_param(mac, on_mac);
    fold.exec(kStamped);
    fold.exec("INSERT INTO log (id, v) VALUES (1, 'a')");
    MasterConfig out;
    out.origin = Origin::fixed("fold");
    Master master(fold, out);
    ReplicaConfig in;
    in.table_filter = std::set<std::string>{"log"};
    in.origin = Origin::fixed("fold");
    in.schema_policy = Adopt;
    Replica replica(mac, in);
    talk(master, replica, replica.converge());  // Adopts the table.
    CHECK(replica.state() == Replica::State::Live);
    CHECK(actual(mac, "log") == actual(fold, "log"));
    CHECK(replica.schema_version() == master.schema_version());
    fold.exec("INSERT INTO log (id, v) VALUES (2, 'b')");
    for (auto& m : master.flush()) replica.handle_message(wire(m.msg));
    mac.exec("INSERT INTO log (id, v) VALUES (100, 'mine')");
    CHECK(mac.dump("log") == "1|fold|a|\n2|fold|b|\n100|mac|mine|\n");
}

TEST_CASE("parameter default: what sqlift does today with one added to a table that has rows") {
    for (bool last : {true, false}) {
        CAPTURE(last);
        DB hub;
        Param here{"mac"};
        register_param(hub, here);
        hub.exec("CREATE TABLE log (id INTEGER PRIMARY KEY, who TEXT, v TEXT);"
                 "INSERT INTO log VALUES (1, 'fold', 'a')");
        const std::string added = "site TEXT NOT NULL DEFAULT (sqlpipe_param('site'))";
        std::string why;
        std::set<std::string> one{"log"};
        const bool ok = detail::auto_migrate_schema(hub,
            "CREATE TABLE log (id INTEGER PRIMARY KEY, " +
                (last ? "who TEXT, v TEXT, " + added : added + ", who TEXT, v TEXT") + ");",
            &one, [&](LogLevel l, std::string_view w) { if (l == LogLevel::Error) why = w; });
        if (last) {
            // As the last column it takes the ADD COLUMN road, which SQLite
            // refuses (and sqlift writes the default without the brackets an
            // expression needs). Nothing is changed.
            CHECK_FALSE(ok);
            CHECK(why.find("Add column site to log") != std::string::npos);
            CHECK(hub.dump("log") == "1|fold|a|\n");
        } else {
            // Anywhere else it rebuilds, and the Fold's row says it was
            // written on the Mac.
            CHECK(ok);
            CHECK(hub.dump("log") == "1|mac|fold|a|\n");
        }
    }
}

TEST_CASE("parameter default: added by a plain rebuild on both sides, v0.42.0 refuses the round and loses nothing") {
    DB hub, pad;
    Param on_hub{"hub"}, on_pad{"pad"};
    register_param(hub, on_hub);
    register_param(pad, on_pad);
    for (auto* db : {&hub, &pad})
        db->exec("CREATE TABLE log (id INTEGER PRIMARY KEY, sqlpipe_origin TEXT NOT NULL, v TEXT)");
    hub.exec("INSERT INTO log VALUES (1, 'hub', 'a'), (2, 'hub', 'b')");
    ReplicaConfig in;
    in.table_filter = std::set<std::string>{"log"};
    in.origin = Origin::except("pad");
    {
        Master m(hub, {});
        Replica r(pad, in);
        talk(m, r, r.converge());
        REQUIRE(pad.dump("log") == hub.dump("log"));
    }
    for (auto* db : {&hub, &pad})
        db->exec("CREATE TABLE n (id INTEGER PRIMARY KEY, sqlpipe_origin TEXT NOT NULL, v TEXT,"
                 " site TEXT DEFAULT (sqlpipe_param('site')));"
                 "INSERT INTO n (id, sqlpipe_origin, v) SELECT * FROM log;"
                 "DROP TABLE log; ALTER TABLE n RENAME TO log");
    hub.exec("DELETE FROM log WHERE id = 2");
    Master m(hub, {});
    Replica r(pad, in);
    std::string refusal;
    try { talk(m, r, r.converge()); } catch (const Error& e) { refusal = e.what(); }
    // The library works a new column's default out on a connection of its
    // own, which has no sqlpipe_param: it gives up, and every record goes.
    // Nothing is proven, so nothing is deleted or replaced, and the channel
    // stops until someone puts it right.
    CHECK(refusal.find("(key 2, sqlpipe_origin = 'hub')") != std::string::npos);
    CHECK(pad.dump("log") == "1|hub|a|pad|\n2|hub|b|pad|\n");
}

namespace {

std::map<std::int64_t, std::uint64_t> row_hashes(const DB& db) {
    std::map<std::int64_t, std::uint64_t> out;
    for (auto& row : query(db, "SELECT * FROM log").rows)
        out[std::get<std::int64_t>(row[0])] = detail::hash_values(row);
    return out;
}

/// The rule for adding a parameterised column to a table that has rows: a
/// row is given its writer's parameter, never this database's own unless it
/// wrote the row, and a row that was proven stays so.
void add_site(DB& db) {
    const auto was = row_hashes(db);
    db.exec("BEGIN;"
            "CREATE TABLE n (id INTEGER PRIMARY KEY, sqlpipe_origin TEXT NOT NULL, v TEXT,"
            " site TEXT NOT NULL DEFAULT (sqlpipe_param('site')));"
            "INSERT INTO n SELECT id, sqlpipe_origin, v, (SELECT value FROM sys_param AS p"
            " WHERE p.sqlpipe_origin = log.sqlpipe_origin AND p.name = 'site') FROM log;"
            "DROP TABLE log; ALTER TABLE n RENAME TO log");
    if (!db.rows("SELECT 1 FROM sqlite_master WHERE name = '_sqlpipe_brought'").empty()) {
        auto now = row_hashes(db);
        for (auto& r : db.rows("SELECT key, hash FROM _sqlpipe_brought WHERE tbl = 'log'")) {
            const auto key = std::stoll(r[0]);
            auto old = was.find(key);
            if (old == was.end() || std::to_string(static_cast<std::int64_t>(old->second)) != r[1]) continue;
            db.exec("UPDATE _sqlpipe_brought SET hash = " +
                    std::to_string(static_cast<std::int64_t>(now[key])) + " WHERE tbl = 'log' AND key = " + r[0]);
        }
        db.exec("UPDATE _sqlpipe_meta SET value = 'id' || char(10) || 'sqlpipe_origin' || char(10) ||"
                " 'v' || char(10) || 'site' || char(10) WHERE key = 'brought:log'");
    }
    db.exec("COMMIT");
}

}  // namespace

TEST_CASE("parameter default: added to a shared sink, each row takes its writer's value and keeps its proof") {
    for (bool edited : {false, true}) {
        CAPTURE(edited);
        DB fold, pippa, mac;
        Param on_fold{"folding"}, on_pippa{"tablet"}, on_mac{"desk"};
        register_param(fold, on_fold);
        register_param(pippa, on_pippa);
        register_param(mac, on_mac);
        for (auto* db : {&fold, &pippa, &mac}) {
            make_system(*db);  // What each states of itself, as the system channel leaves it.
            db->exec("CREATE TABLE log (id INTEGER PRIMARY KEY, sqlpipe_origin TEXT NOT NULL, v TEXT);"
                     "INSERT INTO sys_param VALUES (1, 'fold', '', 'site', 'folding', 0),"
                     " (2, 'pippa', '', 'site', 'tablet', 0), (3, 'mac', '', 'site', 'desk', 0)");
        }
        fold.exec("INSERT INTO log VALUES (1, 'fold', 'a'), (2, 'fold', 'b'), (3, 'fold', 'c')");
        pippa.exec("INSERT INTO log VALUES (101, 'pippa', 'x')");
        mac.exec("INSERT INTO log VALUES (201, 'mac', 'own')");
        std::set<std::string> just_log{"log"};
        auto sync = [&](DB& pad, const std::string& name) {
            MasterConfig out;
            out.table_filter = just_log;
            out.origin = Origin::fixed(name);
            Master m(pad, out);
            ReplicaConfig in;
            in.table_filter = just_log;
            in.seq_key = "in_" + name;
            in.origin = Origin::fixed(name);
            Replica r(mac, in);
            int rows_asked = 0;
            std::vector<OutMessage> up = r.converge();
            while (!up.empty()) {
                std::vector<OutMessage> next;
                for (auto& u : up)
                    for (auto& d : m.handle_message(wire(u.msg))) {
                        if (auto* n = std::get_if<NeedBucketsMsg>(&d.msg)) rows_asked += static_cast<int>(n->ranges.size());
                        for (auto& n : r.handle_message(wire(d.msg)).messages) next.push_back(n);
                    }
                up = std::move(next);
            }
            return rows_asked;
        };
        sync(fold, "fold");
        sync(pippa, "pippa");
        if (edited) mac.exec("UPDATE log SET v = 'edited here' WHERE id = 2");

        for (auto* db : {&fold, &pippa, &mac}) add_site(*db);
        CHECK(mac.dump("log") == std::string("1|fold|a|folding|\n") +
              (edited ? "2|fold|edited here|folding|\n" : "2|fold|b|folding|\n") +
              "3|fold|c|folding|\n101|pippa|x|tablet|\n201|mac|own|desk|\n");

        // Pippa's rows are what Pippa's own rebuild made: none need travel.
        CHECK(sync(pippa, "pippa") == 0);
        fold.exec("DELETE FROM log WHERE id = 2");
        if (!edited) {
            sync(fold, "fold");  // The Fold dropped it, and it was the Fold's.
            CHECK(mac.dump("log") == "1|fold|a|folding|\n3|fold|c|folding|\n101|pippa|x|tablet|\n201|mac|own|desk|\n");
        } else {
            // Edited here before the change: still not the Fold's to drop.
            CHECK_THROWS_WITH(sync(fold, "fold"), doctest::Contains("(key 2, sqlpipe_origin = 'fold')"));
            CHECK(mac.dump("log").find("2|fold|edited here|folding|") != std::string::npos);
        }
    }
}

TEST_CASE("system channel: what a v0.42.0 peer makes of a side that has moved on") {
    DB m, r;
    for (auto* db : {&m, &r}) db->exec("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)");
    // System tables under the reserved prefix are no part of what it sees.
    m.exec("INSERT INTO items VALUES (1, 'a');"
           "CREATE TABLE _sqlpipe_sys_object (id INTEGER PRIMARY KEY, sql TEXT);"
           "INSERT INTO _sqlpipe_sys_object VALUES (1, 'x')");
    Master master(m, {});
    Replica replica(r, {});
    talk(master, replica, replica.converge());
    CHECK(replica.state() == Replica::State::Live);
    CHECK(r.dump("items") == m.dump("items"));
    // Offered a protocol it does not speak, it says so, as it does today
    // when 9 meets 7, so the newer side can offer 9.
    HelloMsg hello{10, master.schema_version(), {}, -1};
    auto answer = master.handle_message(wire(hello));
    REQUIRE(answer.size() == 1);
    auto* e = std::get_if<ErrorMsg>(&answer[0].msg);
    REQUIRE(e);
    CHECK(e->detail.find("unsupported protocol version: 10") != std::string::npos);
}
