// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0
//
// Prototype for docs/schema-as-rows.md, second round: a hub that defines a
// schema whose rows come from pads. "Defined here", "applied here" and "sent
// from here" are three facts of one row, `sys_schema`.
//
// The channels are the library's own Masters and Replicas (v0.42.0,
// unchanged). `Node` is what a build would add. Databases are files, closed
// and opened again on a restart. Packets may be lost, repeated, held back
// past a reconnect and delivered out of order, and nothing here ends with a
// clean reconnect: `Net::tick` is the periodic check an application makes,
// and it drops no packet.
//
// The tables are those of the design but for one underscore: v0.42.0 hides
// every `_sqlpipe_` table from its channels, so the ones that travel are
// `sqlpipe_sys_*` here.
#include <doctest.h>
#include <sqlpipe.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <deque>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <random>
#include <set>
#include <sqlite3.h>
#include <string>
#include <vector>

using namespace sqlpipe;

namespace sqlpipe::detail {
bool auto_migrate_schema(sqlite3* db, const std::string& remote_schema_sql,
                         const std::set<std::string>* filter,
                         const LogCallback& on_log);
std::uint64_t hash_values(const std::vector<Value>& values);
}

namespace {

using Row = std::vector<std::string>;
using Rows = std::vector<Row>;

std::string lit(const std::string& s) {
    char* q = sqlite3_mprintf("%Q", s.c_str());
    std::string out(q);
    sqlite3_free(q);
    return out;
}
std::string text_of(const Value& v) {
    if (auto* i = std::get_if<std::int64_t>(&v)) return std::to_string(*i);
    if (auto* d = std::get_if<double>(&v)) return std::to_string(*d);
    if (auto* s = std::get_if<std::string>(&v)) return *s;
    return "NULL";
}
std::string signed_hash(const std::vector<Value>& values) {
    return std::to_string(static_cast<std::int64_t>(detail::hash_values(values)));
}

struct File {
    std::string path;
    sqlite3* db = nullptr;
    explicit File(std::string p) : path(std::move(p)) { open(); }
    File(const File&) = delete;
    ~File() { sqlite3_close(db); }
    void open() { REQUIRE(sqlite3_open(path.c_str(), &db) == SQLITE_OK); exec("PRAGMA synchronous = OFF; PRAGMA journal_mode = MEMORY"); }
    void close() { REQUIRE(sqlite3_close(db) == SQLITE_OK); db = nullptr; }
    void exec(const std::string& sql) const {
        char* err = nullptr;
        if (sqlite3_exec(db, sql.c_str(), nullptr, nullptr, &err) == SQLITE_OK) return;
        std::string msg = err ? err : "error";
        sqlite3_free(err);
        throw std::runtime_error(msg + ": " + sql);
    }
    Rows rows(const std::string& sql) const {
        Rows out;
        for (auto& r : query(db, sql).rows) {
            out.emplace_back();
            for (auto& v : r) out.back().push_back(text_of(v));
        }
        return out;
    }
    std::string one(const std::string& sql) const {
        auto r = rows(sql);
        return r.empty() ? "" : r[0][0];
    }
    std::string dump(const std::string& sql) const {
        std::string out;
        for (auto& r : rows(sql)) { for (auto& v : r) out += v + "|"; out += "\n"; }
        return out;
    }
    bool has(const std::string& table) const {
        return !rows("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = " + lit(table)).empty();
    }
    std::vector<std::string> columns(const std::string& table) const {
        std::vector<std::string> out;
        for (auto& r : rows("SELECT name FROM pragma_table_info(" + lit(table) + ")")) out.push_back(r[0]);
        return out;
    }
};

// ── Digests ─────────────────────────────────────────────────────────

/// What reading a table's rows needs: the columns, not indexes or UNIQUE.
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
/// A definition: its object rows exactly as stated, and what it requires.
/// (A build uses SHA-256.)
std::string digest(const Rows& objects, const std::string& requires_) {
    std::vector<Value> all{requires_};
    for (auto& o : objects) for (auto& v : o) all.push_back(v);
    return signed_hash(all);
}

// ── The system tables ───────────────────────────────────────────────

const std::set<std::string> kSys{"sqlpipe_sys_schema", "sqlpipe_sys_object",
                                 "sqlpipe_sys_answer", "sqlpipe_sys_param"};
const char* kSystemTables = R"(
-- "Schema `name` stands so on me."
CREATE TABLE IF NOT EXISTS sqlpipe_sys_schema (
    id INTEGER PRIMARY KEY, origin TEXT NOT NULL, name TEXT NOT NULL,
    follows TEXT NOT NULL, definition TEXT NOT NULL, requires TEXT NOT NULL,
    sends TEXT NOT NULL, part TEXT NOT NULL, state TEXT NOT NULL, reason TEXT NOT NULL);
-- "This object is part of schema `schema` as I define it."
CREATE TABLE IF NOT EXISTS sqlpipe_sys_object (
    id INTEGER PRIMARY KEY, origin TEXT NOT NULL, schema TEXT NOT NULL,
    type TEXT NOT NULL, name TEXT NOT NULL, tbl TEXT NOT NULL, sql TEXT NOT NULL);
-- "What `peer` sends of `schema` stands so on me."
CREATE TABLE IF NOT EXISTS sqlpipe_sys_answer (
    id INTEGER PRIMARY KEY, origin TEXT NOT NULL, peer TEXT NOT NULL, schema TEXT NOT NULL,
    part TEXT NOT NULL, bound INTEGER NOT NULL, state TEXT NOT NULL, reason TEXT NOT NULL);
-- "Of me, `name` is `value`."
CREATE TABLE IF NOT EXISTS sqlpipe_sys_param (
    id INTEGER PRIMARY KEY, origin TEXT NOT NULL, name TEXT NOT NULL, value TEXT NOT NULL);
-- Local. schema '' is a table that left its schema: kept, unsynced.
CREATE TABLE IF NOT EXISTS _sqlpipe_member (tbl TEXT PRIMARY KEY, schema TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS _sqlpipe_epoch (schema TEXT, epoch INTEGER, first INTEGER, PRIMARY KEY (schema, epoch));
CREATE TABLE IF NOT EXISTS _sqlpipe_kept (tbl TEXT, key INTEGER, col TEXT, value, definition TEXT);
)";
std::map<std::string, std::string> origin_columns() {
    std::map<std::string, std::string> out;
    for (auto& t : kSys) out[t] = "origin";
    return out;
}

// ── The wire ────────────────────────────────────────────────────────

struct Packet {
    std::string from, to, schema;  ///< schema '' is the system channel.
    bool to_master = false;
    std::vector<std::uint8_t> bytes;
    /// BucketHashes: the last point of the sender's history this side
    /// holds. DiffReady: the epoch it is of.
    std::int64_t epoch = 0;
    Seq at = 0;
};

/// Rules left out one at a time, to see that a test notices.
enum class Without { Nothing, AskAgain, Dirty, DigestCheck, Requires, Epoch, Proof, Kept };

constexpr const char* kUnknownHistory = "holds a point of my history that I do not have";

struct Node {
    std::string name;
    File db;
    Without without = Without::Nothing;
    std::size_t sys_chunk = 0;
    /// Which required facts, at which values, this release understands.
    std::set<std::string> understands{"{}", "{\"sealed\":1}", "{\"sealed\":2}"};
    std::vector<Packet> outbox;
    std::set<std::string> online;
    int rounds = 0, migrations = 0;

    struct Out { std::unique_ptr<Master> master; std::string version; std::set<std::string> tables; };
    struct In {
        std::string peer, schema;
        std::unique_ptr<Replica> replica;
        std::string version;  ///< This side's, when the round began; '' = not running.
        RoundId round = 0, need = 0;
        bool waiting = false;
        std::string held;
        std::string key() const { return schema + "<" + peer; }
    };
    struct Config {
        std::string follows;  ///< '' = defined here.
        bool sends = false;
        std::string part;     ///< '' = every row; else the row origin sent.
        std::set<std::string> from;
        SchemaPolicy policy = SchemaPolicy::Adopt;
    };
    std::map<std::string, Config> config;
    std::set<std::string> peers;

    std::unique_ptr<Master> sys_out;
    std::map<std::string, MasterView> views;
    std::map<std::string, std::unique_ptr<Replica>> sys_in;
    std::map<std::string, Out> out;
    std::vector<In> in;

    Node(std::string n, const std::string& path, std::map<std::string, Config> c, std::set<std::string> p)
        : name(std::move(n)), db(path), config(std::move(c)), peers(std::move(p)) { start(); }

    void start() {
        db.exec(kSystemTables);
        MasterConfig m;
        m.table_filter = kSys; m.seq_key = "sys"; m.origin = Origin::fixed(name);
        m.origin_columns = origin_columns();
        if (sys_chunk) m.diff_chunk_bytes = sys_chunk;
        sys_out = std::make_unique<Master>(db.db, m);
        for (auto& p : peers) {
            // Rows about one peer go to that peer only.
            views.emplace(p, MasterView(*sys_out, {.limit = Scope{}.whole("sqlpipe_sys_schema")
                .whole("sqlpipe_sys_object").whole("sqlpipe_sys_param")
                .where("sqlpipe_sys_answer", {{"peer", ScopeOp::Eq, {p}}}), .fixed = {}}));
            open_sys(p);
        }
        for (auto& [s, c] : config) for (auto& p : c.from) {
            in.emplace_back();
            in.back().peer = p;
            in.back().schema = s;
        }
        masters(true);
        replicas();
        settle();
    }
    /// The system channel keeps no place in its peer's history: a link
    /// begins with a comparison, so a peer that has gone back is still heard.
    void open_sys(const std::string& p) {
        sys_in[p].reset();
        if (db.has("_sqlpipe_meta")) db.exec("DELETE FROM _sqlpipe_meta WHERE key = " + lit("sys<" + p));
        ReplicaConfig r;
        r.table_filter = kSys; r.seq_key = "sys<" + p; r.origin = Origin::fixed(p);
        r.origin_columns = origin_columns();
        sys_in[p] = std::make_unique<Replica>(db.db, r);
    }
    /// The process ends: what it held in memory is gone.
    void stop() {
        in.clear(); out.clear(); views.clear(); sys_in.clear(); sys_out.reset();
        outbox.clear(); online.clear();
        db.close();
    }
    void restart() { stop(); db.open(); start(); }

    // ── What this side is ───────────────────────────────────────────
    std::set<std::string> tables(const std::string& schema) const {
        std::set<std::string> t;
        for (auto& r : db.rows("SELECT tbl FROM _sqlpipe_member WHERE schema = " + lit(schema)))
            if (db.has(r[0])) t.insert(r[0]);
        return t;
    }
    std::string field(const std::string& who, const std::string& schema, const std::string& f) const {
        return db.one("SELECT " + f + " FROM sqlpipe_sys_schema WHERE origin = " + lit(who) +
                      " AND name = " + lit(schema));
    }
    /// What a round names: the columns here, and what the definition
    /// applied here requires.
    std::string version(const std::string& schema) const {
        std::string ddl;
        for (auto& t : tables(schema))
            ddl += db.one("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = " + lit(t)) + ";\n";
        return layout(ddl) + (without == Without::Requires ? "" : field(name, schema, "requires"));
    }
    Rows objects(const std::string& who, const std::string& schema) const {
        return db.rows("SELECT type, name, tbl, sql FROM sqlpipe_sys_object WHERE origin = " + lit(who) +
                       " AND schema = " + lit(schema) + " ORDER BY type, name");
    }
    std::string shape(const std::string& schema) const {
        std::string s;
        for (auto& t : tables(schema)) s += shape_of(actual(t));
        return s;
    }
    std::string actual(const std::string& t) const {
        std::string sql;
        for (auto& r : db.rows("SELECT sql FROM sqlite_master WHERE sql IS NOT NULL AND tbl_name = " + lit(t) +
                               " ORDER BY type <> 'table', name")) sql += r[0] + ";\n";
        return sql;
    }
    static std::string shape_of(const std::string& ddl) {
        int et = 0;
        char* em = nullptr;
        char* json = sqlift_parse(ddl.c_str(), &et, &em);
        if (!json) { sqlift_free(em); return "unreadable"; }
        char* hex = sqlift_schema_hash(json, &et, &em);
        sqlift_free(json);
        std::string h = hex ? hex : "unreadable";
        sqlift_free(hex);
        return h;
    }
    static std::string for_table(const Rows& objs, const std::string& t) {
        std::string ddl;
        for (bool table : {true, false})
            for (auto& o : objs) if (o[2] == t && (o[0] == "table") == table) ddl += o[3] + ";\n";
        return ddl;
    }
    static std::string shape_as(const Rows& objs) {
        std::set<std::string> names;
        for (auto& o : objs) names.insert(o[2]);
        std::string s;
        for (auto& t : names) s += shape_of(for_table(objs, t));
        return s;
    }
    void put_schema(const std::string& schema, const std::string& definition, const std::string& requires_,
                    const std::string& state, const std::string& reason) {
        auto& c = config.at(schema);
        db.exec("INSERT INTO sqlpipe_sys_schema VALUES (" + std::to_string(stable_row_id({name, schema})) + "," +
                lit(name) + "," + lit(schema) + "," + lit(c.follows) + "," + lit(definition) + "," +
                lit(requires_) + "," + lit(!c.sends ? "no" : c.part.empty() ? "all" : "part") + "," +
                lit(c.part) + "," + lit(state) + "," + lit(reason) + ") ON CONFLICT (id) DO UPDATE SET"
                " follows = excluded.follows, definition = excluded.definition, requires = excluded.requires,"
                " sends = excluded.sends, part = excluded.part, state = excluded.state, reason = excluded.reason"
                " WHERE (definition, requires, state, reason, sends, part, follows) IS NOT"
                " (excluded.definition, excluded.requires, excluded.state, excluded.reason, excluded.sends,"
                " excluded.part, excluded.follows)");
    }
    void answer(const In& i, const std::string& state, const std::string& reason) {
        const auto part = i.replica ? i.peer : std::string();
        const auto id = std::to_string(stable_row_id({name, i.peer, i.schema}));
        Row want{part, "1", state, reason};
        auto have = db.rows("SELECT part, bound, state, reason FROM sqlpipe_sys_answer WHERE id = " + id);
        if (!have.empty() && have[0] == want) return;
        db.exec("INSERT OR REPLACE INTO sqlpipe_sys_answer VALUES (" + id + "," + lit(name) + "," + lit(i.peer) +
                "," + lit(i.schema) + "," + lit(part) + ",1," + lit(state) + "," + lit(reason) + ")");
    }

    // ── Changing a schema ───────────────────────────────────────────
    /// The definer's own change, or a follower taking up a definition. The
    /// tables, the proofs of the rows channels brought, the values set
    /// aside, the record that rows moved, the membership and the row that
    /// says so are one transaction. Returns why it could not be done, or "".
    std::string migrate(const std::string& schema, const Rows& objs, const std::string& requires_) {
        std::set<std::string> want;
        std::string ddl;
        for (auto& o : objs) if (o[0] == "table") want.insert(o[1]);
        for (bool table : {true, false})
            for (auto& o : objs) if ((o[0] == "table") == table) ddl += o[3] + ";\n";
        struct Before { std::vector<std::string> columns; std::map<std::int64_t, std::vector<Value>> rows; };
        std::map<std::string, Before> before;
        for (auto& t : want) {
            if (!db.has(t)) continue;
            auto& b = before[t];
            b.columns = db.columns(t);
            for (auto& r : query(db.db, "SELECT * FROM \"" + t + "\"").rows)
                b.rows[std::get<std::int64_t>(r[0])] = r;
        }
        // No channel may be reading these tables as they change.
        out.erase(schema);
        for (auto& i : in) if (i.schema == schema) i.replica.reset();
        const auto def = digest(objs, requires_);
        std::string why;
        db.exec("BEGIN");
        try {
            // v0.42.0's adoption reads "no indexes, triggers or views" as "not
            // told", and leaves the last one in place.
            for (auto& have : here(want))
                if (have[0] != "table" && std::none_of(objs.begin(), objs.end(), [&](const Row& o) { return o[0] == have[0] && o[1] == have[1]; }))
                    db.exec("DROP " + have[0] + " \"" + have[1] + "\"");
            // v0.42.0 takes any other change since as drift (T155.1).
            if (db.has("_sqlift_state")) db.exec("DELETE FROM _sqlift_state");
            std::string first;
            if (!detail::auto_migrate_schema(db.db, ddl, &want, [&](LogLevel l, std::string_view w) {
                    if (l == LogLevel::Error && first.empty()) first = w.substr(0, 200);
                }))
                throw std::runtime_error(first.empty() ? "migration failed" : first);
            // Held by name, and not tried again at every message.
            for (auto& t : want)
                if (shape_of(actual(t)) != shape_of(for_table(objs, t))) throw std::runtime_error(t + " still differs after the migration");
            for (auto& [t, b] : before) {
                const auto now = db.columns(t);
                const bool proofs = db.has("_sqlpipe_brought");
                std::set<std::int64_t> proven;
                if (proofs)
                    for (auto& p : db.rows("SELECT key, hash FROM _sqlpipe_brought WHERE tbl = " + lit(t)))
                        if (auto r = b.rows.find(std::stoll(p[0])); r != b.rows.end() && signed_hash(r->second) == p[1])
                            proven.insert(r->first);
                // A row brought here is elsewhere too. Of any other, a
                // value whose column goes may be the only copy.
                for (std::size_t c = 0; c < b.columns.size(); ++c) {
                    if (without == Without::Kept) break;
                    if (std::ranges::find(now, b.columns[c]) != now.end()) continue;
                    for (auto& [key, r] : b.rows)
                        if (!proven.contains(key) && !std::holds_alternative<std::monostate>(r[c]))
                            db.exec("INSERT INTO _sqlpipe_kept VALUES (" + lit(t) + "," + std::to_string(key) + "," +
                                    lit(b.columns[c]) + "," + lit(text_of(r[c])) + "," + lit(def) + ")");
                }
                // A proof is of the row as it was; the same row now has
                // another hash.
                if (proofs && now != b.columns && without != Without::Proof) {
                    db.exec("DELETE FROM _sqlpipe_brought WHERE tbl = " + lit(t));
                    for (auto& r : query(db.db, "SELECT * FROM \"" + t + "\"").rows)
                        if (auto key = std::get<std::int64_t>(r[0]); proven.contains(key))
                            db.exec("INSERT INTO _sqlpipe_brought VALUES (" + lit(t) + "," + std::to_string(key) +
                                    "," + signed_hash(r) + ")");
                    std::string cols;
                    for (auto& c : now) cols += c + "\n";
                    db.exec("UPDATE _sqlpipe_meta SET value = " + lit(cols) + " WHERE key = " + lit("brought:" + t));
                }
            }
            db.exec("UPDATE _sqlpipe_member SET schema = '' WHERE schema = " + lit(schema));
            for (auto& t : want)
                db.exec("INSERT OR REPLACE INTO _sqlpipe_member VALUES (" + lit(t) + "," + lit(schema) + ")");
            moved(schema);
            const bool mine = config.at(schema).follows.empty();
            if (mine) state_objects(schema, here(want));
            put_schema(schema, mine ? digest(here(want), requires_) : def, requires_, "ready", "");
            db.exec("COMMIT");
            ++migrations;
        } catch (const std::exception& e) {
            why = e.what();
            db.exec("ROLLBACK");
        }
        masters();
        replicas();
        return why;
    }
    /// The rows here are no longer what the stored sequences say.
    void moved(const std::string& schema) {
        if (without == Without::Dirty) return;
        for (auto& i : in)
            if (i.schema == schema)
                db.exec("INSERT OR REPLACE INTO _sqlpipe_meta VALUES (" + lit(i.key() + "_dirty") + ", '1')");
    }
    void state_objects(const std::string& schema, const Rows& objs) {
        db.exec("DELETE FROM sqlpipe_sys_object WHERE origin = " + lit(name) + " AND schema = " + lit(schema));
        for (auto& o : objs)
            db.exec("INSERT INTO sqlpipe_sys_object VALUES (" +
                    std::to_string(stable_row_id({name, schema, o[0], o[1]})) + "," + lit(name) + "," +
                    lit(schema) + "," + lit(o[0]) + "," + lit(o[1]) + "," + lit(o[2]) + "," + lit(o[3]) + ")");
    }
    /// The objects of these tables as this database has them.
    Rows here(const std::set<std::string>& of) const {
        Rows out;
        for (auto& r : db.rows("SELECT type, name, tbl_name, sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY type, name"))
            if (of.contains(r[2])) out.push_back(r);
        return out;
    }
    static Rows parse(const std::string& ddl) {
        File scratch(":memory:");
        scratch.exec(ddl);
        return scratch.rows("SELECT type, name, tbl_name, sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY type, name");
    }
    /// The definer's change, through sqlpipe.
    std::string define(const std::string& schema, const std::string& ddl, const std::string& requires_ = "{}") {
        auto why = migrate(schema, parse(ddl), requires_);
        settle();
        return why;
    }
    /// The definer's tables were changed by the application's own DDL.
    void restate() {
        for (auto& [s, c] : config) {
            if (!c.follows.empty() || field(name, s, "name").empty()) continue;
            const auto objs = here(tables(s));
            const auto need = field(name, s, "requires");
            if (digest(objs, need) == field(name, s, "definition")) continue;
            db.exec("BEGIN");
            moved(s);
            state_objects(s, objs);
            put_schema(s, digest(objs, need), need, "ready", "");
            db.exec("COMMIT");
            for (auto& i : in) if (i.schema == s) i.replica.reset();
        }
        replicas();
    }
    void follow() {
        for (auto& [s, c] : config) {
            if (c.follows.empty() || field(c.follows, s, "name").empty()) continue;
            const auto stated = field(c.follows, s, "definition"), need = field(c.follows, s, "requires");
            const auto mine = field(name, s, "definition"), had = field(name, s, "requires");
            const auto objs = objects(c.follows, s);
            // The definition is whole when its rows are the ones named.
            if (without != Without::DigestCheck && digest(objs, need) != stated) continue;
            std::string why;
            if (!field(c.follows, s, "follows").empty()) why = c.follows + " does not define " + s;
            else if (!understands.contains(need)) why = "requires " + need + ", which this release does not understand";
            else if (mine == digest(objs, need) && field(name, s, "state") == "ready" && shape(s) == shape_as(objs)) continue;
            else if (shape(s) == shape_as(objs) && had == need) {
                put_schema(s, digest(objs, need), need, "ready", "");  // Other words for what is here.
                continue;
            } else if (c.policy == SchemaPolicy::Refuse && shape(s) != shape_as(objs)) why = "differs from the definition of " + c.follows;
            else why = migrate(s, objs, need);
            if (!why.empty()) {
                put_schema(s, mine, had.empty() ? "{}" : had, "held", why);
            }
        }
    }

    // ── Channels ────────────────────────────────────────────────────
    void open_master(const std::string& s) {
        auto& o = out[s];
        o.master.reset();
        o.tables = tables(s);
        o.version = version(s);
        MasterConfig m;
        m.table_filter = o.tables; m.seq_key = s;
        if (!config.at(s).part.empty()) m.origin = Origin::fixed(config.at(s).part);
        o.master = std::make_unique<Master>(db.db, m);  // Marks its sequence.
    }
    void masters(bool process_start = false) {
        for (auto& [s, c] : config) {
            if (!c.sends || tables(s).empty()) continue;
            auto it = out.find(s);
            if (it != out.end() && it->second.version == version(s) && it->second.tables == tables(s)) continue;
            open_master(s);
        }
        // Each run of a sender is an epoch of its history. The first is
        // drawn when it first speaks protocol 10 (see `knows`).
        if (process_start)
            for (auto& [s, o] : out)
                if (db.one("SELECT count(*) FROM _sqlpipe_epoch WHERE schema = " + lit(s)) != "0") draw_epoch(s);
    }
    void draw_epoch(const std::string& s) {
        static std::mt19937_64 rng{std::random_device{}()};
        db.exec("INSERT INTO _sqlpipe_epoch VALUES (" + lit(s) + "," +
                std::to_string(1 + static_cast<std::int64_t>(rng() >> 2)) + "," +
                std::to_string(out.at(s).master->current_seq()) + ")");
    }
    std::int64_t epoch(const std::string& s) const {
        auto e = db.one("SELECT epoch FROM _sqlpipe_epoch WHERE schema = " + lit(s) + " ORDER BY first DESC, rowid DESC LIMIT 1");
        return e.empty() ? 0 : std::stoll(e);
    }
    /// Whether (epoch, at) is a point of this sender's own history. Epoch 0
    /// is everything before the first one drawn.
    bool knows(const std::string& s, std::int64_t e, Seq at) {
        if (without == Without::Epoch || (e == 0 && at <= 0)) return true;
        bool found = e == 0;
        for (auto& r : db.rows("SELECT epoch, first FROM _sqlpipe_epoch WHERE schema = " + lit(s) + " ORDER BY first, rowid")) {
            if (found) return at < std::stoll(r[1]);  // The next epoch's first.
            found = std::stoll(r[0]) == e;
        }
        return found && at <= out.at(s).master->current_seq();
    }
    bool ready(const std::string& s) const { return field(name, s, "state") == "ready"; }
    void replicas() {
        for (auto& i : in) {
            if (i.replica || !ready(i.schema)) continue;
            ReplicaConfig r;
            r.table_filter = tables(i.schema); r.seq_key = i.key();
            if (config.at(i.schema).part.empty() && config.at(i.schema).from.size() + (config.at(i.schema).sends) > 1)
                r.origin = Origin::fixed(i.peer);
            i.replica = std::make_unique<Replica>(db.db, r);
            i.version.clear();
        }
    }
    void send(const std::string& to, const std::string& schema, bool to_master, const std::vector<OutMessage>& ms,
              std::int64_t e = 0, Seq at = 0) {
        for (auto& m : ms) {
            if (auto* err = std::get_if<ErrorMsg>(&m.msg); err && err->round == 0 &&
                err->code == ErrorCode::SchemaMismatch) continue;  // The sender's row says it.
            outbox.push_back({name, to, schema, to_master, serialize(m.msg), e, at});
        }
    }
    std::string meta(const std::string& key) const {
        return db.one("SELECT value FROM _sqlpipe_meta WHERE key = " + lit(key));
    }
    void round(In& i) {
        i.version = version(i.schema);
        i.waiting = false;
        i.held.clear();
        ++rounds;
        auto ms = i.replica->converge();
        auto& b = std::get<BucketHashesMsg>(ms.at(0).msg);
        i.round = b.round;
        i.need = 0;
        b.schema_version.assign(i.version.begin(), i.version.end());
        auto e = meta("epoch:" + i.key()), at = meta(i.key());
        send(i.peer, i.schema, true, ms, e.empty() ? 0 : std::stoll(e), at.empty() ? 0 : std::stoll(at));
    }
    /// A channel runs while the two sides' rows about the schema name one
    /// definition. That is each side's word, and may be old news: the round
    /// still names the version, and the sender still checks it.
    bool agreed(const In& i) const {
        return ready(i.schema) && field(i.peer, i.schema, "state") == "ready" &&
               field(i.peer, i.schema, "sends") != "no" &&
               field(i.peer, i.schema, "definition") == field(name, i.schema, "definition");
    }
    void sys_round(const std::string& p) {
        auto ms = sys_in.at(p)->converge();
        // The protocol version vouches for the layout.
        std::get<BucketHashesMsg>(ms.at(0).msg).schema_version = {};
        send(p, "", true, ms);
    }

    /// Everything that follows from what the database now says.
    void settle() {
        restate();
        follow();
        masters();
        for (auto& i : in) {
            if (!i.replica || !online.contains(i.peer) || !i.held.empty()) continue;
            if (!agreed(i)) {
                if (!i.version.empty()) i.replica->reset();
                i.version.clear();
                i.waiting = false;
                continue;
            }
            // Refused: the sender's row was old news. Ask again once it has
            // been read afresh, even if it says what it said before.
            const bool again = i.waiting && without != Without::AskAgain &&
                               sys_in.at(i.peer)->state() == Replica::State::Live;
            if (again || i.version != version(i.schema)) round(i);
        }
        for (auto& om : sys_out->flush())
            for (auto& p : online) send(p, "", false, views.at(p).filter({om}));
    }
    void flush() {
        settle();
        for (auto& [s, o] : out) {
            auto ms = o.master->flush();
            for (auto& p : online) if (receives(p, s)) send(p, s, false, ms);
        }
    }
    /// A build knows by the peer's rounds; here, by its row.
    bool receives(const std::string& p, const std::string& s) const {
        return config.at(s).follows == p || config.at(s).follows.empty();
    }
    void connect(const std::string& p) {
        online.insert(p);
        open_sys(p);
        sys_round(p);
        for (auto& i : in) if (i.peer == p) { i.version.clear(); i.held.clear(); i.waiting = false; if (i.replica) i.replica->reset(); }
        settle();
    }
    void disconnect(const std::string& p) { online.erase(p); }
    /// The application's periodic check.
    void tick() {
        for (auto& p : online) sys_round(p);
        for (auto& i : in) if (i.replica && online.contains(i.peer) && agreed(i)) round(i);
        settle();
    }
    /// The application's word that what `peer` now has is its history.
    void accept(const std::string& peer, const std::string& schema) {
        for (auto& i : in) {
            if (i.peer != peer || i.schema != schema) continue;
            i.held.clear();
            db.exec("DELETE FROM _sqlpipe_meta WHERE key IN (" + lit("epoch:" + i.key()) + "," + lit(i.key()) + ")");
            i.replica.reset();
            replicas();
        }
        settle();
    }

    void recv(const Packet& p) {
        auto msg = deserialize(p.bytes);
        if (p.schema.empty()) {
            if (p.to_master) {
                send(p.from, "", false, views.at(p.from).handle_message(msg));
            } else {
                auto& r = *sys_in.at(p.from);
                for (auto& m : r.handle_message(msg).messages) {
                    if (auto* b = std::get_if<BucketHashesMsg>(&m.msg)) b->schema_version = {};
                    send(p.from, "", true, {m});
                }
            }
            settle();
            return;
        }
        if (p.to_master) for_master(p, msg); else for_replica(p, msg);
        settle();
    }
    void for_master(const Packet& p, Message& msg) {
        masters();
        auto it = out.find(p.schema);
        auto* b = std::get_if<BucketHashesMsg>(&msg);
        if (it == out.end() && !b) return;
        if (b) {
            auto refuse = [&](ErrorCode code, const std::string& why, SchemaVersion v) {
                ErrorMsg e{code, why, std::move(v), {}};
                e.round = b->round;
                send(p.from, p.schema, false, {tagged(Message{e})});
            };
            const auto mine = version(p.schema);
            const SchemaVersion v(mine.begin(), mine.end());
            if (it == out.end() || b->schema_version != v) return refuse(ErrorCode::SchemaMismatch, "another version", v);
            if (epoch(p.schema) == 0) { open_master(p.schema); draw_epoch(p.schema); }
            if (!knows(p.schema, p.epoch, p.at)) return refuse(ErrorCode::InvalidState, kUnknownHistory, {});
            b->schema_version = out.at(p.schema).master->schema_version();
        }
        send(p.from, p.schema, false, out.at(p.schema).master->handle_message(msg), epoch(p.schema));
    }
    void for_replica(const Packet& p, Message& msg) {
        for (auto& i : in) {
            if (i.peer != p.from || i.schema != p.schema || !i.replica || i.waiting || !i.held.empty() || i.version.empty()) continue;
            if (i.version != version(i.schema)) return;  // `settle` starts the round.
            if (auto* e = std::get_if<ErrorMsg>(&msg); e && e->round != 0) {
                if (e->round != i.round) return;
                if (e->code == ErrorCode::SchemaMismatch) {
                    // Nothing to do here until this side's version or the
                    // sender's row changes. Its row may have been lost.
                    i.waiting = true;
                    i.replica->reset();
                    return sys_round(i.peer);
                }
                i.held = i.peer + ": " + e->detail;
                i.replica->reset();
                return answer(i, "held", i.held);
            }
            // v0.42.0 stops at a NeedBuckets that arrives twice.
            if (auto* n = std::get_if<NeedBucketsMsg>(&msg); n && n->round == i.round && std::exchange(i.need, n->round) == n->round)
                return;
            std::vector<OutMessage> reply;
            try {
                reply = i.replica->handle_message(msg).messages;
            } catch (const Error& e) {
                i.held = e.what();
                i.replica->reset();
                return answer(i, "held", i.held);
            }
            for (auto& m : reply) {
                if (!std::holds_alternative<BucketHashesMsg>(m.msg)) { send(i.peer, i.schema, true, {m}); continue; }
                // The library began a round of its own: a gap, or a partial diff.
                i.need = 0;
                auto b = std::get<BucketHashesMsg>(m.msg);
                i.round = b.round;
                b.schema_version.assign(i.version.begin(), i.version.end());
                auto e = meta("epoch:" + i.key()), at = meta(i.key());
                send(i.peer, i.schema, true, {tagged(Message{b})}, e.empty() ? 0 : std::stoll(e), at.empty() ? 0 : std::stoll(at));
            }
            if (live(i)) {
                // Kept by the diff that was applied, never by a late one
                // of an earlier round. A build does it in that transaction.
                auto* d = std::get_if<DiffReadyMsg>(&msg);
                if (d && p.epoch && d->round == i.round && d->seq == i.replica->current_seq())
                    db.exec("INSERT OR REPLACE INTO _sqlpipe_meta VALUES (" + lit("epoch:" + i.key()) + ", '" +
                            std::to_string(p.epoch) + "')");
                answer(i, "ready", "");
            }
        }
    }
    static bool live(const In& i) {
        return i.replica && !i.waiting && i.held.empty() && i.replica->state() == Replica::State::Live;
    }
    bool live(const std::string& peer, const std::string& schema) const {
        for (auto& i : in) if (i.peer == peer && i.schema == schema) return live(i);
        return false;
    }
    std::string held(const std::string& peer, const std::string& schema) const {
        for (auto& i : in) if (i.peer == peer && i.schema == schema) return i.held;
        return {};
    }
};

// ── The network ─────────────────────────────────────────────────────

std::string scratch_dir() {
    static int n = 0;
    auto d = std::filesystem::temp_directory_path() / ("sqlpipe-two-pads-" + std::to_string(std::random_device{}()) + "-" + std::to_string(++n));
    std::filesystem::create_directories(d);
    return d.string();
}

struct Net {
    std::string dir = scratch_dir();
    std::map<std::string, std::unique_ptr<Node>> nodes;
    std::map<std::tuple<std::string, std::string, std::string, bool>, std::deque<Packet>> pipes;
    std::function<void()> look = [] {};
    ~Net() { nodes.clear(); std::filesystem::remove_all(dir); }
    Node& operator[](const std::string& n) { return *nodes.at(n); }
    std::string path(const std::string& n) const { return dir + "/" + n + ".db"; }
    void collect() {
        for (auto& [n, node] : nodes) {
            for (auto& p : node->outbox)
                pipes[{p.from, p.to, p.schema, p.to_master}].push_back(p);
            node->outbox.clear();
        }
        look();
    }
    bool up(const std::string& a, const std::string& b) { return nodes.at(a)->online.contains(b) && nodes.at(b)->online.contains(a); }
    std::vector<std::deque<Packet>*> busy() {
        std::vector<std::deque<Packet>*> r;
        for (auto& [k, q] : pipes) if (!q.empty() && up(std::get<0>(k), std::get<1>(k))) r.push_back(&q);
        return r;
    }
    bool step(std::size_t which = 0) {
        collect();
        auto b = busy();
        if (b.empty()) return false;
        auto& q = *b[which % b.size()];
        auto p = q.front();
        q.pop_front();
        nodes.at(p.to)->recv(p);
        collect();
        return true;
    }
    void run() {
        int n = 0;
        while (step(static_cast<std::size_t>(n))) REQUIRE_MESSAGE(++n < 3000, "the nodes never settle");
    }
    void connect(const std::string& a, const std::string& b) { nodes.at(a)->connect(b); nodes.at(b)->connect(a); }
    /// Packets on their way stay on their way, and arrive after a reconnect.
    void cut(const std::string& a, const std::string& b) { nodes.at(a)->disconnect(b); nodes.at(b)->disconnect(a); }
    void restart(const std::string& n) {
        collect();
        std::vector<std::string> links(nodes.at(n)->online.begin(), nodes.at(n)->online.end());
        for (auto& l : links) cut(n, l);
        nodes.at(n)->restart();
        for (auto& l : links) connect(n, l);
    }
    void tick() { for (auto& [n, node] : nodes) node->tick(); }
};

std::string talk(const std::string& more = "", const std::string& after = "") {
    return "CREATE TABLE note (id INTEGER PRIMARY KEY, sqlpipe_origin TEXT NOT NULL, v TEXT" + more + ");"
           "CREATE TABLE mark (id INTEGER PRIMARY KEY, sqlpipe_origin TEXT NOT NULL, n INTEGER);" + after;
}
const char* kNews = "CREATE TABLE news (id INTEGER PRIMARY KEY, body TEXT);";

Node::Config defines(bool sends, std::set<std::string> from = {}) { return {"", sends, "", std::move(from), SchemaPolicy::Adopt}; }

/// H defines `talk`, whose rows come from A and B, and `news`, whose rows
/// it sends them.
void two_pads(Net& net) {
    net.nodes["H"] = std::make_unique<Node>("H", net.path("H"),
        std::map<std::string, Node::Config>{{"talk", defines(false, {"A", "B"})}, {"news", defines(true)}},
        std::set<std::string>{"A", "B"});
    for (std::string p : {"A", "B"})
        net.nodes[p] = std::make_unique<Node>(p, net.path(p),
            std::map<std::string, Node::Config>{{"talk", {"H", true, p, {}, SchemaPolicy::Adopt}},
                                                {"news", {"H", false, "", {"H"}, SchemaPolicy::Adopt}}},
            std::set<std::string>{"H"});
    REQUIRE(net["H"].define("talk", talk()) == "");
    REQUIRE(net["H"].define("news", kNews) == "");
    net["H"].db.exec("INSERT INTO news VALUES (1, 'first')");
}
std::string notes(Net& net, const std::string& at, const std::string& from) {
    return net[at].db.dump("SELECT * FROM note WHERE sqlpipe_origin = " + lit(from) + " ORDER BY id");
}
void both_agree(Net& net) {
    for (std::string p : {"A", "B"}) {
        CAPTURE(p);
        CHECK(net["H"].live(p, "talk"));
        CHECK(net[p].live("H", "news"));
        CHECK(notes(net, "H", p) == notes(net, p, p));
        CHECK(net["H"].db.dump("SELECT * FROM news") == net[p].db.dump("SELECT * FROM news"));
        CHECK(net["H"].shape("talk") == net[p].shape("talk"));
        CHECK(net["H"].version("talk") == net[p].version("talk"));
    }
}

}  // namespace

TEST_CASE("two pads: the hub changes and reverts its schema while one pad is away with unsent rows") {
    Net net;
    two_pads(net);
    auto& H = net["H"];
    for (std::string p : {"A", "B"}) net.connect("H", p);
    net.run();
    net["A"].db.exec("INSERT INTO note VALUES (1, 'A', 'a1'), (2, 'A', 'a2'); INSERT INTO mark VALUES (1, 'A', 1)");
    net["B"].db.exec("INSERT INTO note VALUES (101, 'B', 'b1'), (102, 'B', 'b2'), (103, 'B', 'b3')");
    for (std::string p : {"A", "B"}) net[p].flush();
    net.run();
    both_agree(net);
    CHECK(net["A"].db.dump("SELECT count(*) FROM note") == "2|\n");  // Not B's.
    CHECK(net["B"].db.dump("SELECT name, follows, sends, part, state FROM sqlpipe_sys_schema WHERE origin = 'B' ORDER BY name") ==
          "news|H|no||ready|\ntalk|H|part|B|ready|\n");
    CHECK(net["B"].db.dump("SELECT peer, schema, part, bound, state FROM sqlpipe_sys_answer WHERE origin = 'H'") ==
          "B|talk|B|1|ready|\n");  // And nothing about A.

    // B goes away, and writes, edits and deletes.
    net.cut("H", "B");
    net["B"].db.exec("INSERT INTO note VALUES (104, 'B', 'unsent'); UPDATE note SET v = 'edited' WHERE id = 101;"
                     "DELETE FROM note WHERE id = 102");
    net["B"].flush();

    // Version 2 at the hub. A does not have it yet, so its rows wait.
    REQUIRE(H.define("talk", talk(", mood TEXT DEFAULT 'calm'")) == "");
    net.collect();
    CHECK(!H.live("A", "talk"));
    CHECK(net.pipes[{"H", "A", "talk", true}].empty());
    net["A"].db.exec("INSERT INTO mark VALUES (2, 'A', 2)");
    net["A"].flush();
    net.collect();
    while (!net.pipes[{"A", "H", "talk", false}].empty()) {  // An old row arrives now.
        auto& q = net.pipes[{"A", "H", "talk", false}];
        auto p = q.front(); q.pop_front();
        H.recv(p);
    }
    CHECK(H.db.one("SELECT count(*) FROM mark WHERE id = 2") == "0");
    net.run();  // A migrates late. Its row says so, and H asks.
    CHECK(H.live("A", "talk"));
    CHECK(notes(net, "H", "A") == "1|A|a1|calm|\n2|A|a2|calm|\n");
    CHECK(notes(net, "H", "B") == "101|B|b1|calm|\n102|B|b2|calm|\n103|B|b3|calm|\n");
    // The bindings outlive the absence.
    CHECK(H.db.one("SELECT bound FROM sqlpipe_sys_answer WHERE peer = 'B'") == "1");
    net["A"].db.exec("UPDATE note SET mood = 'glad' WHERE id = 1; INSERT INTO note VALUES (3, 'A', 'a3', 'keen')");
    net["A"].flush();
    net.run();
    CHECK(notes(net, "H", "A") == notes(net, "A", "A"));

    // Weeks later B returns, and the hub restarts on the way.
    net.restart("H");
    net.connect("H", "B");
    for (int n = 0; n < 4; ++n) net.step();
    net.restart("H");
    net.run();
    both_agree(net);
    CHECK(notes(net, "H", "B") == "101|B|edited|calm|\n103|B|b3|calm|\n104|B|unsent|calm|\n");

    // A required fact changes: the same columns, another version.
    REQUIRE(H.define("talk", talk(", mood TEXT DEFAULT 'calm'"), "{\"sealed\":1}") == "");
    net.collect();
    CHECK(!H.live("A", "talk"));
    net.run();
    both_agree(net);
    // One of the pads has an older release. It is held by name; the other goes on.
    net["B"].understands = {"{}", "{\"sealed\":1}"};
    REQUIRE(H.define("talk", talk(", mood TEXT DEFAULT 'calm'"), "{\"sealed\":2}") == "");
    net.run();
    net["B"].db.exec("INSERT INTO note VALUES (105, 'B', 'while held', 'x')");
    net["A"].db.exec("INSERT INTO note VALUES (4, 'A', 'a4', 'x')");
    for (std::string p : {"A", "B"}) net[p].flush();
    net.run();
    CHECK(H.live("A", "talk"));
    CHECK(notes(net, "H", "A") == notes(net, "A", "A"));
    CHECK(!H.live("B", "talk"));
    CHECK(net["B"].live("H", "news"));
    CHECK(H.db.dump("SELECT state, reason FROM sqlpipe_sys_schema WHERE origin = 'B' AND name = 'talk'") ==
          "held|requires {\"sealed\":2}, which this release does not understand|\n");
    CHECK(notes(net, "B", "B").find("while held") != std::string::npos);

    // B away again, and the hub goes back to version 1. B is upgraded, and
    // was at a version between the two.
    net.cut("H", "B");
    REQUIRE(H.define("talk", talk()) == "");
    net.run();
    CHECK(H.live("A", "talk"));
    net["B"].understands.insert("{\"sealed\":2}");
    net.connect("H", "B");
    net.run();
    both_agree(net);
    CHECK(notes(net, "H", "B") == "101|B|edited|\n103|B|b3|\n104|B|unsent|\n105|B|while held|\n");
    // The column is gone; the values B alone may have had are not.
    CHECK(net["B"].db.dump("SELECT tbl, key, col, value FROM _sqlpipe_kept WHERE key = 105") == "note|105|mood|x|\n");
}

TEST_CASE("two pads: a definition cut short by a restart is not used") {
    for (auto without : {Without::Nothing, Without::DigestCheck}) {
        CAPTURE(static_cast<int>(without));
        Net net;
        two_pads(net);
        auto& A = net["A"];
        A.without = without;
        net.connect("H", "A");
        net.run();
        A.db.exec("INSERT INTO note VALUES (1, 'A', 'a1')");
        A.flush();
        net.run();
        const auto before = A.shape("talk");
        net.cut("H", "A");
        // Many objects, and a system diff in parts.
        std::string more;
        for (int n = 0; n < 40; ++n) more += "CREATE TABLE extra" + std::to_string(n) + " (id INTEGER PRIMARY KEY, sqlpipe_origin TEXT NOT NULL);";
        REQUIRE(net["H"].define("talk", talk(", mood TEXT", more)) == "");
        net["H"].sys_chunk = 1;
        net["H"].restart();
        net.connect("H", "A");
        bool part = false;
        for (int n = 0; n < 200 && !part; ++n) {
            REQUIRE(net.step(static_cast<std::size_t>(n)));
            const auto held = std::stoi(A.db.one("SELECT count(*) FROM sqlpipe_sys_object WHERE origin = 'H' AND schema = 'talk'"));
            part = held > 2 && held < 42 && A.sys_in["H"]->state() != Replica::State::Live;
        }
        REQUIRE(part);
        net.restart("A");  // Killed between two parts.
        const bool used_it = A.shape("talk") != before;
        CHECK(used_it == (without == Without::DigestCheck));
        net.run();
        CHECK(A.shape("talk") == net["H"].shape("talk"));
        CHECK(net["H"].live("A", "talk"));
        CHECK(notes(net, "H", "A") == "1|A|a1|NULL|\n");
    }
}

TEST_CASE("two pads: a pad that cannot take a definition keeps every table as it was, and the other goes on") {
    Net net;
    two_pads(net);
    for (std::string p : {"A", "B"}) net.connect("H", p);
    net.run();
    net.cut("H", "B");
    net["B"].db.exec("INSERT INTO note VALUES (101, 'B', 'same'), (102, 'B', 'same')");
    net["B"].flush();
    const auto was = net["B"].shape("talk");
    // Two tables change; only the second change fails on B.
    REQUIRE(net["H"].define("talk", "CREATE TABLE note (id INTEGER PRIMARY KEY, sqlpipe_origin TEXT NOT NULL, v TEXT);"
        "CREATE TABLE mark (id INTEGER PRIMARY KEY, sqlpipe_origin TEXT NOT NULL, n INTEGER, why TEXT);"
        "CREATE UNIQUE INDEX one_v ON note (v);") == "");
    net.connect("H", "B");
    net.run();
    CHECK(net["B"].shape("talk") == was);  // Not `mark` alone.
    CHECK(net["B"].db.one("SELECT state FROM sqlpipe_sys_schema WHERE origin = 'B' AND name = 'talk'") == "held");
    CHECK(net["B"].db.one("SELECT reason FROM sqlpipe_sys_schema WHERE origin = 'B' AND name = 'talk'").find("UNIQUE") != std::string::npos);
    CHECK(net["H"].live("A", "talk"));
    CHECK(net["B"].live("H", "news"));
    // The application puts its rows right, and says so by the next check.
    net["B"].db.exec("UPDATE note SET v = 'other' WHERE id = 102");
    net.tick();
    net.run();
    both_agree(net);
    CHECK(notes(net, "H", "B") == "101|B|same|\n102|B|other|\n");
}

TEST_CASE("two pads: what each rule is for") {
    // B leaves with rows sent, edits one, and the hub adds a column and
    // takes it away again. The definition is what it was, by content.
    auto away = [](Without without, bool own_ddl = false) {
        auto net = std::make_unique<Net>();
        two_pads(*net);
        net->nodes["H"]->without = without;
        net->nodes["B"]->without = without;
        REQUIRE((*net)["H"].define("talk", talk(", mood TEXT")) == "");
        for (std::string p : {"A", "B"}) net->connect("H", p);
        net->run();
        (*net)["B"].db.exec("INSERT INTO note VALUES (101, 'B', 'b1', 'glad'), (102, 'B', 'b2', 'sad')");
        (*net)["B"].flush();
        net->run();
        REQUIRE(notes(*net, "H", "B") == notes(*net, "B", "B"));
        net->cut("H", "B");
        if (own_ddl) {
            (*net)["H"].db.exec("ALTER TABLE note DROP COLUMN mood");
            (*net)["H"].settle();
            (*net)["H"].db.exec("ALTER TABLE note ADD COLUMN mood TEXT");
            (*net)["H"].settle();
        } else {
            REQUIRE((*net)["H"].define("talk", talk()) == "");
            REQUIRE((*net)["H"].define("talk", talk(", mood TEXT")) == "");
        }
        REQUIRE(notes(*net, "H", "B") == "101|B|b1|NULL|\n102|B|b2|NULL|\n");
        return net;
    };
    SUBCASE("nothing left out") {
        auto net = away(Without::Nothing);
        (*net)["B"].db.exec("DELETE FROM note WHERE id = 102");
        (*net)["B"].flush();
        net->connect("H", "B");
        net->run();
        CHECK(notes(*net, "H", "B") == "101|B|b1|glad|\n");
        CHECK((*net)["H"].live("B", "talk"));
    }
    SUBCASE("the stored sequence still trusted after a migration: Live, with values missing") {
        for (auto without : {Without::Nothing, Without::Dirty}) {
            Net net;  // One pad, which sends the table whole.
            net.nodes["H"] = std::make_unique<Node>("H", net.path("H"),
                std::map<std::string, Node::Config>{{"talk", defines(false, {"A"})}}, std::set<std::string>{"A"});
            net.nodes["A"] = std::make_unique<Node>("A", net.path("A"),
                std::map<std::string, Node::Config>{{"talk", {"H", true, "", {}, SchemaPolicy::Adopt}}}, std::set<std::string>{"H"});
            net["H"].without = without;
            REQUIRE(net["H"].define("talk", talk(", mood TEXT")) == "");
            net.connect("H", "A");
            net.run();
            net["A"].db.exec("INSERT INTO note VALUES (1, 'A', 'a1', 'glad')");
            net["A"].flush();
            net.run();
            REQUIRE(notes(net, "H", "A") == "1|A|a1|glad|\n");
            net.cut("H", "A");
            REQUIRE(net["H"].define("talk", talk()) == "");
            REQUIRE(net["H"].define("talk", talk(", mood TEXT")) == "");
            net["A"].db.exec("INSERT INTO note VALUES (2, 'A', 'a2', 'new')");
            net["A"].flush();  // The same run, so its queue answers from a sequence.
            net.connect("H", "A");
            net.run();
            CHECK(net["H"].live("A", "talk"));
            CHECK(notes(net, "H", "A") == (without == Without::Nothing ? "1|A|a1|glad|\n2|A|a2|new|\n"
                                                                      : "1|A|a1|NULL|\n2|A|a2|new|\n"));
        }
    }
    SUBCASE("proofs not carried, or the definer's own DROP COLUMN: B's edits are refused by name, nothing is lost") {
        for (bool own_ddl : {false, true}) {
            auto net = away(own_ddl ? Without::Nothing : Without::Proof, own_ddl);
            net->connect("H", "B");
            net->run();
            CHECK(!(*net)["H"].live("B", "talk"));
            CHECK((*net)["H"].held("B", "talk").find("not as any channel brought") != std::string::npos);
            CHECK((*net)["H"].live("A", "talk"));
            CHECK(notes(*net, "B", "B") == "101|B|b1|glad|\n102|B|b2|sad|\n");
        }
    }
    SUBCASE("a refused channel that is not asked for again") {
        for (auto without : {Without::Nothing, Without::AskAgain}) {
            Net net;
            two_pads(net);
            net["H"].without = without;
            net.connect("H", "A");
            net.run();
            net["A"].db.exec("INSERT INTO note VALUES (1, 'A', 'a1')");
            net["A"].flush();
            net.run();
            auto next = [&](const std::string& from, const std::string& schema, bool to_master) {
                net.collect();
                auto& q = net.pipes[{from, from == "H" ? "A" : "H", schema, to_master}];
                REQUIRE(!q.empty());
                auto p = q.front(); q.pop_front();
                net[p.to].recv(p);
                net.collect();
            };
            // A goes to the second version, and H does not hear of it.
            REQUIRE(net["H"].define("talk", talk(), "{\"sealed\":1}") == "");
            next("H", "", false);
            net.pipes[{"A", "H", "", false}].clear();
            // H goes back. A's row, as H has it, says what H now is.
            REQUIRE(net["H"].define("talk", talk()) == "");
            next("H", "talk", true);
            next("A", "talk", false);  // Refused: A is at the second.
            CHECK(!net["H"].live("A", "talk"));
            next("H", "", false);      // And now A goes back too, so its row says the same as ever.
            net.run();
            CHECK(net["H"].live("A", "talk") == (without == Without::Nothing));
        }
    }
    SUBCASE("the version without what it requires: rows of the new kind taken as the old") {
        for (auto without : {Without::Nothing, Without::Requires}) {
            Net net;
            two_pads(net);
            for (auto& [n, node] : net.nodes) node->without = without;
            net.connect("H", "A");
            net.run();
            net.cut("H", "A");
            // The hub's news is sealed from here on. The columns are the same.
            REQUIRE(net["H"].define("news", kNews, "{\"sealed\":3}") == "");
            net["H"].db.exec("INSERT INTO news VALUES (2, 'cipher')");
            net["H"].flush();
            net.connect("H", "A");
            // A asks by what it last heard, and the rows' channel runs first.
            for (int n = 0; n < 6; ++n)
                for (auto [from, to, up] : {std::tuple{"A", "H", true}, std::tuple{"H", "A", false}}) {
                    net.collect();
                    auto& q = net.pipes[{from, to, "news", up}];
                    while (!q.empty()) { auto p = q.front(); q.pop_front(); net[to].recv(p); }
                }
            CHECK((net["A"].db.one("SELECT body FROM news WHERE id = 2") == "cipher") == (without == Without::Requires));
        }
    }
    SUBCASE("a dropped column's values not set aside: an unsent one is gone") {
        for (auto without : {Without::Nothing, Without::Kept}) {
            Net net;
            two_pads(net);
            net["B"].without = without;
            REQUIRE(net["H"].define("talk", talk(", mood TEXT")) == "");
            net.connect("H", "B");
            net.run();
            net.cut("H", "B");
            net["B"].db.exec("INSERT INTO note VALUES (101, 'B', 'b1', 'only here')");
            REQUIRE(net["H"].define("talk", talk()) == "");
            net.connect("H", "B");
            net.run();
            CHECK(notes(net, "H", "B") == "101|B|b1|\n");
            CHECK(net["B"].db.dump("SELECT value FROM _sqlpipe_kept") == (without == Without::Nothing ? "only here|\n" : ""));
        }
    }
}

// ── A history, not only a name ──────────────────────────────────────

TEST_CASE("history: a rebuilt, restored or copied database is noticed before anything is deleted") {
    for (std::string how : {"rebuilt", "rebuilt and written past", "restored", "restored and written past", "copied"}) {
        for (auto without : {Without::Nothing, Without::Epoch}) {
            CAPTURE(how);
            CAPTURE(static_cast<int>(without));
            Net net;
            two_pads(net);
            auto& H = net["H"];
            for (std::string p : {"A", "B"}) net.connect("H", p);
            net.run();
            net["B"].db.exec("INSERT INTO note VALUES (101, 'B', 'b1')");
            net["B"].flush();
            net.run();
            auto file = [&](const std::string& n) { return net.path("B") + n; };
            auto backup = [&] { net.cut("H", "B"); net["B"].stop();
                std::filesystem::copy_file(net.path("B"), file(".bak"), std::filesystem::copy_options::overwrite_existing);
                net["B"].db.open(); net["B"].start(); net.connect("H", "B"); net.run(); };
            backup();
            net["B"].db.exec("INSERT INTO note VALUES (102, 'B', 'b2'), (103, 'B', 'b3')");
            net["B"].flush();
            net.run();
            REQUIRE(notes(net, "H", "B") == "101|B|b1|\n102|B|b2|\n103|B|b3|\n");

            // Another file takes B's place, under B's name.
            net.cut("H", "B");
            net["B"].stop();
            net.pipes.clear();
            if (how == "copied") std::filesystem::copy_file(net.path("B"), file(".orig"));
            std::filesystem::remove(net.path("B"));
            const bool rebuilt = how.starts_with("rebuilt");
            if (!rebuilt) std::filesystem::copy_file(file(".bak"), net.path("B"));
            net["B"].without = without;
            net["B"].db.open();
            net["B"].start();
            if (rebuilt) {
                net["B"].db.exec(talk() + "INSERT INTO _sqlpipe_member VALUES ('note', 'talk'), ('mark', 'talk')");
                net["B"].masters();
            }
            for (int n = 0; n < (how.ends_with("past") || how == "copied" ? 12 : 1); ++n) {
                net["B"].db.exec("INSERT INTO note VALUES (" + std::to_string(200 + n) + ", 'B', 'after')");
                net["B"].flush();
            }
            net.connect("H", "B");
            net.run();
            const bool lost = notes(net, "H", "B").find("103|B|b3") == std::string::npos;
            const bool stopped = !H.live("B", "talk");
            if (without == Without::Epoch) {
                // v0.42.0's sequence alone: stopped with no word of why,
                // or Live with rows B does not have.
                CHECK((stopped || lost || notes(net, "H", "B") != notes(net, "B", "B")));
                const std::string outcome = stopped ? "stopped, no reason" : lost ? "rows deleted" : "Live and wrong";
                MESSAGE(how << ", by sequence alone: " << outcome);
                continue;
            }
            CHECK(!lost);
            CHECK(stopped);
            CHECK(H.held("B", "talk") == std::string("B: ") + kUnknownHistory);
            CHECK(H.live("A", "talk"));
            CHECK(net["B"].live("H", "news"));
            // B is told, by a row it can show.
            CHECK(net["B"].db.one("SELECT state FROM sqlpipe_sys_answer WHERE origin = 'H' AND schema = 'talk'") == "held");
            // It stays held through a restart of either, until someone decides.
            net.restart("H");
            net.run();
            CHECK(!H.live("B", "talk"));
            CHECK(notes(net, "H", "B").find("103|B|b3") != std::string::npos);
            if (how == "copied") {
                // The other copy still has what the hub holds.
                net.cut("H", "B");
                net["B"].stop();
                net.pipes.clear();
                std::filesystem::copy_file(file(".orig"), net.path("B"), std::filesystem::copy_options::overwrite_existing);
                net["B"].db.open(); net["B"].start();
                net.connect("H", "B");
                net.run();
                CHECK(H.live("B", "talk"));
                continue;
            }
            H.accept("B", "talk");
            net.run();
            CHECK(H.live("B", "talk"));
            CHECK(notes(net, "H", "B") == notes(net, "B", "B"));
        }
    }
}

TEST_CASE("history: a hub restored from an old copy is told so, takes the pads' rows again, and keeps its bindings") {
    Net net;
    two_pads(net);
    for (std::string p : {"A", "B"}) net.connect("H", p);
    net.run();
    net["B"].db.exec("INSERT INTO note VALUES (101, 'B', 'b1')");
    net["B"].flush();
    net.run();
    for (std::string p : {"A", "B"}) net.cut("H", p);
    net["H"].stop();
    std::filesystem::copy_file(net.path("H"), net.path("H") + ".bak");
    net["H"].db.open(); net["H"].start();
    for (std::string p : {"A", "B"}) net.connect("H", p);
    net["H"].db.exec("INSERT INTO news VALUES (2, 'second')");
    net["H"].flush();
    net["B"].db.exec("INSERT INTO note VALUES (102, 'B', 'b2')");
    net["B"].flush();
    net.run();
    for (std::string p : {"A", "B"}) net.cut("H", p);
    net["H"].stop();
    net.pipes.clear();
    std::filesystem::copy_file(net.path("H") + ".bak", net.path("H"), std::filesystem::copy_options::overwrite_existing);
    net["H"].db.open(); net["H"].start();
    for (std::string p : {"A", "B"}) net.connect("H", p);
    net.run();
    // As a receiver it is only behind.
    CHECK(net["H"].live("B", "talk"));
    CHECK(notes(net, "H", "B") == "101|B|b1|\n102|B|b2|\n");
    // As a sender it has gone back, and the pads may hold the only copy.
    CHECK(!net["A"].live("H", "news"));
    CHECK(net["A"].db.dump("SELECT * FROM news") == "1|first|\n2|second|\n");
}

TEST_CASE("fallback: a pad returns on protocol 9 with unsent rows, then moves to 10 with the same database") {
    Net net;
    two_pads(net);
    auto& H = net["H"];
    // B is a v0.42.0 install: its own table, its own sequence key, a plain Master.
    const auto file = net.path("B");
    net.nodes.erase("B");
    std::filesystem::remove(file);
    auto nine = [&](File& b, const std::function<void(Replica&)>& then = [](Replica&) {}) {
        MasterConfig m;
        m.table_filter = std::set<std::string>{"note", "mark"}; m.seq_key = "talk"; m.origin = Origin::fixed("B");
        Master up(b.db, m);
        ReplicaConfig r;  // The hub's receiving side for a protocol-9 pad: it never adopts.
        r.table_filter = m.table_filter; r.seq_key = "talk<B"; r.origin = Origin::fixed("B");
        for (auto& i : H.in) if (i.peer == "B") i.replica.reset();
        Replica down(H.db.db, r);
        auto send = down.converge();
        while (!send.empty()) {
            std::vector<OutMessage> next;
            for (auto& u : send) for (auto& d : up.handle_message(deserialize(serialize(u.msg))))
                for (auto& n : down.handle_message(deserialize(serialize(d.msg))).messages) next.push_back(n);
            send = std::move(next);
        }
        then(down);
        return down.state();
    };
    {
        File b(file);
        b.exec(talk() + "INSERT INTO note VALUES (101, 'B', 'b1'), (102, 'B', 'b2'), (103, 'B', 'b3')");
        CHECK(nine(b) == Replica::State::Live);
        CHECK(notes(net, "H", "B") == "101|B|b1|\n102|B|b2|\n103|B|b3|\n");
        b.exec("DELETE FROM note WHERE id = 102; UPDATE note SET v = 'edited' WHERE id = 101;"
               "INSERT INTO note VALUES (104, 'B', 'unsent')");
        // Weeks later, the hub has moved on. Protocol 9 stops, on both sides as they were.
        REQUIRE(H.define("talk", talk(", mood TEXT DEFAULT 'calm'")) == "");
        CHECK(nine(b) == Replica::State::Error);
        CHECK(notes(net, "H", "B") == "101|B|b1|calm|\n102|B|b2|calm|\n103|B|b3|calm|\n");
        CHECK(b.dump("SELECT * FROM note") == "101|B|edited|\n103|B|b3|\n104|B|unsent|\n");
        b.exec("INSERT INTO note VALUES (105, 'B', 'later')");
    }
    // The pad's application is updated. The same file, sequence and origin.
    net.nodes["B"] = std::make_unique<Node>("B", file,
        std::map<std::string, Node::Config>{{"talk", {"H", true, "B", {}, SchemaPolicy::Adopt}},
                                            {"news", {"H", false, "", {"H"}, SchemaPolicy::Adopt}}},
        std::set<std::string>{"H"});
    net.connect("H", "B");
    for (int n = 0; n < 5; ++n) net.step();
    net.restart("B");
    for (int n = 0; n < 5; ++n) net.step();
    net.restart("H");
    net.run();
    CHECK(H.live("B", "talk"));
    CHECK(notes(net, "H", "B") == "101|B|edited|calm|\n103|B|b3|calm|\n104|B|unsent|calm|\n105|B|later|calm|\n");
    CHECK(notes(net, "H", "B") == notes(net, "B", "B"));
}

// ── At random ───────────────────────────────────────────────────────

namespace {

struct Tally { int definitions = 0, reverts = 0, repeats = 0, lost = 0, restarts = 0, stale = 0, migrations = 0, live = 0;
    int checks[3]{};  ///< Runs that needed no periodic check, one, two.
};

std::string random_run(unsigned seed, Without without, Tally* tally) {
    std::mt19937 rng(seed);
    auto pick = [&](int n) { return static_cast<int>(rng() % static_cast<unsigned>(n)); };
    Tally none;
    Tally& t = tally ? *tally : none;
    Net net;
    two_pads(net);
    for (auto& [n, node] : net.nodes) node->without = without;
    const std::vector<std::string> pads{"A", "B"};
    // What each sender has held at each of its sequence numbers. A Live
    // receiver holds one of the things held at the number it claims.
    auto picture = [&](const std::string& at, const std::string& from) {
        std::string s;
        for (auto& c : net[at].db.columns("note")) s += c + ",";
        return s + "\n" + notes(net, at, from);
    };
    std::map<std::string, std::map<Seq, std::set<std::string>>> history;
    std::map<std::string, std::map<int, std::string>> ledger;  // What each pad has written and not deleted.
    std::string broken;
    net.look = [&] {
        for (auto& p : pads) {
            if (auto it = net[p].out.find("talk"); it != net[p].out.end())
                history[p][it->second.master->current_seq()].insert(picture(p, p));
            if (!broken.empty()) return;
            if (net[p].db.has("note"))
                if (std::string mine, kept = net[p].db.dump("SELECT id, v FROM note ORDER BY id"); true) {
                    for (auto& [id, v] : ledger[p]) mine += std::to_string(id) + "|" + v + "|\n";
                    if (mine != kept) broken = p + " wrote\n" + mine + "and has\n" + kept;
                }
            for (auto& i : net["H"].in) {
                if (i.peer != p || !Node::live(i) || i.version != net["H"].version("talk")) continue;
                t.live += !notes(net, "H", p).empty();
                if (!history[p][i.replica->current_seq()].contains(picture("H", p)))
                    broken = "H is Live at " + std::to_string(i.replica->current_seq()) + " of " + p +
                             " with what it never had:\n" + picture("H", p);
            }
        }
    };
    std::vector<std::pair<std::string, std::string>> made{{"", ""}};  // Columns, indexes.
    int fresh = 0;
    auto define = [&] {
        ++t.definitions;
        auto [cols, idx] = made.back();
        std::string need = "{}";
        switch (pick(6)) {
        case 0: case 1: cols += ", c" + std::to_string(fresh) + " INTEGER DEFAULT " + std::to_string(pick(4)); ++fresh; break;
        case 2: if (auto at = cols.rfind(','); at != std::string::npos) cols = cols.substr(0, at); break;
        case 3: idx += "CREATE INDEX i" + std::to_string(fresh++) + " ON note (v);"; break;
        case 4: need = pick(2) ? "{\"sealed\":1}" : "{\"sealed\":2}"; break;
        case 5: ++t.reverts; std::tie(cols, idx) = made[static_cast<std::size_t>(pick(static_cast<int>(made.size())))]; break;
        }
        made.emplace_back(cols, idx);
        if (auto why = net["H"].define("talk", talk(cols, idx), need); !why.empty()) broken = "define: " + why;
    };
    auto write = [&](const std::string& p) {
        if (!net[p].db.has("note")) return;
        const int id = (p == "A" ? 0 : 100) + 1 + pick(8);
        auto cols = net[p].db.columns("note");
        if (pick(4) == 0) { net[p].db.exec("DELETE FROM note WHERE id = " + std::to_string(id)); ledger[p].erase(id); return; }
        const auto v = "v" + std::to_string(fresh++);
        std::string names, values;
        for (std::size_t c = 3; c < cols.size(); ++c) { names += "," + cols[c]; values += "," + std::to_string(pick(9)); }
        net[p].db.exec("INSERT OR REPLACE INTO note (id, sqlpipe_origin, v" + names + ") VALUES (" + std::to_string(id) + "," +
                       lit(p) + "," + lit(v) + values + ")");
        ledger[p][id] = v;
    };
    for (auto& p : pads) net.connect("H", p);
    net.run();  // Both pads begin with rows the hub has.
    for (int k = 0; k < 10; ++k) write(pads[static_cast<std::size_t>(k % 2)]);
    for (auto& p : pads) net[p].flush();
    net.run();
    for (int n = 0; n < 160 && broken.empty(); ++n) {
        const auto& p = pads[static_cast<std::size_t>(pick(2))];
        for (int k = pick(6); k > 0; --k) net.step(static_cast<std::size_t>(pick(1000)));
        const auto busy = net.busy();
        auto* q = busy.empty() ? nullptr : busy[static_cast<std::size_t>(pick(static_cast<int>(busy.size())))];
        switch (pick(20)) {
        case 0: case 1: case 2: write(p); break;
        case 3: net[p].flush(); break;
        case 4: define(); break;
        case 5: if (net.up("H", p)) net.cut("H", p); break;
        case 6: if (!net.up("H", p)) {
                    for (auto& [k, pipe] : net.pipes) if (std::get<0>(k) == p || std::get<1>(k) == p) t.stale += static_cast<int>(pipe.size());
                    net.connect("H", p);
                } break;
        case 7: ++t.restarts; net.restart(pick(2) ? p : "H"); break;
        case 8: if (q && pick(2)) { q->pop_front(); ++t.lost; } break;
        case 9: if (q) { q->push_back(q->front()); ++t.repeats; } break;            // Again, later.
        case 10: if (q && q->size() > 1) std::swap(q->front(), q->back()); break;
        default: net.step(static_cast<std::size_t>(pick(1000)));
        }
        net.collect();
    }
    // Everyone is on again and no more is lost. What was on its way still
    // is, repeats included, and each side makes its periodic check.
    for (auto& p : pads) if (!net.up("H", p)) net.connect("H", p);
    auto wrong = [&]() -> std::string {
        for (auto& p : pads) {
            if (!net["H"].live(p, "talk")) return "H not Live with " + p + ": " + net["H"].held(p, "talk");
            if (net["H"].shape("talk") != net[p].shape("talk")) return p + " has another shape";
            if (notes(net, "H", p) != notes(net, p, p)) return p + " has\n" + notes(net, p, p) + "H has\n" + notes(net, "H", p);
        }
        return {};
    };
    for (auto& p : pads) net[p].flush();
    int n = 0, ticks = 0;
    while (net.step(static_cast<std::size_t>(pick(1000)))) if (++n > 5000) return "never settles";
    for (; ticks < 2 && broken.empty() && !wrong().empty(); ++ticks) {
        net.tick();
        while (net.step(static_cast<std::size_t>(pick(1000)))) if (++n > 5000) return "never settles";
    }
    ++t.checks[ticks];
    for (auto& [m, node] : net.nodes) t.migrations += node->migrations;
    return broken.empty() ? wrong() : broken;
}

}  // namespace

TEST_CASE("two pads: random definitions, reverts, absences, restarts, losses and repeats converge with no clean reconnect") {
    const char* more = std::getenv("SCHEMA_SEEDS");
    const unsigned seeds = more ? static_cast<unsigned>(std::atoi(more)) : 6;
    const char* from = std::getenv("SCHEMA_FROM");
    const unsigned first = from ? static_cast<unsigned>(std::atoi(from)) : 1;
    Tally t;
    for (unsigned seed = first; seed < first + seeds; ++seed) {
        std::string wrong;
        try { wrong = random_run(seed, Without::Nothing, &t); }
        catch (const std::exception& e) { wrong = std::string("threw: ") + e.what(); }
        REQUIRE_MESSAGE(wrong == "", "seed " << seed << ": " << wrong);
    }
    MESSAGE(seeds << " runs: " << t.definitions << " definitions, " << t.reverts << " reverts, " << t.migrations
            << " migrations, " << t.repeats << " repeats, " << t.lost << " lost, " << t.restarts << " restarts, "
            << t.stale << " packets kept past a reconnect; with rows, held to the sender's history " << t.live << " times; periodic checks needed: none in "
            << t.checks[0] << ", one in " << t.checks[1] << ", two in " << t.checks[2]);
    CHECK(t.live > 0);
}

TEST_CASE("two pads: the random runs find a rule left out, by what it breaks") {
    int refused = 0;
    for (unsigned seed = 1; seed <= 4; ++seed) {
        const auto wrong = random_run(seed, Without::Proof, nullptr);
        CAPTURE(wrong);
        CHECK((wrong.empty() || wrong.find("not as any channel brought") != std::string::npos));
        refused += !wrong.empty();
    }
    MESSAGE("without carrying proofs: " << refused << " of 4 end refused");
    CHECK(refused > 0);
}

// ── What v0.42.0 makes of the offer ─────────────────────────────────

TEST_CASE("fallback: the protocol-10 offer, byte for byte, to each kind of v0.42.0 end") {
    // A Hello as v0.42.0 reads it: version 10, the name where the
    // fingerprint was, no tables, sequence -1.
    HelloMsg offer{10, {'p', 'a', 'd'}, {}, -1};
    const std::vector<std::uint8_t> golden{
        0x18, 0, 0, 0,                                            // length 24
        0x01,                                                     // Hello
        10, 0, 0, 0,                                              // version
        3, 0, 0, 0, 'p', 'a', 'd',                                // name
        0, 0, 0, 0,                                               // no tables
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};          // no sequence
    CHECK(serialize(offer) == golden);
    const auto msg = deserialize(golden);
    File m(":memory:"), r(":memory:");
    for (auto* db : {&m, &r}) db->exec("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT); CREATE TABLE u (id INTEGER PRIMARY KEY)");
    auto refusal = [](const Message& a) {
        auto* e = std::get_if<ErrorMsg>(&a);
        return e ? e->detail : "";
    };
    // A Master refuses, and is not disturbed: 9 goes on the same link.
    Master master(m.db, {});
    auto a = master.handle_message(msg);
    REQUIRE(a.size() == 1);
    CHECK(refusal(a[0].msg) == "unsupported protocol version: 10 (this side speaks 7 and 9)");
    Replica replica(r.db, {});
    CHECK(std::holds_alternative<NeedBucketsMsg>(master.handle_message(replica.converge()[0].msg)[0].msg));
    // So the receiver offers, as it speaks first today. The other way about
    // a Replica that has begun would stop.
    auto b = replica.handle_message(msg);
    REQUIRE(b.messages.size() == 1);
    CHECK(refusal(b.messages[0].msg) != "");
    CHECK(replica.state() == Replica::State::Error);
    // A Peer refuses it for want of tables, asks the application nothing, and stops.
    File p(":memory:");
    p.exec("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT); CREATE TABLE u (id INTEGER PRIMARY KEY)");
    PeerConfig pc;
    int asked = 0;
    pc.approve_ownership = [&](const std::set<std::string>&) { ++asked; return true; };
    Peer server(p.db, pc);
    auto c = server.handle_message(deserialize_peer(serialize(PeerMessage{SenderRole::AsReplica, offer})));
    REQUIRE(c.messages.size() == 1);
    CHECK(refusal(c.messages[0].msg.payload) == "peer hello must include owned_tables");
    CHECK(asked == 0);
    // Its phase is Error and it stays there, so a Peer that is refused opens
    // the link again, which gives it a fresh server, and speaks 9 from the
    // first byte. That is an ordinary session.
    server.reset();
    File q(":memory:");
    q.exec("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT); CREATE TABLE u (id INTEGER PRIMARY KEY); INSERT INTO t VALUES (1, 'x')");
    PeerConfig qc;
    qc.owned_tables = {"t"};
    Peer client(q.db, qc);
    auto up = client.start();
    for (int n = 0; n < 20 && !up.empty(); ++n) {
        std::vector<PeerOutMessage> down;
        for (auto& x : up) for (auto& y : server.handle_message(deserialize_peer(serialize(x.msg))).messages) down.push_back(y);
        up.clear();
        for (auto& x : down) for (auto& y : client.handle_message(deserialize_peer(serialize(x.msg))).messages) up.push_back(y);
    }
    CHECK(p.dump("SELECT * FROM t") == "1|x|\n");
    // The name could be anything up to what the field takes.
    CHECK_NOTHROW(deserialize(serialize(HelloMsg{10, SchemaVersion(255, 0xee), {}, -1})));
}

// ── Smaller points of the review ────────────────────────────────────

TEST_CASE("review: v0.42.0 stops at a NeedBuckets that arrives twice in an open round") {
    File m(":memory:"), r(":memory:");
    for (auto* db : {&m, &r}) db->exec("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)");
    m.exec("INSERT INTO t VALUES (1, 'x')");
    Master master(m.db, {});
    Replica replica(r.db, {});
    auto need = master.handle_message(replica.converge()[0].msg)[0].msg;
    CHECK(replica.handle_message(need).messages.size() == 1);
    replica.handle_message(need);
    CHECK(replica.state() == Replica::State::Error);  // To be ignored: T155.4.
}

TEST_CASE("review: a value for the rows there already comes from the row, and then every side makes the same one") {
    // A pad wrote under site X, the hub has the row, and the pad now says Y.
    auto fill = [](const std::string& expression, const std::string& site) {
        File db(":memory:");
        db.exec("CREATE TABLE param (value TEXT); INSERT INTO param VALUES (" + lit(site) + ");"
                "CREATE TABLE log (id INTEGER PRIMARY KEY, sqlpipe_origin TEXT NOT NULL, v TEXT);"
                "INSERT INTO log VALUES (1, 'pad', 'a');"
                "CREATE TABLE n (id INTEGER PRIMARY KEY, sqlpipe_origin TEXT NOT NULL, v TEXT, site TEXT NOT NULL);"
                "INSERT INTO n SELECT id, sqlpipe_origin, v, " + expression + " FROM log");
        return db.dump("SELECT * FROM n");
    };
    CHECK(fill("(SELECT value FROM param)", "X") != fill("(SELECT value FROM param)", "Y"));
    CHECK(fill("'site of ' || sqlpipe_origin", "X") == fill("'site of ' || sqlpipe_origin", "Y"));
    // SQLite itself says whether an expression is of the row alone: it must
    // do as a generated column.
    auto allowed = [](const std::string& expression) {
        File db(":memory:");
        db.exec("CREATE TABLE param (value TEXT)");
        try { db.exec("CREATE TABLE s (id INTEGER PRIMARY KEY, sqlpipe_origin TEXT, v TEXT, x AS (" + expression + "))"); }
        catch (const std::exception&) { return false; }
        // A function is looked at when the column is read.
        try { db.rows("SELECT x FROM s"); } catch (const std::exception&) { return false; }
        return true;
    };
    CHECK(allowed("'site of ' || sqlpipe_origin"));
    CHECK(allowed("'unknown'"));
    CHECK(!allowed("(SELECT value FROM param)"));
    CHECK(!allowed("sqlpipe_param('site')"));
    CHECK(!allowed("random()"));
}

TEST_CASE("review: every column is written in the check for what a trigger reaches") {
    auto reach = [](const std::string& trigger, bool each_column) {
        File db(":memory:");
        db.exec("CREATE TABLE a (id INTEGER PRIMARY KEY, name TEXT); CREATE TABLE b (id INTEGER PRIMARY KEY, v TEXT);" + trigger);
        std::set<std::string> out;
        sqlite3_set_authorizer(db.db, [](void* ctx, int, const char* a, const char*, const char*, const char* inside) -> int {
            if (inside && a) static_cast<std::set<std::string>*>(ctx)->insert(a);
            return SQLITE_OK;
        }, &out);
        std::vector<std::string> writes{"INSERT INTO a DEFAULT VALUES", "DELETE FROM a", "UPDATE a SET id = id"};
        if (each_column) writes.push_back("UPDATE a SET name = name");
        for (auto& w : writes) { sqlite3_stmt* s = nullptr; sqlite3_prepare_v2(db.db, w.c_str(), -1, &s, nullptr); sqlite3_finalize(s); }
        sqlite3_set_authorizer(db.db, nullptr, nullptr);
        return out.contains("b");
    };
    const std::string t = "CREATE TRIGGER x AFTER UPDATE OF name ON a BEGIN INSERT INTO b (v) VALUES (new.name); END";
    CHECK(!reach(t, false));
    CHECK(reach(t, true));
}

TEST_CASE("review: a replica of some tables of a schema names them in its scope, and is compared on those (T136)") {
    File m(":memory:"), r(":memory:");
    m.exec("CREATE TABLE a (id INTEGER PRIMARY KEY, v TEXT); CREATE TABLE b (id INTEGER PRIMARY KEY); INSERT INTO a VALUES (1, 'x'); INSERT INTO b VALUES (1)");
    r.exec("CREATE TABLE a (id INTEGER PRIMARY KEY, v TEXT)");
    Master master(m.db, {});
    MasterView view(master);
    ReplicaConfig c;
    c.table_filter = std::set<std::string>{"a"};
    Replica replica(r.db, c);
    // The change: the version covers the tables the round's scope names.
    auto version_of = [&](const Scope& s) {
        std::string ddl;
        for (auto& t : s.tables) ddl += m.one("SELECT sql FROM sqlite_master WHERE name = " + lit(t.table)) + ";";
        return layout(ddl);
    };
    auto round = [&] {
        replica.set_scope(Scope{}.whole("a"));
        auto up = replica.converge();
        for (int n = 0; n < 10 && !up.empty(); ++n) {
            std::vector<OutMessage> next;
            for (auto& u : up) {
                if (auto* b = std::get_if<BucketHashesMsg>(&u.msg)) {
                    REQUIRE(b->scope);
                    CHECK(version_of(*b->scope) == layout(r.one("SELECT sql FROM sqlite_master WHERE name = 'a'") + ";"));
                    b->schema_version = master.schema_version();
                }
                for (auto& d : view.handle_message(deserialize(serialize(u.msg))))
                    for (auto& x : replica.handle_message(deserialize(serialize(d.msg))).messages) next.push_back(x);
            }
            up = std::move(next);
        }
    };
    round();
    CHECK(replica.state() == Replica::State::Live);
    CHECK(r.dump("SELECT * FROM a") == "1|x|\n");
    // Another table changes shape: nothing to a replica that does not take it.
    m.exec("ALTER TABLE b ADD COLUMN w TEXT; INSERT INTO a VALUES (2, 'y')");
    round();
    CHECK(replica.state() == Replica::State::Live);
    CHECK(r.dump("SELECT * FROM a") == "1|x|\n2|y|\n");
}
