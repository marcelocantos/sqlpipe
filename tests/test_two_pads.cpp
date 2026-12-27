// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0
//
// Prototype for docs/schema-as-rows.md: a hub that defines a schema whose
// rows come from pads.
//
// The channels are the library's own Masters and Replicas (v0.42.0,
// unchanged). `Node` is what a build would add. Everything one side tells
// the other is in the bytes of a frame (`wrap`). Databases are files, closed
// and opened again on a restart, and put back from a backup. Packets may be
// lost, repeated, and held back past a reconnect or a restore. No test
// clears a queue to pass, and nothing ends with a clean reconnect:
// `Net::tick` is the periodic check an application makes.
//
// The tables are those of the design but for one underscore: v0.42.0 hides
// every `_sqlpipe_` table from its channels, so the ones that travel are
// `sqlpipe_sys_*` here.
#include <doctest.h>
#include <sqlpipe.h>

#include <algorithm>
#include <bit>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <deque>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <numeric>
#include <optional>
#include <random>
#include <set>
#include <sqlite3.h>
#include <string>
#include <utility>
#include <vector>

using namespace sqlpipe;

namespace sqlpipe::detail {
bool auto_migrate_schema(sqlite3* db, const std::string& remote_schema_sql,
                         const std::set<std::string>* filter,
                         const LogCallback& on_log, bool tables_only = false,
                         const std::set<std::string>& shared = {},
                         const std::set<std::string>* stated_views = nullptr,
                         bool definer = false);
std::uint64_t hash_values(const std::vector<Value>& values);
}

namespace {

using Row = std::vector<std::string>;
using Rows = std::vector<Row>;
using Bytes = std::vector<std::uint8_t>;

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
    void backup(const std::string& to) const {
        sqlite3* d = nullptr;
        REQUIRE(sqlite3_open(to.c_str(), &d) == SQLITE_OK);
        sqlite3_exec(d, "PRAGMA synchronous = OFF; PRAGMA journal_mode = MEMORY", nullptr, nullptr, nullptr);
        auto* b = sqlite3_backup_init(d, "main", db, "main");
        REQUIRE(b);
        REQUIRE(sqlite3_backup_step(b, -1) == SQLITE_DONE);
        sqlite3_backup_finish(b);
        sqlite3_close(d);
    }
};

// ── The digest of a definition ──────────────────────────────────────

std::string sha256(const std::string& in) {
    // The constants are the first 32 bits of the fractional parts of the
    // square and cube roots of the primes.
    std::uint32_t k[64], h[8];
    for (int n = 0, p = 2; n < 64; ++p) {
        bool prime = true;
        for (int d = 2; d * d <= p; ++d) prime = prime && p % d;
        if (!prime) continue;
        auto frac = [](long double x) { return static_cast<std::uint32_t>((x - std::floor(x)) * 4294967296.0L); };
        // A long double may be no more than a double, which is enough here.
        if (n < 8) h[n] = frac(std::sqrt(static_cast<long double>(p)));
        k[n++] = frac(std::cbrt(static_cast<long double>(p)));
    }
    std::string m = in + '\x80';
    while (m.size() % 64 != 56) m += '\0';
    for (int s = 56; s >= 0; s -= 8) m += static_cast<char>(static_cast<std::uint64_t>(in.size()) * 8 >> s);
    for (std::size_t at = 0; at < m.size(); at += 64) {
        std::uint32_t w[64], v[8];
        for (std::size_t i = 0; i < 16; ++i) {
            w[i] = 0;
            for (std::size_t j = 0; j < 4; ++j) w[i] = w[i] << 8 | static_cast<std::uint8_t>(m[at + 4 * i + j]);
        }
        for (int i = 16; i < 64; ++i)
            w[i] = w[i - 16] + (std::rotr(w[i - 15], 7) ^ std::rotr(w[i - 15], 18) ^ w[i - 15] >> 3) + w[i - 7] +
                   (std::rotr(w[i - 2], 17) ^ std::rotr(w[i - 2], 19) ^ w[i - 2] >> 10);
        std::copy(h, h + 8, v);
        for (int i = 0; i < 64; ++i) {
            const auto t1 = v[7] + (std::rotr(v[4], 6) ^ std::rotr(v[4], 11) ^ std::rotr(v[4], 25)) +
                            ((v[4] & v[5]) ^ (~v[4] & v[6])) + k[i] + w[i];
            const auto t2 = (std::rotr(v[0], 2) ^ std::rotr(v[0], 13) ^ std::rotr(v[0], 22)) +
                            ((v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]));
            std::copy_backward(v, v + 7, v + 8);
            v[4] += t1;
            v[0] = t1 + t2;
        }
        for (int i = 0; i < 8; ++i) h[i] += v[i];
    }
    std::string out;
    char hex[9];
    for (auto x : h) { std::snprintf(hex, sizeof hex, "%08x", x); out += hex; }
    return out;
}
/// The definer's own words, each with its length in front: the tag,
/// `requires`, then type, name, table and SQL of each object by type and
/// name. Nobody recomputes it from tables of their own.
std::string digest(const Rows& objects, const std::string& requires_) {
    std::string all;
    auto put = [&](const std::string& s) {
        for (int n = 0; n < 32; n += 8) all += static_cast<char>(s.size() >> n);
        all += s;
    };
    put("sqlpipe definition 1");
    put(requires_);
    for (auto& o : objects) for (auto& v : o) put(v);
    return sha256(all);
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
    part TEXT NOT NULL, state TEXT NOT NULL, reason TEXT NOT NULL);
-- "Of me, `name` is `value`."
CREATE TABLE IF NOT EXISTS sqlpipe_sys_param (
    id INTEGER PRIMARY KEY, origin TEXT NOT NULL, name TEXT NOT NULL, value TEXT NOT NULL);
-- Local. schema '' is a table that left its schema: kept, unsynced.
CREATE TABLE IF NOT EXISTS _sqlpipe_member (tbl TEXT PRIMARY KEY, schema TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS _sqlpipe_kept (tbl TEXT, key INTEGER, col TEXT, value, definition TEXT);
CREATE TABLE IF NOT EXISTS _sqlpipe_peer (name TEXT PRIMARY KEY, protocol INTEGER NOT NULL, retry INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS _sqlpipe_meta (key TEXT PRIMARY KEY, value);
)";
std::map<std::string, std::string> origin_columns() {
    std::map<std::string, std::string> out;
    for (auto& t : kSys) out[t] = "origin";
    return out;
}

// ── The wire ────────────────────────────────────────────────────────

/// `[length][role][schema][epoch][tag and payload]`. The empty schema is
/// the system channel. The epoch is of the run of the sender's Master that
/// gave whatever sequence number the message has: a Master names its own,
/// and a Replica the one its place is in.
struct Frame {
    bool to_master = false;
    std::string schema;
    std::uint64_t epoch = 0;
    Message msg;
};
void put_u32(Bytes& b, std::size_t v) { for (int n = 0; n < 32; n += 8) b.push_back(static_cast<std::uint8_t>(v >> n)); }
std::uint32_t get_u32(const Bytes& b, std::size_t at) {
    std::uint32_t v = 0;
    for (std::size_t n = 0; n < 4; ++n) v |= static_cast<std::uint32_t>(b.at(at + n)) << 8 * n;
    return v;
}
Bytes wrap(const Frame& f) {
    const auto inner = serialize(f.msg);
    Bytes out;
    put_u32(out, 1 + 4 + f.schema.size() + 8 + inner.size() - 4);
    out.push_back(static_cast<std::uint8_t>(f.to_master ? SenderRole::AsReplica : SenderRole::AsMaster));
    put_u32(out, f.schema.size());
    out.insert(out.end(), f.schema.begin(), f.schema.end());
    for (int n = 0; n < 64; n += 8) out.push_back(static_cast<std::uint8_t>(f.epoch >> n));
    out.insert(out.end(), inner.begin() + 4, inner.end());
    return out;
}
Frame unwrap(const Bytes& b) {
    Frame f;
    REQUIRE(get_u32(b, 0) + 4 == b.size());
    f.to_master = b.at(4) == static_cast<std::uint8_t>(SenderRole::AsReplica);
    const auto n = get_u32(b, 5);
    f.schema.assign(b.begin() + 9, b.begin() + 9 + n);
    for (std::size_t k = 0; k < 8; ++k) f.epoch |= static_cast<std::uint64_t>(b.at(9 + n + k)) << 8 * k;
    Bytes inner;
    put_u32(inner, b.size() - 17 - n);
    inner.insert(inner.end(), b.begin() + 17 + n, b.end());
    f.msg = deserialize(inner);
    return f;
}
/// What the network sees: who it is between, and bytes.
struct Packet { std::string from, to; Bytes bytes; };

std::uint64_t draw_epoch() {
    static std::mt19937_64 rng{std::random_device{}()};
    return rng() | 1;  // 0 is no place.
}

/// Rules left out one at a time, to see that a test notices.
enum class Without { Nothing, Fence, SysFence, Epoch, Dirty, Ddl, Definition, AskAgain, DigestCheck, Mirror, Kept };

struct Node {
    std::string name;
    File db;
    Without without = Without::Nothing;
    std::size_t chunk = 0;
    /// Which required facts, at which values, this release understands.
    std::set<std::string> understands{"{}", "{\"sealed\":1}", "{\"sealed\":2}"};
    std::vector<Packet> outbox;
    std::set<std::string> online;
    int rounds = 0, migrations = 0, attempts = 0, partials = 0, fenced = 0;

    /// The epoch is this object's: a new Master, another epoch.
    struct Out {
        std::unique_ptr<Master> master;
        std::uint64_t epoch = 0;
        std::string version;
        std::set<std::string> tables;
        std::map<std::string, MasterView> views;  ///< Peers that take a part of it.
        bool tell = false;                        ///< Rows changed with no changeset.
    };
    struct In {
        std::string peer, schema;
        std::unique_ptr<Replica> replica;
        std::string version;  ///< This side's, when the round began; '' = not running.
        std::uint64_t epoch = 0;  ///< Of the rows here, while Live.
        RoundId round = 0;
        bool waiting = false;
        std::string held;
        std::vector<std::pair<std::uint64_t, ChangesetMsg>> early;
        std::string key() const { return (schema.empty() ? "sys" : schema) + "<" + peer; }
    };
    struct Config {
        std::string follows;  ///< '' = defined here.
        bool sends = false;
        std::string part;     ///< '' = every row; else the row origin sent.
        std::set<std::string> from;
        SchemaPolicy policy = SchemaPolicy::Adopt;
        std::set<std::string> only;  ///< Not empty = these tables of it.
    };
    std::map<std::string, Config> config;
    std::set<std::string> peers;

    std::map<std::string, Out> out;  ///< '' is the system channel.
    std::vector<In> in;
    std::map<std::string, std::string> tried;    ///< Definitions that could not be taken up.
    std::map<std::string, std::string> settled;  ///< Definitions known to be what is here.

    Node(std::string n, const std::string& path, std::map<std::string, Config> c, std::set<std::string> p)
        : name(std::move(n)), db(path), config(std::move(c)), peers(std::move(p)) { start(); }

    // ── DDL that sqlpipe did not do ─────────────────────────────────
    /// SQLite counts every change to the schema of a file. A count that
    /// moved while sqlpipe was not looking means tables may have been made
    /// again, with their rows gone and the SQL as it was.
    struct Entry {
        Node& n;
        explicit Entry(Node& node) : n(node) { if (n.inside++ == 0) n.look_for_ddl(); }
        ~Entry() {
            if (--n.inside || !n.db.db) return;
            const auto now = n.db.one("PRAGMA schema_version");
            if (now == n.cookie) return;
            n.cookie = now;
            n.db.exec("INSERT OR REPLACE INTO _sqlpipe_meta VALUES ('ddl', " + lit(now) + ")");
        }
    };
    int inside = 0;
    std::string cookie;
    void look_for_ddl() {
        if (db.one("PRAGMA schema_version") == cookie) return;
        if (without == Without::Ddl) {
            // What the library asks for: a word to it after DDL of its
            // application's own, since the sender may have nothing to say.
            for (auto& i : in) if (live(i)) round(i);
            return;
        }
        settled.clear();
        for (auto& [s, c] : config) {
            db.exec("BEGIN");
            moved(s);
            db.exec("COMMIT");
            if (out.erase(s)) tell.insert(s);
            for (auto& i : in) if (i.schema == s) { i.replica.reset(); i.version.clear(); }
        }
        masters();
        replicas();
    }
    std::set<std::string> tell;

    void start() {
        cookie = db.has("_sqlpipe_meta") ? db.one("SELECT value FROM _sqlpipe_meta WHERE key = 'ddl'") : "";
        const bool as_left = !cookie.empty() && cookie == db.one("PRAGMA schema_version");
        db.exec(kSystemTables);
        if (as_left) cookie = db.one("PRAGMA schema_version");
        Entry e(*this);
        MasterConfig m;
        m.table_filter = kSys; m.seq_key = "sys"; m.origin = Origin::fixed(name);
        m.origin_columns = origin_columns();
        if (chunk) m.diff_chunk_bytes = chunk;
        auto& sys = out[""];
        sys.master = std::make_unique<Master>(db.db, m);
        sys.epoch = draw_epoch();
        for (auto& p : peers) {
            // Rows about one peer go to that peer only.
            sys.views.emplace(p, MasterView(*sys.master, {.limit = Scope{}.whole("sqlpipe_sys_schema")
                .whole("sqlpipe_sys_object").whole("sqlpipe_sys_param")
                .where("sqlpipe_sys_answer", {{"peer", ScopeOp::Eq, {p}}}), .fixed = {}}));
            in.emplace_back();
            in.back().peer = p;
        }
        for (auto& [s, c] : config) for (auto& p : c.from) {
            in.emplace_back();
            in.back().peer = p;
            in.back().schema = s;
        }
        masters();
        replicas();
        settle();
    }
    /// The process ends: what it held in memory is gone.
    void stop() {
        in.clear(); out.clear(); tried.clear(); settled.clear(); tell.clear();
        outbox.clear(); online.clear();
        db.close();
    }
    /// And begins again: on an earlier file, or another's, if one is named.
    void restart(const std::string& from = "", const std::string& ddl = "") {
        stop();
        if (!from.empty()) std::filesystem::copy_file(from, db.path, std::filesystem::copy_options::overwrite_existing);
        db.open();
        if (!ddl.empty()) { db.exec(ddl); db.close(); db.open(); }
        start();
    }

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
    /// What a round names: the definition applied here. The protocol
    /// version vouches for the system channel's.
    std::string version(const std::string& schema) const {
        return schema.empty() ? "10" : field(name, schema, "definition");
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
    bool partitioned(const In& i) const {
        auto& c = config.at(i.schema);
        return c.part.empty() && c.from.size() + c.sends > 1;
    }
    /// The row origin that is this peer's here, for good. '' if it may not
    /// have the one it claims.
    std::string bound(const In& i, std::string* why = nullptr) const {
        const auto claimed = field(i.peer, i.schema, "part");
        const auto mine = db.one("SELECT part FROM sqlpipe_sys_answer WHERE origin = " + lit(name) + " AND peer = " +
                                 lit(i.peer) + " AND schema = " + lit(i.schema));
        const auto other = db.one("SELECT peer FROM sqlpipe_sys_answer WHERE origin = " + lit(name) + " AND peer <> " +
                                  lit(i.peer) + " AND schema = " + lit(i.schema) + " AND part <> '' AND part = " + lit(claimed));
        std::string no = !other.empty() ? "origin " + claimed + " belongs to " + other
                       : !mine.empty() && claimed != mine ? "sent as " + mine + " before, now as " + claimed : "";
        if (why) *why = no;
        return no.empty() ? claimed : "";
    }
    void answer(const In& i, const std::string& state, const std::string& reason) {
        if (i.schema.empty()) return;
        const auto id = std::to_string(stable_row_id({name, i.peer, i.schema}));
        auto have = db.rows("SELECT part, state, reason FROM sqlpipe_sys_answer WHERE id = " + id);
        // A right once given stays, whatever is claimed later.
        const auto part = !have.empty() && !have[0][0].empty() ? have[0][0] : partitioned(i) ? bound(i) : "";
        if (!have.empty() && have[0] == Row{part, state, reason}) return;
        db.exec("INSERT OR REPLACE INTO sqlpipe_sys_answer VALUES (" + id + "," + lit(name) + "," + lit(i.peer) +
                "," + lit(i.schema) + "," + lit(part) + "," + lit(state) + "," + lit(reason) + ")");
    }

    // ── Changing a schema ───────────────────────────────────────────
    std::string apply(const std::set<std::string>& want, const Rows& objs) {
        std::string ddl, first;
        for (bool table : {true, false})
            for (auto& o : objs) if ((o[0] == "table") == table) ddl += o[3] + ";\n";
        try {
            // The parameter says who writes now, not who wrote a row that
            // is here already.
            for (auto& t : want) {
                if (!db.has(t)) continue;
                File scratch(":memory:");
                scratch.exec(for_table(objs, t));
                const auto had = db.columns(t);
                for (auto& r : scratch.rows("SELECT name FROM pragma_table_info(" + lit(t) + ") WHERE dflt_value LIKE '%sqlpipe_param%'"))
                    if (std::ranges::find(had, r[0]) == had.end()) {
                        if (db.one("SELECT count(*) FROM \"" + t + "\"") != "0") return t + "." + r[0] + " has no value for the rows already there";
                        db.exec("DROP TABLE \"" + t + "\"");  // No connection has the function before step 3.
                        break;
                    }
            }
            if (!detail::auto_migrate_schema(db.db, ddl, &want, [&](LogLevel l, std::string_view w) {
                    if (l == LogLevel::Error && first.empty()) first = w.substr(0, 200);
                }))
                return first.empty() ? "migration failed" : first;
            for (auto& t : want)
                if (shape_of(actual(t)) != shape_of(for_table(objs, t))) return t + " still differs after the migration";
        } catch (const std::exception& e) {
            return e.what();
        }
        return "";
    }
    /// The definer's own change, or a follower taking up a definition, in
    /// one transaction. Returns why it could not be done, or "".
    std::string migrate(const std::string& schema, const Rows& objs, const std::string& def, const std::string& requires_) {
        ++attempts;
        auto& c = config.at(schema);
        std::set<std::string> want;
        for (auto& o : objs) if (o[0] == "table") want.insert(o[1]);
        // No channel may be reading these tables as they change.
        if (out.erase(schema)) tell.insert(schema);
        for (auto& i : in) if (i.schema == schema) { i.replica.reset(); i.version.clear(); }
        std::string why;
        db.exec("BEGIN");
        try {
            // Of a row written here, a value whose column goes may be the
            // only copy.
            if (c.sends && !c.follows.empty() && without != Without::Kept)
                for (auto& t : want) {
                    if (!db.has(t)) continue;
                    File scratch(":memory:");
                    scratch.exec(for_table(objs, t));
                    const auto then = scratch.columns(t);
                    for (auto& col : db.columns(t))
                        if (std::ranges::find(then, col) == then.end())
                            db.exec("INSERT INTO _sqlpipe_kept SELECT " + lit(t) + ", rowid, " + lit(col) + ", \"" + col + "\", " +
                                    lit(def) + " FROM \"" + t + "\" WHERE \"" + col + "\" IS NOT NULL" +
                                    (c.part.empty() ? "" : " AND sqlpipe_origin = " + lit(c.part)));
                }
            db.exec("SAVEPOINT taking_up");
            why = apply(want, objs);
            if (!why.empty() && !c.follows.empty() && !c.sends) {
                // Every row here is the sender's, who still has it.
                db.exec("ROLLBACK TO taking_up");
                for (auto& t : want) if (db.has(t)) db.exec("DELETE FROM \"" + t + "\"");
                why = apply(want, objs);
            }
            if (!why.empty()) throw std::runtime_error(why);
            db.exec("UPDATE _sqlpipe_member SET schema = '' WHERE schema = " + lit(schema));
            for (auto& t : want)
                db.exec("INSERT OR REPLACE INTO _sqlpipe_member VALUES (" + lit(t) + "," + lit(schema) + ")");
            moved(schema);
            if (c.follows.empty()) state_objects(schema, objs);
            put_schema(schema, def, requires_, "ready", "");
            db.exec("COMMIT");
            ++migrations;
        } catch (const std::exception& e) {
            why = e.what();
            db.exec("ROLLBACK");
        }
        return why;
    }
    /// The rows here are no longer those of the place the channel holds.
    /// What is here of a part another database sends is still its mirror,
    /// whatever became of it, so the next round may put it right.
    /// (v0.42.0 refuses to replace a row that is not as it was brought.)
    void moved(const std::string& schema) {
        for (auto& p : config.at(schema).from)  // Whether or not its channel is open.
            if (without != Without::Dirty)
                db.exec("INSERT OR REPLACE INTO _sqlpipe_meta VALUES (" + lit(schema + "<" + p + "_dirty") + ", '1')");
        if (without == Without::Mirror || !db.has("_sqlpipe_brought")) return;
        for (auto& t : tables(schema)) {
            const auto cols = db.columns(t);
            if (std::ranges::find(cols, "sqlpipe_origin") == cols.end()) continue;
            db.exec("DELETE FROM _sqlpipe_brought WHERE tbl = " + lit(t));
            for (auto& r : query(db.db, "SELECT * FROM \"" + t + "\" WHERE sqlpipe_origin <> " + lit(config.at(schema).part)).rows)
                db.exec("INSERT INTO _sqlpipe_brought VALUES (" + lit(t) + "," + text_of(r[0]) + "," +
                        std::to_string(static_cast<std::int64_t>(detail::hash_values(r))) + ")");
            std::string named;
            for (auto& c : cols) named += c + "\n";
            db.exec("UPDATE _sqlpipe_meta SET value = " + lit(named) + " WHERE key = " + lit("brought:" + t));
        }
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
    /// The definer's change, through sqlpipe.
    std::string define(const std::string& schema, const std::string& ddl, const std::string& requires_ = "{}") {
        Entry e(*this);
        File scratch(":memory:");
        scratch.exec(ddl);
        const auto objs = scratch.rows("SELECT type, name, tbl_name, sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY type, name");
        auto why = migrate(schema, objs, digest(objs, requires_), requires_);
        if (why.empty()) restate(schema);
        settle();
        return why;
    }
    /// The definer no longer defines it. Its tables stay, in no schema.
    void withdraw(const std::string& schema) {
        Entry e(*this);
        out.erase(schema);
        db.exec("BEGIN; UPDATE _sqlpipe_member SET schema = '' WHERE schema = " + lit(schema) +
                "; DELETE FROM sqlpipe_sys_object WHERE origin = " + lit(name) + " AND schema = " + lit(schema) +
                "; DELETE FROM sqlpipe_sys_schema WHERE origin = " + lit(name) + " AND name = " + lit(schema) + "; COMMIT");
        settle();
    }
    /// The definer states its tables as they are: after `define`, or after
    /// DDL of the application's own.
    void restate(const std::string& s) {
        const auto objs = here(tables(s));
        const auto need = field(name, s, "requires");
        const auto def = digest(objs, need);
        settled[s] = def;
        if (def == field(name, s, "definition")) return;
        db.exec("BEGIN");
        state_objects(s, objs);
        put_schema(s, def, need, "ready", "");
        db.exec("COMMIT");
    }
    void follow() {
        for (auto& [s, c] : config) {
            if (c.follows.empty()) {
                if (!settled.contains(s) && !field(name, s, "name").empty()) restate(s);
                continue;
            }
            const auto stated = field(c.follows, s, "definition"), need = field(c.follows, s, "requires");
            const auto mine = field(name, s, "definition"), had = field(name, s, "requires");
            const bool states = !field(c.follows, s, "name").empty();
            const bool ok = field(name, s, "state") == "ready";
            if (states && ok && mine == stated && settled[s] == stated) continue;
            std::string why;
            if (!states) why = c.follows + " does not define " + s;
            else if (auto via = field(c.follows, s, "follows"); !via.empty()) why = c.follows + " follows " + via + " for " + s + ", and does not define it";
            else if (!understands.contains(need)) why = "requires " + need + ", which this release does not understand";
            else {
                auto objs = objects(c.follows, s);
                // The definition is whole when its rows are the ones named.
                if (without != Without::DigestCheck && digest(objs, need) != stated) continue;
                if (!c.only.empty()) std::erase_if(objs, [&](const Row& o) { return !c.only.contains(o[2]); });
                if (tables(s).empty()) for (auto& o : objs) if (o[0] == "table" && db.has(o[1]))  // The application made them.
                    db.exec("INSERT OR REPLACE INTO _sqlpipe_member VALUES (" + lit(o[1]) + "," + lit(s) + ")");
                if (shape(s) == shape_as(objs)) {
                    settled[s] = stated;
                    put_schema(s, stated, need, "ready", "");  // Other words for what is here.
                    continue;
                }
                if (c.policy == SchemaPolicy::Refuse) why = "differs from the definition of " + c.follows;
                else if (tried[s] == stated) continue;  // Held. `tick` tries again.
                else if (why = migrate(s, objs, stated, need); why.empty()) { settled[s] = stated; continue; }
                else tried[s] = stated;
            }
            put_schema(s, mine, had.empty() ? "{}" : had, "held", why);
        }
    }

    // ── Channels ────────────────────────────────────────────────────
    void masters() {
        for (auto& [s, c] : config) {
            if (!c.sends) continue;
            const auto t = tables(s);
            auto it = out.find(s);
            if (t.empty()) { if (it != out.end()) out.erase(it); continue; }
            if (it != out.end() && it->second.tables == t) { it->second.version = version(s); continue; }
            auto& o = out[s];
            o.views.clear();
            o.master.reset();
            o.tables = t;
            o.version = version(s);
            MasterConfig m;
            m.table_filter = t; m.seq_key = s;
            if (!c.part.empty()) m.origin = Origin::fixed(c.part);
            if (chunk) m.diff_chunk_bytes = chunk;
            o.master = std::make_unique<Master>(db.db, m);
            o.epoch = draw_epoch();
            o.tell = tell.erase(s) != 0;
        }
    }
    bool ready(const std::string& s) const { return s.empty() || field(name, s, "state") == "ready"; }
    void replicas() {
        for (auto& i : in) {
            if (i.replica || !ready(i.schema)) continue;
            ReplicaConfig r;
            r.seq_key = i.key();
            if (i.schema.empty()) {
                r.table_filter = kSys;
                r.origin = Origin::fixed(i.peer);
                r.origin_columns = origin_columns();
            } else {
                r.table_filter = tables(i.schema);
                if (partitioned(i)) {
                    if (field(i.peer, i.schema, "name").empty()) continue;
                    std::string no;
                    const auto part = bound(i, &no);
                    if (part.empty()) { answer(i, "held", no.empty() ? "names no origin" : no); continue; }
                    r.origin = Origin::fixed(part);
                }
            }
            i.replica = std::make_unique<Replica>(db.db, r);
            if (!i.schema.empty() && !config.at(i.schema).only.empty()) {
                Scope s;
                for (auto& t : *r.table_filter) s.whole(t);
                i.replica->set_scope(s);
            }
            i.version.clear();
        }
    }
    void send(const std::string& to, const std::string& schema, bool to_master, const std::vector<OutMessage>& ms, std::uint64_t epoch) {
        for (auto& m : ms) {
            if (auto* err = std::get_if<ErrorMsg>(&m.msg); err && err->round == 0 &&
                err->code == ErrorCode::SchemaMismatch) continue;  // The sender's row says it.
            if (auto* d = std::get_if<DiffReadyMsg>(&m.msg)) partials += d->partial;
            outbox.push_back({name, to, wrap({to_master, schema, epoch, m.msg})});
        }
    }
    std::string meta(const std::string& key) const {
        return db.one("SELECT value FROM _sqlpipe_meta WHERE key = " + lit(key));
    }
    void round(In& i) {
        i.version = version(i.schema);
        i.waiting = false;
        i.held.clear();
        i.early.clear();
        ++rounds;
        // The place is this side's to keep: (epoch, sequence) of the last
        // thing applied. An answer to an open round is taken whatever its
        // sequence is, so the library is not shown one.
        const auto place = meta("place:" + i.key());
        db.exec("DELETE FROM _sqlpipe_meta WHERE key = " + lit(i.key()));
        i.replica->reset();
        auto ms = i.replica->converge();
        auto& b = std::get<BucketHashesMsg>(ms.at(0).msg);
        i.round = b.round;
        b.schema_version.assign(i.version.begin(), i.version.end());
        const auto cut = place.find(' ');
        const bool known = cut != std::string::npos && meta(i.key() + "_dirty") != "1";
        b.last_seq = known ? std::stoll(place.substr(cut)) : -1;
        send(i.peer, i.schema, true, ms, known ? std::stoull(place) : 0);
    }
    /// A channel runs while the two sides' rows about the schema name one
    /// definition. That is each side's word, and may be old news: the round
    /// still names the definition, and the sender still checks it.
    bool agreed(const In& i) const {
        if (i.schema.empty()) return true;
        return ready(i.schema) && field(i.peer, i.schema, "state") == "ready" &&
               field(i.peer, i.schema, "sends") != "no" &&
               field(i.peer, i.schema, "definition") == field(name, i.schema, "definition");
    }
    In& sys(const std::string& p) {
        for (auto& i : in) if (i.schema.empty() && i.peer == p) return i;
        throw std::runtime_error("no peer " + p);
    }

    /// Everything that follows from what the database now says.
    void settle() {
        Entry e(*this);
        follow();
        masters();
        replicas();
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
            const bool again = i.waiting && without != Without::AskAgain && live(sys(i.peer));
            if (again || i.version != version(i.schema)) round(i);
        }
        flush_one("");
    }
    void flush_one(const std::string& s) {
        auto it = out.find(s);
        if (it == out.end()) return;
        auto& o = it->second;
        auto ms = o.master->flush();
        if (std::exchange(o.tell, false))  // The harness has the Master made again say so itself.
            ms.insert(ms.begin(), tagged(Message{ErrorMsg{ErrorCode::ResyncNeeded, "rows changed with no changeset"}}));
        for (auto& p : online) {
            if (!s.empty() && !receives(p, s)) continue;
            auto v = o.views.find(p);
            send(p, s, false, v == o.views.end() ? ms : v->second.filter(ms), o.epoch);
        }
    }
    void flush() {
        Entry e(*this);
        settle();
        for (auto& [s, c] : config) flush_one(s);
    }
    /// A build knows by the peer's rounds; here, by its row.
    bool receives(const std::string& p, const std::string& s) const {
        return config.at(s).follows == p || config.at(s).follows.empty();
    }
    void connect(const std::string& p) {
        Entry e(*this);
        online.insert(p);
        for (auto& i : in) if (i.peer == p) { i.version.clear(); i.held.clear(); i.early.clear(); i.waiting = false; if (i.replica) i.replica->reset(); }
        settle();
    }
    void disconnect(const std::string& p) { online.erase(p); }
    /// The application's periodic check.
    void tick() {
        Entry e(*this);
        tried.clear();
        settle();
        for (auto& i : in) if (i.replica && online.contains(i.peer) && agreed(i)) round(i);
    }

    void recv(const Packet& p) {
        Entry e(*this);
        auto f = unwrap(p.bytes);
        if (f.to_master) for_master(p.from, f);
        else for (auto& i : in) if (i.peer == p.from && i.schema == f.schema) { for_replica(i, f.epoch, f.msg); break; }
        settle();
    }
    void for_master(const std::string& from, Frame& f) {
        masters();
        auto it = out.find(f.schema);
        auto* b = std::get_if<BucketHashesMsg>(&f.msg);
        if (it == out.end() && !b) return;
        if (b) {
            const auto mine = version(f.schema);
            if (it == out.end() || (without != Without::Definition && b->schema_version != SchemaVersion(mine.begin(), mine.end()))) {
                ErrorMsg e{ErrorCode::SchemaMismatch, "another definition", SchemaVersion(mine.begin(), mine.end())};
                e.round = b->round;
                return send(from, f.schema, false, {tagged(Message{e})}, it == out.end() ? 0 : it->second.epoch);
            }
            auto& o = it->second;
            b->schema_version = o.master->schema_version();
            // A sequence means something only with the epoch that gave it.
            if (without != Without::Epoch && f.epoch != o.epoch) b->last_seq = -1;
            if (b->scope && !o.views.contains(from)) o.views.emplace(from, MasterView(*o.master));
        }
        auto& o = it->second;
        auto v = o.views.find(from);
        send(from, f.schema, false, v == o.views.end() ? o.master->handle_message(f.msg) : v->second.handle_message(f.msg), o.epoch);
    }
    void for_replica(In& i, std::uint64_t epoch, const Message& msg) {
        if (!i.replica || i.waiting || !i.held.empty() || i.version.empty()) return;
        if (i.version != version(i.schema)) return;  // `settle` starts the round.
        if (auto* e = std::get_if<ErrorMsg>(&msg); e && e->round != 0) {
            if (e->round != i.round || live(i)) return;
            if (e->code == ErrorCode::SchemaMismatch) {
                // Nothing to do here until this side's version or the
                // sender's row changes. Its row may have been lost.
                i.waiting = true;
                i.replica->reset();
                return round(sys(i.peer));
            }
            return hold(i, i.peer + ": " + e->detail);
        }
        if (auto* c = std::get_if<ChangesetMsg>(&msg)) {
            if (!live(i)) { i.early.emplace_back(epoch, *c); return; }
            // It goes on from rows of another run: only a comparison can
            // say what those have to do with the ones here.
            if (epoch != i.epoch && without != (i.schema.empty() ? Without::SysFence : Without::Fence)) { ++fenced; return round(i); }
        }
        const bool was_live = live(i);
        std::vector<OutMessage> reply;
        try {
            reply = i.replica->handle_message(msg).messages;
        } catch (const Error& e) {
            return hold(i, e.what());
        }
        for (auto& m : reply) {
            // The library began a round of its own: a gap, a partial diff.
            if (std::holds_alternative<BucketHashesMsg>(m.msg)) return round(i);
            send(i.peer, i.schema, true, {m}, epoch);
        }
        if (!live(i)) return;
        if (!was_live) i.epoch = epoch;
        // A build does this in the transaction that applies the rows.
        if (const auto place = std::to_string(i.epoch) + " " + std::to_string(i.replica->current_seq()); meta("place:" + i.key()) != place)
            db.exec("INSERT OR REPLACE INTO _sqlpipe_meta VALUES (" + lit("place:" + i.key()) + ", " + lit(place) + ")");
        answer(i, "ready", "");
        if (i.early.empty()) return;
        auto next = std::ranges::min_element(i.early, {}, [](auto& x) { return x.second.seq; });
        const auto [e, c] = *next;
        i.early.erase(next);
        for_replica(i, e, c);
    }
    void hold(In& i, const std::string& why) {
        i.held = why;
        i.replica->reset();
        answer(i, "held", why);
    }
    static bool live(const In& i) {
        return i.replica && !i.waiting && i.held.empty() && !i.version.empty() && i.replica->state() == Replica::State::Live;
    }
    bool live(const std::string& peer, const std::string& schema) const {
        for (auto& i : in) if (i.peer == peer && i.schema == schema) return live(i);
        return false;
    }
    std::string held(const std::string& peer, const std::string& schema) const {
        for (auto& i : in) if (i.peer == peer && i.schema == schema) return i.held;
        return {};
    }
    std::string state(const std::string& who, const std::string& schema) const {
        return field(who, schema, "state") + ": " + field(who, schema, "reason");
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
    /// One for each channel and direction: from, to, schema, to the sender.
    std::map<std::tuple<std::string, std::string, std::string, bool>, std::deque<Packet>> pipes;
    std::function<void()> look = [] {};
    ~Net() { nodes.clear(); std::filesystem::remove_all(dir); }
    Node& operator[](const std::string& n) { return *nodes.at(n); }
    std::string path(const std::string& n) const { return dir + "/" + n + ".db"; }
    void collect() {
        for (auto& [n, node] : nodes) {
            for (auto& p : node->outbox) {
                const auto f = unwrap(p.bytes);
                pipes[{p.from, p.to, f.schema, f.to_master}].push_back(p);
            }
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
    void deliver(std::deque<Packet>& q) {
        auto p = q.front();
        q.pop_front();
        nodes.at(p.to)->recv(p);
        collect();
    }
    bool step(std::size_t which = 0) {
        collect();
        auto b = busy();
        if (b.empty()) return false;
        deliver(*b[which % b.size()]);
        return true;
    }
    void run() {
        int n = 0;
        while (step(static_cast<std::size_t>(n))) REQUIRE_MESSAGE(++n < 3000, "the nodes never settle");
    }
    void connect(const std::string& a, const std::string& b) { nodes.at(a)->connect(b); nodes.at(b)->connect(a); }
    /// Packets on their way stay on their way, and arrive after a reconnect.
    void cut(const std::string& a, const std::string& b) { nodes.at(a)->disconnect(b); nodes.at(b)->disconnect(a); }
    /// The process of `n` ends and starts again, on an earlier file if one is named.
    /// `ddl` is what another program does to it meanwhile.
    void restart(const std::string& n, const std::string& from = "", const std::string& ddl = "") {
        collect();
        std::vector<std::string> links(nodes.at(n)->online.begin(), nodes.at(n)->online.end());
        for (auto& l : links) cut(n, l);
        nodes.at(n)->restart(from, ddl);
        for (auto& l : links) connect(n, l);
    }
    std::string backup(const std::string& n, const std::string& as = ".bak") {
        nodes.at(n)->db.backup(path(n) + as);
        return path(n) + as;
    }
    void tick() { for (auto& [n, node] : nodes) node->tick(); }
};

std::string talk(const std::string& more = "", const std::string& after = "") {
    return "CREATE TABLE note (id INTEGER PRIMARY KEY, sqlpipe_origin TEXT NOT NULL, v TEXT" + more + ");"
           "CREATE TABLE mark (id INTEGER PRIMARY KEY, sqlpipe_origin TEXT NOT NULL, n INTEGER);" + after;
}
const char* kNews = "CREATE TABLE news (id INTEGER PRIMARY KEY, body TEXT);";

Node::Config defines(bool sends, std::set<std::string> from = {}) { return {"", sends, "", std::move(from), SchemaPolicy::Adopt, {}}; }
Node::Config pad_of(const std::string& hub, const std::string& part) { return {hub, true, part, {}, SchemaPolicy::Adopt, {}}; }
Node::Config copy_of(const std::string& hub, SchemaPolicy policy = SchemaPolicy::Adopt, std::set<std::string> only = {}) {
    return {hub, false, "", {hub}, policy, std::move(only)};
}

/// H defines `talk`, whose rows come from A and B, and `news`, whose rows
/// it sends them.
void two_pads(Net& net, Without without = Without::Nothing, std::size_t chunk = 0) {
    auto add = [&](const std::string& n, std::map<std::string, Node::Config> c, std::set<std::string> p) {
        net.nodes[n] = std::make_unique<Node>(n, net.path(n), std::move(c), std::move(p));
        net[n].without = without;
        if (chunk) { net[n].chunk = chunk; net[n].restart(); }
    };
    add("H", {{"talk", defines(false, {"A", "B"})}, {"news", defines(true)}}, {"A", "B"});
    for (std::string p : {"A", "B"}) add(p, {{"talk", pad_of("H", p)}, {"news", copy_of("H")}}, {"H"});
    REQUIRE(net["H"].define("talk", talk()) == "");
    REQUIRE(net["H"].define("news", kNews) == "");
    net["H"].db.exec("INSERT INTO news VALUES (1, 'first')");
}
/// H defines `talk` and A alone sends it, whole: no origin, so v0.42.0
/// answers from a sequence and guards no row.
void one_pad(Net& net, Without without = Without::Nothing) {
    net.nodes["H"] = std::make_unique<Node>("H", net.path("H"),
        std::map<std::string, Node::Config>{{"talk", defines(false, {"A"})}}, std::set<std::string>{"A"});
    net.nodes["A"] = std::make_unique<Node>("A", net.path("A"),
        std::map<std::string, Node::Config>{{"talk", pad_of("H", "")}}, std::set<std::string>{"H"});
    for (auto& [n, node] : net.nodes) node->without = without;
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
    CHECK(net["B"].db.dump("SELECT peer, schema, part, state FROM sqlpipe_sys_answer WHERE origin = 'H'") ==
          "B|talk|B|ready|\n");  // And nothing about A.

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
    CHECK(H.db.one("SELECT part FROM sqlpipe_sys_answer WHERE peer = 'B'") == "B");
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
    for (bool own_ddl : {false, true}) SUBCASE(own_ddl ? "nothing left out, and DDL of the hub's own" : "nothing left out") {
        auto net = away(Without::Nothing, own_ddl);
        (*net)["B"].db.exec("DELETE FROM note WHERE id = 102");
        (*net)["B"].flush();
        net->connect("H", "B");
        net->run();
        CHECK(notes(*net, "H", "B") == "101|B|b1|glad|\n");
        CHECK((*net)["H"].live("B", "talk"));
    }
    SUBCASE("the stored sequence is not trusted after a migration, said or not: the library sees to it") {
        for (auto without : {Without::Nothing, Without::Dirty}) {
            Net net;
            one_pad(net, without);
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
            CHECK(notes(net, "H", "A") == "1|A|a1|glad|\n2|A|a2|new|\n");
        }
    }
    SUBCASE("rows a migration changed are the mirror's own still, said or not: the library sees to it") {
        for (bool own_ddl : {false, true}) {
            auto net = away(Without::Mirror, own_ddl);
            net->connect("H", "B");
            net->run();
            CHECK((*net)["H"].live("B", "talk"));
            CHECK((*net)["H"].live("A", "talk"));
            CHECK(notes(*net, "B", "B") == "101|B|b1|glad|\n102|B|b2|sad|\n");
            CHECK(notes(*net, "H", "B") == notes(*net, "B", "B"));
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
    SUBCASE("the definition not checked by the sender: rows of the new kind taken as the old") {
        for (auto without : {Without::Nothing, Without::Definition}) {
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
            CHECK((net["A"].db.one("SELECT body FROM news WHERE id = 2") == "cipher") == (without == Without::Definition));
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


// ── A sequence counts only within the run that gave it ──────────────

namespace {

/// B's pre-restore packets on one channel, taken off the wire to be late.
std::deque<Packet> take(Net& net, const std::string& from, const std::string& to, const std::string& schema) {
    net.collect();
    return std::exchange(net.pipes[{from, to, schema, false}], {});
}
void put_back(Net& net, const std::string& from, const std::string& to, const std::string& schema, const std::deque<Packet>& late) {
    auto& q = net.pipes[{from, to, schema, false}];
    q.insert(q.end(), late.begin(), late.end());
}

}  // namespace

TEST_CASE("restore: a changeset from before it arrives after it") {
    for (auto without : {Without::Nothing, Without::Fence}) {
        CAPTURE(static_cast<int>(without));
        Net net;
        two_pads(net, without);
        net.connect("H", "B");
        net.run();
        auto write = [&](int id) { net["B"].db.exec("INSERT INTO note VALUES (" + std::to_string(id) + ", 'B', 'x')"); net["B"].flush(); };
        write(101);
        net.run();
        const auto bak = net.backup("B");
        const auto at = net["B"].out.at("talk").master->current_seq();
        write(102);
        write(103);
        auto late = take(net, "B", "H", "talk");
        REQUIRE(late.size() == 2);
        late.pop_front();  // 102 is lost, 103 late.
        net.restart("B", bak);
        net.run();
        REQUIRE(net["H"].live("B", "talk"));
        REQUIRE(net["B"].out.at("talk").master->current_seq() == at + 1);  // The late one is the very next by number.
        put_back(net, "B", "H", "talk", late);
        net.run();
        write(200);
        write(201);
        net.run();
        CHECK(net["H"].live("B", "talk"));
        const auto has = net["H"].db.dump("SELECT id FROM note");
        CHECK(has == (without == Without::Nothing ? "101|\n200|\n201|\n" : "101|\n103|\n201|\n"));
    }
}

TEST_CASE("restore: a system changeset from before it arrives after it") {
    for (auto without : {Without::Nothing, Without::SysFence}) {
        CAPTURE(static_cast<int>(without));
        Net net;
        two_pads(net, without);
        net.connect("H", "B");
        net.run();
        const auto bak = net.backup("B");
        net.restart("B");
        net.run();
        // B is held, and says so: late.
        REQUIRE(net["H"].define("talk", talk(), "{\"sealed\":3}") == "");
        net.collect();
        net.deliver(net.pipes[{"H", "B", "", false}]);
        auto late = take(net, "B", "H", "");
        REQUIRE(late.size() == 1);
        net.cut("H", "B");
        REQUIRE(net["H"].define("talk", talk()) == "");
        net["B"].restart(bak);
        net.connect("H", "B");
        net.run();
        // This run's first word is what the late one has the number of.
        put_back(net, "B", "H", "", late);
        net.run();
        REQUIRE(net["H"].define("talk", talk(", mood TEXT")) == "");
        net.run();
        net["B"].db.exec("INSERT INTO note VALUES (105, 'B', 'unsent', 'x')");
        net["B"].flush();
        net.run();
        CHECK(net["B"].state("B", "talk") == "ready: ");
        const bool right = without == Without::Nothing;
        CHECK((net["H"].state("B", "talk") == "ready: ") == right);
        CHECK(net["H"].live("B", "talk") == right);
        CHECK((notes(net, "H", "B") == "105|B|unsent|x|\n") == right);
    }
}

TEST_CASE("restore: between the parts of one diff") {
    Net net;
    two_pads(net, Without::Nothing, 200);
    net.connect("H", "B");
    net.run();
    net["B"].db.exec("INSERT INTO note VALUES (101, 'B', 'x')");
    net["B"].flush();
    net.run();
    const auto bak = net.backup("B");
    net.cut("H", "B");
    for (int id = 102; id <= 170; ++id) net["B"].db.exec("INSERT INTO note VALUES (" + std::to_string(id) + ", 'B', 'x')");
    net.restart("B");
    net.connect("H", "B");
    while (notes(net, "H", "B").size() < 100) REQUIRE(net.step());
    REQUIRE(!net["H"].live("B", "talk"));
    REQUIRE(notes(net, "H", "B") != notes(net, "B", "B"));
    net.restart("B", bak);
    net["B"].db.exec("INSERT INTO note VALUES (171, 'B', 'after')");
    net["B"].flush();
    net.run();
    // The hub's copy is a mirror: it is what B now has, and Live.
    CHECK(net["H"].live("B", "talk"));
    CHECK(notes(net, "H", "B") == "101|B|x|\n171|B|after|\n");
}

TEST_CASE("a table made again alike, by the application's own DDL, does not stay Live without its rows") {
    for (std::string whose : {"the receiver", "the receiver, while closed", "the sender"})
        for (auto without : {Without::Nothing, Without::Ddl}) {
            CAPTURE(whose);
            CAPTURE(static_cast<int>(without));
            Net net;
            one_pad(net, without);
            REQUIRE(net["H"].define("talk", talk()) == "");
            net.connect("H", "A");
            net.run();
            net["A"].db.exec("INSERT INTO note VALUES (1, 'A', 'a1'), (2, 'A', 'a2')");
            net["A"].flush();
            net.run();
            REQUIRE(net["H"].db.one("SELECT count(*) FROM note") == "2");
            const std::string again = "DROP TABLE note; CREATE TABLE note (id INTEGER PRIMARY KEY, sqlpipe_origin TEXT NOT NULL, v TEXT)";
            if (whose == "the sender") {
                net["A"].db.exec(again);
                net["A"].flush();
            } else if (whose == "the receiver") {
                net["H"].db.exec(again);
                net["H"].settle();
            } else {
                net.cut("H", "A");
                net["A"].db.exec("INSERT INTO note VALUES (3, 'A', 'a3')");
                net["A"].flush();
                net["H"].restart("", again);
                net.connect("H", "A");
            }
            net.run();
            if (whose == "the receiver") {  // The same run of A: it can answer from a sequence.
                net.cut("H", "A");
                net["A"].db.exec("INSERT INTO note VALUES (3, 'A', 'a3')");
                net["A"].flush();
                net.connect("H", "A");
                net.run();
            }
            const auto a = net["A"].db.dump("SELECT * FROM note"), h = net["H"].db.dump("SELECT * FROM note");
            CHECK(net["H"].live("A", "talk"));
            CHECK(a == h);  // Whether the rule is the harness's or left to the library.
        }
}

TEST_CASE("start over: a sender rebuilt, restored or copied is mirrored as it now is, never Live and different") {
    for (std::string how : {"rebuilt", "rebuilt and written past", "restored", "restored and written past", "copied"}) {
        for (auto without : {Without::Nothing, Without::Epoch}) {
            CAPTURE(how);
            CAPTURE(static_cast<int>(without));
            Net net;
            one_pad(net, without);
            REQUIRE(net["H"].define("talk", talk()) == "");
            net.connect("H", "A");
            net.run();
            auto write = [&](int id) { net["A"].db.exec("INSERT INTO note VALUES (" + std::to_string(id) + ", 'A', 'x')"); net["A"].flush(); };
            write(1);
            net.run();
            auto bak = net.backup("A");
            for (int id = 2; id < 6; ++id) write(id);
            net.run();
            if (how == "copied") bak = net.backup("A", ".copy");
            const auto orig = net.backup("A", ".orig");
            net.cut("H", "A");
            write(6);  // Still on its way when the other file speaks.
            net.collect();
            if (how.starts_with("rebuilt")) {
                net["A"].stop();
                std::filesystem::remove(net.path("A"));
                net["A"].db.open();
                net["A"].db.exec(talk());
                net["A"].start();
                net["A"].db.exec("INSERT INTO _sqlpipe_member VALUES ('note', 'talk'), ('mark', 'talk')");
                net["A"].config["talk"].policy = SchemaPolicy::Refuse;
            } else {
                net["A"].restart(bak);
            }
            for (int n = 0; n < (how.ends_with("past") || how == "copied" ? 12 : 1); ++n) write(200 + n);
            net.connect("H", "A");
            net.run();
            const bool right = net["H"].live("A", "talk") && notes(net, "H", "A") == notes(net, "A", "A");
            if (without == Without::Nothing) CHECK(right);
            else MESSAGE(how << ", by sequence alone: " << std::string(right ? "right" : net["H"].live("A", "talk") ? "Live and wrong" : "stopped"));
            if (how != "copied" || without != Without::Nothing) continue;
            // The other copy comes back, and the mirror is of whoever spoke last.
            net.cut("H", "A");
            net["A"].restart(orig);
            net.connect("H", "A");
            net.run();
            CHECK(net["H"].live("A", "talk"));
            CHECK(notes(net, "H", "A") == notes(net, "A", "A"));
        }
    }
}

TEST_CASE("start over: a hub restored from an old copy, with one pad away that has unsent rows") {
    Net net;
    two_pads(net);
    for (std::string p : {"A", "B"}) net.connect("H", p);
    net.run();
    const auto bak = net.backup("H");
    REQUIRE(net["H"].define("talk", talk(", mood TEXT")) == "");
    net["H"].db.exec("INSERT INTO news VALUES (2, 'second')");
    net["H"].flush();
    net.run();
    net["B"].db.exec("INSERT INTO note VALUES (101, 'B', 'sent', 'x')");
    net["B"].flush();
    net.run();
    net.cut("H", "B");
    net["B"].db.exec("INSERT INTO note VALUES (102, 'B', 'unsent', 'y')");
    net["B"].flush();
    net["H"].db.exec("INSERT INTO news VALUES (3, 'late')");
    net["H"].flush();  // On its way to A over the restore.
    net.restart("H", bak);
    net.run();
    net.connect("H", "B");
    net.run();
    both_agree(net);  // At the first version, which is the hub's again.
    CHECK(notes(net, "H", "B") == "101|B|sent|\n102|B|unsent|\n");
    CHECK(net["A"].db.dump("SELECT * FROM news") == "1|first|\n");
    CHECK(net["B"].db.dump("SELECT key, value FROM _sqlpipe_kept") == "101|x|\n102|y|\n");
}

// ── A definition from its rows ──────────────────────────────────────

TEST_CASE("wire: a frame and the digest of a definition, byte for byte") {
    const Bytes golden{24, 0, 0, 0,                      // length
                       1,                                // from a Replica
                       2, 0, 0, 0, 'n', 'o',             // the schema
                       8, 7, 6, 5, 4, 3, 2, 1,           // the epoch
                       0x08, 9, 0, 0, 0, 0, 0, 0, 0};    // Ack 9
    const auto bytes = wrap({true, "no", 0x0102030405060708, AckMsg{9}});
    CHECK(bytes == golden);
    const auto back = unwrap(golden);
    CHECK(back.schema == "no");
    CHECK(back.epoch == 0x0102030405060708);
    CHECK(std::get<AckMsg>(back.msg).seq == 9);

    CHECK(sha256("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    // By another hand: see the vector in docs/schema-as-rows.md, section 1.
    const Rows objects{{"index", "by_v", "note", "CREATE INDEX by_v ON note (v)"},
                       {"table", "note", "note", "CREATE TABLE note (id INTEGER PRIMARY KEY, v TEXT)"}};
    CHECK(digest(objects, "{\"sealed\":1}") == "2f17fab042b8b97517a3f84cb4d8363d56f8ae909f8ad592c4182b501ad72d5d");
    CHECK(digest({}, "{}") == "2812707dc829f263815a937d538375a1772fe00b387f4a60661fc3696c01f83a");
}

TEST_CASE("a definition cut short by a restart is not used") {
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
        net["H"].chunk = 1;
        net["H"].restart();
        net.connect("H", "A");
        bool part = false;
        for (int n = 0; n < 200 && !part; ++n) {
            REQUIRE(net.step(static_cast<std::size_t>(n)));
            const auto held = std::stoi(A.db.one("SELECT count(*) FROM sqlpipe_sys_object WHERE origin = 'H' AND schema = 'talk'"));
            part = held > 2 && held < 42 && !A.live("H", "");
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

TEST_CASE("a pad that cannot take a definition keeps every table as it was, tries once, and the other goes on") {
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
    const auto attempts = net["B"].attempts;
    net.connect("H", "B");
    net.run();
    CHECK(net["B"].shape("talk") == was);  // Not `mark` alone.
    for (std::string on : {"B", "H"}) CHECK(net[on].state("B", "talk").starts_with("held: "));
    CHECK(net["H"].state("B", "talk").find("UNIQUE") != std::string::npos);
    CHECK(net["H"].live("A", "talk"));
    CHECK(net["B"].live("H", "news"));
    for (int n = 2; n < 7; ++n) { net["H"].db.exec("INSERT INTO news VALUES (" + std::to_string(n) + ", 'more')"); net["H"].flush(); net.run(); }
    CHECK(net["B"].attempts == attempts + 1);
    CHECK(net["B"].live("H", "news"));
    // The application puts its rows right, and says so by the next check.
    net["B"].db.exec("UPDATE note SET v = 'other' WHERE id = 102");
    net.tick();
    net.run();
    both_agree(net);
    CHECK(notes(net, "H", "B") == "101|B|same|\n102|B|other|\n");
}

TEST_CASE("a copy whose rows are in the way of a definition fetches them again; a pad with rows of its own is held") {
    Net net;
    two_pads(net);
    for (std::string p : {"A", "B"}) net.connect("H", p);
    net["H"].db.exec("INSERT INTO news VALUES (2, 'first')");
    net["H"].flush();
    net.run();
    net["B"].db.exec("INSERT INTO note VALUES (101, 'B', 'b1')");
    net["B"].flush();
    net.run();
    for (std::string p : {"A", "B"}) net.cut("H", p);
    SUBCASE("a UNIQUE index the old rows break") {
        net["H"].db.exec("UPDATE news SET body = 'second' WHERE id = 2");
        REQUIRE(net["H"].define("news", std::string(kNews) + "CREATE UNIQUE INDEX one_body ON news (body);") == "");
    }
    SUBCASE("a sqlpipe_param default, whose value for old rows the hub alone knows") {
        const std::string site = ", site TEXT NOT NULL DEFAULT (sqlpipe_param('site')));";
        net["H"].db.exec("ALTER TABLE news RENAME TO old; CREATE TABLE news (id INTEGER PRIMARY KEY, body TEXT" + site +
                         "INSERT INTO news SELECT id, body, 'mac' FROM old; DROP TABLE old");
        REQUIRE(net["H"].define("talk", "CREATE TABLE note (id INTEGER PRIMARY KEY, sqlpipe_origin TEXT NOT NULL, v TEXT);"
                                        "CREATE TABLE mark (id INTEGER PRIMARY KEY, sqlpipe_origin TEXT NOT NULL, n INTEGER)") == "");
        // On the pads' own table, where nobody knows.
        net["H"].db.exec("DROP TABLE note; CREATE TABLE note (id INTEGER PRIMARY KEY, sqlpipe_origin TEXT NOT NULL, v TEXT" + site);
        net["H"].settle();
        for (std::string p : {"A", "B"}) net.connect("H", p);
        net.run();
        CHECK(net["H"].state("B", "talk") == "held: note.site has no value for the rows already there");
        CHECK(notes(net, "B", "B") == "101|B|b1|\n");
        CHECK(net["H"].live("A", "talk"));  // It has no rows.
    }
    for (std::string p : {"A", "B"}) net.connect("H", p);
    net.run();
    for (std::string p : {"A", "B"}) {
        CHECK(net[p].live("H", "news"));
        CHECK(net[p].db.dump("SELECT * FROM news") == net["H"].db.dump("SELECT * FROM news"));
        CHECK(net[p].shape("news") == net["H"].shape("news"));
    }
}

TEST_CASE("everyone is told: a schema nobody defines, one that is withdrawn, two that follow each other, an origin that is taken") {
    SUBCASE("withdrawn, and defined again") {
        Net net;
        two_pads(net);
        for (std::string p : {"A", "B"}) net.connect("H", p);
        net.run();
        net["B"].db.exec("INSERT INTO note VALUES (101, 'B', 'b1')");
        net["B"].flush();
        net.run();
        net["H"].withdraw("talk");
        net.run();
        for (std::string on : {"B", "H"}) CHECK(net[on].state("B", "talk") == "held: H does not define talk");
        CHECK(net["B"].live("H", "news"));
        CHECK(notes(net, "B", "B") == "101|B|b1|\n");
        CHECK(net["H"].db.one("SELECT schema FROM _sqlpipe_member WHERE tbl = 'note'") == "");  // Kept, in no schema.
        CHECK(notes(net, "H", "B") == "101|B|b1|\n");
        net["B"].db.exec("INSERT INTO note VALUES (102, 'B', 'meanwhile')");
        REQUIRE(net["H"].define("talk", talk()) == "");
        net["B"].flush();
        net.run();
        both_agree(net);
    }
    SUBCASE("each follows the other") {
        Net net;
        for (auto [n, other] : {std::pair{"A", "B"}, std::pair{"B", "A"}})
            net.nodes[n] = std::make_unique<Node>(n, net.path(n),
                std::map<std::string, Node::Config>{{"talk", {other, true, n, {other}, SchemaPolicy::Adopt, {}}}}, std::set<std::string>{other});
        CHECK(net["A"].state("A", "talk") == "held: B does not define talk");
        net.connect("A", "B");
        net.run();
        CHECK(net["A"].state("A", "talk") == "held: B follows A for talk, and does not define it");
        CHECK(net["B"].state("A", "talk") == net["A"].state("A", "talk"));
    }
    SUBCASE("B says it writes as A") {
        Net net;
        two_pads(net);
        net.connect("H", "A");
        net.run();
        net["A"].db.exec("INSERT INTO note VALUES (1, 'A', 'a1')");
        net["A"].flush();
        net.run();
        net["B"].config["talk"].part = "A";
        net["B"].restart();
        net.connect("H", "B");
        net.run();
        CHECK(!net["H"].live("B", "talk"));
        CHECK(net["B"].db.one("SELECT reason FROM sqlpipe_sys_answer WHERE origin = 'H' AND schema = 'talk'") == "origin A belongs to A");
        CHECK(net["B"].live("H", "news"));
        CHECK(notes(net, "H", "A") == "1|A|a1|\n");
    }
}

TEST_CASE("a replica of some tables of a schema goes on when the others change (T136)") {
    for (auto policy : {SchemaPolicy::Adopt, SchemaPolicy::Refuse}) {
        CAPTURE(static_cast<int>(policy));
        Net net;
        net.nodes["H"] = std::make_unique<Node>("H", net.path("H"),
            std::map<std::string, Node::Config>{{"lib", defines(true)}}, std::set<std::string>{"R"});
        const std::string a = "CREATE TABLE a (id INTEGER PRIMARY KEY, v TEXT);", b = "CREATE TABLE b (id INTEGER PRIMARY KEY, v TEXT";
        REQUIRE(net["H"].define("lib", a + b + ")") == "");
        net["H"].db.exec("INSERT INTO a VALUES (1, 'x'); INSERT INTO b VALUES (1, 'y')");
        net.nodes["R"] = std::make_unique<Node>("R", net.path("R"),
            std::map<std::string, Node::Config>{{"lib", copy_of("H", policy, {"a"})}}, std::set<std::string>{"H"});
        if (policy == SchemaPolicy::Refuse) net["R"].db.exec(a);  // The application's own.
        net.connect("H", "R");
        net.run();
        REQUIRE(net["R"].live("H", "lib"));
        CHECK(net["R"].db.dump("SELECT * FROM a") == "1|x|\n");
        CHECK(!net["R"].db.has("b"));
        net["H"].db.exec("INSERT INTO b VALUES (2, 'not yours'); INSERT INTO a VALUES (2, 'live')");
        net["H"].flush();
        net.run();
        // Another table changes, and a new one comes.
        REQUIRE(net["H"].define("lib", a + b + ", w TEXT); CREATE TABLE c (id INTEGER PRIMARY KEY)") == "");
        net["H"].db.exec("INSERT INTO a VALUES (3, 'after')");
        net["H"].flush();
        net.run();
        CHECK(net["R"].live("H", "lib"));
        CHECK(net["R"].db.dump("SELECT * FROM a") == "1|x|\n2|live|\n3|after|\n");
        CHECK(!net["R"].db.has("c"));
        // Its own table changes: adopted, or held by name.
        REQUIRE(net["H"].define("lib", "CREATE TABLE a (id INTEGER PRIMARY KEY, v TEXT, n INTEGER);") == "");
        net.run();
        CHECK(net["R"].live("H", "lib") == (policy == SchemaPolicy::Adopt));
        if (policy == SchemaPolicy::Refuse) CHECK(net["H"].state("R", "lib") == "held: differs from the definition of H");
    }
}

// ── At random ───────────────────────────────────────────────────────

namespace {

struct Tally { int definitions = 0, reverts = 0, repeats = 0, lost = 0, restarts = 0, restores = 0, ddl = 0, stale = 0,
    migrations = 0, partials = 0, fenced = 0, live = 0;
    int checks[3]{};  ///< Runs that needed no periodic check, one, two.
};

/// From seed 1000 on, most of what happens is definitions, some of which a
/// pad refuses, and restores: the system channel's own weather.
std::string random_run(unsigned seed, Without without, Tally* tally) {
    const bool sys_weather = seed >= 1000;
    std::mt19937 rng(seed);
    auto pick = [&](int n) { return static_cast<int>(rng() % static_cast<unsigned>(n)); };
    auto any = [&](auto& from) -> auto& { return from[static_cast<std::size_t>(pick(static_cast<int>(from.size())))]; };
    Tally none;
    Tally& t = tally ? *tally : none;
    Net net;
    two_pads(net, without, seed % 3 ? 150 : 0);  // Most of them send their diffs in parts.
    const std::vector<std::string> pads{"A", "B"}, all{"A", "B", "H"};
    // The channels. `log` is the hub's to define and A's alone to write,
    // whole, so v0.42.0 answers for it from a sequence and guards no row.
    struct Flow { std::string from, to, schema, table; };
    const std::vector<Flow> flows{{"A", "H", "talk", "note"}, {"B", "H", "talk", "note"}, {"A", "H", "log", "entry"},
                                  {"H", "A", "news", "news"}, {"H", "B", "news", "news"}};
    auto rows = [&](const std::string& at, const Flow& f, const std::string& what = "*") {
        return net[at].db.dump("SELECT " + what + " FROM " + f.table + (f.table == "note" ? " WHERE sqlpipe_origin = " + lit(f.from) : "") + " ORDER BY id");
    };
    auto picture = [&](const std::string& at, const Flow& f) {
        if (!net[at].db.has(f.table)) return std::string("nothing");
        std::string s;
        for (auto& c : net[at].db.columns(f.table)) s += c + ",";
        return s + "\n" + rows(at, f);
    };
    // What each sender has held at each of its places. A Live receiver holds
    // one of the things held at the place it claims.
    std::map<std::tuple<std::string, std::uint64_t, Seq>, std::set<std::string>> history;
    // What each has written and not deleted, in the file it now has.
    using Ledger = std::map<std::string, std::map<int, std::string>>;  // By table.
    std::map<std::string, Ledger> ledger;
    std::map<std::string, std::pair<std::string, Ledger>> backups;
    std::string broken;
    net.look = [&] {
        for (auto& f : flows) {
            if (!broken.empty()) return;
            if (auto it = net[f.from].out.find(f.schema); it != net[f.from].out.end())
                history[{f.schema, it->second.epoch, it->second.master->current_seq()}].insert(picture(f.from, f));
            if (net[f.from].db.has(f.table)) {
                std::string mine, kept = rows(f.from, f, f.table == "note" ? "id, v" : "id, body");
                for (auto& [id, v] : ledger[f.from][f.table]) mine += std::to_string(id) + "|" + v + "|\n";
                if (mine != kept) broken = f.from + " wrote\n" + mine + "and has\n" + kept;
            }
            for (auto& i : net[f.to].in) {
                if (i.peer != f.from || i.schema != f.schema || !Node::live(i) || i.version != net[f.to].version(f.schema)) continue;
                const auto has = picture(f.to, f);
                ++t.live;
                if (!history[{f.schema, i.epoch, i.replica->current_seq()}].contains(has))
                    broken = f.to + " is Live at " + std::to_string(i.replica->current_seq()) + " of " + f.from + "'s " + f.schema +
                             " with what it never had there:\n" + has;
            }
        }
    };
    int fresh = 0;
    auto entry = [](const std::string& cols, const std::string& idx) { return "CREATE TABLE entry (id INTEGER PRIMARY KEY, body TEXT" + cols + ");" + idx; };
    std::map<std::string, std::vector<std::pair<std::string, std::string>>> made{{"talk", {{"", ""}}}, {"log", {{"", ""}}}};  // Columns, indexes.
    auto define = [&](const std::string& s) {
        ++t.definitions;
        auto [cols, idx] = made[s].back();
        std::string need = "{}";
        switch (pick(6)) {
        case 0: case 1: cols += ", c" + std::to_string(fresh) + " INTEGER DEFAULT " + std::to_string(pick(4)); ++fresh; break;
        case 2: if (auto at = cols.rfind(','); at != std::string::npos) cols = cols.substr(0, at); break;
        case 3: idx += "CREATE INDEX i" + std::to_string(fresh++) + (s == "talk" ? " ON note (v);" : " ON entry (body);"); break;
        case 4: need = "{\"sealed\":" + std::to_string(1 + pick(sys_weather ? 3 : 2)) + "}"; break;
        case 5: ++t.reverts; std::tie(cols, idx) = any(made[s]); break;
        }
        made[s].emplace_back(cols, idx);
        if (auto why = net["H"].define(s, s == "talk" ? talk(cols, idx) : entry(cols, idx), need); !why.empty()) broken = "define: " + why;
    };
    auto write = [&](const std::string& p) {
        const std::string table = p == "H" ? "news" : p == "A" && pick(2) ? "entry" : "note";
        const bool note = table == "note";
        if (!net[p].db.has(table)) return;
        auto& mine = ledger[p][table];
        const int id = (p == "B" ? 100 : 0) + 1 + pick(8);
        if (pick(4) == 0) { net[p].db.exec("DELETE FROM " + table + " WHERE id = " + std::to_string(id)); mine.erase(id); return; }
        const auto v = "v" + std::to_string(fresh++);
        std::string names, values;
        for (auto& c : net[p].db.columns(table)) if (c[0] == 'c') { names += "," + c; values += "," + std::to_string(pick(9)); }
        net[p].db.exec("INSERT OR REPLACE INTO " + table + (note ? " (id, sqlpipe_origin, v" : " (id, body") + names + ") VALUES (" +
                       std::to_string(id) + "," + (note ? lit(p) + "," : "") + lit(v) + values + ")");
        mine[id] = v;
    };
    /// Someone makes a table again, exactly as it was.
    auto again = [&](const std::string& p) {
        const std::string table = p != "H" ? "news" : std::vector<std::string>{"news", "note", "entry"}[static_cast<std::size_t>(pick(3))];
        if (!net[p].db.has(table)) return;
        ++t.ddl;
        const auto ddl = "DROP TABLE " + table + ";" + net[p].actual(table);
        if (pick(2)) {
            net[p].db.exec(ddl);
            net[p].settle();
        } else {
            net.restart(p, "", ddl);  // By another program, while this one is closed.
        }
        if (p == "H" && table == "news") ledger[p].clear();
    };
    net["H"].config["log"] = defines(false, {"A"});
    net["A"].config["log"] = pad_of("H", "");
    net["H"].restart();
    net["A"].restart();
    REQUIRE(net["H"].define("log", entry("", "")) == "");
    ledger["H"]["news"][1] = "first";
    for (auto& p : pads) net.connect("H", p);
    net.run();  // Both pads begin with rows the hub has.
    for (int k = 0; k < 15; ++k) write(all[static_cast<std::size_t>(k % 3)]);
    for (auto& p : all) net[p].flush();
    net.run();
    for (auto& p : all) backups[p] = {net.backup(p), ledger[p]};
    for (int n = 0; n < 160 && broken.empty(); ++n) {
        const auto& p = any(pads);
        const auto& x = any(all);
        for (int k = pick(6); k > 0; --k) net.step(static_cast<std::size_t>(pick(1000)));
        auto busy = net.busy();
        auto* q = busy.empty() ? nullptr : any(busy);
        switch (sys_weather && pick(2) ? std::vector<int>{5, 5, 12, 13, 7}[static_cast<std::size_t>(pick(5))] : pick(24)) {
        case 0: case 1: case 2: write(x); break;
        case 3: case 4: net[x].flush(); break;
        case 5: define(pick(2) ? "talk" : "log"); break;
        case 6: if (net.up("H", p)) net.cut("H", p); break;
        case 7: if (!net.up("H", p)) {
                    for (auto& [k, pipe] : net.pipes) if (std::get<0>(k) == p || std::get<1>(k) == p) t.stale += static_cast<int>(pipe.size());
                    net.connect("H", p);
                } break;
        case 8: ++t.restarts; net.restart(x); break;
        case 9: if (q && pick(2)) { q->pop_front(); ++t.lost; } break;
        case 10: if (q) { q->push_back(q->front()); ++t.repeats; } break;            // Again, later.
        case 11: if (q && q->size() > 1) std::swap(q->front(), q->back()); break;
        case 12: if (pick(2)) { net[x].flush(); backups[x] = {net.backup(x), ledger[x]}; } break;
        case 13: if (pick(2)) {
                     ++t.restores;
                     net[x].flush();  // What it said last is on its way.
                     net.collect();
                     // Sometimes it writes on before anyone hears from it.
                     const bool past = pick(2);
                     if (past) for (auto& l : pads) if ((x == "H" || x == l) && net.up("H", l)) net.cut("H", l);
                     net.restart(x, backups[x].first);
                     ledger[x] = backups[x].second;
                     if (past) for (int k = 2 + pick(6); k > 0; --k) { write(x); net[x].flush(); net.collect(); }
                 } break;
        case 14: if (pick(4) == 0) again(x); break;
        default: net.step(static_cast<std::size_t>(pick(1000)));
        }
        net.collect();
    }
    if (sys_weather) {  // Something every pad can take.
        net["H"].define("talk", talk());
        net["H"].define("log", entry("", ""));
    }
    // Everyone is on again and no more is lost. What was on its way still
    // is, repeats included, and each side makes its periodic check.
    for (auto& p : pads) if (!net.up("H", p)) net.connect("H", p);
    auto wrong = [&]() -> std::string {
        for (auto& f : flows) {
            if (!net[f.to].live(f.from, f.schema)) return f.to + " is not Live with " + f.from + "'s " + f.schema + ": " + net[f.to].held(f.from, f.schema);
            if (picture(f.to, f) != picture(f.from, f)) return f.from + " has\n" + picture(f.from, f) + f.to + " has\n" + picture(f.to, f);
            if (net[f.to].shape(f.schema) != net[f.from].shape(f.schema)) return f.to + " and " + f.from + " differ in the shape of " + f.schema;
            const auto said = "SELECT * FROM sqlpipe_sys_schema WHERE origin = " + lit(f.from) + " ORDER BY id";
            if (net[f.to].db.dump(said) != net[f.from].db.dump(said)) return f.to + " has another word of " + f.from + " than it says";
        }
        return {};
    };
    for (auto& p : all) net[p].flush();
    int n = 0, ticks = 0;
    while (net.step(static_cast<std::size_t>(pick(1000)))) if (++n > 5000) return "never settles";
    // A system channel that is Live on something else is wrong already: a
    // periodic check would hide it.
    for (auto& f : flows) {
        const auto said = "SELECT * FROM sqlpipe_sys_schema WHERE origin = " + lit(f.from) + " ORDER BY id";
        if (broken.empty() && net[f.to].live(f.from, "") && net[f.to].db.dump(said) != net[f.from].db.dump(said)) broken = f.to + " is Live with old news of " + f.from;
    }
    for (; ticks < 2 && broken.empty() && !wrong().empty(); ++ticks) {
        net.tick();
        while (net.step(static_cast<std::size_t>(pick(1000)))) if (++n > 5000) return "never settles";
    }
    ++t.checks[ticks];
    for (auto& [m, node] : net.nodes) { t.migrations += node->migrations; t.partials += node->partials; t.fenced += node->fenced; }
    return broken.empty() ? wrong() : broken;
}
std::string outcome(unsigned seed, Without without, Tally* tally = nullptr) {
    try { return random_run(seed, without, tally); }
    catch (const std::exception& e) { return std::string("threw: ") + e.what(); }
}
unsigned env(const char* name, unsigned otherwise) {
    const char* v = std::getenv(name);
    return v ? static_cast<unsigned>(std::atoi(v)) : otherwise;
}

}  // namespace

TEST_CASE("random: definitions, absences, restarts, restores, DDL, diffs in parts, losses, repeats and late packets") {
    std::vector<unsigned> seeds{1, 2, 3, 4, 5, 6, 1000, 1001};
    if (const auto n = env("SCHEMA_SEEDS", 0)) {
        seeds.resize(n);
        std::iota(seeds.begin(), seeds.end(), env("SCHEMA_FROM", 1));
    }
    Tally t;
    for (unsigned seed : seeds) {
        const auto wrong = outcome(seed, Without::Nothing, &t);
        CHECK_MESSAGE(wrong == "", "seed " << seed << ": " << wrong);
    }
    MESSAGE(seeds.size() << " runs: " << t.definitions << " definitions (" << t.reverts << " reverts), " << t.migrations
            << " migrations, " << t.restarts << " restarts, " << t.restores << " restores, " << t.ddl << " tables made again, "
            << t.partials << " diffs in part, " << t.repeats << " repeats, " << t.lost << " lost, " << t.stale
            << " packets kept past a reconnect, " << t.fenced << " changesets of another run; Live and checked against the sender's history "
            << t.live << " times; periodic checks needed: none in " << t.checks[0] << ", one in " << t.checks[1] << ", two in " << t.checks[2]);
    CHECK(t.live > 0);
}

TEST_CASE("random: the same runs go wrong without each rule") {
    // The seed is the first that shows it. SCHEMA_WITHOUT=n counts over n.
    const unsigned many = env("SCHEMA_WITHOUT", 0), only = env("SCHEMA_RULE", 0), from = env("SCHEMA_FROM", 1);
    for (auto& [what, without, seed] : std::vector<std::tuple<std::string, Without, unsigned>>{
             std::tuple{"a changeset of another run is applied", Without::Fence, 13u},
             // 1170 until a view sent nothing before its first grant (T168),
             // which changes what every run sends. Of seeds 1 to 1600 and 4001
             // to 8500, 41 go wrong without the rule, 114 the first.
             std::tuple{"the same on the system channel", Without::SysFence, 114u},
             std::tuple{"a sequence is trusted without its epoch", Without::Epoch, 4u},
             std::tuple{"the definition is not checked by the sender", Without::Definition, 11u}}) {
        CAPTURE(what);
        if (only && only != static_cast<unsigned>(without)) continue;
        if (!many) { CHECK(outcome(seed, without) != ""); continue; }
        unsigned bad = 0, found = 0;
        std::string how;
        for (unsigned s = from; s < from + many; ++s) if (auto w = outcome(s, without); !w.empty()) { ++bad; if (!found) { found = s; how = w; } }
        MESSAGE(what << ": " << bad << " of " << many << " runs go wrong, first at " << found << ": " << how.substr(0, how.find('\n')));
    }
}

TEST_CASE("random: rules the library keeps by itself since T155.1 need no help") {
    // Each of these left out went wrong on v0.42.0, on these seeds.
    for (auto& [what, without, seed] : std::vector<std::tuple<std::string, Without, unsigned>>{
             std::tuple{"rows moved by a migration keep their place", Without::Dirty, 9u},
             std::tuple{"the application's own DDL is not noticed", Without::Ddl, 4u},
             std::tuple{"a migrated mirror is not the mirror's own", Without::Mirror, 1u}}) {
        CAPTURE(what);
        CHECK(outcome(seed, without) == "");
    }
}

// ── Protocol 12 and v0.42.0 ─────────────────────────────────────────
// Schema as rows (🎯T155.4) was planned as 10; parts took 10 (SQLite) and
// 11 (Postgres), so it is to take 12.

namespace {

/// The side that speaks first: which protocol it opens the next link at.
/// A refusal of 12 is good for one link and is kept in the database, so an
/// application may make a new object for every link.
struct Caller {
    File& db;
    std::string peer;
    int opens() {
        const bool nine = db.one("SELECT retry FROM _sqlpipe_peer WHERE name = " + lit(peer)) == "1";
        db.exec("UPDATE _sqlpipe_peer SET retry = 0 WHERE name = " + lit(peer));
        return nine ? 9 : 12;
    }
    /// The first answer to an offer of 12. False: close the link.
    bool answered(const Message& m) {
        const auto* e = std::get_if<ErrorMsg>(&m);
        const bool ten = std::holds_alternative<HelloMsg>(m) || (e && e->code == kNameTaken);
        db.exec("INSERT OR REPLACE INTO _sqlpipe_peer VALUES (" + lit(peer) + ", " + (ten ? "12, 0)" : "9, 1)"));
        return std::holds_alternative<HelloMsg>(m);
    }
    /// The next code after ResyncNeeded. No other v0.42.0 end sends it.
    static constexpr auto kNameTaken = static_cast<ErrorCode>(static_cast<int>(ErrorCode::ResyncNeeded) + 1);
};
/// The side that listens: the first message decides, once.
std::uint32_t runs_at(const Message& first) {
    const auto* h = std::get_if<HelloMsg>(&first);
    return h && h->protocol_version >= 12 ? 12 : 9;
}
HelloMsg offer(const std::string& name, std::uint32_t version = 12) { return {version, SchemaVersion(name.begin(), name.end()), {}, -1}; }

}  // namespace

TEST_CASE("fallback: a caller tries 12, speaks 9 on one link when refused, and finds the upgrade by itself") {
    File db(":memory:"), hub(":memory:"), pad(":memory:");
    db.exec(kSystemTables);
    for (auto* f : {&hub, &pad}) f->exec("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)");
    hub.exec("INSERT INTO t VALUES (1, 'x')");
    PeerConfig owns;
    owns.approve_any_ownership = true;  // the tests own both ends
    owns.owned_tables = {"t"};
    for (bool peer : {false, true}) {
        CAPTURE(peer);
        db.exec("DELETE FROM _sqlpipe_peer");
        std::string spoke;
        for (int link = 0; link < 6; ++link) {
            Caller c{db, "hub"};  // New for every link.
            const int at = c.opens();
            spoke += std::to_string(at) + " ";
            if (link >= 4) {  // The hub has been upgraded.
                if (at == 12) { REQUIRE(runs_at(deserialize(serialize(offer("pad")))) == 12); CHECK(c.answered(offer("hub"))); }
                continue;
            }
            // A v0.42.0 end, new for every link.
            if (peer) {
                Peer server(hub.db, {});
                if (at == 12) {
                    auto a = server.handle_message(deserialize_peer(serialize(PeerMessage{SenderRole::AsReplica, offer("pad")})));
                    REQUIRE(a.messages.size() == 1);
                    CHECK(!c.answered(a.messages[0].msg.payload));
                }
            } else {
                Master server(hub.db, {});
                if (at == 12) CHECK(!c.answered(server.handle_message(Message{offer("pad")}).at(0).msg));
                else {
                    Replica r(pad.db, {});
                    CHECK(std::holds_alternative<NeedBucketsMsg>(server.handle_message(r.converge()[0].msg).at(0).msg));
                }
            }
        }
        CHECK(spoke == "12 9 12 9 12 12 ");
    }
    // A name that is another's is an answer at 12, not a refusal of it.
    ErrorMsg taken{Caller::kNameTaken, "pad"};
    CHECK(static_cast<int>(taken.code) == 11);
    Caller c{db, "hub"};
    CHECK(!c.answered(deserialize(serialize(Message{taken}))));
    CHECK(c.opens() == 12);
}

TEST_CASE("fallback: the first message says which protocol an old or a newer caller speaks") {
    File r(":memory:"), p(":memory:");
    for (auto* f : {&r, &p}) f->exec("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)");
    Replica replica(r.db, {});
    CHECK(runs_at(replica.hello().msg) == 9);
    replica.reset();
    // How v0.42.0's transport opens: no Hello at all.
    const auto first = replica.converge()[0].msg;
    REQUIRE(std::holds_alternative<BucketHashesMsg>(first));
    CHECK(runs_at(first) == 9);
    PeerConfig owns;
    owns.approve_any_ownership = true;  // the tests own both ends
    owns.owned_tables = {"t"};
    Peer peer(p.db, owns);
    CHECK(runs_at(peer.start().at(0).msg.payload) == 9);
    CHECK(runs_at(offer("pad", 12)) == 12);
    CHECK(runs_at(offer("pad", 13)) == 12);
}

TEST_CASE("fallback: a pad returns on protocol 9 with unsent rows, then moves to 12 with the same database") {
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
        for (auto& i : H.in) if (i.peer == "B" && i.schema == "talk") i.replica.reset();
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
        std::map<std::string, Node::Config>{{"talk", pad_of("H", "B")}, {"news", copy_of("H")}},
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
TEST_CASE("fallback: the protocol-12 offer, byte for byte, to each kind of v0.42.0 end") {
    // A Hello as v0.42.0 reads it: version 12, the name where the
    // fingerprint was, no tables, sequence -1.
    HelloMsg offer{12, {'p', 'a', 'd'}, {}, -1};
    const std::vector<std::uint8_t> golden{
        0x18, 0, 0, 0,                                            // length 24
        0x01,                                                     // Hello
        12, 0, 0, 0,                                              // version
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
    CHECK(refusal(a[0].msg) == "unsupported protocol version: 12 (this side speaks 7, 9 and 10)");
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
    pc.approve_any_ownership = true;  // the tests own both ends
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
    qc.approve_any_ownership = true;  // the tests own both ends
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
    CHECK_NOTHROW(deserialize(serialize(HelloMsg{12, SchemaVersion(255, 0xee), {}, -1})));
}

// ── Smaller points of the review ────────────────────────────────────

// ── Smaller points ──────────────────────────────────────────────────

TEST_CASE("a NeedBuckets that arrives twice in an open round is ignored by the machine") {
    File m(":memory:"), r(":memory:");
    for (auto* db : {&m, &r}) db->exec("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)");
    m.exec("INSERT INTO t VALUES (1, 'x')");
    Master master(m.db, {});
    Replica replica(r.db, {});
    auto need = master.handle_message(replica.converge()[0].msg)[0].msg;
    CHECK(replica.handle_message(need).messages.size() == 1);
    CHECK(replica.handle_message(need).messages.empty());
    CHECK(replica.state() == Replica::State::DiffRows);  // v0.42.0 stopped here.
}

TEST_CASE("what a trigger or a stated view reaches is found by compiling a write of every column that can be written") {
    // Every table named that is not of the schema, sqlpipe's own included.
    auto strays = [](const std::string& objects, const std::set<std::string>& schema) {
        File db(":memory:");
        db.exec("CREATE TABLE a (id INTEGER PRIMARY KEY, name TEXT, big TEXT AS (upper(name)));"
                "CREATE TABLE b (id INTEGER PRIMARY KEY, v TEXT); CREATE TABLE _sqlpipe_meta (key TEXT, value);" + objects);
        std::set<std::string> out;
        for (auto& t : schema) {
            std::vector<std::string> all{"SELECT * FROM " + t, "DELETE FROM " + t}, cols;
            for (auto& r : db.rows("SELECT name FROM pragma_table_xinfo('" + t + "') WHERE hidden = 0")) cols.push_back(r[0]);
            std::string names, nulls;
            for (auto& c : cols) {
                names += (names.empty() ? "" : ",") + c;
                nulls += nulls.empty() ? "NULL" : ",NULL";
                all.push_back("UPDATE " + t + " SET " + c + " = NULL");
            }
            all.push_back("INSERT INTO " + t + " (" + names + ") VALUES (" + nulls + ")");
            for (auto& sql : all) {
                std::set<std::string> read;
                sqlite3_set_authorizer(db.db, [](void* ctx, int code, const char* x, const char*, const char*, const char*) -> int {
                    if (x && (code == SQLITE_READ || code == SQLITE_INSERT || code == SQLITE_UPDATE || code == SQLITE_DELETE))
                        static_cast<std::set<std::string>*>(ctx)->insert(x);
                    return SQLITE_OK;
                }, &read);
                sqlite3_stmt* s = nullptr;
                const int rc = sqlite3_prepare_v2(db.db, sql.c_str(), -1, &s, nullptr);
                const std::string why = sqlite3_errmsg(db.db);
                sqlite3_finalize(s);
                sqlite3_set_authorizer(db.db, nullptr, nullptr);
                const bool view = db.one("SELECT type FROM sqlite_master WHERE name = '" + t + "'") == "view";
                // A view that has no trigger for a write takes none.
                if (rc != SQLITE_OK && !(view && why.find("because it is a view") != std::string::npos)) out.insert("cannot be compiled");
                for (auto& x : read) if (!schema.contains(x)) out.insert(x);
            }
        }
        return out;
    };
    using Names = std::set<std::string>;
    CHECK(strays("", {"a"}) == Names{});
    CHECK(strays("CREATE TRIGGER x AFTER UPDATE OF name ON a BEGIN INSERT INTO b (v) VALUES (new.name); END", {"a"}) == Names{"b"});
    CHECK(strays("CREATE TRIGGER x AFTER INSERT ON a BEGIN DELETE FROM _sqlpipe_meta; END", {"a"}) == Names{"_sqlpipe_meta"});
    CHECK(strays("CREATE VIEW w AS SELECT * FROM a; CREATE TRIGGER x INSTEAD OF DELETE ON w BEGIN DELETE FROM b; END", {"a", "w"}) == Names{"b"});
    CHECK(strays("CREATE TRIGGER x AFTER INSERT ON a BEGIN DELETE FROM gone; END", {"a"}) == Names{"cannot be compiled"});
}
