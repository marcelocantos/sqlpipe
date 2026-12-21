// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0
#include "sqlpipe.h"

#include <algorithm>
#include <array>
#include <bit>
#include <cassert>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstdint>
#include <deque>
#include <limits>
#include <map>
#include <mutex>
#include <optional>
#include <format>
#include <lz4.h>
#include <nlohmann/json.hpp>
#include <charconv>
#include <random>
#include <unordered_map>
#include <unordered_set>

// ── Logging macro ───────────────────────────────────────────────
// Logging never throws. A log line is written from places that cannot
// let an exception through: a destructor, a noexcept report, the middle
// of joining the commit hook. So whatever the application's on_log (or
// formatting the line) throws is discarded here, at every log site,
// rather than guarded site by site. The line it would have written is
// lost; there is nowhere else to say so.
#define SQLPIPE_LOG(cb, level, ...) \
    do { \
        if (cb) { \
            try { (cb)(level, std::format(__VA_ARGS__)); } catch (...) {} \
        } \
    } while(0)

// ── sqlite_util.h ───────────────────────────────────────────────
namespace sqlpipe::detail {

/// RAII wrapper for sqlite3_stmt*.
class StmtGuard {
public:
    StmtGuard() = default;
    explicit StmtGuard(sqlite3_stmt* s) : stmt_(s) {}
    ~StmtGuard() { if (stmt_) sqlite3_finalize(stmt_); }

    StmtGuard(const StmtGuard&) = delete;
    StmtGuard& operator=(const StmtGuard&) = delete;
    StmtGuard(StmtGuard&& o) noexcept : stmt_(o.stmt_) { o.stmt_ = nullptr; }
    StmtGuard& operator=(StmtGuard&& o) noexcept {
        if (this != &o) {
            if (stmt_) sqlite3_finalize(stmt_);
            stmt_ = o.stmt_;
            o.stmt_ = nullptr;
        }
        return *this;
    }

    sqlite3_stmt* get() const { return stmt_; }

    sqlite3_stmt* release() {
        auto* s = stmt_;
        stmt_ = nullptr;
        return s;
    }

private:
    sqlite3_stmt* stmt_ = nullptr;
};

/// Execute SQL or throw.
inline void exec(sqlite3* db, const char* sql) {
    char* err = nullptr;
    int rc = sqlite3_exec(db, sql, nullptr, nullptr, &err);
    if (rc != SQLITE_OK) {
        std::string msg = err ? err : "unknown error";
        sqlite3_free(err);
        throw Error(ErrorCode::SqliteError, msg);
    }
}

/// Prepare a statement or throw.
inline StmtGuard prepare(sqlite3* db, const char* sql) {
    sqlite3_stmt* stmt = nullptr;
    int rc = sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr);
    if (rc != SQLITE_OK) {
        throw Error(ErrorCode::SqliteError, sqlite3_errmsg(db));
    }
    return StmtGuard(stmt);
}

/// Bind `params` in order to the statement's placeholders, or throw.
inline void bind_values(sqlite3* db, sqlite3_stmt* stmt,
                        const std::vector<Value>& params) {
    const int expected = sqlite3_bind_parameter_count(stmt);
    if (expected != static_cast<int>(params.size())) {
        throw Error(ErrorCode::SqliteError,
                    "statement has " + std::to_string(expected) +
                    " parameters, " + std::to_string(params.size()) + " given");
    }
    for (int i = 0; i < expected; ++i) {
        const int at = i + 1;  // SQLite numbers parameters from 1
        int rc = std::visit([&](const auto& v) -> int {
            using T = std::decay_t<decltype(v)>;
            if constexpr (std::is_same_v<T, std::monostate>) {
                return sqlite3_bind_null(stmt, at);
            } else if constexpr (std::is_same_v<T, std::int64_t>) {
                return sqlite3_bind_int64(stmt, at, v);
            } else if constexpr (std::is_same_v<T, double>) {
                return sqlite3_bind_double(stmt, at, v);
            } else if constexpr (std::is_same_v<T, std::string>) {
                return sqlite3_bind_text64(stmt, at, v.data(), v.size(),
                                           SQLITE_TRANSIENT, SQLITE_UTF8);
            } else {
                // A zero-length blob needs a non-null pointer, or SQLite
                // binds NULL.
                const void* bytes = v.empty() ? static_cast<const void*>("")
                                              : static_cast<const void*>(v.data());
                return sqlite3_bind_blob64(stmt, at, bytes, v.size(),
                                           SQLITE_TRANSIENT);
            }
        }, params[static_cast<std::size_t>(i)]);
        if (rc != SQLITE_OK) {
            throw Error(ErrorCode::SqliteError, sqlite3_errmsg(db));
        }
    }
}

/// A value as it would be written in SQL, for error messages: a long text
/// or blob is cut short.
inline std::string value_text(const Value& v) {
    constexpr std::size_t kShown = 64;
    return std::visit([&](const auto& x) -> std::string {
        using T = std::decay_t<decltype(x)>;
        if constexpr (std::is_same_v<T, std::monostate>) {
            return "NULL";
        } else if constexpr (std::is_same_v<T, std::int64_t>) {
            return std::to_string(x);
        } else if constexpr (std::is_same_v<T, double>) {
            return std::to_string(x);
        } else if constexpr (std::is_same_v<T, std::string>) {
            return "'" + x.substr(0, kShown) + (x.size() > kShown ? "...'" : "'");
        } else {
            static constexpr char hex[] = "0123456789abcdef";
            std::string out = "x'";
            for (std::size_t i = 0; i < x.size() && i < kShown; ++i) {
                out += hex[x[i] >> 4];
                out += hex[x[i] & 15];
            }
            return out + (x.size() > kShown ? "...'" : "'");
        }
    }, v);
}

/// Prepare the single statement in `sql`, or throw if there is more than one.
inline StmtGuard prepare_single(sqlite3* db, const std::string& sql) {
    sqlite3_stmt* raw = nullptr;
    const char* tail = nullptr;
    if (sqlite3_prepare_v2(db, sql.c_str(), -1, &raw, &tail) != SQLITE_OK) {
        sqlite3_finalize(raw);
        throw Error(ErrorCode::SqliteError, sqlite3_errmsg(db));
    }
    StmtGuard stmt(raw);
    if (!raw) throw Error(ErrorCode::SqliteError, "no statement to execute");
    // Anything but whitespace and comments after it is a second statement.
    sqlite3_stmt* next = nullptr;
    int rc = sqlite3_prepare_v2(db, tail, -1, &next, nullptr);
    const bool more = next != nullptr;
    sqlite3_finalize(next);
    if (rc != SQLITE_OK || more) {
        throw Error(ErrorCode::SqliteError,
                    "bound parameters need a single statement");
    }
    return stmt;
}

// ── Stepping a statement ────────────────────────────────────────
//
// sqlite3_step is called in step_done and step_row and nowhere else in
// sqlpipe's own code. scripts/check-code.py refuses the name anywhere
// outside these two bodies, whatever the code around it looks like: a
// rule that listed the wrong shapes missed the ones nobody had thought of
// (Gemini review, 2026-12-14).

/// Step a statement expecting SQLITE_DONE. Cleanup paths check the
/// status directly so that they can run without allocating an exception.
inline int step_done(sqlite3_stmt* stmt) noexcept {
    const int rc = sqlite3_step(stmt);
    return rc == SQLITE_DONE ? SQLITE_OK : rc;
}

inline void step_done(sqlite3* db, sqlite3_stmt* stmt) {
    if (step_done(stmt) != SQLITE_OK) {
        throw Error(ErrorCode::SqliteError, sqlite3_errmsg(db));
    }
}

// One step of a query that reads rows: true for a row, false at the end.
// Anything else throws `code`, with `what` ahead of SQLite's message. A
// step that fails (an interrupt, I/O, a busy database) is never the end
// of the rows: a scan that stops there reads as a table that ends there,
// and a hash over it says rows are missing that are not, or a stored
// sequence reads as 0 (Astra review, 2026-12-14).
struct SqliteStepError : Error {
    int sqlite_code;
    SqliteStepError(ErrorCode code, int sqlite_code, std::string message)
        : Error(code, std::move(message)), sqlite_code(sqlite_code) {}
};

inline bool step_row(sqlite3_stmt* stmt, ErrorCode code = ErrorCode::SqliteError,
                     const char* what = "") {
    int rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) return true;
    if (rc == SQLITE_DONE) return false;
    auto* db = sqlite3_db_handle(stmt);
    throw SqliteStepError(code, sqlite3_extended_errcode(db),
                          std::string(what) + sqlite3_errmsg(db));
}

// ── Names ───────────────────────────────────────────────────────
//
// SQLite matches the name of a table or a column without regard to the
// case of its ASCII letters, and to nothing else: Users, users and USERS
// are one table, and É and é are two. Nor does a database keep one
// spelling of a name. sqlite_master.name is the table as it was created,
// but a foreign key names its parent as its REFERENCES clause spelled it
// (PRAGMA foreign_key_list and foreign_key_check report that spelling), a
// trigger's tbl_name is as CREATE TRIGGER spelled it, and a table filter,
// a scope and an ownership pattern spell names as their author did.
// Compared byte for byte, two spellings of one table are two tables: the
// guard that keeps a clear from orphaning local rows missed a parent
// whose REFERENCES clause used another case (Gemini review, 2026-12-14).
//
// So a name from any of those sources is compared with same_name, or
// looked up in a NameSet or NameMap, and never with == or in a plain
// std::set. The reads of the catalogue that return such names are in the
// helpers further down (table_columns, foreign_keys,
// foreign_key_violation), and scripts/check-code.py keeps them there.
//
// Postgres differs: a quoted identifier keeps its case, and "Users" and
// "users" are two tables. A set of Postgres names is made with
// NameLess{.exact = true}.

/// SQLite's order on names: byte order with A-Z folded to a-z.
inline int compare_names(std::string_view a, std::string_view b) {
    auto fold = [](char c) {
        return static_cast<unsigned char>(c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c);
    };
    const std::size_t n = std::min(a.size(), b.size());
    for (std::size_t i = 0; i < n; ++i) {
        if (fold(a[i]) != fold(b[i])) return fold(a[i]) < fold(b[i]) ? -1 : 1;
    }
    return a.size() == b.size() ? 0 : a.size() < b.size() ? -1 : 1;
}

/// Whether two spellings name one table, or one column, to SQLite.
inline bool same_name(std::string_view a, std::string_view b) {
    return compare_names(a, b) == 0;
}

struct NameLess {
    using is_transparent = void;
    bool exact = false;  ///< Postgres: names that differ by case differ.
    bool operator()(std::string_view a, std::string_view b) const {
        return exact ? a < b : compare_names(a, b) < 0;
    }
};

/// Names, each held in the spelling it was first added with. `find`
/// gives that spelling for any spelling of the same name.
using NameSet = std::set<std::string, NameLess>;
template <typename V>
using NameMap = std::map<std::string, V, NameLess>;

/// The names a caller listed (a table filter), to look tables up in.
inline NameSet name_set(const std::set<std::string>& names, bool exact = false) {
    return NameSet(names.begin(), names.end(), NameLess{exact});
}

/// Whether an owned_tables entry takes `table`. An entry with a GLOB
/// character is a GLOB and nothing else: matched by case, as documented,
/// and never as a name. One without is a table's name, and owns that
/// table however it spells it (`exact`, for Postgres: only as spelled).
/// (Astra review, 2026-12-14: tried as both, `log[ab]` took a table named
/// "log[ab]" beside loga and logb.) scripts/check-code.py keeps pattern
/// matching here.
inline bool pattern_owns(const std::string& pattern, const std::string& table, bool exact) {
    static constexpr const char* kGlobCharacters = "*?[";
    if (pattern.find_first_of(kGlobCharacters) != std::string::npos) {
        return sqlite3_strglob(pattern.c_str(), table.c_str()) == 0;
    }
    return exact ? pattern == table : same_name(pattern, table);
}

/// Whether a table is not the application's: one of SQLite's own
/// (`sqlite_`), sqlpipe's (`_sqlpipe_`) or sqlift's (`_sqlift_`). The
/// prefix is matched as SQLite matches a name, letter for letter. The one
/// test of it: SQL's LIKE reads `_` as any character, so `'sqlite_%'`
/// took a table named "SQLite Users" for SQLite's and left it out of
/// replication without a word (Astra review, 2026-12-14).
/// scripts/check-code.py keeps the prefixes here.
inline bool reserved_table(std::string_view name) {
    static constexpr std::string_view kReserved[] = {"sqlite_", "_sqlpipe_", "_sqlift_"};
    for (auto prefix : kReserved) {
        if (name.size() >= prefix.size() &&
            same_name(name.substr(0, prefix.size()), prefix)) {
            return true;
        }
    }
    return false;
}

/// Whether releases before 0.40 left this table of the application's out
/// of replication: they tested the prefixes with LIKE, whose `_` is any
/// character, so "SQLite Users" was SQLite's to them. Such a peer neither
/// sends the table nor counts it in its schema, and to a side that does
/// count it the peer's schema reads as "no such table". The one use of
/// this is to keep that from being believed (schema_names_algo, and the
/// replica's adoption of a master's schema).
inline bool hidden_before_literal_names(const std::string& name) {
    if (reserved_table(name)) return false;
    static constexpr const char* kOldPatterns[] = {"sqlite_%", "_sqlpipe_%", "_sqlift_%"};
    for (const char* pattern : kOldPatterns) {
        if (sqlite3_strlike(pattern, name.c_str(), 0) == 0) return true;
    }
    return false;
}

} // namespace sqlpipe::detail

// ── session_guard.h ─────────────────────────────────────────────
namespace sqlpipe::detail {

/// RAII wrapper for sqlite3_session*.
class SessionGuard {
public:
    SessionGuard() = default;
    explicit SessionGuard(sqlite3_session* s) : session_(s) {}
    ~SessionGuard() { if (session_) sqlite3session_delete(session_); }

    SessionGuard(const SessionGuard&) = delete;
    SessionGuard& operator=(const SessionGuard&) = delete;
    SessionGuard(SessionGuard&& o) noexcept : session_(o.session_) { o.session_ = nullptr; }
    SessionGuard& operator=(SessionGuard&& o) noexcept {
        if (this != &o) {
            if (session_) sqlite3session_delete(session_);
            session_ = o.session_;
            o.session_ = nullptr;
        }
        return *this;
    }

    sqlite3_session* get() const { return session_; }

    sqlite3_session* release() {
        auto* s = session_;
        session_ = nullptr;
        return s;
    }

private:
    sqlite3_session* session_ = nullptr;
};

} // namespace sqlpipe::detail

// ── meta.h ──────────────────────────────────────────────────────
namespace sqlpipe::detail {

/// Create _sqlpipe_meta table if it doesn't exist.
void ensure_meta_table(sqlite3* db);

/// Read the current sequence number from _sqlpipe_meta.
Seq read_seq(sqlite3* db, const std::string& key = "seq");

/// Write the sequence number to _sqlpipe_meta.
void write_seq(sqlite3* db, Seq seq, const std::string& key = "seq");

/// Compute a fingerprint of the user table definitions (excludes internal tables).
/// Uses FNV-1a over the sorted CREATE TABLE SQL.
/// If filter is non-null, only include tables in the filter.
SchemaVersion compute_schema_fingerprint(
    sqlite3* db, const std::set<std::string>* filter = nullptr);
SchemaVersion compute_schema_fingerprint_pg(const sqlift_exec& ex);

/// One column of a table.
struct TableColumn {
    std::string name;
    std::string type;        ///< As declared.
    int  pk = 0;             ///< 1-based place in the primary key; 0 outside it.
    /// Computed from other columns (or hidden): no INSERT names it and no
    /// changeset carries it.
    bool generated = false;
    /// Its place among the columns a changeset carries, which is also its
    /// place in an INSERT with no column list; -1 for a generated column.
    int  position = -1;
};

/// Every column of a table of the main database, in declared order,
/// generated columns included. The one read of a table's columns: PRAGMA
/// table_info leaves generated columns out, and a check made over it does
/// not see them (Gemini review, 2026-12-14: a generated column named
/// rowid passed the check for columns that hide the rowid).
std::vector<TableColumn> table_columns(sqlite3* db, const std::string& table);

/// One column pair of a foreign key of a table. `parent` and `to` are
/// spelled as the REFERENCES clause spelled them, which need not be the
/// parent's own spelling; `to` is empty when the clause names no column
/// (the parent's primary key).
struct ForeignKeyColumn {
    int         id = 0;  ///< Which of the table's foreign keys.
    std::string parent;
    std::string from;
    std::string to;
};
std::vector<ForeignKeyColumn> foreign_keys(sqlite3* db, const std::string& table);

/// Rows of `child` that refer to a row `parent` does not have. `parent`
/// is spelled as the REFERENCES clause spelled it.
struct ForeignKeyViolation {
    std::string child;
    std::string parent;
};
/// The first violation in the main database that `counts`, if any.
std::optional<ForeignKeyViolation> foreign_key_violation(
    sqlite3* db, const std::function<bool(const ForeignKeyViolation&)>& counts);

/// Get all user table names (excludes _sqlpipe_* and sqlite_* tables),
/// each as the database spells it.
/// Only includes tables with explicit PRIMARY KEYs.
/// Rejects WITHOUT ROWID tables.
/// If filter is non-null, only include tables it names, in any spelling
/// SQLite takes for the same table.
std::vector<std::string> get_tracked_tables(
    sqlite3* db, const std::set<std::string>* filter = nullptr,
    const LogCallback* on_log = nullptr);

/// Get the CREATE TABLE SQL for all tracked user tables.
/// If filter is non-null, only include tables in the filter.
std::string get_schema_sql(
    sqlite3* db, const std::set<std::string>* filter = nullptr);

/// Get the CREATE TABLE SQL for a single table.
std::string get_table_create_sql(sqlite3* db, const std::string& table);

/// Migrate the local schema to match the remote schema using sqlift.
/// Returns true if migration succeeded, false on error.
bool auto_migrate_schema(sqlite3* db, const std::string& remote_schema_sql,
                         const std::set<std::string>* filter,
                         const LogCallback& on_log);

/// The schema a replica can adopt: the tracked tables with their indexes
/// and triggers, and, when no filter limits the tables, the views.
std::string get_adoptable_schema_sql(
    sqlite3* db, const std::set<std::string>* filter = nullptr);

/// Check if a table uses WITHOUT ROWID.
bool is_without_rowid(sqlite3* db, const std::string& table);

/// Let a migration of an existing store through when sqlpipe's own tables
/// are the only thing sqlift would call drift (see the definition).
void reconcile_schema_hash(sqlite3* db);

/// Remove sqlpipe's own objects from an extracted sqlift schema (JSON).
void strip_own_objects(nlohmann::json& schema);

} // namespace sqlpipe::detail

// ── hash.h ──────────────────────────────────────────────────────
namespace sqlpipe::detail {

/// 64-bit FNV-1a hash of a row's column values (type-tagged).
std::uint64_t hash_row(sqlite3_stmt* stmt, int ncols);

/// Hash a (rowid, row_hash) pair for bucket accumulation.
std::uint64_t hash_bucket_entry(std::int64_t rowid, std::uint64_t row_hash);

struct RowHashInfo {
    std::int64_t  rowid;
    std::uint64_t hash;
};

/// Compute per-row hashes for rows in [lo, hi] rowid range.
/// `where`, when given, is a further predicate on the table's rows.
std::vector<RowHashInfo> compute_row_hashes(
    sqlite3* db, const std::string& table,
    std::int64_t lo, std::int64_t hi, const std::string* where = nullptr);

struct BucketInfo {
    std::int64_t  lo, hi;
    std::uint64_t hash;
    std::int64_t  count;
};

/// Compute bucket hashes for a single table.
std::vector<BucketInfo> compute_table_buckets(
    sqlite3* db, const std::string& table, std::int64_t bucket_size);

/// Compute bucket hashes for all tracked tables, respecting filter.
std::vector<BucketHashEntry> compute_all_buckets(
    sqlite3* db, const std::set<std::string>* filter,
    std::int64_t bucket_size);

/// Build an INSERT patchset for specific rowids in a table.
Changeset build_insert_patchset(
    sqlite3* db, const std::string& table,
    const std::vector<std::int64_t>& rowids);

/// Combine multiple patchsets into one via sqlite3changegroup.
Changeset combine_patchsets(const std::vector<Changeset>& parts);

} // namespace sqlpipe::detail

// ── changeset_iter.h ────────────────────────────────────────────
namespace sqlpipe::detail {

/// Convert a sqlite3_value* to our Value variant.
Value to_value(sqlite3_value* val);

/// Convert an SQLite op code (SQLITE_INSERT/UPDATE/DELETE) to OpType.
OpType sqlite_op_to_optype(int sqlite_op);

/// Collect all row-level changes from a changeset into a vector.
std::vector<ChangeEvent> collect_events(const Changeset& data);

/// Throw ProtocolError if a changeset or patchset names a table outside
/// `allowed`. A sender may only change the tables this side replicates
/// from it; sqlite3changeset_apply itself applies to any table it finds.
void require_tables(const Changeset& data,
                    const NameSet& allowed,
                    const char* what);

/// Build a ChangeEvent from a changeset iterator at its current position.
ChangeEvent extract_event(sqlite3_changeset_iter* iter);

} // namespace sqlpipe::detail

// ── protocol.cpp ────────────────────────────────────────────────
namespace sqlpipe {

namespace {

// ── Little-endian encoding helpers ──────────────────────────────────

void put_u8(std::vector<std::uint8_t>& buf, std::uint8_t v) {
    buf.push_back(v);
}

void put_u32(std::vector<std::uint8_t>& buf, std::uint32_t v) {
    buf.push_back(static_cast<std::uint8_t>(v));
    buf.push_back(static_cast<std::uint8_t>(v >> 8));
    buf.push_back(static_cast<std::uint8_t>(v >> 16));
    buf.push_back(static_cast<std::uint8_t>(v >> 24));
}

void put_i32(std::vector<std::uint8_t>& buf, std::int32_t v) {
    put_u32(buf, static_cast<std::uint32_t>(v));
}

void put_i64(std::vector<std::uint8_t>& buf, std::int64_t v) {
    auto u = static_cast<std::uint64_t>(v);
    for (int i = 0; i < 8; ++i) {
        buf.push_back(static_cast<std::uint8_t>(u >> (i * 8)));
    }
}

void put_u64(std::vector<std::uint8_t>& buf, std::uint64_t v) {
    for (int i = 0; i < 8; ++i) {
        buf.push_back(static_cast<std::uint8_t>(v >> (i * 8)));
    }
}

void put_bytes(std::vector<std::uint8_t>& buf,
               const void* data, std::uint32_t len) {
    put_u32(buf, len);
    auto* p = static_cast<const std::uint8_t*>(data);
    buf.insert(buf.end(), p, p + len);
}

void put_string(std::vector<std::uint8_t>& buf, const std::string& s) {
    put_bytes(buf, s.data(), static_cast<std::uint32_t>(s.size()));
}

// Schema fingerprint: length-prefixed opaque bytes (algorithm-agnostic wire
// format — the digest width may change without a wire/protocol change).
void put_fingerprint(std::vector<std::uint8_t>& buf, const SchemaVersion& fp) {
    put_bytes(buf, fp.data(), static_cast<std::uint32_t>(fp.size()));
}

void put_changeset(std::vector<std::uint8_t>& buf, const Changeset& cs) {
    constexpr std::size_t kCompressionThreshold = 64;
    if (cs.size() < kCompressionThreshold) {
        // Uncompressed: [u32 total] [0x00] [raw_data]
        put_u32(buf, static_cast<std::uint32_t>(cs.size() + 1));
        put_u8(buf, 0x00);
        buf.insert(buf.end(), cs.begin(), cs.end());
    } else {
        int src_size = static_cast<int>(cs.size());
        int max_dst = LZ4_compressBound(src_size);
        std::vector<std::uint8_t> tmp(max_dst);
        int compressed_size = LZ4_compress_default(
            reinterpret_cast<const char*>(cs.data()),
            reinterpret_cast<char*>(tmp.data()),
            src_size, max_dst);
        if (compressed_size > 0 &&
            compressed_size < static_cast<int>(cs.size())) {
            // LZ4: [u32 total] [0x01] [u32 original_len] [compressed_data]
            put_u32(buf, static_cast<std::uint32_t>(1 + 4 + compressed_size));
            put_u8(buf, 0x01);
            put_u32(buf, static_cast<std::uint32_t>(cs.size()));
            buf.insert(buf.end(), tmp.begin(),
                       tmp.begin() + compressed_size);
        } else {
            // Fallback: uncompressed
            put_u32(buf, static_cast<std::uint32_t>(cs.size() + 1));
            put_u8(buf, 0x00);
            buf.insert(buf.end(), cs.begin(), cs.end());
        }
    }
}

// ── Reader for deserialization ──────────────────────────────────────

class Reader {
public:
    Reader(std::span<const std::uint8_t> buf)
        : data_(buf.data()), size_(buf.size()), pos_(0) {}

    std::uint8_t read_u8() {
        check(1);
        return data_[pos_++];
    }

    std::uint32_t read_u32() {
        check(4);
        std::uint32_t v = 0;
        for (int i = 0; i < 4; ++i)
            v |= static_cast<std::uint32_t>(data_[pos_++]) << (i * 8);
        return v;
    }

    std::int32_t read_i32() {
        return static_cast<std::int32_t>(read_u32());
    }

    std::int64_t read_i64() {
        check(8);
        std::uint64_t v = 0;
        for (int i = 0; i < 8; ++i)
            v |= static_cast<std::uint64_t>(data_[pos_++]) << (i * 8);
        return static_cast<std::int64_t>(v);
    }

    std::uint64_t read_u64() {
        check(8);
        std::uint64_t v = 0;
        for (int i = 0; i < 8; ++i)
            v |= static_cast<std::uint64_t>(data_[pos_++]) << (i * 8);
        return v;
    }

    std::string read_string() {
        auto len = read_u32();
        if (len > kMaxMessageSize) {
            throw Error(ErrorCode::ProtocolError,
                        "string length exceeds limit");
        }
        check(len);
        std::string s(reinterpret_cast<const char*>(data_ + pos_), len);
        pos_ += len;
        return s;
    }

    SchemaVersion read_fingerprint() {
        auto len = read_u32();
        if (len > kMaxMessageSize) {
            throw Error(ErrorCode::ProtocolError,
                        "schema fingerprint length exceeds limit");
        }
        check(len);
        SchemaVersion fp(data_ + pos_, data_ + pos_ + len);
        pos_ += len;
        return fp;
    }

    Changeset read_changeset() {
        auto len = read_u32();
        if (len == 0) return {};
        check(len);
        auto type = read_u8();
        auto payload_len = len - 1;
        if (type == 0x00) {
            // Uncompressed
            Changeset cs(data_ + pos_, data_ + pos_ + payload_len);
            pos_ += payload_len;
            return cs;
        } else if (type == 0x01) {
            // LZ4
            auto original_len = read_u32();
            auto compressed_len = payload_len - 4;
            check(compressed_len);
            // Validate the wire-supplied decompressed length before allocating:
            // an unbounded original_len is a memory-amplification DoS and, for
            // values above INT_MAX, feeds a negative dstCapacity to LZ4 (F4).
            if (original_len > kMaxMessageSize) {
                throw Error(ErrorCode::ProtocolError,
                            "decompressed changeset length exceeds limit");
            }
            Changeset cs(original_len);
            int result = LZ4_decompress_safe(
                reinterpret_cast<const char*>(data_ + pos_),
                reinterpret_cast<char*>(cs.data()),
                static_cast<int>(compressed_len),
                static_cast<int>(original_len));
            if (result < 0) {
                throw Error(ErrorCode::ProtocolError,
                            "LZ4 decompression failed");
            }
            if (static_cast<std::size_t>(result) != original_len) {
                throw Error(ErrorCode::ProtocolError,
                            "decompressed changeset length mismatch");
            }
            pos_ += compressed_len;
            return cs;
        } else {
            throw Error(ErrorCode::ProtocolError,
                        "unknown changeset compression type");
        }
    }

    bool at_end() const { return pos_ >= size_; }

private:
    void check(std::size_t n) {
        if (pos_ + n > size_) {
            throw Error(ErrorCode::ProtocolError, "unexpected end of message");
        }
    }

    const std::uint8_t* data_;
    std::size_t size_;
    std::size_t pos_;
};

// Sizes a decoded scope may reach. A scope is written by hand or derived
// from a few queries; these only stop a hostile one.
constexpr std::uint32_t kMaxScopeTables = 1024;
constexpr std::uint32_t kMaxScopeClauses = 256;
constexpr std::uint32_t kMaxScopeTerms = 256;
constexpr std::uint32_t kMaxScopeValues = 65536;

// A scope literal: [u8 type] then i64, f64 bits, or length-prefixed bytes.
enum class ScopeValueTag : std::uint8_t { Integer = 1, Real = 2, Text = 3, Blob = 4 };

void put_scope(std::vector<std::uint8_t>& buf, const Scope& scope) {
    put_u32(buf, static_cast<std::uint32_t>(scope.tables.size()));
    for (const auto& table : scope.tables) {
        put_string(buf, table.table);
        put_u32(buf, static_cast<std::uint32_t>(table.any_of.size()));
        for (const auto& clause : table.any_of) {
            put_u32(buf, static_cast<std::uint32_t>(clause.terms.size()));
            for (const auto& term : clause.terms) {
                put_string(buf, term.column);
                put_u8(buf, static_cast<std::uint8_t>(term.op));
                put_u32(buf, static_cast<std::uint32_t>(term.values.size()));
                for (const auto& value : term.values) {
                    if (auto* i = std::get_if<std::int64_t>(&value)) {
                        put_u8(buf, static_cast<std::uint8_t>(ScopeValueTag::Integer));
                        put_i64(buf, *i);
                    } else if (auto* d = std::get_if<double>(&value)) {
                        put_u8(buf, static_cast<std::uint8_t>(ScopeValueTag::Real));
                        std::uint64_t bits;
                        std::memcpy(&bits, d, sizeof bits);
                        put_u64(buf, bits);
                    } else if (auto* s = std::get_if<std::string>(&value)) {
                        put_u8(buf, static_cast<std::uint8_t>(ScopeValueTag::Text));
                        put_string(buf, *s);
                    } else if (auto* b = std::get_if<std::vector<std::uint8_t>>(&value)) {
                        put_u8(buf, static_cast<std::uint8_t>(ScopeValueTag::Blob));
                        put_bytes(buf, b->data(), static_cast<std::uint32_t>(b->size()));
                    } else {
                        throw Error(ErrorCode::InvalidState,
                                    "a scope value cannot be NULL; use IsNull");
                    }
                }
            }
            put_u32(buf, static_cast<std::uint32_t>(clause.follows.size()));
            for (const auto& follow : clause.follows) {
                put_string(buf, follow.column);
                put_string(buf, follow.parent);
            }
        }
    }
}

Scope read_scope(Reader& r) {
    auto bounded = [&](std::uint32_t limit, const char* what) {
        auto n = r.read_u32();
        if (n > limit) {
            throw Error(ErrorCode::ProtocolError,
                        std::string("scope has too many ") + what);
        }
        return n;
    };
    Scope scope;
    scope.tables.resize(bounded(kMaxScopeTables, "tables"));
    for (auto& table : scope.tables) {
        table.table = r.read_string();
        table.any_of.resize(bounded(kMaxScopeClauses, "clauses"));
        for (auto& clause : table.any_of) {
            clause.terms.resize(bounded(kMaxScopeTerms, "terms"));
            for (auto& term : clause.terms) {
                term.column = r.read_string();
                auto op = r.read_u8();
                if (op > static_cast<std::uint8_t>(ScopeOp::In)) {
                    throw Error(ErrorCode::ProtocolError, "unknown scope operator");
                }
                term.op = static_cast<ScopeOp>(op);
                term.values.resize(bounded(kMaxScopeValues, "values"));
                for (auto& value : term.values) {
                    switch (static_cast<ScopeValueTag>(r.read_u8())) {
                    case ScopeValueTag::Integer:
                        value = r.read_i64();
                        break;
                    case ScopeValueTag::Real: {
                        auto bits = r.read_u64();
                        double d;
                        std::memcpy(&d, &bits, sizeof d);
                        value = d;
                        break;
                    }
                    case ScopeValueTag::Text:
                        value = r.read_string();
                        break;
                    case ScopeValueTag::Blob:
                        value = r.read_fingerprint();  // length-prefixed bytes
                        break;
                    default:
                        throw Error(ErrorCode::ProtocolError, "unknown scope value type");
                    }
                }
            }
            clause.follows.resize(bounded(kMaxScopeTerms, "follows"));
            for (auto& follow : clause.follows) {
                follow.column = r.read_string();
                follow.parent = r.read_string();
            }
        }
    }
    return scope;
}

void put_deletes(std::vector<std::uint8_t>& buf,
                 const std::vector<TableDeletes>& deletes) {
    put_u32(buf, static_cast<std::uint32_t>(deletes.size()));
    for (const auto& td : deletes) {
        put_string(buf, td.table);
        put_u32(buf, static_cast<std::uint32_t>(td.rowids.size()));
        for (auto rid : td.rowids) {
            put_i64(buf, rid);
        }
    }
}

std::vector<TableDeletes> read_deletes(Reader& r) {
    auto check_count = [](std::uint32_t n) {
        if (n > kMaxArrayCount) {
            throw Error(ErrorCode::ProtocolError,
                        "array count exceeds limit (" + std::to_string(n) + ")");
        }
    };
    auto del_count = r.read_u32();
    check_count(del_count);
    std::vector<TableDeletes> deletes(del_count);
    for (auto& td : deletes) {
        td.table = r.read_string();
        auto rid_count = r.read_u32();
        check_count(rid_count);
        td.rowids.resize(rid_count);
        for (auto& rid : td.rowids) rid = r.read_i64();
    }
    return deletes;
}

} // namespace

/// Bits of the optional flags byte that follows a DiffReady's deletes.
constexpr std::uint8_t kDiffReadyPartial = 1;
constexpr std::uint8_t kDiffReadyScoped = 2;
/// The byte that introduces a scoped changeset's deletes, and a scope
/// after a BucketHashes round id.
constexpr std::uint8_t kChangesetScoped = 1;
constexpr std::uint8_t kBucketHashesScope = 1;

// ── serialize ───────────────────────────────────────────────────────

std::vector<std::uint8_t> serialize(const Message& msg) {
    std::vector<std::uint8_t> buf;
    // Reserve space for the 4-byte length prefix.
    buf.resize(4);

    std::visit([&](const auto& m) {
        using T = std::decay_t<decltype(m)>;

        if constexpr (std::is_same_v<T, HelloMsg>) {
            put_u8(buf, static_cast<std::uint8_t>(MessageTag::Hello));
            put_u32(buf, m.protocol_version);
            put_fingerprint(buf, m.schema_version);
            put_u32(buf, static_cast<std::uint32_t>(m.owned_tables.size()));
            for (const auto& t : m.owned_tables) {
                put_string(buf, t);
            }
            put_i64(buf, m.last_seq);
        }
        else if constexpr (std::is_same_v<T, ChangesetMsg>) {
            put_u8(buf, static_cast<std::uint8_t>(MessageTag::Changeset));
            put_i64(buf, m.seq);
            put_changeset(buf, m.data);
            // Present only for a scoped changeset, so every other one
            // keeps its encoding.
            if (m.scoped) {
                put_u8(buf, kChangesetScoped);
                put_deletes(buf, m.deletes);
            }
        }
        else if constexpr (std::is_same_v<T, AckMsg>) {
            put_u8(buf, static_cast<std::uint8_t>(MessageTag::Ack));
            put_i64(buf, m.seq);
        }
        else if constexpr (std::is_same_v<T, ErrorMsg>) {
            put_u8(buf, static_cast<std::uint8_t>(MessageTag::Error));
            put_i32(buf, static_cast<std::int32_t>(m.code));
            put_string(buf, m.detail);
            put_fingerprint(buf, m.remote_schema_version);
            put_string(buf, m.remote_schema_sql);
            if (m.round != 0) put_u64(buf, m.round);
        }
        else if constexpr (std::is_same_v<T, BucketHashesMsg>) {
            put_u8(buf, static_cast<std::uint8_t>(MessageTag::BucketHashes));
            put_i64(buf, m.last_seq);
            put_u32(buf, m.protocol_version);
            put_fingerprint(buf, m.schema_version);
            put_u32(buf, static_cast<std::uint32_t>(m.buckets.size()));
            for (const auto& b : m.buckets) {
                put_string(buf, b.table);
                put_i64(buf, b.bucket_lo);
                put_i64(buf, b.bucket_hi);
                put_u64(buf, b.hash);
                put_i64(buf, b.row_count);
            }
            if (m.round != 0 || m.scope) put_u64(buf, m.round);
            if (m.scope) {
                put_u8(buf, kBucketHashesScope);
                put_scope(buf, *m.scope);
            }
        }
        else if constexpr (std::is_same_v<T, NeedBucketsMsg>) {
            put_u8(buf, static_cast<std::uint8_t>(MessageTag::NeedBuckets));
            put_u32(buf, static_cast<std::uint32_t>(m.ranges.size()));
            for (const auto& r : m.ranges) {
                put_string(buf, r.table);
                put_i64(buf, r.lo);
                put_i64(buf, r.hi);
            }
            if (m.round != 0) put_u64(buf, m.round);
        }
        else if constexpr (std::is_same_v<T, RowHashesMsg>) {
            put_u8(buf, static_cast<std::uint8_t>(MessageTag::RowHashes));
            put_u32(buf, static_cast<std::uint32_t>(m.entries.size()));
            for (const auto& e : m.entries) {
                put_string(buf, e.table);
                put_i64(buf, e.lo);
                put_i64(buf, e.hi);
                put_u32(buf, static_cast<std::uint32_t>(e.runs.size()));
                for (const auto& run : e.runs) {
                    put_i64(buf, run.start_rowid);
                    put_i64(buf, run.count);
                    for (std::int64_t i = 0; i < run.count; ++i) {
                        put_u64(buf, run.hashes[static_cast<std::size_t>(i)]);
                    }
                }
            }
            if (m.round != 0) put_u64(buf, m.round);
        }
        else if constexpr (std::is_same_v<T, DiffReadyMsg>) {
            put_u8(buf, static_cast<std::uint8_t>(MessageTag::DiffReady));
            put_i64(buf, m.seq);
            put_changeset(buf, m.patchset);
            put_deletes(buf, m.deletes);
            // A flags byte and the round id, present only when one is
            // set, so a protocol-7 diff keeps its encoding.
            if (m.partial || m.scoped || m.round != 0) {
                put_u8(buf, static_cast<std::uint8_t>(
                    (m.partial ? kDiffReadyPartial : 0) |
                    (m.scoped ? kDiffReadyScoped : 0)));
                put_u64(buf, m.round);
            }
        }
    }, msg);

    // Patch the length prefix: total_length = tag + payload (excludes the 4 prefix bytes).
    std::uint32_t total = static_cast<std::uint32_t>(buf.size() - 4);
    buf[0] = static_cast<std::uint8_t>(total);
    buf[1] = static_cast<std::uint8_t>(total >> 8);
    buf[2] = static_cast<std::uint8_t>(total >> 16);
    buf[3] = static_cast<std::uint8_t>(total >> 24);

    return buf;
}

// ── deserialize ─────────────────────────────────────────────────────

Message deserialize(std::span<const std::uint8_t> buf) {
    if (buf.size() < 5) {
        throw Error(ErrorCode::ProtocolError, "message too short");
    }
    if (buf.size() > kMaxMessageSize + 4) {
        throw Error(ErrorCode::ProtocolError,
                    "message exceeds maximum size (" +
                    std::to_string(buf.size()) + " bytes)");
    }

    Reader r(buf);
    auto total_len = r.read_u32();
    if (total_len != buf.size() - 4) {
        throw Error(ErrorCode::ProtocolError, "invalid message length");
    }

    auto tag = static_cast<MessageTag>(r.read_u8());

    auto check_count = [](std::uint32_t n) {
        if (n > kMaxArrayCount) {
            throw Error(ErrorCode::ProtocolError,
                        "array count exceeds limit (" +
                        std::to_string(n) + ")");
        }
    };

    Message msg = [&]() -> Message {
        switch (tag) {
        case MessageTag::Hello: {
            HelloMsg m;
            m.protocol_version = r.read_u32();
            m.schema_version = r.read_fingerprint();
            {
                auto count = r.read_u32();
                check_count(count);
                for (std::uint32_t i = 0; i < count; ++i) {
                    m.owned_tables.insert(r.read_string());
                }
            }
            m.last_seq = r.read_i64();
            return m;
        }
        case MessageTag::Changeset: {
            ChangesetMsg m;
            m.seq = r.read_i64();
            m.data = r.read_changeset();
            if (!r.at_end()) {
                if (r.read_u8() != kChangesetScoped) {
                    throw Error(ErrorCode::ProtocolError,
                                "unknown Changeset flags");
                }
                m.scoped = true;
                m.deletes = read_deletes(r);
            }
            return m;
        }
        case MessageTag::Ack: {
            AckMsg m;
            m.seq = r.read_i64();
            return m;
        }
        case MessageTag::Error: {
            ErrorMsg m;
            m.code = static_cast<ErrorCode>(r.read_i32());
            m.detail = r.read_string();
            m.remote_schema_version = r.read_fingerprint();
            m.remote_schema_sql = r.read_string();
            if (!r.at_end()) m.round = r.read_u64();
            return m;
        }
        case MessageTag::BucketHashes: {
            BucketHashesMsg m;
            m.last_seq = r.read_i64();
            m.protocol_version = r.read_u32();
            m.schema_version = r.read_fingerprint();
            auto count = r.read_u32();
            check_count(count);
            m.buckets.resize(count);
            for (std::uint32_t i = 0; i < count; ++i) {
                m.buckets[i].table = r.read_string();
                m.buckets[i].bucket_lo = r.read_i64();
                m.buckets[i].bucket_hi = r.read_i64();
                m.buckets[i].hash = r.read_u64();
                m.buckets[i].row_count = r.read_i64();
            }
            if (!r.at_end()) m.round = r.read_u64();
            if (!r.at_end()) {
                if (r.read_u8() != kBucketHashesScope) {
                    throw Error(ErrorCode::ProtocolError,
                                "unknown BucketHashes extension");
                }
                m.scope = read_scope(r);
            }
            return m;
        }
        case MessageTag::NeedBuckets: {
            NeedBucketsMsg m;
            auto count = r.read_u32();
            check_count(count);
            m.ranges.resize(count);
            for (std::uint32_t i = 0; i < count; ++i) {
                m.ranges[i].table = r.read_string();
                m.ranges[i].lo = r.read_i64();
                m.ranges[i].hi = r.read_i64();
            }
            if (!r.at_end()) m.round = r.read_u64();
            return m;
        }
        case MessageTag::RowHashes: {
            RowHashesMsg m;
            auto entry_count = r.read_u32();
            check_count(entry_count);
            m.entries.resize(entry_count);
            for (std::uint32_t i = 0; i < entry_count; ++i) {
                m.entries[i].table = r.read_string();
                m.entries[i].lo = r.read_i64();
                m.entries[i].hi = r.read_i64();
                auto run_count = r.read_u32();
                check_count(run_count);
                m.entries[i].runs.resize(run_count);
                for (std::uint32_t j = 0; j < run_count; ++j) {
                    m.entries[i].runs[j].start_rowid = r.read_i64();
                    auto run_len = r.read_i64();
                    // run.count is an i64 read straight off the wire; validate it
                    // before resize so a negative value (std::length_error) or a
                    // huge one (std::bad_alloc / memory amplification) surfaces as
                    // a ProtocolError instead of escaping the contract (F5).
                    if (run_len < 0 ||
                        static_cast<std::uint64_t>(run_len) > kMaxArrayCount) {
                        throw Error(ErrorCode::ProtocolError,
                                    "row hash run count out of range");
                    }
                    m.entries[i].runs[j].count = run_len;
                    m.entries[i].runs[j].hashes.resize(
                        static_cast<std::size_t>(run_len));
                    for (std::int64_t k = 0; k < m.entries[i].runs[j].count; ++k) {
                        m.entries[i].runs[j].hashes[static_cast<std::size_t>(k)] =
                            r.read_u64();
                    }
                }
            }
            if (!r.at_end()) m.round = r.read_u64();
            return m;
        }
        case MessageTag::DiffReady: {
            DiffReadyMsg m;
            m.seq = r.read_i64();
            m.patchset = r.read_changeset();
            m.deletes = read_deletes(r);
            if (!r.at_end()) {
                auto flags = r.read_u8();
                if (flags & ~(kDiffReadyPartial | kDiffReadyScoped)) {
                    throw Error(ErrorCode::ProtocolError,
                                "unknown DiffReady flags");
                }
                m.partial = (flags & kDiffReadyPartial) != 0;
                m.scoped = (flags & kDiffReadyScoped) != 0;
                m.round = r.read_u64();
            }
            return m;
        }
        default:
            throw Error(ErrorCode::ProtocolError,
                        "unknown message tag: " +
                        std::to_string(static_cast<int>(tag)));
        }
    }();

    // The length prefix already matches the buffer. Bytes the tag did
    // not read make it a different message.
    if (!r.at_end()) {
        throw Error(ErrorCode::ProtocolError, "trailing bytes in message");
    }
    return msg;
}

} // namespace sqlpipe

// ── meta.cpp ────────────────────────────────────────────────────

namespace sqlpipe::detail {

void ensure_meta_table(sqlite3* db) {
    exec(db,
        "CREATE TABLE IF NOT EXISTS _sqlpipe_meta ("
        "  key   TEXT PRIMARY KEY,"
        "  value TEXT NOT NULL"
        ")");

    // Seed seq=0 if not present.
    exec(db,
        "INSERT OR IGNORE INTO _sqlpipe_meta (key, value) "
        "VALUES ('seq', '0')");
}

Seq read_seq(sqlite3* db, const std::string& key) {
    auto stmt = prepare(db,
        "SELECT value FROM _sqlpipe_meta WHERE key=?");
    sqlite3_bind_text(stmt.get(), 1, key.c_str(),
                      static_cast<int>(key.size()), SQLITE_TRANSIENT);
    if (detail::step_row(stmt.get())) {
        return sqlite3_column_int64(stmt.get(), 0);
    }
    return 0;
}

void write_seq(sqlite3* db, Seq seq, const std::string& key) {
    auto stmt = prepare(db,
        "INSERT OR REPLACE INTO _sqlpipe_meta (key, value) VALUES (?, ?)");
    sqlite3_bind_text(stmt.get(), 1, key.c_str(),
                      static_cast<int>(key.size()), SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt.get(), 2, seq);
    step_done(db, stmt.get());
}

SchemaVersion compute_schema_fingerprint(
        sqlite3* db, const std::set<std::string>* filter) {
    auto sql = get_schema_sql(db, filter);

    int err_type;
    char* err_msg = nullptr;

    char* json = sqlift_parse(sql.c_str(), &err_type, &err_msg);
    if (!json) {
        std::string msg = err_msg ? err_msg : "unknown error";
        sqlift_free(err_msg);
        throw Error(ErrorCode::SqliteError,
                    "sqlift_parse failed: " + msg);
    }

    char* hex = sqlift_schema_hash_v1(json, &err_type, &err_msg);
    sqlift_free(json);
    if (!hex) {
        std::string msg = err_msg ? err_msg : "unknown error";
        sqlift_free(err_msg);
        throw Error(ErrorCode::SqliteError,
                    "sqlift_schema_hash failed: " + msg);
    }

    // The v1 hash is the one peers on protocol 7 compute; the wire
    // fingerprint must not change under them. It is blind to UNIQUE
    // constraints and column-level CHECKs.
    //
    // Carry the full structural hash as [algo_id][raw digest bytes]. sqlift
    // returns a hex string of a SHA-256 digest; decode it to raw bytes rather
    // than folding to a fixed-width integer (folding would reintroduce the
    // collisions this fingerprint exists to prevent). The leading algo byte
    // keeps the format open-ended: a future hash change bumps the id + digest
    // and needs no wire/protocol change.
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return 0;
    };
    // A schema with a table older releases hid says so in its first
    // byte. To such a release the fingerprint is then one it does not
    // have, whatever it holds: a mismatch, which is the truth, since it
    // would not replicate the table. Every other schema keeps the byte
    // those releases compute, and matches them as before.
    auto algo = SchemaFingerprintAlgo::SqliftSha256;
    for (const auto& table : get_tracked_tables(db, filter)) {
        if (hidden_before_literal_names(table)) {
            algo = SchemaFingerprintAlgo::SqliftSha256LiteralNames;
        }
    }
    SchemaVersion fp;
    fp.push_back(static_cast<std::uint8_t>(algo));
    for (const char* p = hex; p[0] && p[1]; p += 2) {
        fp.push_back(static_cast<std::uint8_t>(
            (nibble(p[0]) << 4) | nibble(p[1])));
    }
    sqlift_free(hex);
    return fp;
}

SchemaVersion fingerprint_from_sqlift_hex(
        SchemaFingerprintAlgo algo, const char* hex) {
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return 0;
    };
    SchemaVersion fp;
    fp.push_back(static_cast<std::uint8_t>(algo));
    for (const char* p = hex; p[0] && p[1]; p += 2) {
        fp.push_back(static_cast<std::uint8_t>(
            (nibble(p[0]) << 4) | nibble(p[1])));
    }
    return fp;
}

SchemaVersion compute_schema_fingerprint_pg(const sqlift_exec& ex) {
    int err_type = 0;
    char* err_msg = nullptr;
    sqlift_db* sdb = sqlift_db_wrap_exec(SQLIFT_ENGINE_POSTGRES, ex,
                                         &err_type, &err_msg);
    if (!sdb) {
        std::string msg = err_msg ? err_msg : "wrap_exec failed";
        sqlift_free(err_msg);
        throw Error(ErrorCode::SqliteError, "sqlift_db_wrap_exec: " + msg);
    }
    char* json = sqlift_extract(sdb, &err_type, &err_msg);
    sqlift_db_close(sdb);
    if (!json) {
        std::string msg = err_msg ? err_msg : "extract failed";
        sqlift_free(err_msg);
        throw Error(ErrorCode::SqliteError, "sqlift_extract: " + msg);
    }
    char* hex = sqlift_schema_hash_v1(json, &err_type, &err_msg);
    sqlift_free(json);
    if (!hex) {
        std::string msg = err_msg ? err_msg : "hash failed";
        sqlift_free(err_msg);
        throw Error(ErrorCode::SqliteError, "sqlift_schema_hash: " + msg);
    }
    auto fp = fingerprint_from_sqlift_hex(
        SchemaFingerprintAlgo::SqliftPgSha256, hex);
    sqlift_free(hex);
    return fp;
}

// Lowercase-hex rendering of a schema fingerprint, for logs and error text.
std::string fingerprint_hex(const SchemaVersion& fp) {
    static const char digits[] = "0123456789abcdef";
    std::string s;
    s.reserve(fp.size() * 2);
    for (auto b : fp) {
        s.push_back(digits[b >> 4]);
        s.push_back(digits[b & 0x0F]);
    }
    return s;
}

std::string quote_ident(const std::string& name) {
    std::string out;
    out.reserve(name.size() + 2);
    out.push_back('"');
    for (char c : name) {
        if (c == '"') out.push_back('"');
        out.push_back(c);
    }
    out.push_back('"');
    return out;
}

/// The catalogue of the main database, read by PRAGMA statement.
///
/// SQLite also offers each pragma as a table (pragma_table_list,
/// pragma_table_xinfo(...)), and that name is a name like any other: an
/// application table called pragma_table_list is what a query then reads,
/// in place of the catalogue. Every stored table was so classified as not
/// ordinary and a derived scope lost them all (Astra review, 2026-12-15).
/// A PRAGMA statement cannot be taken for anything else, and `main.` says
/// whose catalogue. scripts/check-code.py refuses the table form here.
StmtGuard catalogue(sqlite3* db, const char* pragma, const std::string* of = nullptr) {
    std::string sql = std::string("PRAGMA main.") + pragma;
    if (of) sql += "(" + quote_ident(*of) + ")";
    return prepare(db, sql.c_str());
}

/// Whether a main table's primary key has an index of its own (which a
/// plain INTEGER PRIMARY KEY, the rowid, has not).
bool has_key_index(sqlite3* db, const std::string& table) {
    auto indexes = catalogue(db, "index_list", &table);
    while (step_row(indexes.get())) {
        const auto* origin = sqlite3_column_text(indexes.get(), 3);
        if (origin && same_name(reinterpret_cast<const char*>(origin), "pk")) return true;
    }
    return false;
}

bool is_without_rowid(sqlite3* db, const std::string& table) {
    // A WITHOUT ROWID table will fail when you try to select rowid.
    std::string sql = "SELECT rowid FROM " + quote_ident(table) + " LIMIT 0";
    sqlite3_stmt* raw = nullptr;
    int rc = sqlite3_prepare_v2(db, sql.c_str(), -1, &raw, nullptr);
    if (raw) sqlite3_finalize(raw);
    return rc != SQLITE_OK;
}

std::vector<TableColumn> table_columns(sqlite3* db, const std::string& table) {
    // hidden: 0 for an ordinary column, 2 and 3 for a generated one
    // (virtual and stored), 1 for a hidden column of a virtual table.
    // cid, name, type, notnull, dflt_value, pk, hidden, in cid order.
    constexpr int kName = 1, kType = 2, kPk = 5, kHidden = 6;
    auto stmt = catalogue(db, "table_xinfo", &table);
    std::vector<TableColumn> columns;
    int carried = 0;
    while (step_row(stmt.get())) {
        auto text = [&](int col) {
            auto* s = sqlite3_column_text(stmt.get(), col);
            return std::string(s ? reinterpret_cast<const char*>(s) : "");
        };
        TableColumn c;
        c.name = text(kName);
        c.type = text(kType);
        c.pk = sqlite3_column_int(stmt.get(), kPk);
        c.generated = sqlite3_column_int(stmt.get(), kHidden) != 0;
        if (!c.generated) c.position = carried++;
        columns.push_back(std::move(c));
    }
    return columns;
}

std::vector<ForeignKeyColumn> foreign_keys(sqlite3* db, const std::string& table) {
    // id, seq, table, from, to, ...; in whatever order SQLite lists them.
    constexpr int kId = 0, kSeq = 1, kTable = 2, kFrom = 3, kTo = 4;
    auto stmt = catalogue(db, "foreign_key_list", &table);
    std::vector<std::pair<int, ForeignKeyColumn>> listed;
    while (step_row(stmt.get())) {
        auto text = [&](int col) {
            auto* s = sqlite3_column_text(stmt.get(), col);
            return std::string(s ? reinterpret_cast<const char*>(s) : "");
        };
        listed.push_back({sqlite3_column_int(stmt.get(), kSeq),
                          {sqlite3_column_int(stmt.get(), kId), text(kTable), text(kFrom),
                           text(kTo)}});
    }
    std::stable_sort(listed.begin(), listed.end(), [](const auto& a, const auto& b) {
        return std::pair(a.second.id, a.first) < std::pair(b.second.id, b.first);
    });
    std::vector<ForeignKeyColumn> keys;
    for (auto& [seq, key] : listed) keys.push_back(std::move(key));
    return keys;
}

std::optional<ForeignKeyViolation> foreign_key_violation(
        sqlite3* db, const std::function<bool(const ForeignKeyViolation&)>& counts) {
    // One row for each row that lacks its parent: the child table, the
    // row, the parent as the REFERENCES clause spelled it, the key.
    auto check = prepare(db, "PRAGMA main.foreign_key_check");
    while (step_row(check.get())) {
        auto text = [&](int col) {
            auto* s = sqlite3_column_text(check.get(), col);
            return std::string(s ? reinterpret_cast<const char*>(s) : "");
        };
        ForeignKeyViolation v{text(0), text(2)};
        if (counts(v)) return v;
    }
    return std::nullopt;
}

std::vector<std::string> get_tracked_tables(
        sqlite3* db, const std::set<std::string>* filter,
        const LogCallback* on_log) {
    const NameSet wanted = filter ? name_set(*filter) : NameSet{};
    auto stmt = prepare(db,
        "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name");

    std::vector<std::string> tables;
    while (detail::step_row(stmt.get())) {
        std::string name(reinterpret_cast<const char*>(
            sqlite3_column_text(stmt.get(), 0)));
        if (reserved_table(name)) continue;

        // Skip tables not in the filter (if provided).
        if (filter && !wanted.contains(name)) {
            continue;
        }

        // Inspect the primary key. Diff sync identifies rows by rowid, which
        // is only stable across databases when the PK is a single INTEGER
        // PRIMARY KEY (a rowid alias).
        int pk_count = 0;
        std::string pk_type;
        bool rowid_column = false;  // a column named rowid that is not the key
        for (const auto& column : table_columns(db, name)) {
            if (column.pk > 0) {
                ++pk_count;
                pk_type = column.type;
            } else if (same_name(column.name, "rowid")) {
                // Generated columns too: one named rowid hides the rowid
                // as an ordinary one does.
                rowid_column = true;
            }
        }

        if (pk_count == 0) {
            SQLPIPE_LOG(on_log ? *on_log : LogCallback{}, LogLevel::Warn,
                       "table '{}' has no explicit PRIMARY KEY, skipping", name);
            continue;
        }

        // Reject WITHOUT ROWID tables.
        if (is_without_rowid(db, name)) {
            throw Error(ErrorCode::WithoutRowidTable,
                        "table '" + name + "' uses WITHOUT ROWID (not supported)");
        }

        // Reject tables whose PK is not an INTEGER PRIMARY KEY rowid alias
        // (a composite PK, or a single PK column not declared exactly
        // "INTEGER"). For those the rowid is assigned independently per
        // database, so rowid-keyed diff sync would conflate distinct logical
        // rows and silently diverge / lose data. Fail closed at construction.
        for (auto& ch : pk_type) {
            if (ch >= 'a' && ch <= 'z') ch = static_cast<char>(ch - 32);
        }
        if (pk_count != 1 || pk_type != "INTEGER") {
            throw Error(ErrorCode::WithoutRowidTable,
                        "table '" + name + "' primary key is not an INTEGER "
                        "PRIMARY KEY rowid alias (not supported)");
        }

        // INTEGER PRIMARY KEY DESC is not a rowid alias. SQLite keeps the
        // declared key apart from the physical rowid, while changesets,
        // deletes, and bucket hashes all use that rowid. Two databases then
        // store one logical row under different rowids and a diff inserts a
        // second row. Treating the logical key as the identity would change
        // which bucket ranges go on the wire, so the table is refused.
        // A plain INTEGER PRIMARY KEY has no sqlite_autoindex; only a
        // descending key shows up here with desc set.
        // index_list: seq, name, unique, origin, partial.
        // index_xinfo: seqno, cid, name, desc, coll, key.
        constexpr int kIndexName = 1, kOrigin = 3, kDesc = 3, kKey = 5;
        auto idx_stmt = catalogue(db, "index_list", &name);
        while (detail::step_row(idx_stmt.get())) {
            const auto* idx_name = sqlite3_column_text(idx_stmt.get(), kIndexName);
            const auto* origin = sqlite3_column_text(idx_stmt.get(), kOrigin);
            if (!idx_name || !origin ||
                !same_name(reinterpret_cast<const char*>(origin), "pk")) {
                continue;
            }
            const std::string index(reinterpret_cast<const char*>(idx_name));
            auto info = catalogue(db, "index_xinfo", &index);
            while (detail::step_row(info.get())) {
                if (sqlite3_column_int(info.get(), kKey) == 0) continue;
                if (sqlite3_column_int(info.get(), kDesc) != 0) {
                    throw Error(ErrorCode::WithoutRowidTable,
                                "table '" + name + "' primary key is not an "
                                "INTEGER PRIMARY KEY rowid alias (descending "
                                "keys are not supported)");
                }
            }
        }

        // A column named rowid hides the rowid: `SELECT rowid` reads the
        // column, and every hash, delete and seek by rowid reads the wrong
        // thing (Astra review, 2026-12-14). Unless it is the key itself,
        // which is then the rowid.
        if (rowid_column) {
            throw Error(ErrorCode::UnsupportedTable,
                        "table '" + name + "' has a column named rowid that is "
                        "not its INTEGER PRIMARY KEY; it hides the rowid sqlpipe "
                        "identifies rows by (rename the column)");
        }

        tables.push_back(std::move(name));
    }

    return tables;
}

std::string get_schema_sql(
        sqlite3* db, const std::set<std::string>* filter) {
    auto tables = get_tracked_tables(db, filter);
    std::string sql;
    for (const auto& t : tables) {
        if (!sql.empty()) sql += ";\n";
        sql += get_table_create_sql(db, t);
    }
    if (!sql.empty()) sql += ";";
    return sql;
}

// Remove sqlpipe's own objects (`_sqlpipe_*`) from an extracted sqlift schema
// so a migration plan never drops or rebuilds them.
void strip_own_objects(nlohmann::json& schema) {
    auto own = [](const std::string& name) { return reserved_table(name); };
    for (const char* section : {"tables", "indexes", "views", "triggers"}) {
        if (!schema.contains(section) || !schema[section].is_object()) continue;
        auto& entries = schema[section];
        for (auto it = entries.begin(); it != entries.end();) {
            bool drop = own(it.key());
            if (!drop && it->is_object() && it->contains("table_name") &&
                (*it)["table_name"].is_string()) {
                drop = own((*it)["table_name"].get<std::string>());
            }
            it = drop ? entries.erase(it) : std::next(it);
        }
    }
}

/// sqlift records a schema hash after every migration and refuses the
/// next one ("drift") unless the database still hashes the same. Its hash
/// covers every table except its own state table, so sqlpipe's
/// bookkeeping (_sqlpipe_meta, created when a Master or Replica attaches,
/// after the app schema was first migrated) looks like drift to the next
/// migration of every existing store. When the stored hash equals the
/// database's hash with sqlpipe's own objects left out, those objects are
/// the only difference: record the full hash so sqlift proceeds. Any other
/// difference leaves the stored hash alone and sqlift still refuses it.
void reconcile_schema_hash(sqlite3* db) {
    std::string stored;
    {
        sqlite3_stmt* raw = nullptr;
        if (sqlite3_prepare_v2(db,
                "SELECT value FROM _sqlift_state WHERE key='schema_hash'",
                -1, &raw, nullptr) != SQLITE_OK) {
            sqlite3_finalize(raw);
            return;  // never migrated by sqlift: nothing recorded to reconcile
        }
        StmtGuard stmt(raw);
        if (!detail::step_row(stmt.get())) return;
        auto* text = sqlite3_column_text(stmt.get(), 0);
        if (!text) return;
        stored = reinterpret_cast<const char*>(text);
    }
    if (stored.empty()) return;

    sqlift_db* sdb = sqlift_db_wrap(db);
    if (!sdb) return;
    int err_type = 0;
    char* err_msg = nullptr;
    char* schema_json = sqlift_extract(sdb, &err_type, &err_msg);
    sqlift_db_close(sdb);
    if (!schema_json) {
        sqlift_free(err_msg);
        return;  // sqlift_apply will report the same failure
    }
    auto hash_of = [](const char* json) -> std::string {
        int et = 0;
        char* em = nullptr;
        char* hex = sqlift_schema_hash(json, &et, &em);
        if (!hex) {
            sqlift_free(em);
            return {};
        }
        std::string out(hex);
        sqlift_free(hex);
        return out;
    };
    std::string full = hash_of(schema_json);
    nlohmann::json schema = nlohmann::json::parse(schema_json, nullptr, false);
    sqlift_free(schema_json);
    if (full.empty() || full == stored || schema.is_discarded()) return;

    strip_own_objects(schema);
    if (hash_of(schema.dump().c_str()) != stored) return;

    sqlite3_stmt* raw = nullptr;
    if (sqlite3_prepare_v2(db,
            "UPDATE _sqlift_state SET value=? WHERE key='schema_hash'",
            -1, &raw, nullptr) != SQLITE_OK) {
        sqlite3_finalize(raw);
        return;
    }
    StmtGuard update(raw);
    sqlite3_bind_text(update.get(), 1, full.c_str(),
                      static_cast<int>(full.size()), SQLITE_TRANSIENT);
    step_done(db, update.get());
}

std::string get_adoptable_schema_sql(
        sqlite3* db, const std::set<std::string>* filter) {
    auto tables = get_tracked_tables(db, filter);
    // tbl_name is the table as the statement spelled it: for a trigger,
    // as CREATE TRIGGER did.
    const NameSet tracked(tables.begin(), tables.end());
    // sqlite_master keeps creation order, which is an order the statements
    // can be replayed in.
    auto stmt = prepare(db,
        "SELECT type, tbl_name, sql, name FROM sqlite_master "
        "WHERE sql IS NOT NULL ORDER BY rowid");
    std::string sql;
    while (detail::step_row(stmt.get())) {
        auto text = [&](int col) {
            auto* t = sqlite3_column_text(stmt.get(), col);
            return std::string(t ? reinterpret_cast<const char*>(t) : "");
        };
        const std::string type = text(0), table = text(1);
        if (reserved_table(text(3)) || reserved_table(table)) continue;
        // A view belongs to no one table, so it travels only when every
        // table does.
        const bool wanted = type == "view" ? filter == nullptr
                                           : tracked.contains(table);
        if (!wanted) continue;
        sql += text(2);
        sql += ";\n";
    }
    return sql;
}

bool auto_migrate_schema(sqlite3* db, const std::string& remote_schema_sql,
                         const std::set<std::string>* filter,
                         const LogCallback& on_log) {
    int err_type = 0;
    char* err_msg = nullptr;
    auto fail = [&](const char* what) {
        SQLPIPE_LOG(on_log, LogLevel::Error, "adopt schema: {}: {}",
                    what, err_msg ? err_msg : "unknown");
        sqlift_free(err_msg);
        return false;
    };

    char* parsed = sqlift_parse(remote_schema_sql.c_str(), &err_type, &err_msg);
    if (!parsed) return fail("the master's schema does not parse");
    auto desired = nlohmann::json::parse(parsed, nullptr, false);
    sqlift_free(parsed);

    sqlift_db* sdb = sqlift_db_wrap(db);
    char* extracted = sqlift_extract(sdb, &err_type, &err_msg);
    if (!extracted) {
        sqlift_db_close(sdb);
        return fail("cannot read the local schema");
    }
    auto current = nlohmann::json::parse(extracted, nullptr, false);
    sqlift_free(extracted);
    if (desired.is_discarded() || current.is_discarded()) {
        sqlift_db_close(sdb);
        SQLPIPE_LOG(on_log, LogLevel::Error, "adopt schema: invalid schema JSON");
        return false;
    }
    strip_own_objects(current);

    // Only what this replica takes from the master may change (T125). A
    // table outside the filter belongs to someone else: to this side of a
    // Peer, or to the application. It, its indexes and its triggers are
    // left out of both sides of the comparison, so no plan can touch them.
    // Views span tables, so under a filter they are left alone too.
    auto restrict_to = [&](nlohmann::json& schema) {
        if (!filter) return;
        const NameSet wanted = name_set(*filter);
        auto keep = [&](const std::string& table) { return wanted.contains(table); };
        if (schema.contains("tables") && schema["tables"].is_object()) {
            auto& tables = schema["tables"];
            for (auto it = tables.begin(); it != tables.end();) {
                it = keep(it.key()) ? std::next(it) : tables.erase(it);
            }
        }
        for (const char* section : {"indexes", "triggers"}) {
            if (!schema.contains(section) || !schema[section].is_object()) continue;
            auto& entries = schema[section];
            for (auto it = entries.begin(); it != entries.end();) {
                const bool mine = it->is_object() && it->contains("table_name") &&
                    (*it)["table_name"].is_string() &&
                    keep((*it)["table_name"].get<std::string>());
                it = mine ? std::next(it) : entries.erase(it);
            }
        }
        schema["views"] = nlohmann::json::object();
    };
    restrict_to(current);
    restrict_to(desired);

    // A master on protocol 7 sends its tables only. Reading that as "no
    // indexes, views or triggers" would drop the replica's.
    auto empty = [&](const char* section) {
        return !desired.contains(section) || desired[section].empty();
    };
    if (empty("indexes") && empty("views") && empty("triggers")) {
        for (const char* section : {"indexes", "views", "triggers"}) {
            current[section] = nlohmann::json::object();
        }
    }

    char* plan = sqlift_diff(current.dump().c_str(), desired.dump().c_str(),
                             &err_type, &err_msg);
    if (!plan) {
        sqlift_db_close(sdb);
        return fail("cannot plan the migration");
    }
    // The master is the authority for these tables, so every kind of
    // change is allowed, drops included.
    reconcile_schema_hash(db);
    int rc = sqlift_apply(sdb, plan, {.allow = SQLIFT_ALLOW_ALL},
                          &err_type, &err_msg);
    if (rc != 0) {
        SQLPIPE_LOG(on_log, LogLevel::Error,
                    "adopt schema: migration failed [sqlift err_type={}]: {} | plan={}",
                    err_type, err_msg ? err_msg : "unknown", plan);
        sqlift_free(err_msg);
    } else {
        SQLPIPE_LOG(on_log, LogLevel::Info,
                    "adopt schema: migrated to match the master");
    }
    sqlift_free(plan);
    sqlift_db_close(sdb);
    return rc == 0;
}

std::string get_table_create_sql(sqlite3* db, const std::string& table) {
    auto stmt = prepare(db,
        "SELECT sql FROM sqlite_master WHERE type='table' AND name=?");
    sqlite3_bind_text(stmt.get(), 1, table.c_str(),
                      static_cast<int>(table.size()), SQLITE_TRANSIENT);
    if (detail::step_row(stmt.get())) {
        return reinterpret_cast<const char*>(sqlite3_column_text(stmt.get(), 0));
    }
    throw Error(ErrorCode::SqliteError,
                "table '" + table + "' not found in sqlite_master");
}

} // namespace sqlpipe::detail

// ── hash.cpp ────────────────────────────────────────────────────

namespace sqlpipe::detail {

namespace {
constexpr std::uint64_t kFnv64Offset = 14695981039346656037ULL;
constexpr std::uint64_t kFnv64Prime  = 1099511628211ULL;

inline void fnv64_byte(std::uint64_t& hash, std::uint8_t b) {
    hash ^= b;
    hash *= kFnv64Prime;
}

inline void fnv64_bytes(std::uint64_t& hash,
                        const void* data, std::size_t len) {
    auto* p = static_cast<const std::uint8_t*>(data);
    for (std::size_t i = 0; i < len; ++i) {
        fnv64_byte(hash, p[i]);
    }
}
} // namespace

/// Feed a Value into a running FNV-1a hash (type-tagged, same encoding as hash_row).
inline void hash_value(std::uint64_t& hash, const Value& v) {
    std::visit([&](const auto& val) {
        using T = std::decay_t<decltype(val)>;
        if constexpr (std::is_same_v<T, std::monostate>) {
            fnv64_byte(hash, 0x00);
        } else if constexpr (std::is_same_v<T, std::int64_t>) {
            fnv64_byte(hash, 0x01);
            auto u = static_cast<std::uint64_t>(val);
            std::uint8_t bytes[8];
            for (int j = 0; j < 8; ++j)
                bytes[j] = static_cast<std::uint8_t>(u >> (j * 8));
            fnv64_bytes(hash, bytes, 8);
        } else if constexpr (std::is_same_v<T, double>) {
            fnv64_byte(hash, 0x02);
            std::uint8_t bytes[8];
            std::memcpy(bytes, &val, 8);
            fnv64_bytes(hash, bytes, 8);
        } else if constexpr (std::is_same_v<T, std::string>) {
            fnv64_byte(hash, 0x03);
            std::uint32_t ulen = static_cast<std::uint32_t>(val.size());
            std::uint8_t lenbytes[4];
            for (int j = 0; j < 4; ++j)
                lenbytes[j] = static_cast<std::uint8_t>(ulen >> (j * 8));
            fnv64_bytes(hash, lenbytes, 4);
            fnv64_bytes(hash, val.data(), val.size());
        } else if constexpr (std::is_same_v<T, std::vector<std::uint8_t>>) {
            fnv64_byte(hash, 0x04);
            std::uint32_t ulen = static_cast<std::uint32_t>(val.size());
            std::uint8_t lenbytes[4];
            for (int j = 0; j < 4; ++j)
                lenbytes[j] = static_cast<std::uint8_t>(ulen >> (j * 8));
            fnv64_bytes(hash, lenbytes, 4);
            fnv64_bytes(hash, val.data(), val.size());
        }
    }, v);
}

std::uint64_t hash_row(sqlite3_stmt* stmt, int ncols) {
    std::uint64_t hash = kFnv64Offset;

    for (int i = 0; i < ncols; ++i) {
        int type = sqlite3_column_type(stmt, i);
        switch (type) {
        case SQLITE_NULL:
            fnv64_byte(hash, 0x00);
            break;
        case SQLITE_INTEGER: {
            fnv64_byte(hash, 0x01);
            auto val = sqlite3_column_int64(stmt, i);
            auto u = static_cast<std::uint64_t>(val);
            std::uint8_t bytes[8];
            for (int j = 0; j < 8; ++j)
                bytes[j] = static_cast<std::uint8_t>(u >> (j * 8));
            fnv64_bytes(hash, bytes, 8);
            break;
        }
        case SQLITE_FLOAT: {
            fnv64_byte(hash, 0x02);
            double val = sqlite3_column_double(stmt, i);
            std::uint8_t bytes[8];
            std::memcpy(bytes, &val, 8);
            fnv64_bytes(hash, bytes, 8);
            break;
        }
        case SQLITE_TEXT: {
            fnv64_byte(hash, 0x03);
            int len = sqlite3_column_bytes(stmt, i);
            std::uint32_t ulen = static_cast<std::uint32_t>(len);
            std::uint8_t lenbytes[4];
            for (int j = 0; j < 4; ++j)
                lenbytes[j] = static_cast<std::uint8_t>(ulen >> (j * 8));
            fnv64_bytes(hash, lenbytes, 4);
            fnv64_bytes(hash, sqlite3_column_text(stmt, i),
                        static_cast<std::size_t>(len));
            break;
        }
        case SQLITE_BLOB: {
            fnv64_byte(hash, 0x04);
            int len = sqlite3_column_bytes(stmt, i);
            std::uint32_t ulen = static_cast<std::uint32_t>(len);
            std::uint8_t lenbytes[4];
            for (int j = 0; j < 4; ++j)
                lenbytes[j] = static_cast<std::uint8_t>(ulen >> (j * 8));
            fnv64_bytes(hash, lenbytes, 4);
            fnv64_bytes(hash, sqlite3_column_blob(stmt, i),
                        static_cast<std::size_t>(len));
            break;
        }
        default:
            fnv64_byte(hash, 0x00);
            break;
        }
    }
    return hash;
}

std::uint64_t hash_bucket_entry(std::int64_t rowid, std::uint64_t row_hash) {
    std::uint64_t hash = kFnv64Offset;
    auto u = static_cast<std::uint64_t>(rowid);
    std::uint8_t bytes[8];
    for (int i = 0; i < 8; ++i)
        bytes[i] = static_cast<std::uint8_t>(u >> (i * 8));
    fnv64_bytes(hash, bytes, 8);
    for (int i = 0; i < 8; ++i)
        bytes[i] = static_cast<std::uint8_t>(row_hash >> (i * 8));
    fnv64_bytes(hash, bytes, 8);
    return hash;
}

struct WritableColumns {
    std::string names;
    std::string definitions;
};

WritableColumns writable_columns(sqlite3* db, const std::string& table) {
    WritableColumns columns;
    for (const auto& column : table_columns(db, table)) {
        if (column.generated) continue;
        if (!columns.names.empty()) {
            columns.names += ", ";
            columns.definitions += ", ";
        }
        auto name = quote_ident(column.name);
        columns.names += name;
        columns.definitions += name;
        if (column.pk != 0) {
            columns.definitions += " INTEGER PRIMARY KEY";
        }
    }
    if (columns.names.empty()) {
        throw Error(ErrorCode::SqliteError, "table '" + table + "' has no writable columns");
    }
    return columns;
}

std::vector<RowHashInfo> compute_row_hashes(
        sqlite3* db, const std::string& table,
        std::int64_t lo, std::int64_t hi, const std::string* where) {
    auto columns = writable_columns(db, table);
    std::string sql = "SELECT rowid, " + columns.names + " FROM " + quote_ident(table) +
                      " WHERE rowid >= ? AND rowid <= ?" +
                      (where ? " AND (" + *where + ")" : "") + " ORDER BY rowid";
    auto stmt = prepare(db, sql.c_str());
    sqlite3_bind_int64(stmt.get(), 1, lo);
    sqlite3_bind_int64(stmt.get(), 2, hi);

    int ncols = sqlite3_column_count(stmt.get());

    std::vector<RowHashInfo> result;
    while (detail::step_row(stmt.get())) {
        std::int64_t rowid = sqlite3_column_int64(stmt.get(), 0);
        // Hash columns 1..ncols-1 (skip the rowid column at position 0).
        std::uint64_t h = kFnv64Offset;
        for (int c = 1; c < ncols; ++c) {
            int type = sqlite3_column_type(stmt.get(), c);
            switch (type) {
            case SQLITE_NULL:
                fnv64_byte(h, 0x00);
                break;
            case SQLITE_INTEGER: {
                fnv64_byte(h, 0x01);
                auto val = sqlite3_column_int64(stmt.get(), c);
                auto u = static_cast<std::uint64_t>(val);
                std::uint8_t bytes[8];
                for (int j = 0; j < 8; ++j)
                    bytes[j] = static_cast<std::uint8_t>(u >> (j * 8));
                fnv64_bytes(h, bytes, 8);
                break;
            }
            case SQLITE_FLOAT: {
                fnv64_byte(h, 0x02);
                double val = sqlite3_column_double(stmt.get(), c);
                std::uint8_t bytes[8];
                std::memcpy(bytes, &val, 8);
                fnv64_bytes(h, bytes, 8);
                break;
            }
            case SQLITE_TEXT: {
                fnv64_byte(h, 0x03);
                int len = sqlite3_column_bytes(stmt.get(), c);
                std::uint32_t ulen = static_cast<std::uint32_t>(len);
                std::uint8_t lenbytes[4];
                for (int j = 0; j < 4; ++j)
                    lenbytes[j] = static_cast<std::uint8_t>(ulen >> (j * 8));
                fnv64_bytes(h, lenbytes, 4);
                fnv64_bytes(h, sqlite3_column_text(stmt.get(), c),
                            static_cast<std::size_t>(len));
                break;
            }
            case SQLITE_BLOB: {
                fnv64_byte(h, 0x04);
                int len = sqlite3_column_bytes(stmt.get(), c);
                std::uint32_t ulen = static_cast<std::uint32_t>(len);
                std::uint8_t lenbytes[4];
                for (int j = 0; j < 4; ++j)
                    lenbytes[j] = static_cast<std::uint8_t>(ulen >> (j * 8));
                fnv64_bytes(h, lenbytes, 4);
                fnv64_bytes(h, sqlite3_column_blob(stmt.get(), c),
                            static_cast<std::size_t>(len));
                break;
            }
            default:
                fnv64_byte(h, 0x00);
                break;
            }
        }
        result.push_back({rowid, h});
    }
    return result;
}

// A diff the replica's tables refuse: a row breaks one of their constraints,
// or the rows as a whole leave a foreign key without its parent. The only
// failure that says the rows are at fault, and so the only one for which a
// replica empties its tables and starts again from nothing. Anything else
// (I/O, an interrupt, a commit hook, an application callback) is a plain
// Error and leaves the rows as they were (Astra review, 2026-12-14).
struct RowsRejected : Error {
    using Error::Error;
};

// Disable trigger programs, including DELETE and RAISE bodies, without
// replacing the caller's authorizer. Since SQLite 3.35 this setting leaves
// TEMP triggers enabled. Refuse that connection rather than silently replay
// one during apply; the caller can remove it before resetting/retrying.
struct IgnoreTriggerWrites {
    sqlite3* db;
    int was_enabled = 0;
    explicit IgnoreTriggerWrites(sqlite3* db_) : db(db_) {
        auto stmt = prepare(db,
            "SELECT 1 FROM sqlite_temp_master WHERE type = 'trigger' LIMIT 1");
        if (step_row(stmt.get())) {
            throw Error(ErrorCode::InvalidState,
                        "replication apply does not support TEMP triggers");
        }
        int rc = sqlite3_db_config(db, SQLITE_DBCONFIG_ENABLE_TRIGGER, -1, &was_enabled);
        if (rc == SQLITE_OK) {
            rc = sqlite3_db_config(db, SQLITE_DBCONFIG_ENABLE_TRIGGER, 0, nullptr);
        }
        if (rc != SQLITE_OK) {
            throw Error(ErrorCode::SqliteError,
                        std::string("disable triggers: ") + sqlite3_errmsg(db));
        }
    }
    ~IgnoreTriggerWrites() {
        sqlite3_db_config(db, SQLITE_DBCONFIG_ENABLE_TRIGGER, was_enabled, nullptr);
    }
    IgnoreTriggerWrites(const IgnoreTriggerWrites&) = delete;
    IgnoreTriggerWrites& operator=(const IgnoreTriggerWrites&) = delete;
};

void require_positive_bucket_size(std::int64_t bucket_size) {
    if (bucket_size <= 0) {
        throw Error(ErrorCode::InvalidState, "bucket_size must be positive");
    }
}

// Toward-zero division is not floor division for a negative rowid.
// (n - d + 1) / d matches this for ordinary values and overflows near
// INT64_MIN. d is positive.
std::int64_t floor_div_bucket(std::int64_t n, std::int64_t d) {
    auto q = n / d;
    if (n % d != 0 && n < 0) --q;
    return q;
}

// k * size overflows when the bucket start is not representable. Saturate
// at the int64 ends rather than wrapping to a span that contains no rows.
std::int64_t saturating_mul_bucket(std::int64_t k, std::int64_t size) {
    if (k > 0 && k > std::numeric_limits<std::int64_t>::max() / size) {
        return std::numeric_limits<std::int64_t>::max();
    }
    if (k < 0 && k < std::numeric_limits<std::int64_t>::min() / size) {
        return std::numeric_limits<std::int64_t>::min();
    }
    return k * size;
}

// blo + (size - 1) overflows for a rowid near INT64_MAX when size is not a
// power of two. A wrapped upper bound is negative and the BETWEEN matches
// nothing, so both sides omit the bucket and a diff reports the row in sync.
std::int64_t bucket_hi_inclusive(std::int64_t blo, std::int64_t size) {
    // When the mathematical start is below INT64_MIN, blo was clipped.
    // Keep the original upper edge rather than shifting the whole bucket
    // upward and overlapping the next bucket.
    constexpr auto min = std::numeric_limits<std::int64_t>::min();
    if (blo == min && min % size != 0) return min - (min % size) - 1;
    auto span = size - 1;
    if (blo >= 0 && blo > std::numeric_limits<std::int64_t>::max() - span) {
        return std::numeric_limits<std::int64_t>::max();
    }
    return blo + span;
}

// Buckets are found from the rows that exist: each step seeks the first
// row past the bucket just hashed, so the cost follows the number of rows,
// never the span of the keys. Walking every bucket from the smallest rowid
// to the largest hung a first sync on a key near 2^52 (2^42 empty buckets).
std::vector<BucketInfo> compute_table_buckets(
        sqlite3* db, const std::string& table, std::int64_t bucket_size) {
    require_positive_bucket_size(bucket_size);
    auto first = prepare(db, ("SELECT MIN(rowid) FROM " + quote_ident(table)).c_str());
    auto next = prepare(db, ("SELECT MIN(rowid) FROM " + quote_ident(table) +
                             " WHERE rowid > ?").c_str());
    std::vector<BucketInfo> buckets;
    sqlite3_stmt* seek = first.get();
    for (;;) {
        if (!detail::step_row(seek) ||
            sqlite3_column_type(seek, 0) == SQLITE_NULL) {
            break;  // no row past the last bucket
        }
        std::int64_t rid = sqlite3_column_int64(seek, 0);
        sqlite3_reset(seek);
        std::int64_t blo = saturating_mul_bucket(floor_div_bucket(rid, bucket_size),
                                                 bucket_size);
        std::int64_t bhi = bucket_hi_inclusive(blo, bucket_size);

        auto rows = compute_row_hashes(db, table, blo, bhi);
        std::uint64_t bucket_hash = 0;
        for (const auto& row : rows) {
            bucket_hash ^= hash_bucket_entry(row.rowid, row.hash);
        }
        buckets.push_back({blo, bhi, bucket_hash,
                           static_cast<std::int64_t>(rows.size())});
        if (bhi == std::numeric_limits<std::int64_t>::max()) break;
        seek = next.get();
        sqlite3_bind_int64(seek, 1, bhi);
    }
    return buckets;
}

std::vector<BucketHashEntry> compute_all_buckets(
        sqlite3* db, const std::set<std::string>* filter,
        std::int64_t bucket_size) {
    require_positive_bucket_size(bucket_size);
    auto tables = get_tracked_tables(db, filter);
    std::vector<BucketHashEntry> result;
    for (const auto& table : tables) {
        auto buckets = compute_table_buckets(db, table, bucket_size);
        for (auto& b : buckets) {
            result.push_back(BucketHashEntry{
                table, b.lo, b.hi, b.hash, b.count});
        }
    }
    return result;
}

// ── Incremental bucket hashes ───────────────────────────────────
//
// A converge hashes every row of every tracked table on both sides, even
// when nothing changed. BucketCache keeps the bucket hashes from the last
// computation and a session that records which rows this connection has
// written since, so the next computation rehashes only the buckets those
// rows fall in.
//
// The cache is derived state. Anything it cannot account for throws it
// away and the next computation is a full one:
//   - a commit by another connection (PRAGMA data_version moved);
//   - a schema change (PRAGMA schema_version moved);
//   - a computation inside an open transaction or savepoint, whose rows
//     may yet be rolled back, which no session reports. Such a call reads
//     the tables in full and leaves the cache as it was;
//   - a tracker that has grown past kMaxTrackerBytes.
// A new Master or Replica starts with no cache.
//
// A master also keeps the hashes of the rows a scope admits, one entry per
// (table, predicate). Such an entry is dropped when any table its
// predicate follows is written, since that can move rows in or out of
// scope without their being written; a write to its own table rehashes
// the buckets written, through the predicate.
struct ScopeSql;

class BucketCache {
public:
    /// Scoped entries kept at most; the least recently used go first.
    static constexpr std::size_t kMaxScopedEntries = 256;

    /// What compute_scoped_buckets returns, for the same arguments.
    std::vector<BucketHashEntry> scoped(
            sqlite3* db, const std::set<std::string>* filter,
            const ScopeSql& scope, std::int64_t bucket_size, bool incremental);

    /// The tracker holds the old values of every row written since the last
    /// computation. Past this much, rehashing everything is the cheaper way
    /// to find out what changed.
    static constexpr sqlite3_int64 kMaxTrackerBytes = 8 * 1024 * 1024;

    /// Rows read and hashed for bucket hashes since construction.
    std::uint64_t rows_hashed = 0;
    /// Computations that read every tracked row.
    std::uint64_t full_scans = 0;

    /// What compute_all_buckets returns, for the same arguments.
    std::vector<BucketHashEntry> all(
            sqlite3* db, const std::set<std::string>* filter,
            std::int64_t bucket_size, bool incremental) {
        require_positive_bucket_size(bucket_size);
        if (!incremental || sqlite3_get_autocommit(db) == 0) {
            if (!incremental) drop();
            auto result = compute_all_buckets(db, filter, bucket_size);
            for (const auto& b : result) {
                rows_hashed += static_cast<std::uint64_t>(b.row_count);
            }
            ++full_scans;
            return result;
        }

        sync(db, bucket_size);
        if (!whole_) {
            tables_.clear();
            for (const auto& table : get_tracked_tables(db, filter)) {
                auto& buckets = tables_.emplace_back(table, Buckets{}).second;
                for (const auto& b : compute_table_buckets(db, table, bucket_size)) {
                    rows_hashed += static_cast<std::uint64_t>(b.count);
                    buckets[floor_div_bucket(b.lo, bucket_size)] = b;
                }
            }
            ++full_scans;
            whole_ = true;
        } else {
            for (auto& [table, buckets] : tables_) {
                auto it = pending_.find(table);
                if (it == pending_.end()) continue;
                for (auto k : it->second) {
                    rehash(db, table, nullptr, k, bucket_size, buckets);
                }
            }
        }
        pending_.clear();
        start_tracker(db);

        std::vector<BucketHashEntry> result;
        for (const auto& [table, buckets] : tables_) {
            for (const auto& [k, b] : buckets) {
                result.push_back(BucketHashEntry{table, b.lo, b.hi, b.hash, b.count});
            }
        }
        return result;
    }

    /// Forget everything. The next computation reads every row.
    void drop() {
        tracker_ = SessionGuard{};
        tables_.clear();
        pending_.clear();
        scoped_.clear();
        whole_ = false;
        valid_ = false;
    }

    /// Call after writing through the connection: gives the cache up once
    /// keeping track of the writes costs more than it will save.
    void trim() {
        if (tracker_.get() &&
            sqlite3session_memory_used(tracker_.get()) > kMaxTrackerBytes) {
            drop();
        }
    }

private:
    using Buckets = std::map<std::int64_t, BucketInfo>;  // by bucket index

    static std::int64_t pragma_int(sqlite3* db, const char* sql) {
        auto stmt = prepare(db, sql);
        if (!detail::step_row(stmt.get())) {
            throw Error(ErrorCode::SqliteError, sqlite3_errmsg(db));
        }
        return sqlite3_column_int64(stmt.get(), 0);
    }

    /// One kept scoped table: the buckets of the rows `where` admits.
    struct ScopedEntry {
        Buckets buckets;
        /// The tables its predicate follows, directly or through others.
        std::set<std::string> parents;
        /// Buckets written since they were last hashed.
        std::set<std::int64_t> pending;
        std::uint64_t used = 0;
    };

    /// Bring the cache up to the database as it is now: drop it if
    /// something it cannot account for happened, otherwise note which
    /// buckets this connection has written since the last call.
    void sync(sqlite3* db, std::int64_t bucket_size) {
        // Read both versions before any row: a foreign commit that lands
        // while the rows are being read then shows up on the next call.
        auto data_version = pragma_int(db, "PRAGMA data_version");
        auto schema_version = pragma_int(db, "PRAGMA schema_version");
        if (valid_ && (data_version != data_version_ ||
                       schema_version != schema_version_ ||
                       bucket_size != bucket_size_)) {
            drop();
        }
        if (!valid_) {
            data_version_ = data_version;
            schema_version_ = schema_version;
            bucket_size_ = bucket_size;
            valid_ = true;
            return;
        }
        for (auto& [table, dirty] : take_dirty(db, bucket_size)) {
            if (whole_) pending_[table].insert(dirty.begin(), dirty.end());
            for (auto it = scoped_.begin(); it != scoped_.end();) {
                if (it->second.parents.contains(table)) {
                    it = scoped_.erase(it);
                    continue;
                }
                if (it->first.first == table) {
                    it->second.pending.insert(dirty.begin(), dirty.end());
                }
                ++it;
            }
        }
    }

    /// Hash bucket `k` of `table` again, through `where` if given.
    void rehash(sqlite3* db, const std::string& table, const std::string* where,
                std::int64_t k, std::int64_t bucket_size, Buckets& buckets) {
        auto blo = saturating_mul_bucket(k, bucket_size);
        auto bhi = bucket_hi_inclusive(blo, bucket_size);
        auto rows = compute_row_hashes(db, table, blo, bhi, where);
        rows_hashed += rows.size();
        if (rows.empty()) {
            buckets.erase(k);
            return;
        }
        std::uint64_t hash = 0;
        for (const auto& row : rows) {
            hash ^= hash_bucket_entry(row.rowid, row.hash);
        }
        buckets[k] = BucketInfo{blo, bhi, hash, static_cast<std::int64_t>(rows.size())};
    }

    void start_tracker(sqlite3* db) {
        tracker_ = SessionGuard{};
        sqlite3_session* raw = nullptr;
        int rc = sqlite3session_create(db, "main", &raw);
        if (rc != SQLITE_OK) {
            throw Error(ErrorCode::SqliteError,
                        std::string("sqlite3session_create: ") + sqlite3_errmsg(db));
        }
        tracker_ = SessionGuard(raw);
        std::set<std::string> watched;
        for (const auto& [table, buckets] : tables_) watched.insert(table);
        for (const auto& [key, entry] : scoped_) {
            watched.insert(key.first);
            watched.insert(entry.parents.begin(), entry.parents.end());
        }
        for (const auto& table : watched) {
            rc = sqlite3session_attach(raw, table.c_str());
            if (rc != SQLITE_OK) {
                throw Error(ErrorCode::SqliteError,
                            std::string("sqlite3session_attach: ") + sqlite3_errmsg(db));
            }
        }
    }

    /// The buckets holding a row written since the tracker was started.
    /// A row whose write was undone is not reported: its hash is unchanged.
    std::map<std::string, std::set<std::int64_t>> take_dirty(
            sqlite3* db, std::int64_t bucket_size) {
        std::map<std::string, std::set<std::int64_t>> dirty;
        if (!tracker_.get()) return dirty;
        int n = 0;
        void* p = nullptr;
        int rc = sqlite3session_patchset(tracker_.get(), &n, &p);
        struct Free {
            void* p;
            ~Free() { sqlite3_free(p); }
        } free_blob{p};
        if (rc != SQLITE_OK) {
            throw Error(ErrorCode::SqliteError,
                        std::string("sqlite3session_patchset: ") + sqlite3_errmsg(db));
        }
        if (n == 0 || !p) return dirty;

        sqlite3_changeset_iter* raw = nullptr;
        rc = sqlite3changeset_start(&raw, n, p);
        if (rc != SQLITE_OK) {
            throw Error(ErrorCode::SqliteError, "sqlite3changeset_start failed");
        }
        struct Finalize {
            sqlite3_changeset_iter* it;
            ~Finalize() { sqlite3changeset_finalize(it); }
        } finalize{raw};
        while ((rc = sqlite3changeset_next(raw)) == SQLITE_ROW) {
            const char* table = nullptr;
            int ncol = 0, op = 0, indirect = 0;
            sqlite3changeset_op(raw, &table, &ncol, &op, &indirect);
            unsigned char* is_pk = nullptr;
            int npk = 0;
            sqlite3changeset_pk(raw, &is_pk, &npk);
            for (int c = 0; c < npk; ++c) {
                if (!is_pk[c]) continue;
                sqlite3_value* v = nullptr;
                if (op == SQLITE_INSERT) {
                    sqlite3changeset_new(raw, c, &v);
                } else {
                    sqlite3changeset_old(raw, c, &v);
                }
                if (!v) {
                    throw Error(ErrorCode::SqliteError,
                                "bucket tracker: change without a primary key");
                }
                dirty[table].insert(
                    floor_div_bucket(sqlite3_value_int64(v), bucket_size));
                break;
            }
        }
        if (rc != SQLITE_DONE) {
            throw Error(ErrorCode::SqliteError, "sqlite3changeset_next failed");
        }
        return dirty;
    }

    /// The versions below are recorded and the tracker has seen every write
    /// since. Says nothing about which hashes are kept.
    bool valid_ = false;
    /// tables_ holds every tracked table.
    bool whole_ = false;
    std::int64_t data_version_ = 0;
    std::int64_t schema_version_ = 0;
    std::int64_t bucket_size_ = 0;
    /// In get_tracked_tables order, which is the order of the result.
    std::vector<std::pair<std::string, Buckets>> tables_;
    /// Table → buckets of tables_ written since they were last hashed.
    std::map<std::string, std::set<std::int64_t>> pending_;
    /// (table, predicate) → the buckets of the rows the predicate admits.
    std::map<std::pair<std::string, std::string>, ScopedEntry> scoped_;
    std::uint64_t clock_ = 0;
    SessionGuard tracker_;
};

// ── Scopes ──────────────────────────────────────────────────────
//
// A Scope is data from the other side. It is never pasted into SQL: each
// name in it is checked against this database and quoted, and each value
// is written out as a literal. What comes out is a predicate per table.

/// A scope turned into SQL for one database. A scope spells names as its
/// author did; here every table and column is in this database's
/// spelling.
struct ScopeSql {
    /// Table → predicate over its rows. A table that is absent has no rows
    /// in scope.
    NameMap<std::string> where;
    /// Parent table → the (table, column) pairs whose scope follows it.
    NameMap<std::set<std::pair<std::string, std::string>>> followers;
    /// Table → positions, in a changeset, of the columns its own
    /// predicate reads.
    NameMap<std::set<int>> reads;
};

/// Compiles `requested`, narrowed to `limit`, against the tables in
/// `tracked`. Either may be null: no limit admits everything, and nothing
/// requested asks for everything the limit admits. Throws ProtocolError
/// for a name this database does not have, a value that cannot be written
/// as a literal, or follows that form a cycle.
class ScopeCompiler {
public:
    ScopeCompiler(sqlite3* db, const std::vector<std::string>& tracked,
                  const Scope* limit, const Scope* requested)
        : db_(db), tracked_(tracked.begin(), tracked.end()),
          limit_(limit), requested_(requested) {}

    ScopeSql compile() {
        for (const Scope* scope : {limit_, requested_}) {
            if (!scope) continue;
            for (const auto& t : scope->tables) {
                if (!tracked_.contains(t.table)) {
                    fail("scope names a table that is not replicated: " + t.table);
                }
            }
        }
        for (const auto& table : tracked_) {
            if (auto w = effective(table)) out_.where[table] = *w;
        }
        return std::move(out_);
    }

private:
    [[noreturn]] static void fail(const std::string& what) {
        throw Error(ErrorCode::ProtocolError, what);
    }

    /// Column → its place in a changeset, or -1 for a generated column.
    const NameMap<int>& columns(const std::string& table) {
        auto it = columns_.find(table);
        if (it != columns_.end()) return it->second;
        auto& cols = columns_[table];
        for (const auto& c : table_columns(db_, table)) cols[c.name] = c.position;
        return cols;
    }

    /// The column as the table spells it, after checking the table has it.
    const std::string& column_name(const std::string& table, const std::string& name) {
        const auto& cols = columns(table);
        auto it = cols.find(name);
        if (it == cols.end()) {
            fail("scope names a column " + table + " does not have: " + name);
        }
        if (it->second < 0) {
            // No changeset carries it, so a write that moves a row into
            // or out of scope could not be seen.
            fail("scope names a generated column of " + table + ": " + name);
        }
        out_.reads[table].insert(it->second);
        return it->first;
    }

    /// The same, quoted.
    std::string column(const std::string& table, const std::string& name) {
        return quote_ident(column_name(table, name));
    }

    static std::string literal(const Value& value) {
        if (auto* i = std::get_if<std::int64_t>(&value)) return std::to_string(*i);
        if (auto* d = std::get_if<double>(&value)) {
            if (!std::isfinite(*d)) fail("scope value is not a finite number");
            char buf[40];
            std::snprintf(buf, sizeof buf, "%.17g", *d);
            std::string text(buf);
            // Keep it a REAL literal.
            if (text.find_first_of(".eE") == std::string::npos) text += ".0";
            return text;
        }
        if (auto* s = std::get_if<std::string>(&value)) {
            std::string text = "'";
            for (char c : *s) {
                if (c == '\0') fail("scope text value contains a NUL");
                text += c;
                if (c == '\'') text += '\'';
            }
            return text + "'";
        }
        if (auto* b = std::get_if<std::vector<std::uint8_t>>(&value)) {
            static const char* hex = "0123456789ABCDEF";
            std::string text = "X'";
            for (auto byte : *b) {
                text += hex[byte >> 4];
                text += hex[byte & 15];
            }
            return text + "'";
        }
        fail("a scope value cannot be NULL; use IsNull");
    }

    std::string term(const std::string& table, const ScopeTerm& t) {
        auto col = column(table, t.column);
        auto one = [&](const char* op) {
            if (t.values.size() != 1) fail("scope comparison takes one value");
            return col + " " + op + " " + literal(t.values[0]);
        };
        switch (t.op) {
        case ScopeOp::Eq: return one("=");
        case ScopeOp::Ne: return one("<>");
        case ScopeOp::Lt: return one("<");
        case ScopeOp::Le: return one("<=");
        case ScopeOp::Gt: return one(">");
        case ScopeOp::Ge: return one(">=");
        case ScopeOp::IsNull:
        case ScopeOp::IsNotNull:
            if (!t.values.empty()) fail("scope null test takes no value");
            return col + (t.op == ScopeOp::IsNull ? " IS NULL" : " IS NOT NULL");
        case ScopeOp::In: {
            if (t.values.empty()) fail("scope In takes at least one value");
            std::string list;
            for (const auto& v : t.values) {
                if (!list.empty()) list += ", ";
                list += literal(v);
            }
            return col + " IN (" + list + ")";
        }
        }
        fail("unknown scope operator");
    }

    /// The predicate `scope` gives for `table`, or nullopt when it does
    /// not list the table. A follow reads the parent's scope through
    /// `parent`.
    template <typename ParentWhere>
    std::optional<std::string> where_of(const Scope& scope, const std::string& table,
                                        ParentWhere parent) {
        bool listed = false;
        std::string any;
        for (const auto& t : scope.tables) {
            if (!same_name(t.table, table)) continue;
            listed = true;
            for (const auto& clause : t.any_of) {
                std::string all;
                auto add = [&](const std::string& part) {
                    if (!all.empty()) all += " AND ";
                    all += part;
                };
                for (const auto& tm : clause.terms) add(term(table, tm));
                for (const auto& f : clause.follows) {
                    const std::string& name = column_name(table, f.column);
                    auto found = tracked_.find(f.parent);
                    if (found == tracked_.end()) {
                        fail("scope follows a table that is not replicated: " + f.parent);
                    }
                    const std::string& followed = *found;
                    out_.followers[followed].insert({table, name});
                    auto pw = parent(followed);
                    add(pw ? quote_ident(name) + " IN (SELECT rowid FROM " +
                                 quote_ident(followed) + " WHERE " + *pw + ")"
                           : std::string("0"));
                }
                if (!any.empty()) any += " OR ";
                any += all.empty() ? "1" : "(" + all + ")";
            }
        }
        if (!listed) return std::nullopt;
        return any.empty() ? "0" : any;
    }

    /// Memoised, and refuses a table that is reached again while it is
    /// still being worked out.
    template <typename Compute>
    std::optional<std::string> memo(
            NameMap<std::optional<std::string>>& done,
            NameSet& busy, const std::string& table, Compute compute) {
        if (auto it = done.find(table); it != done.end()) return it->second;
        if (!busy.insert(table).second) {
            fail("scope follows form a cycle through " + table);
        }
        auto result = compute();
        busy.erase(table);
        done[table] = result;
        return result;
    }

    /// What the limit alone admits of `table`.
    std::optional<std::string> limited(const std::string& table) {
        if (!limit_) return std::string("1");
        return memo(limit_done_, limit_busy_, table, [&] {
            return where_of(*limit_, table,
                            [&](const std::string& p) { return limited(p); });
        });
    }

    /// What this replica gets of `table`: the request, inside the limit.
    std::optional<std::string> effective(const std::string& table) {
        return memo(done_, busy_, table, [&]() -> std::optional<std::string> {
            auto l = limited(table);
            if (!l) return std::nullopt;
            if (!requested_) return l;
            auto r = where_of(*requested_, table,
                              [&](const std::string& p) { return effective(p); });
            if (!r) return std::nullopt;
            return "(" + *l + ") AND (" + *r + ")";
        });
    }

    sqlite3* db_;
    NameSet tracked_;  ///< As the database spells them.
    const Scope* limit_;
    const Scope* requested_;
    NameMap<NameMap<int>> columns_;
    NameMap<std::optional<std::string>> limit_done_, done_;
    NameSet limit_busy_, busy_;
    ScopeSql out_;
};

/// Bucket hashes over the rows a scope admits. Read in one pass per table,
/// so a selective, indexed predicate does not walk the whole table.
std::vector<BucketHashEntry> compute_scoped_buckets(
        sqlite3* db, const std::set<std::string>* filter,
        const ScopeSql& scope, std::int64_t bucket_size) {
    require_positive_bucket_size(bucket_size);
    std::vector<BucketHashEntry> result;
    for (const auto& table : get_tracked_tables(db, filter)) {
        auto it = scope.where.find(table);
        if (it == scope.where.end()) continue;
        auto rows = compute_row_hashes(
            db, table, std::numeric_limits<std::int64_t>::min(),
            std::numeric_limits<std::int64_t>::max(), &it->second);
        for (std::size_t i = 0; i < rows.size();) {
            auto k = floor_div_bucket(rows[i].rowid, bucket_size);
            auto blo = saturating_mul_bucket(k, bucket_size);
            BucketHashEntry entry{table, blo, bucket_hi_inclusive(blo, bucket_size), 0, 0};
            for (; i < rows.size() &&
                   floor_div_bucket(rows[i].rowid, bucket_size) == k; ++i) {
                entry.hash ^= hash_bucket_entry(rows[i].rowid, rows[i].hash);
                ++entry.row_count;
            }
            result.push_back(std::move(entry));
        }
    }
    return result;
}

std::vector<BucketHashEntry> BucketCache::scoped(
        sqlite3* db, const std::set<std::string>* filter,
        const ScopeSql& scope, std::int64_t bucket_size, bool incremental) {
    require_positive_bucket_size(bucket_size);
    if (!incremental || sqlite3_get_autocommit(db) == 0) {
        if (!incremental) drop();
        auto result = compute_scoped_buckets(db, filter, scope, bucket_size);
        for (const auto& b : result) {
            rows_hashed += static_cast<std::uint64_t>(b.row_count);
        }
        return result;
    }
    sync(db, bucket_size);

    // Table → every table its predicate reads rows of, besides its own.
    std::map<std::string, std::set<std::string>> parents;
    for (const auto& [parent, followers] : scope.followers) {
        for (const auto& [table, column] : followers) parents[table].insert(parent);
    }
    for (bool grew = true; grew;) {
        grew = false;
        for (auto& [table, mine] : parents) {
            auto before = mine.size();
            for (const auto& p : std::set<std::string>(mine)) {
                if (auto it = parents.find(p); it != parents.end() && p != table) {
                    mine.insert(it->second.begin(), it->second.end());
                }
            }
            grew = grew || mine.size() != before;
        }
    }

    std::vector<BucketHashEntry> result;
    for (const auto& table : get_tracked_tables(db, filter)) {
        auto w = scope.where.find(table);
        if (w == scope.where.end()) continue;
        auto [it, fresh] = scoped_.try_emplace({table, w->second});
        auto& entry = it->second;
        if (fresh) {
            entry.parents = parents[table];
            auto rows = compute_row_hashes(
                db, table, std::numeric_limits<std::int64_t>::min(),
                std::numeric_limits<std::int64_t>::max(), &w->second);
            rows_hashed += rows.size();
            for (const auto& row : rows) {
                auto k = floor_div_bucket(row.rowid, bucket_size);
                auto blo = saturating_mul_bucket(k, bucket_size);
                auto [b, made] = entry.buckets.try_emplace(
                    k, BucketInfo{blo, bucket_hi_inclusive(blo, bucket_size), 0, 0});
                b->second.hash ^= hash_bucket_entry(row.rowid, row.hash);
                ++b->second.count;
            }
        } else {
            for (auto k : entry.pending) {
                rehash(db, table, &w->second, k, bucket_size, entry.buckets);
            }
        }
        entry.pending.clear();
        entry.used = ++clock_;
        for (const auto& [k, b] : entry.buckets) {
            result.push_back(BucketHashEntry{table, b.lo, b.hi, b.hash, b.count});
        }
    }
    while (scoped_.size() > kMaxScopedEntries) {
        scoped_.erase(std::min_element(
            scoped_.begin(), scoped_.end(), [](const auto& a, const auto& b) {
                return a.second.used < b.second.used;
            }));
    }
    start_tracker(db);
    return result;
}

/// Whether the row is there and the scope admits it.
bool row_in_scope(sqlite3* db, const ScopeSql& scope,
                  const std::string& table, std::int64_t rowid) {
    auto it = scope.where.find(table);
    if (it == scope.where.end()) return false;
    std::string sql = "SELECT 1 FROM " + quote_ident(table) +
                      " WHERE rowid = ? AND (" + it->second + ")";
    auto stmt = prepare(db, sql.c_str());
    sqlite3_bind_int64(stmt.get(), 1, rowid);
    return detail::step_row(stmt.get());
}

/// A row that follows a parent moves in or out of scope when the parent
/// does, without being written itself. Adds to `rows` every row that
/// follows one of `moved`, and the rows that follow those. Returns false,
/// leaving `rows` incomplete, once more than `max_rows` have been added:
/// the caller then asks the replica to converge instead.
bool add_followers(sqlite3* db, const ScopeSql& scope,
                   std::map<std::string, std::set<std::int64_t>>& rows,
                   std::map<std::string, std::set<std::int64_t>> moved,
                   std::size_t max_rows) {
    std::size_t added = 0;
    while (!moved.empty()) {
        std::map<std::string, std::set<std::int64_t>> next;
        for (const auto& [parent, parent_rows] : moved) {
            auto it = scope.followers.find(parent);
            if (it == scope.followers.end()) continue;
            for (const auto& [table, column] : it->second) {
                // The comparison the scope's own predicate makes
                // (ScopeCompiler::where_of compares the column with the
                // parent's rowid), so the rows found here are the rows it
                // admits or admitted. `column = ?` is another comparison:
                // a bound value has no affinity, and a child that names
                // its parent as '7' in a column with none was in the
                // scope's diff and missed here. The cast has a rowid's
                // affinity, and unlike a look at the parent's table it
                // still finds the children of a parent that is gone.
                std::string sql = "SELECT rowid FROM " + quote_ident(table) +
                                  " WHERE " + quote_ident(column) +
                                  " = CAST(? AS INTEGER)";
                auto stmt = prepare(db, sql.c_str());
                for (auto parent_row : parent_rows) {
                    sqlite3_reset(stmt.get());
                    sqlite3_bind_int64(stmt.get(), 1, parent_row);
                    while (detail::step_row(stmt.get())) {
                        auto rid = sqlite3_column_int64(stmt.get(), 0);
                        if (!rows[table].insert(rid).second) continue;
                        if (++added > max_rows) return false;
                        next[table].insert(rid);
                    }
                }
            }
        }
        moved = std::move(next);
    }
    return true;
}

Changeset build_insert_patchset(
        sqlite3* db, const std::string& table,
        const std::vector<std::int64_t>& rowids) {
    if (rowids.empty()) return {};

    auto columns = writable_columns(db, table);
    auto name = quote_ident(table);
    auto staged = "_sqlpipe_stage." + name;

    exec(db, "ATTACH ':memory:' AS _sqlpipe_stage");

    // Detach after the session is destroyed, including when staging fails.
    struct DetachGuard {
        sqlite3* db;
        ~DetachGuard() {
            sqlite3_exec(db, "DETACH _sqlpipe_stage", nullptr, nullptr, nullptr);
        }
    } detach_guard{db};

    // A patchset contains only selected rows from this one table. Copy the
    // column order and primary key, leaving constraints to the replica and
    // preserving each value's storage class without applying affinity again.
    exec(db, ("CREATE TABLE " + staged + " (" + columns.definitions + ")").c_str());

    // Create session on _sqlpipe_stage.
    sqlite3_session* raw = nullptr;
    int rc = sqlite3session_create(db, "_sqlpipe_stage", &raw);
    if (rc != SQLITE_OK) {
        throw Error(ErrorCode::SqliteError,
                    std::string("session_create: ") + sqlite3_errmsg(db));
    }
    SessionGuard session(raw);

    rc = sqlite3session_attach(raw, table.c_str());
    if (rc != SQLITE_OK) {
        throw Error(ErrorCode::SqliteError,
                    std::string("session_attach: ") + sqlite3_errmsg(db));
    }

    {
        std::string ins_sql = "INSERT INTO " + staged + " (" + columns.names +
            ") SELECT " + columns.names + " FROM main." + name + " WHERE rowid = ?";
        auto ins_stmt = prepare(db, ins_sql.c_str());
        for (auto rid : rowids) {
            sqlite3_bind_int64(ins_stmt.get(), 1, rid);
            step_done(db, ins_stmt.get());
            sqlite3_reset(ins_stmt.get());
        }
    }

    // Extract patchset.
    int n = 0;
    void* p = nullptr;
    rc = sqlite3session_patchset(raw, &n, &p);
    if (rc != SQLITE_OK) {
        throw Error(ErrorCode::SqliteError,
                    std::string("session_patchset: ") + sqlite3_errmsg(db));
    }

    Changeset cs;
    if (n > 0 && p) {
        cs.assign(static_cast<std::uint8_t*>(p),
                  static_cast<std::uint8_t*>(p) + n);
    }
    sqlite3_free(p);

    // Cleanup. Free the session, then drop the staged table; DetachGuard
    // detaches _sqlpipe_stage on return.
    session = SessionGuard{};  // delete before detach
    exec(db, ("DROP TABLE " + staged).c_str());

    return cs;
}

Changeset combine_patchsets(const std::vector<Changeset>& parts) {
    if (parts.empty()) return {};
    if (parts.size() == 1) return parts[0];

    sqlite3_changegroup* grp = nullptr;
    int rc = sqlite3changegroup_new(&grp);
    if (rc != SQLITE_OK) {
        throw Error(ErrorCode::SqliteError, "sqlite3changegroup_new failed");
    }

    for (const auto& cs : parts) {
        if (cs.empty()) continue;
        rc = sqlite3changegroup_add(grp,
            static_cast<int>(cs.size()),
            const_cast<void*>(static_cast<const void*>(cs.data())));
        if (rc != SQLITE_OK) {
            sqlite3changegroup_delete(grp);
            throw Error(ErrorCode::SqliteError, "sqlite3changegroup_add failed");
        }
    }

    int n = 0;
    void* p = nullptr;
    rc = sqlite3changegroup_output(grp, &n, &p);
    sqlite3changegroup_delete(grp);

    if (rc != SQLITE_OK) {
        sqlite3_free(p);
        throw Error(ErrorCode::SqliteError, "sqlite3changegroup_output failed");
    }

    Changeset result;
    if (n > 0 && p) {
        result.assign(static_cast<std::uint8_t*>(p),
                      static_cast<std::uint8_t*>(p) + n);
    }
    sqlite3_free(p);
    return result;
}

} // namespace sqlpipe::detail

// ── changeset_iter.cpp ──────────────────────────────────────────

namespace sqlpipe::detail {

Value to_value(sqlite3_value* val) {
    if (!val) return std::monostate{};

    switch (sqlite3_value_type(val)) {
    case SQLITE_NULL:
        return std::monostate{};
    case SQLITE_INTEGER:
        return sqlite3_value_int64(val);
    case SQLITE_FLOAT:
        return sqlite3_value_double(val);
    case SQLITE_TEXT: {
        auto* text = reinterpret_cast<const char*>(sqlite3_value_text(val));
        if (!text) throw std::bad_alloc();
        int len = sqlite3_value_bytes(val);
        return std::string(text, static_cast<std::size_t>(len));
    }
    case SQLITE_BLOB: {
        auto* data = static_cast<const std::uint8_t*>(sqlite3_value_blob(val));
        int len = sqlite3_value_bytes(val);
        if (len == 0) return std::vector<std::uint8_t>{};
        if (!data) throw std::bad_alloc();
        return std::vector<std::uint8_t>(data, data + len);
    }
    default:
        return std::monostate{};
    }
}

OpType sqlite_op_to_optype(int sqlite_op) {
    switch (sqlite_op) {
    case SQLITE_INSERT: return OpType::Insert;
    case SQLITE_UPDATE: return OpType::Update;
    case SQLITE_DELETE: return OpType::Delete;
    default:
        throw Error(ErrorCode::ProtocolError,
                    "unknown sqlite operation: " + std::to_string(sqlite_op));
    }
}

ChangeEvent extract_event(sqlite3_changeset_iter* iter) {
    const char* table = nullptr;
    int ncol = 0, op = 0, indirect = 0;
    sqlite3changeset_op(iter, &table, &ncol, &op, &indirect);

    unsigned char* pk_raw = nullptr;
    int pk_ncol = 0;
    sqlite3changeset_pk(iter, &pk_raw, &pk_ncol);

    ChangeEvent event;
    event.table = table ? table : "";
    event.op = sqlite_op_to_optype(op);

    event.pk_flags.resize(static_cast<std::size_t>(ncol));
    for (int i = 0; i < ncol; ++i) {
        event.pk_flags[static_cast<std::size_t>(i)] = (pk_raw[i] != 0);
    }

    if (op == SQLITE_UPDATE || op == SQLITE_DELETE) {
        event.old_values.resize(static_cast<std::size_t>(ncol));
        for (int i = 0; i < ncol; ++i) {
            sqlite3_value* val = nullptr;
            sqlite3changeset_old(iter, i, &val);
            event.old_values[static_cast<std::size_t>(i)] = to_value(val);
        }
    }

    if (op == SQLITE_INSERT || op == SQLITE_UPDATE) {
        event.new_values.resize(static_cast<std::size_t>(ncol));
        for (int i = 0; i < ncol; ++i) {
            sqlite3_value* val = nullptr;
            sqlite3changeset_new(iter, i, &val);
            event.new_values[static_cast<std::size_t>(i)] = to_value(val);
        }
    }

    return event;
}

std::vector<ChangeEvent> collect_events(const Changeset& data) {
    std::vector<ChangeEvent> events;
    if (data.empty()) return events;

    sqlite3_changeset_iter* iter = nullptr;
    int rc = sqlite3changeset_start(
        &iter,
        static_cast<int>(data.size()),
        const_cast<void*>(static_cast<const void*>(data.data())));
    if (rc != SQLITE_OK) {
        throw Error(ErrorCode::SqliteError, "sqlite3changeset_start failed");
    }

    while (sqlite3changeset_next(iter) == SQLITE_ROW) {
        events.push_back(extract_event(iter));
    }

    sqlite3changeset_finalize(iter);
    return events;
}

void require_tables(const Changeset& data,
                    const NameSet& allowed,
                    const char* what) {
    if (data.empty()) return;
    sqlite3_changeset_iter* iter = nullptr;
    int rc = sqlite3changeset_start(
        &iter,
        static_cast<int>(data.size()),
        const_cast<void*>(static_cast<const void*>(data.data())));
    if (rc != SQLITE_OK) {
        throw Error(ErrorCode::SqliteError, "sqlite3changeset_start failed");
    }
    std::optional<std::string> refused;
    const char* last = nullptr;  // rows of one table are contiguous
    while (!refused && sqlite3changeset_next(iter) == SQLITE_ROW) {
        const char* table = nullptr;
        int ncol = 0, op = 0, indirect = 0;
        sqlite3changeset_op(iter, &table, &ncol, &op, &indirect);
        if (table == last) continue;
        last = table;
        if (!table || !allowed.contains(std::string_view(table))) {
            refused = table ? table : "";
        }
    }
    sqlite3changeset_finalize(iter);
    if (refused) {
        throw Error(ErrorCode::ProtocolError,
                    std::string(what) + " names a table this side does not "
                    "replicate from the sender: " + *refused);
    }
}

/// The schema fingerprint of one database under one table filter, worked
/// out again only when SQLite says the schema has moved. Computing it
/// parses every table's SQL, and a session asks for it on every flush and
/// every round. PRAGMA schema_version counts every change of schema, by
/// any connection.
class FingerprintCache {
public:
    const SchemaVersion& get(sqlite3* db, const std::set<std::string>* filter) {
        auto stmt = prepare(db, "PRAGMA schema_version");
        if (!detail::step_row(stmt.get())) {
            throw Error(ErrorCode::SqliteError, sqlite3_errmsg(db));
        }
        const std::int64_t now = sqlite3_column_int64(stmt.get(), 0);
        if (!known_ || now != version_) {
            fingerprint_ = compute_schema_fingerprint(db, filter);
            version_ = now;
            known_ = true;
        }
        return fingerprint_;
    }

private:
    bool          known_ = false;
    std::int64_t  version_ = 0;
    SchemaVersion fingerprint_;
};

// ── Test seam: recorded machine steps ───────────────────────────────
// Not API, and not in sqlpipe.h: the tests declare these themselves
// (tests/doctest_main.cpp, tests/world_trace.cpp). When `machine_trace` is
// set, every step a session machine takes is handed to it as a TLA+
// record, which scripts/check-traces.sh compares with what the TLA+
// operator generated from the same definition returns. A round id is a
// 64-bit number TLC cannot read, so `machine_trace_round` may give each
// a small stand-in; steps only ever compare round ids for equality.
void (*machine_trace)(const char* machine, const std::string& record) = nullptr;
std::int64_t (*machine_trace_round)(RoundId) = nullptr;

// A second seam, for tests/world_trace.cpp: when `world_probes` is set, a
// Master or Replica made on a database can be asked what it holds in
// memory (its sequence, what its capture sessions have recorded, its open
// rounds; its machine state and variables), as JSON. The harness writes
// that down in formal/Sync.tla's variables after every action, and TLC
// checks the run is a behaviour of that model. Reading changes nothing.
bool world_probes = false;
std::map<sqlite3*, std::function<std::string()>>& master_probes() {
    static std::map<sqlite3*, std::function<std::string()>> probes;
    return probes;
}
std::map<sqlite3*, std::function<std::string()>>& replica_probes() {
    static std::map<sqlite3*, std::function<std::string()>> probes;
    return probes;
}
std::string probe_master(sqlite3* db) {
    auto it = master_probes().find(db);
    return it == master_probes().end() ? std::string() : it->second();
}
std::string probe_replica(sqlite3* db) {
    auto it = replica_probes().find(db);
    return it == replica_probes().end() ? std::string() : it->second();
}

inline void trace_int(std::string& r, std::int64_t v) { r += std::to_string(v); }
inline void trace_bool(std::string& r, bool v) { r += v ? "TRUE" : "FALSE"; }
inline void trace_round(std::string& r, RoundId id) {
    r += machine_trace_round ? std::to_string(machine_trace_round(id))
                             : std::to_string(id);
}

} // namespace sqlpipe::detail

// ── GENERATED SESSION MACHINES: begin (tools/machgen from machines/*.yaml; do not edit) ──

namespace sqlpipe::machine {

// Master session machine. Generated from machines/master.yaml.

enum class MasterState : std::uint8_t { Idle, AwaitingRowHashes };

inline constexpr auto master_initial_state = MasterState::Idle;

enum class MasterEvent : std::uint8_t {
    recv_hello,  ///< HelloMsg from a replica
    recv_bucket_hashes,  ///< BucketHashesMsg
    recv_row_hashes,  ///< RowHashesMsg
    recv_ack,  ///< AckMsg
    recv_error,  ///< ErrorMsg: a replica reporting that it refused something
    recv_other,  ///< a message a replica never sends
    evict,  ///< the master holds too many open rounds and drops the oldest
};

/// Which transition a step took. `none` means the event had no
/// transition and was dropped.
enum class MasterTransition : std::uint8_t {
    none,
    hello_unsupported_version,
    hello,
    buckets_duplicate,
    buckets_unsupported_version,
    buckets,
    rows_for_closed_round,
    rows_without_round,
    rows_after_schema_change,
    rows_for_other_ranges,
    rows_bounded,
    rows_whole,
    ack,
    error_report,
    unexpected_message,
    evicted,
};

inline const char* transition_name(MasterTransition t) {
    switch (t) {
    case MasterTransition::none: return "none";
    case MasterTransition::hello_unsupported_version: return "hello_unsupported_version";
    case MasterTransition::hello: return "hello";
    case MasterTransition::buckets_duplicate: return "buckets_duplicate";
    case MasterTransition::buckets_unsupported_version: return "buckets_unsupported_version";
    case MasterTransition::buckets: return "buckets";
    case MasterTransition::rows_for_closed_round: return "rows_for_closed_round";
    case MasterTransition::rows_without_round: return "rows_without_round";
    case MasterTransition::rows_after_schema_change: return "rows_after_schema_change";
    case MasterTransition::rows_for_other_ranges: return "rows_for_other_ranges";
    case MasterTransition::rows_bounded: return "rows_bounded";
    case MasterTransition::rows_whole: return "rows_whole";
    case MasterTransition::ack: return "ack";
    case MasterTransition::error_report: return "error_report";
    case MasterTransition::unexpected_message: return "unexpected_message";
    case MasterTransition::evicted: return "evicted";
    }
    return "?";
}

/// The Master machine's variables.
struct MasterVars {
    /// Protocol version of this round, as offered by its replica.
    std::uint32_t version = kBaseProtocolVersion;
};

/// Facts about an event that the Master machine's guards read.
struct MasterInput {
    std::uint32_t version{};  ///< protocol version the message offers (0 = a sender that predates the field)
    bool version_supported{};  ///< this build speaks that version
    Seq last_seq{};  ///< sequence the replica reports
    bool trusted{};  ///< The replica's sequence was given out after the last moment this master's rows may have changed without a changeset: since it started (rows committed and never flushed, T53) and since another connection last committed (T116). Only then does the sequence say what rows the replica holds.
    RoundId round{};  ///< round id the message carries
    bool ranges_match{};  ///< a RowHashes covers exactly the ranges this round asked for
    bool schema_moved{};  ///< the schema is no longer the one this round's buckets were compared under
};

/// Compare the replica's schema fingerprint with this database's, asking
/// the application's on_schema_mismatch first if they differ. A message
/// that carries no fingerprint matches.
enum class MasterCheckSchemaOutcome : std::uint8_t { match, mismatch };

/// Hash every bucket and compare with the replica's.
enum class MasterCompareBucketsOutcome : std::uint8_t { all_match, differ };

/// Build the diff for this round's ranges in batches, stopping at
/// diff_chunk_bytes. partial: what did not fit is left for the next round.
/// untracked: the hashes name a table this master does not track. failed:
/// the build threw; the round stays open so it can be retried.
enum class MasterBuildBoundedDiffOutcome : std::uint8_t { complete, partial, untracked, failed };

/// Build the whole diff for this round's ranges in one message.
enum class MasterBuildWholeDiffOutcome : std::uint8_t { complete, untracked, failed };

enum class MasterCmdKind : std::uint8_t {
    reply_version_refusal,  ///< send ErrorMsg naming the versions this side speaks
    reply_schema_mismatch,  ///< send ErrorMsg carrying this side's fingerprint and schema
    reply_error,  ///< send ErrorMsg to the replica
    send_hello_synced,  ///< send HelloMsg with this master's sequence: the replica is already there
    send_hello_replay,  ///< send HelloMsg echoing the replica's sequence, then the queued changesets after it
    send_hello_unknown,  ///< send HelloMsg with no sequence: the replica must diff
    send_replay,  ///< send an empty NeedBuckets and DiffReady at the replica's sequence, then the queued changesets after it
    restart_session,  ///< close what the change-capture session has recorded: everything in it is now on this replica
    send_all_match,  ///< send an empty NeedBuckets and an empty DiffReady at the current sequence
    open_round,  ///< remember the ranges asked for; rows flushed while waiting are added to them
    send_need_buckets,  ///< send NeedBucketsMsg for the buckets that differ
    send_diff,  ///< send the complete DiffReady at the current sequence
    send_partial_diff,  ///< send DiffReady marked partial
    rethrow,  ///< rethrow the error the effect reported
};

/// A command the executor must carry out after a step.
struct MasterCmd {
    MasterCmdKind kind;
    ErrorCode code{};
    const char* text{};
};

/// The result of one step: where the machine goes and what the executor
/// must do. Nothing is committed until the executor has run `cmds`.
struct MasterStep {
    MasterState next{};
    MasterVars vars;
    MasterTransition transition = MasterTransition::none;
    std::vector<MasterCmd> cmds;
    LogLevel log_level = LogLevel::Debug;
    const char* log = nullptr;
};

/// One step of the Master machine. `fx` supplies the effects and externs the
/// definition names; everything else is decided here.
template <class Fx>
MasterStep master_step(MasterState state, const MasterVars& v, MasterEvent event,
                       const MasterInput& msg, Fx& fx) {
    using S = MasterState;
    MasterStep step;
    step.next = state;
    step.vars = v;
    (void)msg; (void)fx;
    switch (event) {
    case MasterEvent::recv_hello:
        if (!(msg.version_supported)) {
            step.transition = MasterTransition::hello_unsupported_version;
            step.cmds.push_back({MasterCmdKind::reply_version_refusal});
            return step;
        }
        {
            switch (fx.check_schema()) {
            case MasterCheckSchemaOutcome::mismatch:
                {
                    step.transition = MasterTransition::hello;
                    step.cmds.push_back({MasterCmdKind::reply_schema_mismatch});
                    return step;
                }
                break;
            case MasterCheckSchemaOutcome::match:
                if ((msg.trusted && (msg.last_seq > 0)) && (msg.last_seq == fx.master_seq())) {
                    step.transition = MasterTransition::hello;
                    step.cmds.push_back({MasterCmdKind::send_hello_synced});
                    step.log_level = LogLevel::Info;
                    step.log = "hello ok, seq match, skipping diff sync";
                    return step;
                }
                if ((msg.trusted && (msg.last_seq > 0)) && fx.replayable()) {
                    step.transition = MasterTransition::hello;
                    step.cmds.push_back({MasterCmdKind::send_hello_replay});
                    step.log_level = LogLevel::Info;
                    step.log = "hello ok, replaying queued changesets";
                    return step;
                }
                {
                    step.transition = MasterTransition::hello;
                    step.cmds.push_back({MasterCmdKind::send_hello_unknown});
                    step.log_level = LogLevel::Info;
                    step.log = "hello ok, waiting for bucket hashes";
                    return step;
                }
                break;
            }
        }
        break;
    case MasterEvent::recv_bucket_hashes:
        if ((state == S::AwaitingRowHashes) && (msg.round != 0)) {
            step.transition = MasterTransition::buckets_duplicate;
            step.log_level = LogLevel::Debug;
            step.log = "ignoring a duplicate BucketHashes for an open round";
            return step;
        }
        if ((msg.version != 0) && !(msg.version_supported)) {
            step.transition = MasterTransition::buckets_unsupported_version;
            step.next = S::Idle;
            step.cmds.push_back({MasterCmdKind::reply_version_refusal});
            return step;
        }
        {
            switch (fx.check_schema()) {
            case MasterCheckSchemaOutcome::mismatch:
                {
                    step.transition = MasterTransition::buckets;
                    step.next = S::Idle;
                    step.cmds.push_back({MasterCmdKind::reply_schema_mismatch});
                    return step;
                }
                break;
            case MasterCheckSchemaOutcome::match:
                if (((msg.trusted && (msg.last_seq > 0)) && (msg.last_seq < fx.master_seq())) && fx.replayable()) {
                    step.transition = MasterTransition::buckets;
                    step.next = S::Idle;
                    step.cmds.push_back({MasterCmdKind::send_replay});
                    step.log_level = LogLevel::Info;
                    step.log = "converge: replaying queued changesets";
                    return step;
                }
                {
                    switch (fx.compare_buckets()) {
                    case MasterCompareBucketsOutcome::all_match:
                        {
                            step.transition = MasterTransition::buckets;
                            step.next = S::Idle;
                            step.cmds.push_back({MasterCmdKind::restart_session});
                            step.cmds.push_back({MasterCmdKind::send_all_match});
                            step.log_level = LogLevel::Info;
                            step.log = "all buckets match, entering live";
                            return step;
                        }
                        break;
                    case MasterCompareBucketsOutcome::differ:
                        {
                            step.transition = MasterTransition::buckets;
                            step.next = S::AwaitingRowHashes;
                            step.vars.version = ((msg.version != 0) ? msg.version : kBaseProtocolVersion);
                            step.cmds.push_back({MasterCmdKind::open_round});
                            step.cmds.push_back({MasterCmdKind::send_need_buckets});
                            return step;
                        }
                        break;
                    }
                }
                break;
            }
        }
        break;
    case MasterEvent::recv_row_hashes:
        if ((state == S::Idle) && (msg.round != 0)) {
            step.transition = MasterTransition::rows_for_closed_round;
            step.log_level = LogLevel::Debug;
            step.log = "ignoring row hashes for a round that is not open";
            return step;
        }
        if (state == S::Idle) {
            step.transition = MasterTransition::rows_without_round;
            step.cmds.push_back({MasterCmdKind::reply_error, ErrorCode::InvalidState, "RowHashesMsg without pending ranges"});
            return step;
        }
        if ((state == S::AwaitingRowHashes) && msg.schema_moved) {
            step.transition = MasterTransition::rows_after_schema_change;
            step.next = S::Idle;
            step.cmds.push_back({MasterCmdKind::reply_schema_mismatch});
            return step;
        }
        if ((state == S::AwaitingRowHashes) && !(msg.ranges_match)) {
            step.transition = MasterTransition::rows_for_other_ranges;
            step.log_level = LogLevel::Info;
            step.log = "ignoring row hashes that answer a different NeedBuckets";
            return step;
        }
        if ((state == S::AwaitingRowHashes) && ((v.version >= kProtocolVersion) && fx.chunking())) {
            switch (fx.build_bounded_diff()) {
            case MasterBuildBoundedDiffOutcome::complete:
                {
                    step.transition = MasterTransition::rows_bounded;
                    step.next = S::Idle;
                    step.cmds.push_back({MasterCmdKind::restart_session});
                    step.cmds.push_back({MasterCmdKind::send_diff});
                    step.log_level = LogLevel::Info;
                    step.log = "diff computed, entering live";
                    return step;
                }
                break;
            case MasterBuildBoundedDiffOutcome::partial:
                {
                    step.transition = MasterTransition::rows_bounded;
                    step.next = S::Idle;
                    step.cmds.push_back({MasterCmdKind::send_partial_diff});
                    step.log_level = LogLevel::Info;
                    step.log = "partial diff sent, awaiting next round";
                    return step;
                }
                break;
            case MasterBuildBoundedDiffOutcome::untracked:
                {
                    step.transition = MasterTransition::rows_bounded;
                    step.cmds.push_back({MasterCmdKind::reply_error, ErrorCode::ProtocolError, "row hash names an untracked table"});
                    return step;
                }
                break;
            case MasterBuildBoundedDiffOutcome::failed:
                {
                    step.transition = MasterTransition::rows_bounded;
                    step.cmds.push_back({MasterCmdKind::rethrow});
                    return step;
                }
                break;
            }
        }
        if (state == S::AwaitingRowHashes) {
            switch (fx.build_whole_diff()) {
            case MasterBuildWholeDiffOutcome::complete:
                {
                    step.transition = MasterTransition::rows_whole;
                    step.next = S::Idle;
                    step.cmds.push_back({MasterCmdKind::restart_session});
                    step.cmds.push_back({MasterCmdKind::send_diff});
                    step.log_level = LogLevel::Info;
                    step.log = "diff computed, entering live";
                    return step;
                }
                break;
            case MasterBuildWholeDiffOutcome::untracked:
                {
                    step.transition = MasterTransition::rows_whole;
                    step.cmds.push_back({MasterCmdKind::reply_error, ErrorCode::ProtocolError, "row hash names an untracked table"});
                    return step;
                }
                break;
            case MasterBuildWholeDiffOutcome::failed:
                {
                    step.transition = MasterTransition::rows_whole;
                    step.cmds.push_back({MasterCmdKind::rethrow});
                    return step;
                }
                break;
            }
        }
        break;
    case MasterEvent::recv_ack:
        {
            step.transition = MasterTransition::ack;
            step.log_level = LogLevel::Debug;
            step.log = "replica acked";
            return step;
        }
        break;
    case MasterEvent::recv_error:
        {
            step.transition = MasterTransition::error_report;
            step.log_level = LogLevel::Warn;
            step.log = "replica reported an error";
            return step;
        }
        break;
    case MasterEvent::recv_other:
        {
            step.transition = MasterTransition::unexpected_message;
            step.cmds.push_back({MasterCmdKind::reply_error, ErrorCode::InvalidState, "unexpected message from replica"});
            return step;
        }
        break;
    case MasterEvent::evict:
        {
            step.transition = MasterTransition::evicted;
            step.next = S::Idle;
            return step;
        }
        break;
    }
    return step;
}

inline const char* master_state_name(MasterState s) {
    switch (s) {
    case MasterState::Idle: return "Idle";
    case MasterState::AwaitingRowHashes: return "AwaitingRowHashes";
    }
    return "?";
}

inline const char* event_name(MasterEvent e) {
    switch (e) {
    case MasterEvent::recv_hello: return "recv_hello";
    case MasterEvent::recv_bucket_hashes: return "recv_bucket_hashes";
    case MasterEvent::recv_row_hashes: return "recv_row_hashes";
    case MasterEvent::recv_ack: return "recv_ack";
    case MasterEvent::recv_error: return "recv_error";
    case MasterEvent::recv_other: return "recv_other";
    case MasterEvent::evict: return "evict";
    }
    return "?";
}

inline const char* cmd_name(MasterCmdKind k) {
    switch (k) {
    case MasterCmdKind::reply_version_refusal: return "reply_version_refusal";
    case MasterCmdKind::reply_schema_mismatch: return "reply_schema_mismatch";
    case MasterCmdKind::reply_error: return "reply_error";
    case MasterCmdKind::send_hello_synced: return "send_hello_synced";
    case MasterCmdKind::send_hello_replay: return "send_hello_replay";
    case MasterCmdKind::send_hello_unknown: return "send_hello_unknown";
    case MasterCmdKind::send_replay: return "send_replay";
    case MasterCmdKind::restart_session: return "restart_session";
    case MasterCmdKind::send_all_match: return "send_all_match";
    case MasterCmdKind::open_round: return "open_round";
    case MasterCmdKind::send_need_buckets: return "send_need_buckets";
    case MasterCmdKind::send_diff: return "send_diff";
    case MasterCmdKind::send_partial_diff: return "send_partial_diff";
    case MasterCmdKind::rethrow: return "rethrow";
    }
    return "?";
}

inline const char* outcome_name(MasterCheckSchemaOutcome o) {
    switch (o) {
    case MasterCheckSchemaOutcome::match: return "match";
    case MasterCheckSchemaOutcome::mismatch: return "mismatch";
    }
    return "?";
}

inline const char* outcome_name(MasterCompareBucketsOutcome o) {
    switch (o) {
    case MasterCompareBucketsOutcome::all_match: return "all_match";
    case MasterCompareBucketsOutcome::differ: return "differ";
    }
    return "?";
}

inline const char* outcome_name(MasterBuildBoundedDiffOutcome o) {
    switch (o) {
    case MasterBuildBoundedDiffOutcome::complete: return "complete";
    case MasterBuildBoundedDiffOutcome::partial: return "partial";
    case MasterBuildBoundedDiffOutcome::untracked: return "untracked";
    case MasterBuildBoundedDiffOutcome::failed: return "failed";
    }
    return "?";
}

inline const char* outcome_name(MasterBuildWholeDiffOutcome o) {
    switch (o) {
    case MasterBuildWholeDiffOutcome::complete: return "complete";
    case MasterBuildWholeDiffOutcome::untracked: return "untracked";
    case MasterBuildWholeDiffOutcome::failed: return "failed";
    }
    return "?";
}

/// `fx` for a recorded step: passes every call through and keeps what it
/// returned. An effect the step did not consult stays "-", an extern 0.
template <class Fx>
struct MasterTraced {
    Fx& fx;
    const char* check_schema_seen = "-";
    const char* compare_buckets_seen = "-";
    const char* build_bounded_diff_seen = "-";
    const char* build_whole_diff_seen = "-";
    Seq master_seq_seen{};
    bool replayable_seen{};
    bool chunking_seen{};
    MasterCheckSchemaOutcome check_schema() {
        auto o = fx.check_schema();
        check_schema_seen = outcome_name(o);
        return o;
    }
    MasterCompareBucketsOutcome compare_buckets() {
        auto o = fx.compare_buckets();
        compare_buckets_seen = outcome_name(o);
        return o;
    }
    MasterBuildBoundedDiffOutcome build_bounded_diff() {
        auto o = fx.build_bounded_diff();
        build_bounded_diff_seen = outcome_name(o);
        return o;
    }
    MasterBuildWholeDiffOutcome build_whole_diff() {
        auto o = fx.build_whole_diff();
        build_whole_diff_seen = outcome_name(o);
        return o;
    }
    Seq master_seq() { return master_seq_seen = fx.master_seq(); }
    bool replayable() { return replayable_seen = fx.replayable(); }
    bool chunking() { return chunking_seen = fx.chunking(); }
};

inline void master_trace_vars(std::string& r, const MasterVars& v) {
    r += "[";
    r += "version |-> "; detail::trace_int(r, static_cast<std::int64_t>(v.version));
    r += "]";
}

/// One step as a TLA+ record: what went in, what the effects and externs
/// returned, and what came out.
template <class Fx>
std::string master_trace_record(MasterState state, const MasterVars& v, MasterEvent event,
        const MasterInput& msg, const MasterTraced<Fx>& fx, const MasterStep& step) {
    std::string r = "[state |-> \"";
    r += master_state_name(state);
    r += "\", v |-> "; master_trace_vars(r, v);
    r += ", event |-> \""; r += event_name(event);
    r += "\", msg |-> [";
    r += "version |-> "; detail::trace_int(r, static_cast<std::int64_t>(msg.version));
    r += ", version_supported |-> "; detail::trace_bool(r, msg.version_supported);
    r += ", last_seq |-> "; detail::trace_int(r, static_cast<std::int64_t>(msg.last_seq));
    r += ", trusted |-> "; detail::trace_bool(r, msg.trusted);
    r += ", round |-> "; detail::trace_round(r, msg.round);
    r += ", ranges_match |-> "; detail::trace_bool(r, msg.ranges_match);
    r += ", schema_moved |-> "; detail::trace_bool(r, msg.schema_moved);
    r += "], fx |-> [";
    r += "check_schema |-> \""; r += fx.check_schema_seen; r += "\"";
    r += ", compare_buckets |-> \""; r += fx.compare_buckets_seen; r += "\"";
    r += ", build_bounded_diff |-> \""; r += fx.build_bounded_diff_seen; r += "\"";
    r += ", build_whole_diff |-> \""; r += fx.build_whole_diff_seen; r += "\"";
    r += ", master_seq |-> "; detail::trace_int(r, static_cast<std::int64_t>(fx.master_seq_seen));
    r += ", replayable |-> "; detail::trace_bool(r, fx.replayable_seen);
    r += ", chunking |-> "; detail::trace_bool(r, fx.chunking_seen);
    r += "], next |-> \""; r += master_state_name(step.next);
    r += "\", vars |-> "; master_trace_vars(r, step.vars);
    r += ", cmds |-> <<";
    for (std::size_t i = 0; i < step.cmds.size(); ++i) {
        r += i ? ", \"" : "\""; r += cmd_name(step.cmds[i].kind); r += "\"";
    }
    r += ">>, transition |-> \""; r += transition_name(step.transition);
    r += "\"]";
    return r;
}

/// master_step, recorded when a trace sink is set (a test seam).
template <class Fx>
MasterStep master_step_traced(MasterState state, const MasterVars& v, MasterEvent event,
        const MasterInput& msg, Fx& fx) {
    if (!detail::machine_trace) return master_step(state, v, event, msg, fx);
    MasterTraced<Fx> traced{fx};
    auto step = master_step(state, v, event, msg, traced);
    detail::machine_trace("Master", master_trace_record(state, v, event, msg, traced, step));
    return step;
}

// Notify session machine. Generated from machines/notify.yaml.

enum class NotifyState : std::uint8_t { Idle, Registering, RegisteringDuringDispatch, Acquiring, Staging, StagingOwned, Ending, Publishing, Dispatching, Recovering };

inline constexpr auto notify_initial_state = NotifyState::Idle;

enum class NotifyEvent : std::uint8_t {
    register_query,  ///< register a query before evaluation
    registered,  ///< registration succeeded
    registration_failed,  ///< registration failed before installing the subscription
    remove_query,  ///< remove a query while the watch is quiescent
    write,  ///< an application write through Database
    request_notify,  ///< Database was asked to notify
    evaluate,  ///< start a watch evaluation
    acquired,  ///< pinning the read snapshot succeeded
    staged,  ///< the new analysis and results are staged
    ended,  ///< the watch's read statements are closed
    published,  ///< publication installed all staged state
    dispatch,  ///< start the Database callback batch
    dispatched,  ///< the callback batch was attempted in order
    query_failed,  ///< one query failed to produce rows
    callback_failed,  ///< one callback threw while consuming its result
    fault,  ///< fallible work for the whole batch failed
    recovered,  ///< no watch read transaction remains to be cleaned up
};

/// Which transition a step took. `none` means the event had no
/// transition and was dropped.
enum class NotifyTransition : std::uint8_t {
    none,
    start_registration,
    finish_registration,
    fail_registration,
    register_during_dispatch,
    defer_initial,
    fail_registration_during_dispatch,
    remove,
    accept_write,
    accept_notify,
    defer,
    start_read,
    start_staging,
    stage_owned,
    stage_query_failure,
    finish_staging,
    end_read,
    finish_read,
    finish_publication,
    start_dispatch,
    dispatch_deferred,
    finish_dispatch,
    fail_read,
    fail_without_read,
    report_callback_failure,
    fail_dispatch,
    finish_recovery,
};

inline const char* transition_name(NotifyTransition t) {
    switch (t) {
    case NotifyTransition::none: return "none";
    case NotifyTransition::start_registration: return "start_registration";
    case NotifyTransition::finish_registration: return "finish_registration";
    case NotifyTransition::fail_registration: return "fail_registration";
    case NotifyTransition::register_during_dispatch: return "register_during_dispatch";
    case NotifyTransition::defer_initial: return "defer_initial";
    case NotifyTransition::fail_registration_during_dispatch: return "fail_registration_during_dispatch";
    case NotifyTransition::remove: return "remove";
    case NotifyTransition::accept_write: return "accept_write";
    case NotifyTransition::accept_notify: return "accept_notify";
    case NotifyTransition::defer: return "defer";
    case NotifyTransition::start_read: return "start_read";
    case NotifyTransition::start_staging: return "start_staging";
    case NotifyTransition::stage_owned: return "stage_owned";
    case NotifyTransition::stage_query_failure: return "stage_query_failure";
    case NotifyTransition::finish_staging: return "finish_staging";
    case NotifyTransition::end_read: return "end_read";
    case NotifyTransition::finish_read: return "finish_read";
    case NotifyTransition::finish_publication: return "finish_publication";
    case NotifyTransition::start_dispatch: return "start_dispatch";
    case NotifyTransition::dispatch_deferred: return "dispatch_deferred";
    case NotifyTransition::finish_dispatch: return "finish_dispatch";
    case NotifyTransition::fail_read: return "fail_read";
    case NotifyTransition::fail_without_read: return "fail_without_read";
    case NotifyTransition::report_callback_failure: return "report_callback_failure";
    case NotifyTransition::fail_dispatch: return "fail_dispatch";
    case NotifyTransition::finish_recovery: return "finish_recovery";
    }
    return "?";
}

/// The Notify machine's variables.
struct NotifyVars {
    /// every subscription is owed an evaluation
    bool owe_all = false;
    /// a callback asked for another evaluation
    bool deferred = false;
};

/// Facts about an event that the Notify machine's guards read.
struct NotifyInput {
    bool acquire{};  ///< SQLite is in autocommit and a read transaction is needed
};

enum class NotifyCmdKind : std::uint8_t {
    acquire_read,  ///< pin the read snapshot with watch-owned statements
    release_read,  ///< close every watch-owned read statement before publishing
    discard_read,  ///< finalize every watch-owned read statement without stepping SQL
    record_query_failure,  ///< stage a failure for this query while continuing the batch
    defer_notify,  ///< combine these invalidations with the follow-up reading after dispatch
    evaluate_deferred,  ///< evaluate the combined invalidations now that dispatch has finished
};

/// A command the executor must carry out after a step.
struct NotifyCmd {
    NotifyCmdKind kind;
};

/// The result of one step: where the machine goes and what the executor
/// must do. Nothing is committed until the executor has run `cmds`.
struct NotifyStep {
    NotifyState next{};
    NotifyVars vars;
    NotifyTransition transition = NotifyTransition::none;
    std::array<NotifyCmd, 1> cmds{};
    std::size_t cmd_count = 0;
    LogLevel log_level = LogLevel::Debug;
    const char* log = nullptr;
};

/// One step of the Notify machine. `fx` supplies the effects and externs the
/// definition names; everything else is decided here.
template <class Fx>
NotifyStep notify_step(NotifyState state, const NotifyVars& v, NotifyEvent event,
                       const NotifyInput& msg, Fx& fx) {
    using S = NotifyState;
    NotifyStep step;
    step.next = state;
    step.vars = v;
    (void)msg; (void)fx;
    switch (event) {
    case NotifyEvent::register_query:
        if (state == S::Idle) {
            step.transition = NotifyTransition::start_registration;
            step.next = S::Registering;
            return step;
        }
        if (state == S::Dispatching) {
            step.transition = NotifyTransition::register_during_dispatch;
            step.next = S::RegisteringDuringDispatch;
            return step;
        }
        break;
    case NotifyEvent::registered:
        if (state == S::Registering) {
            step.transition = NotifyTransition::finish_registration;
            step.next = S::Idle;
            return step;
        }
        if (state == S::RegisteringDuringDispatch) {
            step.transition = NotifyTransition::defer_initial;
            step.next = S::Dispatching;
            step.vars.deferred = true;
            return step;
        }
        break;
    case NotifyEvent::registration_failed:
        if (state == S::Registering) {
            step.transition = NotifyTransition::fail_registration;
            step.next = S::Idle;
            return step;
        }
        if (state == S::RegisteringDuringDispatch) {
            step.transition = NotifyTransition::fail_registration_during_dispatch;
            step.next = S::Dispatching;
            return step;
        }
        break;
    case NotifyEvent::remove_query:
        if (state == S::Idle) {
            step.transition = NotifyTransition::remove;
            return step;
        }
        break;
    case NotifyEvent::write:
        if (state == S::Idle || state == S::Dispatching) {
            step.transition = NotifyTransition::accept_write;
            return step;
        }
        break;
    case NotifyEvent::request_notify:
        if (state == S::Idle) {
            step.transition = NotifyTransition::accept_notify;
            return step;
        }
        if (state == S::Dispatching) {
            step.transition = NotifyTransition::defer;
            step.vars.deferred = true;
            step.cmds[step.cmd_count++] = {NotifyCmdKind::defer_notify};
            return step;
        }
        break;
    case NotifyEvent::evaluate:
        if ((state == S::Idle) && msg.acquire) {
            step.transition = NotifyTransition::start_read;
            step.next = S::Acquiring;
            step.cmds[step.cmd_count++] = {NotifyCmdKind::acquire_read};
            return step;
        }
        if (state == S::Idle) {
            step.transition = NotifyTransition::start_staging;
            step.next = S::Staging;
            return step;
        }
        break;
    case NotifyEvent::acquired:
        if (state == S::Acquiring) {
            step.transition = NotifyTransition::stage_owned;
            step.next = S::StagingOwned;
            return step;
        }
        break;
    case NotifyEvent::staged:
        if (state == S::Staging) {
            step.transition = NotifyTransition::finish_staging;
            step.next = S::Publishing;
            return step;
        }
        if (state == S::StagingOwned) {
            step.transition = NotifyTransition::end_read;
            step.next = S::Ending;
            step.cmds[step.cmd_count++] = {NotifyCmdKind::release_read};
            return step;
        }
        break;
    case NotifyEvent::ended:
        if (state == S::Ending) {
            step.transition = NotifyTransition::finish_read;
            step.next = S::Publishing;
            return step;
        }
        break;
    case NotifyEvent::published:
        if (state == S::Publishing) {
            step.transition = NotifyTransition::finish_publication;
            step.next = S::Idle;
            step.vars.owe_all = false;
            return step;
        }
        break;
    case NotifyEvent::dispatch:
        if (state == S::Idle) {
            step.transition = NotifyTransition::start_dispatch;
            step.next = S::Dispatching;
            return step;
        }
        break;
    case NotifyEvent::dispatched:
        if ((state == S::Dispatching) && v.deferred) {
            step.transition = NotifyTransition::dispatch_deferred;
            step.next = S::Idle;
            step.vars.deferred = false;
            step.cmds[step.cmd_count++] = {NotifyCmdKind::evaluate_deferred};
            return step;
        }
        if (state == S::Dispatching) {
            step.transition = NotifyTransition::finish_dispatch;
            step.next = S::Idle;
            return step;
        }
        break;
    case NotifyEvent::query_failed:
        if (state == S::Staging || state == S::StagingOwned) {
            step.transition = NotifyTransition::stage_query_failure;
            step.cmds[step.cmd_count++] = {NotifyCmdKind::record_query_failure};
            return step;
        }
        break;
    case NotifyEvent::callback_failed:
        if (state == S::Dispatching) {
            step.transition = NotifyTransition::report_callback_failure;
            return step;
        }
        break;
    case NotifyEvent::fault:
        if (state == S::Acquiring || state == S::StagingOwned || state == S::Ending) {
            step.transition = NotifyTransition::fail_read;
            step.next = S::Recovering;
            step.vars.owe_all = true;
            step.cmds[step.cmd_count++] = {NotifyCmdKind::discard_read};
            return step;
        }
        if (state == S::Staging) {
            step.transition = NotifyTransition::fail_without_read;
            step.next = S::Recovering;
            step.vars.owe_all = true;
            return step;
        }
        if (state == S::Dispatching) {
            step.transition = NotifyTransition::fail_dispatch;
            step.vars.owe_all = true;
            return step;
        }
        break;
    case NotifyEvent::recovered:
        if (state == S::Recovering) {
            step.transition = NotifyTransition::finish_recovery;
            step.next = S::Idle;
            return step;
        }
        break;
    }
    return step;
}

inline const char* notify_state_name(NotifyState s) {
    switch (s) {
    case NotifyState::Idle: return "Idle";
    case NotifyState::Registering: return "Registering";
    case NotifyState::RegisteringDuringDispatch: return "RegisteringDuringDispatch";
    case NotifyState::Acquiring: return "Acquiring";
    case NotifyState::Staging: return "Staging";
    case NotifyState::StagingOwned: return "StagingOwned";
    case NotifyState::Ending: return "Ending";
    case NotifyState::Publishing: return "Publishing";
    case NotifyState::Dispatching: return "Dispatching";
    case NotifyState::Recovering: return "Recovering";
    }
    return "?";
}

inline const char* event_name(NotifyEvent e) {
    switch (e) {
    case NotifyEvent::register_query: return "register_query";
    case NotifyEvent::registered: return "registered";
    case NotifyEvent::registration_failed: return "registration_failed";
    case NotifyEvent::remove_query: return "remove_query";
    case NotifyEvent::write: return "write";
    case NotifyEvent::request_notify: return "request_notify";
    case NotifyEvent::evaluate: return "evaluate";
    case NotifyEvent::acquired: return "acquired";
    case NotifyEvent::staged: return "staged";
    case NotifyEvent::ended: return "ended";
    case NotifyEvent::published: return "published";
    case NotifyEvent::dispatch: return "dispatch";
    case NotifyEvent::dispatched: return "dispatched";
    case NotifyEvent::query_failed: return "query_failed";
    case NotifyEvent::callback_failed: return "callback_failed";
    case NotifyEvent::fault: return "fault";
    case NotifyEvent::recovered: return "recovered";
    }
    return "?";
}

inline const char* cmd_name(NotifyCmdKind k) {
    switch (k) {
    case NotifyCmdKind::acquire_read: return "acquire_read";
    case NotifyCmdKind::release_read: return "release_read";
    case NotifyCmdKind::discard_read: return "discard_read";
    case NotifyCmdKind::record_query_failure: return "record_query_failure";
    case NotifyCmdKind::defer_notify: return "defer_notify";
    case NotifyCmdKind::evaluate_deferred: return "evaluate_deferred";
    }
    return "?";
}

/// `fx` for a recorded step: passes every call through and keeps what it
/// returned. An effect the step did not consult stays "-", an extern 0.
template <class Fx>
struct NotifyTraced {
    Fx& fx;
};

inline void notify_trace_vars(std::string& r, const NotifyVars& v) {
    r += "[";
    r += "owe_all |-> "; detail::trace_bool(r, v.owe_all);
    r += ", deferred |-> "; detail::trace_bool(r, v.deferred);
    r += "]";
}

/// One step as a TLA+ record: what went in, what the effects and externs
/// returned, and what came out.
template <class Fx>
std::string notify_trace_record(NotifyState state, const NotifyVars& v, NotifyEvent event,
        const NotifyInput& msg, const NotifyTraced<Fx>& fx, const NotifyStep& step) {
    std::string r = "[state |-> \"";
    r += notify_state_name(state);
    r += "\", v |-> "; notify_trace_vars(r, v);
    r += ", event |-> \""; r += event_name(event);
    r += "\", msg |-> [";
    r += "acquire |-> "; detail::trace_bool(r, msg.acquire);
    r += "], fx |-> [";
    (void)fx;
    r += "key \\in {} |-> key";
    r += "], next |-> \""; r += notify_state_name(step.next);
    r += "\", vars |-> "; notify_trace_vars(r, step.vars);
    r += ", cmds |-> <<";
    for (std::size_t i = 0; i < step.cmd_count; ++i) {
        r += i ? ", \"" : "\""; r += cmd_name(step.cmds[i].kind); r += "\"";
    }
    r += ">>, transition |-> \""; r += transition_name(step.transition);
    r += "\"]";
    return r;
}

/// notify_step, recorded when a trace sink is set (a test seam).
template <class Fx>
NotifyStep notify_step_traced(NotifyState state, const NotifyVars& v, NotifyEvent event,
        const NotifyInput& msg, Fx& fx) {
    if (!detail::machine_trace) return notify_step(state, v, event, msg, fx);
    NotifyTraced<Fx> traced{fx};
    auto step = notify_step(state, v, event, msg, traced);
    detail::machine_trace("Notify", notify_trace_record(state, v, event, msg, traced, step));
    return step;
}

// Peer session machine. Generated from machines/peer.yaml.

enum class PeerState : std::uint8_t { Init, Negotiating, NegotiatingMaster, NegotiatingReplica, Diffing, DiffingMaster, DiffingReplica, Live, Error, ErrorMaster, ErrorReplica, ErrorBoth };

inline constexpr auto peer_initial_state = PeerState::Init;

enum class PeerEvent : std::uint8_t {
    call_start,  ///< Peer::start()
    call_flush,  ///< Peer::flush()
    call_reset,  ///< Peer::reset()
    recv_as_replica,  ///< a message the other side sent in its Replica role (for our Master)
    recv_as_master,  ///< a message the other side sent in its Master role (for our Replica)
};

/// Which transition a step took. `none` means the event had no
/// transition and was dropped.
enum class PeerTransition : std::uint8_t {
    none,
    start_again,
    start_on_server,
    start,
    flush,
    flush_not_ready,
    reset,
    negotiate,
    for_master_without_roles,
    for_master,
    for_replica_without_roles,
    hello_for_replica,
    for_replica,
};

inline const char* transition_name(PeerTransition t) {
    switch (t) {
    case PeerTransition::none: return "none";
    case PeerTransition::start_again: return "start_again";
    case PeerTransition::start_on_server: return "start_on_server";
    case PeerTransition::start: return "start";
    case PeerTransition::flush: return "flush";
    case PeerTransition::flush_not_ready: return "flush_not_ready";
    case PeerTransition::reset: return "reset";
    case PeerTransition::negotiate: return "negotiate";
    case PeerTransition::for_master_without_roles: return "for_master_without_roles";
    case PeerTransition::for_master: return "for_master";
    case PeerTransition::for_replica_without_roles: return "for_replica_without_roles";
    case PeerTransition::hello_for_replica: return "hello_for_replica";
    case PeerTransition::for_replica: return "for_replica";
    }
    return "?";
}

/// The Peer machine's variables.
struct PeerVars {
    /// The inner Master and Replica exist (ownership is settled).
    bool has_roles = false;
};

/// Facts about an event that the Peer machine's guards read.
struct PeerInput {
    bool is_hello{};  ///< the message is a HelloMsg
    bool is_server{};  ///< PeerConfig::role is Server
};

/// Resolve PeerConfig::owned_tables against the tracked tables; the other
/// side gets the rest. none: the patterns matched no table.
enum class PeerChooseOwnershipOutcome : std::uint8_t { ok, none };

/// Decide on the ownership the other side asks for. no_tables: its hello
/// claims none. outside_filter: it claims a table outside table_filter.
/// rejected: approve_ownership said no.
enum class PeerNegotiateOutcome : std::uint8_t { accepted, no_tables, outside_filter, rejected };

/// Create the inner sessions for the accepted ownership, forward the hello
/// to our Master, and add our Replica's own hello. not_opened: an inner
/// session could not be created (an unsupported table, say), and neither
/// exists. The rest as for forward_to_master.
enum class PeerOpenAndForwardHelloOutcome : std::uint8_t { ok, diff_sent, failed, threw, threw_fatal, not_opened };

/// Give the message to our Master and collect its answers. diff_sent: it
/// answered with a DiffReady, so its side of the handshake is done. failed:
/// the message was an ErrorMsg, an answer was an ErrorMsg, or our Replica
/// is in Error. threw: an inner session threw and our Replica is not in
/// Error. threw_fatal: it threw and our Replica is.
enum class PeerForwardToMasterOutcome : std::uint8_t { ok, diff_sent, failed, threw, threw_fatal };

/// Give the message to our Replica and collect its answers. live: our
/// Replica is Live afterwards. The rest as for forward_to_master.
enum class PeerForwardToReplicaOutcome : std::uint8_t { ok, live, failed, threw, threw_fatal };

enum class PeerCmdKind : std::uint8_t {
    create_roles,  ///< create the inner Master and Replica for the chosen ownership
    destroy_roles,  ///< destroy the inner Master and Replica
    send_own_hello,  ///< send our Replica's HelloMsg, naming the tables we own
    send_forwarded,  ///< send the answers the forward collected
    flush_master,  ///< send what our Master's flush() produces
    reply_error_as_master,  ///< send ErrorMsg in the Master role
    reply_error_as_replica,  ///< send ErrorMsg in the Replica role
    reply_outside_filter,  ///< send OwnershipRejected naming the table outside table_filter
    raise,  ///< throw to the caller
    rethrow,  ///< rethrow what the inner session threw
};

/// A command the executor must carry out after a step.
struct PeerCmd {
    PeerCmdKind kind;
    ErrorCode code{};
    const char* text{};
};

/// The result of one step: where the machine goes and what the executor
/// must do. Nothing is committed until the executor has run `cmds`.
struct PeerStep {
    PeerState next{};
    PeerVars vars;
    PeerTransition transition = PeerTransition::none;
    std::vector<PeerCmd> cmds;
    LogLevel log_level = LogLevel::Debug;
    const char* log = nullptr;
};

/// One step of the Peer machine. `fx` supplies the effects and externs the
/// definition names; everything else is decided here.
template <class Fx>
PeerStep peer_step(PeerState state, const PeerVars& v, PeerEvent event,
                   const PeerInput& msg, Fx& fx) {
    using S = PeerState;
    PeerStep step;
    step.next = state;
    step.vars = v;
    (void)msg; (void)fx;
    switch (event) {
    case PeerEvent::call_start:
        if (state == S::Negotiating || state == S::NegotiatingMaster || state == S::NegotiatingReplica || state == S::Diffing || state == S::DiffingMaster || state == S::DiffingReplica || state == S::Live || state == S::Error || state == S::ErrorMaster || state == S::ErrorReplica || state == S::ErrorBoth) {
            step.transition = PeerTransition::start_again;
            step.cmds.push_back({PeerCmdKind::raise, ErrorCode::InvalidState, "start() already called"});
            return step;
        }
        if ((state == S::Init) && msg.is_server) {
            step.transition = PeerTransition::start_on_server;
            step.cmds.push_back({PeerCmdKind::raise, ErrorCode::InvalidState, "server peer must not call start()"});
            return step;
        }
        if (state == S::Init) {
            switch (fx.choose_ownership()) {
            case PeerChooseOwnershipOutcome::ok:
                {
                    step.transition = PeerTransition::start;
                    step.next = S::Negotiating;
                    step.vars.has_roles = true;
                    step.cmds.push_back({PeerCmdKind::create_roles});
                    step.cmds.push_back({PeerCmdKind::send_own_hello});
                    return step;
                }
                break;
            case PeerChooseOwnershipOutcome::none:
                {
                    step.transition = PeerTransition::start;
                    step.next = S::Negotiating;
                    step.cmds.push_back({PeerCmdKind::raise, ErrorCode::InvalidState, "owned_tables patterns matched no tables"});
                    return step;
                }
                break;
            }
        }
        break;
    case PeerEvent::call_flush:
        if ((state == S::DiffingMaster || state == S::Live) && v.has_roles) {
            step.transition = PeerTransition::flush;
            step.cmds.push_back({PeerCmdKind::flush_master});
            return step;
        }
        {
            step.transition = PeerTransition::flush_not_ready;
            return step;
        }
        break;
    case PeerEvent::call_reset:
        {
            step.transition = PeerTransition::reset;
            step.next = S::Init;
            step.vars.has_roles = false;
            step.cmds.push_back({PeerCmdKind::destroy_roles});
            return step;
        }
        break;
    case PeerEvent::recv_as_replica:
        if ((msg.is_hello && ((state == S::Init) || ((state == S::Negotiating) && !(v.has_roles))))) {
            switch (fx.negotiate()) {
            case PeerNegotiateOutcome::no_tables:
                {
                    step.transition = PeerTransition::negotiate;
                    step.next = S::Error;
                    step.cmds.push_back({PeerCmdKind::reply_error_as_master, ErrorCode::ProtocolError, "peer hello must include owned_tables"});
                    return step;
                }
                break;
            case PeerNegotiateOutcome::outside_filter:
                {
                    step.transition = PeerTransition::negotiate;
                    step.next = S::Error;
                    step.cmds.push_back({PeerCmdKind::reply_outside_filter});
                    return step;
                }
                break;
            case PeerNegotiateOutcome::rejected:
                {
                    step.transition = PeerTransition::negotiate;
                    step.next = S::Error;
                    step.cmds.push_back({PeerCmdKind::reply_error_as_master, ErrorCode::OwnershipRejected, "ownership request rejected"});
                    return step;
                }
                break;
            case PeerNegotiateOutcome::accepted:
                {
                    switch (fx.open_and_forward_hello()) {
                    case PeerOpenAndForwardHelloOutcome::ok:
                        {
                            step.transition = PeerTransition::negotiate;
                            step.next = S::Diffing;
                            step.vars.has_roles = true;
                            step.cmds.push_back({PeerCmdKind::send_forwarded});
                            return step;
                        }
                        break;
                    case PeerOpenAndForwardHelloOutcome::diff_sent:
                        {
                            step.transition = PeerTransition::negotiate;
                            step.next = S::DiffingMaster;
                            step.vars.has_roles = true;
                            step.cmds.push_back({PeerCmdKind::send_forwarded});
                            return step;
                        }
                        break;
                    case PeerOpenAndForwardHelloOutcome::failed:
                        {
                            step.transition = PeerTransition::negotiate;
                            step.next = S::Error;
                            step.vars.has_roles = true;
                            step.cmds.push_back({PeerCmdKind::send_forwarded});
                            return step;
                        }
                        break;
                    case PeerOpenAndForwardHelloOutcome::threw:
                        {
                            step.transition = PeerTransition::negotiate;
                            step.next = S::Diffing;
                            step.vars.has_roles = true;
                            step.cmds.push_back({PeerCmdKind::rethrow});
                            return step;
                        }
                        break;
                    case PeerOpenAndForwardHelloOutcome::threw_fatal:
                        {
                            step.transition = PeerTransition::negotiate;
                            step.next = S::Error;
                            step.vars.has_roles = true;
                            step.cmds.push_back({PeerCmdKind::rethrow});
                            return step;
                        }
                        break;
                    case PeerOpenAndForwardHelloOutcome::not_opened:
                        {
                            step.transition = PeerTransition::negotiate;
                            step.next = S::Diffing;
                            step.cmds.push_back({PeerCmdKind::rethrow});
                            return step;
                        }
                        break;
                    }
                }
                break;
            }
        }
        if (!(v.has_roles)) {
            step.transition = PeerTransition::for_master_without_roles;
            step.cmds.push_back({PeerCmdKind::reply_error_as_master, ErrorCode::InvalidState, "master not initialized"});
            return step;
        }
        {
            switch (fx.forward_to_master()) {
            case PeerForwardToMasterOutcome::ok:
                if ((!((((((state == S::Error) || (state == S::ErrorMaster)) || (state == S::ErrorReplica)) || (state == S::ErrorBoth)))) && ((((((state == S::NegotiatingMaster) || (state == S::DiffingMaster)) || (state == S::Live)) || (state == S::ErrorMaster)) || (state == S::ErrorBoth)))) && ((((((state == S::NegotiatingReplica) || (state == S::DiffingReplica)) || (state == S::Live)) || (state == S::ErrorReplica)) || (state == S::ErrorBoth)))) {
                    step.transition = PeerTransition::for_master;
                    step.next = S::Live;
                    step.cmds.push_back({PeerCmdKind::send_forwarded});
                    return step;
                }
                {
                    step.transition = PeerTransition::for_master;
                    step.cmds.push_back({PeerCmdKind::send_forwarded});
                    return step;
                }
                break;
            case PeerForwardToMasterOutcome::diff_sent:
                if (!((((((state == S::Error) || (state == S::ErrorMaster)) || (state == S::ErrorReplica)) || (state == S::ErrorBoth)))) && ((((((state == S::NegotiatingReplica) || (state == S::DiffingReplica)) || (state == S::Live)) || (state == S::ErrorReplica)) || (state == S::ErrorBoth)))) {
                    step.transition = PeerTransition::for_master;
                    step.next = S::Live;
                    step.cmds.push_back({PeerCmdKind::send_forwarded});
                    return step;
                }
                if ((((((state == S::NegotiatingReplica) || (state == S::DiffingReplica)) || (state == S::Live)) || (state == S::ErrorReplica)) || (state == S::ErrorBoth))) {
                    step.transition = PeerTransition::for_master;
                    step.next = S::ErrorBoth;
                    step.cmds.push_back({PeerCmdKind::send_forwarded});
                    return step;
                }
                if (((((state == S::Error) || (state == S::ErrorMaster)) || (state == S::ErrorReplica)) || (state == S::ErrorBoth))) {
                    step.transition = PeerTransition::for_master;
                    step.next = S::ErrorMaster;
                    step.cmds.push_back({PeerCmdKind::send_forwarded});
                    return step;
                }
                if (((state == S::Negotiating) || (state == S::NegotiatingMaster)) || (state == S::NegotiatingReplica)) {
                    step.transition = PeerTransition::for_master;
                    step.next = S::NegotiatingMaster;
                    step.cmds.push_back({PeerCmdKind::send_forwarded});
                    return step;
                }
                {
                    step.transition = PeerTransition::for_master;
                    step.next = S::DiffingMaster;
                    step.cmds.push_back({PeerCmdKind::send_forwarded});
                    return step;
                }
                break;
            case PeerForwardToMasterOutcome::failed:
                if (((((((state == S::NegotiatingMaster) || (state == S::DiffingMaster)) || (state == S::Live)) || (state == S::ErrorMaster)) || (state == S::ErrorBoth))) && ((((((state == S::NegotiatingReplica) || (state == S::DiffingReplica)) || (state == S::Live)) || (state == S::ErrorReplica)) || (state == S::ErrorBoth)))) {
                    step.transition = PeerTransition::for_master;
                    step.next = S::ErrorBoth;
                    step.cmds.push_back({PeerCmdKind::send_forwarded});
                    return step;
                }
                if ((((((state == S::NegotiatingMaster) || (state == S::DiffingMaster)) || (state == S::Live)) || (state == S::ErrorMaster)) || (state == S::ErrorBoth))) {
                    step.transition = PeerTransition::for_master;
                    step.next = S::ErrorMaster;
                    step.cmds.push_back({PeerCmdKind::send_forwarded});
                    return step;
                }
                if ((((((state == S::NegotiatingReplica) || (state == S::DiffingReplica)) || (state == S::Live)) || (state == S::ErrorReplica)) || (state == S::ErrorBoth))) {
                    step.transition = PeerTransition::for_master;
                    step.next = S::ErrorReplica;
                    step.cmds.push_back({PeerCmdKind::send_forwarded});
                    return step;
                }
                {
                    step.transition = PeerTransition::for_master;
                    step.next = S::Error;
                    step.cmds.push_back({PeerCmdKind::send_forwarded});
                    return step;
                }
                break;
            case PeerForwardToMasterOutcome::threw:
                {
                    step.transition = PeerTransition::for_master;
                    step.cmds.push_back({PeerCmdKind::rethrow});
                    return step;
                }
                break;
            case PeerForwardToMasterOutcome::threw_fatal:
                if (((((((state == S::NegotiatingMaster) || (state == S::DiffingMaster)) || (state == S::Live)) || (state == S::ErrorMaster)) || (state == S::ErrorBoth))) && ((((((state == S::NegotiatingReplica) || (state == S::DiffingReplica)) || (state == S::Live)) || (state == S::ErrorReplica)) || (state == S::ErrorBoth)))) {
                    step.transition = PeerTransition::for_master;
                    step.next = S::ErrorBoth;
                    step.cmds.push_back({PeerCmdKind::rethrow});
                    return step;
                }
                if ((((((state == S::NegotiatingMaster) || (state == S::DiffingMaster)) || (state == S::Live)) || (state == S::ErrorMaster)) || (state == S::ErrorBoth))) {
                    step.transition = PeerTransition::for_master;
                    step.next = S::ErrorMaster;
                    step.cmds.push_back({PeerCmdKind::rethrow});
                    return step;
                }
                if ((((((state == S::NegotiatingReplica) || (state == S::DiffingReplica)) || (state == S::Live)) || (state == S::ErrorReplica)) || (state == S::ErrorBoth))) {
                    step.transition = PeerTransition::for_master;
                    step.next = S::ErrorReplica;
                    step.cmds.push_back({PeerCmdKind::rethrow});
                    return step;
                }
                {
                    step.transition = PeerTransition::for_master;
                    step.next = S::Error;
                    step.cmds.push_back({PeerCmdKind::rethrow});
                    return step;
                }
                break;
            }
        }
        break;
    case PeerEvent::recv_as_master:
        if (!(v.has_roles)) {
            step.transition = PeerTransition::for_replica_without_roles;
            step.cmds.push_back({PeerCmdKind::reply_error_as_replica, ErrorCode::InvalidState, "replica not initialized"});
            return step;
        }
        if ((state == S::Negotiating || state == S::NegotiatingMaster || state == S::NegotiatingReplica) && msg.is_hello) {
            switch (fx.forward_to_replica()) {
            case PeerForwardToReplicaOutcome::ok:
                if ((((((state == S::NegotiatingMaster) || (state == S::DiffingMaster)) || (state == S::Live)) || (state == S::ErrorMaster)) || (state == S::ErrorBoth))) {
                    step.transition = PeerTransition::hello_for_replica;
                    step.next = S::DiffingMaster;
                    step.cmds.push_back({PeerCmdKind::send_forwarded});
                    return step;
                }
                if ((((((state == S::NegotiatingReplica) || (state == S::DiffingReplica)) || (state == S::Live)) || (state == S::ErrorReplica)) || (state == S::ErrorBoth))) {
                    step.transition = PeerTransition::hello_for_replica;
                    step.next = S::DiffingReplica;
                    step.cmds.push_back({PeerCmdKind::send_forwarded});
                    return step;
                }
                {
                    step.transition = PeerTransition::hello_for_replica;
                    step.next = S::Diffing;
                    step.cmds.push_back({PeerCmdKind::send_forwarded});
                    return step;
                }
                break;
            case PeerForwardToReplicaOutcome::live:
                if ((((((state == S::NegotiatingMaster) || (state == S::DiffingMaster)) || (state == S::Live)) || (state == S::ErrorMaster)) || (state == S::ErrorBoth))) {
                    step.transition = PeerTransition::hello_for_replica;
                    step.next = S::Live;
                    step.cmds.push_back({PeerCmdKind::send_forwarded});
                    return step;
                }
                {
                    step.transition = PeerTransition::hello_for_replica;
                    step.next = S::DiffingReplica;
                    step.cmds.push_back({PeerCmdKind::send_forwarded});
                    return step;
                }
                break;
            case PeerForwardToReplicaOutcome::failed:
                if (((((((state == S::NegotiatingMaster) || (state == S::DiffingMaster)) || (state == S::Live)) || (state == S::ErrorMaster)) || (state == S::ErrorBoth))) && ((((((state == S::NegotiatingReplica) || (state == S::DiffingReplica)) || (state == S::Live)) || (state == S::ErrorReplica)) || (state == S::ErrorBoth)))) {
                    step.transition = PeerTransition::hello_for_replica;
                    step.next = S::ErrorBoth;
                    step.cmds.push_back({PeerCmdKind::send_forwarded});
                    return step;
                }
                if ((((((state == S::NegotiatingMaster) || (state == S::DiffingMaster)) || (state == S::Live)) || (state == S::ErrorMaster)) || (state == S::ErrorBoth))) {
                    step.transition = PeerTransition::hello_for_replica;
                    step.next = S::ErrorMaster;
                    step.cmds.push_back({PeerCmdKind::send_forwarded});
                    return step;
                }
                if ((((((state == S::NegotiatingReplica) || (state == S::DiffingReplica)) || (state == S::Live)) || (state == S::ErrorReplica)) || (state == S::ErrorBoth))) {
                    step.transition = PeerTransition::hello_for_replica;
                    step.next = S::ErrorReplica;
                    step.cmds.push_back({PeerCmdKind::send_forwarded});
                    return step;
                }
                {
                    step.transition = PeerTransition::hello_for_replica;
                    step.next = S::Error;
                    step.cmds.push_back({PeerCmdKind::send_forwarded});
                    return step;
                }
                break;
            case PeerForwardToReplicaOutcome::threw:
                if ((((((state == S::NegotiatingMaster) || (state == S::DiffingMaster)) || (state == S::Live)) || (state == S::ErrorMaster)) || (state == S::ErrorBoth))) {
                    step.transition = PeerTransition::hello_for_replica;
                    step.next = S::DiffingMaster;
                    step.cmds.push_back({PeerCmdKind::rethrow});
                    return step;
                }
                if ((((((state == S::NegotiatingReplica) || (state == S::DiffingReplica)) || (state == S::Live)) || (state == S::ErrorReplica)) || (state == S::ErrorBoth))) {
                    step.transition = PeerTransition::hello_for_replica;
                    step.next = S::DiffingReplica;
                    step.cmds.push_back({PeerCmdKind::rethrow});
                    return step;
                }
                {
                    step.transition = PeerTransition::hello_for_replica;
                    step.next = S::Diffing;
                    step.cmds.push_back({PeerCmdKind::rethrow});
                    return step;
                }
                break;
            case PeerForwardToReplicaOutcome::threw_fatal:
                if (((((((state == S::NegotiatingMaster) || (state == S::DiffingMaster)) || (state == S::Live)) || (state == S::ErrorMaster)) || (state == S::ErrorBoth))) && ((((((state == S::NegotiatingReplica) || (state == S::DiffingReplica)) || (state == S::Live)) || (state == S::ErrorReplica)) || (state == S::ErrorBoth)))) {
                    step.transition = PeerTransition::hello_for_replica;
                    step.next = S::ErrorBoth;
                    step.cmds.push_back({PeerCmdKind::rethrow});
                    return step;
                }
                if ((((((state == S::NegotiatingMaster) || (state == S::DiffingMaster)) || (state == S::Live)) || (state == S::ErrorMaster)) || (state == S::ErrorBoth))) {
                    step.transition = PeerTransition::hello_for_replica;
                    step.next = S::ErrorMaster;
                    step.cmds.push_back({PeerCmdKind::rethrow});
                    return step;
                }
                if ((((((state == S::NegotiatingReplica) || (state == S::DiffingReplica)) || (state == S::Live)) || (state == S::ErrorReplica)) || (state == S::ErrorBoth))) {
                    step.transition = PeerTransition::hello_for_replica;
                    step.next = S::ErrorReplica;
                    step.cmds.push_back({PeerCmdKind::rethrow});
                    return step;
                }
                {
                    step.transition = PeerTransition::hello_for_replica;
                    step.next = S::Error;
                    step.cmds.push_back({PeerCmdKind::rethrow});
                    return step;
                }
                break;
            }
        }
        {
            switch (fx.forward_to_replica()) {
            case PeerForwardToReplicaOutcome::ok:
                if ((!((((((state == S::Error) || (state == S::ErrorMaster)) || (state == S::ErrorReplica)) || (state == S::ErrorBoth)))) && ((((((state == S::NegotiatingMaster) || (state == S::DiffingMaster)) || (state == S::Live)) || (state == S::ErrorMaster)) || (state == S::ErrorBoth)))) && ((((((state == S::NegotiatingReplica) || (state == S::DiffingReplica)) || (state == S::Live)) || (state == S::ErrorReplica)) || (state == S::ErrorBoth)))) {
                    step.transition = PeerTransition::for_replica;
                    step.next = S::Live;
                    step.cmds.push_back({PeerCmdKind::send_forwarded});
                    return step;
                }
                {
                    step.transition = PeerTransition::for_replica;
                    step.cmds.push_back({PeerCmdKind::send_forwarded});
                    return step;
                }
                break;
            case PeerForwardToReplicaOutcome::live:
                if (!((((((state == S::Error) || (state == S::ErrorMaster)) || (state == S::ErrorReplica)) || (state == S::ErrorBoth)))) && ((((((state == S::NegotiatingMaster) || (state == S::DiffingMaster)) || (state == S::Live)) || (state == S::ErrorMaster)) || (state == S::ErrorBoth)))) {
                    step.transition = PeerTransition::for_replica;
                    step.next = S::Live;
                    step.cmds.push_back({PeerCmdKind::send_forwarded});
                    return step;
                }
                if ((((((state == S::NegotiatingMaster) || (state == S::DiffingMaster)) || (state == S::Live)) || (state == S::ErrorMaster)) || (state == S::ErrorBoth))) {
                    step.transition = PeerTransition::for_replica;
                    step.next = S::ErrorBoth;
                    step.cmds.push_back({PeerCmdKind::send_forwarded});
                    return step;
                }
                if (((((state == S::Error) || (state == S::ErrorMaster)) || (state == S::ErrorReplica)) || (state == S::ErrorBoth))) {
                    step.transition = PeerTransition::for_replica;
                    step.next = S::ErrorReplica;
                    step.cmds.push_back({PeerCmdKind::send_forwarded});
                    return step;
                }
                if (((state == S::Negotiating) || (state == S::NegotiatingMaster)) || (state == S::NegotiatingReplica)) {
                    step.transition = PeerTransition::for_replica;
                    step.next = S::NegotiatingReplica;
                    step.cmds.push_back({PeerCmdKind::send_forwarded});
                    return step;
                }
                {
                    step.transition = PeerTransition::for_replica;
                    step.next = S::DiffingReplica;
                    step.cmds.push_back({PeerCmdKind::send_forwarded});
                    return step;
                }
                break;
            case PeerForwardToReplicaOutcome::failed:
                if (((((((state == S::NegotiatingMaster) || (state == S::DiffingMaster)) || (state == S::Live)) || (state == S::ErrorMaster)) || (state == S::ErrorBoth))) && ((((((state == S::NegotiatingReplica) || (state == S::DiffingReplica)) || (state == S::Live)) || (state == S::ErrorReplica)) || (state == S::ErrorBoth)))) {
                    step.transition = PeerTransition::for_replica;
                    step.next = S::ErrorBoth;
                    step.cmds.push_back({PeerCmdKind::send_forwarded});
                    return step;
                }
                if ((((((state == S::NegotiatingMaster) || (state == S::DiffingMaster)) || (state == S::Live)) || (state == S::ErrorMaster)) || (state == S::ErrorBoth))) {
                    step.transition = PeerTransition::for_replica;
                    step.next = S::ErrorMaster;
                    step.cmds.push_back({PeerCmdKind::send_forwarded});
                    return step;
                }
                if ((((((state == S::NegotiatingReplica) || (state == S::DiffingReplica)) || (state == S::Live)) || (state == S::ErrorReplica)) || (state == S::ErrorBoth))) {
                    step.transition = PeerTransition::for_replica;
                    step.next = S::ErrorReplica;
                    step.cmds.push_back({PeerCmdKind::send_forwarded});
                    return step;
                }
                {
                    step.transition = PeerTransition::for_replica;
                    step.next = S::Error;
                    step.cmds.push_back({PeerCmdKind::send_forwarded});
                    return step;
                }
                break;
            case PeerForwardToReplicaOutcome::threw:
                {
                    step.transition = PeerTransition::for_replica;
                    step.cmds.push_back({PeerCmdKind::rethrow});
                    return step;
                }
                break;
            case PeerForwardToReplicaOutcome::threw_fatal:
                if (((((((state == S::NegotiatingMaster) || (state == S::DiffingMaster)) || (state == S::Live)) || (state == S::ErrorMaster)) || (state == S::ErrorBoth))) && ((((((state == S::NegotiatingReplica) || (state == S::DiffingReplica)) || (state == S::Live)) || (state == S::ErrorReplica)) || (state == S::ErrorBoth)))) {
                    step.transition = PeerTransition::for_replica;
                    step.next = S::ErrorBoth;
                    step.cmds.push_back({PeerCmdKind::rethrow});
                    return step;
                }
                if ((((((state == S::NegotiatingMaster) || (state == S::DiffingMaster)) || (state == S::Live)) || (state == S::ErrorMaster)) || (state == S::ErrorBoth))) {
                    step.transition = PeerTransition::for_replica;
                    step.next = S::ErrorMaster;
                    step.cmds.push_back({PeerCmdKind::rethrow});
                    return step;
                }
                if ((((((state == S::NegotiatingReplica) || (state == S::DiffingReplica)) || (state == S::Live)) || (state == S::ErrorReplica)) || (state == S::ErrorBoth))) {
                    step.transition = PeerTransition::for_replica;
                    step.next = S::ErrorReplica;
                    step.cmds.push_back({PeerCmdKind::rethrow});
                    return step;
                }
                {
                    step.transition = PeerTransition::for_replica;
                    step.next = S::Error;
                    step.cmds.push_back({PeerCmdKind::rethrow});
                    return step;
                }
                break;
            }
        }
        break;
    }
    return step;
}

inline const char* peer_state_name(PeerState s) {
    switch (s) {
    case PeerState::Init: return "Init";
    case PeerState::Negotiating: return "Negotiating";
    case PeerState::NegotiatingMaster: return "NegotiatingMaster";
    case PeerState::NegotiatingReplica: return "NegotiatingReplica";
    case PeerState::Diffing: return "Diffing";
    case PeerState::DiffingMaster: return "DiffingMaster";
    case PeerState::DiffingReplica: return "DiffingReplica";
    case PeerState::Live: return "Live";
    case PeerState::Error: return "Error";
    case PeerState::ErrorMaster: return "ErrorMaster";
    case PeerState::ErrorReplica: return "ErrorReplica";
    case PeerState::ErrorBoth: return "ErrorBoth";
    }
    return "?";
}

inline const char* event_name(PeerEvent e) {
    switch (e) {
    case PeerEvent::call_start: return "call_start";
    case PeerEvent::call_flush: return "call_flush";
    case PeerEvent::call_reset: return "call_reset";
    case PeerEvent::recv_as_replica: return "recv_as_replica";
    case PeerEvent::recv_as_master: return "recv_as_master";
    }
    return "?";
}

inline const char* cmd_name(PeerCmdKind k) {
    switch (k) {
    case PeerCmdKind::create_roles: return "create_roles";
    case PeerCmdKind::destroy_roles: return "destroy_roles";
    case PeerCmdKind::send_own_hello: return "send_own_hello";
    case PeerCmdKind::send_forwarded: return "send_forwarded";
    case PeerCmdKind::flush_master: return "flush_master";
    case PeerCmdKind::reply_error_as_master: return "reply_error_as_master";
    case PeerCmdKind::reply_error_as_replica: return "reply_error_as_replica";
    case PeerCmdKind::reply_outside_filter: return "reply_outside_filter";
    case PeerCmdKind::raise: return "raise";
    case PeerCmdKind::rethrow: return "rethrow";
    }
    return "?";
}

inline const char* outcome_name(PeerChooseOwnershipOutcome o) {
    switch (o) {
    case PeerChooseOwnershipOutcome::ok: return "ok";
    case PeerChooseOwnershipOutcome::none: return "none";
    }
    return "?";
}

inline const char* outcome_name(PeerNegotiateOutcome o) {
    switch (o) {
    case PeerNegotiateOutcome::accepted: return "accepted";
    case PeerNegotiateOutcome::no_tables: return "no_tables";
    case PeerNegotiateOutcome::outside_filter: return "outside_filter";
    case PeerNegotiateOutcome::rejected: return "rejected";
    }
    return "?";
}

inline const char* outcome_name(PeerOpenAndForwardHelloOutcome o) {
    switch (o) {
    case PeerOpenAndForwardHelloOutcome::ok: return "ok";
    case PeerOpenAndForwardHelloOutcome::diff_sent: return "diff_sent";
    case PeerOpenAndForwardHelloOutcome::failed: return "failed";
    case PeerOpenAndForwardHelloOutcome::threw: return "threw";
    case PeerOpenAndForwardHelloOutcome::threw_fatal: return "threw_fatal";
    case PeerOpenAndForwardHelloOutcome::not_opened: return "not_opened";
    }
    return "?";
}

inline const char* outcome_name(PeerForwardToMasterOutcome o) {
    switch (o) {
    case PeerForwardToMasterOutcome::ok: return "ok";
    case PeerForwardToMasterOutcome::diff_sent: return "diff_sent";
    case PeerForwardToMasterOutcome::failed: return "failed";
    case PeerForwardToMasterOutcome::threw: return "threw";
    case PeerForwardToMasterOutcome::threw_fatal: return "threw_fatal";
    }
    return "?";
}

inline const char* outcome_name(PeerForwardToReplicaOutcome o) {
    switch (o) {
    case PeerForwardToReplicaOutcome::ok: return "ok";
    case PeerForwardToReplicaOutcome::live: return "live";
    case PeerForwardToReplicaOutcome::failed: return "failed";
    case PeerForwardToReplicaOutcome::threw: return "threw";
    case PeerForwardToReplicaOutcome::threw_fatal: return "threw_fatal";
    }
    return "?";
}

/// `fx` for a recorded step: passes every call through and keeps what it
/// returned. An effect the step did not consult stays "-", an extern 0.
template <class Fx>
struct PeerTraced {
    Fx& fx;
    const char* choose_ownership_seen = "-";
    const char* negotiate_seen = "-";
    const char* open_and_forward_hello_seen = "-";
    const char* forward_to_master_seen = "-";
    const char* forward_to_replica_seen = "-";
    PeerChooseOwnershipOutcome choose_ownership() {
        auto o = fx.choose_ownership();
        choose_ownership_seen = outcome_name(o);
        return o;
    }
    PeerNegotiateOutcome negotiate() {
        auto o = fx.negotiate();
        negotiate_seen = outcome_name(o);
        return o;
    }
    PeerOpenAndForwardHelloOutcome open_and_forward_hello() {
        auto o = fx.open_and_forward_hello();
        open_and_forward_hello_seen = outcome_name(o);
        return o;
    }
    PeerForwardToMasterOutcome forward_to_master() {
        auto o = fx.forward_to_master();
        forward_to_master_seen = outcome_name(o);
        return o;
    }
    PeerForwardToReplicaOutcome forward_to_replica() {
        auto o = fx.forward_to_replica();
        forward_to_replica_seen = outcome_name(o);
        return o;
    }
};

inline void peer_trace_vars(std::string& r, const PeerVars& v) {
    r += "[";
    r += "has_roles |-> "; detail::trace_bool(r, v.has_roles);
    r += "]";
}

/// One step as a TLA+ record: what went in, what the effects and externs
/// returned, and what came out.
template <class Fx>
std::string peer_trace_record(PeerState state, const PeerVars& v, PeerEvent event,
        const PeerInput& msg, const PeerTraced<Fx>& fx, const PeerStep& step) {
    std::string r = "[state |-> \"";
    r += peer_state_name(state);
    r += "\", v |-> "; peer_trace_vars(r, v);
    r += ", event |-> \""; r += event_name(event);
    r += "\", msg |-> [";
    r += "is_hello |-> "; detail::trace_bool(r, msg.is_hello);
    r += ", is_server |-> "; detail::trace_bool(r, msg.is_server);
    r += "], fx |-> [";
    r += "choose_ownership |-> \""; r += fx.choose_ownership_seen; r += "\"";
    r += ", negotiate |-> \""; r += fx.negotiate_seen; r += "\"";
    r += ", open_and_forward_hello |-> \""; r += fx.open_and_forward_hello_seen; r += "\"";
    r += ", forward_to_master |-> \""; r += fx.forward_to_master_seen; r += "\"";
    r += ", forward_to_replica |-> \""; r += fx.forward_to_replica_seen; r += "\"";
    r += "], next |-> \""; r += peer_state_name(step.next);
    r += "\", vars |-> "; peer_trace_vars(r, step.vars);
    r += ", cmds |-> <<";
    for (std::size_t i = 0; i < step.cmds.size(); ++i) {
        r += i ? ", \"" : "\""; r += cmd_name(step.cmds[i].kind); r += "\"";
    }
    r += ">>, transition |-> \""; r += transition_name(step.transition);
    r += "\"]";
    return r;
}

/// peer_step, recorded when a trace sink is set (a test seam).
template <class Fx>
PeerStep peer_step_traced(PeerState state, const PeerVars& v, PeerEvent event,
        const PeerInput& msg, Fx& fx) {
    if (!detail::machine_trace) return peer_step(state, v, event, msg, fx);
    PeerTraced<Fx> traced{fx};
    auto step = peer_step(state, v, event, msg, traced);
    detail::machine_trace("Peer", peer_trace_record(state, v, event, msg, traced, step));
    return step;
}

// Replica session machine. Generated from machines/replica.yaml.

inline constexpr auto replica_initial_state = Replica::State::Init;

enum class ReplicaEvent : std::uint8_t {
    start,  ///< the Replica object is created on its database
    call_hello,  ///< Replica::hello()
    call_converge,  ///< Replica::converge()
    call_reset,  ///< Replica::reset()
    recv_hello,  ///< HelloMsg from the master
    recv_need_buckets,  ///< NeedBucketsMsg
    recv_diff_ready,  ///< DiffReadyMsg
    recv_changeset,  ///< ChangesetMsg
    recv_held,  ///< a changeset that arrived early and was held, now released
    recv_shed,  ///< the highest sequence a full buffer shed, stepped after the held changesets on release
    recv_error,  ///< ErrorMsg
    recv_other,  ///< a message a master never sends
};

/// Which transition a step took. `none` means the event had no
/// transition and was dropped.
enum class ReplicaTransition : std::uint8_t {
    none,
    started,
    hello_called,
    converge_called,
    reset_called,
    hello_wrong_version,
    hello_fast_reconnect,
    hello_begin_round,
    hello_unexpected,
    need_stale,
    need_already_satisfied,
    need_unexpected,
    need_untracked_table,
    need_all_match,
    need_rows,
    diff_stale,
    diff_below_seq_in_round,
    diff_below_seq,
    diff_partial_out_of_round,
    diff_unexpected,
    diff_partial,
    diff_complete,
    changeset_duplicate,
    changeset_gap,
    changeset_apply,
    changeset_early_stale,
    changeset_early,
    held_stale,
    held_apply,
    held_gap,
    held_later,
    shed_covered,
    shed_behind,
    shed_later,
    error_stale,
    error_resync,
    error_resync_not_syncing,
    error_schema_changed,
    error_schema_mismatch_in_round,
    error_schema_mismatch,
    error_version_refused_hello,
    error_version_refused_round,
    error_fatal,
    unexpected_message,
};

inline const char* transition_name(ReplicaTransition t) {
    switch (t) {
    case ReplicaTransition::none: return "none";
    case ReplicaTransition::started: return "started";
    case ReplicaTransition::hello_called: return "hello_called";
    case ReplicaTransition::converge_called: return "converge_called";
    case ReplicaTransition::reset_called: return "reset_called";
    case ReplicaTransition::hello_wrong_version: return "hello_wrong_version";
    case ReplicaTransition::hello_fast_reconnect: return "hello_fast_reconnect";
    case ReplicaTransition::hello_begin_round: return "hello_begin_round";
    case ReplicaTransition::hello_unexpected: return "hello_unexpected";
    case ReplicaTransition::need_stale: return "need_stale";
    case ReplicaTransition::need_already_satisfied: return "need_already_satisfied";
    case ReplicaTransition::need_unexpected: return "need_unexpected";
    case ReplicaTransition::need_untracked_table: return "need_untracked_table";
    case ReplicaTransition::need_all_match: return "need_all_match";
    case ReplicaTransition::need_rows: return "need_rows";
    case ReplicaTransition::diff_stale: return "diff_stale";
    case ReplicaTransition::diff_below_seq_in_round: return "diff_below_seq_in_round";
    case ReplicaTransition::diff_below_seq: return "diff_below_seq";
    case ReplicaTransition::diff_partial_out_of_round: return "diff_partial_out_of_round";
    case ReplicaTransition::diff_unexpected: return "diff_unexpected";
    case ReplicaTransition::diff_partial: return "diff_partial";
    case ReplicaTransition::diff_complete: return "diff_complete";
    case ReplicaTransition::changeset_duplicate: return "changeset_duplicate";
    case ReplicaTransition::changeset_gap: return "changeset_gap";
    case ReplicaTransition::changeset_apply: return "changeset_apply";
    case ReplicaTransition::changeset_early_stale: return "changeset_early_stale";
    case ReplicaTransition::changeset_early: return "changeset_early";
    case ReplicaTransition::held_stale: return "held_stale";
    case ReplicaTransition::held_apply: return "held_apply";
    case ReplicaTransition::held_gap: return "held_gap";
    case ReplicaTransition::held_later: return "held_later";
    case ReplicaTransition::shed_covered: return "shed_covered";
    case ReplicaTransition::shed_behind: return "shed_behind";
    case ReplicaTransition::shed_later: return "shed_later";
    case ReplicaTransition::error_stale: return "error_stale";
    case ReplicaTransition::error_resync: return "error_resync";
    case ReplicaTransition::error_resync_not_syncing: return "error_resync_not_syncing";
    case ReplicaTransition::error_schema_changed: return "error_schema_changed";
    case ReplicaTransition::error_schema_mismatch_in_round: return "error_schema_mismatch_in_round";
    case ReplicaTransition::error_schema_mismatch: return "error_schema_mismatch";
    case ReplicaTransition::error_version_refused_hello: return "error_version_refused_hello";
    case ReplicaTransition::error_version_refused_round: return "error_version_refused_round";
    case ReplicaTransition::error_fatal: return "error_fatal";
    case ReplicaTransition::unexpected_message: return "unexpected_message";
    }
    return "?";
}

/// The Replica machine's variables.
struct ReplicaVars {
    /// Last master sequence applied. Mirrors the value stored in the
    /// database.
    Seq seq = 0;
    /// Id of the diff round in progress, or of the last one. 0 before the
    /// first round, after reset(), and in a protocol-7 session.
    RoundId round = 0;
    /// False once the round's complete diff has been applied. A duplicate
    /// of that round's NeedBuckets arriving afterwards must not send the
    /// replica back to hash rows for a round the master has closed.
    bool round_open = false;
    /// Protocol version this replica is offering. Starts at
    /// ReplicaConfig::protocol_version and drops to base_version when a
    /// master refuses it.
    std::uint32_t wire_version = kProtocolVersion;
    /// The rows have moved without the sequence: a partial diff was
    /// applied. Until a complete diff lands, `seq` no longer says what this
    /// replica holds, so it must not be offered to the master as a place to
    /// resume from (found by TLC, formal/Sync.tla: the master replayed
    /// queued changesets onto rows that were already past them). Mirrors a
    /// value stored in the database with the rows, since the rows outlive
    /// the process (also found by TLC: a replica restarted after a partial
    /// diff offered its sequence again).
    bool dirty = false;
    /// A diff failed to apply and the replicated tables were cleared, with
    /// no complete diff since. A diff that fails again, on tables that hold
    /// nothing but what the master has sent since, stops the replica rather
    /// than clear once more: the application's next converge() would bring
    /// the same diff and the same failure (Jevons, 2026-12-14: 1,964
    /// refusals in 7 minutes). Not stored: a new process may try once more.
    bool cleared = false;
    /// Complete diffs applied before their paired empty NeedBuckets
    /// arrived, in a session without round ids. Each such NeedBuckets is
    /// ignored so the replica stays Live. With round ids the trailing
    /// NeedBuckets is dropped as stale instead.
    int unpaired = 0;
};

/// The sequence to report in HelloMsg and BucketHashesMsg: `seq`, or -1
/// (unknown) while the rows do not correspond to it.
inline Seq replica_claimed_seq(const ReplicaVars& v) {
    return v.dirty ? (0 - 1) : v.seq;
}

/// Facts about an event that the Replica machine's guards read.
struct ReplicaInput {
    std::uint32_t version{};  ///< HelloMsg::protocol_version
    Seq last_seq{};  ///< HelloMsg::last_seq
    Seq seq{};  ///< sequence carried by a DiffReady or Changeset
    RoundId round{};  ///< round id carried by NeedBuckets, DiffReady or Error
    bool partial{};  ///< DiffReadyMsg::partial
    bool ranges_empty{};  ///< NeedBuckets asks for no ranges
    bool tables_known{};  ///< every table a NeedBuckets names is tracked
    bool schema_mismatch{};  ///< ErrorMsg code is SchemaMismatch
    bool resync_needed{};  ///< ErrorMsg code is ResyncNeeded
    bool version_refusal{};  ///< ErrorMsg is a master refusing the offered protocol version
};

/// Apply a complete diff, store its sequence and clear the record of a
/// partial diff, in one transaction. refused: it names a table this replica
/// does not take from the sender; nothing changed. rejected: the replica's
/// tables refused one of its rows (a constraint), and the apply was rolled
/// back. failed: anything else went wrong (I/O, an interrupt, a commit
/// hook, an application callback) and the apply was rolled back; it says
/// nothing about the rows.
enum class ReplicaApplyDiffOutcome : std::uint8_t { ok, refused, rejected, failed };

/// Apply part of a diff and record, in the same transaction, that the rows
/// have moved. The stored sequence does not move.
enum class ReplicaApplyPartialDiffOutcome : std::uint8_t { ok, refused, rejected, failed };

/// Apply a live changeset and store its sequence, in one transaction.
enum class ReplicaApplyChangesetOutcome : std::uint8_t { ok, refused, failed };

/// Delete every row of the replicated tables and record, in the same
/// transaction, that the rows no longer correspond to the stored sequence.
/// A replica holds only the master's facts, so a diff from empty brings
/// back everything. failed: the delete failed and was rolled back, it would
/// leave a local table's foreign key without its row, or the engine cannot
/// record it (Postgres).
enum class ReplicaClearRowsOutcome : std::uint8_t { ok, failed };

/// Decide a SchemaMismatch: ask on_schema_mismatch if the application set
/// it; otherwise, under SchemaPolicy::Adopt, migrate the replicated tables
/// to the master's schema. unresolved: the callback said no, the policy is
/// Refuse (the default), or the migration failed.
enum class ReplicaResolveSchemaOutcome : std::uint8_t { resolved, unresolved };

enum class ReplicaCmdKind : std::uint8_t {
    send_hello,  ///< send HelloMsg at wire_version, reporting claimed_seq
    send_bucket_hashes,  ///< hash every bucket and send BucketHashesMsg for the current round, reporting claimed_seq
    send_row_hashes,  ///< send RowHashesMsg for the ranges NeedBuckets asked for
    send_ack_seq,  ///< send AckMsg{seq}
    send_ack_msg,  ///< send AckMsg{msg.seq}
    note_remote_seq,  ///< record the sequence the master reported
    reply_error,  ///< send ErrorMsg to the master
    reply_stale_diff,  ///< send ErrorMsg: the DiffReady sequence is below this replica's
    hold_changeset,  ///< keep the changeset until the replica is Live (bounded; when full the highest is shed and its sequence remembered)
    release_held,  ///< step each held changeset, in sequence order, as recv_held; then the highest sequence shed, if one was, as recv_shed
    forget_held,  ///< drop the held changeset this step was about
    forget_shed,  ///< forget the sequence a full buffer shed
    drop_held,  ///< drop every held changeset and the sequence shed (a round answers for everything before it, so every round starts with this)
    rethrow,  ///< rethrow the error the effect reported
};

/// A command the executor must carry out after a step.
struct ReplicaCmd {
    ReplicaCmdKind kind;
    ErrorCode code{};
    const char* text{};
};

/// The result of one step: where the machine goes and what the executor
/// must do. Nothing is committed until the executor has run `cmds`.
struct ReplicaStep {
    Replica::State next{};
    ReplicaVars vars;
    ReplicaTransition transition = ReplicaTransition::none;
    std::vector<ReplicaCmd> cmds;
    LogLevel log_level = LogLevel::Debug;
    const char* log = nullptr;
};

/// One step of the Replica machine. `fx` supplies the effects and externs the
/// definition names; everything else is decided here.
template <class Fx>
ReplicaStep replica_step(Replica::State state, const ReplicaVars& v, ReplicaEvent event,
                         const ReplicaInput& msg, Fx& fx) {
    using S = Replica::State;
    ReplicaStep step;
    step.next = state;
    step.vars = v;
    (void)msg; (void)fx;
    switch (event) {
    case ReplicaEvent::start:
        {
            step.transition = ReplicaTransition::started;
            step.next = S::Init;
            step.vars.seq = fx.stored_seq();
            step.vars.dirty = fx.stored_dirty();
            return step;
        }
        break;
    case ReplicaEvent::call_hello:
        {
            step.transition = ReplicaTransition::hello_called;
            step.next = S::Handshake;
            step.cmds.push_back({ReplicaCmdKind::send_hello});
            return step;
        }
        break;
    case ReplicaEvent::call_converge:
        {
            step.transition = ReplicaTransition::converge_called;
            step.next = S::DiffBuckets;
            step.vars.round = (((v.wire_version >= kProtocolVersion) ? fx.fresh_round() : 0));
            step.vars.round_open = true;
            step.cmds.push_back({ReplicaCmdKind::drop_held});
            step.cmds.push_back({ReplicaCmdKind::send_bucket_hashes});
            return step;
        }
        break;
    case ReplicaEvent::call_reset:
        {
            step.transition = ReplicaTransition::reset_called;
            step.next = S::Init;
            step.vars.unpaired = 0;
            step.vars.round = 0;
            step.vars.round_open = false;
            step.vars.seq = fx.stored_seq();
            step.cmds.push_back({ReplicaCmdKind::drop_held});
            return step;
        }
        break;
    case ReplicaEvent::recv_hello:
        if ((state == S::Handshake) && (msg.version != v.wire_version)) {
            step.transition = ReplicaTransition::hello_wrong_version;
            step.next = S::Error;
            step.cmds.push_back({ReplicaCmdKind::reply_error, ErrorCode::ProtocolError, "unsupported protocol version"});
            return step;
        }
        if ((state == S::Handshake) && (((msg.last_seq > 0) && (msg.last_seq == v.seq)) && !(v.dirty))) {
            step.transition = ReplicaTransition::hello_fast_reconnect;
            step.next = S::Live;
            step.cmds.push_back({ReplicaCmdKind::note_remote_seq});
            step.cmds.push_back({ReplicaCmdKind::send_ack_seq});
            step.cmds.push_back({ReplicaCmdKind::release_held});
            step.log_level = LogLevel::Info;
            step.log = "fast reconnect: seq match, skipping diff sync";
            return step;
        }
        if (state == S::Handshake) {
            step.transition = ReplicaTransition::hello_begin_round;
            step.next = S::DiffBuckets;
            step.vars.round = (((v.wire_version >= kProtocolVersion) ? fx.fresh_round() : 0));
            step.vars.round_open = true;
            step.cmds.push_back({ReplicaCmdKind::note_remote_seq});
            step.cmds.push_back({ReplicaCmdKind::drop_held});
            step.cmds.push_back({ReplicaCmdKind::send_bucket_hashes});
            return step;
        }
        {
            step.transition = ReplicaTransition::hello_unexpected;
            step.next = S::Error;
            step.cmds.push_back({ReplicaCmdKind::reply_error, ErrorCode::InvalidState, "received HelloMsg in unexpected state"});
            return step;
        }
        break;
    case ReplicaEvent::recv_need_buckets:
        if (((msg.round != 0) && ((msg.round != v.round) || !(v.round_open)))) {
            step.transition = ReplicaTransition::need_stale;
            step.log_level = LogLevel::Info;
            step.log = "ignoring NeedBuckets from an earlier diff round";
            return step;
        }
        if (msg.ranges_empty && ((v.unpaired > 0) || (state == S::Live))) {
            step.transition = ReplicaTransition::need_already_satisfied;
            step.vars.unpaired = ((v.unpaired > 0) ? (v.unpaired - 1) : 0);
            step.log_level = LogLevel::Info;
            step.log = "ignoring NeedBuckets already satisfied by DiffReady";
            return step;
        }
        if (state == S::Init || state == S::Handshake || state == S::DiffRows || state == S::Error) {
            step.transition = ReplicaTransition::need_unexpected;
            step.next = S::Error;
            step.cmds.push_back({ReplicaCmdKind::reply_error, ErrorCode::InvalidState, "received NeedBucketsMsg in unexpected state"});
            return step;
        }
        if ((state == S::DiffBuckets || state == S::Live) && !(msg.tables_known)) {
            step.transition = ReplicaTransition::need_untracked_table;
            step.cmds.push_back({ReplicaCmdKind::reply_error, ErrorCode::ProtocolError, "row hash names an untracked table"});
            return step;
        }
        if ((state == S::DiffBuckets || state == S::Live) && msg.ranges_empty) {
            step.transition = ReplicaTransition::need_all_match;
            step.next = S::DiffRows;
            step.log_level = LogLevel::Info;
            step.log = "all buckets match, waiting for DiffReady";
            return step;
        }
        if (state == S::DiffBuckets || state == S::Live) {
            step.transition = ReplicaTransition::need_rows;
            step.next = S::DiffRows;
            step.cmds.push_back({ReplicaCmdKind::send_row_hashes});
            return step;
        }
        break;
    case ReplicaEvent::recv_diff_ready:
        if (((msg.round != 0) && ((msg.round != v.round) || !(v.round_open)))) {
            step.transition = ReplicaTransition::diff_stale;
            step.log_level = LogLevel::Info;
            step.log = "ignoring DiffReady from an earlier diff round";
            return step;
        }
        if ((state == S::DiffBuckets || state == S::DiffRows) && (msg.seq < v.seq)) {
            step.transition = ReplicaTransition::diff_below_seq_in_round;
            step.next = S::Error;
            step.cmds.push_back({ReplicaCmdKind::reply_stale_diff});
            return step;
        }
        if (msg.seq < v.seq) {
            step.transition = ReplicaTransition::diff_below_seq;
            step.vars.unpaired = ((state == S::Live) ? (v.unpaired + 1) : v.unpaired);
            step.log_level = LogLevel::Info;
            step.log = "ignoring stale DiffReady";
            return step;
        }
        if (msg.partial && (state != S::DiffRows)) {
            step.transition = ReplicaTransition::diff_partial_out_of_round;
            step.log_level = LogLevel::Info;
            step.log = "ignoring partial diff outside a row-hash round";
            return step;
        }
        if (state == S::Init || state == S::Handshake || state == S::Error) {
            step.transition = ReplicaTransition::diff_unexpected;
            step.next = S::Error;
            step.cmds.push_back({ReplicaCmdKind::reply_error, ErrorCode::InvalidState, "received DiffReadyMsg in unexpected state"});
            return step;
        }
        if ((state == S::DiffRows) && msg.partial) {
            switch (fx.apply_partial_diff()) {
            case ReplicaApplyPartialDiffOutcome::ok:
                {
                    step.transition = ReplicaTransition::diff_partial;
                    step.next = S::DiffBuckets;
                    step.vars.round = (((v.wire_version >= kProtocolVersion) ? fx.fresh_round() : 0));
                    step.vars.round_open = true;
                    step.vars.dirty = true;
                    step.cmds.push_back({ReplicaCmdKind::drop_held});
                    step.cmds.push_back({ReplicaCmdKind::send_bucket_hashes});
                    step.log_level = LogLevel::Info;
                    step.log = "partial diff applied, starting next round";
                    return step;
                }
                break;
            case ReplicaApplyPartialDiffOutcome::refused:
                {
                    step.transition = ReplicaTransition::diff_partial;
                    step.cmds.push_back({ReplicaCmdKind::rethrow});
                    return step;
                }
                break;
            case ReplicaApplyPartialDiffOutcome::rejected:
                if (!(v.cleared)) {
                    switch (fx.clear_rows()) {
                    case ReplicaClearRowsOutcome::ok:
                        {
                            step.transition = ReplicaTransition::diff_partial;
                            step.next = S::DiffBuckets;
                            step.vars.round = (((v.wire_version >= kProtocolVersion) ? fx.fresh_round() : 0));
                            step.vars.round_open = true;
                            step.vars.dirty = true;
                            step.vars.cleared = true;
                            step.cmds.push_back({ReplicaCmdKind::drop_held});
                            step.cmds.push_back({ReplicaCmdKind::send_bucket_hashes});
                            return step;
                        }
                        break;
                    case ReplicaClearRowsOutcome::failed:
                        {
                            step.transition = ReplicaTransition::diff_partial;
                            step.next = S::Error;
                            step.cmds.push_back({ReplicaCmdKind::rethrow});
                            return step;
                        }
                        break;
                    }
                }
                {
                    step.transition = ReplicaTransition::diff_partial;
                    step.next = S::Error;
                    step.cmds.push_back({ReplicaCmdKind::rethrow});
                    return step;
                }
                break;
            case ReplicaApplyPartialDiffOutcome::failed:
                {
                    step.transition = ReplicaTransition::diff_partial;
                    step.next = S::Error;
                    step.cmds.push_back({ReplicaCmdKind::rethrow});
                    return step;
                }
                break;
            }
        }
        if (state == S::DiffRows || state == S::DiffBuckets || state == S::Live) {
            switch (fx.apply_diff()) {
            case ReplicaApplyDiffOutcome::ok:
                {
                    step.transition = ReplicaTransition::diff_complete;
                    step.next = S::Live;
                    step.vars.seq = msg.seq;
                    step.vars.round_open = false;
                    step.vars.dirty = false;
                    step.vars.cleared = false;
                    step.vars.unpaired = (((state != S::DiffRows) && (msg.round == 0)) ? (v.unpaired + 1) : v.unpaired);
                    step.cmds.push_back({ReplicaCmdKind::send_ack_msg});
                    step.cmds.push_back({ReplicaCmdKind::release_held});
                    step.log_level = LogLevel::Info;
                    step.log = "diff applied, entering live";
                    return step;
                }
                break;
            case ReplicaApplyDiffOutcome::refused:
                {
                    step.transition = ReplicaTransition::diff_complete;
                    step.cmds.push_back({ReplicaCmdKind::rethrow});
                    return step;
                }
                break;
            case ReplicaApplyDiffOutcome::rejected:
                if (!(v.cleared)) {
                    switch (fx.clear_rows()) {
                    case ReplicaClearRowsOutcome::ok:
                        {
                            step.transition = ReplicaTransition::diff_complete;
                            step.next = S::DiffBuckets;
                            step.vars.round = (((v.wire_version >= kProtocolVersion) ? fx.fresh_round() : 0));
                            step.vars.round_open = true;
                            step.vars.dirty = true;
                            step.vars.cleared = true;
                            step.cmds.push_back({ReplicaCmdKind::drop_held});
                            step.cmds.push_back({ReplicaCmdKind::send_bucket_hashes});
                            return step;
                        }
                        break;
                    case ReplicaClearRowsOutcome::failed:
                        {
                            step.transition = ReplicaTransition::diff_complete;
                            step.next = S::Error;
                            step.cmds.push_back({ReplicaCmdKind::rethrow});
                            return step;
                        }
                        break;
                    }
                }
                {
                    step.transition = ReplicaTransition::diff_complete;
                    step.next = S::Error;
                    step.cmds.push_back({ReplicaCmdKind::rethrow});
                    return step;
                }
                break;
            case ReplicaApplyDiffOutcome::failed:
                {
                    step.transition = ReplicaTransition::diff_complete;
                    step.next = S::Error;
                    step.cmds.push_back({ReplicaCmdKind::rethrow});
                    return step;
                }
                break;
            }
        }
        break;
    case ReplicaEvent::recv_changeset:
        if ((state == S::Live) && (msg.seq <= v.seq)) {
            step.transition = ReplicaTransition::changeset_duplicate;
            step.cmds.push_back({ReplicaCmdKind::send_ack_msg});
            return step;
        }
        if ((state == S::Live) && (msg.seq != (v.seq + 1))) {
            step.transition = ReplicaTransition::changeset_gap;
            step.next = S::DiffBuckets;
            step.vars.round = (((v.wire_version >= kProtocolVersion) ? fx.fresh_round() : 0));
            step.vars.round_open = true;
            step.cmds.push_back({ReplicaCmdKind::drop_held});
            step.cmds.push_back({ReplicaCmdKind::send_bucket_hashes});
            step.log_level = LogLevel::Info;
            step.log = "a changeset skipped a sequence number (the master restarted, or one was lost); converging";
            return step;
        }
        if (state == S::Live) {
            switch (fx.apply_changeset()) {
            case ReplicaApplyChangesetOutcome::ok:
                {
                    step.transition = ReplicaTransition::changeset_apply;
                    step.vars.seq = msg.seq;
                    step.cmds.push_back({ReplicaCmdKind::send_ack_msg});
                    step.cmds.push_back({ReplicaCmdKind::release_held});
                    return step;
                }
                break;
            case ReplicaApplyChangesetOutcome::refused:
                {
                    step.transition = ReplicaTransition::changeset_apply;
                    step.cmds.push_back({ReplicaCmdKind::rethrow});
                    return step;
                }
                break;
            case ReplicaApplyChangesetOutcome::failed:
                {
                    step.transition = ReplicaTransition::changeset_apply;
                    step.next = S::Error;
                    step.cmds.push_back({ReplicaCmdKind::rethrow});
                    return step;
                }
                break;
            }
        }
        if (msg.seq <= v.seq) {
            step.transition = ReplicaTransition::changeset_early_stale;
            return step;
        }
        {
            step.transition = ReplicaTransition::changeset_early;
            step.cmds.push_back({ReplicaCmdKind::hold_changeset});
            step.log_level = LogLevel::Debug;
            step.log = "holding a changeset that arrived before the replica is Live";
            return step;
        }
        break;
    case ReplicaEvent::recv_held:
        if ((state == S::Live) && (msg.seq <= v.seq)) {
            step.transition = ReplicaTransition::held_stale;
            step.cmds.push_back({ReplicaCmdKind::forget_held});
            return step;
        }
        if ((state == S::Live) && (msg.seq == (v.seq + 1))) {
            switch (fx.apply_changeset()) {
            case ReplicaApplyChangesetOutcome::ok:
                {
                    step.transition = ReplicaTransition::held_apply;
                    step.vars.seq = msg.seq;
                    step.cmds.push_back({ReplicaCmdKind::send_ack_msg});
                    step.cmds.push_back({ReplicaCmdKind::forget_held});
                    return step;
                }
                break;
            case ReplicaApplyChangesetOutcome::refused:
                {
                    step.transition = ReplicaTransition::held_apply;
                    step.cmds.push_back({ReplicaCmdKind::forget_held});
                    step.cmds.push_back({ReplicaCmdKind::rethrow});
                    return step;
                }
                break;
            case ReplicaApplyChangesetOutcome::failed:
                {
                    step.transition = ReplicaTransition::held_apply;
                    step.next = S::Error;
                    step.cmds.push_back({ReplicaCmdKind::forget_held});
                    step.cmds.push_back({ReplicaCmdKind::rethrow});
                    return step;
                }
                break;
            }
        }
        if ((state == S::Live) && (msg.seq > (v.seq + 1))) {
            step.transition = ReplicaTransition::held_gap;
            step.next = S::DiffBuckets;
            step.vars.round = (((v.wire_version >= kProtocolVersion) ? fx.fresh_round() : 0));
            step.vars.round_open = true;
            step.cmds.push_back({ReplicaCmdKind::drop_held});
            step.cmds.push_back({ReplicaCmdKind::send_bucket_hashes});
            step.log_level = LogLevel::Info;
            step.log = "a held changeset is past a gap; converging";
            return step;
        }
        {
            step.transition = ReplicaTransition::held_later;
            return step;
        }
        break;
    case ReplicaEvent::recv_shed:
        if ((state == S::Live) && (msg.seq <= v.seq)) {
            step.transition = ReplicaTransition::shed_covered;
            step.cmds.push_back({ReplicaCmdKind::forget_shed});
            return step;
        }
        if (state == S::Live) {
            step.transition = ReplicaTransition::shed_behind;
            step.next = S::DiffBuckets;
            step.vars.round = (((v.wire_version >= kProtocolVersion) ? fx.fresh_round() : 0));
            step.vars.round_open = true;
            step.cmds.push_back({ReplicaCmdKind::drop_held});
            step.cmds.push_back({ReplicaCmdKind::send_bucket_hashes});
            step.log_level = LogLevel::Info;
            step.log = "a changeset shed from the full buffer is past what was applied; converging";
            return step;
        }
        {
            step.transition = ReplicaTransition::shed_later;
            return step;
        }
        break;
    case ReplicaEvent::recv_error:
        if (((msg.round != 0) && ((msg.round != v.round) || !(v.round_open)))) {
            step.transition = ReplicaTransition::error_stale;
            step.log_level = LogLevel::Info;
            step.log = "ignoring Error from an earlier diff round";
            return step;
        }
        if ((state == S::DiffBuckets || state == S::DiffRows || state == S::Live) && msg.resync_needed) {
            step.transition = ReplicaTransition::error_resync;
            step.next = S::DiffBuckets;
            step.vars.round = (((v.wire_version >= kProtocolVersion) ? fx.fresh_round() : 0));
            step.vars.round_open = true;
            step.cmds.push_back({ReplicaCmdKind::drop_held});
            step.cmds.push_back({ReplicaCmdKind::send_bucket_hashes});
            step.log_level = LogLevel::Info;
            step.log = "the master reports rows changed outside its change capture; converging";
            return step;
        }
        if (msg.resync_needed) {
            step.transition = ReplicaTransition::error_resync_not_syncing;
            step.log_level = LogLevel::Debug;
            step.log = "ignoring a resync notice while not syncing";
            return step;
        }
        if ((state == S::Live) && msg.schema_mismatch) {
            switch (fx.resolve_schema()) {
            case ReplicaResolveSchemaOutcome::resolved:
                {
                    step.transition = ReplicaTransition::error_schema_changed;
                    step.next = S::DiffBuckets;
                    step.vars.round = (((v.wire_version >= kProtocolVersion) ? fx.fresh_round() : 0));
                    step.vars.round_open = true;
                    step.cmds.push_back({ReplicaCmdKind::drop_held});
                    step.cmds.push_back({ReplicaCmdKind::send_bucket_hashes});
                    step.log_level = LogLevel::Info;
                    step.log = "the master changed its schema; adopted, converging";
                    return step;
                }
                break;
            case ReplicaResolveSchemaOutcome::unresolved:
                {
                    step.transition = ReplicaTransition::error_schema_changed;
                    step.next = S::Error;
                    step.log_level = LogLevel::Error;
                    step.log = "the master changed its schema";
                    return step;
                }
                break;
            }
        }
        if ((state == S::DiffBuckets || state == S::DiffRows) && msg.schema_mismatch) {
            switch (fx.resolve_schema()) {
            case ReplicaResolveSchemaOutcome::resolved:
                {
                    step.transition = ReplicaTransition::error_schema_mismatch_in_round;
                    step.next = S::DiffBuckets;
                    step.vars.round = (((v.wire_version >= kProtocolVersion) ? fx.fresh_round() : 0));
                    step.vars.round_open = true;
                    step.cmds.push_back({ReplicaCmdKind::drop_held});
                    step.cmds.push_back({ReplicaCmdKind::send_bucket_hashes});
                    step.log_level = LogLevel::Info;
                    step.log = "schema mismatch resolved; converging";
                    return step;
                }
                break;
            case ReplicaResolveSchemaOutcome::unresolved:
                {
                    step.transition = ReplicaTransition::error_schema_mismatch_in_round;
                    step.next = S::Error;
                    step.log_level = LogLevel::Error;
                    step.log = "received error from master";
                    return step;
                }
                break;
            }
        }
        if (msg.schema_mismatch) {
            switch (fx.resolve_schema()) {
            case ReplicaResolveSchemaOutcome::resolved:
                {
                    step.transition = ReplicaTransition::error_schema_mismatch;
                    step.next = S::Init;
                    step.vars.seq = fx.stored_seq();
                    step.log_level = LogLevel::Info;
                    step.log = "schema mismatch resolved, resetting to Init";
                    return step;
                }
                break;
            case ReplicaResolveSchemaOutcome::unresolved:
                {
                    step.transition = ReplicaTransition::error_schema_mismatch;
                    step.next = S::Error;
                    step.log_level = LogLevel::Error;
                    step.log = "received error from master";
                    return step;
                }
                break;
            }
        }
        if ((state == S::Handshake) && (msg.version_refusal && (v.wire_version != kBaseProtocolVersion))) {
            step.transition = ReplicaTransition::error_version_refused_hello;
            step.next = S::Handshake;
            step.vars.wire_version = kBaseProtocolVersion;
            step.cmds.push_back({ReplicaCmdKind::send_hello});
            step.log_level = LogLevel::Info;
            step.log = "master refused the offered protocol version; offering the base version";
            return step;
        }
        if ((state == S::DiffBuckets) && (msg.version_refusal && (v.wire_version != kBaseProtocolVersion))) {
            step.transition = ReplicaTransition::error_version_refused_round;
            step.next = S::DiffBuckets;
            step.vars.wire_version = kBaseProtocolVersion;
            step.vars.round = 0;
            step.vars.round_open = true;
            step.cmds.push_back({ReplicaCmdKind::drop_held});
            step.cmds.push_back({ReplicaCmdKind::send_bucket_hashes});
            step.log_level = LogLevel::Info;
            step.log = "master refused the offered protocol version; offering the base version";
            return step;
        }
        {
            step.transition = ReplicaTransition::error_fatal;
            step.next = S::Error;
            step.log_level = LogLevel::Error;
            step.log = "received error from master";
            return step;
        }
        break;
    case ReplicaEvent::recv_other:
        {
            step.transition = ReplicaTransition::unexpected_message;
            step.cmds.push_back({ReplicaCmdKind::reply_error, ErrorCode::InvalidState, "unexpected message type from master"});
            return step;
        }
        break;
    }
    return step;
}

inline const char* replica_state_name(Replica::State s) {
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

inline const char* event_name(ReplicaEvent e) {
    switch (e) {
    case ReplicaEvent::start: return "start";
    case ReplicaEvent::call_hello: return "call_hello";
    case ReplicaEvent::call_converge: return "call_converge";
    case ReplicaEvent::call_reset: return "call_reset";
    case ReplicaEvent::recv_hello: return "recv_hello";
    case ReplicaEvent::recv_need_buckets: return "recv_need_buckets";
    case ReplicaEvent::recv_diff_ready: return "recv_diff_ready";
    case ReplicaEvent::recv_changeset: return "recv_changeset";
    case ReplicaEvent::recv_held: return "recv_held";
    case ReplicaEvent::recv_shed: return "recv_shed";
    case ReplicaEvent::recv_error: return "recv_error";
    case ReplicaEvent::recv_other: return "recv_other";
    }
    return "?";
}

inline const char* cmd_name(ReplicaCmdKind k) {
    switch (k) {
    case ReplicaCmdKind::send_hello: return "send_hello";
    case ReplicaCmdKind::send_bucket_hashes: return "send_bucket_hashes";
    case ReplicaCmdKind::send_row_hashes: return "send_row_hashes";
    case ReplicaCmdKind::send_ack_seq: return "send_ack_seq";
    case ReplicaCmdKind::send_ack_msg: return "send_ack_msg";
    case ReplicaCmdKind::note_remote_seq: return "note_remote_seq";
    case ReplicaCmdKind::reply_error: return "reply_error";
    case ReplicaCmdKind::reply_stale_diff: return "reply_stale_diff";
    case ReplicaCmdKind::hold_changeset: return "hold_changeset";
    case ReplicaCmdKind::release_held: return "release_held";
    case ReplicaCmdKind::forget_held: return "forget_held";
    case ReplicaCmdKind::forget_shed: return "forget_shed";
    case ReplicaCmdKind::drop_held: return "drop_held";
    case ReplicaCmdKind::rethrow: return "rethrow";
    }
    return "?";
}

inline const char* outcome_name(ReplicaApplyDiffOutcome o) {
    switch (o) {
    case ReplicaApplyDiffOutcome::ok: return "ok";
    case ReplicaApplyDiffOutcome::refused: return "refused";
    case ReplicaApplyDiffOutcome::rejected: return "rejected";
    case ReplicaApplyDiffOutcome::failed: return "failed";
    }
    return "?";
}

inline const char* outcome_name(ReplicaApplyPartialDiffOutcome o) {
    switch (o) {
    case ReplicaApplyPartialDiffOutcome::ok: return "ok";
    case ReplicaApplyPartialDiffOutcome::refused: return "refused";
    case ReplicaApplyPartialDiffOutcome::rejected: return "rejected";
    case ReplicaApplyPartialDiffOutcome::failed: return "failed";
    }
    return "?";
}

inline const char* outcome_name(ReplicaApplyChangesetOutcome o) {
    switch (o) {
    case ReplicaApplyChangesetOutcome::ok: return "ok";
    case ReplicaApplyChangesetOutcome::refused: return "refused";
    case ReplicaApplyChangesetOutcome::failed: return "failed";
    }
    return "?";
}

inline const char* outcome_name(ReplicaClearRowsOutcome o) {
    switch (o) {
    case ReplicaClearRowsOutcome::ok: return "ok";
    case ReplicaClearRowsOutcome::failed: return "failed";
    }
    return "?";
}

inline const char* outcome_name(ReplicaResolveSchemaOutcome o) {
    switch (o) {
    case ReplicaResolveSchemaOutcome::resolved: return "resolved";
    case ReplicaResolveSchemaOutcome::unresolved: return "unresolved";
    }
    return "?";
}

/// `fx` for a recorded step: passes every call through and keeps what it
/// returned. An effect the step did not consult stays "-", an extern 0.
template <class Fx>
struct ReplicaTraced {
    Fx& fx;
    const char* apply_diff_seen = "-";
    const char* apply_partial_diff_seen = "-";
    const char* apply_changeset_seen = "-";
    const char* clear_rows_seen = "-";
    const char* resolve_schema_seen = "-";
    RoundId fresh_round_seen{};
    Seq stored_seq_seen{};
    bool stored_dirty_seen{};
    ReplicaApplyDiffOutcome apply_diff() {
        auto o = fx.apply_diff();
        apply_diff_seen = outcome_name(o);
        return o;
    }
    ReplicaApplyPartialDiffOutcome apply_partial_diff() {
        auto o = fx.apply_partial_diff();
        apply_partial_diff_seen = outcome_name(o);
        return o;
    }
    ReplicaApplyChangesetOutcome apply_changeset() {
        auto o = fx.apply_changeset();
        apply_changeset_seen = outcome_name(o);
        return o;
    }
    ReplicaClearRowsOutcome clear_rows() {
        auto o = fx.clear_rows();
        clear_rows_seen = outcome_name(o);
        return o;
    }
    ReplicaResolveSchemaOutcome resolve_schema() {
        auto o = fx.resolve_schema();
        resolve_schema_seen = outcome_name(o);
        return o;
    }
    RoundId fresh_round() { return fresh_round_seen = fx.fresh_round(); }
    Seq stored_seq() { return stored_seq_seen = fx.stored_seq(); }
    bool stored_dirty() { return stored_dirty_seen = fx.stored_dirty(); }
};

inline void replica_trace_vars(std::string& r, const ReplicaVars& v) {
    r += "[";
    r += "seq |-> "; detail::trace_int(r, static_cast<std::int64_t>(v.seq));
    r += ", round |-> "; detail::trace_round(r, v.round);
    r += ", round_open |-> "; detail::trace_bool(r, v.round_open);
    r += ", wire_version |-> "; detail::trace_int(r, static_cast<std::int64_t>(v.wire_version));
    r += ", dirty |-> "; detail::trace_bool(r, v.dirty);
    r += ", cleared |-> "; detail::trace_bool(r, v.cleared);
    r += ", unpaired |-> "; detail::trace_int(r, static_cast<std::int64_t>(v.unpaired));
    r += "]";
}

/// One step as a TLA+ record: what went in, what the effects and externs
/// returned, and what came out.
template <class Fx>
std::string replica_trace_record(Replica::State state, const ReplicaVars& v, ReplicaEvent event,
        const ReplicaInput& msg, const ReplicaTraced<Fx>& fx, const ReplicaStep& step) {
    std::string r = "[state |-> \"";
    r += replica_state_name(state);
    r += "\", v |-> "; replica_trace_vars(r, v);
    r += ", event |-> \""; r += event_name(event);
    r += "\", msg |-> [";
    r += "version |-> "; detail::trace_int(r, static_cast<std::int64_t>(msg.version));
    r += ", last_seq |-> "; detail::trace_int(r, static_cast<std::int64_t>(msg.last_seq));
    r += ", seq |-> "; detail::trace_int(r, static_cast<std::int64_t>(msg.seq));
    r += ", round |-> "; detail::trace_round(r, msg.round);
    r += ", partial |-> "; detail::trace_bool(r, msg.partial);
    r += ", ranges_empty |-> "; detail::trace_bool(r, msg.ranges_empty);
    r += ", tables_known |-> "; detail::trace_bool(r, msg.tables_known);
    r += ", schema_mismatch |-> "; detail::trace_bool(r, msg.schema_mismatch);
    r += ", resync_needed |-> "; detail::trace_bool(r, msg.resync_needed);
    r += ", version_refusal |-> "; detail::trace_bool(r, msg.version_refusal);
    r += "], fx |-> [";
    r += "apply_diff |-> \""; r += fx.apply_diff_seen; r += "\"";
    r += ", apply_partial_diff |-> \""; r += fx.apply_partial_diff_seen; r += "\"";
    r += ", apply_changeset |-> \""; r += fx.apply_changeset_seen; r += "\"";
    r += ", clear_rows |-> \""; r += fx.clear_rows_seen; r += "\"";
    r += ", resolve_schema |-> \""; r += fx.resolve_schema_seen; r += "\"";
    r += ", fresh_round |-> "; detail::trace_round(r, fx.fresh_round_seen);
    r += ", stored_seq |-> "; detail::trace_int(r, static_cast<std::int64_t>(fx.stored_seq_seen));
    r += ", stored_dirty |-> "; detail::trace_bool(r, fx.stored_dirty_seen);
    r += "], next |-> \""; r += replica_state_name(step.next);
    r += "\", vars |-> "; replica_trace_vars(r, step.vars);
    r += ", cmds |-> <<";
    for (std::size_t i = 0; i < step.cmds.size(); ++i) {
        r += i ? ", \"" : "\""; r += cmd_name(step.cmds[i].kind); r += "\"";
    }
    r += ">>, transition |-> \""; r += transition_name(step.transition);
    r += "\"]";
    return r;
}

/// replica_step, recorded when a trace sink is set (a test seam).
template <class Fx>
ReplicaStep replica_step_traced(Replica::State state, const ReplicaVars& v, ReplicaEvent event,
        const ReplicaInput& msg, Fx& fx) {
    if (!detail::machine_trace) return replica_step(state, v, event, msg, fx);
    ReplicaTraced<Fx> traced{fx};
    auto step = replica_step(state, v, event, msg, traced);
    detail::machine_trace("Replica", replica_trace_record(state, v, event, msg, traced, step));
    return step;
}

} // namespace sqlpipe::machine

// ── GENERATED SESSION MACHINES: end ──

// ── The Postgres engine's operations ────────────────────────────
// The session executors below (Master::Impl, Replica::Impl) run both
// engines on the generated machines. Where one touches the database it
// asks `pg` when that is set and SQLite otherwise.
#if defined(SQLPIPE_HAVE_POSTGRES) && !defined(EMSCRIPTEN)
#include "sqlpipe_pg.cpp"
#else
// This build has no Postgres engine. These stand in for it so the
// executors read the same either way. Neither is ever created.
namespace sqlpipe {
struct PgMasterState {
    SchemaVersion fingerprint() { return {}; }
    Seq read_seq() { return 0; }
    void write_seq(Seq) {}
    void exec(const std::string&) {}
    bool tracks(const std::string&) const { return false; }
    std::vector<BucketHashEntry> buckets() { return {}; }
    Changeset capture() { return {}; }
    void build_diff(const RowHashesMsg&, Changeset&, std::vector<TableDeletes>&) {}
};
struct PgReplicaState {
    SchemaVersion fingerprint() { return {}; }
    Seq read_seq() { return 0; }
    void rescan() {}
    std::set<std::string> tracked() const { return {}; }
    std::vector<BucketHashEntry> buckets() { return {}; }
    RowHashesMsg row_hashes(const NeedBucketsMsg&) { return {}; }
    void check_changeset(const Changeset&) const {}
    std::vector<ChangeEvent> apply_changeset(const Changeset&, Seq) { return {}; }
    void check_diff(const DiffReadyMsg&) const {}
    std::vector<ChangeEvent> apply_diff(const DiffReadyMsg&) { return {}; }
    void begin_prediction() {}
    void rollback_prediction() {}
};
} // namespace sqlpipe
#endif

// ── master.cpp ──────────────────────────────────────────────────
namespace sqlpipe {

// ── Channels on one connection ──────────────────────────────────
//
// One database carries any number of channels (T135, T151): each Master
// is an outgoing channel and each Replica an incoming one, keyed by its
// seq_key. The one rule between them: a table is written by at most one
// incoming channel, because two replicas writing one table fight (each
// one's diff deletes the other's rows). Masters only read, so any number
// may publish a table, and a table one channel brings in may be published
// by another (a relay). Two channels on one seq_key would overwrite each
// other's sequence, so a key belongs to one channel. The commit hook is per
// connection in SQLite, so every auto-flushing Master shares one.
//
// All of this is the connection's own state, attached to it with
// sqlite3_set_clientdata: it ends when the connection closes, so a later
// connection that SQLite happens to put at the same address starts clean.
// Each channel holds its part (its claim, its place on the commit hook)
// as a member of its Impl, so whatever destroys the Impl (the destructor,
// a move-assignment over it, a constructor that throws after making it)
// gives the part back. Claims are made on SQLite connections only: on the
// Postgres engine nothing is claimed.
namespace detail {

/// An auto-flushing Master as the connection sees it. committed() runs
/// inside SQLite's commit hook, with the channels mutex held, and only
/// notes the commit; deliver() runs afterwards, outside any transaction.
class AutoFlusher {
public:
    virtual ~AutoFlusher() = default;
    virtual void committed() noexcept = 0;
    /// A commit is waiting and this Master is not already delivering.
    virtual bool due() const noexcept = 0;
    /// Deliver what is waiting. Clears due() before anything can throw.
    virtual void deliver() = 0;
    /// Say that deliver() threw, for a caller that cannot rethrow.
    virtual void report(std::exception_ptr) noexcept = 0;
};

namespace {

/// Fold ASCII case, as SQLite matches names.
std::string fold_name(std::string s) {
    for (auto& c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
}

struct KeyHolder {
    bool master;
    std::string tables;  // the channel's table_filter, folded and written out ("*" = all)
    std::size_t holders; // live channels on this key (more than one in a restart)
};

struct ConnectionChannels {
    std::map<std::string, KeyHolder> keys;  // seq_key → the channel holding it
    std::map<std::string, std::string> written;  // folded table → seq_key of its replica
    /// The seq_key of a replica with no table_filter: it writes every
    /// table there is or will be, so no other replica writes any.
    std::optional<std::string> writes_all;
    std::vector<AutoFlusher*> flushers;
};

using ChannelsPtr = std::shared_ptr<ConnectionChannels>;
constexpr const char* kChannelsData = "sqlpipe.channels";

std::mutex& channels_mutex() {
    static std::mutex m;
    return m;
}

void drop_channels(void* p) { delete static_cast<ChannelsPtr*>(p); }

/// The connection's channel state, or null if it has none. The caller
/// holds channels_mutex.
ChannelsPtr find_channels(sqlite3* db) {
    auto* p = static_cast<ChannelsPtr*>(sqlite3_get_clientdata(db, kChannelsData));
    return p ? *p : nullptr;
}

/// The connection's channel state, made on first use. The connection
/// holds one reference and each channel another, so a channel destroyed
/// after the connection closed still finds what it holds. The caller
/// holds channels_mutex.
ChannelsPtr channels_of(sqlite3* db) {
    if (auto found = find_channels(db)) return found;
    auto made = std::make_shared<ConnectionChannels>();
    auto* holder = new ChannelsPtr(made);
    // On failure SQLite has already called drop_channels on holder.
    if (sqlite3_set_clientdata(db, kChannelsData, holder, &drop_channels) != SQLITE_OK) {
        throw Error(ErrorCode::SqliteError,
                    "out of memory attaching channel state to the connection");
    }
    return made;
}

/// The connection's commit hook while any auto-flushing Master is on it.
/// It stays installed after the last one goes (it then does nothing), so
/// sqlpipe never clears a hook: one the application set after it is
/// never removed. The context is the connection's own channel state,
/// which lives as long as the connection, and so as long as the hook can
/// fire.
int on_commit(void* ctx) {
    auto* ch = static_cast<ConnectionChannels*>(ctx);
    std::lock_guard lock(channels_mutex());
    for (auto* f : ch->flushers) f->committed();
    return 0;
}

} // namespace

/// An auto-flushing Master's place on the connection's commit hook, for as
/// long as it lives. SQLite keeps one hook per connection and its API
/// returns only the replaced hook's argument, not its function, so the
/// hook an application set before cannot be chained: it is replaced, and
/// that is logged at Warn.
class AutoFlushLink {
public:
    AutoFlushLink(sqlite3* db, AutoFlusher* flusher, const LogCallback& log)
        : flusher_(flusher) {
        void* replaced = nullptr;
        {
            std::lock_guard lock(channels_mutex());
            ch_ = channels_of(db);
            ch_->flushers.push_back(flusher);
            replaced = sqlite3_commit_hook(db, &on_commit, ch_.get());
        }
        // Nothing below may throw: flusher is on the list, and a throw out
        // of a constructor runs no destructor to take it off. SQLPIPE_LOG
        // never throws, whatever on_log does.
        if (replaced && replaced != ch_.get()) {
            SQLPIPE_LOG(log, LogLevel::Warn,
                        "replaced the connection's commit hook to auto-flush; SQLite "
                        "cannot chain the one it replaced, so it no longer runs");
        }
    }
    ~AutoFlushLink() {
        std::lock_guard lock(channels_mutex());
        std::erase(ch_->flushers, flusher_);
    }
    AutoFlushLink(const AutoFlushLink&) = delete;
    AutoFlushLink& operator=(const AutoFlushLink&) = delete;

private:
    ChannelsPtr ch_;
    AutoFlusher* flusher_;
};

/// After a commit on db, every auto-flushing Master on it delivers: a
/// commit marks them all (on_commit), whichever channel or local write
/// made it, and this delivers each one marked. Call it when control comes
/// back from anything that may have committed; it does nothing inside a
/// transaction. A Master's on_flush may write and commit again, which
/// marks the others: the loop delivers until none is due. It may also
/// open a transaction (BEGIN) and return inside it: the connection is
/// checked again before each Master, and those not yet delivered stay due
/// for the next call after that transaction ends, since a Master that
/// delivered inside it would write its sequence there, to be lost with a
/// ROLLBACK. With rethrow the first on_flush failure is rethrown once
/// every Master has had its turn; without, each is reported to its
/// Master's log.
void deliver_commits(sqlite3* db, bool rethrow) {
    if (!db) return;
    ChannelsPtr ch;
    {
        std::lock_guard lock(channels_mutex());
        ch = find_channels(db);
    }
    if (!ch) return;
    std::exception_ptr first;
    for (;;) {
        if (!sqlite3_get_autocommit(db)) break;
        AutoFlusher* next = nullptr;
        {
            std::lock_guard lock(channels_mutex());
            for (auto* f : ch->flushers) {
                if (f->due()) {
                    next = f;
                    break;
                }
            }
        }
        if (!next) break;
        try {
            next->deliver();
        } catch (...) {
            if (!rethrow) next->report(std::current_exception());
            else if (!first) first = std::current_exception();
        }
    }
    if (first) std::rethrow_exception(first);
}

/// Run write, then deliver what it committed, however it ends. A write
/// can commit and still throw: a later statement fails, or a subscription
/// callback does. The rows are in the database either way, so they go
/// out; write's own exception is the one the caller gets, and an on_flush
/// failure is then logged.
template <typename Write>
void write_and_deliver(sqlite3* db, Write&& write) {
    try {
        write();
    } catch (...) {
        deliver_commits(db, /*rethrow=*/false);
        throw;
    }
    deliver_commits(db, /*rethrow=*/true);
}

/// A channel's hold on its seq_key and, for a replica, the tables it
/// writes, for as long as it lives. A new channel in the same role, on the
/// same key and the same table_filter, shares the old one's claim: that is
/// a restart (a replica made again to reconnect, as Peer::reset does), and
/// the claim lasts until the last of them is gone. The same key with
/// another role or other tables is a second channel and is refused. A
/// replica with a table_filter claims the tables it names, whether they
/// exist yet or not; one without claims every table, now and later, as it
/// writes every table it finds when it applies a change.
class ChannelClaim {
public:
    ChannelClaim(sqlite3* db, const std::string& key,
                 const std::set<std::string>* filter, bool master)
        : key_(key) {
        // Everything that can fail runs before the state changes, and the
        // change undoes itself if it fails part way.
        std::vector<std::string> claimed;
        if (filter) {
            for (const auto& t : *filter) claimed.push_back(fold_name(t));
            std::sort(claimed.begin(), claimed.end());
            claimed.erase(std::unique(claimed.begin(), claimed.end()), claimed.end());
        }
        std::string signature = "*";
        if (filter) {
            signature.clear();
            for (const auto& t : claimed) signature += t + '\n';
        }
        const bool all = !master && !filter;
        std::lock_guard lock(channels_mutex());
        ch_ = channels_of(db);
        auto& ch = *ch_;
        auto k = ch.keys.find(key);
        if (k != ch.keys.end() &&
                (k->second.master != master || k->second.tables != signature)) {
            throw Error(ErrorCode::InvalidState,
                std::string("seq_key '") + key + "' is already used by another "
                "channel on this database (" +
                (k->second.master ? "an outgoing Master" : "an incoming Replica") +
                (k->second.tables == signature ? "" : " of other tables") +
                "); give each channel its own seq_key");
        }
        if (!master) {
            auto refuse = [&](const std::string& table, const std::string& other) {
                throw Error(ErrorCode::InvalidState,
                    "table '" + table + "' is already brought in by the incoming "
                    "channel on seq_key '" + other + "'" +
                    (other == ch.writes_all ? " (no table_filter: every table)" : "") +
                    "; a table is written by at most one incoming channel "
                    "(this one is on seq_key '" + key + "'" +
                    (all ? ", with no table_filter: every table" : "") + ")");
            };
            if (ch.writes_all && *ch.writes_all != key) {
                refuse(claimed.empty() ? std::string("*") : claimed.front(),
                       *ch.writes_all);
            }
            if (all) {
                for (const auto& [t, other] : ch.written) {
                    if (other != key) refuse(t, other);
                }
            }
            for (const auto& t : claimed) {
                if (auto it = ch.written.find(t); it != ch.written.end() &&
                        it->second != key) {
                    refuse(t, it->second);
                }
            }
        }
        const bool new_key = k == ch.keys.end();
        std::vector<std::string> added;
        try {
            if (new_key) ch.keys.emplace(key, KeyHolder{master, signature, 1});
            else ++k->second.holders;
            if (!master) {
                for (const auto& t : claimed) {
                    if (ch.written.emplace(t, key).second) added.push_back(t);
                }
                if (all) ch.writes_all = key;
            }
        } catch (...) {
            for (const auto& t : added) ch.written.erase(t);
            if (new_key) ch.keys.erase(key);
            else --k->second.holders;
            throw;
        }
    }
    ~ChannelClaim() {
        std::lock_guard lock(channels_mutex());
        auto& ch = *ch_;
        auto k = ch.keys.find(key_);
        if (k == ch.keys.end() || --k->second.holders > 0) return;
        ch.keys.erase(k);
        std::erase_if(ch.written, [&](const auto& e) { return e.second == key_; });
        if (ch.writes_all == key_) ch.writes_all.reset();
    }
    ChannelClaim(const ChannelClaim&) = delete;
    ChannelClaim& operator=(const ChannelClaim&) = delete;

private:
    ChannelsPtr ch_;
    std::string key_;
};

} // namespace detail

struct Master::Impl : detail::AutoFlusher {
    /// This channel's seq_key (see ChannelClaim). Declared first, released last.
    std::optional<detail::ChannelClaim> claim;
    sqlite3*                 db = nullptr;
    /// Set when this master is on the Postgres engine; `db` is then null.
    std::unique_ptr<PgMasterState> pg;
    MasterConfig             config;
    detail::SessionGuard     session;
    std::vector<std::string> tracked_tables;
    Seq                      seq = 0;
    SchemaVersion            cached_sv;  // empty until first computed
    detail::BucketCache      bucket_cache;
    /// PRAGMA data_version when last looked at: it moves when another
    /// connection commits.
    std::int64_t             seen_data_version = 0;
    /// A replica at or below this sequence is not trusted on it: this
    /// master's rows may have changed since without a changeset, by a
    /// commit that was never flushed before a restart (T53) or one made by
    /// another connection (T116). Such a replica diffs. It is always a
    /// mark (see mark_untracked_change), so a replica above it got there
    /// by a diff made after the rows changed.
    Seq                      untrusted_through = 0;

    // Changeset queue for replay on reconnect.
    struct QueuedChangeset {
        Seq       seq;
        Changeset data;
    };
    std::deque<QueuedChangeset> changeset_queue;
    // Changes taken out of the session before a flush: because the schema
    // changed, a schema callback had to rebuild the session, or a diff was
    // built. Each already has its sequence number; flush sends them, in
    // order, before anything recorded on the new session.
    struct Withheld {
        Seq       seq;
        Changeset data;
    };
    std::vector<Withheld> withheld;
    /// A diff round waiting for its replica's row hashes. Each replica's
    /// round is separate, keyed by the id the replica chose, so two rounds
    /// in flight do not share ranges (T50) and a duplicate or late message
    /// lands on its own round or on none (T51). Protocol-7 replicas send no
    /// id and share round 0, as they always did.
    struct Round {
        machine::MasterState state = machine::MasterState::Idle;
        machine::MasterVars  vars;
        /// The ranges the replica was asked to hash.
        std::vector<NeedBucketRange> pending;
        /// A capture session of this round's own, started when its buckets
        /// were compared: what it has recorded is what has been written
        /// since. A row written since then in a bucket that matched is in
        /// no requested range; the diff carries it instead. The master's
        /// own session cannot say this. It began earlier, so a row it saw
        /// inserted before the comparison and deleted after nets out to
        /// nothing there (found by TLC, formal/Sync.tla).
        detail::SessionGuard since;
        /// The schema fingerprint when the buckets were compared. A diff
        /// built under another would be applied by a replica whose tables
        /// are not those.
        SchemaVersion schema;
        std::uint64_t opened = 0;  ///< Order of opening, for eviction.
        /// The scope the bucket comparison used, when the round came
        /// through a MasterView. The diff is built against the same one,
        /// whatever the view's replica has asked for since.
        std::optional<detail::ScopeSql> scope;
    };
    std::map<RoundId, Round> rounds;
    std::uint64_t rounds_opened = 0;
    /// The scope of the replica whose message is being handled, set by a
    /// MasterView for the length of the call.
    const detail::ScopeSql* active_scope = nullptr;
    /// A replica has offered the base protocol version to this master.
    bool served_base_version = false;
    /// A replica that vanishes mid-round leaves its round behind. Past this
    /// many, the oldest is dropped; its replica simply converges again.
    static constexpr std::size_t kMaxOpenRounds = 64;

    mutable detail::FingerprintCache schema_cache;
    /// This database's schema fingerprint, as it is now.
    const SchemaVersion& schema_now() const { return schema_cache.get(db, filter()); }

    void enqueue_changeset(Seq s, const Changeset& data) {
        if (config.changeset_queue_size == 0) return;
        changeset_queue.push_back({s, data});
        while (changeset_queue.size() > config.changeset_queue_size) {
            changeset_queue.pop_front();
        }
    }

    const std::set<std::string>* filter() const {
        return config.table_filter ? &*config.table_filter : nullptr;
    }

    /// Where the database records that a master has run on it.
    std::string started_key() const { return config.seq_key + "_started"; }

    void report(DiffPhase phase, const std::string& table,
                std::int64_t done, std::int64_t total) {
        if (config.on_progress) {
            config.on_progress(DiffProgress{phase, table, done, total});
        }
    }

    /// Postgres: close what the outbox has recorded as the next changeset,
    /// give it its sequence number and keep it for the next flush, as
    /// stash_session does for SQLite. Run before a hello or a round is
    /// answered, so the sequence in the answer covers every committed row.
    void pg_capture() {
        auto cs = pg->capture();
        if (cs.empty()) return;
        seq++;
        pg->write_seq(seq);
        enqueue_changeset(seq, cs);
        withheld.push_back(Withheld{seq, std::move(cs)});
    }

    std::vector<OutMessage> pg_flush() {
        pg_capture();
        std::vector<OutMessage> out;
        for (auto& w : withheld) {
            SQLPIPE_LOG(config.on_log, LogLevel::Debug,
                        "pg flushed changeset seq={} ({} bytes)", w.seq, w.data.size());
            out.push_back(tagged(Message{ChangesetMsg{w.seq, std::move(w.data)}}));
        }
        withheld.clear();
        return out;
    }

    bool flush_pending = false;
    bool in_auto_flush = false;

    // ── detail::AutoFlusher: the connection's commit hook marks every
    // auto-flushing Master, and detail::deliver_commits delivers them.
    void committed() noexcept override {
        if (!in_auto_flush) flush_pending = true;
    }
    bool due() const noexcept override { return flush_pending && !in_auto_flush; }
    void deliver() override { auto_flush(); }
    void report(std::exception_ptr e) noexcept override {
        try {
            std::rethrow_exception(e);
        } catch (const std::exception& x) {
            SQLPIPE_LOG(config.on_log, LogLevel::Error,
                        "on_flush threw after a commit by another channel: {}", x.what());
        } catch (...) {
            SQLPIPE_LOG(config.on_log, LogLevel::Error,
                        "on_flush threw after a commit by another channel");
        }
    }

    ~Impl() override {
        if (probe_registered) detail::master_probes().erase(db);
    }

    // Close what the session has recorded as the next changeset, now:
    // give it its sequence number and keep it for the next flush. A diff
    // built after this carries those rows at that same sequence, so the
    // replica that takes the diff skips the changeset as already applied,
    // and the replicas that did not resync still receive it.
    void stash_session() {
        auto cs = extract_changeset(session.get());
        if (cs.empty()) return;
        recreate_session();
        seq++;
        detail::write_seq(db, seq, config.seq_key);
        enqueue_changeset(seq, cs);
        withheld.push_back(Withheld{seq, std::move(cs)});
    }

    // The tracked set changed. Keep rows committed against the old set.
    void note_schema() {
        stash_session();
        cached_sv = schema_now();
        scan_tables();
        recreate_session();
    }

    /// Rows may have changed with no changeset to carry the change. Take
    /// the next sequence number and give it to no changeset. A replica
    /// below it cannot pass it by applying changesets, because the one it
    /// would need does not exist: it sees a gap, and only a diff takes it
    /// past. Without the mark, a replica that kept applying changesets
    /// passed `untrusted_through` on rows that never had the change, and
    /// was answered from its sequence ever after (found by TLC,
    /// formal/Sync.tla, SyncForeign and SyncRestart).
    void mark_untracked_change() {
        seq++;
        detail::write_seq(db, seq, config.seq_key);
        untrusted_through = seq;
        // Nothing at or below the mark can be replayed across it.
        changeset_queue.clear();
    }

    std::int64_t data_version() {
        auto stmt = detail::prepare(db, "PRAGMA data_version");
        if (!detail::step_row(stmt.get())) {
            throw Error(ErrorCode::SqliteError, sqlite3_errmsg(db));
        }
        return sqlite3_column_int64(stmt.get(), 0);
    }

    std::vector<OutMessage> emit_pending() {
        bucket_cache.trim();
        bool foreign_commit = false;
        if (config.resync_on_foreign_commit) {
            auto now = data_version();
            foreign_commit = now != seen_data_version;
            seen_data_version = now;
        }
        auto sv = schema_now();
        const bool schema_changed = sv != cached_sv;
        // Two things a changeset cannot carry a replica across: rows that
        // changed with no changeset (another connection's commit), and a
        // change of schema, after which a replica on the old schema applies
        // what still fits its tables and silently skips the rest. For
        // either the master makes a mark first, so the changesets that
        // follow leave a gap no such replica can cross, and drops its open
        // rounds, whose buckets were compared before it knew.
        if (foreign_commit || schema_changed) {
            mark_untracked_change();
            while (!rounds.empty()) {
                step_round(rounds.begin()->first, machine::MasterEvent::evict,
                           {}, nullptr);
            }
        }
        if (schema_changed) note_schema();
        stash_session();

        // The notices go ahead of the changesets. A replica that takes one
        // first starts a round (or stops) and holds what follows; one that
        // takes a changeset first meets the gap. A protocol-7 replica
        // would run its old adoption on the first and stop on the second,
        // so neither is sent once one has been seen: it meets the gap.
        std::vector<OutMessage> out;
        if (schema_changed && !served_base_version) {
            // A replica that adopts converges; one that does not stops (T121).
            out.push_back(tagged(Message{ErrorMsg{
                ErrorCode::SchemaMismatch, "master schema changed", cached_sv,
                detail::get_adoptable_schema_sql(db, filter())}}));
        }
        if (foreign_commit) {
            SQLPIPE_LOG(config.on_log, LogLevel::Info,
                        "another connection committed; asking replicas to converge");
            if (!served_base_version) {
                out.push_back(tagged(Message{ErrorMsg{
                    ErrorCode::ResyncNeeded,
                    "rows changed outside change capture", {}, {}}}));
            }
        }
        for (auto& w : withheld) {
            SQLPIPE_LOG(config.on_log, LogLevel::Debug,
                        "flushed changeset seq={} ({} bytes)", w.seq, w.data.size());
            out.push_back(tagged(Message{ChangesetMsg{w.seq, std::move(w.data)}}));
        }
        withheld.clear();
        return out;
    }

    void auto_flush() {
        // flush_pending is one-shot: consume it on entry so a later statement
        // that does not commit never re-triggers a flush (F2). in_auto_flush
        // is reset on every exit path — including exceptions from on_flush or
        // write_seq — so a transient failure cannot permanently disarm the
        // commit hook (F12).
        flush_pending = false;
        in_auto_flush = true;
        struct ResetGuard {
            Impl* self;
            ~ResetGuard() { self->in_auto_flush = false; }
        } reset_guard{this};

        auto msgs = emit_pending();
        if (!msgs.empty()) config.on_flush(msgs);
    }

    void init() {
        scan_tables();
        claim.emplace(db, config.seq_key, filter(), true);
        detail::ensure_meta_table(db);
        seq = detail::read_seq(db, config.seq_key);
        cached_sv = schema_now();
        recreate_session();
        seen_data_version = data_version();
        // A master that ran on this database before may have stopped with
        // rows committed and never flushed (T53): this process cannot know.
        // The first master on a database has no such past, and a replica at
        // sequence 0 is never answered from its sequence.
        if (detail::read_seq(db, started_key()) != 0) {
            mark_untracked_change();
        } else {
            detail::write_seq(db, 1, started_key());
            untrusted_through = seq;
        }

        if (config.on_flush) {
            flush_link.emplace(db, this, config.on_log);
        }
        if (detail::world_probes) {
            detail::master_probes()[db] = [this] { return probe(); };
            probe_registered = true;
        }

        SQLPIPE_LOG(config.on_log, LogLevel::Info, "master initialized at seq={}", seq);
    }

    void scan_tables() {
        tracked_tables = detail::get_tracked_tables(db, filter(),
            config.on_log ? &config.on_log : nullptr);
        SQLPIPE_LOG(config.on_log, LogLevel::Info, "tracking {} tables", tracked_tables.size());
    }

    void recreate_session() {
        session = detail::SessionGuard{};  // delete old
        session = new_session();
    }

    /// A capture session on the tracked tables, recording from now.
    detail::SessionGuard new_session() {
        sqlite3_session* raw = nullptr;
        int rc = sqlite3session_create(db, "main", &raw);
        if (rc != SQLITE_OK) {
            throw Error(ErrorCode::SqliteError,
                        std::string("sqlite3session_create: ") + sqlite3_errmsg(db));
        }
        detail::SessionGuard made(raw);
        for (const auto& t : tracked_tables) {
            rc = sqlite3session_attach(raw, t.c_str());
            if (rc != SQLITE_OK) {
                throw Error(ErrorCode::SqliteError,
                            std::string("sqlite3session_attach: ") + sqlite3_errmsg(db));
            }
        }
        return made;
    }

    Changeset extract_changeset(sqlite3_session* from) {
        int n = 0;
        void* p = nullptr;
        int rc = sqlite3session_changeset(from, &n, &p);
        if (rc != SQLITE_OK) {
            throw Error(ErrorCode::SqliteError,
                        std::string("sqlite3session_changeset: ") + sqlite3_errmsg(db));
        }

        Changeset cs;
        if (n > 0 && p) {
            cs.assign(static_cast<std::uint8_t*>(p),
                      static_cast<std::uint8_t*>(p) + n);
        }
        sqlite3_free(p);
        return cs;
    }

    /// Rowids a session has recorded since it began, per table: every row
    /// that is not now as it was when the session first saw it written.
    std::map<std::string, std::set<std::int64_t>> session_rowids(sqlite3_session* from) {
        std::map<std::string, std::set<std::int64_t>> out;
        for (const auto& ev : detail::collect_events(extract_changeset(from))) {
            for (std::size_t i = 0; i < ev.pk_flags.size(); ++i) {
                if (!ev.pk_flags[i]) continue;
                for (const auto* vals : {&ev.old_values, &ev.new_values}) {
                    if (i >= vals->size()) continue;
                    if (auto* id = std::get_if<std::int64_t>(&(*vals)[i])) {
                        out[ev.table].insert(*id);
                    }
                }
            }
        }
        return out;
    }

    /// What a capture session would send, as JSON: [["I", rowid], ...].
    std::string probe_session(sqlite3_session* from) {
        std::string out = "[";
        for (const auto& ev : detail::collect_events(extract_changeset(from))) {
            const auto& values = ev.op == OpType::Insert ? ev.new_values : ev.old_values;
            for (std::size_t i = 0; i < ev.pk_flags.size() && i < values.size(); ++i) {
                if (!ev.pk_flags[i]) continue;
                if (auto* id = std::get_if<std::int64_t>(&values[i])) {
                    if (out.size() > 1) out += ",";
                    out += std::string("[\"") +
                        (ev.op == OpType::Insert ? "I" : ev.op == OpType::Delete ? "D" : "U") +
                        "\"," + std::to_string(*id) + "]";
                }
            }
        }
        return out + "]";
    }

    /// The test seam detail::probe_master (see world_probes).
    std::string probe() {
        std::string out = "{\"seq\":" + std::to_string(seq) +
            ",\"untrusted\":" + std::to_string(untrusted_through) +
            ",\"session\":" + probe_session(session.get()) + ",\"withheld\":[";
        for (std::size_t i = 0; i < withheld.size(); ++i) {
            out += (i ? "," : "") + std::to_string(withheld[i].seq);
        }
        out += "],\"queue\":[";
        for (std::size_t i = 0; i < changeset_queue.size(); ++i) {
            out += (i ? "," : "") + std::to_string(changeset_queue[i].seq);
        }
        out += "],\"rounds\":[";
        bool first = true;
        for (const auto& [id, round] : rounds) {
            out += first ? "" : ",";
            first = false;
            out += "{\"id\":\"" + std::to_string(id) + "\",\"state\":\"" +
                machine::master_state_name(round.state) + "\",\"version\":" +
                std::to_string(round.vars.version) + ",\"need\":[";
            for (std::size_t i = 0; i < round.pending.size(); ++i) {
                out += (i ? ",[" : "[") + std::to_string(round.pending[i].lo) + "," +
                    std::to_string(round.pending[i].hi) + "]";
            }
            out += "],\"since\":" + probe_session(round.since.get()) + "}";
        }
        return out + "]}";
    }

    bool row_exists(const std::string& table, std::int64_t rowid) {
        std::string sql = "SELECT 1 FROM " + detail::quote_ident(table) + " WHERE rowid = ?";
        auto stmt = detail::prepare(db, sql.c_str());
        sqlite3_bind_int64(stmt.get(), 1, rowid);
        return detail::step_row(stmt.get());
    }

    // ── Session ─────────────────────────────────────────────────────
    // Every session decision is made by machine::master_step, generated
    // from machines/master.yaml, one instance per diff round. The code
    // here supplies the facts it reads (classify), performs the effects it
    // names (Fx), and carries out the commands it emits (handle). It
    // decides nothing: to change what the master does, edit the
    // definition and regenerate.

    /// The products of the effects of one step, kept for its commands.
    struct Fx {
        Impl&          self;
        const Message* msg;
        const Round*   round;  ///< The round's data, or null when it is Idle.

        SchemaVersion             my_sv;
        NeedBucketsMsg            need;
        Changeset                 patchset;
        std::vector<TableDeletes> deletes;
        std::size_t               built_bytes = 0;
        std::exception_ptr        error;

        Seq master_seq() { return self.seq; }
        /// The Postgres engine sends every diff whole.
        bool chunking() { return !self.pg && self.config.diff_chunk_bytes > 0; }

        /// The sequence the replica reported in a Hello or BucketHashes.
        Seq replica_seq() const {
            if (auto* h = std::get_if<HelloMsg>(msg)) return h->last_seq;
            if (auto* b = std::get_if<BucketHashesMsg>(msg)) return b->last_seq;
            return -1;
        }

        /// Whether the changeset queue reaches back to the replica's
        /// sequence and holds something after it.
        bool replayable() {
            const auto& queue = self.changeset_queue;
            Seq last = replica_seq();
            if (queue.empty() || last < queue.front().seq - 1) return false;
            return queue.back().seq > last;
        }

        machine::MasterCheckSchemaOutcome check_schema() {
            using O = machine::MasterCheckSchemaOutcome;
            const SchemaVersion* theirs = nullptr;
            if (auto* h = std::get_if<HelloMsg>(msg)) {
                theirs = &h->schema_version;
            } else if (auto* b = std::get_if<BucketHashesMsg>(msg)) {
                // A sender that predates the field sends no fingerprint.
                if (b->schema_version.empty()) return O::match;
                theirs = &b->schema_version;
            }
            if (self.pg) {
                // No on_schema_mismatch on this engine: the schemas match
                // or the replica is told they do not.
                my_sv = self.pg->fingerprint();
                return *theirs == my_sv ? O::match : O::mismatch;
            }
            my_sv = self.schema_now();
            if (*theirs == my_sv) return O::match;
            if (self.config.on_schema_mismatch &&
                self.config.on_schema_mismatch(*theirs, my_sv, "")) {
                // The callback may have changed the schema. Recompute
                // without dropping rows the session had not flushed yet.
                self.note_schema();
                my_sv = self.cached_sv;
            }
            if (*theirs == my_sv) return O::match;
            SQLPIPE_LOG(self.config.on_log, LogLevel::Info,
                        "schema mismatch (replica={}, master={})",
                        detail::fingerprint_hex(*theirs),
                        detail::fingerprint_hex(my_sv));
            return O::mismatch;
        }

        machine::MasterCompareBucketsOutcome compare_buckets() {
            const auto& msg = std::get<BucketHashesMsg>(*this->msg);
        // Compute our own bucket hashes.
        self.report(DiffPhase::ComputingBuckets, {},
               0, static_cast<std::int64_t>(self.tracked_tables.size()));
        auto my_buckets = self.pg ? self.pg->buckets()
            : self.active_scope
            ? self.bucket_cache.scoped(
                  self.db, self.filter(), *self.active_scope,
                  self.config.bucket_size, self.config.incremental_hashes)
            : self.bucket_cache.all(
                  self.db, self.filter(), self.config.bucket_size,
                  self.config.incremental_hashes);
        self.report(DiffPhase::ComputingBuckets, {},
               static_cast<std::int64_t>(self.tracked_tables.size()),
               static_cast<std::int64_t>(self.tracked_tables.size()));

        // Build lookup: (table, lo) → hash for our buckets.
        struct BucketKey {
            std::string table;
            std::int64_t lo;
            bool operator==(const BucketKey& o) const {
                return table == o.table && lo == o.lo;
            }
        };
        struct BucketKeyHash {
            std::size_t operator()(const BucketKey& k) const {
                return std::hash<std::string>{}(k.table) ^
                       (std::hash<std::int64_t>{}(k.lo) << 1);
            }
        };
        std::unordered_map<BucketKey, std::uint64_t, BucketKeyHash>
            my_bucket_map;
        std::unordered_set<BucketKey, BucketKeyHash> my_bucket_keys;
        // Track each bucket's transmitted inclusive upper bound (bucket_hi),
        // taking the max across both sides, so a differing bucket is diffed
        // across its full span even when the two sides use a different
        // bucket_size (F3).
        std::unordered_map<BucketKey, std::int64_t, BucketKeyHash> hi_map;
        auto record_hi = [&](const BucketKey& k, std::int64_t hi) {
            auto it = hi_map.find(k);
            if (it == hi_map.end() || hi > it->second) hi_map[k] = hi;
        };
        for (const auto& b : my_buckets) {
            BucketKey key{b.table, b.bucket_lo};
            my_bucket_map[key] = b.hash;
            my_bucket_keys.insert(key);
            record_hi(key, b.bucket_hi);
        }

        // Build lookup for replica's buckets.
        std::unordered_map<BucketKey, std::uint64_t, BucketKeyHash>
            their_bucket_map;
        std::unordered_set<BucketKey, BucketKeyHash> their_bucket_keys;
        for (const auto& b : msg.buckets) {
            BucketKey key{b.table, b.bucket_lo};
            their_bucket_map[key] = b.hash;
            their_bucket_keys.insert(key);
            record_hi(key, b.bucket_hi);
        }

        // Find mismatched buckets.
        need = NeedBucketsMsg{};

        // Buckets on master or replica (union of both key sets).
        std::unordered_set<BucketKey, BucketKeyHash> all_keys;
        all_keys.insert(my_bucket_keys.begin(), my_bucket_keys.end());
        all_keys.insert(their_bucket_keys.begin(), their_bucket_keys.end());

        for (const auto& key : all_keys) {
            auto my_it = my_bucket_map.find(key);
            auto their_it = their_bucket_map.find(key);

            bool differs = false;
            if (my_it == my_bucket_map.end() ||
                their_it == their_bucket_map.end()) {
                differs = true;  // one side has it, the other doesn't
            } else if (my_it->second != their_it->second) {
                differs = true;  // both have it, hashes differ
            }

            if (differs) {
                // Use the widest transmitted upper bound for this bucket so a
                // bucket_size mismatch never leaves part of a bucket un-diffed;
                // fall back to our own bucket span if unknown (F3).
                std::int64_t hi = detail::bucket_hi_inclusive(
                    key.lo, self.config.bucket_size);
                auto hi_it = hi_map.find(key);
                if (hi_it != hi_map.end()) hi = std::max(hi, hi_it->second);
                need.ranges.push_back(
                    NeedBucketRange{key.table, key.lo, hi});
            }
        }

        self.report(DiffPhase::ComparingBuckets, {},
               static_cast<std::int64_t>(need.ranges.size()),
               static_cast<std::int64_t>(all_keys.size()));

        // Sort ranges for deterministic order.
        std::sort(need.ranges.begin(), need.ranges.end(),
            [](const NeedBucketRange& a, const NeedBucketRange& b) {
                if (a.table != b.table) return a.table < b.table;
                return a.lo < b.lo;
            });

        return need.ranges.empty()
            ? machine::MasterCompareBucketsOutcome::all_match
            : machine::MasterCompareBucketsOutcome::differ;
        }

        enum class Build { complete, partial, untracked };

        /// Work out what this round's replica lacks and build it, stopping
        /// at the byte budget when `bounded`.
        Build build_diff(bool bounded) {
            const auto& msg = std::get<RowHashesMsg>(*this->msg);
            if (self.pg) {
                // The ranges are the ones this round asked for (the machine
                // checked). Rows written since sit in the outbox and follow
                // as the next changeset.
                for (const auto& e : msg.entries) {
                    if (!self.pg->tracks(e.table)) return Build::untracked;
                }
                deletes.clear();
                self.pg->build_diff(msg, patchset, deletes);
                built_bytes = patchset.size();
                return Build::complete;
            }
            const detail::ScopeSql* scope =
                round->scope ? &*round->scope : nullptr;
        // Build map of replica's rows: table → (rowid → hash).
        std::map<std::string,
                 std::map<std::int64_t, std::uint64_t>> replica_rows;
        for (const auto& entry : msg.entries) {
            auto& tbl_map = replica_rows[entry.table];
            for (const auto& run : entry.runs) {
                for (std::int64_t i = 0; i < run.count; ++i) {
                    tbl_map[run.start_rowid + i] =
                        run.hashes[static_cast<std::size_t>(i)];
                }
            }
        }

        // Compute diff per table, then build patchset + deletes.
        std::map<std::string, std::set<std::int64_t>> table_upserts;
        std::map<std::string, std::set<std::int64_t>> table_deletes;

        // Group the round's ranges by table.
        std::map<std::string, std::vector<std::pair<std::int64_t, std::int64_t>>>
            table_ranges;
        for (const auto& r : round->pending) {
            table_ranges[r.table].push_back({r.lo, r.hi});
        }

        std::int64_t tables_done = 0;
        auto tables_total = static_cast<std::int64_t>(table_ranges.size());

        // The bucket hashes came from the tables present now, which can
        // include one created since tracked_tables was scanned.
        const auto live_tables = detail::get_tracked_tables(self.db, self.filter());
        const detail::NameSet known(live_tables.begin(), live_tables.end());
        for (const auto& [table, ranges] : table_ranges) {
            if (!known.contains(table)) {
                return Build::untracked;
            }
            self.report(DiffPhase::ComputingRowHashes, table,
                   tables_done, tables_total);

            std::vector<std::int64_t> insert_rowids;
            std::vector<std::int64_t> update_rowids;
            std::vector<std::int64_t> delete_rowids;

            auto replica_it = replica_rows.find(table);

            for (const auto& [lo, hi] : ranges) {
                // Compute master's row hashes for this range. Under a
                // scope the master's rows are the ones it admits: a row
                // the replica holds that has left the scope is found
                // missing here and deleted there.
                std::vector<detail::RowHashInfo> master_rows;
                if (!scope) {
                    master_rows = detail::compute_row_hashes(self.db, table, lo, hi);
                } else if (auto w = scope->where.find(table); w != scope->where.end()) {
                    master_rows = detail::compute_row_hashes(
                        self.db, table, lo, hi, &w->second);
                }

                // Build replica's row hash map for this range.
                std::map<std::int64_t, std::uint64_t> rep_range;
                if (replica_it != replica_rows.end()) {
                    auto& tbl_map = replica_it->second;
                    for (auto it = tbl_map.lower_bound(lo);
                         it != tbl_map.end() && it->first <= hi; ++it) {
                        rep_range[it->first] = it->second;
                    }
                }

                // Build master's row hash map for this range.
                std::map<std::int64_t, std::uint64_t> mas_range;
                for (const auto& row : master_rows) {
                    mas_range[row.rowid] = row.hash;
                }

                // Diff.
                for (const auto& [rid, mhash] : mas_range) {
                    auto rep_it = rep_range.find(rid);
                    if (rep_it == rep_range.end()) {
                        insert_rowids.push_back(rid);
                    } else if (rep_it->second != mhash) {
                        update_rowids.push_back(rid);
                    }
                }
                for (const auto& [rid, _] : rep_range) {
                    if (mas_range.find(rid) == mas_range.end()) {
                        delete_rowids.push_back(rid);
                    }
                }
            }

            table_upserts[table].insert(insert_rowids.begin(), insert_rowids.end());
            table_upserts[table].insert(update_rowids.begin(), update_rowids.end());
            table_deletes[table].insert(delete_rowids.begin(), delete_rowids.end());

            ++tables_done;
        }

        // Rows written since the buckets were compared go in this diff as
        // they now stand. The comparison ran a round trip ago; a row
        // written since then in a bucket that matched is not in the ranges
        // above, and without this it would be in neither the diff nor any
        // later changeset.
        auto touched = self.session_rowids(round->since.get());
        if (scope) {
            // A write to a row that others follow can move them in or out
            // of scope. If there are too many to list, the diff says what
            // it can and the next round finds the rest by hash.
            detail::add_followers(self.db, *scope, touched, touched,
                                  kMaxScopedRows);
        }
        for (const auto& [table, rowids] : touched) {
            // A table dropped since those writes has nothing to send.
            if (!known.contains(table)) continue;
            if (scope && !scope->where.contains(table)) continue;
            for (auto rid : rowids) {
                bool present = scope
                    ? detail::row_in_scope(self.db, *scope, table, rid)
                    : self.row_exists(table, rid);
                if (present) {
                    table_upserts[table].insert(rid);
                } else {
                    table_deletes[table].insert(rid);
                }
            }
        }

        // Build the patchset in batches and stop at the byte budget, so a
        // large difference never becomes one message or one allocation
        // (T107). What does not fit is left for the replica's next round,
        // which finds it by hash. Only a version-9 replica understands a
        // partial diff; an older one gets everything in one message.
        const std::size_t budget = bounded
            ? self.config.diff_chunk_bytes
            : std::numeric_limits<std::size_t>::max();
        constexpr std::size_t kFirstBatchRows = 16;
        constexpr std::size_t kMaxBatchRows = 4096;
        constexpr std::size_t kRowidBytes = sizeof(std::int64_t);
        std::size_t used = 0;
        std::size_t rows_built = 0;
        bool partial = false;

        std::vector<Changeset> patchsets;
        for (const auto& [table, rowids] : table_upserts) {
            if (rowids.empty()) continue;
            std::vector<std::int64_t> all(rowids.begin(), rowids.end());
            self.report(DiffPhase::BuildingPatchset, table,
                   static_cast<std::int64_t>(all.size()), 0);
            for (std::size_t i = 0; i < all.size();) {
                if (used >= budget) { partial = true; break; }
                // Size the next batch from the average row so far, so one
                // batch does not overshoot the budget by much.
                std::size_t batch = kFirstBatchRows;
                if (rows_built > 0) {
                    std::size_t avg = std::max<std::size_t>(used / rows_built, 1);
                    batch = std::clamp<std::size_t>(
                        (budget - used) / avg, 1, kMaxBatchRows);
                }
                if (!bounded) batch = all.size();
                std::size_t n = std::min(batch, all.size() - i);
                auto ps = detail::build_insert_patchset(
                    self.db, table,
                    std::vector<std::int64_t>(all.begin() + i, all.begin() + i + n));
                used += ps.size();
                rows_built += n;
                if (!ps.empty()) patchsets.push_back(std::move(ps));
                i += n;
            }
            if (partial) break;
        }
        deletes.clear();
        for (const auto& [table, rowids] : table_deletes) {
            if (rowids.empty()) continue;
            if (used >= budget) { partial = true; break; }
            std::size_t room = std::max<std::size_t>((budget - used) / kRowidBytes, 1);
            std::vector<std::int64_t> ids(rowids.begin(), rowids.end());
            if (ids.size() > room) {
                ids.resize(room);
                partial = true;
            }
            used += ids.size() * kRowidBytes;
            deletes.push_back(TableDeletes{table, std::move(ids)});
        }

        // Combine all per-table patchsets.
        patchset = detail::combine_patchsets(patchsets);
        built_bytes = used;
        return partial ? Build::partial : Build::complete;

        }

        machine::MasterBuildBoundedDiffOutcome build_bounded_diff() {
            using O = machine::MasterBuildBoundedDiffOutcome;
            try {
                switch (build_diff(true)) {
                case Build::complete: return O::complete;
                case Build::partial: return O::partial;
                case Build::untracked: return O::untracked;
                }
            } catch (...) {
                error = std::current_exception();
            }
            return O::failed;
        }

        machine::MasterBuildWholeDiffOutcome build_whole_diff() {
            using O = machine::MasterBuildWholeDiffOutcome;
            try {
                // An unbounded build is never partial.
                return build_diff(false) == Build::untracked ? O::untracked
                                                             : O::complete;
            } catch (...) {
                error = std::current_exception();
            }
            return O::failed;
        }
    };

    /// Whether a replica's sequence says what rows it holds, so that it
    /// may be answered from that sequence or from the changeset queue. Not
    /// at or below the last mark. And not while the schema has changed
    /// since the last flush: the queue then holds changesets read under
    /// the old schema, and a replica that has already taken the new one
    /// would apply what still fits and skip the rest (found by TLC,
    /// formal/Sync.tla, SyncSchema).
    bool trusts(Seq replica_seq) const {
        if (replica_seq <= untrusted_through) return false;
        return pg || schema_now() == cached_sv;
    }

    /// The event a message is, and the facts about it the guards read.
    std::pair<machine::MasterEvent, machine::MasterInput>
    classify(const Message& msg) const {
        using E = machine::MasterEvent;
        machine::MasterInput in;
        E event = std::visit([&](const auto& m) -> E {
            using T = std::decay_t<decltype(m)>;
            if constexpr (std::is_same_v<T, HelloMsg>) {
                in.version = m.protocol_version;
                in.version_supported = pg
                    ? m.protocol_version == kPostgresProtocolVersion
                    : protocol_supported(m.protocol_version);
                in.last_seq = m.last_seq;
                in.trusted = trusts(m.last_seq);
                return E::recv_hello;
            } else if constexpr (std::is_same_v<T, BucketHashesMsg>) {
                in.version = m.protocol_version;
                in.version_supported = pg
                    ? m.protocol_version == kPostgresProtocolVersion
                    : protocol_supported(m.protocol_version);
                in.last_seq = m.last_seq;
                in.trusted = trusts(m.last_seq);
                in.round = m.round;
                return E::recv_bucket_hashes;
            } else if constexpr (std::is_same_v<T, RowHashesMsg>) {
                in.round = m.round;
                if (auto slot = rounds.find(m.round); slot != rounds.end() && !pg) {
                    in.schema_moved = slot->second.schema !=
                        schema_now();
                }
                // The replica sends one entry per range it was asked for.
                using Range = std::tuple<std::string, std::int64_t, std::int64_t>;
                std::set<Range> asked, answered;
                if (auto slot = rounds.find(m.round); slot != rounds.end()) {
                    for (const auto& r : slot->second.pending) {
                        asked.emplace(r.table, r.lo, r.hi);
                    }
                }
                for (const auto& e : m.entries) {
                    answered.emplace(e.table, e.lo, e.hi);
                }
                in.ranges_match = asked == answered;
                return E::recv_row_hashes;
            } else if constexpr (std::is_same_v<T, AckMsg>) {
                return E::recv_ack;
            } else if constexpr (std::is_same_v<T, ErrorMsg>) {
                return E::recv_error;
            } else {
                return E::recv_other;
            }
        }, msg);
        return {event, in};
    }

    /// The queued changesets after `last`, for a replica that is behind
    /// but within the queue.
    void append_queued_after(Seq last, std::vector<OutMessage>& out) const {
        for (const auto& qc : changeset_queue) {
            if (qc.seq > last) {
                out.push_back(tagged(Message{ChangesetMsg{qc.seq, qc.data}}));
            }
        }
    }

    /// Step the machine for one round on one event and carry out what it
    /// decides. The round's new state is committed only after the commands
    /// have run.
    std::vector<OutMessage> step_round(RoundId id, machine::MasterEvent event,
                                       const machine::MasterInput& in,
                                       const Message* msg) {
        using K = machine::MasterCmdKind;
        using S = machine::MasterState;
        auto slot = rounds.find(id);
        const bool open = slot != rounds.end();
        Fx fx{*this, msg, open ? &slot->second : nullptr, {}, {}, {}, {}, 0, {}};
        auto step = machine::master_step_traced(
            open ? slot->second.state : S::Idle,
            open ? slot->second.vars : machine::MasterVars{}, event, in, fx);

        std::vector<OutMessage> out;
        // Every answer carries the round id back.
        auto answer = [&](auto m) {
            m.round = id;
            out.push_back(tagged(Message{std::move(m)}));
        };
        std::optional<Round> opened;
        std::exception_ptr raise;
        for (const auto& cmd : step.cmds) {
            switch (cmd.kind) {
            case K::reply_version_refusal:
                answer(ErrorMsg{ErrorCode::ProtocolError,
                    "unsupported protocol version: " +
                    std::to_string(in.version) + " (this side speaks " +
                    (pg ? std::to_string(kPostgresProtocolVersion)
                        : std::to_string(kBaseProtocolVersion) + " and " +
                          std::to_string(kProtocolVersion)) + ")"});
                break;
            case K::reply_schema_mismatch: {
                // The replica's schema: in the message, or, for row hashes
                // that answer a round opened before the schema changed, the
                // one that round's buckets were compared under.
                const auto* hello = std::get_if<HelloMsg>(msg);
                const auto* buckets = std::get_if<BucketHashesMsg>(msg);
                const SchemaVersion& theirs = hello ? hello->schema_version
                    : buckets ? buckets->schema_version
                    : slot->second.schema;
                const auto version = hello || buckets ? in.version
                                                      : slot->second.vars.version;
                if (!hello && !buckets) {
                    fx.my_sv = schema_now();
                }
                // A protocol-7 replica expects table definitions only; the
                // fuller schema would make it try to create indexes it
                // already has.
                answer(ErrorMsg{ErrorCode::SchemaMismatch,
                    "schema mismatch: replica=" + detail::fingerprint_hex(theirs) +
                    " master=" + detail::fingerprint_hex(fx.my_sv),
                    fx.my_sv,
                    pg ? std::string()
                    : version >= kProtocolVersion
                        ? detail::get_adoptable_schema_sql(db, filter())
                        : detail::get_schema_sql(db, filter())});
                break;
            }
            case K::reply_error:
                answer(ErrorMsg{cmd.code, cmd.text});
                break;
            case K::send_hello_synced:
                out.push_back(tagged(Message{HelloMsg{in.version, fx.my_sv, {}, seq}}));
                break;
            case K::send_hello_replay:
                // The echoed sequence makes the replica go straight to
                // Live, where the queued changesets then apply.
                out.push_back(tagged(Message{HelloMsg{in.version, fx.my_sv, {}, in.last_seq}}));
                append_queued_after(in.last_seq, out);
                break;
            case K::send_hello_unknown:
                out.push_back(tagged(Message{HelloMsg{in.version, fx.my_sv, {}, -1}}));
                break;
            case K::send_replay:
                // An empty diff moves the replica to Live at its own
                // sequence; the queued changesets follow. Never under a
                // scope, whose replicas are not trusted on their sequence.
                answer(NeedBucketsMsg{});
                answer(DiffReadyMsg{in.last_seq, {}, {}});
                append_queued_after(in.last_seq, out);
                break;
            case K::restart_session:
                // Everything the session recorded is on this replica now.
                // A single-replica master restarts it, so a later flush
                // sends only what is written afterwards. A fan-out master
                // closes it as the next changeset instead: the replicas
                // already live still need those rows, and the diff is sent
                // at that changeset's sequence, so this replica skips it.
                // On Postgres the outbox was closed before this round was
                // answered (pg_capture), and what is written since stays in
                // it for the next flush.
                if (pg) break;
                if (config.exclusive_replica) recreate_session();
                else stash_session();
                break;
            case K::send_all_match: {
                answer(NeedBucketsMsg{});
                DiffReadyMsg none{seq, {}, {}};
                none.scoped = active_scope != nullptr;
                answer(std::move(none));
                break;
            }
            case K::open_round:
                opened = Round{};
                // Postgres needs none: rows written since sit in its outbox.
                if (!pg) {
                    opened->since = new_session();
                    opened->schema = schema_now();
                }
                opened->pending = fx.need.ranges;
                opened->opened = ++rounds_opened;
                if (active_scope) opened->scope = *active_scope;
                SQLPIPE_LOG(config.on_log, LogLevel::Info,
                            "{} mismatched bucket ranges", fx.need.ranges.size());
                break;
            case K::send_need_buckets:
                answer(std::move(fx.need));
                break;
            case K::send_diff: {
                DiffReadyMsg diff{seq, std::move(fx.patchset), std::move(fx.deletes)};
                diff.scoped = open && slot->second.scope.has_value();
                answer(std::move(diff));
                break;
            }
            case K::send_partial_diff: {
                DiffReadyMsg diff{seq, std::move(fx.patchset),
                                  std::move(fx.deletes), true};
                diff.scoped = open && slot->second.scope.has_value();
                answer(std::move(diff));
                break;
            }
            case K::rethrow:
                raise = fx.error;
                break;
            }
        }

        // Commit. An Idle round carries no data and is not stored.
        if (step.next == S::Idle) {
            rounds.erase(id);
        } else {
            Round& round = rounds[id];
            if (opened) round = std::move(*opened);
            round.state = step.next;
            round.vars = step.vars;
        }
        if (step.log) {
            SQLPIPE_LOG(config.on_log, step.log_level, "{} (seq={})", step.log, seq);
        }
        if (raise) std::rethrow_exception(raise);
        return out;
    }

    /// Most rows a scoped message lists because rows they follow moved.
    /// Past it the replica is asked to converge, which is bounded.
    static constexpr std::size_t kMaxScopedRows = 100'000;

    /// One replica's share of what a flush returned: for each changeset,
    /// the rows it touched that the scope admits, as they now stand, and
    /// the rows it touched that the scope does not admit, to delete. Read
    /// from the database rather than from the changeset, so a row that
    /// entered the scope arrives whole and one that left it is removed.
    std::vector<OutMessage> scoped_share(const std::vector<OutMessage>& flushed,
                                         const detail::ScopeSql& scope) {
        std::vector<OutMessage> out;
        bool converge = false;
        const std::size_t budget = config.diff_chunk_bytes > 0
            ? config.diff_chunk_bytes : kDefaultDiffChunkBytes;
        for (const auto& om : flushed) {
            auto* cs = std::get_if<ChangesetMsg>(&om.msg);
            if (!cs || cs->scoped) {
                out.push_back(om);
                continue;
            }
            // The rows the changeset touched, and those among them that
            // others follow and whose own place in the scope may have
            // changed: any insert or delete, and an update to a column
            // the scope reads.
            std::map<std::string, std::set<std::int64_t>> rows, moved;
            if (!cs->data.empty()) {
                sqlite3_changeset_iter* raw = nullptr;
                if (sqlite3changeset_start(
                        &raw, static_cast<int>(cs->data.size()),
                        const_cast<void*>(static_cast<const void*>(cs->data.data())))
                    != SQLITE_OK) {
                    throw Error(ErrorCode::SqliteError, "sqlite3changeset_start failed");
                }
                struct Finalize {
                    sqlite3_changeset_iter* it;
                    ~Finalize() { sqlite3changeset_finalize(it); }
                } finalize{raw};
                int rc;
                while ((rc = sqlite3changeset_next(raw)) == SQLITE_ROW) {
                    const char* name = nullptr;
                    int ncol = 0, op = 0, indirect = 0;
                    sqlite3changeset_op(raw, &name, &ncol, &op, &indirect);
                    std::string table = name ? name : "";
                    const bool in_scope = scope.where.contains(table);
                    const bool followed = scope.followers.contains(table);
                    if (!in_scope && !followed) continue;
                    unsigned char* is_pk = nullptr;
                    int npk = 0;
                    sqlite3changeset_pk(raw, &is_pk, &npk);
                    std::optional<std::int64_t> rowid;
                    for (int c = 0; c < npk && !rowid; ++c) {
                        if (!is_pk[c]) continue;
                        sqlite3_value* v = nullptr;
                        if (op == SQLITE_INSERT) sqlite3changeset_new(raw, c, &v);
                        else sqlite3changeset_old(raw, c, &v);
                        if (v) rowid = sqlite3_value_int64(v);
                    }
                    if (!rowid) continue;
                    if (in_scope) rows[table].insert(*rowid);
                    if (!followed) continue;
                    bool may_move = op != SQLITE_UPDATE;
                    if (!may_move) {
                        if (auto reads = scope.reads.find(table); reads != scope.reads.end()) {
                            for (int c : reads->second) {
                                sqlite3_value* v = nullptr;
                                if (c < ncol) sqlite3changeset_new(raw, c, &v);
                                if (v) { may_move = true; break; }
                            }
                        }
                    }
                    if (may_move) moved[table].insert(*rowid);
                }
                if (rc != SQLITE_DONE) {
                    throw Error(ErrorCode::SqliteError, "sqlite3changeset_next failed");
                }
            }

            ChangesetMsg share{cs->seq, {}, true, {}};
            bool whole = detail::add_followers(db, scope, rows, std::move(moved),
                                               kMaxScopedRows);
            std::vector<Changeset> patchsets;
            std::size_t used = 0;
            for (const auto& [table, rowids] : rows) {
                if (!whole) break;
                std::vector<std::int64_t> upserts, gone;
                for (auto rid : rowids) {
                    (detail::row_in_scope(db, scope, table, rid) ? upserts : gone)
                        .push_back(rid);
                }
                if (!upserts.empty()) {
                    auto ps = detail::build_insert_patchset(db, table, upserts);
                    used += ps.size();
                    if (!ps.empty()) patchsets.push_back(std::move(ps));
                }
                used += gone.size() * sizeof(std::int64_t);
                if (!gone.empty()) {
                    share.deletes.push_back(TableDeletes{table, std::move(gone)});
                }
                if (used > budget) whole = false;
            }
            if (whole) {
                share.data = detail::combine_patchsets(patchsets);
            } else {
                // Too much for one message. The replica still gets the
                // sequence number, and then converges for the rows.
                share.deletes.clear();
                converge = true;
            }
            out.push_back(OutMessage{Message{std::move(share)}, om.delivery});
        }
        if (converge) {
            out.push_back(tagged(Message{ErrorMsg{
                ErrorCode::ResyncNeeded,
                "more rows changed scope than one message carries", {}, {}}}));
        }
        return out;
    }

    /// `scope`, when given, is the scope of the replica that sent `msg`
    /// (through a MasterView). It limits the bucket comparison and the
    /// diff, and such a replica is never answered from its sequence or
    /// the changeset queue, neither of which knows what it holds.
    std::vector<OutMessage> handle(const Message& msg,
                                   const detail::ScopeSql* scope = nullptr) {
        struct Active {
            Impl& self;
            ~Active() { self.active_scope = nullptr; }
        } active{*this};
        active_scope = scope;
        if (pg && (std::holds_alternative<HelloMsg>(msg) ||
                   std::holds_alternative<BucketHashesMsg>(msg))) {
            pg_capture();
        }
        auto [event, in] = classify(msg);
        if (scope) in.trusted = false;
        if ((event == machine::MasterEvent::recv_hello ||
             event == machine::MasterEvent::recv_bucket_hashes) &&
            in.version < kProtocolVersion) {
            served_base_version = true;
        }
        // A replica that vanishes mid-round leaves its round behind. Before
        // another can open, the oldest is dropped.
        if (event == machine::MasterEvent::recv_bucket_hashes &&
            !rounds.contains(in.round) && rounds.size() >= kMaxOpenRounds) {
            auto oldest = std::min_element(rounds.begin(), rounds.end(),
                [](const auto& a, const auto& b) {
                    return a.second.opened < b.second.opened;
                });
            step_round(oldest->first, machine::MasterEvent::evict, {}, nullptr);
        }
        return step_round(in.round, event, in, &msg);
    }

    bool probe_registered = false;
    /// This Master's place on the connection's commit hook, when it
    /// auto-flushes. Declared last, so it is released first: no commit
    /// reaches a Master part way through destruction.
    std::optional<detail::AutoFlushLink> flush_link;
};

} // namespace sqlpipe

namespace sqlpipe {

// ── Public API ──────────────────────────────────────────────────────

#ifndef EMSCRIPTEN
Master::Master(PGconn* conn, const MasterConfig& config) {
#ifdef SQLPIPE_HAVE_POSTGRES
    impl_ = std::make_unique<Impl>();
    impl_->pg = std::make_unique<PgMasterState>(conn, config);
    impl_->config = config;
    impl_->seq = impl_->pg->read_seq();
    // The outbox is written in the same transaction as the rows, by any
    // connection, and survives a restart. Nothing reaches this master's
    // tables without passing through it, so a replica's sequence can
    // always be trusted (compare untrusted_through on SQLite).
    impl_->untrusted_through = -1;
#else
    (void)conn;
    (void)config;
    throw Error(ErrorCode::PostgresError,
                "sqlpipe built without Postgres support (-DSQLPIPE_HAVE_POSTGRES)");
#endif
}
#endif

Master::Master(sqlite3* db, const MasterConfig& config)
    : impl_(std::make_unique<Impl>()) {
    impl_->db = db;
    impl_->config = config;
    impl_->init();
}

// Impl holds and releases everything this Master has on its connection, so
// every way an Impl goes (here, a move-assignment over it, a constructor
// that throws) releases it.
Master::~Master() = default;
Master::Master(Master&&) noexcept = default;
Master& Master::operator=(Master&&) noexcept = default;

void Master::exec(const std::string& sql) {
    if (impl_->pg) {
        impl_->pg->exec(sql);
        if (impl_->config.on_flush) {
            auto msgs = impl_->pg_flush();
            if (!msgs.empty()) impl_->config.on_flush(msgs);
        }
        return;
    }
    // Auto-flush only after a real commit: the commit hook (which fires on
    // COMMIT, not ROLLBACK) marked each auto-flushing Master on the
    // connection, this one and any other, and deliver_commits does nothing
    // until the connection is back in autocommit mode, so uncommitted rows
    // are never flushed mid-transaction (F2).
    detail::write_and_deliver(impl_->db, [&] {
        detail::exec(impl_->db, sql.c_str());
    });
}

std::vector<OutMessage> Master::flush() {
    if (impl_->pg) return impl_->pg_flush();
    return impl_->emit_pending();
}

std::vector<OutMessage> Master::handle_message(const Message& msg) {
    // One executor for both engines: machine::master_step decides.
    return impl_->handle(msg);
}

HashStats Master::hash_stats() const {
    return {impl_->bucket_cache.rows_hashed, impl_->bucket_cache.full_scans};
}

// ── MasterView ──────────────────────────────────────────────────

struct MasterView::Impl {
    Master*          master;
    MasterViewConfig config;
    /// The scope the replica asked for in its last round.
    std::optional<Scope> requested;

    bool scoped() const {
        return config.limit || config.fixed || requested;
    }

    /// The scope in force, as SQL for the database as it is now.
    detail::ScopeSql compile() const {
        auto& m = *master->impl_;
        const Scope* wanted = config.fixed ? &*config.fixed
                            : requested ? &*requested : nullptr;
        return detail::ScopeCompiler(
            m.db, detail::get_tracked_tables(m.db, m.filter()),
            config.limit ? &*config.limit : nullptr, wanted).compile();
    }
};

MasterView::MasterView(Master& master, MasterViewConfig config)
    : impl_(std::make_unique<Impl>()) {
    if (master.impl_->pg) {
        throw Error(ErrorCode::InvalidState,
                    "MasterView is not supported on the Postgres engine");
    }
    impl_->master = &master;
    impl_->config = std::move(config);
    // A scope written into the server's own configuration that does not
    // fit the database is a mistake to report now, not per message.
    if (impl_->scoped()) (void)impl_->compile();
}

MasterView::~MasterView() = default;
MasterView::MasterView(MasterView&&) noexcept = default;
MasterView& MasterView::operator=(MasterView&&) noexcept = default;

bool MasterView::scoped() const noexcept { return impl_->scoped(); }

std::vector<OutMessage> MasterView::handle_message(const Message& msg) {
    auto& m = *impl_->master->impl_;
    auto* buckets = std::get_if<BucketHashesMsg>(&msg);
    if (buckets) impl_->requested = buckets->scope;
    if (!impl_->scoped()) return m.handle(msg);

    detail::ScopeSql scope;
    try {
        scope = impl_->compile();
    } catch (const Error& e) {
        // The replica asked for something this database does not have.
        // Forget it, so later flushes are not filtered by it.
        impl_->requested.reset();
        ErrorMsg refusal{ErrorCode::ProtocolError, e.what()};
        if (buckets) refusal.round = buckets->round;
        return {OutMessage{Message{std::move(refusal)}, Delivery::Reliable}};
    }
    return m.handle(msg, &scope);
}

std::vector<OutMessage> MasterView::filter(const std::vector<OutMessage>& flushed) {
    if (!impl_->scoped()) return flushed;
    return impl_->master->impl_->scoped_share(flushed, impl_->compile());
}

Seq Master::current_seq() const noexcept {
    return impl_->seq;
}

SchemaVersion Master::schema_version() const {
    if (impl_->pg) return impl_->pg->fingerprint();
    return impl_->schema_now();
}

} // namespace sqlpipe

// ── relational_algebra.cpp ─────────────────────────────────────

#include <liteparser.h>

namespace sqlpipe::detail {

// ── Schema map ─────────────────────────────────────────────────

/// How SQLite converts a value it compares with a column: the column's
/// affinity, in the three classes a comparison tells apart.
enum class Affinity : std::uint8_t {
    None,     // BLOB: the other operand is compared as it stands
    Text,     // a number is compared as its text
    Numeric,  // INTEGER, REAL and NUMERIC: text that is a number is compared as one
};

/// Column metadata for RA analysis.
struct ColumnInfo {
    std::string name;
    int         index;  // its place in a changeset; -1 for a generated column
    Affinity    affinity = Affinity::None;
    std::string collation;  // as SQLite names it: BINARY unless declared
    bool        generated = false;
    /// The table's INTEGER PRIMARY KEY, an alias of the rowid: never NULL
    /// and never repeated, so an ORDER BY that ends on it leaves no ties.
    bool        rowid_key = false;

    /// Whether text in this column is compared byte for byte.
    bool binary() const { return same_name(collation, "BINARY"); }
};

/// Per-table schema: every column, generated ones included.
struct TableSchema : std::vector<ColumnInfo> {
    /// A table SQLite stores itself: not a virtual table, whose columns
    /// and rows are whatever its module says.
    bool ordinary = false;

    const ColumnInfo* column(std::string_view name) const {
        for (const auto& ci : *this) {
            if (same_name(ci.name, name)) return &ci;
        }
        return nullptr;
    }
};

/// Database schema: table name → columns, for every table of the main
/// database. A query spells a table as its author did, so the lookup
/// takes any spelling. A table is here because it exists, never because
/// a query may be narrowed on it: a name another database also uses is
/// in `shadowed`, and the table is still here (leaving it out made a
/// derived scope take a table that is there for one with no rows; Astra
/// review, 2026-12-15).
struct SchemaMap : NameMap<TableSchema> {
    /// The database the map was read from; null for an empty map.
    sqlite3* db = nullptr;
    /// Whether text is stored as UTF-8, the encoding a changeset's text
    /// is compared in. In a UTF-16 database BINARY order is the order of
    /// UTF-16 code units, which is not that of the UTF-8 bytes.
    bool utf8 = false;
    /// Every name in the temporary database or an attached one, whatever
    /// it names there (a table, a view, an index, a trigger). A main
    /// table of such a name is still in the map: it is there and has
    /// rows. What the name means in a query is then SQLite's to say, so
    /// no query that uses it is narrowed (AccountedShape).
    NameSet shadowed;
};

/// The databases of a connection and the schema each has now: any DDL,
/// ATTACH or DETACH changes it. What is analysed or prepared under one
/// generation is stale under another.
using SchemaGeneration = std::vector<std::tuple<std::string, std::string, int>>;

SchemaGeneration schema_generation(sqlite3* db, std::vector<StmtGuard>* readers = nullptr) {
    SchemaGeneration generation;
    auto databases = prepare(db, "PRAGMA database_list");
    while (step_row(databases.get())) {
        auto text = [&](int i) {
            auto* t = sqlite3_column_text(databases.get(), i);
            return std::string(t ? reinterpret_cast<const char*>(t) : "");
        };
        generation.emplace_back(text(1), text(2), 0);
    }
    if (readers) readers->reserve(generation.size());
    for (auto& [name, file, version] : generation) {
        auto stmt = prepare(db, ("PRAGMA " + quote_ident(name) + ".schema_version").c_str());
        const bool row = step_row(stmt.get());
        if (row) version = sqlite3_column_int(stmt.get(), 0);
        if (readers) {
            if (!row || sqlite3_txn_state(db, name.c_str()) != SQLITE_TXN_READ) {
                throw Error(ErrorCode::QueryFailed,
                            "subscriptions: could not pin the read snapshot for " + name);
            }
            readers->push_back(std::move(stmt));
        }
    }
    return generation;
}

/// The affinity SQLite gives a column of this declared type
/// (https://sqlite.org/datatype3.html, "Determination Of Column
/// Affinity"), in the order SQLite applies the rules.
Affinity declared_affinity(std::string_view type, bool strict) {
    std::string upper(type);
    for (auto& c : upper) {
        if (c >= 'a' && c <= 'z') c = static_cast<char>(c - ('a' - 'A'));
    }
    auto has = [&](const char* part) { return upper.find(part) != std::string::npos; };
    // A STRICT table's ANY column keeps what it is given.
    if (strict && upper == "ANY") return Affinity::None;
    if (has("INT")) return Affinity::Numeric;
    if (has("CHAR") || has("CLOB") || has("TEXT")) return Affinity::Text;
    if (has("BLOB") || upper.empty()) return Affinity::None;
    return Affinity::Numeric;  // REAL, FLOA, DOUB, and everything else
}

/// Build a schema map from the database.
SchemaMap build_schema_map(sqlite3* db) {
    SchemaMap schema;
    schema.db = db;
    {
        auto encoding = prepare(db, "PRAGMA main.encoding");
        if (step_row(encoding.get())) {
            auto* text = sqlite3_column_text(encoding.get(), 0);
            schema.utf8 = text && same_name(reinterpret_cast<const char*>(text), "UTF-8");
        }
    }
    for (const auto& [database, file, version] : schema_generation(db)) {
        if (same_name(database, "main")) continue;
        auto names = prepare(db, ("SELECT name FROM " + quote_ident(database) +
                                  ".sqlite_master").c_str());
        while (step_row(names.get())) {
            if (auto* text = sqlite3_column_text(names.get(), 0)) {
                schema.shadowed.insert(reinterpret_cast<const char*>(text));
            }
        }
    }
    // What kind of table each is (stored, virtual, shadow) and whether it
    // is STRICT: schema, name, type, ncol, wr, strict.
    struct Kind { bool ordinary = false; bool strict = false; };
    NameMap<Kind> kinds;
    {
        constexpr int kName = 1, kType = 2, kStrict = 5;
        auto listed = catalogue(db, "table_list");
        while (step_row(listed.get())) {
            const auto* name = sqlite3_column_text(listed.get(), kName);
            const auto* type = sqlite3_column_text(listed.get(), kType);
            if (!name || !type) continue;
            kinds[reinterpret_cast<const char*>(name)] = {
                same_name(reinterpret_cast<const char*>(type), "table"),
                sqlite3_column_int(listed.get(), kStrict) != 0};
        }
    }
    auto stmt = prepare(db, "SELECT name FROM main.sqlite_master WHERE type = 'table'");
    while (detail::step_row(stmt.get())) {
        std::string table(reinterpret_cast<const char*>(
            sqlite3_column_text(stmt.get(), 0)));
        if (reserved_table(table)) continue;
        // A table SQLite lists and does not describe is not known to be
        // anything. Taking it for one with no rows to replicate dropped
        // it from every scope, so this says so instead.
        auto kind = kinds.find(table);
        if (kind == kinds.end()) {
            throw Error(ErrorCode::InvalidState,
                        "SQLite does not say what kind of table this is: " + table);
        }
        const bool strict = kind->second.strict;
        const bool ordinary = kind->second.ordinary;
        // The index is the column's place in a changeset, which carries
        // no generated column.
        TableSchema cols;
        const auto declared = table_columns(db, table);
        const auto keys = std::count_if(declared.begin(), declared.end(),
                                        [](const auto& c) { return c.pk != 0; });
        // A descending INTEGER PRIMARY KEY has an index and is not the rowid.
        const bool key_index = keys == 1 && has_key_index(db, table);
        for (const auto& column : declared) {
            ColumnInfo info;
            info.rowid_key = keys == 1 && column.pk != 0 && !key_index && ordinary &&
                             same_name(column.type, "INTEGER");
            info.name = column.name;
            info.index = column.position;
            info.generated = column.generated;
            info.affinity = declared_affinity(column.type, strict);
            const char* collation = nullptr;
            if (sqlite3_table_column_metadata(
                    db, "main", table.c_str(), column.name.c_str(),
                    nullptr, &collation, nullptr, nullptr, nullptr) != SQLITE_OK ||
                !collation) {
                // Unknown: not BINARY, so nothing is taken for byte order.
                info.collation = "";
            } else {
                info.collation = collation;
            }
            cols.push_back(std::move(info));
        }
        cols.ordinary = ordinary;
        schema[table] = std::move(cols);
    }
    return schema;
}

/// Look up a column's index in a table. Returns -1 if not found, and for
/// a generated column.
int column_index(const SchemaMap& schema, const std::string& table,
                 const std::string& column) {
    auto it = schema.find(table);
    if (it == schema.end()) return -1;
    auto* ci = it->second.column(column);
    return ci ? ci->index : -1;
}

// A query spells a table, an alias and a column as its author did. The
// relational form below keys maps by table name, counts a table's scans
// and matches a comparison to its table with ==, and what it is matched
// against (the authorizer's tables, a changeset's) is spelled as the
// database spells it. So a name is turned into the catalogue's spelling
// where the parser hands it over, in the three functions that read one
// from the syntax tree, and an alias is looked up as SQLite would
// (Astra review, 2026-12-14: `users a JOIN USERS b` was two tables, each
// scanned once, and a comparison on one side narrowed the subscription
// to rows that matched it; an update on the other side was never told).
// A name the catalogue does not have (a view, a CTE) stays as written,
// which is why the containers that count are NameMaps all the same.

/// The table as the database spells it.
std::string catalogue_table(const SchemaMap& schema, const std::string& name) {
    auto it = schema.find(name);
    return it == schema.end() ? name : it->first;
}

/// The column as the database spells it.
std::string catalogue_column(const SchemaMap& schema, const std::string& table,
                             const std::string& column) {
    auto it = schema.find(table);
    if (it == schema.end()) return column;
    for (const auto& ci : it->second) {
        if (same_name(ci.name, column)) return ci.name;
    }
    return column;
}

// ── Relational algebra nodes ───────────────────────────────────

struct RANode {
    enum Kind { Scan, Filter, Project, Join, Aggregate, SetOp };
    Kind kind;

    virtual ~RANode() = default;

    /// Collect all table names referenced by this subtree.
    virtual void collect_tables(std::set<std::string>& out) const = 0;
};

using RAPtr = std::unique_ptr<RANode>;

/// Comparison operator for predicate checks.
enum class CheckOp : std::uint8_t {
    Eq,         // column = value
    Ne,         // column != value
    Lt,         // column < value
    Le,         // column <= value
    Gt,         // column > value
    Ge,         // column >= value
    IsNull,     // column IS NULL
    IsNotNull,  // column IS NOT NULL
    InList,     // column IN (v1, v2, ...)
};

/// A resolved predicate: table.column <op> literal value(s). Only
/// Narrowing makes one, so every comparison a subscription or a scope
/// acts on has passed it.
struct ResolvedPredicate {
    std::string        table;
    std::string        column;
    int                column_index;  // position in a changeset
    CheckOp            op = CheckOp::Eq;
    Value              value;    // for Eq/Ne/Lt/Le/Gt/Ge
    std::vector<Value> values;   // for InList
    bool               negated = false;  // emit Not after the check
    /// Whether sqlpipe may decide the comparison itself, on a changeset's
    /// values (the predicate VM). When false only SQLite may, with the
    /// column in front of it (a scope's SQL on the master).
    bool               exact = false;

private:
    ResolvedPredicate() = default;
    friend struct Narrowing;
};

// ── What may be narrowed ───────────────────────────────────────
//
// Class: an optimisation that works from its own account of what SQLite
// means and says nothing where the two part. The predicate VM compared
// text byte for byte, so `name = 'bob'` on a NOCASE column missed BOB; a
// comparison was carried across a join to a column that compares
// differently, and a scope left out the row SQLite joined; the columns a
// query reads were the ones this parser found, which left out what a
// generated column is computed from (Astra review, 2026-12-14). In each,
// not narrowing was right.
//
// Rule: SQLite is the authority, and a narrowing is applied only where it
// is shown here to decide as SQLite does. Narrowing is the one maker of a
// ResolvedPredicate and of a query's column set; what it cannot show it
// does not make, and the caller takes the wide path (re-run the query,
// send the row). tests/test_sqlite_semantics.cpp holds it to SQLite on
// seeded schemas, queries and writes.
struct Narrowing {
    /// What the predicate VM can encode: a column index and a list length
    /// in a byte, a string's length in two.
    static constexpr int kMaxColumnIndex = 255;
    static constexpr std::size_t kMaxListLength = 255;
    static constexpr std::size_t kMaxTextLength = 65535;

    /// The value SQLite reads a literal as, or nullopt when that is not
    /// known for certain. A number is read by SQLite itself: `0x10`,
    /// `9223372036854775808` (a REAL) and the rounding of `0.1` are its
    /// to decide.
    static std::optional<Value> literal(const SchemaMap& schema, const LpNode* node) {
        if (!node) return std::nullopt;
        switch (node->kind) {
        case LP_EXPR_LITERAL_NULL:
            return Value{std::monostate{}};
        case LP_EXPR_LITERAL_STRING:
            if (!node->u.literal.value) return std::nullopt;
            return Value{std::string(node->u.literal.value)};
        case LP_EXPR_LITERAL_BLOB: {
            const char* hex = node->u.literal.value;
            if (!hex) return std::nullopt;
            std::size_t len = std::strlen(hex);
            if (len % 2 != 0) return std::nullopt;
            std::vector<std::uint8_t> blob;
            blob.reserve(len / 2);
            for (std::size_t i = 0; i < len; i += 2) {
                if (!std::isxdigit(static_cast<unsigned char>(hex[i])) ||
                    !std::isxdigit(static_cast<unsigned char>(hex[i + 1]))) {
                    return std::nullopt;
                }
                char buf[3] = {hex[i], hex[i + 1], 0};
                blob.push_back(static_cast<std::uint8_t>(std::strtoul(buf, nullptr, 16)));
            }
            return Value{std::move(blob)};
        }
        case LP_EXPR_LITERAL_INT:
        case LP_EXPR_LITERAL_FLOAT: {
            const char* text = node->u.literal.value;
            if (!text || !*text || !schema.db) return std::nullopt;
            // Nothing but what a numeric literal is made of goes into SQL.
            for (const char* c = text; *c; ++c) {
                if (!std::isalnum(static_cast<unsigned char>(*c)) && *c != '.' &&
                    *c != '+' && *c != '-' && *c != '_') {
                    return std::nullopt;
                }
            }
            if (!std::isdigit(static_cast<unsigned char>(text[0])) && text[0] != '.') {
                return std::nullopt;
            }
            sqlite3_stmt* raw = nullptr;
            std::string sql = std::string("SELECT ") + text;
            if (sqlite3_prepare_v2(schema.db, sql.c_str(), -1, &raw, nullptr) != SQLITE_OK) {
                if (raw) sqlite3_finalize(raw);
                return std::nullopt;
            }
            StmtGuard stmt(raw);
            std::optional<Value> value;
            try {
                if (step_row(raw)) {
                    if (sqlite3_column_type(raw, 0) == SQLITE_INTEGER) {
                        value = Value{static_cast<std::int64_t>(sqlite3_column_int64(raw, 0))};
                    } else if (sqlite3_column_type(raw, 0) == SQLITE_FLOAT) {
                        // 1e999 is infinity: no scope's JSON or wire
                        // form says it, and it is not narrowed by.
                        const double real = sqlite3_column_double(raw, 0);
                        if (std::isfinite(real)) value = Value{real};
                    }
                }
            } catch (const Error&) {
                // Not read: not known.
            }
            return value;
        }
        default:
            // TRUE and FALSE among them: a column of that name takes the
            // word, and then it is no literal.
            return std::nullopt;
        }
    }

    /// `table.column <op> value` (or `IN values`) as a predicate, or
    /// nullopt when the column is not one a changeset carries.
    static std::optional<ResolvedPredicate> comparison(
            const SchemaMap& schema, const std::string& table,
            const std::string& column, CheckOp op, Value value,
            std::vector<Value> values = {}, bool negated = false) {
        const ColumnInfo* info = column_info(schema, table, column);
        if (!info || info->generated || info->index < 0) return std::nullopt;
        ResolvedPredicate p;
        p.table = schema.find(table)->first;
        p.column = info->name;
        p.column_index = info->index;
        p.op = op;
        p.value = std::move(value);
        p.values = std::move(values);
        p.negated = negated;
        p.exact = schema.utf8 && info->index <= kMaxColumnIndex &&
                  p.values.size() <= kMaxListLength;
        if (op != CheckOp::IsNull && op != CheckOp::IsNotNull) {
            if (op == CheckOp::InList) {
                for (const auto& v : p.values) p.exact = p.exact && compares_exactly(*info, v);
            } else {
                p.exact = p.exact && compares_exactly(*info, p.value);
            }
        }
        return p;
    }

    /// The comparison `from` makes, on the column an equijoin sets equal
    /// to its own, or nullopt when equal there does not mean the same
    /// answer here. With one affinity and one collation on both sides the
    /// join compares as each side's own comparison does: two values it
    /// finds equal get the same answer from the literal. With two, it
    /// need not (`a.name = b.label` under NOCASE joins BOB to bob, and
    /// `b.label = 'bob'` under BINARY then refuses BOB).
    static std::optional<ResolvedPredicate> carried(
            const SchemaMap& schema, const ResolvedPredicate& from,
            const std::string& to_table, const std::string& to_column) {
        const ColumnInfo* a = column_info(schema, from.table, from.column);
        const ColumnInfo* b = column_info(schema, to_table, to_column);
        if (!a || !b || a->generated || b->generated) return std::nullopt;
        if (a->affinity != b->affinity || a->collation.empty() ||
            !same_name(a->collation, b->collation)) {
            return std::nullopt;
        }
        return comparison(schema, to_table, to_column, from.op, from.value,
                          from.values, from.negated);
    }

    /// Whether a scope may say `child.column` follows a parent's key
    /// because a query joins them: the column must be one a changeset
    /// carries, or a write that moves a row could not be seen (and the
    /// scope compiler refuses it).
    static bool follows(const SchemaMap& schema, const std::string& child,
                        const std::string& column) {
        const ColumnInfo* info = column_info(schema, child, column);
        return info && !info->generated && info->index >= 0;
    }

    /// The columns of `table` (as places in a changeset) that SQLite read
    /// to run the query, from what its authorizer was told, or nullopt
    /// when an UPDATE to any column may change the result: the query
    /// reads a generated column (which reads others the query never
    /// names), or a column the catalogue does not have under that name.
    static std::optional<std::set<int>> columns_read(
            const SchemaMap& schema, const std::string& table,
            const NameSet& read_by_sqlite) {
        auto it = schema.find(table);
        if (it == schema.end()) return std::nullopt;
        std::set<int> columns;
        for (const auto& name : read_by_sqlite) {
            // No column in particular: count(*) reads the table's rows.
            // In a table with a column of that name it may be the column.
            if (name.empty()) {
                if (it->second.column("")) return std::nullopt;
                continue;
            }
            auto* info = it->second.column(name);
            if (!info || info->index < 0) return std::nullopt;
            columns.insert(info->index);
        }
        return columns;
    }

private:
    static const ColumnInfo* column_info(const SchemaMap& schema, const std::string& table,
                                         const std::string& column) {
        auto it = schema.find(table);
        return it == schema.end() ? nullptr : it->second.column(column);
    }

    /// Whether compare_values on a value of this column and `literal`
    /// answers as SQLite's comparison of the column with that literal.
    /// SQLite first applies the column's affinity to the literal: text
    /// that looks like a number becomes one beside a numeric column, and
    /// a number becomes text beside a text column. Neither conversion is
    /// made here, so those pairs are left to SQLite. Text is then
    /// compared by the column's collation, of which only BINARY is byte
    /// order. A blob and NULL are compared as they stand.
    static bool compares_exactly(const ColumnInfo& column, const Value& literal) {
        if (std::holds_alternative<std::monostate>(literal) ||
            std::holds_alternative<std::vector<std::uint8_t>>(literal)) {
            return true;
        }
        if (auto* text = std::get_if<std::string>(&literal)) {
            return column.affinity != Affinity::Numeric && column.binary() &&
                   text->size() <= kMaxTextLength &&
                   text->find('\0') == std::string::npos;
        }
        return column.affinity != Affinity::Text;
    }
};

/// A resolved column reference: (table, column_index).
struct ColumnRef {
    std::string table;
    int         column_index;
    bool operator<(const ColumnRef& o) const {
        if (table != o.table) return table < o.table;
        return column_index < o.column_index;
    }
    bool operator==(const ColumnRef& o) const {
        return table == o.table && column_index == o.column_index;
    }
};

/// Set of column references read by an RA subtree.
using ColumnRefSet = std::set<ColumnRef>;

struct RAScan : RANode {
    std::string table;
    RAScan(std::string t) : table(std::move(t)) { kind = Scan; }
    void collect_tables(std::set<std::string>& out) const override {
        out.insert(table);
    }
};

struct RAFilter : RANode {
    RAPtr child;
    /// Equality predicates extractable from this filter.
    std::vector<ResolvedPredicate> predicates;
    /// True if the filter contains terms we couldn't analyze.
    /// When true, we can still use extracted predicates but must
    /// conservatively assume non-analyzed terms could match anything.
    bool has_opaque_terms = false;
    /// All column references in the filter expression (including
    /// columns in predicates and opaque terms).
    ColumnRefSet columns_read;

    RAFilter(RAPtr c) : child(std::move(c)) { kind = Filter; }
    void collect_tables(std::set<std::string>& out) const override {
        child->collect_tables(out);
    }
};

struct RAProject : RANode {
    RAPtr child;
    /// Column references in the SELECT list.
    ColumnRefSet columns_read;

    RAProject(RAPtr c) : child(std::move(c)) { kind = Project; }
    void collect_tables(std::set<std::string>& out) const override {
        child->collect_tables(out);
    }
};

/// A column equivalence from an equijoin ON clause:
/// left_table.left_column = right_table.right_column.
struct JoinEquality {
    std::string left_table;
    std::string left_column;
    int         left_index;    // column position (-1 if unknown)
    std::string right_table;
    std::string right_column;
    int         right_index;   // column position (-1 if unknown)
};

struct RAJoin : RANode {
    RAPtr left, right;
    /// Equijoin conditions extracted from the ON clause.
    std::vector<JoinEquality> equalities;
    /// All column references in ON expressions.
    ColumnRefSet columns_read;

    RAJoin(RAPtr l, RAPtr r) : left(std::move(l)), right(std::move(r)) {
        kind = Join;
    }
    void collect_tables(std::set<std::string>& out) const override {
        left->collect_tables(out);
        right->collect_tables(out);
    }
};

struct RAAggregate : RANode {
    RAPtr child;
    /// Column references in GROUP BY / aggregate expressions.
    ColumnRefSet columns_read;

    RAAggregate(RAPtr c) : child(std::move(c)) { kind = Aggregate; }
    void collect_tables(std::set<std::string>& out) const override {
        child->collect_tables(out);
    }
};

struct RASetOp : RANode {
    RAPtr left, right;
    RASetOp(RAPtr l, RAPtr r) : left(std::move(l)), right(std::move(r)) {
        kind = SetOp;
    }
    void collect_tables(std::set<std::string>& out) const override {
        left->collect_tables(out);
        right->collect_tables(out);
    }
};

// ── Alias resolution scope ─────────────────────────────────────

/// Maps alias → real table name within a FROM clause scope. An alias is a
/// name like any other: `a` and `A` are one.
using AliasMap = NameMap<std::string>;

/// Resolve a possibly-aliased table reference to the real table name.
std::string resolve_table(const AliasMap& aliases, const std::string& name) {
    auto it = aliases.find(name);
    return (it != aliases.end()) ? it->second : name;
}

/// Resolve an unqualified column name to a table. Returns empty string
/// if ambiguous or not found.
std::string resolve_unqualified_column(
        const SchemaMap& schema, const AliasMap& aliases,
        const std::string& column) {
    std::string found;
    // Check all tables in scope (values of alias map + any direct table refs).
    std::set<std::string> tables_in_scope;
    for (const auto& [alias, table] : aliases) {
        tables_in_scope.insert(table);
    }
    for (const auto& table : tables_in_scope) {
        auto it = schema.find(table);
        if (it == schema.end()) continue;
        for (const auto& ci : it->second) {
            if (same_name(ci.name, column)) {
                if (!found.empty() && found != table) return {};  // ambiguous
                found = table;
            }
        }
    }
    return found;
}

// ── AST → RA transform ────────────────────────────────────────

/// Check if a liteparser node is a literal value.
bool is_literal(const LpNode* node) {
    return node && (
        node->kind == LP_EXPR_LITERAL_INT ||
        node->kind == LP_EXPR_LITERAL_FLOAT ||
        node->kind == LP_EXPR_LITERAL_STRING ||
        node->kind == LP_EXPR_LITERAL_NULL ||
        node->kind == LP_EXPR_LITERAL_BLOB ||
        node->kind == LP_EXPR_LITERAL_BOOL);
}

/// Check if a liteparser node is a column reference.
bool is_column_ref(const LpNode* node) {
    return node && node->kind == LP_EXPR_COLUMN_REF;
}

/// Extract equality predicates from a WHERE expression.
/// Walks AND-connected terms looking for `column = literal` patterns.
/// Walk an AST expression and collect all column references.
void collect_expr_columns(const LpNode* expr, const SchemaMap& schema,
                          const AliasMap& aliases, ColumnRefSet& out) {
    if (!expr) return;
    switch (expr->kind) {
        case LP_EXPR_COLUMN_REF: {
            std::string table, col;
            col = expr->u.column_ref.column;
            if (expr->u.column_ref.table) {
                table = resolve_table(aliases,
                    std::string(expr->u.column_ref.table));
            } else {
                table = resolve_unqualified_column(schema, aliases, col);
            }
            if (!table.empty()) {
                int idx = column_index(schema, table, col);
                if (idx >= 0) out.insert({table, idx});
            }
            break;
        }
        case LP_EXPR_STAR: {
            // SELECT * or table.* — all columns of the referenced table(s).
            if (expr->u.star.table) {
                std::string table = resolve_table(aliases,
                    std::string(expr->u.star.table));
                auto it = schema.find(table);
                if (it != schema.end()) {
                    for (const auto& ci : it->second) {
                        out.insert({table, ci.index});
                    }
                }
            } else {
                // Bare * — all columns of all tables in scope.
                for (const auto& [alias, table] : aliases) {
                    auto it = schema.find(table);
                    if (it != schema.end()) {
                        for (const auto& ci : it->second) {
                            out.insert({table, ci.index});
                        }
                    }
                }
            }
            break;
        }
        case LP_EXPR_BINARY_OP:
            collect_expr_columns(expr->u.binary.left, schema, aliases, out);
            collect_expr_columns(expr->u.binary.right, schema, aliases, out);
            break;
        case LP_EXPR_UNARY_OP:
            collect_expr_columns(expr->u.unary.operand, schema, aliases, out);
            break;
        case LP_EXPR_FUNCTION:
            for (int i = 0; i < expr->u.function.args.count; ++i) {
                collect_expr_columns(
                    expr->u.function.args.items[i], schema, aliases, out);
            }
            break;
        case LP_EXPR_CAST:
            collect_expr_columns(expr->u.cast.expr, schema, aliases, out);
            break;
        case LP_EXPR_BETWEEN:
            collect_expr_columns(expr->u.between.expr, schema, aliases, out);
            collect_expr_columns(expr->u.between.low, schema, aliases, out);
            collect_expr_columns(expr->u.between.high, schema, aliases, out);
            break;
        case LP_EXPR_IN:
            collect_expr_columns(expr->u.in.expr, schema, aliases, out);
            for (int i = 0; i < expr->u.in.values.count; ++i) {
                collect_expr_columns(
                    expr->u.in.values.items[i], schema, aliases, out);
            }
            break;
        case LP_EXPR_CASE:
            collect_expr_columns(expr->u.case_.operand, schema, aliases, out);
            for (int i = 0; i < expr->u.case_.when_exprs.count; ++i) {
                collect_expr_columns(
                    expr->u.case_.when_exprs.items[i], schema, aliases, out);
            }
            collect_expr_columns(expr->u.case_.else_expr, schema, aliases, out);
            break;
        case LP_EXPR_COLLATE:
            collect_expr_columns(expr->u.collate.expr, schema, aliases, out);
            break;
        case LP_EXPR_SUBQUERY:
            // Subquery — conservatively don't descend. The subquery's
            // dependencies are handled when/if we analyze it separately.
            break;
        case LP_EXPR_EXISTS:
            break;
        default:
            break;
    }
}

/// Resolve a column reference to (table, column, column_index).
/// Returns false if resolution fails.
bool resolve_column(const LpNode* col_node, const SchemaMap& schema,
                    const AliasMap& aliases, std::string& table_out,
                    std::string& col_out, int& idx_out) {
    if (!is_column_ref(col_node)) return false;
    col_out = col_node->u.column_ref.column;
    if (col_node->u.column_ref.table) {
        table_out = resolve_table(aliases,
            std::string(col_node->u.column_ref.table));
    } else {
        table_out = resolve_unqualified_column(schema, aliases, col_out);
    }
    if (table_out.empty()) return false;
    col_out = catalogue_column(schema, table_out, col_out);
    idx_out = column_index(schema, table_out, col_out);
    return true;
}

/// Map liteparser binary op to CheckOp. Returns nullopt for non-comparison ops.
std::optional<CheckOp> binop_to_checkop(LpBinOp op) {
    switch (op) {
        case LP_OP_EQ:  return CheckOp::Eq;
        case LP_OP_NE:  return CheckOp::Ne;
        case LP_OP_LT:  return CheckOp::Lt;
        case LP_OP_LE:  return CheckOp::Le;
        case LP_OP_GT:  return CheckOp::Gt;
        case LP_OP_GE:  return CheckOp::Ge;
        case LP_OP_IS:  return CheckOp::Eq;  // IS is like = for non-NULL
        case LP_OP_ISNOT: return CheckOp::Ne;
        default:        return std::nullopt;
    }
}

/// Flip a comparison op (for normalizing literal on left).
CheckOp flip_checkop(CheckOp op) {
    switch (op) {
        case CheckOp::Lt: return CheckOp::Gt;
        case CheckOp::Le: return CheckOp::Ge;
        case CheckOp::Gt: return CheckOp::Lt;
        case CheckOp::Ge: return CheckOp::Le;
        default: return op;  // Eq, Ne are symmetric
    }
}

void extract_predicates(
        const LpNode* expr,
        const SchemaMap& schema,
        const AliasMap& aliases,
        std::vector<ResolvedPredicate>& out,
        bool& has_opaque) {
    if (!expr) return;

    // AND → recurse into branches.
    if (expr->kind == LP_EXPR_BINARY_OP && expr->u.binary.op == LP_OP_AND) {
        extract_predicates(
            expr->u.binary.left, schema, aliases, out, has_opaque);
        extract_predicates(
            expr->u.binary.right, schema, aliases, out, has_opaque);
        return;
    }

    // A comparison of a column with literals, when Narrowing makes one of
    // it. Anything it does not make is a term this analysis does not
    // understand.
    auto column_of = [&](const LpNode* node, std::string& table, std::string& col) {
        int idx;
        return resolve_column(node, schema, aliases, table, col, idx);
    };
    auto add = [&](std::optional<ResolvedPredicate> p) {
        if (p) out.push_back(std::move(*p));
        return p.has_value();
    };
    // A literal that is not NULL: `x = NULL` is never true, and IS NULL
    // has its own form.
    auto value_of = [&](const LpNode* node) -> std::optional<Value> {
        if (!is_literal(node) || node->kind == LP_EXPR_LITERAL_NULL) return std::nullopt;
        return Narrowing::literal(schema, node);
    };

    // OR → try to merge equalities on the same column into InList.
    // e.g., x = 1 OR x = 2 OR x = 3 → InList(x, {1, 2, 3}).
    // Nested ORs are flattened: OR(OR(a=1, a=2), a=3) → {1, 2, 3}.
    if (expr->kind == LP_EXPR_BINARY_OP && expr->u.binary.op == LP_OP_OR) {
        // Collect all equality leaves from the OR tree.
        struct EqLeaf { std::string table; std::string col; Value val; };
        std::vector<EqLeaf> leaves;
        bool all_eq = true;

        std::function<void(const LpNode*)> collect_or = [&](const LpNode* n) {
            if (!n) { all_eq = false; return; }
            if (n->kind == LP_EXPR_BINARY_OP && n->u.binary.op == LP_OP_OR) {
                collect_or(n->u.binary.left);
                collect_or(n->u.binary.right);
                return;
            }
            // Must be column = literal.
            if (n->kind == LP_EXPR_BINARY_OP &&
                (n->u.binary.op == LP_OP_EQ || n->u.binary.op == LP_OP_IS)) {
                const LpNode* lhs = n->u.binary.left;
                const LpNode* rhs = n->u.binary.right;
                if (is_literal(lhs) && is_column_ref(rhs)) std::swap(lhs, rhs);
                std::string table, col;
                if (auto val = value_of(rhs); val && column_of(lhs, table, col)) {
                    leaves.push_back({table, col, std::move(*val)});
                    return;
                }
            }
            all_eq = false;
        };
        collect_or(expr);

        if (all_eq && !leaves.empty()) {
            // Check all leaves reference the same (table, column).
            bool same_col = true;
            for (size_t i = 1; i < leaves.size(); ++i) {
                if (!same_name(leaves[i].table, leaves[0].table) ||
                    !same_name(leaves[i].col, leaves[0].col)) {
                    same_col = false;
                    break;
                }
            }
            if (same_col) {
                std::vector<Value> vals;
                vals.reserve(leaves.size());
                for (auto& l : leaves) vals.push_back(std::move(l.val));
                if (add(Narrowing::comparison(schema, leaves[0].table, leaves[0].col,
                                              CheckOp::InList, {}, std::move(vals)))) {
                    return;
                }
            }
        }
        // OR branches we can't merge → opaque.
        has_opaque = true;
        return;
    }

    // Comparison operators: =, !=, <, <=, >, >=, IS, IS NOT.
    if (expr->kind == LP_EXPR_BINARY_OP) {
        auto check_op = binop_to_checkop(expr->u.binary.op);
        if (check_op) {
            const LpNode* lhs = expr->u.binary.left;
            const LpNode* rhs = expr->u.binary.right;

            // IS NULL / IS NOT NULL: must check before general comparison
            // because is_literal() matches LP_EXPR_LITERAL_NULL, and
            // we need IsNull/IsNotNull opcodes (not Eq/Ne which return
            // NULL under three-valued logic).
            if (expr->u.binary.op == LP_OP_IS ||
                expr->u.binary.op == LP_OP_ISNOT) {
                auto op = (expr->u.binary.op == LP_OP_IS)
                    ? CheckOp::IsNull : CheckOp::IsNotNull;
                for (bool swap : {false, true}) {
                    const LpNode* col_node = swap ? rhs : lhs;
                    const LpNode* null_node = swap ? lhs : rhs;
                    std::string table, col;
                    if (null_node && null_node->kind == LP_EXPR_LITERAL_NULL &&
                        column_of(col_node, table, col) &&
                        add(Narrowing::comparison(schema, table, col, op, {}))) {
                        return;
                    }
                }
            }

            // General comparison: column <op> literal.
            // Normalize: column on left, literal on right.
            bool flipped = false;
            if (is_literal(lhs) && is_column_ref(rhs)) {
                std::swap(lhs, rhs);
                flipped = true;
            }

            // `x IS NOT 5` is true of a NULL x, which `x <> 5` is not:
            // it has no form here.
            std::string table, col;
            if (auto val = value_of(rhs);
                val && expr->u.binary.op != LP_OP_ISNOT && column_of(lhs, table, col)) {
                auto op = flipped ? flip_checkop(*check_op) : *check_op;
                if (add(Narrowing::comparison(schema, table, col, op, std::move(*val)))) {
                    return;
                }
            }
        }
    }

    // IN / NOT IN list: column [NOT] IN (val1, val2, ...).
    if (expr->kind == LP_EXPR_IN) {
        const LpNode* col_expr = expr->u.in.expr;
        // Only handle literal value lists (not subqueries).
        std::string table, col;
        if (!expr->u.in.select && expr->u.in.values.count > 0 &&
            column_of(col_expr, table, col)) {
            std::vector<Value> vals;
            bool all_literal = true;
            for (int i = 0; i < expr->u.in.values.count && all_literal; ++i) {
                const LpNode* item = expr->u.in.values.items[i];
                auto val = is_literal(item) ? Narrowing::literal(schema, item)
                                            : std::nullopt;
                if (val) vals.push_back(std::move(*val));
                else all_literal = false;
            }
            if (all_literal &&
                add(Narrowing::comparison(schema, table, col, CheckOp::InList, {},
                                          std::move(vals), expr->u.in.is_not != 0))) {
                return;
            }
        }
    }

    // BETWEEN: column BETWEEN low AND high → column >= low AND column <= high.
    // NOT BETWEEN: treated as opaque (requires OR composition in the program).
    if (expr->kind == LP_EXPR_BETWEEN && !expr->u.between.is_not) {
        std::string table, col;
        auto low = value_of(expr->u.between.low);
        auto high = value_of(expr->u.between.high);
        if (low && high && column_of(expr->u.between.expr, table, col)) {
            auto ge = Narrowing::comparison(schema, table, col, CheckOp::Ge, std::move(*low));
            auto le = Narrowing::comparison(schema, table, col, CheckOp::Le, std::move(*high));
            if (ge && le) {
                out.push_back(std::move(*ge));
                out.push_back(std::move(*le));
                return;
            }
        }
    }

    // Any term we couldn't extract is opaque.
    has_opaque = true;
}

/// Extract column=column equalities from a JOIN ON expression.
void extract_join_equalities(
        const LpNode* expr,
        const SchemaMap& schema,
        const AliasMap& aliases,
        std::vector<JoinEquality>& out) {
    if (!expr) return;

    if (expr->kind == LP_EXPR_BINARY_OP && expr->u.binary.op == LP_OP_AND) {
        extract_join_equalities(
            expr->u.binary.left, schema, aliases, out);
        extract_join_equalities(
            expr->u.binary.right, schema, aliases, out);
        return;
    }

    if (expr->kind == LP_EXPR_BINARY_OP && expr->u.binary.op == LP_OP_EQ) {
        const LpNode* lhs = expr->u.binary.left;
        const LpNode* rhs = expr->u.binary.right;

        // Both sides must be column references for an equijoin.
        if (is_column_ref(lhs) && is_column_ref(rhs)) {
            std::string lt, lc, rt, rc;
            lc = lhs->u.column_ref.column;
            rc = rhs->u.column_ref.column;

            if (lhs->u.column_ref.table) {
                lt = resolve_table(aliases,
                    std::string(lhs->u.column_ref.table));
            } else {
                lt = resolve_unqualified_column(schema, aliases, lc);
            }
            if (rhs->u.column_ref.table) {
                rt = resolve_table(aliases,
                    std::string(rhs->u.column_ref.table));
            } else {
                rt = resolve_unqualified_column(schema, aliases, rc);
            }

            if (!lt.empty() && !rt.empty()) {
                lc = catalogue_column(schema, lt, lc);
                rc = catalogue_column(schema, rt, rc);
                int li = column_index(schema, lt, lc);
                int ri = column_index(schema, rt, rc);
                out.push_back({lt, lc, li, rt, rc, ri});
            }
        }
    }
}

/// Build equijoins from USING clause columns.
void extract_using_equalities(
        const LpNodeList& using_cols,
        const LpNode* left_from,
        const LpNode* right_from,
        const SchemaMap& schema,
        const AliasMap& aliases,
        std::vector<JoinEquality>& out) {
    // Resolve table names from the immediate FROM items.
    auto resolve_from = [&](const LpNode* from) -> std::string {
        if (from && from->kind == LP_FROM_TABLE) {
            if (from->u.from_table.alias) {
                return resolve_table(aliases,
                    std::string(from->u.from_table.alias));
            }
            return catalogue_table(schema, from->u.from_table.name);
        }
        return {};
    };

    // For USING, we need the table names from both sides.
    // For nested joins, the "table" is the result of the join —
    // we'd need to search deeper. For now, handle the simple case.
    std::string lt = resolve_from(left_from);
    std::string rt = resolve_from(right_from);
    if (lt.empty() || rt.empty()) return;

    for (int i = 0; i < using_cols.count; ++i) {
        const LpNode* col_node = using_cols.items[i];
        if (!col_node) continue;
        // USING columns are column references or identifiers.
        std::string col;
        if (col_node->kind == LP_EXPR_COLUMN_REF) {
            col = col_node->u.column_ref.column;
        } else if (col_node->kind == LP_EXPR_LITERAL_STRING) {
            col = col_node->u.literal.value;
        }
        if (col.empty()) continue;

        int li = column_index(schema, lt, col);
        int ri = column_index(schema, rt, col);
        if (li >= 0 && ri >= 0) {
            out.push_back({lt, catalogue_column(schema, lt, col), li,
                           rt, catalogue_column(schema, rt, col), ri});
        }
    }
}

/// Build equijoins from NATURAL join by finding matching column names.
void extract_natural_equalities(
        const LpNode* left_from,
        const LpNode* right_from,
        const SchemaMap& schema,
        const AliasMap& aliases,
        std::vector<JoinEquality>& out) {
    auto resolve_from = [&](const LpNode* from) -> std::string {
        if (from && from->kind == LP_FROM_TABLE) {
            if (from->u.from_table.alias) {
                return resolve_table(aliases,
                    std::string(from->u.from_table.alias));
            }
            return catalogue_table(schema, from->u.from_table.name);
        }
        return {};
    };

    std::string lt = resolve_from(left_from);
    std::string rt = resolve_from(right_from);
    if (lt.empty() || rt.empty()) return;

    auto lit = schema.find(lt);
    auto rit = schema.find(rt);
    if (lit == schema.end() || rit == schema.end()) return;

    // Find columns present in both tables.
    for (const auto& lci : lit->second) {
        for (const auto& rci : rit->second) {
            if (same_name(lci.name, rci.name)) {
                out.push_back({lt, lci.name, lci.index,
                               rt, rci.name, rci.index});
            }
        }
    }
}

/// Build the RA tree for a FROM clause (table refs and joins).
RAPtr build_from(const LpNode* from, const SchemaMap& schema,
                 AliasMap& aliases) {
    if (!from) return nullptr;

    if (from->kind == LP_FROM_TABLE) {
        // A table of another database (temp, an attached one) is not the
        // main table of that name: under its qualified name the catalogue
        // has nothing for it, so nothing is narrowed by it.
        const char* db_name = from->u.from_table.schema;
        std::string table = db_name && !same_name(db_name, "main")
            ? std::string(db_name) + "." + from->u.from_table.name
            : catalogue_table(schema, from->u.from_table.name);
        std::string alias = from->u.from_table.alias
            ? from->u.from_table.alias : table;
        aliases[alias] = table;
        return std::make_unique<RAScan>(table);
    }

    if (from->kind == LP_FROM_SUBQUERY) {
        // Subqueries in FROM: conservatively collect tables from the
        // inner select. We don't push predicates into subqueries.
        // For now, treat as opaque — the outer query depends on
        // all tables the subquery references.
        // TODO: recurse into subquery for deeper analysis.
        return nullptr;
    }

    if (from->kind == LP_JOIN_CLAUSE) {
        auto left = build_from(from->u.join.left, schema, aliases);
        auto right = build_from(from->u.join.right, schema, aliases);
        if (left && right) {
            auto join = std::make_unique<RAJoin>(
                std::move(left), std::move(right));

            // Extract equijoin conditions and column refs from ON clause.
            if (from->u.join.on_expr) {
                extract_join_equalities(
                    from->u.join.on_expr, schema, aliases,
                    join->equalities);
                collect_expr_columns(
                    from->u.join.on_expr, schema, aliases,
                    join->columns_read);
            }

            // USING clause → explicit equijoins.
            if (from->u.join.using_columns.count > 0) {
                extract_using_equalities(
                    from->u.join.using_columns,
                    from->u.join.left, from->u.join.right,
                    schema, aliases, join->equalities);
            }

            // NATURAL join → equijoins on all matching column names.
            if (from->u.join.join_type & LP_JOIN_NATURAL) {
                extract_natural_equalities(
                    from->u.join.left, from->u.join.right,
                    schema, aliases, join->equalities);
            }

            return join;
        }
        return left ? std::move(left) : std::move(right);
    }

    return nullptr;
}

/// Extract implicit equijoin conditions from a WHERE expression.
/// Finds column=column predicates where the two columns belong to
/// different tables (comma-join style). These are added to the
/// nearest enclosing Join node.
void extract_implicit_equijoins(
        const LpNode* expr,
        const SchemaMap& schema,
        const AliasMap& aliases,
        std::vector<JoinEquality>& equijoins) {
    if (!expr) return;

    if (expr->kind == LP_EXPR_BINARY_OP && expr->u.binary.op == LP_OP_AND) {
        extract_implicit_equijoins(
            expr->u.binary.left, schema, aliases, equijoins);
        extract_implicit_equijoins(
            expr->u.binary.right, schema, aliases, equijoins);
        return;
    }

    if (expr->kind == LP_EXPR_BINARY_OP && expr->u.binary.op == LP_OP_EQ) {
        const LpNode* lhs = expr->u.binary.left;
        const LpNode* rhs = expr->u.binary.right;
        if (is_column_ref(lhs) && is_column_ref(rhs)) {
            std::string lt, lc, rt, rc;
            lc = lhs->u.column_ref.column;
            rc = rhs->u.column_ref.column;

            if (lhs->u.column_ref.table) {
                lt = resolve_table(aliases,
                    std::string(lhs->u.column_ref.table));
            } else {
                lt = resolve_unqualified_column(schema, aliases, lc);
            }
            if (rhs->u.column_ref.table) {
                rt = resolve_table(aliases,
                    std::string(rhs->u.column_ref.table));
            } else {
                rt = resolve_unqualified_column(schema, aliases, rc);
            }

            // Only capture cross-table equalities (implicit joins).
            if (!lt.empty() && !rt.empty() && !same_name(lt, rt)) {
                lc = catalogue_column(schema, lt, lc);
                rc = catalogue_column(schema, rt, rc);
                int li = column_index(schema, lt, lc);
                int ri = column_index(schema, rt, rc);
                equijoins.push_back({lt, lc, li, rt, rc, ri});
            }
        }
    }
}

// ── RA optimization passes ─────────────────────────────────────

/// Collect the set of tables reachable from an RA subtree.
std::set<std::string> tables_of(const RANode* node) {
    std::set<std::string> t;
    if (node) node->collect_tables(t);
    return t;
}

/// Check if a predicate's table is reachable from an RA subtree.
bool predicate_applies_to(const ResolvedPredicate& pred, const RANode* node) {
    auto t = tables_of(node);
    return t.count(pred.table) > 0;
}

/// Push Filter predicates down through the RA tree toward Scan nodes.
/// Returns the optimized tree. Modifies the tree in place where possible.
RAPtr push_filters_down(RAPtr node) {
    if (!node) return nullptr;

    switch (node->kind) {
        case RANode::Filter: {
            auto* f = static_cast<RAFilter*>(node.get());
            // First, recursively optimize the child.
            f->child = push_filters_down(std::move(f->child));

            // If child is a Join, try to push predicates into the
            // join's left or right subtree.
            if (f->child && f->child->kind == RANode::Join) {
                auto* j = static_cast<RAJoin*>(f->child.get());
                std::vector<ResolvedPredicate> remaining;

                for (auto& pred : f->predicates) {
                    bool pushed = false;
                    // Can push to left if predicate's table is in left subtree.
                    if (predicate_applies_to(pred, j->left.get()) &&
                        !predicate_applies_to(pred, j->right.get())) {
                        // Wrap left in a Filter with this predicate.
                        auto lf = std::make_unique<RAFilter>(std::move(j->left));
                        lf->predicates.push_back(std::move(pred));
                        j->left = push_filters_down(std::move(lf));
                        pushed = true;
                    }
                    // Can push to right if predicate's table is in right subtree.
                    else if (predicate_applies_to(pred, j->right.get()) &&
                             !predicate_applies_to(pred, j->left.get())) {
                        auto rf = std::make_unique<RAFilter>(std::move(j->right));
                        rf->predicates.push_back(std::move(pred));
                        j->right = push_filters_down(std::move(rf));
                        pushed = true;
                    }

                    if (!pushed) {
                        remaining.push_back(std::move(pred));
                    }
                }

                f->predicates = std::move(remaining);

                // If all predicates were pushed down, elide the empty Filter.
                if (f->predicates.empty() && !f->has_opaque_terms) {
                    return std::move(f->child);
                }
            }

            // If child is a Project, push through it (project doesn't filter).
            if (f->child && f->child->kind == RANode::Project) {
                auto* p = static_cast<RAProject*>(f->child.get());
                // Move filter below project: Filter(Project(x)) → Project(Filter(x))
                auto inner = std::move(p->child);
                auto new_filter = std::make_unique<RAFilter>(std::move(inner));
                new_filter->predicates = std::move(f->predicates);
                new_filter->has_opaque_terms = f->has_opaque_terms;
                p->child = push_filters_down(std::move(new_filter));
                return std::move(f->child);
            }

            return std::move(node);
        }

        case RANode::Join: {
            auto* j = static_cast<RAJoin*>(node.get());
            j->left = push_filters_down(std::move(j->left));
            j->right = push_filters_down(std::move(j->right));
            return std::move(node);
        }

        case RANode::Project: {
            auto* p = static_cast<RAProject*>(node.get());
            p->child = push_filters_down(std::move(p->child));
            return std::move(node);
        }

        case RANode::Aggregate: {
            auto* a = static_cast<RAAggregate*>(node.get());
            a->child = push_filters_down(std::move(a->child));
            return std::move(node);
        }

        case RANode::SetOp: {
            auto* s = static_cast<RASetOp*>(node.get());
            s->left = push_filters_down(std::move(s->left));
            s->right = push_filters_down(std::move(s->right));
            return std::move(node);
        }

        default:
            return std::move(node);
    }
}

/// Create per-predicate Filter nodes from a Filter with multiple predicates.
/// Filter({a.x=1, b.y=2}, child) → Filter(a.x=1, Filter(b.y=2, child))
RAPtr split_filters(RAPtr node) {
    if (!node) return nullptr;

    switch (node->kind) {
        case RANode::Filter: {
            auto* f = static_cast<RAFilter*>(node.get());
            f->child = split_filters(std::move(f->child));

            if (f->predicates.size() <= 1) return std::move(node);

            // Build a chain: innermost first.
            RAPtr result = std::move(f->child);
            for (auto& pred : f->predicates) {
                auto new_f = std::make_unique<RAFilter>(std::move(result));
                new_f->predicates.push_back(std::move(pred));
                result = std::move(new_f);
            }
            // If the original had opaque terms, add an opaque filter at top.
            if (f->has_opaque_terms) {
                auto opaque = std::make_unique<RAFilter>(std::move(result));
                opaque->has_opaque_terms = true;
                result = std::move(opaque);
            }
            return result;
        }

        case RANode::Join: {
            auto* j = static_cast<RAJoin*>(node.get());
            j->left = split_filters(std::move(j->left));
            j->right = split_filters(std::move(j->right));
            return std::move(node);
        }

        case RANode::Project: {
            auto* p = static_cast<RAProject*>(node.get());
            p->child = split_filters(std::move(p->child));
            return std::move(node);
        }

        case RANode::Aggregate: {
            auto* a = static_cast<RAAggregate*>(node.get());
            a->child = split_filters(std::move(a->child));
            return std::move(node);
        }

        case RANode::SetOp: {
            auto* s = static_cast<RASetOp*>(node.get());
            s->left = split_filters(std::move(s->left));
            s->right = split_filters(std::move(s->right));
            return std::move(node);
        }

        default:
            return std::move(node);
    }
}

/// Add propagated predicates as new Filter nodes above relevant Scans.
/// For each (table, predicate) derived from equijoin propagation,
/// wraps the matching Scan in a Filter if one doesn't already exist.
RAPtr inject_propagated_predicates(
        RAPtr node,
        const std::vector<ResolvedPredicate>& propagated) {
    if (!node || propagated.empty()) return std::move(node);

    switch (node->kind) {
        case RANode::Scan: {
            auto* s = static_cast<RAScan*>(node.get());
            // Collect predicates for this table.
            std::vector<ResolvedPredicate> mine;
            for (const auto& p : propagated) {
                if (p.table == s->table) mine.push_back(p);
            }
            if (mine.empty()) return std::move(node);
            auto f = std::make_unique<RAFilter>(std::move(node));
            f->predicates = std::move(mine);
            return f;
        }

        case RANode::Filter: {
            auto* f = static_cast<RAFilter*>(node.get());
            f->child = inject_propagated_predicates(
                std::move(f->child), propagated);
            return std::move(node);
        }

        case RANode::Join: {
            auto* j = static_cast<RAJoin*>(node.get());
            j->left = inject_propagated_predicates(
                std::move(j->left), propagated);
            j->right = inject_propagated_predicates(
                std::move(j->right), propagated);
            return std::move(node);
        }

        case RANode::Project: {
            auto* p = static_cast<RAProject*>(node.get());
            p->child = inject_propagated_predicates(
                std::move(p->child), propagated);
            return std::move(node);
        }

        case RANode::Aggregate: {
            auto* a = static_cast<RAAggregate*>(node.get());
            a->child = inject_propagated_predicates(
                std::move(a->child), propagated);
            return std::move(node);
        }

        case RANode::SetOp: {
            auto* s = static_cast<RASetOp*>(node.get());
            s->left = inject_propagated_predicates(
                std::move(s->left), propagated);
            s->right = inject_propagated_predicates(
                std::move(s->right), propagated);
            return std::move(node);
        }

        default:
            return std::move(node);
    }
}

// RA-RA transforms for optimization.
RAPtr optimize_ra(RAPtr ra, const SchemaMap& schema);

/// Whether the literal comparisons found in `ra` are necessary conditions:
/// a row of a table that fails one cannot change the query's result. Not
/// so with an outer join (rows that fail decide which rows are padded
/// with NULLs), a subquery (it may read the table without the
/// comparison), or a table scanned twice (the comparison restricts one
/// scan). Defined with scope_of_query, which asks the same question.
bool comparisons_are_necessary(const std::string& sql, const RANode* ra);

/// What SQLite reads to run a query, as it tells an authorizer while
/// preparing it: every table, whatever the query's shape (a view, a
/// subquery, a CTE), and of each table of the main database, the columns
/// it resolved a name to. This, not a parse of the text, is what a query
/// depends on. The tables are all of them. The columns are not: a join's
/// USING and NATURAL columns are read and never reported (Astra review,
/// 2026-12-15), so the columns are used only through fully_accounted.
struct QueryReads {
    int rc = SQLITE_OK;  ///< Whether SQLite prepared the query.
    std::string error;
    std::set<std::string> tables;
    NameMap<NameSet> columns;
    /// The functions the query calls. What a function reads and whether
    /// it answers the same twice is not in the query (an application's
    /// function runs SQL of its own; changes() and random() answer
    /// differently each time), so a query that calls any is never
    /// narrowed, and one that calls any but a pure built-in is not even
    /// known by its tables (functions_are_pure).
    NameSet functions;
    /// Whether SQLite placed a column it read in a database other than
    /// main, and the tables it read without saying where (rows alone).
    bool other_database = false;
    NameSet unplaced;
};

/// The name the authorizer's columns carry for a column of a table of
/// another database (a temporary table that hides the main one).
constexpr const char* kNotMainColumn = "?";

QueryReads query_reads(sqlite3* db, const std::string& sql) {
    QueryReads reads;
    struct Authorizer {
        sqlite3* db;
        QueryReads& reads;
        std::exception_ptr failure;
        ~Authorizer() { sqlite3_set_authorizer(db, nullptr, nullptr); }
    } authorizer{db, reads, {}};
    sqlite3_set_authorizer(db, [](void* ctx, int action,
            const char* table, const char* column, const char* database,
            const char*) noexcept -> int {
        auto& auth = *static_cast<Authorizer*>(ctx);
        if (auth.failure) return SQLITE_DENY;
        try {
            if (action == SQLITE_FUNCTION) {
                // SQLite names the function where it names a column.
                auth.reads.functions.insert(column ? column : "");
            }
            if (action == SQLITE_READ && table && !reserved_table(table)) {
                auto& out = auth.reads;
                out.tables.insert(table);
                // SQLite names no database when it names no column (the
                // table is read for its rows alone: count(*)).
                const bool rows_alone = column && !*column;
                const bool main = database && same_name(database, "main");
                if (!database) out.unplaced.insert(table);
                else if (!main) out.other_database = true;
                out.columns[table].insert(
                    rows_alone ? "" : main && column ? column : kNotMainColumn);
            }
            return SQLITE_OK;
        } catch (...) {
            auth.failure = std::current_exception();
            return SQLITE_DENY;
        }
    }, &authorizer);
    sqlite3_stmt* raw = nullptr;
    reads.rc = sqlite3_prepare_v2(db, sql.c_str(), -1, &raw, nullptr);
    StmtGuard stmt(raw);
    if (authorizer.failure) std::rethrow_exception(authorizer.failure);
    if (reads.rc != SQLITE_OK) reads.error = sqlite3_errmsg(db);
    return reads;
}

/// Whether every function the query calls is one of SQLite's own that
/// answers from its arguments alone: a deterministic scalar, or an
/// aggregate. Such a query still depends only on the tables it reads.
/// Any other function (an application's, which may run SQL; changes(),
/// random(), last_insert_rowid(), the current time) makes the tables
/// read no account of what the answer depends on: the subscription is
/// evaluated at every notify, and a derived scope takes every table.
/// A function SQLite cannot describe is taken for the second kind.
///
/// sqldeep's own functions, which a Database registers and a transpiled
/// query calls, build JSON and XML from their arguments and read nothing.
/// SQLite lists them as it lists an application's, so they are known
/// here by name: these names are sqlpipe's, and a function an
/// application registers under one of them is taken for sqldeep's
/// (STABILITY.md). A name sqldeep adds and this list lacks is taken for
/// an application's, which is the wide answer.
bool functions_are_pure(sqlite3* db, const QueryReads& reads) {
    static const NameSet kSqldeep = {
        "xml_element", "xml_attrs", "xml_agg",
        "xml_element_jsonml", "xml_attrs_jsonml", "jsonml_agg",
        "xml_element_jsx", "xml_attrs_jsx", "jsx_agg",
        "sqldeep_json", "sqldeep_json_object", "sqldeep_json_array",
        "sqldeep_json_group_array",
    };
    // SQLite marks these deterministic, and they are for a time given to
    // them. Given 'now', or no time at all, they read the clock, and which
    // it is may be in a column or a bound value. So: not pure.
    static const NameSet kClock = {
        "date", "time", "datetime", "julianday", "unixepoch", "strftime", "timediff",
        "current_date", "current_time", "current_timestamp",
    };
    NameSet wanted;
    for (const auto& name : reads.functions) {
        if (kSqldeep.contains(name)) continue;
        if (kClock.contains(name)) return false;
        wanted.insert(name);
    }
    if (wanted.empty()) return true;
    // name, builtin, type, enc, narg, flags: one row for each overload.
    constexpr int kName = 0, kBuiltin = 1, kType = 2, kFlags = 5;
    NameSet described;
    auto stmt = prepare(db, "PRAGMA function_list");
    while (step_row(stmt.get())) {
        const auto* name = sqlite3_column_text(stmt.get(), kName);
        if (!name || !wanted.contains(reinterpret_cast<const char*>(name))) continue;
        described.insert(reinterpret_cast<const char*>(name));
        const auto* type = sqlite3_column_text(stmt.get(), kType);
        const bool aggregate = type && (*type == 'a' || *type == 'w');
        const bool deterministic =
            (sqlite3_column_int(stmt.get(), kFlags) & SQLITE_DETERMINISTIC) != 0;
        if (sqlite3_column_int(stmt.get(), kBuiltin) == 0 || !(aggregate || deterministic)) {
            return false;
        }
    }
    return described.size() == wanted.size();
}

// ── The queries narrowing is applied to ─────────────────────────
//
// Five reviews each found a query whose result narrowing got wrong, and
// each time the cause was a part of the query the analysis had not
// accounted for and did not know it had not: a subquery, a second scan,
// an outer join, a collation, `2 IN t`, a view, USING and NATURAL, a
// compound's branches, then an aggregate or a DISTINCT whose answer
// follows the order of an index, a function that runs SQL of its own,
// changes() and random(), a temporary index with a table's name (Astra
// reviews, 2026-12-14 and 2026-12-15). Neither a list of shapes to
// refuse nor a generous list of shapes to accept is ever finished.
//
// Rule: narrowing is for the smallest shape that covers what an
// application asks all day, and for nothing else. Every node of the
// syntax tree must be of a kind named below, and the tables and columns
// so found must be the ones SQLite's authorizer reports, no more and no
// fewer, with no function called. A query that is not recognised is not
// wrong, only wide: its subscription is re-evaluated on any change to a
// table it reads, and its scope is those tables whole. Recognised:
//
//   - one SELECT: no DISTINCT, GROUP BY, HAVING, compound operator,
//     WITH, subquery or window;
//   - FROM: one stored table of the main database, or several distinct
//     ones joined by a comma, JOIN, INNER JOIN or CROSS JOIN, each ON an
//     AND of `column = column`; no INDEXED BY or NOT INDEXED; no name
//     that the temporary database or an attached one also uses;
//   - result columns: column references (with or without an alias) and
//     `*` or `t.*`; an alias is not the name of a column of a FROM
//     table unless it is that column's own, and is not a rowid name;
//   - WHERE: AND, OR and NOT over comparisons (= == <> != < <= > >= IS
//     IS NOT), BETWEEN, and IN over a list of literals, whose operands
//     are column references, literals and parameters;
//   - no function call, CAST, COLLATE, CASE or arithmetic anywhere;
//   - ORDER BY: one table only, column references only, the last of
//     them its INTEGER PRIMARY KEY, so that the order is total; LIMIT
//     only under such an ORDER BY.
//
// In this shape the answer is a function of the rows that pass the
// WHERE and of the columns named: no order SQLite meets rows in, no
// index it chooses and no state outside the tables can change it.
//
// tests/test_sqlite_semantics.cpp generates queries inside and outside
// this shape and holds both to SQLite.
class AccountedShape {
public:
    /// With no schema (Postgres, whose catalogue this does not read) the
    /// shape alone is judged, and only the tables are used: one SELECT of
    /// this shape reads the tables its FROM names and nothing else,
    /// provided each is a plain table (the caller asks Postgres).
    /// Columns are not resolved, any join is taken, and an order need
    /// not be total, since the whole query runs again when a table
    /// changes.
    explicit AccountedShape(const SchemaMap* schema) : schema_(schema) {}

    /// The names FROM gives, as written (no schema).
    const std::vector<std::string>& named() const { return named_; }

    bool select(const LpNode* ast) {
        if (!ast || ast->kind != LP_STMT_SELECT) return false;
        const auto& s = ast->u.select;
        if (s.distinct || s.with || s.sqldeep_recurse || s.sqldeep_singular ||
            s.sqldeep_from_first || s.window_defs.count != 0 ||
            s.group_by.count != 0 || s.having) {
            return false;
        }
        if (!s.from || !from(s.from)) return false;
        if (s.result_columns.count == 0) return false;
        // A result column is its expression, with or without an alias; a
        // bare `*` comes from the parser as the expression alone.
        std::vector<const LpNode*> results;
        for (int i = 0; i < s.result_columns.count; ++i) {
            const LpNode* rc = s.result_columns.items[i];
            if (!rc) return false;
            const bool wrapped = rc->kind == LP_RESULT_COLUMN;
            const LpNode* e = wrapped ? rc->u.result_column.expr : rc;
            if (!e || (e->kind != LP_EXPR_STAR && e->kind != LP_EXPR_COLUMN_REF)) return false;
            results.push_back(e);
            const char* alias = wrapped ? rc->u.result_column.alias : nullptr;
            if (!alias) continue;
            // Two result columns of one name: which a reference means is
            // SQLite's to say.
            if (e->kind == LP_EXPR_STAR || !aliases_.emplace(alias, e).second) return false;
        }
        if (!aliases_name_nothing_else()) return false;
        for (const LpNode* e : results) {
            if (!(e->kind == LP_EXPR_STAR ? star(e) : column(e))) return false;
        }
        for (const LpNode* on : on_) {
            if (!(schema_ ? equalities(on) : condition(on))) return false;
        }
        if (!condition(s.where) || !order(s.order_by)) return false;
        if (s.limit) {
            // Which rows a LIMIT keeps is decided by the order, and with
            // ties, or no ORDER BY, that is the order of whatever index
            // SQLite reads (found by tests/test_sqlite_semantics.cpp).
            if (s.limit->kind != LP_LIMIT || !count(s.limit->u.limit.count) ||
                !count(s.limit->u.limit.offset) || (schema_ && s.order_by.count == 0)) {
                return false;
            }
        }
        return true;
    }

    /// Whether SQLite read the tables and columns found in the text, and
    /// nothing else, and called no function.
    bool matches(const QueryReads& reads) const {
        if (reads.rc != SQLITE_OK || !reads.functions.empty() ||
            reads.tables.size() != tables_.size()) {
            return false;
        }
        for (const auto& table : reads.tables) {
            if (!tables_.contains(table)) return false;
        }
        static const NameSet kNone;
        for (const auto& table : tables_) {
            auto theirs = reads.columns.find(table);
            if (theirs == reads.columns.end()) return false;
            auto mine = read_.find(table);
            const NameSet& found = mine == read_.end() ? kNone : mine->second;
            std::size_t named = 0;
            for (const auto& column : theirs->second) {
                // No column in particular (a table joined for its rows
                // alone); no table here has a column named "".
                if (column.empty()) continue;
                if (!found.contains(column)) return false;
                ++named;
            }
            if (named != found.size()) return false;
        }
        return true;
    }

private:
    bool from(const LpNode* node) {
        if (!node) return false;
        if (node->kind == LP_FROM_TABLE) {
            const auto& t = node->u.from_table;
            if (!t.name || t.func_args.count != 0 || t.indexed_by || t.not_indexed) return false;
            if (!schema_) {
                if (t.schema) return false;
                named_.push_back(t.name);
                return true;
            }
            if (t.schema && !same_name(t.schema, "main")) return false;
            // A name another database uses too: what it means here is
            // SQLite's to say.
            if (schema_->shadowed.contains(t.name) ||
                (t.alias && schema_->shadowed.contains(t.alias))) {
                return false;
            }
            auto it = schema_->find(t.name);
            if (it == schema_->end() || !it->second.ordinary) return false;
            for (const auto& column : it->second) {
                if (column.name.empty()) return false;
            }
            if (!tables_.insert(it->first).second) return false;
            // Under an alias SQLite knows the table by the alias alone.
            return names_.emplace(t.alias ? t.alias : t.name, it->first).second;
        }
        if (node->kind == LP_JOIN_CLAUSE) {
            const auto& j = node->u.join;
            if (schema_ && ((j.join_type & ~(LP_JOIN_INNER | LP_JOIN_CROSS)) != 0 ||
                            j.using_columns.count != 0)) {
                return false;
            }
            // Read once every table has its name.
            if (j.on_expr) on_.push_back(j.on_expr);
            return from(j.left) && from(j.right);
        }
        return false;
    }

    /// An alias that is also a column's name means one or the other by
    /// the clause it stands in (ORDER BY takes the alias, WHERE the
    /// column). Only a column under its own name is the same either way.
    bool aliases_name_nothing_else() const {
        if (!schema_) return true;
        for (const auto& [alias, aliased] : aliases_) {
            for (const char* hidden : {"rowid", "oid", "_rowid_"}) {
                if (same_name(alias, hidden)) return false;
            }
            const auto own = resolve(aliased);
            for (const auto& table : tables_) {
                auto* info = schema_->find(table)->second.column(alias);
                if (info && own != std::pair{table, info->name}) return false;
            }
        }
        return true;
    }

    /// ORDER BY: column references, and with a schema a total order: one
    /// table, its rowid key last. Any other order has ties, and SQLite
    /// breaks a tie by the order of the index it happens to read.
    bool order(const LpNodeList& terms) {
        const LpNode* last = nullptr;
        for (int i = 0; i < terms.count; ++i) {
            const LpNode* term = terms.items[i];
            if (!term || term->kind != LP_ORDER_TERM) return false;
            last = term->u.order_term.expr;
            if (!last || last->kind != LP_EXPR_COLUMN_REF || !column(last)) return false;
        }
        if (!schema_ || !last) return true;
        if (tables_.size() != 1) return false;
        auto found = resolve(last);
        if (!found) {
            auto alias = aliases_.find(last->u.column_ref.column);
            if (alias == aliases_.end()) return false;
            found = resolve(alias->second);
        }
        if (!found) return false;
        auto* info = schema_->find(found->first)->second.column(found->second);
        return info && info->rowid_key;
    }

    /// `*` and `t.*`: every column of the tables it stands for.
    bool star(const LpNode* node) {
        if (!schema_) return true;
        if (const char* qualifier = node->u.star.table) {
            auto it = names_.find(qualifier);
            if (it == names_.end()) return false;
            read_all(it->second);
            return true;
        }
        for (const auto& table : tables_) read_all(table);
        return true;
    }

    void read_all(const std::string& table) {
        for (const auto& column : schema_->find(table)->second) {
            read_[table].insert(column.name);
        }
    }

    /// The column of a FROM table that a reference names, if exactly one.
    std::optional<std::pair<std::string, std::string>> resolve(const LpNode* node) const {
        const auto& ref = node->u.column_ref;
        if (ref.schema || !ref.column || !*ref.column) return std::nullopt;
        if (ref.table) {
            auto it = names_.find(ref.table);
            if (it == names_.end()) return std::nullopt;
            auto* info = schema_->find(it->second)->second.column(ref.column);
            if (!info) return std::nullopt;
            return std::pair{it->second, info->name};
        }
        std::optional<std::pair<std::string, std::string>> found;
        for (const auto& table : tables_) {
            if (auto* info = schema_->find(table)->second.column(ref.column)) {
                if (found) return std::nullopt;
                found = std::pair{table, info->name};
            }
        }
        return found;
    }

    bool column(const LpNode* node) {
        if (!schema_) return true;
        const auto& ref = node->u.column_ref;
        if (auto found = resolve(node)) {
            read_[found->first].insert(found->second);
            return true;
        }
        // Otherwise the alias of a result column, which is a column
        // reference read already and names no column (above).
        return !ref.table && !ref.schema && ref.column && aliases_.contains(ref.column);
    }

    /// A LIMIT or OFFSET: a number or a parameter.
    static bool count(const LpNode* node) {
        return !node || node->kind == LP_EXPR_LITERAL_INT || node->kind == LP_EXPR_VARIABLE;
    }

    static bool literal(const LpNode* node) {
        if (!node) return false;
        switch (node->kind) {
        case LP_EXPR_LITERAL_INT:
        case LP_EXPR_LITERAL_FLOAT:
        case LP_EXPR_LITERAL_STRING:
        case LP_EXPR_LITERAL_BLOB:
        case LP_EXPR_LITERAL_NULL:
        case LP_EXPR_VARIABLE:
            return true;
        case LP_EXPR_UNARY_OP: {
            // A signed number.
            const auto& u = node->u.unary;
            return (u.op == LP_UOP_MINUS || u.op == LP_UOP_PLUS) && u.operand &&
                   (u.operand->kind == LP_EXPR_LITERAL_INT ||
                    u.operand->kind == LP_EXPR_LITERAL_FLOAT);
        }
        default:
            return false;
        }
    }

    /// What a comparison compares: a column, a literal or a parameter.
    bool operand(const LpNode* node) {
        if (!node) return false;
        if (node->kind == LP_EXPR_COLUMN_REF) return column(node);
        if (node->kind == LP_EXPR_LITERAL_BOOL) {
            // TRUE and FALSE are a column's where a table has one.
            if (!schema_) return true;
            for (const auto& table : tables_) {
                const auto& columns = schema_->find(table)->second;
                if (columns.column("true") || columns.column("false")) return false;
            }
            return true;
        }
        return literal(node);
    }

    /// A WHERE: AND, OR and NOT over comparisons, BETWEEN and IN (list).
    bool condition(const LpNode* node) {
        if (!node) return true;
        switch (node->kind) {
        case LP_EXPR_BINARY_OP: {
            const auto& b = node->u.binary;
            switch (b.op) {
            case LP_OP_AND:
            case LP_OP_OR:
                return b.left && b.right && condition(b.left) && condition(b.right);
            case LP_OP_EQ:
            case LP_OP_NE:
            case LP_OP_LT:
            case LP_OP_LE:
            case LP_OP_GT:
            case LP_OP_GE:
            case LP_OP_IS:
            case LP_OP_ISNOT:
                return !b.escape && operand(b.left) && operand(b.right);
            default:
                return false;
            }
        }
        case LP_EXPR_UNARY_OP:
            return node->u.unary.op == LP_UOP_NOT && node->u.unary.operand &&
                   condition(node->u.unary.operand);
        case LP_EXPR_BETWEEN:
            return operand(node->u.between.expr) && operand(node->u.between.low) &&
                   operand(node->u.between.high);
        case LP_EXPR_IN: {
            // `x IN t` and `x IN (SELECT ...)` read a table of their own.
            const auto& in = node->u.in;
            if (in.select || in.values.count == 0 || !operand(in.expr)) return false;
            for (int i = 0; i < in.values.count; ++i) {
                if (!literal(in.values.items[i])) return false;
            }
            return true;
        }
        default:
            return false;
        }
    }

    /// A join's ON: an AND of `column = column`.
    bool equalities(const LpNode* node) {
        if (!node || node->kind != LP_EXPR_BINARY_OP) return false;
        const auto& b = node->u.binary;
        if (b.op == LP_OP_AND) return equalities(b.left) && equalities(b.right);
        return b.op == LP_OP_EQ && b.left && b.right &&
               b.left->kind == LP_EXPR_COLUMN_REF && b.right->kind == LP_EXPR_COLUMN_REF &&
               column(b.left) && column(b.right);
    }

    const SchemaMap* schema_;
    std::vector<std::string> named_;
    NameMap<std::string> names_;   // what a column may be qualified by → its table
    NameSet tables_;               // the tables scanned, each once
    NameMap<NameSet> read_;        // table → the columns the text reads
    NameMap<const LpNode*> aliases_;  // a result column's alias → the column reference
    std::vector<const LpNode*> on_;
};

/// Whether `sql` is one of the queries narrowing is applied to (above).
bool fully_accounted(const std::string& sql, const SchemaMap& schema,
                     const QueryReads& reads) {
    if (reads.rc != SQLITE_OK) return false;
    arena_t* arena = arena_create(4096);
    if (!arena) return false;
    const char* err = nullptr;
    const LpNode* ast = lp_parse(sql.c_str(), arena, &err);
    AccountedShape shape(&schema);
    const bool accounted = ast && shape.select(ast) && shape.matches(reads);
    arena_destroy(arena);
    return accounted;
}

/// The tables a Postgres query names in its FROM, when that is all it can
/// read short of one of them being a view (AccountedShape, with no
/// schema); nullopt otherwise.
[[maybe_unused]] std::optional<std::set<std::string>> plain_select_tables(
        const std::string& sql) {
    arena_t* arena = arena_create(4096);
    if (!arena) return std::nullopt;
    const char* err = nullptr;
    const LpNode* ast = lp_parse(sql.c_str(), arena, &err);
    AccountedShape shape(nullptr);
    std::optional<std::set<std::string>> tables;
    if (ast && shape.select(ast)) {
        tables.emplace(shape.named().begin(), shape.named().end());
    }
    arena_destroy(arena);
    return tables;
}

/// Transform a SELECT AST into an RA tree.
RAPtr select_to_ra(const LpNode* select, const SchemaMap& schema,
                   AliasMap& aliases) {
    if (!select || select->kind != LP_STMT_SELECT) return nullptr;

    // Build FROM (scans + joins), extracting equijoin conditions.
    RAPtr ra = build_from(select->u.select.from, schema, aliases);
    if (!ra) {
        // No FROM clause — e.g. SELECT 1. No table dependencies.
        return nullptr;
    }

    // WHERE → Filter with predicate extraction + implicit join detection.
    if (select->u.select.where) {
        auto filter = std::make_unique<RAFilter>(std::move(ra));
        extract_predicates(
            select->u.select.where, schema, aliases,
            filter->predicates, filter->has_opaque_terms);
        // Collect all column references in WHERE (including opaque terms).
        collect_expr_columns(
            select->u.select.where, schema, aliases, filter->columns_read);

        // Extract implicit equijoin conditions (column=column across tables)
        // from WHERE and add to the nearest Join node.
        if (filter->child && filter->child->kind == RANode::Join) {
            auto* j = static_cast<RAJoin*>(filter->child.get());
            extract_implicit_equijoins(
                select->u.select.where, schema, aliases,
                j->equalities);
        }

        ra = std::move(filter);
    }

    // GROUP BY → Aggregate with column tracking.
    if (select->u.select.group_by.count > 0) {
        auto agg = std::make_unique<RAAggregate>(std::move(ra));
        for (int i = 0; i < select->u.select.group_by.count; ++i) {
            collect_expr_columns(
                select->u.select.group_by.items[i], schema, aliases,
                agg->columns_read);
        }
        ra = std::move(agg);
    }

    // HAVING → another Filter (on aggregated results).
    if (select->u.select.having) {
        auto filter = std::make_unique<RAFilter>(std::move(ra));
        filter->has_opaque_terms = true;  // HAVING predicates are post-aggregate
        collect_expr_columns(
            select->u.select.having, schema, aliases, filter->columns_read);
        ra = std::move(filter);
    }

    // SELECT list → Project with column tracking.
    {
        auto proj = std::make_unique<RAProject>(std::move(ra));
        for (int i = 0; i < select->u.select.result_columns.count; ++i) {
            auto* rc = select->u.select.result_columns.items[i];
            if (rc && rc->kind == LP_RESULT_COLUMN) {
                collect_expr_columns(
                    rc->u.result_column.expr, schema, aliases,
                    proj->columns_read);
            }
        }
        // ORDER BY columns are also relevant — changing an ORDER BY column
        // can reorder results, which changes the query output.
        for (int i = 0; i < select->u.select.order_by.count; ++i) {
            auto* ot = select->u.select.order_by.items[i];
            if (ot && ot->kind == LP_ORDER_TERM) {
                collect_expr_columns(
                    ot->u.order_term.expr, schema, aliases,
                    proj->columns_read);
            }
        }
        ra = std::move(proj);
    }

    return ra;
}

/// Transform a compound SELECT (UNION/INTERSECT/EXCEPT) into an RA tree.
RAPtr compound_to_ra(const LpNode* node, const SchemaMap& schema) {
    if (node->kind == LP_STMT_SELECT) {
        AliasMap aliases;
        return select_to_ra(node, schema, aliases);
    }
    if (node->kind == LP_COMPOUND_SELECT) {
        auto left = compound_to_ra(node->u.compound.left, schema);
        auto right = compound_to_ra(node->u.compound.right, schema);
        if (left && right) {
            return std::make_unique<RASetOp>(std::move(left), std::move(right));
        }
        return left ? std::move(left) : std::move(right);
    }
    return nullptr;
}

/// Top-level: parse SQL, produce an RA tree, and optimize it.
/// Returns nullptr if the SQL can't be analyzed (not a SELECT, parse error).
RAPtr sql_to_ra(const std::string& sql, const SchemaMap& schema) {
    arena_t* arena = arena_create(4096);
    if (!arena) return nullptr;
    const char* err = nullptr;
    LpNode* ast = lp_parse(sql.c_str(), arena, &err);
    if (!ast) {
        arena_destroy(arena);
        return nullptr;
    }

    RAPtr ra;
    if (ast->kind == LP_STMT_SELECT) {
        AliasMap aliases;
        ra = select_to_ra(ast, schema, aliases);
    } else if (ast->kind == LP_COMPOUND_SELECT) {
        ra = compound_to_ra(ast, schema);
    }

    arena_destroy(arena);

    // Optimize: propagate predicates through equijoins, split, push to leaves.
    ra = optimize_ra(std::move(ra), schema);

    return ra;
}

void collect_predicates(const RANode* node,
                        std::vector<ResolvedPredicate>& out) {
    if (!node) return;
    switch (node->kind) {
        case RANode::Filter: {
            auto* f = static_cast<const RAFilter*>(node);
            out.insert(out.end(), f->predicates.begin(), f->predicates.end());
            collect_predicates(f->child.get(), out);
            break;
        }
        case RANode::Project:
            collect_predicates(
                static_cast<const RAProject*>(node)->child.get(), out);
            break;
        case RANode::Aggregate:
            collect_predicates(
                static_cast<const RAAggregate*>(node)->child.get(), out);
            break;
        case RANode::Join: {
            auto* j = static_cast<const RAJoin*>(node);
            collect_predicates(j->left.get(), out);
            collect_predicates(j->right.get(), out);
            break;
        }
        case RANode::SetOp: {
            auto* s = static_cast<const RASetOp*>(node);
            collect_predicates(s->left.get(), out);
            collect_predicates(s->right.get(), out);
            break;
        }
        default:
            break;
    }
}

/// Collect all equijoin conditions from an RA tree.
void collect_equijoins(const RANode* node,
                       std::vector<JoinEquality>& out) {
    if (!node) return;
    switch (node->kind) {
        case RANode::Join: {
            auto* j = static_cast<const RAJoin*>(node);
            out.insert(out.end(), j->equalities.begin(), j->equalities.end());
            collect_equijoins(j->left.get(), out);
            collect_equijoins(j->right.get(), out);
            break;
        }
        case RANode::Filter:
            collect_equijoins(
                static_cast<const RAFilter*>(node)->child.get(), out);
            break;
        case RANode::Project:
            collect_equijoins(
                static_cast<const RAProject*>(node)->child.get(), out);
            break;
        case RANode::Aggregate:
            collect_equijoins(
                static_cast<const RAAggregate*>(node)->child.get(), out);
            break;
        case RANode::SetOp: {
            auto* s = static_cast<const RASetOp*>(node);
            collect_equijoins(s->left.get(), out);
            collect_equijoins(s->right.get(), out);
            break;
        }
        default:
            break;
    }
}

/// Propagate predicates through equijoin conditions.
/// For each predicate {table.column = value} and equijoin
/// {A.col1 = B.col2}, if table.column matches one side, derive
/// a predicate for the other side.
/// Repeats until no new predicates are derived (transitive closure).
/// Check if two predicates are structurally identical.
bool predicates_match(const ResolvedPredicate& a, const ResolvedPredicate& b) {
    return same_name(a.table, b.table) && same_name(a.column, b.column) &&
           a.op == b.op && a.value == b.value && a.values == b.values &&
           a.negated == b.negated;
}

void propagate_predicates(
        const SchemaMap& schema,
        std::vector<ResolvedPredicate>& predicates,
        const std::vector<JoinEquality>& equijoins) {
    if (equijoins.empty()) return;

    bool changed = true;
    while (changed) {
        changed = false;
        for (const auto& eq : equijoins) {
            for (size_t i = 0, n = predicates.size(); i < n; ++i) {
                for (bool swap : {false, true}) {
                    const auto& from_table = swap ? eq.right_table : eq.left_table;
                    const auto& from_column = swap ? eq.right_column : eq.left_column;
                    const auto& to_table = swap ? eq.left_table : eq.right_table;
                    const auto& to_column = swap ? eq.left_column : eq.right_column;
                    if (!same_name(predicates[i].table, from_table) ||
                        !same_name(predicates[i].column, from_column)) {
                        continue;
                    }
                    auto derived = Narrowing::carried(
                        schema, predicates[i], to_table, to_column);
                    if (!derived) continue;
                    bool exists = false;
                    for (const auto& p : predicates) {
                        if (predicates_match(p, *derived)) {
                            exists = true; break;
                        }
                    }
                    if (!exists) {
                        predicates.push_back(std::move(*derived));
                        changed = true;
                    }
                }
            }
        }
    }
}

/// Run all optimization passes on an RA tree:
/// 1. Propagate predicates through equijoins
/// 2. Inject propagated predicates at leaf Scans
/// 3. Split multi-predicate Filters
/// 4. Push Filters toward leaves
RAPtr optimize_ra(RAPtr ra, const SchemaMap& schema) {
    if (!ra) return nullptr;

    // Collect all predicates and equijoins.
    std::vector<ResolvedPredicate> predicates;
    collect_predicates(ra.get(), predicates);
    std::vector<JoinEquality> equijoins;
    collect_equijoins(ra.get(), equijoins);

    // Propagate predicates through equijoins to derive new ones.
    auto original_count = predicates.size();
    propagate_predicates(schema, predicates, equijoins);

    // Inject any newly derived predicates at the relevant Scans.
    if (predicates.size() > original_count) {
        std::vector<ResolvedPredicate> new_preds(
            predicates.begin() + static_cast<std::ptrdiff_t>(original_count),
            predicates.end());
        ra = inject_propagated_predicates(std::move(ra), new_preds);
    }

    // Split and push filters down.
    ra = split_filters(std::move(ra));
    ra = push_filters_down(std::move(ra));

    return ra;
}

// ── Predicate VM ────────────────────────────────────────────────
//
// A small bytecode VM that evaluates subscription predicates against
// changeset rows. Compiled once at subscribe time from the RA's
// pushed-down Filter predicates. Evaluated per changeset row.
//
// The program is run twice per row — once against old values, once
// against new values. If either run returns true, the subscription
// is affected. This correctly handles AND semantics: all predicates
// must match on the SAME row state (old or new), not across states.

/// VM opcodes.
enum class VMOp : std::uint8_t {
    LoadCol,    // push column value; next byte = column index
    ConstInt,   // push int64; next 8 bytes = value (LE)
    ConstFloat, // push double; next 8 bytes = value (LE)
    ConstStr,   // push string; next 2 bytes = length (LE), then chars
    ConstNull,  // push null
    ConstBlob,  // push blob; next 4 bytes = length (LE), then bytes
    Eq,         // pop 2, push (a == b)
    Ne,         // pop 2, push (a != b)
    Lt,         // pop 2, push (a < b)
    Le,         // pop 2, push (a <= b)
    Gt,         // pop 2, push (a > b)
    Ge,         // pop 2, push (a >= b)
    IsNull,     // pop 1, push (a is null)
    IsNotNull,  // pop 1, push (a is not null)
    InList,     // next byte = count N; pop value + N items, push (value in items)
    And,        // pop 2 bools, push (a && b)
    Or,         // pop 2 bools, push (a || b)
    Not,        // pop 1 bool, push (!a)
    True,       // push true
    Halt,       // stop; result = top of stack as bool
};

/// A compiled predicate program for one (subscription, table) pair.
using Program = std::vector<std::uint8_t>;

/// Compilation: emit helpers.
void emit_op(Program& p, VMOp op) { p.push_back(static_cast<uint8_t>(op)); }
void emit_u8(Program& p, uint8_t v) { p.push_back(v); }
void emit_u16(Program& p, uint16_t v) {
    p.push_back(v & 0xFF); p.push_back((v >> 8) & 0xFF);
}
void emit_i64(Program& p, int64_t v) {
    auto u = static_cast<uint64_t>(v);
    for (int i = 0; i < 8; ++i) p.push_back((u >> (i * 8)) & 0xFF);
}
void emit_f64(Program& p, double v) {
    uint64_t u;
    std::memcpy(&u, &v, 8);
    for (int i = 0; i < 8; ++i) p.push_back((u >> (i * 8)) & 0xFF);
}

/// Emit a constant value push.
void emit_const(Program& p, const Value& val) {
    std::visit([&](const auto& v) {
        using T = std::decay_t<decltype(v)>;
        if constexpr (std::is_same_v<T, std::monostate>) {
            emit_op(p, VMOp::ConstNull);
        } else if constexpr (std::is_same_v<T, std::int64_t>) {
            emit_op(p, VMOp::ConstInt);
            emit_i64(p, v);
        } else if constexpr (std::is_same_v<T, double>) {
            emit_op(p, VMOp::ConstFloat);
            emit_f64(p, v);
        } else if constexpr (std::is_same_v<T, std::string>) {
            emit_op(p, VMOp::ConstStr);
            emit_u16(p, static_cast<uint16_t>(v.size()));
            p.insert(p.end(), v.begin(), v.end());
        } else if constexpr (std::is_same_v<T, std::vector<uint8_t>>) {
            emit_op(p, VMOp::ConstBlob);
            uint32_t len = static_cast<uint32_t>(v.size());
            for (int i = 0; i < 4; ++i)
                p.push_back((len >> (i * 8)) & 0xFF);
            p.insert(p.end(), v.begin(), v.end());
        }
    }, val);
}

/// Emit a single predicate check: [LoadCol col][const value][cmp op].
void emit_predicate(Program& p, const ResolvedPredicate& pred) {
    if (pred.column_index < 0) {
        // Unknown column → conservative: always true.
        emit_op(p, VMOp::True);
        return;
    }

    switch (pred.op) {
        case CheckOp::Eq: case CheckOp::Ne:
        case CheckOp::Lt: case CheckOp::Le:
        case CheckOp::Gt: case CheckOp::Ge:
            emit_op(p, VMOp::LoadCol);
            emit_u8(p, static_cast<uint8_t>(pred.column_index));
            emit_const(p, pred.value);
            switch (pred.op) {
                case CheckOp::Eq: emit_op(p, VMOp::Eq); break;
                case CheckOp::Ne: emit_op(p, VMOp::Ne); break;
                case CheckOp::Lt: emit_op(p, VMOp::Lt); break;
                case CheckOp::Le: emit_op(p, VMOp::Le); break;
                case CheckOp::Gt: emit_op(p, VMOp::Gt); break;
                case CheckOp::Ge: emit_op(p, VMOp::Ge); break;
                default: break;
            }
            break;
        case CheckOp::IsNull:
            emit_op(p, VMOp::LoadCol);
            emit_u8(p, static_cast<uint8_t>(pred.column_index));
            emit_op(p, VMOp::IsNull);
            break;
        case CheckOp::IsNotNull:
            emit_op(p, VMOp::LoadCol);
            emit_u8(p, static_cast<uint8_t>(pred.column_index));
            emit_op(p, VMOp::IsNotNull);
            break;
        case CheckOp::InList:
            // Push the column value, then all list values, then InList.
            emit_op(p, VMOp::LoadCol);
            emit_u8(p, static_cast<uint8_t>(pred.column_index));
            for (const auto& v : pred.values) emit_const(p, v);
            emit_op(p, VMOp::InList);
            emit_u8(p, static_cast<uint8_t>(pred.values.size()));
            break;
    }
    // Apply negation if set (e.g., NOT IN).
    if (pred.negated) {
        emit_op(p, VMOp::Not);
    }
}

/// Compile predicates for a specific table into a bytecode program.
/// All predicates for the table are AND-connected.
/// Returns an empty program if no predicates apply (= always affected).
/// Compile result: program bytecode and whether preloading is needed.
struct CompileResult {
    Program program;
    bool    needs_preload = false;
};

CompileResult compile_predicates(
        const std::vector<ResolvedPredicate>& predicates,
        const std::string& table) {
    // Collect predicates for this table.
    // Only the comparisons Narrowing showed the VM decides as SQLite
    // does. Leaving one out of a conjunction only widens it.
    std::vector<const ResolvedPredicate*> mine;
    for (const auto& pred : predicates) {
        if (same_name(pred.table, table) && pred.column_index >= 0 && pred.exact) {
            mine.push_back(&pred);
        }
    }
    if (mine.empty()) return {};  // no predicates → no program

    // Check if predicates reference more than one distinct column.
    // Multi-column predicates need preloading for UPDATE changesets.
    std::set<int> pred_columns;
    for (const auto* p : mine) pred_columns.insert(p->column_index);
    bool needs_preload = pred_columns.size() > 1;

    Program prog;
    emit_predicate(prog, *mine[0]);
    for (size_t i = 1; i < mine.size(); ++i) {
        emit_predicate(prog, *mine[i]);
        emit_op(prog, VMOp::And);
    }
    emit_op(prog, VMOp::Halt);
    return {std::move(prog), needs_preload};
}

// ── VM evaluator ────────────────────────────────────────────────

/// Convert a sqlite3_value to a sqlpipe::Value.
Value sqlite3_value_to_value(sqlite3_value* v) {
    if (!v) return std::monostate{};
    switch (sqlite3_value_type(v)) {
        case SQLITE_INTEGER:
            return sqlite3_value_int64(v);
        case SQLITE_FLOAT:
            return sqlite3_value_double(v);
        case SQLITE_TEXT: {
            // By length: text may hold a NUL.
            const char* t = reinterpret_cast<const char*>(
                sqlite3_value_text(v));
            int len = sqlite3_value_bytes(v);
            return t ? std::string(t, static_cast<std::size_t>(len)) : std::string{};
        }
        case SQLITE_BLOB: {
            int len = sqlite3_value_bytes(v);
            auto* p = static_cast<const std::uint8_t*>(sqlite3_value_blob(v));
            return std::vector<std::uint8_t>(p, p + len);
        }
        default:
            return std::monostate{};
    }
}

/// An integer against a real, as SQLite compares them
/// (sqlite3IntFloatCompare): exactly, not through a conversion that
/// rounds 9007199254740993 to the real beside it.
int compare_int_real(std::int64_t i, double r) {
    static constexpr double kTwoTo63 = 9223372036854775808.0;
    if (std::isnan(r)) return 1;
    if (r < -kTwoTo63) return 1;
    if (r >= kTwoTo63) return -1;
    auto whole = static_cast<std::int64_t>(r);
    if (i < whole) return -1;
    if (i > whole) return 1;
    double d = static_cast<double>(i);
    return d < r ? -1 : d > r ? 1 : 0;
}

/// Compare two Values as SQLite compares two values of no affinity under
/// BINARY: NULL, then numbers by value, then text and then blobs by
/// bytes. Narrowing::compares_exactly says when that is the comparison
/// SQLite makes.
int compare_values(const Value& a, const Value& b) {
    bool a_null = std::holds_alternative<std::monostate>(a);
    bool b_null = std::holds_alternative<std::monostate>(b);
    if (a_null && b_null) return 0;
    if (a_null) return -1;
    if (b_null) return 1;

    if (auto* ai = std::get_if<std::int64_t>(&a)) {
        if (auto* bi = std::get_if<std::int64_t>(&b))
            return (*ai < *bi) ? -1 : (*ai > *bi) ? 1 : 0;
        if (auto* bd = std::get_if<double>(&b)) return compare_int_real(*ai, *bd);
    }
    if (auto* ad = std::get_if<double>(&a)) {
        if (auto* bd = std::get_if<double>(&b))
            return (*ad < *bd) ? -1 : (*ad > *bd) ? 1 : 0;
        if (auto* bi = std::get_if<std::int64_t>(&b)) return -compare_int_real(*bi, *ad);
    }
    if (auto* as = std::get_if<std::string>(&a)) {
        if (auto* bs = std::get_if<std::string>(&b))
            return as->compare(*bs);
    }
    if (auto* ab = std::get_if<std::vector<std::uint8_t>>(&a)) {
        if (auto* bb = std::get_if<std::vector<std::uint8_t>>(&b)) {
            auto minlen = std::min(ab->size(), bb->size());
            int cmp = std::memcmp(ab->data(), bb->data(), minlen);
            if (cmp != 0) return cmp;
            return (ab->size() < bb->size()) ? -1 :
                   (ab->size() > bb->size()) ? 1 : 0;
        }
    }

    auto type_rank = [](const Value& v) -> int {
        if (std::holds_alternative<std::monostate>(v)) return 0;
        if (std::holds_alternative<std::int64_t>(v)) return 1;
        if (std::holds_alternative<double>(v)) return 1;
        if (std::holds_alternative<std::string>(v)) return 2;
        return 3;
    };
    return type_rank(a) < type_rank(b) ? -1 :
           type_rank(a) > type_rank(b) ? 1 : 0;
}

/// Loaded row values for UPDATE operations where the changeset
/// doesn't carry all columns needed by multi-column predicates.
struct LoadedRow {
    std::vector<Value> old_values;
    std::vector<Value> new_values;
};

/// Load old and new row state for an UPDATE changeset entry.
/// The changeset has already been applied, so the current DB state
/// is the new row. Old state is reconstructed by overlaying changeset
/// old values (PK + changed columns) onto the current row (unchanged
/// columns are the same in old and new).
LoadedRow load_update_row(sqlite3* db, const std::string& table,
                          sqlite3_changeset_iter* iter, int ncol) {
    LoadedRow row;
    // The row is found by its primary key, wherever the table declares
    // it: the changeset says which of its columns are the key. Column 0
    // read as a rowid found another row, or none, in a table whose key
    // is not its first column or not an integer (Astra review,
    // 2026-12-15).
    unsigned char* is_key = nullptr;
    int key_columns = 0;
    if (sqlite3changeset_pk(iter, &is_key, &key_columns) != SQLITE_OK ||
        !is_key || key_columns != ncol) {
        return row;
    }
    std::vector<std::string> names;
    for (const auto& column : table_columns(db, table)) {
        if (!column.generated) names.push_back(column.name);
    }
    if (static_cast<int>(names.size()) != ncol) return row;
    std::string where;
    std::vector<sqlite3_value*> key;
    for (int i = 0; i < ncol; ++i) {
        if (!is_key[i]) continue;
        sqlite3_value* value = nullptr;
        sqlite3changeset_old(iter, i, &value);
        if (!value) return row;
        where += (key.empty() ? "" : " AND ") + quote_ident(names[static_cast<size_t>(i)]) +
                 " = ?";
        key.push_back(value);
    }
    if (key.empty()) return row;

    // Read current row from DB (= new state): the columns a changeset
    // carries, in its order. `SELECT *` has the generated ones among them.
    std::string sql = "SELECT " + writable_columns(db, table).names + " FROM main." +
                      quote_ident(table) + " WHERE " + where;
    sqlite3_stmt* stmt = nullptr;
    const int prepared = sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, nullptr);
    detail::StmtGuard guard(stmt);
    if (prepared != SQLITE_OK) return row;
    for (std::size_t i = 0; i < key.size(); ++i) {
        if (sqlite3_bind_value(stmt, static_cast<int>(i + 1), key[i]) != SQLITE_OK) {
            return row;
        }
    }

    // A row that is not there (or not in this shape) is not loaded: the
    // caller then reads what the changeset has, which answers "may
    // match" for a value it lacks.
    if (sqlite3_column_count(stmt) != ncol || !detail::step_row(stmt)) return row;
    row.new_values.resize(static_cast<size_t>(ncol));
    for (int i = 0; i < ncol; ++i) {
        row.new_values[static_cast<size_t>(i)] =
            sqlite3_value_to_value(sqlite3_column_value(stmt, i));
    }

    // Old = new, then overlay changeset old values for changed columns.
    row.old_values = row.new_values;
    for (int i = 0; i < ncol; ++i) {
        sqlite3_value* val = nullptr;
        sqlite3changeset_old(iter, i, &val);
        if (val) {
            row.old_values[static_cast<size_t>(i)] =
                sqlite3_value_to_value(val);
        }
    }
    return row;
}

/// VM execution context: provides column values for LoadCol.
struct VMContext {
    sqlite3_changeset_iter* iter;
    int op;   // SQLITE_INSERT, SQLITE_UPDATE, or SQLITE_DELETE
    bool use_new;  // true = LoadCol reads new values, false = old values

    /// Loaded full row for UPDATE with multi-column predicates.
    /// When set, LoadCol reads from here instead of the changeset.
    const LoadedRow* loaded = nullptr;
};

/// Read a LE uint16 from program at position pc. Advances pc.
uint16_t read_u16(const Program& p, size_t& pc) {
    uint16_t v = p[pc] | (p[pc+1] << 8);
    pc += 2;
    return v;
}

/// Read a LE int64 from program at position pc. Advances pc.
int64_t read_i64(const Program& p, size_t& pc) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(p[pc+i]) << (i*8);
    pc += 8;
    return static_cast<int64_t>(v);
}

/// Read a LE double from program at position pc. Advances pc.
double read_f64(const Program& p, size_t& pc) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(p[pc+i]) << (i*8);
    pc += 8;
    double d;
    std::memcpy(&d, &v, 8);
    return d;
}

/// Run a program against a changeset row context. Returns true if matched.
bool vm_run(const Program& prog, VMContext& ctx) {
    if (prog.empty()) return true;  // no program → conservative match

    std::vector<Value> stack;
    stack.reserve(8);
    size_t pc = 0;

    while (pc < prog.size()) {
        auto op = static_cast<VMOp>(prog[pc++]);
        switch (op) {
            case VMOp::LoadCol: {
                uint8_t col = prog[pc++];

                // If we have a loaded full row, use it directly.
                if (ctx.loaded) {
                    const auto& row = ctx.use_new
                        ? ctx.loaded->new_values
                        : ctx.loaded->old_values;
                    stack.push_back(col < row.size()
                        ? row[col] : Value{std::monostate{}});
                    break;
                }

                // Read directly from changeset.
                sqlite3_value* val = nullptr;
                if (ctx.op == SQLITE_INSERT) {
                    sqlite3changeset_new(ctx.iter, col, &val);
                } else if (ctx.op == SQLITE_DELETE) {
                    sqlite3changeset_old(ctx.iter, col, &val);
                } else if (ctx.op == SQLITE_UPDATE) {
                    // Single-column predicate path: try preferred direction,
                    // fall back to other. If neither has a value, bail.
                    if (ctx.use_new) {
                        sqlite3changeset_new(ctx.iter, col, &val);
                        if (!val) sqlite3changeset_old(ctx.iter, col, &val);
                    } else {
                        sqlite3changeset_old(ctx.iter, col, &val);
                        if (!val) sqlite3changeset_new(ctx.iter, col, &val);
                    }
                    if (!val) return true;  // conservative
                }
                stack.push_back(sqlite3_value_to_value(val));
                break;
            }
            case VMOp::ConstInt:
                stack.push_back(read_i64(prog, pc));
                break;
            case VMOp::ConstFloat:
                stack.push_back(read_f64(prog, pc));
                break;
            case VMOp::ConstStr: {
                uint16_t len = read_u16(prog, pc);
                stack.push_back(std::string(
                    reinterpret_cast<const char*>(&prog[pc]), len));
                pc += len;
                break;
            }
            case VMOp::ConstNull:
                stack.push_back(std::monostate{});
                break;
            case VMOp::ConstBlob: {
                uint32_t len = 0;
                for (int i = 0; i < 4; ++i)
                    len |= static_cast<uint32_t>(prog[pc+i]) << (i*8);
                pc += 4;
                stack.push_back(std::vector<uint8_t>(&prog[pc], &prog[pc+len]));
                pc += len;
                break;
            }
            case VMOp::Eq: case VMOp::Ne:
            case VMOp::Lt: case VMOp::Le:
            case VMOp::Gt: case VMOp::Ge: {
                auto b = stack.back(); stack.pop_back();
                auto a = stack.back(); stack.pop_back();
                // SQL: any comparison with NULL yields NULL.
                bool a_null = std::holds_alternative<std::monostate>(a);
                bool b_null = std::holds_alternative<std::monostate>(b);
                if (a_null || b_null) {
                    stack.push_back(std::monostate{});
                    break;
                }
                int cmp = compare_values(a, b);
                bool result;
                switch (op) {
                    case VMOp::Eq: result = cmp == 0; break;
                    case VMOp::Ne: result = cmp != 0; break;
                    case VMOp::Lt: result = cmp < 0; break;
                    case VMOp::Le: result = cmp <= 0; break;
                    case VMOp::Gt: result = cmp > 0; break;
                    case VMOp::Ge: result = cmp >= 0; break;
                    default: result = true; break;
                }
                stack.push_back(result ? std::int64_t{1} : std::int64_t{0});
                break;
            }
            case VMOp::IsNull: {
                auto v = stack.back(); stack.pop_back();
                stack.push_back(std::holds_alternative<std::monostate>(v)
                    ? std::int64_t{1} : std::int64_t{0});
                break;
            }
            case VMOp::IsNotNull: {
                auto v = stack.back(); stack.pop_back();
                stack.push_back(!std::holds_alternative<std::monostate>(v)
                    ? std::int64_t{1} : std::int64_t{0});
                break;
            }
            case VMOp::InList: {
                uint8_t count = prog[pc++];
                // Stack: [... value, list_item_0, ..., list_item_(count-1)]
                std::vector<Value> items(
                    stack.end() - count, stack.end());
                stack.resize(stack.size() - count);
                auto val = stack.back(); stack.pop_back();
                // SQL IN: NULL value → NULL. NULL in list → NULL if no match.
                if (std::holds_alternative<std::monostate>(val)) {
                    stack.push_back(std::monostate{});
                } else {
                    bool found = false;
                    bool has_null_item = false;
                    for (const auto& item : items) {
                        if (std::holds_alternative<std::monostate>(item)) {
                            has_null_item = true;
                        } else if (compare_values(val, item) == 0) {
                            found = true; break;
                        }
                    }
                    if (found) {
                        stack.push_back(std::int64_t{1});
                    } else if (has_null_item) {
                        stack.push_back(std::monostate{});
                    } else {
                        stack.push_back(std::int64_t{0});
                    }
                }
                break;
            }
            case VMOp::And: {
                // SQL three-valued AND:
                // false AND _ = false, _ AND false = false
                // true AND true = true
                // NULL AND true = NULL, true AND NULL = NULL
                // NULL AND NULL = NULL
                auto bv = stack.back(); stack.pop_back();
                auto av = stack.back(); stack.pop_back();
                bool a_null = std::holds_alternative<std::monostate>(av);
                bool b_null = std::holds_alternative<std::monostate>(bv);
                if (!a_null && std::get<std::int64_t>(av) == 0) {
                    stack.push_back(std::int64_t{0});  // false AND _ = false
                } else if (!b_null && std::get<std::int64_t>(bv) == 0) {
                    stack.push_back(std::int64_t{0});  // _ AND false = false
                } else if (a_null || b_null) {
                    stack.push_back(std::monostate{});  // NULL involved = NULL
                } else {
                    stack.push_back(std::int64_t{1});   // true AND true = true
                }
                break;
            }
            case VMOp::Or: {
                // SQL three-valued OR:
                // true OR _ = true, _ OR true = true
                // false OR false = false
                // NULL OR false = NULL, false OR NULL = NULL
                // NULL OR NULL = NULL
                auto bv = stack.back(); stack.pop_back();
                auto av = stack.back(); stack.pop_back();
                bool a_null = std::holds_alternative<std::monostate>(av);
                bool b_null = std::holds_alternative<std::monostate>(bv);
                if (!a_null && std::get<std::int64_t>(av) != 0) {
                    stack.push_back(std::int64_t{1});  // true OR _ = true
                } else if (!b_null && std::get<std::int64_t>(bv) != 0) {
                    stack.push_back(std::int64_t{1});  // _ OR true = true
                } else if (a_null || b_null) {
                    stack.push_back(std::monostate{});  // NULL involved = NULL
                } else {
                    stack.push_back(std::int64_t{0});   // false OR false = false
                }
                break;
            }
            case VMOp::Not: {
                auto v = stack.back(); stack.pop_back();
                if (std::holds_alternative<std::monostate>(v)) {
                    stack.push_back(std::monostate{});  // NOT NULL = NULL
                } else {
                    auto a = std::get<std::int64_t>(v);
                    stack.push_back(std::int64_t{a ? 0 : 1});
                }
                break;
            }
            case VMOp::True:
                stack.push_back(std::int64_t{1});
                break;
            case VMOp::Halt:
                goto done;
        }
    }
done:
    if (stack.empty()) return true;  // empty program → conservative
    return std::holds_alternative<std::int64_t>(stack.back()) &&
           std::get<std::int64_t>(stack.back()) != 0;
}

// ── Predicate index using VM programs ───────────────────────────

/// Per-(subscription, table) compiled program + relevant column set.
struct SubProgram {
    SubscriptionId sub_id;
    Program        program;       // empty = no predicates for this table → always affected
    /// The columns SQLite reads from this table to run the query
    /// (Narrowing::columns_read); nullopt = an UPDATE to any column may
    /// change the result.
    std::optional<std::set<int>> columns_used;
    bool needs_preload = false;   // true if program has multi-column predicates
};

/// The predicate index: maps table → list of compiled programs.
using ProgramIndex = NameMap<std::vector<SubProgram>>;

/// Table → the subscriptions that read it. A caller of notify() names a
/// table as it likes.
using TableSubscriptions = NameMap<std::set<SubscriptionId>>;

/// Evaluate a changeset against compiled VM programs.
/// Runs each program twice (old values, new values) per changeset row.
/// Returns the set of subscription IDs affected.
std::set<SubscriptionId> evaluate_changeset(
        sqlite3* db,
        const Changeset& data,
        const ProgramIndex& index,
        const TableSubscriptions& table_subs) {
    std::set<SubscriptionId> affected;
    if (data.empty()) return affected;

    auto fallback = [&] {
        for (const auto& [_, subs] : table_subs) affected.insert(subs.begin(), subs.end());
        return std::move(affected);
    };
    sqlite3_changeset_iter* iter = nullptr;
    int rc = sqlite3changeset_start(&iter,
        static_cast<int>(data.size()),
        const_cast<void*>(static_cast<const void*>(data.data())));
    if (rc != SQLITE_OK) return fallback();
    std::unique_ptr<sqlite3_changeset_iter, decltype(&sqlite3changeset_finalize)>
        guard(iter, sqlite3changeset_finalize);

    while ((rc = sqlite3changeset_next(iter)) == SQLITE_ROW) {
        const char* tbl = nullptr;
        int ncol = 0, cs_op = 0, indirect = 0;
        sqlite3changeset_op(iter, &tbl, &ncol, &cs_op, &indirect);
        if (!tbl) continue;

        std::string table_name(tbl);
        auto idx_it = index.find(table_name);

        // Subscriptions with no program for this table → check table_subs.
        auto ts_it = table_subs.find(table_name);
        if (ts_it == table_subs.end()) continue;

        if (idx_it == index.end()) {
            // No programs at all for this table → all subs are affected.
            for (auto sub_id : ts_it->second) {
                affected.insert(sub_id);
            }
            continue;
        }

        // For UPDATE, determine which columns changed.
        std::set<int> changed_cols;
        if (cs_op == SQLITE_UPDATE) {
            for (int col = 0; col < ncol; ++col) {
                sqlite3_value* val = nullptr;
                sqlite3changeset_new(iter, col, &val);
                if (val) changed_cols.insert(col);
            }
        }

        // Run each subscription's program.
        for (const auto& sp : idx_it->second) {
            if (affected.count(sp.sub_id)) continue;

            // For UPDATE: if the subscription's relevant columns don't
            // overlap with the changed columns, the result can't change.
            if (cs_op == SQLITE_UPDATE && sp.columns_used) {
                bool any_overlap = false;
                for (int col : changed_cols) {
                    if (sp.columns_used->count(col)) {
                        any_overlap = true;
                        break;
                    }
                }
                if (!any_overlap) continue;  // no relevant column changed
            }

            if (sp.program.empty()) {
                // No predicates for this table → always affected.
                affected.insert(sp.sub_id);
                continue;
            }

            VMContext ctx{iter, cs_op, false, nullptr};
            bool old_match = false, new_match = false;

            // For UPDATE with multi-column predicates, load the full
            // row from the DB to provide unchanged column values.
            LoadedRow loaded_row;
            if (cs_op == SQLITE_UPDATE && sp.needs_preload && db) {
                loaded_row = load_update_row(db, table_name, iter, ncol);
                if (!loaded_row.old_values.empty()) {
                    ctx.loaded = &loaded_row;
                }
            }

            // Run against old values (UPDATE, DELETE).
            if (cs_op == SQLITE_UPDATE || cs_op == SQLITE_DELETE) {
                ctx.use_new = false;
                old_match = vm_run(sp.program, ctx);
            }

            // Run against new values (INSERT, UPDATE).
            if (!old_match &&
                (cs_op == SQLITE_INSERT || cs_op == SQLITE_UPDATE)) {
                ctx.use_new = true;
                new_match = vm_run(sp.program, ctx);
            }

            if (old_match || new_match) {
                affected.insert(sp.sub_id);
            }
        }

        // Also check for subscriptions on this table with NO entry in
        // the program index (they have no predicates at all).
        for (auto sub_id : ts_it->second) {
            if (affected.count(sub_id)) continue;
            bool has_program = false;
            for (const auto& sp : idx_it->second) {
                if (sp.sub_id == sub_id) { has_program = true; break; }
            }
            if (!has_program) {
                affected.insert(sub_id);
            }
        }
    }

    if (rc != SQLITE_DONE) return fallback();
    return affected;
}

} // namespace sqlpipe::detail

// ── query_watch.cpp ─────────────────────────────────────────────

namespace sqlpipe {

struct QueryWatch::Impl {
    sqlite3* db = nullptr;
#ifdef SQLPIPE_HAVE_POSTGRES
#ifndef EMSCRIPTEN
    PGconn* pg = nullptr;
#endif
#endif
    detail::SchemaMap schema;

    struct Subscription {
        SubscriptionId               id;
        std::string                  sql;
        std::set<std::string>        tables;
        bool                         unbounded = false;
        detail::RAPtr                ra;        // relational algebra tree
        std::vector<detail::ResolvedPredicate> predicates;  // extracted filters
        // Table → the columns SQLite reads from it (query_reads); empty
        // unless the query is one narrowing is for (fully_accounted).
        detail::NameMap<detail::NameSet> columns_read;
        detail::StmtGuard            stmt;     // cached prepared statement
        std::vector<std::string>     columns;  // cached column names
        std::optional<std::uint64_t> result_hash;
        bool                         failed = false;
        // Row deltas (SubscribeOptions::deltas): the positions of the key
        // columns, and the rows last delivered to compare against.
        bool                         deltas = false;
        std::vector<std::size_t>     key;
        std::vector<std::vector<Value>> last_rows;
        // What the subscriber gave, kept to analyse and prepare the query
        // again when the schema changes (stage_analysis).
        std::vector<Value>           params;
        std::vector<std::string>     key_names;
        // The columns of the result last delivered.
        std::vector<std::string>     delivered_columns;
        // Whether the query reads, or may read, a database other than
        // main. What is attached under a name can be replaced by another
        // database with nothing to show for it, so such a query is
        // analysed and prepared again at every notify.
        bool                         elsewhere = false;
    };

    /// A query analysed and prepared against the schema as it is now.
    struct Analysed {
        std::set<std::string>        tables;
        bool                         unbounded = false;
        detail::RAPtr                ra;
        std::vector<detail::ResolvedPredicate> predicates;
        detail::NameMap<detail::NameSet> columns_read;
        detail::StmtGuard            stmt;
        std::vector<std::string>     columns;
        std::vector<std::size_t>     key;
        bool                         elsewhere = false;
    };

    using Row = std::vector<Value>;

    /// What changed between two results. With a key, rows are matched by
    /// it and a match whose other columns differ is `changed`; without
    /// one a row's identity is the whole row.
    static QueryDelta diff_rows(const std::vector<Row>& before,
                                const std::vector<Row>& after,
                                const std::vector<std::size_t>& key) {
        auto key_of = [&](const Row& row) {
            if (key.empty()) return row;
            Row k;
            k.reserve(key.size());
            for (auto i : key) k.push_back(row[i]);
            return k;
        };
        // Rows last delivered, by key. A key that repeats is matched one
        // for one, in order.
        std::map<Row, std::deque<const Row*>> old_rows;
        for (const auto& row : before) old_rows[key_of(row)].push_back(&row);

        QueryDelta delta;
        for (const auto& row : after) {
            auto it = old_rows.find(key_of(row));
            if (it == old_rows.end() || it->second.empty()) {
                delta.added.push_back(row);
                continue;
            }
            const Row* old = it->second.front();
            it->second.pop_front();
            if (*old != row) delta.changed.emplace_back(*old, row);
        }
        // What was not matched is gone. Report in the order it was delivered.
        std::set<const Row*> unmatched;
        for (const auto& [k, rows] : old_rows) {
            unmatched.insert(rows.begin(), rows.end());
        }
        for (const auto& row : before) {
            if (unmatched.contains(&row)) delta.removed.push_back(row);
        }
        return delta;
    }
    bool sqlite_is_not_the_engine() const {
#ifdef SQLPIPE_HAVE_POSTGRES
#ifndef EMSCRIPTEN
        return pg != nullptr;
#endif
#endif
        return false;
    }

    std::map<SubscriptionId, Subscription> subscriptions;
    // Reverse index: table name → subscription IDs that depend on it.
    detail::TableSubscriptions table_subs;
    // Program index: table → compiled VM programs per subscription.
    detail::ProgramIndex prog_index;
    // New registrations wait here until a whole evaluation succeeds.
    // A failed notify owes all subscriptions, even when allocation fails.
    std::set<SubscriptionId> pending;
    SubscriptionId next_sub_id = 1;
    std::vector<QueryFailure> failures;

    using State = machine::NotifyState;
    using Event = machine::NotifyEvent;
    using Command = machine::NotifyCmdKind;
    State state = machine::notify_initial_state;
    machine::NotifyVars lifecycle;

    [[noreturn]] void refuse(Event event) const {
        throw Error(ErrorCode::InvalidState,
                    std::string("query watch cannot ") + machine::event_name(event) +
                    " while " + machine::notify_state_name(state));
    }

    bool permits(Event event) const noexcept {
        return machine::notify_step(state, lifecycle, event, {}, *this).transition !=
               machine::NotifyTransition::none;
    }

    // Install only a step accepted by machines/notify.yaml. Its inline
    // commands and variables require no allocation, including on faults.
    std::optional<Command> transition(Event event, const machine::NotifyInput& facts = {}) {
        const auto step = machine::notify_step_traced(state, lifecycle, event, facts, *this);
        static_assert(decltype(step.cmds){}.size() == 1, "notify executes one command per step");
        if (step.transition == machine::NotifyTransition::none) refuse(event);
        state = step.next;
        lifecycle = step.vars;
        if (step.cmd_count == 0) return std::nullopt;
        return step.cmds.front().kind;
    }

    struct Registration {
        Impl& watch;
        int exceptions = std::uncaught_exceptions();
        explicit Registration(Impl& watch) : watch(watch) {
            watch.transition(Event::register_query);
        }
        ~Registration() {
            watch.transition(std::uncaught_exceptions() > exceptions
                                 ? Event::registration_failed : Event::registered);
        }
    };

    // ── A schema that changes under its subscriptions ───────────────
    //
    // What a subscription knows of its query was all read from the
    // schema: the tables and columns it reads, where a compared column
    // sits in a changeset, the result's column names, the prepared
    // statement. ALTER TABLE (the application's, or a replica adopting
    // its master's schema) made each of them stale at once, and none of
    // them said so: `SELECT *` went on delivering the old column names,
    // or nothing, since the rows had not changed (Astra review,
    // 2026-12-15).
    //
    // Rule: every notify first asks SQLite whether the schema is the one
    // the subscriptions were analysed under (its schema cookie, which any
    // DDL moves). If not, every subscription is analysed and prepared
    // again, all or none, and every one is evaluated; a result whose
    // column names changed is delivered though its rows did not. A query
    // the new schema cannot prepare makes notify throw QueryFailed, each
    // time, until it is unsubscribed.
    //
    // The schema is every database's: a temporary table hides the main
    // one of its name, and a query may read an attached database, whose
    // DDL moved neither main's cookie nor temp's.
    //
    // A notify is one reading of the database. The schema asked about,
    // the statements prepared and the rows read must be of one moment,
    // or a delivery carries one schema's column names over another's
    // rows when a second connection commits in between. So the whole
    // notify runs in one read transaction where it can start one, and
    // in any case asks for the schema again after evaluating and starts
    // over if it moved.
    //
    // ── A notify happens whole or not at all ────────────────────────
    //
    // A notify changes what the subscriptions are held to be: how each
    // query is analysed and prepared, the schema that analysis is of,
    // which subscriptions are owed an evaluation, and what each was last
    // told. It used to change them one at a time, between steps that can
    // fail: reading the schema, preparing, evaluating, ending the read
    // transaction. Each step that failed left the rest half done, and
    // each was found apart (Astra reviews, 2026-12-15): a schema rebuild
    // installed and then rolled back under the old schema's number; a
    // notification lost because reading the schema failed before anyone
    // was marked owed; a COMMIT that did not happen, unnoticed, after the
    // results were already published, so every later notify read the
    // same old snapshot.
    //
    // Rule: evaluate_invalidated is the one place a notify changes this
    // state, and it does so in three steps.
    //   1. stage(): everything that can fail. It reads the subscriptions
    //      and writes only to a Staged value.
    //   2. ReadSnapshot::close(): release the read statements and check the result.
    //   3. publish(): the staged state is moved in. It cannot fail.
    // A failure anywhere before 3 throws away what was staged, releases the
    // read snapshot, and marks every subscription owed, which is
    // never fewer than were owed before. The caller gets the error, and
    // the next notify, whatever tables it names, evaluates them all.
    // stage() is a const member, so that it writes none of this state is
    // the compiler's to hold, not a reader's.
    using SchemaCookie = detail::SchemaGeneration;
    std::optional<SchemaCookie> analysed_under;
    // SQLite numbers a schema, and gives the number back when a
    // transaction that changed the schema rolls back: the next change is
    // then numbered as the lost one was. So a number first seen inside a
    // transaction this did not start says less than it seems. While this
    // is set, the analysis is of such a schema, this is a hash of that
    // schema's text, and the text is compared as well as the number,
    // until a notify reads the same schema committed.
    std::optional<std::uint64_t> unsettled;

    SchemaCookie schema_cookie() const { return detail::schema_generation(db); }

    /// A hash of every database's schema as written.
    std::uint64_t schema_text() const {
        std::uint64_t h = detail::kFnv64Offset;
        for (const auto& [database, file, version] : schema_cookie()) {
            detail::hash_value(h, Value{database});
            detail::hash_value(h, Value{file});
            auto rows = detail::prepare(db,
                ("SELECT type, name, sql FROM " + detail::quote_ident(database) +
                 ".sqlite_master").c_str());
            const int columns = sqlite3_column_count(rows.get());
            while (detail::step_row(rows.get())) {
                detail::fnv64_byte(h, 0xFF);
                for (int i = 0; i < columns; ++i) {
                    detail::hash_value(h, detail::to_value(sqlite3_column_value(rows.get(), i)));
                }
            }
        }
        return h;
    }

    // Each schema-version statement opens a read transaction on its
    // database. Keep the statement at SQLITE_ROW to pin that snapshot.
    // Resetting or finalizing the statement does not step SQL, so a
    // caller's held progress cancellation cannot stop us releasing it.
    struct ReadSnapshot {
        std::vector<detail::StmtGuard> readers;
        SchemaCookie generation;

        void open(sqlite3* db) {
            generation = detail::schema_generation(db, &readers);
        }

        void discard() noexcept {
            readers.clear();
        }

        void close() {
            int error = SQLITE_OK;
            for (const auto& reader : readers) {
                const int rc = sqlite3_reset(reader.get());
                if (error == SQLITE_OK) error = rc;
            }
            discard();
            if (error != SQLITE_OK) {
                throw Error(ErrorCode::QueryFailed,
                            std::string("subscriptions: releasing read snapshot: ") + sqlite3_errstr(error));
            }
        }
    };

    /// How often a notify starts over because the schema moved while it
    /// evaluated, before it says so instead.
    static constexpr int kSchemaRetries = 3;

    Analysed analyse(const detail::SchemaMap& schema, const std::string& sql,
                     const std::vector<Value>& params,
                     const std::vector<std::string>& key_names) const {
        Analysed a;
        a.tables = analyze_query(schema, sql, a.ra, a.predicates, a.columns_read,
                                 a.elsewhere, a.unbounded);
        if (!params.empty() ||
            !detail::comparisons_are_necessary(sql, a.ra.get())) {
            // The predicates were extracted from text whose placeholders have
            // no value yet, or the query's shape lets a row that fails one
            // still change the result (T127). Without them the subscription
            // is re-evaluated on any change to a table it reads, which is
            // always correct.
            a.ra.reset();
            a.predicates.clear();
        }
        // Prepare statement once and cache column names. Bindings last as
        // long as the statement, across every reset.
        try {
            a.stmt = detail::prepare(db, sql.c_str());
            detail::bind_values(db, a.stmt.get(), params);
        } catch (const Error& e) {
            throw Error(ErrorCode::QueryFailed, e.what());
        }
        int ncols = sqlite3_column_count(a.stmt.get());
        a.columns.reserve(static_cast<std::size_t>(ncols));
        for (int i = 0; i < ncols; ++i) {
            const char* name = sqlite3_column_name(a.stmt.get(), i);
            a.columns.push_back(name ? name : "");
        }
        for (const auto& name : key_names) {
            auto at = std::find(a.columns.begin(), a.columns.end(), name);
            if (at == a.columns.end()) {
                throw Error(ErrorCode::QueryFailed,
                            "subscription key column not in the result: " + name);
            }
            a.key.push_back(static_cast<std::size_t>(at - a.columns.begin()));
        }
        return a;
    }

    void adopt(Subscription& sub, Analysed a) noexcept {
        sub.tables = std::move(a.tables);
        sub.unbounded = a.unbounded;
        sub.ra = std::move(a.ra);
        sub.predicates = std::move(a.predicates);
        sub.columns_read = std::move(a.columns_read);
        sub.stmt = std::move(a.stmt);
        sub.columns = std::move(a.columns);
        sub.key = std::move(a.key);
        sub.elsewhere = a.elsewhere;
    }

    /// What a notify would make of the subscriptions, apart from them
    /// until publish() moves it in.
    struct Staged {
        /// The schema this was read under and whether that is settled
        /// (see `unsettled`); neither is asked on the Postgres engine.
        std::optional<SchemaCookie> generation;
        std::optional<std::uint64_t> unsettled;
        /// Every subscription analysed and prepared again, when the
        /// schema is not the one the installed analysis is of.
        bool reanalysed = false;
        bool schema_changed = false;
        detail::SchemaMap schema;
        std::map<SubscriptionId, Analysed> analysis;
        detail::TableSubscriptions table_subs;
        detail::ProgramIndex prog_index;
        /// What each subscription whose answer changed is now told.
        struct Told {
            SubscriptionId id;
            std::uint64_t hash;
            std::vector<std::string> columns;
            std::optional<std::vector<Row>> rows;  // kept for a delta subscription
        };
        std::vector<Told> told;
        std::vector<QueryResult> results;
        std::vector<QueryFailure> failures;
    };

    /// Analyse and prepare every subscription again, all or none, into
    /// `staged`.
    void stage_analysis(Staged& staged) const {
        staged.schema = detail::build_schema_map(db);
        for (const auto& [id, sub] : subscriptions) {
            try {
                staged.analysis.emplace(
                    id, analyse(staged.schema, sub.sql, sub.params, sub.key_names));
            } catch (const Error& e) {
                throw Error(ErrorCode::QueryFailed,
                            "subscription " + std::to_string(id) +
                            " no longer runs after a schema change (" + e.what() +
                            "): " + sub.sql);
            }
        }
        for (const auto& [id, a] : staged.analysis) {
            if (!a.unbounded) {
                for (const auto& table : a.tables) staged.table_subs[table].insert(id);
            }
        }
        index_programs(staged.schema, staged.analysis, staged.prog_index);
        staged.reanalysed = true;
    }

    /// The compiled programs of each table's subscriptions. `analyses`
    /// maps an id to a Subscription or an Analysed.
    template <typename Analyses>
    static void index_programs(const detail::SchemaMap& schema, const Analyses& analyses,
                               detail::ProgramIndex& index) {
        index.clear();
        for (const auto& [id, sub] : analyses) {
            if (sub.unbounded) continue;
            for (const auto& table : sub.tables) {
                auto cr = detail::compile_predicates(
                    sub.predicates, table);
                std::optional<std::set<int>> cols;
                if (auto read = sub.columns_read.find(table);
                    read != sub.columns_read.end()) {
                    cols = detail::Narrowing::columns_read(schema, table, read->second);
                }
                index[table].push_back(
                    {id, std::move(cr.program), std::move(cols),
                     cr.needs_preload});
            }
        }
    }

    /// Remove a registration, including any indexes installed before an
    /// allocation failed. Cancellation and registration cleanup cannot allocate.
    void erase_subscription(SubscriptionId id) noexcept {
        auto it = subscriptions.find(id);
        if (it == subscriptions.end()) return;
        for (const auto& table : it->second.tables) {
            if (auto at = table_subs.find(table); at != table_subs.end()) {
                at->second.erase(id);
                if (at->second.empty()) table_subs.erase(at);
            }
            if (auto at = prog_index.find(table); at != prog_index.end()) {
                std::erase_if(at->second, [id](const auto& p) { return p.sub_id == id; });
                if (at->second.empty()) prog_index.erase(at);
            }
        }
        pending.erase(id);
        subscriptions.erase(it);
    }

    void register_subscription(Subscription sub, const detail::SchemaMap* latest) {
        const auto id = sub.id;
        auto it = subscriptions.emplace(id, std::move(sub)).first;
        try {
            if (!it->second.unbounded) {
                for (const auto& table : it->second.tables) table_subs[table].insert(id);
            }
            pending.insert(id);
            if (latest) {
                detail::ProgramIndex index;
                index_programs(*latest, subscriptions, index);
                prog_index = std::move(index);
            }
        } catch (...) {
            erase_subscription(id);
            throw;
        }
    }

    /// Analyze a subscription query using the RA transform.
    /// Returns table dependencies and extracts predicates.
    std::set<std::string> analyze_query(const detail::SchemaMap& schema,
                                        const std::string& sql,
                                        detail::RAPtr& ra_out,
                                        std::vector<detail::ResolvedPredicate>& preds_out,
                                        detail::NameMap<detail::NameSet>& columns_out,
                                        bool& elsewhere_out, bool& unbounded) const {
        ra_out = detail::sql_to_ra(sql, schema);
        std::set<std::string> tables;

        if (ra_out) {
            ra_out->collect_tables(tables);
            // After optimization, predicates are pushed to leaf Filters.
            // Collect them all for changeset checking.
            detail::collect_predicates(ra_out.get(), preds_out);
        }
        // RA can represent the outer SELECT while omitting dependencies
        // inside scalar subqueries, expressions and nested subqueries.
        // SQLite's authorizer sees every read; union those tables even
        // when RA analysis succeeded, so a write that touches only an
        // inner table still invalidates.
        auto reads = detail::query_reads(db, sql);
        if (reads.rc != SQLITE_OK) {
            throw Error(ErrorCode::QueryFailed, "subscription query: " + reads.error);
        }
        tables.insert(reads.tables.begin(), reads.tables.end());
        elsewhere_out = reads.other_database ||
            std::any_of(reads.unplaced.begin(), reads.unplaced.end(),
                        [&](const auto& table) { return schema.shadowed.contains(table); });
        if (!detail::functions_are_pure(db, reads)) {
            // Evaluate on every notification while healthy. Retain the
            // known dependencies to tell when a failed query is invalidated.
            unbounded = true;
            ra_out.reset();
            preds_out.clear();
            return tables;
        }
        if (detail::fully_accounted(sql, schema, reads)) {
            columns_out = std::move(reads.columns);
        } else {
            // Not a query narrowing is for: re-evaluated on any change to
            // a table it reads.
            ra_out.reset();
            preds_out.clear();
        }
        return tables;
    }

    struct LocalQueryError : Error {
        using Error::Error;
    };

#ifdef SQLPIPE_HAVE_POSTGRES
#ifndef EMSCRIPTEN
    std::pair<QueryResult, std::uint64_t> evaluate_query_pg(const Subscription& sub) const {
        QueryResult result;
        result.id = sub.id;
        std::unique_ptr<PGresult, decltype(&PQclear)> response(
            PQexec(pg, sub.sql.c_str()), PQclear);
        auto* r = response.get();
        if (PQresultStatus(r) != PGRES_TUPLES_OK) {
            const auto* sqlstate = r ? PQresultErrorField(r, PG_DIAG_SQLSTATE) : nullptr;
            if (sqlstate && std::string_view(sqlstate).starts_with("22") &&
                PQtransactionStatus(pg) == PQTRANS_IDLE) {
                throw LocalQueryError(ErrorCode::PostgresError,
                                      std::string("subscribe query: ") + PQresultErrorMessage(r));
            }
            throw Error(ErrorCode::PostgresError,
                        std::string("subscribe query: ") + PQresultErrorMessage(r));
        }
        int ncols = PQnfields(r);
        // The names of this answer, not of the first one.
        result.columns.reserve(static_cast<size_t>(ncols));
        for (int i = 0; i < ncols; ++i) {
            const char* name = PQfname(r, i);
            result.columns.push_back(name ? name : "");
        }
        std::uint64_t h = detail::kFnv64Offset;
        int nt = PQntuples(r);
        for (int i = 0; i < nt; ++i) {
            detail::fnv64_byte(h, 0xFF);
            std::vector<Value> row;
            row.reserve(static_cast<size_t>(ncols));
            for (int j = 0; j < ncols; ++j) {
                if (PQgetisnull(r, i, j)) {
                    row.emplace_back(std::monostate{});
                } else {
                    row.emplace_back(std::string(PQgetvalue(r, i, j)));
                }
                detail::hash_value(h, row.back());
            }
            result.rows.push_back(std::move(row));
        }
        return {std::move(result), h};
    }
#endif
#endif

    // Evaluate a subscription query with the statement and column names
    // of one analysis of it. Returns the result and its hash.
    std::pair<QueryResult, std::uint64_t> evaluate_query(
            const Subscription& sub, sqlite3_stmt* stmt,
            const std::vector<std::string>& columns) const {
#ifdef SQLPIPE_HAVE_POSTGRES
#ifndef EMSCRIPTEN
        if (pg) return evaluate_query_pg(sub);
#endif
#endif
        QueryResult result;
        result.id = sub.id;
        result.columns = columns;

        // The column names are part of the answer: after ALTER TABLE the
        // same rows under other names are another result.
        std::uint64_t h = detail::kFnv64Offset;
        for (const auto& name : columns) {
            detail::hash_value(h, Value{name});
        }
        struct ResetStatement {
            sqlite3_stmt* stmt;
            ~ResetStatement() { sqlite3_reset(stmt); }
        } reset{stmt};
        int ncols = static_cast<int>(columns.size());
        // SQLPIPE_EVAL_STEP_CHECK: a step that fails throws, so a partial
        // result is never returned, and the caller leaves result_hash
        // unchanged because the hash is stored after this returns.
        auto step = [&] {
            try {
                return detail::step_row(stmt, ErrorCode::QueryFailed, "subscription query: ");
            } catch (const detail::SqliteStepError& e) {
                // SQL execution errors such as malformed JSON, integer
                // overflow, or a function error are local. Connection,
                // transaction and schema errors abort the batch.
                if (e.sqlite_code != SQLITE_ERROR && e.sqlite_code != SQLITE_MISMATCH) throw;
                throw LocalQueryError(e.code(), e.what());
            }
        };
        while (step()) {
            detail::fnv64_byte(h, 0xFF);  // row separator
            std::vector<Value> row;
            row.reserve(static_cast<std::size_t>(ncols));
            for (int i = 0; i < ncols; ++i) {
                row.push_back(detail::to_value(
                    sqlite3_column_value(stmt, i)));
                detail::hash_value(h, row.back());
            }
            result.rows.push_back(std::move(row));
        }
        return {std::move(result), h};
    }

    enum class Invalidation { Tables, All, Registration };

    /// A notify, whole or not at all: see "A notify happens whole or not
    /// at all" above.
    std::vector<QueryResult> evaluate_invalidated(
            const std::set<std::string>& affected,
            const Changeset* changeset = nullptr,
            Invalidation invalidation = Invalidation::Tables,
            std::vector<SubscriptionNotificationFailure>* notifications = nullptr) {
        const bool versioned = db && !sqlite_is_not_the_engine() && !subscriptions.empty();
        const bool acquire = versioned && sqlite3_get_autocommit(db) != 0;
        const auto start = transition(Event::evaluate, {.acquire = acquire});
        Staged staged;
        ReadSnapshot snapshot;
        try {
            // At most one diagnostic per subscription per reading. Reserve
            // before evaluation so callback exceptions can be recorded
            // without allocating or halting delivery of the current batch.
            if (notifications) {
                notifications->reserve(notifications->size() + subscriptions.size());
            }
            if (start == Command::acquire_read) {
                snapshot.open(db);
                transition(Event::acquired);
            }
            staged = stage(affected, changeset, versioned, acquire ? &snapshot : nullptr, invalidation);
            if (versioned && (sqlite3_get_autocommit(db) != 0) != acquire) {
                // A SQL function can begin its own transaction. SQLite can
                // also abort a caller's transaction on its own.
                throw Error(ErrorCode::QueryFailed,
                            "subscriptions: the application's transaction changed during evaluation");
            }
            if (transition(Event::staged) == Command::release_read) {
                snapshot.close();
                transition(Event::ended);
            }
        } catch (...) {
            if (transition(Event::fault) == Command::discard_read) snapshot.discard();
            transition(Event::recovered);
            throw;
        }
        auto results = publish(std::move(staged));
        transition(Event::published);
        return results;
    }

    /// Everything a notify does that can fail. It is const, and so is
    /// all it calls: the compiler refuses a write to the subscriptions,
    /// to what is owed or to the schema held from anywhere in it.
    Staged stage(const std::set<std::string>& affected, const Changeset* changeset,
                 bool versioned, ReadSnapshot* snapshot, Invalidation invalidation) const {
        for (int attempt = 0;; ++attempt) {
            Staged staged;
            if (versioned) {
                staged.generation = snapshot ? std::move(snapshot->generation) : schema_cookie();
                bool current = analysed_under == staged.generation;
                std::optional<std::uint64_t> text;
                if (current && unsettled) {
                    text = schema_text();
                    current = *text == *unsettled;
                }
                const bool elsewhere = std::any_of(
                    subscriptions.begin(), subscriptions.end(),
                    [](const auto& entry) { return entry.second.elsewhere; });
                staged.schema_changed = !current;
                if (!current || elsewhere) stage_analysis(staged);
                // A schema read in the caller's transaction may yet be
                // rolled back; one read in ours is committed.
                if (snapshot) {
                    staged.unsettled.reset();
                } else if (!current) {
                    staged.unsettled = text ? *text : schema_text();
                } else {
                    staged.unsettled = unsettled;
                }
            }
            const auto owed = owed_now(affected, staged.reanalysed ? nullptr : changeset,
                                       invalidation, staged.schema_changed, staged.reanalysed);
            for (auto id : owed) {
                auto it = subscriptions.find(id);
                if (it == subscriptions.end()) continue;
                const auto& sub = it->second;
                const Analysed* fresh =
                    staged.reanalysed ? &staged.analysis.at(id) : nullptr;

                QueryResult result;
                std::uint64_t hash;
                try {
                    auto evaluated = evaluate_query(
                        sub, fresh ? fresh->stmt.get() : sub.stmt.get(),
                        fresh ? fresh->columns : sub.columns);
                    result = std::move(evaluated.first);
                    hash = evaluated.second;
                } catch (const LocalQueryError& e) {
                    // Ask the machine for the failure's scope without
                    // installing a state or mutating the published watch.
                    const auto step = machine::notify_step_traced(
                        state, lifecycle, Event::query_failed, {}, *this);
                    if (step.cmd_count == 0 ||
                        step.cmds.front().kind != Command::record_query_failure) throw;
                    staged.failures.push_back({id, e.what(), std::current_exception()});
                    continue;
                }
                if (hash == sub.result_hash) continue;
                Staged::Told told{id, hash, result.columns, std::nullopt};
                if (sub.deltas) {
                    if ((sub.result_hash || sub.failed) && sub.delivered_columns != result.columns) {
                        // Rows of another shape are other rows: every one
                        // delivered before is gone, and these are new.
                        QueryDelta all;
                        all.removed = sub.last_rows;
                        all.added = result.rows;
                        result.delta = std::move(all);
                    } else {
                        result.delta = diff_rows(sub.last_rows, result.rows,
                                                 fresh ? fresh->key : sub.key);
                    }
                    told.rows = result.rows;
                }
                staged.told.push_back(std::move(told));
                staged.results.push_back(std::move(result));
            }
            if (staged.generation && schema_cookie() != *staged.generation) {
                // Another connection changed the schema while this read
                // it. Nothing is published; everything owed stays owed.
                if (attempt == kSchemaRetries) {
                    throw Error(ErrorCode::QueryFailed,
                                "subscriptions: the schema changed during every evaluation");
                }
                if (snapshot) {
                    snapshot->close();
                    snapshot->open(db);
                }
                continue;
            }
            return staged;
        }
    }

    /// Move a staged notify in. Moves and nothing else, so that it cannot
    /// fail part way: every id here was a subscription when stage() read
    /// it, and nothing has run since.
    std::vector<QueryResult> publish(Staged&& staged) noexcept {
        if (staged.reanalysed) {
            schema = std::move(staged.schema);
            for (auto& [id, a] : staged.analysis) {
                if (auto it = subscriptions.find(id); it != subscriptions.end()) {
                    adopt(it->second, std::move(a));
                }
            }
            table_subs = std::move(staged.table_subs);
            prog_index = std::move(staged.prog_index);
        }
        for (auto& told : staged.told) {
            auto it = subscriptions.find(told.id);
            if (it == subscriptions.end()) continue;
            auto& sub = it->second;
            sub.result_hash = told.hash;
            sub.failed = false;
            sub.delivered_columns = std::move(told.columns);
            if (told.rows) sub.last_rows = std::move(*told.rows);
        }
        if (staged.generation) {
            analysed_under = std::move(staged.generation);
            unsettled = staged.unsettled;
        }
        for (const auto& failure : staged.failures) {
            auto& sub = subscriptions.find(failure.id)->second;
            sub.result_hash.reset();
            sub.failed = true;
        }
        failures = std::move(staged.failures);
        pending.clear();
        return std::move(staged.results);
    }

    /// The subscriptions this notify must evaluate: those already owed
    /// and those it invalidates.
    std::set<SubscriptionId> owed_now(const std::set<std::string>& affected,
                                      const Changeset* changeset, Invalidation invalidation,
                                      bool schema_changed, bool reanalysed) const {
        if (invalidation == Invalidation::All || schema_changed || lifecycle.owe_all) {
            std::set<SubscriptionId> owed;
            for (const auto& [id, _] : subscriptions) owed.insert(id);
            return owed;
        }
        std::set<SubscriptionId> owed = pending;
        if (invalidation == Invalidation::Registration) return owed;
        // Healthy queries with unbounded dependencies run on every
        // notify. Failed queries retry on a known dependency change,
        // bypassing predicate narrowing until they have recovered.
        for (const auto& [id, sub] : subscriptions) {
            if (sub.failed) {
                if (std::any_of(sub.tables.begin(), sub.tables.end(), [&](const auto& table) {
                        if (!db) return affected.contains(table);
                        return std::any_of(affected.begin(), affected.end(), [&](const auto& name) {
                            return detail::same_name(name, table);
                        });
                    })) owed.insert(id);
            } else if (reanalysed || sub.unbounded || sub.tables.empty()) {
                owed.insert(id);
            }
        }
        if (reanalysed) return owed;
        if (changeset && !changeset->empty() && !prog_index.empty()) {
            // VM evaluation: iterate changeset once, run compiled
            // programs for each subscription.
            auto ids = detail::evaluate_changeset(db, *changeset, prog_index, table_subs);
            for (const auto id : ids) {
                if (!subscriptions.find(id)->second.failed) owed.insert(id);
            }
            return owed;
        }
        // No changeset or no predicates — table-level invalidation.
#ifdef SQLPIPE_HAVE_POSTGRES
#ifndef EMSCRIPTEN
        if (pg && affected.empty()) {
            for (const auto& [id, sub] : subscriptions) {
                if (!sub.failed) owed.insert(id);
            }
            return owed;
        }
#endif
#endif
        for (const auto& table : affected) {
            auto it = table_subs.find(table);
            if (it != table_subs.end()) owed.insert(it->second.begin(), it->second.end());
        }
        return owed;
    }
};

QueryWatch::QueryWatch(sqlite3* db)
    : impl_(std::make_unique<Impl>()) {
    impl_->db = db;
}

#ifndef EMSCRIPTEN
QueryWatch::QueryWatch(PGconn* conn)
    : impl_(std::make_unique<Impl>()) {
#ifdef SQLPIPE_HAVE_POSTGRES
    impl_->pg = conn;
    // Postgres names are exact: "Users" and users are two tables. With
    // SQLite's rule here a notify for one re-ran the other's queries and
    // left its own alone (Astra review, 2026-12-14).
    impl_->table_subs = detail::TableSubscriptions(detail::NameLess{.exact = true});
    impl_->prog_index = detail::ProgramIndex(detail::NameLess{.exact = true});
#else
    (void)conn;
    throw Error(ErrorCode::PostgresError,
                "sqlpipe built without Postgres support (-DSQLPIPE_HAVE_POSTGRES)");
#endif
}
#endif

QueryWatch::~QueryWatch() = default;
QueryWatch::QueryWatch(QueryWatch&&) noexcept = default;
QueryWatch& QueryWatch::operator=(QueryWatch&&) noexcept = default;

SubscriptionId QueryWatch::subscribe(const std::string& sql) {
    return subscribe(sql, SubscribeOptions{});
}

namespace {

/// The Postgres tables a query's FROM names may mean. Postgres folds a
/// name written without quotes to lower case and keeps a quoted one as
/// written, and the parsed query no longer says which it was. A name with
/// no upper-case letter is the same either way. Another is looked for in
/// the text: `"Users"` there means the table Users, the bare word (in any
/// case) means users, and a text this scan cannot be sure of (a backslash
/// or dollar quoting, which it does not follow) means both. Too many
/// names costs a re-evaluation; one too few is a missed update.
[[maybe_unused]] std::set<std::string> postgres_tables(const std::string& sql,
                                      const std::set<std::string>& parsed) {
    auto lower = [](std::string name) {
        for (char& c : name) {
            if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + ('a' - 'A'));
        }
        return name;
    };
    detail::NameSet quoted(detail::NameLess{.exact = true});
    detail::NameSet bare;
    bool unsure = sql.find('\\') != std::string::npos ||
                  sql.find('$') != std::string::npos;
    auto is_word = [](char c) {
        return std::isalnum(static_cast<unsigned char>(c)) || c == '_' ||
               static_cast<unsigned char>(c) >= 0x80;
    };
    for (std::size_t i = 0; !unsure && i < sql.size();) {
        char c = sql[i];
        if (c == '\'' || c == '"') {
            std::string body;
            bool closed = false;
            for (++i; i < sql.size(); ++i) {
                if (sql[i] == c) {
                    if (i + 1 < sql.size() && sql[i + 1] == c) ++i;
                    else { closed = true; break; }
                }
                body += sql[i];
            }
            ++i;
            if (!closed) unsure = true;
            if (c == '"') quoted.insert(std::move(body));
        } else if (c == '-' && i + 1 < sql.size() && sql[i + 1] == '-') {
            while (i < sql.size() && sql[i] != '\n') ++i;
        } else if (c == '/' && i + 1 < sql.size() && sql[i + 1] == '*') {
            // Postgres nests block comments; this scan does not.
            unsure = true;
        } else if (is_word(c)) {
            std::string word;
            for (; i < sql.size() && is_word(sql[i]); ++i) word += sql[i];
            bare.insert(std::move(word));
        } else {
            ++i;
        }
    }
    std::set<std::string> tables;
    for (const auto& name : parsed) {
        const std::string folded = lower(name);
        if (folded == name) {
            tables.insert(name);
            continue;
        }
        const bool as_quoted = unsure || quoted.count(name) != 0;
        const bool as_bare = unsure || bare.count(name) != 0;
        if (as_quoted || !as_bare) tables.insert(name);
        if (as_bare || !as_quoted) tables.insert(folded);
    }
    return tables;
}

} // namespace

#ifdef SQLPIPE_HAVE_POSTGRES
#ifndef EMSCRIPTEN
namespace {

/// Whether every name is that of a stored table, and of nothing else, in
/// whatever schema: a view, a materialised view, a foreign or a
/// partitioned table of the name means a query that names it may read
/// rows a notify for that name does not cover, and so does a table
/// others inherit from, whose rows include its children's.
bool postgres_stored_tables(PGconn* pg, const std::set<std::string>& names) {
    for (const auto& name : names) {
        const char* values[1] = {name.c_str()};
        PGresult* r = PQexecParams(pg,
            "SELECT count(*) FILTER (WHERE c.relkind = 'r') > 0 "
            "   AND count(*) FILTER (WHERE c.relkind <> 'r' OR EXISTS ("
            "         SELECT 1 FROM pg_catalog.pg_inherits i "
            "         WHERE i.inhparent = c.oid)) = 0 "
            "FROM pg_catalog.pg_class c "
            "WHERE c.relname = $1 AND c.relkind IN ('r', 'p', 'v', 'm', 'f')",
            1, nullptr, values, nullptr, nullptr, 0);
        const bool stored = PQresultStatus(r) == PGRES_TUPLES_OK &&
                            PQntuples(r) == 1 && PQgetvalue(r, 0, 0)[0] == 't';
        PQclear(r);
        if (!stored) return false;
    }
    return true;
}

} // namespace
#endif
#endif

SubscriptionId QueryWatch::subscribe(const std::string& sql,
                                     std::vector<Value> params) {
    SubscribeOptions options;
    options.params = std::move(params);
    return subscribe(sql, std::move(options));
}

SubscriptionId QueryWatch::subscribe(const std::string& sql,
                                     SubscribeOptions options) {
    Impl::Registration exclusive(*impl_);
    return register_query(sql, std::move(options));
}

SubscriptionId QueryWatch::register_query(const std::string& sql,
                                          SubscribeOptions options) {
    auto& params = options.params;
#ifdef SQLPIPE_HAVE_POSTGRES
#ifndef EMSCRIPTEN
    if (impl_->pg && !impl_->db) {
        if (!params.empty()) {
            throw Error(ErrorCode::InvalidState,
                        "bound parameters are not supported on the Postgres engine");
        }
        if (!options.key.empty()) {
            throw Error(ErrorCode::InvalidState,
                        "keyed deltas are not supported on the Postgres engine");
        }
        // The tables a notify must name for this query to be run again,
        // known only for a query that reads its FROM tables and nothing
        // else: one SELECT with no subquery, each name a stored table. A
        // view's rows change with tables the query never names, as a
        // subquery's do (the class of the Astra review of 2026-12-15, on
        // this engine). Any other query has no tables here, which means
        // it is re-evaluated on every notify.
        std::set<std::string> tables;
        if (auto named = detail::plain_select_tables(sql)) {
            tables = postgres_tables(sql, *named);
            if (!postgres_stored_tables(impl_->pg, tables)) tables.clear();
        }
        const auto id = impl_->next_sub_id++;
        Impl::Subscription sub{};
        sub.id = id;
        sub.sql = sql;
        sub.tables = std::move(tables);
        sub.deltas = options.deltas;
        impl_->register_subscription(std::move(sub), nullptr);
        return id;
    }
#endif
#endif
    auto generation = impl_->schema_cookie();
    auto schema = detail::build_schema_map(impl_->db);
    auto analysed = impl_->analyse(schema, sql, params, options.key);
    // The installed analysis is held to be of one schema, the one
    // `analysed_under` names, and this one is of the schema as it was
    // when `generation` was read (if it has moved since, the next notify
    // finds that as it finds any change). If the two differ, or the
    // schema is read inside a transaction that may roll back and give
    // its number to another, the analysis is of no one schema and the
    // next notify makes it all again.
    const bool empty = impl_->subscriptions.empty();
    const bool in_transaction = sqlite3_get_autocommit(impl_->db) == 0;

    const auto id = impl_->next_sub_id++;
    // Without a published hash, its initial result still needs evaluation.
    Impl::Subscription sub{};
    sub.id = id;
    sub.sql = sql;
    sub.deltas = options.deltas;
    sub.params = std::move(params);
    sub.key_names = std::move(options.key);
    impl_->adopt(sub, std::move(analysed));
    impl_->register_subscription(std::move(sub), &schema);

    if (empty && !in_transaction) {
        impl_->analysed_under = std::move(generation);
        impl_->unsettled.reset();
    } else if (empty || impl_->unsettled ||
               impl_->analysed_under != generation) {
        impl_->analysed_under.reset();
        impl_->unsettled.reset();
    }
    impl_->schema = std::move(schema);

    return id;
}

void QueryWatch::unsubscribe(SubscriptionId id) {
    impl_->transition(Impl::Event::remove_query);
    impl_->erase_subscription(id);
}

// Test seam, kept out of the public API.
const char* query_watch_state(const QueryWatch& watch) noexcept {
    return machine::notify_state_name(watch.impl_->state);
}

std::vector<QueryResult> QueryWatch::notify(
        const std::set<std::string>& affected_tables) {
    return impl_->evaluate_invalidated(affected_tables);
}

std::vector<QueryResult> QueryWatch::notify(
        const std::set<std::string>& affected_tables,
        const Changeset& changeset_data) {
    return impl_->evaluate_invalidated(affected_tables, &changeset_data);
}

std::span<const QueryFailure> QueryWatch::failures() const noexcept {
    return impl_->failures;
}

bool QueryWatch::empty() const noexcept {
    return impl_->subscriptions.empty();
}

std::size_t QueryWatch::subscription_count() const {
    return impl_->subscriptions.size();
}


// ── query (one-shot) ────────────────────────────────────────────

namespace {

QueryResult run_query(sqlite3_stmt* stmt) {
    int ncols = sqlite3_column_count(stmt);

    QueryResult result;
    result.id = 0;
    result.columns.reserve(static_cast<std::size_t>(ncols));
    for (int i = 0; i < ncols; ++i) {
        const char* name = sqlite3_column_name(stmt, i);
        result.columns.push_back(name ? name : "");
    }

    while (detail::step_row(stmt, ErrorCode::QueryFailed, "query: ")) {
        std::vector<Value> row;
        row.reserve(static_cast<std::size_t>(ncols));
        for (int i = 0; i < ncols; ++i) {
            row.push_back(detail::to_value(sqlite3_column_value(stmt, i)));
        }
        result.rows.push_back(std::move(row));
    }
    return result;
}

} // namespace

QueryResult query(sqlite3* db, const std::string& sql) {
    auto stmt = detail::prepare(db, sql.c_str());
    return run_query(stmt.get());
}

QueryResult query(sqlite3* db, const std::string& sql,
                  const std::vector<Value>& params) {
    auto stmt = detail::prepare_single(db, sql);
    detail::bind_values(db, stmt.get(), params);
    return run_query(stmt.get());
}

// ── Scope of a query ────────────────────────────────────────────

namespace {

/// What a scan of the SQL text finds that the relational form does not
/// say: how many SELECTs there are, and whether there is an outer join or
/// a bound parameter. String literals, quoted names and comments are
/// skipped.
struct QueryShape {
    int  selects = 0;
    bool outer_join = false;
    bool parameters = false;
};

QueryShape scan_query_shape(const std::string& sql) {
    QueryShape shape;
    auto is_word = [](char c) {
        return std::isalnum(static_cast<unsigned char>(c)) || c == '_';
    };
    for (std::size_t i = 0; i < sql.size();) {
        char c = sql[i];
        if (c == '\'' || c == '"' || c == '`') {
            // A doubled quote stays inside the literal.
            for (++i; i < sql.size(); ++i) {
                if (sql[i] != c) continue;
                if (i + 1 < sql.size() && sql[i + 1] == c) { ++i; continue; }
                break;
            }
            ++i;
        } else if (c == '[') {
            while (i < sql.size() && sql[i] != ']') ++i;
            ++i;
        } else if (c == '-' && i + 1 < sql.size() && sql[i + 1] == '-') {
            while (i < sql.size() && sql[i] != '\n') ++i;
        } else if (c == '/' && i + 1 < sql.size() && sql[i + 1] == '*') {
            auto end = sql.find("*/", i + 2);
            i = end == std::string::npos ? sql.size() : end + 2;
        } else if (c == '?' || c == ':' || c == '@' || c == '$') {
            shape.parameters = true;
            ++i;
        } else if (is_word(c)) {
            std::string word;
            for (; i < sql.size() && is_word(sql[i]); ++i) {
                word += static_cast<char>(
                    std::toupper(static_cast<unsigned char>(sql[i])));
            }
            if (word == "SELECT") ++shape.selects;
            if (word == "LEFT" || word == "RIGHT" || word == "FULL" ||
                word == "OUTER") {
                shape.outer_join = true;
            }
        } else {
            ++i;
        }
    }
    return shape;
}

int count_set_ops(const detail::RANode* node) {
    using detail::RANode;
    if (!node) return 0;
    switch (node->kind) {
    case RANode::Filter:
        return count_set_ops(static_cast<const detail::RAFilter*>(node)->child.get());
    case RANode::Project:
        return count_set_ops(static_cast<const detail::RAProject*>(node)->child.get());
    case RANode::Aggregate:
        return count_set_ops(static_cast<const detail::RAAggregate*>(node)->child.get());
    case RANode::Join: {
        auto* j = static_cast<const detail::RAJoin*>(node);
        return count_set_ops(j->left.get()) + count_set_ops(j->right.get());
    }
    case RANode::SetOp: {
        auto* s = static_cast<const detail::RASetOp*>(node);
        return 1 + count_set_ops(s->left.get()) + count_set_ops(s->right.get());
    }
    default:
        return 0;
    }
}

/// For each scan of a table, the literal comparisons on that table found
/// on the way down to it. Every one of them must hold for a row to reach
/// the query's result.
using ScanPredicates =
    detail::NameMap<std::vector<std::vector<detail::ResolvedPredicate>>>;

void scan_predicates(
        const detail::RANode* node, std::vector<detail::ResolvedPredicate> above,
        ScanPredicates& out) {
    using detail::RANode;
    if (!node) return;
    switch (node->kind) {
    case RANode::Scan: {
        const auto& table = static_cast<const detail::RAScan*>(node)->table;
        std::vector<detail::ResolvedPredicate> mine;
        for (auto& p : above) {
            if (detail::same_name(p.table, table)) mine.push_back(std::move(p));
        }
        out[table].push_back(std::move(mine));
        break;
    }
    case RANode::Filter: {
        auto* f = static_cast<const detail::RAFilter*>(node);
        above.insert(above.end(), f->predicates.begin(), f->predicates.end());
        scan_predicates(f->child.get(), std::move(above), out);
        break;
    }
    case RANode::Project:
        scan_predicates(static_cast<const detail::RAProject*>(node)->child.get(),
                        std::move(above), out);
        break;
    case RANode::Aggregate:
        scan_predicates(static_cast<const detail::RAAggregate*>(node)->child.get(),
                        std::move(above), out);
        break;
    case RANode::Join: {
        auto* j = static_cast<const detail::RAJoin*>(node);
        scan_predicates(j->left.get(), above, out);
        scan_predicates(j->right.get(), std::move(above), out);
        break;
    }
    case RANode::SetOp: {
        // A comparison above a set operation is on its result, not on
        // either side's table.
        auto* s = static_cast<const detail::RASetOp*>(node);
        scan_predicates(s->left.get(), {}, out);
        scan_predicates(s->right.get(), {}, out);
        break;
    }
    }
}

/// The comparison as a scope term, or nullopt when a scope cannot say it
/// (leaving it out only widens the scope).
std::optional<ScopeTerm> to_scope_term(const detail::ResolvedPredicate& p) {
    using detail::CheckOp;
    auto literal = [](const Value& v) {
        return !std::holds_alternative<std::monostate>(v);
    };
    ScopeTerm term;
    term.column = p.column;
    switch (p.op) {
    case CheckOp::Eq: term.op = p.negated ? ScopeOp::Ne : ScopeOp::Eq; break;
    case CheckOp::Ne: term.op = p.negated ? ScopeOp::Eq : ScopeOp::Ne; break;
    case CheckOp::Lt: term.op = p.negated ? ScopeOp::Ge : ScopeOp::Lt; break;
    case CheckOp::Le: term.op = p.negated ? ScopeOp::Gt : ScopeOp::Le; break;
    case CheckOp::Gt: term.op = p.negated ? ScopeOp::Le : ScopeOp::Gt; break;
    case CheckOp::Ge: term.op = p.negated ? ScopeOp::Lt : ScopeOp::Ge; break;
    case CheckOp::IsNull:
        term.op = p.negated ? ScopeOp::IsNotNull : ScopeOp::IsNull;
        return term;
    case CheckOp::IsNotNull:
        term.op = p.negated ? ScopeOp::IsNull : ScopeOp::IsNotNull;
        return term;
    case CheckOp::InList:
        if (p.negated || p.values.empty()) return std::nullopt;
        for (const auto& v : p.values) {
            if (!literal(v)) return std::nullopt;
        }
        term.op = ScopeOp::In;
        term.values = p.values;
        return term;
    }
    if (!literal(p.value)) return std::nullopt;
    term.values = {p.value};
    return term;
}

} // namespace

bool detail::comparisons_are_necessary(const std::string& sql, const RANode* ra) {
    if (!ra) return false;
    auto shape = scan_query_shape(sql);
    if (shape.outer_join || shape.selects != 1 + count_set_ops(ra)) return false;
    ScanPredicates scans;
    scan_predicates(ra, {}, scans);
    for (const auto& [table, times] : scans) {
        if (times.size() != 1) return false;
    }
    return true;
}

namespace detail {

/// scope_of_query for a replica, which knows what it replicates: the
/// tables its table_filter leaves it, or every table that can be. A
/// scope names those and no other. A table of the replica's own that the
/// query reads has no rows to ask the master for, and the master refuses
/// a scope that names it; with the fallback for a function that may read
/// anything taken from the whole database, one such table stopped the
/// replica, or made subscribe throw for a table the filter had already
/// left out (Astra review, 2026-12-15). `replicated` null: the caller
/// has no replica, and the answer is of the whole database.
Scope scope_of_query(sqlite3* db, const std::string& sql,
                     const std::vector<std::string>* replicated) {
    // Every table SQLite reads to run the query, whatever its shape.
    const auto reads = detail::query_reads(db, sql);
    if (reads.rc != SQLITE_OK) {
        throw Error(ErrorCode::QueryFailed, "scope_of_query: " + reads.error);
    }
    // A function that may read anything: every replicated table, whole.
    auto tables = reads.tables;
    if (!detail::functions_are_pure(db, reads)) {
        const auto all = replicated ? *replicated : detail::get_tracked_tables(db);
        tables.insert(all.begin(), all.end());
    }
    if (replicated) {
        const detail::NameSet ours(replicated->begin(), replicated->end());
        std::erase_if(tables, [&](const auto& table) { return !ours.contains(table); });
    }

    // Narrow a table only when the query is one narrowing is for
    // (fully_accounted) and its comparisons are in its text: a bound
    // parameter's value is not. Any other query takes its tables whole.
    ScanPredicates scans;
    std::vector<detail::JoinEquality> joins;
    auto shape = scan_query_shape(sql);
    const auto schema = detail::build_schema_map(db);
    if (!shape.outer_join && !shape.parameters &&
        detail::fully_accounted(sql, schema, reads)) {
        auto ra = detail::sql_to_ra(sql, schema);
        if (ra && shape.selects == 1 + count_set_ops(ra.get())) {
            scan_predicates(ra.get(), {}, scans);
            detail::collect_equijoins(ra.get(), joins);
        }
    }
    auto scanned_once = [&](const std::string& table) {
        auto it = scans.find(table);
        return it != scans.end() && it->second.size() == 1;
    };

    detail::NameMap<ScopeClause> clauses;
    for (const auto& table : tables) {
        // A scope is of rows, and only a stored table of the main
        // database has rows to replicate. A view is read through the
        // tables under it, which SQLite reports too; scoped by its own
        // name, the master refused the scope (Astra review, 2026-12-15).
        // Every main table is in the map, whatever else has its name: a
        // table that is there is taken, whole unless the query is
        // recognised. Absence of evidence never narrows.
        auto stored = schema.find(table);
        if (stored == schema.end() || !stored->second.ordinary) continue;
        auto& clause = clauses[table];
        if (!scanned_once(table)) continue;
        for (const auto& p : scans[table][0]) {
            if (auto term = to_scope_term(p)) clause.terms.push_back(std::move(*term));
        }
    }

    // An inner equijoin on a parent's key: a row of the child reaches the
    // result only beside the parent row it names, so the child needs only
    // the rows that name a parent row in scope. Worth saying when the
    // parent is narrowed, and only while the follows form no cycle.
    auto rowid_alias = [&](const std::string& table) -> std::string {
        std::string name;
        int keys = 0;
        for (const auto& column : detail::table_columns(db, table)) {
            if (column.pk == 0) continue;
            ++keys;
            // SQLite reads a type's keywords as it reads names.
            if (detail::same_name(column.type, "INTEGER")) name = column.name;
        }
        if (keys != 1 || name.empty()) return {};
        // A descending INTEGER PRIMARY KEY has an index and is not the rowid.
        return detail::has_key_index(db, table) ? std::string{} : name;
    };
    auto reaches = [&](const std::string& from, const std::string& to) {
        detail::NameSet seen;
        std::vector<std::string> todo{from};
        while (!todo.empty()) {
            auto table = std::move(todo.back());
            todo.pop_back();
            if (detail::same_name(table, to)) return true;
            if (!seen.insert(table).second) continue;
            for (const auto& f : clauses[table].follows) todo.push_back(f.parent);
        }
        return false;
    };
    for (bool added = true; added;) {
        added = false;
        for (const auto& eq : joins) {
            for (bool swap : {false, true}) {
                const auto& child = swap ? eq.right_table : eq.left_table;
                const auto& column = swap ? eq.right_column : eq.left_column;
                const auto& parent = swap ? eq.left_table : eq.right_table;
                const auto& key = swap ? eq.left_column : eq.right_column;
                if (detail::same_name(child, parent) ||
                    !scanned_once(child) || !scanned_once(parent) ||
                    !clauses.contains(child) || !clauses.contains(parent)) {
                    continue;
                }
                const auto& pc = clauses[parent];
                if (pc.terms.empty() && pc.follows.empty()) continue;
                auto alias = rowid_alias(parent);
                if (alias.empty() || !detail::same_name(alias, key)) continue;
                if (!detail::Narrowing::follows(schema, child, column)) continue;
                auto& follows = clauses[child].follows;
                bool have = std::any_of(follows.begin(), follows.end(), [&](const auto& f) {
                    return detail::same_name(f.parent, parent) &&
                           detail::same_name(f.column, column);
                });
                if (have || reaches(parent, child)) continue;
                follows.push_back({column, parent});
                added = true;
            }
        }
    }

    Scope scope;
    for (auto& [table, clause] : clauses) {
        scope.tables.push_back({table, {std::move(clause)}});
    }
    return scope;
}

} // namespace detail

Scope scope_of_query(sqlite3* db, const std::string& sql) {
    return detail::scope_of_query(db, sql, nullptr);
}

// ── Scopes as JSON ──────────────────────────────────────────────
//
// The form the bindings pass a scope in. Like the wire form it is data:
// nothing in it reaches SQL without ScopeCompiler.

namespace {

constexpr std::pair<ScopeOp, const char*> kScopeOpNames[] = {
    {ScopeOp::Eq, "="},        {ScopeOp::Ne, "<>"},
    {ScopeOp::Lt, "<"},        {ScopeOp::Le, "<="},
    {ScopeOp::Gt, ">"},        {ScopeOp::Ge, ">="},
    {ScopeOp::IsNull, "is null"}, {ScopeOp::IsNotNull, "is not null"},
    {ScopeOp::In, "in"},
};

[[noreturn]] void bad_scope_json(const std::string& what) {
    throw Error(ErrorCode::ProtocolError, "scope JSON: " + what);
}

nlohmann::json scope_value_to_json(const Value& v) {
    if (auto* i = std::get_if<std::int64_t>(&v)) {
        // Beyond 2^53 a JSON number does not survive JavaScript.
        constexpr std::int64_t kSafe = std::int64_t{1} << 53;
        if (*i > -kSafe && *i < kSafe) return *i;
        return {{"int", std::to_string(*i)}};
    }
    if (auto* d = std::get_if<double>(&v)) return {{"real", *d}};
    if (auto* t = std::get_if<std::string>(&v)) return *t;
    if (auto* b = std::get_if<std::vector<std::uint8_t>>(&v)) {
        static const char* hex = "0123456789abcdef";
        std::string text;
        for (auto byte : *b) {
            text += hex[byte >> 4];
            text += hex[byte & 15];
        }
        return {{"blob", text}};
    }
    bad_scope_json("a value cannot be NULL");
}

Value scope_value_from_json(const nlohmann::json& j) {
    if (j.is_number_unsigned() &&
        j.get<std::uint64_t>() > static_cast<std::uint64_t>(
            std::numeric_limits<std::int64_t>::max())) {
        bad_scope_json("an integer does not fit in 64 bits");
    }
    if (j.is_number_integer()) return j.get<std::int64_t>();
    if (j.is_number_float()) return j.get<double>();
    if (j.is_string()) return j.get<std::string>();
    if (j.is_object() && j.size() == 1) {
        if (auto it = j.find("int"); it != j.end() && it->is_string()) {
            const auto& text = it->get_ref<const std::string&>();
            std::int64_t n = 0;
            auto [end, ec] = std::from_chars(text.data(), text.data() + text.size(), n);
            if (ec != std::errc{} || end != text.data() + text.size()) {
                bad_scope_json("\"int\" is not a 64-bit integer");
            }
            return n;
        }
        if (auto it = j.find("real"); it != j.end() && it->is_number()) {
            return it->get<double>();
        }
        if (auto it = j.find("blob"); it != j.end() && it->is_string()) {
            const auto& text = it->get_ref<const std::string&>();
            if (text.size() % 2) bad_scope_json("\"blob\" has an odd number of hex digits");
            auto digit = [](char c) -> int {
                if (c >= '0' && c <= '9') return c - '0';
                if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                if (c >= 'A' && c <= 'F') return c - 'A' + 10;
                bad_scope_json("\"blob\" is not hex");
            };
            std::vector<std::uint8_t> bytes;
            for (std::size_t i = 0; i < text.size(); i += 2) {
                bytes.push_back(static_cast<std::uint8_t>(
                    digit(text[i]) << 4 | digit(text[i + 1])));
            }
            return bytes;
        }
    }
    bad_scope_json("a value is a number, a string, {\"int\": \"…\"}, "
                   "{\"real\": n} or {\"blob\": \"hex\"}");
}

const nlohmann::json& scope_member(const nlohmann::json& j, const char* key,
                                   nlohmann::json::value_t type) {
    auto it = j.find(key);
    if (it == j.end() || it->type() != type) {
        bad_scope_json(std::string("missing or mistyped \"") + key + "\"");
    }
    return *it;
}

/// An array member that may be left out.
const nlohmann::json& scope_list(const nlohmann::json& j, const char* key) {
    static const nlohmann::json empty = nlohmann::json::array();
    auto it = j.find(key);
    if (it == j.end()) return empty;
    if (!it->is_array()) bad_scope_json(std::string("\"") + key + "\" is not an array");
    return *it;
}

}  // namespace

std::string scope_to_json(const Scope& scope) {
    using nlohmann::json;
    json tables = json::array();
    for (const auto& t : scope.tables) {
        json any_of = json::array();
        for (const auto& clause : t.any_of) {
            json terms = json::array(), follows = json::array();
            for (const auto& term : clause.terms) {
                const char* op = nullptr;
                for (const auto& [code, name] : kScopeOpNames) {
                    if (code == term.op) op = name;
                }
                if (!op) bad_scope_json("unknown operator");
                json values = json::array();
                for (const auto& v : term.values) values.push_back(scope_value_to_json(v));
                terms.push_back({{"column", term.column}, {"op", op}, {"values", values}});
            }
            for (const auto& f : clause.follows) {
                follows.push_back({{"column", f.column}, {"parent", f.parent}});
            }
            any_of.push_back({{"terms", terms}, {"follows", follows}});
        }
        tables.push_back({{"table", t.table}, {"any_of", any_of}});
    }
    return json{{"tables", tables}}.dump();
}

Scope scope_from_json(std::string_view text) {
    using nlohmann::json;
    auto root = json::parse(text, nullptr, false);
    if (!root.is_object()) bad_scope_json("not a JSON object");
    Scope scope;
    for (const auto& t : scope_list(root, "tables")) {
        if (!t.is_object()) bad_scope_json("a table is not an object");
        TableScope table;
        table.table = scope_member(t, "table", json::value_t::string).get<std::string>();
        for (const auto& c : scope_list(t, "any_of")) {
            if (!c.is_object()) bad_scope_json("a clause is not an object");
            ScopeClause clause;
            for (const auto& tm : scope_list(c, "terms")) {
                if (!tm.is_object()) bad_scope_json("a term is not an object");
                ScopeTerm term;
                term.column = scope_member(tm, "column", json::value_t::string).get<std::string>();
                const auto& op = scope_member(tm, "op", json::value_t::string)
                                     .get_ref<const std::string&>();
                bool known = false;
                for (const auto& [code, name] : kScopeOpNames) {
                    if (op == name) {
                        term.op = code;
                        known = true;
                    }
                }
                if (!known) bad_scope_json("unknown operator \"" + op + "\"");
                for (const auto& v : scope_list(tm, "values")) {
                    term.values.push_back(scope_value_from_json(v));
                }
                clause.terms.push_back(std::move(term));
            }
            for (const auto& f : scope_list(c, "follows")) {
                if (!f.is_object()) bad_scope_json("a follow is not an object");
                clause.follows.push_back({
                    scope_member(f, "column", json::value_t::string).get<std::string>(),
                    scope_member(f, "parent", json::value_t::string).get<std::string>()});
            }
            table.any_of.push_back(std::move(clause));
        }
        scope.tables.push_back(std::move(table));
    }
    return scope;
}

Scope scope_union(const Scope& a, const Scope& b) {
    // A scope names its tables as its author did (JSON from a binding, or
    // a query's text), and two scopes for one database need not agree on
    // the spelling. Each name is one table to the master that compiles
    // the result, whatever its case, so it is one table here (Astra
    // review, 2026-12-14: `A` following `B` in one scope and `b`
    // following `a` in the other were four tables and no cycle, and the
    // master refused the union).
    Scope out = a;
    for (const auto& t : b.tables) {
        auto it = std::find_if(out.tables.begin(), out.tables.end(),
            [&](const TableScope& o) { return detail::same_name(o.table, t.table); });
        if (it == out.tables.end()) {
            out.tables.push_back(t);
        } else {
            it->any_of.insert(it->any_of.end(), t.any_of.begin(), t.any_of.end());
        }
    }
    // Each side's follows may run the other way (orders follow customers
    // in one, customers follow orders in the other). Together that is a
    // cycle, which no master will compile. Dropping a follow only widens
    // its clause, so drop the ones that close a cycle.
    auto reaches = [&](const std::string& from, const std::string& to) {
        detail::NameSet seen;
        std::vector<std::string> todo{from};
        while (!todo.empty()) {
            auto table = std::move(todo.back());
            todo.pop_back();
            if (detail::same_name(table, to)) return true;
            if (!seen.insert(table).second) continue;
            for (const auto& t : out.tables) {
                if (!detail::same_name(t.table, table)) continue;
                for (const auto& clause : t.any_of) {
                    for (const auto& f : clause.follows) todo.push_back(f.parent);
                }
            }
        }
        return false;
    };
    for (auto& t : out.tables) {
        for (auto& clause : t.any_of) {
            std::erase_if(clause.follows, [&](const ScopeFollow& f) {
                return reaches(f.parent, t.table);
            });
        }
    }
    return out;
}

} // namespace sqlpipe

// ── database.cpp ────────────────────────────────────────────────

namespace sqlpipe {

struct Database::Impl {
    sqlite3*                    db = nullptr;
    bool                        owns_db = true;
#ifdef SQLPIPE_HAVE_POSTGRES
#ifndef EMSCRIPTEN
    PGconn*                     pg = nullptr;
    bool                        owns_pg = false;
#endif
#endif
    Engine                      engine = Engine::Sqlite;
    QueryWatch                  watch;
    struct Subscriber {
        std::shared_ptr<SubscriptionCallback> callback;
        std::shared_ptr<std::exception_ptr> failure;
        bool awaiting_initial = true;
    };
    std::map<SubscriptionId, Subscriber> callbacks;
    std::set<std::string>       dirty_tables;
    bool                        cancellations = false;
    bool                        deferred_all = false;
    bool                        deferred_notification = false;
    std::set<std::string>       deferred_tables;
    using Invalidation = QueryWatch::Impl::Invalidation;
    using Event = QueryWatch::Impl::Event;
    using Command = QueryWatch::Impl::Command;

    Impl(sqlite3* db_) : db(db_), watch(db_) {}
#ifdef SQLPIPE_HAVE_POSTGRES
#ifndef EMSCRIPTEN
    Impl(PGconn* conn, bool own)
        : db(nullptr), owns_db(false), pg(conn), owns_pg(own),
          engine(Engine::Postgres), watch(conn) {}
#endif
#endif

    ~Impl() {
        if (owns_db && db) sqlite3_close_v2(db);
#ifdef SQLPIPE_HAVE_POSTGRES
#ifndef EMSCRIPTEN
        if (owns_pg && pg) PQfinish(pg);
#endif
#endif
    }

    void unsubscribe(SubscriptionId id) noexcept {
        const auto it = callbacks.find(id);
        if (!watch.impl_->permits(Event::remove_query)) {
            // A handle can die while staging or dispatching. Suppress its
            // callback immediately and remove the watch entry on exit.
            if (it != callbacks.end()) {
                cancellations = true;
                auto removed = std::move(it->second.callback);
            }
            return;
        }
        watch.unsubscribe(id);
        if (it != callbacks.end()) {
            auto removed = std::move(it->second.callback);
            callbacks.erase(it);
        }
    }

    void clear_cancellations() noexcept {
        if (!cancellations) return;
        for (auto it = callbacks.begin(); it != callbacks.end();) {
            if (it->second.callback) {
                ++it;
            } else {
                watch.impl_->erase_subscription(it->first);
                it = callbacks.erase(it);
            }
        }
        cancellations = false;
    }

    struct CancelOnExit {
        Impl& db;
        ~CancelOnExit() { db.clear_cancellations(); }
    };

    std::vector<QueryResult> evaluate(const std::set<std::string>& tables, Invalidation scope,
                                      std::vector<SubscriptionNotificationFailure>& failures) {
        CancelOnExit guard{*this};
        try {
            return watch.impl_->evaluate_invalidated(tables, nullptr, scope, &failures);
        } catch (...) {
            // A failed first evaluation retires the registration. The
            // exported handle can still tell its registrant what happened.
            const auto cause = std::current_exception();
            for (auto it = callbacks.begin(); it != callbacks.end();) {
                const auto id = it->first;
                if (it->second.awaiting_initial) {
                    *it->second.failure = cause;
                    unsubscribe(id);
                }
                it = callbacks.upper_bound(id);
            }
            throw;
        }
    }

    void notify(const std::set<std::string>& tables,
                Invalidation scope = Invalidation::Tables,
                std::optional<SubscriptionId> registering = std::nullopt) {
        if (watch.impl_->transition(Event::request_notify) == Command::defer_notify) {
            deferred_notification = true;
            deferred_all = deferred_all || scope == Invalidation::All;
            if (deferred_all) return;
            try {
                deferred_tables.insert(tables.begin(), tables.end());
            } catch (...) {
                watch.impl_->transition(Event::fault);
                throw;
            }
            return;
        }

        std::vector<SubscriptionNotificationFailure> failures;
        auto results = evaluate(tables, scope, failures);
        std::exception_ptr batch_failure;
        const auto record = [&](SubscriptionId id, const std::shared_ptr<std::exception_ptr>& slot,
                                const std::exception_ptr& cause) {
            *slot = cause;
            // In synchronous registration, unrelated failures belong to
            // their own handles. Ordinary notifications report all of them.
            if (!registering || id == *registering || slot.use_count() == 1) {
                failures.push_back({id, cause});
            }
        };
        for (;;) {
            watch.impl_->transition(Event::dispatch);
            for (const auto& failure : watch.impl_->failures) {
                const auto it = callbacks.find(failure.id);
                if (it == callbacks.end() || !it->second.callback) continue;
                record(failure.id, it->second.failure, failure.cause);
                if (it->second.awaiting_initial) unsubscribe(failure.id);
            }
            for (const auto& r : results) {
                const auto it = callbacks.find(r.id);
                if (it == callbacks.end() || !it->second.callback) continue;
                // A callback may destroy its own subscription.
                auto callback = it->second.callback;
                const bool initial = std::exchange(it->second.awaiting_initial, false);
                try {
                    (*callback)(r);
                    *it->second.failure = {};
                } catch (...) {
                    record(r.id, it->second.failure, std::current_exception());
                    if (initial) unsubscribe(r.id);
                    watch.impl_->transition(Event::callback_failed);
                }
            }
            const auto followup = watch.impl_->transition(Event::dispatched);
            clear_cancellations();
            if (followup != Command::evaluate_deferred) break;

            const auto next_scope = std::exchange(deferred_all, false)
                ? Invalidation::All
                : deferred_notification ? Invalidation::Tables : Invalidation::Registration;
            deferred_notification = false;
            std::set<std::string> next;
            next.swap(deferred_tables);
            try {
                results = evaluate(next, next_scope, failures);
            } catch (...) {
                batch_failure = std::current_exception();
                break;
            }
        }
        if (failures.empty()) {
            if (batch_failure) std::rethrow_exception(batch_failure);
        } else if (failures.size() == 1 && !batch_failure) {
            std::rethrow_exception(failures.front().cause);
        } else {
            throw NotificationError(std::move(failures), std::move(batch_failure));
        }
    }

    /// One foreign key, as sqldeep wants it: which columns of `from` refer
    /// to which columns of `to`.
    struct JoinKey {
        std::string from, to;
        std::vector<std::pair<std::string, std::string>> columns;
    };
    /// The join keys sqldeep resolves `->` and `<-` with, and the schema
    /// version they were read at.
    std::vector<JoinKey> join_keys;
    int join_keys_version = -1;

    /// Read the join keys from the schema (T122). A declared FOREIGN KEY
    /// says how two tables join, whatever its columns are called. Where
    /// none is declared, sqldeep's naming convention still applies: a child
    /// column `<parent>_id` joins the parent's column of the same name.
    /// Where several are declared between the same two tables and one of
    /// them is that convention, it is the one used, as it was before
    /// declared keys were read at all.
    void load_join_keys() {
        int version = 0;
        {
            auto stmt = detail::prepare(db, "PRAGMA schema_version");
            if (detail::step_row(stmt.get())) {
                version = sqlite3_column_int(stmt.get(), 0);
            }
        }
        if (version == join_keys_version) return;

        // table -> columns, both as the database spells them
        detail::NameMap<detail::NameSet> columns;
        {
            auto tables = detail::prepare(db,
                "SELECT name FROM sqlite_master WHERE type = 'table'");
            while (detail::step_row(tables.get())) {
                std::string table = reinterpret_cast<const char*>(
                    sqlite3_column_text(tables.get(), 0));
                if (detail::reserved_table(table)) continue;
                auto& cols = columns[table];
                for (const auto& column : detail::table_columns(db, table)) {
                    if (!column.generated) cols.insert(column.name);
                }
            }
        }

        // Declared keys, grouped by (child, parent). A key names its
        // parent and the parent's columns as its REFERENCES clause spelled
        // them; here they are in the parent's own spelling, so the keys of
        // one pair of tables group together whatever case each used.
        std::map<std::pair<std::string, std::string>, std::vector<JoinKey>> declared;
        for (const auto& [table, cols] : columns) {
            std::map<int, JoinKey> by_id;
            for (const auto& fk : detail::foreign_keys(db, table)) {
                auto& key = by_id[fk.id];
                key.from = table;
                key.to = fk.parent;
                std::string to = fk.to;
                if (auto parent = columns.find(fk.parent); parent != columns.end()) {
                    key.to = parent->first;
                    if (auto col = parent->second.find(to); col != parent->second.end()) {
                        to = *col;
                    }
                }
                // An FK that names no parent column refers to its primary
                // key; SQLite reports the column as NULL. sqldeep needs a
                // name, so such a key is left to the convention.
                key.columns.emplace_back(fk.from, std::move(to));
            }
            for (auto& [id, key] : by_id) {
                bool named = true;
                for (const auto& [from_col, to_col] : key.columns) {
                    if (to_col.empty()) named = false;
                }
                if (named) declared[{key.from, key.to}].push_back(std::move(key));
            }
        }

        std::vector<JoinKey> keys;
        for (const auto& [child, child_cols] : columns) {
            for (const auto& [parent, parent_cols] : columns) {
                const std::string conventional = parent + "_id";
                const bool convention_applies =
                    child_cols.contains(conventional) &&
                    parent_cols.contains(conventional);
                const JoinKey by_convention{
                    child, parent, {{conventional, conventional}}};
                auto it = declared.find({child, parent});
                if (it == declared.end()) {
                    if (convention_applies) keys.push_back(by_convention);
                    continue;
                }
                if (it->second.size() > 1 && convention_applies) {
                    keys.push_back(by_convention);
                    continue;
                }
                for (const auto& key : it->second) keys.push_back(key);
            }
        }
        join_keys = std::move(keys);
        join_keys_version = version;
    }

    /// Transpile SQL through sqldeep. Returns the input unchanged if it
    /// contains no sqldeep syntax (sqldeep returns NULL on plain SQL).
    std::string transpile(const std::string& sql) {
        char* err_msg = nullptr;
        int err_line = 0, err_col = 0;
        char* result = nullptr;
        if (engine == Engine::Postgres) {
            // No schema introspection on this engine: naming convention only.
            result = sqldeep_transpile_backend(sql.c_str(), SQLDEEP_POSTGRES,
                                               &err_msg, &err_line, &err_col);
        } else {
            load_join_keys();
            std::vector<std::vector<sqldeep_column_pair>> pairs(join_keys.size());
            std::vector<sqldeep_foreign_key> fks(join_keys.size());
            for (std::size_t i = 0; i < join_keys.size(); ++i) {
                for (const auto& [from_col, to_col] : join_keys[i].columns) {
                    pairs[i].push_back({from_col.c_str(), to_col.c_str()});
                }
                fks[i] = {join_keys[i].from.c_str(), join_keys[i].to.c_str(),
                          pairs[i].data(), static_cast<int>(pairs[i].size())};
            }
            result = sqldeep_transpile_fk_backend(
                sql.c_str(), SQLDEEP_SQLITE, fks.data(),
                static_cast<int>(fks.size()), &err_msg, &err_line, &err_col);
        }
        if (result) {
            std::string out(result);
            sqldeep_free(result);
            return out;
        }
        if (err_msg) {
            std::string msg(err_msg);
            sqldeep_free(err_msg);
            throw Error(ErrorCode::SqliteError,
                        msg + " (line " + std::to_string(err_line) +
                        ", col " + std::to_string(err_col) + ")");
        }
        // No result and no error means plain SQL — return as-is.
        return sql;
    }

    static void update_hook(void* ctx, int op, const char* db_name,
                            const char* table, sqlite3_int64 rowid) {
        (void)op; (void)db_name; (void)rowid;
        auto* self = static_cast<Impl*>(ctx);
        self->dirty_tables.insert(table);
    }
};

struct Subscription::Impl {
    std::weak_ptr<Database::Impl> db_impl;
    std::shared_ptr<std::exception_ptr> failure = std::make_shared<std::exception_ptr>();
    SubscriptionId id = 0;

    ~Impl() {
        if (auto db = db_impl.lock()) db->unsubscribe(id);
    }
};

Subscription::Subscription(std::unique_ptr<Impl> impl)
    : impl_(std::move(impl)) {}

std::exception_ptr Subscription::failure() const noexcept {
    return impl_ ? *impl_->failure : std::exception_ptr{};
}

Subscription::~Subscription() = default;

Subscription::Subscription(Subscription&&) noexcept = default;
Subscription& Subscription::operator=(Subscription&&) noexcept = default;

namespace {

// Map sqlift_error_type to a stable token for crash reports / log scraping.
const char* sqlift_error_name(int err_type) {
    switch (err_type) {
    case SQLIFT_OK: return "OK";
    case SQLIFT_ERROR: return "ERROR";
    case SQLIFT_PARSE_ERROR: return "PARSE_ERROR";
    case SQLIFT_EXTRACT_ERROR: return "EXTRACT_ERROR";
    case SQLIFT_DIFF_ERROR: return "DIFF_ERROR";
    case SQLIFT_APPLY_ERROR: return "APPLY_ERROR";
    case SQLIFT_DRIFT_ERROR: return "DRIFT_ERROR";
    case SQLIFT_DESTRUCTIVE_ERROR: return "DESTRUCTIVE_ERROR";
    case SQLIFT_BREAKING_CHANGE_ERROR: return "BREAKING_CHANGE_ERROR";
    case SQLIFT_JSON_ERROR: return "JSON_ERROR";
    case SQLIFT_REBUILD_ERROR: return "REBUILD_ERROR";
    default: return "UNKNOWN";
    }
}

// Build a migration-failure message rich enough to diagnose on-device without
// re-diffing offline. Includes sqlift error class and (when provided) the
// migration plan JSON, truncated if huge so crash logs stay usable.
std::string format_sqlift_failure(const char* stage, int err_type,
                                  const char* err_msg,
                                  const char* plan_json = nullptr) {
    std::string msg;
    msg.reserve(256);
    msg.append(stage);
    msg.append(" [sqlift:");
    msg.append(sqlift_error_name(err_type));
    msg.append("] ");
    msg.append(err_msg && err_msg[0] ? err_msg : "unknown error");
    if (plan_json && plan_json[0]) {
        constexpr std::size_t kMaxPlanBytes = 8192;
        const std::size_t n = std::strlen(plan_json);
        msg.append(" | plan=");
        if (n <= kMaxPlanBytes) {
            msg.append(plan_json);
        } else {
            msg.append(plan_json, kMaxPlanBytes);
            msg.append("…[truncated, total ");
            msg.append(std::to_string(n));
            msg.append(" bytes]");
        }
    }
    return msg;
}

} // namespace

Database::Database(const std::string& path, const std::string& schema_ddl)
    : impl_(nullptr) {
    sqlite3* db = nullptr;
    int rc = sqlite3_open_v2(path.c_str(), &db,
        SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr);
    if (rc != SQLITE_OK) {
        std::string msg = db ? sqlite3_errmsg(db) : "out of memory";
        if (db) sqlite3_close(db);
        throw Error(ErrorCode::SqliteError, "failed to open database: " + msg);
    }

    impl_ = std::make_shared<Impl>(db);

    // Register update hook to track dirty tables.
    sqlite3_update_hook(db, &Impl::update_hook, impl_.get());

    // Register sqldeep SQLite runtime functions (xml_element, xml_attrs, xml_agg,
    // sqldeep_json*).
    sqldeep_register_sqlite(db);

    // Apply schema migration if DDL provided.
    if (!schema_ddl.empty()) {
        // Current schema for the diff is *app* tables only — the same set
        // get_schema_sql / fingerprint / auto_migrate use (excludes
        // _sqlpipe_%, _sqlift_%, sqlite_%). sqlift is product-agnostic: it
        // never hears about sqlpipe meta tables. sqlpipe "preserves" them by
        // not offering them on the current side of the plan, so DropTable on
        // _sqlpipe_meta is never generated. Desired schema is pure app DDL.
        auto* sdb = sqlift_db_wrap(db);
        int err_type = 0;
        char* err_msg = nullptr;

        // Extract, not get_schema_sql: the current side must carry indexes,
        // views, triggers and tables sqlpipe does not track, or a second
        // open re-creates objects that already exist (T105).
        char* current_json = nullptr;
        if (char* extracted = sqlift_extract(sdb, &err_type, &err_msg)) {
            auto schema = nlohmann::json::parse(extracted, nullptr, false);
            sqlift_free(extracted);
            if (schema.is_discarded()) {
                sqlift_db_close(sdb);
                throw Error(ErrorCode::SqliteError,
                            "failed to read current schema: invalid JSON");
            }
            detail::strip_own_objects(schema);
            current_json = strdup(schema.dump().c_str());
        }
        if (!current_json) {
            std::string error = format_sqlift_failure(
                "failed to extract current app schema", err_type, err_msg);
            sqlift_free(err_msg);
            sqlift_db_close(sdb);
            throw Error(ErrorCode::SqliteError, std::move(error));
        }

        // Parse the desired schema.
        char* desired_json = sqlift_parse(schema_ddl.c_str(),
                                          &err_type, &err_msg);
        if (!desired_json) {
            std::string error = format_sqlift_failure(
                "failed to parse schema DDL", err_type, err_msg);
            sqlift_free(err_msg);
            std::free(current_json);
            sqlift_db_close(sdb);
            throw Error(ErrorCode::SqliteError, std::move(error));
        }

        // Diff and apply.
        char* plan_json = sqlift_diff(current_json, desired_json,
                                      &err_type, &err_msg);
        std::free(current_json);
        sqlift_free(desired_json);

        if (!plan_json) {
            std::string error = format_sqlift_failure(
                "failed to diff schemas", err_type, err_msg);
            sqlift_free(err_msg);
            sqlift_db_close(sdb);
            throw Error(ErrorCode::SqliteError, std::move(error));
        }

        // Allow rebuilds (e.g. column type changes) but not destructive drops.
        detail::reconcile_schema_hash(db);
        rc = sqlift_apply(sdb, plan_json,
                          {.allow = SQLIFT_ALLOW_REBUILD |
                                    SQLIFT_ALLOW_DROP_DERIVED},
                          &err_type, &err_msg);
        if (rc != 0) {
            // Keep plan_json in the exception so mobile crash reports include
            // the full op list / SQL without an offline re-diff.
            std::string error = format_sqlift_failure(
                "failed to apply migration", err_type, err_msg, plan_json);
            sqlift_free(err_msg);
            sqlift_free(plan_json);
            sqlift_db_close(sdb);
            throw Error(ErrorCode::SqliteError, std::move(error));
        }
        sqlift_free(plan_json);
        sqlift_db_close(sdb);
    }

    detail::ensure_meta_table(db);
}

#ifndef EMSCRIPTEN
Database Database::postgres(const std::string& conninfo,
                            const std::string& schema_ddl) {
#ifdef SQLPIPE_HAVE_POSTGRES
    PGconn* conn = PQconnectdb(conninfo.c_str());
    if (!conn || PQstatus(conn) != CONNECTION_OK) {
        std::string msg = conn ? PQerrorMessage(conn) : "out of memory";
        if (conn) PQfinish(conn);
        throw Error(ErrorCode::PostgresError,
                    "failed to connect: " + msg);
    }
    Database db;
    db.impl_ = std::make_shared<Impl>(conn, true);
    {
        PGresult* r = PQexec(conn, "SET search_path TO public");
        if (PQresultStatus(r) != PGRES_COMMAND_OK) {
            std::string msg = PQresultErrorMessage(r);
            PQclear(r);
            throw Error(ErrorCode::PostgresError,
                        "SET search_path: " + msg);
        }
        PQclear(r);
    }

    if (!schema_ddl.empty()) {
        sqlift_exec ex{
            conn,
            [](void* ctx, const char* sql, char** err_msg) -> int {
                auto* c = static_cast<PGconn*>(ctx);
                PGresult* r = PQexec(c, sql);
                auto st = PQresultStatus(r);
                if (st != PGRES_COMMAND_OK && st != PGRES_TUPLES_OK) {
                    if (err_msg) *err_msg = strdup(PQresultErrorMessage(r));
                    PQclear(r);
                    return 1;
                }
                PQclear(r);
                return 0;
            },
            [](void* ctx, const char* sql,
               void (*row)(void*, int, const char* const*),
               void* row_ctx, char** err_msg) -> int {
                auto* c = static_cast<PGconn*>(ctx);
                PGresult* r = PQexec(c, sql);
                if (PQresultStatus(r) != PGRES_TUPLES_OK) {
                    if (err_msg) *err_msg = strdup(PQresultErrorMessage(r));
                    PQclear(r);
                    return 1;
                }
                int nt = PQntuples(r);
                int nc = PQnfields(r);
                std::vector<const char*> cols(static_cast<size_t>(nc));
                for (int i = 0; i < nt; ++i) {
                    for (int j = 0; j < nc; ++j)
                        cols[static_cast<size_t>(j)] =
                            PQgetisnull(r, i, j) ? nullptr : PQgetvalue(r, i, j);
                    row(row_ctx, nc, cols.data());
                }
                PQclear(r);
                return 0;
            }
        };
        int err_type = 0;
        char* err_msg = nullptr;
        sqlift_db* sdb = sqlift_db_wrap_exec(SQLIFT_ENGINE_POSTGRES, ex,
                                             &err_type, &err_msg);
        if (!sdb) {
            std::string msg = err_msg ? err_msg : "wrap_exec failed";
            sqlift_free(err_msg);
            throw Error(ErrorCode::PostgresError,
                        "sqlift_db_wrap_exec: " + msg);
        }
        char* current_json = sqlift_extract(sdb, &err_type, &err_msg);
        if (!current_json) {
            std::string error = format_sqlift_failure(
                "failed to extract current schema", err_type, err_msg);
            sqlift_free(err_msg);
            sqlift_db_close(sdb);
            throw Error(ErrorCode::PostgresError, std::move(error));
        }
        char* desired_json = sqlift_parse_on(sdb, schema_ddl.c_str(),
                                             &err_type, &err_msg);
        if (!desired_json) {
            std::string error = format_sqlift_failure(
                "failed to parse schema DDL", err_type, err_msg);
            sqlift_free(err_msg);
            sqlift_free(current_json);
            sqlift_db_close(sdb);
            throw Error(ErrorCode::PostgresError, std::move(error));
        }
        char* plan_json = sqlift_diff(current_json, desired_json,
                                      &err_type, &err_msg);
        sqlift_free(current_json);
        sqlift_free(desired_json);
        if (!plan_json) {
            std::string error = format_sqlift_failure(
                "failed to diff schemas", err_type, err_msg);
            sqlift_free(err_msg);
            sqlift_db_close(sdb);
            throw Error(ErrorCode::PostgresError, std::move(error));
        }
        int rc = sqlift_apply(sdb, plan_json,
                              {.allow = SQLIFT_ALLOW_REBUILD},
                              &err_type, &err_msg);
        if (rc != 0) {
            std::string error = format_sqlift_failure(
                "failed to apply migration", err_type, err_msg, plan_json);
            sqlift_free(err_msg);
            sqlift_free(plan_json);
            sqlift_db_close(sdb);
            throw Error(ErrorCode::PostgresError, std::move(error));
        }
        sqlift_free(plan_json);
        sqlift_db_close(sdb);
    }
    return db;
#else
    (void)conninfo;
    (void)schema_ddl;
    throw Error(ErrorCode::PostgresError,
                "sqlpipe built without Postgres support (-DSQLPIPE_HAVE_POSTGRES)");
#endif
}
#endif

Database::~Database() = default;
Database::Database(Database&&) noexcept = default;
Database& Database::operator=(Database&&) noexcept = default;

void Database::exec(const std::string& sql) {
    impl_->watch.impl_->transition(Impl::Event::write);
    auto tsql = impl_->transpile(sql);
#ifdef SQLPIPE_HAVE_POSTGRES
#ifndef EMSCRIPTEN
    if (impl_->engine == Engine::Postgres) {
        PGresult* r = PQexec(impl_->pg, tsql.c_str());
        auto st = PQresultStatus(r);
        if (st != PGRES_COMMAND_OK && st != PGRES_TUPLES_OK) {
            std::string msg = PQresultErrorMessage(r);
            PQclear(r);
            throw Error(ErrorCode::PostgresError, msg);
        }
        PQclear(r);
        if (!impl_->callbacks.empty()) impl_->notify({});
        return;
    }
#endif
#endif
    impl_->dirty_tables.clear();
    // Every auto-flushing Master on the connection delivers what committed.
    detail::write_and_deliver(impl_->db, [&] {
        // Run every statement, like sqlite3_exec: prepare stops at the first
        // semicolon, so loop on the tail (T108).
        for (const char* rest = tsql.c_str(); *rest;) {
            sqlite3_stmt* raw = nullptr;
            const char* tail = nullptr;
            if (sqlite3_prepare_v2(impl_->db, rest, -1, &raw, &tail) != SQLITE_OK) {
                sqlite3_finalize(raw);
                throw Error(ErrorCode::SqliteError, sqlite3_errmsg(impl_->db));
            }
            rest = tail;
            if (!raw) continue;  // whitespace or comment only
            detail::StmtGuard stmt(raw);
            while (detail::step_row(raw)) {}
        }

        if (!impl_->dirty_tables.empty() && !impl_->callbacks.empty()) {
            impl_->notify(impl_->dirty_tables);
            impl_->dirty_tables.clear();
        }
    });
}

void Database::exec(const std::string& sql, const std::vector<Value>& params) {
    impl_->watch.impl_->transition(Impl::Event::write);
    if (impl_->engine != Engine::Sqlite) {
        throw Error(ErrorCode::InvalidState,
                    "bound parameters are not supported on the Postgres engine");
    }
    auto tsql = impl_->transpile(sql);
    impl_->dirty_tables.clear();
    detail::write_and_deliver(impl_->db, [&] {
        auto stmt = detail::prepare_single(impl_->db, tsql);
        detail::bind_values(impl_->db, stmt.get(), params);
        while (detail::step_row(stmt.get())) {}
        if (!impl_->dirty_tables.empty() && !impl_->callbacks.empty()) {
            impl_->notify(impl_->dirty_tables);
            impl_->dirty_tables.clear();
        }
    });
}

QueryResult Database::query(const std::string& sql,
                            const std::vector<Value>& params) const {
    if (impl_->engine != Engine::Sqlite) {
        throw Error(ErrorCode::InvalidState,
                    "bound parameters are not supported on the Postgres engine");
    }
    return sqlpipe::query(impl_->db, impl_->transpile(sql), params);
}

QueryResult Database::query(const std::string& sql) const {
#ifdef SQLPIPE_HAVE_POSTGRES
#ifndef EMSCRIPTEN
    if (impl_->engine == Engine::Postgres) {
        auto tsql = impl_->transpile(sql);
        PGresult* r = PQexec(impl_->pg, tsql.c_str());
        if (PQresultStatus(r) != PGRES_TUPLES_OK) {
            std::string msg = PQresultErrorMessage(r);
            PQclear(r);
            throw Error(ErrorCode::PostgresError, msg);
        }
        QueryResult out;
        int ncols = PQnfields(r);
        for (int i = 0; i < ncols; ++i) {
            const char* name = PQfname(r, i);
            out.columns.push_back(name ? name : "");
        }
        int nt = PQntuples(r);
        for (int i = 0; i < nt; ++i) {
            std::vector<Value> row;
            for (int j = 0; j < ncols; ++j) {
                if (PQgetisnull(r, i, j))
                    row.emplace_back(std::monostate{});
                else
                    row.emplace_back(std::string(PQgetvalue(r, i, j)));
            }
            out.rows.push_back(std::move(row));
        }
        PQclear(r);
        return out;
    }
#endif
#endif
    return sqlpipe::query(impl_->db, impl_->transpile(sql));
}

Subscription Database::subscribe(const std::string& sql,
                                  SubscriptionCallback cb) {
    return subscribe(sql, SubscribeOptions{}, std::move(cb));
}

Subscription Database::subscribe(const std::string& sql,
                                  std::vector<Value> params,
                                  SubscriptionCallback cb) {
    SubscribeOptions options;
    options.params = std::move(params);
    return subscribe(sql, std::move(options), std::move(cb));
}

Subscription Database::subscribe(const std::string& sql,
                                  SubscribeOptions options,
                                  SubscriptionCallback cb) {
    std::unique_ptr<Subscription::Impl> sub;
    {
        Impl::CancelOnExit guard{*impl_};
        QueryWatch::Impl::Registration registration(*impl_->watch.impl_);
        sub = std::make_unique<Subscription::Impl>();
        auto callback = std::make_shared<SubscriptionCallback>(std::move(cb));
        sub->id = impl_->watch.register_query(impl_->transpile(sql), std::move(options));
        try {
            impl_->callbacks.emplace(sub->id, Impl::Subscriber{std::move(callback), sub->failure});
        } catch (...) {
            // There is no callback slot yet for cancellation to find.
            impl_->watch.impl_->erase_subscription(sub->id);
            throw;
        }
        sub->db_impl = impl_;
    }
    // The registration transition schedules an initial evaluation when
    // a batch is already dispatching. Otherwise run it synchronously.
    if (impl_->watch.impl_->state == QueryWatch::Impl::State::Idle) {
        impl_->notify({}, Impl::Invalidation::Registration, sub->id);
    }
    return Subscription(std::move(sub));
}

void Database::notify(const std::set<std::string>& affected_tables) {
    impl_->notify(affected_tables);
}

void Database::notify() {
    impl_->notify({}, Impl::Invalidation::All);
}

namespace {

// Fire the Database's subscriptions for the tables replication changed,
// after whatever the application asked for itself. The Database may be
// gone by the time a late message arrives; then there is nothing to fire.
template <class Dispatch>
ChangesCallback chain_changes(ChangesCallback theirs, Dispatch fire) {
    return [theirs = std::move(theirs), fire = std::move(fire)](
               const std::set<std::string>& tables) {
        if (theirs) theirs(tables);
        fire(tables);
    };
}

} // namespace

Replica Database::replica() {
    return replica(ReplicaConfig{});
}

Replica Database::replica(ReplicaConfig config) {
    std::weak_ptr<Impl> weak = impl_;
    config.on_changes = chain_changes(std::move(config.on_changes),
        [weak](const std::set<std::string>& tables) {
            auto impl = weak.lock();
            if (!impl || impl->callbacks.empty()) return;
            impl->notify(tables);
        });
#ifdef SQLPIPE_HAVE_POSTGRES
#ifndef EMSCRIPTEN
    if (impl_->engine == Engine::Postgres) return Replica(impl_->pg, std::move(config));
#endif
#endif
    return Replica(impl_->db, std::move(config));
}

Peer Database::peer(PeerConfig config) {
    std::weak_ptr<Impl> weak = impl_;
    config.on_changes = chain_changes(std::move(config.on_changes),
        [weak](const std::set<std::string>& tables) {
            auto impl = weak.lock();
            if (!impl || impl->callbacks.empty()) return;
            impl->notify(tables);
        });
#ifdef SQLPIPE_HAVE_POSTGRES
#ifndef EMSCRIPTEN
    if (impl_->engine == Engine::Postgres) return Peer(impl_->pg, std::move(config));
#endif
#endif
    return Peer(impl_->db, std::move(config));
}

const char* database_notify_state(const Database& db) noexcept {
    return query_watch_state(db.impl_->watch);
}

std::size_t Database::subscription_count() const {
    return impl_->callbacks.size();
}

sqlite3* Database::handle() const {
    return impl_->db;
}

Engine Database::engine() const {
    return impl_->engine;
}

sqlite3* Database::sqlite_handle() const {
    return impl_->db;
}

#ifndef EMSCRIPTEN
PGconn* Database::postgres_handle() const {
#ifdef SQLPIPE_HAVE_POSTGRES
    return impl_->pg;
#else
    return nullptr;
#endif
}
#endif

std::string Database::migration(const std::string& from_ddl,
                                const std::string& to_ddl) {
    int err_type;
    char* err_msg = nullptr;

    char* from_json = sqlift_parse(from_ddl.c_str(), &err_type, &err_msg);
    if (!from_json) {
        std::string error = err_msg ? err_msg : "unknown error";
        sqlift_free(err_msg);
        throw Error(ErrorCode::SqliteError,
                    "failed to parse from_ddl: " + error);
    }

    char* to_json = sqlift_parse(to_ddl.c_str(), &err_type, &err_msg);
    if (!to_json) {
        std::string error = err_msg ? err_msg : "unknown error";
        sqlift_free(err_msg);
        sqlift_free(from_json);
        throw Error(ErrorCode::SqliteError,
                    "failed to parse to_ddl: " + error);
    }

    char* plan = sqlift_diff(from_json, to_json, &err_type, &err_msg);
    sqlift_free(from_json);
    sqlift_free(to_json);

    if (!plan) {
        std::string error = err_msg ? err_msg : "unknown error";
        sqlift_free(err_msg);
        throw Error(ErrorCode::SqliteError,
                    "failed to diff schemas: " + error);
    }

    std::string result(plan);
    sqlift_free(plan);
    return result;
}

} // namespace sqlpipe

// ── replica.cpp ─────────────────────────────────────────────────

namespace sqlpipe {

namespace {

bool sqlite_value_equal(sqlite3_value* a, sqlite3_value* b) {
    if (!a || !b) return a == b;
    int ta = sqlite3_value_type(a);
    int tb = sqlite3_value_type(b);
    if (ta != tb) return false;
    switch (ta) {
    case SQLITE_NULL:
        return true;
    case SQLITE_INTEGER:
        return sqlite3_value_int64(a) == sqlite3_value_int64(b);
    case SQLITE_FLOAT:
        return std::bit_cast<std::uint64_t>(sqlite3_value_double(a)) ==
               std::bit_cast<std::uint64_t>(sqlite3_value_double(b));
    case SQLITE_TEXT:
    case SQLITE_BLOB: {
        int na = sqlite3_value_bytes(a);
        int nb = sqlite3_value_bytes(b);
        if (na != nb) return false;
        if (na == 0) return true;
        const void* pa = ta == SQLITE_TEXT
            ? static_cast<const void*>(sqlite3_value_text(a))
            : sqlite3_value_blob(a);
        const void* pb = tb == SQLITE_TEXT
            ? static_cast<const void*>(sqlite3_value_text(b))
            : sqlite3_value_blob(b);
        if (!pa || !pb) return pa == pb;
        return std::memcmp(pa, pb, static_cast<std::size_t>(na)) == 0;
    }
    default:
        return false;
    }
}

// A resend of a change the replica already has. OMIT lets the changeset
// succeed and the sequence advance; aborting here leaves every later
// changeset a sequence gap.
bool change_already_present(int conflict, sqlite3_changeset_iter* iter) {
    const char* table = nullptr;
    int ncol = 0;
    int op = 0;
    int indirect = 0;
    if (sqlite3changeset_op(iter, &table, &ncol, &op, &indirect) != SQLITE_OK) {
        return false;
    }
    (void)table;
    (void)indirect;
    if (conflict == SQLITE_CHANGESET_NOTFOUND && op == SQLITE_DELETE) {
        return true;
    }
    if (conflict != SQLITE_CHANGESET_CONFLICT &&
        conflict != SQLITE_CHANGESET_DATA) {
        return false;
    }
    for (int i = 0; i < ncol; ++i) {
        sqlite3_value* current = nullptr;
        if (sqlite3changeset_conflict(iter, i, &current) != SQLITE_OK) return false;
        sqlite3_value* incoming = nullptr;
        if (sqlite3changeset_new(iter, i, &incoming) != SQLITE_OK) return false;
        if (incoming) {
            if (!sqlite_value_equal(incoming, current)) return false;
            continue;
        }
        if (op != SQLITE_UPDATE) return false;
        sqlite3_value* original = nullptr;
        if (sqlite3changeset_old(iter, i, &original) != SQLITE_OK) return false;
        if (original && !sqlite_value_equal(original, current)) return false;
    }
    return true;
}

} // namespace

struct Replica::Impl {
    /// This channel's seq_key and tables (see ChannelClaim). Released last.
    std::optional<detail::ChannelClaim> claim;
    sqlite3*       db = nullptr;
    /// Set when this replica is on the Postgres engine; `db` is then null.
    std::unique_ptr<PgReplicaState> pg;
    ReplicaConfig  config;
    QueryWatch     watch;
    detail::BucketCache bucket_cache;
    /// The rows this replica holds, when that is not all of them. It still
    /// reports every row of every table it tracks in a round: its rows are
    /// its claim, and the master answers with what to add and what to
    /// drop, so a table the scope stops listing is emptied.
    std::optional<Scope>  scope;
    /// What each subscription reads (ReplicaConfig::scope_from_subscriptions),
    /// its query, and the schema the scopes were derived under: a scope
    /// names columns, and ALTER TABLE changes what a query reads.
    std::map<SubscriptionId, Scope> subscription_scopes;
    std::map<SubscriptionId, std::string> subscription_queries;
    std::optional<detail::SchemaGeneration> scopes_derived_under;

    detail::SchemaGeneration schema_cookie() const { return detail::schema_generation(db); }

    /// The scope of one query, over the tables this replica replicates.
    Scope scope_of(const std::string& sql) const {
        const auto replicated = detail::get_tracked_tables(db, filter());
        return detail::scope_of_query(db, sql, &replicated);
    }

    /// A schema read inside a transaction may be rolled back, and SQLite
    /// then gives the next one its number. So what is derived there is
    /// held to be of no known schema, and is derived again.
    void scopes_are_of(detail::SchemaGeneration generation) {
        if (sqlite3_get_autocommit(db) == 0) scopes_derived_under.reset();
        else scopes_derived_under = std::move(generation);
    }

    /// Throws with nothing changed.
    void derive_scope(SubscriptionId id, const std::string& sql) {
        auto generation = schema_cookie();
        auto derived = scope_of(sql);
        if (subscription_scopes.empty()) scopes_are_of(std::move(generation));
        subscription_scopes[id] = std::move(derived);
        subscription_queries[id] = sql;
    }

    /// The scopes, derived again if the schema has changed since. A query
    /// the schema no longer prepares keeps its tables, whole: the wide
    /// answer, while the subscription itself reports the failure at the
    /// next notify.
    void refresh_scopes() {
        auto now = schema_cookie();
        if (scopes_derived_under == now) return;
        for (const auto& [id, sql] : subscription_queries) {
            try {
                subscription_scopes[id] = scope_of(sql);
            } catch (const Error&) {
                for (auto& table : subscription_scopes[id].tables) {
                    table.any_of = {ScopeClause{}};
                }
            }
        }
        scopes_are_of(std::move(now));
    }
    /// Remote sequence last supplied by the master. Empty until known.
    std::optional<Seq> observed_remote_seq;

    // Prediction state.
    enum class PredictionState : uint8_t { None, Drafting, Committed };
    PredictionState prediction = PredictionState::None;
    /// Inbound messages deferred while prediction is active and
    /// config.queue_while_predicting is set.
    std::vector<Message> prediction_queue;

    // ── Session ─────────────────────────────────────────────────────
    // Every session decision is made by machine::replica_step, which is
    // generated from machines/replica.yaml. The code here supplies the
    // facts that function reads (classify), performs the database effects
    // it names (Fx), and carries out the commands it emits (dispatch). It
    // decides nothing: to change what the replica does in some state, edit
    // the definition and regenerate.
    Replica::State        state = Replica::State::Init;
    machine::ReplicaVars  vars;
    /// Round ids count up from a random start, so two replicas of one
    /// master do not pick the same id.
    RoundId next_round = std::random_device{}() |
                         (static_cast<RoundId>(std::random_device{}()) << 32);
    /// The transition the last dispatch took, for tests and tracing.
    machine::ReplicaTransition last_transition = machine::ReplicaTransition::none;
    /// Changesets that arrived before the replica was Live, by sequence.
    /// The whole message is kept: a scoped one's deletes and its patchset
    /// flag are as much the changeset as its blob (Astra review,
    /// 2026-12-14: holding only the blob lost a scoped delete).
    std::map<Seq, ChangesetMsg> held;
    /// A master far ahead of a replica that never goes Live must not grow
    /// this without limit. When one more arrives the highest is shed: the
    /// lowest are the ones that apply next (Hold in formal/Sync.tla).
    /// Turning the arrival away instead kept a buffer of changesets past a
    /// gap and refused the one that filled it, round after round (Gemini
    /// review, 2026-12-14).
    static constexpr std::size_t kMaxHeldChangesets = 64;
    /// The highest sequence shed from `held` since it was last dropped, or
    /// 0. The next round answers for it, and so does a diff that reaches
    /// it. A replica that goes Live below it has neither, and on a
    /// transport that does not keep order nothing else brings the changeset
    /// back: after the held ones are released the machine is shown this
    /// sequence (recv_shed) and starts a round if the replica is short of
    /// it (Astra review, 2026-12-14: forgotten, it left a replica Live
    /// behind a master that had stopped writing).
    Seq shed = 0;
    /// Said once each time the buffer fills, not for every changeset shed.
    bool held_full_logged = false;

    Impl(sqlite3* db_, ReplicaConfig cfg)
        : db(db_), config(std::move(cfg)), watch(db_) {
        if (!protocol_supported(config.protocol_version)) {
            throw Error(ErrorCode::ProtocolError,
                        "unsupported ReplicaConfig::protocol_version: " +
                        std::to_string(config.protocol_version));
        }
        vars.wire_version = config.protocol_version;
    }
    bool probe_registered = false;
    ~Impl() {
        if (probe_registered) detail::replica_probes().erase(db);
    }
#ifndef EMSCRIPTEN
#ifdef SQLPIPE_HAVE_POSTGRES
    Impl(PGconn* conn, ReplicaConfig cfg)
        : db(nullptr), config(cfg), watch(conn) {
        pg = std::make_unique<PgReplicaState>(conn, std::move(cfg));
        config = pg->config;
        // The one version this engine speaks. Being below
        // kProtocolVersion, it also means no round ids and no fallback.
        vars.wire_version = kPostgresProtocolVersion;
        dispatch(machine::ReplicaEvent::start, {}, nullptr);
    }
#endif
#endif

    const std::set<std::string>* filter() const {
        return config.table_filter ? &*config.table_filter : nullptr;
    }

    mutable detail::FingerprintCache schema_cache;
    /// This database's schema fingerprint, as it is now.
    const SchemaVersion& schema_now() const { return schema_cache.get(db, filter()); }

    /// Whether adopting this master's schema could drop a table the
    /// master has and does not say: this replica holds a table releases
    /// before 0.40 hid from replication (hidden_before_literal_names),
    /// and the master's fingerprint does not say it counts such tables.
    /// A master of such a release sends a schema without the table
    /// whether or not it has one, and adopting that dropped the
    /// replica's, rows and all (Astra review, 2026-12-15). A master of
    /// this release with no such table reads the same, so it is refused
    /// too: the table is the application's to drop.
    bool hidden_from(const SchemaVersion& masters) const {
        if (!masters.empty() &&
            masters[0] == static_cast<std::uint8_t>(
                SchemaFingerprintAlgo::SqliftSha256LiteralNames)) {
            return false;
        }
        for (const auto& table : detail::get_tracked_tables(db, filter())) {
            if (!detail::hidden_before_literal_names(table)) continue;
            SQLPIPE_LOG(config.on_log, LogLevel::Error,
                        "not adopting the master's schema: this replica has the "
                        "table '{}', which releases of sqlpipe before 0.40 left out "
                        "of replication for its name, and the master's schema does "
                        "not say whether the master has no such table or hides it. "
                        "Adopting it would drop the table and its rows. Upgrade the "
                        "master, or drop or rename the table on this replica",
                        table);
            return true;
        }
        return false;
    }

    /// Where the database records that a partial diff moved the rows
    /// without the sequence (machines/replica.yaml, `dirty`).
    std::string dirty_key() const { return config.seq_key + "_dirty"; }

    void report(DiffPhase phase, const std::string& table,
                std::int64_t done, std::int64_t total) {
        if (config.on_progress) {
            config.on_progress(DiffProgress{phase, table, done, total});
        }
    }

    /// The test seam detail::probe_replica (see world_probes).
    std::string probe() const {
        std::string out = std::string("{\"state\":\"") +
            machine::replica_state_name(state) + "\",\"seq\":" + std::to_string(vars.seq) +
            ",\"round\":\"" + std::to_string(vars.round) + "\",\"round_open\":" +
            (vars.round_open ? "true" : "false") + ",\"wire_version\":" +
            std::to_string(vars.wire_version) + ",\"dirty\":" +
            (vars.dirty ? "true" : "false") + ",\"unpaired\":" +
            std::to_string(vars.unpaired) + ",\"cleared\":" +
            (vars.cleared ? "true" : "false") + ",\"held\":[";
        bool first = true;
        for (const auto& [seq, held_msg] : held) {
            out += (first ? "" : ",") + std::to_string(seq);
            first = false;
        }
        return out + "],\"shed\":" + std::to_string(shed) + "}";
    }

    void init() {
        // Validate tracked tables up front so an unsupported table (WITHOUT
        // ROWID, or a non-INTEGER-PRIMARY-KEY that rowid-keyed diff sync cannot
        // handle safely) is rejected at construction rather than mid-handshake
        // (F1), and claim them before writing anything.
        detail::get_tracked_tables(db, filter(),
            config.on_log ? &config.on_log : nullptr);
        claim.emplace(db, config.seq_key, filter(), false);
        detail::ensure_meta_table(db);
        if (detail::world_probes) {
            detail::replica_probes()[db] = [this] { return probe(); };
            probe_registered = true;
        }
        dispatch(machine::ReplicaEvent::start, {}, nullptr);
        SQLPIPE_LOG(config.on_log, LogLevel::Info, "replica initialized at seq={}", vars.seq);
    }

    /// The tables this replica takes from the master, to look a name from
    /// a message or from the catalogue up in.
    detail::NameSet tracked_set() {
        if (pg) return detail::name_set(pg->tracked(), /*exact=*/true);
        auto tracked = detail::get_tracked_tables(db, filter());
        return {tracked.begin(), tracked.end()};
    }

    SchemaVersion fingerprint() {
        if (pg) return pg->fingerprint();
        return schema_now();
    }


    // ── Effects: the database operations the machine names ──────────

    /// Rows and sequence of one live changeset, in one transaction. The
    /// caller has checked the sequence and the tables.
    std::vector<ChangeEvent> apply_changeset_rows(const Changeset& data, Seq new_seq) {
        bucket_cache.trim();
        // The suppressor outlives the transaction guard so a rollback cannot
        // run the same user triggers the apply just skipped.
        detail::IgnoreTriggerWrites ignore_triggers(db);
        // One transaction for the rows and the sequence. A failure rolls
        // both back so a partial apply is not committed and the persisted
        // sequence does not move past unapplied data.
        detail::exec(db, "BEGIN");
        bool committed = false;
        struct TxGuard {
            sqlite3* db;
            bool* committed;
            ~TxGuard() {
                if (*committed) return;
                sqlite3_exec(db, "ROLLBACK", nullptr, nullptr, nullptr);
            }
        } tx_guard{db, &committed};

        // Sessions include rows changed by FK actions. Replaying the actions
        // here can change a later entry's old values before it is checked.
        // NO ACTION suppresses that second execution, not FK validation.
        //
        // The conflict handler runs inside SQLite, which an exception must
        // not cross: one from on_conflict (or from reading the row) is
        // kept, the apply is aborted, and it is rethrown once SQLite has
        // returned and the transaction guard can roll back.
        struct ConflictContext {
            ReplicaConfig* config;
            std::exception_ptr failure;
        } conflict_ctx{&config, {}};
        int rc = sqlite3changeset_apply_v2(
            db,
            static_cast<int>(data.size()),
            const_cast<void*>(static_cast<const void*>(data.data())),
            nullptr,
            [](void* ctx, int conflict_type, sqlite3_changeset_iter* iter)
                noexcept -> int {
                auto& cc = *static_cast<ConflictContext*>(ctx);
                if (cc.failure) return SQLITE_CHANGESET_ABORT;
                try {
                    if (change_already_present(conflict_type, iter)) {
                        return SQLITE_CHANGESET_OMIT;
                    }
                    auto* cfg = cc.config;
                    if (!cfg->on_conflict) {
                        return SQLITE_CHANGESET_ABORT;
                    }

                    auto event = detail::extract_event(iter);

                    ConflictType ct;
                    switch (conflict_type) {
                    case SQLITE_CHANGESET_DATA:        ct = ConflictType::Data; break;
                    case SQLITE_CHANGESET_NOTFOUND:    ct = ConflictType::NotFound; break;
                    case SQLITE_CHANGESET_CONFLICT:    ct = ConflictType::Conflict; break;
                    case SQLITE_CHANGESET_CONSTRAINT:  ct = ConflictType::Constraint; break;
                    case SQLITE_CHANGESET_FOREIGN_KEY: ct = ConflictType::ForeignKey; break;
                    default:                           ct = ConflictType::Data; break;
                    }

                    auto action = cfg->on_conflict(ct, event);
                    switch (action) {
                    case ConflictAction::Omit:    return SQLITE_CHANGESET_OMIT;
                    case ConflictAction::Replace: return SQLITE_CHANGESET_REPLACE;
                    case ConflictAction::Abort:   return SQLITE_CHANGESET_ABORT;
                    default:                      return SQLITE_CHANGESET_ABORT;
                    }
                } catch (...) {
                    cc.failure = std::current_exception();
                    return SQLITE_CHANGESET_ABORT;
                }
            },
            &conflict_ctx, nullptr, nullptr, SQLITE_CHANGESETAPPLY_FKNOACTION);

        if (conflict_ctx.failure) std::rethrow_exception(conflict_ctx.failure);
        if (rc != SQLITE_OK) {
            throw Error(ErrorCode::SqliteError,
                        std::string("changeset_apply: ") + sqlite3_errmsg(db));
        }

        auto events = detail::collect_events(data);

        // SQLPIPE_SEQ_AFTER_APPLY: persisted seq moves only with the
        // committed rows, never before apply succeeds.
        detail::write_seq(db, new_seq, config.seq_key);
        detail::exec(db, "COMMIT");
        committed = true;
        observed_remote_seq = new_seq;
        return events;
    }

    /// Names in a diff are data. A delete or patchset that names a table
    /// this replica does not take from the sender, or that closes the
    /// quotes around an identifier, must not run.
    void check_diff_tables(const DiffReadyMsg& m) {
        auto known = tracked_set();
        for (const auto& td : m.deletes) {
            if (!known.contains(td.table)) {
                throw Error(ErrorCode::ProtocolError,
                            "diff delete names an untracked table");
            }
        }
        detail::require_tables(m.patchset, known, "diff patchset");
    }

    /// Delete, without reporting them, the rows a diff's patchset is about
    /// to write: each is identified by its primary key, the way the
    /// patchset itself names it.
    void remove_rows_rewritten_by(const Changeset& patchset) {
        sqlite3_changeset_iter* raw = nullptr;
        if (sqlite3changeset_start(&raw, static_cast<int>(patchset.size()),
                const_cast<void*>(static_cast<const void*>(patchset.data()))) != SQLITE_OK) {
            throw Error(ErrorCode::SqliteError, "diff patchset: cannot read");
        }
        std::unique_ptr<sqlite3_changeset_iter, decltype(&sqlite3changeset_finalize)>
            iter(raw, sqlite3changeset_finalize);
        std::string table;
        detail::StmtGuard del;
        std::vector<int> key_columns;
        while (sqlite3changeset_next(raw) == SQLITE_ROW) {
            const char* name = nullptr;
            int ncol = 0, op = 0, indirect = 0;
            sqlite3changeset_op(raw, &name, &ncol, &op, &indirect);
            if (op != SQLITE_INSERT) continue;
            if (!del.get() || table != name) {
                table = name;
                unsigned char* is_pk = nullptr;
                int npk = 0;
                sqlite3changeset_pk(raw, &is_pk, &npk);
                key_columns.clear();
                // A patchset numbers the columns it carries, which are
                // the ones that are not generated.
                std::vector<std::string> names;
                for (const auto& column : detail::table_columns(db, table)) {
                    if (!column.generated) names.push_back(column.name);
                }
                std::string where;
                for (int c = 0; c < npk && c < static_cast<int>(names.size()); ++c) {
                    if (!is_pk[c]) continue;
                    key_columns.push_back(c);
                    where += (where.empty() ? "" : " AND ") +
                             detail::quote_ident(names[static_cast<std::size_t>(c)]) + " = ?";
                }
                if (key_columns.empty()) {
                    throw Error(ErrorCode::SqliteError,
                                "diff patchset: table '" + table + "' has no primary key");
                }
                del = detail::prepare(db, ("DELETE FROM " + detail::quote_ident(table) +
                                           " WHERE " + where).c_str());
            }
            sqlite3_reset(del.get());
            for (std::size_t k = 0; k < key_columns.size(); ++k) {
                sqlite3_value* v = nullptr;
                sqlite3changeset_new(raw, key_columns[k], &v);
                sqlite3_bind_value(del.get(), static_cast<int>(k + 1), v);
            }
            detail::step_done(db, del.get());
        }
    }

    /// The error for a diff row this replica's tables would not take. The
    /// row is inserted again, alone, to get SQLite's own reason for it.
    detail::RowsRejected diff_row_refused(const ChangeEvent& row, int conflict_type) {
        std::string key;
        for (std::size_t c = 0; c < row.pk_flags.size() && c < row.new_values.size(); ++c) {
            if (!row.pk_flags[c]) continue;
            key += (key.empty() ? "" : ", ") + detail::value_text(row.new_values[c]);
        }
        std::string reason;
        if (conflict_type == SQLITE_CHANGESET_CONSTRAINT ||
            conflict_type == SQLITE_CHANGESET_CONFLICT) {
            sqlite3_exec(db, "SAVEPOINT sqlpipe_diff_reason", nullptr, nullptr, nullptr);
            try {
                // The row's values are those of the columns a patchset
                // carries, in order. They are named, so that the reason
                // is never about the shape of this insert.
                std::string names, marks;
                std::size_t carried = 0;
                for (const auto& column : detail::table_columns(db, row.table)) {
                    if (column.generated) continue;
                    names += (carried ? ", " : "") + detail::quote_ident(column.name);
                    marks += carried ? ", ?" : "?";
                    ++carried;
                }
                if (carried == row.new_values.size()) {
                    auto ins = detail::prepare(db, ("INSERT INTO " + detail::quote_ident(row.table) +
                                                    " (" + names + ") VALUES (" + marks + ")").c_str());
                    detail::bind_values(db, ins.get(), row.new_values);
                    detail::step_done(db, ins.get());
                }
            } catch (const Error& e) {
                reason = e.what();
            }
            sqlite3_exec(db, "ROLLBACK TO sqlpipe_diff_reason; RELEASE sqlpipe_diff_reason",
                         nullptr, nullptr, nullptr);
        }
        if (reason.empty()) {
            reason = conflict_type == SQLITE_CHANGESET_FOREIGN_KEY
                ? "a foreign key constraint failed" : "a constraint failed";
        }
        SQLPIPE_LOG(config.on_log, LogLevel::Error,
                    "diff row of table '{}' with key {} refused: {}", row.table, key, reason);
        return detail::RowsRejected(ErrorCode::SqliteError,
                                    "diff row of table '" + row.table + "' with key " + key +
                                    " refused: " + reason);
    }

    /// The patchset and deletes of a diff, in one transaction. A complete
    /// diff also stores its sequence and must leave foreign keys valid; a
    /// partial one does neither, since the rows it refers to may arrive in
    /// a later round and the last round checks them all.
    std::vector<ChangeEvent> apply_diff_rows(const DiffReadyMsg& m) {
        std::vector<ChangeEvent> events;

        // Save and disable foreign keys.
        auto fk_stmt = detail::prepare(db, "PRAGMA foreign_keys");
        bool fk_was_on = false;
        if (detail::step_row(fk_stmt.get())) {
            fk_was_on = sqlite3_column_int(fk_stmt.get(), 0) != 0;
        }
        fk_stmt = detail::StmtGuard{};

        // Roll back the transaction and restore foreign_keys on any failure
        // between BEGIN and COMMIT (delete loop, write_seq, etc.) so an
        // exception never leaves the caller's connection with an open
        // transaction and FK enforcement disabled (F7).
        // User triggers must not run for the patchset or the rowid deletes.
        bool committed = false;
        struct TxGuard {
            sqlite3* db;
            bool fk_was_on;
            bool* committed;
            ~TxGuard() {
                if (*committed) return;
                sqlite3_exec(db, "ROLLBACK", nullptr, nullptr, nullptr);
                if (fk_was_on) {
                    sqlite3_exec(db, "PRAGMA foreign_keys = ON",
                                 nullptr, nullptr, nullptr);
                }
            }
        } tx_guard{db, fk_was_on, &committed};
        detail::IgnoreTriggerWrites ignore_triggers(db);
        if (fk_was_on) {
            detail::exec(db, "PRAGMA foreign_keys = OFF");
        }

        detail::exec(db, "BEGIN");

        report(DiffPhase::ApplyingPatchset, {},
               0, static_cast<std::int64_t>(m.deletes.size()) + 1);

        std::vector<ChangeEvent> deleted;
        // Delete rows by rowid.
        for (const auto& td : m.deletes) {
            if (td.rowids.empty()) continue;
            auto columns = detail::writable_columns(db, td.table);
            std::string sel_sql = "SELECT " + columns.names + " FROM " +
                detail::quote_ident(td.table) + " WHERE rowid = ?";
            for (auto rid : td.rowids) {
                // Query the row before deleting to collect change events.
                auto sel_stmt = detail::prepare(db, sel_sql.c_str());
                sqlite3_bind_int64(sel_stmt.get(), 1, rid);
                if (detail::step_row(sel_stmt.get())) {
                    ChangeEvent ev;
                    ev.table = td.table;
                    ev.op = OpType::Delete;
                    int ncol = sqlite3_column_count(sel_stmt.get());
                    ev.old_values.resize(static_cast<std::size_t>(ncol));
                    for (int c = 0; c < ncol; ++c) {
                        ev.old_values[static_cast<std::size_t>(c)] =
                            detail::to_value(
                                sqlite3_column_value(sel_stmt.get(), c));
                    }
                    deleted.push_back(std::move(ev));
                }
                sel_stmt = detail::StmtGuard{};

                std::string del_sql =
                    "DELETE FROM " + detail::quote_ident(td.table) +
                    " WHERE rowid = ?";
                auto del_stmt = detail::prepare(db, del_sql.c_str());
                sqlite3_bind_int64(del_stmt.get(), 1, rid);
                detail::step_done(db, del_stmt.get());
            }
        }

        // The patchset's rows go in only once every row they replace is
        // out. A diff moves the replica from its rows to the master's, and
        // an order that inserts before it deletes passes through states the
        // master never had: a UNIQUE value moving between rows collides
        // with itself on the way (Jevons, 2026-12-14). With the old rows
        // gone, an insert can conflict only with a constraint the master's
        // rows really break, and that is reported with its table and key.
        if (!m.patchset.empty()) {
            remove_rows_rewritten_by(m.patchset);

            struct Refusal {
                bool seen = false;
                ChangeEvent row;
                int type = 0;
            } refusal;
            int rc = sqlite3changeset_apply(
                db,
                static_cast<int>(m.patchset.size()),
                const_cast<void*>(
                    static_cast<const void*>(m.patchset.data())),
                nullptr,
                [](void* ctx, int type, sqlite3_changeset_iter* iter) -> int {
                    auto* r = static_cast<Refusal*>(ctx);
                    if (!r->seen) {
                        r->seen = true;
                        r->type = type;
                        r->row = detail::extract_event(iter);
                    }
                    return SQLITE_CHANGESET_ABORT;
                },
                &refusal);

            if (rc != SQLITE_OK) {
                // TxGuard rolls back and restores foreign_keys.
                if (refusal.seen) throw diff_row_refused(refusal.row, refusal.type);
                throw Error(ErrorCode::SqliteError,
                            std::string("diff patchset apply: ") +
                            sqlite3_errmsg(db));
            }

            events = detail::collect_events(m.patchset);
        }

        events.insert(events.end(), std::make_move_iterator(deleted.begin()),
                      std::make_move_iterator(deleted.end()));

        // Upserts and deletes may temporarily break references. Check the
        // final state before committing while FK actions are still disabled.
        // A partial diff is not a final state: the rows it refers to may
        // arrive in a later round, and the last round checks them all.
        // Nor does a replica that holds part of the database have every
        // parent its rows refer to.
        //
        // Only a violation that involves a replicated table is the diff's.
        // The diff wrote nothing else, so rows of two of this database's
        // own tables that disagree did so before it, and are no reason to
        // refuse the master's rows, still less to clear them (Gemini
        // review, 2026-12-14).
        if (fk_was_on && !m.partial && !m.scoped) {
            const auto replicated = tracked_set();
            auto broken = detail::foreign_key_violation(db, [&](const auto& v) {
                return replicated.contains(v.child) || replicated.contains(v.parent);
            });
            if (broken) {
                throw detail::RowsRejected(
                    ErrorCode::SqliteError,
                    "diff violates a foreign key constraint: rows of '" + broken->child +
                    "' lack their parent in '" + broken->parent + "'");
            }
        }

        // With the rows, so both survive the process or neither does: a
        // complete diff moves the sequence, and a partial one records
        // that the rows no longer correspond to it.
        if (!m.partial) detail::write_seq(db, m.seq, config.seq_key);
        detail::write_seq(db, m.partial ? 1 : 0, dirty_key());
        detail::exec(db, "COMMIT");
        committed = true;
        if (fk_was_on) {
            detail::exec(db, "PRAGMA foreign_keys = ON");
        }
        if (!m.partial) observed_remote_seq = m.seq;
        return events;
    }

    /// Every row of the replicated tables, deleted in one transaction that
    /// also records the rows no longer match the stored sequence (`dirty`).
    /// Reported as deletes, as a diff's deletes are.
    std::vector<ChangeEvent> clear_replicated_rows() {
        std::vector<ChangeEvent> events;
        auto fk_stmt = detail::prepare(db, "PRAGMA foreign_keys");
        bool fk_was_on = detail::step_row(fk_stmt.get()) &&
                         sqlite3_column_int(fk_stmt.get(), 0) != 0;
        fk_stmt = detail::StmtGuard{};
        bool committed = false;
        struct TxGuard {
            sqlite3* db;
            bool fk_was_on;
            bool* committed;
            ~TxGuard() {
                if (!*committed) sqlite3_exec(db, "ROLLBACK", nullptr, nullptr, nullptr);
                if (fk_was_on) {
                    sqlite3_exec(db, "PRAGMA foreign_keys = ON", nullptr, nullptr, nullptr);
                }
            }
        } tx_guard{db, fk_was_on, &committed};
        detail::IgnoreTriggerWrites ignore_triggers(db);
        if (fk_was_on) detail::exec(db, "PRAGMA foreign_keys = OFF");
        detail::exec(db, "BEGIN");
        for (const auto& table : detail::get_tracked_tables(db, filter())) {
            auto columns = detail::writable_columns(db, table);
            auto rows = detail::prepare(db, ("SELECT " + columns.names + " FROM " +
                                             detail::quote_ident(table)).c_str());
            while (detail::step_row(rows.get())) {
                ChangeEvent ev;
                ev.table = table;
                ev.op = OpType::Delete;
                int ncol = sqlite3_column_count(rows.get());
                for (int c = 0; c < ncol; ++c) {
                    ev.old_values.push_back(
                        detail::to_value(sqlite3_column_value(rows.get(), c)));
                }
                events.push_back(std::move(ev));
            }
            rows = detail::StmtGuard{};
            detail::exec(db, ("DELETE FROM " + detail::quote_ident(table)).c_str());
        }
        // Foreign keys are off for the deletes, so no ON DELETE action
        // runs. A row of a table this replica does not replicate that
        // refers to a replicated row would be left without it: refuse
        // instead, and roll back (Astra review, 2026-12-14).
        // The parent is named as the REFERENCES clause spelled it, which
        // the set matches in any case (Gemini review, 2026-12-14).
        if (fk_was_on) {
            const auto replicated = tracked_set();
            auto orphaned = detail::foreign_key_violation(db, [&](const auto& v) {
                return replicated.contains(v.parent);
            });
            if (orphaned) {
                throw Error(ErrorCode::SqliteError,
                            "clearing the replicated tables would leave rows of '" +
                            orphaned->child + "' without their parent in '" +
                            orphaned->parent + "'");
            }
        }
        detail::write_seq(db, 1, dirty_key());
        detail::exec(db, "COMMIT");
        committed = true;
        return events;
    }

    /// What the machine asks of the database and the application while it
    /// decides a step. Each effect reports its outcome; an error it met is
    /// kept for the `rethrow` command.
    struct Fx {
        Impl&                    self;
        const Message*           msg;
        std::vector<ChangeEvent> events;
        std::exception_ptr       error;

        RoundId fresh_round() {
            if (++self.next_round == 0) ++self.next_round;
            return self.next_round;
        }

        Seq stored_seq() {
            if (self.pg) return self.pg->read_seq();
            return detail::read_seq(self.db, self.config.seq_key);
        }

        /// The Postgres engine speaks no version with partial diffs.
        bool stored_dirty() {
            if (self.pg) return false;
            return detail::read_seq(self.db, self.dirty_key()) != 0;
        }

        // The check runs first and changes nothing, so a refused message
        // leaves the replica where it was; a failure after it has rolled
        // back. Rows the replica's tables refuse are `rejected` where the
        // effect has that outcome (a diff); every other failure is
        // `failed`, and stops the replica.
        template <class Outcome, class Check, class Apply>
        Outcome guarded(Check check, Apply apply) {
            try {
                check();
            } catch (...) {
                error = std::current_exception();
                return Outcome::refused;
            }
            try {
                events = apply();
            } catch (const detail::RowsRejected&) {
                error = std::current_exception();
                if constexpr (requires { Outcome::rejected; }) return Outcome::rejected;
                else return Outcome::failed;
            } catch (...) {
                error = std::current_exception();
                return Outcome::failed;
            }
            return Outcome::ok;
        }

        machine::ReplicaApplyDiffOutcome apply_diff() {
            const auto& m = std::get<DiffReadyMsg>(*msg);
            self.report(DiffPhase::ApplyingPatchset, {},
                        0, static_cast<std::int64_t>(m.deletes.size()) + 1);
            if (self.pg) {
                return guarded<machine::ReplicaApplyDiffOutcome>(
                    [&] { self.pg->check_diff(m); },
                    [&] { return self.pg->apply_diff(m); });
            }
            return guarded<machine::ReplicaApplyDiffOutcome>(
                [&] { self.check_diff_tables(m); },
                [&] { return self.apply_diff_rows(m); });
        }

        machine::ReplicaApplyPartialDiffOutcome apply_partial_diff() {
            const auto& m = std::get<DiffReadyMsg>(*msg);
            if (self.pg) {
                return guarded<machine::ReplicaApplyPartialDiffOutcome>(
                    [&] { self.pg->check_diff(m); },
                    [&] { return self.pg->apply_diff(m); });
            }
            return guarded<machine::ReplicaApplyPartialDiffOutcome>(
                [&] { self.check_diff_tables(m); },
                [&] { return self.apply_diff_rows(m); });
        }

        machine::ReplicaApplyChangesetOutcome apply_changeset() {
            const auto& m = std::get<ChangesetMsg>(*msg);
            if (self.pg) {
                return guarded<machine::ReplicaApplyChangesetOutcome>(
                    [&] { self.pg->check_changeset(m.data); },
                    [&] { return self.pg->apply_changeset(m.data, m.seq); });
            }
            if (m.scoped) {
                // Rows as they now stand, and rows to drop: what a diff
                // carries, applied the way a diff is.
                DiffReadyMsg rows{m.seq, m.data, m.deletes};
                rows.scoped = true;
                return guarded<machine::ReplicaApplyChangesetOutcome>(
                    [&] { self.check_diff_tables(rows); },
                    [&] {
                        self.bucket_cache.trim();
                        return self.apply_diff_rows(rows);
                    });
            }
            return guarded<machine::ReplicaApplyChangesetOutcome>(
                [&] { detail::require_tables(m.data, self.tracked_set(), "changeset"); },
                [&] { return self.apply_changeset_rows(m.data, m.seq); });
        }

        /// The replica's tables refused a diff's rows (the error is kept
        /// for `rethrow`): empty them so the next round sends everything.
        /// Said once, as a warning, with the reason.
        machine::ReplicaClearRowsOutcome clear_rows() {
            std::string why = "unknown error";
            try {
                if (error) std::rethrow_exception(error);
            } catch (const std::exception& e) {
                why = e.what();
            } catch (...) {}
            if (self.pg) {
                // The engine has no record of rows moved without the
                // sequence, so it cannot clear them safely: it stops.
                return machine::ReplicaClearRowsOutcome::failed;
            }
            try {
                events = self.clear_replicated_rows();
            } catch (const std::exception& e) {
                SQLPIPE_LOG(self.config.on_log, LogLevel::Error,
                            "a diff could not be applied ({}), and clearing the "
                            "replicated tables failed too ({})", why, e.what());
                return machine::ReplicaClearRowsOutcome::failed;
            }
            SQLPIPE_LOG(self.config.on_log, LogLevel::Warn,
                        "a diff could not be applied ({}); cleared the replicated "
                        "tables, converging from empty", why);
            return machine::ReplicaClearRowsOutcome::ok;
        }

        machine::ReplicaResolveSchemaOutcome resolve_schema() {
            const auto& m = std::get<ErrorMsg>(*msg);
            bool resolved = false;
            if (self.pg) {
                // This engine neither asks the application nor adopts: a
                // schema mismatch stops the replica.
            } else if (!m.remote_schema_version.empty() &&
                       m.remote_schema_version ==
                           self.schema_now()) {
                // The master names the schema this replica already has: the
                // application changed both, or the notice is late. There is
                // nothing to adopt and nothing to refuse.
                resolved = true;
            } else if (self.config.on_schema_mismatch) {
                auto my_sv = self.schema_now();
                resolved = self.config.on_schema_mismatch(
                    m.remote_schema_version, my_sv, m.remote_schema_sql);
            } else if (self.config.schema_policy == SchemaPolicy::Adopt &&
                       !m.remote_schema_sql.empty() &&
                       self.hidden_from(m.remote_schema_version)) {
                // Nothing is adopted: see hidden_from.
            } else if (self.config.schema_policy == SchemaPolicy::Adopt &&
                       !m.remote_schema_sql.empty()) {
                resolved = detail::auto_migrate_schema(
                    self.db, m.remote_schema_sql, self.filter(),
                    self.config.on_log);
                // Adopted means the schemas now match, not that a
                // migration ran. A replica whose table_filter leaves out a
                // table the master replicates migrates what it has and
                // still differs; calling that resolved sent it round after
                // round, each refused, with nothing said (Jevons,
                // 2026-12-14). It stops instead, saying why.
                if (resolved && !m.remote_schema_version.empty() &&
                    m.remote_schema_version != self.schema_now()) {
                    resolved = false;
                    SQLPIPE_LOG(self.config.on_log, LogLevel::Error,
                                "adopted the master's schema for this replica's "
                                "tables, but the schemas still differ (replica={}, "
                                "master={}): the master replicates tables or "
                                "columns this replica does not take. A replica "
                                "with a table_filter must list every table the "
                                "master replicates; one with no filter follows "
                                "the master's whole schema",
                                detail::fingerprint_hex(self.schema_now()),
                                detail::fingerprint_hex(m.remote_schema_version));
                }
            }
            return resolved ? machine::ReplicaResolveSchemaOutcome::resolved
                            : machine::ReplicaResolveSchemaOutcome::unresolved;
        }
    };

    // ── Commands: what the machine tells the executor to do ─────────

    OutMessage bucket_hashes_msg(const machine::ReplicaVars& v) {
        if (pg) {
            return tagged(Message{BucketHashesMsg{
                pg->buckets(), machine::replica_claimed_seq(v),
                v.wire_version, pg->fingerprint(), v.round, {}}});
        }
        if (config.scope_from_subscriptions) {
            refresh_scopes();
            Scope wanted;
            for (const auto& [id, s] : subscription_scopes) {
                wanted = scope_union(wanted, s);
            }
            scope = std::move(wanted);
        }
        report(DiffPhase::ComputingBuckets, {}, 0, 0);
        auto buckets = bucket_cache.all(
            db, filter(), config.bucket_size, config.incremental_hashes);
        report(DiffPhase::ComputingBuckets, {},
               static_cast<std::int64_t>(buckets.size()),
               static_cast<std::int64_t>(buckets.size()));
        auto sv = schema_now();
        SQLPIPE_LOG(config.on_log, LogLevel::Info,
                    "sending {} bucket hashes (seq={})", buckets.size(), v.seq);
        BucketHashesMsg msg{
            std::move(buckets), machine::replica_claimed_seq(v),
            v.wire_version, sv, v.round, {}};
        if (scope) {
            if (v.wire_version < kProtocolVersion) {
                throw Error(ErrorCode::InvalidState,
                            "a scope needs protocol version " +
                            std::to_string(kProtocolVersion) +
                            "; this session runs at " +
                            std::to_string(v.wire_version));
            }
            msg.scope = scope;
        }
        return tagged(Message{std::move(msg)});
    }

    OutMessage row_hashes_msg(const NeedBucketsMsg& m, RoundId round) {
        if (pg) {
            auto hashes = pg->row_hashes(m);
            hashes.round = round;
            return tagged(Message{std::move(hashes)});
        }
        RowHashesMsg rh;
        rh.round = round;
        std::int64_t ranges_done = 0;
        auto ranges_total = static_cast<std::int64_t>(m.ranges.size());
        for (const auto& range : m.ranges) {
            report(DiffPhase::ComputingRowHashes, range.table,
                   ranges_done, ranges_total);
            auto rows = detail::compute_row_hashes(
                db, range.table, range.lo, range.hi);

            RowHashesEntry entry;
            entry.table = range.table;
            entry.lo = range.lo;
            entry.hi = range.hi;

            // Run-length encode: group contiguous rowids.
            if (!rows.empty()) {
                RowHashRun current_run;
                current_run.start_rowid = rows[0].rowid;
                current_run.count = 1;
                current_run.hashes.push_back(rows[0].hash);

                for (std::size_t i = 1; i < rows.size(); ++i) {
                    if (rows[i].rowid ==
                        current_run.start_rowid + current_run.count) {
                        // Contiguous.
                        current_run.count++;
                        current_run.hashes.push_back(rows[i].hash);
                    } else {
                        // Gap — start a new run.
                        entry.runs.push_back(std::move(current_run));
                        current_run = RowHashRun{};
                        current_run.start_rowid = rows[i].rowid;
                        current_run.count = 1;
                        current_run.hashes.push_back(rows[i].hash);
                    }
                }
                entry.runs.push_back(std::move(current_run));
            }

            rh.entries.push_back(std::move(entry));
            ++ranges_done;
        }

        SQLPIPE_LOG(config.on_log, LogLevel::Info, "sending row hashes for {} ranges", m.ranges.size());
        return tagged(Message{std::move(rh)});
    }

    /// The event a message is, and the facts about it the guards read.
    std::pair<machine::ReplicaEvent, machine::ReplicaInput>
    classify(const Message& msg) {
        using E = machine::ReplicaEvent;
        machine::ReplicaInput in;
        E event = std::visit([&](const auto& m) -> E {
            using T = std::decay_t<decltype(m)>;
            if constexpr (std::is_same_v<T, HelloMsg>) {
                in.version = m.protocol_version;
                in.last_seq = m.last_seq;
                return E::recv_hello;
            } else if constexpr (std::is_same_v<T, NeedBucketsMsg>) {
                in.round = m.round;
                in.ranges_empty = m.ranges.empty();
                in.tables_known = true;
                if (!m.ranges.empty()) {
                    auto known = tracked_set();
                    for (const auto& range : m.ranges) {
                        if (!known.contains(range.table)) in.tables_known = false;
                    }
                }
                return E::recv_need_buckets;
            } else if constexpr (std::is_same_v<T, DiffReadyMsg>) {
                in.round = m.round;
                in.seq = m.seq;
                in.partial = m.partial;
                return E::recv_diff_ready;
            } else if constexpr (std::is_same_v<T, ChangesetMsg>) {
                in.seq = m.seq;
                return E::recv_changeset;
            } else if constexpr (std::is_same_v<T, ErrorMsg>) {
                in.round = m.round;
                in.schema_mismatch = m.code == ErrorCode::SchemaMismatch;
                in.resync_needed = m.code == ErrorCode::ResyncNeeded;
                // A master that predates this build's version refuses the
                // offer by name (T115). The Postgres engine speaks one
                // version and has nothing to fall back to.
                in.version_refusal = !pg &&
                    m.code == ErrorCode::ProtocolError &&
                    m.detail.starts_with("unsupported protocol version");
                return E::recv_error;
            } else {
                return E::recv_other;
            }
        }, msg);
        return {event, in};
    }

    /// Step the machine on one event and carry out what it decides. The new
    /// state is installed before any command runs. The step's effects have
    /// committed by then, and the state says what they did: a command that
    /// throws (a hash query failing, a progress callback) must not leave
    /// the session claiming what the database no longer holds (Astra
    /// review, 2026-12-14: a send that threw after the tables were cleared
    /// left the replica claiming its old sequence over empty tables).
    HandleResult dispatch(machine::ReplicaEvent event,
                          const machine::ReplicaInput& in,
                          const Message* msg) {
        using K = machine::ReplicaCmdKind;
        Fx fx{*this, msg, {}, {}};
        auto step = machine::replica_step_traced(state, vars, event, in, fx);
        const Seq seq_before = vars.seq;
        state = step.next;
        vars = step.vars;
        last_transition = step.transition;

        HandleResult out;
        out.changes = std::move(fx.events);
        std::exception_ptr raise;
        bool release = false;
        for (const auto& cmd : step.cmds) {
            switch (cmd.kind) {
            case K::send_hello:
                out.messages.push_back(tagged(Message{HelloMsg{
                    step.vars.wire_version, fingerprint(), {},
                    machine::replica_claimed_seq(step.vars)}}));
                break;
            case K::send_bucket_hashes:
                out.messages.push_back(bucket_hashes_msg(step.vars));
                break;
            case K::send_row_hashes:
                out.messages.push_back(row_hashes_msg(
                    std::get<NeedBucketsMsg>(*msg), step.vars.round));
                break;
            case K::send_ack_seq:
                out.messages.push_back(tagged(Message{AckMsg{step.vars.seq}}));
                break;
            case K::send_ack_msg:
                out.messages.push_back(tagged(Message{AckMsg{in.seq}}));
                break;
            case K::note_remote_seq:
                // -1 means the master did not report a sequence (unknown).
                if (in.last_seq >= 0) observed_remote_seq = in.last_seq;
                break;
            case K::reply_error:
                out.messages.push_back(tagged(Message{ErrorMsg{cmd.code, cmd.text}}));
                break;
            case K::reply_stale_diff: {
                auto detail = "DiffReady sequence " + std::to_string(in.seq) +
                    " is below replica sequence " + std::to_string(seq_before) +
                    "; master history may have been restored or replaced";
                SQLPIPE_LOG(config.on_log, LogLevel::Warn, "{}", detail);
                out.messages.push_back(tagged(Message{ErrorMsg{
                    ErrorCode::ProtocolError, std::move(detail)}}));
                break;
            }
            case K::hold_changeset: {
                const auto& m = std::get<ChangesetMsg>(*msg);
                held[m.seq] = m;
                if (held.size() > kMaxHeldChangesets) {
                    const Seq highest = std::prev(held.end())->first;
                    held.erase(std::prev(held.end()));
                    shed = std::max(shed, highest);
                    if (!held_full_logged) {
                        held_full_logged = true;
                        SQLPIPE_LOG(config.on_log, LogLevel::Warn,
                                    "holding {} changesets that arrived before this replica "
                                    "is Live; shedding the highest (seq {}). If the replica "
                                    "goes Live below it, a round brings it back",
                                    held.size(), highest);
                    }
                }
                break;
            }
            case K::release_held:
                release = true;
                break;
            case K::forget_held:
                held.erase(in.seq);
                if (held.empty()) held_full_logged = false;
                break;
            case K::forget_shed:
                shed = 0;
                break;
            case K::drop_held:
                held.clear();
                shed = 0;
                held_full_logged = false;
                break;
            case K::rethrow:
                raise = fx.error;
                break;
            }
        }

        if (step.log) {
            SQLPIPE_LOG(config.on_log, step.log_level, "{} (seq={})", step.log, vars.seq);
        }
        // What this step committed goes out on every auto-flushing Master
        // on the connection (a relay publishing what this channel brings
        // in). Their failures go to their own logs: this replica's result
        // must still reach its caller.
        detail::deliver_commits(db, /*rethrow=*/false);
        if (raise) std::rethrow_exception(raise);

        if (release) {
            // In sequence order, so each one that applies makes the next
            // one current. The machine says which apply and which stay.
            std::vector<Seq> seqs;
            for (const auto& [seq, held_msg] : held) seqs.push_back(seq);
            for (Seq seq : seqs) {
                auto it = held.find(seq);
                if (it == held.end()) continue;
                const Message released{it->second};
                machine::ReplicaInput held_in;
                held_in.seq = seq;
                auto more = dispatch(machine::ReplicaEvent::recv_held, held_in, &released);
                out.messages.insert(out.messages.end(),
                                    more.messages.begin(), more.messages.end());
                out.changes.insert(out.changes.end(),
                                   more.changes.begin(), more.changes.end());
            }
            // Then what was shed. A round started above has dropped it.
            if (shed != 0) {
                machine::ReplicaInput shed_in;
                shed_in.seq = shed;
                auto more = dispatch(machine::ReplicaEvent::recv_shed, shed_in, nullptr);
                out.messages.insert(out.messages.end(),
                                    more.messages.begin(), more.messages.end());
            }
        }
        return out;
    }

    /// Tell the application which tables a message changed (on_changes).
    void announce(const HandleResult& result) {
        if (!config.on_changes || result.changes.empty()) return;
        std::set<std::string> tables;
        for (const auto& ev : result.changes) {
            if (!ev.table.empty()) tables.insert(ev.table);
        }
        if (!tables.empty()) config.on_changes(tables);
    }

    /// One message from the master. When changeset_for_notify is set and
    /// the message is a live changeset that was applied, it receives that
    /// blob so the single-message path can pass it to QueryWatch::notify.
    /// The batch path leaves it null and notifies by affected table only.
    HandleResult visit_master_message(const Message& msg,
                                      const Changeset** changeset_for_notify = nullptr) {
        auto [event, in] = classify(msg);
        auto result = dispatch(event, in, &msg);
        // A scoped share is not a record of what changed: it carries rows
        // as they now stand and names the ones that left, so nothing in
        // it says what a row was before. Subscriptions are narrowed only
        // by a changeset that does.
        if (changeset_for_notify &&
            last_transition == machine::ReplicaTransition::changeset_apply &&
            !std::get<ChangesetMsg>(msg).scoped) {
            *changeset_for_notify = &std::get<ChangesetMsg>(msg).data;
        }
        return result;
    }
};

// ── Public API ──────────────────────────────────────────────────────

#ifndef EMSCRIPTEN
Replica::Replica(PGconn* conn, ReplicaConfig config) {
#ifdef SQLPIPE_HAVE_POSTGRES
    impl_ = std::make_unique<Impl>(conn, std::move(config));
#else
    (void)conn;
    (void)config;
    throw Error(ErrorCode::PostgresError,
                "sqlpipe built without Postgres support (-DSQLPIPE_HAVE_POSTGRES)");
#endif
}
#endif

Replica::Replica(sqlite3* db, ReplicaConfig config)
    : impl_(std::make_unique<Impl>(db, std::move(config))) {
    impl_->init();
}

Replica::~Replica() = default;
Replica::Replica(Replica&&) noexcept = default;
Replica& Replica::operator=(Replica&&) noexcept = default;

OutMessage Replica::hello() const {
    return impl_->dispatch(machine::ReplicaEvent::call_hello, {}, nullptr)
        .messages.front();
}

std::vector<OutMessage> Replica::converge() {
    // Compute bucket hashes and transition to DiffBuckets, waiting for
    // the master's NeedBuckets response. Can be called in any state.
    return impl_->dispatch(machine::ReplicaEvent::call_converge, {}, nullptr)
        .messages;
}

HandleResult Replica::handle_message(const Message& msg) {
    // Optional: hold inbound truth while a prediction sandbox is open.
    if (impl_->config.queue_while_predicting &&
        impl_->prediction != Impl::PredictionState::None) {
        impl_->prediction_queue.push_back(msg);
        SQLPIPE_LOG(impl_->config.on_log, LogLevel::Debug,
                    "prediction queue: deferred inbound message (depth={})",
                    impl_->prediction_queue.size());
        return {};
    }

    // Default: auto-rollback a committed prediction before applying.
    if (impl_->prediction == Impl::PredictionState::Committed) {
        if (impl_->pg) {
            impl_->pg->rollback_prediction();
        } else {
            detail::exec(impl_->db, "ROLLBACK TO _sqlpipe_prediction");
            detail::exec(impl_->db, "RELEASE _sqlpipe_prediction");
        }
        impl_->prediction = Impl::PredictionState::None;
        SQLPIPE_LOG(impl_->config.on_log, LogLevel::Debug,
                    "prediction auto-rolled back (server response)");
    }

    auto prev_state = impl_->state;
    // For predicate-aware notify. A Postgres changeset is not in SQLite's
    // format, so that engine notifies by table.
    const Changeset* changeset_data = nullptr;
    auto result = impl_->visit_master_message(
        msg, impl_->pg ? nullptr : &changeset_data);

    // Evaluate subscriptions only when Live — never during handshake or
    // diff sync, where schema may be incomplete or data in flux.
    if (impl_->state == State::Live && !impl_->watch.empty()) {
        if (!result.changes.empty()) {
            std::set<std::string> affected;
            for (const auto& ev : result.changes) {
                if (!ev.table.empty()) affected.insert(ev.table);
            }
            if (changeset_data) {
                result.subscriptions = impl_->watch.notify(
                    affected, *changeset_data);
            } else {
                result.subscriptions = impl_->watch.notify(affected);
            }
        } else if (prev_state != State::Live) {
            // Just entered Live (e.g., diff sync found no differences).
            // Force-evaluate all subscriptions so clients that subscribed
            // before sync get current data.
            const auto tracked = impl_->tracked_set();
            result.subscriptions = impl_->watch.notify(
                std::set<std::string>(tracked.begin(), tracked.end()));
        }
        result.subscription_failures.swap(impl_->watch.impl_->failures);
    }

    impl_->announce(result);
    return result;
}

HandleResult Replica::handle_messages(std::span<const Message> msgs) {
#ifdef SQLPIPE_HAVE_POSTGRES
#ifndef EMSCRIPTEN
    if (impl_->pg) {
        HandleResult combined;
        for (const auto& msg : msgs) {
            auto r = handle_message(msg);
            combined.messages.insert(combined.messages.end(),
                r.messages.begin(), r.messages.end());
            combined.changes.insert(combined.changes.end(),
                r.changes.begin(), r.changes.end());
            combined.subscriptions.insert(combined.subscriptions.end(),
                r.subscriptions.begin(), r.subscriptions.end());
            combined.subscription_failures.insert(combined.subscription_failures.end(),
                std::make_move_iterator(r.subscription_failures.begin()),
                std::make_move_iterator(r.subscription_failures.end()));
        }
        impl_->announce(combined);
        return combined;
    }
#endif
#endif
    if (impl_->config.queue_while_predicting &&
        impl_->prediction != Impl::PredictionState::None) {
        impl_->prediction_queue.insert(impl_->prediction_queue.end(),
                                       msgs.begin(), msgs.end());
        SQLPIPE_LOG(impl_->config.on_log, LogLevel::Debug,
                    "prediction queue: deferred {} inbound messages (depth={})",
                    msgs.size(), impl_->prediction_queue.size());
        return {};
    }

    if (impl_->prediction == Impl::PredictionState::Committed) {
        detail::exec(impl_->db, "ROLLBACK TO _sqlpipe_prediction");
        detail::exec(impl_->db, "RELEASE _sqlpipe_prediction");
        impl_->prediction = Impl::PredictionState::None;
    }
    auto prev_state = impl_->state;
    HandleResult combined;
    std::set<std::string> affected;

    for (const auto& msg : msgs) {
        auto result = impl_->visit_master_message(msg);

        combined.messages.insert(combined.messages.end(),
                                 result.messages.begin(),
                                 result.messages.end());
        for (const auto& ev : result.changes) {
            if (!ev.table.empty()) affected.insert(ev.table);
        }
        combined.changes.insert(combined.changes.end(),
                                result.changes.begin(),
                                result.changes.end());
    }

    // Evaluate subscriptions only when Live.
    if (impl_->state == State::Live && !impl_->watch.empty()) {
        if (!affected.empty()) {
            combined.subscriptions = impl_->watch.notify(affected);
        } else if (prev_state != State::Live) {
            auto all_tables = detail::get_tracked_tables(
                impl_->db, impl_->filter());
            std::set<std::string> all(all_tables.begin(), all_tables.end());
            combined.subscriptions = impl_->watch.notify(all);
        }
    }

    combined.subscription_failures.swap(impl_->watch.impl_->failures);
    impl_->announce(combined);
    return combined;
}

SubscriptionId Replica::subscribe(const std::string& sql) {
    return subscribe(sql, SubscribeOptions{});
}

SubscriptionId Replica::subscribe(const std::string& sql,
                                  SubscribeOptions options) {
    auto id = impl_->watch.subscribe(sql, std::move(options));
    if (impl_->config.scope_from_subscriptions && impl_->db) {
        // A bound parameter's value is not in the text, so such a query
        // gets its tables whole.
        try {
            impl_->derive_scope(id, sql);
        } catch (...) {
            // A subscription with no scope would be evaluated over rows
            // nobody asked the master for. It is registered or it is not.
            impl_->watch.unsubscribe(id);
            throw;
        }
    }
    return id;
}

void Replica::unsubscribe(SubscriptionId id) {
    impl_->watch.unsubscribe(id);
    impl_->subscription_scopes.erase(id);
    impl_->subscription_queries.erase(id);
}

void Replica::begin_prediction() {
#ifdef SQLPIPE_HAVE_POSTGRES
#ifndef EMSCRIPTEN
    if (impl_->pg) {
        using PS = Impl::PredictionState;
        if (impl_->prediction != PS::None) {
            throw Error(ErrorCode::InvalidState, "prediction already active");
        }
        impl_->pg->begin_prediction();
        impl_->prediction = PS::Drafting;
        return;
    }
#endif
#endif
    using PS = Impl::PredictionState;
    if (impl_->prediction != PS::None) {
        throw Error(ErrorCode::InvalidState,
                    "prediction already active");
    }
    if (!impl_->prediction_queue.empty()) {
        throw Error(ErrorCode::InvalidState,
                    "prediction queue not empty; call end_prediction first");
    }
    detail::exec(impl_->db, "SAVEPOINT _sqlpipe_prediction");
    impl_->prediction = PS::Drafting;
    SQLPIPE_LOG(impl_->config.on_log, LogLevel::Debug, "prediction begun");
}

void Replica::commit_prediction() {
    using PS = Impl::PredictionState;
    if (impl_->prediction != PS::Drafting) {
        throw Error(ErrorCode::InvalidState,
                    "no drafting prediction to commit");
    }
    impl_->prediction = PS::Committed;
    SQLPIPE_LOG(impl_->config.on_log, LogLevel::Debug,
                "prediction committed (awaiting end or server apply)");
}

HandleResult Replica::end_prediction() {
    using PS = Impl::PredictionState;
    if (impl_->prediction == PS::None) {
        throw Error(ErrorCode::InvalidState,
                    "no active prediction to end");
    }
#ifdef SQLPIPE_HAVE_POSTGRES
#ifndef EMSCRIPTEN
    if (impl_->pg) {
        impl_->pg->rollback_prediction();
        impl_->prediction = PS::None;
        if (impl_->prediction_queue.empty()) return {};
        auto queued = std::move(impl_->prediction_queue);
        impl_->prediction_queue.clear();
        return handle_messages(queued);
    }
#endif
#endif
    detail::exec(impl_->db, "ROLLBACK TO _sqlpipe_prediction");
    detail::exec(impl_->db, "RELEASE _sqlpipe_prediction");
    impl_->prediction = PS::None;
    SQLPIPE_LOG(impl_->config.on_log, LogLevel::Debug,
                "prediction ended (queue depth={})",
                impl_->prediction_queue.size());

    if (impl_->prediction_queue.empty()) {
        return {};
    }
    auto queued = std::move(impl_->prediction_queue);
    impl_->prediction_queue.clear();
    return handle_messages(queued);
}

void Replica::rollback_prediction() {
    // Discard overlay; still drain any deferred truth so the replica
    // does not stay frozen. Callers that need the drain's HandleResult
    // should use end_prediction() instead.
    (void)end_prediction();
}

std::size_t Replica::prediction_queue_size() const noexcept {
    return impl_->prediction_queue.size();
}

bool Replica::queues_while_predicting() const noexcept {
    return impl_->config.queue_while_predicting;
}

void Replica::reset() {
    impl_->observed_remote_seq.reset();
#ifdef SQLPIPE_HAVE_POSTGRES
#ifndef EMSCRIPTEN
    if (impl_->pg) {
        if (impl_->prediction != Impl::PredictionState::None) {
            impl_->pg->rollback_prediction();
            impl_->prediction = Impl::PredictionState::None;
        }
        impl_->prediction_queue.clear();
        impl_->pg->rescan();
        impl_->dispatch(machine::ReplicaEvent::call_reset, {}, nullptr);
        return;
    }
#endif
#endif
    // Rollback any active prediction before resetting.
    if (impl_->prediction != Impl::PredictionState::None) {
        detail::exec(impl_->db, "ROLLBACK TO _sqlpipe_prediction");
        detail::exec(impl_->db, "RELEASE _sqlpipe_prediction");
        impl_->prediction = Impl::PredictionState::None;
    }
    // Drop deferred messages — reconnect/diff will resync truth.
    impl_->prediction_queue.clear();
    impl_->dispatch(machine::ReplicaEvent::call_reset, {}, nullptr);
    SQLPIPE_LOG(impl_->config.on_log, LogLevel::Info, "replica reset to Init at seq={}", impl_->vars.seq);
}

HashStats Replica::hash_stats() const {
    return {impl_->bucket_cache.rows_hashed, impl_->bucket_cache.full_scans};
}

void Replica::set_scope(std::optional<Scope> scope) {
    if (!impl_->db) {
        throw Error(ErrorCode::InvalidState,
                    "a scope is not supported on the Postgres engine");
    }
    impl_->scope = std::move(scope);
}

const std::optional<Scope>& Replica::scope() const { return impl_->scope; }

Seq Replica::current_seq() const noexcept {
    return impl_->vars.seq;
}

std::optional<Seq> Replica::observed_remote_seq() const {
    return impl_->observed_remote_seq;
}

SyncStatus Replica::sync_status() const {
    switch (state()) {
    case State::Init: return SyncStatus::Unsynchronized;
    case State::Handshake:
    case State::DiffBuckets:
    case State::DiffRows: return SyncStatus::Synchronizing;
    case State::Live: return SyncStatus::Live;
    case State::Error: return SyncStatus::Failed;
    }
    return SyncStatus::Failed;
}

std::size_t Replica::subscription_count() const {
    return impl_->watch.subscription_count();
}

SchemaVersion Replica::schema_version() const {
    if (impl_->pg) return impl_->pg->fingerprint();
    const auto* f = impl_->config.table_filter
        ? &*impl_->config.table_filter : nullptr;
    return detail::compute_schema_fingerprint(impl_->db, f);
}

Replica::State Replica::state() const noexcept {
    return impl_->state;
}

} // namespace sqlpipe

// ── peer_protocol.cpp ───────────────────────────────────────────

namespace sqlpipe {

std::vector<std::uint8_t> serialize(const PeerMessage& msg) {
    auto inner = serialize(msg.payload);  // [4B len][tag][payload]

    // Read inner length from bytes 0..3.
    std::uint32_t inner_len =
        static_cast<std::uint32_t>(inner[0]) |
        (static_cast<std::uint32_t>(inner[1]) << 8) |
        (static_cast<std::uint32_t>(inner[2]) << 16) |
        (static_cast<std::uint32_t>(inner[3]) << 24);

    // New total = inner_len + 1 (for sender_role byte).
    std::uint32_t total = inner_len + 1;

    std::vector<std::uint8_t> buf;
    buf.reserve(4 + 1 + inner_len);

    // Length prefix.
    buf.push_back(static_cast<std::uint8_t>(total));
    buf.push_back(static_cast<std::uint8_t>(total >> 8));
    buf.push_back(static_cast<std::uint8_t>(total >> 16));
    buf.push_back(static_cast<std::uint8_t>(total >> 24));

    // Sender role.
    buf.push_back(static_cast<std::uint8_t>(msg.sender_role));

    // Tag + payload (skip the inner's 4-byte length prefix).
    buf.insert(buf.end(), inner.begin() + 4, inner.end());

    return buf;
}

PeerMessage deserialize_peer(std::span<const std::uint8_t> buf) {
    if (buf.size() < 6) {
        throw Error(ErrorCode::ProtocolError, "peer message too short");
    }

    // Read total length (bytes 0..3).
    std::uint32_t total =
        static_cast<std::uint32_t>(buf[0]) |
        (static_cast<std::uint32_t>(buf[1]) << 8) |
        (static_cast<std::uint32_t>(buf[2]) << 16) |
        (static_cast<std::uint32_t>(buf[3]) << 24);

    if (total < 2 || total > kMaxMessageSize || total != buf.size() - 4) {
        throw Error(ErrorCode::ProtocolError, "invalid peer message length");
    }

    auto role = static_cast<SenderRole>(buf[4]);
    if (role != SenderRole::AsMaster && role != SenderRole::AsReplica) {
        throw Error(ErrorCode::ProtocolError,
                    "invalid sender role: " +
                    std::to_string(static_cast<int>(buf[4])));
    }

    // Reconstruct inner Message buffer: [4B len][tag+payload].
    std::uint32_t msg_len = total - 1;
    std::vector<std::uint8_t> msg_buf;
    msg_buf.reserve(4 + msg_len);
    msg_buf.push_back(static_cast<std::uint8_t>(msg_len));
    msg_buf.push_back(static_cast<std::uint8_t>(msg_len >> 8));
    msg_buf.push_back(static_cast<std::uint8_t>(msg_len >> 16));
    msg_buf.push_back(static_cast<std::uint8_t>(msg_len >> 24));
    msg_buf.insert(msg_buf.end(), buf.begin() + 5, buf.end());

    return PeerMessage{role, deserialize(msg_buf)};
}

} // namespace sqlpipe

// ── peer.cpp ────────────────────────────────────────────────────

namespace sqlpipe {

struct Peer::Impl {
    sqlite3*    db = nullptr;
#ifdef SQLPIPE_HAVE_POSTGRES
#ifndef EMSCRIPTEN
    PGconn*     pg = nullptr;
#endif
#endif
    PeerConfig  config;

    // Every decision about the Peer's own state is made by
    // machine::peer_step, generated from machines/peer.yaml. The code here
    // performs the effects it names (Fx) and carries out its commands
    // (dispatch). The inner Master and Replica are machines of their own.
    //
    // `state` is the private phase: handshake completion is which phase
    // we are in. public_state() is the Peer::State callers see.
    machine::PeerState state = machine::PeerState::Init;
    machine::PeerVars  vars;

    Peer::State public_state() const {
        using P = machine::PeerState;
        switch (state) {
        case P::Init:
            return Peer::State::Init;
        case P::Negotiating:
        case P::NegotiatingMaster:
        case P::NegotiatingReplica:
            return Peer::State::Negotiating;
        case P::Diffing:
        case P::DiffingMaster:
        case P::DiffingReplica:
            return Peer::State::Diffing;
        case P::Live:
            return Peer::State::Live;
        case P::Error:
        case P::ErrorMaster:
        case P::ErrorReplica:
        case P::ErrorBoth:
            return Peer::State::Error;
        }
        return Peer::State::Error;
    }

    std::set<std::string> my_tables;
    std::set<std::string> their_tables;

    std::unique_ptr<Master>  master;
    std::unique_ptr<Replica> replica;

    bool is_server() const {
        return config.role == PeerRole::Server;
    }

    /// Resolve owned_tables glob patterns against tracked tables in the db.
    std::set<std::string> resolve_owned_patterns() {
#ifdef SQLPIPE_HAVE_POSTGRES
#ifndef EMSCRIPTEN
        if (pg) {
            auto all = pg_list_user_tables(
                pg, config.table_filter ? &*config.table_filter : nullptr);
            std::set<std::string> resolved;
            for (const auto& pattern : config.owned_tables) {
                for (const auto& table : all) {
                    if (detail::pattern_owns(pattern, table, /*exact=*/true))
                        resolved.insert(table);
                }
            }
            return resolved;
        }
#endif
#endif
        auto all = detail::get_tracked_tables(db,
            config.table_filter ? &*config.table_filter : nullptr);
        std::set<std::string> resolved;
        for (const auto& pattern : config.owned_tables) {
            for (const auto& table : all) {
                if (detail::pattern_owns(pattern, table, /*exact=*/false)) {
                    resolved.insert(table);
                }
            }
        }
        return resolved;
    }

    void create_master() {
        MasterConfig mc;
        mc.table_filter = my_tables;
        mc.seq_key = "master_seq";
        mc.on_progress = config.on_progress;
        mc.on_schema_mismatch = config.on_schema_mismatch;
        mc.on_log = config.on_log;
        // A peer link's Master serves exactly one replica, the remote peer.
        mc.exclusive_replica = true;
#ifdef SQLPIPE_HAVE_POSTGRES
#ifndef EMSCRIPTEN
        if (pg) {
            master = std::make_unique<Master>(pg, mc);
            return;
        }
#endif
#endif
        master = std::make_unique<Master>(db, mc);
    }

    void create_replica() {
        ReplicaConfig rc;
        rc.on_conflict = config.on_conflict;
        rc.on_changes = config.on_changes;
        rc.table_filter = their_tables;
        rc.seq_key = "replica_seq";
        rc.on_progress = config.on_progress;
        rc.on_schema_mismatch = config.on_schema_mismatch;
        rc.schema_policy = config.schema_policy;
        rc.on_log = config.on_log;
#ifdef SQLPIPE_HAVE_POSTGRES
#ifndef EMSCRIPTEN
        if (pg) {
            replica = std::make_unique<Replica>(pg, rc);
            return;
        }
#endif
#endif
        replica = std::make_unique<Replica>(db, rc);
    }

    /// Postgres names differ by case; SQLite's do not.
    bool names_exact() const {
#ifdef SQLPIPE_HAVE_POSTGRES
#ifndef EMSCRIPTEN
        if (pg) return true;
#endif
#endif
        return false;
    }

    std::set<std::string> complement_tables(
            const std::set<std::string>& subset) {
        std::vector<std::string> all;
        if (config.table_filter) {
            all.assign(config.table_filter->begin(),
                       config.table_filter->end());
        } else {
#ifdef SQLPIPE_HAVE_POSTGRES
#ifndef EMSCRIPTEN
            if (pg) {
                all = pg_list_user_tables(pg, nullptr);
            } else
#endif
#endif
            all = detail::get_tracked_tables(db);
        }
        // table_filter spells tables as its author did, and `subset` as
        // this database or the other side does.
        const auto taken = detail::name_set(subset, names_exact());
        std::set<std::string> result;
        for (auto& t : all) {
            if (!taken.contains(t)) {
                result.insert(std::move(t));
            }
        }
        return result;
    }

    /// What the machine asks of the inner sessions and the application.
    struct Fx {
        Impl&              self;
        const PeerMessage* msg;

        PeerHandleResult   out;            ///< What the forward collected.
        std::string        outside_table;  ///< The table outside table_filter.
        std::exception_ptr error;

        machine::PeerChooseOwnershipOutcome choose_ownership() {
            self.my_tables = self.resolve_owned_patterns();
            if (self.my_tables.empty()) {
                return machine::PeerChooseOwnershipOutcome::none;
            }
            self.their_tables = self.complement_tables(self.my_tables);
            return machine::PeerChooseOwnershipOutcome::ok;
        }

        machine::PeerNegotiateOutcome negotiate() {
            using O = machine::PeerNegotiateOutcome;
            const auto& hello = std::get<HelloMsg>(msg->payload);
            if (hello.owned_tables.empty()) return O::no_tables;
            // The other side may not claim a table outside our table_filter.
            if (self.config.table_filter) {
                const auto allowed =
                    detail::name_set(*self.config.table_filter, self.names_exact());
                for (const auto& t : hello.owned_tables) {
                    if (!allowed.contains(t)) {
                        outside_table = t;
                        return O::outside_filter;
                    }
                }
            }
            if (self.config.approve_ownership &&
                !self.config.approve_ownership(hello.owned_tables)) {
                return O::rejected;
            }
            // Theirs is what they claimed; ours is the rest.
            self.their_tables = hello.owned_tables;
            self.my_tables = self.complement_tables(self.their_tables);
            return O::accepted;
        }

        /// Our Master's answers, in the Master role. True if one is a
        /// DiffReady: its side of the handshake is done.
        bool to_master(const Message& m) {
            bool diff_sent = false;
            for (auto& om : self.master->handle_message(m)) {
                if (std::holds_alternative<DiffReadyMsg>(om.msg)) diff_sent = true;
                out.messages.push_back(PeerOutMessage{
                    PeerMessage{SenderRole::AsMaster, std::move(om.msg)},
                    om.delivery});
            }
            return diff_sent;
        }

        /// A resync notice is a request to converge, not a failure.
        static bool reports_failure(const Message& m) {
            auto* e = std::get_if<ErrorMsg>(&m);
            return e && e->code != ErrorCode::ResyncNeeded;
        }

        /// An ErrorMsg in either direction, or our Replica in Error, is
        /// the Peer's failure.
        bool failed(bool inbound_error) const {
            if (inbound_error) return true;
            if (self.replica && self.replica->state() == Replica::State::Error) {
                return true;
            }
            for (const auto& sent : out.messages) {
                if (reports_failure(sent.msg.payload)) return true;
            }
            return false;
        }

        bool replica_in_error() const {
            return self.replica && self.replica->state() == Replica::State::Error;
        }

        machine::PeerOpenAndForwardHelloOutcome open_and_forward_hello() {
            using O = machine::PeerOpenAndForwardHelloOutcome;
            try {
                self.create_master();
                self.create_replica();
            } catch (...) {
                self.master.reset();
                self.replica.reset();
                error = std::current_exception();
                return O::not_opened;
            }
            try {
                // The hello's fingerprint is of the other side's tables.
                // Give our Master its own, so it does not report a
                // mismatch; the bucket hashes still carry the real one.
                HelloMsg patched = std::get<HelloMsg>(msg->payload);
                patched.schema_version = self.master->schema_version();
                patched.owned_tables = {};
                patched.last_seq = -1;  // Peer directions use different seq keys
                bool diff_sent = to_master(patched);
                // Also start our Replica's hello, to sync their tables.
                self.append_own_hello(out.messages);
                if (failed(false)) return O::failed;
                return diff_sent ? O::diff_sent : O::ok;
            } catch (...) {
                error = std::current_exception();
                return replica_in_error() ? O::threw_fatal : O::threw;
            }
        }

        machine::PeerForwardToMasterOutcome forward_to_master() {
            using O = machine::PeerForwardToMasterOutcome;
            try {
                bool diff_sent = to_master(msg->payload);
                if (failed(reports_failure(msg->payload))) {
                    return O::failed;
                }
                return diff_sent ? O::diff_sent : O::ok;
            } catch (...) {
                error = std::current_exception();
                return replica_in_error() ? O::threw_fatal : O::threw;
            }
        }

        machine::PeerForwardToReplicaOutcome forward_to_replica() {
            using O = machine::PeerForwardToReplicaOutcome;
            try {
                Message forwarded = msg->payload;
                if (auto* hello = std::get_if<HelloMsg>(&forwarded)) {
                    hello->schema_version = self.replica->schema_version();
                    hello->owned_tables = {};
                    hello->last_seq = -1;  // Peer directions use different seq keys
                }
                auto hr = self.replica->handle_message(forwarded);
                for (auto& om : hr.messages) {
                    out.messages.push_back(PeerOutMessage{
                        PeerMessage{SenderRole::AsReplica, std::move(om.msg)},
                        om.delivery});
                }
                out.changes = std::move(hr.changes);
                out.subscriptions = std::move(hr.subscriptions);
                out.subscription_failures = std::move(hr.subscription_failures);
                if (failed(reports_failure(msg->payload))) {
                    return O::failed;
                }
                return self.replica->state() == Replica::State::Live ? O::live
                                                                     : O::ok;
            } catch (...) {
                error = std::current_exception();
                return replica_in_error() ? O::threw_fatal : O::threw;
            }
        }
    };

    /// Our Replica's hello, in the Replica role, naming the tables we own.
    void append_own_hello(std::vector<PeerOutMessage>& out) {
        auto hello = replica->hello();
        auto& h = std::get<HelloMsg>(hello.msg);
        h.owned_tables = my_tables;
        h.last_seq = -1;  // Peer directions use different seq keys
        out.push_back(PeerOutMessage{
            PeerMessage{SenderRole::AsReplica, std::move(hello.msg)},
            hello.delivery});
    }

    /// Step the machine on one event and carry out what it decides. The
    /// new state is committed after the commands have run.
    PeerHandleResult dispatch(machine::PeerEvent event, const PeerMessage* msg) {
        using K = machine::PeerCmdKind;
        machine::PeerInput in;
        in.is_server = is_server();
        in.is_hello = msg && std::holds_alternative<HelloMsg>(msg->payload);
        Fx fx{*this, msg, {}, {}, {}};
        auto step = machine::peer_step_traced(state, vars, event, in, fx);

        PeerHandleResult out;
        std::exception_ptr raise;
        for (const auto& cmd : step.cmds) {
            switch (cmd.kind) {
            case K::create_roles:
                create_master();
                create_replica();
                break;
            case K::destroy_roles:
                master.reset();
                replica.reset();
                break;
            case K::send_own_hello:
                append_own_hello(out.messages);
                break;
            case K::send_forwarded:
                out = std::move(fx.out);
                break;
            case K::flush_master:
                for (auto& om : master->flush()) {
                    out.messages.push_back(PeerOutMessage{
                        PeerMessage{SenderRole::AsMaster, std::move(om.msg)},
                        om.delivery});
                }
                break;
            case K::reply_error_as_master:
                out.messages.push_back(tagged(PeerMessage{
                    SenderRole::AsMaster, ErrorMsg{cmd.code, cmd.text}}));
                break;
            case K::reply_error_as_replica:
                out.messages.push_back(tagged(PeerMessage{
                    SenderRole::AsReplica, ErrorMsg{cmd.code, cmd.text}}));
                break;
            case K::reply_outside_filter:
                out.messages.push_back(tagged(PeerMessage{
                    SenderRole::AsMaster,
                    ErrorMsg{ErrorCode::OwnershipRejected,
                             "table '" + fx.outside_table +
                             "' is not in table_filter"}}));
                break;
            case K::raise:
                raise = std::make_exception_ptr(Error(cmd.code, cmd.text));
                break;
            case K::rethrow:
                raise = fx.error;
                break;
            }
        }

        const bool went_live = state != machine::PeerState::Live &&
                               step.next == machine::PeerState::Live;
        state = step.next;
        vars = step.vars;
        if (went_live) {
            SQLPIPE_LOG(config.on_log, LogLevel::Info,
                        "peer is live: owning {} tables, replicating {} tables",
                        my_tables.size(), their_tables.size());
        }
        if (raise) std::rethrow_exception(raise);
        return out;
    }
};

// ── Peer public API ─────────────────────────────────────────────────

#ifndef EMSCRIPTEN
Peer::Peer(PGconn* conn, PeerConfig config)
    : impl_(std::make_unique<Impl>()) {
#ifdef SQLPIPE_HAVE_POSTGRES
    impl_->pg = conn;
    impl_->config = std::move(config);
    SQLPIPE_LOG(impl_->config.on_log, LogLevel::Info, "pg peer created ({})",
                impl_->is_server() ? "server" : "client");
#else
    (void)conn;
    (void)config;
    throw Error(ErrorCode::PostgresError,
                "sqlpipe built without Postgres support (-DSQLPIPE_HAVE_POSTGRES)");
#endif
}
#endif

Peer::Peer(sqlite3* db, PeerConfig config)
    : impl_(std::make_unique<Impl>()) {
    impl_->db = db;
    impl_->config = std::move(config);
    detail::ensure_meta_table(db);
    SQLPIPE_LOG(impl_->config.on_log, LogLevel::Info, "peer created ({})",
                impl_->is_server() ? "server" : "client");
}

Peer::~Peer() = default;
Peer::Peer(Peer&&) noexcept = default;
Peer& Peer::operator=(Peer&&) noexcept = default;

std::vector<PeerOutMessage> Peer::start() {
    return impl_->dispatch(machine::PeerEvent::call_start, nullptr).messages;
}

std::vector<PeerOutMessage> Peer::flush() {
    return impl_->dispatch(machine::PeerEvent::call_flush, nullptr).messages;
}

PeerHandleResult Peer::handle_message(const PeerMessage& msg) {
    return impl_->dispatch(msg.sender_role == SenderRole::AsReplica
                               ? machine::PeerEvent::recv_as_replica
                               : machine::PeerEvent::recv_as_master,
                           &msg);
}

SubscriptionId Peer::subscribe(const std::string& sql) {
    if (!impl_->replica) {
        throw Error(ErrorCode::InvalidState,
                    "subscribe() requires replica to be initialized");
    }
    return impl_->replica->subscribe(sql);
}

void Peer::unsubscribe(SubscriptionId id) {
    if (!impl_->replica) {
        throw Error(ErrorCode::InvalidState,
                    "unsubscribe() requires replica to be initialized");
    }
    impl_->replica->unsubscribe(id);
}

void Peer::reset() {
    impl_->dispatch(machine::PeerEvent::call_reset, nullptr);
    SQLPIPE_LOG(impl_->config.on_log, LogLevel::Info, "peer reset to Init");
}

Peer::State Peer::state() const noexcept { return impl_->public_state(); }

SyncStatus Peer::sync_status() const {
    switch (impl_->public_state()) {
    case State::Init: return SyncStatus::Unsynchronized;
    case State::Negotiating:
    case State::Diffing: return SyncStatus::Synchronizing;
    case State::Live: return SyncStatus::Live;
    case State::Error: return SyncStatus::Failed;
    }
    return SyncStatus::Failed;
}

std::size_t Peer::subscription_count() const {
    if (!impl_->replica) return 0;
    return impl_->replica->subscription_count();
}

const std::set<std::string>& Peer::owned_tables() const noexcept {
    return impl_->my_tables;
}

const std::set<std::string>& Peer::remote_tables() const noexcept {
    return impl_->their_tables;
}

// ── Convenience utilities ────────────────────────────────────────

void sync_handshake(Master& master, Replica& replica) {
    auto pending = master.handle_message(replica.hello().msg);
    std::optional<ErrorMsg> failure;
    auto note = [&](const Message& msg) {
        if (const auto* err = std::get_if<ErrorMsg>(&msg)) failure = *err;
    };
    while (!pending.empty()) {
        std::vector<OutMessage> for_master;
        for (const auto& out : pending) {
            note(out.msg);
            auto hr = replica.handle_message(out.msg);
            for_master.insert(for_master.end(),
                              hr.messages.begin(), hr.messages.end());
        }
        pending.clear();
        for (const auto& out : for_master) {
            note(out.msg);
            auto resp = master.handle_message(out.msg);
            pending.insert(pending.end(), resp.begin(), resp.end());
        }
    }
    // Auto-migration resets the replica to Init and does not throw.
    // The caller handshakes again once the schemas match.
    if (replica.state() == Replica::State::Error) {
        if (failure) throw Error(failure->code, failure->detail);
        throw Error(ErrorCode::InvalidState,
                    "handshake stopped while the replica is in Error");
    }
}

// ── Relay ───────────────────────────────────────────────────────────

struct Relay::Impl {
    sqlite3*     db;
    RelayConfig  config;
    Master       master;
    Replica      replica;
    std::map<std::size_t, SinkCallback> sinks;
    std::size_t  next_sink_id = 1;

    Impl(sqlite3* db_, RelayConfig cfg)
        : db(db_),
          config(std::move(cfg)),
          master(db_, make_master_config()),
          replica(db_, make_replica_config()) {}

    MasterConfig make_master_config() {
        MasterConfig mc;
        mc.table_filter = config.table_filter;
        mc.on_log = config.on_log;
        // Downstream sequence. The replica on this same connection must not
        // use this key: a flush after an upstream apply would overwrite it.
        mc.seq_key = "relay_down_seq";
        return mc;
    }

    ReplicaConfig make_replica_config() {
        ReplicaConfig rc;
        rc.table_filter = config.table_filter;
        rc.on_conflict = config.on_conflict;
        rc.on_schema_mismatch = config.on_schema_mismatch;
        rc.on_log = config.on_log;
        // Upstream sequence. An older relay stored one value under "seq".
        // That value is not migrated: the downstream side may already have
        // overwritten it, and a healthy one-at-a-time relay will resync
        // from 0 on the next handshake rather than trust the old key.
        rc.seq_key = "relay_up_seq";
        return rc;
    }

    void broadcast() {
        auto msgs = master.flush();
        for (auto& out : msgs) {
            for (auto& [_, cb] : sinks) {
                cb(out);
            }
        }
    }
};

Relay::Relay(sqlite3* db, RelayConfig config)
    : impl_(std::make_unique<Impl>(db, std::move(config))) {}

Relay::~Relay() = default;
Relay::Relay(Relay&&) noexcept = default;
Relay& Relay::operator=(Relay&&) noexcept = default;

std::size_t Relay::add_sink(SinkCallback cb) {
    auto id = impl_->next_sink_id++;
    impl_->sinks[id] = std::move(cb);
    return id;
}

void Relay::remove_sink(std::size_t id) {
    impl_->sinks.erase(id);
}

OutMessage Relay::hello() {
    return impl_->replica.hello();
}

std::vector<OutMessage> Relay::handle_upstream(const Message& msg) {
    auto hr = impl_->replica.handle_message(msg);
    impl_->broadcast();
    return std::move(hr.messages);
}

std::vector<OutMessage> Relay::handle_downstream(const Message& msg) {
    return impl_->master.handle_message(msg);
}

SubscriptionId Relay::subscribe(const std::string& sql) {
    return impl_->replica.subscribe(sql);
}

void Relay::unsubscribe(SubscriptionId id) {
    impl_->replica.unsubscribe(id);
}

void Relay::reset() {
    impl_->replica.reset();
}

// ── Convenience utilities ────────────────────────────────────────

void sync_handshake(Peer& client, Peer& server) {
    auto pending_for_server = client.start();
    std::optional<ErrorMsg> failure;
    auto note = [&](const PeerMessage& msg) {
        if (const auto* err = std::get_if<ErrorMsg>(&msg.payload)) failure = *err;
    };
    while (!pending_for_server.empty() ||
           client.state() != Peer::State::Live ||
           server.state() != Peer::State::Live) {
        std::vector<PeerOutMessage> pending_for_client;
        for (const auto& pout : pending_for_server) {
            note(pout.msg);
            auto hr = server.handle_message(pout.msg);
            pending_for_client.insert(pending_for_client.end(),
                                      hr.messages.begin(), hr.messages.end());
        }
        pending_for_server.clear();
        for (const auto& pout : pending_for_client) {
            note(pout.msg);
            auto hr = client.handle_message(pout.msg);
            pending_for_server.insert(pending_for_server.end(),
                                      hr.messages.begin(), hr.messages.end());
        }
        if (pending_for_server.empty() &&
            (client.state() != Peer::State::Live ||
             server.state() != Peer::State::Live)) {
            break;
        }
    }
    if (client.state() == Peer::State::Live &&
        server.state() == Peer::State::Live) {
        return;
    }
    if (failure) throw Error(failure->code, failure->detail);
    throw Error(ErrorCode::InvalidState,
                "peer handshake stopped before both peers were live");
}

void sync_handshake(Master& master, Relay& relay) {
    auto pending = master.handle_message(relay.hello().msg);
    std::optional<ErrorMsg> failure;
    auto note = [&](const Message& msg) {
        if (const auto* err = std::get_if<ErrorMsg>(&msg)) failure = *err;
    };
    while (!pending.empty()) {
        std::vector<OutMessage> for_master;
        for (const auto& out : pending) {
            note(out.msg);
            auto resp = relay.handle_upstream(out.msg);
            for_master.insert(for_master.end(), resp.begin(), resp.end());
        }
        pending.clear();
        for (const auto& out : for_master) {
            note(out.msg);
            auto resp = master.handle_message(out.msg);
            pending.insert(pending.end(), resp.begin(), resp.end());
        }
    }
    // Relay has no public replica state. A handshake that carried an
    // ErrorMsg and then ran out of messages did not finish. Auto-migration
    // through this overload is untested.
    if (failure) throw Error(failure->code, failure->detail);
}

} // namespace sqlpipe

// C entry point for bindings that drive sqlift themselves (the Go
// wrapper's Migrate): the same reconciliation Database applies before an
// open-time migration. Returns 0, or an ErrorCode with *err_msg set to a
// message the caller frees (sqlift_free, or free).
extern "C" int sqlpipe_reconcile_schema_hash(sqlite3* db, char** err_msg) {
    auto failure = sqlpipe::detail::guard([&] {
        sqlpipe::detail::reconcile_schema_hash(db);
    });
    *err_msg = failure.msg;
    return failure.code;
}

// ── BUNDLED DEPENDENCIES (auto-generated by scripts/bundle-deps.sh) ──
// Do not edit below this line. Regenerate with: scripts/bundle-deps.sh

// ── sqlift (schema migration) ────────────────────────────────────
// Source: vendor/src/sqlift.cpp

// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

// sqlift - Declarative SQLite schema migration library


#include <cstdint>
#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>
#include <sqlite3.h>

namespace sqlift {

// --- error.h ---

class Error : public std::runtime_error {
    using std::runtime_error::runtime_error;
};

class ParseError : public Error {
    using Error::Error;
};

class ExtractError : public Error {
    using Error::Error;
};

class DiffError : public Error {
    using Error::Error;
};

class ApplyError : public Error {
    using Error::Error;
};

class DriftError : public Error {
    using Error::Error;
};

class DestructiveError : public Error {
    using Error::Error;
};

class BreakingChangeError : public Error {
    using Error::Error;
};

class JsonError : public Error {
    using Error::Error;
};

class RebuildError : public Error {
    using Error::Error;
};

// --- sqlite_util.h ---

// RAII wrapper for sqlite3*.
class Database {
public:
    explicit Database(const std::string& path,
                      int flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE);
    explicit Database(sqlite3* borrowed);
    ~Database();

    Database(Database&& other) noexcept;
    Database& operator=(Database&& other) noexcept;
    Database(const Database&) = delete;
    Database& operator=(const Database&) = delete;

    sqlite3* get() const { return db_; }
    operator sqlite3*() const { return db_; }

    void exec(const std::string& sql);

private:
    sqlite3* db_ = nullptr;
    bool owns_ = true;
};

// RAII wrapper for sqlite3_stmt*.
class Statement {
public:
    Statement(sqlite3* db, const std::string& sql);
    ~Statement();

    Statement(Statement&& other) noexcept;
    Statement& operator=(Statement&& other) noexcept;
    Statement(const Statement&) = delete;
    Statement& operator=(const Statement&) = delete;

    bool step();

    int64_t column_int(int col) const;
    std::string column_text(int col) const;

    void bind_text(int param, const std::string& value);
    void bind_int(int param, int64_t value);

    sqlite3_stmt* get() const { return stmt_; }

private:
    sqlite3_stmt* stmt_ = nullptr;
};

// --- schema.h ---

enum class GeneratedType {
    Normal  = 0,
    Virtual = 2,
    Stored  = 3,
};

struct Column {
    std::string name;
    std::string type;
    bool notnull = false;
    std::string default_value;
    int pk = 0;
    std::string collation;
    GeneratedType generated = GeneratedType::Normal;
    std::string generated_expr;

    bool operator==(const Column&) const = default;
};

struct CheckConstraint {
    std::string name;
    std::string expression;
    // Column the CHECK is attached to; empty for a table-level constraint.
    std::string column;
    bool operator==(const CheckConstraint&) const = default;
};

struct ForeignKey {
    std::string constraint_name;
    std::vector<std::string> from_columns;
    std::string to_table;
    std::vector<std::string> to_columns;
    std::string on_update = "NO ACTION";
    std::string on_delete = "NO ACTION";

    bool operator==(const ForeignKey& o) const {
        return from_columns == o.from_columns && to_table == o.to_table &&
               to_columns == o.to_columns && on_update == o.on_update &&
               on_delete == o.on_delete;
    }
};

struct Table {
    std::string name;
    std::vector<Column> columns;
    std::vector<ForeignKey> foreign_keys;
    std::vector<CheckConstraint> check_constraints;
    // UNIQUE constraints declared in the table body (column or table level),
    // each a column list, sorted. Explicit CREATE UNIQUE INDEX is an Index.
    std::vector<std::vector<std::string>> unique_constraints;
    std::string pk_constraint_name;
    bool without_rowid = false;
    bool strict = false;
    std::string raw_sql;

    bool operator==(const Table& o) const {
        return name == o.name && columns == o.columns &&
               foreign_keys == o.foreign_keys &&
               check_constraints == o.check_constraints &&
               unique_constraints == o.unique_constraints &&
               without_rowid == o.without_rowid &&
               strict == o.strict;
    }
};

struct Index {
    std::string name;
    std::string table_name;
    std::vector<std::string> columns;
    bool unique = false;
    std::string where_clause;
    // The indexed column list as written, token-normalised: carries
    // expressions, COLLATE and ASC/DESC, which `columns` does not. Empty
    // when the producer did not record it (Postgres, older JSON).
    std::string definition;
    std::string raw_sql;

    bool operator==(const Index& o) const {
        return name == o.name && table_name == o.table_name &&
               columns == o.columns && unique == o.unique &&
               where_clause == o.where_clause &&
               (definition.empty() || o.definition.empty() ||
                definition == o.definition);
    }
};

struct View {
    std::string name;
    std::string sql;

    bool operator==(const View&) const = default;
};

struct Trigger {
    std::string name;
    std::string table_name;
    std::string sql;

    bool operator==(const Trigger&) const = default;
};

// A virtual table created via CREATE VIRTUAL TABLE <name> USING <module>(<args>).
// Diff treats any change as drop+recreate (destructive) — there is no in-place
// modification for virtual tables. raw_sql holds the full statement;
// equality compares only (name, module, args) so whitespace differences in
// the raw text don't trigger spurious recreates.
struct VirtualTable {
    std::string name;
    std::string module;
    std::string args;
    std::string raw_sql;

    bool operator==(const VirtualTable& o) const {
        return name == o.name && module == o.module && args == o.args;
    }
};

struct Schema {
    std::map<std::string, Table>         tables;
    std::map<std::string, Index>         indexes;
    std::map<std::string, View>          views;
    std::map<std::string, Trigger>       triggers;
    std::map<std::string, VirtualTable>  virtual_tables;
    std::string dialect = "sqlite"; // "sqlite" | "postgres"
    std::string schema_name;        // postgres search-path schema (v1: public)

    bool operator==(const Schema&) const = default;

    // model_v1: the hash as computed before UNIQUE constraints, column-level
    // CHECKs and index definitions were modelled, with no version prefix.
    std::string hash(bool model_v1 = false) const;
};

// --- parse.h ---

Schema parse(const std::string& sql);

// --- extract.h ---

Schema extract(sqlite3* db);

// --- diff.h ---

enum class WarningType {
    RedundantIndex,
};

struct Warning {
    WarningType type;
    std::string message;
    std::string index_name;
    std::string covered_by;
    std::string table_name;
};

enum class OpType {
    CreateTable,
    DropTable,
    RebuildTable,
    AddColumn,
    CreateIndex,
    DropIndex,
    CreateView,
    DropView,
    CreateTrigger,
    DropTrigger,
    CreateVirtualTable,
    DropVirtualTable,
    DropColumn,
    AlterColumnType,
    SetNotNull,
    DropNotNull,
    SetDefault,
    DropDefault,
    AddConstraint,
    DropConstraint,
};

struct Operation {
    OpType type;
    std::string object_name;
    std::string description;
    std::vector<std::string> sql;
    bool destructive = false;
    bool requires_rebuild = false;
    // True when every change in this op is a strict relaxation of an
    // existing constraint (drop CHECK/FK, NOT NULL becomes nullable). Only
    // ever set on RebuildTable ops; never on additive or destructive ops.
    bool loosens_only = false;
    // True when this op's success depends on existing data: nullable to
    // NOT NULL, new FK or CHECK on an existing table, new NOT NULL column
    // without DEFAULT. Always tied to a RebuildTable op.
    bool data_dependent = false;
};

class MigrationPlan {
public:
    const std::vector<Operation>& operations() const { return ops_; }
    const std::vector<Warning>& warnings() const { return warnings_; }
    bool has_destructive_operations() const;
    bool has_rebuild_operations() const;
    bool empty() const { return ops_.empty(); }

private:
    friend MigrationPlan diff(const Schema& current, const Schema& desired);
    friend MigrationPlan from_json(const std::string& json_str);
    std::vector<Operation> ops_;
    std::vector<Warning> warnings_;
};

MigrationPlan diff(const Schema& current, const Schema& desired);

std::vector<Warning> detect_redundant_indexes(const Schema& schema);

// --- apply.h ---

struct ApplyOptions {
    bool allow_destructive = false;
    bool allow_rebuild = false;
    bool allow_loosen = false;
    bool allow_data_dependent = false;
    bool allow_drop_derived = false;
};

void apply(sqlite3* db, const MigrationPlan& plan, const ApplyOptions& opts = {});

int64_t migration_version(sqlite3* db);

Schema extract_exec(const sqlift_exec& ex, const std::string& schema_name);
Schema parse_on_exec(const sqlift_exec& ex, const std::string& ddl);
void apply_exec(const sqlift_exec& ex, const MigrationPlan& plan,
                const ApplyOptions& opts);
int64_t migration_version_exec(const sqlift_exec& ex);

// --- json.h ---

std::string to_string(OpType type);
OpType op_type_from_string(const std::string& s);
std::string to_json(const MigrationPlan& plan);
MigrationPlan from_json(const std::string& json_str);
std::string schema_to_json(const Schema& schema);
Schema schema_from_json(const std::string& json_str);

} // namespace sqlift

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <iomanip>
#include <new>
#include <set>
#include <sstream>
#include <utility>

#include <nlohmann/json.hpp>

namespace sqlift {

// --- sqlite_util.cpp ---




// --- Database ---

Database::Database(const std::string& path, int flags) {
    int rc = sqlite3_open_v2(path.c_str(), &db_, flags, nullptr);
    if (rc != SQLITE_OK) {
        std::string msg = db_ ? sqlite3_errmsg(db_) : "failed to allocate memory";
        sqlite3_close(db_);
        db_ = nullptr;
        throw Error("sqlite3_open_v2: " + msg);
    }
}

Database::Database(sqlite3* borrowed) : db_(borrowed), owns_(false) {
    if (!db_) throw Error("sqlift_db_wrap_sqlite: null handle");
}

Database::~Database() {
    if (owns_ && db_) sqlite3_close(db_);
}

Database::Database(Database&& other) noexcept
    : db_(other.db_), owns_(other.owns_) {
    other.db_ = nullptr;
    other.owns_ = false;
}

Database& Database::operator=(Database&& other) noexcept {
    if (this != &other) {
        if (owns_ && db_) sqlite3_close(db_);
        db_ = other.db_;
        owns_ = other.owns_;
        other.db_ = nullptr;
        other.owns_ = false;
    }
    return *this;
}

void Database::exec(const std::string& sql) {
    char* errmsg = nullptr;
    int rc = sqlite3_exec(db_, sql.c_str(), nullptr, nullptr, &errmsg);
    if (rc != SQLITE_OK) {
        std::string msg = errmsg ? errmsg : "unknown error";
        sqlite3_free(errmsg);
        throw Error("sqlite3_exec: " + msg);
    }
}

// --- Statement ---

Statement::Statement(sqlite3* db, const std::string& sql) {
    int rc = sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt_, nullptr);
    if (rc != SQLITE_OK) {
        throw Error(std::string("sqlite3_prepare_v2: ") + sqlite3_errmsg(db));
    }
}

Statement::~Statement() {
    if (stmt_) sqlite3_finalize(stmt_);
}

Statement::Statement(Statement&& other) noexcept : stmt_(other.stmt_) {
    other.stmt_ = nullptr;
}

Statement& Statement::operator=(Statement&& other) noexcept {
    if (this != &other) {
        if (stmt_) sqlite3_finalize(stmt_);
        stmt_ = other.stmt_;
        other.stmt_ = nullptr;
    }
    return *this;
}

bool Statement::step() {
    int rc = sqlite3_step(stmt_);
    if (rc == SQLITE_ROW) return true;
    if (rc == SQLITE_DONE) return false;
    throw Error(std::string("sqlite3_step: ") +
                sqlite3_errmsg(sqlite3_db_handle(stmt_)));
}

int64_t Statement::column_int(int col) const {
    return sqlite3_column_int64(stmt_, col);
}

std::string Statement::column_text(int col) const {
    const unsigned char* text = sqlite3_column_text(stmt_, col);
    if (!text) return {};
    return reinterpret_cast<const char*>(text);
}

void Statement::bind_text(int param, const std::string& value) {
    int rc = sqlite3_bind_text(stmt_, param, value.c_str(), -1, SQLITE_TRANSIENT);
    if (rc != SQLITE_OK) {
        throw Error(std::string("sqlite3_bind_text: ") +
                    sqlite3_errmsg(sqlite3_db_handle(stmt_)));
    }
}

void Statement::bind_int(int param, int64_t value) {
    int rc = sqlite3_bind_int64(stmt_, param, value);
    if (rc != SQLITE_OK) {
        throw Error(std::string("sqlite3_bind_int: ") +
                    sqlite3_errmsg(sqlite3_db_handle(stmt_)));
    }
}


// --- hash.cpp ---



namespace {

constexpr std::array<uint32_t, 64> K = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
    0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

inline uint32_t rotr(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }
inline uint32_t ch(uint32_t x, uint32_t y, uint32_t z) { return (x & y) ^ (~x & z); }
inline uint32_t maj(uint32_t x, uint32_t y, uint32_t z) { return (x & y) ^ (x & z) ^ (y & z); }
inline uint32_t sigma0(uint32_t x) { return rotr(x, 2) ^ rotr(x, 13) ^ rotr(x, 22); }
inline uint32_t sigma1(uint32_t x) { return rotr(x, 6) ^ rotr(x, 11) ^ rotr(x, 25); }
inline uint32_t gamma0(uint32_t x) { return rotr(x, 7) ^ rotr(x, 18) ^ (x >> 3); }
inline uint32_t gamma1(uint32_t x) { return rotr(x, 17) ^ rotr(x, 19) ^ (x >> 10); }

std::string sha256(const std::string& input) {
    // Pre-processing: pad message
    uint64_t bit_len = input.size() * 8;
    std::vector<uint8_t> msg(input.begin(), input.end());
    msg.push_back(0x80);
    while ((msg.size() % 64) != 56)
        msg.push_back(0x00);
    for (int i = 7; i >= 0; --i)
        msg.push_back(static_cast<uint8_t>(bit_len >> (i * 8)));

    // Initial hash values
    uint32_t h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
    uint32_t h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;

    // Process each 512-bit block
    for (size_t offset = 0; offset < msg.size(); offset += 64) {
        std::array<uint32_t, 64> w{};
        for (int i = 0; i < 16; ++i) {
            w[i] = (uint32_t(msg[offset + i * 4]) << 24) |
                   (uint32_t(msg[offset + i * 4 + 1]) << 16) |
                   (uint32_t(msg[offset + i * 4 + 2]) << 8) |
                   uint32_t(msg[offset + i * 4 + 3]);
        }
        for (int i = 16; i < 64; ++i)
            w[i] = gamma1(w[i - 2]) + w[i - 7] + gamma0(w[i - 15]) + w[i - 16];

        uint32_t a = h0, b = h1, c = h2, d = h3;
        uint32_t e = h4, f = h5, g = h6, h = h7;

        for (int i = 0; i < 64; ++i) {
            uint32_t t1 = h + sigma1(e) + ch(e, f, g) + K[i] + w[i];
            uint32_t t2 = sigma0(a) + maj(a, b, c);
            h = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }

        h0 += a; h1 += b; h2 += c; h3 += d;
        h4 += e; h5 += f; h6 += g; h7 += h;
    }

    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (uint32_t v : {h0, h1, h2, h3, h4, h5, h6, h7})
        oss << std::setw(8) << v;
    return oss.str();
}

} // namespace


// --- schema.cpp ---




// Stored hashes carry the version of the schema model they were computed
// over. A stored value without this prefix predates UNIQUE and column-CHECK
// modelling; it cannot be compared, so apply skips the drift check once and
// records a current hash.
const std::string kHashPrefix = "v2:";

bool is_current_hash(const std::string& stored) {
    return stored.compare(0, kHashPrefix.size(), kHashPrefix) == 0;
}

std::string Schema::hash(bool model_v1) const {
    std::ostringstream oss;
    if (dialect == "postgres")
        oss << "DIALECT postgres\n";

    for (const auto& [name, table] : tables) {
        oss << "TABLE " << name << '\n';
        for (const auto& col : table.columns) {
            oss << "  COL " << col.name
                << ' ' << col.type
                << (col.notnull ? " NOTNULL" : "")
                << " DEFAULT=" << col.default_value
                << " PK=" << col.pk;
            if (!col.collation.empty())
                oss << " COLLATE=" << col.collation;
            if (col.generated != GeneratedType::Normal)
                oss << " GENERATED=" << static_cast<int>(col.generated);
            if (!col.generated_expr.empty())
                oss << " EXPR=" << col.generated_expr;
            oss << '\n';
        }
        for (const auto& fk : table.foreign_keys) {
            oss << "  FK";
            for (const auto& c : fk.from_columns) oss << ' ' << c;
            oss << " -> " << fk.to_table << '(';
            for (size_t i = 0; i < fk.to_columns.size(); ++i) {
                if (i > 0) oss << ',';
                oss << fk.to_columns[i];
            }
            oss << ") UPDATE=" << fk.on_update
                << " DELETE=" << fk.on_delete << '\n';
        }
        for (const auto& chk : table.check_constraints) {
            if (model_v1 && !chk.column.empty()) continue;
            oss << "  CHECK";
            if (!chk.name.empty()) oss << " NAME=" << chk.name;
            if (!chk.column.empty()) oss << " COL=" << chk.column;
            oss << " EXPR=" << chk.expression << '\n';
        }
        for (const auto& uq : table.unique_constraints) {
            if (model_v1) break;
            oss << "  UNIQUE";
            for (const auto& c : uq) oss << ' ' << c;
            oss << '\n';
        }
        oss << "  ROWID=" << (table.without_rowid ? "no" : "yes") << '\n';
        if (table.strict)
            oss << "  STRICT=yes\n";
    }

    for (const auto& [name, idx] : indexes) {
        oss << "INDEX " << name << " ON " << idx.table_name;
        oss << (idx.unique ? " UNIQUE" : "");
        for (const auto& c : idx.columns) oss << ' ' << c;
        if (!idx.where_clause.empty()) oss << " WHERE " << idx.where_clause;
        if (!model_v1 && !idx.definition.empty())
            oss << " DEF " << idx.definition;
        oss << '\n';
    }

    for (const auto& [name, view] : views)
        oss << "VIEW " << name << ' ' << view.sql << '\n';

    for (const auto& [name, trigger] : triggers)
        oss << "TRIGGER " << name << ' ' << trigger.sql << '\n';

    // Virtual tables: emit only when non-empty so existing schemas without
    // virtual tables keep their pre-existing hash.
    if (!virtual_tables.empty()) {
        for (const auto& [name, vt] : virtual_tables)
            oss << "VTABLE " << name << " USING " << vt.module
                << '(' << vt.args << ")\n";
    }

    return model_v1 ? sha256(oss.str()) : kHashPrefix + sha256(oss.str());
}


// --- extract.cpp ---




namespace {

bool starts_with(const std::string& s, const std::string& prefix) {
    return s.size() >= prefix.size() && s.compare(0, prefix.size(), prefix) == 0;
}

std::string to_upper(const std::string& s) {
    std::string result = s;
    std::transform(result.begin(), result.end(), result.begin(),
                   [](unsigned char c) { return std::toupper(c); });
    return result;
}

// Quote an identifier for use in SQL.
std::string quote_lit(const std::string& s) {
    std::string result = "'";
    for (char c : s) {
        if (c == '\'') result += "''";
        else result += c;
    }
    result += "'";
    return result;
}

std::string quote_id(const std::string& name) {
    // Use double quotes, escaping embedded double quotes.
    std::string result = "\"";
    for (char c : name) {
        if (c == '"') result += "\"\"";
        else result += c;
    }
    result += '"';
    return result;
}

std::string trim(const std::string& s) {
    auto start = s.find_first_not_of(" \t\n\r");
    if (start == std::string::npos) return {};
    auto end = s.find_last_not_of(" \t\n\r");
    return s.substr(start, end - start + 1);
}

std::string strip_quotes(const std::string& s) {
    if (s.size() >= 2 &&
        ((s.front() == '"' && s.back() == '"') ||
         (s.front() == '[' && s.back() == ']') ||
         (s.front() == '`' && s.back() == '`'))) {
        return s.substr(1, s.size() - 2);
    }
    return s;
}

// A lexical token of SQL text. Whitespace and comments produce no token.
struct Token {
    enum Kind { Word, Quoted, String, Other } kind;
    size_t begin;      // offset of the first byte
    size_t end;        // offset past the last byte
    std::string text;  // Word: upper-cased. Quoted: the name, unquoted. Else raw.

    bool is(const char* word) const { return kind == Word && text == word; }
    bool punct(char c) const {
        return kind == Other && text.size() == 1 && text[0] == c;
    }
};

std::vector<Token> tokenize(const std::string& sql) {
    std::vector<Token> out;
    const size_t n = sql.size();
    auto word_char = [](unsigned char c) {
        return std::isalnum(c) || c == '_' || c == '$' || c >= 0x80;
    };
    size_t i = 0;
    while (i < n) {
        unsigned char c = static_cast<unsigned char>(sql[i]);
        if (std::isspace(c)) { ++i; continue; }
        if (c == '-' && i + 1 < n && sql[i + 1] == '-') {
            while (i < n && sql[i] != '\n') ++i;
            continue;
        }
        if (c == '/' && i + 1 < n && sql[i + 1] == '*') {
            auto e = sql.find("*/", i + 2);
            i = e == std::string::npos ? n : e + 2;
            continue;
        }
        const size_t b = i;
        if (c == '\'' || c == '"' || c == '`') {
            std::string name;
            ++i;
            while (i < n) {
                if (sql[i] == static_cast<char>(c)) {
                    if (i + 1 < n && sql[i + 1] == static_cast<char>(c)) {
                        name += static_cast<char>(c);
                        i += 2;
                        continue;
                    }
                    ++i;
                    break;
                }
                name += sql[i++];
            }
            if (c == '\'')
                out.push_back({Token::String, b, i, sql.substr(b, i - b)});
            else
                out.push_back({Token::Quoted, b, i, std::move(name)});
            continue;
        }
        if (c == '[') {
            auto e = sql.find(']', i);
            if (e == std::string::npos) e = n - 1;
            out.push_back({Token::Quoted, b, e + 1, sql.substr(b + 1, e - b - 1)});
            i = e + 1;
            continue;
        }
        if (word_char(c)) {
            while (i < n && word_char(static_cast<unsigned char>(sql[i]))) ++i;
            out.push_back({Token::Word, b, i, to_upper(sql.substr(b, i - b))});
            continue;
        }
        ++i;
        out.push_back({Token::Other, b, i, std::string(1, static_cast<char>(c))});
    }
    return out;
}

constexpr size_t kNoToken = std::string::npos;

// Index of the ')' matching the '(' at `open`, or kNoToken.
size_t matching_paren(const std::vector<Token>& toks, size_t open) {
    if (open >= toks.size() || !toks[open].punct('(')) return kNoToken;
    int depth = 0;
    for (size_t i = open; i < toks.size(); ++i) {
        if (toks[i].punct('(')) ++depth;
        else if (toks[i].punct(')') && --depth == 0) return i;
    }
    return kNoToken;
}

// The identifier a token names, in its original case.
std::string name_of(const std::string& sql, const Token& t) {
    return t.kind == Token::Word ? sql.substr(t.begin, t.end - t.begin) : t.text;
}

// Source text between the '(' at `open` and its match, trimmed.
std::string paren_text(const std::string& sql, const std::vector<Token>& toks,
                       size_t open) {
    size_t close = matching_paren(toks, open);
    if (close == kNoToken) return {};
    return trim(sql.substr(toks[open].end, toks[close].begin - toks[open].end));
}

// What the CREATE TABLE text says that the PRAGMAs do not report: CHECK
// constraints, GENERATED ALWAYS AS expressions and constraint names.
struct ParsedTableBody {
    std::vector<CheckConstraint> checks;
    std::map<std::string, std::string> generated_exprs;
    std::string pk_constraint_name;
    std::map<std::string, std::string> fk_constraint_names;  // key: comma-joined from_columns
};

ParsedTableBody parse_create_table_body(const std::string& raw_sql) {
    ParsedTableBody result;
    auto toks = tokenize(raw_sql);

    size_t open = 0;
    while (open < toks.size() && !toks[open].punct('(')) ++open;
    size_t close = matching_paren(toks, open);
    if (close == kNoToken) return result;

    // Each definition is the token range [a, b) between top-level commas.
    for (size_t a = open + 1; a < close;) {
        size_t b = a;
        for (int depth = 0; b < close; ++b) {
            if (toks[b].punct('(')) ++depth;
            else if (toks[b].punct(')')) --depth;
            else if (toks[b].punct(',') && depth == 0) break;
        }
        size_t i = a;
        std::string constraint_name;
        if (i + 1 < b && toks[i].is("CONSTRAINT")) {
            constraint_name = name_of(raw_sql, toks[i + 1]);
            i += 2;
        }
        const size_t next = b + 1;
        if (i >= b) { a = next; continue; }

        if (toks[i].is("CHECK")) {
            result.checks.push_back(
                {constraint_name, paren_text(raw_sql, toks, i + 1), {}});
        } else if (toks[i].is("PRIMARY")) {
            if (!constraint_name.empty())
                result.pk_constraint_name = constraint_name;
        } else if (toks[i].is("FOREIGN")) {
            size_t lp = i;
            while (lp < b && !toks[lp].punct('(')) ++lp;
            size_t rp = matching_paren(toks, lp);
            if (!constraint_name.empty() && rp != kNoToken) {
                std::string key;
                for (size_t k = lp + 1; k < rp; ++k) {
                    if (toks[k].punct(',')) continue;
                    if (!key.empty()) key += ',';
                    key += name_of(raw_sql, toks[k]);
                }
                result.fk_constraint_names[key] = constraint_name;
            }
        } else if (toks[i].is("UNIQUE")) {
            // Reported by PRAGMA index_list.
        } else {
            // Column definition: name, then type and column constraints.
            std::string column = name_of(raw_sql, toks[a]);
            for (size_t j = a + 1; j < b; ++j) {
                if (toks[j].punct('(')) {
                    size_t rp = matching_paren(toks, j);
                    if (rp == kNoToken || rp >= b) break;
                    j = rp;
                } else if (toks[j].is("CHECK") && j + 1 < b &&
                           toks[j + 1].punct('(')) {
                    std::string name;
                    if (j >= a + 3 && toks[j - 2].is("CONSTRAINT"))
                        name = name_of(raw_sql, toks[j - 1]);
                    result.checks.push_back(
                        {name, paren_text(raw_sql, toks, j + 1), column});
                } else if (toks[j].is("GENERATED") && j + 3 < b &&
                           toks[j + 1].is("ALWAYS") && toks[j + 2].is("AS") &&
                           toks[j + 3].punct('(')) {
                    result.generated_exprs[column] =
                        paren_text(raw_sql, toks, j + 3);
                }
            }
        }
        a = next;
    }
    return result;
}

// Extract module name and args from a CREATE VIRTUAL TABLE statement.
// Input: "CREATE VIRTUAL TABLE [IF NOT EXISTS] <name> USING <module>[(<args>)]"
// Output: (module, args). Returns ("", "") if the statement can't be parsed.
struct VirtualTableSpec {
    std::string module;
    std::string args;
};

VirtualTableSpec parse_virtual_table_sql(const std::string& raw_sql) {
    VirtualTableSpec spec;
    std::string upper = to_upper(raw_sql);
    auto using_pos = upper.find(" USING ");
    if (using_pos == std::string::npos) return spec;

    // Skip past " USING " to the module name.
    size_t pos = using_pos + 7;
    while (pos < raw_sql.size() &&
           std::isspace(static_cast<unsigned char>(raw_sql[pos]))) ++pos;
    size_t module_start = pos;
    while (pos < raw_sql.size() && raw_sql[pos] != '(' &&
           !std::isspace(static_cast<unsigned char>(raw_sql[pos]))) ++pos;
    spec.module = raw_sql.substr(module_start, pos - module_start);

    // Optional args inside the outermost parens. CREATE VIRTUAL TABLE allows
    // omitting them entirely (e.g. "USING fts4"), in which case args stays "".
    while (pos < raw_sql.size() && raw_sql[pos] != '(' &&
           std::isspace(static_cast<unsigned char>(raw_sql[pos]))) ++pos;
    if (pos >= raw_sql.size() || raw_sql[pos] != '(') return spec;

    size_t args_start = pos + 1;
    int depth = 1;
    bool in_string = false;
    char quote = 0;
    ++pos;
    while (pos < raw_sql.size() && depth > 0) {
        char c = raw_sql[pos];
        if (in_string) {
            if (c == quote) {
                if (pos + 1 < raw_sql.size() && raw_sql[pos + 1] == quote)
                    ++pos; // escaped quote inside string literal
                else
                    in_string = false;
            }
        } else {
            if (c == '\'' || c == '"') { in_string = true; quote = c; }
            else if (c == '(') ++depth;
            else if (c == ')') {
                --depth;
                if (depth == 0) break;
            }
        }
        ++pos;
    }
    spec.args = raw_sql.substr(args_start, pos - args_start);
    return spec;
}

// True if a sqlite_master row whose `sql` starts with these tokens describes
// a virtual table (i.e. was created via CREATE VIRTUAL TABLE).
bool is_virtual_table_sql(const std::string& sql) {
    auto trimmed = trim(sql);
    if (trimmed.size() < 21) return false; // "CREATE VIRTUAL TABLE "
    auto upper = to_upper(trimmed.substr(0, 21));
    return upper == "CREATE VIRTUAL TABLE ";
}

// Shadow-table name suffixes per virtual-table module. SQLite materializes
// these as real CREATE TABLE rows in sqlite_master (with full SQL, not NULL
// sql) but they are module-internal — the user never declares them. We
// filter them during extract so they don't show up as regular tables and
// trigger spurious DROP ops on the next diff.
//
// To support a new module, add its shadow suffixes here. An unknown module's
// shadows will leak through as regular tables (visible failure mode — easy
// to spot) rather than silently corrupting the parent vtable on apply.
const std::map<std::string, std::vector<std::string>>& shadow_suffixes() {
    static const std::map<std::string, std::vector<std::string>> kSuffixes = {
        {"FTS5", {"_data", "_idx", "_content", "_docsize", "_config"}},
        {"FTS4", {"_content", "_segments", "_segdir", "_docsize", "_stat"}},
        {"FTS3", {"_content", "_segments", "_segdir"}},
        {"RTREE", {"_node", "_rowid", "_parent"}},
    };
    return kSuffixes;
}

// Parse table options after the closing ')' of CREATE TABLE.
// Returns (without_rowid, strict).
std::pair<bool, bool> parse_table_options(const std::string& raw_sql) {
    bool without_rowid = false;
    bool strict = false;
    auto toks = tokenize(raw_sql);
    size_t open = 0;
    while (open < toks.size() && !toks[open].punct('(')) ++open;
    size_t close = matching_paren(toks, open);
    if (close == kNoToken) return {without_rowid, strict};
    for (size_t i = close + 1; i < toks.size(); ++i) {
        if (toks[i].is("STRICT")) strict = true;
        else if (toks[i].is("WITHOUT") && i + 1 < toks.size() &&
                 toks[i + 1].is("ROWID")) without_rowid = true;
    }
    return {without_rowid, strict};
}

} // namespace

Schema extract(sqlite3* db) {
    Schema schema;

    // Query sqlite_master for all user-defined objects.
    Statement master_stmt(db,
        "SELECT type, name, tbl_name, sql FROM sqlite_master "
        "WHERE type IN ('table', 'index', 'view', 'trigger') "
        "AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\' "
        "AND name != '_sqlift_state' "
        "ORDER BY type, name");

    struct MasterRow {
        std::string type, name, tbl_name, sql;
    };
    std::vector<MasterRow> rows;
    while (master_stmt.step()) {
        rows.push_back({
            master_stmt.column_text(0),
            master_stmt.column_text(1),
            master_stmt.column_text(2),
            master_stmt.column_text(3),
        });
    }

    // First pass: identify virtual tables and the set of shadow-table names
    // they generate. FTS5 et al. materialize shadows as real CREATE TABLE
    // rows in sqlite_master with non-NULL sql, indistinguishable from user
    // tables by row shape alone — we have to know the module's shadow
    // naming convention.
    std::set<std::string> shadow_table_names;
    for (const auto& row : rows) {
        if (row.type != "table") continue;
        if (!is_virtual_table_sql(row.sql)) continue;
        auto spec = parse_virtual_table_sql(row.sql);
        auto it = shadow_suffixes().find(to_upper(spec.module));
        if (it == shadow_suffixes().end()) continue;
        for (const auto& suffix : it->second)
            shadow_table_names.insert(row.name + suffix);
    }

    for (const auto& row : rows) {
        if (row.type == "table") {
            // Module-internal shadow tables: filtered by name based on the
            // parent vtable's module. A user table named `foo_data_real` is
            // NOT in this set (only the exact shadow suffixes for the
            // module match), so it survives extraction normally.
            if (shadow_table_names.count(row.name)) continue;

            if (is_virtual_table_sql(row.sql)) {
                VirtualTable vt;
                vt.name = row.name;
                vt.raw_sql = row.sql;
                auto spec = parse_virtual_table_sql(row.sql);
                vt.module = std::move(spec.module);
                vt.args = std::move(spec.args);
                schema.virtual_tables[vt.name] = std::move(vt);
                continue;
            }

            Table table;
            table.name = row.name;
            table.raw_sql = row.sql;

            // Detect WITHOUT ROWID and STRICT from table options
            auto [wor, strict_flag] = parse_table_options(row.sql);
            table.without_rowid = wor;
            table.strict = strict_flag;

            // Columns via PRAGMA table_xinfo (includes generated column info)
            Statement col_stmt(db,
                "PRAGMA table_xinfo(" + quote_id(row.name) + ")");
            while (col_stmt.step()) {
                Column col;
                col.name = col_stmt.column_text(1);
                col.type = to_upper(col_stmt.column_text(2));
                col.notnull = col_stmt.column_int(3) != 0;
                col.default_value = col_stmt.column_text(4);
                col.pk = static_cast<int>(col_stmt.column_int(5));
                auto hidden = col_stmt.column_int(6);
                if (hidden != 0 && hidden != 2 && hidden != 3)
                    throw ExtractError("Unsupported generated column type: " + std::to_string(hidden));
                col.generated = static_cast<GeneratedType>(hidden);
                table.columns.push_back(std::move(col));
            }

            // Collation via sqlite3_table_column_metadata
            for (auto& col : table.columns) {
                const char* collation = nullptr;
                int rc = sqlite3_table_column_metadata(
                    db, nullptr, row.name.c_str(), col.name.c_str(),
                    nullptr, &collation, nullptr, nullptr, nullptr);
                if (rc == SQLITE_OK && collation) {
                    std::string coll = collation;
                    if (to_upper(coll) != "BINARY")
                        col.collation = to_upper(coll);
                }
            }

            // Parse CHECK constraints and GENERATED expressions from raw_sql
            auto parsed = parse_create_table_body(row.sql);
            table.check_constraints = std::move(parsed.checks);
            for (auto& col : table.columns) {
                auto it = parsed.generated_exprs.find(col.name);
                if (it != parsed.generated_exprs.end())
                    col.generated_expr = it->second;
            }

            // UNIQUE constraints from the table body (origin 'u'). SQLite
            // implements them as sqlite_autoindex_* indexes, skipped below.
            {
                std::vector<std::string> auto_indexes;
                Statement il_stmt(db,
                    "PRAGMA index_list(" + quote_id(row.name) + ")");
                while (il_stmt.step()) {
                    if (il_stmt.column_text(3) == "u")
                        auto_indexes.push_back(il_stmt.column_text(1));
                }
                for (const auto& index_name : auto_indexes) {
                    std::vector<std::string> cols;
                    Statement info(db,
                        "PRAGMA index_info(" + quote_id(index_name) + ")");
                    while (info.step()) cols.push_back(info.column_text(2));
                    table.unique_constraints.push_back(std::move(cols));
                }
                std::sort(table.unique_constraints.begin(),
                          table.unique_constraints.end());
            }

            // Foreign keys via PRAGMA foreign_key_list
            Statement fk_stmt(db,
                "PRAGMA foreign_key_list(" + quote_id(row.name) + ")");
            // FK rows are grouped by id (seq=0 starts a new FK).
            std::map<int, ForeignKey> fk_map;
            while (fk_stmt.step()) {
                int id = static_cast<int>(fk_stmt.column_int(0));
                int seq = static_cast<int>(fk_stmt.column_int(1));
                if (seq == 0) {
                    ForeignKey fk;
                    fk.to_table = fk_stmt.column_text(2);
                    fk.on_update = to_upper(fk_stmt.column_text(5));
                    fk.on_delete = to_upper(fk_stmt.column_text(6));
                    fk_map[id] = std::move(fk);
                }
                fk_map[id].from_columns.push_back(fk_stmt.column_text(3));
                fk_map[id].to_columns.push_back(fk_stmt.column_text(4));
            }
            for (auto& [_, fk] : fk_map)
                table.foreign_keys.push_back(std::move(fk));

            // Populate constraint names from parsed raw_sql
            table.pk_constraint_name = std::move(parsed.pk_constraint_name);
            for (auto& fk : table.foreign_keys) {
                std::string key;
                for (size_t i = 0; i < fk.from_columns.size(); ++i) {
                    if (i > 0) key += ',';
                    key += fk.from_columns[i];
                }
                auto it = parsed.fk_constraint_names.find(key);
                if (it != parsed.fk_constraint_names.end())
                    fk.constraint_name = it->second;
            }

            schema.tables[table.name] = std::move(table);
        }
        else if (row.type == "index") {
            // Skip auto-indexes
            if (starts_with(row.name, "sqlite_autoindex_")) continue;
            // Auto-indexes have NULL sql
            if (row.sql.empty()) continue;

            Index idx;
            idx.name = row.name;
            idx.table_name = row.tbl_name;
            idx.raw_sql = row.sql;

            // Uniqueness via PRAGMA index_list (authoritative)
            {
                Statement il_stmt(db,
                    "PRAGMA index_list(" + quote_id(row.tbl_name) + ")");
                while (il_stmt.step()) {
                    if (il_stmt.column_text(1) == row.name) {
                        idx.unique = il_stmt.column_int(2) != 0;
                        break;
                    }
                }
            }

            // Columns via PRAGMA index_info
            Statement idx_info(db,
                "PRAGMA index_info(" + quote_id(row.name) + ")");
            while (idx_info.step()) {
                std::string col_name = idx_info.column_text(2);
                if (col_name.empty()) {
                    // Expression index — extract from raw SQL
                    col_name = "<expr>";
                }
                idx.columns.push_back(std::move(col_name));
            }

            // Column list and partial-index WHERE clause, from the tokens of
            // CREATE INDEX name ON table (<definition>) [WHERE <clause>].
            {
                auto toks = tokenize(row.sql);
                size_t on = 0;
                while (on < toks.size() && !toks[on].is("ON")) ++on;
                size_t lp = on;
                while (lp < toks.size() && !toks[lp].punct('(')) ++lp;
                size_t rp = matching_paren(toks, lp);
                if (rp != kNoToken) {
                    for (size_t k = lp + 1; k < rp; ++k) {
                        if (!idx.definition.empty()) idx.definition += ' ';
                        idx.definition += toks[k].kind == Token::Quoted
                            ? quote_id(toks[k].text) : toks[k].text;
                    }
                    for (size_t k = rp + 1; k < toks.size(); ++k) {
                        if (toks[k].is("WHERE")) {
                            idx.where_clause = trim(row.sql.substr(toks[k].end));
                            break;
                        }
                    }
                }
            }

            schema.indexes[idx.name] = std::move(idx);
        }
        else if (row.type == "view") {
            View view;
            view.name = row.name;
            view.sql = row.sql;
            schema.views[view.name] = std::move(view);
        }
        else if (row.type == "trigger") {
            Trigger trigger;
            trigger.name = row.name;
            trigger.table_name = row.tbl_name;
            trigger.sql = row.sql;
            schema.triggers[trigger.name] = std::move(trigger);
        }
    }

    return schema;
}


// --- parse.cpp ---



Schema parse(const std::string& sql) {
    Database db(":memory:");

    try {
        db.exec(sql);
    } catch (const Error& e) {
        throw ParseError(std::string("Failed to parse schema SQL: ") + e.what());
    }

    return extract(db);
}


// --- diff.cpp ---




namespace {

// Check if a column can be added via simple ALTER TABLE ADD COLUMN.
bool can_add_column(const Column& col) {
    // SQLite restrictions on ADD COLUMN:
    // - Cannot be PRIMARY KEY
    // - Must have DEFAULT or allow NULL if NOT NULL
    // - Cannot be a generated column
    if (col.pk != 0) return false;
    if (col.notnull && col.default_value.empty()) return false;
    if (col.generated != GeneratedType::Normal) return false;
    return true;
}

// Extract SQL references: tokenize SQL into identifiers and check against known names.
// Excludes the object's own name.
std::set<std::string> extract_sql_references(
    const std::string& sql, const std::string& own_name,
    const std::set<std::string>& known_names)
{
    std::set<std::string> refs;
    for (const auto& tok : tokenize(sql)) {
        if (tok.kind != Token::Word && tok.kind != Token::Quoted) continue;
        std::string word = name_of(sql, tok);
        if (word != own_name && known_names.count(word))
            refs.insert(std::move(word));
    }
    return refs;
}

// Topological sort using Kahn's algorithm.
// If reverse==true, returns reverse topological order (dependents first).
std::vector<std::string> topo_sort(
    const std::vector<std::string>& nodes,
    const std::map<std::string, std::set<std::string>>& deps,
    bool reverse = false)
{
    // Build in-degree map
    std::map<std::string, int> in_degree;
    std::map<std::string, std::set<std::string>> dependents;
    for (const auto& n : nodes) in_degree[n] = 0;

    for (const auto& n : nodes) {
        auto it = deps.find(n);
        if (it != deps.end()) {
            for (const auto& dep : it->second) {
                if (in_degree.count(dep)) {
                    in_degree[n]++;
                    dependents[dep].insert(n);
                }
            }
        }
    }

    std::vector<std::string> queue;
    for (const auto& n : nodes) {
        if (in_degree[n] == 0)
            queue.push_back(n);
    }
    // Sort queue for deterministic ordering
    std::sort(queue.begin(), queue.end());

    std::vector<std::string> result;
    size_t front = 0;
    while (front < queue.size()) {
        std::string n = queue[front++];
        result.push_back(n);
        if (dependents.count(n)) {
            std::vector<std::string> newly_free;
            for (const auto& dep : dependents[n]) {
                if (--in_degree[dep] == 0)
                    newly_free.push_back(dep);
            }
            std::sort(newly_free.begin(), newly_free.end());
            for (auto& nf : newly_free)
                queue.push_back(std::move(nf));
        }
    }

    if (result.size() != nodes.size())
        throw DiffError("Circular dependency detected among views/triggers");

    if (reverse)
        std::reverse(result.begin(), result.end());

    return result;
}

// Check if the only difference is columns appended at the end (AddColumn fast path).
bool is_append_only(const Table& current, const Table& desired) {
    // All existing columns must be unchanged
    if (desired.columns.size() <= current.columns.size()) return false;
    for (size_t i = 0; i < current.columns.size(); ++i) {
        if (!(current.columns[i] == desired.columns[i])) return false;
    }
    // Foreign keys must be unchanged
    if (current.foreign_keys != desired.foreign_keys) return false;
    // CHECK constraints must be unchanged
    if (current.check_constraints != desired.check_constraints) return false;
    // UNIQUE constraints must be unchanged
    if (current.unique_constraints != desired.unique_constraints) return false;
    // WITHOUT ROWID must be unchanged
    if (current.without_rowid != desired.without_rowid) return false;
    // STRICT must be unchanged
    if (current.strict != desired.strict) return false;
    // All new columns must be addable
    for (size_t i = current.columns.size(); i < desired.columns.size(); ++i) {
        if (!can_add_column(desired.columns[i])) return false;
    }
    return true;
}

// Build an ADD COLUMN SQL statement.
std::string add_column_sql(const std::string& table_name, const Column& col) {
    std::ostringstream oss;
    oss << "ALTER TABLE " << quote_id(table_name)
        << " ADD COLUMN " << quote_id(col.name);
    if (!col.type.empty()) oss << ' ' << col.type;
    if (!col.collation.empty()) oss << " COLLATE " << col.collation;
    if (col.notnull) oss << " NOT NULL";
    if (!col.default_value.empty()) oss << " DEFAULT " << col.default_value;
    return oss.str();
}

bool schema_empty(const Schema& s) {
    return s.tables.empty() && s.indexes.empty() && s.views.empty()
        && s.triggers.empty() && s.virtual_tables.empty();
}

std::string create_table_sql_from_ir(const Table& table) {
    if (!table.raw_sql.empty()) return table.raw_sql;
    std::ostringstream oss;
    oss << "CREATE TABLE " << quote_id(table.name) << " (";
    for (size_t i = 0; i < table.columns.size(); ++i) {
        if (i) oss << ", ";
        const auto& col = table.columns[i];
        oss << quote_id(col.name);
        if (!col.type.empty()) oss << ' ' << col.type;
        if (col.notnull) oss << " NOT NULL";
        if (!col.default_value.empty()) oss << " DEFAULT " << col.default_value;
    }
    std::vector<std::string> pk;
    for (const auto& col : table.columns)
        if (col.pk > 0) pk.push_back(col.name);
    if (!pk.empty()) {
        oss << ", PRIMARY KEY (";
        for (size_t i = 0; i < pk.size(); ++i) {
            if (i) oss << ", ";
            oss << quote_id(pk[i]);
        }
        oss << ")";
    }
    for (const auto& fk : table.foreign_keys) {
        oss << ", ";
        if (!fk.constraint_name.empty())
            oss << "CONSTRAINT " << quote_id(fk.constraint_name) << ' ';
        oss << "FOREIGN KEY (";
        for (size_t i = 0; i < fk.from_columns.size(); ++i) {
            if (i) oss << ", ";
            oss << quote_id(fk.from_columns[i]);
        }
        oss << ") REFERENCES " << quote_id(fk.to_table) << " (";
        for (size_t i = 0; i < fk.to_columns.size(); ++i) {
            if (i) oss << ", ";
            oss << quote_id(fk.to_columns[i]);
        }
        oss << ")";
        if (!fk.on_update.empty() && fk.on_update != "NO ACTION")
            oss << " ON UPDATE " << fk.on_update;
        if (!fk.on_delete.empty() && fk.on_delete != "NO ACTION")
            oss << " ON DELETE " << fk.on_delete;
    }
    for (const auto& chk : table.check_constraints) {
        oss << ", ";
        if (!chk.name.empty())
            oss << "CONSTRAINT " << quote_id(chk.name) << ' ';
        oss << "CHECK (" << chk.expression << ")";
    }
    oss << ")";
    return oss.str();
}

std::vector<Operation> emit_pg_table_ops(const Table& current,
                       const Table& desired,
                       const std::vector<std::string>& violations) {
    std::vector<Operation> ops;
    const std::string& name = desired.name;
    bool data_dependent = !violations.empty();
    auto annotate = [&](std::string desc) {
        if (!data_dependent) return desc;
        desc += " [data-dependent:";
        for (const auto& v : violations) desc += " " + v + ";";
        desc += "]";
        return desc;
    };

    std::map<std::string, const Column*> cur_cols, des_cols;
    for (const auto& c : current.columns) cur_cols[c.name] = &c;
    for (const auto& c : desired.columns) des_cols[c.name] = &c;

    for (const auto& [cname, col] : cur_cols) {
        if (des_cols.count(cname)) continue;
        ops.push_back({
            .type = OpType::DropColumn,
            .object_name = name,
            .description = annotate("Drop column " + cname + " from " + name),
            .sql = {"ALTER TABLE " + quote_id(name) +
                    " DROP COLUMN " + quote_id(cname)},
            .destructive = true,
        });
    }

    for (const auto& col : desired.columns) {
        if (cur_cols.count(col.name)) continue;
        bool dd = col.notnull && col.default_value.empty() && col.pk == 0;
        ops.push_back({
            .type = OpType::AddColumn,
            .object_name = name,
            .description = annotate("Add column " + col.name + " to " + name),
            .sql = {add_column_sql(name, col)},
            .data_dependent = dd || data_dependent,
        });
    }

    for (const auto& col : desired.columns) {
        auto it = cur_cols.find(col.name);
        if (it == cur_cols.end()) continue;
        const Column& cur = *it->second;
        if (cur == col) continue;
        if (cur.type != col.type) {
            ops.push_back({
                .type = OpType::AlterColumnType,
                .object_name = name,
                .description = annotate("Alter column " + col.name +
                                        " type on " + name),
                .sql = {"ALTER TABLE " + quote_id(name) + " ALTER COLUMN " +
                        quote_id(col.name) + " TYPE " + col.type},
                .requires_rebuild = true,
            });
        }
        if (cur.notnull && !col.notnull) {
            ops.push_back({
                .type = OpType::DropNotNull,
                .object_name = name,
                .description = annotate("Drop NOT NULL on " + name + "." +
                                        col.name),
                .sql = {"ALTER TABLE " + quote_id(name) + " ALTER COLUMN " +
                        quote_id(col.name) + " DROP NOT NULL"},
                .loosens_only = true,
            });
        }
        if (!cur.notnull && col.notnull) {
            ops.push_back({
                .type = OpType::SetNotNull,
                .object_name = name,
                .description = annotate("Set NOT NULL on " + name + "." +
                                        col.name),
                .sql = {"ALTER TABLE " + quote_id(name) + " ALTER COLUMN " +
                        quote_id(col.name) + " SET NOT NULL"},
                .data_dependent = true,
            });
        }
        if (cur.default_value != col.default_value) {
            if (col.default_value.empty()) {
                ops.push_back({
                    .type = OpType::DropDefault,
                    .object_name = name,
                    .description = annotate("Drop default on " + name + "." +
                                            col.name),
                    .sql = {"ALTER TABLE " + quote_id(name) + " ALTER COLUMN " +
                            quote_id(col.name) + " DROP DEFAULT"},
                });
            } else {
                ops.push_back({
                    .type = OpType::SetDefault,
                    .object_name = name,
                    .description = annotate("Set default on " + name + "." +
                                            col.name),
                    .sql = {"ALTER TABLE " + quote_id(name) + " ALTER COLUMN " +
                            quote_id(col.name) + " SET DEFAULT " +
                            col.default_value},
                });
            }
        }
    }

    for (const auto& fk : current.foreign_keys) {
        bool found = false;
        for (const auto& d : desired.foreign_keys)
            if (d == fk) { found = true; break; }
        if (found) continue;
        std::string cname = fk.constraint_name.empty()
            ? (name + "_" + fk.from_columns[0] + "_fkey")
            : fk.constraint_name;
        ops.push_back({
            .type = OpType::DropConstraint,
            .object_name = name,
            .description = annotate("Drop foreign key on " + name),
            .sql = {"ALTER TABLE " + quote_id(name) +
                    " DROP CONSTRAINT " + quote_id(cname)},
            .destructive = false,
            .loosens_only = true,
        });
    }
    for (const auto& fk : desired.foreign_keys) {
        bool found = false;
        for (const auto& c : current.foreign_keys)
            if (c == fk) { found = true; break; }
        if (found) continue;
        std::ostringstream oss;
        oss << "ALTER TABLE " << quote_id(name) << " ADD";
        if (!fk.constraint_name.empty())
            oss << " CONSTRAINT " << quote_id(fk.constraint_name);
        oss << " FOREIGN KEY (";
        for (size_t i = 0; i < fk.from_columns.size(); ++i) {
            if (i) oss << ", ";
            oss << quote_id(fk.from_columns[i]);
        }
        oss << ") REFERENCES " << quote_id(fk.to_table) << " (";
        for (size_t i = 0; i < fk.to_columns.size(); ++i) {
            if (i) oss << ", ";
            oss << quote_id(fk.to_columns[i]);
        }
        oss << ")";
        ops.push_back({
            .type = OpType::AddConstraint,
            .object_name = name,
            .description = annotate("Add foreign key on " + name),
            .sql = {oss.str()},
            .data_dependent = true,
        });
    }

    for (const auto& chk : current.check_constraints) {
        bool found = false;
        for (const auto& d : desired.check_constraints)
            if (d == chk) { found = true; break; }
        if (found || chk.name.empty()) continue;
        ops.push_back({
            .type = OpType::DropConstraint,
            .object_name = name,
            .description = annotate("Drop CHECK on " + name),
            .sql = {"ALTER TABLE " + quote_id(name) +
                    " DROP CONSTRAINT " + quote_id(chk.name)},
            .loosens_only = true,
        });
    }
    for (const auto& chk : desired.check_constraints) {
        bool found = false;
        for (const auto& c : current.check_constraints)
            if (c == chk) { found = true; break; }
        if (found) continue;
        std::ostringstream oss;
        oss << "ALTER TABLE " << quote_id(name) << " ADD";
        if (!chk.name.empty())
            oss << " CONSTRAINT " << quote_id(chk.name);
        oss << " CHECK (" << chk.expression << ")";
        ops.push_back({
            .type = OpType::AddConstraint,
            .object_name = name,
            .description = annotate("Add CHECK on " + name),
            .sql = {oss.str()},
            .data_dependent = true,
        });
    }
    return ops;
}

// Build the SQL for a 12-step table rebuild.
std::vector<std::string> rebuild_table_sql(
    const Table& current, const Table& desired,
    const Schema& desired_schema)
{
    std::vector<std::string> stmts;
    std::string tmp_name = quote_id(desired.name + "_sqlift_new");
    std::string tbl_name = quote_id(desired.name);

    // Step 1: Disable foreign keys
    stmts.push_back("PRAGMA foreign_keys=OFF");

    // Step 2: Begin transaction
    stmts.push_back("SAVEPOINT sqlift_rebuild");

    // Step 3: Create new table with desired schema
    stmts.push_back(desired.raw_sql);
    // Replace the table name in the CREATE TABLE statement with the temp name.
    // The raw_sql has the real name; we need to create with the temp name.
    auto& create_stmt = stmts.back();
    // Replace first occurrence of table name after CREATE TABLE
    {
        std::string create_sql = desired.raw_sql;
        // Find the table name in the CREATE TABLE statement and replace with tmp name.
        // Reconstruct: CREATE TABLE <tmp_name> (rest...)
        auto paren_pos = create_sql.find('(');
        if (paren_pos != std::string::npos) {
            create_stmt = "CREATE TABLE " + tmp_name +
                          " " + create_sql.substr(paren_pos);
        }
    }

    // Step 4: Copy data from old table to new (common columns only).
    // Skip generated columns — they are computed and can't be inserted into.
    std::vector<std::string> common_cols;
    std::set<std::string> desired_col_names;
    std::set<std::string> generated_col_names;
    for (const auto& col : desired.columns) {
        desired_col_names.insert(col.name);
        if (col.generated != GeneratedType::Normal)
            generated_col_names.insert(col.name);
    }
    for (const auto& col : current.columns) {
        if (desired_col_names.count(col.name) && !generated_col_names.count(col.name))
            common_cols.push_back(quote_id(col.name));
    }
    if (!common_cols.empty()) {
        std::ostringstream oss;
        oss << "INSERT INTO " << tmp_name << " (";
        for (size_t i = 0; i < common_cols.size(); ++i) {
            if (i > 0) oss << ", ";
            oss << common_cols[i];
        }
        oss << ") SELECT ";
        for (size_t i = 0; i < common_cols.size(); ++i) {
            if (i > 0) oss << ", ";
            oss << common_cols[i];
        }
        oss << " FROM " << tbl_name;
        stmts.push_back(oss.str());
    }

    // Step 5: Drop old table
    stmts.push_back("DROP TABLE " + tbl_name);

    // Step 6: Rename new table
    stmts.push_back("ALTER TABLE " + tmp_name + " RENAME TO " + tbl_name);

    // Step 7: Recreate indexes for this table
    for (const auto& [idx_name, idx] : desired_schema.indexes) {
        if (idx.table_name == desired.name && !idx.raw_sql.empty()) {
            stmts.push_back(idx.raw_sql);
        }
    }

    // Step 8: Recreate triggers for this table
    for (const auto& [trig_name, trig] : desired_schema.triggers) {
        if (trig.table_name == desired.name && !trig.sql.empty()) {
            stmts.push_back(trig.sql);
        }
    }

    // Step 9: (content verification — skipped, sqlift uses FK check instead)

    // Step 10: FK check
    stmts.push_back("PRAGMA foreign_key_check(" + quote_id(desired.name) + ")");

    // Step 11: Release savepoint
    stmts.push_back("RELEASE SAVEPOINT sqlift_rebuild");

    // Step 12: Re-enable foreign keys
    stmts.push_back("PRAGMA foreign_keys=ON");

    return stmts;
}

// Describe what changed between two tables.
std::string describe_table_changes(const Table& current, const Table& desired) {
    std::ostringstream oss;
    oss << "Rebuild table " << desired.name << ":";

    // Find added/removed/changed columns
    std::set<std::string> current_cols, desired_cols;
    std::map<std::string, const Column*> current_col_map, desired_col_map;
    for (const auto& c : current.columns) {
        current_cols.insert(c.name);
        current_col_map[c.name] = &c;
    }
    for (const auto& c : desired.columns) {
        desired_cols.insert(c.name);
        desired_col_map[c.name] = &c;
    }

    for (const auto& name : desired_cols) {
        if (!current_cols.count(name))
            oss << " add column " << name << ";";
    }
    for (const auto& name : current_cols) {
        if (!desired_cols.count(name))
            oss << " drop column " << name << ";";
    }
    for (const auto& name : current_cols) {
        if (desired_cols.count(name)) {
            const auto* c = current_col_map[name];
            const auto* d = desired_col_map[name];
            if (!(*c == *d))
                oss << " modify column " << name << ";";
        }
    }

    if (current.foreign_keys != desired.foreign_keys)
        oss << " foreign keys changed;";
    if (current.check_constraints != desired.check_constraints)
        oss << " CHECK constraints changed;";
    if (current.unique_constraints != desired.unique_constraints)
        oss << " UNIQUE constraints changed;";
    if (current.without_rowid != desired.without_rowid)
        oss << " WITHOUT ROWID changed;";
    if (current.strict != desired.strict)
        oss << " STRICT changed;";

    return oss.str();
}

// True when every difference between current and desired is a strict
// relaxation: dropping a CHECK or FK, or making an existing NOT NULL
// column nullable. Used to gate the SQLIFT_ALLOW_LOOSEN policy.
bool rebuild_is_pure_loosening(const Table& current, const Table& desired) {
    // Same column set, same order, same type/default/PK; only NOT NULL
    // may relax (true -> false).
    if (current.columns.size() != desired.columns.size()) return false;
    for (size_t i = 0; i < current.columns.size(); ++i) {
        const Column& c = current.columns[i];
        const Column& d = desired.columns[i];
        if (c.name != d.name) return false;
        if (c.type != d.type) return false;
        if (c.collation != d.collation) return false;
        if (c.default_value != d.default_value) return false;
        if (c.pk != d.pk) return false;
        if (c.generated != d.generated) return false;
        // NOT NULL may relax (true -> false), never tighten (false -> true).
        if (!c.notnull && d.notnull) return false;
    }
    // FKs and CHECKs may be removed, never added or changed.
    for (const auto& fk : desired.foreign_keys) {
        bool found = false;
        for (const auto& cur_fk : current.foreign_keys) {
            if (cur_fk == fk) { found = true; break; }
        }
        if (!found) return false;
    }
    for (const auto& chk : desired.check_constraints) {
        bool found = false;
        for (const auto& cur_chk : current.check_constraints) {
            if (cur_chk == chk) { found = true; break; }
        }
        if (!found) return false;
    }
    // UNIQUE constraints may be removed, never added.
    for (const auto& uq : desired.unique_constraints) {
        if (std::find(current.unique_constraints.begin(),
                      current.unique_constraints.end(), uq) ==
            current.unique_constraints.end()) return false;
    }
    // Table-level options must be unchanged.
    if (current.without_rowid != desired.without_rowid) return false;
    if (current.strict != desired.strict) return false;
    return true;
}

bool rebuild_is_destructive(const Table& current, const Table& desired) {
    std::set<std::string> desired_cols;
    for (const auto& c : desired.columns)
        desired_cols.insert(c.name);
    for (const auto& c : current.columns) {
        if (!desired_cols.count(c.name))
            return true; // Column removed
    }
    return false;
}

} // namespace

bool MigrationPlan::has_destructive_operations() const {
    return std::any_of(ops_.begin(), ops_.end(),
                       [](const Operation& op) { return op.destructive; });
}

bool MigrationPlan::has_rebuild_operations() const {
    return std::any_of(ops_.begin(), ops_.end(),
                       [](const Operation& op) { return op.requires_rebuild; });
}

MigrationPlan diff(const Schema& current, const Schema& desired) {
    MigrationPlan plan;

    if (current.dialect != desired.dialect &&
        !schema_empty(current) && !schema_empty(desired)) {
        throw DiffError("cannot diff " + current.dialect +
                        " schema against " + desired.dialect + " schema");
    }
    const bool is_pg = current.dialect == "postgres" ||
                       desired.dialect == "postgres";

    // Build known names for dependency analysis
    std::set<std::string> known_names;
    for (const auto& [n, _] : current.tables) known_names.insert(n);
    for (const auto& [n, _] : current.views) known_names.insert(n);
    for (const auto& [n, _] : desired.tables) known_names.insert(n);
    for (const auto& [n, _] : desired.views) known_names.insert(n);

    // Tables that need SQLite's 12-step rebuild.
    std::set<std::string> tables_to_rebuild;
    for (const auto& [name, table] : desired.tables) {
        auto it = current.tables.find(name);
        if (it != current.tables.end() && !(it->second == table)) {
            if (!is_pg && !is_append_only(it->second, table)) {
                tables_to_rebuild.insert(name);
            }
        }
    }

    // A rebuild drops the old table and renames the new one into place.
    // SQLite refuses the rename while any view or trigger refers to a table
    // that does not exist, so unchanged views and triggers that reach a
    // rebuilt table (directly or through another view) are dropped before
    // the rebuild and created again after it.
    std::set<std::string> recreate_views;     // unchanged, dropped and recreated
    std::set<std::string> recreate_triggers;  // unchanged, must be created again
    std::set<std::string> redrop_triggers;    // of those, the ones to drop explicitly
    if (!tables_to_rebuild.empty()) {
        std::set<std::string> gone = tables_to_rebuild;
        for (const auto& [name, view] : current.views) {
            auto it = desired.views.find(name);
            if (it == desired.views.end() || it->second.sql != view.sql)
                gone.insert(name);
        }
        for (bool grew = true; grew;) {
            grew = false;
            for (const auto& [name, view] : current.views) {
                if (gone.count(name)) continue;
                auto refs = extract_sql_references(view.sql, name, known_names);
                bool hit = std::any_of(refs.begin(), refs.end(),
                    [&](const std::string& r) { return gone.count(r) != 0; });
                if (hit) {
                    gone.insert(name);
                    recreate_views.insert(name);
                    grew = true;
                }
            }
        }
        for (const auto& [name, trig] : current.triggers) {
            auto it = desired.triggers.find(name);
            if (it == desired.triggers.end() || it->second.sql != trig.sql)
                continue;  // removed or changed: handled below
            if (tables_to_rebuild.count(trig.table_name))
                continue;  // dropped with its table, recreated by the rebuild
            if (gone.count(trig.table_name)) {
                recreate_triggers.insert(name);  // dropped with its view
                continue;
            }
            auto refs = extract_sql_references(trig.sql, name, known_names);
            bool hit = std::any_of(refs.begin(), refs.end(),
                [&](const std::string& r) { return gone.count(r) != 0; });
            if (hit) {
                recreate_triggers.insert(name);
                redrop_triggers.insert(name);
            }
        }
    }

    // --- Phase 1: Drop triggers that are removed or changed ---
    // Collect triggers to drop, then sort by reverse dependency order
    {
        std::vector<std::string> to_drop;
        std::map<std::string, bool> drop_destructive;
        for (const auto& [name, trig] : current.triggers) {
            auto it = desired.triggers.find(name);
            if (it == desired.triggers.end() || it->second.sql != trig.sql) {
                to_drop.push_back(name);
                drop_destructive[name] = (it == desired.triggers.end());
            } else if (redrop_triggers.count(name)) {
                to_drop.push_back(name);
                drop_destructive[name] = false;
            }
        }
        // Build dependency graph for triggers being dropped
        std::set<std::string> drop_set(to_drop.begin(), to_drop.end());
        std::map<std::string, std::set<std::string>> deps;
        for (const auto& name : to_drop) {
            deps[name] = extract_sql_references(
                current.triggers.at(name).sql, name, known_names);
            // Only keep deps that are also being dropped
            std::set<std::string> filtered;
            for (const auto& d : deps[name])
                if (drop_set.count(d)) filtered.insert(d);
            deps[name] = std::move(filtered);
        }
        auto sorted = topo_sort(to_drop, deps, true);
        for (const auto& name : sorted) {
            std::string drop_sql = "DROP TRIGGER IF EXISTS " + quote_id(name);
            if (is_pg)
                drop_sql += " ON " +
                    quote_id(current.triggers.at(name).table_name);
            plan.ops_.push_back({
                .type = OpType::DropTrigger,
                .object_name = name,
                .description = "Drop trigger " + name,
                .sql = {std::move(drop_sql)},
                .destructive = drop_destructive[name],
            });
        }
    }

    // --- Phase 2: Drop views that are removed or changed ---
    // Sort by reverse dependency order (dependents dropped first)
    {
        std::vector<std::string> to_drop;
        std::map<std::string, bool> drop_destructive;
        for (const auto& [name, view] : current.views) {
            auto it = desired.views.find(name);
            if (it == desired.views.end() || it->second.sql != view.sql) {
                to_drop.push_back(name);
                drop_destructive[name] = (it == desired.views.end());
            } else if (recreate_views.count(name)) {
                to_drop.push_back(name);
                drop_destructive[name] = false;
            }
        }
        std::map<std::string, std::set<std::string>> deps;
        for (const auto& name : to_drop) {
            deps[name] = extract_sql_references(
                current.views.at(name).sql, name, known_names);
        }
        auto sorted = topo_sort(to_drop, deps, true);
        for (const auto& name : sorted) {
            plan.ops_.push_back({
                .type = OpType::DropView,
                .object_name = name,
                .description = "Drop view " + name,
                .sql = {"DROP VIEW IF EXISTS " + quote_id(name)},
                .destructive = drop_destructive[name],
            });
        }
    }

    // --- Phase 3: Drop indexes that are removed or changed ---
    // Also drop indexes on tables that will be rebuilt (they get recreated in the rebuild).
    for (const auto& [name, idx] : current.indexes) {
        auto it = desired.indexes.find(name);
        bool needs_drop = false;

        if (it == desired.indexes.end()) {
            needs_drop = true;
        } else if (!(it->second == idx)) {
            needs_drop = true;
        } else if (tables_to_rebuild.count(idx.table_name)) {
            // Index will be recreated as part of rebuild
            needs_drop = true;
        }

        if (needs_drop) {
            plan.ops_.push_back({
                .type = OpType::DropIndex,
                .object_name = name,
                .description = "Drop index " + name,
                .sql = {"DROP INDEX IF EXISTS " + quote_id(name)},
                .destructive = (it == desired.indexes.end()),
            });
        }
    }

    // --- Phase 4: Table operations ---

    // Create new tables
    for (const auto& [name, table] : desired.tables) {
        if (!current.tables.count(name)) {
            plan.ops_.push_back({
                .type = OpType::CreateTable,
                .object_name = name,
                .description = "Create table " + name,
                .sql = {create_table_sql_from_ir(table)},
                .destructive = false,
            });
        }
    }

    // Detect data-dependent changes across all modified tables. Each table
    // accumulates a list of violation messages; the resulting RebuildTable
    // op carries them in its description so the apply-time gate can
    // surface a useful error. We do NOT throw here -- the policy gate
    // belongs in apply().
    std::map<std::string, std::vector<std::string>> data_dependent_violations;
    for (const auto& [name, desired_table] : desired.tables) {
        auto it = current.tables.find(name);
        if (it == current.tables.end()) continue;
        const auto& current_table = it->second;
        if (current_table == desired_table) continue;

        std::vector<std::string> violations;
        std::map<std::string, const Column*> cur_col_map;
        for (const auto& col : current_table.columns)
            cur_col_map[col.name] = &col;

        // (a) Existing nullable column becomes NOT NULL.
        for (const auto& col : desired_table.columns) {
            auto cit = cur_col_map.find(col.name);
            if (cit != cur_col_map.end() && !cit->second->notnull && col.notnull) {
                violations.push_back(
                    "column '" + col.name +
                    "' changes from nullable to NOT NULL");
            }
        }

        // (b) New FK constraint on existing table.
        for (const auto& fk : desired_table.foreign_keys) {
            bool found = false;
            for (const auto& cur_fk : current_table.foreign_keys) {
                if (cur_fk == fk) { found = true; break; }
            }
            if (!found) {
                std::ostringstream oss;
                oss << "adds foreign key (";
                for (size_t i = 0; i < fk.from_columns.size(); ++i) {
                    if (i > 0) oss << ", ";
                    oss << fk.from_columns[i];
                }
                oss << ") references " << fk.to_table << "(";
                for (size_t i = 0; i < fk.to_columns.size(); ++i) {
                    if (i > 0) oss << ", ";
                    oss << fk.to_columns[i];
                }
                oss << ")";
                violations.push_back(oss.str());
            }
        }

        // (c) New CHECK constraint on existing table.
        for (const auto& chk : desired_table.check_constraints) {
            bool found = false;
            for (const auto& cur_chk : current_table.check_constraints) {
                if (cur_chk == chk) { found = true; break; }
            }
            if (!found) {
                violations.push_back(
                    std::string("adds CHECK constraint") +
                    (chk.name.empty() ? "" : " '" + chk.name + "'") +
                    " (" + chk.expression + ")");
            }
        }

        // (c2) New UNIQUE constraint on existing table.
        for (const auto& uq : desired_table.unique_constraints) {
            if (std::find(current_table.unique_constraints.begin(),
                          current_table.unique_constraints.end(), uq) !=
                current_table.unique_constraints.end()) continue;
            std::string cols;
            for (const auto& c : uq) cols += (cols.empty() ? "" : ", ") + c;
            violations.push_back("adds UNIQUE constraint (" + cols + ")");
        }

        // (d) New NOT NULL column without DEFAULT.
        for (const auto& col : desired_table.columns) {
            if (cur_col_map.find(col.name) == cur_col_map.end() &&
                col.notnull && col.default_value.empty() && col.pk == 0) {
                violations.push_back(
                    "new column '" + col.name +
                    "' is NOT NULL without DEFAULT");
            }
        }

        if (!violations.empty())
            data_dependent_violations[name] = std::move(violations);
    }

    // Modify existing tables
    for (const auto& [name, desired_table] : desired.tables) {
        auto it = current.tables.find(name);
        if (it == current.tables.end()) continue;
        const auto& current_table = it->second;

        if (current_table == desired_table) continue;

        if (is_append_only(current_table, desired_table)) {
            // AddColumn fast path
            for (size_t i = current_table.columns.size();
                 i < desired_table.columns.size(); ++i)
            {
                plan.ops_.push_back({
                    .type = OpType::AddColumn,
                    .object_name = name,
                    .description = "Add column " + desired_table.columns[i].name +
                                   " to " + name,
                    .sql = {add_column_sql(name, desired_table.columns[i])},
                    .destructive = false,
                });
            }
        } else if (is_pg) {
            auto vit = data_dependent_violations.find(name);
            std::vector<std::string> violations;
            if (vit != data_dependent_violations.end())
                violations = vit->second;
            for (auto& op : emit_pg_table_ops(current_table, desired_table,
                                              violations))
                plan.ops_.push_back(std::move(op));
        } else {
            // Full rebuild
            auto vit = data_dependent_violations.find(name);
            bool data_dependent = vit != data_dependent_violations.end();
            std::string description = describe_table_changes(current_table, desired_table);
            if (data_dependent) {
                description += " [data-dependent:";
                for (const auto& v : vit->second)
                    description += " " + v + ";";
                description += "]";
            }
            plan.ops_.push_back({
                .type = OpType::RebuildTable,
                .object_name = name,
                .description = std::move(description),
                .sql = rebuild_table_sql(current_table, desired_table, desired),
                .destructive = rebuild_is_destructive(current_table, desired_table),
                .requires_rebuild = true,
                .loosens_only = rebuild_is_pure_loosening(current_table, desired_table),
                .data_dependent = data_dependent,
            });
        }
    }

    // Drop removed tables
    for (const auto& [name, table] : current.tables) {
        if (!desired.tables.count(name)) {
            plan.ops_.push_back({
                .type = OpType::DropTable,
                .object_name = name,
                .description = "Drop table " + name,
                .sql = {"DROP TABLE IF EXISTS " + quote_id(name)},
                .destructive = true,
            });
        }
    }

    // --- Phase 4b: Virtual table operations ---
    // Virtual tables have no in-place modification path. Any change
    // (module name, args, or removal) is drop+recreate, always destructive
    // for the drop half. Drops emitted before creates so a recreate works
    // when the name is reused.
    for (const auto& [name, vt] : current.virtual_tables) {
        auto it = desired.virtual_tables.find(name);
        if (it == desired.virtual_tables.end() || !(it->second == vt)) {
            plan.ops_.push_back({
                .type = OpType::DropVirtualTable,
                .object_name = name,
                .description = "Drop virtual table " + name,
                .sql = {"DROP TABLE IF EXISTS " + quote_id(name)},
                .destructive = true,
            });
        }
    }
    for (const auto& [name, vt] : desired.virtual_tables) {
        auto it = current.virtual_tables.find(name);
        if (it == current.virtual_tables.end() || !(it->second == vt)) {
            plan.ops_.push_back({
                .type = OpType::CreateVirtualTable,
                .object_name = name,
                .description = "Create virtual table " + name +
                               " USING " + vt.module,
                .sql = {vt.raw_sql},
                .destructive = false,
            });
        }
    }

    // --- Phase 5: Create indexes (not part of rebuilds) ---
    for (const auto& [name, idx] : desired.indexes) {
        auto it = current.indexes.find(name);
        bool needs_create = false;

        if (it == current.indexes.end()) {
            needs_create = true;
        } else if (!(it->second == idx)) {
            needs_create = true;
        }

        // Skip indexes on rebuilt tables (they were recreated in the rebuild)
        if (tables_to_rebuild.count(idx.table_name)) continue;

        if (needs_create) {
            plan.ops_.push_back({
                .type = OpType::CreateIndex,
                .object_name = name,
                .description = "Create index " + name + " on " + idx.table_name,
                .sql = {idx.raw_sql},
                .destructive = false,
            });
        }
    }

    // --- Phase 6: Create views ---
    // Sort by topological order (dependencies created first)
    {
        std::vector<std::string> to_create;
        for (const auto& [name, view] : desired.views) {
            auto it = current.views.find(name);
            if (it == current.views.end() || it->second.sql != view.sql ||
                recreate_views.count(name)) {
                to_create.push_back(name);
            }
        }
        // Build known names from desired schema for create ordering
        std::set<std::string> desired_known;
        for (const auto& [n, _] : desired.tables) desired_known.insert(n);
        for (const auto& [n, _] : desired.views) desired_known.insert(n);

        std::map<std::string, std::set<std::string>> deps;
        for (const auto& name : to_create) {
            deps[name] = extract_sql_references(
                desired.views.at(name).sql, name, desired_known);
        }
        auto sorted = topo_sort(to_create, deps, false);
        for (const auto& name : sorted) {
            plan.ops_.push_back({
                .type = OpType::CreateView,
                .object_name = name,
                .description = "Create view " + name,
                .sql = {desired.views.at(name).sql},
                .destructive = false,
            });
        }
    }

    // --- Phase 7: Create triggers ---
    // Sort by topological order (dependencies created first)
    {
        std::vector<std::string> to_create;
        for (const auto& [name, trig] : desired.triggers) {
            auto it = current.triggers.find(name);
            // A trigger on a rebuilt table is created by the rebuild itself.
            if (tables_to_rebuild.count(trig.table_name)) continue;
            if (it == current.triggers.end() || it->second.sql != trig.sql ||
                recreate_triggers.count(name)) {
                to_create.push_back(name);
            }
        }
        std::set<std::string> desired_known;
        for (const auto& [n, _] : desired.tables) desired_known.insert(n);
        for (const auto& [n, _] : desired.views) desired_known.insert(n);
        for (const auto& [n, _] : desired.triggers) desired_known.insert(n);

        std::map<std::string, std::set<std::string>> deps;
        for (const auto& name : to_create) {
            deps[name] = extract_sql_references(
                desired.triggers.at(name).sql, name, desired_known);
        }
        auto sorted = topo_sort(to_create, deps, false);
        for (const auto& name : sorted) {
            plan.ops_.push_back({
                .type = OpType::CreateTrigger,
                .object_name = name,
                .description = "Create trigger " + name,
                .sql = {desired.triggers.at(name).sql},
                .destructive = false,
            });
        }
    }

    plan.warnings_ = detect_redundant_indexes(desired);

    return plan;
}

std::vector<Warning> detect_redundant_indexes(const Schema& schema) {
    std::vector<Warning> warnings;
    std::set<std::string> pk_flagged; // Indexes already flagged as PK-duplicate.

    // Group indexes by table.
    std::map<std::string, std::vector<const Index*>> by_table;
    for (const auto& [name, idx] : schema.indexes)
        by_table[idx.table_name].push_back(&idx);

    for (const auto& [table_name, table] : schema.tables) {
        // Build PK column list ordered by pk position.
        std::vector<std::pair<int, std::string>> pk_pairs;
        for (const auto& col : table.columns) {
            if (col.pk > 0)
                pk_pairs.push_back({col.pk, col.name});
        }
        std::sort(pk_pairs.begin(), pk_pairs.end());
        std::vector<std::string> pk_columns;
        for (const auto& [pos, name] : pk_pairs)
            pk_columns.push_back(name);

        auto it = by_table.find(table_name);
        if (it == by_table.end()) continue;
        const auto& indexes = it->second;

        // --- PK-duplicate detection ---
        if (!pk_columns.empty()) {
            for (const auto* idx : indexes) {
                // Partial indexes can't be PK-duplicates (PK has no WHERE).
                if (!idx->where_clause.empty()) continue;

                if (idx->columns.size() > pk_columns.size()) continue;

                // Check if idx->columns is a prefix of pk_columns.
                if (!std::equal(idx->columns.begin(), idx->columns.end(),
                                pk_columns.begin())) continue;

                bool exact_match = (idx->columns.size() == pk_columns.size());
                if (exact_match || !idx->unique) {
                    // Exact PK match: always redundant (PK implies uniqueness).
                    // Strict prefix + non-unique: redundant (PK index covers lookups).
                    // Strict prefix + unique: NOT redundant (tighter constraint).
                    pk_flagged.insert(idx->name);
                    warnings.push_back({
                        .type = WarningType::RedundantIndex,
                        .message = "Index '" + idx->name + "' on table '" +
                                   table_name + "' is redundant: columns are " +
                                   (exact_match ? "identical to" : "a prefix of") +
                                   " PRIMARY KEY",
                        .index_name = idx->name,
                        .covered_by = "PRIMARY KEY",
                        .table_name = table_name,
                    });
                }
            }
        }

        // --- Prefix-duplicate detection ---
        for (const auto* shorter : indexes) {
            if (pk_flagged.count(shorter->name)) continue;

            for (const auto* longer : indexes) {
                if (shorter == longer) continue;
                if (pk_flagged.count(longer->name)) continue;
                if (shorter->columns.size() >= longer->columns.size()) continue;
                if (shorter->where_clause != longer->where_clause) continue;

                // Check if shorter->columns is a strict prefix of longer->columns.
                if (!std::equal(shorter->columns.begin(), shorter->columns.end(),
                                longer->columns.begin())) continue;

                // Non-unique shorter: always redundant (longer covers lookups).
                // Unique shorter: enforces a tighter constraint, NOT redundant.
                if (!shorter->unique) {
                    warnings.push_back({
                        .type = WarningType::RedundantIndex,
                        .message = "Index '" + shorter->name + "' on table '" +
                                   table_name + "' is redundant: columns are a prefix of index '" +
                                   longer->name + "'",
                        .index_name = shorter->name,
                        .covered_by = longer->name,
                        .table_name = table_name,
                    });
                    break; // One warning per redundant index.
                }
            }
        }

        // --- Exact-duplicate detection (same columns, same WHERE) ---
        for (size_t i = 0; i < indexes.size(); ++i) {
            if (pk_flagged.count(indexes[i]->name)) continue;

            for (size_t j = i + 1; j < indexes.size(); ++j) {
                if (pk_flagged.count(indexes[j]->name)) continue;
                if (indexes[i]->columns != indexes[j]->columns) continue;
                if (indexes[i]->where_clause != indexes[j]->where_clause) continue;

                // Same columns, same WHERE. Determine which is redundant.
                const Index* redundant = nullptr;
                const Index* keeper = nullptr;

                if (indexes[i]->unique == indexes[j]->unique) {
                    // Same uniqueness: flag the later one alphabetically.
                    if (indexes[i]->name < indexes[j]->name) {
                        redundant = indexes[j];
                        keeper = indexes[i];
                    } else {
                        redundant = indexes[i];
                        keeper = indexes[j];
                    }
                } else if (!indexes[i]->unique) {
                    // i is non-unique, j is unique: i is redundant.
                    redundant = indexes[i];
                    keeper = indexes[j];
                } else {
                    // i is unique, j is non-unique: j is redundant.
                    redundant = indexes[j];
                    keeper = indexes[i];
                }

                // Skip if this index was already flagged as prefix-duplicate.
                bool already_warned = false;
                for (const auto& w : warnings) {
                    if (w.index_name == redundant->name) {
                        already_warned = true;
                        break;
                    }
                }
                if (already_warned) continue;

                warnings.push_back({
                    .type = WarningType::RedundantIndex,
                    .message = "Index '" + redundant->name + "' on table '" +
                               table_name + "' is redundant: duplicate of index '" +
                               keeper->name + "'",
                    .index_name = redundant->name,
                    .covered_by = keeper->name,
                    .table_name = table_name,
                });
            }
        }
    }

    // Sort warnings by (table_name, index_name) for deterministic output.
    std::sort(warnings.begin(), warnings.end(),
              [](const Warning& a, const Warning& b) {
                  if (a.table_name != b.table_name) return a.table_name < b.table_name;
                  return a.index_name < b.index_name;
              });

    return warnings;
}


// --- apply.cpp ---



namespace {

void ensure_state_table(sqlite3* db) {
    Statement stmt(db,
        "CREATE TABLE IF NOT EXISTS _sqlift_state ("
        "  key   TEXT PRIMARY KEY,"
        "  value TEXT NOT NULL"
        ")");
    stmt.step();
}

void store_schema_hash(sqlite3* db, const std::string& hash) {
    ensure_state_table(db);
    Statement stmt(db,
        "INSERT OR REPLACE INTO _sqlift_state (key, value) VALUES ('schema_hash', ?)");
    stmt.bind_text(1, hash);
    stmt.step();

    // Increment migration version counter
    Statement ver_stmt(db,
        "INSERT OR REPLACE INTO _sqlift_state (key, value) "
        "VALUES ('migration_version', COALESCE("
        "(SELECT CAST(value AS INTEGER) + 1 FROM _sqlift_state "
        "WHERE key='migration_version'), 1))");
    ver_stmt.step();
}

std::string load_schema_hash(sqlite3* db) {
    // Check if table exists first.
    Statement check(db,
        "SELECT name FROM sqlite_master WHERE type='table' AND name='_sqlift_state'");
    if (!check.step()) return {};

    Statement stmt(db,
        "SELECT value FROM _sqlift_state WHERE key='schema_hash'");
    if (stmt.step())
        return stmt.column_text(0);
    return {};
}

} // namespace

void apply(sqlite3* db, const MigrationPlan& plan, const ApplyOptions& opts) {
    if (plan.empty()) return;

    // Policy gates, in order of severity. Each rebuild op is permitted
    // when allow_rebuild is set, OR when it is pure loosening and
    // allow_loosen is set. A data-dependent op also requires
    // allow_data_dependent. Drops require allow_destructive.
    // Messages always include op.description so on-device crash reports
    // can diagnose without re-diffing offline.
    for (const auto& op : plan.operations()) {
        if (op.requires_rebuild) {
            bool rebuild_ok = opts.allow_rebuild ||
                              (opts.allow_loosen && op.loosens_only);
            if (!rebuild_ok) {
                throw RebuildError(
                    "Migration plan requires a table rebuild for '" +
                    op.object_name + "': " + op.description +
                    ". Set SQLIFT_ALLOW_REBUILD in opts.allow" +
                    (op.loosens_only
                        ? " (or SQLIFT_ALLOW_LOOSEN -- this rebuild is pure loosening)"
                        : "") +
                    " to proceed.");
            }
        }
        if (op.data_dependent && !opts.allow_data_dependent) {
            throw BreakingChangeError(
                "Migration plan contains data-dependent change on '" +
                op.object_name + "': " + op.description +
                ". Set SQLIFT_ALLOW_DATA_DEPENDENT in opts.allow to proceed "
                "(success depends on existing data).");
        }
        // Indexes, views and triggers hold no rows; removing one entirely is
        // also permitted by the narrower allow_drop_derived.
        bool derived_drop = op.type == OpType::DropIndex ||
                            op.type == OpType::DropView ||
                            op.type == OpType::DropTrigger;
        if (op.destructive && !opts.allow_destructive &&
            !(derived_drop && opts.allow_drop_derived)) {
            throw DestructiveError(
                "Migration plan contains destructive operation on '" +
                op.object_name + "': " + op.description +
                ". Set SQLIFT_ALLOW_DESTRUCTIVE in opts.allow to proceed.");
        }
    }

    // Check for drift. A stored hash from an older schema model cannot be
    // compared; it is replaced below.
    Schema current = extract(db);
    std::string stored_hash = load_schema_hash(db);
    if (!stored_hash.empty() && is_current_hash(stored_hash)) {
        std::string actual_hash = current.hash();
        if (stored_hash != actual_hash) {
            throw DriftError(
                "Schema drift detected: the database schema has been modified "
                "outside of sqlift. Stored hash: " + stored_hash +
                ", actual hash: " + actual_hash);
        }
    }

    // The whole plan runs in one savepoint, so a failure leaves the schema
    // and the stored hash exactly as they were. PRAGMA foreign_keys is a
    // no-op inside a transaction, so enforcement is switched off before the
    // savepoint opens and restored after it closes; the per-rebuild pragmas
    // in the plan are skipped. When the caller already holds a transaction
    // the switch cannot take effect and rebuilds run under the caller's
    // setting.
    const char* kFkOff = "PRAGMA foreign_keys=OFF";
    const char* kFkOn = "PRAGMA foreign_keys=ON";
    bool fk_was_on = false;
    {
        Statement fk_query(db, "PRAGMA foreign_keys");
        fk_was_on = fk_query.step() && fk_query.column_int(0) != 0;
    }
    auto run = [&](const char* sql) { Statement st(db, sql); st.step(); };
    if (fk_was_on && plan.has_rebuild_operations()) run(kFkOff);
    auto restore_fk = [&] {
        try { run(fk_was_on ? kFkOn : kFkOff); } catch (...) {}
    };

    run("SAVEPOINT sqlift_apply");
    try {
        for (const auto& op : plan.operations()) {
            for (const auto& sql : op.sql) {
                if (sql == kFkOff || sql == kFkOn) continue;
                try {
                    // PRAGMA foreign_key_check returns rows if there are violations.
                    // The prefix match is safe because this SQL is generated by
                    // rebuild_table_sql() — plans from from_json() are trusted
                    // input (same as schema DDL).
                    if (sql.find("PRAGMA foreign_key_check") == 0) {
                        Statement stmt(db, sql);
                        if (stmt.step()) {
                            std::string table = stmt.column_text(0);
                            int64_t rowid = stmt.column_int(1);
                            std::string parent = stmt.column_text(2);
                            throw ApplyError(
                                "Foreign key violation in table '" + table +
                                "' (rowid " + std::to_string(rowid) +
                                "): references missing row in parent table '" +
                                parent + "'; during '" + op.object_name +
                                "' (" + op.description + "); SQL: " + sql);
                        }
                        continue;
                    }

                    Statement stmt(db, sql);
                    stmt.step();
                } catch (const ApplyError&) {
                    throw;
                } catch (const std::exception& e) {
                    throw ApplyError(
                        std::string("Failed applying '") + op.object_name +
                        "' (" + op.description + "): " + e.what() +
                        "; SQL: " + sql);
                }
            }
        }
        Schema after = extract(db);
        store_schema_hash(db, after.hash());
        run("RELEASE SAVEPOINT sqlift_apply");
    } catch (...) {
        try {
            run("ROLLBACK TO SAVEPOINT sqlift_apply");
            run("RELEASE SAVEPOINT sqlift_apply");
        } catch (...) {}
        restore_fk();
        throw;
    }
    restore_fk();
}

int64_t migration_version(sqlite3* db) {
    Statement check(db,
        "SELECT name FROM sqlite_master WHERE type='table' AND name='_sqlift_state'");
    if (!check.step()) return 0;

    Statement stmt(db,
        "SELECT value FROM _sqlift_state WHERE key='migration_version'");
    if (stmt.step()) {
        try {
            return std::stoll(stmt.column_text(0));
        } catch (...) {
            return 0;
        }
    }
    return 0;
}


// --- json.cpp ---




namespace {

struct OpTypeEntry {
    OpType type;
    const char* name;
};

constexpr OpTypeEntry op_type_names[] = {
    {OpType::CreateTable,        "CreateTable"},
    {OpType::DropTable,          "DropTable"},
    {OpType::RebuildTable,       "RebuildTable"},
    {OpType::AddColumn,          "AddColumn"},
    {OpType::CreateIndex,        "CreateIndex"},
    {OpType::DropIndex,          "DropIndex"},
    {OpType::CreateView,         "CreateView"},
    {OpType::DropView,           "DropView"},
    {OpType::CreateTrigger,      "CreateTrigger"},
    {OpType::DropTrigger,        "DropTrigger"},
    {OpType::CreateVirtualTable, "CreateVirtualTable"},
    {OpType::DropVirtualTable,   "DropVirtualTable"},
    {OpType::DropColumn,         "DropColumn"},
    {OpType::AlterColumnType,    "AlterColumnType"},
    {OpType::SetNotNull,         "SetNotNull"},
    {OpType::DropNotNull,        "DropNotNull"},
    {OpType::SetDefault,         "SetDefault"},
    {OpType::DropDefault,        "DropDefault"},
    {OpType::AddConstraint,      "AddConstraint"},
    {OpType::DropConstraint,     "DropConstraint"},
};

} // namespace

std::string to_string(OpType type) {
    for (const auto& entry : op_type_names) {
        if (entry.type == type) return entry.name;
    }
    throw JsonError("Unknown OpType value: " +
                    std::to_string(static_cast<int>(type)));
}

OpType op_type_from_string(const std::string& s) {
    for (const auto& entry : op_type_names) {
        if (s == entry.name) return entry.type;
    }
    throw JsonError("Unknown OpType string: " + s);
}

std::string to_json(const MigrationPlan& plan) {
    nlohmann::json j;
    j["version"] = 1;

    auto& ops = j["operations"];
    ops = nlohmann::json::array();

    for (const auto& op : plan.operations()) {
        nlohmann::json jop;
        jop["type"] = to_string(op.type);
        jop["object_name"] = op.object_name;
        jop["description"] = op.description;
        jop["sql"] = op.sql;
        jop["destructive"] = op.destructive;
        jop["requires_rebuild"] = op.requires_rebuild;
        jop["loosens_only"] = op.loosens_only;
        jop["data_dependent"] = op.data_dependent;
        ops.push_back(std::move(jop));
    }

    if (!plan.warnings().empty()) {
        auto& warns = j["warnings"];
        warns = nlohmann::json::array();
        for (const auto& w : plan.warnings()) {
            nlohmann::json jw;
            jw["type"] = "RedundantIndex";
            jw["message"] = w.message;
            jw["index_name"] = w.index_name;
            jw["covered_by"] = w.covered_by;
            jw["table_name"] = w.table_name;
            warns.push_back(std::move(jw));
        }
    }

    return j.dump(2);
}

MigrationPlan from_json(const std::string& json_str) {
    nlohmann::json j;
    try {
        j = nlohmann::json::parse(json_str);
    } catch (const nlohmann::json::parse_error& e) {
        throw JsonError(std::string("Invalid JSON: ") + e.what());
    }

    if (!j.is_object())
        throw JsonError("Expected top-level JSON object");

    if (!j.contains("version") || !j["version"].is_number_integer())
        throw JsonError("Missing or invalid 'version' field");
    int version = j["version"].get<int>();
    if (version != 1)
        throw JsonError("Unsupported version: " + std::to_string(version));

    if (!j.contains("operations") || !j["operations"].is_array())
        throw JsonError("Missing or invalid 'operations' array");

    MigrationPlan plan;
    for (const auto& jop : j["operations"]) {
        if (!jop.is_object())
            throw JsonError("Each operation must be a JSON object");

        Operation op;

        if (!jop.contains("type") || !jop["type"].is_string())
            throw JsonError("Operation missing 'type' string field");
        op.type = op_type_from_string(jop["type"].get<std::string>());

        if (!jop.contains("object_name") || !jop["object_name"].is_string())
            throw JsonError("Operation missing 'object_name' string field");
        op.object_name = jop["object_name"].get<std::string>();

        if (!jop.contains("description") || !jop["description"].is_string())
            throw JsonError("Operation missing 'description' string field");
        op.description = jop["description"].get<std::string>();

        if (!jop.contains("sql") || !jop["sql"].is_array())
            throw JsonError("Operation missing 'sql' array field");
        for (const auto& s : jop["sql"]) {
            if (!s.is_string())
                throw JsonError("'sql' array must contain only strings");
            op.sql.push_back(s.get<std::string>());
        }

        if (!jop.contains("destructive") || !jop["destructive"].is_boolean())
            throw JsonError("Operation missing 'destructive' boolean field");
        op.destructive = jop["destructive"].get<bool>();

        // requires_rebuild is optional for forward-compat with older plan JSON;
        // default to true for RebuildTable ops, false otherwise, when absent.
        if (jop.contains("requires_rebuild")) {
            if (!jop["requires_rebuild"].is_boolean())
                throw JsonError("Operation 'requires_rebuild' must be boolean");
            op.requires_rebuild = jop["requires_rebuild"].get<bool>();
        } else {
            op.requires_rebuild = (op.type == OpType::RebuildTable);
        }

        // loosens_only and data_dependent are optional for forward-compat
        // with older plan JSON; default to false (the conservative choice
        // -- callers will get a more restrictive gate on old plans, never
        // a more permissive one).
        if (jop.contains("loosens_only")) {
            if (!jop["loosens_only"].is_boolean())
                throw JsonError("Operation 'loosens_only' must be boolean");
            op.loosens_only = jop["loosens_only"].get<bool>();
        }
        if (jop.contains("data_dependent")) {
            if (!jop["data_dependent"].is_boolean())
                throw JsonError("Operation 'data_dependent' must be boolean");
            op.data_dependent = jop["data_dependent"].get<bool>();
        }

        // Validate SQL prefix matches OpType
        if (!op.sql.empty()) {
            const std::string& first_sql = op.sql[0];
            std::string expected_prefix;
            switch (op.type) {
                case OpType::CreateTable:   expected_prefix = "CREATE TABLE"; break;
                case OpType::DropTable:     expected_prefix = "DROP TABLE"; break;
                case OpType::RebuildTable:  expected_prefix = "PRAGMA foreign_keys"; break;
                case OpType::AddColumn:     expected_prefix = "ALTER TABLE"; break;
                case OpType::CreateIndex:   expected_prefix = "CREATE"; break;
                case OpType::DropIndex:     expected_prefix = "DROP INDEX"; break;
                case OpType::CreateView:    expected_prefix = "CREATE VIEW"; break;
                case OpType::DropView:      expected_prefix = "DROP VIEW"; break;
                case OpType::CreateTrigger: expected_prefix = "CREATE TRIGGER"; break;
                case OpType::DropTrigger:   expected_prefix = "DROP TRIGGER"; break;
                case OpType::CreateVirtualTable: expected_prefix = "CREATE VIRTUAL TABLE"; break;
                case OpType::DropVirtualTable:   expected_prefix = "DROP TABLE"; break;
                case OpType::DropColumn:
                case OpType::AlterColumnType:
                case OpType::SetNotNull:
                case OpType::DropNotNull:
                case OpType::SetDefault:
                case OpType::DropDefault:
                case OpType::AddConstraint:
                case OpType::DropConstraint:
                    expected_prefix = "ALTER TABLE"; break;
            }
            if (!starts_with(first_sql, expected_prefix)) {
                throw JsonError(
                    "Operation '" + to_string(op.type) + "' on '" +
                    op.object_name + "': first SQL statement does not start with '" +
                    expected_prefix + "'");
            }
        }

        plan.ops_.push_back(std::move(op));
    }

    // Warnings are optional (backward-compatible with older JSON).
    if (j.contains("warnings") && j["warnings"].is_array()) {
        for (const auto& jw : j["warnings"]) {
            if (!jw.is_object()) continue;
            Warning w;
            w.type = WarningType::RedundantIndex;
            w.message = jw.value("message", "");
            w.index_name = jw.value("index_name", "");
            w.covered_by = jw.value("covered_by", "");
            w.table_name = jw.value("table_name", "");
            plan.warnings_.push_back(std::move(w));
        }
    }

    return plan;
}


// --- schema_json.cpp ---




std::string schema_to_json(const Schema& schema) {
    nlohmann::json j;
    if (schema.dialect != "sqlite")
        j["dialect"] = schema.dialect;
    if (!schema.schema_name.empty())
        j["schema"] = schema.schema_name;

    // Tables
    auto& jt = j["tables"];
    jt = nlohmann::json::object();
    for (const auto& [name, table] : schema.tables) {
        nlohmann::json jtbl;
        jtbl["name"] = table.name;

        auto& jcols = jtbl["columns"];
        jcols = nlohmann::json::array();
        for (const auto& col : table.columns) {
            nlohmann::json jcol;
            jcol["name"] = col.name;
            jcol["type"] = col.type;
            jcol["notnull"] = col.notnull;
            jcol["default_value"] = col.default_value;
            jcol["pk"] = col.pk;
            jcol["collation"] = col.collation;
            jcol["generated"] = static_cast<int>(col.generated);
            jcol["generated_expr"] = col.generated_expr;
            jcols.push_back(std::move(jcol));
        }

        auto& jfks = jtbl["foreign_keys"];
        jfks = nlohmann::json::array();
        for (const auto& fk : table.foreign_keys) {
            nlohmann::json jfk;
            jfk["constraint_name"] = fk.constraint_name;
            jfk["from_columns"] = fk.from_columns;
            jfk["to_table"] = fk.to_table;
            jfk["to_columns"] = fk.to_columns;
            jfk["on_update"] = fk.on_update;
            jfk["on_delete"] = fk.on_delete;
            jfks.push_back(std::move(jfk));
        }

        auto& jchks = jtbl["check_constraints"];
        jchks = nlohmann::json::array();
        for (const auto& chk : table.check_constraints) {
            nlohmann::json jchk;
            jchk["name"] = chk.name;
            jchk["expression"] = chk.expression;
            if (!chk.column.empty()) jchk["column"] = chk.column;
            jchks.push_back(std::move(jchk));
        }
        if (!table.unique_constraints.empty())
            jtbl["unique_constraints"] = table.unique_constraints;

        jtbl["pk_constraint_name"] = table.pk_constraint_name;
        jtbl["without_rowid"] = table.without_rowid;
        jtbl["strict"] = table.strict;
        jtbl["raw_sql"] = table.raw_sql;

        jt[name] = std::move(jtbl);
    }

    // Indexes
    auto& ji = j["indexes"];
    ji = nlohmann::json::object();
    for (const auto& [name, idx] : schema.indexes) {
        nlohmann::json jidx;
        jidx["name"] = idx.name;
        jidx["table_name"] = idx.table_name;
        jidx["columns"] = idx.columns;
        jidx["unique"] = idx.unique;
        jidx["where_clause"] = idx.where_clause;
        if (!idx.definition.empty()) jidx["definition"] = idx.definition;
        jidx["raw_sql"] = idx.raw_sql;
        ji[name] = std::move(jidx);
    }

    // Views
    auto& jv = j["views"];
    jv = nlohmann::json::object();
    for (const auto& [name, view] : schema.views) {
        nlohmann::json jview;
        jview["name"] = view.name;
        jview["sql"] = view.sql;
        jv[name] = std::move(jview);
    }

    // Triggers
    auto& jtr = j["triggers"];
    jtr = nlohmann::json::object();
    for (const auto& [name, trig] : schema.triggers) {
        nlohmann::json jtrig;
        jtrig["name"] = trig.name;
        jtrig["table_name"] = trig.table_name;
        jtrig["sql"] = trig.sql;
        jtr[name] = std::move(jtrig);
    }

    // Virtual tables. Emit only when non-empty so JSON for schemas without
    // virtual tables stays byte-identical to the pre-feature output.
    if (!schema.virtual_tables.empty()) {
        auto& jvt = j["virtual_tables"];
        jvt = nlohmann::json::object();
        for (const auto& [name, vt] : schema.virtual_tables) {
            nlohmann::json jvtbl;
            jvtbl["name"] = vt.name;
            jvtbl["module"] = vt.module;
            jvtbl["args"] = vt.args;
            jvtbl["raw_sql"] = vt.raw_sql;
            jvt[name] = std::move(jvtbl);
        }
    }

    return j.dump(2);
}

Schema schema_from_json(const std::string& json_str) {
    nlohmann::json j;
    try {
        j = nlohmann::json::parse(json_str);
    } catch (const nlohmann::json::parse_error& e) {
        throw JsonError(std::string("Invalid JSON: ") + e.what());
    }

    if (!j.is_object())
        throw JsonError("Expected top-level JSON object");

    Schema schema;
    schema.dialect = j.value("dialect", "sqlite");
    schema.schema_name = j.value("schema", "");

    // Tables
    if (j.contains("tables") && j["tables"].is_object()) {
        for (const auto& [name, jtbl] : j["tables"].items()) {
            Table table;
            table.name = jtbl.value("name", "");

            if (jtbl.contains("columns") && jtbl["columns"].is_array()) {
                for (const auto& jcol : jtbl["columns"]) {
                    Column col;
                    col.name = jcol.value("name", "");
                    col.type = jcol.value("type", "");
                    col.notnull = jcol.value("notnull", false);
                    col.default_value = jcol.value("default_value", "");
                    col.pk = jcol.value("pk", 0);
                    col.collation = jcol.value("collation", "");
                    col.generated = static_cast<GeneratedType>(jcol.value("generated", 0));
                    col.generated_expr = jcol.value("generated_expr", "");
                    table.columns.push_back(std::move(col));
                }
            }

            if (jtbl.contains("foreign_keys") && jtbl["foreign_keys"].is_array()) {
                for (const auto& jfk : jtbl["foreign_keys"]) {
                    ForeignKey fk;
                    fk.constraint_name = jfk.value("constraint_name", "");
                    fk.from_columns = jfk.value("from_columns", std::vector<std::string>{});
                    fk.to_table = jfk.value("to_table", "");
                    fk.to_columns = jfk.value("to_columns", std::vector<std::string>{});
                    fk.on_update = jfk.value("on_update", "NO ACTION");
                    fk.on_delete = jfk.value("on_delete", "NO ACTION");
                    table.foreign_keys.push_back(std::move(fk));
                }
            }

            if (jtbl.contains("check_constraints") && jtbl["check_constraints"].is_array()) {
                for (const auto& jchk : jtbl["check_constraints"]) {
                    CheckConstraint chk;
                    chk.name = jchk.value("name", "");
                    chk.expression = jchk.value("expression", "");
                    chk.column = jchk.value("column", "");
                    table.check_constraints.push_back(std::move(chk));
                }
            }
            table.unique_constraints = jtbl.value(
                "unique_constraints", std::vector<std::vector<std::string>>{});

            table.pk_constraint_name = jtbl.value("pk_constraint_name", "");
            table.without_rowid = jtbl.value("without_rowid", false);
            table.strict = jtbl.value("strict", false);
            table.raw_sql = jtbl.value("raw_sql", "");

            schema.tables[name] = std::move(table);
        }
    }

    // Indexes
    if (j.contains("indexes") && j["indexes"].is_object()) {
        for (const auto& [name, jidx] : j["indexes"].items()) {
            Index idx;
            idx.name = jidx.value("name", "");
            idx.table_name = jidx.value("table_name", "");
            idx.columns = jidx.value("columns", std::vector<std::string>{});
            idx.unique = jidx.value("unique", false);
            idx.where_clause = jidx.value("where_clause", "");
            idx.definition = jidx.value("definition", "");
            idx.raw_sql = jidx.value("raw_sql", "");
            schema.indexes[name] = std::move(idx);
        }
    }

    // Views
    if (j.contains("views") && j["views"].is_object()) {
        for (const auto& [name, jview] : j["views"].items()) {
            View view;
            view.name = jview.value("name", "");
            view.sql = jview.value("sql", "");
            schema.views[name] = std::move(view);
        }
    }

    // Triggers
    if (j.contains("triggers") && j["triggers"].is_object()) {
        for (const auto& [name, jtrig] : j["triggers"].items()) {
            Trigger trig;
            trig.name = jtrig.value("name", "");
            trig.table_name = jtrig.value("table_name", "");
            trig.sql = jtrig.value("sql", "");
            schema.triggers[name] = std::move(trig);
        }
    }

    // Virtual tables (optional for forward-compat with older JSON).
    if (j.contains("virtual_tables") && j["virtual_tables"].is_object()) {
        for (const auto& [name, jvt] : j["virtual_tables"].items()) {
            VirtualTable vt;
            vt.name = jvt.value("name", "");
            vt.module = jvt.value("module", "");
            vt.args = jvt.value("args", "");
            vt.raw_sql = jvt.value("raw_sql", "");
            schema.virtual_tables[name] = std::move(vt);
        }
    }

    return schema;
}


// --- postgres extract / apply / parse_on ---

namespace {

struct RowSink {
    std::vector<std::vector<std::string>> rows;
};

void row_cb(void* ctx, int ncols, const char* const* cols) {
    auto* sink = static_cast<RowSink*>(ctx);
    std::vector<std::string> row;
    row.reserve(static_cast<size_t>(ncols));
    for (int i = 0; i < ncols; ++i)
        row.emplace_back(cols[i] ? cols[i] : "");
    sink->rows.push_back(std::move(row));
}

void exec_via(const sqlift_exec& ex, const std::string& sql) {
    if (!ex.exec) throw Error("sqlift_exec.exec is null");
    char* err = nullptr;
    int rc = ex.exec(ex.ctx, sql.c_str(), &err);
    if (rc != 0) {
        std::string msg = err ? err : "exec failed";
        std::free(err);
        throw Error(msg + "; SQL: " + sql);
    }
}

std::vector<std::vector<std::string>>
query_via(const sqlift_exec& ex, const std::string& sql) {
    if (!ex.query) throw Error("sqlift_exec.query is null");
    RowSink sink;
    char* err = nullptr;
    int rc = ex.query(ex.ctx, sql.c_str(), row_cb, &sink, &err);
    if (rc != 0) {
        std::string msg = err ? err : "query failed";
        std::free(err);
        throw Error(msg + "; SQL: " + sql);
    }
    return sink.rows;
}

std::string normalize_pg_type(std::string t) {
    t = trim(t);
    std::string lower;
    lower.reserve(t.size());
    for (char c : t) lower.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    if (lower == "int8") return "bigint";
    if (lower == "int4" || lower == "int") return "integer";
    if (lower == "int2") return "smallint";
    if (lower == "float8") return "double precision";
    if (lower == "float4") return "real";
    if (lower == "bool") return "boolean";
    if (lower == "timestamptz") return "timestamp with time zone";
    if (lower == "timestamp") return "timestamp without time zone";
    if (lower.rfind("character varying", 0) == 0) {
        if (lower.size() == 17) return "varchar";
        return "varchar" + t.substr(17);
    }
    if (lower.rfind("character(", 0) == 0 || lower.rfind("character (", 0) == 0)
        return t;
    return lower;
}

std::string strip_check_def(const std::string& def) {
    // "CHECK (expr)" or "CONSTRAINT name CHECK (expr)"
    auto pos = to_upper(def).find("CHECK");
    if (pos == std::string::npos) return def;
    auto open = def.find('(', pos);
    if (open == std::string::npos) return def;
    int depth = 0;
    for (size_t i = open; i < def.size(); ++i) {
        if (def[i] == '(') ++depth;
        else if (def[i] == ')') {
            --depth;
            if (depth == 0)
                return trim(def.substr(open + 1, i - open - 1));
        }
    }
    return def;
}

} // namespace

Schema extract_exec(const sqlift_exec& ex, const std::string& schema_name) {
    Schema schema;
    schema.dialect = "postgres";
    schema.schema_name = schema_name.empty() ? "public" : schema_name;
    const std::string nsp = quote_lit(schema.schema_name);

    auto tables = query_via(ex,
        "SELECT c.relname FROM pg_class c "
        "JOIN pg_namespace n ON n.oid = c.relnamespace "
        "WHERE n.nspname = " + nsp + " AND c.relkind = 'r' "
        "AND c.relname <> '_sqlift_state' "
        "ORDER BY c.relname");

    for (const auto& tr : tables) {
        if (tr.empty() || tr[0].empty()) continue;
        Table table;
        table.name = tr[0];
        const std::string tlit = quote_lit(table.name);

        auto cols = query_via(ex,
            "SELECT a.attname, format_type(a.atttypid, a.atttypmod), "
            "a.attnotnull, "
            "pg_get_expr(ad.adbin, ad.adrelid), "
            "COALESCE((SELECT a2.attnum FROM pg_index i "
            " JOIN pg_attribute a2 ON a2.attrelid = i.indrelid "
            "  AND a2.attnum = ANY (i.indkey) "
            " WHERE i.indrelid = c.oid AND i.indisprimary "
            "  AND a2.attnum = a.attnum), 0) "
            "FROM pg_class c "
            "JOIN pg_namespace n ON n.oid = c.relnamespace "
            "JOIN pg_attribute a ON a.attrelid = c.oid "
            "LEFT JOIN pg_attrdef ad ON ad.adrelid = c.oid AND ad.adnum = a.attnum "
            "WHERE n.nspname = " + nsp + " AND c.relname = " + tlit + " "
            "AND a.attnum > 0 AND NOT a.attisdropped "
            "ORDER BY a.attnum");
        int pk_ord = 0;
        for (const auto& row : cols) {
            Column col;
            col.name = row[0];
            col.type = normalize_pg_type(row[1]);
            col.notnull = (row[2] == "t" || row[2] == "true" || row[2] == "1");
            col.default_value = row.size() > 3 ? row[3] : "";
            bool is_pk = row.size() > 4 && row[4] != "0" && !row[4].empty();
            if (is_pk) col.pk = ++pk_ord;
            table.columns.push_back(std::move(col));
        }

        auto fks = query_via(ex,
            "SELECT con.conname, "
            "pg_get_constraintdef(con.oid, true) "
            "FROM pg_constraint con "
            "JOIN pg_class c ON c.oid = con.conrelid "
            "JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE n.nspname = " + nsp + " AND c.relname = " + tlit + " "
            "AND con.contype = 'f' ORDER BY con.conname");
        for (const auto& row : fks) {
            ForeignKey fk;
            fk.constraint_name = row[0];
            // FOREIGN KEY (a, b) REFERENCES tbl(c, d) [ON DELETE ...] [ON UPDATE ...]
            const std::string& def = row[1];
            auto fk_pos = to_upper(def).find("FOREIGN KEY");
            auto ref_pos = to_upper(def).find("REFERENCES");
            if (fk_pos == std::string::npos || ref_pos == std::string::npos)
                continue;
            auto from_open = def.find('(', fk_pos);
            auto from_close = def.find(')', from_open);
            auto to_name_start = ref_pos + 10;
            while (to_name_start < def.size() &&
                   std::isspace(static_cast<unsigned char>(def[to_name_start])))
                ++to_name_start;
            auto to_open = def.find('(', to_name_start);
            std::string to_table = trim(def.substr(to_name_start,
                                                   to_open - to_name_start));
            to_table = strip_quotes(to_table);
            auto to_close = def.find(')', to_open);
            auto split_cols = [](const std::string& inner) {
                std::vector<std::string> out;
                std::string cur;
                for (char ch : inner) {
                    if (ch == ',') {
                        out.push_back(strip_quotes(trim(cur)));
                        cur.clear();
                    } else cur += ch;
                }
                if (!trim(cur).empty())
                    out.push_back(strip_quotes(trim(cur)));
                return out;
            };
            fk.from_columns = split_cols(def.substr(from_open + 1,
                                                    from_close - from_open - 1));
            fk.to_table = to_table;
            fk.to_columns = split_cols(def.substr(to_open + 1,
                                                  to_close - to_open - 1));
            auto upd = to_upper(def).rfind("ON UPDATE ");
            auto del = to_upper(def).rfind("ON DELETE ");
            auto action = [&](size_t pos) {
                if (pos == std::string::npos) return std::string("NO ACTION");
                std::string rest = trim(def.substr(pos + 10));
                if (to_upper(rest).rfind("CASCADE", 0) == 0) return std::string("CASCADE");
                if (to_upper(rest).rfind("SET NULL", 0) == 0) return std::string("SET NULL");
                if (to_upper(rest).rfind("SET DEFAULT", 0) == 0) return std::string("SET DEFAULT");
                if (to_upper(rest).rfind("RESTRICT", 0) == 0) return std::string("RESTRICT");
                return std::string("NO ACTION");
            };
            fk.on_update = action(upd);
            fk.on_delete = action(del);
            table.foreign_keys.push_back(std::move(fk));
        }

        auto checks = query_via(ex,
            "SELECT con.conname, pg_get_constraintdef(con.oid, true) "
            "FROM pg_constraint con "
            "JOIN pg_class c ON c.oid = con.conrelid "
            "JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE n.nspname = " + nsp + " AND c.relname = " + tlit + " "
            "AND con.contype = 'c' ORDER BY con.conname");
        for (const auto& row : checks) {
            CheckConstraint chk;
            chk.name = row[0];
            chk.expression = strip_check_def(row[1]);
            table.check_constraints.push_back(std::move(chk));
        }

        auto pkn = query_via(ex,
            "SELECT con.conname FROM pg_constraint con "
            "JOIN pg_class c ON c.oid = con.conrelid "
            "JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE n.nspname = " + nsp + " AND c.relname = " + tlit + " "
            "AND con.contype = 'p'");
        if (!pkn.empty() && !pkn[0].empty())
            table.pk_constraint_name = pkn[0][0];

        table.raw_sql = create_table_sql_from_ir(table);
        schema.tables[table.name] = std::move(table);
    }

    auto indexes = query_via(ex,
        "SELECT i.relname, t.relname, ix.indisunique, "
        "pg_get_indexdef(ix.indexrelid) "
        "FROM pg_index ix "
        "JOIN pg_class i ON i.oid = ix.indexrelid "
        "JOIN pg_class t ON t.oid = ix.indrelid "
        "JOIN pg_namespace n ON n.oid = t.relnamespace "
        "WHERE n.nspname = " + nsp + " "
        "AND NOT ix.indisprimary "
        "AND NOT EXISTS (SELECT 1 FROM pg_constraint co "
        " WHERE co.conindid = ix.indexrelid) "
        "ORDER BY i.relname");
    for (const auto& row : indexes) {
        Index idx;
        idx.name = row[0];
        idx.table_name = row[1];
        idx.unique = (row[2] == "t" || row[2] == "true" || row[2] == "1");
        idx.raw_sql = row[3];
        auto cols = query_via(ex,
            "SELECT a.attname FROM pg_index ix "
            "JOIN pg_class i ON i.oid = ix.indexrelid "
            "JOIN pg_attribute a ON a.attrelid = ix.indrelid "
            " AND a.attnum = ANY (ix.indkey) "
            "WHERE i.relname = " + quote_lit(idx.name) + " "
            "ORDER BY array_position(ix.indkey, a.attnum)");
        for (const auto& c : cols)
            if (!c.empty()) idx.columns.push_back(c[0]);
        auto upper = to_upper(idx.raw_sql);
        auto w = upper.rfind(" WHERE ");
        if (w != std::string::npos)
            idx.where_clause = trim(idx.raw_sql.substr(w + 7));
        schema.indexes[idx.name] = std::move(idx);
    }

    auto views = query_via(ex,
        "SELECT c.relname, pg_get_viewdef(c.oid, true) "
        "FROM pg_class c "
        "JOIN pg_namespace n ON n.oid = c.relnamespace "
        "WHERE n.nspname = " + nsp + " AND c.relkind = 'v' "
        "ORDER BY c.relname");
    for (const auto& row : views) {
        View view;
        view.name = row[0];
        std::string def = trim(row[1]);
        if (!def.empty() && def.back() == ';') def.pop_back();
        view.sql = "CREATE VIEW " + quote_id(view.name) + " AS " + def;
        schema.views[view.name] = std::move(view);
    }

    auto trigs = query_via(ex,
        "SELECT t.tgname, c.relname, pg_get_triggerdef(t.oid, true) "
        "FROM pg_trigger t "
        "JOIN pg_class c ON c.oid = t.tgrelid "
        "JOIN pg_namespace n ON n.oid = c.relnamespace "
        "WHERE n.nspname = " + nsp + " AND NOT t.tgisinternal "
        "ORDER BY t.tgname");
    for (const auto& row : trigs) {
        Trigger trig;
        trig.name = row[0];
        trig.table_name = row[1];
        trig.sql = row[2];
        schema.triggers[trig.name] = std::move(trig);
    }

    return schema;
}

void apply_exec(const sqlift_exec& ex, const MigrationPlan& plan,
                const ApplyOptions& opts) {
    if (plan.empty()) return;

    for (const auto& op : plan.operations()) {
        if (op.requires_rebuild) {
            bool rebuild_ok = opts.allow_rebuild ||
                              (opts.allow_loosen && op.loosens_only);
            if (!rebuild_ok) {
                throw RebuildError(
                    "Migration plan requires ALTER TYPE / rebuild for '" +
                    op.object_name + "': " + op.description +
                    ". Set SQLIFT_ALLOW_REBUILD in opts.allow to proceed.");
            }
        }
        if (op.data_dependent && !opts.allow_data_dependent) {
            throw BreakingChangeError(
                "Migration plan contains data-dependent change on '" +
                op.object_name + "': " + op.description +
                ". Set SQLIFT_ALLOW_DATA_DEPENDENT in opts.allow to proceed "
                "(success depends on existing data).");
        }
        bool derived_drop = op.type == OpType::DropIndex ||
                            op.type == OpType::DropView ||
                            op.type == OpType::DropTrigger;
        if (op.destructive && !opts.allow_destructive &&
            !(derived_drop && opts.allow_drop_derived)) {
            throw DestructiveError(
                "Migration plan contains destructive operation on '" +
                op.object_name + "': " + op.description +
                ". Set SQLIFT_ALLOW_DESTRUCTIVE in opts.allow to proceed.");
        }
    }

    Schema current = extract_exec(ex, "public");
    std::string stored_hash;
    try {
        auto rows = query_via(ex,
            "SELECT 1 FROM information_schema.tables "
            "WHERE table_schema = 'sqlpipe' AND table_name = '_sqlift_state'");
        if (!rows.empty()) {
            auto hv = query_via(ex,
                "SELECT value FROM sqlpipe._sqlift_state WHERE key = 'schema_hash'");
            if (!hv.empty() && !hv[0].empty())
                stored_hash = hv[0][0];
        }
    } catch (...) {
        stored_hash.clear();
    }
    if (!stored_hash.empty() && is_current_hash(stored_hash)) {
        std::string actual = current.hash();
        if (stored_hash != actual) {
            throw DriftError(
                "Schema drift detected: the database schema has been modified "
                "outside of sqlift. Stored hash: " + stored_hash +
                ", actual hash: " + actual);
        }
    }

    try {
        exec_via(ex, "BEGIN");
        for (const auto& op : plan.operations()) {
            for (const auto& sql : op.sql) {
                try {
                    exec_via(ex, sql);
                } catch (const std::exception& e) {
                    throw ApplyError(
                        std::string("Failed applying '") + op.object_name +
                        "' (" + op.description + "): " + e.what() +
                        "; SQL: " + sql);
                }
            }
        }
        exec_via(ex, "COMMIT");
    } catch (...) {
        try { exec_via(ex, "ROLLBACK"); } catch (...) {}
        throw;
    }

    Schema after = extract_exec(ex, "public");
    exec_via(ex, "CREATE SCHEMA IF NOT EXISTS sqlpipe");
    exec_via(ex,
        "CREATE TABLE IF NOT EXISTS sqlpipe._sqlift_state ("
        "key TEXT PRIMARY KEY, value TEXT NOT NULL)");
    exec_via(ex,
        "INSERT INTO sqlpipe._sqlift_state (key, value) VALUES "
        "('schema_hash', " + quote_lit(after.hash()) + ") "
        "ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value");
    exec_via(ex,
        "INSERT INTO sqlpipe._sqlift_state (key, value) "
        "VALUES ('migration_version', '1') "
        "ON CONFLICT (key) DO UPDATE SET "
        "value = (EXCLUDED.value::integer + "
        "sqlpipe._sqlift_state.value::integer)::text");
}

Schema parse_on_exec(const sqlift_exec& ex, const std::string& ddl) {
    try {
        exec_via(ex, "BEGIN");
        exec_via(ex, "DROP SCHEMA IF EXISTS sqlift_parse_tmp CASCADE");
        exec_via(ex, "CREATE SCHEMA sqlift_parse_tmp");
        exec_via(ex, "SET LOCAL search_path TO sqlift_parse_tmp");
        exec_via(ex, ddl);
        Schema schema = extract_exec(ex, "sqlift_parse_tmp");
        exec_via(ex, "DROP SCHEMA sqlift_parse_tmp CASCADE");
        exec_via(ex, "COMMIT");
        schema.schema_name = "public";
        return schema;
    } catch (...) {
        try { exec_via(ex, "ROLLBACK"); } catch (...) {}
        throw;
    }
}

int64_t migration_version_exec(const sqlift_exec& ex) {
    try {
        auto rows = query_via(ex,
            "SELECT value FROM sqlpipe._sqlift_state WHERE key = 'migration_version'");
        if (rows.empty() || rows[0].empty()) return 0;
        return std::stoll(rows[0][0]);
    } catch (...) {
        return 0;
    }
}

} // namespace sqlift


// --- C wrapper ---------------------------------------------------------------


namespace {

// Duplicate a string to a malloc'd C string (caller frees with sqlift_free).
// Nothing here allocates through C++, so it is safe in a handler for
// std::bad_alloc: a failed malloc gives a null message, never a throw.
char* sqlift_dup_str(const char* s) noexcept {
    if (!s) s = "";
    const size_t n = std::strlen(s);
    char* p = static_cast<char*>(std::malloc(n + 1));
    if (p) std::memcpy(p, s, n + 1);
    return p;
}

char* sqlift_dup_str(const std::string& s) noexcept {
    return sqlift_dup_str(s.c_str());
}

// Set error output pointers. msg is malloc'd; caller frees with sqlift_free.
void sqlift_set_error(int* err_type, char** err_msg, int type, const char* msg) noexcept {
    if (err_type) *err_type = type;
    if (err_msg)  *err_msg = sqlift_dup_str(msg);
}

void sqlift_clear_error(int* err_type, char** err_msg) noexcept {
    if (err_type) *err_type = SQLIFT_OK;
    if (err_msg)  *err_msg = nullptr;
}

// What a C caller is told of a throw that is not a std::exception.
const char* const kUnknownException = "sqlift: unknown exception";

// Map a C++ exception to the error type enum.
int classify_exception(const std::exception& e) noexcept {
    if (dynamic_cast<const sqlift::ParseError*>(&e))          return SQLIFT_PARSE_ERROR;
    if (dynamic_cast<const sqlift::ExtractError*>(&e))        return SQLIFT_EXTRACT_ERROR;
    if (dynamic_cast<const sqlift::DiffError*>(&e))           return SQLIFT_DIFF_ERROR;
    if (dynamic_cast<const sqlift::DriftError*>(&e))          return SQLIFT_DRIFT_ERROR;
    if (dynamic_cast<const sqlift::DestructiveError*>(&e))    return SQLIFT_DESTRUCTIVE_ERROR;
    if (dynamic_cast<const sqlift::BreakingChangeError*>(&e)) return SQLIFT_BREAKING_CHANGE_ERROR;
    if (dynamic_cast<const sqlift::RebuildError*>(&e))        return SQLIFT_REBUILD_ERROR;
    if (dynamic_cast<const sqlift::JsonError*>(&e))           return SQLIFT_JSON_ERROR;
    if (dynamic_cast<const sqlift::ApplyError*>(&e))          return SQLIFT_APPLY_ERROR;
    if (dynamic_cast<const sqlift::Error*>(&e))               return SQLIFT_ERROR;
    return SQLIFT_ERROR;
}

// Warning JSON serialization (reused by sqlift_diff and sqlift_detect_redundant_indexes).
std::string warnings_to_json(const std::vector<sqlift::Warning>& warnings) {
    std::string s = "[";
    for (size_t i = 0; i < warnings.size(); ++i) {
        if (i > 0) s += ',';
        const auto& w = warnings[i];
        // Manual JSON to avoid pulling nlohmann into this TU via includes.
        // The values are simple strings, no escaping issues in practice.
        s += "{\"type\":\"RedundantIndex\"";
        s += ",\"message\":\"" + w.message + "\"";
        s += ",\"index_name\":\"" + w.index_name + "\"";
        s += ",\"covered_by\":\"" + w.covered_by + "\"";
        s += ",\"table_name\":\"" + w.table_name + "\"}";
    }
    s += "]";
    return s;
}

} // namespace

// --- opaque handle -----------------------------------------------------------

struct sqlift_db {
    int engine = SQLIFT_ENGINE_SQLITE;
    std::unique_ptr<sqlift::Database> sqlite;
    sqlift_exec exec{};

    sqlite3* sqlite_handle() const {
        return sqlite ? sqlite->get() : nullptr;
    }
};

// --- C API -------------------------------------------------------------------

extern "C" {

sqlift_db* sqlift_db_open(const char* path, int flags,
                          int* err_type, char** err_msg) {
    sqlift_clear_error(err_type, err_msg);
    try {
        auto* h = new sqlift_db;
        h->engine = SQLIFT_ENGINE_SQLITE;
        h->sqlite = std::make_unique<sqlift::Database>(
            path, flags ? flags : (SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE));
        return h;
    } catch (const std::exception& e) {
        sqlift_set_error(err_type, err_msg, classify_exception(e), e.what());
        return nullptr;
    } catch (...) {
        sqlift_set_error(err_type, err_msg, SQLIFT_ERROR, kUnknownException);
        return nullptr;
    }
}

sqlift_db* sqlift_db_wrap_sqlite(sqlite3* handle,
                                 int* err_type, char** err_msg) {
    sqlift_clear_error(err_type, err_msg);
    try {
        auto* h = new sqlift_db;
        h->engine = SQLIFT_ENGINE_SQLITE;
        h->sqlite = std::make_unique<sqlift::Database>(handle);
        return h;
    } catch (const std::exception& e) {
        sqlift_set_error(err_type, err_msg, classify_exception(e), e.what());
        return nullptr;
    } catch (...) {
        sqlift_set_error(err_type, err_msg, SQLIFT_ERROR, kUnknownException);
        return nullptr;
    }
}

sqlift_db* sqlift_db_wrap_exec(int engine, sqlift_exec exec,
                               int* err_type, char** err_msg) {
    sqlift_clear_error(err_type, err_msg);
    if (engine != SQLIFT_ENGINE_SQLITE && engine != SQLIFT_ENGINE_POSTGRES) {
        sqlift_set_error(err_type, err_msg, SQLIFT_ERROR, "unknown sqlift_engine");
        return nullptr;
    }
    if (!exec.exec || !exec.query) {
        sqlift_set_error(err_type, err_msg, SQLIFT_ERROR,
                  "sqlift_exec requires exec and query");
        return nullptr;
    }
    auto* h = new (std::nothrow) sqlift_db;
    if (!h) {
        sqlift_set_error(err_type, err_msg, SQLIFT_ERROR, "sqlift: out of memory");
        return nullptr;
    }
    h->engine = engine;
    h->exec = exec;
    return h;
}

void sqlift_db_close(sqlift_db* db) {
    delete db;
}

int sqlift_db_exec(sqlift_db* db, const char* sql, char** err_msg) {
    if (err_msg) *err_msg = nullptr;
    try {
        if (db->engine == SQLIFT_ENGINE_SQLITE) {
            db->sqlite->exec(sql);
        } else {
            char* e = nullptr;
            if (db->exec.exec(db->exec.ctx, sql, &e) != 0) {
                if (err_msg) *err_msg = e;
                else std::free(e);
                return 1;
            }
        }
        return 0;
    } catch (const std::exception& e) {
        if (err_msg) *err_msg = sqlift_dup_str(e.what());
        return 1;
    } catch (...) {
        if (err_msg) *err_msg = sqlift_dup_str(kUnknownException);
        return 1;
    }
}

char* sqlift_parse(const char* ddl, int* err_type, char** err_msg) {
    sqlift_clear_error(err_type, err_msg);
    try {
        auto schema = sqlift::parse(ddl);
        return sqlift_dup_str(sqlift::schema_to_json(schema));
    } catch (const std::exception& e) {
        sqlift_set_error(err_type, err_msg, classify_exception(e), e.what());
        return nullptr;
    } catch (...) {
        sqlift_set_error(err_type, err_msg, SQLIFT_ERROR, kUnknownException);
        return nullptr;
    }
}

char* sqlift_extract(sqlift_db* db, int* err_type, char** err_msg) {
    sqlift_clear_error(err_type, err_msg);
    try {
        sqlift::Schema schema = (db->engine == SQLIFT_ENGINE_SQLITE)
            ? sqlift::extract(db->sqlite_handle())
            : sqlift::extract_exec(db->exec, "public");
        return sqlift_dup_str(sqlift::schema_to_json(schema));
    } catch (const std::exception& e) {
        sqlift_set_error(err_type, err_msg, classify_exception(e), e.what());
        return nullptr;
    } catch (...) {
        sqlift_set_error(err_type, err_msg, SQLIFT_ERROR, kUnknownException);
        return nullptr;
    }
}

char* sqlift_parse_on(sqlift_db* db, const char* ddl,
                      int* err_type, char** err_msg) {
    sqlift_clear_error(err_type, err_msg);
    try {
        if (db->engine == SQLIFT_ENGINE_SQLITE) {
            db->sqlite->exec(ddl);
            auto schema = sqlift::extract(db->sqlite_handle());
            return sqlift_dup_str(sqlift::schema_to_json(schema));
        }
        auto schema = sqlift::parse_on_exec(db->exec, ddl);
        return sqlift_dup_str(sqlift::schema_to_json(schema));
    } catch (const std::exception& e) {
        sqlift_set_error(err_type, err_msg, classify_exception(e), e.what());
        return nullptr;
    } catch (...) {
        sqlift_set_error(err_type, err_msg, SQLIFT_ERROR, kUnknownException);
        return nullptr;
    }
}

char* sqlift_diff(const char* current_json, const char* desired_json,
                  int* err_type, char** err_msg) {
    sqlift_clear_error(err_type, err_msg);
    try {
        auto current = sqlift::schema_from_json(current_json);
        auto desired = sqlift::schema_from_json(desired_json);
        auto plan = sqlift::diff(current, desired);
        // Include warnings in the plan JSON (they're part of to_json output).
        return sqlift_dup_str(sqlift::to_json(plan));
    } catch (const std::exception& e) {
        sqlift_set_error(err_type, err_msg, classify_exception(e), e.what());
        return nullptr;
    } catch (...) {
        sqlift_set_error(err_type, err_msg, SQLIFT_ERROR, kUnknownException);
        return nullptr;
    }
}

int sqlift_apply(sqlift_db* db, const char* plan_json,
                 const sqlift_apply_options c_opts,
                 int* err_type, char** err_msg) {
    sqlift_clear_error(err_type, err_msg);
    try {
        auto plan = sqlift::from_json(plan_json);
        sqlift::ApplyOptions opts;
        opts.allow_destructive = (c_opts.allow & SQLIFT_ALLOW_DESTRUCTIVE) != 0;
        opts.allow_rebuild = (c_opts.allow & SQLIFT_ALLOW_REBUILD) != 0;
        opts.allow_loosen = (c_opts.allow & SQLIFT_ALLOW_LOOSEN) != 0;
        opts.allow_data_dependent = (c_opts.allow & SQLIFT_ALLOW_DATA_DEPENDENT) != 0;
        opts.allow_drop_derived = (c_opts.allow & SQLIFT_ALLOW_DROP_DERIVED) != 0;
        if (db->engine == SQLIFT_ENGINE_SQLITE)
            sqlift::apply(db->sqlite_handle(), plan, opts);
        else
            sqlift::apply_exec(db->exec, plan, opts);
        return 0;
    } catch (const std::exception& e) {
        sqlift_set_error(err_type, err_msg, classify_exception(e), e.what());
        return 1;
    } catch (...) {
        sqlift_set_error(err_type, err_msg, SQLIFT_ERROR, kUnknownException);
        return 1;
    }
}

int64_t sqlift_migration_version(sqlift_db* db, int* err_type, char** err_msg) {
    sqlift_clear_error(err_type, err_msg);
    try {
        if (db->engine == SQLIFT_ENGINE_SQLITE)
            return sqlift::migration_version(db->sqlite_handle());
        return sqlift::migration_version_exec(db->exec);
    } catch (const std::exception& e) {
        sqlift_set_error(err_type, err_msg, classify_exception(e), e.what());
        return -1;
    } catch (...) {
        sqlift_set_error(err_type, err_msg, SQLIFT_ERROR, kUnknownException);
        return -1;
    }
}

char* sqlift_detect_redundant_indexes(const char* schema_json,
                                      int* err_type, char** err_msg) {
    sqlift_clear_error(err_type, err_msg);
    try {
        auto schema = sqlift::schema_from_json(schema_json);
        auto warnings = sqlift::detect_redundant_indexes(schema);
        return sqlift_dup_str(warnings_to_json(warnings));
    } catch (const std::exception& e) {
        sqlift_set_error(err_type, err_msg, classify_exception(e), e.what());
        return nullptr;
    } catch (...) {
        sqlift_set_error(err_type, err_msg, SQLIFT_ERROR, kUnknownException);
        return nullptr;
    }
}

char* sqlift_schema_hash(const char* schema_json,
                         int* err_type, char** err_msg) {
    sqlift_clear_error(err_type, err_msg);
    try {
        auto schema = sqlift::schema_from_json(schema_json);
        return sqlift_dup_str(schema.hash());
    } catch (const std::exception& e) {
        sqlift_set_error(err_type, err_msg, classify_exception(e), e.what());
        return nullptr;
    } catch (...) {
        sqlift_set_error(err_type, err_msg, SQLIFT_ERROR, kUnknownException);
        return nullptr;
    }
}

char* sqlift_schema_hash_v1(const char* schema_json,
                            int* err_type, char** err_msg) {
    sqlift_clear_error(err_type, err_msg);
    try {
        auto schema = sqlift::schema_from_json(schema_json);
        return sqlift_dup_str(schema.hash(/*model_v1=*/true));
    } catch (const std::exception& e) {
        sqlift_set_error(err_type, err_msg, classify_exception(e), e.what());
        return nullptr;
    } catch (...) {
        sqlift_set_error(err_type, err_msg, SQLIFT_ERROR, kUnknownException);
        return nullptr;
    }
}

int sqlift_db_query_int64(sqlift_db* db, const char* sql,
                          int64_t* result, char** err_msg) {
    if (err_msg) *err_msg = nullptr;
    try {
        if (db->engine != SQLIFT_ENGINE_SQLITE) {
            char* e = nullptr;
            auto take = [](void* ctx, int ncols, const char* const* cols) {
                auto* out = static_cast<std::pair<int64_t, bool>*>(ctx);
                // Called back through the host's C code: nothing leaves.
                if (ncols > 0 && cols[0] && !out->second) {
                    out->first = std::strtoll(cols[0], nullptr, 10);
                    out->second = true;
                }
            };
            std::pair<int64_t, bool> box{0, false};
            if (db->exec.query(db->exec.ctx, sql, take, &box, &e) != 0) {
                if (err_msg) *err_msg = e;
                else std::free(e);
                return 1;
            }
            if (result) *result = box.first;
            return 0;
        }
        sqlite3_stmt* stmt = nullptr;
        int rc = sqlite3_prepare_v2(db->sqlite_handle(), sql, -1, &stmt, nullptr);
        if (rc != SQLITE_OK) {
            if (err_msg) *err_msg = sqlift_dup_str(sqlite3_errmsg(db->sqlite_handle()));
            return 1;
        }
        rc = sqlite3_step(stmt);
        if (rc == SQLITE_ROW) {
            if (result) *result = sqlite3_column_int64(stmt, 0);
            sqlite3_finalize(stmt);
            return 0;
        }
        sqlite3_finalize(stmt);
        if (rc == SQLITE_DONE) {
            // No rows -- return 0 as default.
            if (result) *result = 0;
            return 0;
        }
        if (err_msg) *err_msg = sqlift_dup_str(sqlite3_errmsg(db->sqlite_handle()));
        return 1;
    } catch (const std::exception& e) {
        if (err_msg) *err_msg = sqlift_dup_str(e.what());
        return 1;
    } catch (...) {
        if (err_msg) *err_msg = sqlift_dup_str(kUnknownException);
        return 1;
    }
}

char* sqlift_db_query_text(sqlift_db* db, const char* sql, char** err_msg) {
    if (err_msg) *err_msg = nullptr;
    try {
        if (db->engine != SQLIFT_ENGINE_SQLITE) {
            char* e = nullptr;
            std::string text;
            auto take = [](void* ctx, int ncols, const char* const* cols) {
                // Called back through the host's C code: nothing leaves.
                auto* out = static_cast<std::string*>(ctx);
                try {
                    if (out->empty() && ncols > 0 && cols[0])
                        *out = cols[0];
                } catch (...) {
                }
            };
            if (db->exec.query(db->exec.ctx, sql, take, &text, &e) != 0) {
                if (err_msg) *err_msg = e;
                else std::free(e);
                return nullptr;
            }
            return sqlift_dup_str(text);
        }
        sqlite3_stmt* stmt = nullptr;
        int rc = sqlite3_prepare_v2(db->sqlite_handle(), sql, -1, &stmt, nullptr);
        if (rc != SQLITE_OK) {
            if (err_msg) *err_msg = sqlift_dup_str(sqlite3_errmsg(db->sqlite_handle()));
            return nullptr;
        }
        rc = sqlite3_step(stmt);
        if (rc == SQLITE_ROW) {
            const char* text = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 0));
            char* result = sqlift_dup_str(text ? text : "");
            sqlite3_finalize(stmt);
            return result;
        }
        sqlite3_finalize(stmt);
        if (rc == SQLITE_DONE) {
            // No rows -- return empty string.
            return sqlift_dup_str("");
        }
        if (err_msg) *err_msg = sqlift_dup_str(sqlite3_errmsg(db->sqlite_handle()));
        return nullptr;
    } catch (const std::exception& e) {
        if (err_msg) *err_msg = sqlift_dup_str(e.what());
        return nullptr;
    } catch (...) {
        if (err_msg) *err_msg = sqlift_dup_str(kUnknownException);
        return nullptr;
    }
}

void sqlift_free(void* ptr) {
    std::free(ptr);
}

} // extern "C"

// ── sqlift_db_wrap (sqlpipe shim) ───────────────────────────────────
// Forwards to sqlift_db_wrap_sqlite (borrowed handle, not owned).

extern "C" sqlift_db* sqlift_db_wrap(sqlite3* handle) {
    return sqlift_db_wrap_sqlite(handle, nullptr, nullptr);
}

// ── sqldeep (query transpiler) ──────────────────────────────────
// Source: vendor/src/sqldeep.cpp

// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0
//
// sqldeep — JSON5-like SQL syntax transpiler.
//
// Implementation strategy: parse the input via deepparser (which knows
// the sqldeep grammar), then walk the resulting AST and rewrite every
// sqldeep-extension node in place into standard SQL nodes. Once the
// AST contains only plain SQL kinds, deepparser's canonical unparser
// emits the final SQL text. Sqldeep itself owns nothing about parsing
// or printing — it is purely an AST-to-AST transformer plus the
// outward-facing C API.


extern "C" {
#include "liteparser.h"
#include "arena.h"
}

#include <algorithm>
#include <cctype>
#include <climits>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <strings.h>
#include <map>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace sqldeep {

struct ForeignKey {
    std::string from_table;
    std::string to_table;
    struct ColumnPair {
        std::string from_column;
        std::string to_column;
    };
    std::vector<ColumnPair> columns;
};

enum class Backend { sqlite, postgres, sqlite_vanilla };

class Error : public std::runtime_error {
public:
    Error(const std::string& msg, int line, int col)
        : std::runtime_error(msg), line_(line), col_(col) {}
    int line() const { return line_; }
    int col()  const { return col_; }
private:
    int line_;
    int col_;
};

namespace {

// ── FK index ────────────────────────────────────────────────────────

using FkIndex = std::map<std::pair<std::string,std::string>,
                         std::vector<const ForeignKey*>>;

FkIndex build_fk_index(const std::vector<ForeignKey>& fks) {
    FkIndex idx;
    for (const auto& fk : fks) {
        idx[{fk.from_table, fk.to_table}].push_back(&fk);
    }
    return idx;
}

// Convention mode (fk_index == nullptr): child has FK '<parent>_id'.
std::vector<std::pair<std::string,std::string>>
resolve_fk_columns(const std::string& child_table,
                   const std::string& parent_table,
                   const FkIndex* fk_index) {
    if (!fk_index) {
        std::string col = parent_table + "_id";
        return {{col, col}};
    }
    auto it = fk_index->find({child_table, parent_table});
    if (it == fk_index->end() || it->second.empty()) {
        throw Error("no foreign key from '" + child_table + "' to '" +
                    parent_table + "'", 0, 0);
    }
    if (it->second.size() > 1) {
        throw Error("ambiguous foreign key from '" + child_table + "' to '" +
                    parent_table + "' (" + std::to_string(it->second.size()) +
                    " candidates)", 0, 0);
    }
    std::vector<std::pair<std::string,std::string>> cols;
    cols.reserve(it->second[0]->columns.size());
    for (const auto& cp : it->second[0]->columns)
        cols.emplace_back(cp.from_column, cp.to_column);
    return cols;
}

// ── AST construction helpers ─────────────────────────────────────────
//
// Sqldeep mutates the deepparser AST in place and also constructs new
// LpNode objects for replacement subtrees. The helpers below build the
// standard-SQL node kinds we emit; they parallel deepparser's
// grammar-action factories but live outside the parser since we're not
// parsing — we have nothing but an arena to allocate into.

LpNode *new_node(arena_t *arena, LpNodeKind kind) {
    auto *n = static_cast<LpNode*>(arena_zeroalloc(arena, sizeof(LpNode)));
    if (n) n->kind = kind;
    return n;
}

char *arena_str(arena_t *arena, const std::string& s) {
    return arena_strdup(arena, s.c_str());
}

void list_append(arena_t *arena, LpNodeList *list, LpNode *item) {
    if (list->count >= list->capacity) {
        int cap = list->capacity ? list->capacity * 2 : 4;
        auto **items = static_cast<LpNode**>(
            arena_alloc(arena, sizeof(LpNode*) * cap));
        if (!items) return;
        if (list->items)
            std::memcpy(items, list->items, sizeof(LpNode*) * list->count);
        list->items = items;
        list->capacity = cap;
    }
    list->items[list->count++] = item;
}

LpNode *make_string_lit(arena_t *arena, const std::string& value) {
    auto *n = new_node(arena, LP_EXPR_LITERAL_STRING);
    if (n) n->u.literal.value = arena_str(arena, value);
    return n;
}

LpNode *make_int_lit(arena_t *arena, const std::string& digits) {
    auto *n = new_node(arena, LP_EXPR_LITERAL_INT);
    if (n) n->u.literal.value = arena_str(arena, digits);
    return n;
}

LpNode *make_column_ref(arena_t *arena, const std::string& column) {
    auto *n = new_node(arena, LP_EXPR_COLUMN_REF);
    if (n) n->u.column_ref.column = arena_str(arena, column);
    return n;
}

LpNode *make_column_ref2(arena_t *arena, const std::string& table,
                          const std::string& column) {
    auto *n = new_node(arena, LP_EXPR_COLUMN_REF);
    if (!n) return nullptr;
    n->u.column_ref.table  = arena_str(arena, table);
    n->u.column_ref.column = arena_str(arena, column);
    return n;
}

LpNode *make_binop(arena_t *arena, LpBinOp op, LpNode *left, LpNode *right) {
    auto *n = new_node(arena, LP_EXPR_BINARY_OP);
    if (!n) return nullptr;
    n->u.binary.op    = op;
    n->u.binary.left  = left;
    n->u.binary.right = right;
    return n;
}

// AND together a chain of expressions, left-associative.
LpNode *and_chain(arena_t *arena, const std::vector<LpNode*>& parts) {
    if (parts.empty()) return nullptr;
    LpNode *acc = parts[0];
    for (size_t i = 1; i < parts.size(); i++)
        acc = make_binop(arena, LP_OP_AND, acc, parts[i]);
    return acc;
}

LpNode *make_from_table(arena_t *arena, const std::string& name,
                         const std::string& alias) {
    auto *n = new_node(arena, LP_FROM_TABLE);
    if (!n) return nullptr;
    n->u.from_table.name  = arena_str(arena, name);
    if (!alias.empty()) n->u.from_table.alias = arena_str(arena, alias);
    return n;
}

LpNode *make_join(arena_t *arena, LpNode *left, LpNode *right,
                   LpNode *on_expr) {
    auto *n = new_node(arena, LP_JOIN_CLAUSE);
    if (!n) return nullptr;
    n->u.join.left    = left;
    n->u.join.right   = right;
    n->u.join.on_expr = on_expr;
    /* join_type=0 → INNER JOIN; matches sqldeep's existing emission. */
    return n;
}

LpNode *make_function(arena_t *arena, const std::string& name,
                       std::vector<LpNode*> args) {
    auto *n = new_node(arena, LP_EXPR_FUNCTION);
    if (!n) return nullptr;
    n->u.function.name = arena_str(arena, name);
    for (auto *a : args) list_append(arena, &n->u.function.args, a);
    return n;
}

LpNode *make_cast(arena_t *arena, LpNode *expr, const std::string& type_name) {
    auto *n = new_node(arena, LP_EXPR_CAST);
    if (!n) return nullptr;
    n->u.cast.expr = expr;
    n->u.cast.type_name = arena_str(arena, type_name);
    return n;
}

LpNode *make_limit(arena_t *arena, int count) {
    auto *n = new_node(arena, LP_LIMIT);
    if (!n) return nullptr;
    char buf[16];
    std::snprintf(buf, sizeof(buf), "%d", count);
    n->u.limit.count = make_int_lit(arena, buf);
    return n;
}

// ── Positional-parameter order preservation ─────────────────────────
//
// Anonymous positional parameters ("?") are order-sensitive: SQLite and
// PostgreSQL number them by left-to-right textual position, so the Nth
// "?" in the caller's input must remain the Nth "?" in the transpiled
// output, or the caller's bound values silently land on the wrong
// placeholders. Sqldeep's rewrites can move expressions around (most
// obviously the FROM-first SELECT, whose projection is authored last but
// emitted first), so we must guarantee the order survives — or refuse.
//
// Rather than reason about which rewrite reorders what, we verify it
// empirically: before transforming, every "?" is renamed to a unique
// sentinel named parameter (":__sqldeep_param_<N>__") in source order.
// Transforms move AST nodes by kind and structure, never by variable
// name, so each sentinel lands exactly where its "?" would have. After
// unparsing we read the sentinels back out of the output; if they don't
// appear exactly once each, in ascending order, a rewrite reordered
// (or dropped/duplicated) the parameters and we raise an error.
// Otherwise the sentinels are substituted back to "?".
//
// Numbered ("?N") and named (":x" / "@x" / "$x") parameters bind by
// explicit index or name, so their position is irrelevant; they are left
// untouched and pass through unharmed.
constexpr const char *kPosParamPrefix = ":__sqldeep_param_";
constexpr const char *kPosParamSuffix = "__";

// Collect every anonymous "?" variable node in a statement.
void collect_anon_params(LpNode *root, std::vector<LpNode*>& out) {
    struct Ctx { LpVisitor v; std::vector<LpNode*> *out; } ctx{};
    ctx.v.user_data = &ctx;
    ctx.out = &out;
    ctx.v.enter = [](LpVisitor *v, LpNode *nd) -> int {
        if (nd->kind == LP_EXPR_VARIABLE && nd->u.variable.name
            && std::strcmp(nd->u.variable.name, "?") == 0) {
            static_cast<Ctx*>(v->user_data)->out->push_back(nd);
        }
        return 0;
    };
    ctx.v.leave = nullptr;
    lp_ast_walk(root, &ctx.v);
}

// Rename every "?" across all statements to a sentinel named parameter
// numbered 1..N in source (byte-offset) order. Returns N.
int mark_positional_params(LpNodeList *stmts, arena_t *arena) {
    std::vector<LpNode*> params;
    for (int i = 0; i < stmts->count; i++)
        collect_anon_params(stmts->items[i], params);
    std::sort(params.begin(), params.end(), [](LpNode *a, LpNode *b) {
        return a->pos.offset < b->pos.offset;
    });
    for (size_t i = 0; i < params.size(); i++) {
        std::string name = kPosParamPrefix + std::to_string(i + 1)
                         + kPosParamSuffix;
        params[i]->u.variable.name = arena_str(arena, name);
    }
    return static_cast<int>(params.size());
}

// Verify the N sentinels appear exactly once each, in ascending order,
// in the transpiled output; throw if a rewrite reordered them. On
// success, substitute each sentinel back to "?".
void restore_positional_params(std::string& sql, int count) {
    if (count == 0) return;
    const std::string prefix = kPosParamPrefix;
    std::vector<int> order;
    for (size_t pos = 0; (pos = sql.find(prefix, pos)) != std::string::npos;) {
        size_t num = pos + prefix.size();
        size_t end = num;
        while (end < sql.size() && sql[end] >= '0' && sql[end] <= '9') end++;
        order.push_back(std::atoi(sql.substr(num, end - num).c_str()));
        pos = end;
    }
    bool ok = (static_cast<int>(order.size()) == count);
    for (int i = 0; ok && i < count; i++) ok = (order[i] == i + 1);
    if (!ok) {
        throw Error("cannot preserve positional parameter (?) order: a "
                    "rewrite reordered the '?' placeholders, which would "
                    "misbind the caller's values. Use named (:name) or "
                    "numbered (?1) parameters instead.", 0, 0);
    }
    for (int n = 1; n <= count; n++) {
        std::string marker = prefix + std::to_string(n) + kPosParamSuffix;
        for (size_t pos = 0;
             (pos = sql.find(marker, pos)) != std::string::npos;) {
            sql.replace(pos, marker.size(), "?");
            pos += 1;
        }
    }
}

// ── Transformer ─────────────────────────────────────────────────────

constexpr int kMaxNestingDepth = 200;

// XML emission flavour. JSX and JSONML are sqldeep transpiler macros
// — `jsx(<el/>)` / `jsonml(<el/>)` — that select alternative XML
// helper function names (xml_element_jsx, xml_attrs_jsx, jsx_agg vs.
// the plain xml_* family).
enum class XmlMode { Xml, Jsx, Jsonml };

class Transformer {
public:
    Transformer(arena_t *arena, Backend backend, const FkIndex *fk_index)
        : arena_(arena), backend_(backend), fk_index_(fk_index) {}

    // Mutate the AST in place. Returns the (possibly new) root node.
    LpNode *transform(LpNode *node) {
        alias_map_.clear();
        build_alias_map(node);
        return walk(node, /*depth=*/0, XmlMode::Xml);
    }

private:
    arena_t      *arena_;
    Backend       backend_;
    const FkIndex *fk_index_;

    // alias → underlying table name, collected by a pre-pass over the
    // entire AST so a sqldeep join path like `c->orders o` can resolve
    // the leftmost name `c` (an alias from an enclosing FROM clause)
    // to its real table when building the start-correlation.
    std::map<std::string, std::string> alias_map_;

    // ── Alias-map prepass ─────────────────────────────────────────

    void build_alias_map(LpNode *node) {
        if (!node) return;
        switch (node->kind) {
            case LP_FROM_TABLE:
                if (node->u.from_table.name) {
                    /* Use alias if given, else map the table to itself
                     * so unqualified table names also resolve. */
                    const char *key = node->u.from_table.alias
                                       ? node->u.from_table.alias
                                       : node->u.from_table.name;
                    alias_map_[key] = node->u.from_table.name;
                }
                break;
            case LP_SQLDEEP_JOIN_PATH:
                for (int i = 0; i < node->u.sqldeep_join_path.steps.count; i++) {
                    LpNode *s = node->u.sqldeep_join_path.steps.items[i];
                    if (!s) continue;
                    const auto& ss = s->u.sqldeep_join_step;
                    if (ss.table) {
                        const char *key = ss.alias ? ss.alias : ss.table;
                        alias_map_[key] = ss.table;
                    }
                }
                build_alias_map(node->u.sqldeep_join_path.prefix);
                break;
            default:
                break;
        }
        // Recurse into all child slots that can contain FROM clauses
        // or further sub-selects.
        walk_for_aliases(node);
    }

    void walk_for_aliases(LpNode *node) {
        switch (node->kind) {
            case LP_STMT_EXPLAIN:
                build_alias_map(node->u.explain.stmt);
                break;
            case LP_STMT_SELECT:
                build_alias_map(node->u.select.from);
                for (int i = 0; i < node->u.select.result_columns.count; i++)
                    build_alias_map(node->u.select.result_columns.items[i]);
                for (int i = 0; i < node->u.select.group_by.count; i++)
                    build_alias_map(node->u.select.group_by.items[i]);
                build_alias_map(node->u.select.where);
                build_alias_map(node->u.select.having);
                for (int i = 0; i < node->u.select.order_by.count; i++)
                    build_alias_map(node->u.select.order_by.items[i]);
                build_alias_map(node->u.select.limit);
                build_alias_map(node->u.select.with);
                break;
            case LP_COMPOUND_SELECT:
                build_alias_map(node->u.compound.left);
                build_alias_map(node->u.compound.right);
                break;
            case LP_RESULT_COLUMN:
                build_alias_map(node->u.result_column.expr);
                break;
            case LP_JOIN_CLAUSE:
                build_alias_map(node->u.join.left);
                build_alias_map(node->u.join.right);
                build_alias_map(node->u.join.on_expr);
                break;
            case LP_FROM_SUBQUERY:
                build_alias_map(node->u.from_subquery.select);
                break;
            case LP_EXPR_SUBQUERY:
                build_alias_map(node->u.subquery.select);
                break;
            case LP_EXPR_FUNCTION:
                for (int i = 0; i < node->u.function.args.count; i++)
                    build_alias_map(node->u.function.args.items[i]);
                break;
            case LP_EXPR_SQLDEEP_OBJECT:
                for (int i = 0; i < node->u.sqldeep_object.fields.count; i++)
                    build_alias_map(node->u.sqldeep_object.fields.items[i]);
                break;
            case LP_SQLDEEP_FIELD:
                build_alias_map(node->u.sqldeep_field.value);
                break;
            case LP_EXPR_SQLDEEP_ARRAY:
                for (int i = 0; i < node->u.sqldeep_array.elements.count; i++)
                    build_alias_map(node->u.sqldeep_array.elements.items[i]);
                break;
            case LP_EXPR_SQLDEEP_XML:
                for (int i = 0; i < node->u.sqldeep_xml.children.count; i++)
                    build_alias_map(node->u.sqldeep_xml.children.items[i]);
                for (int i = 0; i < node->u.sqldeep_xml.attrs.count; i++) {
                    LpNode *a = node->u.sqldeep_xml.attrs.items[i];
                    if (a) build_alias_map(a->u.sqldeep_xml_attr.value);
                }
                break;
            case LP_WITH:
                for (int i = 0; i < node->u.with.ctes.count; i++)
                    build_alias_map(node->u.with.ctes.items[i]);
                break;
            case LP_CTE:
                build_alias_map(node->u.cte.select);
                break;
            case LP_STMT_CREATE_VIEW:
                build_alias_map(node->u.create_view.select);
                break;
            default:
                break;
        }
    }

    const std::string& resolve_alias(const std::string& alias) {
        auto it = alias_map_.find(alias);
        return (it != alias_map_.end()) ? it->second : alias;
    }

    // Dialect function names ----------------------------------------

    const char *fn_object() const {
        switch (backend_) {
            case Backend::postgres:       return "jsonb_build_object";
            case Backend::sqlite_vanilla: return "json_object";
            default:                      return "sqldeep_json_object";
        }
    }
    const char *fn_array() const {
        switch (backend_) {
            case Backend::postgres:       return "jsonb_build_array";
            case Backend::sqlite_vanilla: return "json_array";
            default:                      return "sqldeep_json_array";
        }
    }
    const char *fn_group_array() const {
        switch (backend_) {
            case Backend::postgres:       return "jsonb_agg";
            case Backend::sqlite_vanilla: return "json_group_array";
            default:                      return "sqldeep_json_group_array";
        }
    }

    // Wrap a nested-object/array projection in the dialect aggregator.
    // Postgres: jsonb_agg(expr [ORDER BY ...]) plus COALESCE to '[]'
    // because jsonb_agg of zero rows is NULL, and SELECT jsonb_agg(...)
    // ORDER BY col is illegal (ORDER BY must be inside the aggregate).
    LpNode *wrap_group_array(LpNode *select_node, LpNode *elem) {
        auto *agg = make_function(arena_, fn_group_array(), {elem});
        if (backend_ == Backend::postgres && select_node) {
            if (select_node->u.select.order_by.count > 0) {
                agg->u.function.order_by = select_node->u.select.order_by;
                select_node->u.select.order_by.count = 0;
                select_node->u.select.order_by.items = nullptr;
            }
            auto *empty = make_cast(arena_, make_string_lit(arena_, "[]"), "jsonb");
            return make_function(arena_, "coalesce", {agg, empty});
        }
        return agg;
    }
    // BLOB-protocol wrapper used to inject a typed JSON value into a
    // JSON-building call so booleans (and only booleans, currently)
    // round-trip as `true` / `false` rather than `1` / `0`. Postgres
    // jsonb already has a native bool, so no wrapper is needed there.
    const char *fn_json_blob() const {
        switch (backend_) {
            case Backend::postgres:       return nullptr;
            case Backend::sqlite_vanilla: return "json";
            default:                      return "sqldeep_json";
        }
    }

    // Detect a bare `true` / `false` literal used as a value. SQLite's
    // grammar doesn't have boolean keywords — `true`/`false` parse as
    // identifier column refs (with no table qualifier). Returns the
    // canonical lower-case form, or NULL if `expr` isn't one of those.
    static const char *bool_literal_text(LpNode *expr) {
        if (!expr) return nullptr;
        const char *name = nullptr;
        if (expr->kind == LP_EXPR_LITERAL_BOOL) {
            name = expr->u.literal.value;
        } else if (expr->kind == LP_EXPR_COLUMN_REF
                && !expr->u.column_ref.schema
                && !expr->u.column_ref.table) {
            name = expr->u.column_ref.column;
        }
        if (!name) return nullptr;
        if ((name[0] == 't' || name[0] == 'T')
            && (name[1] == 'r' || name[1] == 'R')
            && (name[2] == 'u' || name[2] == 'U')
            && (name[3] == 'e' || name[3] == 'E')
            && name[4] == '\0')
            return "true";
        if ((name[0] == 'f' || name[0] == 'F')
            && (name[1] == 'a' || name[1] == 'A')
            && (name[2] == 'l' || name[2] == 'L')
            && (name[3] == 's' || name[3] == 'S')
            && (name[4] == 'e' || name[4] == 'E')
            && name[5] == '\0')
            return "false";
        return nullptr;
    }

    // Wrap a bare `true` / `false` literal in fn_json('true') /
    // fn_json('false') when it appears in a JSON value slot — object
    // field value, array element, or (later) XML attribute value.
    // No wrap in Postgres mode (jsonb has native bool).
    LpNode *wrap_json_bool(LpNode *expr) {
        const char *lit = bool_literal_text(expr);
        if (!lit) return expr;
        const char *fn = fn_json_blob();
        if (!fn) return expr;
        return make_function(arena_, fn, {make_string_lit(arena_, lit)});
    }

    // ── Walker ────────────────────────────────────────────────────
    //
    // Visit every node in post-order: children first, then the node
    // itself. By the time we rewrite a sqldeep node, its children are
    // already plain-SQL AST.

    LpNode *walk(LpNode *node, int depth, XmlMode mode) {
        if (!node) return nullptr;
        if (depth > kMaxNestingDepth)
            throw Error("maximum nesting depth exceeded", 0, 0);

        // Recursive SELECT (sqldeep_recurse) is handled pre-order:
        // the whole statement is rewritten into a WITH RECURSIVE
        // 3-CTE construction so we don't want the post-order walk
        // to start rewriting the object literal projection (its
        // recursive-children marker still needs reading).
        if (node->kind == LP_STMT_SELECT && node->u.select.sqldeep_recurse) {
            return rewrite_recursive_select(node);
        }

        // jsx(<el/>) / jsonml(<el/>) transpiler-macro wrapper: absorb
        // the outer function call and switch the inner XML element's
        // emission mode. Detected pre-recursion so the mode propagates
        // down through nested XML children.
        if (node->kind == LP_EXPR_FUNCTION
            && node->u.function.name
            && node->u.function.args.count == 1
            && node->u.function.args.items[0]
            && node->u.function.args.items[0]->kind == LP_EXPR_SQLDEEP_XML) {
            XmlMode m = XmlMode::Xml;
            const char *fn = node->u.function.name;
            if (std::strcmp(fn, "jsx") == 0)        m = XmlMode::Jsx;
            else if (std::strcmp(fn, "jsonml") == 0) m = XmlMode::Jsonml;
            if (m != XmlMode::Xml) {
                LpNode *xml = node->u.function.args.items[0];
                walk_xml_children(xml, depth + 1, m);
                return rewrite_xml(xml, m);
            }
        }

        walk_children(node, depth + 1, mode);

        switch (node->kind) {
            case LP_EXPR_SQLDEEP_OBJECT:    return rewrite_object(node);
            case LP_EXPR_SQLDEEP_ARRAY:     return rewrite_array(node);
            case LP_EXPR_SQLDEEP_JSON_PATH: return rewrite_json_path(node);
            case LP_EXPR_SQLDEEP_XML:       return rewrite_xml(node, mode);
            case LP_STMT_SELECT:            return rewrite_select(node);
            default:                        return node;
        }
    }

    // Recurse into every child slot that can contain an LpNode or an
    // LpNodeList. This is the bulk of the walker — every node kind
    // that can contain an expression or statement child must list
    // those children here. Anything that's a leaf (literals, naked
    // column refs, identifiers) has nothing to do.

    void walk_children(LpNode *node, int depth, XmlMode mode) {
        switch (node->kind) {
            case LP_STMT_EXPLAIN:
                node->u.explain.stmt = walk(node->u.explain.stmt, depth, mode);
                break;
            case LP_STMT_SELECT:
                walk_list(&node->u.select.result_columns, depth, mode);
                node->u.select.from   = walk(node->u.select.from, depth, mode);
                node->u.select.where  = walk(node->u.select.where, depth, mode);
                walk_list(&node->u.select.group_by, depth, mode);
                node->u.select.having = walk(node->u.select.having, depth, mode);
                walk_list(&node->u.select.order_by, depth, mode);
                node->u.select.limit  = walk(node->u.select.limit, depth, mode);
                walk_list(&node->u.select.window_defs, depth, mode);
                node->u.select.with   = walk(node->u.select.with, depth, mode);
                break;
            case LP_COMPOUND_SELECT:
                node->u.compound.left  = walk(node->u.compound.left, depth, mode);
                node->u.compound.right = walk(node->u.compound.right, depth, mode);
                break;
            case LP_RESULT_COLUMN:
                node->u.result_column.expr =
                    walk(node->u.result_column.expr, depth, mode);
                break;
            case LP_EXPR_BINARY_OP:
                node->u.binary.left  = walk(node->u.binary.left, depth, mode);
                node->u.binary.right = walk(node->u.binary.right, depth, mode);
                break;
            case LP_EXPR_UNARY_OP:
                node->u.unary.operand = walk(node->u.unary.operand, depth, mode);
                break;
            case LP_EXPR_FUNCTION:
                walk_list(&node->u.function.args, depth, mode);
                walk_list(&node->u.function.order_by, depth, mode);
                node->u.function.filter = walk(node->u.function.filter, depth, mode);
                node->u.function.over   = walk(node->u.function.over, depth, mode);
                break;
            case LP_EXPR_CAST:
                node->u.cast.expr = walk(node->u.cast.expr, depth, mode);
                break;
            case LP_EXPR_COLLATE:
                node->u.collate.expr = walk(node->u.collate.expr, depth, mode);
                break;
            case LP_EXPR_BETWEEN:
                node->u.between.expr = walk(node->u.between.expr, depth, mode);
                node->u.between.low  = walk(node->u.between.low, depth, mode);
                node->u.between.high = walk(node->u.between.high, depth, mode);
                break;
            case LP_EXPR_IN:
                node->u.in.expr   = walk(node->u.in.expr, depth, mode);
                node->u.in.select = walk(node->u.in.select, depth, mode);
                walk_list(&node->u.in.values, depth, mode);
                break;
            case LP_EXPR_EXISTS:
                node->u.exists.select = walk(node->u.exists.select, depth, mode);
                break;
            case LP_EXPR_SUBQUERY:
                node->u.subquery.select = walk(node->u.subquery.select, depth, mode);
                break;
            case LP_EXPR_CASE:
                node->u.case_.operand = walk(node->u.case_.operand, depth, mode);
                walk_list(&node->u.case_.when_exprs, depth, mode);
                node->u.case_.else_expr = walk(node->u.case_.else_expr, depth, mode);
                break;
            case LP_FROM_SUBQUERY:
                node->u.from_subquery.select =
                    walk(node->u.from_subquery.select, depth, mode);
                break;
            case LP_JOIN_CLAUSE:
                node->u.join.left    = walk(node->u.join.left, depth, mode);
                node->u.join.right   = walk(node->u.join.right, depth, mode);
                node->u.join.on_expr = walk(node->u.join.on_expr, depth, mode);
                break;
            case LP_ORDER_TERM:
                node->u.order_term.expr =
                    walk(node->u.order_term.expr, depth, mode);
                break;
            case LP_LIMIT:
                node->u.limit.count  = walk(node->u.limit.count, depth, mode);
                node->u.limit.offset = walk(node->u.limit.offset, depth, mode);
                break;
            case LP_EXPR_SQLDEEP_OBJECT:
                walk_list(&node->u.sqldeep_object.fields, depth, mode);
                break;
            case LP_SQLDEEP_FIELD:
                node->u.sqldeep_field.key_expr =
                    walk(node->u.sqldeep_field.key_expr, depth, mode);
                node->u.sqldeep_field.value =
                    walk(node->u.sqldeep_field.value, depth, mode);
                break;
            case LP_EXPR_SQLDEEP_ARRAY:
                walk_list(&node->u.sqldeep_array.elements, depth, mode);
                break;
            case LP_EXPR_SQLDEEP_JSON_PATH:
                node->u.sqldeep_json_path.base =
                    walk(node->u.sqldeep_json_path.base, depth, mode);
                break;
            case LP_EXPR_SQLDEEP_XML:
                walk_xml_children(node, depth, mode);
                break;
            case LP_STMT_CREATE_VIEW:
                node->u.create_view.select =
                    walk(node->u.create_view.select, depth, mode);
                break;
            case LP_STMT_INSERT:
                node->u.insert.source = walk(node->u.insert.source, depth, mode);
                node->u.insert.upsert = walk(node->u.insert.upsert, depth, mode);
                walk_list(&node->u.insert.returning, depth, mode);
                break;
            case LP_STMT_UPDATE:
                walk_list(&node->u.update.set_clauses, depth, mode);
                node->u.update.from   = walk(node->u.update.from, depth, mode);
                node->u.update.where  = walk(node->u.update.where, depth, mode);
                walk_list(&node->u.update.order_by, depth, mode);
                node->u.update.limit  = walk(node->u.update.limit, depth, mode);
                walk_list(&node->u.update.returning, depth, mode);
                break;
            case LP_STMT_DELETE:
                node->u.del.where = walk(node->u.del.where, depth, mode);
                walk_list(&node->u.del.order_by, depth, mode);
                node->u.del.limit = walk(node->u.del.limit, depth, mode);
                walk_list(&node->u.del.returning, depth, mode);
                break;
            case LP_WITH:
                walk_list(&node->u.with.ctes, depth, mode);
                break;
            case LP_CTE:
                node->u.cte.select = walk(node->u.cte.select, depth, mode);
                break;
            default:
                break;  // leaves and not-yet-handled cases
        }
    }

    void walk_list(LpNodeList *list, int depth, XmlMode mode) {
        if (!list) return;
        for (int i = 0; i < list->count; i++)
            list->items[i] = walk(list->items[i], depth, mode);
    }

    // XML elements propagate the active mode through nested attributes
    // and children so jsx(<ul><li/></ul>) emits xml_element_jsx for
    // both the outer ul and the inner li.
    void walk_xml_children(LpNode *node, int depth, XmlMode mode) {
        auto& x = node->u.sqldeep_xml;
        for (int i = 0; i < x.attrs.count; i++) {
            LpNode *a = x.attrs.items[i];
            if (!a) continue;
            a->u.sqldeep_xml_attr.value =
                walk(a->u.sqldeep_xml_attr.value, depth, mode);
        }
        for (int i = 0; i < x.children.count; i++)
            x.children.items[i] = walk(x.children.items[i], depth, mode);
    }

    // ── Rewrites ─────────────────────────────────────────────────

    // Detect the "aggregate field" form: a sqldeep field whose value
    // is a SELECT with no FROM clause, exactly one result column, and
    // no other clauses. In sqldeep, `{field: SELECT expr}` (no FROM)
    // means "aggregate `expr` over the current GROUP BY scope" and
    // becomes 'field', fn_group_array(expr) — or just 'field', expr
    // when singular (SELECT/1).
    //
    // The grammar wraps the bare SELECT in LP_EXPR_SUBQUERY; we unwrap
    // it back to the right expression here.
    LpNode *maybe_aggregate_field_value(LpNode *v) {
        if (!v || v->kind != LP_EXPR_SUBQUERY) return v;
        LpNode *sel = v->u.subquery.select;
        if (!sel || sel->kind != LP_STMT_SELECT) return v;
        const auto& s = sel->u.select;
        if (s.from || s.where || s.having || s.with) return v;
        if (s.group_by.count || s.order_by.count || s.window_defs.count) return v;
        if (s.result_columns.count != 1) return v;
        LpNode *rc = s.result_columns.items[0];
        LpNode *expr = (rc && rc->kind == LP_RESULT_COLUMN)
                          ? rc->u.result_column.expr : rc;
        if (!expr) return v;
        // LIMIT 1 (from SELECT/1) → just the bare expr.
        if (s.limit) return expr;
        return make_function(arena_, fn_group_array(), {expr});
    }

    // { a, key: expr, "k": v, (e): v, a.b } →
    //   fn_object('a', a, 'key', expr, 'k', v, e, v, 'b', a.b)
    // Literal `true` / `false` values are wrapped via sqldeep_json('...')
    // so they serialize as JSON bools rather than integers (sqlite/vanilla).
    // Aggregate field form `field: SELECT expr` collapses to
    // 'field', fn_group_array(expr).
    LpNode *rewrite_object(LpNode *node) {
        std::vector<LpNode*> args;
        const auto& fields = node->u.sqldeep_object.fields;
        for (int i = 0; i < fields.count; i++) {
            LpNode *f = fields.items[i];
            if (!f) continue;
            const auto& sf = f->u.sqldeep_field;
            switch (sf.key_form) {
                case 0: { // bare
                    args.push_back(make_string_lit(arena_, sf.key_text));
                    args.push_back(make_column_ref(arena_, sf.key_text));
                    break;
                }
                case 1:  // named id : expr
                case 2:  // "string" : expr
                case 5: { // qualified  a.b
                    LpNode *v = maybe_aggregate_field_value(sf.value);
                    args.push_back(make_string_lit(arena_, sf.key_text));
                    args.push_back(wrap_json_bool(v));
                    break;
                }
                case 3: {  // (expr) : val
                    LpNode *v = maybe_aggregate_field_value(sf.value);
                    args.push_back(sf.key_expr);
                    args.push_back(wrap_json_bool(v));
                    break;
                }
                case 4:  // recursive children
                    // `children: *` only has meaning inside a SELECT
                    // that has a RECURSE clause — when we get here in
                    // the post-order walk, the recursive-SELECT
                    // pre-handler already short-circuited that case.
                    // Reaching this branch means the recursive field
                    // appeared without RECURSE; surface as an error.
                    throw Error("`*` recursive child field requires "
                                "a RECURSE clause on the SELECT", 0, 0);
                default:
                    break;
            }
        }
        node->kind = LP_EXPR_FUNCTION;
        std::memset(&node->u, 0, sizeof(node->u));
        node->u.function.name = arena_strdup(arena_, fn_object());
        for (auto *a : args) list_append(arena_, &node->u.function.args, a);
        return node;
    }

    // [ e1, e2, ... ] → fn_array(e1, e2, ...) with bool wrapping.
    LpNode *rewrite_array(LpNode *node) {
        LpNodeList elements = node->u.sqldeep_array.elements;
        node->kind = LP_EXPR_FUNCTION;
        std::memset(&node->u, 0, sizeof(node->u));
        node->u.function.name = arena_strdup(arena_, fn_array());
        for (int i = 0; i < elements.count; i++)
            list_append(arena_, &node->u.function.args,
                        wrap_json_bool(elements.items[i]));
        return node;
    }

    // (base).a.b[0] →
    //   SQLite/Vanilla: json_extract(CAST((base) AS TEXT), '$.a.b[0]')
    //   Postgres:       jsonb_extract_path(base, 'a', 'b', '0')
    LpNode *rewrite_json_path(LpNode *node) {
        LpNode *base = node->u.sqldeep_json_path.base;
        LpNodeList segs = node->u.sqldeep_json_path.segments;

        if (backend_ == Backend::postgres) {
            std::vector<LpNode*> args;
            args.push_back(base);
            for (int i = 0; i < segs.count; i++) {
                LpNode *seg = segs.items[i];
                if (!seg) continue;
                args.push_back(make_string_lit(arena_,
                    seg->u.literal.value ? seg->u.literal.value : ""));
            }
            node->kind = LP_EXPR_FUNCTION;
            std::memset(&node->u, 0, sizeof(node->u));
            node->u.function.name = arena_strdup(arena_, "jsonb_extract_path");
            for (auto *a : args) list_append(arena_, &node->u.function.args, a);
            return node;
        }

        // Build "$.a.b[0]" path string.
        std::string path = "$";
        for (int i = 0; i < segs.count; i++) {
            LpNode *seg = segs.items[i];
            if (!seg) continue;
            const char *v = seg->u.literal.value ? seg->u.literal.value : "";
            if (seg->kind == LP_EXPR_LITERAL_INT) {
                path += "[";
                path += v;
                path += "]";
            } else {
                path += ".";
                path += v;
            }
        }

        // Wrap base in a 1-element vector so the canonical unparser
        // emits `(base)`. The parens preserve the visual disambiguation
        // (matches sqldeep's pre-existing renderer) and avoid any
        // operator-precedence surprises inside the CAST argument.
        LpNode *parens = new_node(arena_, LP_EXPR_VECTOR);
        list_append(arena_, &parens->u.vector.values, base);
        LpNode *cast = make_cast(arena_, parens, "TEXT");
        LpNode *path_lit = make_string_lit(arena_, path);

        node->kind = LP_EXPR_FUNCTION;
        std::memset(&node->u, 0, sizeof(node->u));
        node->u.function.name = arena_strdup(arena_, "json_extract");
        list_append(arena_, &node->u.function.args, cast);
        list_append(arena_, &node->u.function.args, path_lit);
        return node;
    }

    // Multi-line XML text dedent: scan immediate text children for
    // the common leading-whitespace prefix on each line after a '\n'.
    // Blank-interior lines (only whitespace between two newlines) are
    // skipped from the indent calculation but still trimmed on output.
    int xml_min_indent(LpNode *node) {
        int min_indent = INT_MAX;
        const auto& x = node->u.sqldeep_xml;
        for (int j = 0; j < x.children.count; j++) {
            LpNode *c = x.children.items[j];
            if (!c || c->kind != LP_SQLDEEP_XML_TEXT) continue;
            const char *text = c->u.sqldeep_xml_text.text;
            if (!text) continue;
            size_t i = 0, n = std::strlen(text);
            while (i < n) {
                const char *nl = (const char *)std::memchr(text + i, '\n', n - i);
                if (!nl) break;
                size_t ls = (nl - text) + 1;
                int sp = 0;
                while (ls + sp < n && text[ls + sp] == ' ') ++sp;
                // Skip only fully-blank interior lines (whitespace
                // between two newlines). Lines whose only "content"
                // is whitespace before a child element or closing tag
                // (the text-end case) still carry meaningful indent.
                if (ls + sp < n && text[ls + sp] == '\n') {
                    i = ls; continue;
                }
                if (sp < min_indent) min_indent = sp;
                i = ls + sp + 1;
            }
        }
        return min_indent == INT_MAX ? 0 : min_indent;
    }

    // Apply dedent: drop `indent` spaces immediately after every '\n'
    // in `text`. Returns a new arena-owned string.
    char *xml_dedent_text(const char *text, int indent) {
        if (!text || indent <= 0)
            return arena_strdup(arena_, text ? text : "");
        size_t n = std::strlen(text);
        std::string out;
        out.reserve(n);
        for (size_t i = 0; i < n; ) {
            char c = text[i++];
            out += c;
            if (c == '\n') {
                int dropped = 0;
                while (dropped < indent && i < n && text[i] == ' ') {
                    i++; dropped++;
                }
            }
        }
        return arena_strdup(arena_, out.c_str());
    }

    // <tag attrs>body</tag> →
    //   xml_element('tag', xml_attrs(...), child1, child2, ...)
    // Self-closing <tag/> uses 'tag/' as the literal string so the
    // runtime function knows to emit the void-element form.
    // Mode (XML / Jsonml / Jsx) selects the function family.
    LpNode *rewrite_xml(LpNode *node, XmlMode mode) {
        const auto& x = node->u.sqldeep_xml;
        const char *fn_el, *fn_attrs;
        switch (mode) {
            case XmlMode::Jsx:
                fn_el = "xml_element_jsx";
                fn_attrs = "xml_attrs_jsx";
                break;
            case XmlMode::Jsonml:
                fn_el = "xml_element_jsonml";
                fn_attrs = "xml_attrs_jsonml";
                break;
            default:
                fn_el = "xml_element";
                fn_attrs = "xml_attrs";
                break;
        }

        std::vector<LpNode*> args;

        // tag: bare for non-self-closing, with trailing "/" marker
        // for self-closing so the runtime emits <tag/> form.
        std::string tag = x.tag ? x.tag : "";
        if (x.self_closing) tag += "/";
        args.push_back(make_string_lit(arena_, tag));

        // attrs: xml_attrs('name', value, ...). Boolean attributes
        // (no `=value`) become sqldeep_json('true') wrappers via the
        // BLOB protocol so the runtime distinguishes them from
        // attr="1" / attr="true" string values.
        if (x.attrs.count > 0) {
            std::vector<LpNode*> attr_args;
            for (int i = 0; i < x.attrs.count; i++) {
                LpNode *a = x.attrs.items[i];
                if (!a) continue;
                const auto& av = a->u.sqldeep_xml_attr;
                attr_args.push_back(make_string_lit(arena_, av.name));
                if (av.value) {
                    if (av.dynamic) {
                        attr_args.push_back(wrap_json_bool(av.value));
                    } else {
                        attr_args.push_back(av.value);
                    }
                } else {
                    // Boolean attribute: <input disabled/>
                    const char *fn = fn_json_blob();
                    if (fn) {
                        attr_args.push_back(make_function(
                            arena_, fn,
                            {make_string_lit(arena_, "true")}));
                    } else {
                        attr_args.push_back(make_string_lit(arena_, "true"));
                    }
                }
            }
            args.push_back(make_function(arena_, fn_attrs, attr_args));
        }

        // Multi-line dedent: scan all direct-text children for the
        // common leading-whitespace indent, then strip that indent
        // from each line's start. Source indentation produces the
        // relative indentation in the rendered output.
        int indent = xml_min_indent(node);

        // children: text → string literal (dedented); nested element
        // → recurse (already rewritten in post-order); anything else
        // is an interpolation expression, with bool wrap applied.
        for (int i = 0; i < x.children.count; i++) {
            LpNode *c = x.children.items[i];
            if (!c) continue;
            if (c->kind == LP_SQLDEEP_XML_TEXT) {
                const char *raw = c->u.sqldeep_xml_text.text;
                char *dedented = xml_dedent_text(raw, indent);
                args.push_back(make_string_lit(arena_,
                    dedented ? std::string(dedented) : std::string("")));
            } else {
                args.push_back(wrap_json_bool(c));
            }
        }

        node->kind = LP_EXPR_FUNCTION;
        std::memset(&node->u, 0, sizeof(node->u));
        node->u.function.name = arena_strdup(arena_, fn_el);
        for (auto *a : args) list_append(arena_, &node->u.function.args, a);
        return node;
    }

    // ── Recursive SELECT rewrite ──────────────────────────────────
    //
    // Expands
    //   SELECT { id, name, children: * } FROM t RECURSE ON (fk [= pk]) WHERE ...
    // into the 3-CTE bracket-injection template documented in
    // sqldeep's CLAUDE.md (DFS traversal, per-node JSON object, then
    // event fragments concatenated to form one nested JSON string).
    //
    // Because the WITH RECURSIVE shape is large and well-defined, we
    // build it as SQL text and re-parse via deepparser to obtain the
    // standard SQL AST. The transformer then returns the new AST in
    // place of the original SELECT.

    // Helper: escape single quotes in a string for a SQL string literal.
    static std::string sql_escape_lit(const std::string& s) {
        std::string out;
        for (char c : s) {
            if (c == '\'') out += "''";
            else out += c;
        }
        return out;
    }

    // Quote an identifier the same way deepparser's unparser does
    // (lp_unparse.c needs_quoting / sql_ident). Prevents dequoted
    // names with spaces, keywords, or SQL metacharacters from
    // reshaping the re-parsed RECURSE CTE (T7.2 / F1).
    static bool is_sql_keyword(const std::string& s) {
        // Mirrors deepparser's reserved set — words SQLite truly
        // reserves, so unquoted splicing would change parse structure.
        static const char* const reserved[] = {
            "ALL","AND","AS","BETWEEN","CASE","CHECK","COLLATE","COMMIT",
            "CONSTRAINT","CREATE","DEFAULT","DEFERRABLE","DELETE","DISTINCT",
            "DROP","ELSE","ESCAPE","EXCEPT","EXISTS","FOREIGN","FROM","GROUP",
            "HAVING","IN","INDEX","INSERT","INTERSECT","INTO","IS","ISNULL",
            "JOIN","LIMIT","NOT","NOTNULL","NULL","ON","OR","ORDER","PRIMARY",
            "REFERENCES","SELECT","SET","TABLE","THEN","TRANSACTION","UNION",
            "UNIQUE","UPDATE","USING","VALUES","WHEN","WHERE",
        };
        for (const char* kw : reserved) {
            if (strcasecmp(s.c_str(), kw) == 0) return true;
        }
        return false;
    }

    static bool ident_needs_quotes(const std::string& s) {
        if (s.empty()) return true;
        unsigned char c0 = static_cast<unsigned char>(s[0]);
        if (!(std::isalpha(c0) || s[0] == '_')) return true;
        for (char ch : s) {
            unsigned char c = static_cast<unsigned char>(ch);
            if (!(std::isalnum(c) || ch == '_')) return true;
        }
        // Match deepparser: true/false stay unquoted; other keywords quote.
        if (strcasecmp(s.c_str(), "true") == 0
            || strcasecmp(s.c_str(), "false") == 0) return false;
        return is_sql_keyword(s);
    }

    static std::string sql_quote_ident(const std::string& s) {
        if (!ident_needs_quotes(s)) return s;
        std::string out = "\"";
        for (char c : s) {
            if (c == '"') out += "\"\"";
            else out += c;
        }
        out += '"';
        return out;
    }

    LpNode *rewrite_recursive_select(LpNode *node) {
        const auto& sel = node->u.select;
        LpNode *recurse = sel.sqldeep_recurse;
        if (!recurse) return node;

        std::string fk_col = recurse->u.sqldeep_recurse.fk_col
                                ? recurse->u.sqldeep_recurse.fk_col : "";
        std::string pk_col = recurse->u.sqldeep_recurse.pk_col
                                ? recurse->u.sqldeep_recurse.pk_col : "id";

        // The FROM target must be a plain LP_FROM_TABLE.
        if (!sel.from || sel.from->kind != LP_FROM_TABLE) {
            throw Error("RECURSE requires a single FROM table", 0, 0);
        }
        std::string table = sel.from->u.from_table.name
                              ? sel.from->u.from_table.name : "";

        // Projection must be a sqldeep object literal with a recursive
        // children field. Extract field info.
        if (sel.result_columns.count != 1) {
            throw Error("RECURSE requires a single object projection", 0, 0);
        }
        LpNode *rc = sel.result_columns.items[0];
        LpNode *proj = (rc && rc->kind == LP_RESULT_COLUMN)
                          ? rc->u.result_column.expr : rc;
        if (!proj || proj->kind != LP_EXPR_SQLDEEP_OBJECT) {
            throw Error("RECURSE requires a sqldeep object projection",
                        0, 0);
        }

        std::string children_field;
        std::vector<std::string> field_keys;   // column-name used in CTE
        std::vector<std::string> obj_pairs;    // "'key', expr" for json_object
        for (int i = 0; i < proj->u.sqldeep_object.fields.count; i++) {
            LpNode *f = proj->u.sqldeep_object.fields.items[i];
            if (!f) continue;
            const auto& sf = f->u.sqldeep_field;
            if (sf.key_form == 4) {           // recursive children marker
                children_field = sf.key_text ? sf.key_text : "children";
                continue;
            }
            // Only bare and qualified-bare are supported here — those
            // are the forms that map cleanly to "include this column
            // in the DFS CTE column list".
            std::string col = sf.key_text ? sf.key_text : "";
            field_keys.push_back(col);
            obj_pairs.push_back("'" + sql_escape_lit(col) + "', "
                                + sql_quote_ident(col));
        }
        if (children_field.empty()) {
            throw Error("RECURSE requires a `children: *` field in the "
                        "projection", 0, 0);
        }

        // Root condition (the SELECT's WHERE clause); we emit it back
        // into the anchor leg of the recursive CTE. The canonical
        // unparser produces the SQL text.
        std::string root_where;
        if (sel.where) {
            char *w = lp_ast_to_sql(sel.where, transient_arena());
            if (w) root_where = w;
        }

        bool singular = !!sel.sqldeep_singular;
        bool is_pg = (backend_ == Backend::postgres);

        const std::string q_table = sql_quote_ident(table);
        const std::string q_fk = sql_quote_ident(fk_col);
        const std::string q_pk = sql_quote_ident(pk_col);

        // Build column list. The CTE always includes fk_col; pk_col
        // is added separately when it differs from fk_col and isn't
        // already in the field list.
        std::string col_list;
        std::string col_select;  // "c.col1, c.col2, ..." for recursive step
        for (size_t i = 0; i < field_keys.size(); i++) {
            if (i > 0) { col_list += ", "; col_select += ", "; }
            col_list += sql_quote_ident(field_keys[i]);
            col_select += "c." + sql_quote_ident(field_keys[i]);
        }
        if (!field_keys.empty()) { col_list += ", "; col_select += ", "; }
        col_list += q_fk;
        col_select += "c." + q_fk;
        bool pk_in_fields = false;
        for (const auto& f : field_keys)
            if (f == pk_col) { pk_in_fields = true; break; }
        if (pk_col != fk_col && !pk_in_fields) {
            col_list += ", " + q_pk;
            col_select += ", c." + q_pk;
        }

        // Path segments use sibling rank (not the raw PK) so ordering
        // agrees with ROW_NUMBER comma placement for negative and
        // wide integer PKs (T7.4 / F4).
        // Anchor: window rank among roots. Recursive: count of siblings
        // with (pk, rowid) <= current, matching ROW_NUMBER ORDER BY pk, rowid.
        std::string anchor_pad = is_pg
            ? "lpad(CAST(ROW_NUMBER() OVER (ORDER BY " + q_pk + ") AS text), 19, '0')"
            : "printf('%019d', ROW_NUMBER() OVER (ORDER BY " + q_pk
              + ", rowid))";
        std::string sibling_rank = is_pg
            ? "(SELECT COUNT(*) FROM " + q_table + " x WHERE x." + q_fk
              + " = c." + q_fk + " AND (x." + q_pk + " < c." + q_pk
              + " OR (x." + q_pk + " = c." + q_pk + " AND x.ctid <= c.ctid)))"
            : "(SELECT COUNT(*) FROM " + q_table + " x WHERE x." + q_fk
              + " = c." + q_fk + " AND (x." + q_pk + " < c." + q_pk
              + " OR (x." + q_pk + " = c." + q_pk
              + " AND x.rowid <= c.rowid)))";
        std::string c_pad = is_pg
            ? "lpad(CAST(" + sibling_rank + " AS text), 19, '0')"
            : "printf('%019d', " + sibling_rank + ")";

        // Byte-order sort: Unicode collations ignore '/' so close
        // events (path || chr(127)) sort before children.
        std::string concat_fn = is_pg
            ? "string_agg(_fragment, '' ORDER BY CAST(_sort_key AS bytea))"
            : "group_concat(_fragment, '')";
        std::string high_char = is_pg ? "chr(127)" : "char(127)";
        // Ranked CTE reads from _sdq_dfs which has no rowid; order by PK only.
        std::string order_pk = q_pk;
        // Postgres cannot CAST a non-JSON string to json even in a CASE
        // branch that is not taken (the planner type-checks both arms).
        // Emit a text diagnostic; the live oracle treats it as a failure.
        std::string bad_pk_error = is_pg
            ? "'RECURSE requires integer primary key'"
            : "json('RECURSE requires integer primary key')";

        // Build the obj_args for fn_object call.
        std::string obj_args;
        for (size_t i = 0; i < obj_pairs.size(); i++) {
            if (i > 0) obj_args += ", ";
            obj_args += obj_pairs[i];
        }

        // Non-integer PK guard: when any PK is non-integer, force a
        // runtime error via json() on a non-JSON diagnostic string
        // rather than silently corrupting the tree (T7.4 / F4).
        std::string int_guard_exists = is_pg
            ? "(SELECT 1 FROM _sdq_dfs WHERE CAST(pg_typeof(" + q_pk
              + ") AS text) NOT IN ('integer', 'bigint', 'smallint'))"
            : "(SELECT 1 FROM _sdq_dfs WHERE typeof(" + q_pk
              + ") != 'integer')";

        std::string result_expr;
        if (!singular) result_expr += "'[' || ";
        result_expr += concat_fn;
        if (!singular) result_expr += " || ']'";

        // Omit the CTE column-name list: deepparser's eidlist builder
        // (lp_make_id_node) stores quoted tokens via lp_token_str, so a
        // re-parse of `"my name"` would unparse as `"""my name"""`.
        // Column names come from the anchor SELECT (with AS aliases for
        // synthetic _depth/_path); identifiers still go through
        // sql_quote_ident in the SELECT lists.
        std::string out;
        out += "WITH RECURSIVE _sdq_dfs AS (SELECT ";
        out += col_list;
        out += ", 0 AS _depth, ";
        out += anchor_pad;
        out += " AS _path FROM ";
        out += q_table;
        if (!root_where.empty()) {
            out += " WHERE ";
            out += root_where;
        }
        out += " UNION ALL SELECT ";
        out += col_select;
        out += ", d._depth + 1, d._path || '/' || ";
        out += c_pad;
        out += " FROM ";
        out += q_table;
        out += " c JOIN _sdq_dfs d ON c.";
        out += q_fk;
        out += " = d.";
        out += q_pk;
        out += "), _sdq_ranked AS (SELECT *, ";
        out += fn_object();
        out += "(";
        out += obj_args;
        out += ") AS _obj, ROW_NUMBER() OVER (PARTITION BY ";
        out += q_fk;
        out += " ORDER BY ";
        out += order_pk;
        out += ") AS _child_rank FROM _sdq_dfs), ";
        out += "_sdq_events AS (SELECT _path AS _sort_key, ";
        out += "CASE WHEN _child_rank > 1 THEN ',' ELSE '' END || ";
        if (is_pg) {
            out += "substr(CAST(_obj AS text), 1, length(CAST(_obj AS text)) - 1) || ',\"";
        } else {
            out += "substr(_obj, 1, length(_obj) - 1) || ',\"";
        }
        out += sql_escape_lit(children_field);
        out += "\":[' AS _fragment FROM _sdq_ranked UNION ALL SELECT _path || ";
        out += high_char;
        out += ", ']}' FROM _sdq_ranked) SELECT CASE WHEN EXISTS ";
        out += int_guard_exists;
        out += " THEN ";
        out += bad_pk_error;
        out += " ELSE (SELECT ";
        out += result_expr;
        // Postgres string_agg ORDER BY needs _sort_key in the FROM
        // list; the SQLite subquery only projects _fragment because
        // group_concat relies on the inner ORDER BY.
        if (is_pg)
            out += " FROM _sdq_events) END";
        else
            out += " FROM (SELECT _fragment FROM _sdq_events ORDER BY _sort_key)) END";

        // Re-parse the constructed SQL via deepparser so we hand back
        // a standard SQL AST. (Re-using deepparser this way costs one
        // extra parse but spares us building a multi-CTE AST by hand.)
        const char *err = nullptr;
        LpNode *new_ast = lp_parse(out.c_str(), arena_, &err);
        if (!new_ast) {
            std::string msg = err ? err : "internal: recursive expansion failed";
            throw Error(msg, 0, 0);
        }
        return new_ast;
    }

    // The recursive-SELECT rewrite needs to emit the existing WHERE
    // clause as SQL text. The transient arena is just the regular
    // arena — it owns those strings for the lifetime of the parse.
    arena_t *transient_arena() { return arena_; }

    // ── Join path rewrite ─────────────────────────────────────────
    //
    // FROM c->orders o ON|USING ... -> ... AST representation:
    //   LP_SQLDEEP_JOIN_PATH { prefix, start_alias, steps[] }
    //
    // becomes:
    //   FROM step1.table [alias] JOIN step2.table [alias] ON ... ...
    //   WHERE step1 ↔ start  (added to the enclosing SELECT)

    struct JoinColumnPair {
        std::string child_col;
        std::string parent_col;
    };

    // Convention-based resolution: child has FK `<parent>_id`,
    // parent's PK is the same name. FK-guided mode looks up via
    // fk_index_; ambiguous or missing entries throw.
    std::vector<JoinColumnPair>
    resolve_columns(const std::string& child_table,
                     const std::string& parent_table) {
        if (!fk_index_) {
            return {{parent_table + "_id", parent_table + "_id"}};
        }
        auto it = fk_index_->find({child_table, parent_table});
        if (it == fk_index_->end() || it->second.empty()) {
            throw Error("no foreign key from '" + child_table + "' to '"
                        + parent_table + "'", 0, 0);
        }
        if (it->second.size() > 1) {
            throw Error("ambiguous foreign key from '" + child_table +
                        "' to '" + parent_table + "' (" +
                        std::to_string(it->second.size()) +
                        " candidates)", 0, 0);
        }
        std::vector<JoinColumnPair> out;
        for (const auto& cp : it->second[0]->columns)
            out.push_back({cp.from_column, cp.to_column});
        return out;
    }

    // Build a chain of LP_FROM_TABLE / LP_JOIN_CLAUSE for the path
    // and emit the start-correlation WHERE clause into *where_out.
    // Returns the from-chain node.
    LpNode *rewrite_join_path(LpNode *jp, LpNode **where_out) {
        const auto& path = jp->u.sqldeep_join_path;
        if (path.steps.count == 0) {
            *where_out = nullptr;
            return jp;
        }

        std::string start_alias = path.start_alias ? path.start_alias : "";
        // The leftmost name must refer to a table or alias already in
        // scope (from an outer FROM clause or another step). Unknown
        // names are sqldeep errors — there's no implicit "anything
        // goes" auto-join base.
        auto it = alias_map_.find(start_alias);
        if (it == alias_map_.end()) {
            throw Error("unknown join alias '" + start_alias + "'", 0, 0);
        }
        std::string start_table = it->second;

        // First step.
        LpNode *step1 = path.steps.items[0];
        const auto& s1 = step1->u.sqldeep_join_step;
        std::string s1_table = s1.table ? s1.table : "";
        std::string s1_alias = s1.alias ? s1.alias : "";
        std::string s1_ref   = s1_alias.empty() ? s1_table : s1_alias;

        // FROM target for the chain.
        LpNode *chain = make_from_table(arena_, s1_table, s1_alias);

        // WHERE correlation: step1 ↔ start.
        *where_out = build_join_condition(step1, start_alias, start_table,
                                           s1_ref, s1_table);

        std::string prev_ref   = s1_ref;
        std::string prev_table = s1_table;

        // Subsequent steps become JOIN ... ON ....
        for (int i = 1; i < path.steps.count; i++) {
            LpNode *step = path.steps.items[i];
            const auto& s = step->u.sqldeep_join_step;
            std::string s_table = s.table ? s.table : "";
            std::string s_alias = s.alias ? s.alias : "";
            std::string s_ref   = s_alias.empty() ? s_table : s_alias;

            LpNode *table_node = make_from_table(arena_, s_table, s_alias);
            LpNode *on_expr =
                build_join_condition(step, prev_ref, prev_table,
                                      s_ref, s_table);
            chain = make_join(arena_, chain, table_node, on_expr);

            prev_ref   = s_ref;
            prev_table = s_table;
        }

        return chain;
    }

    // Build the boolean expression connecting two endpoints of a
    // join-arrow step. `prev` is the left side of the arrow; `curr`
    // is the right side. forward (`->`) means curr is the child of
    // prev; reverse (`<-`) means prev is the child of curr.
    LpNode *build_join_condition(LpNode *step,
                                  const std::string& prev_ref,
                                  const std::string& prev_table,
                                  const std::string& curr_ref,
                                  const std::string& curr_table) {
        const auto& s = step->u.sqldeep_join_step;

        // Inline USING (cols): each col → curr.col = prev.col.
        if (s.using_cols.count > 0) {
            std::vector<LpNode*> parts;
            for (int i = 0; i < s.using_cols.count; i++) {
                LpNode *c = s.using_cols.items[i];
                if (!c) continue;
                const char *col = (c->kind == LP_EXPR_COLUMN_REF)
                                    ? c->u.column_ref.column
                                    : nullptr;
                if (!col) continue;
                parts.push_back(make_binop(arena_, LP_OP_EQ,
                    make_column_ref2(arena_, curr_ref, col),
                    make_column_ref2(arena_, prev_ref, col)));
            }
            return and_chain(arena_, parts);
        }

        // Inline ON expression.
        if (s.on_expr) {
            return rewrite_on_expr(s.on_expr, s.forward,
                                    prev_ref, curr_ref);
        }

        // Convention / FK-guided.
        std::string child_table  = s.forward ? curr_table : prev_table;
        std::string parent_table = s.forward ? prev_table : curr_table;
        auto cols = resolve_columns(child_table, parent_table);
        std::vector<LpNode*> parts;
        for (const auto& cp : cols) {
            if (s.forward) {
                // curr.child = prev.parent
                parts.push_back(make_binop(arena_, LP_OP_EQ,
                    make_column_ref2(arena_, curr_ref, cp.child_col),
                    make_column_ref2(arena_, prev_ref, cp.parent_col)));
            } else {
                // prev.child = curr.parent
                parts.push_back(make_binop(arena_, LP_OP_EQ,
                    make_column_ref2(arena_, prev_ref, cp.child_col),
                    make_column_ref2(arena_, curr_ref, cp.parent_col)));
            }
        }
        return and_chain(arena_, parts);
    }

    // Re-qualify the bare column refs in an inline ON expression
    // with the appropriate aliases. Handles:
    //   - single column ref → "curr.col = prev.col"
    //   - binary EQ "L = R" → emit "curr.R = prev.L" (forward) or
    //     "prev.R = curr.L" (reverse). Left side names the parent
    //     column, right side names the child column.
    //   - AND of EQs → recurse left/right, combine with AND.
    LpNode *rewrite_on_expr(LpNode *expr, int forward,
                             const std::string& prev_ref,
                             const std::string& curr_ref) {
        if (!expr) return nullptr;

        if (expr->kind == LP_EXPR_COLUMN_REF) {
            // Shorthand: same column name in both tables.
            const char *col = expr->u.column_ref.column;
            if (!col) return expr;
            // For forward (curr is child): curr.col = prev.col
            // For reverse (prev is child): prev.col = curr.col
            if (forward)
                return make_binop(arena_, LP_OP_EQ,
                    make_column_ref2(arena_, curr_ref, col),
                    make_column_ref2(arena_, prev_ref, col));
            else
                return make_binop(arena_, LP_OP_EQ,
                    make_column_ref2(arena_, prev_ref, col),
                    make_column_ref2(arena_, curr_ref, col));
        }

        if (expr->kind == LP_EXPR_BINARY_OP
            && expr->u.binary.op == LP_OP_AND) {
            LpNode *l = rewrite_on_expr(expr->u.binary.left, forward,
                                         prev_ref, curr_ref);
            LpNode *r = rewrite_on_expr(expr->u.binary.right, forward,
                                         prev_ref, curr_ref);
            return make_binop(arena_, LP_OP_AND, l, r);
        }

        if (expr->kind == LP_EXPR_BINARY_OP
            && expr->u.binary.op == LP_OP_EQ) {
            // ON L = R: L names the column on the LEFT side of the
            // arrow; R names the column on the RIGHT side. The arrow
            // direction (forward / reverse) determines which side is
            // the child and which is the parent, but the L→left,
            // R→right mapping is invariant.
            //   Forward  (c -> orders): prev=c=left, curr=orders=right
            //                           emit curr.R = prev.L
            //   Reverse  (o <- vendors): prev=o=left, curr=vendors=right
            //                            emit prev.L = curr.R
            LpNode *L = expr->u.binary.left;
            LpNode *R = expr->u.binary.right;
            const char *Lcol = (L && L->kind == LP_EXPR_COLUMN_REF)
                                  ? L->u.column_ref.column : nullptr;
            const char *Rcol = (R && R->kind == LP_EXPR_COLUMN_REF)
                                  ? R->u.column_ref.column : nullptr;
            if (Lcol && Rcol) {
                if (forward)
                    return make_binop(arena_, LP_OP_EQ,
                        make_column_ref2(arena_, curr_ref, Rcol),
                        make_column_ref2(arena_, prev_ref, Lcol));
                else
                    return make_binop(arena_, LP_OP_EQ,
                        make_column_ref2(arena_, prev_ref, Lcol),
                        make_column_ref2(arena_, curr_ref, Rcol));
            }
        }

        return expr;  // fallback: leave as-is
    }

    // SELECT-level handling: join path expansion, singular → LIMIT 1,
    // deep projection wrapping. The from_first flag is also cleared
    // here because canonical unparser emits standard SELECT-FROM order.
    LpNode *rewrite_select(LpNode *node) {
        node->u.select.sqldeep_from_first = 0;

        // Expand a sqldeep join path in the FROM clause into a
        // standard FROM_TABLE / JOIN_CLAUSE chain plus an AND-ed
        // start-correlation predicate added to the WHERE clause.
        if (node->u.select.from
            && node->u.select.from->kind == LP_SQLDEEP_JOIN_PATH) {
            LpNode *jp = node->u.select.from;
            LpNode *extra_where = nullptr;
            LpNode *chain = rewrite_join_path(jp, &extra_where);
            node->u.select.from = chain;
            if (extra_where) {
                node->u.select.where = node->u.select.where
                    ? make_binop(arena_, LP_OP_AND,
                                  extra_where, node->u.select.where)
                    : extra_where;
            }
        }

        bool was_singular = node->u.select.sqldeep_singular;

        // SELECT/1 → LIMIT 1 (unless a LIMIT is already specified).
        if (was_singular) {
            node->u.select.sqldeep_singular = 0;
            if (!node->u.select.limit) {
                node->u.select.limit = make_limit(arena_, 1);
            }
        }

        // SELECT/1 [single_elem] FROM t → SELECT single_elem FROM t LIMIT 1.
        // The single-element array literal already became fn_array(elem) in
        // the post-order walk; unwrap it back to bare `elem` when singular.
        if (was_singular
            && node->u.select.result_columns.count == 1) {
            LpNode *rc = node->u.select.result_columns.items[0];
            LpNode *proj = (rc && rc->kind == LP_RESULT_COLUMN)
                              ? rc->u.result_column.expr : rc;
            if (proj && proj->kind == LP_EXPR_FUNCTION
                && proj->u.function.name
                && std::strcmp(proj->u.function.name, fn_array()) == 0
                && proj->u.function.args.count == 1) {
                LpNode *elem = proj->u.function.args.items[0];
                if (rc && rc->kind == LP_RESULT_COLUMN)
                    rc->u.result_column.expr = elem;
                else
                    node->u.select.result_columns.items[0] = elem;
            }
        }

        // Deep-projection wrapping. The rules (mirroring sqldeep):
        //
        //   Array projection [...] — ALWAYS wraps in fn_group_array,
        //   regardless of nesting. Single-element arrays unwrap to
        //   the bare element first; multi-element wrap the whole
        //   fn_array(...) call.
        //
        //   Object projection {...} — wraps only when the SELECT is a
        //   value subquery in an "aggregating" context: parent is
        //   LP_EXPR_SUBQUERY whose parent is LP_SQLDEEP_FIELD or
        //   LP_EXPR_SQLDEEP_ARRAY or LP_EXPR_IN.
        //
        //   Singular (/1) — never wrap, no group_array. The singular
        //   array-element unwrap already happened above.
        //
        // Scalar-subquery contexts (function args, WHERE comparisons,
        // arithmetic, EXISTS, etc.) do NOT wrap.

        if (node->u.select.limit) return node;  // singular / explicit LIMIT
        if (node->u.select.result_columns.count != 1) return node;

        LpNode *rc = node->u.select.result_columns.items[0];
        LpNode *proj = (rc && rc->kind == LP_RESULT_COLUMN)
                          ? rc->u.result_column.expr : rc;
        if (!proj || proj->kind != LP_EXPR_FUNCTION) return node;
        const char *pname = proj->u.function.name;
        if (!pname) return node;

        bool is_obj = std::strcmp(pname, fn_object()) == 0;
        bool is_arr = std::strcmp(pname, fn_array()) == 0;
        bool is_xml = std::strcmp(pname, "xml_element") == 0
                    || std::strcmp(pname, "xml_element_jsx") == 0
                    || std::strcmp(pname, "xml_element_jsonml") == 0;
        if (!is_obj && !is_arr && !is_xml) return node;

        // Helper: set the projection back.
        auto replace_projection = [&](LpNode *new_expr) {
            if (rc && rc->kind == LP_RESULT_COLUMN)
                rc->u.result_column.expr = new_expr;
            else
                node->u.select.result_columns.items[0] = new_expr;
        };

        // XML projection in a value-subquery whose grandparent is an
        // XML element (i.e. <ul>{SELECT <li/> FROM t}</ul>) gets
        // wrapped in the corresponding {xml,jsx,jsonml}_agg helper so
        // rows aggregate into one XML fragment.
        if (is_xml) {
            LpNode *parent = node->parent;
            if (!parent || parent->kind != LP_EXPR_SUBQUERY) return node;
            LpNode *gp = parent->parent;
            if (!gp || gp->kind != LP_EXPR_SQLDEEP_XML) return node;
            const char *agg = "xml_agg";
            if (std::strcmp(pname, "xml_element_jsx") == 0)    agg = "jsx_agg";
            if (std::strcmp(pname, "xml_element_jsonml") == 0) agg = "jsonml_agg";
            replace_projection(make_function(arena_, agg, {proj}));
            return node;
        }

        if (is_obj) {
            // Object wrap fires when the SELECT is a value-subquery in
            // an aggregating sqldeep context (object field value, array
            // element, IN-list value). LP_EXPR_IN holds its inner
            // select directly without an LP_EXPR_SUBQUERY wrapper, so
            // both paths are checked.
            LpNode *parent = node->parent;
            if (!parent) return node;
            bool wrap = false;
            if (parent->kind == LP_EXPR_IN) {
                wrap = true;
            } else if (parent->kind == LP_EXPR_SUBQUERY) {
                LpNode *gp = parent->parent;
                if (gp && (gp->kind == LP_SQLDEEP_FIELD
                        || gp->kind == LP_EXPR_SQLDEEP_ARRAY
                        || gp->kind == LP_EXPR_IN)) {
                    wrap = true;
                }
            }
            if (!wrap) return node;
            replace_projection(wrap_group_array(node, proj));
            return node;
        }

        // Array projection: unwrap single-element; wrap in group_array.
        LpNode *inner = (proj->u.function.args.count == 1)
                          ? proj->u.function.args.items[0] : proj;
        replace_projection(wrap_group_array(node, inner));
        return node;
    }
};

// ── End-to-end pipeline ──────────────────────────────────────────────

// True when a SELECT is exactly one projection expression with no
// clauses — the shape produced by wrapping a bare expression as
// `SELECT <input>`. Anything richer means the wrap absorbed a
// statement-shaped fragment and must not be treated as success.
// Compounds are LP_COMPOUND_SELECT (not LP_STMT_SELECT), so they
// fail the kind check and are never unwrapped.
static bool is_bare_expr_select(const LpNode *sel) {
    if (!sel || sel->kind != LP_STMT_SELECT) return false;
    const auto& s = sel->u.select;
    if (s.result_columns.count != 1) return false;
    if (s.from || s.where || s.having || s.limit || s.with
        || s.sqldeep_recurse)
        return false;
    if (s.group_by.count || s.order_by.count || s.window_defs.count)
        return false;
    if (s.distinct || s.sqldeep_singular || s.sqldeep_from_first)
        return false;
    return true;
}

static Error make_parse_error(const char *msg) {
    std::string m = msg ? msg : "parse error";
    int line = 0, col = 0;
    (void)std::sscanf(m.c_str(), "%d:%d", &line, &col);
    return Error(m, line, col);
}

std::string transpile_impl(const std::string& input,
                            const std::vector<ForeignKey>* fks,
                            Backend backend) {
    arena_t *arena = arena_create(64 * 1024);
    if (!arena) throw Error("out of memory", 0, 0);

    // Try to parse as a sequence of statements. If that fails, the
    // input may be a bare expression — sqldeep historically accepted
    // those (e.g. `<div/>`, `{a, b}`) directly. Wrap it as a one-
    // column SELECT, transform, then strip the SELECT framing so the
    // caller still sees just the expression.
    const char *parse_err = nullptr;
    LpNodeList *stmts = lp_parse_all(input.c_str(), arena, &parse_err);
    bool bare_expr = false;
    std::string bare_parse_err; // copy — arena may hold the original
    if (!stmts) {
        bare_parse_err = parse_err ? parse_err : "parse error";
        std::string wrapped = "SELECT " + input;
        const char *err2 = nullptr;
        stmts = lp_parse_all(wrapped.c_str(), arena, &err2);
        if (!stmts) {
            arena_destroy(arena);
            throw make_parse_error(
                parse_err ? parse_err : (err2 ? err2 : "parse error"));
        }
        bare_expr = true;
    }

    // Rename "?" placeholders to ordered sentinels so we can verify the
    // transform preserves their order before handing SQL back (restored
    // to "?" after the check). See mark_positional_params.
    int pos_param_count = mark_positional_params(stmts, arena);

    FkIndex fk_index;
    if (fks) fk_index = build_fk_index(*fks);

    try {
        Transformer t(arena, backend, fks ? &fk_index : nullptr);
        for (int i = 0; i < stmts->count; i++) {
            stmts->items[i] = t.transform(stmts->items[i]);
            if (stmts->items[i]) lp_fix_parents(stmts->items[i]);
        }
    } catch (...) {
        arena_destroy(arena);
        throw;
    }

    std::string out;
    if (bare_expr) {
        // Only unwrap a pure single-expression SELECT. Multi-column,
        // FROM/WHERE/compound, etc. mean the wrap absorbed a
        // statement-shaped fragment — fail closed with the original
        // parse error rather than returning empty or clause-stripped SQL.
        LpNode *sel = (stmts->count == 1) ? stmts->items[0] : nullptr;
        LpNode *expr = nullptr;
        if (is_bare_expr_select(sel)) {
            LpNode *rc = sel->u.select.result_columns.items[0];
            expr = (rc && rc->kind == LP_RESULT_COLUMN)
                       ? rc->u.result_column.expr : rc;
        }
        if (!expr) {
            arena_destroy(arena);
            throw make_parse_error(bare_parse_err.c_str());
        }
        char *sql = lp_ast_to_sql(expr, arena);
        if (!sql) {
            arena_destroy(arena);
            throw Error("internal: unparse failed", 0, 0);
        }
        out = sql;
    } else {
        for (int i = 0; i < stmts->count; i++) {
            if (i > 0) out += "; ";
            char *sql = lp_ast_to_sql(stmts->items[i], arena);
            if (!sql) {
                arena_destroy(arena);
                throw Error("internal: unparse failed", 0, 0);
            }
            out += sql;
        }
    }

    arena_destroy(arena);

    // Verify "?" order survived the rewrite and restore the placeholders
    // (throws if a rewrite reordered them). The arena is already gone;
    // this works purely on the output string.
    restore_positional_params(out, pos_param_count);

    // Bare-expression wrap must never succeed with empty SQL
    // (ENT-003 / T7.3). Comment-only inputs legitimately unparse to ""
    // on the normal statement path and are excluded here.
    if (bare_expr && out.empty())
        throw Error("internal: empty transpile output", 0, 0);
    return out;
}

} // namespace

// ── Public C++ API ──────────────────────────────────────────────────

std::string transpile(const std::string& input) {
    return transpile_impl(input, nullptr, Backend::sqlite);
}

std::string transpile(const std::string& input,
                       const std::vector<ForeignKey>& fks) {
    return transpile_impl(input, &fks, Backend::sqlite);
}

std::string transpile(const std::string& input, Backend backend) {
    return transpile_impl(input, nullptr, backend);
}

std::string transpile(const std::string& input,
                       const std::vector<ForeignKey>& fks,
                       Backend backend) {
    return transpile_impl(input, &fks, backend);
}

} // namespace sqldeep

// ── C API bridge ────────────────────────────────────────────────────

namespace {

char *sqldeep_dup_str(const std::string& s) {
    char *p = static_cast<char*>(std::malloc(s.size() + 1));
    if (p) std::memcpy(p, s.c_str(), s.size() + 1);
    return p;
}

void sqldeep_set_error(char** err_msg, int* err_line, int* err_col,
               const sqldeep::Error& e) {
    if (err_msg)  *err_msg = sqldeep_dup_str(e.what());
    if (err_line) *err_line = e.line();
    if (err_col)  *err_col = e.col();
}

void set_error_msg(char** err_msg, int* err_line, int* err_col,
                   const char* msg) {
    if (err_msg)  *err_msg = sqldeep_dup_str(msg);
    if (err_line) *err_line = 0;
    if (err_col)  *err_col = 0;
}

void sqldeep_clear_error(char** err_msg, int* err_line, int* err_col) {
    if (err_msg)  *err_msg = nullptr;
    if (err_line) *err_line = 0;
    if (err_col)  *err_col = 0;
}

sqldeep::Backend to_backend(sqldeep_backend b) {
    switch (b) {
        case SQLDEEP_POSTGRES:       return sqldeep::Backend::postgres;
        case SQLDEEP_SQLITE_VANILLA: return sqldeep::Backend::sqlite_vanilla;
        default:                     return sqldeep::Backend::sqlite;
    }
}

std::vector<sqldeep::ForeignKey> to_cpp_fks(const sqldeep_foreign_key* fks,
                                              int fk_count) {
    std::vector<sqldeep::ForeignKey> cpp_fks;
    cpp_fks.reserve(fk_count);
    for (int i = 0; i < fk_count; ++i) {
        sqldeep::ForeignKey fk;
        fk.from_table = fks[i].from_table;
        fk.to_table   = fks[i].to_table;
        fk.columns.reserve(fks[i].column_count);
        for (int j = 0; j < fks[i].column_count; ++j) {
            fk.columns.push_back({
                fks[i].columns[j].from_column,
                fks[i].columns[j].to_column,
            });
        }
        cpp_fks.push_back(std::move(fk));
    }
    return cpp_fks;
}

} // namespace

extern "C" {

char* sqldeep_transpile(const char* input,
                        char** err_msg, int* err_line, int* err_col) {
    return sqldeep_transpile_backend(input, SQLDEEP_SQLITE,
                                      err_msg, err_line, err_col);
}

char* sqldeep_transpile_fk(const char* input,
                           const sqldeep_foreign_key* fks, int fk_count,
                           char** err_msg, int* err_line, int* err_col) {
    return sqldeep_transpile_fk_backend(input, SQLDEEP_SQLITE, fks, fk_count,
                                         err_msg, err_line, err_col);
}

char* sqldeep_transpile_backend(const char* input,
                                sqldeep_backend backend,
                                char** err_msg, int* err_line, int* err_col) {
    sqldeep_clear_error(err_msg, err_line, err_col);
    if (!input) {
        set_error_msg(err_msg, err_line, err_col, "NULL input");
        return nullptr;
    }
    try {
        return sqldeep_dup_str(sqldeep::transpile(input, to_backend(backend)));
    } catch (const sqldeep::Error& e) {
        sqldeep_set_error(err_msg, err_line, err_col, e);
        return nullptr;
    } catch (const std::exception& e) {
        set_error_msg(err_msg, err_line, err_col, e.what());
        return nullptr;
    } catch (...) {
        set_error_msg(err_msg, err_line, err_col, "unknown error");
        return nullptr;
    }
}

char* sqldeep_transpile_fk_backend(const char* input,
                                   sqldeep_backend backend,
                                   const sqldeep_foreign_key* fks, int fk_count,
                                   char** err_msg, int* err_line, int* err_col) {
    sqldeep_clear_error(err_msg, err_line, err_col);
    if (!input) {
        set_error_msg(err_msg, err_line, err_col, "NULL input");
        return nullptr;
    }
    try {
        auto cpp_fks = to_cpp_fks(fks, fk_count);
        return sqldeep_dup_str(sqldeep::transpile(input, cpp_fks, to_backend(backend)));
    } catch (const sqldeep::Error& e) {
        sqldeep_set_error(err_msg, err_line, err_col, e);
        return nullptr;
    } catch (const std::exception& e) {
        set_error_msg(err_msg, err_line, err_col, e.what());
        return nullptr;
    } catch (...) {
        set_error_msg(err_msg, err_line, err_col, "unknown error");
        return nullptr;
    }
}

const char* sqldeep_version(void) {
    return SQLDEEP_VERSION;
}

void sqldeep_free(void* ptr) {
    std::free(ptr);
}

} // extern "C"

// ── sqldeep_xml (XML runtime for SQLite) ───────────────────────
// Source: vendor/src/sqldeep_xml.c

extern "C" {
// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0
//
// SQLite runtime implementations of xml_element, xml_attrs, and xml_agg.
//
// BLOB protocol: all XML output is returned as BLOB so xml_element can
// distinguish "already-XML" children (pass through) from plain TEXT
// (which must be escaped).  The caller uses CAST(... AS TEXT) to
// convert the final result back to a string.


#include <limits.h>
#include <string.h>
#include <stdint.h>

static int is_xml_blob(sqlite3_value *v) {
    return sqlite3_value_type(v) == SQLITE_BLOB;
}

/* Tag / attr-name / JSON-key slots must not crash on SQL NULL.
   Returns 1 and sets *out on success; on NULL, reports an error and
   returns 0. */
static int require_text(sqlite3_context *ctx, sqlite3_value *v,
                        const char *what, const char **out) {
    if (sqlite3_value_type(v) == SQLITE_NULL) {
        char buf[96];
        sqlite3_snprintf(sizeof(buf), buf, "NULL %s", what);
        sqlite3_result_error(ctx, buf, -1);
        return 0;
    }
    const char *s = (const char *)sqlite3_value_text(v);
    if (!s) {
        char buf[96];
        sqlite3_snprintf(sizeof(buf), buf, "NULL %s", what);
        sqlite3_result_error(ctx, buf, -1);
        return 0;
    }
    *out = s;
    return 1;
}

// ── Escaping helpers ────────────────────────────────────────────────

static int xml_escaped_len(const char *s) {
    size_t n = 0;
    for (; *s; ++s) {
        switch (*s) {
        case '<': n += 4; break;
        case '>': n += 4; break;
        case '&': n += 5; break;
        default:  n++; break;
        }
        if (n > (size_t)INT_MAX) return -1;
    }
    return (int)n;
}

/* Attribute values also escape '"'; text content does not. */
static int xml_attr_escaped_len(const char *s) {
    size_t n = 0;
    for (; *s; ++s) {
        switch (*s) {
        case '"': n += 6; break; /* &quot; */
        case '<': n += 4; break;
        case '>': n += 4; break;
        case '&': n += 5; break;
        default:  n++; break;
        }
        if (n > (size_t)INT_MAX) return -1;
    }
    return (int)n;
}

static void xml_escape_text_to(const char *s, char *out, int *pos) {
    for (; *s; ++s) {
        switch (*s) {
        case '<': memcpy(out + *pos, "&lt;", 4); *pos += 4; break;
        case '>': memcpy(out + *pos, "&gt;", 4); *pos += 4; break;
        case '&': memcpy(out + *pos, "&amp;", 5); *pos += 5; break;
        default:  out[*pos] = *s; (*pos)++; break;
        }
    }
}

// ── xml_attrs(name1, value1, name2, value2, ...) ────────────────────

static void sd_xml_attrs(sqlite3_context *ctx, int argc,
                          sqlite3_value **argv) {
    int i, len = 0;
    if (argc % 2 != 0) {
        sqlite3_result_error(ctx, "xml_attrs requires even number of args", -1);
        return;
    }
    for (i = 0; i < argc; i += 2) {
        const char *name, *val;
        if (sqlite3_value_type(argv[i + 1]) == SQLITE_NULL) continue;
        if (!require_text(ctx, argv[i], "attribute name", &name)) return;
        /* sqldeep_json('true') / sqldeep_json('false') = boolean BLOB */
        if (sqlite3_value_type(argv[i + 1]) == SQLITE_BLOB) {
            int blen = sqlite3_value_bytes(argv[i + 1]);
            const char *b = (const char *)sqlite3_value_blob(argv[i + 1]);
            if (blen == 5 && memcmp(b, "false", 5) == 0) continue;
            /* true → bare attribute name */
            len += 1 + (int)strlen(name);
            continue;
        }
        len += 1; /* space */
        len += (int)strlen(name);
        val = (const char *)sqlite3_value_text(argv[i + 1]);
        if (!val) val = "";
        /* three structural bytes for ="" plus escaped value */
        {
            int elen = xml_attr_escaped_len(val);
            if (elen < 0) { sqlite3_result_error_toobig(ctx); return; }
            len += 3 + elen;
        }
    }
    char *out = (char *)sqlite3_malloc(len + 1);
    if (!out) { sqlite3_result_error_nomem(ctx); return; }
    int pos = 0;
    for (i = 0; i < argc; i += 2) {
        const char *name, *val;
        if (sqlite3_value_type(argv[i + 1]) == SQLITE_NULL) continue;
        if (!require_text(ctx, argv[i], "attribute name", &name)) {
            sqlite3_free(out);
            return;
        }
        /* sqldeep_json('true') / sqldeep_json('false') = boolean BLOB */
        if (sqlite3_value_type(argv[i + 1]) == SQLITE_BLOB) {
            int blen = sqlite3_value_bytes(argv[i + 1]);
            const char *b = (const char *)sqlite3_value_blob(argv[i + 1]);
            if (blen == 5 && memcmp(b, "false", 5) == 0) continue;
            /* true (or any other JSON BLOB) → bare attribute name */
            out[pos++] = ' ';
            memcpy(out + pos, name, strlen(name));
            pos += (int)strlen(name);
            continue;
        }
        val = (const char *)sqlite3_value_text(argv[i + 1]);
        if (!val) val = "";
        out[pos++] = ' ';
        memcpy(out + pos, name, strlen(name));
        pos += (int)strlen(name);
        out[pos++] = '=';
        out[pos++] = '"';
        for (const char *p = val; *p; ++p) {
            switch (*p) {
            case '"': memcpy(out + pos, "&quot;", 6); pos += 6; break;
            case '<': memcpy(out + pos, "&lt;", 4); pos += 4; break;
            case '>': memcpy(out + pos, "&gt;", 4); pos += 4; break;
            case '&': memcpy(out + pos, "&amp;", 5); pos += 5; break;
            default:  out[pos++] = *p; break;
            }
        }
        out[pos++] = '"';
    }
    out[pos] = '\0';
    sqlite3_result_blob(ctx, out, pos, sqlite3_free);
}

// ── xml_element(tag, [attrs], ...children) ──────────────────────────

static void sd_xml_element(sqlite3_context *ctx, int argc,
                            sqlite3_value **argv) {
    if (argc < 1) {
        sqlite3_result_error(ctx, "xml_element requires at least 1 arg", -1);
        return;
    }
    const char *tag;
    if (!require_text(ctx, argv[0], "tag", &tag)) return;
    int taglen = (int)strlen(tag);
    int self_closing = (taglen > 0 && tag[taglen - 1] == '/');
    if (self_closing) taglen--; /* strip trailing '/' from tag name */
    const char *attrs = "";
    int attrslen = 0;
    int child_start = 1;

    if (argc > 1 && is_xml_blob(argv[1])) {
        const char *a = (const char *)sqlite3_value_blob(argv[1]);
        int alen = sqlite3_value_bytes(argv[1]);
        if (alen > 0 && a[0] == ' ') {
            attrs = a;
            attrslen = alen;
            child_start = 2;
        }
    }

    int has_children = 0;
    int children_len = 0;
    for (int i = child_start; i < argc; ++i) {
        if (sqlite3_value_type(argv[i]) == SQLITE_NULL) continue;
        has_children = 1;
        if (is_xml_blob(argv[i])) {
            children_len += sqlite3_value_bytes(argv[i]);
        } else {
            const char *c = (const char *)sqlite3_value_text(argv[i]);
            children_len += xml_escaped_len(c);
        }
    }

    /* <tag attrs> children </tag> or <tag attrs/> + NUL */
    int outlen = 1 + taglen + attrslen +
                 (self_closing ? 2
                  : has_children ? 1 + children_len + 2 + taglen + 1
                  : 1 + 2 + taglen + 1) + 1;
    char *out = (char *)sqlite3_malloc(outlen);
    if (!out) { sqlite3_result_error_nomem(ctx); return; }
    int pos = 0;
    out[pos++] = '<';
    memcpy(out + pos, tag, taglen); pos += taglen;
    memcpy(out + pos, attrs, attrslen); pos += attrslen;

    if (self_closing) {
        out[pos++] = '/';
        out[pos++] = '>';
    } else if (has_children) {
        out[pos++] = '>';
        for (int i = child_start; i < argc; ++i) {
            if (sqlite3_value_type(argv[i]) == SQLITE_NULL) continue;
            if (is_xml_blob(argv[i])) {
                int blen = sqlite3_value_bytes(argv[i]);
                memcpy(out + pos, sqlite3_value_blob(argv[i]), blen);
                pos += blen;
            } else {
                const char *c = (const char *)sqlite3_value_text(argv[i]);
                xml_escape_text_to(c, out, &pos);
            }
        }
        out[pos++] = '<';
        out[pos++] = '/';
        memcpy(out + pos, tag, taglen); pos += taglen;
        out[pos++] = '>';
    } else {
        out[pos++] = '>';
        out[pos++] = '<';
        out[pos++] = '/';
        memcpy(out + pos, tag, taglen); pos += taglen;
        out[pos++] = '>';
    }
    out[pos] = '\0';
    sqlite3_result_blob(ctx, out, pos, sqlite3_free);
}

// ── xml_agg (aggregate) ─────────────────────────────────────────────

typedef struct XmlAggCtx {
    char *buf;
    int len;
    int cap;
} XmlAggCtx;

static int xml_agg_append(XmlAggCtx *p, const char *s, int n) {
    if (n < 0) return 0;
    if (p->len + n >= p->cap) {
        sqlite3_int64 newcap = ((sqlite3_int64)p->cap + n) * 2 + 64;
        if (newcap > (sqlite3_int64)INT_MAX) return 0;
        char *nb = (char *)sqlite3_realloc(p->buf, (int)newcap);
        if (!nb) return 0;
        p->buf = nb;
        p->cap = (int)newcap;
    }
    memcpy(p->buf + p->len, s, n);
    p->len += n;
    return 1;
}

static void sd_xml_agg_step(sqlite3_context *ctx, int argc,
                             sqlite3_value **argv) {
    (void)argc;
    if (sqlite3_value_type(argv[0]) == SQLITE_NULL) return;
    XmlAggCtx *p = (XmlAggCtx *)sqlite3_aggregate_context(ctx, sizeof(*p));
    if (!p) return;
    if (is_xml_blob(argv[0])) {
        int blen = sqlite3_value_bytes(argv[0]);
        if (!xml_agg_append(p, (const char *)sqlite3_value_blob(argv[0]), blen)) {
            sqlite3_result_error_nomem(ctx);
            return;
        }
    } else {
        const char *v = (const char *)sqlite3_value_text(argv[0]);
        if (!v) return;
        for (const char *c = v; *c; ++c) {
            int ok = 1;
            switch (*c) {
            case '<': ok = xml_agg_append(p, "&lt;", 4); break;
            case '>': ok = xml_agg_append(p, "&gt;", 4); break;
            case '&': ok = xml_agg_append(p, "&amp;", 5); break;
            default:  ok = xml_agg_append(p, c, 1); break;
            }
            if (!ok) { sqlite3_result_error_nomem(ctx); return; }
        }
    }
}

static void sd_xml_agg_final(sqlite3_context *ctx) {
    XmlAggCtx *p = (XmlAggCtx *)sqlite3_aggregate_context(ctx, 0);
    if (!p || !p->buf || p->len == 0) {
        sqlite3_result_blob(ctx, "", 0, SQLITE_STATIC);
        return;
    }
    sqlite3_result_blob(ctx, p->buf, p->len, sqlite3_free);
}

// ── JSON string escaping helper ──────────────────────────────────────

static int json_escaped_len(const char *s, int n) {
    size_t len = 0;
    for (int i = 0; i < n; ++i) {
        unsigned char c = (unsigned char)s[i];
        switch (c) {
        case '"': case '\\': len += 2; break;
        case '\b': case '\f': case '\n': case '\r': case '\t': len += 2; break;
        default:
            if (c < 0x20) len += 6; /* \uXXXX */
            else len++;
            break;
        }
        if (len > (size_t)INT_MAX) return -1;
    }
    return (int)len;
}

static void json_escape_to(const char *s, int n, char *out, int *pos) {
    static const char hex[] = "0123456789abcdef";
    for (int i = 0; i < n; ++i) {
        unsigned char c = (unsigned char)s[i];
        switch (c) {
        case '"':  out[(*pos)++] = '\\'; out[(*pos)++] = '"'; break;
        case '\\': out[(*pos)++] = '\\'; out[(*pos)++] = '\\'; break;
        case '\b': out[(*pos)++] = '\\'; out[(*pos)++] = 'b'; break;
        case '\f': out[(*pos)++] = '\\'; out[(*pos)++] = 'f'; break;
        case '\n': out[(*pos)++] = '\\'; out[(*pos)++] = 'n'; break;
        case '\r': out[(*pos)++] = '\\'; out[(*pos)++] = 'r'; break;
        case '\t': out[(*pos)++] = '\\'; out[(*pos)++] = 't'; break;
        default:
            if (c < 0x20) {
                out[(*pos)++] = '\\'; out[(*pos)++] = 'u';
                out[(*pos)++] = '0'; out[(*pos)++] = '0';
                out[(*pos)++] = hex[c >> 4]; out[(*pos)++] = hex[c & 0xf];
            } else {
                out[(*pos)++] = (char)c;
            }
            break;
        }
    }
}

// ── BLOB helpers for JSONML/JSX ────────────────────────────────────
//
// Like XML mode, JSONML/JSX functions return BLOB to distinguish
// structured output from plain text.  JSONML BLOBs start with '[',
// attrs BLOBs with '{'.  XML BLOBs start with '<'.  Custom JSON
// functions (sqldeep_json_object, sqldeep_json_array) inspect BLOBs:
// '<' → XML (quote as string); '['/'{' → JSON (inline raw).

// ── xml_attrs_jsonml(name1, value1, name2, value2, ...) ─────────────

static void sd_xml_attrs_jsonml(sqlite3_context *ctx, int argc,
                                 sqlite3_value **argv) {
    int i, len = 2; /* {} */
    int nattrs = 0;
    if (argc % 2 != 0) {
        sqlite3_result_error(ctx, "xml_attrs_jsonml requires even number of args", -1);
        return;
    }
    for (i = 0; i < argc; i += 2) {
        const char *name, *val;
        int namelen, vallen;
        if (sqlite3_value_type(argv[i + 1]) == SQLITE_NULL) continue;
        if (!require_text(ctx, argv[i], "attribute name", &name)) return;
        nattrs++;
        namelen = (int)strlen(name);
        val = (const char *)sqlite3_value_text(argv[i + 1]);
        if (!val) val = "";
        vallen = (int)strlen(val);
        len += 2 + json_escaped_len(name, namelen); /* "name" */
        len += 1; /* : */
        len += 2 + json_escaped_len(val, vallen);   /* "val" */
    }
    if (nattrs > 1) len += nattrs - 1; /* commas */
    char *out = (char *)sqlite3_malloc(len + 1);
    if (!out) { sqlite3_result_error_nomem(ctx); return; }
    int pos = 0;
    int written = 0;
    out[pos++] = '{';
    for (i = 0; i < argc; i += 2) {
        const char *name, *val;
        int namelen, vallen;
        if (sqlite3_value_type(argv[i + 1]) == SQLITE_NULL) continue;
        if (written++ > 0) out[pos++] = ',';
        if (!require_text(ctx, argv[i], "attribute name", &name)) {
            sqlite3_free(out);
            return;
        }
        namelen = (int)strlen(name);
        val = (const char *)sqlite3_value_text(argv[i + 1]);
        if (!val) val = "";
        vallen = (int)strlen(val);
        out[pos++] = '"';
        json_escape_to(name, namelen, out, &pos);
        out[pos++] = '"';
        out[pos++] = ':';
        out[pos++] = '"';
        json_escape_to(val, vallen, out, &pos);
        out[pos++] = '"';
    }
    out[pos++] = '}';
    out[pos] = '\0';
    sqlite3_result_blob(ctx, out, pos, sqlite3_free);
}

// ── xml_element_jsonml(tag, [attrs], ...children) ───────────────────

static void sd_xml_element_jsonml(sqlite3_context *ctx, int argc,
                                   sqlite3_value **argv) {
    if (argc < 1) {
        sqlite3_result_error(ctx, "xml_element_jsonml requires at least 1 arg", -1);
        return;
    }
    const char *tag;
    if (!require_text(ctx, argv[0], "tag", &tag)) return;
    int taglen = (int)strlen(tag);
    if (taglen > 0 && tag[taglen - 1] == '/') taglen--; /* strip void marker */
    int child_start = 1;
    const char *attrs = NULL;
    int attrslen = 0;

    /* Detect attrs BLOB: starts with '{' */
    if (argc > 1 && is_xml_blob(argv[1])) {
        const char *a = (const char *)sqlite3_value_blob(argv[1]);
        int alen = sqlite3_value_bytes(argv[1]);
        if (alen > 0 && a[0] == '{') {
            attrs = a;
            attrslen = alen;
            child_start = 2;
        }
    }

    /* Calculate output length: ["tag",{attrs},children...] */
    int len = 1; /* [ */
    len += 2 + json_escaped_len(tag, taglen); /* "tag" */
    if (attrs) {
        len += 1 + attrslen; /* ,{attrs} */
    }
    for (int i = child_start; i < argc; ++i) {
        if (sqlite3_value_type(argv[i]) == SQLITE_NULL) continue;
        if (is_xml_blob(argv[i])) {
            int blen = sqlite3_value_bytes(argv[i]);
            if (blen == 0) continue; /* empty agg result */
            len += 1 + blen; /* comma + raw JSONML */
        } else {
            /* Text — JSON string */
            const char *c = (const char *)sqlite3_value_text(argv[i]);
            int clen = (int)strlen(c);
            len += 1 + 2 + json_escaped_len(c, clen); /* comma + "..." */
        }
    }
    len += 1; /* ] */

    char *out = (char *)sqlite3_malloc(len + 1);
    if (!out) { sqlite3_result_error_nomem(ctx); return; }
    int pos = 0;
    out[pos++] = '[';
    out[pos++] = '"';
    json_escape_to(tag, taglen, out, &pos);
    out[pos++] = '"';
    if (attrs) {
        out[pos++] = ',';
        memcpy(out + pos, attrs, attrslen);
        pos += attrslen;
    }
    for (int i = child_start; i < argc; ++i) {
        if (sqlite3_value_type(argv[i]) == SQLITE_NULL) continue;
        if (is_xml_blob(argv[i])) {
            int blen = sqlite3_value_bytes(argv[i]);
            if (blen == 0) continue;
            out[pos++] = ',';
            memcpy(out + pos, sqlite3_value_blob(argv[i]), blen);
            pos += blen;
        } else {
            const char *c = (const char *)sqlite3_value_text(argv[i]);
            int clen = (int)strlen(c);
            out[pos++] = ',';
            out[pos++] = '"';
            json_escape_to(c, clen, out, &pos);
            out[pos++] = '"';
        }
    }
    out[pos++] = ']';
    out[pos] = '\0';
    sqlite3_result_blob(ctx, out, pos, sqlite3_free);
}

// ── jsonml_agg (aggregate) ──────────────────────────────────────────
// Collects JSONML fragments as comma-separated bytes in a BLOB.

static void sd_jsonml_agg_step(sqlite3_context *ctx, int argc,
                                sqlite3_value **argv) {
    (void)argc;
    if (sqlite3_value_type(argv[0]) == SQLITE_NULL) return;
    XmlAggCtx *p = (XmlAggCtx *)sqlite3_aggregate_context(ctx, sizeof(*p));
    if (!p) return;
    if (p->len > 0) {
        if (!xml_agg_append(p, ",", 1)) {
            sqlite3_result_error_nomem(ctx);
            return;
        }
    }
    if (is_xml_blob(argv[0])) {
        int blen = sqlite3_value_bytes(argv[0]);
        if (!xml_agg_append(p, (const char *)sqlite3_value_blob(argv[0]), blen)) {
            sqlite3_result_error_nomem(ctx);
            return;
        }
    } else {
        /* Text child — emit as JSON string */
        const char *v = (const char *)sqlite3_value_text(argv[0]);
        if (!v) return;
        int vlen = (int)strlen(v);
        int jel = json_escaped_len(v, vlen);
        if (jel < 0) { sqlite3_result_error_toobig(ctx); return; }
        int elen = 2 + jel;
        /* Ensure capacity and write directly */
        if (p->len + elen >= p->cap) {
            sqlite3_int64 newcap = ((sqlite3_int64)p->cap + elen) * 2 + 64;
            if (newcap > (sqlite3_int64)INT_MAX) {
                sqlite3_result_error_nomem(ctx);
                return;
            }
            char *nb = (char *)sqlite3_realloc(p->buf, (int)newcap);
            if (!nb) {
                sqlite3_result_error_nomem(ctx);
                return;
            }
            p->buf = nb;
            p->cap = (int)newcap;
        }
        p->buf[p->len++] = '"';
        json_escape_to(v, vlen, p->buf, &p->len);
        p->buf[p->len++] = '"';
    }
}

static void sd_jsonml_agg_final(sqlite3_context *ctx) {
    XmlAggCtx *p = (XmlAggCtx *)sqlite3_aggregate_context(ctx, 0);
    if (!p || !p->buf || p->len == 0) {
        sqlite3_result_blob(ctx, "", 0, SQLITE_STATIC);
        return;
    }
    sqlite3_result_blob(ctx, p->buf, p->len, sqlite3_free);
}

// ── xml_attrs_jsx(name1, value1, name2, value2, ...) ──────────────
// Like xml_attrs_jsonml, but values that are JSON BLOBs, INTEGER, or
// FLOAT are emitted as raw JSON values instead of quoted strings.
// This lets sqldeep_json_object(...), numbers, and booleans flow
// through as live values in the JSX attributes object.

/* Return true if the value should be emitted as raw JSON (unquoted).
   BLOBs that don't start with '<' are JSON (inline raw).
   BLOBs starting with '<' are XML (will be quoted as strings). */
static int jsx_is_raw(sqlite3_value *v) {
    int t = sqlite3_value_type(v);
    if (t == SQLITE_INTEGER || t == SQLITE_FLOAT) return 1;
    if (t == SQLITE_BLOB) {
        int blen = sqlite3_value_bytes(v);
        if (blen > 0) {
            const char *b = (const char *)sqlite3_value_blob(v);
            return b[0] != '<'; /* not XML → JSON */
        }
    }
    return 0;
}

static void sd_xml_attrs_jsx(sqlite3_context *ctx, int argc,
                              sqlite3_value **argv) {
    int i, len = 2; /* {} */
    int nattrs = 0;
    if (argc % 2 != 0) {
        sqlite3_result_error(ctx, "xml_attrs_jsx requires even number of args", -1);
        return;
    }
    for (i = 0; i < argc; i += 2) {
        const char *name;
        int namelen, vallen;
        int raw;
        if (sqlite3_value_type(argv[i + 1]) == SQLITE_NULL) continue;
        if (!require_text(ctx, argv[i], "attribute name", &name)) return;
        nattrs++;
        /* Check raw BEFORE sqlite3_value_text (which coerces BLOB→TEXT) */
        raw = jsx_is_raw(argv[i + 1]);
        namelen = (int)strlen(name);
        if (raw && sqlite3_value_type(argv[i + 1]) == SQLITE_BLOB) {
            vallen = sqlite3_value_bytes(argv[i + 1]);
        } else {
            const char *val = (const char *)sqlite3_value_text(argv[i + 1]);
            if (!val) val = "";
            vallen = (int)strlen(val);
        }
        len += 2 + json_escaped_len(name, namelen); /* "name" */
        len += 1; /* : */
        if (raw) {
            len += vallen; /* raw JSON/number */
        } else {
            const char *val = (const char *)sqlite3_value_text(argv[i + 1]);
            if (!val) val = "";
            len += 2 + json_escaped_len(val, vallen); /* "val" */
        }
    }
    if (nattrs > 1) len += nattrs - 1; /* commas */
    char *out = (char *)sqlite3_malloc(len + 1);
    if (!out) { sqlite3_result_error_nomem(ctx); return; }
    int pos = 0;
    int written = 0;
    out[pos++] = '{';
    for (i = 0; i < argc; i += 2) {
        const char *name;
        int namelen, vallen;
        int raw;
        if (sqlite3_value_type(argv[i + 1]) == SQLITE_NULL) continue;
        if (written++ > 0) out[pos++] = ',';
        /* Check raw BEFORE sqlite3_value_text (which coerces BLOB→TEXT) */
        raw = jsx_is_raw(argv[i + 1]);
        if (!require_text(ctx, argv[i], "attribute name", &name)) {
            sqlite3_free(out);
            return;
        }
        namelen = (int)strlen(name);
        out[pos++] = '"';
        json_escape_to(name, namelen, out, &pos);
        out[pos++] = '"';
        out[pos++] = ':';
        if (raw) {
            /* JSON/numeric value — emit raw */
            const char *val;
            if (sqlite3_value_type(argv[i + 1]) == SQLITE_BLOB) {
                val = (const char *)sqlite3_value_blob(argv[i + 1]);
                vallen = sqlite3_value_bytes(argv[i + 1]);
            } else {
                val = (const char *)sqlite3_value_text(argv[i + 1]);
                if (!val) val = "";
                vallen = (int)strlen(val);
            }
            memcpy(out + pos, val, vallen);
            pos += vallen;
        } else {
            /* Plain text value — emit as JSON string */
            const char *val = (const char *)sqlite3_value_text(argv[i + 1]);
            if (!val) val = "";
            vallen = (int)strlen(val);
            out[pos++] = '"';
            json_escape_to(val, vallen, out, &pos);
            out[pos++] = '"';
        }
    }
    out[pos++] = '}';
    out[pos] = '\0';
    sqlite3_result_blob(ctx, out, pos, sqlite3_free);
}

// ── sqldeep_json_object / sqldeep_json_array / sqldeep_json ─────────
//
// Drop-in replacements for json_object/json_array/json that handle BLOB
// values from the sqldeep XML/JSONML/JSX ecosystem.  All return BLOBs
// so structured values survive through views, CTEs, and subqueries.
//
// BLOB discrimination (no SQLite subtypes involved):
//   BLOB starting with '<'  → XML markup, quote as JSON string
//   BLOB not starting with '<' → JSON, inline raw
//   TEXT                     → quote as JSON string
//   INTEGER / FLOAT          → emit as JSON number
//   NULL                     → emit JSON null

/* Append a sqldeep value to a JSON output buffer. */
static void json_append_value(sqlite3_value *v, char *out, int *pos) {
    int t = sqlite3_value_type(v);
    if (t == SQLITE_NULL) {
        memcpy(out + *pos, "null", 4); *pos += 4;
    } else if (t == SQLITE_INTEGER || t == SQLITE_FLOAT) {
        const char *s = (const char *)sqlite3_value_text(v);
        int slen = (int)strlen(s);
        memcpy(out + *pos, s, slen); *pos += slen;
    } else if (t == SQLITE_BLOB) {
        int blen = sqlite3_value_bytes(v);
        const char *b = (const char *)sqlite3_value_blob(v);
        if (blen > 0 && b[0] == '<') {
            /* XML BLOB — quote as JSON string */
            out[(*pos)++] = '"';
            json_escape_to(b, blen, out, pos);
            out[(*pos)++] = '"';
        } else {
            /* JSON BLOB — inline raw */
            memcpy(out + *pos, b, blen); *pos += blen;
        }
    } else {
        /* TEXT — quote as JSON string */
        const char *s = (const char *)sqlite3_value_text(v);
        int slen = (int)strlen(s);
        out[(*pos)++] = '"';
        json_escape_to(s, slen, out, pos);
        out[(*pos)++] = '"';
    }
}

/* Calculate the JSON output length for a value. */
static int json_value_len(sqlite3_value *v) {
    int t = sqlite3_value_type(v);
    if (t == SQLITE_NULL) return 4; /* null */
    if (t == SQLITE_INTEGER || t == SQLITE_FLOAT)
        return (int)strlen((const char *)sqlite3_value_text(v));
    if (t == SQLITE_BLOB) {
        int blen = sqlite3_value_bytes(v);
        const char *b = (const char *)sqlite3_value_blob(v);
        if (blen > 0 && b[0] == '<')
            return 2 + json_escaped_len(b, blen); /* "..." */
        return blen; /* raw JSON */
    }
    /* TEXT */
    {
        const char *s = (const char *)sqlite3_value_text(v);
        int slen = (int)strlen(s);
        return 2 + json_escaped_len(s, slen); /* "..." */
    }
}

/* sqldeep_json_object(key1, val1, key2, val2, ...) */
static void sd_json_object(sqlite3_context *ctx, int argc,
                             sqlite3_value **argv) {
    if (argc % 2 != 0) {
        sqlite3_result_error(ctx, "sqldeep_json_object requires even number of args", -1);
        return;
    }
    int len = 2; /* {} */
    int nfields = 0;
    for (int i = 0; i < argc; i += 2) {
        const char *key;
        if (!require_text(ctx, argv[i], "object key", &key)) return;
        int klen = (int)strlen(key);
        nfields++;
        len += 2 + json_escaped_len(key, klen); /* "key" */
        len += 1; /* : */
        len += json_value_len(argv[i + 1]);
    }
    if (nfields > 1) len += nfields - 1; /* commas */

    char *out = (char *)sqlite3_malloc(len + 1);
    if (!out) { sqlite3_result_error_nomem(ctx); return; }
    int pos = 0;
    out[pos++] = '{';
    for (int i = 0; i < argc; i += 2) {
        if (i > 0) out[pos++] = ',';
        const char *key;
        if (!require_text(ctx, argv[i], "object key", &key)) {
            sqlite3_free(out);
            return;
        }
        int klen = (int)strlen(key);
        out[pos++] = '"';
        json_escape_to(key, klen, out, &pos);
        out[pos++] = '"';
        out[pos++] = ':';
        json_append_value(argv[i + 1], out, &pos);
    }
    out[pos++] = '}';
    out[pos] = '\0';
    sqlite3_result_blob(ctx, out, pos, sqlite3_free);
}

/* sqldeep_json_array(val1, val2, ...) */
static void sd_json_array(sqlite3_context *ctx, int argc,
                            sqlite3_value **argv) {
    int len = 2; /* [] */
    for (int i = 0; i < argc; ++i)
        len += json_value_len(argv[i]);
    if (argc > 1) len += argc - 1; /* commas */

    char *out = (char *)sqlite3_malloc(len + 1);
    if (!out) { sqlite3_result_error_nomem(ctx); return; }
    int pos = 0;
    out[pos++] = '[';
    for (int i = 0; i < argc; ++i) {
        if (i > 0) out[pos++] = ',';
        json_append_value(argv[i], out, &pos);
    }
    out[pos++] = ']';
    out[pos] = '\0';
    sqlite3_result_blob(ctx, out, pos, sqlite3_free);
}

/* sqldeep_json_group_array(val) — aggregate */
/* Collects values into a JSON array, handling BLOBs like sd_json_array. */

static void sd_json_group_array_step(sqlite3_context *ctx, int argc,
                                      sqlite3_value **argv) {
    (void)argc;
    if (sqlite3_value_type(argv[0]) == SQLITE_NULL) return;
    XmlAggCtx *p = (XmlAggCtx *)sqlite3_aggregate_context(ctx, sizeof(*p));
    if (!p) return;
    if (p->len > 0) {
        if (!xml_agg_append(p, ",", 1)) {
            sqlite3_result_error_nomem(ctx);
            return;
        }
    }

    /* Compute the JSON representation and append it. */
    int vlen = json_value_len(argv[0]);
    if (vlen < 0) { sqlite3_result_error_toobig(ctx); return; }
    /* Ensure capacity */
    if (p->len + vlen >= p->cap) {
        sqlite3_int64 newcap = ((sqlite3_int64)p->cap + vlen) * 2 + 64;
        if (newcap > (sqlite3_int64)INT_MAX) {
            sqlite3_result_error_nomem(ctx);
            return;
        }
        char *nb = (char *)sqlite3_realloc(p->buf, (int)newcap);
        if (!nb) {
            sqlite3_result_error_nomem(ctx);
            return;
        }
        p->buf = nb;
        p->cap = (int)newcap;
    }
    json_append_value(argv[0], p->buf, &p->len);
}

static void sd_json_group_array_final(sqlite3_context *ctx) {
    XmlAggCtx *p = (XmlAggCtx *)sqlite3_aggregate_context(ctx, 0);
    if (!p || !p->buf || p->len == 0) {
        sqlite3_result_blob(ctx, "[]", 2, SQLITE_STATIC);
        return;
    }
    /* Wrap in [ ... ] */
    int total = 1 + p->len + 1;
    char *out = (char *)sqlite3_malloc(total + 1);
    if (!out) {
        sqlite3_free(p->buf);
        sqlite3_result_error_nomem(ctx);
        return;
    }
    out[0] = '[';
    memcpy(out + 1, p->buf, p->len);
    out[1 + p->len] = ']';
    out[total] = '\0';
    sqlite3_free(p->buf);
    p->buf = NULL;
    p->len = 0;
    sqlite3_result_blob(ctx, out, total, sqlite3_free);
}

/* sqldeep_json(text) — returns text content as a BLOB so it is
   recognised as structured JSON by other sqldeep functions. */
static void sd_json(sqlite3_context *ctx, int argc, sqlite3_value **argv) {
    (void)argc;
    if (sqlite3_value_type(argv[0]) == SQLITE_NULL) {
        sqlite3_result_null(ctx);
        return;
    }
    const char *s = (const char *)sqlite3_value_text(argv[0]);
    int slen = (int)strlen(s);
    sqlite3_result_blob(ctx, s, slen, SQLITE_TRANSIENT);
}

// ── Public registration ───────────────────────────────────────────���─

int sqldeep_register_sqlite(sqlite3 *db) {
    int rc;
    rc = sqlite3_create_function(db, "xml_element", -1, SQLITE_UTF8,
                                 0, sd_xml_element, 0, 0);
    if (rc != SQLITE_OK) return rc;
    rc = sqlite3_create_function(db, "xml_attrs", -1, SQLITE_UTF8,
                                 0, sd_xml_attrs, 0, 0);
    if (rc != SQLITE_OK) return rc;
    rc = sqlite3_create_function(db, "xml_agg", 1, SQLITE_UTF8,
                                 0, 0, sd_xml_agg_step, sd_xml_agg_final);
    if (rc != SQLITE_OK) return rc;
    /* All functions use pure BLOB protocol — no SQLITE_SUBTYPE needed. */
    rc = sqlite3_create_function(db, "xml_element_jsonml", -1, SQLITE_UTF8,
                                 0, sd_xml_element_jsonml, 0, 0);
    if (rc != SQLITE_OK) return rc;
    rc = sqlite3_create_function(db, "xml_attrs_jsonml", -1, SQLITE_UTF8,
                                 0, sd_xml_attrs_jsonml, 0, 0);
    if (rc != SQLITE_OK) return rc;
    rc = sqlite3_create_function(db, "jsonml_agg", 1, SQLITE_UTF8,
                                 0, 0, sd_jsonml_agg_step, sd_jsonml_agg_final);
    if (rc != SQLITE_OK) return rc;
    rc = sqlite3_create_function(db, "xml_element_jsx", -1, SQLITE_UTF8,
                                 0, sd_xml_element_jsonml, 0, 0);
    if (rc != SQLITE_OK) return rc;
    rc = sqlite3_create_function(db, "xml_attrs_jsx", -1, SQLITE_UTF8,
                                 0, sd_xml_attrs_jsx, 0, 0);
    if (rc != SQLITE_OK) return rc;
    rc = sqlite3_create_function(db, "jsx_agg", 1, SQLITE_UTF8,
                                 0, 0, sd_jsonml_agg_step, sd_jsonml_agg_final);
    if (rc != SQLITE_OK) return rc;
    /* Custom JSON functions — return BLOBs, handle BLOB values from
       XML/JSONML/JSX.  No SQLITE_SUBTYPE needed (pure BLOB protocol). */
    rc = sqlite3_create_function(db, "sqldeep_json", 1, SQLITE_UTF8,
                                 0, sd_json, 0, 0);
    if (rc != SQLITE_OK) return rc;
    rc = sqlite3_create_function(db, "sqldeep_json_object", -1, SQLITE_UTF8,
                                 0, sd_json_object, 0, 0);
    if (rc != SQLITE_OK) return rc;
    rc = sqlite3_create_function(db, "sqldeep_json_array", -1, SQLITE_UTF8,
                                 0, sd_json_array, 0, 0);
    if (rc != SQLITE_OK) return rc;
    rc = sqlite3_create_function(db, "sqldeep_json_group_array", 1,
                                 SQLITE_UTF8,
                                 0, 0, sd_json_group_array_step,
                                 sd_json_group_array_final);
    return rc;
}
} // extern "C"
