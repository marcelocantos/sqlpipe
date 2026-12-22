// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

// sqlift - Declarative SQLite schema migration library

#include "sqlift.h"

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

    // An empty in-memory database to run SQL nobody here wrote: see
    // sqlift_open_scratch.
    static Database scratch();

    Database(Database&& other) noexcept;
    Database& operator=(Database&& other) noexcept;
    Database(const Database&) = delete;
    Database& operator=(const Database&) = delete;

    sqlite3* get() const { return db_; }
    operator sqlite3*() const { return db_; }

    void exec(const std::string& sql);

private:
    Database(sqlite3* owned, bool owns) : db_(owned), owns_(owns) {}

    sqlite3* db_ = nullptr;
    bool owns_ = true;
};

// An empty in-memory database that can run SQL nobody here wrote: no ATTACH
// or DETACH (so no VACUUM INTO), no pragma but a short list, no extension
// loading, no function SQLite would not let an untrusted schema call, no
// object or write outside main, defensive mode, a schema that is not trusted
// to call functions with side effects, and bounds on how much it runs and on
// how long a value or statement may be. Null on failure, with why. The caller closes it.
sqlite3* open_scratch(std::string& why) noexcept;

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
    // Set by a caller on a column of the desired schema: an expression over
    // the table as it was, giving each row already there its value when a
    // migration adds the column. Empty: the rows take the DEFAULT. It is an
    // instruction, not a property of the column, so neither the comparison
    // nor the hash sees it.
    std::string fill;

    bool operator==(const Column& o) const {
        return name == o.name && type == o.type && notnull == o.notnull &&
               default_value == o.default_value && pk == o.pk &&
               collation == o.collation && generated == o.generated &&
               generated_expr == o.generated_expr;
    }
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
    // Columns this op adds whose DEFAULT says something of the moment or the
    // database it is evaluated in, and nothing of a row written before, with
    // no fill given. apply() refuses the op if the table has rows.
    std::vector<std::string> unfilled;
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

// --- Scratch databases ---

namespace {

// The pragmas SQL run in a scratch database may use: the catalogue, read,
// and the settings of the connection's own foreign keys and triggers.
// Anything else (temp_store_directory, which is the whole process's;
// journal_mode; writable_schema; mmap_size) it may not.
bool scratch_pragma(const char* name) {
    static constexpr const char* kAllowed[] = {
        "application_id", "collation_list", "data_version", "database_list",
        "defer_foreign_keys", "encoding", "foreign_key_check", "foreign_key_list",
        "foreign_keys", "function_list", "index_info", "index_list", "index_xinfo",
        "legacy_alter_table", "module_list", "recursive_triggers", "schema_version",
        "table_info", "table_list", "table_xinfo", "user_version",
    };
    if (!name) return false;
    for (const char* allowed : kAllowed) {
        if (sqlite3_stricmp(name, allowed) == 0) return true;
    }
    return false;
}

bool in_main(const char* database) {
    return database && sqlite3_stricmp(database, "main") == 0;
}

// How much a scratch database may run, counted in groups of virtual machine
// instructions: far more than any schema needs, and an end to a query that
// would never finish (a recursive CTE without a limit).
constexpr int kScratchStepGroup = 1000;
constexpr long kScratchStepGroups = 100000;
constexpr const char* kScratchState = "sqlift_scratch";

// The longest string, blob, row or statement a scratch database takes: far
// more than any schema's statement or value, where SQLite's own bound is a
// gigabyte, so a zeroblob() or printf() in a definition cannot ask for one.
constexpr int kScratchLength = 8 << 20;

// SQLite's temporary storage is left as built (a file, by default, which
// SQLite makes, names and deletes itself, and SQL cannot name). In memory
// it would be no safer: what a statement can make is bounded only by the
// run budget times kScratchLength, far more than memory, and the file
// costs disk where memory would end the process.

// What a scratch database holds of its own: what it may still run, and the
// functions SQL run in it may not call.
struct Scratch {
    long budget = kScratchStepGroups;
    std::vector<std::string> denied;

    bool refuses(const char* function) const {
        if (!function) return true;
        for (const auto& name : denied) {
            if (sqlite3_stricmp(name.c_str(), function) == 0) return true;
        }
        return false;
    }
};

// SQL run in a scratch database was written by nobody here, so a function
// it calls, at the top level too, is held to what SQLite holds a function
// in a schema that is not trusted to: one of SQLite's own, unless SQLite
// marks it SQLITE_DIRECTONLY (load_extension, sqlite_log, and what a later
// SQLite adds and marks so); or another marked SQLITE_INNOCUOUS and not
// SQLITE_DIRECTONLY. Anything else the connection has (what an
// application's auto-extension registers: readfile, writefile, edit) is
// refused, every overload of its name, as is a name of SQLite's an
// application registered again. Read from the connection as opened, so the
// list is of what it has. False, with why, if SQLite cannot list them.
bool scratch_refusals(sqlite3* db, std::vector<std::string>& denied, std::string& why) {
    constexpr int kDirectOnly = 0x080000;  // SQLITE_DIRECTONLY
    constexpr int kInnocuous = 0x200000;   // SQLITE_INNOCUOUS
    static_assert(kDirectOnly == SQLITE_DIRECTONLY && kInnocuous == SQLITE_INNOCUOUS);
    denied = {"load_extension"};
    sqlite3_stmt* stmt = nullptr;
    int rc = sqlite3_prepare_v2(db, "PRAGMA function_list", -1, &stmt, nullptr);
    // Columns: name, builtin, type, enc, narg, flags.
    if (rc == SQLITE_OK && sqlite3_column_count(stmt) < 6) rc = SQLITE_ERROR;
    while (rc == SQLITE_OK && (rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        rc = SQLITE_OK;
        const auto* name = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 0));
        const bool builtin = sqlite3_column_int(stmt, 1) != 0;
        const int flags = sqlite3_column_int(stmt, 5);
        const bool allowed = !(flags & kDirectOnly) && (builtin || (flags & kInnocuous));
        if (name && !allowed) denied.emplace_back(name);
    }
    if (rc == SQLITE_DONE) rc = SQLITE_OK;
    if (rc != SQLITE_OK) why = std::string("cannot list the functions a scratch database has: ") +
                               (stmt ? sqlite3_errmsg(db) : sqlite3_errstr(rc));
    sqlite3_finalize(stmt);
    return rc == SQLITE_OK;
}

int scratch_authorizer(void* state, int action, const char* a, const char* b,
                       const char* database, const char*) {
    switch (action) {
    case SQLITE_ATTACH:   // and so VACUUM INTO, which attaches its file
    case SQLITE_DETACH:
    case SQLITE_CREATE_TEMP_INDEX:
    case SQLITE_CREATE_TEMP_TABLE:
    case SQLITE_CREATE_TEMP_TRIGGER:
    case SQLITE_CREATE_TEMP_VIEW:
    case SQLITE_DROP_TEMP_INDEX:
    case SQLITE_DROP_TEMP_TABLE:
    case SQLITE_DROP_TEMP_TRIGGER:
    case SQLITE_DROP_TEMP_VIEW:
        return SQLITE_DENY;
    case SQLITE_PRAGMA:
        // A pragma names its database only when it is qualified.
        return scratch_pragma(a) && (!database || in_main(database)) ? SQLITE_OK : SQLITE_DENY;
    case SQLITE_FUNCTION:  // names the function second
        return static_cast<const Scratch*>(state)->refuses(b) ? SQLITE_DENY : SQLITE_OK;
    case SQLITE_INSERT:
    case SQLITE_UPDATE:
    case SQLITE_DELETE:
    case SQLITE_CREATE_TABLE:
    case SQLITE_CREATE_INDEX:
    case SQLITE_CREATE_TRIGGER:
    case SQLITE_CREATE_VIEW:
    case SQLITE_CREATE_VTABLE:
    case SQLITE_DROP_TABLE:
    case SQLITE_DROP_INDEX:
    case SQLITE_DROP_TRIGGER:
    case SQLITE_DROP_VIEW:
    case SQLITE_DROP_VTABLE:
        return in_main(database) ? SQLITE_OK : SQLITE_DENY;
    case SQLITE_ALTER_TABLE:  // names its database first
        return in_main(a) ? SQLITE_OK : SQLITE_DENY;
    default:
        return SQLITE_OK;
    }
}

int scratch_progress(void* state) {
    return --static_cast<Scratch*>(state)->budget < 0 ? 1 : 0;
}

}  // namespace

sqlite3* open_scratch(std::string& why) noexcept {
    sqlite3* db = nullptr;
    if (sqlite3_open_v2(":memory:", &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE |
                        SQLITE_OPEN_MEMORY, nullptr) != SQLITE_OK) {
        why = db ? sqlite3_errmsg(db) : "out of memory";
        sqlite3_close(db);
        return nullptr;
    }
    Scratch* state = nullptr;
    try {
        state = new Scratch;
        if (!scratch_refusals(db, state->denied, why)) {
            delete state;
            sqlite3_close(db);
            return nullptr;
        }
    } catch (...) {
        delete state;
        why = "out of memory";
        sqlite3_close(db);
        return nullptr;
    }
    // Owned by the connection from here: freed when it closes, or now if
    // it cannot take it.
    int rc = sqlite3_set_clientdata(db, kScratchState, state,
                                    [](void* p) { delete static_cast<Scratch*>(p); });
    if (rc == SQLITE_OK) rc = sqlite3_db_config(db, SQLITE_DBCONFIG_DEFENSIVE, 1, nullptr);
    if (rc == SQLITE_OK) rc = sqlite3_db_config(db, SQLITE_DBCONFIG_TRUSTED_SCHEMA, 0, nullptr);
    // Off by default. A build without extension loading refuses the call,
    // and has nothing to turn off.
    sqlite3_db_config(db, SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION, 0, nullptr);
    if (rc == SQLITE_OK) rc = sqlite3_set_authorizer(db, scratch_authorizer, state);
    if (rc != SQLITE_OK) {
        why = std::string("cannot set up a scratch database: ") + sqlite3_errstr(rc);
        sqlite3_close(db);
        return nullptr;
    }
    sqlite3_limit(db, SQLITE_LIMIT_ATTACHED, 0);
    sqlite3_limit(db, SQLITE_LIMIT_LENGTH, kScratchLength);
    sqlite3_limit(db, SQLITE_LIMIT_SQL_LENGTH, kScratchLength);
    sqlite3_progress_handler(db, kScratchStepGroup, scratch_progress, state);
    return db;
}

Database Database::scratch() {
    std::string why;
    sqlite3* db = open_scratch(why);
    if (!db) throw Error(why);
    return Database(db, true);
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
    auto db = Database::scratch();

    try {
        db.exec(sql);
    } catch (const Error& e) {
        throw ParseError(std::string("Failed to parse schema SQL: ") + e.what());
    }

    return extract(db);
}


// --- diff.cpp ---




namespace {

// Whether a DEFAULT is NULL, which is what a column without one has.
bool defaults_to_null(const Column& col) {
    return col.default_value.empty() || to_upper(trim(col.default_value)) == "NULL";
}

// Whether a DEFAULT, as SQLite reports it (without the brackets an
// expression was written in), is a literal: a number, string or blob, signed
// or not, or one word or quoted name, which SQLite reads as a string.
// CURRENT_TIME, CURRENT_DATE and CURRENT_TIMESTAMP are not. A literal can be
// written after DEFAULT as it stands; anything else needs its brackets.
bool is_literal_default(const std::string& text) {
    std::string s = trim(text);
    const bool is_signed = !s.empty() && (s[0] == '-' || s[0] == '+');
    if (is_signed) s = trim(s.substr(1));
    if (s.empty()) return false;

    if (std::isdigit(static_cast<unsigned char>(s[0])) || s[0] == '.') {
        const bool hex = s.size() > 1 && (s[1] == 'x' || s[1] == 'X');
        for (size_t i = 0; i < s.size(); ++i) {
            const unsigned char c = static_cast<unsigned char>(s[i]);
            if (std::isalnum(c) || c == '.' || c == '_') continue;
            const bool exponent = !hex && (c == '-' || c == '+') && i > 0 &&
                                  (s[i - 1] == 'e' || s[i - 1] == 'E');
            if (!exponent) return false;
        }
        return true;
    }

    const auto toks = tokenize(s);
    if (toks.size() == 2)
        return toks[0].is("X") && toks[1].kind == Token::String &&
               toks[0].end == toks[1].begin;
    if (toks.size() != 1) return false;
    if (toks[0].kind == Token::String) return true;
    if (is_signed) return false;
    if (toks[0].kind == Token::Quoted) return true;
    return toks[0].kind == Token::Word && !toks[0].is("CURRENT_TIME") &&
           !toks[0].is("CURRENT_DATE") && !toks[0].is("CURRENT_TIMESTAMP");
}

// Whether a DEFAULT gives the same value whenever and wherever it is
// evaluated. SQLite holds a generated column to that, so it is asked, in a
// database of its own. A function it does not know there is the
// application's, and nobody can say what that returns.
bool same_everywhere(const std::string& expr) {
    if (expr.empty() || is_literal_default(expr)) return true;
    const std::string sql = "CREATE TABLE t (id INTEGER PRIMARY KEY, x AS (" + expr + "));"
                            "INSERT INTO t (id) VALUES (1);"
                            "CREATE TABLE seen AS SELECT x FROM t";
    std::string why;
    sqlite3* scratch = open_scratch(why);
    const bool same = scratch &&
                      sqlite3_exec(scratch, sql.c_str(), nullptr, nullptr, nullptr) == SQLITE_OK;
    sqlite3_close(scratch);
    return same;
}

// Check if a column can be added via simple ALTER TABLE ADD COLUMN.
bool can_add_column(const Column& col, bool is_pg) {
    // SQLite restrictions on ADD COLUMN:
    // - Cannot be PRIMARY KEY
    // - Must have DEFAULT or allow NULL if NOT NULL
    // - Cannot be a generated column
    // - To a table with rows, only a DEFAULT that is a constant. A plan does
    //   not know whether there are rows, and says the same either way.
    if (col.pk != 0) return false;
    if (col.generated != GeneratedType::Normal) return false;
    if (is_pg) return !(col.notnull && col.default_value.empty());
    if (col.notnull && defaults_to_null(col)) return false;
    if (!col.default_value.empty() && !is_literal_default(col.default_value)) return false;
    return col.fill.empty();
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
bool is_append_only(const Table& current, const Table& desired, bool is_pg) {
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
        if (!can_add_column(desired.columns[i], is_pg)) return false;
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

std::string create_table_sql_from_ir(const Table& table, bool is_pg) {
    if (!table.raw_sql.empty()) return table.raw_sql;
    std::ostringstream oss;
    oss << "CREATE TABLE " << quote_id(table.name) << " (";
    for (size_t i = 0; i < table.columns.size(); ++i) {
        if (i) oss << ", ";
        const auto& col = table.columns[i];
        oss << quote_id(col.name);
        if (!col.type.empty()) oss << ' ' << col.type;
        if (col.notnull) oss << " NOT NULL";
        // Postgres reports a default ready to write; SQLite, without the
        // brackets an expression was written in.
        if (!col.default_value.empty()) {
            if (is_pg || is_literal_default(col.default_value))
                oss << " DEFAULT " << col.default_value;
            else
                oss << " DEFAULT (" << col.default_value << ")";
        }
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

// What to call the rowid of `current`'s rows so that a rebuild can copy it, or
// nothing. SQLite would number the rows anew, and a program may have kept the
// numbers. There is nothing to copy if either table has no rowid, if the copy
// sets it already (it is the INTEGER PRIMARY KEY, among `copied`), or if
// columns have taken all of its names.
std::string rowid_to_copy(const Table& current, const Table& desired,
                          const std::set<std::string>& copied) {
    if (current.without_rowid || desired.without_rowid) return "";
    const auto is_key = [](const Column& c) { return c.pk != 0; };
    if (std::count_if(desired.columns.begin(), desired.columns.end(), is_key) == 1) {
        const auto& key = *std::find_if(desired.columns.begin(), desired.columns.end(), is_key);
        if (to_upper(key.type) == "INTEGER" && copied.count(key.name)) return "";
    }
    for (const char* name : {"rowid", "_rowid_", "oid"}) {
        const auto taken = [&](const Column& c) { return to_upper(c.name) == to_upper(name); };
        if (std::none_of(current.columns.begin(), current.columns.end(), taken) &&
            std::none_of(desired.columns.begin(), desired.columns.end(), taken)) return name;
    }
    return "";
}

// Whether a CREATE TABLE statement says AUTOINCREMENT.
bool is_autoincrement(const std::string& create_sql) {
    const auto toks = tokenize(create_sql);
    return std::any_of(toks.begin(), toks.end(),
                       [](const Token& t) { return t.is("AUTOINCREMENT"); });
}

// Build the SQL for a 12-step table rebuild. Dropping a table forgets more
// than CREATE TABLE says, so what SQLite and other programs rely on is carried
// over: the rows' rowids, and the highest id an AUTOINCREMENT table gave out.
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

    // Step 4: Copy data from old table to new (common columns, and new ones
    // the caller gave a fill). The rest take their DEFAULT, evaluated here.
    // Skip generated columns — they are computed and can't be inserted into.
    std::vector<std::string> common_cols;  // what goes in
    std::vector<std::string> values;       // and where it comes from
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
    values = common_cols;
    for (const auto& col : desired.columns) {
        if (col.fill.empty() || col.generated != GeneratedType::Normal ||
            std::any_of(current.columns.begin(), current.columns.end(),
                        [&](const Column& c) { return c.name == col.name; })) continue;
        common_cols.push_back(quote_id(col.name));
        values.push_back("(" + col.fill + ")");
    }
    std::set<std::string> copied;
    for (const auto& col : desired.columns) {
        if (std::find(common_cols.begin(), common_cols.end(), quote_id(col.name)) !=
            common_cols.end()) copied.insert(col.name);
    }
    if (const auto rowid = rowid_to_copy(current, desired, copied); !rowid.empty()) {
        common_cols.push_back(rowid);
        values.push_back(rowid);
    }
    if (!common_cols.empty()) {
        std::ostringstream oss;
        oss << "INSERT INTO " << tmp_name << " (";
        for (size_t i = 0; i < common_cols.size(); ++i) {
            if (i > 0) oss << ", ";
            oss << common_cols[i];
        }
        oss << ") SELECT ";
        for (size_t i = 0; i < values.size(); ++i) {
            if (i > 0) oss << ", ";
            oss << values[i];
        }
        oss << " FROM " << tbl_name;
        stmts.push_back(oss.str());
    }

    // The old table's sequence may be past every row it still has. The new one
    // has a sequence only once a row went in; the rename below moves it.
    if (is_autoincrement(desired.raw_sql)) {
        const auto literal = [](const std::string& text) {
            std::string out = "'";
            for (char c : text) out += c == '\'' ? std::string("''") : std::string(1, c);
            return out + "'";
        };
        const std::string was = literal(current.name), is = literal(desired.name + "_sqlift_new");
        stmts.push_back("INSERT INTO sqlite_sequence (name, seq) SELECT " + is + ", 0 "
                        "WHERE EXISTS (SELECT 1 FROM sqlite_sequence WHERE name = " + was + ") "
                        "AND NOT EXISTS (SELECT 1 FROM sqlite_sequence WHERE name = " + is + ")");
        stmts.push_back("UPDATE sqlite_sequence SET seq = max(seq, (SELECT ifnull(max(seq), 0) "
                        "FROM sqlite_sequence WHERE name = " + was + ")) WHERE name = " + is);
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
        if (to_upper(trig.table_name) == to_upper(desired.name) && !trig.sql.empty()) {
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

    if (is_pg) {
        for (const auto& [name, table] : desired.tables) {
            for (const auto& col : table.columns) {
                if (!col.fill.empty())
                    throw DiffError("column '" + col.name + "' of '" + name +
                                    "' has a fill, which the Postgres engine does not take");
            }
        }
    }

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
            if (!is_pg && !is_append_only(it->second, table, false)) {
                tables_to_rebuild.insert(name);
            }
        }
    }

    // SQLite keeps the ON name of a trigger as it was written, in any case.
    const auto among = [](const std::set<std::string>& names, const std::string& name) {
        return std::any_of(names.begin(), names.end(), [&](const std::string& n) {
            return to_upper(n) == to_upper(name); });
    };

    // Dropping a view drops its triggers. Those that stay are made again after
    // it. Nothing else has to give way: apply() rebuilds a table without SQLite
    // looking at the views and triggers that read it.
    std::set<std::string> replaced_views;
    for (const auto& [name, view] : current.views) {
        auto it = desired.views.find(name);
        if (it != desired.views.end() && it->second.sql != view.sql) replaced_views.insert(name);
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
                .sql = {create_table_sql_from_ir(table, is_pg)},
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
                col.notnull && defaults_to_null(col) && col.pk == 0) {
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

        if (is_append_only(current_table, desired_table, is_pg)) {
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
            std::vector<std::string> unfilled;
            for (const auto& col : desired_table.columns) {
                const bool gained = std::none_of(
                    current_table.columns.begin(), current_table.columns.end(),
                    [&](const Column& c) { return c.name == col.name; });
                if (gained && col.generated == GeneratedType::Normal && col.fill.empty() &&
                    !same_everywhere(col.default_value)) unfilled.push_back(col.name);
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
                .unfilled = std::move(unfilled),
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
            if (it == current.views.end() || it->second.sql != view.sql) {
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
            if (among(tables_to_rebuild, trig.table_name)) continue;
            if (it == current.triggers.end() || it->second.sql != trig.sql ||
                among(replaced_views, trig.table_name)) {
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

    // Rows written before the migration would be given a value that is not
    // theirs: the time of the migration, or the name of this device. Whoever
    // plans it must say what they are to have.
    for (const auto& op : plan.operations()) {
        if (op.unfilled.empty()) continue;
        Statement any(db, "SELECT 1 FROM " + quote_id(op.object_name) + " LIMIT 1");
        if (!any.step()) continue;
        std::string columns;
        for (const auto& c : op.unfilled) columns += (columns.empty() ? "'" : ", '") + c + "'";
        throw BreakingChangeError(
            "Table '" + op.object_name + "' has rows, and the DEFAULT of its new column " +
            columns + " depends on when or where it is evaluated, so it says nothing of "
            "them: " + op.description + ". Set the column's \"fill\" in the desired schema "
            "to an SQL expression over the old row (the DEFAULT itself, if it will do).");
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
    // the switch cannot take effect: dropping the old table would then carry
    // out ON DELETE CASCADE, SET NULL or SET DEFAULT on the rows that refer
    // to it, so such a rebuild is refused.
    const char* kFkOff = "PRAGMA foreign_keys=OFF";
    const char* kFkOn = "PRAGMA foreign_keys=ON";
    bool fk_was_on = false;
    {
        Statement fk_query(db, "PRAGMA foreign_keys");
        fk_was_on = fk_query.step() && fk_query.column_int(0) != 0;
    }
    auto run = [&](const char* sql) { Statement st(db, sql); st.step(); };
    if (fk_was_on && plan.has_rebuild_operations() && !sqlite3_get_autocommit(db)) {
        for (const auto& op : plan.operations()) {
            if (!op.requires_rebuild) continue;
            for (const auto& [name, table] : current.tables) {
                if (to_upper(name) == to_upper(op.object_name)) continue;
                for (const auto& fk : table.foreign_keys) {
                    if (to_upper(fk.to_table) != to_upper(op.object_name) ||
                        fk.on_delete == "NO ACTION" || fk.on_delete == "RESTRICT") continue;
                    throw ApplyError(
                        "Cannot rebuild '" + op.object_name + "' (" + op.description +
                        ") inside a transaction with foreign keys on: dropping the old "
                        "table would apply ON DELETE " + fk.on_delete + " to the rows of '" +
                        name + "' that refer to it. Migrate outside the transaction, or "
                        "with PRAGMA foreign_keys=OFF set before it.");
                }
            }
        }
    }
    // A rebuild ends in a rename. By default SQLite then reads every view and
    // trigger there is, temporary ones too, and refuses if one of them refers
    // to something missing, as those that read the table do just then. The
    // older behaviour leaves them alone, which is right here: none of them
    // refers to the name that is changed.
    bool legacy_was_on = true;
    if (plan.has_rebuild_operations()) {
        Statement legacy(db, "PRAGMA legacy_alter_table");
        legacy_was_on = !legacy.step() || legacy.column_int(0) != 0;
    }
    // Both settings are the caller's again whichever way this is left.
    struct Settings {
        sqlite3* db;
        bool     fk_was_on, legacy_was_on;
        ~Settings() {
            sqlite3_exec(db, fk_was_on ? "PRAGMA foreign_keys=ON" : "PRAGMA foreign_keys=OFF",
                         nullptr, nullptr, nullptr);
            if (!legacy_was_on)
                sqlite3_exec(db, "PRAGMA legacy_alter_table=OFF", nullptr, nullptr, nullptr);
        }
    } settings{db, fk_was_on, legacy_was_on};
    if (fk_was_on && plan.has_rebuild_operations()) run(kFkOff);
    if (!legacy_was_on) run("PRAGMA legacy_alter_table=ON");

    // Temporary triggers are this connection's own, and no part of the schema
    // that was compared, but one on a rebuilt table is dropped with it.
    std::vector<std::pair<std::string, std::string>> temp_triggers;  // name, SQL
    if (plan.has_rebuild_operations()) {
        Statement st(db, "SELECT tbl_name, name, sql FROM sqlite_temp_master WHERE type = 'trigger'");
        while (st.step()) {
            const std::string table = to_upper(st.column_text(0)), sql = st.column_text(2);
            if (std::none_of(plan.operations().begin(), plan.operations().end(), [&](const auto& op) {
                    return op.requires_rebuild && to_upper(op.object_name) == table; })) continue;
            // SQLite keeps the text without its TEMP, but with a `temp.`
            // before the name, and takes only one of the two.
            const std::string kept = "CREATE TRIGGER ";
            const auto toks = tokenize(sql);
            const bool qualified = toks.size() > 3 && toks[3].punct('.');
            temp_triggers.emplace_back(st.column_text(1),
                qualified || !starts_with(sql, kept) ? sql
                                                     : "CREATE TEMP TRIGGER " + sql.substr(kept.size()));
        }
    }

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
        for (const auto& [name, sql] : temp_triggers) {
            bool there = false;
            {
                Statement st(db, "SELECT name FROM sqlite_temp_master WHERE type = 'trigger'");
                while (st.step()) there = there || st.column_text(0) == name;
            }
            if (!there) run(sql.c_str());
        }
        Schema after = extract(db);
        store_schema_hash(db, after.hash());
        run("RELEASE SAVEPOINT sqlift_apply");
    } catch (...) {
        try {
            run("ROLLBACK TO SAVEPOINT sqlift_apply");
            run("RELEASE SAVEPOINT sqlift_apply");
        } catch (...) {}
        throw;
    }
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
        if (!op.unfilled.empty()) jop["unfilled"] = op.unfilled;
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
        if (jop.contains("unfilled")) {
            if (!jop["unfilled"].is_array())
                throw JsonError("Operation 'unfilled' must be an array of strings");
            for (const auto& c : jop["unfilled"]) {
                if (!c.is_string())
                    throw JsonError("Operation 'unfilled' must be an array of strings");
                op.unfilled.push_back(c.get<std::string>());
            }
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
            if (!col.fill.empty()) jcol["fill"] = col.fill;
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
                    col.fill = jcol.value("fill", "");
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

        table.raw_sql = create_table_sql_from_ir(table, true);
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
char* dup_str(const char* s) noexcept {
    if (!s) s = "";
    const size_t n = std::strlen(s);
    char* p = static_cast<char*>(std::malloc(n + 1));
    if (p) std::memcpy(p, s, n + 1);
    return p;
}

char* dup_str(const std::string& s) noexcept {
    return dup_str(s.c_str());
}

// Set error output pointers. msg is malloc'd; caller frees with sqlift_free.
void set_error(int* err_type, char** err_msg, int type, const char* msg) noexcept {
    if (err_type) *err_type = type;
    if (err_msg)  *err_msg = dup_str(msg);
}

void clear_error(int* err_type, char** err_msg) noexcept {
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
    clear_error(err_type, err_msg);
    try {
        auto* h = new sqlift_db;
        h->engine = SQLIFT_ENGINE_SQLITE;
        h->sqlite = std::make_unique<sqlift::Database>(
            path, flags ? flags : (SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE));
        return h;
    } catch (const std::exception& e) {
        set_error(err_type, err_msg, classify_exception(e), e.what());
        return nullptr;
    } catch (...) {
        set_error(err_type, err_msg, SQLIFT_ERROR, kUnknownException);
        return nullptr;
    }
}

sqlift_db* sqlift_db_wrap_sqlite(sqlite3* handle,
                                 int* err_type, char** err_msg) {
    clear_error(err_type, err_msg);
    try {
        auto* h = new sqlift_db;
        h->engine = SQLIFT_ENGINE_SQLITE;
        h->sqlite = std::make_unique<sqlift::Database>(handle);
        return h;
    } catch (const std::exception& e) {
        set_error(err_type, err_msg, classify_exception(e), e.what());
        return nullptr;
    } catch (...) {
        set_error(err_type, err_msg, SQLIFT_ERROR, kUnknownException);
        return nullptr;
    }
}

sqlift_db* sqlift_db_wrap_exec(int engine, sqlift_exec exec,
                               int* err_type, char** err_msg) {
    clear_error(err_type, err_msg);
    if (engine != SQLIFT_ENGINE_SQLITE && engine != SQLIFT_ENGINE_POSTGRES) {
        set_error(err_type, err_msg, SQLIFT_ERROR, "unknown sqlift_engine");
        return nullptr;
    }
    if (!exec.exec || !exec.query) {
        set_error(err_type, err_msg, SQLIFT_ERROR,
                  "sqlift_exec requires exec and query");
        return nullptr;
    }
    auto* h = new (std::nothrow) sqlift_db;
    if (!h) {
        set_error(err_type, err_msg, SQLIFT_ERROR, "sqlift: out of memory");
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
        if (err_msg) *err_msg = dup_str(e.what());
        return 1;
    } catch (...) {
        if (err_msg) *err_msg = dup_str(kUnknownException);
        return 1;
    }
}

sqlite3* sqlift_open_scratch(char** err_msg) {
    if (err_msg) *err_msg = nullptr;
    try {
        std::string why;
        sqlite3* db = sqlift::open_scratch(why);
        if (!db && err_msg) *err_msg = dup_str(why);
        return db;
    } catch (...) {
        if (err_msg) *err_msg = dup_str("sqlift_open_scratch: out of memory");
        return nullptr;
    }
}

char* sqlift_parse(const char* ddl, int* err_type, char** err_msg) {
    clear_error(err_type, err_msg);
    try {
        auto schema = sqlift::parse(ddl);
        return dup_str(sqlift::schema_to_json(schema));
    } catch (const std::exception& e) {
        set_error(err_type, err_msg, classify_exception(e), e.what());
        return nullptr;
    } catch (...) {
        set_error(err_type, err_msg, SQLIFT_ERROR, kUnknownException);
        return nullptr;
    }
}

char* sqlift_extract(sqlift_db* db, int* err_type, char** err_msg) {
    clear_error(err_type, err_msg);
    try {
        sqlift::Schema schema = (db->engine == SQLIFT_ENGINE_SQLITE)
            ? sqlift::extract(db->sqlite_handle())
            : sqlift::extract_exec(db->exec, "public");
        return dup_str(sqlift::schema_to_json(schema));
    } catch (const std::exception& e) {
        set_error(err_type, err_msg, classify_exception(e), e.what());
        return nullptr;
    } catch (...) {
        set_error(err_type, err_msg, SQLIFT_ERROR, kUnknownException);
        return nullptr;
    }
}

char* sqlift_parse_on(sqlift_db* db, const char* ddl,
                      int* err_type, char** err_msg) {
    clear_error(err_type, err_msg);
    try {
        if (db->engine == SQLIFT_ENGINE_SQLITE) {
            db->sqlite->exec(ddl);
            auto schema = sqlift::extract(db->sqlite_handle());
            return dup_str(sqlift::schema_to_json(schema));
        }
        auto schema = sqlift::parse_on_exec(db->exec, ddl);
        return dup_str(sqlift::schema_to_json(schema));
    } catch (const std::exception& e) {
        set_error(err_type, err_msg, classify_exception(e), e.what());
        return nullptr;
    } catch (...) {
        set_error(err_type, err_msg, SQLIFT_ERROR, kUnknownException);
        return nullptr;
    }
}

char* sqlift_diff(const char* current_json, const char* desired_json,
                  int* err_type, char** err_msg) {
    clear_error(err_type, err_msg);
    try {
        auto current = sqlift::schema_from_json(current_json);
        auto desired = sqlift::schema_from_json(desired_json);
        auto plan = sqlift::diff(current, desired);
        // Include warnings in the plan JSON (they're part of to_json output).
        return dup_str(sqlift::to_json(plan));
    } catch (const std::exception& e) {
        set_error(err_type, err_msg, classify_exception(e), e.what());
        return nullptr;
    } catch (...) {
        set_error(err_type, err_msg, SQLIFT_ERROR, kUnknownException);
        return nullptr;
    }
}

int sqlift_apply(sqlift_db* db, const char* plan_json,
                 const sqlift_apply_options c_opts,
                 int* err_type, char** err_msg) {
    clear_error(err_type, err_msg);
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
        set_error(err_type, err_msg, classify_exception(e), e.what());
        return 1;
    } catch (...) {
        set_error(err_type, err_msg, SQLIFT_ERROR, kUnknownException);
        return 1;
    }
}

int64_t sqlift_migration_version(sqlift_db* db, int* err_type, char** err_msg) {
    clear_error(err_type, err_msg);
    try {
        if (db->engine == SQLIFT_ENGINE_SQLITE)
            return sqlift::migration_version(db->sqlite_handle());
        return sqlift::migration_version_exec(db->exec);
    } catch (const std::exception& e) {
        set_error(err_type, err_msg, classify_exception(e), e.what());
        return -1;
    } catch (...) {
        set_error(err_type, err_msg, SQLIFT_ERROR, kUnknownException);
        return -1;
    }
}

char* sqlift_detect_redundant_indexes(const char* schema_json,
                                      int* err_type, char** err_msg) {
    clear_error(err_type, err_msg);
    try {
        auto schema = sqlift::schema_from_json(schema_json);
        auto warnings = sqlift::detect_redundant_indexes(schema);
        return dup_str(warnings_to_json(warnings));
    } catch (const std::exception& e) {
        set_error(err_type, err_msg, classify_exception(e), e.what());
        return nullptr;
    } catch (...) {
        set_error(err_type, err_msg, SQLIFT_ERROR, kUnknownException);
        return nullptr;
    }
}

char* sqlift_schema_hash(const char* schema_json,
                         int* err_type, char** err_msg) {
    clear_error(err_type, err_msg);
    try {
        auto schema = sqlift::schema_from_json(schema_json);
        return dup_str(schema.hash());
    } catch (const std::exception& e) {
        set_error(err_type, err_msg, classify_exception(e), e.what());
        return nullptr;
    } catch (...) {
        set_error(err_type, err_msg, SQLIFT_ERROR, kUnknownException);
        return nullptr;
    }
}

char* sqlift_schema_hash_v1(const char* schema_json,
                            int* err_type, char** err_msg) {
    clear_error(err_type, err_msg);
    try {
        auto schema = sqlift::schema_from_json(schema_json);
        return dup_str(schema.hash(/*model_v1=*/true));
    } catch (const std::exception& e) {
        set_error(err_type, err_msg, classify_exception(e), e.what());
        return nullptr;
    } catch (...) {
        set_error(err_type, err_msg, SQLIFT_ERROR, kUnknownException);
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
            if (err_msg) *err_msg = dup_str(sqlite3_errmsg(db->sqlite_handle()));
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
        if (err_msg) *err_msg = dup_str(sqlite3_errmsg(db->sqlite_handle()));
        return 1;
    } catch (const std::exception& e) {
        if (err_msg) *err_msg = dup_str(e.what());
        return 1;
    } catch (...) {
        if (err_msg) *err_msg = dup_str(kUnknownException);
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
            return dup_str(text);
        }
        sqlite3_stmt* stmt = nullptr;
        int rc = sqlite3_prepare_v2(db->sqlite_handle(), sql, -1, &stmt, nullptr);
        if (rc != SQLITE_OK) {
            if (err_msg) *err_msg = dup_str(sqlite3_errmsg(db->sqlite_handle()));
            return nullptr;
        }
        rc = sqlite3_step(stmt);
        if (rc == SQLITE_ROW) {
            const char* text = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 0));
            char* result = dup_str(text ? text : "");
            sqlite3_finalize(stmt);
            return result;
        }
        sqlite3_finalize(stmt);
        if (rc == SQLITE_DONE) {
            // No rows -- return empty string.
            return dup_str("");
        }
        if (err_msg) *err_msg = dup_str(sqlite3_errmsg(db->sqlite_handle()));
        return nullptr;
    } catch (const std::exception& e) {
        if (err_msg) *err_msg = dup_str(e.what());
        return nullptr;
    } catch (...) {
        if (err_msg) *err_msg = dup_str(kUnknownException);
        return nullptr;
    }
}

void sqlift_free(void* ptr) {
    std::free(ptr);
}

} // extern "C"
