// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0
//
// Design principles: docs/principles.md (https://github.com/marcelocantos/sqlpipe/blob/master/docs/principles.md)
#pragma once

#define SQLPIPE_VERSION       "0.51.0"
#define SQLPIPE_VERSION_MAJOR 0
#define SQLPIPE_VERSION_MINOR 51
#define SQLPIPE_VERSION_PATCH 0

// ── Bundled: sqldeep (query transpiler) ─────────────────────────
// Converts sqldeep extended SQL syntax to standard SQL.
// Integrated into Database::exec/query/subscribe automatically.

#define SQLDEEP_VERSION       "0.23.0"
#define SQLDEEP_VERSION_MAJOR 0
#define SQLDEEP_VERSION_MINOR 23
#define SQLDEEP_VERSION_PATCH 0

typedef struct sqlite3 sqlite3;
typedef struct pg_conn PGconn;

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    const char* from_column;
    const char* to_column;
} sqldeep_column_pair;

typedef struct {
    const char* from_table;
    const char* to_table;
    const sqldeep_column_pair* columns;
    int column_count;
} sqldeep_foreign_key;

typedef enum {
    SQLDEEP_SQLITE = 0,
    SQLDEEP_POSTGRES = 1,
    SQLDEEP_SQLITE_VANILLA = 2,
} sqldeep_backend;

/// Transpile sqldeep syntax to standard SQL (SQLite backend).
/// Returns malloc'd string (caller frees with sqldeep_free).
/// On error returns NULL, sets err_msg/err_line/err_col.
char* sqldeep_transpile(const char* input,
                        char** err_msg, int* err_line, int* err_col);

/// Transpile with explicit foreign key relationships.
char* sqldeep_transpile_fk(const char* input,
                           const sqldeep_foreign_key* fks, int fk_count,
                           char** err_msg, int* err_line, int* err_col);

/// Transpile for a specific backend (SQLite or Postgres).
char* sqldeep_transpile_backend(const char* input, sqldeep_backend backend,
                                char** err_msg, int* err_line, int* err_col);

/// Transpile with FKs for a specific backend.
char* sqldeep_transpile_fk_backend(const char* input, sqldeep_backend backend,
                                   const sqldeep_foreign_key* fks, int fk_count,
                                   char** err_msg, int* err_line, int* err_col);

const char* sqldeep_version(void);
void sqldeep_free(void* ptr);

/// Register sqldeep SQLite runtime functions (xml_element, xml_attrs, xml_agg,
/// sqldeep_json, sqldeep_json_object, sqldeep_json_array, sqldeep_json_group_array).
/// Called automatically by Database constructor. Returns SQLITE_OK on success.
int sqldeep_register_sqlite(sqlite3* db);

#ifdef __cplusplus
}
#endif

// ── Bundled: sqlift (schema migration) ──────────────────────────
// Declarative SQLite schema diffing and migration.
// Auto-synced from vendor/include/sqlift.h by scripts/bundle-deps.sh —
// do not edit this block by hand.

#define SQLIFT_VERSION "0.21.0"
#define SQLIFT_VERSION_MAJOR 0
#define SQLIFT_VERSION_MINOR 21
#define SQLIFT_VERSION_PATCH 0

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum sqlift_error_type {
    SQLIFT_OK               = 0,
    SQLIFT_ERROR            = 1,
    SQLIFT_PARSE_ERROR      = 2,
    SQLIFT_EXTRACT_ERROR    = 3,
    SQLIFT_DIFF_ERROR       = 4,
    SQLIFT_APPLY_ERROR      = 5,
    SQLIFT_DRIFT_ERROR      = 6,
    SQLIFT_DESTRUCTIVE_ERROR = 7,
    SQLIFT_BREAKING_CHANGE_ERROR = 8,
    SQLIFT_JSON_ERROR       = 9,
    SQLIFT_REBUILD_ERROR    = 10,
};

// Atomic permission bits for sqlift_apply_options.allow.
#define SQLIFT_ALLOW_REBUILD     (1u << 0)
#define SQLIFT_ALLOW_DESTRUCTIVE (1u << 1)
#define SQLIFT_ALLOW_LOOSEN      (1u << 2)
#define SQLIFT_ALLOW_DATA_DEPENDENT (1u << 3)
#define SQLIFT_ALLOW_DROP_DERIVED (1u << 4)
#define SQLIFT_ALLOW_NONE        0u
#define SQLIFT_ALLOW_ALL            (SQLIFT_ALLOW_REBUILD | SQLIFT_ALLOW_DESTRUCTIVE | SQLIFT_ALLOW_LOOSEN | SQLIFT_ALLOW_DATA_DEPENDENT | SQLIFT_ALLOW_DROP_DERIVED)

typedef struct sqlift_apply_options {
    // Bitmask of SQLIFT_ALLOW_* flags. 0 = deny everything (strictest).
    unsigned int allow;
} sqlift_apply_options;

typedef struct sqlift_db sqlift_db;

enum sqlift_engine {
    SQLIFT_ENGINE_SQLITE   = 0,
    SQLIFT_ENGINE_POSTGRES = 1,
};
typedef struct sqlift_exec {
    void* ctx;
    int (*exec)(void* ctx, const char* sql, char** err_msg);
    int (*query)(void* ctx, const char* sql,
                 void (*row)(void* row_ctx, int ncols, const char* const* cols),
                 void* row_ctx, char** err_msg);
} sqlift_exec;
sqlift_db* sqlift_db_open(const char* path, int flags,
                          int* err_type, char** err_msg);
typedef struct sqlite3 sqlite3;
sqlift_db* sqlift_db_wrap_sqlite(sqlite3* handle,
                                 int* err_type, char** err_msg);
sqlift_db* sqlift_db_wrap_exec(int engine, sqlift_exec exec,
                               int* err_type, char** err_msg);
char* sqlift_parse_on(sqlift_db* db, const char* ddl,
                      int* err_type, char** err_msg);
void sqlift_db_close(sqlift_db* db);
int sqlift_db_exec(sqlift_db* db, const char* sql, char** err_msg);
sqlite3* sqlift_open_scratch(char** err_msg);
char* sqlift_parse(const char* ddl, int* err_type, char** err_msg);
char* sqlift_extract(sqlift_db* db, int* err_type, char** err_msg);
char* sqlift_diff(const char* current_json, const char* desired_json,
                  int* err_type, char** err_msg);
int sqlift_apply(sqlift_db* db, const char* plan_json,
                 const sqlift_apply_options opts,
                 int* err_type, char** err_msg);
int64_t sqlift_migration_version(sqlift_db* db, int* err_type, char** err_msg);
char* sqlift_detect_redundant_indexes(const char* schema_json,
                                      int* err_type, char** err_msg);
char* sqlift_schema_hash(const char* schema_json,
                         int* err_type, char** err_msg);
char* sqlift_schema_hash_v1(const char* schema_json,
                            int* err_type, char** err_msg);
int sqlift_db_query_int64(sqlift_db* db, const char* sql,
                          int64_t* result, char** err_msg);
char* sqlift_db_query_text(sqlift_db* db, const char* sql, char** err_msg);
void sqlift_free(void* ptr);
// sqlpipe shim: wrap an existing sqlite3* (not owned). Implemented in the
// bundled sqlift section of dist/sqlpipe.cpp by scripts/bundle-deps.sh.
sqlift_db* sqlift_db_wrap(sqlite3* handle);

#ifdef __cplusplus
}
#endif

// ── sqlpipe ────────────────────────────────────────────────────

#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <functional>
#include <initializer_list>
#include <map>
#include <memory>
#include <new>
#include <optional>
#include <set>
#include <span>
#include <sqlite3.h>
#include <stdexcept>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

// ── types.h ─────────────────────────────────────────────────────
namespace sqlpipe {

namespace detail {
/// std::malloc that throws std::bad_alloc on failure. FFI shims allocate the
/// buffers they hand back to managed runtimes through this so an allocation
/// failure surfaces as a clean error via their try/catch, instead of
/// dereferencing a null pointer in a subsequent memcpy (F9). Header-inline so
/// the C-API and Wasm shims (separate translation units) share one definition.
inline void* checked_malloc(std::size_t n) {
    void* p = std::malloc(n);
    if (!p) throw std::bad_alloc{};
    return p;
}
}  // namespace detail

/// Monotonically increasing sequence number for changesets.
using Seq = std::int64_t;

/// Structural schema fingerprint used to gate replication compatibility.
///
/// Opaque, variable-length bytes: a leading algorithm-id byte followed by the
/// raw digest — `[algo_id][digest...]`. Comparison is byte-wise equality. The
/// representation is deliberately algorithm-agnostic: changing the hash
/// algorithm or digest width later changes only the algo id and digest bytes
/// and needs no further wire or protocol change (mismatched fingerprints simply
/// compare unequal, which fails the compatibility gate cleanly).
using SchemaVersion = std::vector<std::uint8_t>;

/// The longest schema fingerprint a decoder accepts. A real one is 33 bytes
/// (an algorithm byte and a SHA-256); a protocol-12 Hello carries a schema's
/// name in the field, up to 255 bytes. Anything longer is refused, where it
/// was 64 MiB a Hello held.
inline constexpr std::size_t kMaxSchemaFingerprintBytes = 255;

/// Algorithm ids for the leading byte of a SchemaVersion fingerprint.
enum class SchemaFingerprintAlgo : std::uint8_t {
    SqliftSha256   = 0x01,  ///< sqlift structural hash, SHA-256 digest (32 bytes).
    SqliftPgSha256 = 0x02,  ///< sqlift Postgres IR hash, SHA-256 digest (32 bytes).
    /// The SqliftSha256 hash of a schema with a table whose name releases
    /// before 0.40 took for a reserved one ("SQLite Users": they matched
    /// the prefix `sqlite_` with LIKE, where `_` is any character) and
    /// left out of replication. Such a release never computes this id, so
    /// it never matches a schema that has such a table, and a replica that
    /// has one adopts a master's schema only when the master's fingerprint
    /// carries this id (STABILITY.md, "Reserved names across versions").
    SqliftSha256LiteralNames = 0x03,
};

enum class Engine : std::uint8_t {
    Sqlite   = 0,
    Postgres = 1,
};

/// A byte buffer holding a raw SQLite changeset blob.
using Changeset = std::vector<std::uint8_t>;

/// Column value. Uses std::variant to represent SQLite types.
using Value = std::variant<
    std::monostate,            // NULL
    std::int64_t,              // INTEGER
    double,                    // REAL
    std::string,               // TEXT
    std::vector<std::uint8_t>  // BLOB
>;

/// The type of row operation.
enum class OpType : std::uint8_t {
    Insert = 1,
    Update = 2,
    Delete = 3,
    /// Not a row: the table (or view) named in `table` has a different
    /// shape since the last report, because the replica adopted a schema
    /// (or an `on_schema_mismatch` callback altered it): a column added,
    /// removed or retyped, a table created or dropped. `SELECT *` over it
    /// returns something else though no row was written. `pk_flags` and
    /// the values are empty. Reported once, in the result of the step that
    /// changed it, so "act when `changes` is not empty" covers it.
    Schema = 4,
};

/// A single change a replica reports: a row (Insert, Update, Delete), or a
/// table whose shape changed (Schema).
struct ChangeEvent {
    std::string        table;
    OpType             op;
    std::vector<bool>  pk_flags;    // true for PK columns
    std::vector<Value> old_values;  // populated for UPDATE, DELETE
    std::vector<Value> new_values;  // populated for INSERT, UPDATE
};

/// Conflict resolution action returned by ConflictCallback.
enum class ConflictAction : std::uint8_t {
    Omit,      ///< Skip this change; the conflicting row is left as-is.
    Replace,   ///< Overwrite the conflicting row with the incoming change.
    Abort,     ///< Abort the entire changeset application.
};

/// Conflict type reported during changeset application.
enum class ConflictType : std::uint8_t {
    Data,        ///< A directly conflicting change (different values for same row).
    NotFound,    ///< The row to update/delete was not found on the replica.
    Conflict,    ///< A row with the same PK already exists (on INSERT).
    Constraint,  ///< A constraint (UNIQUE, NOT NULL, CHECK) would be violated.
    ForeignKey,  ///< A foreign key constraint would be violated.
};

/// Callback for conflict resolution on the replica side. It runs inside
/// SQLite's changeset apply; if it throws, the apply is aborted and rolled
/// back, and the exception reaches the caller once SQLite has returned.
using ConflictCallback = std::function<ConflictAction(
    ConflictType type, const ChangeEvent& event)>;

/// Default bucket size for the diff protocol (rows per bucket).
inline constexpr std::int64_t kDefaultBucketSize = 1024;

/// Maximum serialized message size accepted by deserialize() (64 MB).
inline constexpr std::size_t kMaxMessageSize = 64 * 1024 * 1024;

/// What a message holds besides its rows (framing, sequence numbers, a
/// changeset's table headers): kMaxChangesetBytes leaves this much of
/// kMaxMessageSize for it.
inline constexpr std::size_t kMessageOverheadBytes = 1024 * 1024;

/// The largest changeset or patchset a Master puts in one message. A flush
/// that recorded more is sent as several messages, parts of one changeset
/// under one sequence number (ChangesetMsg::parts), and a diff round stops
/// short of it. One change larger than this (an insert, or an update's old
/// and new values) is in no changeset: replicas are asked to converge and
/// get the row by diff, and a row whose insert is larger than this is not
/// sent at all (Master::rows_too_large), and a Master refuses the write
/// that would make one in a table it publishes (SQLITE_TOOBIG). A value that
/// large is stored as rows of pieces (docs/design/large-values.md).
inline constexpr std::size_t kMaxChangesetBytes = kMaxMessageSize - kMessageOverheadBytes;

/// The most parts one changeset is sent in (ChangesetMsg::parts), and the
/// most bytes of them a replica gathers before it applies them. A commit
/// larger than either goes by diff instead: the Master asks replicas to
/// converge rather than send it, and a replica sent more drops what it
/// gathered and converges. Either way the rows arrive, in bounded rounds,
/// though not as one transaction.
inline constexpr std::uint32_t kMaxChangesetParts = 1024;
inline constexpr std::size_t kMaxGatheredChangesetBytes = std::size_t{256} << 20;

/// The most memory a Replica holds on a peer's behalf, whatever the peer
/// sends: the prediction queue (256 MiB), changesets held before it is Live
/// (256 MiB) and the parts of one changeset (kMaxGatheredChangesetBytes,
/// 256 MiB). Every message is charged for every byte in it, rows or not
/// (a flood of small ErrorMsg counts like any other). Joining the gathered
/// parts needs up to that much again while it runs, so the peak is
/// kMaxReplicaHeldBytes + kMaxGatheredChangesetBytes (1 GiB). This is the
/// held state only: the SQLite page cache, the database itself and the
/// messages a call is handed are the application's.
inline constexpr std::size_t kMaxReplicaHeldBytes = std::size_t{768} << 20;

/// Maximum number of elements in a deserialized array (10 M).
inline constexpr std::uint32_t kMaxArrayCount = 10'000'000;

// ── Delivery hint ──────────────────────────────────────────────────

// ── Delivery hint ──────────────────────────────────────────────────

// Principle 3, convergence is the delivery (docs/principles.md): this hint serves the wire protocol, not an application ack.
/// Transport delivery hint for outgoing messages.
/// Reliable messages should be sent via an ordered, guaranteed channel
/// (e.g. QUIC stream). BestEffort messages may be sent via an
/// unreliable channel (e.g. QUIC datagram); if lost, the convergence
/// loop will regenerate them.
enum class Delivery : std::uint8_t {
    Reliable,    ///< Must arrive (changesets, errors, acks, hellos, patchsets).
    BestEffort,  ///< Regenerable by convergence (bucket/row hashes, need-buckets).
};

/// Opaque handle for a query subscription.
using SubscriptionId = std::uint64_t;

/// Full result set of a subscribed query.
/// What changed in a subscription's result since it was last delivered.
/// Present only for a subscription made with SubscribeOptions::deltas.
struct QueryDelta {
    using Row = std::vector<Value>;
    std::vector<Row> added;    ///< Rows now in the result that were not.
    std::vector<Row> removed;  ///< Rows no longer in it, as last delivered.
    /// Rows with the same key whose other columns differ: {before, after}.
    /// Always empty when the subscription names no key.
    std::vector<std::pair<Row, Row>> changed;
};

struct QueryResult {
    SubscriptionId                  id;
    std::vector<std::string>        columns;  ///< Column names.
    std::vector<std::vector<Value>> rows;     ///< Result rows.
    /// The difference from the previous delivery; the first delivery
    /// reports every row as added.
    std::optional<QueryDelta>       delta = std::nullopt;
};

/// A subscription whose query could not produce a result in this notification.
struct QueryFailure {
    SubscriptionId id;
    std::string message;
    std::exception_ptr cause = {};
};

/// A query or callback that failed during a Database notification.
struct SubscriptionNotificationFailure {
    SubscriptionId id;
    std::exception_ptr cause;
};

/// How to subscribe to a query.
struct SubscribeOptions {
    /// Values for the query's `?` placeholders, held for the subscription's
    /// life.
    std::vector<Value> params;
    /// Also report what changed since the last delivery (QueryResult::delta),
    /// so a consumer can patch what it shows instead of rebuilding it. The
    /// previous result is kept in memory to compare against.
    bool deltas = false;
    /// The result columns that identify a row, for telling a changed row
    /// from one removed and another added. Leave empty and a row's identity
    /// is the whole row: an update then shows as a removal and an addition.
    std::vector<std::string> key;
};

// ── Diff sync progress ──────────────────────────────────────────

/// Phase of the diff sync protocol for progress reporting.
enum class DiffPhase : std::uint8_t {
    ComputingBuckets,   ///< Computing bucket hashes for tables.
    ComparingBuckets,   ///< Comparing bucket hashes (master only).
    ComputingRowHashes, ///< Computing per-row hashes for mismatched buckets.
    BuildingPatchset,   ///< Building INSERT patchset (master only).
    ApplyingPatchset,   ///< Applying patchset + deletes (replica only).
};

/// Progress information emitted during diff sync.
struct DiffProgress {
    DiffPhase    phase;
    std::string  table;           ///< Current table (empty if N/A).
    std::int64_t items_done = 0;  ///< Buckets/rows/tables processed so far.
    std::int64_t items_total = 0; ///< Total items (0 if unknown).
};

/// Callback for diff sync progress reporting.
/// This one and the log callback run in the middle of a step. They may write
/// to the database and call flush() or handle_message(), also when that ends
/// the round being reported.
using ProgressCallback = std::function<void(const DiffProgress&)>;

// ── Logging ────────────────────────────────────────────────────────

/// Log severity level.
enum class LogLevel : uint8_t { Debug = 0, Info, Warn, Error };

/// What a replica does when its master's schema differs from its own and no
/// on_schema_mismatch callback decides.
enum class SchemaPolicy : std::uint8_t {
    /// Stop with SchemaMismatch and change nothing. The default: an
    /// application compiled against a schema owns it.
    Refuse,
    /// Migrate the replicated tables, with their indexes and triggers, to
    /// the master's schema, dropping columns and tables it no longer has.
    /// Tables outside ReplicaConfig::table_filter are never touched. For
    /// scripted or hot-deployed applications whose schema follows the
    /// server's.
    Adopt,
};

/// Called with the tables that replication just changed.
using ChangesCallback = std::function<void(const std::set<std::string>& tables)>;

/// Callback for library log output. If not set, logs are silently discarded.
/// sqlpipe logs from places that cannot let an exception through, so
/// anything it throws is caught and discarded: that line is lost, and the
/// call that logged it carries on as if it had been written.
using LogCallback = std::function<void(LogLevel level, std::string_view message)>;


/// Called when a schema mismatch is detected during handshake.
/// Receives (remote_fingerprint, local_fingerprint, remote_schema_sql).
/// remote_schema_sql contains the remote side's sorted CREATE TABLE statements
/// (semicolon-separated). On the master side, this is empty because the replica
/// only sends a fingerprint in HelloMsg, not its full schema.
/// The callback may ALTER the local database to resolve the mismatch.
/// Return true to recompute fingerprints and retry; false to proceed
/// with the default behaviour (ErrorMsg on master, Error state on replica).
using SchemaMismatchCallback = std::function<bool(
    const SchemaVersion& remote_sv, const SchemaVersion& local_sv,
    const std::string& remote_schema_sql)>;

/// Execute a one-shot SQL query and return the result set.
/// The returned QueryResult has id = 0 (not a subscription).
/// Throws Error on SQL errors.
QueryResult query(sqlite3* db, const std::string& sql);

/// The same, with `params` bound in order to the statement's `?`
/// placeholders. Throws if their number differs from the placeholders'.
QueryResult query(sqlite3* db, const std::string& sql,
                  const std::vector<Value>& params);

/// Callback for subscription results.
using SubscriptionCallback = std::function<void(const QueryResult&)>;

// ── Time in a subscribed query ──────────────────────────────────────
//
// A subscription is evaluated again when a table it reads changes. Time
// passing changes no table, so a query that asks SQLite for the time
// (datetime('now'), unixepoch(), CURRENT_TIMESTAMP) would give an answer
// that goes stale with nothing to say so. Such a query is refused when it
// is subscribed (ErrorCode::QueryFailed), by the rule below, and the error
// names what to write instead:
//
//     sqlpipe_now('15 minutes')
//
// It returns the current time rounded down to a multiple of the step, as
// text in the form datetime('now') gives ('2026-12-25 10:15:00', UTC), so
// it goes wherever SQLite takes a time: unixepoch(sqlpipe_now('1 minute')),
// datetime(sqlpipe_now('1 day'), '-7 days'). The step is a whole number of
// seconds, minutes, hours or days, written as SQLite writes a duration
// ('30 seconds', '1 hour'); the smallest is '1 second'. Steps are counted
// from 1970-01-01 00:00:00 UTC, so '15 minutes' turns over at :00, :15,
// :30 and :45 and '1 day' at midnight UTC, on every device alike. For a
// local day, let SQLite convert a step that every time zone's offset is a
// multiple of: date(sqlpipe_now('15 minutes'), 'localtime').
//
// A subscription whose query called it is evaluated again when the clock
// leaves the step the answer was given in, and at no other time because of
// the clock; its subscriber is told only if the answer changed. sqlpipe
// starts no thread and no timer: the application asks when the next step
// ends (next_time_boundary) and calls tick then. One timer serves every
// subscription on the connection, whatever their steps. Any notify also
// evaluates what has fallen due, and every query one notify or tick
// evaluates sees one reading of the clock.
//
// The rule. A date function (date, time, datetime, julianday, unixepoch,
// strftime, timediff) in a subscribed query, or in a view it reads, takes
// its time from one of these, and the query is refused if it takes it from
// anything else, or has none:
//
//   - a literal or a bound value other than SQLite's words for the time now
//     ('now', 'subsec', 'subsecond');
//   - sqlpipe_now('<step>');
//   - a column of a stored table, named directly: datetime(due).
//
// So a column of a view, a subquery, a CTE or a table-valued function, and
// any expression (due || '', coalesce(due, ...), due / 1000, a subquery,
// another date function), are refused, because what they come to can be the
// word 'now' with nothing in the text to show it. Call the date function
// where the table's column is read, inside the view or the subquery; put a
// calculation in the modifiers (datetime(due, '+1 day')), outside the call
// (unixepoch(due) * 1000), or in a generated column. A column may itself
// hold 'now': a query with a date function on one is evaluated at every
// notify, as any query is whose functions may read more than its tables.
//
// Threads. A QueryWatch and a Database are called from one thread at a
// time. So the timer's callback does not call tick from the timer's own
// thread while another may be in notify, exec, subscribe or
// next_time_boundary of the same watch or Database: hand it to the thread
// that makes those calls, or hold the lock they are made under. Statements
// of other threads on the same connection, ones that call sqlpipe_now()
// included, and set_clock from any thread are safe beside a notify or a
// tick where the connection has a mutex (SQLite's default serialized mode;
// not SQLITE_OPEN_NOMUTEX): they run wholly before it or wholly after.
//
// The clock works for the years 1678 to 2261, which every form a time takes
// here can hold (nanoseconds since 1970 in 64 bits is the narrowest). A
// clock outside them, or in a step that is not wholly inside them, makes
// sqlpipe_now() an error. The subscription that called it fails with that
// message, and is evaluated again when the clock is back.
//
// The function is registered on a connection by its Database, by a
// QueryWatch made on it, and by set_clock, set_time and clock_now. Not on
// the Postgres engine.

/// The SQL function a subscribed query reads the time through.
inline constexpr const char* kNowFunction = "sqlpipe_now";

/// The current time. Tests give one that they move by hand.
using WallClock = std::function<std::chrono::system_clock::time_point()>;

/// Have sqlpipe_now() on this connection read `clock`; an empty one is the
/// system's, which is what a connection starts with. Registers the function
/// if the connection does not have it yet. The clock may be changed at any
/// time, and from any thread on a connection that has a mutex: the next
/// notify evaluates whatever the new reading makes due. The clock is called
/// on the thread that needs the time. A notify, a tick, next_time_boundary
/// and clock_now call it before they take that mutex; a statement of the
/// application's own that calls sqlpipe_now() has SQLite call it with the
/// mutex held, and then it must not wait for another thread that uses the
/// connection. It may set another clock, which the next reading uses. It
/// may not ask this connection for the time, as a notify does (InvalidState).
/// Throws InvalidState when `db` is null, as set_time and clock_now do.
void set_clock(sqlite3* db, WallClock clock);

/// The times a clock may give, in milliseconds since 1970-01-01 UTC: from
/// kFirstTimeMs (1678-01-01) up to, not including, kEndTimeMs (2262-01-01).
inline constexpr std::int64_t kFirstTimeMs = -9'214'560'000'000;
inline constexpr std::int64_t kEndTimeMs = 9'214'646'400'000;

/// Have sqlpipe_now() on this connection read `unix_ms` and stay there: the
/// clock a test moves by hand, as the bindings give it. Throws InvalidState
/// for a time out of range, and leaves the clock as it was.
void set_time(sqlite3* db, std::int64_t unix_ms);

/// The time sqlpipe_now() would round down on this connection.
std::chrono::system_clock::time_point clock_now(sqlite3* db);

// ── Content-addressed blob store (docs/design/large-values.md) ──
//
// Principles 1, 2 and 4 (docs/principles.md): a large value is a fact keyed
// by its SHA-256; its bytes are chunk rows that replicate like any other
// rows, and a replica holds the value when it holds every chunk. Nothing
// here is a transfer: progress is a question asked of the rows
// (blob_state), a cut link or a restart is resumed by converging, and the
// answer is the same after either. An application's own table says what a
// value is for, by holding the hash.
//
// Channels. Give the two tables their own Master and Replica, made from
// blob_master_config() and blob_replica_config(), and their own transport
// lane, so that a large value never holds up small rows. A table is written
// by one side: values that travel both ways (images up, builds down) need a
// database for each direction. A replica takes only some values by scope:
// `sqlpipe_blob` by `sha256`, and `sqlpipe_blob_chunk` following it through
// `blob`. Put and collect on the side that publishes, never on a replica.
//
// Lifetimes. The caller owns the connection, and it must be open when it is
// passed to a function here. BlobStream and BlobWriter may outlive it: each
// learns of the close from SQLite and then throws InvalidState. The close
// may come from another thread while a read runs. Neither keeps a statement
// on the connection between calls, so neither makes sqlite3_close return
// SQLITE_BUSY. A BlobStream or BlobWriter is itself used from one thread at
// a time. put_blob and garbage_collect commit several times, so they refuse
// inside an open transaction; reader callbacks and Masters' on_flush run
// without the connection's mutex and may use the connection. A commit,
// update or authorizer hook may not, as SQLite says.

/// Size of a chunk, sqlpipe_blob_chunk.data, but for a value's last (64 KiB).
inline constexpr std::size_t kBlobChunkSize = 64 * 1024;

/// About how much one transaction of put_blob or garbage_collect covers
/// (1 MiB), and how much of a stream is held in memory before it is staged
/// in a temporary file.
inline constexpr std::size_t kBlobTxnBytes = 1024 * 1024;

/// The CREATE TABLE statements (IF NOT EXISTS) of sqlpipe's blob tables
/// (`sqlpipe_blob` and `sqlpipe_blob_chunk`), for the schema both sides
/// share. Row ids are worked out from the hash, so a value has the same
/// rows whenever it is put; write them only through this API.
std::string blob_tables_sql();

/// Completeness of a blob in a database, judged from the rows alone.
enum class BlobStatus : std::uint8_t {
    Absent   = 0,  ///< No sqlpipe_blob row for this sha256.
    Partial  = 1,  ///< sqlpipe_blob row exists, but chunks are missing or inconsistent.
    Complete = 2,  ///< Every chunk 0..chunks-1 is present with total length == size.
};

/// Completeness and progress of a blob in a database (see blob_state).
struct BlobInfo {
    BlobStatus   status       = BlobStatus::Absent;
    std::int64_t size         = 0;  ///< Declared total byte size (0 when Absent).
    std::int64_t chunks_have  = 0;  ///< Valid chunk rows currently present.
    std::int64_t chunks_total = 0;  ///< Declared chunk count (0 when Absent).
    std::int64_t bytes_have   = 0;  ///< Total bytes currently present across valid chunks.
};

/// Reader callback for streaming put_blob: fill up to `dst.size()` bytes and
/// return the number of bytes read, or 0 at EOF. Throwing aborts put_blob
/// without writing any rows to the database.
using BlobReadCallback = std::function<std::size_t(std::span<std::uint8_t> dst)>;

/// Streaming push writer for storing a blob without holding it in memory.
/// The rows are written on finish(), once the hash is known; until then what
/// passes kBlobTxnBytes is staged in an anonymous SQLite temporary database,
/// deleted with the writer. SQLite must be able to make temporary files
/// (sqlite3_temp_directory, SQLITE_TMPDIR, TMPDIR); where it cannot, write()
/// throws, and put_blob from memory still works. A write() that throws ends
/// the writer: every later call refuses.
class BlobWriter {
public:
    explicit BlobWriter(sqlite3* db);
    ~BlobWriter();

    BlobWriter(BlobWriter&&) noexcept;
    BlobWriter& operator=(BlobWriter&&) noexcept;
    BlobWriter(const BlobWriter&) = delete;
    BlobWriter& operator=(const BlobWriter&) = delete;

    /// Append bytes to the blob stream and update its SHA-256.
    void write(std::span<const std::uint8_t> data);

    /// Store what was written, as put_blob does, and return its lowercase
    /// 64-hex SHA-256. When it throws (an open transaction, a database busy
    /// with another writer) nothing staged is lost: call it again.
    std::string finish();

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

/// Streaming verified reader for a stored blob, returned by open_blob().
///
/// Gives the bytes in order, a chunk held at a time, and checks the SHA-256
/// before it gives the last chunk's: a caller that has read size() bytes has
/// the value. Bytes given before a failure are to be thrown away. A read
/// fails with ErrorCode::ProtocolError when a chunk is missing or the value
/// is not its hash's, and with InvalidState once the connection has closed;
/// a stream that failed keeps failing. To repair a value found wrong, put it
/// again where it is published, or converge the replica that holds it.
class BlobStream {
public:
    ~BlobStream();
    BlobStream(BlobStream&&) noexcept;
    BlobStream& operator=(BlobStream&&) noexcept;
    BlobStream(const BlobStream&) = delete;
    BlobStream& operator=(const BlobStream&) = delete;

    /// Read up to dst.size() verified bytes (at most one chunk per call).
    /// Returns 0 at verified EOF. Throws Error on closed stream, closed
    /// connection, missing chunk, size mismatch, or SHA-256 mismatch.
    std::size_t read(std::span<std::uint8_t> dst);

    /// Read the entire remaining blob into memory and verify its SHA-256.
    std::vector<std::uint8_t> read_all();

    /// Close the stream. Idempotent and safe after database close.
    void close() noexcept;

    const std::string& sha256() const noexcept;
    std::int64_t size() const noexcept;
    bool is_open() const noexcept;

private:
    friend BlobStream open_blob(sqlite3* db, std::string_view sha256);
    struct Impl;
    std::unique_ptr<Impl> impl_;
    explicit BlobStream(std::unique_ptr<Impl> impl) noexcept;
};

/// Store a value and return its lowercase 64-hex SHA-256. When it returns
/// the value is whole and right: rows already there are compared with it,
/// kept where they match (a value stored already writes nothing, one half
/// stored is completed) and corrected where they do not. Commits every
/// kBlobTxnBytes or so, and auto-flushing Masters deliver each commit; a
/// failure of an on_flush is thrown once the value is stored. Between
/// commits the connection is free, and other threads' writes on it go in.
/// Values up to 64 GiB. Refuses inside an open transaction.
std::string put_blob(sqlite3* db, std::span<const std::uint8_t> data);

/// Store a blob from a streaming reader callback without holding the whole
/// value in memory. Returns its lowercase 64-hex SHA-256.
std::string put_blob(sqlite3* db, const BlobReadCallback& reader);

/// Query the completeness of `sha256` from the rows alone (does not hash the
/// chunk payloads; use open_blob() to verify bytes before use).
BlobInfo blob_state(sqlite3* db, std::string_view sha256);

/// Open a complete blob for verified streaming reads. Throws
/// ErrorCode::InvalidState if the blob is Absent or Partial.
BlobStream open_blob(sqlite3* db, std::string_view sha256);

/// Delete every blob whose sha256 is not in `keep`, in bounded batches,
/// chunks before their blob so foreign keys hold; returns how many. Deletes
/// replicate. An empty `keep` deletes them all. Refuses inside an open
/// transaction, and refuses an entry that is not 64 lowercase hex digits,
/// which would keep nothing. A value put but not yet named by a row of the
/// application's is garbage like any other: name it in `keep`.
std::size_t garbage_collect(sqlite3* db, const std::set<std::string>& keep);

} // namespace sqlpipe

// ── database.h ──────────────────────────────────────────────────
namespace sqlpipe {

class Database;

/// RAII handle for a query subscription. Auto-unsubscribes on destruction.
class Subscription {
public:
    ~Subscription();
    Subscription(Subscription&&) noexcept;
    Subscription& operator=(Subscription&&) noexcept;
    Subscription(const Subscription&) = delete;
    Subscription& operator=(const Subscription&) = delete;

    /// The latest query or callback failure, cleared by a successful delivery.
    /// If deferred registration fails, the retired handle retains the cause.
    std::exception_ptr failure() const noexcept;

private:
    friend class Database;
    struct Impl;
    std::unique_ptr<Impl> impl_;
    Subscription(std::unique_ptr<Impl> impl);
};

class Replica;
class Peer;
struct ReplicaConfig;
struct PeerConfig;

// Principles 1 and 4 (docs/principles.md): subscribe to shared state and model the domain's facts; do not use it as a message queue.
/// Unified database handle with schema migration and query subscriptions.
///
/// Opens a SQLite database, optionally applying schema migrations via
/// sqlift, and provides exec/query/subscribe operations. Subscriptions
/// fire automatically after exec() when data changes.
///
/// Owns the sqlite3* handle. Use handle() to pass it to Master, Replica,
/// or Peer for replication. After replication operations that modify the
/// database, call notify() to fire subscriptions.
class Database {
public:
    /// Open or create a database at path. Use ":memory:" for in-memory.
    /// If schema_ddl is non-empty, applies schema migration using sqlift
    /// (creates tables if new, alters if existing schema differs).
    explicit Database(const std::string& path,
                      const std::string& schema_ddl = {});
#ifndef EMSCRIPTEN
    static Database postgres(const std::string& conninfo,
                             const std::string& schema_ddl = {});
#endif
    ~Database();

    Database(Database&&) noexcept;
    Database& operator=(Database&&) noexcept;
    Database(const Database&) = delete;
    Database& operator=(const Database&) = delete;

    /// Execute DDL/DML SQL: every statement in the text, in order.
    /// Subscriptions fire if data changes.
    void exec(const std::string& sql);

    /// Execute one statement with `params` bound in order to its `?`
    /// placeholders. Never build SQL by pasting values into it: bind them.
    /// Throws if the text holds more than one statement or the number of
    /// parameters differs from the placeholders'. Not available on the
    /// Postgres engine.
    void exec(const std::string& sql, const std::vector<Value>& params);

    /// Execute a query and return the full result set.
    QueryResult query(const std::string& sql) const;

    /// The same, with bound parameters (see exec).
    QueryResult query(const std::string& sql,
                      const std::vector<Value>& params) const;

    /// Subscribe to a query. The callback fires whenever the query's
    /// result set changes — from local exec(), or from any channel made
    /// through replica() or peer(), however many there are. A query may
    /// read any mix of tables those channels bring in, tables Masters
    /// publish and tables no channel touches. Writes made around this
    /// Database (on handle() directly, or by a channel made on handle()
    /// rather than through replica()/peer()) need notify().
    /// Callbacks run in publication order. Registration from a callback
    /// defers its initial evaluation until the current batch finishes.
    /// Otherwise the initial result is evaluated before this call returns.
    /// SQL functions invoked while evaluating subscriptions cannot register.
    Subscription subscribe(const std::string& sql, SubscriptionCallback cb);

    /// The same, with parameters bound for the life of the subscription
    /// (see QueryWatch::subscribe).
    Subscription subscribe(const std::string& sql, std::vector<Value> params,
                           SubscriptionCallback cb);

    /// The same, with every option (see SubscribeOptions): bound parameters
    /// and row deltas.
    Subscription subscribe(const std::string& sql, SubscribeOptions options,
                           SubscriptionCallback cb);

    /// Fire subscriptions for changes to the given tables. Called
    /// automatically by exec(); call manually after Master/Replica/Peer
    /// operations that modify the database. A callback may write or
    /// notify again. Nested notifications are combined and evaluated after
    /// the current batch. The outer call reports every failure (see
    /// NotificationError).
    void notify(const std::set<std::string>& affected_tables);

    /// Evaluate all subscriptions.
    /// Convenience overload when you don't know which tables changed.
    void notify();

    /// When the answer of some subscription that called sqlpipe_now() runs
    /// out, or nullopt when none depends on the time. Read it after
    /// subscribing and after anything that fires subscriptions, keep one
    /// timer for it, and call tick() when it arrives. A time already past
    /// means a subscription is due now. Not to be called while another
    /// thread is in this Database.
    std::optional<std::chrono::system_clock::time_point> next_time_boundary() const;

    /// Fire the subscriptions whose answer the clock has run out, and no
    /// other. Safe to call early or late: it reads the clock itself, and
    /// called early it evaluates nothing. Call it where exec and notify are
    /// called, not from a timer's own thread beside them.
    void tick();

    /// A Replica, or a Peer, on this database whose applied changes fire
    /// this Database's subscriptions, with no call to notify(). The
    /// Database must outlive it. A Master needs no counterpart: writes made
    /// through exec() already fire subscriptions, so use
    /// `Master(db.handle(), config)`. Each channel on the database needs its
    /// own seq_key (MasterConfig::seq_key), and two Replicas may not write
    /// one table (ReplicaConfig::table_filter).
    Replica replica();
    Replica replica(ReplicaConfig config);
    Peer peer(PeerConfig config);

    /// Active subscription registrations. Zero after each Subscription
    /// is destroyed or the database is closed.
    std::size_t subscription_count() const;

    /// Access the underlying sqlite3 handle for use with
    /// Master/Replica/Peer constructors.
    sqlite3* handle() const;

    /// Engine this Database was opened against.
    Engine engine() const;

    /// SQLite handle, or nullptr when engine() is Postgres.
    sqlite3* sqlite_handle() const;

#ifndef EMSCRIPTEN
    /// Postgres handle, or nullptr when engine() is Sqlite.
    PGconn* postgres_handle() const;
#endif

    /// Generate schema migration SQL from old DDL to new DDL using sqlift.
    /// Returns empty string if schemas are equivalent.
    static std::string migration(const std::string& from_ddl,
                                 const std::string& to_ddl);

    /// Content-addressed blob store on this database (SQLite engine only).
    /// put_blob() and garbage_collect() fire subscriptions when rows change.
    std::string put_blob(std::span<const std::uint8_t> data);
    std::string put_blob(const BlobReadCallback& reader);
    BlobInfo blob_state(std::string_view sha256) const;
    BlobStream open_blob(std::string_view sha256) const;
    std::size_t garbage_collect(const std::set<std::string>& keep);

private:
    template <typename Write> auto blob_write(Write&& write);
    friend class Subscription;
    friend const char* database_notify_state(const Database&) noexcept;
    struct Impl;
    std::shared_ptr<Impl> impl_;
    Database() = default;
};

} // namespace sqlpipe

// ── query_watch.h ───────────────────────────────────────────────
namespace sqlpipe {

/// Standalone query subscription engine for a single sqlite3* handle.
///
/// Monitors registered SQL queries and detects when their results change.
/// Result-change detection uses FNV-1a hashing to suppress repeat results.
/// The first successful result after a query failure is delivered even if
/// it matches the last good result.
///
/// Usage:
///   QueryWatch w(db);
///   auto result = w.subscribe("SELECT * FROM items WHERE active = 1");
///   // ... perform writes ...
///   auto changed = w.notify({"items"});  // re-evaluates affected queries
///
/// Delivery is synchronous backpressure. `notify` evaluates and returns
/// before the caller continues, and the watch keeps no queue of pending
/// payloads (structural bound: zero buffered results). A slow consumer
/// stalls the caller; it does not accumulate results. Latest-state
/// delivery may therefore skip intermediate
/// results when the caller applies a burst and notifies once
/// (`Replica::handle_messages` does that). This is not exactly-once
/// event delivery.
///
/// A query-local failure is available in failures() alongside any healthy
/// results. An empty result vector can accompany query diagnostics.
/// A batch-wide failure throws without publishing and leaves every
/// subscription owed an evaluation.
///
/// Does NOT own the sqlite3* handle.
class QueryWatch {
public:
    explicit QueryWatch(sqlite3* db);
#ifndef EMSCRIPTEN
    explicit QueryWatch(PGconn* conn);
#endif
    ~QueryWatch();

    QueryWatch(const QueryWatch&) = delete;
    QueryWatch& operator=(const QueryWatch&) = delete;
    QueryWatch(QueryWatch&&) noexcept;
    QueryWatch& operator=(QueryWatch&&) noexcept;

    /// Register a query subscription. Returns the subscription ID.
    /// Results arrive via notify(). A SQLite function invoked by this watch
    /// cannot register, remove or notify a subscription on the same watch
    /// (`ErrorCode::InvalidState`).
    SubscriptionId subscribe(const std::string& sql);

    /// The same, with `params` bound to the query's `?` placeholders for
    /// the life of the subscription. A parameterised subscription is
    /// re-evaluated whenever a table it reads changes: the predicate
    /// filter that lets an unparameterised one skip unrelated rows is not
    /// applied. Not available on the Postgres engine.
    SubscriptionId subscribe(const std::string& sql, std::vector<Value> params);

    /// The same, with every option (see SubscribeOptions).
    SubscriptionId subscribe(const std::string& sql, SubscribeOptions options);

    /// Remove a subscription.
    void unsubscribe(SubscriptionId id);

    /// Re-evaluate subscriptions that depend on any of the given tables.
    /// Returns initial, changed, and recovered results.
    ///
    /// An error reading one query's rows is reported in failures().
    /// Healthy results publish with that error after the watch closes any
    /// read statements it opened to pin the snapshot.
    /// The failed query is retried on invalidation of its tables or schema.
    /// A batch-wide failure (for example, a locked file, interrupt, allocation
    /// failure, or invalid schema) throws, resets statements and owes every
    /// subscription another evaluation. It resets or finalizes its own
    /// statements even while a progress handler keeps cancelling. It
    /// issues no transaction-control SQL. SQLite itself may roll back an
    /// application transaction on certain errors, including SQLITE_NOMEM.
    /// After the fault clears, `notify({})` evaluates everything owed.
    std::vector<QueryResult> notify(const std::set<std::string>& affected_tables);

    /// Re-evaluate subscriptions with predicate-aware filtering.
    /// Subscriptions with extractable predicates skip re-evaluation when
    /// the changeset doesn't contain matching rows. Throws ProtocolError, and
    /// evaluates nothing, if `changeset_data` is not a well-formed changeset
    /// or patchset: SQLite's session reader assumes well-formed input.
    std::vector<QueryResult> notify(const std::set<std::string>& affected_tables,
                                    const Changeset& changeset_data);

    /// Query errors from the last successfully published notification.
    /// The span is valid until the next publication or watch destruction.
    std::span<const QueryFailure> failures() const noexcept;

    /// Returns true if there are no active subscriptions.
    bool empty() const noexcept;

    /// Active registrations. Does not grow with producer writes.
    std::size_t subscription_count() const;

    /// When the answer of some subscription that called sqlpipe_now() runs
    /// out, or nullopt when none depends on the time ("Time in a subscribed
    /// query", above). Call tick when it arrives. A subscription has no
    /// boundary until its first evaluation, so read this after each notify
    /// and tick. A time already past means a subscription is due now. Not
    /// to be called while another thread is in this watch.
    std::optional<std::chrono::system_clock::time_point> next_time_boundary() const;

    /// Evaluate the subscriptions whose answer the clock has run out, and
    /// no other: nothing is taken to have been written. Returns and fails
    /// as notify does. Safe to call early or late: it reads the clock
    /// itself, and called early it evaluates nothing. A notify does the
    /// same for what is due, beside what it is called for. Call it where
    /// notify and subscribe are called, not from a timer's own thread
    /// beside them: a watch serves one thread at a time.
    std::vector<QueryResult> tick();

private:
    friend class Database;
    friend const char* query_watch_state(const QueryWatch&) noexcept;
    SubscriptionId register_query(const std::string& sql, SubscribeOptions options);
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace sqlpipe

// ── error.h ─────────────────────────────────────────────────────
namespace sqlpipe {

/// Error codes returned by sqlpipe operations.
enum class ErrorCode : int {
    Ok = 0,
    SqliteError,        ///< An underlying SQLite call failed.
    ProtocolError,      ///< Malformed or unexpected message.
    SchemaMismatch,     ///< Master and replica schemas differ.
    InvalidState,       ///< Operation not valid in the current state.
    OwnershipRejected,  ///< Peer ownership request was rejected by the server.
    WithoutRowidTable,  ///< Table uses WITHOUT ROWID (not supported).
    PostgresError,      ///< A libpq / Postgres call failed.
    UnsupportedTable,   ///< PK or column type rejected by the engine gate.
    QueryFailed,        ///< Subscription SQL failed to prepare or evaluate.
                        ///< Local only: not a wire ErrorMsg. Distinct from a
                        ///< healthy notify that returns no rows.
    ResyncNeeded,       ///< Not a failure: the master's rows changed outside
                        ///< its change capture (another connection
                        ///< committed, a table was dropped and made
                        ///< again, an earlier master stopped before it
                        ///< flushed). A replica answers by converging.
    ScopeRefused,       ///< A query is not of a shape a scope can be made
                        ///< from (query_scope). The message names the
                        ///< construct and the rule it breaks. Local only:
                        ///< not a wire ErrorMsg.
};

/// Exception thrown by sqlpipe operations.
class Error : public std::runtime_error {
public:
    Error(ErrorCode code, const std::string& msg)
        : std::runtime_error(msg), code_(code) {}

    ErrorCode code() const noexcept { return code_; }

private:
    ErrorCode code_;
};

/// Multiple failures from one Database notification, in occurrence order.
/// A single failure keeps its original exception type.
class NotificationError : public Error {
public:
    NotificationError(std::vector<SubscriptionNotificationFailure> failures,
                      std::exception_ptr batch_failure)
        : Error(ErrorCode::QueryFailed, "multiple subscription notification failures"),
          failures_(std::move(failures)), batch_failure_(std::move(batch_failure)) {}

    std::span<const SubscriptionNotificationFailure> failures() const noexcept {
        return failures_;
    }
    /// A failure of the final evaluation itself, if any.
    std::exception_ptr batch_failure() const noexcept { return batch_failure_; }

private:
    std::vector<SubscriptionNotificationFailure> failures_;
    std::exception_ptr batch_failure_;
};

// ── The foreign boundary ────────────────────────────────────────────
//
// sqlpipe reports failure by throwing. Go, Swift and JavaScript reach it
// through functions with C linkage, and a C++ exception that leaves one
// of those has nowhere to go: the process ends (Go, Swift) or the caller
// catches a bare pointer (Wasm). So no entry point's own code may throw.
// Each one is written in one of three forms, and scripts/check-code.py
// refuses an entry point that is in none of them:
//
//   guard(body)            body may throw; what it throws comes back as a
//                          code and a message.
//   SQLPIPE_NOTHROW(expr)  the compiler has proved expr cannot throw.
//   plain C                calls only C functions the check lists.
//
// (Astra review, 2026-12-14: an entry point written as a bare call ended
// a Go process when the call began to throw.)
namespace detail {

/// What an entry point hands a caller that is not C++.
struct BoundaryError {
    int   code = 0;       ///< 0 = OK, otherwise an ErrorCode.
    char* msg  = nullptr; ///< From malloc, or null. The caller frees it.
};

/// Run `body`; whatever it throws is the result. An exception that is not
/// a sqlpipe::Error is reported as SqliteError, as the bindings always
/// reported a std::exception.
template <typename Body>
BoundaryError guard(Body&& body) noexcept {
    auto failed = [](ErrorCode code, const char* what) noexcept {
        std::size_t n = 0;
        while (what[n] != '\0') ++n;
        auto* copy = static_cast<char*>(std::malloc(n + 1));
        if (copy) {
            for (std::size_t i = 0; i <= n; ++i) copy[i] = what[i];
        }
        // An Error that says Ok still failed.
        if (code == ErrorCode::Ok) code = ErrorCode::SqliteError;
        return BoundaryError{static_cast<int>(code), copy};
    };
    try {
        body();
        return {};
    } catch (const Error& e) {
        return failed(e.code(), e.what());
    } catch (const std::exception& e) {
        return failed(ErrorCode::SqliteError, e.what());
    } catch (...) {
        return failed(ErrorCode::SqliteError, "a C++ exception that is not a std::exception");
    }
}

}  // namespace detail

/// The value of an expression the compiler has proved cannot throw.
#define SQLPIPE_NOTHROW(expr)                                                  \
    ([&]() noexcept -> decltype(auto) {                                        \
        static_assert(noexcept(expr), "this entry point's call may throw: "    \
                                      "run it inside sqlpipe::detail::guard"); \
        return (expr);                                                         \
    }())

} // namespace sqlpipe

// ── protocol.h ──────────────────────────────────────────────────
namespace sqlpipe {

/// Newest protocol version this build speaks on the SQLite engine.
/// Version 9 adds round ids, scopes and partial diffs
/// (DiffReadyMsg::partial). Version 10 adds the parts of one changeset
/// (ChangesetMsg::parts) and a diff's count of withheld rows
/// (DiffReadyMsg::withheld). Schema as rows (🎯T155.4) is to take 12.
inline constexpr std::uint32_t kProtocolVersion            = 10;
/// The first version with round ids, scopes and partial diffs.
inline constexpr std::uint32_t kPartialDiffProtocolVersion = 9;
/// Oldest SQLite-engine version this build still serves.
inline constexpr std::uint32_t kBaseProtocolVersion        = 7;
/// The Postgres engine's versions. They are numbers no SQLite-engine
/// session uses, so neither engine accepts the other's replica. 11 adds
/// parts and withheld rows, as 10 does on SQLite.
inline constexpr std::uint32_t kPostgresProtocolVersion     = 11;
inline constexpr std::uint32_t kPostgresBaseProtocolVersion = 8;

/// Default MasterConfig::diff_chunk_bytes.
inline constexpr std::size_t kDefaultDiffChunkBytes = 16u * 1024 * 1024;

/// Whether this build can run a SQLite-engine session at version `v`.
/// The two endpoints run at the version the replica offers; a replica
/// refused offers the version before it (10, then 9, then
/// kBaseProtocolVersion). The Postgres engine's versions are never
/// accepted here.
inline constexpr bool protocol_supported(std::uint32_t v) {
    return v == kBaseProtocolVersion || v == kPartialDiffProtocolVersion ||
           v == kProtocolVersion;
}

/// Whether this build can run a Postgres-engine session at version `v`.
/// A Postgres replica refused at 11 offers 8 next.
inline constexpr bool postgres_protocol_supported(std::uint32_t v) {
    return v == kPostgresBaseProtocolVersion || v == kPostgresProtocolVersion;
}

/// Whether a session at version `v` (either engine) takes a changeset in
/// parts (ChangesetMsg::parts) and a diff's count of withheld rows. A
/// session that does not gets a commit larger than one message in the form
/// share_for_version gives its version.
inline constexpr bool protocol_takes_parts(std::uint32_t v) {
    return v == kProtocolVersion || v == kPostgresProtocolVersion;
}

// ── Message types ───────────────────────────────────────────────────

/// Identifies one diff round. The replica picks it when it sends
/// BucketHashesMsg and the master echoes it in every answer, so a master
/// can serve several replicas' rounds at once and a replica can drop an
/// answer to a round it has since abandoned. 0 means "no round id": what a
/// protocol-7 peer sends, and what every message in a protocol-7 session
/// carries. The id is on the wire only when non-zero.
using RoundId = std::uint64_t;

/// Sent by both sides during handshake to exchange schema state.
struct HelloMsg {
    std::uint32_t protocol_version;  ///< Version the sender offers (replica) or accepts (master).
    SchemaVersion schema_version;    ///< Sender's schema fingerprint.
    std::set<std::string> owned_tables;  ///< Tables the sender wants to own (Peer mode).
    Seq last_seq = -1;  ///< Sender's current seq (-1 = not provided).
                        ///< When replica's seq matches master's and both > 0,
                        ///< diff sync is skipped (fast reconnect).
};

// ── Scoped replication ──────────────────────────────────────────────
//
// A scope says which rows a replica holds. By default a replica holds
// every row of every table it tracks. A replica with a scope holds only
// the rows the scope admits, and the master sends it only those
// (docs/scoped-replication.md).

/// Comparison in a ScopeTerm.
enum class ScopeOp : std::uint8_t {
    Eq = 0, Ne, Lt, Le, Gt, Ge,
    IsNull,     ///< Takes no value.
    IsNotNull,  ///< Takes no value.
    In,         ///< Takes one or more values.
};

/// `column <op> value`. Values are literals: integer, real, text or blob.
struct ScopeTerm {
    std::string        column;
    ScopeOp            op = ScopeOp::Eq;
    std::vector<Value> values;  ///< One for a comparison, several for In.
};

/// A row is in scope only if the row of `parent` it refers to is: `column`
/// holds the rowid (INTEGER PRIMARY KEY) of a row of `parent`, and that
/// row is in the parent's scope. How "the orders of the customers I can
/// see" is written.
struct ScopeFollow {
    std::string column;
    std::string parent;
};

/// Every term and every follow must hold. A clause with neither admits
/// every row of the table.
struct ScopeClause {
    std::vector<ScopeTerm>   terms;
    std::vector<ScopeFollow> follows;
};

/// The rows of one table: those that satisfy any of the clauses. No
/// clauses admits no rows.
struct TableScope {
    std::string              table;
    std::vector<ScopeClause> any_of;
    /// The columns the replica holds of those rows (a projection); nullopt
    /// is every column. The table's key is always held, named or not: it
    /// is the row's identity. A column left out never crosses the wire.
    /// On the replica it holds NULL, or its DEFAULT where it is NOT NULL;
    /// a NOT NULL column with no literal DEFAULT, and a generated column,
    /// cannot be left out or named (docs/scoped-replication.md).
    std::optional<std::vector<std::string>> columns;
};

/// The rows of a database a replica holds. A table that is not listed has
/// no rows in scope.
struct Scope {
    std::vector<TableScope> tables;

    // The builders name a table as SQLite does: `T` and `t` are one table
    // (ASCII case is not told apart), so a second call for a table in
    // another spelling adds to the entry the first made.

    /// Admit every row of `table`.
    Scope& whole(std::string table);
    /// Admit the rows of `table` that satisfy every term. A second call
    /// for the table adds an alternative.
    Scope& where(std::string table, std::vector<ScopeTerm> terms,
                 std::vector<ScopeFollow> follows = {});
    /// Hold only `columns` (and the key) of the rows of `table` this scope
    /// admits. The table must already be listed (whole or where): a
    /// projection that names no listed table throws InvalidState, since
    /// dropping it would leave the table with every column.
    Scope& project(const std::string& table, std::vector<std::string> columns);
};

/// The rows either scope admits, and for a table both list, the columns
/// of both: every row of that table is held with every column either side
/// names (all of them when either side has no projection). That is wider
/// than either side when their rows or columns differ; use it for scopes
/// that are not an access boundary, or whose columns agree. A follow that
/// would close a cycle with the other side's follows is dropped, which
/// only widens the result.
Scope scope_union(const Scope& a, const Scope& b);

/// A scope that holds every row `sql` can read: for each table, the
/// literal comparisons the query makes on it (`WHERE region = 'EU'`,
/// including those that follow from an equijoin), or the whole table when
/// there are none or the query has an outer join. A table joined by an
/// inner equijoin to the key of a narrowed table follows it
/// (`JOIN customers c ON o.customer_id = c.id WHERE c.region = 'EU'`
/// gives the orders of EU customers). Always a superset of what the
/// query needs.
Scope scope_of_query(sqlite3* db, const std::string& sql);

/// The scope a query states, rows and columns alike: the rows that pass
/// its WHERE (and, of a table joined to another's key, the rows that name
/// a row held there), and of those rows the columns the query reads. A
/// replica that holds this scope answers the query as the master does.
///
/// Only a query of an accepted shape gives a scope. The shapes are a
/// ladder of rules (docs/scoped-replication.md, "The ladder"): one SELECT
/// of plain columns from one stored table with a WHERE of comparisons
/// with literals (rung 1), or from several, each with an INTEGER PRIMARY
/// KEY, joined in a chain on those keys (rung 2). In a join, every
/// comparison is on each table that is joined to by its key, or on a table
/// that one joins to in turn ([narrowed-parents]): a table joined to is
/// held by its own comparisons, so one made elsewhere would leave it
/// holding rows the query does not read.
///
/// A parent row with no matching child is still held. A join does not
/// leave a parent out for want of a child: of
///
///     SELECT d.title, p.url FROM documents d
///     JOIN published p ON p.doc_id = d.id WHERE d.tenant = 't1'
///
/// the scope holds every document of t1, the unpublished ones too (the
/// columns the query reads of them). So a join does not keep a parent row
/// from a replica; only a comparison on the parent, or on a table the
/// parent joins to, does.
///
/// Any other query throws ScopeRefused, with a message of the form
///
///     query scope refused [<rule>]: <construct>: <what the rule requires>
///
/// and is never widened to whole tables, as scope_of_query widens. The
/// text is read by sqlpipe's own parser first, and a text that is refused
/// is never given to SQLite: it runs nothing and changes nothing on `db`,
/// whatever it is (a PRAGMA, a second statement).
Scope query_scope(sqlite3* db, const std::string& sql);
/// The scope of a list of queries: the rows of each, with the columns
/// each reads. A Scope holds one set of columns for a table, so the list
/// is taken only where that is exactly what the queries state: two
/// queries that read one table must read the same columns of it
/// ([same-columns]), and a table that one query joins to by its key must
/// be read with the same comparisons by every query that reads it
/// ([one-parent-scope]). A list that states more than one message carries
/// is refused too ([fits-one-message]). Equal queries count once. None
/// gives a scope that holds nothing.
Scope query_scope(sqlite3* db, const std::vector<std::string>& queries);

/// A scope as JSON, the form the Go, Swift and TypeScript bindings pass:
///
///     {"tables": [{"table": "orders", "any_of": [{
///         "terms":   [{"column": "total", "op": ">", "values": [5]}],
///         "follows": [{"column": "customer_id", "parent": "customers"}]}],
///         "columns": ["id", "total"]}]}
///
/// "columns" is the projection and is absent for every column.
/// `op` is one of = <> < <= > >= "is null" "is not null" "in". A value is
/// a JSON integer, a string, {"real": n}, {"int": "…"} for an integer a
/// JSON number cannot hold exactly, or {"blob": "hex"}; a JSON number with
/// a fraction is also read as a real. scope_from_json throws ProtocolError
/// for anything else. Like every scope, the result is checked against the
/// database before it is used.
std::string scope_to_json(const Scope& scope);
Scope scope_from_json(std::string_view json);

/// Per-table list of rowids to delete.
struct TableDeletes {
    std::string               table;
    std::vector<std::int64_t> rowids;
};

/// A single changeset (one flush() worth of changes). Used in live streaming.
struct ChangesetMsg {
    Seq       seq;   ///< Sequence number assigned by the master.
    Changeset data;  ///< Raw SQLite changeset blob.
    /// Set by a MasterView for a replica with a scope. `data` is then a
    /// patchset of rows as they now stand, to insert or replace, and
    /// `deletes` names rows that are gone or have left the scope. Deleting
    /// a row the replica does not hold is not an error.
    bool                      scoped = false;
    std::vector<TableDeletes> deletes;
    /// A changeset larger than one message carries goes as `parts`
    /// messages under one sequence number, `part` 0 to parts - 1, in
    /// order. Each holds whole changes (and, scoped, its own deletes). The
    /// replica applies none of them until it holds them all, and then all
    /// of them in one transaction, as the master committed them: no reader
    /// sees part of a commit, and foreign keys are checked once, at the
    /// end. A part that arrives out of order drops what was gathered, and
    /// the missing sequence number makes the replica converge. A commit
    /// in n parts takes n sequence numbers: n - 1 empty changesets hold
    /// the first n - 1, and the parts all go under the last. Parts go only
    /// to sessions at a version that takes them (protocol_takes_parts);
    /// share_for_version gives an older session its own form of the
    /// commit. The master never replays parts or their empty changesets
    /// from its changeset queue; a replica that missed them gets the rows
    /// by diff.
    std::uint32_t part = 0;
    std::uint32_t parts = 1;
};

/// Acknowledgement sent by the replica after applying a changeset.
struct AckMsg {
    Seq seq;  ///< The sequence number that was applied.
};

/// Protocol-level error. Receiving side should transition to Error state.
struct ErrorMsg {
    ErrorCode     code{};                      ///< Machine-readable error category.
    std::string   detail;                      ///< Human-readable description.
    SchemaVersion remote_schema_version;       ///< Remote fingerprint (SchemaMismatch only; empty otherwise).
    std::string   remote_schema_sql;           ///< Remote CREATE TABLE SQL (SchemaMismatch only).
    RoundId       round = 0;                   ///< Diff round this error answers (0 = none).

    ErrorMsg() = default;
    ErrorMsg(ErrorCode c, std::string d,
             SchemaVersion rsv = {}, std::string rsql = {})
        : code(c), detail(std::move(d)),
          remote_schema_version(rsv), remote_schema_sql(std::move(rsql)) {}
};

// ── Diff protocol messages ──────────────────────────────────────────

/// One bucket's hash in BucketHashesMsg.
struct BucketHashEntry {
    std::string   table;
    std::int64_t  bucket_lo;     ///< Inclusive rowid lower bound.
    std::int64_t  bucket_hi;     ///< Inclusive rowid upper bound.
    std::uint64_t hash;          ///< XOR of fnv1a(rowid||row_hash) per row.
    std::int64_t  row_count;     ///< Number of rows in this bucket.
};

/// Sent by replica after receiving master's HelloMsg.
/// Contains per-table bucket hashes for the diff protocol.
struct BucketHashesMsg {
    std::vector<BucketHashEntry> buckets;
    Seq                last_seq = -1;           ///< Sender's last applied seq (-1 = unknown).
    std::uint32_t      protocol_version = 0;    ///< Sender's protocol version (0 = legacy).
    SchemaVersion      schema_version;          ///< Sender's schema fingerprint (empty = legacy).
    RoundId            round = 0;               ///< This round's id (protocol 9; 0 otherwise).
    /// The rows this replica wants to hold (protocol 9). nullopt = every
    /// row of every table it tracks. Sent with every round, so the master
    /// keeps nothing between rounds that a lost message could leave stale.
    std::optional<Scope> scope;
};

/// One bucket range the master needs row-level detail for.
struct NeedBucketRange {
    std::string  table;
    std::int64_t lo;
    std::int64_t hi;
};

/// Sent by master after comparing bucket hashes.
/// Lists the buckets that differ and need row-level detail.
struct NeedBucketsMsg {
    std::vector<NeedBucketRange> ranges;
    RoundId                      round = 0;  ///< Echo of BucketHashesMsg::round.
};

/// A contiguous run of rowids with their hashes.
struct RowHashRun {
    std::int64_t               start_rowid;  ///< First rowid in the run.
    std::int64_t               count;        ///< Number of contiguous rowids.
    std::vector<std::uint64_t> hashes;       ///< One hash per rowid.
};

/// Row hashes for one bucket in RowHashesMsg.
struct RowHashesEntry {
    std::string              table;
    std::int64_t             lo;     ///< Bucket rowid lower bound.
    std::int64_t             hi;     ///< Bucket rowid upper bound.
    std::vector<RowHashRun>  runs;   ///< Run-length encoded row hashes.
};

/// Sent by replica with per-row hashes for requested buckets.
struct RowHashesMsg {
    std::vector<RowHashesEntry> entries;
    RoundId                     round = 0;  ///< The round these hashes belong to.
};

/// Sent by master with the computed diff. Carries an INSERT patchset for
/// rows to add/update and per-table rowid lists for rows to delete.
struct DiffReadyMsg {
    Seq                        seq;       ///< Master's current seq.
    Changeset                  patchset;  ///< INSERT records for insert+update.
    std::vector<TableDeletes>  deletes;   ///< Rowids to delete per table.
    /// True when the difference was larger than the master's
    /// MasterConfig::diff_chunk_bytes: this message carries part of it. The
    /// replica applies it, does not adopt `seq` or go Live, and starts
    /// another round, which finds what is still missing. Only sent in a
    /// session at protocol version 9 or later.
    bool                       partial = false;
    RoundId                    round = 0;   ///< Echo of BucketHashesMsg::round.
    /// The diff was computed against a scope: the replica holds part of
    /// the database, so a row may refer to a parent it was not sent.
    bool                       scoped = false;
    /// Rows the master holds that this diff leaves out because no message
    /// carries one of them, even alone (Master::rows_too_large). Sent only
    /// at a version that takes parts (protocol_takes_parts). A replica that
    /// applies a complete diff with rows withheld holds every other row,
    /// checks no foreign key for that diff (a withheld row may be the
    /// parent of one it holds), logs at Error and reports the count
    /// (Replica::rows_withheld) until a complete diff withholds none.
    std::uint64_t              withheld = 0;
};

using Message = std::variant<
    HelloMsg,
    ChangesetMsg,
    AckMsg,
    ErrorMsg,
    BucketHashesMsg,
    NeedBucketsMsg,
    RowHashesMsg,
    DiffReadyMsg
>;

// ── OutMessage ──────────────────────────────────────────────────────

// Principle 1, state not messages (docs/principles.md): these are the library's wire messages, not an application queue.
/// A message paired with a transport delivery hint.
struct OutMessage {
    Message  msg;
    Delivery delivery;
};

/// Determine the delivery mode for a message based on its type.
/// BucketHashesMsg, NeedBucketsMsg, RowHashesMsg → BestEffort;
/// everything else → Reliable.
inline Delivery delivery_for(const Message& msg) {
    return std::visit([](const auto& m) -> Delivery {
        using T = std::decay_t<decltype(m)>;
        if constexpr (std::is_same_v<T, BucketHashesMsg> ||
                      std::is_same_v<T, NeedBucketsMsg> ||
                      std::is_same_v<T, RowHashesMsg>) {
            return Delivery::BestEffort;
        }
        return Delivery::Reliable;
    }, msg);
}

/// Wrap a Message with its default delivery hint.
inline OutMessage tagged(Message msg) {
    auto d = delivery_for(msg);
    return {std::move(msg), d};
}

/// Wrap a vector of Messages with their default delivery hints.
inline std::vector<OutMessage> tagged(std::vector<Message> msgs) {
    std::vector<OutMessage> result;
    result.reserve(msgs.size());
    for (auto& m : msgs) {
        result.push_back(tagged(std::move(m)));
    }
    return result;
}

/// The protocol version a replica's session runs at, given the version it
/// was at (`so_far`, 0 before any) and the next message the replica sent:
/// the version its HelloMsg offered, or that its BucketHashesMsg carries.
/// A transport keeps one per connection for share_for_version.
inline std::uint32_t session_version(const Message& from_replica, std::uint32_t so_far) {
    if (auto* h = std::get_if<HelloMsg>(&from_replica)) return h->protocol_version;
    if (auto* b = std::get_if<BucketHashesMsg>(&from_replica); b && b->protocol_version != 0) {
        return b->protocol_version;
    }
    return so_far;
}

/// One session's share of what Master::flush returned, for a replica at
/// `protocol_version` (session_version; 0 while it is unknown). A master
/// sends one stream to every replica; what depends on a replica's version
/// is decided here, per session, never by the master for all of them.
///
/// A commit larger than one message is flushed as n parts under sequence
/// number S + n, after n - 1 empty changesets that hold S + 1 to S + n - 1
/// (ChangesetMsg::parts). At a version that takes parts
/// (protocol_takes_parts) the share is that stream, and the replica applies
/// the commit as one. At 9 the parts are left out and the session is sent
/// ResyncNeeded, so it gets the commit by diff, the path that
/// brings a replica from any state to the master's. At 7 (no partial
/// diff), 8 (Postgres, whose diffs are not chunked) or 0 (not yet known)
/// the empty changesets are dropped and each part goes as a changeset of
/// its own under S + 1 + part: those are applied one by one, so a foreign
/// key whose parent is in a later part is checked before the parent is
/// there (Postgres applies with its triggers off and checks none).
/// Every encoding carries the same sequence numbers, so a session that
/// changes version keeps its place. MasterView::filter applies it for its
/// replica, and Peer for its link; a transport that sends Master::flush to
/// replicas itself calls it for each. Sent to a replica built before
/// parts, a part is refused ("unknown Changeset flags").
std::vector<OutMessage> share_for_version(const std::vector<OutMessage>& flushed,
                                          std::uint32_t protocol_version);

// ── Wire format tags ────────────────────────────────────────────────

enum class MessageTag : std::uint8_t {
    Hello        = 0x01,
    Changeset    = 0x03,
    Ack          = 0x08,
    Error        = 0x09,
    BucketHashes = 0x0A,
    NeedBuckets  = 0x0B,
    RowHashes    = 0x0C,
    DiffReady    = 0x0D,
};

// ── Serialization ───────────────────────────────────────────────────

/// Serialize a Message to a length-prefixed byte buffer.
/// Format: [4-byte total_length LE][1-byte tag][payload...]
std::vector<std::uint8_t> serialize(const Message& msg);

/// Deserialize a byte buffer (including the 4-byte length prefix) into a Message.
Message deserialize(std::span<const std::uint8_t> buf);

/// Callback invoked automatically when a write transaction commits on a
/// Master's database. Receives the tagged changeset messages ready to send.
/// When set, the Master hooks into SQLite's commit notification so that
/// callers never need to call flush() explicitly.
using FlushCallback = std::function<void(const std::vector<OutMessage>&)>;

} // namespace sqlpipe

// ── master.h ────────────────────────────────────────────────────
namespace sqlpipe {

/// How much row hashing a Master or Replica has done for bucket hashes.
/// With incremental hashes, a converge on a database that has not changed
/// adds nothing to rows_hashed.
struct HashStats {
    /// Rows read and hashed to compute bucket hashes.
    std::uint64_t rows_hashed = 0;
    /// Computations that had to read every tracked row.
    std::uint64_t full_scans = 0;
};

// Principles 2 and 4 (docs/principles.md): who said a row is a fact of the shared schema, and so is who owns which partition; neither is a request.
/// Whose rows of a shared table a channel carries (🎯T152,
/// docs/partitioned-tables.md). Several Replicas on one connection may
/// write the same table when each owns a disjoint partition of it. The
/// partition is named by a column of the shared schema that records who
/// said the row: by convention one named `sqlpipe_origin` or starting
/// `sqlpipe_origin_` (`sqlpipe_origin_device`), or the one origin_columns
/// names. Every side has the same schema, so no column is added on the
/// receiving side, and the sender writes its own key into that column like
/// any other fact.
///
/// The value is text: a meaningful key the sender chooses (a device name,
/// preferred) or a UUID the receiver allocates for it. NULL, or a value
/// that is not text, belongs to no channel.
///
/// For a sender (MasterConfig::origin), "the rows I write are":
/// - fixed(v): those whose origin is v.
/// - granted(channel): those whose origin is the one the receiver has
///   granted to its channel of this name (its seq_key there). Known once
///   sqlpipe_origin_grant has reached this database, and kept from then on.
///
/// For a receiver (ReplicaConfig::origin), "this channel owns":
/// - fixed(v): the rows whose origin is v.
/// - learn(): the origin the sender's first rows carry. It is kept with
///   the channel's sequence and holds across restarts. A value another
///   channel on this database holds in the same table is refused.
/// - allocate(): as learn(), and until the sender has said, offer it a new
///   UUID (kept) in sqlpipe_origin_grant. A sender with a key of its own
///   still uses that.
/// - except(v): every origin but v. For a return path: a device's own
///   rows, coming back, must never overwrite what it writes.
/// - except_granted(channel): the same, of the origin granted(channel) is.
///   Until the grant is known, any row here that is not as a channel
///   brought it may be this device's, so the channel leaves those alone.
///
/// Owning an origin is not enough to delete a row, or to write over one. A
/// master that does not have a row has deleted it only if it once had it; a
/// row written or edited here that never left may be the only copy. So a
/// partitioned channel records the content of the rows channels bring in
/// (_sqlpipe_brought, local), and refuses a diff that would delete or
/// replace a row that is not, value for value, as one brought it, naming
/// table, key and origin. A row that took a brought row's key is another row.
struct Origin {
    enum class Kind : std::uint8_t { Fixed, Learn, Except, Allocate, Granted, ExceptGranted };
    Kind        kind = Kind::Learn;
    std::string value;  ///< Empty for Learn and Allocate; a channel for the granted two.

    static Origin fixed(std::string v) { return {Kind::Fixed, std::move(v)}; }
    static Origin learn() { return {Kind::Learn, {}}; }
    static Origin except(std::string v) { return {Kind::Except, std::move(v)}; }
    static Origin allocate() { return {Kind::Allocate, {}}; }
    static Origin granted(std::string channel) { return {Kind::Granted, std::move(channel)}; }
    static Origin except_granted(std::string channel) {
        return {Kind::ExceptGranted, std::move(channel)};
    }
};

/// The CREATE TABLE statements (IF NOT EXISTS) of sqlpipe's replicated
/// tables. They are part of the application's schema: every side has them,
/// and each channel that carries them names them in its table_filter. A
/// database without them still partitions; only the facts below are missing.
///
/// - sqlpipe_origin_claim (id, sqlpipe_origin, tbl, col): written by a
///   Master with an origin. "I, `sqlpipe_origin`, write table `tbl` and
///   stamp column `col`."
/// - sqlpipe_origin_grant (id, sqlpipe_origin, channel, tbl, col, origin,
///   state, reason): written by a Replica with an origin and a `receiver`
///   name. "On me, `sqlpipe_origin`, channel `channel` owns origin `origin`
///   of `tbl`" (state 'bound'), is holding it for its sender ('offered'),
///   or does not take it, for `reason` ('refused').
///
/// Both are facts about now, not a log: a refusal's row goes when the
/// sender's rows are next taken. A grant reaches the sender only if the
/// receiver also publishes to it (a return path).
std::string origin_tables_sql();

/// A row id worked out from what the row is about, the same on every side
/// and in every run: 63 bits, never negative. Ids of a partitioned table
/// must be unique across origins, so make the origin one of the parts:
/// stable_row_id({"fold", "dictation"}).
std::int64_t stable_row_id(std::initializer_list<std::string_view> parts);
std::int64_t stable_row_id(std::span<const std::string_view> parts);

// ── Named schemas (docs/schema-as-rows.md section 4) ────────────────
//
// A database's tables may belong to named schemas, each with one definer,
// its own policy and its own channels, and each failing by itself. A table
// belongs to one schema; the tables in none are the schema `main`, and an
// application with one schema and one channel names none of this. A table
// that leaves its schema's definition stays, with its rows, and travels
// nowhere: it is not in `main` either. What a database receives of a schema
// another sends is a mirror of it: copy what must last into a table this
// side owns (docs/principles.md).
//
// No foreign key, trigger or stated view of a schema may reach a table
// outside it, sqlpipe's own included. A transaction that spans schemas
// arrives in parts: facts that must arrive together belong in one schema.

/// This database's part in a named schema.
struct SchemaRole {
    /// This database defines the schema. Its Replicas of it never adopt
    /// another's definition.
    bool defines = false;
    /// This database writes rows of the schema that others receive. When it
    /// follows the definition, a column the definition drops may hold the
    /// only copy of what it wrote: those values are set aside in
    /// _sqlpipe_kept (tbl, key, col, value, definition), and a migration
    /// its rows are in the way of is refused, not cleared.
    bool sends = false;
    /// The origin of the rows this database writes, when the schema's
    /// tables are partitioned (see Origin); empty: every row is its own.
    std::string part;
};

/// Migrate named schema `schema` to the objects `sql` creates (tables,
/// their indexes and triggers, views), in one transaction: the tables, the
/// values set aside, the membership. It all happens or none does. The
/// schema's other tables stay as they are, out of every schema; tables of
/// other schemas and of `main` are never touched, and a table of another
/// schema is refused. After it, every table comes out as stated, nothing
/// reaches outside the schema, and foreign keys that were enforced hold.
/// A follower that only receives (`role` neither defines nor sends) whose
/// rows are in the way of the migration (a UNIQUE index they break) has them
/// cleared in the same transaction, to be fetched again. Throws
/// Error(SchemaMismatch) naming why, with nothing changed. On a schema
/// whose rows a sender sends, a Replica with ReplicaConfig::schema does this
/// itself under SchemaPolicy::Adopt.
void migrate_schema(sqlite3* db, const std::string& schema, const std::string& sql,
                    const SchemaRole& role, const LogCallback& on_log = nullptr);

/// The definer's change of its schema: migrate_schema with
/// `SchemaRole{.defines = true}`. Also how a schema is first declared over
/// tables the application already has (the same SQL changes nothing but
/// the membership). Its own Masters of the schema carry the new tables at
/// their next flush, and their replicas are made to compare.
void define(sqlite3* db, const std::string& schema, const std::string& sql,
            const LogCallback& on_log = nullptr);

/// Set the connection's authorizer (sqlite3_set_authorizer), and tell
/// sqlpipe it is the one to keep. To learn what a statement reaches,
/// sqlpipe sets an authorizer of its own while it prepares one (a query a
/// subscription watches, a schema's triggers and views when it is
/// migrated), and SQLite has no way to read back the one it replaces: what
/// it puts back afterwards is the one set here, or none. An application
/// that sets one with sqlite3_set_authorizer directly on a connection
/// sqlpipe uses loses it at the first such moment. Null clears it.
void set_authorizer(sqlite3* db,
                    int (*authorizer)(void*, int, const char*, const char*, const char*, const char*),
                    void* arg);

/// The tables and stated views of named schema `schema` on this database.
std::set<std::string> schema_tables(sqlite3* db, const std::string& schema);

/// The definition of named schema `schema` as this database has it: its
/// tables with their indexes and triggers, and its stated views. What a
/// follower migrates to.
std::string schema_sql(sqlite3* db, const std::string& schema);

struct MasterConfig {
    /// If set, only track these tables. nullopt = track all.
    /// An empty set means track nothing. A name matches a table as SQLite
    /// matches it, whatever the case of its ASCII letters; that holds for
    /// every table_filter, for PeerConfig::owned_tables and for the tables
    /// and columns a Scope names. Postgres names match exactly.
    std::optional<std::set<std::string>> table_filter;

    /// Meta-table key for storing the sequence number. It names this
    /// outgoing channel: a database carries any number of Masters and
    /// Replicas, each on its own seq_key. Masters may publish overlapping
    /// tables, and a table a Replica brings in. A key held by a live
    /// channel on the same connection is refused (Error InvalidState),
    /// except by a Master with the same table_filter, which shares it (a
    /// restart). The default "seq" is also a Replica's default, so a
    /// Master and a Replica on one connection need a key of their own.
    /// Keys are claimed on SQLite connections only; on the Postgres engine
    /// nothing checks that two channels' keys differ.
    std::string seq_key = "seq";

    /// Rows per bucket for the diff protocol.
    std::int64_t bucket_size = kDefaultBucketSize;

    /// Largest patchset, in uncompressed bytes, the master builds for one
    /// diff round. A larger difference is sent over several rounds as
    /// partial diffs, so master memory stays near this figure. A round
    /// passes it only when it holds one row larger than it. 0, or a figure
    /// above kMaxChangesetBytes, means kMaxChangesetBytes: no round is ever
    /// too large for one message. A replica older than protocol version 9
    /// cannot take a partial diff and is sent its difference in one message;
    /// a difference larger than one message carries cannot be sent to it at
    /// all, and its round fails with InvalidState.
    std::size_t diff_chunk_bytes = kDefaultDiffChunkBytes;

    /// Keep bucket hashes between diff rounds and rehash only the buckets
    /// written since, so a round costs time proportional to what changed.
    /// The kept hashes are dropped, and the next round reads every row, when
    /// another connection commits, the schema changes, or the round runs
    /// inside an open transaction. false reads every row every round.
    bool incremental_hashes = true;

    /// Notice commits made by other connections to this database. Change
    /// capture sees only this connection, so such rows reach replicas only
    /// through a diff. When flush() finds that another connection has
    /// committed, it sends ErrorMsg{ResyncNeeded} ahead of its changesets and
    /// a live replica converges; a replica that reconnects later is made
    /// to diff rather than trusted on its sequence. The master also takes
    /// a sequence number that no changeset carries, so a replica that has
    /// not converged since meets a sequence gap at the next changeset
    /// rather than applying it over rows it never got. Any foreign commit
    /// counts, including one to a table that is not replicated. false
    /// leaves such rows to the application's own converge() calls.
    bool resync_on_foreign_commit = true;

    /// Diff sync progress callback. nullptr = no reporting.
    ProgressCallback on_progress = nullptr;

    /// Called when a replica's schema fingerprint doesn't match.
    /// The callback may ALTER the local DB to resolve the mismatch,
    /// then return true to recompute and retry the comparison.
    /// nullptr or returning false = send ErrorMsg (default behaviour).
    SchemaMismatchCallback on_schema_mismatch = nullptr;

    /// Log callback. nullptr = discard all log output.
    LogCallback on_log = nullptr;

    /// Automatic flush callback. When set, the Master hooks into SQLite's
    /// commit notification and delivers tagged changeset messages automatically
    /// after each write transaction. No explicit flush() needed.
    /// nullptr = manual flush only (caller must call flush()).
    /// Every auto-flushing Master on a connection hears every commit on it,
    /// and delivers when the call that committed returns: its own exec(),
    /// another Master's exec(), Database::exec(), or a Replica or Peer
    /// applying a change. So on_flush may run inside those calls. A failure
    /// in it is rethrown by an exec(); from a Replica's call it is logged
    /// (on_log, Error) and the replica's result is still returned. An exec()
    /// that throws after committing (a later statement or a subscription
    /// callback failed) still delivers what it committed; its own exception
    /// reaches the caller and an on_flush failure is then logged. A write
    /// made on the handle directly goes out at the next of those calls on
    /// the connection, or at flush(). A write on_flush itself commits (an
    /// exec inside it, on this Master or any other channel) does not call
    /// this on_flush again from within itself: it rides out in this
    /// Master's next changeset, sent at its next delivery (the next commit
    /// on the connection) or flush(). If on_flush opens a transaction and
    /// returns inside it, Masters on the connection not yet delivered wait
    /// until it ends and deliver at the next of those calls.
    /// SQLite keeps one commit hook per connection, and sqlpipe sets it
    /// while any auto-flushing Master is on the connection. Its API does not
    /// give the replaced hook's function, so a hook the application set
    /// before is replaced (logged at Warn) and no longer runs; sqlpipe never
    /// clears a hook, so one set afterwards stays (and silences auto-flush).
    FlushCallback on_flush = nullptr;

    /// Maximum number of recent changesets to retain for queue-based
    /// replay on reconnect. When a replica reconnects with a seq that
    /// is behind but still within the queue, the master replays from
    /// the queue instead of running a full diff sync.
    /// 0 = no queue (always diff sync on reconnect). Default: 64.
    std::size_t changeset_queue_size = 64;

    /// This Master serves exactly one replica. Peer sets it on the Master
    /// inside each peer link. When true, the session that collects changes
    /// for flush() restarts at the instant the handshake diff is built, and
    /// every row it had recorded is sent in that diff as the row now stands.
    /// A write committed while the handshake is in progress then reaches
    /// the replica exactly once: in the diff, never again as a changeset.
    /// Leave it false for a Master that fans out to several replicas:
    /// restarting the session for one replica's handshake would drop
    /// unflushed changes the replicas already live still need.
    bool exclusive_replica = false;

    /// The origin this database writes (Origin::fixed or Origin::granted).
    /// Of each table with an origin column the Master then publishes only
    /// the rows of that origin, in changesets and diffs alike, whatever
    /// else the database holds. And flush() refuses (Error InvalidState, or
    /// through exec() when auto-flushing) while the application has written
    /// a row here that carries another origin, or has changed or deleted a
    /// row an incoming channel brought in: nothing is sent, including the
    /// good rows, until the row is put right, and then everything goes. It
    /// refuses for what was written on this connection since the Master was
    /// made; a stray row from before, or from another connection, is named
    /// in the log and never sent. While the Master lives no Replica on the connection may own
    /// its origin: the return path is Origin::except. With
    /// sqlpipe_origin_claim in the database it records there what it
    /// writes. nullopt: every row is published and none is checked.
    /// SQLite engine only.
    std::optional<Origin> origin;

    /// Origin columns for tables that do not follow the naming convention:
    /// table → column.
    std::map<std::string, std::string> origin_columns;

    /// The named schema this channel sends (see migrate_schema): its
    /// tables, whatever they are now. Empty: no named schema, as before.
    /// Not with a table_filter. SQLite engine only. At the end, so
    /// positional initialisation of the fields before it is as it was.
    std::string schema;

    /// The most one flush sends as a changeset, in bytes. What a flush
    /// finds beyond it goes by diff: the replicas are asked to converge, and
    /// get the rows in rounds of diff_chunk_bytes. A replica applies a
    /// changeset whole, so one of many megabytes keeps its connection to
    /// itself, shows nothing until the end and starts again after a cut;
    /// rounds do none of that, but a reader may see part of a commit
    /// between two. 0: no limit but what a replica gathers
    /// (kMaxGatheredChangesetBytes).
    std::size_t max_flush_bytes = 0;
};

// Principle 3, convergence is the delivery (docs/principles.md): a changeset is how state converges, not a message for the application to confirm.
/// The sending side of the replication protocol.
///
/// Does NOT own the sqlite3* handle. Caller must keep it open for
/// the Master's lifetime.
///
/// Threads. A Master, Replica or Peer is called from one thread at a time,
/// but its connection may be written from any thread meanwhile, provided
/// the connection has a mutex (SQLite's default serialized mode; not
/// SQLITE_OPEN_NOMUTEX). Each call into one holds the connection's mutex
/// throughout, so another thread's statement runs wholly before the call
/// or wholly after it: a commit that lands while flush() runs is in that
/// flush or the next, never lost. A connection without a mutex is the
/// application's to keep to one thread at a time. Logging and progress
/// callbacks run with the mutex held, on the calling thread; on_flush runs
/// without it. flush() (and Peer::flush()) inside an open transaction
/// (any thread's) returns nothing and keeps what is recorded for the first
/// flush after it ends. Every other call that reads or writes replicated
/// rows, on a Master, MasterView, Replica or Peer (handle_message, hello,
/// converge, look_at_schema, start, begin_prediction, Peer::reset), throws
/// InvalidState inside one, since
/// what it read or wrote would be joined to a transaction that may yet
/// roll back. The caller ends the transaction and calls again; a transport
/// that drops the link for it has the replica converge when it dials
/// again. A Replica's prediction is its own transaction: handle_message
/// queues behind it (queue_while_predicting) or rolls a committed one back
/// first, as before, and refuses only while one is still being drafted.
///
/// Size. No message a Master sends is larger than kMaxMessageSize, so no
/// row can stop a link. A write that would make a row of a published table
/// too large for any message, even as an insert, is refused where it is
/// made: on Postgres in any session (SQLSTATE 54000), on SQLite on the
/// Master's own connection (SQLITE_TOOBIG, from TEMP triggers named
/// sqlpipe_fits_*, which name no column, so the application's DDL never
/// meets them). Tables it does not publish take rows of any size. A flush
/// larger than one message goes as parts of one changeset
/// (ChangesetMsg::parts), which a replica applies as one (it gathers at most
/// kMaxChangesetParts and kMaxGatheredChangesetBytes, and a larger commit
/// goes by diff); a session at a version that takes no parts gets the
/// form share_for_version gives its version. A diff round stops at
/// MasterConfig::diff_chunk_bytes. A row too large that got past the
/// refusal (written on another SQLite connection, or before the Master)
/// is left out of every diff and changeset: it is logged at Error each
/// time, counted by rows_too_large(), and a complete diff tells the replica
/// how many it left out (DiffReadyMsg::withheld, Replica::rows_withheld),
/// which then skips its foreign key check rather than clear its rows.
class Master {
public:
    // By const reference, not by value. Passing MasterConfig by value
    // drops exclusive_replica, so a peer handshake then sends those rows
    // again in the first live changeset.
    explicit Master(sqlite3* db, const MasterConfig& config = {});
#ifndef EMSCRIPTEN
    explicit Master(PGconn* conn, const MasterConfig& config = {});
#endif
    ~Master();

    Master(const Master&) = delete;
    Master& operator=(const Master&) = delete;
    Master(Master&&) noexcept;
    Master& operator=(Master&&) noexcept;

    /// Execute SQL on the master's database. If on_flush is set, any
    /// committed changes are automatically delivered via the callback, as
    /// are those of every other auto-flushing Master on the connection.
    void exec(const std::string& sql);

    /// Call after committing a write transaction. Extracts the changeset,
    /// assigns a sequence number, and returns the tagged messages to send
    /// to connected replicas. Returns empty if nothing changed, or if a
    /// transaction is open on the connection (see "Threads" above). What
    /// was recorded goes as parts of one changeset (ChangesetMsg::parts)
    /// when it is larger than one message carries.
    std::vector<OutMessage> flush();

    /// Process an incoming message from a replica.
    std::vector<OutMessage> handle_message(const Message& msg);

    /// The origin to write rows with (MasterConfig::origin); nullopt when
    /// none is configured or none has been granted yet.
    std::optional<std::string> origin();

    Seq current_seq() const noexcept;
    SchemaVersion schema_version() const;

    /// Row hashing done for diff rounds so far (zero on Postgres).
    HashStats hash_stats() const;

    /// How many times this Master has left a row out of a diff or a
    /// changeset because no message can carry it (larger than
    /// kMaxChangesetBytes as an insert), on either engine. Each is also
    /// logged at Error with its table and key. A replica that converged
    /// past such a row is Live without it. Zero means every row this
    /// Master was asked to send was sent.
    std::uint64_t rows_too_large() const noexcept;

private:
    friend class MasterView;
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

struct MasterViewConfig {
    /// The rows this replica may ever be sent, and the columns of them.
    /// Whatever scope it asks for is narrowed to this, rows and columns,
    /// so a replica cannot widen it: a column the limit leaves out is
    /// never sent, and a request that compares or follows such a column
    /// is refused for that round (ProtocolError). nullopt = every row the
    /// master tracks.
    std::optional<Scope> limit;

    /// The replica's scope, decided here. A scope the replica sends is
    /// ignored. nullopt = the replica chooses, inside `limit`.
    std::optional<Scope> fixed;

    /// `limit` and `fixed` as queries: query_scope() of the list, derived
    /// against the master's database when the view is made and again
    /// when its schema changes. A list that is not accepted throws
    /// ScopeRefused from the constructor. One that a later schema refuses
    /// states no scope: the view sends this replica no rows, and refuses
    /// its rounds by the rule's name, until the schema takes the queries
    /// again. Give a scope or its queries, not both (InvalidState).
    ///
    /// A parent row with no matching child is still held, so a join in
    /// these queries does not keep a parent row from the replica. Limited
    /// to
    ///
    ///     SELECT d.title, p.url FROM documents d
    ///     JOIN published p ON p.doc_id = d.id WHERE d.tenant = 't1'
    ///
    /// the replica may be sent the unpublished documents of t1 too (the
    /// columns the query reads of them). What bounds a parent's rows is a
    /// comparison on the parent, or on a table the parent joins to
    /// (query_scope()).
    std::optional<std::vector<std::string>> limit_queries;
    std::optional<std::vector<std::string>> fixed_queries;
};

/// One replica's view of a Master: the part of the database that replica
/// holds. Use one per connected replica that is to receive less than
/// everything, in place of the Master's own message calls:
///
///     MasterView view(master, {.limit = rows_this_user_may_see});
///     send(view.handle_message(from_replica));     // not master.handle_message
///     auto flushed = master.flush();               // once, for all replicas
///     send(view.filter(flushed));                  // this replica's share
///
/// A replica says what it wants with Replica::set_scope, which travels in
/// every round it starts. The view compares and diffs only the rows in
/// scope, and filter() turns each flushed changeset into the rows that
/// replica should now hold and the rows it should drop.
///
/// Rows reach the replica only under a scope this view has granted: one
/// that compiled, against the schema as it is, from the limit and from
/// what the replica asked for in a round the master took (or, for a
/// replica that states no scope, in its handshake).
///
///   - Before the first grant filter() passes no changeset, only notices.
///   - A request the view refuses (ProtocolError for that round) changes
///     nothing: the replica goes on under the scope it was last granted,
///     or under none.
///   - A diff round belongs to the view that took it. Row hashes for a
///     round this view's replica did not open are refused (ProtocolError),
///     and nothing one view's replica sends reads, replaces or ends
///     another's round, whatever ids the replicas chose.
///   - A grant is of one schema. When the master's schema changes, the
///     grant ends: filter() passes no changeset and tells the replica to
///     converge (the master's own notice of the change, or ResyncNeeded),
///     and the round that follows grants again under the new schema, or
///     is refused.
///
/// With no limit, no fixed scope and a replica that asks for none, the
/// grant is everything the master publishes, and from the replica's
/// handshake on the view changes nothing.
///
/// SQLite engine only. The view must not outlive its Master.
class MasterView {
public:
    explicit MasterView(Master& master, MasterViewConfig config = {});
    ~MasterView();
    MasterView(MasterView&&) noexcept;
    MasterView& operator=(MasterView&&) noexcept;

    /// Process a message from this view's replica.
    std::vector<OutMessage> handle_message(const Message& msg);

    /// This replica's share of what Master::flush() returned. Call it for
    /// every flush, in order: a scoped replica is sent a message for each
    /// sequence number even when none of its rows changed. Under a scope,
    /// what passes besides its own share are flush()'s notices (ResyncNeeded
    /// and SchemaMismatch) and nothing else. It is also
    /// share_for_version for the version this view's replica runs at, as
    /// its messages through handle_message said.
    std::vector<OutMessage> filter(const std::vector<OutMessage>& flushed);

    /// Whether this replica currently receives less than everything.
    bool scoped() const noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace sqlpipe

// ── replica.h ───────────────────────────────────────────────────
namespace sqlpipe {

struct ReplicaConfig {
    /// Called when a conflict occurs during changeset application.
    /// Default (nullptr): ConflictAction::Abort.
    ConflictCallback on_conflict = nullptr;

    /// Called after a message from the master changed something a query can
    /// see, with the tables of `HandleResult::changes`, once the change is
    /// committed: rows, and a schema the replica adopted (OpType::Schema).
    /// A message that changed nothing, however it leaves the replica
    /// (Live, with a diff that found nothing to fetch, included), does not
    /// call it, so a callback that converges the replica ends. `Database::replica` sets
    /// this so the Database's subscriptions fire; set it yourself to learn
    /// of applied changes without reading every HandleResult.
    ChangesCallback on_changes = nullptr;

    /// If set, only manage these tables during diff sync.
    /// nullopt = all tracked tables (default). Empty set = nothing.
    /// A table is written by at most one Replica on a connection: one whose
    /// tables overlap another live Replica's is refused when it is made
    /// (Error InvalidState, naming the table and both seq_keys). A filter
    /// claims the tables it names, existing or not. nullopt claims every
    /// table, including ones made later (it writes them too), so it is the
    /// only Replica on its connection. A Peer's incoming side is a Replica
    /// on "replica_seq" filtered to the remote peer's tables. SQLite only:
    /// nothing is claimed on the Postgres engine.
    std::optional<std::set<std::string>> table_filter;

    /// Own only a partition of the tables that have an origin column (see
    /// Origin). Such a table may be written by other Replicas on this
    /// connection that own other partitions of it. An incoming row whose
    /// origin is not this channel's, or that would overwrite or delete a
    /// row of another origin, is refused (ProtocolError; rows and sequence
    /// unchanged). A diff round compares and replaces only this channel's
    /// rows, never another's. One that would delete or replace a row that is
    /// not as a channel brought it here (never brought, or edited since) is
    /// refused the same way: write the row under this database's own origin,
    /// or delete it, and converge again. A table with no origin column is
    /// owned whole.
    /// One created or altered while the Replica lives is taken into account
    /// at the next message: partitioned if it has an origin column, and
    /// refused if this channel may then not write it beside another. With
    /// no table_filter the Replica is still the only one on its connection.
    /// nullopt: the channel owns its tables whole. SQLite engine only.
    std::optional<Origin> origin;

    /// Origin columns for tables that do not follow the naming convention:
    /// table → column.
    std::map<std::string, std::string> origin_columns;

    /// This database's own name as an origin ("mac"): what it signs the
    /// grants it records in sqlpipe_origin_grant with. Empty records none.
    /// The same as MasterConfig::origin where the connection has both.
    std::string receiver;

    /// Meta-table key for storing the sequence number. It names this
    /// incoming channel; give each channel on a database its own (the
    /// default "seq" is a Master's default too). A Replica made again on
    /// the same key and tables (names compared ignoring ASCII case) while
    /// the old one lives (a reconnect) shares its claim, until the last of
    /// them is gone.
    std::string seq_key = "seq";

    /// Rows per bucket for the diff protocol.
    std::int64_t bucket_size = kDefaultBucketSize;

    /// Keep bucket hashes between diff rounds and rehash only the buckets
    /// written since, so a round costs time proportional to what changed.
    /// The kept hashes are dropped, and the next round reads every row, when
    /// another connection commits, the schema changes, or the round runs
    /// inside an open transaction. false reads every row every round.
    bool incremental_hashes = true;

    /// Protocol version to offer first. A master that refuses it is offered
    /// kBaseProtocolVersion without the application doing anything. Set to
    /// kBaseProtocolVersion to pin a deployment to the older protocol.
    std::uint32_t protocol_version = kProtocolVersion;

    /// Diff sync progress callback. nullptr = no reporting.
    ProgressCallback on_progress = nullptr;

    /// Called when a SchemaMismatch error is received from the master.
    /// The callback may ALTER the local DB to match the master's schema,
    /// then return true to auto-reset to Init state (caller should retry
    /// the handshake). nullptr or returning false = transition to Error
    /// state (default behaviour).
    SchemaMismatchCallback on_schema_mismatch = nullptr;

    /// What to do about a schema mismatch when on_schema_mismatch is not
    /// set (see SchemaPolicy).
    SchemaPolicy schema_policy = SchemaPolicy::Refuse;

    /// Log callback. nullptr = discard all log output.
    LogCallback on_log = nullptr;

    /// When true, messages received while a prediction is active (Drafting
    /// or Committed) are queued instead of applied, so inbound truth cannot
    /// clobber the local sandbox mid-gesture. Call `end_prediction()` (or
    /// `rollback_prediction()`) to roll back the savepoint and apply the
    /// queue in order. Default false preserves historical behaviour: a
    /// Committed prediction is auto-rolled back on the next handle_message.
    /// A message is checked as it arrives, and a malformed one is refused
    /// then rather than queued. The queue holds up to 4096 messages or 256
    /// MiB; every message is charged for all it carries (an Error's text, a
    /// BucketHashes' buckets and scope, a Hello's table names), plus the
    /// fixed size of a message, not just changeset rows. Past either limit,
    /// what it held and what comes after are dropped, and the end of the
    /// prediction brings the rows by a round instead (see `end_prediction`).
    /// With the changesets held before the replica is Live and the parts of
    /// one changeset, the most a peer can make a Replica hold is
    /// kMaxReplicaHeldBytes (768 MiB), 1 GiB at the peak of joining parts.
    bool queue_while_predicting = false;

    /// The named schema this channel receives (see migrate_schema): its
    /// tables, whatever they are now. Empty: no named schema, as before.
    /// Not with a table_filter. Under SchemaPolicy::Adopt the sender's
    /// definition is taken up by migrate_schema with schema_role, which
    /// changes the schema's tables only; a migration that fails is tried
    /// once for each definition the sender states, and again when the
    /// Replica is made again. A database that defines the schema never
    /// adopts. SQLite engine only. At the end with schema_role, so
    /// positional initialisation of the fields before them is as it was.
    std::string schema;

    /// This database's part in `schema`.
    SchemaRole schema_role;
};

/// The channel of the blob store's tables (see blob_tables_sql), and nothing
/// else: seq_key "sqlpipe_blob", the two tables, and what suits 64 KiB rows.
/// Rounds of about 1 MiB; buckets of 16 rows, the same amount, since a
/// bucket is hashed again for each round that writes in it, and the default
/// of 1024 would read a 64 MB value once a round; no changeset queue, which
/// would keep 64 MB of chunks in memory to replay what a diff finds by hash.
/// Add callbacks, or a filter of other tables, to what they return.
MasterConfig blob_master_config();
ReplicaConfig blob_replica_config();

/// Protocol progress visible without reading `_sqlpipe_meta`.
/// `Live` means the handshake finished, not that the replica has every
/// committed row and not that the source data is fresh. Compare
/// `current_seq()` with the writer's sequence; remote progress stays
/// unknown (`observed_remote_seq() == nullopt`) until a Hello, DiffReady,
/// or applied changeset supplies one. The core does not time out a link.
/// The caller detects transport loss or a stall and calls `reset()`,
/// which returns the replica to `Unsynchronized`.
enum class SyncStatus : std::uint8_t {
    Unsynchronized,  ///< Init, or reset() after the caller reports link loss.
    Synchronizing,   ///< Handshake or diff in progress.
    Live,            ///< Handshake complete. Not a freshness certificate.
    Failed,          ///< Terminal protocol error (State::Error).
};

/// Return type for Replica::handle_message.
struct HandleResult {
    std::vector<OutMessage>   messages;       ///< Tagged protocol responses to send back.
    /// What this call changed that a query can see: row changes applied, and
    /// a table whose shape changed (OpType::Schema). Empty means nothing a
    /// query reads is different, so the rule for every binding is one line:
    /// notify your queries when this is not empty.
    std::vector<ChangeEvent>  changes;
};

// Principle 3, convergence is the delivery (docs/principles.md): converge() is the delivery; add no application acks, retries or backoff on top.
/// The receiving side of the replication protocol.
///
/// Does NOT own the sqlite3* handle. Caller must keep it open for
/// the Replica's lifetime.
class Replica {
public:
    explicit Replica(sqlite3* db, ReplicaConfig config = {});
#ifndef EMSCRIPTEN
    explicit Replica(PGconn* conn, ReplicaConfig config = {});
#endif
    ~Replica();

    Replica(const Replica&) = delete;
    Replica& operator=(const Replica&) = delete;
    Replica(Replica&&) noexcept;
    Replica& operator=(Replica&&) noexcept;

    /// A schema change on this database that may have moved the rows taken
    /// from the master (a table dropped and made again, a column dropped, a
    /// rebuild), made by this program or another and also while no Replica
    /// was open, is found here, in converge(), in handle_message() and in
    /// Peer::flush(). The sequence is then no longer offered to the master,
    /// and a replica that was syncing starts a round. Until one of these is
    /// called state() says what it said: after such a change on a standalone
    /// Replica whose master may be quiet, call converge().

    /// Generate the initial HelloMsg to send to the master.
    OutMessage hello() const;

    /// Initiate a convergence round. Computes and returns bucket hashes
    /// for the current local state. The master compares these against its
    /// own state and responds with NeedBuckets/DiffReady.
    ///
    /// Can be called in any state — Init, Live, or after reset().
    /// Unlike hello(), does not require a handshake sequence. The master
    /// processes the BucketHashes directly without a prior HelloMsg.
    ///
    /// Use this for:
    /// - Periodic convergence checks (are we still in sync?)
    /// - Reconnection without full handshake
    /// - Loss-tolerant sync over unreliable channels
    ///
    /// A DiffReady below current_seq() during a round fails the round:
    /// state() becomes Error and HandleResult::messages reports ProtocolError.
    /// Rows and the persisted sequence are unchanged. A stale reply while
    /// Live is ignored. Restoring/replacing a master with older history is
    /// not automatically supported: restore its history or explicitly
    /// rebuild the replica before syncing. reset() alone retains its sequence.
    std::vector<OutMessage> converge();

    /// Process an incoming message from the master.
    HandleResult handle_message(const Message& msg);

    /// Process multiple messages, announcing the changes (on_changes) once
    /// all are applied. More efficient than calling handle_message() in a
    /// loop when processing a burst of messages.
    HandleResult handle_messages(std::span<const Message> msgs);

    /// Begin an optimistic prediction. Creates a SQLite SAVEPOINT.
    /// Only one prediction can be active at a time.
    /// While active, the client can write optimistically to the local
    /// database and subscriptions will fire with the predicted state.
    void begin_prediction();

    /// Finalise the prediction — the client is done editing and will
    /// send the action to the server. The savepoint stays open until
    /// `end_prediction()` / `rollback_prediction()`, or (when
    /// `queue_while_predicting` is false) the next `handle_message`,
    /// which auto-rollbacks.
    void commit_prediction();

    /// End an active prediction: roll back the savepoint, then apply any
    /// messages queued under `queue_while_predicting`. Returns the combined
    /// HandleResult from applying the queue (empty if none were queued).
    /// When the queue overflowed and was dropped, it returns instead the
    /// messages that start a round (as `converge()`): send them to the
    /// master. Throws if no prediction is active.
    HandleResult end_prediction();

    /// Cancel the prediction (same savepoint rollback as `end_prediction`).
    /// Any queued inbound messages are still applied afterwards so truth
    /// catches up; their HandleResult is discarded. Prefer `end_prediction`
    /// when you need subscription/change results from the drain. After an
    /// overflowed queue it starts no round: it returns nothing, so it has no
    /// way to hand the caller the round's first message (and the C, Go and
    /// Swift bindings, which return only an error, would drop it). A Live
    /// replica is shown the gap by the master's next changeset. A replica
    /// mid-round whose round messages were in the dropped queue waits for
    /// the round's answer until `reset()` and a new handshake or
    /// `converge()`. A caller that queues while predicting, and cannot
    /// promise to reset or converge soon, ends predictions with
    /// `end_prediction`, which converges.
    void rollback_prediction();

    /// Number of inbound messages held while `queue_while_predicting` is
    /// set and a prediction is active. Zero when not queueing.
    std::size_t prediction_queue_size() const noexcept;

    /// Whether this replica was constructed with queue_while_predicting.
    bool queues_while_predicting() const noexcept;

    /// Reset to Init state for reconnection. Call this when the transport
    /// reports disconnect or a stalled link; sqlpipe does not detect that
    /// itself. Subscriptions are preserved; they re-evaluate after the next
    /// handshake applies changes. Also rolls back any active prediction and
    /// drops any queued inbound messages without applying them
    /// (reconnect/diff will resync). Clears observed remote progress.
    void reset();

    Seq current_seq() const noexcept;

    /// Rows the master holds that this replica does not, because no
    /// message carries one of them (DiffReadyMsg::withheld, Master::
    /// rows_too_large), as of the last complete diff, which stores it with
    /// the rows. Zero when this replica holds everything the master
    /// publishes to it. While it is not zero the replica is Live but
    /// incomplete, and its foreign keys may name a parent it lacks; each
    /// such diff is logged at Error. A session at a version without the
    /// count (protocol_takes_parts) says nothing, and counts as zero.
    /// Throws Error when the count cannot be read (the database is locked,
    /// say): a failure is never reported as zero.
    std::uint64_t rows_withheld() const;

    /// Row hashing done for diff rounds so far (zero on Postgres).
    HashStats hash_stats() const;

    /// Hold only the rows `scope` admits; nullopt goes back to holding
    /// everything. Takes effect with the next converge(), which carries
    /// the scope to the master, fetches the rows that are now in scope and
    /// deletes the ones that are not. A table the scope does not list is
    /// emptied: keep a table of the replica's own out of
    /// ReplicaConfig::table_filter, as always. The master must serve this
    /// replica through a MasterView, or it is sent everything. SQLite
    /// engine only.
    void set_scope(std::optional<Scope> scope);

    /// Hold exactly what these queries read: each converge() asks for the
    /// union of scope_of_query() over them, naming only tables this replica
    /// replicates (its table_filter, if it has one), and derives it again
    /// when the schema has changed. The list replaces the one before and
    /// any scope set; set_scope() replaces it in turn. An empty list holds
    /// nothing. Throws, changing nothing, when a query's scope cannot be
    /// derived. Takes effect with the next converge(), like set_scope. To
    /// query the replica's rows, subscribe on the database
    /// (Database::subscribe, or QueryWatch over the handle): the two lists
    /// are independent. SQLite engine only.
    void set_scope_queries(std::vector<std::string> queries);

    /// Hold exactly what these queries state, rows and columns alike:
    /// query_scope() of the list, derived again when the schema changes.
    /// Unlike set_scope_queries, a list that is not accepted (a query of
    /// another shape, one that reads a table this replica does not
    /// replicate, two that read different columns of one table) throws
    /// ScopeRefused with nothing changed, and is never widened to whole
    /// tables. If a later schema change leaves the list refused, the
    /// replica has no scope to state and states none from the schema
    /// before: converge() throws ScopeRefused with nothing changed, and a
    /// message from the master that would start a round is handled, its
    /// round is not sent, and handle_message throws ScopeRefused. Set
    /// queries the schema takes and converge. Replaces any scope set;
    /// takes effect with the next converge(). SQLite engine only.
    void set_query_scope(std::vector<std::string> queries);

    /// The scope in effect: the last set, or derived by the last converge()
    /// from set_scope_queries().
    const std::optional<Scope>& scope() const;

    /// Last remote sequence observed from the master. `nullopt` until a
    /// Hello, DiffReady, or applied changeset reports one (unknown).
    std::optional<Seq> observed_remote_seq() const;

    SchemaVersion schema_version() const;

    /// Replica connection lifecycle state.
    enum class State : std::uint8_t {
        Init,        ///< Created but hello() not yet called.
        Handshake,   ///< hello() sent, awaiting master's response.
        DiffBuckets, ///< Sent bucket hashes, awaiting NeedBucketsMsg.
        DiffRows,    ///< Sent row hashes (or skipped), awaiting DiffReadyMsg.
        Live,        ///< Streaming; ready for real-time changesets.
        Error,       ///< A protocol or application error occurred.
    };

    State state() const noexcept;

    /// `state()` grouped for callers that should not treat Live as freshness.
    SyncStatus sync_status() const;

private:
    friend class Peer;
    /// handle_message()'s look at the schema, with no message.
    std::vector<OutMessage> look_at_schema();

    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace sqlpipe

// ── peer.h ──────────────────────────────────────────────────────
namespace sqlpipe {

/// Server-side callback to approve or reject a client's ownership request.
/// Receives the set of tables the client wants to own.
/// Returns true to approve, false to reject.
using ApproveOwnershipCallback = std::function<bool(
    const std::set<std::string>& requested_tables)>;

/// Explicit role for a Peer in the handshake protocol.
enum class PeerRole : std::uint8_t {
    Client,  ///< Initiates the handshake via start(). Sends owned_tables.
    Server,  ///< Waits for the client's hello. Validates ownership.
};

struct PeerConfig {
    /// Peer role — determines handshake behaviour.
    PeerRole role = PeerRole::Client;

    /// Glob patterns for tables this peer wants to own (client-side).
    /// Patterns are matched against tracked tables using SQLite GLOB
    /// semantics (* = any sequence, ? = any char, [...] = character class),
    /// which tell upper case from lower. An entry with none of `*`, `?`
    /// and `[` is a table's name and is matched as SQLite matches names:
    /// `Users` owns a table created as `users` (Postgres: exactly).
    /// Use "*" to own all user tables. Resolved at start() time.
    /// Ignored on the server side (computed as complement of client's).
    std::set<std::string> owned_tables;

    /// If set, only consider these tables for replication.
    /// nullopt = all user tables (default). owned_tables must be a subset.
    /// Complement (remote tables) is computed within this filtered set.
    std::optional<std::set<std::string>> table_filter;

    /// Decides the tables the other side may own, on the side that
    /// accepts its hello (a Server, or any Peer that has not called
    /// start()). Return true to approve. Every claim is also held to
    /// table_filter when that is set.
    ///
    /// Without it a claim is refused (OwnershipRejected) unless
    /// approve_any_ownership is set: table_filter bounds what may be
    /// claimed, and approves nothing. A peer that says nothing about what
    /// the other side may own does not hand it every table it names.
    ApproveOwnershipCallback approve_ownership = nullptr;

    /// Conflict callback for the internal Replica.
    ConflictCallback on_conflict = nullptr;

    /// Called after a message from the other side changed rows, with the
    /// tables it touched (see ReplicaConfig::on_changes).
    ChangesCallback on_changes = nullptr;

    /// Diff sync progress callback. nullptr = no reporting.
    /// Forwarded to both the internal Master and Replica.
    ProgressCallback on_progress = nullptr;

    /// Called when a schema mismatch is detected during handshake.
    /// Forwarded to both the internal Master and Replica.
    SchemaMismatchCallback on_schema_mismatch = nullptr;

    /// Passed to the inner Replica (see ReplicaConfig::schema_policy). Only
    /// the tables the other side owns are ever migrated.
    SchemaPolicy schema_policy = SchemaPolicy::Refuse;

    /// Log callback. nullptr = discard all log output.
    /// Forwarded to both the internal Master and Replica.
    LogCallback on_log = nullptr;

    /// Accept any claim when approve_ownership is not set: whoever
    /// connects may become master of every table it names (within
    /// table_filter, when that is set), and replace their rows. The
    /// behaviour before 0.46.0, for a link whose other end is trusted with
    /// those tables. Default false. Last, so positional initialisation is
    /// unchanged.
    bool approve_any_ownership = false;
};

/// Identifies whether the sender was acting as master or replica.
enum class SenderRole : std::uint8_t {
    AsMaster  = 0,  ///< Sender is acting as master (replicating owned tables).
    AsReplica = 1,  ///< Sender is acting as replica (acks/hellos for other side).
};

/// A protocol message with a directional tag for peer-to-peer routing.
struct PeerMessage {
    SenderRole sender_role;
    Message    payload;
};

/// A peer message paired with a transport delivery hint.
struct PeerOutMessage {
    PeerMessage msg;
    Delivery    delivery;
};

/// Wrap a PeerMessage with its default delivery hint.
inline PeerOutMessage tagged(PeerMessage msg) {
    auto d = delivery_for(msg.payload);
    return {std::move(msg), d};
}

/// Wrap a vector of PeerMessages with their default delivery hints.
inline std::vector<PeerOutMessage> tagged(std::vector<PeerMessage> msgs) {
    std::vector<PeerOutMessage> result;
    result.reserve(msgs.size());
    for (auto& m : msgs) {
        result.push_back(tagged(std::move(m)));
    }
    return result;
}

/// Return type for Peer::handle_message.
struct PeerHandleResult {
    std::vector<PeerOutMessage> messages;       ///< Tagged protocol responses.
    std::vector<ChangeEvent>    changes;        ///< Row-level changes applied.
};

// Principle 2, stable identity (docs/principles.md): each side owns tables of facts keyed by stable identity, never by list position.
/// Bidirectional replication peer.
///
/// Wraps a Master (for owned tables) and a Replica (for the remote peer's
/// tables) behind a symmetric API.
///
/// Does NOT own the sqlite3* handle.
class Peer {
public:
    explicit Peer(sqlite3* db, PeerConfig config = {});
#ifndef EMSCRIPTEN
    explicit Peer(PGconn* conn, PeerConfig config = {});
#endif
    ~Peer();

    Peer(const Peer&) = delete;
    Peer& operator=(const Peer&) = delete;
    Peer(Peer&&) noexcept;
    Peer& operator=(Peer&&) noexcept;

    /// Initiate the handshake (client only).
    /// Returns tagged PeerMessages to send to the remote peer.
    std::vector<PeerOutMessage> start();

    /// Flush local changes on owned tables.
    /// Returns tagged PeerMessages to send to the remote peer.
    std::vector<PeerOutMessage> flush();

    /// Process an incoming PeerMessage from the remote peer.
    PeerHandleResult handle_message(const PeerMessage& msg);

    /// Reset to Init for reconnection. Call start() again to re-handshake.
    /// Neither may be called from one of this Peer's own callbacks, which
    /// would destroy what is calling: that throws InvalidState.
    /// Table ownership is preserved.
    void reset();

    /// Peer lifecycle state.
    enum class State : std::uint8_t {
        Init,        ///< Created, not yet started.
        Negotiating, ///< Ownership negotiation in progress.
        Diffing,     ///< Diff sync in progress.
        Live,        ///< Both directions are live.
        Error,       ///< A protocol or application error occurred.
    };

    State state() const noexcept;

    /// `state()` grouped the same way as `Replica::sync_status`.
    SyncStatus sync_status() const;

    /// The tables this peer owns (mastering).
    const std::set<std::string>& owned_tables() const noexcept;

    /// The tables the remote peer owns (replicating).
    const std::set<std::string>& remote_tables() const noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

/// Serialize a PeerMessage to a length-prefixed byte buffer.
/// Format: [4B LE length][1B sender_role][1B tag][payload...]
std::vector<std::uint8_t> serialize(const PeerMessage& msg);

/// Deserialize a byte buffer into a PeerMessage.
PeerMessage deserialize_peer(std::span<const std::uint8_t> buf);

// ── relay.h ─────────────────────────────────────────────────────

/// Callback to deliver a tagged message to a downstream sink.
using SinkCallback = std::function<void(const OutMessage&)>;

// Principle 3, convergence is the delivery (docs/principles.md): a relay chains replicas so state converges downstream.
/// Configuration for a Relay node.
struct RelayConfig {
    /// Optional table filter (same semantics as MasterConfig/ReplicaConfig).
    std::optional<std::set<std::string>> table_filter;

    /// Conflict callback for the internal Replica.
    ConflictCallback on_conflict = nullptr;

    /// Schema mismatch callback for the internal Replica.
    SchemaMismatchCallback on_schema_mismatch = nullptr;

    /// Log callback forwarded to both internal Master and Replica.
    LogCallback on_log = nullptr;
};

/// A relay node that receives changesets from an upstream Master and
/// broadcasts them to downstream Replica sinks.
///
/// Internally owns a Replica (upstream) and a Master (downstream) on
/// the same sqlite3* handle. The SQLite session extension captures
/// changeset_apply writes, so the Master's session sees the Replica's
/// applied changes and can flush them downstream.
///
/// Does NOT own the sqlite3* handle.
class Relay {
public:
    explicit Relay(sqlite3* db, RelayConfig config = {});
    ~Relay();

    Relay(const Relay&) = delete;
    Relay& operator=(const Relay&) = delete;
    Relay(Relay&&) noexcept;
    Relay& operator=(Relay&&) noexcept;

    /// Register a downstream sink. Returns an ID for removal.
    std::size_t add_sink(SinkCallback cb);

    /// Remove a downstream sink by ID.
    void remove_sink(std::size_t id);

    /// Generate the HelloMsg to send to the upstream master.
    OutMessage hello();

    /// Handle an incoming message from the upstream master.
    /// Applies the changeset locally, flushes to the internal Master,
    /// and broadcasts to all registered sinks.
    /// Returns tagged response messages to send back to the upstream master.
    std::vector<OutMessage> handle_upstream(const Message& msg);

    /// Handle an incoming message from a downstream sink (handshake).
    /// Returns tagged response messages to send back to that sink.
    std::vector<OutMessage> handle_downstream(const Message& msg);

    /// Reset for reconnection to upstream.
    void reset();

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

// ── Schema utilities ────────────────────────────────────────────

/// Generate migration DDL from old_ddl to new_ddl using sqlift.
/// Returns the SQL statements to transform the schema, or empty string
/// if schemas are equivalent. Throws Error on parse/diff failures.
std::string generate_migration(const std::string& old_ddl,
                               const std::string& new_ddl);

// ── Convenience utilities ───────────────────────────────────────

/// Drive the Master/Replica handshake protocol to completion when both
/// are in the same process. Exchanges messages until no more remain.
/// Throws if the replica is in Error when the exchange stops. An
/// auto-migration that resets the replica to Init does not throw.
void sync_handshake(Master& master, Replica& replica);

/// Drive the Peer handshake protocol to completion when both peers are
/// in the same process. The client initiates. Throws if the exchange
/// stops before both peers are Live.
void sync_handshake(Peer& client, Peer& server);

/// Drive the Master/Relay handshake (upstream side). Throws if the
/// exchange includes an ErrorMsg. Relay has no public replica state.
void sync_handshake(Master& master, Relay& relay);

} // namespace sqlpipe
