# sqlpipe

> Design principles: [docs/principles.md](docs/principles.md), shared converging state, not a message queue.

Unified SQLite library: replication, schema migration, and query transpilation.

sqlpipe is a C++ library that combines three capabilities in a single
two-file distribution (`dist/sqlpipe.h` / `dist/sqlpipe.cpp`):

- **sqlpipe core** — keeps SQLite databases in sync over any transport layer.
  A **Master** tracks changes and produces compact binary changesets; a
  **Replica** applies them, emitting per-row change events and query
  subscription updates. A **Peer** wraps both behind a symmetric API for
  bidirectional replication with table-level ownership. A **Relay** enables
  chain replication (source → relay → sink).
- **sqlift** — declarative schema migration via structural diffing. The
  `Database` constructor auto-migrates your schema on open; the
  `generate_migration()` free function produces migration SQL from any two
  DDL strings.
- **sqldeep** — JSON5-like SQL transpiler. All SQL passed through `Database`
  methods is transpiled automatically. Extended syntax like
  `SELECT {id, name}` (JSON object construction) works out of the box.

The `Database` class is the primary entry point for most users. `Master`,
`Replica`, and `Peer` are the lower-level building blocks for custom
replication topologies.

The library is transport-agnostic: it defines a message-in / message-out API.
You decide how messages travel between peers (TCP, WebSocket, QUIC, serial,
shared memory, datagrams, etc.). The convergence loop makes every message
regenerable, so the protocol works over pure datagrams — any message can be
lost and recovered by the next convergence round.

## Design principles

sqlpipe replicates state; it does not carry messages. Design your system
around the facts the replicas share, not around packets that carry them.

- **State, not messages.** Do not model the flow as a queue. Each side
  writes its own facts as rows and reacts to the state it sees.
- **Stable identity.** Key every row by an identity that belongs to the
  fact itself (a message's own id), never by its position in a list.
- **Convergence is the delivery.** Once the replicas converge, the fact
  has arrived. Acks, retries, backoff and "sent" flags usually do not
  belong on top of sqlpipe.
- **Model the domain.** Design the schema as what is true and how things
  relate, independent of any one flow or screen, as the relational model
  intended.
- **Queues, when they are real.** An ordered log of commands, where order
  and exactly-once execution are the point, is a genuine queue. Say so in
  the schema.
- **Upgrade any time.** The application's state lives in sqlpipe, so
  upgrades and restarts need not wait for idle, and nobody has to know
  whether a message arrived or a call is in flight.

The full statement, with the reasons and a worked example, is in
[docs/principles.md](docs/principles.md).

## Features

- **Unified Database class** — opens SQLite, auto-migrates the schema via
  sqlift, provides `exec`/`query`/`subscribe` with automatic change
  notification. The primary API for most use cases.
- **RAII Subscription** — `Database::subscribe` returns a `Subscription`
  object that auto-unsubscribes on destruction.
- **sqldeep syntax everywhere** — all SQL in `Database` methods is transpiled
  automatically. Write `SELECT {id, name} FROM items` and get back a JSON
  object per row with no extra wiring.
- **Bundled distribution** — `dist/sqlpipe.h` + `dist/sqlpipe.cpp` include
  sqlpipe core, sqlift, and sqldeep. No separate dependency installation
  needed beyond SQLite itself.
- **Schema migration via sqlift** — `Database` constructor auto-migrates on
  open; `Database::migration(from_ddl, to_ddl)` static method; and the
  `generate_migration(old_ddl, new_ddl)` free function for offline use.
- **Convergence loop** — `Replica::converge()` provides stateless,
  loss-tolerant sync. The replica computes bucket hashes and sends them
  directly; the master responds with the delta. Works entirely over
  datagrams. No handshake required. Call it periodically or on reconnect.
- **Bidirectional replication** via the Peer API — each side owns a disjoint
  set of tables (glob patterns supported, e.g. `"*"` owns all tables), with
  server-authoritative ownership negotiation
- **Chain replication** via the Relay class — source → relay → sink
  topologies for fan-out or geographic distribution
- **Incremental replication** via SQLite's session extension (compact binary
  changesets)
- **Efficient diff sync** on reconnect — bucketed row hashes identify what
  differs, then only the delta is transferred
- **Blob store** — `put_blob`, `blob_state`, `open_blob` and
  `garbage_collect` keep large values as 64 KiB chunk rows keyed by
  SHA-256, on a channel of their own, so that a transfer resumes after a
  cut and does not hold up small rows. In C++, Go, Swift and TypeScript;
  only C++ and Go have the ready-made channel settings. See the
  [agents guide](dist/sqlpipe-agents-guide.md#content-addressed-blob-store)
- **Changeset queue** — master retains recent changesets
  (`changeset_queue_size`, default 64) for fast reconnect replay without
  full diff sync
- **Predicate-aware query subscriptions** — register SQL queries on the
  database (`Database::subscribe`, or a `QueryWatch` over any handle); receive
  updated result sets only when changes match
  extracted predicates. There is one way to subscribe: on the database, not
  on a channel. Queries are parsed via liteparser into relational
  algebra; predicates are propagated through equijoins and evaluated by a
  bytecode VM. Supports equality, inequality, range, IS NULL, IN, NOT IN,
  BETWEEN, and OR-of-equalities.
- **Prediction API** — `begin_prediction`/`commit_prediction`/`end_prediction`/
  `rollback_prediction` for optimistic local updates; optional
  `queue_while_predicting` defers inbound apply until the prediction ends
- **Auto-flush** — `MasterConfig::on_flush` callback fires on commit, so
  callers never need to call `flush()` explicitly
- **Per-row change events** (insert/update/delete) on the receiving side
- **Conflict callbacks** for custom resolution logic
- **LZ4 changeset compression** — automatic, with uncompressed fallback
- **Schema fingerprinting** via structural hashing (sqlift) to detect mismatches
- **Single header + source** (`sqlpipe.h` / `sqlpipe.cpp`) for easy integration
- **Model-checked sessions** — the replica and master session logic is
  defined once as state machines ([machines/](machines/)); the shipped C++
  and a [TLA+ model](formal/Sync.tla) are both generated from those
  definitions, and TLC checks the model over a network that loses,
  duplicates and reorders messages on every gate run.

## Optional Postgres backend

Place `dist/sqlpipe_pg.cpp` beside `dist/sqlpipe.cpp` (which includes it), define
`SQLPIPE_HAVE_POSTGRES`, and provide libpq headers and linkage. Use
`Database::postgres(conninfo)` or pass a borrowed `PGconn*` to `Master`,
`Replica`, or `Peer`. Postgres uses protocol v8; SQLite speaks v9 and still serves v7 peers.
SQLite-to-Postgres replication is not supported.

The Go backend requires libpq discoverable through `pkg-config` and the
`postgres` build tag. `OpenPostgres`, `NewMasterPG`, `NewReplicaPG`, and
`NewPeerPG` operate on a libpq connection. This backend is experimental;
Swift and Wasm do not expose it. `Database::query` on Postgres runs sqldeep
JSON objects, join paths, and `RECURSE`. XML, JSONML, and JSX stay
SQLite-only. Schema fingerprints use sqlift's Postgres extract
(`SqliftPgSha256`). `make gate` exercises live C++ Postgres replication,
but the SQLite fault matrix does not cover Postgres. Both engines run the
same generated session machines, so a Postgres replica holds a changeset
that arrives before it is Live, refuses a diff it did not ask for, and
drops a duplicate changeset, as a SQLite one does.

## Language bindings

| Language | Location | Install | Surface vs C++ |
|---|---|---|---|
| C++ | `dist/sqlpipe.h` + `dist/sqlpipe.cpp` | Copy two files (includes sqlpipe + sqlift + sqldeep) | Full API, including Relay and prediction |
| Go | `go/sqlpipe/` | `go get github.com/marcelocantos/sqlpipe/go/sqlpipe` | C-API + a Go wire codec; prediction and scoped replication present; WebSocket transport in the separate module `transport/ws` |
| Swift | `Package.swift`, sources in `swift/` | SPM dependency on this repository (`Sqlpipe`, `CSqlpipe`) | `SyncPeer`; prediction, `converge()` and scopes via `TruthReplica`; `Master` and `MasterView`; `make gate` runs `swift test` |
| TypeScript/Wasm | `web/` | `npm install @marcelocantos/sqlpipe` (built by `cv wasm` then `npx tsc` in `web/`) | **Reduced:** no prediction API; scoped replication present; HandleResult shares the native delivery-byte framing |

`scripts/bundle-deps.sh` copies `dist/` into the Go and Swift trees. The owner gate checks every generated wrapper copy with `scripts/sync-wrappers.py --check`. Relay has no C ABI.

## Requirements

- C++23 compiler
- SQLite 3 compiled with `-DSQLITE_ENABLE_SESSION
  -DSQLITE_ENABLE_PREUPDATE_HOOK`

All tables must have a single `INTEGER PRIMARY KEY` (a rowid alias). This is
required by SQLite's session extension and by rowid-keyed diff sync — the rowid
must identify the same logical row on every peer. Tables with a composite
primary key, a non-`INTEGER` primary key (e.g. `TEXT`), or `WITHOUT ROWID` are
not supported and are rejected at `Master`/`Replica` construction with
`WithoutRowidTable`.

For tables with generated columns, compile the bundled `vendor/src/sqlite3.c`.
Its session extension captures writable columns and lets each replica
compute its own generated values.

## Quick start

### Database API (recommended)

```cpp
#include <sqlpipe.h>
using namespace sqlpipe;

// Open database with schema (auto-creates/migrates via sqlift).
Database db(":memory:", "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT, qty INTEGER)");

// Subscribe — fires immediately with initial result, then on every change.
// Subscription auto-unsubscribes when it goes out of scope (RAII).
auto sub = db.subscribe("SELECT {id, name, qty} FROM items ORDER BY id",
    [](const QueryResult& r) {
        for (auto& row : r.rows)
            std::cout << std::get<std::string>(row[0]) << "\n";
    });

// Insert — subscription fires automatically.
db.exec("INSERT INTO items VALUES (1, 'Widget', 10)");

// sqldeep syntax works everywhere.
auto r = db.query("SELECT {id, name} FROM items WHERE qty > 5");
```

### Replication with Database

`Database` integrates cleanly with `Master` and `Replica` by exposing the
underlying `sqlite3*` handle. A `Replica` made on that raw handle does not
know the `Database`: when a `HandleResult` has `changes`, call
`replica_db.notify()` to fire subscriptions. (A replica made with
`replica_db.replica()` fires them itself; no call.)

```cpp
Database master_db(":memory:", schema);
Database replica_db(":memory:", schema);

Master master(master_db.handle());
Replica replica(replica_db.handle());
sync_handshake(master, replica);

// Subscribe on replica side.
auto sub = replica_db.subscribe("SELECT count(*) FROM items",
    [](const QueryResult& r) { /* ... */ });

// Insert on master, flush, apply on replica.
master_db.exec("INSERT INTO items VALUES (1, 'hello')");
for (auto& om : master.flush()) {         // vector<OutMessage>
    auto result = replica.handle_message(om.msg);  // takes a Message
    if (!result.changes.empty())          // rows applied, or a schema adopted
        replica_db.notify();  // fires subscriptions registered on replica_db
}
```

### Lower-level API (Master/Replica directly)

```cpp
#include <sqlpipe.h>
using namespace sqlpipe;

// Open two databases with matching schemas.
sqlite3 *master_db, *replica_db;
sqlite3_open(":memory:", &master_db);
sqlite3_open(":memory:", &replica_db);
sqlite3_exec(master_db,
    "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)", 0, 0, 0);
sqlite3_exec(replica_db,
    "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)", 0, 0, 0);

// Create master and replica.
Master master(master_db);
Replica replica(replica_db);

// Handshake (exchange messages until replica reaches Live state).
sync_handshake(master, replica);  // convenience for in-process use

// Make changes on the master, then flush.
sqlite3_exec(master_db, "INSERT INTO t VALUES (1, 'hello')", 0, 0, 0);
auto msgs = master.flush();  // vector<OutMessage> — {msg, delivery}
for (auto& om : msgs) {
    auto result = replica.handle_message(om.msg);
    // result.messages      — vector<OutMessage> to send back
    // result.changes       — what changed that a query can see: per-row
    //                        ChangeEvents, and OpType::Schema for a table
    //                        whose shape changed (see Query subscriptions)
}
// replica_db now has the row.
```

`OutMessage` pairs a `Message` with a `Delivery` hint (`Reliable` or
`BestEffort`). `serialize` / `handle_message` take the inner `Message`.
Working in-process patterns live in `tests/test_integration.cpp` (the
doctest suite is the shipped C++ path). `cv example` runs a loopback
handshake and live insert/update/delete, checks convergence, and runs in the owner gate.

### Go

`go get github.com/marcelocantos/sqlpipe/go/sqlpipe`. The module carries
its own SQLite, so there is nothing else to install. `transport/ws` is a
WebSocket transport in a module of its own
(`go get github.com/marcelocantos/sqlpipe/go/sqlpipe/transport/ws`), so only
programs that use it depend on `github.com/coder/websocket`: a `Server` that serves one master to any number of
replicas, and a `Client` that redials with backoff and converges on every
connect.

```go
schema := "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)"

// The master: a database, and a WebSocket endpoint that serves it to
// any number of replicas.
masterDB, err := sqlpipe.OpenDatabase(":memory:", schema)
check(err)
master, err := sqlpipe.NewMaster(masterDB, sqlpipe.MasterConfig{})
check(err)
server := &ws.Server{Master: master}
httpServer := httptest.NewServer(server) // or http.Handle("/sync", server)

// The replica. Run keeps it connected: it dials again when the link
// drops, and converges on every connect, so nothing is missed.
replicaDB, err := sqlpipe.OpenDatabase(":memory:", schema)
check(err)
replica, err := sqlpipe.NewReplica(replicaDB, sqlpipe.ReplicaConfig{})
check(err)
var mu sync.Mutex // held by the client around every use of the replica
changed := make(chan struct{}, 16)
client := &ws.Client{
	URL:     "ws" + strings.TrimPrefix(httpServer.URL, "http"),
	Replica: replica,
	Lock:    &mu,
	Handler: func(sqlpipe.HandleResult) error {
		changed <- struct{}{}
		return nil
	},
}
ctx, cancel := context.WithCancel(context.Background())
stopped := make(chan error, 1)
go func() { stopped <- client.Run(ctx) }()

// Write on the master, then flush to send the change to the replicas.
check(masterDB.Exec("INSERT INTO notes VALUES (1, 'hello')"))
check(server.Flush(ctx))

<-changed
mu.Lock()
rows, err := replicaDB.Query("SELECT body FROM notes")
mu.Unlock()
check(err)
fmt.Println(rows.Rows[0][0])

// Stop the client and the server before closing what they use.
cancel()
<-stopped
server.Close()
httpServer.Close()
```

(`check` panics on an error. The program is `Example` in
`go/sqlpipe/transport/ws/example_test.go`, which `go test` runs.)

### TypeScript (browser or Node)

`npm install @marcelocantos/sqlpipe`. The package carries the Wasm module.

```js
import { createSqlpipe } from '@marcelocantos/sqlpipe';

const sp = await createSqlpipe();
const schema = 'CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)';
const masterDb = sp.openDatabase(':memory:');
const replicaDb = sp.openDatabase(':memory:');
masterDb.exec(schema);
replicaDb.exec(schema);
const master = sp.createMaster(masterDb);
const replica = sp.createReplica(replicaDb);

// Transport is yours: each message's `data` is the bytes to put on the
// wire. Here both ends are in one process.
function toMaster(messages) {
  for (const m of messages) toReplica(master.handleMessage(m.data));
}
function toReplica(messages) {
  for (const m of messages) toMaster(replica.handleMessage(m.data).messages);
}

// Connect, and reconnect, with converge: it finds whatever differs.
toMaster([replica.converge()]);

// Write on the master, then flush to send the change.
masterDb.exec("INSERT INTO notes VALUES (1, 'hello')");
toReplica(master.flush());

console.log(replicaDb.query('SELECT body FROM notes').rows); // [ [ 'hello' ] ]
```

`web/playground.html` is a sqldeep playground on the same module: nested
SQL on the left, the SQL it becomes and its result on the right. Serve
`web/` over HTTP after `cv wasm` and `npx tsc` (for instance
`python3 -m http.server -d web`).

The Wasm build has no prediction API. `createSqlpipe(factory)` takes a
module factory when the `.wasm` file is hosted somewhere else.

### Swift

Add the repository as a package dependency and use the `Sqlpipe` product:

```swift
.package(url: "https://github.com/marcelocantos/sqlpipe", from: "0.46.0")
```

(0.38.0 is the first release with the manifest at the repository root.)

`SyncPeer` is the bidirectional peer: it owns some tables and replicates
the rest from the other side. `TruthReplica` is a one-way replica with
prediction.

```swift
// A peer owns some tables and replicates the rest from the other side.
let peer = try SyncPeer(dbPath: ":memory:", ownedTables: ["drafts"])
try peer.execute(schema)

// Subscribe on the database, not the channel: the watch sees what
// this peer writes and what it replicates, however it arrives.
let watch = try QueryWatch(peer: peer)
_ = try watch.subscribe("SELECT body FROM notices ORDER BY id")

// Transport is yours: `send` writes bytes to the other peer, and
// whatever arrives from it goes to `receive`.
func receive(_ data: Data) throws {
    let result = peer.handleMessage(data)
    if let response = result.response { send(response) }
    if result.hasChanges {
        for update in try watch.notify() { seen = update.rows }
    }
}

if let hello = peer.start() { send(hello) }  // on connect

// Write to a table this peer owns, then flush to send the change.
try peer.execute("INSERT INTO drafts VALUES (1, 'hello')")
if let changes = peer.flush() { send(changes) }
```

`schema` is the two `CREATE TABLE` statements, the same on both sides, and
`seen` is wherever the application keeps the latest rows.

Each of these three is a program the owner gate runs, and
`scripts/check-docs.py` fails if this page and the program differ.

## Building

```sh
git clone --recurse-submodules https://github.com/marcelocantos/sqlpipe.git
cd sqlpipe
make gate   # owner oracle: ephemeral docker Postgres + cv test + go test
cv test     # C++ doctest suite (tests/test_*.cpp); live Postgres if PG* is set
cv wasm     # Wasm module (requires emscripten); reduced TS surface, see above
```

`make gate` runs C++ tests with live Postgres, the loopback example,
a 60-second instrumented fuzz smoke, Go tests, Swift tests, and Wasm+TS smoke
when those toolchains are installed. It also checks that the generated session
machines are up to date and model-checks them with TLC. The owner gate requires
Java, `govulncheck` and an LLVM compiler with libFuzzer. On macOS, install LLVM;
Apple Xcode clang does not ship the libFuzzer runtime.

If you use an agentic coding tool (Claude Code, Cursor, Copilot, etc.), include
[`dist/sqlpipe-agents-guide.md`](dist/sqlpipe-agents-guide.md) in your project
context for a condensed API reference.

## Protocol overview

Two sync paths are available. The convergence loop is preferred for most use
cases; the legacy handshake is available for environments that require
ordered reliable delivery.

**Convergence loop** (preferred — stateless, works over datagrams):

```mermaid
sequenceDiagram
    participant R as Replica
    participant M as Master

    Note over R: converge() — no prior hello needed
    R->>M: BucketHashesMsg
    Note over M: compare bucket hashes
    M->>R: NeedBucketsMsg (skipped if all match)
    R->>M: RowHashesMsg
    Note over M: compute diff
    M->>R: DiffReadyMsg (patchset + deletes)
    R->>M: AckMsg

    rect rgb(240, 248, 255)
        Note over R,M: Live streaming
        M->>R: ChangesetMsg (master.flush())
        R->>M: AckMsg
    end
```

Every message in the convergence loop is regenerable. If any message is
lost, call `converge()` again — the loop is idempotent. The master
processes `BucketHashesMsg` directly without requiring a prior `HelloMsg`.

**Legacy handshake** (ordered reliable channel):

```mermaid
sequenceDiagram
    participant R as Replica
    participant M as Master

    R->>M: HelloMsg
    M->>R: HelloMsg (or ErrorMsg on schema mismatch)
    R->>M: BucketHashesMsg
    M->>R: NeedBucketsMsg
    R->>M: RowHashesMsg
    M->>R: DiffReadyMsg
    R->>M: AckMsg

    rect rgb(240, 248, 255)
        Note over R,M: Live streaming
    end
```

## API

### Database

The `Database` class is the recommended starting point. It wraps a `sqlite3*`
handle, auto-migrates on open, and wires up subscriptions. All SQL is
transpiled through sqldeep before execution.

```cpp
class Database {
public:
    // Open (or create) a database at path, auto-migrating to schema_ddl.
    Database(const std::string& path, const std::string& schema_ddl);

    // Execute a statement (sqldeep transpiled). Fires notify() on success.
    void exec(const std::string& sql);

    // Run a query (sqldeep transpiled). Returns the full result set.
    QueryResult query(const std::string& sql) const;

    // Register a callback query (sqldeep transpiled). The callback fires
    // immediately with the current result, then again after each exec() or
    // notify() call that touches a table the query reads from.
    // Returns a Subscription that unsubscribes on destruction.
    Subscription subscribe(const std::string& sql,
                           std::function<void(const QueryResult&)> callback);

    // Re-evaluate all subscriptions.
    void notify();

    // Trigger subscription re-evaluation for a specific set of tables.
    void notify(const std::set<std::string>& tables);

    // Access the raw sqlite3* handle (e.g. to pass to Master/Replica/Peer).
    sqlite3* handle() const;

    // Generate migration SQL from one DDL to another (uses sqlift).
    static std::string migration(const std::string& from_ddl,
                                 const std::string& to_ddl);
};

// Free function: generate migration SQL between two DDL strings.
std::string generate_migration(const std::string& old_ddl,
                               const std::string& new_ddl);
```

`Subscription` is a RAII handle: when it is destroyed, the underlying
subscription is automatically removed.

### Master

```cpp
struct MasterConfig {
    std::optional<std::set<std::string>> table_filter;  // nullopt = all tables
    std::int64_t bucket_size = 1024;
    bool incremental_hashes = true;          // rehash only buckets written since the last round
    ProgressCallback on_progress = nullptr;
    SchemaMismatchCallback on_schema_mismatch = nullptr;
    FlushCallback on_flush = nullptr;        // auto-flush on commit (vector<OutMessage>)
    std::size_t changeset_queue_size = 64;   // 0 = disable queue replay
    LogCallback on_log = nullptr;
    bool exclusive_replica = false;          // one replica only (Peer sets it)
};

class Master {
public:
    explicit Master(sqlite3* db, const MasterConfig& config = {});
    void exec(const std::string& sql);                     // auto-flushes if on_flush set
    std::vector<OutMessage> flush();                       // manual flush
    std::vector<OutMessage> handle_message(const Message& msg);
    Seq current_seq() const;
    SchemaVersion schema_version() const;
    HashStats hash_stats() const;                          // rows hashed for diff rounds
};
```

### Replica

```cpp
struct ReplicaConfig {
    ConflictCallback on_conflict = nullptr;
    std::optional<std::set<std::string>> table_filter;
    std::int64_t bucket_size = 1024;
    bool incremental_hashes = true;          // rehash only buckets written since the last round
    ProgressCallback on_progress = nullptr;
    SchemaMismatchCallback on_schema_mismatch = nullptr;
    LogCallback on_log = nullptr;
    bool queue_while_predicting = false;  // queue inbound during prediction
};

struct HandleResult {
    std::vector<OutMessage>   messages;       // tagged protocol responses
    std::vector<ChangeEvent>  changes;        // rows applied, or a table whose shape changed (OpType::Schema); empty = nothing a query reads is different
};

class Replica {
public:
    explicit Replica(sqlite3* db, ReplicaConfig config = {});
    OutMessage hello() const;
    std::vector<OutMessage> converge();                    // stateless sync
    HandleResult handle_message(const Message& msg);
    HandleResult handle_messages(std::span<const Message> msgs);  // batched
    void begin_prediction();       // optimistic local update (SAVEPOINT)
    void commit_prediction();      // done editing; await end or auto-clear
    HandleResult end_prediction(); // rollback + apply queued inbound
    void rollback_prediction();    // same drain; discard HandleResult
    std::size_t prediction_queue_size() const;
    void reset();                  // back to Init; drops prediction queue
    Seq current_seq() const;
    SchemaVersion schema_version() const;
    State state() const;  // Init, Handshake, DiffBuckets, DiffRows, Live, Error
};
```

### Peer (bidirectional)

```cpp
enum class PeerRole : std::uint8_t { Client, Server };

struct PeerConfig {
    PeerRole role = PeerRole::Client;
    std::set<std::string> owned_tables;  // glob patterns; e.g. "*" owns all tables
    std::optional<std::set<std::string>> table_filter;
    // The accepting side decides what the other may own. Without this a
    // claim is refused, unless approve_any_ownership; table_filter only
    // bounds it.
    ApproveOwnershipCallback approve_ownership = nullptr;
    ConflictCallback on_conflict = nullptr;
    ProgressCallback on_progress = nullptr;
    SchemaMismatchCallback on_schema_mismatch = nullptr;
    LogCallback on_log = nullptr;
    bool approve_any_ownership = false;  // any claim, when nothing else decides
};

struct PeerHandleResult {
    std::vector<PeerOutMessage> messages;
    std::vector<ChangeEvent>    changes;
};

class Peer {
public:
    explicit Peer(sqlite3* db, PeerConfig config = {});
    std::vector<PeerOutMessage> start();   // client initiates
    std::vector<PeerOutMessage> flush();
    PeerHandleResult handle_message(const PeerMessage& msg);
    void reset();
    State state() const;  // Init, Negotiating, Diffing, Live, Error
    const std::set<std::string>& owned_tables() const;
    const std::set<std::string>& remote_tables() const;
};
```

### Relay (chain replication)

```cpp
class Relay {
public:
    explicit Relay(sqlite3* db, RelayConfig config = {});
    std::size_t add_sink(SinkCallback cb);             // register downstream (const OutMessage&)
    void remove_sink(std::size_t id);
    OutMessage hello();                                // send to upstream
    std::vector<OutMessage> handle_upstream(const Message& msg);
    std::vector<OutMessage> handle_downstream(const Message& msg);
    void reset();
};
```

### Query subscriptions

There is one way to subscribe: on the database. `Database::subscribe` (and
`Database::replica()` / `Database::peer()`) covers a replica's or peer's
incoming tables; for a raw `sqlite3*` that a `Replica`, `Peer` or `Relay`
writes to, use a `QueryWatch` over the handle.

**One rule says when to notify: when the result's `changes` is not empty.**
It is the same in C++, C, Go (`len(Changes) > 0`), Swift (`hasChanges`) and
TypeScript (`changes.length > 0`), and it has no case for the replica's
state. `changes` holds every change a query can see: the rows applied
(`Insert`, `Update`, `Delete`) and a table whose shape changed (`Schema`,
once, in the result of the message that adopted a schema: no row is
written, yet `SELECT *` returns another column). A message that changed
nothing, including a resync that found nothing and left the replica Live,
has an empty `changes`, calls `on_changes` not at all, and needs no notify:
a callback that responds to a change by converging again sees that round
end.

```cpp
QueryWatch watch(db);
auto id = watch.subscribe("SELECT id, val FROM t1 WHERE val > 10 ORDER BY id");
watch.notify({});  // the initial result: notify({}) evaluates everything owed

// After handling a message: notify when changes is not empty, naming
// the tables it touched. Rows and a schema change alike.
auto result = replica.handle_message(changeset_msg);
if (!result.changes.empty()) {
    std::set<std::string> touched;
    for (const auto& c : result.changes) touched.insert(c.table);
    for (const auto& r : watch.notify(touched)) {
        // r.id — which subscription fired; r.columns, r.rows — the full result
    }
}

watch.unsubscribe(id);
```

Predicates are extracted from WHERE clauses and propagated through equijoins.
A bytecode VM evaluates predicates against changeset rows, so subscriptions
whose predicates don't match are skipped entirely — no SQL re-evaluation
needed.

A predicate is used only where sqlpipe's comparison is provably SQLite's:
the column's affinity and collation, the literal's type and any generated
column are checked first, and a query that fails the check is re-evaluated
on every change to a table it reads. That costs evaluations, never a
missed update.

Predicates are used only for one small shape of query, recognised in
full: one `SELECT` of plain columns from stored tables, each read once
and joined on column equality, with a `WHERE` that compares columns
with literals (`=`, `<`, `IN (...)`, `BETWEEN`, `IS NULL`, joined by
`AND`, `OR`, `NOT`), ordered, if at all, by one table's
`INTEGER PRIMARY KEY` last. Everything else (an aggregate, `DISTINCT`,
`GROUP BY`, any function or expression, a view, a subquery, a compound,
`USING`, an outer join, a self-join, an order with ties) is
re-evaluated on every change to a table it reads; an index on the
compared column keeps that cheap. A healthy query that calls an
application's function, one like `random()`, or a date or time function
on a time held in a row is evaluated at every notification. A schema change rebuilds subscriptions
and delivers their results again. A query the new schema cannot run
throws `QueryFailed`. A batch-wide failure publishes no results and owes every
subscription an evaluation at the next notify. The watch closes its own
read statements even while the caller's progress handler keeps cancelling.
Clear the fault and call `notify({})` to retry. SQLite itself can roll back
a caller's transaction on errors such as `SQLITE_NOMEM`. Check autocommit
if notification fails inside one.

### Time in a subscribed query

A subscription is evaluated again when a table it reads changes. Time
passing changes no table, so a subscribed query reads the time through
`sqlpipe_now('<step>')`, which returns the current time rounded down to a
multiple of the step and records that the query depends on the time at
that step:

```cpp
QueryWatch watch(db);
watch.subscribe(
    "SELECT id FROM hold WHERE until > unixepoch(sqlpipe_now('1 minute')) * 1000");
watch.notify({});

// One timer for every subscription on the connection, whatever their steps.
if (auto at = watch.next_time_boundary()) {
    // arm the application's timer for *at; when it fires:
    for (const auto& r : watch.tick()) { /* r.rows changed */ }
    // then ask next_time_boundary() again
}
```

- **The value** is text in the form `datetime('now')` gives
  (`'2026-12-25 10:15:00'`, UTC), so it goes wherever SQLite takes a time:
  `unixepoch(sqlpipe_now('1 minute'))`,
  `datetime(sqlpipe_now('1 day'), '-7 days')`.
- **The step** is a whole number of `seconds`, `minutes`, `hours` or `days`,
  as SQLite writes a duration (`'30 seconds'`, `'1 hour'`). The smallest is
  `'1 second'`. Months and years are refused: they are not fixed lengths.
  A bad step is an SQL error, never `NULL`.
- **Boundaries are UTC**, counted from 1970-01-01 00:00:00: `'15 minutes'`
  turns over at :00, :15, :30 and :45, and `'1 day'` at midnight UTC, at the
  same instant on every device. For a local day, convert a step that every
  time zone's offset is a multiple of:
  `date(sqlpipe_now('15 minutes'), 'localtime')`. The query runs every 15
  minutes and its subscriber is told once a day, because an unchanged
  answer is not delivered.
- **When it runs.** A subscription whose last evaluation called the function
  is evaluated again when the clock leaves the step that answer was given
  in, and at no other time because of the clock. `next_time_boundary()`
  gives the first such moment across the watch (a time already past means
  now, and `nullopt` means nothing depends on the time). `tick()` evaluates
  only what the clock made due; any `notify` does that too. sqlpipe starts
  no thread and no timer. `Database` has the same two calls, and its `tick()`
  runs the callbacks.
- **The built-in clock is refused.** Subscribing a query that reads the
  clock through SQLite (`datetime('now')`, `unixepoch('subsec')`,
  `unixepoch()`, `julianday()`, `strftime('%s')`, `CURRENT_TIMESTAMP`, `CURRENT_DATE`, `CURRENT_TIME`,
  directly or through a view) throws `QueryFailed` with a message that names
  `sqlpipe_now`. Nothing would evaluate such a query again when time
  passes.
- **What a date function may be given.** In a subscribed query, and in a view
  it reads, `date`, `time`, `datetime`, `julianday`, `unixepoch`, `strftime`
  and `timediff` take their time from one of these, and the query is refused
  with `QueryFailed` for any other:
  - a literal or a bound value that is not a word for the time now
    (`date('2026-01-01', '+1 day')`);
  - `sqlpipe_now('<step>')` (`datetime(sqlpipe_now('1 hour'), '-1 day')`);
  - a column of a stored table, named directly (`datetime(due)`). A row may
    hold the text `'now'`, so such a query is evaluated at every notify.

  Anything else could come to `'now'` unseen: a column of a view, a subquery,
  a CTE or `json_each`, and any expression (`due || ''`, `coalesce(due, …)`,
  `due_ms / 1000`, a subquery, another date function). Write it another way:

  | Refused | Write |
  |---|---|
  | `SELECT datetime(at) FROM a_view` (or a subquery, a CTE) | call `datetime(at)` inside it, on the table's column |
  | `datetime(max(due))`, `datetime(coalesce(due, '2000-01-01'))` | `max(datetime(due))`, `coalesce(datetime(due), '2000-01-01 00:00:00')` |
  | `date(datetime(due, '+1 day'))` | `date(due, '+1 day')` |
  | `datetime(due_ms / 1000, 'unixepoch')` | a generated column: `due_s AS (due_ms / 1000)`, then `datetime(due_s, 'unixepoch')` |

  Queries run once (`query`, `sqlite3_exec`) are not held to this.
- **One thread.** The timer's callback calls `tick()` where the application
  calls `notify`, `exec` and `subscribe`: on that thread, or under the lock
  those calls are made under. A `QueryWatch` or `Database` serves one thread
  at a time, and a timer thread that calls it beside another is a race
  ([Thread safety](#thread-safety)).
- **The range** of the clock is the years 1678 to 2261, which every form a
  time takes can hold. Outside it `sqlpipe_now()` is an SQL error, and the
  subscription is evaluated again when the clock is back.
- **Tests** give the connection a clock they move by hand:
  `sqlpipe::set_clock(db, clock)` or `set_time(db, unix_ms)` in C++,
  `sqlpipe_set_time(db, unix_ms)` in C, `Database.SetTime` in Go,
  `QueryWatch.setTime(_:)` in Swift, `Database.setTime` in TypeScript.

Go has `QueryWatch.NextTimeBoundary()` and `Tick()`; Swift and TypeScript
have `nextTimeBoundary()` and `tick()`. The Postgres engine does not have the function, and does not refuse
Postgres's own clock.

### Prediction API

Optimistic local updates for low-latency UI over **server-owned** tables.
Prediction is a SAVEPOINT sandbox on the Replica: subscriptions can paint
anticipated truth immediately; server apply always supersedes. It does **not**
change ownership — still send intent on client-owned tables via Master/Peer.

Default: automatic rollback when the next inbound message is applied:

```cpp
replica.begin_prediction();
// Write optimistically to the local replica of server-owned tables.
sqlite3_exec(replica_db, "INSERT INTO items VALUES (99, 'pending')", 0, 0, 0);
// Subscriptions now reflect the predicted state.
replica.commit_prediction();
// Send intent to the server on the Master path (separate from prediction).
// When a changeset arrives via handle_message(), the prediction savepoint
// is auto-rolled back and authoritative state applied.
```

Optional: queue inbound truth until the app ends the prediction (short
gestures — freehand strokes — so unrelated applies do not clobber paint):

```cpp
ReplicaConfig cfg;
cfg.queue_while_predicting = true;  // default false = historical clobber
Replica replica(db, cfg);

replica.begin_prediction();
// ... local optimistic writes ...
replica.commit_prediction();
// Inbound handle_message() calls queue; prediction stays visible.
auto result = replica.end_prediction();  // rollback savepoint, apply queue
// Send result.messages (acks) back to the master.
```

**Agent guidance** (when to use, two-DB topology, short-lived discipline,
intent vs paint): see
[`dist/sqlpipe-agents-guide.md`](dist/sqlpipe-agents-guide.md) § *Optimistic
prediction*. Edge-case tests: `tests/test_prediction_queue.cpp`.

### Scoped replication (a replica that holds part of the database)

A replica can hold only the rows it needs: what a set of queries reads,
what one user may see, or a set the server fixes. On the master, give each
such replica a `MasterView`:

```cpp
// Master side: one view per replica that gets less than everything.
MasterViewConfig cfg;
cfg.limit = Scope().where("docs", {{"owner", ScopeOp::Eq, {user_id}}});
MasterView view(master, cfg);

send(view.handle_message(from_replica));   // in place of master.handle_message
auto flushed = master.flush();             // once, for all replicas
send(view.filter(flushed));                // this replica's share

// Replica side: say what to hold, then converge.
replica.set_scope(Scope().where("docs", {{"folder", ScopeOp::Eq, {std::int64_t{7}}}}));
send(replica.converge());
```

The replica ends up holding exactly the rows that are in its scope and
inside the server's limit, and stays that way as rows are written, enter
the scope or leave it. `scope_of_query(db, sql)` derives a scope from a
query, following inner joins on a key (`JOIN customers c ON o.customer_id
= c.id WHERE c.region = 'EU'` holds the orders of EU customers), and
`Replica::set_scope_queries` keeps the scope equal
to what a list of queries reads. Changing the scope needs no
change log: the next `converge()` fetches what is now in scope and deletes
the rest, and hashes only the tables whose scope changed. Go, Swift and
TypeScript have the same API, and Go's `ws.Server` gives each connection
its own view (`Server.View`). SQLite engine only. Design, bindings and
limits: [docs/scoped-replication.md](docs/scoped-replication.md).

A scope can also be stated exactly, rows and columns, as queries:
`replica.set_query_scope({"SELECT title FROM docs WHERE folder = 7"})` on
the replica, `MasterViewConfig::limit_queries` / `fixed_queries` on the
server. Columns the query does not read never cross the wire. Only a few
query shapes are accepted; any other is refused by name (`ScopeRefused`),
never widened. A join is not an access check for a parent row: a parent
with no matching child is still held. C++, C and Go; not yet Swift or
TypeScript.

### Reconnection

**Convergence loop** (preferred): Call `converge()` at any time to sync
without a handshake. Works from any state — Init, Live, or after `reset()`.

```cpp
replica.reset();
auto msgs = replica.converge();  // vector<OutMessage> (BucketHashesMsg)
// Send msgs[i].msg to master, process responses via handle_message.
// If a message is lost, just call converge() again.
```

**Legacy handshake**: For ordered reliable channels.

```cpp
replica.reset();
auto hello = replica.hello();
// ... exchange messages until Live ...
```

**Peer reconnection**:

```cpp
peer.reset();              // preserves table ownership
auto msgs = peer.start();  // re-initiate handshake
```

## Recovery, health, and subscriptions

sqlpipe already resynchronizes. These rules say what that does, and what it
does not do. The fault suite in `tests/test_fault_suite.cpp` (`fault-suite:*`,
run by `make gate`) drives the C++ `Master`, `Replica`, `Peer`, `Database`,
and `QueryWatch` APIs on file-backed databases.

### Three separations

1. **Protocol resynchronization is sqlpipe's. Transport reconnection is the
   caller's.** `Replica::hello`, `Replica::converge`, `Replica::reset`, and
   `Peer::start` / `Peer::reset` are the resync API. sqlpipe does not open
   sockets, retry authentication, or notice that a connection stalled. When
   the transport reports disconnect or a stall, the caller reconnects and
   calls `reset()` (then `hello()` / `converge()` / `start()`). `reset()` is
   the library's unsynchronized state. There is no connection manager.
2. **Replication progress is not source-data freshness.** `current_seq()` is
   how far this database has applied the replication log. `SyncStatus::Live`
   means the handshake finished, not that every committed row is present and
   not that an upstream provider is up to date. Compare `current_seq()` with
   the writer's sequence. `observed_remote_seq()` is `nullopt` until a Hello,
   DiffReady, or applied changeset reports the other side (unknown, not zero).
   A live socket with a lagging sequence is not healthy catch-up. sqlpipe does
   not poll a provider. A query is evaluated because time passed only where it
   asked for that with `sqlpipe_now('<step>')`, and only when the application
   calls `tick()` (or `notify`) at the boundary.
3. **A subscription is the latest query result, not an event broker.**
   Delivery may omit intermediate results. Consumers that need every
   occurrence store immutable records in a table they own and replicate that
   table. sqlpipe does not become an event-processing engine.

### Health outcomes

`Replica::sync_status()` / `Peer::sync_status()`:

| `SyncStatus` | Meaning |
|---|---|
| `Unsynchronized` | Constructed, or `reset()` after the caller reports link loss |
| `Synchronizing` | Handshake or diff in progress |
| `Live` | Handshake complete. Not freshness |
| `Failed` | Terminal protocol error (`State::Error`) |

A query that cannot prepare raises a subscription error. A runtime
query error, such as malformed JSON, publishes a diagnostic for that
subscription alongside any healthy results. Read it from
`QueryWatch::failures()`. The failed query is evaluated again when a known
dependency or the schema changes. Its first successful result is delivered
even if it matches the last good one. Batch-wide failures such as an
interrupt or a failed snapshot close throw and leave every subscription owed.

Subscriptions live on the database or watch, so `Replica::reset()` and
`Peer::reset()` leave them registered. A watch keeps its last result, and
the next `notify()`, called when a result has changes as above, reports what
changed.
There is no cached payload to repair by polling.

Initial registration dispatches every result the watch publishes. A
registration whose first evaluation fails is removed. A callback can write
or call `notify` again. The current batch is delivered first, then the
combined nested notification is evaluated and delivered. This keeps
snapshot and delta delivery in publication order even when a callback
throws. The outer call reports all failures and uses `NotificationError`
when there is more than one. A callback can register a subscription, whose
initial evaluation joins the follow-up batch. A retired registration
retains its cause through `Subscription::failure()`. Keep
watch operations out of SQLite functions invoked during evaluation.
Closing a `Database` drops its subscriptions.

### Slow consumers

`QueryWatch::notify` and `Database` callbacks
evaluate synchronously (backpressure). The library keeps no queue of
subscription payloads. `Database::subscription_count()` is the registration
count; it does not grow with writes. `prediction_queue_size()` is the separate
prediction hold, and it is zero unless `queue_while_predicting` is set.

`Replica::handle_messages` applies a burst and notifies once, so
intermediate results are omitted and the payload is the latest committed
query result. Withholding messages in the caller's own transport buffer is
the caller's bound, not a sqlpipe queue.

### What the fault suite claims

Claimed, on SQLite, through the C++ API: disconnect/reconnect (unchanged
sequence and offline insert/update/delete), restart by reopening the
persisted file in a new `Master` or `Replica`, interrupted diff and
changeset apply (no partial commit, sequence not advanced), one-way
blackhole visible as sequence lag and as `reset()` → `Unsynchronized`,
loss of best-effort bucket hashes recovered by `converge()`, reliable
changeset reorder rejected without applying, nested-subquery and
scalar-subquery invalidation, a scalar override after the replication
peer objects are destroyed (`fault-suite: scalar override after peer
closure matches a direct query`), query prepare failure
(`ErrorCode::QueryFailed`) and query-local `sqlite3_step` failure
(diagnostic without partial rows, hash invalidated, repair delivers even
if the original rows are restored), slow-consumer coalescing, cancellation,
database close, and a watch's registrations surviving a reset.
Expected rows come from a replay of the committed write log. Expected
payloads come from a direct query.

`fault-suite: delayed NeedBuckets after DiffReady still converges`
delivers every reliable message before any queued best-effort message.
It requires at least one NeedBuckets-after-DiffReady reorder, then checks
that both peers stay `Live`, apply changesets in both directions, and
emit no `InvalidState` while `Live`. An ordered loopback is a different
test and is not this proof.

Go `RunPeer` (`TestRunPeerSerializesJoinsAndReportsTransportFailure`)
serializes native `Start`, `HandleMessage`, and `Flush` on one owner
lock, including a flush queued during the handshake. Subscription
handlers run outside that lock and may take it. On transport error and
on cancel, `RunPeer` cancels and joins its receiver goroutines before
return. The unfiltered `go test -race ./...` check covers that package.
`RunPeer` has no stall timer: the caller cancels, or `Transport` returns
an error.

Limits of this evidence:

- Swift and Wasm have no copy of this suite.
- Postgres fault injection is absent. `make gate` still runs the existing
  live Postgres tests.
- Provider authentication, provider polling, and time-based invalidation
  are absent.
- One-shot `Query` outside `QueryWatch` notification is absent.
- A separate OS process per endpoint is absent. Restart is a new
  `Master` / `Replica` on the same file after the previous objects are
  destroyed.
- The Go race test is the `RunPeer` lifetime check. It is not the C++
  fault matrix, and it is not the delayed-NeedBuckets proof.

## Error handling

All operations may throw `sqlpipe::Error`, which carries an `ErrorCode` and a
human-readable message:

```cpp
try {
    auto msgs = master.flush();  // std::vector<OutMessage>
} catch (const sqlpipe::Error& e) {
    // e.code()  — ErrorCode enum
    // e.what()  — descriptive string
}
```

| ErrorCode | Meaning | Recommended action |
|---|---|---|
| `SqliteError` | An underlying SQLite call failed | Check the message; may indicate corruption or constraint violation |
| `ProtocolError` | Malformed or unexpected message. (A changeset that does not follow a Live replica's sequence is not an error: the replica holds it and converges, as after a master restart, another connection's commit or a schema change) | Disconnect and reconnect |
| `SchemaMismatch` | Master and replica schemas differ | Install `on_schema_mismatch`, or migrate offline and reconnect |
| `InvalidState` | Operation not valid in current state | Bug in calling code |
| `OwnershipRejected` | Peer ownership request rejected | Server's `approve_ownership` returned false, a claim fell outside its `table_filter`, or it has no `approve_ownership` (set it, or `approve_any_ownership`; a `table_filter` approves nothing) |
| `WithoutRowidTable` | Table uses `WITHOUT ROWID`, or its PK is not a single `INTEGER PRIMARY KEY` rowid alias | Use a rowid table with a single `INTEGER PRIMARY KEY` |
| `ResyncNeeded` | Not a failure. The master's rows changed outside its change capture: another connection committed, a table was dropped and made again, or an earlier master stopped before it flushed | None: the replica converges by itself. Forward its messages as usual |
| `ScopeRefused` | `query_scope` or `set_query_scope` was given a query of a shape it does not accept. Local: never sent | Read the message: it names the rule and the construct. Change the query, or state the scope with `Scope` |
| `QueryFailed` | Subscription SQL failed to prepare or evaluate. Not a wire `ErrorMsg` | Fix the SQL or the rows and notify again. An empty notify is not this error |

## Schema migration

`Database` handles migration automatically on construction. For custom
migration workflows, use `generate_migration()` or the static
`Database::migration()` method, which both delegate to sqlift's structural
schema diffing:

```cpp
// Generate migration SQL between two DDL strings.
auto sql = generate_migration(old_schema_ddl, new_schema_ddl);
sqlite3_exec(db, sql.c_str(), 0, 0, 0);

// Or via the static method:
auto sql = Database::migration(old_schema_ddl, new_schema_ddl);
```

For lower-level use, install an `on_schema_mismatch` callback to run
migrations on schema mismatch instead of erroring:

```cpp
ReplicaConfig rc;
rc.on_schema_mismatch = [&](SchemaVersion remote, SchemaVersion local,
                            const std::string& remote_schema_sql) {
    // remote_schema_sql has the master's CREATE TABLE statements.
    sqlite3_exec(replica_db, "ALTER TABLE t ADD COLUMN new_col TEXT", 0, 0, 0);
    return true;  // reset to Init; re-handshake
};
```

The same callback is available on `MasterConfig` and `PeerConfig`.

## Transport wiring

sqlpipe is transport-agnostic. The wire format is length-prefixed:

```cpp
// Sending:
auto buf = sqlpipe::serialize(msg);   // or serialize(peer_msg)
send(socket, buf.data(), buf.size());

// Receiving:
uint8_t hdr[4];
recv(socket, hdr, 4);
uint32_t len = hdr[0] | (hdr[1]<<8) | (hdr[2]<<16) | (hdr[3]<<24);
std::vector<uint8_t> buf(4 + len);
memcpy(buf.data(), hdr, 4);
recv(socket, buf.data() + 4, len);
auto msg = sqlpipe::deserialize(buf);    // or deserialize_peer(buf)
```

The Go wrapper provides a dual-channel `Transport` interface in
`go/sqlpipe/transport` for pluggable implementations: `Delivery::Reliable`
maps to `Send`/`Recv`, `Delivery::BestEffort` to `SendDatagram`/`RecvDatagram`.
In-memory tests cover lossy datagrams (re-converge until Live); real network
wiring is the caller's responsibility.

## Thread safety

`Master`, `Replica`, `Peer`, `Relay`, `Database` and `QueryWatch` are **not
thread-safe**. Each instance must be accessed from a single thread at a time.
That includes the time calls: a timer that fires on its own thread must not
call `tick()` while another thread may be in `notify`, `exec`, `subscribe` or
`next_time_boundary` of the same instance. Post it to the thread that makes
those calls, or hold the lock they are made under.

The `sqlite3*` handle must not be used concurrently during sqlpipe operations,
unless the connection has a mutex (SQLite's default serialized mode, not
`SQLITE_OPEN_NOMUTEX`). Then another thread's statements, and `set_clock`,
run wholly before or wholly after each call into sqlpipe: a one-shot
`SELECT sqlpipe_now(...)` on another thread has no effect on a subscription.

## Message size limits

- **`kMaxMessageSize`** (64 MB) — maximum serialized message size
- **`kMaxArrayCount`** (10 M) — maximum elements in any array field

Messages exceeding these limits cause `deserialize()` to throw `ProtocolError`.

## Related projects

sqldeep and sqlift are bundled into the sqlpipe distribution and require no
separate installation. Their standalone repos remain available for use outside
of sqlpipe:

- **[sqldeep](https://github.com/marcelocantos/sqldeep)** — JSON5-like SQL syntax transpiler for SQLite JSON functions (bundled into sqlpipe)
- **[sqlift](https://github.com/marcelocantos/sqlift)** — Declarative SQLite schema migrations via structural diffing (bundled into sqlpipe)

## License

Apache 2.0. See [LICENSE](LICENSE) for details.

Third-party dependencies:
- **SQLite** — public domain
- **LZ4** — BSD 2-Clause
- **nlohmann/json** — MIT
- **liteparser** — MIT (deepparser / query predicates)
- **sqlift** — Apache 2.0
- **sqldeep** — Apache 2.0
- **doctest** — MIT (test only)

Logging is a `LogCallback` (`SQLPIPE_LOG`).
