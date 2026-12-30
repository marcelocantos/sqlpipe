# sqlpipe — Agent Reference

> Design principles: [docs/principles.md](https://github.com/marcelocantos/sqlpipe/blob/master/docs/principles.md), shared converging state, not a message queue; read before designing on sqlpipe.

Streaming SQLite replication with bundled query transpilation (sqldeep) and
schema migration (sqlift). Two files: `sqlpipe.h` (header) + `sqlpipe.cpp`
(implementation). C++23. Apache 2.0.

## Integration

Add `sqlpipe.h` and `sqlpipe.cpp` to your project. The `dist/` bundle includes
sqldeep and sqlift — no separate installs needed. Compile with:

```
-std=c++23 -DSQLITE_ENABLE_SESSION -DSQLITE_ENABLE_PREUPDATE_HOOK
```

Use the headers in `go/sqlpipe/internal/c/deepparser` and compile its
`arena.c`, `liteparser.c`, `lp_tokenize.c`, `lp_unparse.c`, and `parse.c` as C.
Requires SQLite 3 on the include path. All tables must have a single
`INTEGER PRIMARY KEY` (a rowid alias). Composite primary keys, non-`INTEGER`
primary keys (e.g. `TEXT`), `INTEGER PRIMARY KEY DESC` (not a rowid alias),
and `WITHOUT ROWID` tables are not supported and are rejected at
`Master`/`Replica` construction with `WithoutRowidTable`.

## API

Everything is in `namespace sqlpipe`. All operations may throw
`sqlpipe::Error` (has `.code()` returning `ErrorCode` and `.what()`).

### Database (unified API)

`Database` is the primary entry point for most users. It owns the `sqlite3*`
handle, auto-migrates schema via sqlift, and auto-transpiles sqldeep syntax
in all SQL methods.

```cpp
// Open with schema — creates or migrates existing schema via sqlift.
Database db(":memory:", "CREATE TABLE t (id INTEGER PRIMARY KEY, val TEXT)");

// exec/query auto-transpile sqldeep syntax.
db.exec("INSERT INTO t VALUES (1, 'hello')");

// Bind values; never paste them into the SQL text. Value is a variant of
// monostate (NULL), int64_t, double, std::string and vector<uint8_t>.
db.exec("INSERT INTO t VALUES (?, ?)", {Value{std::int64_t{2}}, Value{name}});
auto one = db.query("SELECT val FROM t WHERE id = ?", {Value{std::int64_t{2}}});
auto r = db.query("SELECT {id, val} FROM t");  // sqldeep → json_object(...)
// r.id=0, r.columns, r.rows

// Subscribe — fires callback on data change. RAII: auto-unsubscribes on destruction.
auto sub = db.subscribe("SELECT count(*) FROM t", [](const QueryResult& r) {
    // r.rows[0][0] is the count
});
db.exec("INSERT INTO t VALUES (2, 'world')");  // callback fires

// A subscription can bind parameters too; they hold for its lifetime.
auto mine = db.subscribe("SELECT val FROM t WHERE id > ?",
                         {Value{std::int64_t{10}}},
                         [](const QueryResult& r) { /* ... */ });

// Row deltas: what changed since the last delivery, matched by key columns.
// r.rows is still the full result; r.delta has added / removed / changed.
SubscribeOptions opts;
opts.deltas = true;
opts.key = {"id"};        // omit and an update shows as removed + added
auto patching = db.subscribe("SELECT id, val FROM t ORDER BY id", opts,
                             [](const QueryResult& r) {
    for (auto& row : r.delta->added) { /* insert */ }
    for (auto& [before, after] : r.delta->changed) { /* update in place */ }
    for (auto& row : r.delta->removed) { /* delete */ }
});

// Schema migration plan (static utility).
auto plan = Database::migration("", "CREATE TABLE t (id INTEGER PRIMARY KEY)");
```

Replication on the same database. A Replica or Peer made by the Database
fires the Database's subscriptions whenever it applies changes. A database
carries any number of channels, each on its own `seq_key` (the default
`"seq"` is both a Master's and a Replica's, so two on one database throw),
and a table is written by at most one incoming channel. This block compiles
as it stands (the gate builds it, `tests/test_channels.cpp`):

```cpp
Database db(":memory:", "CREATE TABLE t (id INTEGER PRIMARY KEY, val TEXT);\n"
                        "CREATE TABLE inbox (id INTEGER PRIMARY KEY, body TEXT)");
MasterConfig out;
out.seq_key = "out";
out.table_filter = {"t"};                // publishes t
Master master(db.handle(), out);         // local writes already fire them
ReplicaConfig in;
in.seq_key = "in";
in.table_filter = {"inbox"};             // brings in inbox, nothing else
Replica replica = db.replica(in);
// A Peer is two channels, on "master_seq" and "replica_seq"; its incoming
// tables must not overlap another Replica's, so give it its own database
// or tables:
Database other_db(":memory:", "CREATE TABLE t (id INTEGER PRIMARY KEY, val TEXT)");
PeerConfig peer_config;
peer_config.owned_tables = {"t"};
Peer peer = other_db.peer(peer_config);
// Only a Replica or Peer you construct yourself on db.handle() needs:
db.notify();           // scan all tracked tables
db.notify({"t"});      // specific tables only
```

Several incoming channels may share a table when each owns the rows of one
origin: a text column of the shared schema named `sqlpipe_origin` or
`sqlpipe_origin_*` that says which device wrote the row. A hub and one of
its pads, each on its own device (SQLite engine, C++ and Go;
docs/partitioned-tables.md in the repository):

```cpp
const std::string shared =
    "CREATE TABLE pad_state (id INTEGER PRIMARY KEY, sqlpipe_origin_device TEXT NOT NULL,"
    " slot TEXT NOT NULL, value TEXT);" + origin_tables_sql();
const std::set<std::string> up_tables = {"pad_state", "sqlpipe_origin_claim"};
const std::set<std::string> down_tables = {"pad_state", "sqlpipe_origin_claim",
                                           "sqlpipe_origin_grant"};
// The pad writes rows of its own origin and no others: flush() throws
// while it has written, changed or deleted anyone else's.
Database pad(":memory:", shared);
MasterConfig up;
up.seq_key = "up";
up.table_filter = up_tables;
up.origin = Origin::fixed("fold");
Master pad_up(pad.handle(), up);
ReplicaConfig back;                       // everyone else's rows
back.seq_key = "down";
back.table_filter = down_tables;
back.origin = Origin::except("fold");
Replica pad_down = pad.replica(back);
// Ids are unique across origins, so work them out from what the row is about.
pad.exec("INSERT INTO pad_state VALUES (" +
         std::to_string(stable_row_id({"fold", "page"})) + ", 'fold', 'page', '1')");

// The hub has one Replica per pad, all writing pad_state, and one Master
// serving each pad through a MasterView, which leaves the pad's own rows out.
Database hub(":memory:", shared);
ReplicaConfig from_fold;
from_fold.seq_key = "in_fold";
from_fold.table_filter = up_tables;
from_fold.origin = Origin::fixed("fold");  // or learn() it from the first rows
from_fold.receiver = "hub";                // signs what sqlpipe_origin_grant says
Replica hub_in = hub.replica(from_fold);
MasterConfig out_all;
out_all.seq_key = "out";
out_all.table_filter = down_tables;
Master hub_out(hub.handle(), out_all);
MasterView to_fold(hub_out, {});
```

A round deletes or replaces a row only if it is still exactly as a channel
brought it here. A row written here under another device's name, before the
Master was made or by another process, may be the only copy, and so may a
mirrored row this side has edited or replaced under the same key:
`handle_message` throws `ProtocolError` naming the table, the first keys and
the origin, and the replica stays out of `Live`. Write the row under this
device's origin, or delete it (the sender's version then arrives), and
`converge()` again.

The schema DDL is declarative and covers tables, indexes, views and triggers.
On open, `Database` migrates the file to match it:

- Additive changes and table rebuilds are applied. An index, view or trigger
  the DDL no longer names is dropped.
- Dropping a table or a column throws (`DESTRUCTIVE_ERROR`). So does a change
  whose success depends on the rows already there (`BREAKING_CHANGE_ERROR`):
  adding `UNIQUE`, a `CHECK`, a foreign key, or `NOT NULL` to an existing
  column.
- A migration runs in one transaction. If it throws, the file is unchanged
  and opens again with the previous DDL.

`exec` runs every statement in its argument, in order, and stops at the
first that fails; statements before it stay applied unless the caller
wrapped them in a transaction.

### Content-addressed blob store

Large values (images, bundles, APKs) live as 64 KiB chunk rows in
`sqlpipe_blob` and `sqlpipe_blob_chunk` (`blob_tables_sql()`), replicated on
a channel of their own (`blob_master_config()`, `blob_replica_config()`) and
their own transport lane, so catch-up never stalls small rows. Application
tables hold only the lowercase 64-hex `sha256`. Nothing records a transfer:
progress is asked of the rows, and a cut link or a restart resumes by
converging.

```cpp
Database db(path, app_ddl + blob_tables_sql());
Master blobs(db.handle(), blob_master_config());   // the pad: Replica(..., blob_replica_config())
std::string sha = db.put_blob(reader);      // whole when it returns; ~1 MiB commits
BlobInfo st = db.blob_state(sha);           // Absent, Partial (bytes_have of size), Complete
if (st.status == BlobStatus::Complete) {
    BlobStream s = db.open_blob(sha);       // a chunk at a time, checks the SHA-256
    auto bytes = s.read_all();              // or loop s.read(buf)
}
db.garbage_collect({sha});                  // deletes every value not named
```

- A flush of more than 2 MiB on this channel is sent by diff, in 1 MiB
  rounds (`MasterConfig::max_flush_bytes`), so a value put whole and then
  flushed shows progress, resumes after a cut and leaves the replica's
  connection free between rounds. Set the same on a hand-made config.
- `Complete` counts rows; `open_blob` checks the bytes, before it gives the
  last chunk. Throw away what a failed read gave.
- Put a value again to repair it where it is published; converge a replica
  to repair its copy. A put corrects only rows that are wrong, and writes
  nothing when none is.
- `BlobStream` and `BlobWriter` may outlive the connection: they then throw
  `ErrorCode::InvalidState`. They hold no statement on it, so they never make
  `sqlite3_close` return `SQLITE_BUSY`.
- `put_blob` and `garbage_collect` refuse inside an open transaction. Call
  them where the values are published, never on a replica.
- A table is written by one side. Values that travel both ways (images up,
  builds down) need a database for each direction.
- Do not call `converge()` on a timer while a round is arriving: each call
  makes the master drop the round it is sending. Go's `ws.Client` and
  `transport.Link` wait for progress and back off; do the same in a
  transport of your own.
- For a live progress bar, subscribe to
  `SELECT count(*) FROM sqlpipe_blob_chunk` or ask `blob_state` when the
  replica reports changes.

### Master (sending side)

```cpp
Master master(db);                           // does NOT own db
auto msgs = master.flush();                  // vector<OutMessage> after each write txn
auto resp = master.handle_message(incoming); // vector<OutMessage>; incoming is Message
master.current_seq();                        // current sequence number
master.schema_version();                     // schema fingerprint
```

`OutMessage` is `{Message msg; Delivery delivery;}`. `serialize` and
`handle_message` take `msg`. Do not pass `vector<OutMessage>` where
`vector<Message>` is required.

`MasterConfig`:
- `table_filter` — `optional<set<string>>`. `nullopt` = all tables, empty = none.
- `bucket_size` — rows per bucket for diff protocol (default 1024).
  A non-positive size is rejected when buckets are computed. The last
  bucket includes a rowid near the top of the int64 range for any
  positive size, not only powers of two.
- `incremental_hashes` — `bool`, default `true` (also on `ReplicaConfig`).
  Bucket hashes are kept between diff rounds and only buckets written
  through this connection since are rehashed, so a `converge()` on an
  unchanged database reads no rows. A commit by another connection, a
  schema change, or a round inside an open transaction makes the next
  round read every row. `hash_stats()` on `Master` and `Replica` reports
  `rows_hashed` and `full_scans`. The kept hashes cost one extra change
  session per Master or Replica; `false` turns both off.
- `exclusive_replica` — this Master serves exactly one replica (Peer sets
  it). The flush session restarts when the handshake diff is built, and
  rows it recorded ride in that diff, so a write committed mid-handshake
  crosses once. Leave false for a Master that fans out to many replicas.

### Replica (receiving side)

```cpp
Replica replica(db, config);                   // does NOT own db
auto hello = replica.hello();                  // OutMessage; send hello.msg to master
HandleResult r = replica.handle_message(incoming);
// r.messages      — vector<OutMessage> protocol responses
// r.changes       — per-row ChangeEvents applied this call
replica.current_seq();
replica.schema_version();
replica.state();  // Init → Handshake → DiffBuckets → DiffRows → Live (or Error)
// A failed changeset apply leaves Error. A diff whose rows the tables refuse
// (a constraint) clears the replicated tables and starts a round from empty,
// once; a second refusal, or any other failure, leaves Error with the rows
// as they were. A sequence gap starts a round, whose answer brings the
// missing changesets; nothing is held across the start of a round. A
// replica that had to shed a held changeset starts a round if it goes
// Live without it.

// Preferred reconnect: converge() — no HelloMsg required
auto buckets = replica.converge();             // vector<OutMessage> (BucketHashesMsg)

// There is no per-channel subscribe. To watch a query over what the replica
// applies, subscribe on the database: Database::subscribe (with
// db.replica()), or a QueryWatch over the handle, notified with the tables
// of r.changes whenever r.changes is not empty (rows applied, or a schema
// adopted: OpType::Schema). A message that changed nothing has none.
replica.reset();              // return to Init
// (also rolls back any prediction and drops any queued inbound messages)
```

`ReplicaConfig`:
- `on_conflict` — `ConflictAction(ConflictType, const ChangeEvent&)`. Default:
  Abort.
- `table_filter` — `optional<set<string>>`. `nullopt` = all tables, empty = none.
- `bucket_size` — rows per bucket for diff protocol (default 1024).
  A non-positive size is rejected when buckets are computed.
- `queue_while_predicting` — `bool`, default `false`. See **Optimistic
  prediction** below.

### Recovery, health, and query failure

Reconnect the transport, call `reset()`, then `hello()` or `converge()`
for a Replica, or `start()` for a Peer. Subscriptions live on the database
(`Database::subscribe`, `QueryWatch`), so neither reset touches them.

`Replica::sync_status()` and `Peer::sync_status()` return `SyncStatus`:
`Unsynchronized`, `Synchronizing`, `Live`, or `Failed`. `Live` means the
handshake completed, not that the data is fresh. Compare the Replica's
`current_seq()` with the writer's sequence. `observed_remote_seq()` is
unknown until a remote message supplies progress. The caller detects
transport disconnects and stalls; the core has no timeout.

`subscription_count()` reports active registrations on Database and
QueryWatch. Delivery is synchronous and may coalesce intermediate results
into the latest state. Query-local errors appear in `QueryWatch::failures()`
alongside healthy results. When the failed
query's tables or schema change, its first successful result is delivered
even if the rows match its last good result. A batch-wide fault throws
without publishing and owes every subscription an evaluation. The watch
closes its own SQLite read statements even under held cancellation.
Clear the fault and call `notify({})` on the watch to retry.

### Optional Postgres integration

Place `sqlpipe_pg.cpp` beside `sqlpipe.cpp` (which includes it), define `SQLPIPE_HAVE_POSTGRES`, and supply libpq headers
and linkage. Use `Database::postgres(conninfo)` or the `PGconn*` overloads.
Postgres protocols 8 and 11 cannot replicate with SQLite protocols 7, 9 or 10. The Go
constructors require the `postgres` build tag and libpq via `pkg-config`.
This experimental surface has no Swift or Wasm wrapper. `Database::query`
on Postgres runs sqldeep JSON objects, join paths, and `RECURSE`. XML,
JSONML, and JSX stay SQLite-only. Schema fingerprints use sqlift's Postgres
extract (`SqliftPgSha256`, algorithm id `0x02`).

### Optimistic prediction (low-latency UI over server-owned truth)

sqlpipe is dual uni-directional ownership: a client cannot master tables the
server owns. Painting the UI from a subscription over server-owned tables
therefore waits a full round trip unless you use **prediction** — a local
SAVEPOINT sandbox on the **Replica** so subscriptions can show anticipated
truth immediately. Server apply always wins when it lands.

**When to use.** Interactive latency where the user must see local effect
before the network returns (freehand drawing, dragging, typing into a
server-owned row). Not for durable multi-writer, offline queues, or
long-lived “pending” workflows — provisionality is a **session lifecycle**,
not a data lifetime. Prefer prediction over app-level “tentative” columns:
open-ended tentatives leave GC/identity holes; prediction closes the loop.

**Lifecycle**

```
begin_prediction()     → Drafting  (SAVEPOINT open; write optimistically)
  local writes...
commit_prediction()    → Committed (done editing; still sandboxed)
end_prediction()       → None      (rollback savepoint; apply any queue)
// or rollback_prediction()  — same drain; discards HandleResult
// or reset()                — drop queue without applying (reconnect)
```

- Only **one** prediction active at a time (`InvalidState` on double begin).
- One prediction may contain many row writes (one gesture, many points).
- Slot stays taken through **Committed** until end / auto-clear / reset —
  sequentialize short gestures; do not expect concurrent independent
  predictions.

**Two modes of inbound truth**

| `queue_while_predicting` | Behaviour |
|---|---|
| `false` (default) | Next `handle_message` **auto-rollbacks** a Committed prediction, then applies. Simple; unrelated truth can end the sandbox early (flicker). |
| `true` | Inbound messages during Drafting **or** Committed are **queued**. Sandbox stays until `end_prediction()` / `rollback_prediction()`, which roll back then apply the queue in order. You **must** end the prediction or truth freezes and the queue grows. |

```cpp
ReplicaConfig cfg;
cfg.queue_while_predicting = true;   // preserve paint for short gestures
Replica truth(truth_db, cfg);

truth.begin_prediction();
// write anticipated rows into server-owned tables on truth_db
truth.commit_prediction();
// keep calling handle_message — messages queue; local paint stays
auto hr = truth.end_prediction();    // e.g. on pen-up
// forward hr.messages (acks) to the master
```

**Intent vs paint (critical).** Prediction only affects the **local replica
of server-owned tables**. It does not ship intent upstream. Always:

1. Write **intent** on client-owned tables (Master / Peer flush path).
2. Optionally **predict** truth-shaped rows on the replica for instant UI.
3. Server applies intent → authoritative truth replicates → prediction ends
   and truth supersedes the guess.

If guess ≠ server truth, the UI may briefly correct on end/apply — that is
correct, not a bug.

**Recommended topology: two databases / two pipes**

Prefer separate SQLite handles for the two directions when using prediction
seriously:

| DB | Role | Prediction? |
|---|---|---|
| Intent | Client → server (`Master` only) | No |
| Truth | Server → client (`Replica` only) | Yes (`queue_while_predicting` as needed) |

Benefits: savepoint cannot roll back client-owned rows; intent-pipe traffic
cannot tear down a truth prediction; lower SQLite writer contention between
directions. Cost: no cross-DB SQL joins (join in the app).

Avoid one shared `sqlite3*` for Master+Replica while a prediction is open
unless you are sure **no** owned-table writes land inside the savepoint
window (including after `commit_prediction` — the savepoint stays open until
end/auto-clear). Writes inside the window are undone with the prediction.

**Keep predictions short-lived.** After queue + dual DB, the remaining cost
of a long hold is **truth lag** (collaborative updates and your own confirm
wait until `end_prediction`) plus queue growth and a drain burst. Fine for
sub-second gestures; treat multi-second holds as an explicit “draft frozen”
mode, not the default. Short life also reduces how often the single-flight
sandbox collides with the next gesture.

**Do / don’t**

| Do | Don’t |
|---|---|
| Predict only on truth-shaped, server-owned tables | Treat prediction as multi-writer ownership |
| End on gesture complete (pen-up); drain acks | Leave queue mode open indefinitely |
| Sequentialize gestures (or batch into one envelope) | Expect two concurrent predictions |
| Send intent on the Master path separately | Put intent rows inside the prediction savepoint on a shared DB |
| Use subscriptions for paint (`QueryWatch` or `Database::subscribe` on truth) | Rely on durable “tentative” columns for closed-loop UX |
| Call `end_prediction()` when `queue_while_predicting` | Assume `handle_message` will clear the sandbox in queue mode |

**API surface (Replica)**

```cpp
void begin_prediction();
void commit_prediction();
HandleResult end_prediction();       // rollback + apply queue; prefer this
void rollback_prediction();          // same drain; result discarded
std::size_t prediction_queue_size() const;
bool queues_while_predicting() const;
```

Tests: `tests/test_prediction_queue.cpp` (ordering, Drafting vs Committed,
batch `handle_messages`, QueryWatch on drain, reset drops queue, seq
continuity).

### Peer (bidirectional)

```cpp
PeerConfig cfg;
cfg.owned_tables = {"*"};            // glob: own all user tables
cfg.owned_tables = {"draft*"};       // glob: own tables starting with "draft"
cfg.owned_tables = {"drafts"};       // exact match (still works)
Peer client(db, cfg);                // does NOT own db

auto msgs = client.start();              // vector<PeerOutMessage> (client only)
PeerHandleResult r = client.handle_message(incoming);
// r.messages — vector<PeerOutMessage> to send back
// r.changes  — per-row ChangeEvents applied
auto fmsgs = client.flush();             // vector<PeerOutMessage> after writing owned tables
client.state();    // Init → Negotiating → Diffing → Live (or Error)
client.owned_tables();                   // tables we master
client.remote_tables();                  // tables we replicate
client.reset();                          // return to Init for reconnect
```

`PeerConfig`:
- `owned_tables` — tables this side wants to own. An entry with `*`, `?`
  or `[` is a GLOB (matched by case); any other is a table's name, in any
  case SQLite takes for it
- `approve_ownership` — decides, on the side that accepts the hello, the
  tables the other side may own. Without it a claim is refused
  (`OwnershipRejected`) unless `approve_any_ownership` is true:
  `table_filter` bounds a claim and approves nothing.
- `approve_any_ownership` — accept any claim (within `table_filter`) when
  `approve_ownership` is not set (the behaviour before 0.46.0). Default
  false.
- `on_conflict` — forwarded to internal Replica

`PeerMessage` wraps `Message` with `SenderRole` (`AsMaster`/`AsReplica`) for
routing. Wire format: `[4B LE length][1B sender_role][1B tag][payload]`.
`serialize(PeerMessage)` / `deserialize_peer(buf)`.

Server creates Peer without `owned_tables` — it owns whatever the client
doesn't claim. Client calls `start()`; server receives messages via
`handle_message()`.

### sqldeep (bundled query transpiler)

All `Database` methods auto-transpile sqldeep syntax — do not call
`sqldeep_transpile()` manually on SQL that goes through `Database`.

Key features:
- `SELECT {id, name}` → `SELECT json_object('id', id, 'name', name)`
- Works in `exec()`, `query()`, `subscribe()`
- `parent->child` and `child<-parent` joins follow the schema's declared
  `REFERENCES` clauses, whatever the columns are called. Where no key is
  declared, the convention applies: `child.<parent>_id = parent.<parent>_id`.
- Direct access: `sqldeep_transpile(sql, &err_msg, &err_line, &err_col)`

### sqlift (bundled schema migration)

- `Database` constructor auto-migrates schema on open
- `Database::migration(from_ddl, to_ddl)` — returns JSON migration plan
- `generate_migration(old_ddl, new_ddl)` — same as the static method
- Direct access: `sqlift_parse()`, `sqlift_diff()`, `sqlift_apply()`

### Typical loop (unidirectional)

```cpp
// Preferred: converge() — no prior HelloMsg. Every message is regenerable.
auto buckets = replica.converge();
auto resp = master.handle_message(buckets[0].msg);
// Exchange .msg until replica.state() == Live:
// replica → BucketHashesMsg → master → NeedBucketsMsg
// replica → RowHashesMsg → master → DiffReadyMsg → replica → AckMsg
// A difference above MasterConfig::diff_chunk_bytes (16 MiB) arrives as
// DiffReadyMsg{partial}: the replica commits it and answers with a new
// BucketHashesMsg instead of AckMsg. Keep exchanging; nothing else changes.
// A link that drops mid-way leaves the replica behind, never Live: call
// reset() and converge() again and it continues from the rows it holds.

// Legacy ordered-channel handshake: replica.hello() then the same
// exchange starting with HelloMsg. sync_handshake(master, replica)
// drives either path in-process (tests).

// Live streaming
sqlite3_exec(db, "INSERT ...", ...);
auto msgs = master.flush();            // vector<OutMessage>
for (auto& om : msgs) {
    auto result = replica.handle_message(om.msg);
    // result.messages → send .msg back to master
    // result.changes  → business-level row changes
}
```

### Typical loop (bidirectional)

```cpp
// Setup
PeerConfig client_cfg;
client_cfg.owned_tables = {"drafts"};
Peer client(client_db, client_cfg);

PeerConfig server_cfg;
server_cfg.approve_ownership = [](auto& t) { return true; };
Peer server(server_db, server_cfg);

// Handshake — exchange messages until both Live
auto msgs = client.start();               // vector<PeerOutMessage>
// ... deliver msgs[i].msg to server, deliver responses, repeat ...

// Live — each side flushes its owned tables
sqlite3_exec(client_db, "INSERT INTO drafts ...", ...);
auto peer_msgs = client.flush();          // vector<PeerOutMessage>
for (auto& om : peer_msgs) {
    auto r = server.handle_message(om.msg);
    // r.messages → send .msg back    r.changes → row events
}
```

### Key types

- `OutMessage` — `.msg` (`Message`) + `.delivery` (`Reliable` / `BestEffort`)
- `HandleResult` — `.messages` (`vector<OutMessage>`), `.changes` (row events)
- `QueryResult` — `.id` (SubscriptionId), `.columns`, `.rows`
- `Message` — variant of: `HelloMsg`, `ChangesetMsg`, `AckMsg`, `ErrorMsg`,
  `BucketHashesMsg`, `NeedBucketsMsg`, `RowHashesMsg`, `DiffReadyMsg`
- `ChangeEvent` — `.table`, `.op` (Insert/Update/Delete), `.pk_flags`,
  `.old_values`, `.new_values`
- `Value` — variant: `monostate` (NULL), `int64_t`, `double`, `string`,
  `vector<uint8_t>` (BLOB)
- `PeerMessage` — `.sender_role` (`AsMaster`/`AsReplica`), `.payload` (Message)
- `PeerOutMessage` — `.msg` (`PeerMessage`) + `.delivery`
- `PeerHandleResult` — `.messages` (`vector<PeerOutMessage>`), `.changes` (row events)
- `Relay` — C++-only chain node (`hello` / `handle_upstream` /
  `handle_downstream` return `OutMessage`). No C ABI. Upstream and
  downstream sequences are `relay_up_seq` and `relay_down_seq` in
  `_sqlpipe_meta`. An older database that stored one `seq` key is not
  migrated; the next handshake resyncs.
- `serialize(msg)` / `deserialize(buf)` — wire format:
  `[4B LE length][1B tag][payload]`. Changeset blobs within payloads use
  compression framing: `[u32 len][u8 type][data]` where type `0x00` =
  uncompressed, `0x01` = LZ4. Blobs < 64 bytes are stored uncompressed.
- `serialize(PeerMessage)` / `deserialize_peer(buf)` — wire format:
  `[4B LE length][1B role][1B tag][payload]`

### Scoped replication

A replica holds every row of its tracked tables unless it has a scope.
SQLite engine only; design and the Go, Swift and TypeScript forms in
`docs/scoped-replication.md`.

```cpp
// Scope: per table, rows matching any clause; a clause is terms ANDed
// with follows. A table not listed has no rows in scope.
Scope s;
s.where("customers", {{"region", ScopeOp::Eq, {std::string("EU")}}});
s.where("orders", {}, {{"customer_id", "customers"}});  // orders of those customers
s.whole("notes");

replica.set_scope(s);                 // or std::nullopt for everything
send(replica.converge());             // the scope travels with every round

MasterView view(master, {.limit = may_see, .fixed = std::nullopt});
send(view.handle_message(msg));       // NOT master.handle_message for this replica
send(view.filter(master.flush()));    // every flush, in order
```

- `MasterViewConfig::limit` — upper bound the replica cannot widen.
  `fixed` — the server decides; the replica's scope is ignored.
- `view.filter()` returns a `ChangesetMsg` with `scoped = true` for every
  flushed changeset, even when it is empty, so the replica's sequence
  keeps up. Do not feed a scoped replica the unfiltered flush.
- A view sends rows only under a scope it has granted: one that compiled
  from the limit and the replica's request in a round the master took.
  Before the first, `filter()` passes no changeset. A request it refuses
  (`ProtocolError` for the round) leaves the scope last granted. When
  the master's schema changes the grant ends, `filter()` passes no
  changeset, and the replica is told to converge. A scope is an access
  boundary only through a view: `master.handle_message` ignores it.
- Table and column names in a scope are SQLite's: `T` and `t` are one
  table. `project` on a table the scope does not list throws
  `InvalidState`.
- A row leaving the scope is deleted on the replica; rows that follow it
  go too. A table the scope stops listing is emptied: keep the replica's
  own local tables out of `ReplicaConfig::table_filter`.
- `scope_of_query(db, sql)` — a scope that holds everything `sql` reads;
  narrows by literal comparisons, makes a table follow a narrowed table
  it is inner-joined to on that table's key, and leaves tables whole for
  outer joins, subqueries, parameters and self-joins.
- `query_scope(db, sql)` — the scope that holds exactly what `sql`
  reads, rows and columns; a shape it does not accept throws
  `ScopeRefused` naming the rule, and is never widened.
  `Replica::set_query_scope(queries)` keeps a replica on the scope of
  the list; `MasterViewConfig::limit_queries` / `fixed_queries` state a
  view's scope the same way. Accepted today: plain columns of stored
  tables that have an `INTEGER PRIMARY KEY`, `WHERE` an `AND` of
  column-against-literal comparisons, inner joins each on another
  table's key (one column per key, no cycle); no `LIMIT`, parameters,
  functions or `OR` across columns. In a list, queries that read one
  table must read the same columns of it (`[same-columns]`). A refused
  text is never prepared, so it runs nothing on the connection. If a
  schema change leaves a replica's queries refused, `converge()` throws
  `ScopeRefused` until queries the schema takes are set; a view whose
  queries are refused sends no rows. A parent row with no matching
  child is still held: `documents d JOIN published p ON p.doc_id = d.id
  WHERE d.tenant = 't1'` holds t1's unpublished documents. A join is not
  an access check for a parent: only a comparison on the parent, or on a
  table it joins to, keeps a parent row out.
- `Scope::project(table, columns)` — hold only those columns (and the
  key). A column left out is NULL on the replica, or its constant
  DEFAULT if it is NOT NULL; it never crosses the wire.
- `scope_to_json(scope)` / `scope_from_json(text)` — the form the
  bindings pass; `scope_from_json` throws `ProtocolError` on bad input.
- `scope_union(a, b)` drops a follow that would close a cycle.
- A master keeps bucket hashes per (table, predicate): an unchanged
  scoped round hashes no rows (`master.hash_stats()`).
- `Replica::set_scope_queries(queries)` — each `converge()` asks for the
  union of `scope_of_query` over those queries, naming only tables the
  replica replicates, derived again when the schema changes. It replaces
  the list before and any `set_scope`; an empty list holds nothing. It is
  not a subscription: subscribe on the database to read the rows. Call
  `converge()` after changing the list.
- A bad scope (unknown table or column, cyclic follows) is answered with
  `ErrorMsg{ProtocolError}` for that round. Names are checked and quoted
  and values written as literals; a scope is never spliced into SQL.
- A scoped replica skips the foreign-key check after a diff: it may hold
  a row whose parent it was not sent.

### Error codes

`SqliteError`, `ProtocolError`, `SchemaMismatch`, `InvalidState`,
`OwnershipRejected`, `WithoutRowidTable`, `PostgresError`,
`UnsupportedTable`, `QueryFailed`, `ResyncNeeded`, `ScopeRefused`.

`ResyncNeeded` is not a failure. A master sends it from `flush()` when
another connection has committed to its database: change capture sees
only the master's own connection, so those rows travel by diff. A replica
that receives it converges by itself; forward its answer like any other
message. Call `flush()` regularly even when this process writes nothing,
or such rows wait for the next flush. The master sends it for two other
reasons. A table was dropped and made again, or otherwise changed in a way
that may have taken rows with it. Or a master was opened on a database that an
earlier one used: its first `flush()` sends the notice if there is no changeset
to send, for replicas whose link outlived the earlier one. A master that has just started
treats a reconnecting replica the same way (it cannot know whether rows
were committed and never flushed), so the first reconnect after a master
restart costs a bucket comparison instead of a bare hello.

In both cases, and when its schema changes, the master takes a sequence
number that no changeset carries, so `Master::current_seq()` is not a
count of changesets. The notice (`ResyncNeeded`, or `SchemaMismatch` for a
schema change) comes first in what `flush()` returns. A
replica that has not converged since cannot apply the changesets that
follow: it holds the changeset, starts a round (the `BucketHashesMsg` is in
`HandleResult::messages`) and applies nothing until the diff lands. Call
`converge()` on every reconnect.
`MasterConfig::resync_on_foreign_commit = false` turns the detection off.

### Go wrapper (`go/sqlpipe`)

```
go get github.com/marcelocantos/sqlpipe/go/sqlpipe
# only if you use the WebSocket transport (its own module):
go get github.com/marcelocantos/sqlpipe/go/sqlpipe/transport/ws
```

Self-contained CGo module (vendored SQLite with session/preupdate + FTS5).
`Database` mirrors the C++ surface:

```go
db, err := sqlpipe.OpenDatabase(":memory:",
    "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)")
// optional second arg: sqlift schema migration on open
_ = db.Migrate("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT, qty INTEGER)")
_ = db.Exec("INSERT INTO items VALUES (1, 'Widget', 10)")
// sqldeep syntax is transpiled on Exec/Query/Rows when extended markers
// are present (e.g. SELECT {id, name}). Plain DDL is left alone so FTS5
// CREATE VIRTUAL TABLE … works.
qr, _ := db.Query("SELECT {id, name} FROM items")
_ = db.Exec("CREATE VIRTUAL TABLE docs USING fts5(content)")
```

Also: `Master` / `Replica` / `Peer` with the same wire protocol as C++.
There is one way to subscribe, on the database: Go `NewQueryWatch(db)`,
Swift `QueryWatch(peer:)` / `QueryWatch(replica:)`, TypeScript
`sp.createQueryWatch(db)`. Subscribe, then notify the watch after local
writes and after each `HandleMessage` result whose changes are not empty
(Go `len(hr.Changes) > 0`, Swift `hasChanges`, TypeScript
`changes.length > 0`): one rule, with no case for the replica's state. A
change is a row, or a table whose shape changed (op `Schema`: a schema the
replica adopted writes no row, yet `SELECT *` returns another column), and
a result that changed nothing is empty. Go and Swift detect the changed
tables themselves; TypeScript is given them, from `result.changes`. There
is no `Replica.Subscribe` or `Peer.Subscribe`, and `HandleResult` carries
no subscription results.

### Time in a subscribed query

A subscribed query reads the time through `sqlpipe_now('<step>')`, never
through SQLite's clock. Subscribing `datetime('now')`,
`unixepoch('subsec')`, `unixepoch()`, `julianday()`, `strftime` without a time, or `CURRENT_TIMESTAMP` /
`CURRENT_DATE` / `CURRENT_TIME` (directly or through a view) fails with
`QueryFailed` and a message that names `sqlpipe_now`: nothing would
evaluate such a query again when time passes.

```sql
-- rows still held, checked once a minute (hold.until is Unix ms)
SELECT id FROM hold WHERE until > unixepoch(sqlpipe_now('1 minute')) * 1000;
-- the last seven UTC days
SELECT * FROM visit WHERE at >= datetime(sqlpipe_now('1 day'), '-7 days');
```

- It returns `'YYYY-MM-DD HH:MM:SS'` in UTC, floored to a multiple of the
  step counted from 1970-01-01. Steps: a whole number of `seconds`,
  `minutes`, `hours` or `days`; the smallest is `'1 second'`. A bad step is
  an SQL error.
- The subscription is evaluated again when the clock leaves the step its
  answer was given in, and at no other time because of the clock. The
  subscriber is told only if the answer changed.
- sqlpipe has no timer. Ask the watch for `next_time_boundary()` (Go
  `NextTimeBoundary()`, Swift and TypeScript `nextTimeBoundary()`), arm one
  timer for it, and at that time call `tick()` (Go `Tick()`), which runs
  only what the clock made due. Ask again after every subscribe, notify and
  tick. One timer serves every subscription, whatever their steps.
- A watch or Database serves one thread at a time. Never call `tick()` from
  a timer's own thread beside `notify`, `exec` or `subscribe`: post it to
  their thread or take their lock.
- The clock works for the years 1678 to 2261; outside them the function is
  an SQL error.
- Choose the coarsest step the screen or rule needs. For a local day use
  `date(sqlpipe_now('15 minutes'), 'localtime')`.
- In a test, move the clock by hand: `sqlpipe::set_time(db, unix_ms)` or
  `set_clock(db, clock)`, C `sqlpipe_set_time(db, unix_ms)`, Go
  `Database.SetTime(t)`, Swift `QueryWatch.setTime(date)`, TypeScript
  `Database.setTime(date)`. Never sleep.
- The time given to `date`, `time`, `datetime`, `julianday`, `unixepoch`,
  `strftime` or `timediff` in a subscribed query must be a literal or bound
  value (not `'now'`), `sqlpipe_now()`, or a column of a stored table named
  directly (`datetime(due)`, evaluated at every notify). Anything else is
  refused: a column of a view, subquery, CTE or `json_each`, and any
  expression. So write `max(datetime(due))`, not `datetime(max(due))`; call
  the function inside the view or CTE; and for Unix ms use a generated
  column, `due_s AS (due_ms / 1000)`, then `datetime(due_s, 'unixepoch')`.
- Not available on the Postgres engine.
The Go modules are versioned by path-prefixed tags, `go/sqlpipe/vX.Y.0` and
`go/sqlpipe/transport/ws/vX.Y.0`, created alongside the root tag.
Go, Swift and Wasm/TS share a HandleResult encoder with delivery bytes;
Wasm has no prediction API (reduced surface). Swift `TruthReplica` wraps
the C-API prediction symbols. The owner gate runs `swift test`.

### Schema mismatch

A replica whose schema differs from its master's stops with
`SchemaMismatch` and changes nothing: an application compiled against a
schema owns it. Two ways to do otherwise:

- `ReplicaConfig::on_schema_mismatch` — your callback migrates and returns
  true, or returns false to stop.
- `ReplicaConfig::schema_policy = SchemaPolicy::Adopt` — the replica
  migrates its replicated tables to the master's schema, indexes and
  triggers included, dropping what the master no longer has. For scripted
  or hot-deployed applications whose schema follows the server's. Tables
  outside `table_filter` (in a `Peer`: the tables this side owns) are never
  touched. With no filter the replica follows the master's whole schema,
  tables and columns added later included. A filtered replica that leaves
  out a table the master replicates cannot match its fingerprint: it stops
  in Error and logs why, rather than converging forever.
  Your own tables, views and triggers may change freely between adoptions.
  A table the replica takes from the master may not: if you alter it, or put
  an index or trigger on it, the next adoption is refused and the log names
  the table, because adopting would undo your change. With no filter, a
  table of your own with an INTEGER PRIMARY KEY is one it would take: keep
  such tables out with `table_filter`.

The policy is in every binding: Go `ReplicaConfig.SchemaPolicy` and
`PeerConfig.SchemaPolicy` (`SchemaRefuse`, `SchemaAdopt`), Swift
`schemaPolicy:` on `TruthReplica` and `SyncPeer` (`.refuse`, `.adopt`),
TypeScript `schemaPolicy: 'refuse' | 'adopt'`.

A replica offers the newest protocol version it speaks. A master older
than v0.38.0 cannot read that version's `converge()` and never answers, so
upgrade masters first. A replica that must reach one offers protocol 7:
`ReplicaConfig::protocol_version = kBaseProtocolVersion`, Go
`ProtocolVersion: 7`, Swift `protocolVersion: 7`, TypeScript
`protocolVersion: 7`. Over `hello()` it falls back by itself, to the
version before its own: 10, 9, 7 on SQLite, 11, 8 on Postgres.

After a mismatch resolved during a handshake or a round the replica is in
`Init`: call `converge()` again.

A master that changes its schema while replicas are Live tells them in its
next `flush()`, before the changesets written under the new schema. An
adopting replica migrates and converges by itself; just keep delivering
messages both ways. A refusing one goes to `Error` with its data as it was.
DDL needs no coordination with `flush()`, even dropping a table and making it again
exactly as it was: replicas are told to compare. That costs a round, not a
transfer of the table. DDL on tables the master does not carry costs nothing.
On the replica's side it is the same: a carried table that was dropped, made again
or rebuilt, by your code or another program, also while the replica was closed, is
compared again rather than trusted. The replica finds it at its next `hello()`,
`converge()`, `reset()` or message, and a `Peer` at its next `flush()`. If you run
such DDL under a standalone `Replica` that is Live, call `converge()` after it:
the master may have nothing to say for a while, and until then `state()` is still
Live.

### Named schemas (C++ only)

A schema is a named set of tables and views, recorded in `_sqlpipe_member`.
`define(db, "notes", sql)` takes schema `notes` to `sql` in one transaction,
or throws `SchemaMismatch` naming the table and changes nothing. It refuses
what reaches outside the schema: a foreign key, or a trigger or view that
reads or writes another table. A channel names its schema instead of a filter:
`MasterConfig{.schema = "notes"}`, `ReplicaConfig{.schema_policy =
SchemaPolicy::Adopt, .schema = "notes", .schema_role = {.sends = true}}`
(`schema` and `schema_role` come last in each config).
Each schema is its own channel, so a mismatch, refusal or DDL in one leaves
the others Live. A follower that sends keeps the values of a column the
definer drops in `_sqlpipe_kept`; one that only receives clears and fetches
again. Views and index-only changes do not reach followers yet (protocol 12).
A definition, or a sender's schema text, runs first in a sandboxed scratch
database: it cannot attach or write a file, use most pragmas, load an
extension or run without end. sqlpipe sets an authorizer of its own for a
moment to learn what a statement reaches; set yours with
`sqlpipe::set_authorizer(db, fn, arg)`, not `sqlite3_set_authorizer`, or it
is lost (SQLite cannot hand one back).

## Gotchas

- `Database` owns the `sqlite3*` handle. `Master`, `Replica`, and `Peer` do
  **not** — they borrow it and must not outlive the owning `Database` (or your
  own `sqlite3*`).
- A `Replica` or `Peer` made on a raw `db.handle()` does not know the
  `Database`: after each `handle_message` whose `result.changes` is not empty
  (rows, or a schema adopted), call `db.notify()` (or `db.notify(tables)`)
  to fire its subscriptions. One made with `db.replica()` / `db.peer()` does
  it itself.
- sqldeep transpilation is automatic in all `Database` methods. Do not call
  `sqldeep_transpile()` on SQL that will also pass through `exec()`, `query()`,
  or `subscribe()` — it will be double-transpiled.
- Library is transport-agnostic: `handle_message` in, `HandleResult` out.
  You provide the transport.
- Threads: call a `Master`, `Replica` or `Peer` from one thread at a time;
  its connection may be written from other threads meanwhile (serialized
  mode, the default; not `SQLITE_OPEN_NOMUTEX`). Each call holds the
  connection's mutex, so a commit on another thread is never lost to a
  flush. `flush()` (and `Peer::flush()`) inside an open transaction
  returns nothing and keeps the changes for the next flush; every other
  call that reads or writes replicated rows (`handle_message`, `hello`,
  `converge`, `start`) throws `InvalidState` inside one, on a Master,
  MasterView, Replica or Peer alike. End the transaction and call again. A
  Replica's prediction still queues or rolls back as before.
- Size: no message is larger than `kMaxMessageSize`, and no row stops a
  link. sqlpipe never changes the connection's limits. A write that makes
  a row of a published table larger than `kMaxChangesetBytes` as an insert
  is refused: `SQLITE_TOOBIG` on the Master's own SQLite connection (TEMP
  triggers `sqlpipe_fits_*`), SQLSTATE 54000 in any Postgres session. A
  big flush goes as the parts of one changeset (`ChangesetMsg::parts`, one
  sequence number, protocol 10 / Postgres 11), which the replica applies
  together in one transaction. An older session gets its own form
  (`share_for_version`, per connection): at 9, and between SQLite Peers,
  by diff; at 7 or Postgres 8 as one changeset per part under consecutive
  sequence numbers. A transport that sends `Master::flush` to replicas
  itself calls `share_for_version` with each connection's
  `session_version` (Go `ShareForVersion`; `ws.Server` and
  `Link.RunMaster` do it). A change too large for one message (an
  update carries old and new) is left out and the replica converges for
  the row. A too-large row that got past the refusal (another SQLite
  connection, or written before the Master) is never sent: logged at
  Error, counted by `Master::rows_too_large()`, and reported to the replica
  by the complete diff (`Replica::rows_withheld()`), which stays Live and
  skips its foreign key check. Store a larger value as rows of pieces.
- Replica returns `AckMsg` in `result.messages` after each `ChangesetMsg` —
  forward to the master. After `end_prediction()` drain, forward **all**
  acks in the returned `HandleResult` as well.
- Replica may return `ErrorMsg` in `result.messages` — forward to the master.
- Row-level changes are in `result.changes`, not a callback.
- Subscriptions use table-level invalidation: any change to a table a query
  reads from triggers re-evaluation. JOIN queries fire on either table.
- Diff sync happens automatically during handshake: bucket hash exchange
  discovers differences, then only the delta is transferred.
- User triggers do not run again while a changeset or a diff is applied.
  The master's session already recorded their effects. Apply preserves the
  caller's authorizer and trigger-enable setting. Connections with TEMP
  triggers are refused: SQLite's disable switch leaves those triggers enabled.
- A schema mismatch is an error by default, and nothing changes. Migrate
  both sides before connecting (`Database` does it from the schema you give
  it), or have the replica follow its master: `SchemaPolicy::Adopt` or
  `on_schema_mismatch` (see "Schema mismatch" above).
  `sync_handshake` throws if two peers stop before both are Live, or if a
  master/replica exchange stops with the replica in Error. The hello
  fingerprint rewrite stays; bucket hashes still carry the real fingerprint.
- Prediction is Replica-only (not on Master). With `queue_while_predicting`,
  you own the hold: end the prediction or truth stays frozen.
- One prediction at a time; `reset()` drops any queued inbound messages
  without applying them (reconnect/diff will resync).
