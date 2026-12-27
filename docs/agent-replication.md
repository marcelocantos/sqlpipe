# Replication

Read [the design principles](principles.md) before designing on sqlpipe.

### Protocol

**Unidirectional** (Master/Replica): message-in / message-out; callers
provide the transport.

**Bidirectional** (Peer): Master + Replica behind a symmetric API. Each
side owns a disjoint set of tables. `PeerMessage` wraps `Message` with
`SenderRole` (`AsMaster`/`AsReplica`). Wire:
`[4B LE length][1B sender_role][1B tag][payload]`.

**Relay**: Master + Replica + sinks on one `sqlite3*` for chain
replication. C++ only (no C ABI).

Preferred sync path is **convergence** (`Replica::converge()`), not
hello-handshake. Handshake (`hello()` / `sync_handshake`) remains for
ordered reliable channels and in-process tests.

1. **Live streaming** — `flush()` after each write txn → `ChangesetMsg`.
2. **Diff / converge** — bucketed row hashes, then `DiffReadyMsg`
   (INSERT patchset + per-table delete rowids). `converge()` needs no
   prior `HelloMsg`. A difference above `MasterConfig::diff_chunk_bytes`
   (16 MiB) comes as `DiffReadyMsg{partial}`: the replica commits it,
   keeps its sequence, and starts another round. Each round is stateless
   on the master, so an interrupted run resumes from whatever landed.

## Buffering, sequences, adoption, schema ownership and drift, capture, callbacks, rounds, failed diffs, internals and hashing

- **Early changesets are held.** A changeset that reaches a replica
  before it is Live is kept (up to 64) and applied, in sequence order,
  when it becomes Live. The master's replay answer sends an empty diff
  followed by queued changesets, and a transport may deliver them out of
  order. A replica does not report it, and a master only logs an
  `ErrorMsg` from a replica. Two rules keep the buffer from standing in
  the way of the round it waits for. A round answers for everything
  before it, so every step that starts one drops what is held (`drop_held`
  beside every `send_bucket_hashes` in machines/replica.yaml; Sync.tla
  asserts it as `RoundStartsHoldingNothing`), and a changeset that shows a
  gap is not kept either. A full buffer sheds its highest changeset, never
  the arrival: the lowest are the ones that apply next. One lost changeset
  on a link that delivers in order costs one round and one replay; a
  master that writes while that round is open can cost one more. Sync.tla
  has the bound (`MaxHeld`) and a transport that keeps the master's order
  (`Ordered`); `SyncLiveOrdered.cfg` is where the bound bites, and under
  free reordering a bounded buffer cannot promise to catch up in a fixed
  number of rounds, which mutant `bounded-buffer-any-order` shows.
  What a full buffer sheds is not forgotten: the replica keeps the highest
  sequence it shed, and when it is Live below that mark it starts a round
  (`recv_shed` after the held changesets; `shed_behind`, `shed_covered`).
  On a link that does not keep order the shed copy may be the only one,
  and without the mark the replica went Live behind the master and stayed
  there (Sync.tla `LiveKnowsItIsBehind`; mutants `shed-forgotten` and
  `shed-behind-waits`). The replica reacts to what it knows; the master
  has no part in it. The cost: on a link that keeps order, a replay longer
  than the buffer (`changeset_queue_size` above 64) takes one more round
  for every 64 changesets (`2 + (n - 2) / 64` rounds for a replay
  through sequence n; the table is pinned in
  `tests/test_confirming_review.cpp`, the cost is 🎯T138), because the
  replica cannot tell that the replay is about to deliver what it shed. `SyncLiveOrderedEven.cfg` holds the default proportions
  (queue no longer than the buffer) to the old number of rounds.
- **Claimed sequence.** After a partial diff a replica's rows have moved
  without its sequence, so its Hello and BucketHashes report -1 until a
  complete diff lands (`dirty` in machines/replica.yaml). The flag is
  stored beside the rows (`<seq_key>_dirty` in `_sqlpipe_meta`), in the
  transaction that applies the partial diff, and a new Replica reads it
  back through the machine's `start` event.
- **Schema policy.** A replica refuses a schema mismatch by default
  (`SchemaPolicy::Refuse`). Under `Adopt` it migrates to the master's
  schema, but only the tables in its `table_filter`, with their indexes
  and triggers (views only when there is no filter). Adopted means the
  fingerprints then match: a filtered replica that leaves out a table the
  master replicates still differs, and stops with an error saying so. A Peer's inner
  Replica filters to the other side's tables, so adoption can never touch
  what this side owns. A protocol-9 master sends the fuller schema
  (`get_adoptable_schema_sql`); a protocol-7 one sends tables only.
- **What counts as drift in an adoption** (`auto_migrate_schema`): a table
  the replica takes from the master that was changed here since an adoption
  left it, by the record `adopted:<table>` in `_sqlpipe_meta` (see
  docs/schema-as-rows.md, step 1). It is refused by name, with nothing
  changed. Any other table is the application's and never counts. A plan
  names the application's views and its triggers elsewhere on both sides,
  so sqlift leaves them as they are.
- **Named schemas** (T155.2; docs/schema-as-rows.md section 4). A
  database's tables may belong to named schemas, listed in `_sqlpipe_member
  (tbl, schema)` (tables and stated views; `''` is a table that left its
  schema). A channel with `MasterConfig::schema` or `ReplicaConfig::schema`
  carries that schema's members as its table filter, read again when a
  migration on its connection or another connection's commit may have
  changed them (`detail::Membership`); with no filter at all a channel
  carries `main`, the tables listed nowhere (`get_tracked_tables`). A Master
  whose members change closes its capture under the old tables and the next
  flush finds the schema changed; a Replica keeps the members it last
  compared beside its sequence (`<seq_key>_members`) and is dirty when they
  differ. `migrate_schema` / `define` (`detail::migrate_named_schema`) is the
  one migration, used by the definer and by a Replica that adopts: one
  transaction for the tables, the values a sending follower's dropped
  columns held (`_sqlpipe_kept`) and the membership; checked as stated
  (`table_hash`) and for what it reaches outside the schema
  (`detail::schema_strays`, an authorizer over a read, an insert, a delete
  and an update of every writable column of each table and stated view).
  A failed adoption is remembered by the two fingerprints and not tried again
  until one changes or the Replica is made again. Bucket hashes kept for a
  filtered channel survive a schema change that SchemaMark shows left its
  tables alone (`BucketCache::sync`). No wire change: protocol 9 carries no
  views and no index-only change (its fingerprint does not see one).
- **Schema changes on a receiver.** The sequence stored here knows nothing of
  a table dropped and made again here. A Replica keeps the `SchemaMark` it
  last saw beside its sequence (`<seq_key>_schema`), so a change made while it
  was closed is found too, and looks wherever it begins to work
  (`Impl::rows_moved`: start, hello, converge, reset, each message,
  `Peer::flush`). If a table it carries cannot be shown untouched, `dirty` is
  stored in the same transaction and the machine is told (`schema_moved`).
- **Capture and schema changes.** SQLite reports no row that DDL adds or
  takes away, and a session whose table lost a column or its key fails as a
  whole, for good (`detail::CaptureLost`). So the Master keeps a
  `detail::SchemaMark` of the schema it captured under. A tracked table was
  left alone only if its catalogue entry is the same *and* the count of
  schema changes is no more than the visible differences need; otherwise
  the flush makes a mark (a sequence with no changeset), drops open rounds
  and hash caches and asks replicas to converge. An equal fingerprint
  proves nothing about rows. Nor does an equal `schema_version`, which an
  application may set: always compare the entries (`SchemaMark::same`).
  `detail::SchemaWatch` says when they must be read; every write asks it, so
  it must not read them for a write (`tests/test_schema_review.cpp` counts).
  Nothing read inside a transaction is kept as
  proof: a rollback gives the same count to another schema.
- **A callback may re-enter.** `on_progress`, `on_log`, `on_conflict` and
  `on_schema_mismatch` run in the middle of a step and may call `flush()` or
  `handle_message()`, which may drop every round. So nothing holds an
  iterator, reference or raw pointer to a `Round`, or iterates a member
  container, across a call that can reach `evict_rounds` or a callback: the
  step owns its round (`shared_ptr`) and compares `rounds_dropped` before it
  stores anything. A Peer cannot be started or reset from its own callback
  (`InvalidState`), since that destroys the object that called.
- **Live schema changes.** When a master's fingerprint changes, its
  next flush puts a `SchemaMismatch` `ErrorMsg` (fingerprint plus full
  schema) ahead of the changesets. To a Live replica that message is an
  announcement, not an answer: under `Adopt` it migrates and starts a
  round at once; under `Refuse` it goes to Error. It is not sent once a
  protocol-7 replica has been seen. A Peer still treats it as a failure.
  A notice that names the schema the replica already has is resolved
  whatever the policy. A changeset cannot carry a replica across a change
  of schema (on the old one it takes what still fits its tables and
  skips the rest, and SQLite reports success), so the flush that notices
  one makes a mark first and drops its open rounds; until that flush the
  master answers no replica from its sequence or its queue
  (`Master::Impl::trusts`), and row hashes for a round opened under the
  old schema get a `SchemaMismatch` and no diff
  (`rows_after_schema_change`, `Round::schema`).
- **Round ids** (protocol 9): the replica stamps each diff round with a
  `RoundId` in `BucketHashesMsg`; the master echoes it on `NeedBuckets`,
  `DiffReady` and round errors, and keeps per-round state (`Master::Impl::
  rounds`, one `machines/master.yaml` instance each) keyed by it. A replica drops an answer whose id is not its
  current round or whose round is finished; the master ignores row hashes
  for a round that is not open. 0 means no id (protocol 7), and such
  replicas share one round. The id is on the wire only when non-zero.
  Each open round has a capture session of its own (`Round::since`),
  begun when its buckets are compared: the diff carries what that session
  recorded, which is what was written since. The master's own session
  began earlier and cannot say that.
- **A failed diff.** A diff applies the rows it deletes, then deletes the
  rows its patchset rewrites, then inserts (`apply_diff_rows`), so a
  UNIQUE value moving between rows never collides on the way; a row the
  replica's constraints refuse is reported with its table and key. A diff
  that still fails clears the replicated tables (`clear_rows`, which also
  stores `dirty`) and starts a round from empty, once: `cleared` in
  machines/replica.yaml stops a second clear until a complete diff lands.
- **Session extension**: `sqlite3session_*` / `sqlite3changeset_apply`.
- **Pimpl**: `Master`, `Replica`, `Peer`, `Relay`, `Database`,
  `QueryWatch` hide `Impl`. The public header is **not**
  dependency-free: it includes `sqlite3.h` and the STL.
- **Internal tables**: `_sqlpipe_meta` (seq). Peer uses `master_seq` /
  `replica_seq`.
- **Table filtering**: `nullopt` = all, empty set = none.
- **Row / bucket hashing**: 64-bit FNV-1a; buckets default 1024 rowids;
  bucket hash = XOR of `fnv1a(rowid || row_hash)`.

## Capture gaps, resync and incremental hashes

- **Rows outside change capture.** A master's sequence says what a
  replica holds only if every row change became a changeset. Two things
  break that: a commit that was never flushed before the process stopped
  (🎯T53), and a commit by another connection (🎯T116), which `flush()`
  notices by `PRAGMA data_version`. For either, the master makes a
  **mark** (`Master::Impl::mark_untracked_change`): it takes the next
  sequence number and gives it to no changeset. A replica below a mark
  cannot pass it by applying changesets: it sees a sequence gap, holds the
  changeset and starts a round (`changeset_gap` in machines/replica.yaml,
  not an error); only a diff takes it past. So a replica that
  reports a sequence above the mark got there by a diff made after the
  rows changed. `untrusted_through` is the last mark: a replica at or
  below it is made to diff instead of being answered from its sequence
  or the queue (`trusted` in machines/master.yaml), and the queue is
  emptied at a mark. A master makes one every time it starts on a
  database a master has run on before (`<seq_key>_started` in
  `_sqlpipe_meta`), so a master's sequence is not a count of changesets.
  A change of schema gets a mark too (below). On a foreign commit the
  master also drops its open rounds (their buckets were compared before
  it knew) and sends `ErrorMsg{ResyncNeeded}` ahead of its changesets,
  so a replica is in a round, holding what follows, before a changeset
  it cannot apply reaches it; a replica that is
  Live or in a round starts a round. It is not a failure, to a Peer either.
  `MasterConfig::resync_on_foreign_commit = false` turns the detection off.
- **Incremental bucket hashes** (`detail::BucketCache`): a Master and a
  Replica each keep the bucket hashes of the last round and a second
  session that records the rows written since; the next round rehashes
  only those buckets. The cache is derived state and is dropped when
  `PRAGMA data_version` moves or the schema changes, or bypassed inside an
  open transaction. `hash_stats()` counts rows hashed;
  `tests/test_incremental_hashes.cpp` compares every case with a full
  scan and holds the cost ratchet (rows hashed, not milliseconds).

### Wire format

`[4-byte LE length][1-byte tag][payload...]`. Changeset blobs:
`[u32 len][u8 type][data...]` (`0x00` uncompressed, `0x01` LZ4).
Blobs < 64 bytes uncompressed.

### Diff / converge

```
Replica                              Master
   |                                    |
   |-- BucketHashesMsg --------------->|  converge(); no Hello required
   |                                    |  compare bucket hashes
   |<-- NeedBucketsMsg (ranges) ------|  (empty if all match)
   |                                    |
   |-- RowHashesMsg ----------------->|  (skipped if NeedBuckets empty)
   |                                    |
   |<-- DiffReadyMsg(seq, patchset,  |
   |      deletes per table) ---------|
   |-- AckMsg ----------------------->|
   |                                    |
   |         [LIVE STREAMING]           |
```

Legacy hello-handshake still exists (HelloMsg first) for ordered
reliable channels.

## File layout

```
dist/sqlpipe.h                 Public C++ API
dist/sqlpipe.cpp               Implementation (sqlift + sqldeep bundled)
dist/sqlpipe-agents-guide.md   Condensed C++ consumer / agent API
tests/                         doctest files + fuzz_deserialize.cpp, fuzz_handlers.cpp
tests/world_trace.cpp          Harness: records runs of a real Master and Replicas for TLC
examples/loopback.cpp          Owner-gated loopback replication
vendor/                        sqlite3, lz4, json, doctest, submodules
go/sqlpipe/                    Go CGo wrapper + C-API
Package.swift                  SPM manifest (sources under swift/)
swift/                         SPM sources: CSqlpipe + Sqlpipe
web/                           Wasm/TS (reduced surface)
  sqlpipe_wapi.cpp             Emscripten shim
  sqldeep_wapi.cpp             sqldeep transpiler shim
  playground.html              sqldeep in the browser (serve web/ over HTTP)
  quickstart.mjs               README quick start, run against the packed tarball
  src/                         TypeScript wrapper
machines/                      Session machine definitions (the source)
tools/machgen/                 Generator: machines/*.yaml -> C++ and TLA+
formal/Sync.tla                Model: master, replicas, lossy network (hand-written)
formal/Peer.tla                Model: the Peer machine against any environment (hand-written)
formal/*Machine.tla            Generated step operators and properties (from machines/*.yaml)
formal/*Any.tla, *Any.cfg      Generated: each machine's properties against any environment
formal/*.cfg                   TLC configurations run by scripts/run-tlc.sh
formal/StepTrace.tla           Generated: recorded C++ steps against the generated operators
formal/SyncTrace.tla           Recorded C++ runs as behaviours of Sync.tla (hand-written)
formal/StepUncovered.tla       Transitions the suite is excused from taking (hand-written)
formal/Convergence.tla         Older abstract convergence model (manual)
cvfile                         Build system
```
