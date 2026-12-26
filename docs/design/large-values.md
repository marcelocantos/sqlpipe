# Large values

> Design principles: [principles.md](../principles.md), principles 1, 2 and 4: a large value is a fact like any other ("the current build for Android is these bytes"), its pieces are rows keyed by what they are, and a replica holds the value when it holds every piece, not when a transfer has finished.

Status: design and measurements, 2026-12-23. The blob store ("Design" below)
is implemented (🎯T164, 2026-12-26) in C++, C, Go, Swift and TypeScript; the
API reference is the blob section of `dist/sqlpipe.h`. The Jevons section is
a proposal.

## The question

Can a replica receive a value of tens of megabytes, such as an Android
build, as "a single field" without hurting everything else the link
carries? Graceful means: bounded memory, no stall of small rows, a
dropped link costs only what was not yet received, an unchanged value is
never sent again, and a replica that does not need a value does not pull it.

## What sqlpipe does today (measured)

`tools/blobbench` runs a master and a replica as separate processes over
the WebSocket transport on loopback. The replica dials through a proxy
that counts bytes, can cut the link once, and can throttle it to
2 MB/s to stand in for a phone on Tailscale. Tailscale itself was not
measured. While the value travels, the master writes a small row every
50 ms; the longest gap between their arrivals is the stall. The value is
random bytes, so LZ4 gains nothing, as with an APK. Figures are peak RSS
per process, one run each unless a range is shown.

**One field** (`params.value BLOB`):

| Case | Time | Bytes sent | Master RSS | Replica RSS | Small rows |
|---|---|---|---|---|---|
| 1 MB | 0.01 s | 1.0 MB | 29 MB | 32 MB | not stalled |
| 16 MB | 0.08 s | 16.0 MB | 180 MB | 152 MB | 79 ms gap |
| 16 MB, link cut at 8 MB | 0.19 s | 23.6 MB | 181 MB | 152 MB | restarts from zero |
| 16 MB at 2 MB/s | 9.4 s | 16.0 MB | 181 MB | 152 MB | **9.4 s gap** |
| 32 MB at 2 MB/s | never | 180 MB in 96 s | 415 MB | 89 MB | **stopped** |
| 64 MB | never | — | 682–809 MB | 19 MB | **stopped** |

- **64 MB cannot be sent at all.** The changeset exceeds `kMaxMessageSize`
  (64 MiB) and `Flush` fails with "message exceeds maximum size". Every
  later flush fails the same way, and the replica reconnects about every
  1.5 s for ever (39 times in 60 s). No other row reaches it. The whole
  link is wedged by one write, and nothing tells the writer that it has
  stopped every replica.
- **On a slow link, anything over about 20 MB never arrives.** The WebSocket
  transport gives each message 10 s to write (`writeTimeout`). At 2 MB/s a
  32 MB changeset times out, the replica redials, converges, and the diff
  sends the same row again. That cost 180 MB of traffic in 96 s and the value never arrived.
- **Head-of-line.** One message is one value, so every other row waits
  behind it: 9.4 s at 2 MB/s for 16 MB.
- **Memory is about 10 times the value** on the master and 8 times on the replica
  (Go wrapper: the bound value, the patchset, the serialized and
  compression-attempt copies, the WebSocket buffers).
- **No resume.** A cut link sends the value again from the start.
- **What already works:** touching another column of the row sends only
  that column (0.1 KB: sqlpipe uses patchsets), and a replica that
  reconnects holding the value converges in under 2 KB.
- **Disk:** both files are twice the value after one touch. SQLite
  rewrites a whole row, overflow pages included, on any update, and the
  old pages go to the freelist. This is SQLite behaviour and was confirmed
  in plain `sqlite3` (16 MB value, then `UPDATE` of an integer column:
  4112 free pages).

**The same value as rows** (`chunks(id INTEGER PRIMARY KEY, blob, idx,
data)`, one commit per chunk, the reference row written last; today's
library, no change):

| Case | Time | Bytes sent | Master RSS | Replica RSS | Longest stall |
|---|---|---|---|---|---|
| 64 MB, 256 KB chunks | 0.6 s | 64.0 MB | 46 MB | 41 MB | 185 ms |
| 64 MB, 64 KB chunks, DiffChunkBytes 1 MB | 2.6 s¹ | 64.1 MB | 35 MB | 31 MB | 327 ms |
| 16 MB, 256 KB, 2 MB/s | 9.2 s | 16.0 MB | 39 MB | 32 MB | 1.0 s |
| 64 MB, 256 KB, 2 MB/s | 36.8 s | 64.0 MB | 48 MB | 41 MB | 0.4 s |
| 64 MB, 64 KB, 1 MB diff, 2 MB/s | 36.9 s | 64.1 MB | 32 MB | 32 MB | 0.5 s |
| 64 MB, 256 KB, cut at 20 MB (×6) | 0.6–3.3 s | 71–95 MB | 103–402 MB | 88–242 MB | 0.2–1.0 s |
| 64 MB, 64 KB, 1 MB diff, cut at 20 MB (×3) | 3–11 s¹ | 68–108 MB | 56–124 MB | 66–68 MB | **0.4–9.5 s** |

¹ Run while the Go test suite was using the CPU.

Rows fix size, memory and the slow link: 64 MB arrives at 2 MB/s in
37 s, the theoretical minimum being 33.5 s, with both sides under 50 MB. They
mostly fix resume: after a cut the replica keeps the chunks it has and the
diff sends the rest. They do not fix the rest on a shared channel:

- **Catch-up stalls every table.** After a reconnect the replica is not
  Live until the diff has brought every missing chunk, and changesets for
  other tables wait until then. With small diff rounds this was a 9.5 s
  stall of the small rows, the same head-of-line as before.
- **Chunks are sent twice around a reconnect** (up to 108 MB for 64 MB):
  the diff and the replayed changeset queue both carry chunks written
  while the replica was away.
- **A diff message is at least 16 rows**, whatever `diff_chunk_bytes` says
  (`kFirstBatchRows`). With 256 KB chunks that is 4 MB per round; with
  64 KB chunks, 1 MB. This is why the 256 KB cut runs reached 400 MB RSS.
- **Bufferbloat.** On one ordered connection, chunks already in socket
  buffers delay a small row by about 1 s at 2 MB/s.

A library bug found on the way: `Database.Exec` on one goroutine while
`ws.Server.Flush` runs on another sometimes lost a commit (62 of 64 chunks
arrived; the reference row did), and the replica stayed Live without it.
Flush took the session's changes and then replaced the session; a commit
between the two was thrown away. Fixed on `no-wedge`: each call holds the
connection's mutex (see "Threads" in sqlpipe.h), and the harness no longer
serialises them.

## Design

**A large value is stored as rows, on its own channel.** The application
sees one field holding the value's identity; the bytes are chunk rows
that sqlpipe replicates like any other rows, on a channel of their own,
so catching up on them never holds back anything else.

### Schema (a sqlpipe-provided table pair)

```sql
CREATE TABLE sqlpipe_blob (
    id     INTEGER PRIMARY KEY,
    sha256 TEXT NOT NULL UNIQUE,   -- identity: the content
    size   INTEGER NOT NULL,
    chunks INTEGER NOT NULL        -- how many rows make it whole
);
CREATE TABLE sqlpipe_blob_chunk (
    id   INTEGER PRIMARY KEY,
    blob INTEGER NOT NULL REFERENCES sqlpipe_blob(id),
    idx  INTEGER NOT NULL,
    data BLOB NOT NULL,            -- 64 KiB, the last one shorter
    UNIQUE (blob, idx)
);
```

As built, the ids are not handed out in order: a blob's is the first 43 bits
of its hash followed by 20 zero bits, and a chunk's is its blob's plus `idx`.
The same value is then always the same rows. With ids in order, a replica
that slept through a collection and the same values put again was sent all of
them again.

The application's own field holds `sha256`, so "the current Android build
is X" stays one field in one row. The application's row and the blob tables
may sit on different channels; nothing depends on the order they arrive in.

### Write path (`PutBlob`)

`PutBlob(reader) → sha256` streams the value into chunk rows in
transactions of a bounded size (1 MiB), never holding the whole value. If
`sha256` is already present it writes nothing, so a value is stored and sent
once however often it is published. The `sqlpipe_blob` row is written
first, not last as first proposed: a chunk's foreign key then holds in every
commit, and a replica knows from the first batch how much is coming. The hash
is not known until the reader ends, so past 1 MiB the bytes wait in a SQLite
temporary database. Rows already there are compared with the bytes and
corrected, so a put that returns has stored the value, whatever was there,
and whatever was collected meanwhile. Between two transactions the put rests
for a millisecond with the connection free: a mutex is not fair, and without
the rest another thread's one-row write on the same connection waited up to
2.3 s of a 2.7 s put of 64 MB. `GarbageCollect` does the same. The
application then writes the hash into its own field.

### Replication

- **Own channel.** The blob tables get their own Master and Replica (a
  separate `seq_key`, `table_filter = sqlpipe_blob*`) and their own
  transport lane: a second WebSocket, a second HTTP pipe, or a lower
  priority on a multiplexed link. Catch-up, partial diffs and socket
  buffers on that channel then never delay the application's rows. This is
  what removes the 9.5 s stall above.
- **Bounded rounds.** That channel's master uses `DiffChunkBytes` of
  about 1 MiB (on this branch for Go). With 64 KiB chunks a round is then
  about 1 MiB however large the value.
- **Buckets of a round's size.** 16 rows, not the default 1024: a bucket is
  read again for each round that writes in it, and 1024 chunks are the whole
  of a 64 MB value. Catching up on 64 MB after a cut at 20 MB went from
  14.6 s to 5.3 s (Go, under the race detector). `blob_master_config()` and
  `blob_replica_config()` set this, the round and no changeset queue.
- **A large flush goes in rounds too.** An application that puts 64 MB and
  then flushes once would send one changeset of 64 MB. The replica applies a
  changeset whole: it held all of it in memory, showed no progress, kept its
  connection from the small rows meanwhile, and a cut lost the lot. Past
  `max_flush_bytes` (2 MiB on this channel, off elsewhere) the master leaves
  the changeset out and asks the replicas to converge, as it did already for
  a commit larger than a replica gathers.
- **A slow round is left to arrive.** The Go clients converged again at a
  fixed interval while not Live (2 s in `transport/ws`, 50 ms in
  `transport.Link`), and the master then dropped the round it was sending: a
  1 MiB round slower than 2 s, about 500 KB/s, never arrived. The wait now
  starts over as a round progresses and doubles with each new one
  (`go/sqlpipe/internal/reprobe`). A transport of the application's own
  needs the same rule.
- **Resume is convergence.** A dropped link costs at most the round in
  flight. The replica keeps the chunks it has; the next round finds the
  rest by hash. Nothing records a transfer.
- **Opt-out is scope.** A replica that must not pull a value scopes
  `sqlpipe_blob` to the blobs it wants, for example `id` follows a table of
  builds `WHERE platform = 'android'`. `sqlpipe_blob_chunk` then follows
  `blob`. The iPad never receives an APK byte. This uses scoped replication
  as it is today.
- **Old values.** A blob no row refers to is deleted on the master by the
  application (or a `GarbageCollect(keep)` helper); deletion replicates.

### Read path (`BlobState`, `OpenBlob`)

`BlobState(sha256)` reports `absent`, `partial (have, of)` or
`complete` from the rows alone. `OpenBlob(sha256)` streams the chunks in
`idx` order and fails, before it gives the last one, unless they hash to
`sha256`. A value is ready when
`BlobState` says complete and `OpenBlob` verifies it. That is a question
asked of state, not an event, so it holds after a restart, a reconnect or
an upgrade.

### What sqlpipe should change besides

Items 1, 2, 3 and 5 are done on branch `no-wedge` (🎯T164.1). No
message is larger than `kMaxMessageSize`, and the Master leaves the
connection's limits alone, so rows of any size are written and read as
SQLite allows. A flush larger than one message goes as the parts of one
changeset under one sequence number (`ChangesetMsg::parts`, at a version
that takes them: see Mixed versions below); the replica
applies none of it until it holds every part, then all of it in one
transaction, with foreign keys checked once at the end, so no reader sees
part of a commit. Parts are never replayed from the changeset queue: a
replica that missed them, or predates them and refused them, converges.
A change too large for one message (an update carries old and new values)
is left out of the changeset, which leaves a sequence number no changeset
carries, and replicas converge and get the row by diff. A row larger than
`kMaxChangesetBytes` even as an insert is never sent; each time it is left
out it is logged at Error and counted by `Master::rows_too_large()`, and
the round goes on without it. The Postgres engine does the same: it splits
its own changeset format into parts, leaves an oversized change as a gap
with a resync notice, and its diff leaves an oversized row out and counts
it. A diff round never passes `diff_chunk_bytes` unless it holds one row
larger than it. Every call into a Master, Replica or Peer holds the
connection's mutex; `flush()` inside an open transaction defers, and every
other call that reads or writes replicated rows refuses with
`InvalidState`. The WebSocket transport gives up on a write after 10 s
without progress rather than 10 s per message. Item 4 remains.

A first version of item 1 lowered the Master's connection's
`SQLITE_LIMIT_LENGTH` to 31.5 MiB so a large row failed at the write. That
limit covers reads as well, on every table: a larger value already in the
database could then not be read, by the application or by the diff, and a
replica converging from empty never got past it. It was withdrawn.

**Refused at the write (round 3).** A row of a published table that no
message could carry even as an insert is now refused where it is written,
without that limit. On SQLite the Master puts a TEMP trigger
(`sqlpipe_fits_<hash of seq_key>_<n>`, AFTER INSERT and AFTER UPDATE) on
each table it publishes. The trigger names no column: it calls
`sqlpipe_row_fits(table, rowid, schema cookie)`, which measures the row as
`split_changeset` counts an insert and fails the statement with
`SQLITE_TOOBIG`. So the application's DDL (ADD, DROP and RENAME COLUMN,
RENAME TABLE) never meets it, and the next flush makes the triggers again
for the tables as they are; between a schema change and that flush the
cookie no longer matches and the check is off. Rows the library writes
itself (a Replica or Peer applying what came over the wire) are not
measured. A Master that goes leaves its triggers, since dropping them would
commit on the application's connection, and its function then refuses
nothing; a Master of the same `seq_key` makes them again. On Postgres the
outbox trigger raises `program_limit_exceeded` (54000) in any session,
measuring exactly only near the limit. Tables the Master does not publish
take rows of any size.

**What gets past it** (on SQLite, another connection's writes, and on both
engines rows written before the Master) is still left out and counted by
`rows_too_large()`. A complete diff that left rows out says how many
(`DiffReadyMsg::withheld`, flag 4 and a u64). The replica stores the count
with the rows (`Replica::rows_withheld()`, meta key `<seq_key>_withheld`),
logs at Error, stays Live, and skips its foreign key check for that diff,
since the parent it lacks may be the row left out. Before, a child that
fits with a parent that does not made the SQLite replica clear every
replicated row, meet the same diff, and stop in Error; the Postgres replica
committed the orphan and said nothing.

**Mixed versions.** Parts and the withheld count are on the wire only at
SQLite protocol 10 and Postgres protocol 11 (`protocol_takes_parts`).
v0.44.0 speaks 9 (SQLite) and 8 (Postgres) and refuses both as unknown
flags. A replica refused offers the version before its own: 10, 9, 7 on
SQLite; 11, 8 on Postgres (the Postgres replica did not fall back at all
before).

**One stream, a share per session.** A Master has no per-session state
and sends one stream to every replica, so nothing that depends on a
replica's version may be decided by the Master for all of them: an
earlier build switched every replica to consecutive sequence numbers for
the Master's lifetime once one old replica said hello. A commit in n
parts takes n sequence numbers: n - 1 empty changesets hold S + 1 to
S + n - 1, and the parts all go under S + n. `share_for_version` turns
that stream into each session's share, from the version the session
offered (`session_version`): at 10 or 11 it is the stream, applied as one
transaction; at 9 the parts are left out and the session is sent
`ResyncNeeded`, so it gets the commit by diff; at 7, 8 (Postgres) or not
yet known the empty changesets are dropped and each part goes as a
changeset of its own under S + 1 + part, applied one by one. That last
form is the residue: a reader may see part of the commit, and on SQLite
a foreign key whose parent is in a later part fails (Postgres applies
with its triggers off). Version 7 cannot take a diff larger than one
message, and Postgres diffs are not chunked, so neither can be sent the
commit by diff. Every form carries the same sequence numbers. MasterView,
Peer, Go's `ws.Server` and `transport.Link.RunMaster` apply it per
connection; a transport that sends `Master::flush` itself calls it. A
replica at 9 is not told of withheld rows, and its foreign keys decide as
they did. A Peer stops on any error in its link, a refused version
included, so it still offers 9 (8 on Postgres), which every Peer since
v0.38.0 speaks; between SQLite Peers a large commit goes by diff. Schema as rows
(🎯T155.4) was planned as protocol 10 and is to take 12.

**Bounds.** A replica gathers at most `kMaxChangesetParts` (1024) parts
and `kMaxGatheredChangesetBytes` (256 MiB); past either it drops them, logs
at Error and converges. A Master does not send a commit larger than that
as parts: it goes by diff, to every version, before any share is made. Every converge, the replica's own included,
drops the parts gathered. If `split_changeset` meets a change its estimate
put under the limit that does not fit, the capture goes by diff rather than
being lost.

1. **A row too big to send must not wedge the link** (64 MB case). Refuse
   it at commit with a clear error, or skip it and report it through
   `OnLog`. Either is better than stopping every replica silently.
2. **`kFirstBatchRows` should respect the byte budget**: build one row
   first when rows are large, so `diff_chunk_bytes` bounds a round.
3. **Say which calls may overlap.** Either make `Database` writes and
   `Master.Flush` safe to call concurrently, or document that they are
   not; today a commit can be lost silently.
4. **Do not send chunks twice around a reconnect**: when a diff round
   covers rows, skip them in the replayed changeset queue.
5. The WebSocket transport's 10 s write timeout should be per byte rather
   than per message. It only matters to callers that still put big values
   in one field.

The fully transparent form, where an application writes 64 MB into any column
and sqlpipe externalises it, needs patchset rewriting on capture and
on diff, a held-back row on the replica until its chunks arrive, and a
wire change. It is not proposed: `PutBlob` plus a hash in the field gives
the same surface with no protocol change.

## Jevons

What exists: `served_apk` (pk, rev, sha256, version, size, published)
already rides the chat channel, written by `session.shareAPK`. The pad
fetches the bytes from `GET /v1/pad/apk/{hash}` with `Range` resume and
checks SHA-256 (`ApkUpdate.fetch`/`download`). For the APK alone, that path
already has resume, content addressing, verification and freedom from
head-of-line blocking. What sqlpipe delivery adds is one mechanism for every
large value (APKs, Luau bundles, images), no second endpoint, and a
real-world test of sqlpipe with large values.

Proposed:

- **Fact:** `published_build(id INTEGER PRIMARY KEY, platform TEXT,
  version INTEGER, sha256 TEXT, size INTEGER, published INTEGER)`, one row
  per platform, server-owned (it replaces `served_apk`). It stays on the
  chat channel, because it is small.
- **Bytes:** a `builds` database holding `sqlpipe_blob*`, on its own pipe
  (`/v1/pipe/builds`), polled by the pad in the background like the device
  pipe, with `DiffChunkBytes` ≈ 1 MiB. The daemon's `install_pad.py`
  publication calls `PutBlob` from the APK file and then writes
  `published_build`.
- **Scope:** the Android pad's builds replica scopes to blobs named by
  `published_build WHERE platform = 'android'`, and iOS to its own. The pad
  holds one build: the daemon deletes chunks of builds no longer published.
- **Install:** when `published_build.sha256` differs from the installed
  build and `BlobState` is complete, the pad streams `OpenBlob` into the
  same file that `ApkUpdate` downloads into today. `ApkUpdate` then hashes it
  and installs it as now. The only change to the install path is where
  the file's bytes come from: a `BuildSource` seam that `fetch()` calls. It
  should land after the worker now on `ApkUpdate.java` (prompt-free,
  auto-retrying installs) finishes. Keep the HTTP path as a fallback for
  one release.
- **Device memory:** measured replica peak about 32 MB for 64 MB of chunks,
  against 8–10 times the value for one field, which for a 64 MB APK would be over 500 MB if it could be sent at all.

## Next steps

1. sqlpipe: items 1–3 of "What sqlpipe should change", in C++ with
   tests (the wedge first). About 1 day.
2. Done: `PutBlob` / `BlobState` / `OpenBlob` / `GarbageCollect`
   (`tests/test_blob_store.cpp`, and the blobbench cases as assertions in
   `go/sqlpipe/transport/ws/blob_e2e_test.go`).
3. Jevons: `published_build`, the builds pipe, publication through
   `PutBlob`, and the pad's `BuildSource`, behind a setting, then a Fold
   run that installs a build delivered this way. About 2 days, after the
   `ApkUpdate` work lands.
