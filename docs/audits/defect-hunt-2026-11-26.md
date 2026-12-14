# Defect hunt — sqlpipe — 2026-11-26

> Design principles: [../principles.md](../principles.md).

The brief requires this path. The hunt ran on 2026-11-26 against local
`master` `f01a9b20140c2ebff7f6bda76367ba7986af4b7e` on branch
`filler/defect-hunt-2026-11-26`. Product code and existing tests were not
modified. Probes lived under `/tmp/sqlpipe-hunt-2026-11-26/` and are not
part of this commit. Each program was linked to `build/libsqlpipe.a`.

```
c++ -std=c++23 -DSQLITE_ENABLE_SESSION -DSQLITE_ENABLE_PREUPDATE_HOOK \
  -DSQLITE_ENABLE_DESERIALIZE -Idist -Ivendor/include \
  -Igo/sqlpipe/internal/c/deepparser repro.cpp build/libsqlpipe.a \
  -L/opt/homebrew/opt/libpq/lib -Wl,-rpath,/opt/homebrew/opt/libpq/lib -lpq
```

The snippets below are the programs that were run, trimmed to the case.
`DB` is an in-memory `sqlite3*` with `PRAGMA foreign_keys = ON`.

Already merged and not re-opened: 🎯T42–🎯T49, 🎯T52, 🎯T55–🎯T60.
Left for the owner, not re-argued: 🎯T50, 🎯T51, 🎯T53, 🎯T54.

## Confirmed defects

### 1. A descending INTEGER PRIMARY KEY never replicates as a second row

**Severity: critical.** Default configuration, identical `CREATE TABLE` on
both sides, both objects `Live` at the same sequence, and the replica keeps
a logical row the master does not have. This is the silent-divergence
outcome.

`get_tracked_tables` treats a primary key as a rowid alias when
`PRAGMA table_info` reports one column whose declared type is `INTEGER`
(`dist/sqlpipe.cpp:920`). `INTEGER PRIMARY KEY DESC` still reports type
`INTEGER` and `pk = 1`, so construction succeeds and the schema fingerprint
matches. SQLite does not alias `rowid` for a descending integer primary key:
inserting `id = 5` stores `rowid = 1`. Hashes and diff deletes use `rowid`
(`dist/sqlpipe.cpp:1294`, `dist/sqlpipe.cpp:5986`). The patchset stages the
column as `INTEGER PRIMARY KEY` with no `DESC` (`dist/sqlpipe.cpp:1278`),
which is a real rowid alias, so the master's logical id is inserted beside
the replica's existing row instead of replacing it.

Observed after `converge()`: both `Live`, both sequence 1. Master rows
`5,master` at rowid 1. Replica rows `9,local` at rowid 1 and `5,master` at
rowid 2. The same shape with a plain `INTEGER PRIMARY KEY` copied the master
row and finished `Live` at sequence 1.

```cpp
DB src, dst;
const char* schema = "CREATE TABLE t(id INTEGER PRIMARY KEY DESC, v TEXT)";
src.sql(schema);
dst.sql(schema);
Master master(src.db);
Replica replica(dst.db);
sync_handshake(master, replica);
src.sql("INSERT INTO t(id, v) VALUES (5, 'master')");
dst.sql("INSERT INTO t(id, v) VALUES (9, 'local')");
// pump replica.converge() until it produces no further messages
```

**Smallest fix.** In `get_tracked_tables`, after the `INTEGER` check, look
up the `origin='pk'` index and reject it when `pragma_index_xinfo.desc` is
1. Throw the existing `ErrorCode::WithoutRowidTable`.

### 2. User triggers never run again while a changeset or a diff is applied

**Severity: critical.** Identical schema on both sides, including the same
trigger, still finishes `Live` at the same sequence with different rows.
A replica-only trigger is invisible to the fingerprint and does the same
on the live path.

`get_schema_sql` fingerprints only the `CREATE TABLE` statement of each
tracked table (`dist/sqlpipe.cpp:940`, `dist/sqlpipe.cpp:1105`, hashed at
`dist/sqlpipe.cpp:743`). `CREATE TRIGGER` and `CREATE INDEX` are absent, so
a one-sided trigger compares equal. Live apply (`dist/sqlpipe.cpp:5668`) and
diff apply (`dist/sqlpipe.cpp:5940`) call `sqlite3changeset_apply` with no
authorizer. SQLite runs user triggers on those writes. The session on the
master already recorded the trigger's effects in the changeset, and the
replica trigger runs them a second time. Foreign-key actions are suppressed
(`SQLITE_CHANGESETAPPLY_FKNOACTION` on the live path). User triggers are not.
The Postgres apply path sets `session_replication_role = replica`
(`dist/sqlpipe_pg.cpp:1012`), which is the equivalent switch SQLite does not
have.

Observed, all `Live` at sequence 1:

- Replica-only `AFTER INSERT` that inserts into `alog`: fingerprints equal.
  Master `item,1,7`. Replica `alog,1,1` and `item,1,7`.
- Same trigger on both sides, live apply and `converge()`: master
  `alog,1,1 | item,1,7`. Replica `alog,1,1 | alog,2,1 | item,1,7`.
- `AFTER INSERT` that does `UPDATE item SET n = n + 10`: master `n = 11`,
  replica `n = 21`, on both live apply and `converge()`.

```cpp
const char* schema =
    "CREATE TABLE item(id INTEGER PRIMARY KEY, n INTEGER);"
    "CREATE TRIGGER bump AFTER INSERT ON item BEGIN "
    "  UPDATE item SET n = n + 10 WHERE id = new.id; "
    "END;";
DB src, dst;
src.sql(schema);
dst.sql(schema);
Master master(src.db);
Replica replica(dst.db);
sync_handshake(master, replica);
src.sql("INSERT INTO item(id, n) VALUES (1, 1)");
for (const auto& om : master.flush()) replica.handle_message(om.msg);
// master n=11, replica n=21, both Live, both seq 1
```

**Smallest fix.** Two parts, both required. Around both apply calls, install
an authorizer that returns `SQLITE_IGNORE` for `SQLITE_INSERT`,
`SQLITE_UPDATE`, and `SQLITE_DELETE` when the trigger-or-view argument is
non-null, and restore any previous authorizer afterwards. That stops the
second execution. Also append `CREATE TRIGGER` and `CREATE INDEX` rows from
`sqlite_master` to the SQL that `compute_schema_fingerprint` hashes, so a
one-sided object is `SchemaMismatch` instead of a matching fingerprint.

### 3. The top rowid bucket is never omitted when bucket_size is not a power of two

**Severity: high.** Both sides finish `Live` at the same sequence with
different values, which is the silent-divergence outcome. It needs a
non-default `bucket_size` and a rowid in the last bucket. The default
`1024` (`dist/sqlpipe.h:272`) synced the same row.

`compute_table_buckets` computes the inclusive end with signed addition
(`dist/sqlpipe.cpp:1383`):

```cpp
std::int64_t blo = k * bucket_size;
std::int64_t bhi = blo + bucket_size - 1;
```

For rowid `INT64_MAX - 10` (`9223372036854775797`) and `bucket_size` 1000,
`blo` is `9223372036854775000` and `blo + 999` exceeds `INT64_MAX` by 192.
The wrapped `bhi` is negative, `rowid BETWEEN blo AND bhi` matches nothing,
and both sides omit the bucket. The hashes therefore match and `DiffReady`
does not touch the row. `1024` is a power of two and the top bucket ends on
`INT64_MAX`, so that run copied `master` onto the replica. The same addition
is in `pg_all_buckets` (`dist/sqlpipe_pg.cpp:691`); that path was not
executed.

```cpp
const auto rid = std::to_string(INT64_MAX - 10);
MasterConfig mc;
ReplicaConfig rc;
mc.bucket_size = rc.bucket_size = 1000;
DB src, dst;
src.sql("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)");
dst.sql("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)");
Master master(src.db, mc);
Replica replica(dst.db, rc);
sync_handshake(master, replica);
src.sql("INSERT INTO t(id, v) VALUES (" + rid + ", 'master')");
dst.sql("INSERT INTO t(id, v) VALUES (" + rid + ", 'replica')");
// pump converge(): both Live, seq 1, values still master vs replica
```

**Smallest fix.** Reject `bucket_size <= 0` when the config is used. Compute
`blo` and `bhi` with checked arithmetic and saturate `bhi` at `INT64_MAX`.
Apply the same saturation in `pg_all_buckets`.

### 4. A relay never stores the upstream sequence in the downstream sequence key

**Severity: high.** After a restart of the relay database, reconnect throws,
the current row happens to still match, and the next master update never
arrives. `Relay` has no `converge()` to repair the sequence. This is a row
lost across restart. It is not 🎯T54: that target is peer links sharing
`master_seq` / `replica_seq`. A relay's master and replica both use the
default key `seq`.

`Relay::Impl::make_master_config` and `make_replica_config` copy the table
filter and callbacks and leave `seq_key` at `"seq"` (`dist/sqlpipe.cpp:7054`,
`dist/sqlpipe.cpp:7061`). A diff apply commits the upstream sequence with
`write_seq` (`dist/sqlpipe.cpp:6010`). `handle_upstream` then calls
`broadcast()`, which is `master.flush()` (`dist/sqlpipe.cpp:7070`). The
relay master's session recorded the applied row, so `stash_session`
increments the in-memory sequence from 0 and overwrites the meta row
(`dist/sqlpipe.cpp:1732`).

Observed. Upstream master flushed an insert and two updates first (sequence
3, row `1,3`), then the relay handshook. After the handshake the relay row
was `1,3` and `_sqlpipe_meta` was `seq=1`. Reopen read `seq=1` again.
Reconnect threw `changeset_apply: not an error` (SQLite abort, transaction
rolled back, meta stayed `seq=1`). A later `UPDATE` to `v=4` flushed one
changeset and threw `changeset seq gap: expected 2, got 4`. The relay row
stayed `1,3`.

The same three changes delivered one at a time, with `handle_upstream` after
each flush, left meta at `seq=3` across reopen and reconnect, and the row
matched. That shape was not a defect.

```cpp
DB src;
src.sql("CREATE TABLE t(id INTEGER PRIMARY KEY, v INTEGER)");
Master master(src.db);
src.sql("INSERT INTO t VALUES (1, 1)");
master.flush();
src.sql("UPDATE t SET v = 2 WHERE id = 1");
master.flush();
src.sql("UPDATE t SET v = 3 WHERE id = 1");
master.flush();
{
    DB relay_db(path);
    relay_db.sql("CREATE TABLE t(id INTEGER PRIMARY KEY, v INTEGER)");
    Relay relay(relay_db.db);
    sync_handshake(master, relay);
    // rows 1,3 and meta seq=1
}
DB relay_db(path);
Relay relay(relay_db.db);
sync_handshake(master, relay);          // throws changeset_apply: not an error
src.sql("UPDATE t SET v = 4 WHERE id = 1");
for (const auto& om : master.flush())   // throws changeset seq gap: expected 2, got 4
    relay.handle_upstream(om.msg);
```

**Smallest fix.** Set two keys in the relay config builders, for example
`relay_up_seq` on the replica and `relay_down_seq` on the master.

### 5. A one-sided unique index never leaves the replica Live after the insert aborts

**Severity: medium.** The apply throws, so a caller that keeps the exception
sees the failure. After the throw, `Replica::state()` is still `Live` and
the databases differ. The next changeset is a sequence gap. Default conflict
handling is what aborted the write; the defect is that the handshake treated
the schemas as equal.

Indexes are not in `get_schema_sql` (same lines as defect 2). The second
insert hits the replica index, `sqlite3changeset_apply_v2` returns an abort,
and `apply_changeset` throws `changeset_apply: ` plus `sqlite3_errmsg`
(`dist/sqlpipe.cpp:5705`) before it changes `state`. SQLite's errmsg in this
case is `not an error`.

Observed. Fingerprints compared equal. Handshake left the replica `Live` at
sequence 0. The first insert `(1, 'a')` applied. The second insert `(2, 'a')`
threw `changeset_apply: not an error`. Master rows were `1,a | 2,a` at
sequence 2. Replica rows were `1,a` at sequence 1, state `Live`.

An earlier probe that flushed the first insert without delivering it, then
delivered only the second, threw `changeset seq gap: expected 1, got 2` with
an empty replica. That result was the probe dropping a changeset. The run
above delivered both.

```cpp
DB src, dst;
src.sql("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)");
dst.sql("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT);"
        "CREATE UNIQUE INDEX t_v ON t(v);");
Master master(src.db);
Replica replica(dst.db);
sync_handshake(master, replica);
src.sql("INSERT INTO t VALUES (1, 'a')");
for (const auto& om : master.flush()) replica.handle_message(om.msg);
src.sql("INSERT INTO t VALUES (2, 'a')");
for (const auto& om : master.flush()) replica.handle_message(om.msg);
```

**Smallest fix.** The fingerprint change in defect 2 (include `CREATE INDEX`)
makes this handshake a schema mismatch. Separately, the `ChangesetMsg` arm
should set `Replica::State::Error` before propagating an apply failure, so a
caught exception cannot be read back as `Live`.

### 6. A peer schema mismatch never leaves both peers in Diffing after the handshake returns

**Severity: medium.** The databases do not both report `Live`. The master
does detect the mismatch. `sync_handshake` then returns without throwing,
and `Peer::state()` stays `Diffing` on both sides, so a caller that only
checks the return value treats a refused schema as a finished handshake.

`handle_as_replica` replaces the remote hello fingerprint with the local
master fingerprint (`dist/sqlpipe.cpp:6786`). `handle_as_master` does the
same with the local replica fingerprint (`dist/sqlpipe.cpp:6854`). The
following `BucketHashesMsg` still carries the real fingerprint, and
`handle_bucket_hashes` returns `ErrorCode::SchemaMismatch`
(`dist/sqlpipe.cpp:1967`), which is enumerator value 3. The inner replica
sets `Replica::State::Error` when it receives that message
(`dist/sqlpipe.cpp:6194`). `Peer::State::Error` is assigned only for the
three ownership rejections (`dist/sqlpipe.cpp:6740`, `6753`, `6766`).
`check_live` only promotes to `Live` (`dist/sqlpipe.cpp:6697`).
`sync_handshake(Peer&, Peer&)` breaks when the queue is empty and either
side is not `Live` (`dist/sqlpipe.cpp:7142`).

Observed with `theirs.val` as `TEXT` on the client and `NUMERIC` on the
server, client owning `mine`. The server sent `Error(3 schema mismatch: …)`.
The pump stopped with `pending=0` and both states `Diffing`. No throw. The
control with `TEXT` on both sides reached `Live`/`Live` and copied `'001'`
as `text`/`text`.

```cpp
DB client_db, server_db;
client_db.sql("CREATE TABLE mine(id INTEGER PRIMARY KEY, v TEXT);"
              "CREATE TABLE theirs(id INTEGER PRIMARY KEY, val TEXT);");
server_db.sql("CREATE TABLE mine(id INTEGER PRIMARY KEY, v TEXT);"
              "CREATE TABLE theirs(id INTEGER PRIMARY KEY, val NUMERIC);");
PeerConfig cc;
cc.role = PeerRole::Client;
cc.owned_tables = {"mine"};
PeerConfig sc;
sc.role = PeerRole::Server;
Peer client(client_db.db, cc);
Peer server(server_db.db, sc);
sync_handshake(client, server);
// returns; client.state() and server.state() are both Diffing
```

**Smallest fix.** When a forwarded payload is an `ErrorMsg`, or the inner
replica's state is `Error`, set `Peer::State::Error`. Make
`sync_handshake(Peer&, Peer&)` throw if it stops while either peer is not
`Live`. Leave the hello rewrite in place: bucket hashes still carry the
real fingerprint, and removing the rewrite is a separate protocol change.

## Unconfirmed suspicions

1. **Postgres `Replace` drops a conflicting insert and still advances the
   sequence.** `apply_pg_op` returns without writing when an insert conflicts
   and the action is `Omit` or `Replace` (`dist/sqlpipe_pg.cpp:564`). A
   missing-row update does the same unless the action is `Abort`
   (`dist/sqlpipe_pg.cpp:591`). An update that finds the row writes and does
   not consult `on_conflict` (`dist/sqlpipe_pg.cpp:603`). `apply_ops` commits
   and stores `new_seq` after those returns (`dist/sqlpipe_pg.cpp:1011`).
   Ephemeral Postgres was not started. `Omit` skipping the write is the
   right action; `Replace` skipping it is the suspicion.

2. **`bucket_size <= 0` divides in `compute_table_buckets`
   (`dist/sqlpipe.cpp:1377`).** Not run. The config field is a plain
   `int64_t` with default 1024.

3. **`blo = k * bucket_size` can wrap for sizes other than the 1000 that was
   run.** The confirmed failure is the inclusive end. A wrapped `blo` was
   not observed.

4. **`sync_handshake(Master&, Replica&)` returns when the queue drains even
   if the replica has entered `Error` (`dist/sqlpipe.cpp:7021`).** Same
   shape as the peer overload in defect 6. Not executed on its own. The
   unidirectional replica does set its own state to `Error` on `ErrorMsg`.

## Coverage

Read line by line, and probed where a silent divergence looked possible:
wire reader and codecs, schema fingerprint and tracked-table gate, row and
bucket hashing, patchset build, master hello and bucket comparison, replica
changeset and diff apply, prediction versus an inbound changeset, peer
handshake and `sync_handshake`, and `Relay` sequence keys. QueryWatch's
authorizer union and changeset evaluation were read; a replica-only trigger
and a self-update trigger were then run, which is the silent case that
matters there. `go/sqlpipe/transport/transport.go` run loops were read.
`dist/sqlpipe_pg.cpp` apply, diff, and bucket code was read and not run.

Checked and not a defect in the shape that was run:

- Plain `INTEGER PRIMARY KEY` converge copies the master row.
- Default bucket size 1024 syncs a rowid of `INT64_MAX - 10`.
- A relay that applies each changeset before the next master flush keeps
  `seq` aligned across reopen and reconnect.
- Identical peer schemas reach `Live` and preserve the text `'001'`.
- An inbound changeset during `begin_prediction` throws `cannot start a
  transaction within a transaction`. The predicted row is still there until
  `end_prediction`, which rolls it back. Sequence stays 0. The failure is
  visible and the truth is not committed.

Not read line by line: bundled sqlift and sqldeep below the marker at
`dist/sqlpipe.cpp:7175`, the Wasm shims, `formal/Convergence.tla`, the Swift
package, and the Go wrapper beyond the transport run loop. Earlier
unconfirmed items were not re-run: an attached schema invisible to the
session, concurrent `Master` commits on one connection, a large
`decode_messages` reserve, Swift frame-length checks, and 32-bit Wasm
lengths. The merged fixes 🎯T42–🎯T49 and 🎯T55–🎯T60 were not given new
breaking programs; the probes that touched those paths did not show the old
failures coming back.
