# Defect hunt — sqlpipe — 2026-11-21 (second look)

Read-only hunt against local `master` `7fa550d` (the three data-loss fixes
and the seeded convergence test). Product code and existing tests were not
modified. Reproductions ran from `/tmp/sqlpipe-hunt-b` against this tree's
`dist/sqlpipe.cpp` and the vendored SQLite 3.48.0. 🎯T50, 🎯T51 and 🎯T52
are already open and are not filed again. The stuck `Diffing` state below
is 🎯T52's symptom; the new defect is the counter that manufactures the
stale sequence.

`tests/test_convergence_interleave.cpp` draws from one master and two
replicas. Its operations are insert, update and delete of `TEXT` on
`t(id INTEGER PRIMARY KEY, val TEXT)`, `CREATE TABLE` of another table of
that same shape, `flush`, `converge`, and a queue that reorders, duplicates
and holds whole messages. It does not emit blobs, NULLs, floats, wide
values, `WITHOUT ROWID`, a composite or changing primary key, `ALTER` of a
primary key, triggers, foreign keys, generated columns, views, `ATTACH`,
savepoints or rollbacks, a second writer, a peer, a cycle, a process
restart from a file, a truncated message, or a conflict callback. The
scratch probe added those shapes. Blobs, NULLs, empty blobs, a 200 KB
text and a 100 KB blob, `-0.0`, savepoints, and an `AFTER UPDATE` trigger
that writes `datetime('now')` all converged. `WITHOUT ROWID` and a
composite primary key are rejected at construction. Malformed and
truncated wire buffers throw `Error` and do not crash. The four cases
below do not converge.

## Confirmed defects

### A hello after restart never skips rows that were committed and not flushed

**Severity: critical.** Both sides finish in `Replica::State::Live` with
no error, and the missing row is still missing after a later live insert.
A caller that treats "hello succeeded" as "caught up" has lost data.

**Mechanism.** `Master::init` loads `seq` from `_sqlpipe_meta` and attaches
a new empty session (`dist/sqlpipe.cpp` 1746–1751). The commit hook that
would flush is installed only when `on_flush` is set (1753–1755), and the
probe does not set it. `stash_session` advances `seq` only when the
session is non-empty (1691–1703), so a commit that is never flushed leaves
the row in the database and leaves `seq` unchanged. On the next hello,
both sides take the fast path when `last_seq > 0 && last_seq == seq`
(master 1861–1867, replica 5704–5709) and skip the diff. The same rows
converge if the reopened pair calls `Replica::converge()` instead. The
fast path is the bug. It cannot fire before the first successful flush,
because that path requires `last_seq > 0`.

**Reproduction.** File databases, one flush, one committed insert, destroy
both objects, reopen, `sync_handshake`, then one more insert. Observed:
master `1|flushed`, `2|unflushed`, `3|after`; replica `1|flushed`,
`3|after`; both sequences `1`; replica state `4` (`Live`).
`restart-converge` on the same crash matches.

```cpp
const char* schema = "CREATE TABLE t (id INTEGER PRIMARY KEY, val TEXT)";
// first process
Master master(m.db);
Replica replica(r.db);
sync_handshake(master, replica);
m.exec("INSERT INTO t VALUES (1, 'flushed')");
for (auto& om : master.flush()) replica.handle_message(om.msg);
m.exec("INSERT INTO t VALUES (2, 'unflushed')");
// destroy master, replica, and both connections
// second process: reopen the same files
Master master2(m.db);
Replica replica2(r.db);
sync_handshake(master2, replica2);          // both Live, row 2 absent
m.exec("INSERT INTO t VALUES (3, 'after')");
for (auto& om : master2.flush()) replica2.handle_message(om.msg);
// replica has 1 and 3, not 2
```

**Smallest fix.** Persist a dirty flag in `_sqlpipe_meta` from the
preupdate hook (not the commit hook: a commit hook must not write the
connection). Ignore updates to `_sqlpipe_%`. Set the flag in the same
transaction as the user write, and clear it in the same transaction as
`write_seq` when the extracted changeset is empty. Take the fast path
only when the flag is clear. A database whose `seq > 0` and whose flag
key is absent is dirty, so an old file is not treated as caught up.

### A flush on one peer link never rewrites the sequence of another link

**Severity: high.** The handshake does not throw. One peer stays in
`Peer::State::Diffing` and never receives a row the other side has
committed. Reporting the stale `DiffReady` (🎯T52) would leave the diff
state, and the row would still be missing: the master now believes its
sequence is the older link's, so a later changeset at that sequence is
dropped as a duplicate (`apply_changeset`, 5612–5614) and the diff that
would carry the row is the message the replica is right to ignore
(5815–5818).

**Mechanism.** Every `Peer` hardcodes `seq_key` to `"master_seq"` and
`"replica_seq"` (`create_master` 6593, `create_replica` 6614). The keys
live in `_sqlpipe_meta` on the caller's connection, so two `Peer` objects
on one `sqlite3*`, or a later peer opened after the first is destroyed,
share one counter. `stash_session` writes that counter from the flushing
peer's in-memory sequence (1700–1701). Peer hellos force `last_seq = -1`
(6720, 6736), so they do not take the hello fast path; they diff, and the
`DiffReady` is stamped with the rewound sequence.

**Reproduction.** One database, two client peers. The first owns `t1` and
flushes three inserts. The second owns `t2` and flushes once.
`master_seq` is then `1`. Insert `t1` id `4`, destroy the `t1` pair, and
handshake a new pair. Observed: A has rows 1–4, B has 1–3, B's state is
`2` (`Diffing`), `master_seq` stays `1`, and no exception is thrown.

A second trace of the same counter: C owns `t3` and replicates
`(1, 'from-c')` into A. A then opens a client link to an empty B that
owns the complement, including `t3`. Observed: A still holds `from-c`, B
is empty, A's new peer stays `Diffing` (`2`), B reaches `Live` (`3`).
The empty owner did not erase A's row, because the diff never applied.
That is the shared counter again, not a separate overwrite.

```cpp
PeerConfig own_t1; own_t1.role = PeerRole::Client; own_t1.owned_tables = {"t1"};
PeerConfig own_t2; own_t2.role = PeerRole::Client; own_t2.owned_tables = {"t2"};
PeerConfig server; server.role = PeerRole::Server;
Peer ab(a.db, own_t1), ba(b.db, server), ac(a.db, own_t2), ca(c.db, server);
sync_handshake(ab, ba);
sync_handshake(ac, ca);
// three flushed inserts into t1, then one flushed insert into t2
a.exec("INSERT INTO t1 VALUES (4, 'after-rewind')");
// destroy ab and ba, construct a new pair, sync_handshake, flush
// B is missing id 4 and stays Diffing
```

**Smallest fix.** Give `PeerConfig` a stable link id and store
`master_seq.<id>` and `replica_seq.<id>`. Reject a second live `Peer` on
the same `sqlite3*` that would use the default key. An in-memory key does
not survive `reset()` plus a new `Peer`, so the id has to come from the
caller.

### A table with a generated column is either rejected or replicated

**Severity: high.** Construction succeeds. The first `flush()` throws, and
`converge()` throws the same way. The replica stays empty. Nothing heals
it later.

**Mechanism.** `get_tracked_tables` (`dist/sqlpipe.cpp` 870–934) rejects
`WITHOUT ROWID` and a non-`INTEGER` primary key. It accepts a generated
column. On insert, SQLite's session preupdate hook sets the session's own
error to `SQLITE_SCHEMA` (17) when the hook's column count disagrees with
`PRAGMA table_info`, which lists the generated column
(`vendor/src/sqlite3.c` 228134–228143). `sqlite3session_changeset` returns
that code without updating the connection error (`sqlite3.c` 229433).
`extract_changeset` then throws `sqlite3session_changeset: ` plus
`sqlite3_errmsg`, which is still the default "not an error"
(`sqlpipe.cpp` 1786–1792). A direct `sqlite3session_changeset` on this
SQLite 3.48.0 returns `rc=17` for both `STORED` and `VIRTUAL`, with the
connection message `not an error` and an empty buffer.

**Reproduction.** `t(id INTEGER PRIMARY KEY, val TEXT, twice INTEGER
GENERATED ALWAYS AS (id * 2) STORED)`. Handshake, insert `(1, 'g')`.
`flush()` and, separately, `converge()` both throw
`sqlite3session_changeset: not an error`. Master row `1|g|2`. Replica
empty.

**Smallest fix.** Reject the table in `get_tracked_tables`, with an error
that names it, the same way `WITHOUT ROWID` is rejected. The session
module cannot represent the table, and the connection error string cannot
be used to explain the failure.

### A diff of a table that references another table never looks for that table in the scratch schema

**Severity: high.** `converge()` throws and the replica stays empty,
including the parent rows. Live `flush()` of the same schema applies,
including `ON DELETE CASCADE`, so a deployment that only streams misses
this until the first resync. `converge()` is the preferred sync path.

**Mechanism.** `build_insert_patchset` copies `sqlite_master.sql` and
rewrites only the `CREATE TABLE ` prefix to `_sqlpipe_stage.`
(1105–1112, 1399–1405). A child declared `REFERENCES parent(id)` is
created as `_sqlpipe_stage.child` and SQLite resolves `parent` inside
`_sqlpipe_stage`, which does not contain it. Tracked tables are visited
in name order, so `child` fails before `parent` is patched and the
replica receives nothing. The extended seeds that inserted a child failed
the same way (`no such table: _sqlpipe_stage.t`). Seeds that never
inserted a child matched, including blobs, NULLs and savepoints.

**Reproduction.**

```cpp
m.exec("CREATE TABLE parent (id INTEGER PRIMARY KEY, val TEXT);"
       "CREATE TABLE child (id INTEGER PRIMARY KEY, parent_id INTEGER "
       "REFERENCES parent(id) ON DELETE CASCADE, val TEXT);");
// same schema on the replica; handshake; no flush
m.exec("INSERT INTO parent VALUES (1, 'p')");
m.exec("INSERT INTO child VALUES (10, 1, 'c')");
replica.converge();   // then pump until idle
```

Observed error: `no such table: _sqlpipe_stage.parent`. Master holds both
rows. Replica is empty.

**Smallest fix.** The scratch table exists only to record a patchset.
Strip `REFERENCES` and table-level `FOREIGN KEY` clauses from the DDL
passed to the scratch `CREATE`. Do not require the parent to exist in
`_sqlpipe_stage`.

## Unconfirmed suspicions

Five.

1. **An attached schema is invisible to the session.** The session is
   created on `"main"` only (`recreate_session`, 1770). A flush after
   `INSERT INTO side.s` and `INSERT INTO t` returns success. The main row
   arrives. The attached row stays in the side file. The two main peers
   match, so this is not counted. A commit that writes only an attached
   schema looks like an empty successful flush.

2. **Postgres `Replace` writes nothing on conflict.** `apply_pg_op`
   (`dist/sqlpipe_pg.cpp` 558–615) returns on an insert conflict and on
   an update whose row is missing, for both `Omit` and `Replace`. An
   update of a row that exists always writes and ignores `on_conflict`.
   Not executed. This hunt did not start Postgres.

3. **Concurrent commits on one `Master`.** The C++ master and the Go
   wrapper do not take a mutex around the session. The Go transport
   layer has its own locks. No two-thread run was driven to a crash or
   to two different databases.

4. **A cycle of owners.** With the shared sequence, the second handshake
   wedges and the row that arrived from the other peer survives. An
   empty owner of that table would be authoritative on the new link, and
   diff apply always uses `SQLITE_CHANGESET_REPLACE` (5884–5894), so a
   per-link sequence would let the empty side delete the row. That
   outcome was not observed.

5. **Wasm and a 32-bit `Reader` length.** Truncated and inconsistent
   length prefixes throw in the 64-bit core. The Wasm build and a
   32-bit length wrap were not compiled.

Checked and not defects. A real `DATA` conflict on the column the master
updated still reaches `on_conflict`, and `Replace` writes the master's
value (the callback ran, and the replica row contained `a1`). The new no-op omit path did not hide
that case. Splicing a different changeset payload onto an already-applied
sequence is ignored, and the next real sequence still applies; the peers
match. There is no timestamp last-writer-wins resolver for a clock to
skew. Views are excluded by `type='table'`. Go `ConflictAction` is
`iota` in the same order as the C++ enum (`Omit`, `Replace`, `Abort`).
No Go, Swift or Wasm run produced a divergence the core did not already
have. Swift and Wasm were not executed.

## Coverage

Read, with the line ranges cited above: `Master::init`, `stash_session`,
`emit_pending`, `extract_changeset`, the hello fast path, `get_tracked_tables`,
`get_table_create_sql`, `build_insert_patchset`, `change_already_present`,
`apply_changeset`, `handle_diff_ready`, `Peer::create_master` /
`create_replica` and the `last_seq = -1` sites, `apply_pg_op`, and the
SQLite session functions `sessionPreupdateOneChange`, `sessionTableInfo`
and `sessionGenerateChangeset`. Also read
`tests/test_convergence_interleave.cpp` and the Go conflict enum and C
shim signature. The scratch probe is `/tmp/sqlpipe-hunt-b/probe.cpp`; it
is not part of this commit. Output is `/tmp/sqlpipe-hunt-b/out5.txt`.

Not read through: `QueryWatch`, prediction, `Relay`, the Wasm shims, the
Swift package, most of the Go wrapper beyond the conflict mapping, and
`formal/Convergence.tla`. Not run: `make gate`, the Go, Swift and Wasm
suites, Postgres, libFuzzer, and a thread sanitizer.
