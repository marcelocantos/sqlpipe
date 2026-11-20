# Defect hunt — sqlpipe — 2026-11-20

Read-only hunt on `filler/defect-hunt-2026-11-20` at `4bfcfca`. No product
code and no existing test was changed. Reproductions ran from `/tmp` (C++)
and a temporary Go test that is not part of this commit.

C++ probe: Pueue task 660, `/tmp/sqlpipe-defect-build.sh`, linked
`dist/sqlpipe.cpp` with SQLite session/preupdate/deserialize flags and no
`SQLPIPE_HAVE_POSTGRES`. Exit 1, `failures=9`. The transcript lines cited
below are from that run.

Go probe: Pueue task 666, `GOWORK=off go test -p 2 -count=1 -run TestDefectHunt`
in `go/sqlpipe`. Exit 0. The tests pass by observing the bad behaviour
(a panic, a kept duplicate, an accepted trailing byte). `Deserialize`
rejects a length prefix that does not match the buffer
(`invalid message length`), so the check added in `deserialize` /
`Deserialize` is doing that job. The hole is the framer that slices with
the prefix before that check.

`Replica::State` ordinals used below: Live is 4, Error is 5.

## Confirmed defects

### 1. A converge followed by flush never drops the next change

Severity: high. Two peers that have exchanged the diff and every later
changeset do not hold the same rows, and the changeset after the replayed
one is rejected. This is the default `Master`, which leaves
`exclusive_replica` false. Peer sets that flag and does not take this path.

Mechanism: an insert that has been committed but not flushed is already in
the database, so `converge()` puts it in the `DiffReady` patchset. The
diff's sequence is the master's current sequence, which has not moved.
`exclusive_replica` is the only path that restarts the session when the
diff is built (`dist/sqlpipe.cpp` around lines 2023 and 2132). The default
path leaves the row in the session. `flush()` then sends that same insert
as the next changeset. The replica already has the row, so
`sqlite3changeset_apply` conflicts and the default action aborts the
changeset without advancing the replica sequence (`apply_changeset`, line
5480). The following changeset is one ahead of what the replica expects
and is refused.

The header at `dist/sqlpipe.h` lines 794–803 says a fan-out master must
not restart the session, or other replicas lose the unflushed rows. That
does not stop the replica that just converged from aborting on the replay
and then missing everything after it.

File: `dist/sqlpipe.cpp` lines 2023–2027 (session kept unless exclusive),
2132–2142 (same at the end of the row-hash diff), 2242–2261 (`flush`
recreates the session only after extracting the changeset), and
5479–5484 (sequence gap throws before `BEGIN`).

Run: `seq after diff 0 master seq 0`, flush redelivery threw
`changeset_apply: not an error`, replica sequence stayed 0 while the
master moved to 1, then `changeset seq gap: expected 1, got 2`, and
replica row 2 was empty. The diff itself had applied row 1.

```cpp
MasterConfig cfg;
cfg.changeset_queue_size = 0;
Master master(master_db.db, cfg);
Replica replica(replica_db.db);
handshake(master, replica);
master_db.exec("INSERT INTO t1 VALUES (1, 'from-session')");
// drive replica.converge() to DiffReady; row 1 is applied, both seqs stay 0
deliver_all(master.flush(), replica);                 // throws: conflict
master_db.exec("INSERT INTO t1 VALUES (2, 'later')");
deliver_all(master.flush(), replica);                 // throws: seq gap
// replica has no row 2
```

Smallest fix: on the non-exclusive path, extract the pending changeset,
enqueue it for replicas that are already live, restart the session, and
give the `DiffReady` that same new sequence. The converging replica then
applies those rows once, at the sequence `flush` will not send again.

### 2. A schema change never discards DML that has not been flushed

Severity: high. The master keeps the inserted row and moves on. A replica
that applies every flushed message never receives it. Later flushes do
not bring it back, because the session that held it is gone.

Mechanism: `Master::flush` and `auto_flush` compare the schema fingerprint
with the cached one. On a mismatch they call `scan_tables()` and
`recreate_session()` before `extract_changeset()`. `recreate_session`
deletes the SQLite session (line 1710) and attaches the new table list.
The unflushed insert was recorded only in the old session, and SQLite
sessions do not record DDL, so the flush returns no messages.

File: `dist/sqlpipe.cpp` lines 1664–1672 (`auto_flush`) and 2242–2249
(`Master::flush`). `recreate_session` is lines 1709–1726.

Run: after `INSERT` then `CREATE TABLE t2`, `flush produced 0 messages`.
The master still had `kept-until-ddl`. The replica's `t1` value was empty.

```cpp
master_db.exec("INSERT INTO t1 VALUES (1, 'kept-until-ddl')");
master_db.exec("CREATE TABLE t2 (id INTEGER PRIMARY KEY, val TEXT)");
auto msgs = master.flush();   // empty
// replica never sees the insert
```

Smallest fix: if the fingerprint changed, call `extract_changeset()` on
the existing session first and, when that blob is non-empty, emit it at
the next sequence. Then update the cached fingerprint, scan, and recreate
the session.

### 3. A DiffReady never rewinds a row or a sequence already applied

Severity: high. Replaying an older `DiffReady` after a newer live update
puts the old value back and moves the replica sequence backwards, so a
later changeset can be applied a second time against the restored
sequence. `tests/test_diff_sync.cpp` line 672 ("stale DiffReady after
queue replay") only checks that the row count stays 2 and swallows
errors. It does not cover an older value of a row the replica already
updated.

Mechanism: `handle_diff_ready` accepts a `DiffReady` in `Live` as well as
in the diff states (lines 5664–5676). It applies the patchset with
`SQLITE_CHANGESET_REPLACE` and then `write_seq(m.seq)` with no comparison
against the replica's sequence (lines 5715–5775). A patchset captured at
sequence 1, delivered after the replica has applied sequence 2, replaces
the row and sets the sequence back to 1.

File: `dist/sqlpipe.cpp` lines 5664–5676 and 5769–5775.

Run: live replica was `v2` at sequence 2. After the captured v1
`DiffReady`, the value was `v1`, the sequence was 1, and nothing threw.

```cpp
// both sides at v1, sequence 1. Capture master's DiffReady for an empty
// replica and do not deliver it to the live replica.
master_db.exec("UPDATE t1 SET val = 'v2' WHERE id = 1");
deliver_all(master.flush(), replica);          // replica is v2, seq 2
replica.handle_message(captured_diff_ready);   // value back to v1, seq 1
```

Smallest fix: if `m.seq < seq`, ignore the `DiffReady` and do not apply
the patchset. A legitimate repair of rows that never had a sequence uses
a sequence greater than or equal to the replica's, which this check
allows.

### 4. A changeset that arrives during converge never latches Error

Severity: high. One reordered live changeset, while `converge()` is in
`DiffBuckets`, puts the replica in `Error`. The `DiffReady` for that
round is then refused, the row never lands, and the replica stays in
`Error` until `reset()`. A scripted live-only interleaving with duplicates
(`{changeset 1, 2, 2, 3, 2}` and a retry that skips a message that does
not apply) did leave both replicas equal to the master. The failure is
the mix of a live changeset with an open converge round, not duplicate
delivery of changesets that are already in `Live`.

Mechanism: `Replica::handle_message` applies a `ChangesetMsg` only in
`Live`. Any other state assigns `State::Error` and returns an
`ErrorMsg` (lines 5917–5921). `handle_diff_ready` then rejects the
`DiffReady` because `Error` is not `DiffRows`, `DiffBuckets`, or `Live`
(lines 5670–5675). The same assignment is in `handle_messages` at line
6041. The changeset handler does not throw, so a caller that only
checks exceptions still sees a stuck replica.

File: `dist/sqlpipe.cpp` lines 5917–5921 and 5670–5675.

Run: `changeset during converge -> state 5`, then the diff left
`val=[]`, `state 5`, `diff_applied=0`.

```cpp
master_db.exec("INSERT INTO t1 VALUES (1, 'live')");
auto live = master.flush();                 // not delivered
auto probe = replica.converge();            // state DiffBuckets
replica.handle_message(live[0].msg);        // state becomes Error
auto resp = master.handle_message(probe[0].msg);
for (const auto& om : resp) replica.handle_message(om.msg);
// row 1 absent, state stays Error
```

Smallest fix: on a `ChangesetMsg` outside `Live`, return the error and
leave the state unchanged. The in-flight `DiffReady` can then apply.
Redeliver the changeset after the replica is `Live`; the sequence check
accepts it or reports a gap without wedging the connection.

### 5. A DiffReady table name never becomes SQL

Severity: high. One field of a peer message deletes every row of a
tracked table, the transaction commits, and the replica stays `Live`.
The master still has the rows. The same interpolation builds the
`SELECT` that records the delete event, so a quote closes the identifier
there too.

Mechanism: for each delete, the table name is concatenated between
double quotes:

```cpp
"DELETE FROM \"" + td.table + "\" WHERE rowid = ?"
```

`items" WHERE 1 --` becomes `DELETE FROM "items" WHERE 1 --" WHERE rowid = ?`.
The comment swallows the bound parameter. `prepare` succeeds, the
statement deletes every row, and `COMMIT` runs. There is no check that
the name is one of the tracked tables. `sql_quote_ident` at line 11877
doubles quotes, but it sits inside the sqldeep rewriter and is not used
on this path. The same concatenation is used for hash and patchset SQL
on the master (`compute_row_hashes`, `build_insert_patchset`).

File: `dist/sqlpipe.cpp` lines 5742–5765.

Run: two rows in `items`, hostile `DiffReady` at the replica's current
sequence. `items left=0`, nothing threw, state stayed 4 (`Live`).

```cpp
DiffReadyMsg evil;
evil.seq = replica.current_seq();
evil.deletes.push_back(TableDeletes{"items\" WHERE 1 --", {1}});
replica.handle_message(evil);
// SELECT COUNT(*) FROM items  ->  0
```

Smallest fix: reject a delete whose table is not in the tracked set,
and build the statement with quotes doubled (`"` becomes `""`) the way
`sql_quote_ident` does. Do the same for the `SELECT` above the delete
and for the master-side hash and patchset statements.

### 6. The Go handle-result framer never panics on a short length prefix

Severity: medium. A buffer shorter than the length it advertises crashes
the Go process. `Deserialize` would return `invalid message length` for
the same prefix, and the test of that check did reject it. The crash is
in the framer that runs first. This is the decoder of a native
`HandleResult`, not the peer `Deserialize` entry point, so a peer wire
message still has to get through `Deserialize` before the core sees it.
`Replica.Hello` and `Replica.Converge` (`wrapper.go` lines 1263–1269 and
1287–1293) slice `data[:total]` the same way and were not executed
separately.

Mechanism: `decodeHandleResultBytes` reads a little-endian length at
`d.pos` and slices `d.data[d.pos : d.pos+total]` before calling
`Deserialize`. Go panics on a slice past the end of the buffer. The
outer length check inside `Deserialize` ( `deserialize.go` lines
124–126) is never reached. `decodeMessagesFromBytes` (lines 732–738)
does check `pos+total` against the buffer and was not the function
under test.

File: `go/sqlpipe/wrapper.go` lines 906–909.

Run: a count of 1 and an inner length of 100, with the buffer ending
after those eight bytes. Panic: `runtime error: slice bounds out of range [:108] with capacity 8`.

```go
buf := []byte{
    1, 0, 0, 0, // message count
    100, 0, 0, 0,
}
_, _ = decodeHandleResultBytes(buf) // panics
```

Smallest fix: if `d.pos+4` or `d.pos+total` runs past `len(d.data)`,
return a protocol error. Apply the same remaining-length check in
`Hello` and `Converge` before the slice.

### 7. Go and C++ never disagree on Hello owned tables

Severity: low. The same bytes are a different value in the two public
decoders. It does not by itself change rows: C++ stores the names in a
`std::set`, and Go's `Serialize` sorts and uniques before writing, so a
Go program that re-encodes before the core sees the message collapses
the duplicate. A Go caller that trusts `Deserialize` without
re-encoding does not.

Mechanism: C++ inserts each owned table into `std::set<std::string>`
(`dist/sqlpipe.cpp` line 579). Go allocates a slice of `count` and
keeps every string, then sorts (`deserialize.go` lines 201–209).
`compactTables` runs only in `Serialize` (`serialize.go` lines 21–23).

Run: a Hello at protocol 7 with owned-table count 2 and the name `t`
twice. C++ reported `owned_tables size 1`. Go logged
`owned_tables=["t" "t"]`, and after `Serialize` then `Deserialize`
logged `owned_tables=["t"]`.

```go
// payload: tag Hello, protocol 7, empty fingerprint,
// count 2, "t", "t", last_seq -1, with a matching length prefix
msg, _ := Deserialize(buf)
hello := msg.(HelloMsg) // len 2, both "t"
```

Smallest fix: after reading the owned tables in `deserializeHello`,
drop duplicates the way `compactTables` already does on encode.

### 8. A decoder never accepts a payload it did not finish reading

Severity: low. Both decoders agree, so this is not a wrapper split.
Extra bytes inside a frame whose length prefix matches the buffer are
treated as a valid Hello. The prefix check is satisfied because the
probe updates the prefix to include the extra byte. Truncation still
errors (`unexpected end of message` on the hostile `Deserialize` cases).

Mechanism: after `Hello` is parsed, `deserialize` returns at
`dist/sqlpipe.cpp` line 583 without calling `Reader::at_end()`. Go's
`deserializeHello` returns at `deserialize.go` line 215 the same way.
Anything not read is ignored.

Run: the Hello from defect 7, plus `0xAB`, with the length prefix
increased by one. C++ logged `trailing accepted=1`. Go logged
`trailing byte accepted as sqlpipe.HelloMsg`.

Smallest fix: when the switch returns a message, if the reader is not
at the end of the buffer, return a protocol error. Do it in both
decoders.

## Unconfirmed suspicions

Tried, and the program did not show the fault:

- A scalar subquery in a subscription (`SELECT id, (SELECT name FROM t1 AS x WHERE x.id = t1.id) AS n FROM t1 WHERE status = 1`) was suspected to miss `name` because `collect_expr_columns` does not descend into `LP_EXPR_SUBQUERY` (`dist/sqlpipe.cpp` lines 2680–2682) and `evaluate_invalidated` skips an update whose columns miss `columns_used` (lines 4373–4383). Updating `name` from `old` to `new` fired the subscription with `seen=new`. Not a defect on this query.
- Two replicas applying the same three changesets, one of them as `{1, 2, 2, 3, 2}` with a retry that gives up when a pass makes no progress, both ended `1=b;2=c`, matching the master. Duplicate live changesets are not applied twice when the sequence check rejects them.
- A changeset of eight garbage bytes threw, left the existing row in place, left `PRAGMA foreign_keys` on, left the connection in autocommit, and did not advance the sequence. `TxGuard` in `apply_changeset` held.
- A delete of a row the replica had updated locally, in the same changeset as an update of a second row, aborted the whole changeset (`changeset_apply: not an error`). Row 1 stayed `local`, row 2 stayed `other`, replica sequence stayed 1 while the master moved to 2. That matches `ConflictAction::Abort` (a null callback). It is not a partial apply. The stream is then one sequence behind until that changeset is redelivered. Not reported as a separate defect.
- `Deserialize` of an empty frame, a truncated Hello, a truncated Ack, a short LZ4 changeset, a row-hash run whose count is negative, and a Hello whose string length overruns the buffer all returned errors and did not panic. A length prefix of 1 on a longer buffer was rejected.

Read, and not executed, because a proof would allocate a huge buffer, need another toolchain, or was a weaker reading of code that the runs above already bounded:

- `decode_messages` in `go/sqlpipe/internal/c/sqlpipe_capi.cpp` line 73 calls `msgs.reserve(count)` before the loop bound. A hostile count can ask for a multi-gigabyte allocation. Not run, on purpose.
- Swift `stripCountAndDelivery` (`swift/Sources/Sqlpipe/Sqlpipe.swift` lines 461–468) adds `msgLen` to the offset and copies that many bytes with no check that they fit. Not run. Invalid UTF-8 becoming `""` in Swift `readString` (line 443), and `TextDecoder` in `web/src/decode.ts` line 62, were not run either.
- `goFlushTrampoline` (`go/sqlpipe/cgo_exports.go` lines 64–67) returns without calling the flush callback when `decodeMessagesFromBytes` errors. That decoder bounds-checks and, on a short frame, stops the loop and returns the messages it already parsed, so this drop was not shown.
- Peer hello handling replaces `schema_version` with the local fingerprint and clears `owned_tables` before the inner master or replica sees the hello (`dist/sqlpipe.cpp` lines 6543–6548 and 6610–6616). A schema mismatch on that path was not given its own program.
- `handle_row_hashes` indexes `run.hashes[i]` for `i < run.count` (lines 2051–2053) with no size check. `deserialize` fills the vector from the same count, so a decoded message does not reach the empty slot. Not run as an in-process mismatch.
- Go `Serialize` of `RowHashRun` writes `Count` and then every hash (`serialize.go` lines 78–81). C++ writes `count` hashes and indexes the vector (`dist/sqlpipe.cpp` lines 511–513). Not run.
- A conflict callback that throws, a subscription query that throws after the apply has committed, and `begin_prediction` together with an inbound apply were read and not run.

## Coverage

Read and probed: the wire reader and both `serialize` / `deserialize`
implementations, including the length-prefix check, changeset compression
limits, and Hello tables; `Master::flush`, `auto_flush`, session restart,
and both diff-build sites; `Replica::apply_changeset`, `handle_diff_ready`,
and the `ChangesetMsg` state gate; the subscription column filter and one
scalar-subquery query; the Go handle-result framer, `Deserialize` on
truncated and inconsistent buffers, and the C++/Go Hello divergence.
Also read, without a program: the peer hello schema patch, the C API
`decode_messages` reserve, the Swift batch framer, and the TypeScript
reader.

Not read through: the sqldeep rewriter that is bundled in
`dist/sqlpipe.cpp` past the identifier quoter, `dist/sqlpipe_pg.cpp`, the
Wasm shim, `TruthReplica` beyond the shared Swift framer, the stress and
fault suites apart from the stale-`DiffReady` and schema-hook tests used
to avoid repeating them, and `formal/Convergence.tla`. The full `make gate`
was not run.
