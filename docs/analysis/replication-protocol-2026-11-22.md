# Is the sqlpipe replication protocol correct, and under what assumptions?

Analysis of `master` at `d8648a5`, written 2026-11-22/23 on branch
`filler/analysis-2026-11-22`. Read-only: no product code, test or
`bullseye.yaml` is changed. The TLA+ specification, its configurations,
the runner and the C++ reproductions are beside this file in
`docs/analysis/`.

Status: complete. Model-checking runs that hit the 25-minute cap are
reported as incomplete with the states they covered.

## Answer in brief

**Not correct under the conditions it is documented for.** On a reliable
ordered stream plus a lossy datagram channel, with callers that may call
`converge()` at any time (the shipped Go transport does so every 50 ms),
processes that restart, Peer hubs and schema changes, the SQLite engine
at `d8648a5` can leave a replica `Live` at the master's sequence holding
different rows, after which every hello takes the fast path and keeps
the difference; and it can wedge a replica or a Peer link so that no
further changeset applies. TLC finds these on a model of the code
(`docs/analysis/Replication.tla`), and every defect is reproduced
against the real library (section 7): twelve, of which nine are new; D1
is T53, D2 is T54 (now confirmed on the replica key too), D8 is the
cause of T59.

**It is correct, at the bounds checked, under these assumptions**
(section 4.1; every safety and liveness property holds):

1. A replica starts a diff round only when its previous round has no
   message in flight, and a fan-out master serves one round at a time.
2. Messages may be lost and reordered, but never duplicated.
3. A master that will see hello reconnects never exits with a
   committed, unflushed row, and its sequence write never fails.
4. Each persisted sequence key has one writer.
5. No table is created and written between two flushes, and no replica
   receives changesets for a table it lacks.
6. Only the owner writes a tracked table, and no user table's name
   matches `_sqlpipe_%`, `_sqlift_%` or `sqlite_%` with `_` as a
   wildcard.
7. The caller recovers: a periodic `converge()`, or reset and hello
   whenever the replica is not `Live` or an apply threw.

Dropping any one of 1–5 gives a counterexample, mapped step by step to
the code in section 5. Assumptions 3 and 6 are D11 and D12.

**T53** (section 6.1). Both options written on the target fail in the
model: queue replay, on the hello path or inside the diff a hello
starts, skips the unflushed row. A dirty bit that bumps the sequence at
startup works, and so does a smaller change with no disk state: the
fast path and both replay paths apply only to a replica above the
sequence the Master started at. **T54** (section 6.2). A shared key
never corrupted a row at these bounds; it wedges the link. Raising on
an old sequence does not restore convergence; adopting a stale
`DiffReady` does but moves the replica's sequence back; one key per
link makes every property hold.

**Fixes** (sections 6.3 and 6.4). Each defect but D2 and D5 has a fix
of a few lines with no wire change. On a scratch copy of the core they
turn every targeted reproduction off (nine probe cases and the three
cases of the seed replay), the seeded convergence test
then passes at T59's 1,024 seeds (it fails 7 on the code as is), and
the repository's own suite changes only where a test asserts the old
behaviour. The model confirms the fixes it can express, with one limit:
the local guard for D3 does not hold once overlapping rounds also meet
loss and reordering, and only a round id on the wire closes that (G2).

## 1. What the system is

This is read from the code, not the documents. Line numbers are
`dist/sqlpipe.cpp` at `d8648a5` unless another file is named.

**Pieces.** The protocol core is about 2,600 of the file's 13,900 lines:
`Master::Impl` (1643–2288), `Replica::Impl` and its public methods
(5580–6511), `Peer::Impl` (6588–7003), `sync_handshake` and `Relay`
(7005–7148). The rest is wire encoding (236–706), schema, hashing and
diff helpers (707–1532), `QueryWatch` and `Database`, and the bundled
sqlift and sqldeep. `dist/sqlpipe_pg.cpp` is a second engine for
Postgres with its own Master and Replica state (722–1195). Go, Swift and
Wasm wrap the C++ core through a C ABI and add nothing to the protocol,
except that the Go `transport` package is a shipped transport.

**Roles.** A `Master` owns the tracked tables of one SQLite connection.
It records changes with one SQLite session (`sqlite3session_*`) attached
to the tables it scanned, and `flush()` turns the session into a
`ChangesetMsg` with the next sequence number. A `Replica` applies
changesets and diffs to its own connection. A `Peer` is a Master for the
tables it owns plus a Replica for the other side's tables, one Peer
object per connection; its Master sets `exclusive_replica`. A `Relay` is
a Replica (upstream) and a Master (downstream) on one connection. There
is no transport: every method takes and returns messages, tagged
`Reliable` or `BestEffort` (`delivery_for`, header 697–708). The
documented deployment is a reliable ordered stream plus unreliable
datagrams for the three diff-hash messages.

**State that survives a restart.** User tables, and one table
`_sqlpipe_meta(key, value)` holding sequence numbers under a key
(`"seq"` by default; a Peer uses `"master_seq"` and `"replica_seq"`;
`Relay` sets neither, so its Master and Replica both use `"seq"`).
Nothing else is persisted. The session, the withheld changesets, the
changeset queue (64 entries by default), the diff state (`hs_state`,
`pending_ranges`, `closed_during_diff`) and the replica's
`unpaired_early_diff_ready` counter are memory, and the Master keeps one
copy of the diff state for all its replicas.

**Sequence numbers.** The master's sequence moves only in
`stash_session()` (1723–1736): when the session holds a net change, the
session is restarted, `seq` is incremented and persisted by `write_seq`
in its own autocommit transaction, and the changeset is queued and
withheld until `emit_pending()` sends it. The data commit and the
sequence write are separate transactions. A replica writes its sequence
in the same transaction as the rows it applies (5650–5716, 5893–5997).

**Three ways to bring a replica up to date.**

1. *Live.* `flush()` → `ChangesetMsg(seq)`. The replica applies it only
   in `Live`, only at `seq + 1`; a sequence at or below its own is
   skipped without looking at the payload (5644); a gap throws. Outside
   `Live` it answers `ErrorMsg(InvalidState)` and keeps its state.
2. *Hello.* The replica sends its sequence. If both sequences are equal
   and positive the master answers at once and both are `Live` (1895,
   5735): the *fast path*, which compares no data. If the replica's
   sequence is inside the changeset queue, the master replays the queue
   (1906–1927). Otherwise the hello leads into a diff. A Peer always
   sends `last_seq = -1`, so a Peer handshake always diffs.
3. *Converge (diff).* `Replica::converge()`, callable in any state,
   sends bucket hashes of every tracked table and the replica's
   sequence. The master may replay its queue; otherwise it compares
   buckets, asks for row hashes of the buckets that differ
   (`NeedBucketsMsg`), and answers the `RowHashesMsg` with a
   `DiffReadyMsg(seq, patchset, deletes)` built from its current rows,
   including every row its session has recorded since the round began.
   A fan-out Master first closes its session as the next changeset, so
   the diff carries that sequence and the replica later skips the
   changeset; an exclusive Master restarts the session and sends the
   diff at the unchanged sequence. The replica applies the diff with
   REPLACE semantics and deletes, in one transaction with the sequence,
   unless the sequence is below its own.

**Conflicts.** A live changeset is applied by `sqlite3changeset_apply`.
The handler first omits a change whose result is already the row's
value, or a delete of an absent row (`change_already_present`,
5544–5576); otherwise it calls `on_conflict`, and with no callback (the
default, and every Peer that does not set one) it aborts the whole
changeset, which throws and leaves the sequence where it was. A diff
always uses REPLACE.

**Schema.** Every Hello and BucketHashes carries a structural SHA-256
fingerprint. The master compares it with the fingerprint of its tables
*now*; on a mismatch it sends `ErrorMsg(SchemaMismatch)` with its schema
SQL and the replica migrates itself with sqlift and returns to `Init`.
The master rescans its tracked tables, and reattaches its session, only
when `flush()` notices a changed fingerprint (1746–1749) or a mismatch
callback says it changed something.

## 2. Invariants

Each row is a sentence a test or the model can check. "Model" means
`Replication.tla` (section 3) at the bounds of section 4.

| # | Invariant | Maintained at | How it breaks | Status |
|---|---|---|---|---|
| I1 | Every committed write to a tracked table is in the master's session, in a withheld or sent changeset, or already on every replica | session attached to every tracked table (1798–1816); `stash_session` keeps closed changesets (1723–1736); T42 stashes before a rescan (1739–1744) | the session is memory: a restart loses unflushed rows (T53); a table created after the last scan is in no session (new-table case); an exclusive diff restarts the session and the diff is then the only copy | violated, reproduced (D1, D5) |
| I2 | A replica at sequence *s* holds the master's rows as of *s*, so equal sequences mean equal data | changeset and diff applied in one transaction with the sequence (5650–5716, 5893–5997) | overlapping rounds of one replica (D3); a stale `RowHashes` (D7); rows for a missing table skipped while the sequence advances (D6); an exclusive diff at an unchanged sequence (D10); T53 | violated, reproduced |
| I3 | No sequence number, in memory or on disk, goes backwards | increments only (1732, 5713, 5996); stale `DiffReady` refused (5845, T44) | two writers of one key: Peer links (T54), Relay's Master and Replica (D4) | violated, reproduced |
| I4 | One sequence number names one changeset | the master increments before it sends | a rewound key reissues old numbers for new rows, and the replica skips them (5644) | violated, reproduced (T54, D4) |
| I5 | Every message of a diff round is answered as part of the round that sent it | nothing: no round id on the wire; one `hs_state`, `pending_ranges`, `closed_during_diff` per Master (1674, 1691, 1694) | overlapping rounds (D3, D7), duplicated `NeedBuckets` (D8, T59), two replicas at once (T50), late round messages (T51) | violated, reproduced |
| I6 | A Live replica keeps accepting the next changeset until the caller resets it | `unpaired_early_diff_ready` absorbs one late empty `NeedBuckets` per early `DiffReady` (5761–5767, 6006) | a duplicated empty `NeedBuckets` arriving after the round moves it to `DiffRows` with nothing outstanding (D8) | violated, reproduced |
| I7 | A changeset that arrives during a diff round is refused without changing state (T45) | 6139–6147 | a transport that forwards the replica's `ErrorMsg` gets an `ErrorMsg` back from the master (2373–2376), and that latches `Error` (6178) (D9) | violated, reproduced |
| I8 | A changeset apply commits its rows and its sequence together or neither | `BEGIN`/`TxGuard`/`COMMIT` (5650–5716) | — | holds by argument |
| I9 | A diff apply commits rows, deletes and the sequence together, and leaves no foreign key broken | 5893–5997, `foreign_key_check` (5980–5990) | — | holds by argument |
| I10 | The master's persisted sequence is never below a sequence it has sent | `write_seq` runs in `stash_session` before `emit_pending` sends | `write_seq` throwing after the session restarted (1728–1733) loses the changeset and leaves memory ahead of disk | violated, reproduced (D11) |
| I11 | Only the owner writes a tracked table | not enforced; Peer ownership negotiation (6713–6759) | a local write on a replica table makes the next changeset conflict and abort | assumption |
| I12 | Equal fingerprints mean the same tracked tables and columns | sqlift structural SHA-256 (743–790) | hash collision only | holds by argument |
| I13 | A replica's row never returns to an older version of itself | stale `DiffReady` refused (5845) | a `DiffReady` replayed at an equal sequence (D10) | violated, reproduced |
| I14 | Every user table with a single INTEGER PRIMARY KEY is tracked | `get_tracked_tables` (870–938) | `LIKE` patterns with `_` as a wildcard exclude user tables (D12) | violated, reproduced |

## 3. The specification

`docs/analysis/Replication.tla` models the SQLite engine as the code
implements it. `docs/analysis/run-checks.py` writes one configuration per
case into `docs/analysis/cfg/` and runs TLC on each; section 4 lists the
cases and their outcomes. Every action names the function it models; the
table maps them.

| Model | Code |
|---|---|
| `Write`: a committed insert, update or delete; every session attached to the row's table records the row's value before its first change | session attach (1798–1816), net-change extraction (1818–1836) |
| `SchemaChange`: `CREATE TABLE B` on the master only | — (application DDL) |
| `Flush(l)`: rescan if the fingerprint changed (stash first), stash, send every withheld changeset to every replica of the link; a Peer link sends nothing before its first `DiffReady` | `emit_pending` (1746–1761), `note_schema` (1739–1744), `stash_session` (1723–1736), `Peer::flush` (6925–6941) |
| `MasterRestart`: memory lost, data and keys kept; the sequence is read back from its key | `Master::Impl::init` (1778–1791) |
| `Converge(i)`: bucket hashes of the replica's rows, from any state | `Replica::converge` (6051–6077) |
| `Reconnect(i)`: `reset()` plus `hello()` on a new connection; for a Peer, a new link Master and `last_seq = -1` on both hellos | `Replica::reset` (6429–6458), `Replica::hello` (6037–6049), `Peer::start` (6895–6923), `Peer::reset` (6968–6974), 6772, 6788, 6840, 6918 |
| `MasterHello`: schema check, fast path, queue replay, else wait for bucket hashes | `handle_hello` (1861–1933) |
| `MasterBuckets`: queue replay, bucket comparison, "all match" (`DiffReady` now) or `NeedBuckets` | `handle_bucket_hashes` (1935–2123) |
| `MasterRows`: diff of the pending rows against the message, plus every row the session or `closed_during_diff` recorded; exclusive restarts the session, fan-out stashes it | `handle_row_hashes` (2125–2279) |
| `MasterOther`: any other message from a replica is answered with `ErrorMsg(InvalidState)` | 2373–2376 |
| `ReplicaHello`, `ReplicaNeed`, `ReplicaDiff`, `ReplicaChangeset`, `ReplicaError` | 5719–5754, 5756–5839, 5841–6010, 6139–6151 with 5641–5717, 6153–6180 |
| `Classify`/`Aborts`: one changeset entry against the replica's row: apply, already present (omit), not found, conflict; `on_conflict` absent means abort | `sqlite3changeset_apply` handler (5665–5700), `change_already_present` (5544–5576) |
| Network: `chan` (per replica, per direction, FIFO), `bag` (any element next); `Duplicate`, `Drop` act on the bag only | `delivery_for` (header 697–708) |

**Abstractions**, and why each keeps the behaviour that matters:

- *A row is one value*, 0 for absent, otherwise the version number of the
  write that produced it, so no two writes leave the same value. Real
  rows have columns, and an UPDATE carries only changed columns; with a
  single writer the two differ only when two updates touch different
  columns of one row, and the conflict rules then behave the same way
  for this analysis (old value matches or not).
- *One row per diff bucket, collision-free hashes.* A `BucketHashes` or
  `RowHashes` carries the replica's values themselves. The case the code
  takes care over, a row written after the bucket comparison in a bucket
  that matched, still occurs: such a row is not pending, and only the
  session or `closed_during_diff` puts it in the diff.
- *Acks are dropped*: the master ignores them (2369–2372).
- *Transactions are atomic; a restart can fall between any two actions.*
  `Write` and the stash that persists the sequence are separate actions,
  as the data commit and `write_seq` are separate transactions.
- *Schema*: one extra table `B`, created on the master; a replica adopts
  it through `ErrorMsg(SchemaMismatch)` and sqlift. A changeset or diff
  row for a table the replica lacks is skipped, as
  `sqlite3changeset_apply` does (shown by probe `missing-table`, D6).
  Drops and column changes are not modelled.
- *Peer*: each link is one direction, server Master to client Replica;
  the other direction is the same protocol on disjoint tables. The
  replica-side shared key (`replica_seq`) is not modelled; the Relay
  reproduction (D4) is a replica-side rewind.
- *The caller's policy is a constant.* `Recovery = "converge"` is a
  periodic `converge()`; `"hello"` is reset and hello whenever the
  replica is not `Live` or the caller saw an exception (the ghost
  `alarm`). After the stop a new round starts only when nothing is in
  flight for that replica (a round timer), otherwise fairness would let
  a caller interrupt every round forever. `RoundGate` says when a round
  may start before the stop: any time (`none`), when the replica has
  nothing in flight (`idle`), when no replica has (`global`), or the
  test harness's rule, no replica in `DiffBuckets`/`DiffRows` (`mid`).
- *A reconnect drops the link's in-flight messages* (a new connection),
  except in the fully lossy network, where the bag stands for arbitrary
  delay.
- `unpaired_early_diff_ready` saturates at `MaxUnpaired` (2); the code's
  counter is unbounded.
- *Fairness*: weak fairness on the stop, every flush, every channel head,
  the bag's oldest message, and the recovery actions. Writes, restarts,
  duplicates and losses have budgets and no fairness.

**Ghost variables.** `mver[r]` is the version of the master's last write
to row `r`, including a delete. `rver[i][r]` is the version the replica
is entitled to believe its row has: a changeset entry it applies or
already holds sets it; a `DiffReady` sets every row to the master's
versions when the diff was built, because that is what a `DiffReady`
claims. `discarded` records an old-sequence changeset skipped while it
carried a change the replica neither held nor had superseded.

**Properties.**

- `QuiescentLiveIsExact` (safety). A replica that is `Live` at its
  master's sequence and schema, with nothing in flight to or from it,
  nothing unflushed or withheld at the master, and no broken connection
  reported to its caller, holds exactly the master's rows. This is the claim the hello fast path (1895, 5735), the duplicate
  skip (5644) and `SyncStatus::Live` rest on. A violation is a silent
  divergence: a hello takes the fast path and keeps it.
- `NoSilentDiscard` (safety). No changeset is skipped as already applied
  while it carries a change the replica does not hold (T54's acceptance).
- `ReplicaSeqMonotone`, `MasterSeqMonotone` (safety, action properties).
  No sequence goes backwards, in memory or as read back after a restart.
- `RowVersionMonotone` (safety). When a replica's row changes value, it
  never changes to an older version: no committed row value is lost
  after it arrived. (A `DiffReady` that leaves a row's value alone may
  restate an older version of it; an insert and a delete in between move
  the master's version without moving the value. An earlier form of the
  property counted that, and `fix-lossy` failed on it with identical
  data; the refined form is the one every final run uses.)
- `Convergence` (liveness). Once writes, restarts and faults stop, every
  replica ends with the master's rows, schema and sequence and keeps
  them.
- `LiveAgain` (liveness). Every replica is `Live` infinitely often.

## 4. Model-checking results

TLC 2 (`~/.local/lib/tla2tools.jar`), one worker per run, through Pueue
(group `default`), one-minute load average between 90 and 180 while
these ran. "States" is distinct states; every run explored its whole
state space unless it stopped at a counterexample. Each configuration
checks `TypeOK`, `QuiescentLiveIsExact` and `NoSilentDiscard` as
invariants and the three monotonicity properties, `Convergence` and
`LiveAgain` as temporal properties, except where a row says otherwise.
The TLC logs were in scratch directories, removed at the end of the run
(the scratch rule); `python3 docs/analysis/run-checks.py --only <case>`
regenerates any of them, and `trace.py` prints a counterexample from a
log.

### 4.1 The assumption set under which every property holds

Final specification, pueue 1654.

| Case | What it adds to the base (fan-out, 1 replica, 1 row, 2 writes, ordered reliable channels, a round starts only when the replica has nothing in flight, periodic converge) | Outcome | States | Seconds |
|---|---|---|---|---|
| `ok-fanout-1` | — | pass | 698 | 5 |
| `ok-fanout-2rows` | 2 rows, 3 writes | pass | 21,376 | 38 |
| `ok-fanout-2rep` | 2 replicas, one round per master at a time | pass | 5,288 | 31 |
| `ok-fanout-queue` | a 2-entry changeset queue, 2 hello reconnects, hello recovery | pass | 1,612 | 13 |
| `ok-hello-2rep` | 2 replicas, 2 hello reconnects, hello recovery | pass | 28,634 | 112 |
| `ok-dual-drop` | dual channel; up to 2 best-effort messages lost | pass | 6,278 | 19 |
| `ok-forward-errors` | the transport forwards the replica's `ErrorMsg` | pass | 1,910 | 11 |
| `ok-lossy` | every message may be lost (2) and reordered; no duplicates | pass | 12,026 | 25 |
| `ok-peer-2links` | 2 Peer links, one key each, 2 reconnects | pass | 39,580 | 111 |
| `ok-peer-restart` | 2 Peer links, one key each, a server restart with unflushed rows | pass | 31,218 | 97 |

### 4.2 One assumption dropped at a time

| Case | Assumption dropped | Outcome | States | Trace |
|---|---|---|---|---|
| `f1-overlap` | a round may start while the previous one is in flight | `QuiescentLiveIsExact` violated | 13,152 | F1 |
| `f1-overlap-queue` | as f1, with a changeset queue; liveness only | `Convergence` violated (lasso: replay, abort, converge, replay) | 313,920 | — |
| `f2-dup-bh` | best-effort messages may be duplicated | `QuiescentLiveIsExact` violated | 7,230 | F2 |
| `f2-dup-mid` | as f2, under the test harness's round gate; liveness only | `Convergence` violated (stuttering) | 66,959 | F3 |
| `f3-restart-hello` | the master restarts with a committed, unflushed row; hello reconnect | `QuiescentLiveIsExact` violated | 281 | F4 |
| `f4-peer-shared-key` | two Peer links share one key | `MasterSeqMonotone` violated | 834 | F5 |
| `f5-schema` | a table is created and written between flushes; safety only | `QuiescentLiveIsExact` violated | 7,995 | — |
| `f5-schema-hello-live` | a schema change, hello-only recovery; liveness only | `Convergence` violated (stuttering) | 3,166 | — |
| `f6-lossy-overlap` | messages lost and reordered, and rounds may overlap; safety only | `QuiescentLiveIsExact` violated | 492,671 | — |
| `f7-exclusive-dup` | exclusive master, a `DiffReady` delivered twice; row versions only | `RowVersionMonotone` violated | 5,997 | — |
| `f8-fanout-two-rounds` | fan-out, two replicas' rounds may overlap (T50); liveness only | `Convergence` violated (lasso) | 21,307 | — |
| `f8-fanout-two-rounds-safety` | as f8; safety only | pass | 44,502 | — |

`f5-schema-hello-live` is not a defect of its own: a master schema change
reaches a `Live` replica only at its next hello or `converge()`, and a
caller that reconnects only on failure never makes one. Until then the
replica consumes changesets for the new table without them (D6).

## 5. Counterexamples mapped to the code

Each trace is TLC's, shortened by `trace.py` to the variables that
change; `r1` is the model's only row, `vN` the value written by write N,
"absent" value 0.

### F1. Two rounds of one replica on a reliable transport (`f1-overlap`, D3)

| # | Model action | Code | Effect |
|---|---|---|---|
| 1 | `Init` | after `sync_handshake` | both empty, seq 0, replica `Live` |
| 2 | `Write` | application `INSERT` | `r1 = v1`; the session records r1 (was absent) |
| 3 | `Converge(1)` | `Replica::converge` 6051 | replica `DiffBuckets`; `BucketHashes(seq 0, r1 absent)` |
| 4 | deliver BH | `handle_bucket_hashes` 2105–2122 | bucket of r1 differs; `NeedBuckets({r1})`; master `WaitRowHashes` |
| 5 | deliver NB | `handle_need_buckets` 5785–5837 | replica `DiffRows`; `RowHashes(r1 absent)` |
| 6 | `Converge(1)` | `converge` again ("any state") | replica `DiffBuckets`; second `BucketHashes(seq 0, r1 absent)` |
| 7 | deliver RH | `handle_row_hashes` 2125–2279, `stash_session` 1723 | r1 pending and in the session; stash `C(1) = insert v1`, seq 1; `DiffReady(1, r1 = v1)` |
| 8 | `Write` | application `DELETE` | `r1` absent; the session records r1 (was v1) |
| 9 | deliver DR(1) | `handle_diff_ready` 5861–6008 | accepted in `DiffBuckets`; `r1 = v1`, seq 1, `Live` |
| 10 | deliver second BH | `handle_bucket_hashes` 2104–2116 | compares master (absent) with the old snapshot (absent): all match; fan-out stash `C(2) = delete`, seq 2; `NeedBuckets{}`, `DiffReady(2)` with no rows |
| 11 | `Flush` | `emit_pending` 1746 | sends `C(1)`, `C(2)` |
| 12 | deliver NB{} | 5761–5767 | absorbed by `unpaired_early_diff_ready` |
| 13 | deliver DR(2) | 5841–6008 | seq 2, `Live`; no rows changed |
| 14–15 | deliver C(1), C(2) | `apply_changeset` 5644 | both at or below seq 2: skipped |

End: master `r1` absent, replica `r1 = v1`, both at seq 2, replica
`Live`, nothing in flight or pending: `QuiescentLiveIsExact` is false.
A hello now takes the fast path. The C++ probe `overlap` is this trace.

### F2. A duplicated BucketHashes on the dual channel (`f2-dup-bh`, D3)

| # | Model action | Code | Effect |
|---|---|---|---|
| 2 | `Write` | `INSERT` | `r1 = v1`, unflushed |
| 3 | `Converge(1)` | 6051 | `BucketHashes(seq 0, r1 absent)` on the datagram path |
| 4 | `Duplicate` | transport | a second copy of that datagram |
| 5–7 | deliver BH, NB, RH | 2105–2122, 5785–5837, 2125–2279 | first round as F1 steps 4–7: stash `C(1)`, `DiffReady(1, r1 = v1)` |
| 8 | `Write` | `DELETE` | `r1` absent, unflushed |
| 9 | `Flush` | 1746 | stash `C(2) = delete`, seq 2; sends `C(1)`, `C(2)` |
| 10 | deliver DR(1) | 5841–6008 | replica `r1 = v1`, seq 1, `Live`; arrived after its `NeedBuckets`, so the early-DiffReady counter stays 0 |
| 11 | deliver C(1) | 5644 | at or below seq 1: skipped |
| 12 | deliver the duplicate BH | 2104–2116 | old snapshot (absent) against master (absent): all match; session empty, no stash; `NeedBuckets{}`, `DiffReady(2)` with no rows |
| 13 | deliver NB{} | 5768–5785 | counter is 0, so a `Live` replica moves to `DiffRows` (D8) |
| 14 | deliver C(2) | 6139–6147 | refused in `DiffRows` (`InvalidState`); the delete is consumed |
| 15 | deliver DR(2) | 5841–6008 | seq 2, `Live`, no rows changed |

End: as F1, the replica holds `r1 = v1` at seq 2, `Live`, the master has
no row and nothing pending. No application call is wrong; one datagram
was delivered twice.

### F3. The T59 wedge (`f2-dup-mid`, D8)

`RoundGate = "mid"` is the rule of `World::converge` in
tests/test_convergence_interleave.cpp (242–249): start a round only when
no replica is in `DiffBuckets` or `DiffRows`.

| # | Model action | Code | Effect |
|---|---|---|---|
| 2 | `Converge(1)` | 6051 | `BucketHashes(seq 0)`; master and replica both empty |
| 3 | deliver BH | 2104–2116 | all match: `NeedBuckets{}` (datagram), `DiffReady(0)` (stream) |
| 4 | deliver DR(0) | 5841–6008, 6006 | arrives first: `Live`, early-DiffReady counter 1 |
| 5 | `Duplicate` | transport | a second copy of the empty `NeedBuckets` |
| 6–8 | `Write`, `Stop`, `Flush` | | `r1 = v1`; `C(1)` sent |
| 9 | deliver NB{} | 5761–5767 | counter 1 → 0, ignored |
| 10 | deliver the copy | 5768–5785 | counter 0 and `Live`: the replica moves to `DiffRows` with nothing outstanding |
| 11 | deliver C(1) | 6139–6147 | refused (`InvalidState`) |
| 12 | stuttering | `World::converge` | no round may start while a replica is in `DiffRows`; nothing else is enabled |

`Convergence` fails: the replica never gets `r1`. In the seeded test the
same holds with the copy arriving after an in-order round (the kept seed
replay, section 7, D8). With periodic `converge()` and no gate
(`ok-*` configurations) the next round repairs it, so in the library
this is a stall that refuses every changeset until the caller converges;
in `RunReplica`, which stops probing once `Live`, nothing converges
again.

### F4. A restart with an unflushed row (`f3-restart-hello`, D1, T53)

| # | Model action | Code | Effect |
|---|---|---|---|
| 2 | `Write` | `INSERT` | `r1 = v1` |
| 3 | `Flush` | 1746, 1723–1736 | `C(1)`, seq 1, key 1 |
| 4 | `Write` | `UPDATE` | `r1 = v2`, committed, in the session only |
| 5 | deliver C(1) | 5641–5717 | replica `r1 = v1`, seq 1 |
| 6 | `MasterRestart` | `init` 1778–1791 | new empty session; seq read back as 1; the connection drops |
| 7 | `Stop` | | |
| 8 | `Reconnect(1)` | `reset` 6429, `hello` 6037 | `Hello(seq 1)` |
| 9 | deliver Hello | `handle_hello` 1895 | 1 = 1: fast path, `Hello(1)` back |
| 10 | deliver Hello | 5735 | 1 = 1: `Live` |

End: master `r1 = v2`, replica `r1 = v1`, both at seq 1, `Live`,
nothing pending. The probe `t53` is this trace with an insert in step 4.

### F5. Two Peer links on one key (`f4-peer-shared-key`, D2, T54)

| # | Model action | Code | Effect |
|---|---|---|---|
| 2–3 | `Write`, `Flush(1)` | 1746, 1733 | link 1 sends `C(1)`; key `"master_seq"` = 1 |
| 4–5 | `Write`, `Flush(1)` | | link 1 sends `C(2)`; key = 2 |
| 6 | `Flush(2)` | | link 2 closes both writes as its `C(1)`; key = 1 |
| 7 | `Reconnect(1)` | `Peer::reset`, `create_master` 6642–6660, `init` 1780 | link 1's new Master reads the key: sequence 2 → 1 |

`MasterSeqMonotone` fails at step 7. What follows (the C++ probe `t54`
shows it): the link's `DiffReady(1)` is below the replica's 2 and is
ignored (5845), the replica stays in a diff round, and every changeset
the link sends meanwhile is refused and lost. The rows reach the replica
only through a later reconnect whose diff carries a sequence at or above
the replica's; with no further writes on the busier link, none does.

### F6. T53 option B' still replays across the restart (`t53-nofastnoreplay`)

Hello's fast path and hello's queue replay are both off; the diff it
starts is not.

| # | Model action | Code | Effect |
|---|---|---|---|
| 2–4 | `Write`, `Flush`, deliver | | replica `r1 = v1` at seq 1; queue `[C(1)]` |
| 5 | `Write` | `DELETE` | `r1` absent, unflushed |
| 6 | `MasterRestart` | `init` 1778–1791 | session and queue gone; seq 1 |
| 7–8 | `Write`, `Flush` | | `r1 = v3` (an insert on the new session: old value absent); `C(2)`, queue `[C(2)]` |
| 9–12 | `Reconnect`, Hello, Hello(-1), `BucketHashes(seq 1)` | 1861–1933 (no fast path, no replay), 5719–5754 | the hello leads into a diff |
| 13 | deliver BH | `handle_bucket_hashes` 1977–2002 | replica at 1 is inside the queue (`1 >= 2 - 1`): `NeedBuckets{}`, `DiffReady(1)`, `C(2)`; no comparison |
| 14–15 | deliver NB, DR | 5756–6008 | `Live` at seq 1 with `r1 = v1` |
| 16 | deliver C(2) | 5665–5700 | insert of r1 meets `v1`: conflict, abort; the caller sees the throw |
| 17–19 | `Reconnect` … | | back to step 13, forever |

With one row the post-restart write meets the stale row and aborts.
Had it written another row, the replay would apply and the delete from
before the restart would be lost silently, as in F4.

### F7. A changeset for a table the replica lacks (`fix-schema-newtable-only`, D6)

With D5 fixed (the session records the new table) and D6 not:

| # | Model action | Code | Effect |
|---|---|---|---|
| 2 | `SchemaChange` | application `CREATE TABLE B` | master has B, replica does not |
| 3 | `Write` | `INSERT INTO B` | `r2 = v1`, recorded |
| 4 | `Flush` | 1746 | rescan; `C(1)` carries r2 |
| 5 | deliver C(1) | 5665–5717 | `sqlite3changeset_apply` skips table B; seq 1 |
| 6–8 | `Converge`, BH, `ErrorMsg(SchemaMismatch)` | 1953–1974, 6153–6175 | the replica migrates (creates B) and returns to `Init` |
| 9–11 | `Reconnect`, Hello, Hello | 1895, 5735 | 1 = 1: fast path, `Live` without r2 |

## 6. The T53 and T54 options

Each option is a constant of `Replication.tla`; the configurations are in
`run-checks.py` under "T53 options" and "T54 options". The outcome
column is TLC's; section 4 has state counts.

### 6.1 T53: a restart skips an unflushed row

Bounds for every T53 case: fan-out master, one replica, one row, three
writes, a two-entry changeset queue, one master restart, one hello
reconnect before the stop, hello recovery. `t53-restartdiff-2rep`
repeats option C with two replicas and one round per master at a time.

| Option | As modelled | Outcome | States |
|---|---|---|---|
| Code as is | fast path on equal sequences, queue replay when inside the queue | `QuiescentLiveIsExact` violated (F4) | 2,141 |
| B: "always compare on Hello" | no fast path; hello's queue replay kept | temporal violated: replay, abort, reconnect, forever | 13,817 |
| B': B and no queue replay on hello | the hello always leads into the bucket comparison | temporal violated (F6): the bucket comparison replays | 13,649 |
| B'': B' and the bucket comparison never replays either | every hello diffs | **pass** | 13,609 |
| A: "persist a dirty bit transactionally with tracked writes", cleared with the sequence write | while the bit is set, no fast path and no replay on either path; the next stash clears it | temporal violated: the first post-restart flush clears the bit, then the replay | 13,366 |
| A': A, and a startup that finds the bit set advances the sequence by one with no changeset | as A, plus the bump | **pass** | 8,680 |
| C (mine): fast path and replay, on both paths, only for a replica whose sequence is above the one this Master instance started at | no disk state | **pass** | 11,468 |
| C with two replicas, one round per master at a time | | **pass** | 60,257 |

*Why B and A fail as written.* Both close the fast path but leave queue
replay open, and there are two replay paths: hello's (1906–1927) and
the bucket comparison's (1977–2002), which a hello that "always
compares" reaches anyway. After the restart the queue is empty, so the
first write and flush put `C(S+1)` in it, carrying only the new write.
A replica at `S` is then "inside the queue" (`S >= front - 1`) and is
replayed `C(S+1)` instead of being compared; the unflushed write from
before the restart is in no changeset. Under A the same flush also
clears the dirty bit. Trace F6 is B'; B fails the same way one step
earlier, through hello's replay.

*What each costs.* B'' diffs on every reconnect and gives up queue
replay altogether: the replica hashes every tracked table and the
master compares buckets even when nothing changed. A' writes the bit in
every tracked transaction (a trigger or the preupdate hook writing
`_sqlpipe_meta`, which must then stay out of the session), clears it in
the sequence-write transaction, and must treat an existing database
without the bit and with a nonzero sequence as dirty. C keeps one
number in memory (`start_seq`, set in `init()`) and adds
`last_seq > start_seq` to the three conditions at 1895, 1907 and 1979;
it costs one full diff per replica after each master restart and nothing
otherwise, needs no disk format change, and keeps the fast path and
replay for every reconnect that does not cross a master restart. B'',
A' and C make every property hold at these bounds; C is the smallest
change that keeps the fast path, and is the one `repro/fixes.py`
applies.

### 6.2 T54: every link shares one sequence counter

Bounds for every T54 case: two Peer links (server Masters, exclusive)
on one database, one row, three writes, one reconnect before the stop,
reconnect by hello (Peer has no `converge()`).

Each option is checked three ways: the replica's sequence never goes
back (`ReplicaSeqMonotone`); data safety (`QuiescentLiveIsExact`,
`NoSilentDiscard`, `RowVersionMonotone`); convergence (`Convergence`,
`LiveAgain`). With a shared key the master's sequence goes back in every
variant (`f4-peer-shared-key`, F5).

| Option | As modelled | Replica sequence | Data safety | Convergence |
|---|---|---|---|---|
| Code as is | one `"master_seq"` for both links | holds (54,108 states) | holds (54,108) | **fails** (50,464; at two writes 5,756) |
| Shared key, an old sequence raises (pre-`7fa550d` behaviour) | `DupPolicy = raise` | holds (54,108) | holds (54,108) | **fails** (49,013) |
| Shared key, a stale `DiffReady` during a round is adopted (T52 "support a restarted master") | `StalePolicy = adopt` | **fails** (27,913) | holds (53,868) | holds at two writes (5,748); at three writes no violation in 34,094 states before the cap |
| Shared key, a stale `DiffReady` during a round is an error (T52's acceptance) | `StalePolicy = error` | holds (54,108) | holds (54,108) | **fails** (51,838) |
| Stable link id, one key per link (T54's main option; "refuse ambiguous default-key reuse" is the same model: one writer per key) | `SharedKey = FALSE` | holds (45,708) | holds (45,708) | **holds** (45,708; at two writes 5,332) |

With one key per link the master's sequence never goes back either
(`t54-namespaced-mastermono`, 45,708 states).

At these bounds a shared key never makes a Peer replica hold wrong rows
or skip a changeset as a duplicate: the replica is never `Live` while
its link is behind it, because a Peer reconnect always diffs and the
stale `DiffReady` is refused. What it does is wedge the link (the
probe's `client_a-state=2`, Diffing, and F5).

The digest and epoch options are not in `Replication.tla`. The kept
projections answer them: `DuplicatePolicy.tla` shows that no replica-side
policy over a bounded history both accepts every retry and refuses every
reused sequence (each policy fails one of the two at history length 1),
and `EpochRecovery.tla` shows that an epoch carried on the wire with an
acknowledged snapshot per epoch keeps the (epoch, sequence) pair
monotone and converges, while the scalar sequence alone goes backwards.

Rerun on `d8648a5` (pueue 1560, `kept-2026-11-21/check-restart-options.py`,
one worker): all 20 cases behave as their author recorded.
`LinkSequences`: namespaced keys and refusing a second link on a key
pass (3,276 and 124 states); a shared key rewinds, loses rows and does
not converge; raising on an old sequence still does not converge.
`DuplicatePolicy` (history length 1): ignoring old sequences accepts a
reused one silently; raising rejects retries; a digest that ignores
sequences older than its history accepts a reused one there; a digest
that rejects them rejects old retries. `EpochRecovery`: the safe
configuration passes (262 states); the scalar configuration rolls back,
which TLC reports as `Action property NoScalarRollback is violated` —
the kept runner looks only for invariant and temporal messages and so
prints `matched: false` for it. `RestartRecovery` (T53 with atomic
delivery and no queue): the code fails; always comparing passes; a
dirty bit cleared by the next flush fails; a dirty bit kept until a
compare passes. That last agrees with A' and C below only because the
projection has no changeset queue.

### 6.2a The other open targets this analysis touches

- **T59.** The 20262079 wedge is D8: a duplicated empty `NeedBuckets`
  moves Live replica 1 to `DiffRows`, and the test harness's
  `World::converge` then never starts another round (trace F3). It is
  not the T52 restarted-master case. On `d8648a5`, built in scratch, the
  test at `kSeeds = 1024` (a scratch copy of
  `tests/test_convergence_interleave.cpp` with only that constant
  changed) fails 7 seeds, not 1: 20261396, 20261772, 20261940, 20262000,
  20262040, 20262062 and 20262079 (pueue 1669). The two I traced
  (20262079, 20261396) are both D8. Against the fixed copy of 6.3 with
  D8's fix in its final form (a `Live` replica ignores every
  `NeedBuckets`) the same test passes: 1 test case, 19,775 assertions,
  0 failed (pueue 1671). An earlier form of the fix, ignoring only
  *empty* ones, still failed 10 seeds; the one I traced (20261226)
  had a stale non-empty `NeedBuckets` move a `Live` replica into
  `DiffRows`, where the guard then correctly refused the stale round's
  `DiffReady` and the harness's gate stopped any new round. The
  harness's gate should also go (G4).
- **T52.** "Adopt a lower-sequence `DiffReady` during a round" restores
  convergence for a rewound or restored master but lets the replica's
  sequence go backwards; "report an error" keeps the replica stuck, now
  visibly. Section 6.2 has both. Neither is needed once D2 is fixed
  unless a master database can be restored from a backup.
- **T50.** Confirmed in the model (`f8-fanout-two-rounds`): replica 1's
  round is waiting for its `RowHashes` when replica 2's `BucketHashes`
  clears `pending_ranges` (1943); replica 1's `RowHashes` is answered
  with `ErrorMsg(InvalidState)` (2129–2132) and it latches `Error`; both
  converge again and the same interleaving repeats forever. Safety holds
  at the same bounds (`f8-fanout-two-rounds-safety`): T50 stalls, it does
  not corrupt. The fix is per-replica round state on the master (G2).
- **T51.** D3, D7, D8 and D10 are its instances. The local guards of
  6.3 close them without a round id; G2 is the wire-level answer.

### 6.3 The local fixes of section 7, checked in the model

Each fix is a constant of `Replication.tla` (`Fix*`), switched on
against the configuration that fails without it. None changes the wire
format.

| Fix (defect) | Case | Fails without it | Outcome with it |
|---|---|---|---|
| A replica applies a `DiffReady` only if its rows have not changed since the last `BucketHashes` it sent (D3, D10) | `fix-overlap` (safety) | `f1-overlap` | pass, 69,716 states |
| same | `fix-overlap-live` (liveness) | — | pass, 69,716 states |
| same | `fix-dup-bh` | `f2-dup-bh` | pass, 8,752 states |
| same | `fix-exclusive-dup` | `f7-exclusive-dup` | pass, 13,108 states |
| `handle_row_hashes` ignores a `RowHashes` whose ranges are not the pending ones, with the guard above (D7) | `fix-lossy` | `f6-lossy-overlap` | **fails**: `QuiescentLiveIsExact` at 1,717,376 states. Three overlapping rounds and one loss: a `DiffReady` answering the second, older `BucketHashes` arrives after the third `converge()` set the flag, and is applied |
| same, on an exclusive master | `fix-lossy-exclusive` | — | **fails**: `QuiescentLiveIsExact`, 33,978 states. The first round's empty `DiffReady` arrives after the second round began, is applied and clears the flag; the second round's `DiffReady`, the only copy of a new row once the session restarted, is then refused |
| A `Live` replica ignores an empty `NeedBuckets` (D8, the first form; the model has only this form) | `fix-dup-mid` | `f2-dup-mid` | no violation in 93,410 states (16 interim liveness checks) before the 25-minute cap; incomplete |
| same, one write and four messages | `fix-dup-mid-small` | `f2-dup-mid-small` (fails, 24,253 states) | no violation in 253,451 states (13 interim liveness checks), 24,267 left; incomplete. The C++ check below is the stronger evidence for D8 |
| Sessions record every table from its first write, and a changeset or diff row for a missing table is an error (D5, D6) | `fix-schema` | `f5-schema` | pass, 24,692 states |
| The first of those two alone | `fix-schema-newtable-only` | `f5-schema` | **fails**: `QuiescentLiveIsExact`, 7,670 states (both are needed) |
| `converge()` never takes the queue-replay path, with the `DiffReady` guard (G1) | `fix-overlap-queue` | `f1-overlap-queue` | no violation in 395,228 states (18 interim liveness checks, 19,814 states left) before the cap; incomplete |
| Every guard, the master ignoring a replica's `ErrorMsg` (D9), a lossy network with a loss and a duplicate, and overlapping rounds | `fix-all-lossy` | — | no violation in 597,809 states (every invariant and action property on each; 14 interim liveness checks) before the cap, 341,559 left; incomplete |

**What the model says about the guard.** It closes D3 when rounds
overlap on an ordered channel (`fix-overlap`) and when a `BucketHashes`
is duplicated (`fix-dup-bh`), and D10 when rounds do not overlap
(`fix-exclusive-dup`). It does not close them when rounds overlap and
messages are also lost and reordered (`fix-lossy`,
`fix-lossy-exclusive`): a flag says that the replica's rows match *some*
recent `BucketHashes`, not which one a `DiffReady` answers. Only a
round id carried by every message of a round (G2) tells them apart. The
local guard is a stopgap for the transports that exist (ordered stream
plus datagrams); the round id is the fix.

**The same fixes against the reproductions.** `repro/fixes.py` writes a
scratch copy of `dist/sqlpipe.cpp` with the fixes for D1 (option C), D3
and D10 (the `DiffReady` guard), D4, D6, D7, D8, D9, D11 and D12, each a
few lines. Built with the same flags and linked to the same probes
(pueue 1599), every targeted case flips to `reproduced=0`:

| Probe | On the fixed copy |
|---|---|
| `overlap` (D3) | `master.t="" replica.t="" seq m/r=2/2 state=Live` |
| `converge-cannot-repair-inside-queue` (G1) | `converge-failures=0/3 master.t="1=b" replica.t="1=b" seq m/r=3/3` |
| `t53` (D1) | replica `1=flushed,2=unflushed,3=later`, the first hello already diffs |
| `relay` (D4) | `relay.t=1=v4 source.t=1=v4`, no reconnect or live error |
| `missing-table` (D6) | `apply-error="changeset names an untracked table: added" replica-seq-after-apply=0`; after the migration and handshake the replica has `7=seven` |
| `stale-rowhashes` (D7) | `master.t="" replica.t=""` |
| `echo` (D9) | `after-echo=DiffBuckets after-round=Live replica.t=1=a` |
| `u1` (D11) | `second-flush=1 … disk-seq=2`, after the restart the replica has both rows |
| `like` (D12) | `sqlite3_cache="1=c" xsqlpipe_jobs="1=j"` |

The four cases whose fixes are not in the copy still reproduce: `t54`
and `t54-replica` (D2) and both new-table cases (D5).

The kept seed replay against the same copy (pueue 1667, and again after
D8's fix took its final form, pueue 1671): `seed=20262079 reproduced=0`
(both replicas `Live` at the master's sequence), `equal-sequence replay
… diverged-after=0` (D10), and `duplicate-empty-NeedBuckets
live-before=1 stuck-after=0` (D8). With D8's final form the seeded test
passes at 1,024 seeds (section 6.2a); the probe results above are the
same with either form (pueue 1671). Whether the fixes
break an existing test: section 6.4.

### 6.4 The repository's own tests against the fixed copy

The C++ suite (`tests/doctest_main.cpp` and every `tests/test_*.cpp`,
unchanged) compiled in scratch at `-O1` without Postgres, run from a
temporary directory, and linked once against the library as it is and
once against the fixed copy of 6.3 (pueue 1664; relinked against the
final form of D8's fix with the same result, pueue 1671):

| Library | Test cases | Failed |
|---|---|---|
| as it is | 235 | 3: both wire-corpus tests (they read `testdata/` relative to the working directory) and `checked_malloc throws on allocation failure` (did not throw in this build); none is about replication, and `cv test` in the repository is the real run of these |
| fixed copy | 235 | the same 3, and 4 more, below |

The four new failures, each read against its test:

- `convergence: foreign keys are valid after applying the diff`
  (test_diff_sync.cpp 119–121), `diff delete name cannot become SQL`
  (1059–1062) and `diff delete of a table outside the filter is refused`
  (1071–1092): each hands the replica a `DiffReady` it never asked for, after
  its round had finished, and expects that `DiffReady`'s validation to
  throw. The `DiffReady` guard (D3) drops it before validation, so it
  does not throw; the assertions after it (rows unchanged, replica
  `Live`, foreign keys on) still pass. If the owner wants those
  assertions kept, the guard should throw `ProtocolError` instead of
  returning nothing. That keeps the tests and still refuses the stale
  diff. The cost is that a transport which tears a link down on any
  throw (the Go `RunReplica` does for a stream message, transport.go 239–245) then
  reconnects on a harmless duplicate.
- `diff sync: fast reconnect when seq matches (no diff messages)`
  (326–366) creates a new Master on the same database (a restart) and
  asserts the hello fast path. That is the T53 hazard. Option C removes
  the fast path across a restart on purpose, at the cost of one diff,
  so the test would change with the fix.

No test checks a property the fixes break by accident. And no existing test fails on the unfixed library because of D3, D4,
D6, D7, D9, D11 or D12: the suite passes with all of them present, which
is G4 seen from the other side.

## 7. Confirmed defects

Most severe first. Each title is the desired state. "Probe" means a case
in `repro/probes.cpp`, built against `dist/sqlpipe.cpp` at `d8648a5` with
the vendored SQLite and run in an empty temporary directory under
`scratch-root`. The outputs quoted are from one run of all 13 cases
(pueue 1567, every case `reproduced=1`), and of the kept seed replay
(pueue 1489).
"New" means no target or hunt report names it.

| # | Desired state | Severity | Where | Status |
|---|---|---|---|---|
| D1 | A master restart keeps committed rows that were never flushed | critical | `dist/sqlpipe.cpp` 1723–1736, 1778–1791, 1895 | T53 |
| D2 | Peer links on one database keep independent sequences | critical | `dist/sqlpipe.cpp` 6645, 6666 | T54 (replica side new) |
| D3 | A DiffReady is applied only to the rows it was computed against | high | `dist/sqlpipe.cpp` 2104–2116, 5861–5874; `go/sqlpipe/transport/transport.go` 261–284 | new |
| D4 | A Relay's upstream position survives a reconnect | high | `dist/sqlpipe.cpp` 7038–7052, 6456 | new |
| D5 | Rows written to a newly created table reach the replicas | high | `dist/sqlpipe.cpp` 1746–1749, 1798–1816 | new |
| D6 | A changeset for a table the replica lacks is refused, not consumed | high with D5, else medium | `dist/sqlpipe.cpp` 5665–5717 | new |
| D7 | A RowHashes is answered only by the round that asked for it | medium | `dist/sqlpipe.cpp` 2125–2279, 1943, 2120 | new |
| D8 | A Live replica ignores a duplicated empty NeedBuckets | medium | `dist/sqlpipe.cpp` 5761–5785 | cause of T59 |
| D9 | A changeset during a diff round never latches Error | medium | `dist/sqlpipe.cpp` 2373–2376, 6139–6147, 6178 | new (T45 regression) |
| D10 | A DiffReady replayed at the replica's own sequence does not restore old rows | medium | `dist/sqlpipe.cpp` 5845 | new |
| D11 | A failed sequence write keeps the changeset | medium | `dist/sqlpipe.cpp` 1728–1733 | new |
| D12 | Every user table with a single INTEGER PRIMARY KEY is tracked | low to medium | `dist/sqlpipe.cpp` 874–878 | new |

### D1. A master restart keeps committed rows that were never flushed (T53)

*Critical.* Default configuration, no fault but a process exit between a
commit and the next `flush()`, and the row is gone from every replica
for good; the replica reports `Live` at the master's sequence.

*Mechanism.* The session is memory. `init()` opens a new, empty session
(1778–1791) and reads the sequence from disk, which `stash_session` last
wrote before the unflushed commit (1733). The replica's hello carries the
same sequence, so both sides take the fast path (1895, 5735) and no data
is compared. Later changesets carry only later writes.

*Reproduction.* Probe `t53`: `master=1=flushed,2=unflushed,3=later
replica=1=flushed,3=later … state=Live seq=2`. The model finds it as
`f3-restart-hello` (section 5).

*Smallest fix.* Option C of section 6.1: the Master remembers the
sequence it started at, and the fast path and both queue-replay paths
apply only to a replica above it, so the first reconnect of every
replica after a restart diffs. A persisted dirty bit with a sequence
bump at startup (A') also works. Both options written on T53 fail in
the model: queue replay, on the hello path or inside the diff the hello
starts, skips the unflushed row (F6).

### D2. Peer links on one database keep independent sequences (T54, both sides)

*Critical* (as T54 says). Already filed; confirmed on both keys. The
server side's `"master_seq"` (6645) and `"replica_seq"` (6666) are one
row each for every Peer on the connection.

*Reproduction.* Probe `t54` (master side): `shared-key=1
client_a.s="1=s1,…,5=s5" server.s="1=s1,…,7=s7" client_a-state=2`
(Diffing, no error): client A's link, recreated, starts from client B's
counter, its `DiffReady` is refused as stale and rows 6 and 7 never
arrive. Probe `t54-replica` (replica side, new): `shared-key=5
server.b="1=b1" client_b.b="1=b1,2=b2,3=b3" server_b-state=2`: the
server's recreated replica for B reads A's counter, refuses B's
`DiffReady(1)` and never takes B's rows 2 and 3. Model:
`f4-peer-shared-key`.

*Smallest fix.* Section 6.2.

### D3. A DiffReady is applied only to the rows it was computed against (new)

*High.* Silent divergence with nothing but correct API use: two
`converge()` calls on a reliable, ordered transport, or one duplicated
`BucketHashes` datagram. The replica ends `Live` at the master's
sequence holding a row the master deleted, and every later hello takes
the fast path. The shipped Go transport makes the overlap routine:
`RunReplica` sends a new `Converge()` every 50 ms while the replica is
not `Live` (go/sqlpipe/transport/transport.go 33–35, 261–284) without
waiting for the round in flight, so any round slower than 50 ms (two
round trips plus hashing) overlaps the next; and it stops probing once
`Live`, so nothing repairs the divergence afterwards. The window is a
row that changes and changes back (here inserted and deleted) on the
master while the rounds overlap.

*Mechanism.* `converge()` may be called "in any state" (header 930–942,
6051–6077) and the replica accepts a `DiffReady` in `DiffBuckets` or
`Live` (5861–5874). When the first round's `DiffReady` lands after the
second round's `BucketHashes` was taken, the master answers the second
round against the older snapshot (2104–2116), finds every bucket equal,
stashes the delete as the next changeset and sends `DiffReady` at that
new sequence with no rows. The replica takes the sequence and then skips
the delete as already applied (5644). A transport-duplicated
`BucketHashes` does the same after the round has finished.

*Reproduction.* TLC `f1-overlap` (trace F1, section 5) and `f2-dup-bh`
(trace F2). Probe `overlap`: `master.t="" replica.t="1=a" seq m/r=2/2
state=Live`, and still so after `reset()` and a hello. Through the
shipped Go transport, `repro/go/main.go` runs `RunMaster` and
`RunReplica` over an in-memory link whose reliable stream is 60 ms
slow, holds the second probe at the master until the first round is
done and drops later probes (best-effort loss); 3 runs of 3 (pueue
1559): `master=[] replica=[[1 a]] seq m/r=2/2 state=4 (Live=4)`. Once
`Live`, `RunReplica` never probes again. Probe
`converge-cannot-repair-inside-queue` (G1) shows the next step: a later
write of the same row aborts on the ghost row, and every `converge()`
replays the same changeset from the queue instead of diffing.

*Smallest fix, no wire change.* The replica remembers whether its rows
changed since the last `BucketHashes` it sent (a flag set by
`converge()` and by the hello path's bucket hashes, cleared by any
apply) and ignores a `DiffReady` that arrives when they have; the next
round repairs. The probe and the Go case stop reproducing with it, and
the model confirms it for overlap on an ordered channel and for a
duplicated `BucketHashes`; it does not hold once messages are also lost
and reordered (section 6.3). The complete fix is a round id echoed by
every message of a round (G2), and, independently, a `RunReplica` that
does not start a new round while one is in flight.

### D4. A Relay's upstream position survives a reconnect (new)

*High.* Every `Relay` that has taken a diff loses its upstream position
on `reset()` or restart; the queue replay that follows aborts on the
first update whose old value has moved on, and the relay stays behind
the source until the source's queue no longer covers the rewound
sequence.

*Mechanism.* `Relay::Impl::make_master_config` and `make_replica_config`
(7038–7052) set no `seq_key`, so the Master and the Replica on the same
connection both persist under `"seq"`. The replica writes the source's
sequence; the relay's Master then flushes the rows it just applied and
writes its own, lower sequence over it. `Relay::reset()` calls
`Replica::reset()`, which reads the key back (6456).

*Reproduction.* Probe `relay`: source at 3 after an insert and two
updates; after the relay's handshake the key is `1`; the reconnect
replays from 1, `C(2)` (update v1→v2) meets v3 and aborts
(`changeset_apply: not an error`); the next live changeset is a gap
(`expected 2, got 4`); relay `t=1=v3`, source `t=1=v4`.

*Smallest fix.* Give the relay's two halves distinct keys
(`"relay_upstream_seq"`, `"relay_downstream_seq"`), reading an existing
`"seq"` once for both on first start.

### D5. Rows written to a newly created table reach the replicas (new)

*High.* Any DDL that creates a table, followed by inserts before the
next flush (manual flush, or one `Master::exec` with both statements
under auto-flush), and those rows are in no changeset. A replica that
reconnects by hello never gets them; the first later update of such a
row aborts the live stream.

*Mechanism.* The session attaches the tables scanned at the last rescan
(1798–1816). The rescan happens only inside `emit_pending` when the
fingerprint changed (1746–1749), after the rows were committed. T42's
fix stashes the old session first, which saves rows of old tables only.

*Reproduction.* Probe `newtable`: `emitted=0 master.added=1=updated
replica.added= … state=Live next-update-error="changeset_apply: not an
error"`; probe `newtable-auto` (auto-flush, one `exec`): `emitted=0
master.added=1=new-table-row replica.added= state=Live`. The model finds
it as `f5-schema`.

*Smallest fix.* Attach the session to all tables (`sqlite3session_attach(s,
NULL)`) with a table filter callback (`sqlite3session_table_filter`) that
applies `tracked_tables` plus the rowid-PK check, so a new table is
recorded from its first row; or install an authorizer/`commit_hook`
check that rescans before the first write to an unattached table.

### D6. A changeset for a table the replica lacks is refused, not consumed (new)

*High when combined with D5 or any schema change; medium alone.* The
replica applies the changeset "successfully", advances its sequence and
drops the rows. After it migrates, hello takes the fast path and the
rows never arrive.

*Mechanism.* `sqlite3changeset_apply` skips changes for a table that
does not exist in the target and returns `SQLITE_OK`; `apply_changeset`
(5665–5717) then writes the new sequence. Nothing checks that every
table named in the changeset is tracked locally, although
`handle_diff_ready` does check its deletes (5873–5883).

*Reproduction.* Probe `missing-table`: `changesets=1 apply-error=""
replica-seq-after-apply=1 master-seq=1 replica.added="" master.added=7=seven
state=Live`.

*Smallest fix.* Before applying, walk the changeset's tables
(`sqlite3changeset_op`) and throw `SchemaMismatch` for one the replica
does not track; the caller's resync then migrates and diffs.

### D7. A RowHashes is answered only by the round that asked for it (new)

*Medium.* Needs two overlapping rounds of one replica and the loss of
one best-effort `NeedBuckets`. The master builds the diff from its
current pending ranges and treats any range the old message does not
cover as empty on the replica, so rows the replica has there are never
deleted; the replica ends `Live` at the master's sequence.

*Mechanism.* `handle_row_hashes` (2125–2279) iterates `pending_ranges`
and looks the replica's rows up in whatever entries the message carries;
`handle_bucket_hashes` replaced `pending_ranges` and cleared
`closed_during_diff` (1943, 2120) when the second round began.

*Reproduction.* Probe `stale-rowhashes`: both deletes refused while the
replica was mid-round (`refused=3`, nothing lost in transit), then
`master.t="" replica.t="5000=b" seq m/r=3/3 state=Live`, unchanged after
`reset()` and a hello.

*Smallest fix.* `handle_row_hashes` ignores a `RowHashesMsg` whose
`(table, lo, hi)` entries are not exactly `pending_ranges`.

### D8. A Live replica ignores a duplicated empty NeedBuckets (the cause of T59; first reproduced by the Codex partial's seed replay)

*Medium.* A Live replica moves to `DiffRows` with nothing outstanding
and refuses every changeset (`InvalidState`, no error state, no throw)
until the caller converges again. In the seeded test the harness never
does, because its `converge` waits for every replica to leave
`DiffBuckets`/`DiffRows`; that is the T59 wedge.

*Mechanism.* An empty `NeedBucketsMsg` is accepted in `Live` (5768–5774)
and moves to `DiffRows` (5785). `unpaired_early_diff_ready` only absorbs
one empty `NeedBuckets` per `DiffReady` that arrived before its own
(5761–5767, 6006); a transport duplicate of a `NeedBuckets` whose
`DiffReady` came after it is not covered.

*Reproduction.* The kept seed replay (`repro/seed_20262079.cpp`, pueue
1489): step 5 duplicates `NeedBuckets(0 ranges)` for replica 1, the
first copy and then `DiffReady(0)` complete the round, and the copy,
delivered at step 16, moves the Live replica to `DiffRows` at seq 1;
the master reaches 9. Its third case shows the same on a fresh pair
(`duplicate-empty-NeedBuckets live-before=1 stuck-after=1`). The model
finds the wedge as `f2-dup-mid` under the harness's gate.

*Smallest fix.* A `Live` replica ignores every `NeedBucketsMsg`, empty or
not. A replica starts a round with `converge()`, which leaves `Live`, so
a `NeedBuckets` reaching a `Live` replica answers a round it is not in.
Ignoring only empty ones is not enough: the 1,024-seed test still failed
10 seeds with that form, and passes with this one (section 6.2a).

### D9. A changeset during a diff round never latches Error, whatever the transport forwards (new; T45 regression)

*Medium.* With a transport that sends back everything the replica
returns (as `sync_handshake` does, 7005–7020), the replica's
`ErrorMsg(InvalidState)` for an early changeset reaches the master,
which answers any `ErrorMsg` with `ErrorMsg(InvalidState)`
(2373–2376), and that sets `Error` (6178). The round's `DiffReady` is
then refused ("received DiffReadyMsg in unexpected state"). T45 removed
the latch inside the replica; the round trip puts it back.

*Reproduction.* Probe `echo`: `after-echo=Error after-round=Error
replica.t=` (empty).

*Smallest fix.* The master ignores an `ErrorMsg` from a replica (logs
it) instead of answering it; or the replica returns no message for an
early changeset, since nothing on the master can act on it.

### D10. A DiffReady replayed at the replica's own sequence does not restore old rows (new; found by the 2026-11-21 Codex partial, never reported)

*Medium.* On an exclusive Master (every Peer link) a diff does not
advance the sequence, so two rounds can carry the same sequence. A late
or repeated copy of the first `DiffReady` passes the stale check
(`m.seq < seq`, 5845) and puts old row values back; the sequences stay
equal and the fast path keeps the old values.

*Reproduction.* The kept seed replay's second case (pueue 1489):
`equal-sequence replay older=0 newer=0 matched-before=1
diverged-after=1 final-seq=0 state=4`. Model: `f7-exclusive-dup`.

*Smallest fix.* D3's fix covers it: the replayed `DiffReady` arrives
after the rows changed since the last `BucketHashes`.

### D11. A failed sequence write keeps the changeset (new)

*Medium.* Any `write_seq` failure in `stash_session` (a locked database,
a full disk, an I/O error) loses the changeset: the session was already
restarted and the sequence incremented in memory (1728–1732), and the
throw leaves the changeset in neither the withheld list nor the queue.
The next flush sends nothing for those rows; the next changeset is a
gap for every replica; after a restart the rows are committed and in no
changeset at the persisted sequence, and hello takes the fast path.

*Reproduction.* Probe `u1`, with a second connection holding
`BEGIN IMMEDIATE` during `flush()`: `flush-error="database is locked"
second-flush=0 memory-seq=2 disk-seq=1 after-restart master.t="1=one,2=two"
replica.t="1=one" state=Live`.

*Smallest fix.* In `stash_session`, write the sequence first, then
restart the session, increment, queue and withhold; on a throw nothing
has changed and the next flush retries.

### D12. Every user table with a single INTEGER PRIMARY KEY is tracked (new)

*Low to medium.* `get_tracked_tables` excludes internal tables with
`name NOT LIKE '_sqlpipe_%'`, `'_sqlift_%'` and `'sqlite_%'` (874–878;
the same pattern at 2426). In `LIKE`, `_` matches any one character, so
`sqlite3_cache`, `xsqlpipe_jobs` and similar user tables are silently
not replicated, with no log line and no error.

*Reproduction.* Probe `like`: `replica plain="1=p" sqlite3_cache=""
xsqlpipe_jobs="" (master has one row in each) state=Live`, after a
flush and a full converge.

*Smallest fix.* `LIKE '\_sqlpipe\_%' ESCAPE '\'` (the test fixture
already does this, tests/test_convergence_interleave.cpp 87–92), or
`substr(name, 1, 9) <> '_sqlpipe_'`.

## 8. Design findings

Not defects on their own; each is the reason several defects exist or
survived the tests.

**G1. Equal sequence numbers are trusted as equal data.** Three places
act on a sequence comparison without looking at rows: the hello fast
path (1895, 5735), the duplicate skip (5644), and queue replay, which
`handle_bucket_hashes` prefers to a diff whenever the replica is behind
inside the queue (1977–2002), so even an explicit `converge()` cannot
repair a replica whose rows disagree with its sequence while the queue
covers it (the model: `f1-overlap-queue`, a lasso of replay, abort,
converge, replay; the code: probe `converge-cannot-repair-inside-queue`,
which after D3's divergence and one more write of the same row gets
`live-error="changeset_apply: not an error" converge-failures=3/3 …
master.t="1=b" replica.t="1=a" seq m/r=3/2`). This report has eleven
ways to make the sequence and the rows disagree (D1–D8, D10, D11, and
D12 for whole tables).
*Change:* keep queue replay for hello only, so `converge()` always
compares data, and make the fast path depend on evidence that the
master's rows are covered by its sequence (D1's fix). *Cost:* a
converge against a slightly-behind replica pays a bucket comparison
instead of a replay; the replica already computes its buckets either
way.

**G2. A diff round has no identity.** The wire carries no round id, the
Master keeps one `hs_state`, `pending_ranges` and `closed_during_diff`
for all its replicas (1674, 1691, 1694), and the Replica one state. D3, D7, D8,
D10, T50, T51 and T59 are this one gap seen from different sides. *Change:*
a round id chosen by the replica in `converge()` and echoed by
`NeedBuckets`, `RowHashes` and `DiffReady`; master round state keyed by
replica and round; a replica accepts only its current round. *Cost:*
protocol version 8 for SQLite, every wrapper and the wire corpus. The
local guards in D3, D7 and D8 are a stopgap without a wire change, and
section 6.3 checks them.

**G3. Sequence keys collide by default.** A key is a free string with
defaults that two objects on one connection share: every Peer link
(`"master_seq"`, `"replica_seq"`), and a Relay's two halves (`"seq"`).
Nothing detects a second writer of a key. *Change:* derive the key from
a stable link identity in the config (T54's proposal) and refuse, at
construction, a second live object on the same connection and key (a
process-wide registry keyed by `sqlite3*` and key). *Cost:* a public
config field, a one-time migration of the existing keys, and every
wrapper.

**G4. The seeded convergence test runs in a kinder world than the
documented one.** `World::deliver` (tests/test_convergence_interleave.cpp
254–297) puts a refused message back in the queue, so a changeset
refused during a round is delivered later instead of being lost as a
real transport would lose it; it never forwards a message the replica
returns if it is an `ErrorMsg` (hides D9); `deliver_random`'s "drop"
keeps the packet (nothing is ever lost); and `World::converge` starts a
round only when no replica is mid-round (hides D3, D7 and T50, and is
itself what wedges in T59). *Change:* a mode that really drops
best-effort messages and refused messages, forwards everything, lets
`converge()` overlap, and checks `QuiescentLiveIsExact` after each
step. *Cost:* the test fails until D3, D7 and D8 are fixed.

**G5. Failures become silence.** A stale `DiffReady` during a round is
ignored with an Info log (T52); an early changeset is answered with an
`ErrorMsg` nothing can act on; rows for a missing table are skipped
(D6); an old sequence is skipped without looking at its payload (T54);
a duplicated empty `NeedBuckets` stops the stream without an error
(D8). Each turns a divergence into `Live`, against T41.2's acceptance
("unsupported or incompatible schema states produce actionable errors
rather than apparent health"). *Change:* each of these returns an error
result or throws; the caller's resync is the recovery. *Cost:* more
resyncs on noisy transports; T43's "duplicate is not an error" would be
kept only for a payload equal to the one applied, which needs a
per-sequence digest (section 6.2).

**G6. Two engines implement the protocol separately and disagree.** The
Postgres engine's replica treats a duplicate changeset as a gap
(sqlpipe_pg.cpp 1004–1008), applies a changeset in any state and sets
`Live` (1136–1141), and its master closes the outbox into the queue on
every hello and bucket comparison without sending it to live replicas
(`absorb_outbox`, 817–823, called at 826 and 863). The SQLite fixes of 2026-11-20/21
were not carried over. *Change:* one protocol state machine over a
storage interface (session vs outbox). *Cost:* a large refactor; until
then, a shared conformance suite run against both engines.

**G7. `formal/Convergence.tla` cannot answer the questions the targets
ask of it.** T53 and T54 both say "review … in formal/Convergence.tla",
but that model has no hello, no fast path, no session, no queue of
withheld changesets, no Peer, one replica, and patches that carry the
whole database. *Change:* replace it with `docs/analysis/Replication.tla`
(or move it to `formal/`) and run the `ok-*` set in `make gate`; at one
worker each took between 15 s and 9 min under a load average above
100 here.
*Cost:* TLC (Java) in the owner gate.

## 9. Unconfirmed suspicions

| # | Suspicion | What I tried | Why unconfirmed |
|---|---|---|---|
| U1 | Postgres master: `absorb_outbox` in `handle_hello` and `handle_bucket_hashes` (sqlpipe_pg.cpp 817–823, called at 826 and 863) assigns the next sequence to pending changes and queues them but does not send them; live replicas then see the next `flush()` as a gap | read only | needs a Postgres server; `make gate` starts one in Docker, which the brief's load limit kept me from running |
| U2 | Postgres replica: a duplicate changeset is a gap error (1004–1008), and a changeset is applied in any state and moves the replica to `Live` (1137–1142), so a changeset during a round can end the round early | read only | as U1 |
| U3 | Auto-flush runs only inside `Master::exec` (2323–2335): writes through any other path on the same handle set `flush_pending` but are not sent until the next `Master::exec` or `flush()` | read only | the README describes auto-flush as commit-driven; whether callers write through other paths is a usage question |
| U4 | Go `RunMaster` and `RunReplica` call one native Master or Replica from three goroutines (stream receiver, datagram receiver, flush forwarder or re-converge ticker) with no lock (go/sqlpipe/transport/transport.go 127–206, 215–306); neither the Go wrapper nor `Master::Impl`/`Replica::Impl` synchronise, so a datagram and a stream message handled at once race on the session, `hs_state`, `pending_ranges` and the replica state. `RunPeer` serialises its native calls (342–343) | read: no `sync` in `wrapper.go`, no mutex in the C++ core | the Go race detector does not see C++ memory; a TSan build of the CGo core on darwin/arm64 conflicts with Go's own race runtime, and a stress run would only show a crash by chance |
| U5 | Fan-out through the Go transport: `RunMaster`'s flush forwarder sends `m.Flush()` only on its own link, so one Master shared by several `RunMaster`s delivers each changeset to whichever link flushed first; one Master per link then shares the `"seq"` key unless each sets `SeqKey` (G3) | read only | not run; the transport tests use one Master per link |
| U6 | A Peer's owned and remote table sets are computed once at `start()` (6895–6923); a table created later is in neither and never replicates until both sides reset | read only | not run |

## 10. What was kept from the 2026-11-21 Codex partials

The folder held 41 files and no report or run results. I read all of
them. What I kept, and why:

| File | Verdict | Where it is now |
|---|---|---|
| `seed-20262079.cpp` | **Kept.** Sound: it reuses the shipped test fixture by `#include` and only adds tracing. All three of its cases still reproduce on `d8648a5` (pueue 1489): the seed wedge, the equal-sequence `DiffReady` replay (D10) and the duplicated empty `NeedBuckets` (D8). Its trace is what names the cause of T59 (section 5). | `repro/seed_20262079.cpp`, include path adjusted |
| `LinkSequences.tla`, `RestartRecovery.tla`, `DuplicatePolicy.tla`, `EpochRecovery.tla` and their 20 `.cfg` | **Kept as projections.** Each abstracts one question with atomic delivery; they are sound as far as they go and their conclusions agree with the full model (section 6). They do not model the network, the diff round or the queue, so they cannot show D3, D7, D8 or the queue-replay half of T53. | `kept-2026-11-21/`, unchanged; rerun results in section 6.2 |
| `check-restart-options.py` | Kept to rerun the four projections. One flaw: it does not recognise TLC's "Action property … is violated", so `EpochRecovery-scalar` prints `matched: false` although it fails as intended. Left unchanged. | `kept-2026-11-21/` |
| `DiffProtocol.tla` and 4 `.cfg` | **Redone.** Its one-row-per-bucket and withheld/closed abstraction is right and I reused the idea, but it has no hello path, no queue, no restart, no Peer links, one schema counter, and its configurations were never run. `Replication.tla` replaces it. | — |
| `schema-conflict-probe.cpp` | First case **redone** in `repro/probes.cpp` (`newtable`, D5), which also shows the next update aborting the stream. Second case (an `Omit` callback keeps a replica's own conflicting value) describes `Omit` working as documented under a broken single-writer assumption; not a defect, not kept. | — |
| `SchemaCapture.tla`, `ConflictPolicy.tla`, `check-policies.py` and 6 `.cfg` | **Not kept.** Five-step scripted traces with the outcome written into the transitions; they cannot find anything the script did not already state. | — |

## 11. Coverage

**Read in full.** `dist/sqlpipe.h` (1,300 lines). In `dist/sqlpipe.cpp`:
the SQLite helpers and meta table (1–320, 707–900), `Master::Impl` and
the public Master (1533–2410), `Replica::Impl` and the public Replica
(5504–6520), `Peer`, `sync_handshake` and `Relay` (6586–7150). In
`dist/sqlpipe_pg.cpp`: the Postgres Master and Replica states
(720–1197). `tests/test_convergence_interleave.cpp`. In
`go/sqlpipe/transport/transport.go`: `Link`, `RunMaster`, `RunReplica`
and the start of `RunPeer` (1–380). `formal/Convergence.tla` and its
configuration. Targets T41–T60 in `bullseye.yaml`. The sqlpipe sections
of `/Users/marcelo/master/defect-hunts-2026-11-20.md`. All 41 Codex
partial files. The C++ rule files `cpp.md`, `go.md`, `sql.md`,
`tlaplus.md` (and `python.md`, `bash.md` for the runner).

**Skimmed.** `go/sqlpipe/wrapper.go` (Master and Replica constructors,
to establish that nothing locks), the Go transport tests' fakes, the
README feature list and its TLA+ note, `Makefile`, `scripts/gate.sh`,
`scripts/check-docs.py`, `cvfile`.

**Not reached.** Wire encoding and decoding (320–706) beyond the frame
layout; the hashing and diff helpers (`compute_row_hashes`,
`compute_all_buckets`, `build_insert_patchset`, 900–1532), taken as
correct; `QueryWatch`, `Database`, subscriptions and the prediction API;
the bundled sqlift and sqldeep; the Postgres catalog, trigger and outbox
helpers (`sqlpipe_pg.cpp` 1–720); Swift, Wasm and the C ABI shim; Go
`RunPeer` after line 380 and its lifecycle tests; every test file other
than the interleave test; the fuzz harness. Nothing was run against
Postgres, Swift or Wasm.

**Run conditions.** Every TLC run and build went through Pueue (group
`default`) with one TLC worker. The machine's one-minute load average was
between 75 and 560 throughout. Twice my own jobs overlapped beyond two:
the fixed-copy build and probe run (pueue 1599, about 18 minutes) ran
beside two TLC jobs, and the test-suite job (pueue 1601) started beside
them and was paused at once. Three liveness runs hit the 25-minute cap
and are reported as incomplete with the states they covered.

**Bounds.** Every TLC result holds only at the bounds in its
configuration (section 4): at most two replicas or links, two rows,
three writes, five messages in flight, two losses, one duplicate, two
reconnects, one master restart. A pass is evidence at those bounds, not
a proof.
