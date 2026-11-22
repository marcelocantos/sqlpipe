# Is the sqlpipe replication protocol correct, and under what assumptions?

Analysis of `master` at `d8648a5`, written 2026-11-22/23 on branch
`filler/analysis-2026-11-22`. Read-only: no product code, test or
`bullseye.yaml` is changed. The TLA+ specification, its configurations,
the runner and the C++ reproductions are beside this file in
`docs/analysis/`.

Status: skeleton. Sections marked *pending* are not written yet.

## Answer in brief

*pending*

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
`Reliable` or `BestEffort` (`delivery_for`, header 664–675). The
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
5542–5576); otherwise it calls `on_conflict`, and with no callback (the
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
| I1 | Every committed write to a tracked table is in the master's session, in a withheld or sent changeset, or already on every replica | session attached to every tracked table (1795–1814); `stash_session` keeps closed changesets (1723–1736); T42 stashes before a rescan (1739–1744) | the session is memory: a restart loses unflushed rows (T53); a table created after the last scan is in no session (new-table case); an exclusive diff restarts the session and the diff is then the only copy | violated, reproduced (D1, D4) |
| I2 | A replica at sequence *s* holds the master's rows as of *s*, so equal sequences mean equal data | changeset and diff applied in one transaction with the sequence (5650–5716, 5893–5997) | overlapping rounds of one replica (D2); a stale `RowHashes` (D6); rows for a missing table skipped while the sequence advances (D5); an exclusive diff at an unchanged sequence (D9); T53 | violated, reproduced |
| I3 | No sequence number, in memory or on disk, goes backwards | increments only (1732, 5713, 5996); stale `DiffReady` refused (5845, T44) | two writers of one key: Peer links (T54), Relay's Master and Replica (D3) | violated, reproduced |
| I4 | One sequence number names one changeset | the master increments before it sends | a rewound key reissues old numbers for new rows, and the replica skips them (5644) | violated, reproduced (T54, D3) |
| I5 | Every message of a diff round is answered as part of the round that sent it | nothing: no round id on the wire; one `hs_state`, `pending_ranges`, `closed_during_diff` per Master (1676–1696) | overlapping rounds (D2, D6), duplicated `NeedBuckets` (D7, T59), two replicas at once (T50), late round messages (T51) | violated, reproduced |
| I6 | A Live replica keeps accepting the next changeset until the caller resets it | `unpaired_early_diff_ready` absorbs one late empty `NeedBuckets` per early `DiffReady` (5761–5767, 6006) | a duplicated empty `NeedBuckets` arriving after the round moves it to `DiffRows` with nothing outstanding (D7) | violated, reproduced |
| I7 | A changeset that arrives during a diff round is refused without changing state (T45) | 6139–6147 | a transport that forwards the replica's `ErrorMsg` gets an `ErrorMsg` back from the master (2373–2376), and that latches `Error` (6178) (D8) | violated, reproduced |
| I8 | A changeset apply commits its rows and its sequence together or neither | `BEGIN`/`TxGuard`/`COMMIT` (5650–5716) | — | holds by argument |
| I9 | A diff apply commits rows, deletes and the sequence together, and leaves no foreign key broken | 5893–5997, `foreign_key_check` (5980–5990) | — | holds by argument |
| I10 | The master's persisted sequence is never below a sequence it has sent | `write_seq` runs in `stash_session` before `emit_pending` sends | `write_seq` throwing after the session restarted (1730–1733) loses the changeset and leaves memory ahead of disk | unknown (U1) |
| I11 | Only the owner writes a tracked table | not enforced; Peer ownership negotiation (6713–6759) | a local write on a replica table makes the next changeset conflict and abort | assumption |
| I12 | Equal fingerprints mean the same tracked tables and columns | sqlift structural SHA-256 (743–790) | hash collision only | holds by argument |
| I13 | A replica's row never returns to an older version of itself | stale `DiffReady` refused (5845) | a `DiffReady` replayed at an equal sequence (D9) | violated, reproduced |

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
| `Reconnect(i)`: `reset()` plus `hello()` on a new connection; for a Peer, a new link Master and `last_seq = -1` on both hellos | `Replica::reset` (6429–6458), `Replica::hello` (6037–6049), `Peer::reset`/`start` (6900–6972), 6772, 6788, 6840, 6918 |
| `MasterHello`: schema check, fast path, queue replay, else wait for bucket hashes | `handle_hello` (1861–1933) |
| `MasterBuckets`: queue replay, bucket comparison, "all match" (`DiffReady` now) or `NeedBuckets` | `handle_bucket_hashes` (1935–2123) |
| `MasterRows`: diff of the pending rows against the message, plus every row the session or `closed_during_diff` recorded; exclusive restarts the session, fan-out stashes it | `handle_row_hashes` (2125–2279) |
| `MasterOther`: any other message from a replica is answered with `ErrorMsg(InvalidState)` | 2373–2376 |
| `ReplicaHello`, `ReplicaNeed`, `ReplicaDiff`, `ReplicaChangeset`, `ReplicaError` | 5719–5754, 5756–5839, 5841–6010, 6139–6151 with 5641–5717, 6153–6180 |
| `Classify`/`Aborts`: one changeset entry against the replica's row: apply, already present (omit), not found, conflict; `on_conflict` absent means abort | `sqlite3changeset_apply` handler (5655–5700), `change_already_present` (5544–5576) |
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
  `sqlite3changeset_apply` does (shown by probe `missing-table`, D5).
  Drops and column changes are not modelled.
- *Peer*: each link is one direction, server Master to client Replica;
  the other direction is the same protocol on disjoint tables. The
  replica-side shared key (`replica_seq`) is not modelled; the Relay
  reproduction (D3) is a replica-side rewind.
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
  master's sequence and schema, with nothing in flight to or from it and
  nothing unflushed or withheld at the master, holds exactly the master's
  rows. This is the claim the hello fast path (1895, 5735), the duplicate
  skip (5644) and `SyncStatus::Live` rest on. A violation is a silent
  divergence: a hello takes the fast path and keeps it.
- `NoSilentDiscard` (safety). No changeset is skipped as already applied
  while it carries a change the replica does not hold (T54's acceptance).
- `ReplicaSeqMonotone`, `MasterSeqMonotone` (safety, action properties).
  No sequence goes backwards, in memory or as read back after a restart.
- `RowVersionMonotone` (safety). A replica's row never returns to an
  older version of itself: no committed row value is lost after it
  arrived.
- `Convergence` (liveness). Once writes, restarts and faults stop, every
  replica ends with the master's rows, schema and sequence and keeps
  them.
- `LiveAgain` (liveness). Every replica is `Live` infinitely often.

## 4. Model-checking results

*pending*

## 5. Counterexamples mapped to the code

*pending*

## 6. The T53 and T54 options

*pending*

## 7. Confirmed defects

*pending*

## 8. Design findings

*pending*

## 9. Unconfirmed suspicions

*pending*

## 10. What was kept from the 2026-11-21 Codex partials

The folder held 41 files and no report or run results. I read all of
them. What I kept, and why:

| File | Verdict | Where it is now |
|---|---|---|
| `seed-20262079.cpp` | **Kept.** Sound: it reuses the shipped test fixture by `#include` and only adds tracing. All three of its cases still reproduce on `d8648a5` (pueue 1489): the seed wedge, the equal-sequence `DiffReady` replay (D9) and the duplicated empty `NeedBuckets` (D7). Its trace is what names the cause of T59 (section 5). | `repro/seed_20262079.cpp`, include path adjusted |
| `LinkSequences.tla`, `RestartRecovery.tla`, `DuplicatePolicy.tla`, `EpochRecovery.tla` and their 22 `.cfg` | **Kept as projections.** Each abstracts one question with atomic delivery; they are sound as far as they go and their conclusions agree with the full model (section 6). They do not model the network, the diff round or the queue, so they cannot show D2, D6, D7 or the queue-replay half of T53. | `kept-2026-11-21/`, unchanged; rerun results in section 6 |
| `check-restart-options.py` | Kept to rerun the four projections. | `kept-2026-11-21/` |
| `DiffProtocol.tla` and 4 `.cfg` | **Redone.** Its one-row-per-bucket and withheld/closed abstraction is right and I reused the idea, but it has no hello path, no queue, no restart, no Peer links, one schema counter, and its configurations were never run. `Replication.tla` replaces it. | — |
| `schema-conflict-probe.cpp` | First case **redone** in `repro/probes.cpp` (`newtable`, D4), which also shows the next update aborting the stream. Second case (an `Omit` callback keeps a replica's own conflicting value) describes `Omit` working as documented under a broken single-writer assumption; not a defect, not kept. | — |
| `SchemaCapture.tla`, `ConflictPolicy.tla`, `check-policies.py` and 6 `.cfg` | **Not kept.** Five-step scripted traces with the outcome written into the transitions; they cannot find anything the script did not already state. | — |

## 11. Coverage

*pending*
