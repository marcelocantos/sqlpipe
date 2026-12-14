# State machines lens

**2026-12-14 note:** Baseline below is the 2026-12-06 quality-lens snapshot. Peer
handshake completion is encoded in `machines/peer.yaml` phase (🎯T102, landed
`0c2f12f`); see the Peer row and [machines/peer.yaml:14-20](machines/peer.yaml).
Replica and master sections still describe pre-machgen hand-written handlers
unless refreshed. TLC for Replica, Master, and Peer runs in `make gate`, not
manual-only.

Date: 2026-12-06. Lens version: 1. Product kind: library (protocol handlers). Mode: analysis, no `--apply`. Measurement: by reading. No build, test run, or server.

Applies. sqlpipe is not a stateless CLI. Replica, Master, and Peer each carry a session lifecycle. Relay does not: it forwards to those two.

Numbers below are counts of source lines, not a run. Each one is marked with the file and line that was read. Wrappers under `go/sqlpipe/internal/c/`, `swift/Sources/CSqlpipe/`, and the Wasm shim are copies of `dist/`; they are not separate machines.

## Baseline

Question: is each lifecycle an explicit state machine or reconciler, or scattered flags and handler-local plans?

| Lifecycle | Where state lives | State-bearing fields | Mutation sites (assignments, including the initializer) | Representable vs legal |
|---|---|---|---|---|
| SQLite replica session | [dist/sqlpipe.cpp:5701](dist/sqlpipe.cpp:5701) `Replica::State` (6 values, declared [dist/sqlpipe.h:1018](dist/sqlpipe.h:1018)) | `state` (6) and `unpaired_early_diff_ready` (int, [dist/sqlpipe.cpp:5706](dist/sqlpipe.cpp:5706)). Collapsing the counter to {0, >0} gives 6×2 = 12 combinations. The counter is unbounded, so the true product is not finite. | 19 writes of `state`: [5701](dist/sqlpipe.cpp:5701), [5769](dist/sqlpipe.cpp:5769), [5848](dist/sqlpipe.cpp:5848), [5853](dist/sqlpipe.cpp:5853), [5863](dist/sqlpipe.cpp:5863), [5876](dist/sqlpipe.cpp:5876), [5904](dist/sqlpipe.cpp:5904), [5918](dist/sqlpipe.cpp:5918), [5981](dist/sqlpipe.cpp:5981), [6007](dist/sqlpipe.cpp:6007), [6045](dist/sqlpipe.cpp:6045), [6155](dist/sqlpipe.cpp:6155), [6193](dist/sqlpipe.cpp:6193), [6221](dist/sqlpipe.cpp:6221), [6322](dist/sqlpipe.cpp:6322), [6328](dist/sqlpipe.cpp:6328), [6442](dist/sqlpipe.cpp:6442), [6448](dist/sqlpipe.cpp:6448), [6605](dist/sqlpipe.cpp:6605). Two more copy the Postgres replica: [6243](dist/sqlpipe.cpp:6243), [6590](dist/sqlpipe.cpp:6590). | The phase enum is the designed set (6). The counter is outside it. `reset()` clears it ([6604](dist/sqlpipe.cpp:6604)). `hello()` ([6193](dist/sqlpipe.cpp:6193)) and a resolved schema mismatch ([6322](dist/sqlpipe.cpp:6322)) change phase and leave the counter. Handshake and Init can therefore carry a stale counter. No transition table. |
| Postgres replica session | [dist/sqlpipe_pg.cpp:972](dist/sqlpipe_pg.cpp:972), same 6-value enum | `state` only. No `unpaired_early_diff_ready`. | 15 writes: [972](dist/sqlpipe_pg.cpp:972), [992](dist/sqlpipe_pg.cpp:992), [999](dist/sqlpipe_pg.cpp:999), [1034](dist/sqlpipe_pg.cpp:1034), [1039](dist/sqlpipe_pg.cpp:1039), [1044](dist/sqlpipe_pg.cpp:1044), [1048](dist/sqlpipe_pg.cpp:1048), [1066](dist/sqlpipe_pg.cpp:1066), [1070](dist/sqlpipe_pg.cpp:1070), [1111](dist/sqlpipe_pg.cpp:1111), [1151](dist/sqlpipe_pg.cpp:1151), [1161](dist/sqlpipe_pg.cpp:1161), [1166](dist/sqlpipe_pg.cpp:1166), [1204](dist/sqlpipe_pg.cpp:1204), [1207](dist/sqlpipe_pg.cpp:1207). | 6 representable, 6 named. The handlers do not implement the SQLite table. See "Reported, not proposed". |
| SQLite master diff handshake | [dist/sqlpipe.cpp:1802](dist/sqlpipe.cpp:1802) `HSState` (Idle, WaitBucketHashes, WaitRowHashes, Live) | `hs_state` (4) and whether `pending_ranges` is empty ([1805](dist/sqlpipe.cpp:1805)). Product 8. Also `flush_pending` and `in_auto_flush` ([1818](dist/sqlpipe.cpp:1818)), a reentrancy pair, not this lifecycle. | 8 writes of `hs_state`: [1802](dist/sqlpipe.cpp:1802), [2007](dist/sqlpipe.cpp:2007), [2033](dist/sqlpipe.cpp:2033), [2041](dist/sqlpipe.cpp:2041), [2111](dist/sqlpipe.cpp:2111), [2224](dist/sqlpipe.cpp:2224), [2231](dist/sqlpipe.cpp:2231), [2386](dist/sqlpipe.cpp:2386). Idle is never written again. | 4 phases are the design. `HSState` is not the acceptance gate: bucket hashes are accepted in any phase ([2046](dist/sqlpipe.cpp:2046)), and row hashes are gated on `pending_ranges.empty()` ([2241](dist/sqlpipe.cpp:2241)). `handle_bucket_hashes` clears `pending_ranges` before the version and schema checks ([2054](dist/sqlpipe.cpp:2054), return at [2059](dist/sqlpipe.cpp:2059)). A rejected bucket message can leave `WaitRowHashes` with an empty range list. That pair is representable and not a named state. |
| Postgres master diff handshake | [dist/sqlpipe_pg.cpp:733](dist/sqlpipe_pg.cpp:733), same 4 `HSState` values | `hs_state` and `pending_ranges` | 7 writes: [733](dist/sqlpipe_pg.cpp:733), [840](dist/sqlpipe_pg.cpp:840), [856](dist/sqlpipe_pg.cpp:856), [860](dist/sqlpipe_pg.cpp:860), [901](dist/sqlpipe_pg.cpp:901), [905](dist/sqlpipe_pg.cpp:905), [943](dist/sqlpipe_pg.cpp:943). | `handle_row_hashes` does not require `pending_ranges` ([909](dist/sqlpipe_pg.cpp:909)) and still sets Live ([943](dist/sqlpipe_pg.cpp:943)). Reported, not proposed. |
| Peer session | Generated `machine::PeerState` (12 values, [machines/peer.yaml:23-35](machines/peer.yaml)); stored at [dist/sqlpipe.cpp:11655](dist/sqlpipe.cpp:11655). Public API `Peer::State` (5 values, [dist/sqlpipe.h:1178](dist/sqlpipe.h:1178)) via `public_state()` ([11658-11680](dist/sqlpipe.cpp:11658)). | Handshake completion is which phase we are in, not a separate boolean pair ([machines/peer.yaml:14-20](machines/peer.yaml)). Twelve private phases project onto five public values (`Negotiating*` → Negotiating, `Diffing*` → Diffing, `Error*` → Error). | `machine::peer_step` from YAML; executor runs effects and assigns `state` ([11648-11656](dist/sqlpipe.cpp:11648)). Inner Master and Replica remain their own machines. | Twelve named phases are the designed set; callers see five. Live requires both inner handshakes since roles were created (`formal/Peer.tla`; 🎯T102 landed). |
| Prediction sandbox (on Replica) | [dist/sqlpipe.cpp:5713](dist/sqlpipe.cpp:5713) `PredictionState` {None, Drafting, Committed} | enum (3) and `prediction_queue` empty or not ([5716](dist/sqlpipe.cpp:5716)). Product 6. | 11 writes: [5713](dist/sqlpipe.cpp:5713), [6240](dist/sqlpipe.cpp:6240), [6271](dist/sqlpipe.cpp:6271), [6397](dist/sqlpipe.cpp:6397), [6501](dist/sqlpipe.cpp:6501), [6516](dist/sqlpipe.cpp:6516), [6526](dist/sqlpipe.cpp:6526), [6541](dist/sqlpipe.cpp:6541), [6551](dist/sqlpipe.cpp:6551), [6586](dist/sqlpipe.cpp:6586), [6600](dist/sqlpipe.cpp:6600). | 5 legal: every pair except None with a non-empty queue. `begin_prediction` rejects that pair ([6511](dist/sqlpipe.cpp:6511)). Already one enum. Not a candidate. |
| QueryWatch subscription | [dist/sqlpipe.cpp:4672](dist/sqlpipe.cpp:4672) `pending_new` | membership in `pending_new` plus `result_hash` ([4664](dist/sqlpipe.cpp:4664)) | subscribe inserts ([4970](dist/sqlpipe.cpp:4970)); evaluate clears the whole set after a successful batch ([4892](dist/sqlpipe.cpp:4892)); unsubscribe erases one id ([4988](dist/sqlpipe.cpp:4988)) | One pending bit per subscription. A failed evaluate leaves the id pending ([4888](dist/sqlpipe.cpp:4888)). Not flag soup. |
| Go link runners | [go/sqlpipe/transport/transport.go](go/sqlpipe/transport/transport.go) | No private phase enum. They call the C++ `State()`. | `RunReplica` converges on a timer until Live ([261](go/sqlpipe/transport/transport.go:261)). `RunPeer` is one loop ([418](go/sqlpipe/transport/transport.go:418)). | The runners are not a second machine. `RunMaster` and `RunReplica` call into one native object from more than one goroutine. See candidates. |

`SyncStatus` is a projection of `Replica::State` / `Peer::State`, not another machine ([dist/sqlpipe.cpp:6623](dist/sqlpipe.cpp:6623), [7157](dist/sqlpipe.cpp:7157)). `DiffPhase` is a progress callback argument ([dist/sqlpipe.h:307](dist/sqlpipe.h:307)), not stored.

Relay ([dist/sqlpipe.cpp:7215](dist/sqlpipe.cpp:7215)) has sinks and two sequence keys and no phase field. `reset` resets the inner replica only ([7302](dist/sqlpipe.cpp:7302)).

Go `Replica.State` / `Peer.State` and Swift `PeerState` forward the C++ enum. They are not separate lifecycles.

### Transition coverage, by reading the tests

SQLite replica dispatch distinguishes 13 event classes: `hello()`, `converge()`, `reset()`, `HelloMsg`, empty `NeedBucketsMsg`, non-empty `NeedBucketsMsg`, `DiffReadyMsg` with `seq < current`, `DiffReadyMsg` otherwise, `ChangesetMsg`, schema-mismatch `ErrorMsg` that resolves, other `ErrorMsg`, an unexpected tag, and an apply failure inside changeset or diff. Times 6 phases = 78 cells. There is no table test. Destination state is asserted for these cells:

| Cell | Assertion |
|---|---|
| Init → `hello()` → Handshake | [tests/test_replica.cpp:276](tests/test_replica.cpp:276) |
| Handshake → matching `HelloMsg` → DiffBuckets | [tests/test_replica.cpp:287](tests/test_replica.cpp:287) |
| DiffBuckets → empty `NeedBucketsMsg` → DiffRows | [tests/test_replica.cpp:294](tests/test_replica.cpp:294) |
| DiffRows → `DiffReadyMsg` → Live | [tests/test_replica.cpp:298](tests/test_replica.cpp:298) |
| Handshake → fast-reconnect `HelloMsg` → Live | [tests/test_diff_sync.cpp:567](tests/test_diff_sync.cpp:567) |
| Live → `reset()` → Init | [tests/test_integration.cpp:393](tests/test_integration.cpp:393) |
| Handshake → resolved schema mismatch → Init | [tests/test_diff_sync.cpp:493](tests/test_diff_sync.cpp:493) |
| after reset, resolved schema mismatch → Init | [tests/test_diff_sync.cpp:530](tests/test_diff_sync.cpp:530) |
| DiffBuckets or DiffRows → stale `DiffReadyMsg` → Error | [tests/test_diff_sync.cpp:315](tests/test_diff_sync.cpp:315) |
| Live → stale `DiffReadyMsg` → Live | [tests/test_diff_sync.cpp:310](tests/test_diff_sync.cpp:310) |
| Live → empty `NeedBucketsMsg` after that → Live | [tests/test_diff_sync.cpp:313](tests/test_diff_sync.cpp:313) |
| Live → changeset apply failure → Error | [tests/test_replica.cpp:440](tests/test_replica.cpp:440) |
| DiffBuckets → `ChangesetMsg` → stay DiffBuckets | [tests/test_diff_sync.cpp:1250](tests/test_diff_sync.cpp:1250) |
| Live → `converge()` → DiffBuckets | [tests/test_diff_sync.cpp:1248](tests/test_diff_sync.cpp:1248) |
| Live → sequence gap → stay Live | [tests/test_fault_suite.cpp:430](tests/test_fault_suite.cpp:430) |
| Live → stale `DiffReadyMsg` then empty `NeedBucketsMsg` → Live | [tests/test_diff_sync.cpp:990](tests/test_diff_sync.cpp:990) |
| Live → duplicate empty `NeedBucketsMsg` → Live | [tests/test_diff_sync.cpp:1020](tests/test_diff_sync.cpp:1020) |

That is 18 asserted cells of 78, by reading (17 rows; the stale-DiffReady row covers both DiffBuckets and DiffRows). The other 61 are not pinned as a matrix. `handle_message` and `handle_messages` each contain a copy of the visit ([6278](dist/sqlpipe.cpp:6278), [6404](dist/sqlpipe.cpp:6404)). Several cases above run both copies (`batch` subcases in [tests/test_replica.cpp:417](tests/test_replica.cpp:417) and [tests/test_diff_sync.cpp:260](tests/test_diff_sync.cpp:260)). The copies already differ after the transition: the single-message path can notify with the changeset ([6346](dist/sqlpipe.cpp:6346)); the batch path notifies by table only ([6472](dist/sqlpipe.cpp:6472)).

Master `HSState` is private and has no reader in tests. Coverage of that machine is indirect, through the messages `handle_message` returns.

Peer tests assert Init ([tests/test_peer.cpp:461](tests/test_peer.cpp:461)), Negotiating ([92](tests/test_peer.cpp:92)), Live ([127](tests/test_peer.cpp:127)), and Error ([156](tests/test_peer.cpp:156)). No test asserts `Peer::State::Diffing`. Since 🎯T102, handshake progress is private phase only (`tests/test_peer.cpp:935` ratchets inner handshakes via public `state()`).

Prediction tests drive begin, commit, end, and rollback by effect ([tests/test_prediction_queue.cpp](tests/test_prediction_queue.cpp), [tests/test_integration.cpp:740](tests/test_integration.cpp:740)). The enum is private, so those tests are not a (state, event) table.

Postgres replica tests assert Live and the stale-`DiffReadyMsg` matrix for DiffBuckets, DiffRows, and Live ([tests/test_postgres_sync.cpp:184](tests/test_postgres_sync.cpp:184)). They do not assert the cells the SQLite machine rejects and the Postgres machine does not (see below).

### Lifecycle bug history, by reading `git log`

Subjects on this history that fix a stuck phase, a double apply, a latch, or a handshake flag. Not a census of every commit:

- `5f4395d` Keep a live replica applying after an early DiffReady.
- `e4f4370` Do not latch Error when a changeset arrives during converge.
- `d84d144` Ignore a DiffReady older than the replica sequence.
- `f8996af` Ignore a stale DiffReady only while the replica is Live.
- `aa69370` Leave Live after refusing a stale DiffReady.
- `bf469f4` Fail active diff rounds on a lower sequence reply.
- `41b67a7` Ignore a duplicate empty NeedBuckets once the round is Live.
- `f01a9b2` Fail stale diff rounds visibly and ignore completed-round duplicates.
- `1bacd20` Leave the replica in Error when changeset or diff apply fails.
- `88e592c` Carry rows flushed during a diff round trip into the diff.
- `bbb4060` Send a diff at the sequence of the changeset it overlaps.
- `6631235` Clear pending state on new convergence round.
- `653ede7` Keep handshake writes from applying twice.
- `468b444` Peer: a write committed mid-handshake crosses the link exactly once.
- `4ecf45f` Surface a schema mismatch as peer Error and a thrown handshake.
- `b31ca6b` Fix subscriptions not firing after diff sync.
- `a93eeca` Reject changeset with seq gap.
- `f8601ec` fix(query-watch): preserve runtime failures and retry state.

Eighteen commits, by reading `git log`. The repeated theme is round identity that does not live in the phase enum (`unpaired_early_diff_ready`, `pending_ranges`; peer handshake was a second axis until 🎯T102 folded it into phase).

`formal/Convergence.tla` is a two-party model of row sets over a two-flag lossy channel ([formal/Convergence.tla:23](formal/Convergence.tla:23)). It has no Handshake, DiffBuckets, DiffRows, Live, Error, peer role, or reordered NeedBuckets against DiffReady. `formal/Convergence.cfg` checks `Safety` and `Convergence` only. Multi-party session TLC (`Sync.tla`, `Peer.tla`, generated `*Machine.tla`) runs in `make gate`; `Convergence.tla` remains a manual abstract model.

## Rank

Share is structural, not a profile. Rank is by how much of the bug history and the representable-state excess sits on that lifecycle.

1. SQLite replica and master session machines. Eighteen history commits, 78 replica cells with 18 asserted, master phase not readable by tests, two copies of the replica visit.
2. Peer private phase (12 values, five public). `Diffing` never asserted at the public API; three history commits are peer handshake bugs (`653ede7`, `468b444`, `4ecf45f`). 🎯T102 removed the separate handshake booleans.
3. Go `RunMaster` / `RunReplica` call one native object from the stream goroutine, the datagram goroutine, and (replica) the re-converge goroutine, with no lock. `RunPeer` already serializes.

## Targets to file

Wire the ratchet into `cv test`. `make gate` already runs that suite ([Makefile:19](Makefile:19)).

### 1. Characterisation ratchet for the session machines

Mechanical. First target. The others depend on it.

Acceptance: a doctest table, in the suite `cv test` runs, drives today's SQLite replica through every (phase, event-class) cell the handlers implement, including rejections and stays, and records the resulting `state()`, the error code when one is returned, and whether `seq` moves. A second table records today's master replies for Hello, BucketHashes, and RowHashes, including a BucketHashes that fails version or schema check while a row-hash round is open (`pending_ranges` cleared first). A third table records today's peer public `state()` for start, ownership reject, both-sides live, schema-mismatch error, and `reset`. Postgres replica and Postgres master get their own tables, pinned to what those handlers do now, not to the SQLite tables. The test fails when a recorded cell changes. Before numbers, from this record: replica 19 phase writes and 6×13 cells; master 8 `HSState` writes; peer 20 representable triples. No tolerance: a cell is equal or it is a new commit.

### 2. One replica transition function

Mechanical. Depends on target 1.

`Replica::handle_message` and `Replica::handle_messages` each own a copy of the phase visit ([dist/sqlpipe.cpp:6278](dist/sqlpipe.cpp:6278), [6404](dist/sqlpipe.cpp:6404)). Acceptance: one function performs the phase change for both entry points. The characterisation cells do not move. The notify difference stays: single-message delivery may pass the changeset into `QueryWatch::notify` ([6346](dist/sqlpipe.cpp:6346)); batch delivery notifies by affected table only ([6472](dist/sqlpipe.cpp:6472)). Collapsing that difference is out of scope.

### 3. Peer phase carries the two handshake flags — **achieved (🎯T102, `0c2f12f`)**

Handshake completion lives in `machine::PeerState` from [machines/peer.yaml](machines/peer.yaml); see baseline Peer row above.

### 4. TLA+ model of the multi-party session

Design. Owner decision required. Depends on target 1 only as the thing the model must be able to disagree with on purpose.

Evidence: the eighteen commits above, and [formal/Convergence.tla](formal/Convergence.tla), which does not mention the phases those commits keep repairing. The protocol is two parties on one link, and peer is two directions at once. Acceptance, if the owner wants it: a model whose variables include replica phase, master handshake phase, and the in-flight NeedBuckets / DiffReady / changeset messages, with loss and reorder. It must be able to state the properties the commits already enforce (a stale DiffReady during DiffBuckets or DiffRows fails the round; an empty NeedBuckets after a finished round does not enter DiffRows; a changeset during DiffBuckets does not latch Error). `Sync.tla` and generated machine models already run in `make gate`; this target is about extending coverage beyond `Convergence.tla`. This target does not change the wire.

### 5. One owner for RunMaster and RunReplica

Design. Owner decision required.

`RunPeer` takes a lock and handles the peer from one loop ([go/sqlpipe/transport/transport.go:337](go/sqlpipe/transport/transport.go:337), [440](go/sqlpipe/transport/transport.go:440)). `RunMaster` calls `HandleMessage` from the stream goroutine and the datagram goroutine and `Flush` from a third ([141](go/sqlpipe/transport/transport.go:141), [157](go/sqlpipe/transport/transport.go:157), [170](go/sqlpipe/transport/transport.go:170), [191](go/sqlpipe/transport/transport.go:191)). `RunReplica` adds `Converge` on a timer ([239](go/sqlpipe/transport/transport.go:239), [276](go/sqlpipe/transport/transport.go:276)). No mutex on those two runners. Acceptance, if the owner wants it: native calls for one master or one replica on a link happen on one goroutine, or under one mutex, in the same shape as `RunPeer`. The wire bytes do not change. A test that runs both channels at once and checks the replica still reaches Live belongs in `go test` for this package.

Mechanical: 2 open (targets 1–2); target 3 achieved. Design: 2 (targets 4–5).

## Filed

Filed 2026-12-06 through bullseye, each candidate depending on the ratchet.

- 🎯T100 — ratchet (mechanical). Characterisation tables in `cv test`.
- 🎯T101 — candidate 2 (mechanical). One replica transition function.
- 🎯T102 — candidate 3 (mechanical). **Achieved** — peer phase carries handshake completion (`0c2f12f`).
- 🎯T104 — candidate 4 (design). TLA+ model of the multi-party session.
- 🎯T103 — candidate 5 (design). One owner for `RunMaster` and `RunReplica`.

Linked, not refiled: 🎯T36 already serializes `RunPeer`. 🎯T7 is explicit `PeerRole`. 🎯T54 is independent peer sequences. 🎯T69 is honesty of the existing abstract `Convergence.tla` row model. 🎯T50 and 🎯T51 own overlapping diff rounds; the skipped cases at `tests/test_diff_sync.cpp:113` and `:160` stay theirs. Nothing that changes the wire was filed. Postgres handlers stay pinned to what they do now.

## Reported, not proposed

The wire format, message vocabulary, and which message is legal in which phase stay as they are. Auth is the server `ApproveOwnershipCallback` ([dist/sqlpipe.h:1045](dist/sqlpipe.h:1045)). Reject sets `Peer::State::Error` and returns `OwnershipRejected` ([dist/sqlpipe.cpp:6900](dist/sqlpipe.cpp:6900)). Tested at [tests/test_peer.cpp:156](tests/test_peer.cpp:156). No change proposed.

Postgres is a second implementation of the same enums, not the same transition function:

- SQLite `handle_diff_ready` rejects a phase outside DiffRows, DiffBuckets, and Live ([dist/sqlpipe.cpp:6004](dist/sqlpipe.cpp:6004)). Postgres applies and then sets Live, with no such rejection ([dist/sqlpipe_pg.cpp:1107](dist/sqlpipe_pg.cpp:1107)).
- SQLite `ChangesetMsg` outside Live returns `InvalidState` and leaves the phase ([dist/sqlpipe.cpp:6294](dist/sqlpipe.cpp:6294)). Postgres `handle_changeset` applies and sets Live from whatever phase it was in ([dist/sqlpipe_pg.cpp:1158](dist/sqlpipe_pg.cpp:1158)).
- SQLite counts a `DiffReadyMsg` that arrived before its empty `NeedBucketsMsg` ([dist/sqlpipe.cpp:5706](dist/sqlpipe.cpp:5706), [6156](dist/sqlpipe.cpp:6156)). Postgres ignores an empty `NeedBucketsMsg` only while already Live ([dist/sqlpipe_pg.cpp:1059](dist/sqlpipe_pg.cpp:1059)).
- SQLite row hashes require `pending_ranges` ([dist/sqlpipe.cpp:2241](dist/sqlpipe.cpp:2241)). Postgres does not ([dist/sqlpipe_pg.cpp:909](dist/sqlpipe_pg.cpp:909)).

Target 1 pins both. Nothing here proposes making them match.

Master `HSState` can diverge from `pending_ranges` because a failed bucket message clears the ranges first ([dist/sqlpipe.cpp:2054](dist/sqlpipe.cpp:2054)). Changing that changes which later `RowHashesMsg` is accepted. Recorded in the master characterisation table. Not proposed as a behavior change.

## Not findings

- `flush_pending` and `in_auto_flush` ([dist/sqlpipe.cpp:1818](dist/sqlpipe.cpp:1818)). The commit hook refuses to set `flush_pending` while `in_auto_flush` is set ([1823](dist/sqlpipe.cpp:1823)). Two booleans for one reentrancy protocol, not a job lifecycle.
- Prediction is already a 3-value enum with a guarded queue.
- QueryWatch's `pending_new` is one bit per subscription.
- Relay has no phase of its own.
- `SyncStatus` and `DiffPhase` are views, not stored machines.
- Database open and migration are a linear script the caller reruns. Not a standing reconciler.

## Seen, not examined

Write amplification, steady-state memory, schema fingerprinting, the subscription bytecode VM, LZ4 framing, and the skipped overlapping-round cases `T50` and `T51` ([tests/test_diff_sync.cpp:113](tests/test_diff_sync.cpp:113), [160](tests/test_diff_sync.cpp:160)). Those two tests are marked `doctest::skip()` and were not treated as coverage.

## Skipped

No process was run, by instruction. There is no run-to-run spread. The ratchet tolerance is equality of recorded cells, which does not need a spread.
