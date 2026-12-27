# sqlpipe

Streaming replication protocol for SQLite. Two-file C++ library:
`dist/sqlpipe.h` (public API) and `dist/sqlpipe.cpp` (implementation,
with sqlift + sqldeep bundled in). C++23. Apache 2.0.

Outgoing protocol methods return `OutMessage` (`msg` + `delivery` hint),
not bare `Message`. `serialize` / `handle_message` take the inner
`Message`. Do not copy snippets that treat `flush()` as `vector<Message>`.

## Design stance: shared state, not a message queue

The canonical statement is [docs/principles.md](docs/principles.md); read it
before designing anything on sqlpipe. In short: sqlpipe is shared,
converging state, not a transport for messages. Rows are keyed by stable
identity, never by list position. Convergence of the replicas is the
delivery, so acks, retries, backoff and outbox tables usually do not
belong. The schema models the domain's facts, independent of any one flow.
A genuine queue (an ordered command log) is the exception, and the design
should say so. Upgrades and restarts never wait for idle: state
lives in sqlpipe, and anything an upgrade would lose is a gap in the state. This is about applications built on sqlpipe: the library's
own wire protocol still has acks and a changeset queue (below).

Every public header and every document here points to that file, and
`scripts/check-principles.py`, run by the gate, fails when one does not. A
new header, doc or example gets the pointer in the same commit.

## Build

```sh
make gate   # owner oracle: see "Tests" below for its stages
cv test-sanitize  # the C++ suite under ASan + UBSan, in parallel parts (scripts/test-sanitize.py)
cv test     # C++ doctest suite (tests/test_*.cpp)
cv wasm     # Wasm module (requires emscripten)
cv clean    # remove build/
cv fuzz     # libFuzzer: the decoder and the handlers (tests/fuzz_*.cpp); owner-gated
```

Build system is [cv](https://github.com/marcelocantos/cv) (`cvfile`).
Requires C++23, Docker, and govulncheck for the owner gate. Fuzz needs
a compiler with libFuzzer (Homebrew LLVM on macOS; clang++ on Linux).
SQLite is compiled with `-DSQLITE_ENABLE_SESSION
-DSQLITE_ENABLE_PREUPDATE_HOOK` (set in the cvfile). The cvfile builds at `-O1`:
unoptimised, the suite took eight times as long to run.

`cv example` runs a handshake and live insert/update/delete, checks final
convergence, and runs in the owner gate. Fuzz runs two harnesses, 60 seconds each, on an
instrumented core: the decoder, and the handlers after a real handshake
(with SQLite instrumented too). One allocation past 128 MiB or an input
that takes 10 seconds is a finding. `scripts/run-tlc.sh` model-checks the session
machines and runs in the owner gate (Java required; it fetches a pinned
`tla2tools.jar`). A pass is reused when every input to it is byte-identical to
one already recorded (see "TLC reuse" below); `SQLPIPE_GATE_FORCE=1 make gate`
(or `make gate-full`) runs every check again.

Logging is `SQLPIPE_LOG` → `LogCallback`.

### Go wrapper

```sh
cd go/sqlpipe
GOWORK=off go test ./...
```

Self-contained CGo module: vendored SQLite with session/preupdate flags.
`go.mod` names a `toolchain`, so the gate's tests and `govulncheck` run
on that Go release whatever the machine has installed. When the scan
reports a standard-library advisory fixed in a later release, raise that
line (`go mod edit -toolchain=goX.Y.Z`); it does not bind consumers.
Sources live in `go/sqlpipe/internal/c/` so `go get` works standalone.
Go retains `Serialize`/`Deserialize` for transport, ratcheted against a
native-generated corpus in `testdata/wire.json`; both use vendored LZ4.

`transport/` is the `Transport` interface and `Link` (stream plus datagram
channels, for QUIC-like stacks). Each `Link` runner (`RunMaster`,
`RunReplica`, `RunPeer`) makes every native call from its own loop under
`Link.OwnerLock`; the receiver goroutines only read. `transport/ws` is the one concrete
transport: `ws.Server` serves a Master to many replicas and makes every
call into it under its own lock (`Server.Flush`, not `Master.Flush`;
`Server.Close` before `Master.Close`), and `ws.Client` keeps a Replica
connected, redialling with backoff and converging on every connect.
`ws.Server.View` gives each connection its own `MasterView` (scoped
replication). Its tests run over a real socket. It adds the module's second dependency,
`github.com/coder/websocket`.

When the core or bundled dependencies change, run `scripts/bundle-deps.sh`.
All wrapper copies (including the Swift C shim and vendored libraries) are
managed by `scripts/sync-wrappers.py`; `--check` fails on drift without writing.
The owner gate runs that check. The Swift C shim is a known include-path
transform of the Go shim. Swift's public headers live under `include/`.

### Swift wrapper

```sh
swift test
```

SPM package: `CSqlpipe` (C/C++) + `Sqlpipe` (Swift). The manifest is
`Package.swift` at the repository root, where SwiftPM looks for a
dependency's manifest; the sources are under `swift/`. It must not use
`unsafeFlags`, which SwiftPM refuses in a versioned dependency:
`scripts/check-swift-package.sh` builds an empty package against a clean
clone of HEAD by URL and version, and runs in the gate. `SyncPeer` is
bidirectional sync; `TruthReplica` is the prediction-capable replica.
`make gate` runs `swift test`; a machine without `swift` must name the
skip (`SQLPIPE_GATE_SKIP=swift`). Tests cover independent
peer log contexts and a native peer handshake followed by live insertion.

### Version strings

When bumping the version, update all of these:

1. `dist/sqlpipe.h` — `SQLPIPE_VERSION` + `_MAJOR`/`_MINOR`/`_PATCH`
2. `go/sqlpipe/types.go` — `Version` + `VersionMajor`/`VersionMinor`/`VersionPatch`
3. `web/package.json` — `"version"`
4. `STABILITY.md` — snapshot line + version macro table

After tagging the release, also create the Go module subdirectory tag:

```sh
git tag go/sqlpipe/v<VERSION> v<VERSION>
git push origin go/sqlpipe/v<VERSION>
```

Required for `go get github.com/marcelocantos/sqlpipe/go/sqlpipe@v<VERSION>`
(subdirectory modules need path-prefixed tags).

The npm package is part of the release, in two steps. A failure in
either fails the release:

```sh
make publish-npm-preflight VERSION=<VERSION>  # before `gh release create`
make publish-npm VERSION=<VERSION>            # after it
```

`VERSION` has no leading `v` and must be given on the command line.
The `/release` skill runs both, as its steps 3a and 6a.

`scripts/publish-npm.py` holds to one rule: nothing ambient reaches the
registry. It builds `@marcelocantos/sqlpipe` in a fresh checkout of the
commit that origin's tag `v<VERSION>` names, with tools that are handed a
short allowed list of environment variables and with npm reading only the
configuration the script writes. The environment (`NPM_CONFIG_*`, `GIT_*`,
`NODE_OPTIONS`), local tags, and the working tree with its ignored build
output therefore cannot change what is published or where it goes. A dirty
working tree neither blocks a publish nor leaks into one. It trusts `PATH`,
`HOME`, itself, and this checkout's `origin` remote. It does not trust
`TMPDIR`: the tools get a temporary directory the run made for itself.

npm also finds configuration on its own: an `.npmrc` beside the nearest
`package.json` or workspace root above where it runs, the user's and the
machine's npmrc, and the package's `publishConfig`. The script's arguments
shut those out, and it does not take that on trust. Before each npm
command that uses the network it asks the installed npm what those
arguments resolve to (`npm config list`), and refuses unless every setting
comes from npm's built-in file, the arguments, or the file the script
wrote, and the registry, proxy and certificate settings are the expected
ones. A package whose `publishConfig` sets anything but `access` is
refused, in the preflight and again in the tarball. When changing an npm argument here, prove it against the real
npm, not against the tests' stand-in. What that question cannot see is
what node reads straight from the environment (`NODE_EXTRA_CA_CERTS`,
`NODE_OPTIONS`); the allowed list is the only thing that keeps those out,
so do not widen it.

The tarball that `scripts/check-npm-package.sh` installed and ran is the
file that is published. Success is the registry listing the version, read
back after `npm publish`; a registry that already lists it is success too,
so a retry after a partial release does not publish again. The preflight
checks the tip of origin's default branch, which is what the release will
tag: its version strings, the tools, and the keychain item.

The token is the macOS keychain item `sqlpipe-npm-publish` (account
`marcelocantos`), limited to that package. It is read after the package
has been built and checked, given to `npm publish` alone, and never
written to a file, an argument or the output.

`scripts/tests/test_publish_npm.py` holds each of these as a test and runs
in the gate: against a stand-in build always, and against the real build
in the wasm stage. Only the registry, the keychain and (in the first case)
the build are stood in. npm's configuration never is: each npm call is
resolved by the installed npm's own loader, so the tests need node and npm.

Releases go through the `/release` skill; do not hand-roll.

### Wasm (browser)

```sh
cv wasm
cd web && ./node_modules/.bin/tsc && node dist/test/smoke.test.js
```

**Reduced surface:** no prediction API. All bindings share HandleResult
framing: `[u32 count][[serialized msg][u8 delivery]]…`. Rebuild Wasm and
TS together. Smoke covers handshake + live insert + QueryWatch + converge
+ scoped replication. Every Wasm object is compiled with `-fexceptions`
(`wasm_cxxflags`): without it Emscripten drops the shim's catch blocks and
a native error reaches JavaScript as a `CppException`, not a
`SqlpipeError`. The smoke test requires a `SqlpipeError`.

`cv wasm` links the module twice: `build/wasm/sqlpipe.js` for a script
tag (the demos), and `web/dist/sqlpipe.mjs`, an ES module that ships in
the npm package and is what `createSqlpipe()` imports by default.
`scripts/check-npm-package.sh` packs `web/`, installs the tarball in an
empty project and runs `web/test-package.mjs` against it; the gate runs it.

Native and Wasm builds link the patched deepparser sources in
`go/sqlpipe/internal/c/deepparser`, refreshed by `scripts/bundle-deps.sh`.

## Dependencies

- **SQLite3** — `vendor/src/sqlite3.c` + `vendor/include/sqlite3.h`
- **LZ4** — `vendor/src/lz4.c` + `vendor/include/lz4.h`
- **sqlift** — submodule `vendor/github.com/marcelocantos/sqlift` (bundled into dist)
- **sqldeep** — submodule `vendor/github.com/marcelocantos/sqldeep` (bundled into dist)
- **deepparser** — submodule `vendor/github.com/marcelocantos/deepparser` (patched during bundling and linked separately)
- **doctest** — `vendor/include/doctest.h` (test only)
- **nlohmann/json** — `vendor/include/nlohmann/json.hpp`

Logging uses callbacks.

## Architecture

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

### State machines

The session and notification lifecycles are generated. Each machine is defined
once in `machines/<name>.yaml` (states, events, guards, variable updates,
effects with outcomes, emitted commands), and `tools/machgen` generates
from it the C++ step function in `dist/sqlpipe.cpp` (between the
`GENERATED SESSION MACHINES` markers) and the TLA+ model in `formal/`.
The method is pigeon's (`docs/formal-state-machines.md` there).

- **To change what a session does in some state, edit the YAML and run
  `cd tools/machgen && GOWORK=off go run . --root ../..`.** Never edit
  the generated section, and never add a session decision to the
  executor. The gate fails when the generated code is stale.
- The machine is pure: `(state, vars, event, msg) -> (state', vars',
  commands)`. It never touches the database. A transition that depends
  on a database operation names an `effect`; the executor runs it and
  its outcome picks the branch.
- The executor (`Replica::Impl::classify`, `Fx`, `dispatch`) supplies
  the facts guards read, performs effects, and carries out commands. The
  new state is committed after the commands run.
- Guards and updates are written once in a small expression form that
  the generator prints as both C++ and TLA+.
- **The model.** `formal/Sync.tla` is the TLA+ counterpart of the
  executor: it wraps the generated `ReplicaStep`/`MasterStep` operators
  with a network that loses, duplicates and reorders, and tables as row
  sets. Beyond the network, its adversary fails effects, interrupts a
  step after its effects commit and before it sends, calls `reset()`,
  restarts the replica and the master, commits from another connection,
  changes the master's schema (under either policy) and keeps a replica
  off a broadcast. The liveness runs give the application only what a
  real one sees: the replica's state, a call that threw, and a dropped
  link (a lost message or a missed broadcast). Never let the model's
  application know that a Live replica is behind. `scripts/run-tlc.sh`
  checks `LiveMatchesHistory` (a Live replica holds exactly the master's
  rows as of the sequence it claims), `SettledAgrees` (a Live replica at
  the master's sequence with nothing in flight holds the master's rows,
  however they changed), `ErrorKeepsRows`, `LiveHoldsNothing`,
  `ClearsOnlyForARejectedRow` and `EventuallyConverged` (every replica
  ends in sync once the adversary has spent its budget), and pairs them
  with mutants that must fail. When you change
  a definition, run it; when you add an effect, command, input or extern,
  give it its meaning in `Sync.tla` too. What the model leaves out is
  listed at the top of that file: do not cite a green run for those.
- **A machine's own properties.** A definition may end with
  `properties:`: an `invariant` over the state and variables, or a `step`
  property that may also name `event`, `msg.<field>` and the machine
  after the step (`next.state`, `next.<var>`), written in the same
  expression form as guards. machgen prints them into `<Name>Machine.tla`
  and generates `formal/<Name>Any.tla`, in which the environment picks
  every event, every fact the event's transitions read and every outcome
  and extern value: the properties must hold whatever it picks, so they
  hold under any executor and any peer. An extern that reads back a
  variable's stored copy says so (`mirrors:`), and a variable the
  executor sets before the first step lists its values (`configured:`).
  `scripts/run-tlc.sh` checks each with a mutant. State here what must
  hold of the machine alone; what needs the network or the rows belongs
  in `Sync.tla`.
- **Recorded steps.** `scripts/check-traces.sh` runs the C++ suite with
  every machine step recorded (`SQLPIPE_STEP_TRACE`, through
  `<name>_step_traced` and the test seam `detail::machine_trace`, which
  is not in the header) and has TLC evaluate the generated TLA+ operator
  on each: the two printers of machgen must agree
  (`formal/StepTrace.tla`, generated). The suite must take every
  transition of every machine; one it cannot take is named, with the
  reason, in `formal/StepUncovered.tla`. The gate runs it.
- **Recorded runs.** The same script builds `tests/world_trace.cpp`,
  which drives a real Master and two Replicas as `Sync.tla`'s environment
  would (writes, another connection's commits, flush, restarts,
  converge, reset, and messages delivered, duplicated and dropped, on a
  seeded schedule) and writes the model's variables down after every
  action. TLC must accept each run as a behaviour of `Sync.tla`
  (`formal/SyncTrace.tla`): this is what holds the hand-written executor
  to what the model says its effects and commands mean. It reads what the
  code holds in memory through a second seam, `detail::probe_master` and
  `detail::probe_replica`, live only when `detail::world_probes` is set.
  The script also builds the harness on copies of `dist/sqlpipe.cpp` with
  one fault seeded in the executor, and TLC must refuse each. When you
  change what an effect or a command does, run it; when `Sync.tla` gains a
  variable, `world_trace.cpp` must write it. A rejected run names the run
  and the state: `build/world_trace 1 <steps> <seed> out.tla` records it
  again to read.
- Generated: Replica, Master (one instance per diff round, keyed by
  round id) and Peer (ownership, and when the pair counts as Live; it
  forwards to the two inner machines through effects). Both engines run
  them: `Master::Impl` and `Replica::Impl` are the only executors, and
  where one touches the database it asks `pg` (the engine operations in
  `dist/sqlpipe_pg.cpp`: read and write the sequence, hash, capture,
  build, apply) when that is set and SQLite otherwise. Do not put a
  session decision in `sqlpipe_pg.cpp`. What differs for Postgres is in
  the facts the executor supplies: one protocol version (8, so no round
  ids, partial diffs or version fallback), a sequence that is always
  trusted (the outbox is transactional and durable), no schema
  resolution, and diffs sent whole. `tests/test_session_ratchet.cpp`
  holds a Postgres replica to the SQLite cell for the same state and
  event.
  `formal/Sync.tla` models Replica and Master together. `formal/Peer.tla`
  checks the Peer machine alone, against an environment that picks every
  event and every effect outcome: it is Live only when both inner
  sessions have reported their handshake done since they were created,
  and after a failure it stays in Error until `reset()`. That model does
  not contain the inner sessions or a second Peer.
- A branch below an effect outcome may name another effect, so one
  transition can chain decisions (schema check, then bucket comparison).
  Each list of branches ends with one that has no guard, and machgen
  refuses a definition where some (state, event) could fall through.

### Key internals

- **Schema fingerprinting** (`compute_schema_fingerprint`): sqlift
  structural schema, full SHA-256 as `SchemaVersion` =
  `[algorithm-id byte][32-byte digest]` (opaque; not a 32-bit fold —
  that fold was removed in v0.26.0). The fingerprint is sqlift's v1 hash
  (`sqlift_schema_hash_v1`): it must stay what protocol-7 peers compute, so
  it is blind to UNIQUE constraints and column-level CHECKs.
  Computing it parses every table's SQL, so a Master and a Replica keep
  it (`detail::FingerprintCache`, `schema_now()`) and work it out again
  only when `detail::SchemaWatch` sees another schema.
- **Protocol versions**: SQLite engine speaks 10 (`kProtocolVersion`) and
  still serves 9 (`kPartialDiffProtocolVersion`) and 7
  (`kBaseProtocolVersion`); the Postgres engine speaks 11
  (`kPostgresProtocolVersion`) and still serves 8
  (`kPostgresBaseProtocolVersion`). A session runs at the version the
  replica offers; a replica refused at 10 offers 9, then 7, by itself.
  Version 9 adds partial diffs; 10 (Postgres 11) adds large commits
  travelling as parts, applied atomically. A replica below that gets the
  commit by diff (9) or as consecutive changesets (7, Postgres 8).
  Anything an older peer cannot read must be gated on the session's
  version (`round_version` on the master, `wire_version` on the
  replica). An application that ships `Master::flush` output itself must
  call `share_for_version` per session.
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
- **Scoped replication** (`Scope`, `MasterView`, `Replica::set_scope`;
  docs/scoped-replication.md). A replica's scope travels in every
  `BucketHashesMsg`; the replica still hashes all its rows, the master
  (through that replica's `MasterView`) hashes and diffs only the rows
  the scope admits, so rows out of scope are deleted by the ordinary
  diff. `detail::ScopeCompiler` turns a scope into one SQL predicate per
  table after checking every name; never build SQL from a scope any
  other way. A table's scope may project columns: the master hashes and
  sends the masked row (`ScopeSql::select`: a column left out is NULL or
  its constant default), which is the row the replica holds, so the
  replica's hashing is unchanged. `query_scope` (strict; refuses with
  `ScopeRefused`, by rule) states a scope as SQL; `scope_of_query`
  (lenient; widens) is unchanged. A new accepted shape is a rung: one
  check in `detail::query_scope`, one generator in
  `tests/test_query_scopes.cpp`, one row in the note.
  `detail::scope_faults` is a test seam that turns single rules off.
  `Master::Impl::scoped_share` is a replica's share of a
  flush: touched rows re-read from the database, upserted if in scope
  and deleted if not, plus the rows that follow a row that moved. The
  session machines know nothing of scopes: it all lives in effects, and
  a scoped message is never trusted on its sequence. The master's
  `BucketCache` also keeps hashes per (table, predicate); an entry is
  dropped when a table its predicate follows is written. The bindings
  pass a scope as JSON (`scope_to_json` / `scope_from_json`), through
  `sqlpipe_master_view_*` and `sqlpipe_replica_set_scope` in the C API
  and their twins in `web/sqlpipe_wapi.cpp`; Go also carries the scoped
  wire fields in its own codec, ratcheted in `testdata/wire.json`.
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
- **Primary key**: every tracked table must have a single
  ascending `INTEGER PRIMARY KEY` (rowid alias). Descending, composite,
  and non-`INTEGER` keys → `ErrorCode::WithoutRowidTable`.
- **Query subscriptions**: one way, on the database. `Database::subscribe`
  returns an RAII `Subscription` and calls back at once; for a raw handle
  a `Replica`, `Peer` or `Relay` writes to, make a `QueryWatch` and call
  `notify` when the handle result's `changes` is not empty. That is the one
  rule in every API (C++, C, Go, Swift, TypeScript), with no case for the
  replica's state: `changes` holds rows applied and, once, a table whose
  shape changed (`OpType::Schema`: a schema the replica adopted writes no
  row, yet `SELECT *` returns another column). A message that changed
  nothing has an empty `changes` and calls `on_changes` not at all, so a
  callback that converges again ends. The replica reports a schema change by
  comparing each tracked table's shape before and after the step
  (`Replica::Impl::schema_changed`); what the application altered itself
  between messages is read in silently first. There is no per-channel
  subscribe (removed in v0.42.0). A replica's scope comes from
  `Replica::set_scope_queries`, not from subscriptions.
- **Time in a subscribed query**: `sqlpipe_now('<step>')`
  (`detail::now_function`, registered per connection by
  `detail::connection_time`) returns the time floored to a UTC step and
  narrows the `detail::TimeWindow` of the evaluation under way
  (`detail::RecordedTime`); the window is published with the result. A
  subscription is due when the reading pinned for a notify
  (`detail::PinnedTime`) is outside its window, on either side.
  `next_time_boundary()` is the least `until`; `tick()` is
  `Invalidation::Time`, which evaluates what is due or owed and not the
  queries that run at every notify. The dependency is recorded by the call,
  not read from the SQL, so views, CTEs and computed steps need no parser.
  The refusal is the static half: `detail::builtin_clock` refuses a query
  that reads SQLite's clock (`kClockFunctions`, `kClockKeywords`,
  `kNowWords`; a test holds these lists to the vendored SQLite's source), in
  its own text, a view's or a bound value, each parameter by its own number
  (`ParameterPlaces`), at subscribe and at each re-analysis, and reports
  whether every time value is fixed (then the date functions count as
  pure). Limits and units are the constants above `parse_time_step`
  (`kMinTimeStepMs`, `kMaxTimeStepMs`, `kTimeUnits`). Every time given out
  is in one range, `kFirstTimeMs` to `kEndTimeMs` (the years 1678 to 2261,
  what a `time_point` of nanoseconds holds), checked in `now_function` and
  `set_time` and nowhere else. `detail::ConnectionTime` is read and written
  under the connection's mutex, which a notify or tick holds throughout. The
  clock is `sqlpipe::set_clock`; tests never sleep. A new time call goes in
  every binding, with a step for it in
  `go/sqlpipe/testdata/granular-time.json`, which all of them run. The C API's subscribe keeps
  what its initial evaluation produced for other subscriptions and hands
  it to the next notify (`sqlpipe_query_watch::carry`).
- **Prediction**: Replica-only SAVEPOINT sandbox
  (`begin_prediction` / `commit_prediction` / `end_prediction`).
  Not on Wasm.
- **`sync_handshake`**: in-process convenience for tests/examples.
  Prefer documenting `converge()` for new transport wiring.
- **Logging**: `on_log` `LogCallback`; `SQLPIPE_LOG` internally.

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

## Tests

`cv test` compiles `tests/doctest_main.cpp` + `tests/test_*.cpp`.
`make gate` runs that suite, then the fault-suite filter, then Go tests.
Add new tests to the file matching the component:

- `test_database.cpp` — Database: open/exec/query, migration,
  subscriptions, sqldeep, Master/Replica + `notify()`
- `test_protocol.cpp` — serialize round-trips, PeerMessage, LZ4, size caps
- `test_master.cpp` — Master state, flush, on_flush, changeset queue
- `test_replica.cpp` — Replica states
- `test_integration.cpp` — live streaming, diff, subscriptions, Relay chain
- `test_diff_sync.cpp` — schema mismatch, overlap, converge()
- `test_peer.cpp` — ownership, bidirectional, reconnect, globs
- `test_prediction_queue.cpp` — prediction hold/drain/reset
- `test_query_watch.cpp` — standalone QueryWatch
- `test_bench.cpp` — large-row diff timing (still doctest)
- `test_stress.cpp` — random live / diff / peer
- `test_fault_suite.cpp` — recovery, health, subscriptions, delayed NeedBuckets
- `test_quoted_tables.cpp` — quoted names in schema inspection and replication
- `test_wire_corpus.cpp` — native wire/FFI corpus ratchets shared with Go/TS
- `test_postgres_sync.cpp` — live Postgres engine replication and prediction
- `test_peer_handshake_writes.cpp` — queued writes during peer handshake
- `test_chunked_diff.cpp` — partial diffs over several rounds, interruption, protocol 7/9 negotiation
- `test_large_values.cpp` — no row can wedge a link or stop reads (no connection limit; a row no message carries is logged and counted by rows_too_large), a large flush goes as parts of one changeset applied in one transaction (foreign keys checked once), the diff budget holds for large rows, a write on another thread is never lost to a flush, and Replica and Peer calls refuse inside an open transaction
- `test_blob_store.cpp` — content-addressed blob store (`blob_tables_sql`, `put_blob`, `BlobWriter`, `blob_state`, `open_blob`, `BlobStream`, `garbage_collect`): shared scenario (`go/sqlpipe/testdata/blob-store.json`) through C++ and C API, streaming >1 MiB spill, interruption/pad-restart resume, scoped opt-out, auto-flush delivery, repair of damaged rows, a collection in the middle of a put, stable row ids, bounded memory, other threads writing on the connection during a put and a collection, a large flush going in rounds, and open-stream lifetimes across connection close (from another thread too). The blobbench cases are assertions in `go/sqlpipe/transport/ws/blob_e2e_test.go`
- `test_channels.cpp` — several incoming and outgoing channels on one database: a database subscription spanning them, one incoming writer per table (claims, restarts, an unfiltered Replica's claim on later tables), every auto-flushing Master delivering after any commit, nothing left on the connection however a Master goes, the application's commit hook
- `test_origins.cpp` — row-partitioned shared tables (docs/partitioned-tables.md): several incoming channels in one table each owning its origin, enforcement on apply, resync and clearing; a sender confined to its own origin; claims and grants; tables created or altered later; the Jevons shape of two pads and a hub
- `test_schema_rows.cpp` — prototype of 🎯T155 (docs/schema-as-rows.md): a system channel carrying named schemas' definitions as rows, ordering against the rows' channels, parameters, `sqlpipe_param` defaults (`SCHEMA_SEEDS=1500` for a longer random run)
- `test_two_pads.cpp` — prototype of 🎯T155: a hub that defines the schema its pads send, on files, with every fact in the frame's bytes; restarts, restores, late packets, diffs in parts, tables made again; the protocol-10 offer to v0.42.0 (`SCHEMA_SEEDS=50 SCHEMA_FROM=1` for a longer random run, from 1000 for one heavy on definitions and restores; `SCHEMA_WITHOUT=50 SCHEMA_RULE=n` counts the runs that go wrong without a rule)
- `test_scoped.cpp` — scoped replication against SQL on the master: scopes, follows, limits, live shares, derived scopes
- `test_query_scopes.cpp` — column projection and query scopes: the ladder's property per rung, what crosses the wire, refusals, limits, seeded faults
- `test_foreign_writes.cpp` — commits by another connection, the resync notice, a row never flushed before a restart
- `test_incremental_hashes.cpp` — kept bucket hashes against a full scan; what drops them; the rows-hashed cost ratchet
- `test_convergence_interleave.cpp` — interleaved writes, schema changes, and resyncs under reordered messages
- `test_field_faults.cpp` — faults found in production (Jevons, 2026-12-14), each with its class
- `test_review_faults.cpp` — faults the Astra review found in that work (2026-12-14), each from the reviewer's probe, with its class
- `test_confirming_review.cpp` — faults the two confirming reviews found in it (Gemini, then Astra, 2026-12-14): rounds and replays per gap, the bounded hold buffer and what it sheds, names in any case (compared, counted and merged), generated columns, local foreign keys, the foreign boundary, ownership patterns
- `test_schema_change.cpp` — schema changes under a running Master and Replica (T155.1): 21 kinds of change against what was captured, between flushes, mid-round, across restarts, by another connection, under every kind of Master; the same on the receiver's side, open or closed; and adopting more than once beside the application's own tables
- `test_schema_review.cpp` — faults the review of that work found (T155.1): rounds dropped, scopes changed and Peers reset from inside a callback; a schema counter set back, by this connection, another or while closed; what an adoption's rebuild must leave alone; and that an ordinary write reads no catalogue entries
- `test_named_schemas.cpp` — named schemas on one database (T155.2): a mismatch, a failed migration, a refused row or DDL in one schema leaves another Live with no row rehashed; migration as one transaction; what a schema may not reach; a table leaving its definition; clearing a follower that only receives, holding one that sends, and trying a failed definition once; values a sender's dropped column held, set aside; a hub that drops a column takes a pad's offline edit and delete; a table that joins a receiver's schema with no DDL is compared, not trusted
- `test_third_review.cpp` — faults the third confirming review found (Astra, 2026-12-14), each from the reviewer's reproduction: collations and affinities in subscriptions, generated columns, comparisons carried across joins, names that only look reserved, a scoped replica's subscriptions, sqlift's entry points with memory gone
- `test_fourth_review.cpp` — faults the fourth review found (Astra, 2026-12-15), each from the reviewer's reproduction: `USING`/`NATURAL`, empty-named columns, tables read out of sight (`IN t`, views), repeated scans and compounds, keys that are not the first column, literals that are not finite, live schema changes under subscriptions and derived scopes, a table an older master hides, an unregistered collation; and which queries are recognised, by counting runs
- `test_fifth_review.cpp` — faults the fifth review found (Astra, 2026-12-15), each from the reviewer's reproduction: answers that follow an index (aggregates, `GROUP BY`, `DISTINCT`, ties, `INDEXED BY`), functions that read or answer by themselves, a temporary or attached object with a table's name, what a failed notify still owes, one schema per delivery with a second connection writing, an attached database's schema, an alias with a column's name; and the narrowed shape itself with its nearest neighbours, by counting runs
- `test_sixth_review.cpp` — reproductions from the sixth and seventh confirming reviews and the notification fault oracle. It replays the measured operation from a fresh fixture at each VM step, SQL function call, file-lock site, and C++ and SQLite allocation. It also measures and faults cleanup paths and an empty-table-set retry after a failed evaluation.
- `test_granular_time.cpp` — time in a subscribed query (🎯T166), on a clock the test moves by hand: `sqlpipe_now('<step>')` rounds to UTC steps and refuses a bad step; a subscription runs when the clock leaves its step and not between, however often it is notified; one nearest boundary serves every step; the lists of clock words and functions held to `vendor/src/sqlite3.c`; the range; the clock called with the connection's mutex free, and set again from inside itself; no database; the scenario shared with the bindings; `tick()` runs only what the clock made due; a clock set back; one reading per notify; SQLite's own clock refused at subscribe by name, through views, CTEs, a bound `'now'`, a function name in quotes, and a view changed later; the one rule for a date function's time (fixed, or a stored table's column named directly), against names that a subquery, CTE, alias, view or join borrows from a table.
- `test_sqlite_semantics.cpp` — the differential oracle for `detail::Narrowing` and `detail::AccountedShape`: random schemas (collations, affinities, generated columns, mixed-case and reserved-looking names, keys away from the first column, a view, now and then a temporary index with a table's name), queries of 30 shapes (joins by `ON`, `USING`, `NATURAL` and `LEFT`, `IN t`, repeated scans, compounds, views, subqueries, CTEs, `LIMIT` with and without a total order, aggregates, `DISTINCT` and `GROUP BY`, orders with ties, an application's function that reads a table, an alias with the key's name), writes and live DDL; a subscriber is told at every step SQLite's answer changes (column names, rows as a multiset, order where the query has `ORDER BY`), and a replica scoped by a query answers it as the master does, by the same comparison. `SQLPIPE_SEMANTIC_SEEDS` sets how many (default 400)
- `upgrade/peer.cpp` with `scripts/check-upgrade.py` — one master or replica as a process, built against v0.39.0 and against the tree and joined by pipes in all four pairings under `Adopt` and `Refuse`: no pairing loses a table's rows
- `test_session_ratchet.cpp` — characterisation ratchet: each replica, master and peer session transition's state, error and seq (🎯T100)
- `test_peer_input.cpp` — bytes from the other side (deep scan, 2026-12-24): every changeset and patchset a session writes passes the format check, and what the check passes of a cut or changed one SQLite reads to its end; the inputs that hung or crashed a replica are refused in every phase with nothing changed; counts are held to the bytes that follow them; a peer with no say on ownership refuses the claim
- `fuzz_deserialize.cpp` — libFuzzer; `cv fuzz`; owner-gated
- `fuzz_handlers.cpp` — libFuzzer over the replica, master and peer handlers after a real handshake, SQLite instrumented, seeded with honest traffic and `tests/fuzz-seeds/handlers/`; `cv fuzz`; owner-gated

Do not cite a frozen case count in docs; read `cv test` output.

Use `cv inner` while iterating on notification changes. It first runs the
29-case regression sample from cv 4173, including the standing fault suite
and the named lossy convergence seed. It then checks Notify and its mutants
under the same one-CPU reservation. Set `inner_models` to the affected
models, or clear it when there are no model inputs to recheck. TLC logs
from the gate and inner loop stay under `build/tlc-logs`.

### TLC reuse

`scripts/run-tlc.sh` declares each check (a configuration that must pass, a
seeded mutant that must fail with a named verdict); `scripts/tlc_exec.py`
runs them, a few at a time within the rule's CPU reservation, each in a
scratch directory that holds only the files its result is keyed on: the
modules TLC reads (the main module and what it EXTENDS or INSTANCEs, as
mutated for a mutant) and the configuration; the jar's sha256, `java
-version`, platform and `JAVA_TOOL_OPTIONS`-family variables; the flags that
can change a verdict (`-deadlock`); the bytes of `tlc_exec.py`; and the check's
own declaration. Results are in `<git common dir>/gate-cache/tlc`, shared by
every worktree. Only a completed pass, or a mutant that failed with its
verdict, is recorded; a failure or an interrupted run leaves nothing. The gate
prints each reuse with the time and commit of the run it reuses, and the
attestation ends `tlc=ran=N,reused=M,forced=F,oldest=...` (and `traces=...`
for `scripts/check-traces.sh`, which keys its TLC runs on the recorded
step and run files it feeds TLC, and runs its checks two at a time). Of those,
only the two step checks are reused in practice: `tests/world_trace.cpp`
records different round aliases in different processes on the same seed
(101 in one, 201 in the next), so each recorded run, and each seeded fault's,
is new bytes and is run again. Nothing stale is reused; making the harness
deterministic is what would let those be reused. A model that reads files while it runs
(`IOUtils`, `CSV*`, `Json*`, `IOEnv`) is refused, since the key could not see
them. A release gate should run `make gate-full`: reuse is sound while the key
is complete, a release is the one place where a gap in it would cost most, and
a full run is a few minutes.

There is no GitHub Actions workflow. The owner oracle is local `make gate`,
which runs, in order: the docs and generated-code checks; TLC on the
session machines through `cv tlc`. The `tlc` rule's eight-CPU reservation
also sets the TLC worker count and JVM processor count. The gate then
runs `cv test` with live Postgres;
the recorded C++ steps and runs against the TLA+ models (`scripts/check-traces.sh`);
`cv test-sanitize` (ASan + UBSan; the slow allocation-fault oracles each in a process of their own, and the script checks the parts add up to the suite); the loopback example; a 60-second
fuzz smoke; the fault suite; Go tests, again with `-race`, and the live
Postgres binding; `govulncheck`; Swift tests and the Swift package check; Wasm with the
TypeScript smoke and the npm package check; and `cv test` plus Go tests on Ubuntu in Docker,
run on a copy of the tracked files only (a file the build needs must be tracked). A suite whose
toolchain is missing fails the gate unless `SQLPIPE_GATE_SKIP` names it
(`npm-publish`, `swift`, `wasm`, `linux`); the attestation lists what ran and what was
skipped. Security scans are declared in `hygiene.yaml`.

## Conventions

- Log with `SQLPIPE_LOG` / `LogCallback`, using the callback configured by the caller.
- Tracked tables: single `INTEGER PRIMARY KEY` rowid alias.
- A statement is stepped by `detail::step_row` or `detail::step_done`
  (`stepRow` in the Go and Swift wrappers), and by nothing else.
- A table or column name is compared with `detail::same_name` or looked up
  in a `detail::NameSet` / `NameMap`, never with `==` or a plain
  `std::set`: SQLite takes `Users` and `USERS` for one table, and a
  filter, a scope, a REFERENCES clause and a trigger each spell a name
  their own way. Postgres names are exact (`NameLess{.exact = true}`).
  A query's own names are turned into the catalogue's spelling where the
  parser hands them over (`catalogue_table`, `catalogue_column`,
  `resolve_table`), and anything counted or keyed by name is a
  `detail::NameMap`: `users a JOIN USERS b` is one table read twice.
  Nothing else folds case, and an ownership pattern is matched by
  `detail::pattern_owns` alone (a GLOB if it has `*`, `?` or `[`,
  otherwise a name).
- sqlpipe never decides by itself what SQLite would answer. A
  subscription's predicates and column narrowing, and a scope's carried
  comparisons and follows, are made by `detail::Narrowing` and nowhere
  else (`ResolvedPredicate` cannot be built outside it): it answers only
  where the comparison is provably SQLite's (affinity, collation,
  literal type, generated columns) and otherwise says nothing, which
  costs a re-evaluation or a wider scope. A new optimisation goes
  through it and into `tests/test_sqlite_semantics.cpp`, whose mutants
  (each rule of the gate removed in turn) must fail.
- Narrowing applies only to the one small shape `detail::AccountedShape`
  positively recognises (`detail::fully_accounted`: plain column
  references from stored main tables, joined on column equality, a
  `WHERE` of comparisons with literals, a total order if any; the
  tables and columns it found in the text exactly the ones SQLite's
  authorizer reports, `detail::query_reads`; no function called). In
  that shape the answer is a function of the rows that pass the `WHERE`
  and the columns named, so no index order and no state outside the
  tables can change it. "Nothing unsupported was detected" is not
  recognition: a node kind, join type or clause the walker does not
  name is refused. Everything else is re-evaluated on any change, or
  scoped whole. Do not widen the shape for a query that would be
  convenient; widen it only on a measurement that shows the wide path
  costs too much, and then add the shape to the walker, to
  `kQueryShapes` in `tests/test_sqlite_semantics.cpp`, and to the
  narrowed list in `tests/test_fifth_review.cpp`.
- Absence of evidence never narrows. A table missing from an analysis,
  a name something else also uses, a function whose reads are unknown
  (`detail::functions_are_pure`): each gives the wider answer (the
  table whole, every table, every notify), never an empty one.
- `machines/notify.yaml` defines the lifecycle shared by the watch and
  `Database` dispatch. Machgen uses inline commands so even failure and
  publication steps can run without allocation. The executor rejects
  events with no transition. Evaluation excludes watch mutation.
  `RegisteringDuringDispatch` accepts a registration and defers its
  initial evaluation until after the current callback batch.
  `stage()` and its helpers stay const and write only to `Staged`.
  Keep SQLite schema-version statements at their first row to pin the
  reading. Reset or finalize those statements before leaving active
  evaluation, even while cancellation is held. `publish()` remains
  noexcept. The watch issues no transaction-control SQL.
  A batch-wide fault marks every subscription owed. A query-local
  failure stages a diagnostic and resets only that query's hash at
  publication. That query retries on invalidation of its known tables,
  schema changes or a full evaluation. `Dispatching` continues after a
  callback throws, with nested notifications evaluated after its batch.
  The fault oracle checks the lifecycle state, held rows and deltas,
  application transaction, and a second connection's writes.
  `formal/Notify.tla` checks the generated step under fault and reentrancy
  schedules with two subscribers. The gate rejects seeded failures of
  recovery, delivery order, transaction ownership, query isolation and
  a watch-owned read pin left open after recovery.
- A schema's number (`detail::schema_generation`) read inside a
  transaction the notify did not start is not a settled identity: a
  rolled-back change gives its number to the next. `unsettled` holds
  the schema's text hash until the same schema is read committed.
- The catalogue is read by PRAGMA statement on main
  (`detail::catalogue`), never as `FROM pragma_...`: that name can be
  an application's table. `scripts/check-code.py` refuses the table
  form.
- A derived scope names only what the replica replicates
  (`detail::scope_of_query` with the replicated set, filter applied
  first). `set_scope_queries` with a query whose scope cannot be derived
  changes nothing.
- A subscription's analysis belongs to the schema it was made under.
  `QueryWatch` compares SQLite's schema cookies at every notify and
  rebuilds all subscriptions, all or none, when they move; a replica
  derives its scopes again the same way. Nothing caches a column list, a
  statement or a predicate across a schema change.
- A changed row is addressed by `sqlite3changeset_pk`, never by column
  position or rowid.
- A replica never drops a table on the word of a peer whose reserved-name
  rule may differ: `Replica::Impl::hidden_from` and the fingerprint id
  (`detail::hidden_before_literal_names`). A change to what counts as
  the schema gets a new fingerprint id and a row in
  `scripts/check-upgrade.py`, which runs the old release and the tree as
  separate processes.
- Whether a table is SQLite's or sqlpipe's own is `detail::reserved_table`
  (a literal prefix, any case); never a `LIKE` pattern, whose `_` is any
  character. Go has the same rule as `reservedTable` in the wrapper,
  applied to names read without a pattern, so no pragma changes it.
  `detail::hidden_before_literal_names` is the one place the old
  patterns survive, to say what older releases hid.
- A table's columns are read with `detail::table_columns` (generated
  columns included, with each column's place in a changeset), and its
  foreign keys with `detail::foreign_keys` and
  `detail::foreign_key_violation`.
- No C++ exception leaves a function with C linkage: Go and Swift end
  the process, and JavaScript catches a bare pointer. Every entry point
  (`go/sqlpipe/sqlpipe_capi.cpp`, `web/sqlpipe_wapi.cpp`,
  `sqlpipe_reconcile_schema_hash`) is written in one of three forms: its
  work inside `guard(...)`, which turns what is thrown into an error code
  (`sqlpipe::detail::guard` in `dist/sqlpipe.h`); a call inside
  `SQLPIPE_NOTHROW(...)`, which does not compile unless the call is
  `noexcept`; or plain C. An entry point with no way to return an error
  gets one before it gets a call that can throw.
- `scripts/check-code.py` holds these as allowlists: the names
  `sqlite3_step`, `table_info`, `table_xinfo`, `foreign_key_list`,
  `foreign_key_check` and `tbl_name` (in any case), the parser's name
  fields, the case-folding functions, `sqlite3_strglob`, `LIKE` and the
  reserved prefixes may appear only in the bodies of the helpers named
  there, and the body of an entry point may use, outside the lambda given
  to `guard` and outside `SQLPIPE_NOTHROW`, only its own names and an
  explicit list of C ones, name by name (`BOUNDARY_C`; a prefix such as
  `sqlite3_` admits nothing, and a capture is the entry point's own
  code). It
  finds entry points by walking what has C linkage, wherever it is
  indented, and holds that walk to the lists the bindings keep
  (`go/sqlpipe/sqlpipe_capi.h`, `EMSCRIPTEN_KEEPALIVE`). It tests itself
  on every run. It
  cannot see two names compared with `==`; that part of the rule is
  still yours to keep.
- Apache 2.0 with SPDX headers on source files.
- Agent-facing C++ API: `dist/sqlpipe-agents-guide.md`.
- Stability catalogue: `STABILITY.md` (must match `dist/sqlpipe.h`).
