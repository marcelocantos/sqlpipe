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

Before building, running the gate or changing wrappers or dependencies, read [the build guide](docs/agent-build.md) and [test guide](docs/agent-tests.md).

```text
examples/loopback.cpp          Owner-gated loopback replication
```

When the core or bundled dependencies change, run `scripts/bundle-deps.sh`.
All wrapper copies (including the Swift C shim and vendored libraries) are
managed by `scripts/sync-wrappers.py`; `--check` fails on drift without writing.
The owner gate runs that check. The Swift C shim is a known include-path
transform of the Go shim. Swift's public headers live under `include/`.

Before Swift, version or release work, read [the build guide](docs/agent-build.md).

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

Before Wasm, TypeScript or dependency work read [the build guide](docs/agent-build.md).

## Architecture

Before changing replication, schemas, transport, bindings or any database internals, read [the replication guide](docs/agent-replication.md).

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

Before editing machines, models, executors, formal checks or traces, read [the machine guide](docs/agent-machines.md).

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
- **Primary key**: every tracked table must have a single
  ascending `INTEGER PRIMARY KEY` (rowid alias). Descending, composite,
  and non-`INTEGER` keys → `ErrorCode::WithoutRowidTable`.

Before query, time, subscription, notification or binding work, read [the subscription guide](docs/agent-subscriptions.md).

- **Prediction**: Replica-only SAVEPOINT sandbox
  (`begin_prediction` / `commit_prediction` / `end_prediction`).
  Not on Wasm.
- **`sync_handshake`**: in-process convenience for tests/examples.
  Prefer documenting `converge()` for new transport wiring.
- **Logging**: `on_log` `LogCallback`; `SQLPIPE_LOG` internally.

For wire format, diff, convergence and file locations read [the replication guide](docs/agent-replication.md).

## Tests

Before writing or running tests, read [the test catalogue and gate guide](docs/agent-tests.md). Add every new test file there.

- `fuzz_deserialize.cpp` — libFuzzer; `cv fuzz`; owner-gated
- `fuzz_handlers.cpp` — libFuzzer over the replica, master and peer handlers after a real handshake, SQLite instrumented, seeded with honest traffic and `tests/fuzz-seeds/handlers/`; `cv fuzz`; owner-gated

Do not cite a frozen case count in docs; read `cv test` output.

Use `cv inner` while iterating on notification changes. It first runs the
29-case regression sample from cv 4173, including the standing fault suite
and the named lossy convergence seed. It then checks Notify and its mutants
under the same one-CPU reservation. Set `inner_models` to the affected
models, or clear it when there are no model inputs to recheck. TLC logs
from the gate and inner loop stay under `build/tlc-logs`.

Before TLC, gate or release work read [the test guide](docs/agent-tests.md). A release gate should run `make gate-full`.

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
