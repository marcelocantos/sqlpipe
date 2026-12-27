# Tests

Read [the design principles](principles.md) before designing on sqlpipe.

## Test placement, entire catalogue, upgrade and fuzz coverage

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
