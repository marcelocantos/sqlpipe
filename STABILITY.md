# Stability

> Design principles: [docs/principles.md](docs/principles.md).

## Commitment

Version 1.0 will represent a backwards-compatibility contract. After 1.0,
breaking changes to the public C++ API, wire format, or internal storage schema
require a major version bump (which, per project policy, means forking to a new
product). The pre-1.0 period exists to get these right.

Even when all known gaps are resolved and the surface catalogue shows everything
as Stable, the project should remain pre-1.0 for a settling period — real-world
usage over time is the only reliable way to discover API design mistakes that
aren't obvious from tests and documentation alone. Once 1.0 ships, fixing those
mistakes becomes extremely costly. Think twice, cut once.

The settling threshold is purely time-based — new releases don't accelerate it,
because new code is inherently destabilising. The minimum period scales with
API surface complexity:

| Surface items | Minimum settling period |
|---|---|
| < 20 | 1 month |
| 20–50 | 2 months |
| 50–100 | 3 months |
| > 100 | 4 months |

The clock starts from the last breaking change to the interaction surface.

Current surface: over 100 items → 4 months. Last breaking change: a
subscribed query may not read SQLite's clock, in v0.47.0
(2026-12-26), which starts the settling period again. The one before it was
the removal of per-channel subscriptions in v0.42.0 (2026-12-21). What an
existing caller has to change (since v0.38.0):

- **A subscribed query that reads SQLite's clock is refused.**
  `QueryWatch::subscribe`, `Database::subscribe` and every binding's
  subscribe throw `QueryFailed` for a query that calls a date function with
  no time or with `'now'`, `'subsec'` or `'subsecond'` for its time, or uses
  `CURRENT_TIMESTAMP`, `CURRENT_DATE` or `CURRENT_TIME`, in its own text, in
  a view it reads, or through a bound value. A view changed later to read
  the clock makes the next notify throw the same error. Before, such a query
  was accepted, evaluated at every notify, and stale between them. One-shot
  queries are not affected, nor is the Postgres engine.

  The rule is about what is certain, so it also refuses queries that never
  meant the clock. The time of `date`, `time`, `datetime`, `julianday`,
  `unixepoch`, `strftime` and `timediff` must be a literal or a bound value
  (not a word for now), `sqlpipe_now()`, or a column of a stored table, named
  directly. A column of a view, a virtual table, a table-valued function, a
  subquery or a CTE, and any expression, is refused, because it can come to
  `'now'` with nothing in the text to show it.

  | Was | Write |
  |---|---|
  | `datetime('now')`, `CURRENT_TIMESTAMP` | `sqlpipe_now('1 minute')`, with the coarsest step that serves |
  | `unixepoch()`, `unixepoch('now')` | `unixepoch(sqlpipe_now('1 minute'))` |
  | `date('now', '-7 days')` | `date(sqlpipe_now('1 day'), '-7 days')` |
  | `date('now', 'localtime')` | `date(sqlpipe_now('15 minutes'), 'localtime')` |
  | `datetime(at)` on a column of a view, subquery or CTE | `datetime(at)` inside it, on the table's column |
  | `datetime(max(due))`, `datetime(coalesce(due, …))` | `max(datetime(due))`, `coalesce(datetime(due), …)` |
  | `date(datetime(due, '+1 day'))` | `date(due, '+1 day')` |
  | `datetime(due_ms / 1000, 'unixepoch')` | a generated column `due_s AS (due_ms / 1000)`, then `datetime(due_s, 'unixepoch')` |
  | a poll that calls `notify` so that time-based queries run | one timer at `next_time_boundary()`, which calls `tick()` (Go `NextTimeBoundary`, `Tick`; Swift and TypeScript `nextTimeBoundary`, `tick`) |

- **Per-channel subscriptions are removed.** There is one way to
  subscribe: on the database, through `Database::subscribe` or a
  `QueryWatch` over the handle. Nothing in a per-channel form is kept;
  each use has a database-wide replacement. With it, a schema a replica
  adopts becomes a change in the result (`OpType::Schema`, below), so one
  rule says when to notify in every API.

  | Removed | Replace with |
  |---|---|
  | C++ `Replica::subscribe`, `unsubscribe`, `subscription_count` (and the same on `Peer`, `Relay`) | `QueryWatch watch(db)` over the handle, then `watch.subscribe(sql)`; or `Database::subscribe` with `Database::replica()` / `Database::peer()` |
  | `HandleResult::subscriptions`, `PeerHandleResult::subscriptions`, `subscription_failures` | call `watch.notify(tables)` (tables from `result.changes`) when `changes` is not empty, and read `watch.failures()`; `Database::subscribe` needs no call |
  | `ReplicaConfig::scope_from_subscriptions` | `Replica::set_scope_queries(queries)`; the scope is derived at the next `converge()`, as before |
  | C API `sqlpipe_replica_subscribe`, `_unsubscribe`, `sqlpipe_peer_subscribe`, `_unsubscribe`; field `scope_from_subscriptions` in `sqlpipe_replica_config` | `sqlpipe_query_watch_*` over the handle; `sqlpipe_replica_set_scope_queries` |
  | Wasm exports `sqlpipe_replica_subscribe`, `_unsubscribe`, `sqlpipe_peer_subscribe`, `_unsubscribe`; the `scope_from_subscriptions` positional argument of `sqlpipe_replica_new` | `QueryWatch` over the handle; `sqlpipe_replica_set_scope_queries` |
  | Go `Replica.Subscribe`, `Peer.Subscribe` and `Unsubscribe`; `HandleResult.Subscriptions`, `SubscriptionFailures`; `ReplicaConfig.ScopeFromSubscriptions` | `NewQueryWatch(db)`, `Subscribe`, then `Notify()` when `len(hr.Changes) > 0`; `Replica.SetScopeQueries` |
  | Swift `SyncPeer.subscribe`, `unsubscribe`; `HandleResult.subscriptions`, `subscriptionFailures`; `TruthReplica.subscribe`, `scopeFromSubscriptions:` | `QueryWatch(peer:)` or `QueryWatch(replica:)` (new), `notify()` when `hasChanges` (`SyncPeer`) or `TruthReplica.hasChanges(in: response)` (new); `TruthReplica.setScopeQueries` |
  | TypeScript `Replica.subscribe`, `Peer.subscribe` and `unsubscribe`; `subscriptions`, `subscriptionFailures` on handle results; the `scopeFromSubscriptions` option | `QueryWatch` over the handle, `notify(tables)` with the tables of `changes`; `Replica.setScopeQueries` |

  - The FFI `HandleResult` framing loses its subscription section and
    failure trailer: `[u32 msg_count][messages][u32 change_count][changes]`.
    A hand-written decoder over the C API must stop reading after the
    changes; `go/sqlpipe/testdata/handle-result.json` carries the new bytes.
  - **One rule says when to notify a watch: when the result's `changes` is
    not empty.** A replica that adopts a schema (`SchemaPolicy::Adopt`, or an
    `on_schema_mismatch` callback that alters the tables) writes no row, yet
    `SELECT *` over the table returns another column. The result of the
    message that did it now carries one `ChangeEvent` of the new
    `OpType::Schema` (Go `OpSchema`, TypeScript `OpType.Schema`, op byte `4`)
    for each table or view whose shape changed, with the table's name and no
    values. It is reported once. What the application altered itself between
    messages is not reported. A message that changed nothing, whatever state
    it leaves the replica in (Live after a diff that found nothing, an
    identical resync), has an empty `changes` and does not call
    `ReplicaConfig::on_changes`, so a callback that converges again ends.
    - Code that switches on `ChangeEvent::op` must handle `Schema` (no
      values; `pk_flags`, `old_values` and `new_values` are empty). Code that
      only tests `changes` for emptiness, as every migration above says,
      needs no change. The buffer's framing is unchanged. A decoder shipped
      with this release rejects an op it does not know (Go
      `ErrProtocol`, TypeScript `Error`, Swift
      `SqlpipeError.malformedResult`) instead of passing it on; a
      hand-written decoder that indexes values by op fails on the empty
      values of a `Schema` event.
    - Swift readers of a result buffer throw `SqlpipeError.malformedResult`
      on a short or malformed buffer; `readU32` and the others used to
      return zeros past the end. `TruthReplica.hasChanges(in:)` (new) says
      whether the response `handleMessage` returned has changes.
    - `Replica::handle_messages` on the Postgres engine announced each
      message and then the whole batch again; it announces each message once.
  - Swift gained `QueryWatch` and `SyncPeer.sqliteHandle`.
  - The Go, Swift and TypeScript Postgres engines have no database-wide
    subscribe (they never had a per-channel one that worked there beyond
    one Go test); C++ keeps `QueryWatch(PGconn*)` and `Database::postgres`.
- Channels on one database are held to rules a database that has one
  incoming and one outgoing channel never met (SQLite connections only;
  nothing is checked on the Postgres engine). Each refusal is an `Error`
  of kind `InvalidState` at the call that makes the channel, naming the
  key or table:
  - A `seq_key` is held by one channel on a connection. A Master and a
    Replica share the default `"seq"`, so a database that carries both
    must give one a key of its own (`MasterConfig::seq_key`,
    `ReplicaConfig::seq_key`; Go `SeqKey`). A Master restarted on the
    same key and `table_filter` shares it, as does a Replica made again
    on the same key and tables.
  - A table is written by at most one incoming channel. Two Replicas on a
    connection whose `table_filter` tables overlap are refused; give each
    its own `table_filter`. A Peer's incoming side is a Replica on
    `"replica_seq"` filtered to the remote peer's tables, so it counts.
  - A Replica with no `table_filter` writes every table, including ones
    made later, so it is the only Replica on its connection. A second
    incoming channel next to an unfiltered Replica is refused: give the
    first a `table_filter`.
- Every auto-flushing Master on a connection delivers after every commit
  on it, not only after its own `exec()`. `on_flush` (Go `OnFlush`) may
  therefore run inside another Master's `exec()`, `Database::exec()`, or
  a Replica's or Peer's apply, and under a transport `Link`'s `OwnerLock`
  that lock is held: take no lock `on_flush` shares with those calls. A
  failure in it is rethrown by an `exec()` and logged from a Replica's
  call. SQLite keeps one commit hook per connection and sqlpipe sets it
  while any auto-flushing Master is on the connection, so a commit hook
  the application set earlier is replaced (logged at `Warn`).
- A log callback that throws no longer reaches the caller: sqlpipe logs
  from places that cannot let an exception through, so the line is lost.
  A conflict callback that throws aborts and rolls back the apply, and
  its exception reaches the caller once SQLite has returned.
- `Database::subscribe` fires for a change from any channel made through
  `replica()` or `peer()` and for local writes, over any mix of tables.
- A replica refuses a schema mismatch by default (`SchemaPolicy::Refuse`);
  adopting the master's schema is opt-in (`SchemaPolicy::Adopt`).
- A master's sequence is no longer a count of changesets. It takes a number
  that no changeset carries when it restarts on a database a master has run
  on, when another connection commits, and when its schema changes. A Live
  replica that meets the gap starts a round by itself (up to v0.39.0 it
  threw `ProtocolError` and needed `converge()`). The changeset that showed
  the gap is not kept: the round's answer brings it back. A changeset held
  past a gap when the replica goes Live starts a round too, rather than
  waiting for the next live changeset. Every round starts with nothing
  held, and a replica holding 64 changesets sheds the highest when another
  arrives. It remembers the highest it shed, and starts a round if it goes
  Live below that. A changeset lost while later ones arrive therefore costs
  two rounds, each answered with the same replay. With
  `changeset_queue_size` above 64, a replay that reaches past sequence 65
  takes one more round for every 64 changesets (`2 + (n - 2) / 64` rounds
  for a replay through sequence n), and each round replays the queue from
  where the replica then stands: with a queue of 600, a replay of 521
  changesets takes 10 rounds and sends 2,906 (v0.39.0: 2 rounds, 1,042).
  With the default queue of 64 the master answers a longer gap with a
  diff, in one round. Every case converges; the table is pinned in
  `tests/test_confirming_review.cpp` and the cost is 🎯T138.
- A diff whose rows the replica's tables refuse (a constraint, or a foreign
  key left without its row) clears the replicated tables and starts a round
  from empty, once, with a warning. Any other failure (I/O, an interrupt, a
  commit hook, a callback) leaves Error with the rows as they were, and so
  does a clear that would leave a local table's foreign key without its row.
- A table with a column named `rowid` that is not its INTEGER PRIMARY KEY is
  refused (`UnsupportedTable`): the column hides the rowid sqlpipe uses.
  A generated column counts.
- `table_filter`, `owned_tables` and a `Scope` name a table, and a scope a
  column, in any case SQLite takes for the same name. A filter that named
  `users` for a table created as `Users` used to leave it out without a
  word. An `owned_tables` entry with `*`, `?` or `[` in it is a GLOB,
  matched by case as before; one without is a name. Two scopes that spell
  a table differently are merged by `scope_union` as one table, and a
  query that reads one table under two spellings is narrowed (as a
  subscription and by `scope_of_query`) as the self-join it is.
- A subscription and a derived scope are narrowed only where sqlpipe's
  own comparison is SQLite's (`detail::Narrowing`, held by the randomized
  comparison with SQLite in `tests/test_sqlite_semantics.cpp`); anywhere
  else the subscription is re-evaluated on any change to a table it
  reads, and the scope takes the wider set of rows. What that changes: a
  subscription whose `WHERE` compares a `COLLATE NOCASE` or `RTRIM`
  column, a text literal with a numeric column or a number with a text
  column, or a column with `IS NOT`, is now told of every change it
  should be (it missed some), and so is one that reads a generated
  column when a column that one is computed from changes. A comparison is
  carried across a join into a scope only when both columns have the same
  affinity and collation; `scope_of_query` on a join of a NOCASE column
  to a binary one used to leave out rows the query returns. A scoped
  replica's subscriptions are re-evaluated for each share of a table they
  read. A subscription that names a table of another attached database
  is re-evaluated on every change. The cost is evaluations, never a
  missed one.
- Narrowing is for one small shape and nothing else. A subscription is
  narrowed (predicates, columns read) and a derived scope is narrowed
  (comparisons, carried comparisons, follows) only for a query sqlpipe
  positively recognises (`detail::AccountedShape`):
  - one `SELECT`, with no `DISTINCT`, `GROUP BY`, `HAVING`, compound,
    `WITH`, subquery or window;
  - `FROM` one stored table of the main database, or several distinct
    ones joined by a comma, `JOIN`, `INNER JOIN` or `CROSS JOIN`, each
    `ON` an `AND` of `column = column`; no `INDEXED BY` or
    `NOT INDEXED`; no name the temporary database or an attached one
    also uses, for anything;
  - result columns that are column references (with or without an
    alias), `*` or `t.*`; an alias is not a FROM table's column name
    unless it is that column's own, and is not `rowid`, `oid` or
    `_rowid_`;
  - a `WHERE` of `AND`, `OR` and `NOT` over comparisons (`=`, `==`,
    `<>`, `!=`, `<`, `<=`, `>`, `>=`, `IS`, `IS NOT`), `BETWEEN` and `IN`
    over a list of literals, whose operands are column references,
    literals and parameters;
  - no function call, `CAST`, `COLLATE`, `CASE`, `LIKE` or arithmetic
    anywhere;
  - `ORDER BY` only over one table, of column references, the last its
    `INTEGER PRIMARY KEY`; `LIMIT` only under such an order;
  - and the tables and columns found in the text equal to the ones
    SQLite's authorizer reports, with no function called.

  Collation and affinity are proven per comparison as before. Anything
  else takes the wide path: the subscription runs again on every change
  to a table it reads, and the scope takes those tables whole. What
  that changes: aggregates (`count(*)`, `group_concat`), `GROUP BY`,
  `DISTINCT`, an `ORDER BY` with ties and `INDEXED BY` used to be
  narrowed by column, and missed a write to a column they do not name
  that moved a row in the index SQLite read; `USING`, `NATURAL`, `IN t`,
  views and tables with an empty-named column missed updates too. The
  cost, measured on 100 updates that do not change the answer over
  20,000 rows: `count(*) ... WHERE v='bob'`, an `ORDER BY` with ties, a
  `USING` join, a `UNION ALL` and a `LIMIT` without a total order go
  from about 6 ms and no runs to about 46 ms and 100 runs unindexed
  (6.5 ms with an index on the compared column); the narrowed shape is
  unchanged.
- A query that calls a function which is not one of SQLite's own pure
  ones (a deterministic scalar or an aggregate, by
  `PRAGMA function_list`) is not known by its tables: an application's
  function may run SQL of its own, and `changes()`, `random()`,
  `last_insert_rowid()` and the current time answer by something other
  than the rows. The date and time functions (`date`, `time`,
  `datetime`, `julianday`, `unixepoch`, `strftime`, `timediff`) are of
  this kind when the time they are given is a column, since a row may
  hold the text `'now'`. In a subscription a call whose time is fixed (a
  literal, a bound value, `sqlpipe_now()`) is a function of its arguments
  and leaves the query known by its tables, and one whose time is neither
  fixed nor a column of a stored table is refused (above).
  `scope_of_query` does not look at
  the times: any of these functions, or `CURRENT_TIMESTAMP` and the like,
  gives it every replicated table. sqldeep's own functions (`sqldeep_json*`, `xml_*`,
  `jsonml_agg`, `jsx_agg`) count as pure, by name: those names are
  sqlpipe's, and an application that registers a function under one of
  them must keep it pure. A subscription whose query is not known by its
  tables is evaluated at every notify (not at a tick), and
  `scope_of_query` gives every replicated table, whole. A subscription
  that called such a function used to keep an answer the function had
  since changed, and its scope left out the rows the function read.
- A scope a replica derives from its scope queries
  (`set_scope_queries`) names only tables the replica replicates:
  those its `table_filter` leaves it, or every table that can be
  replicated. A table of the replica's own that a subscribed query
  reads is left out, as it has no rows to ask the master for.
  `set_scope_queries` with a query whose scope cannot be derived throws
  and changes nothing.
- The catalogue is read by `PRAGMA` statement on `main`. An application
  table named as a pragma's table form (`pragma_table_list`,
  `pragma_table_xinfo`, `pragma_index_list`, `pragma_function_list`, ...)
  is a table like any other. With the table form, a table named
  `pragma_table_list` emptied every derived scope, and one named
  `pragma_table_xinfo` or `pragma_index_list` stopped a master or
  replica from being made.
- A table is taken for what it is, whatever else has its name: a
  temporary table, view, index or trigger, or anything in an attached
  database, of the same name stops narrowing and nothing more.
  `scope_of_query` used to give such a table no rows at all (a
  temporary index named `t` emptied the scope of `main.t`).
- The order of rows is part of a subscription's answer only where the
  query has an `ORDER BY`. Without one SQLite may return the same rows
  in another order after any write, and a subscriber is not told of
  that.
- A changed row is found by its primary key as the changeset declares
  it (`sqlite3changeset_pk`), wherever the key stands among the columns
  and whatever its type. A table whose key was not its first column, or
  not an integer, used to have the wrong row or none read for an update,
  and a subscription could miss it.
- A schema change under live subscriptions (a replica adopting the
  master's schema, or DDL on the connection, in main, temp or an
  attached database) rebuilds every subscription against the new schema
  at the next notification, all or none, and delivers each a fresh
  result: an added or renamed column in `SELECT *` arrives with its new
  column names, and its delta is every old row removed and every new
  row added. A query the new schema cannot run throws `QueryFailed`
  naming the query at every notification until it is unsubscribed; it
  is never left silently stale. A subscription that reads a database
  other than main is prepared again at every notification, since what
  is attached under a name can be replaced without a trace. A replica's
  scopes derived from scope queries are derived again under the new
  schema, and a query that no longer prepares keeps its tables whole.
- A batch-wide failure (a locked file, an interrupt, an allocation
  failure, an unreadable schema or a failed snapshot close) aborts the
  notification and owes every subscription another evaluation. Healthy
  results and query-local errors publish together after the snapshot closes.
  A query-local error leaves the subscriber's last good rows in place
  for deltas and resets its result hash. The failed query is evaluated
  again when a known dependency or the schema changes, on a whole-batch
  retry, or on an explicit full `Database::notify()`.
- Query-local errors are data in a successful notification. Native
  `QueryWatch::failures()` exposes them from the most recent publication.
  Go exposes `Failures()` on its watch, Swift exposes `failures` on its
  `QueryWatch`, and the web binding exposes `QueryWatch.failures`. Batch-wide failures still throw or return an error
  through the binding.
- A SQLite function that returns a normal `sqlite3_result_error` is
  query-local, even if the error is transient. Retry is driven by
  invalidation of its known tables or schema, a whole-batch retry, or
  an explicit full `Database::notify()`.
- Database callbacks may write, notify again and register subscriptions.
  Callback registration schedules its first evaluation after the current
  batch. Registration evaluates pending or otherwise owed subscriptions.
  An unrelated query failure goes to its own handle. A failed initial
  evaluation retires the registration and leaves the cause on an exported
  handle through `Subscription::failure()`. Ordinary Database notification
  reports the original exception for one failure and `NotificationError`
  for multiple failures. Healthy deliveries and deferred evaluation still
  run. A destroyed handle stops receiving callbacks immediately.
- A notification holds a coherent SQLite reading by keeping prepared read
  statements open on the databases it reads. SQLite closes the implicit
  read transaction when the last active statement finishes. The watch
  checks snapshot closure before publishing. On failure it finalizes its
  own read statements, even while the caller's progress handler keeps
  cancelling. Clearing the fault and notifying again evaluates what is
  owed. The watch issues no transaction-control SQL. A transaction started
  by the caller stays theirs. SQLite itself can roll it back on certain
  errors, including `SQLITE_NOMEM`.
- A SQLite function run by the watch cannot register, unsubscribe, or
  notify the same watch while it is being evaluated. Such reentry fails
  with `InvalidState`.
- A schema read inside a transaction of the application's is not taken
  for settled. SQLite gives a rolled-back schema change's number to the
  next one, so the watch also compares the schema's text until it has
  read that schema committed, and a replica derives its scopes again.
  `BEGIN; ALTER ...; notify; ROLLBACK;` then another `ALTER` used to
  leave `SELECT *` under the rolled-back column names.
- A comparison with a literal that is not finite (`1e999`) is not used
  to narrow; the scope takes the table whole. A table that declares a
  collation only the application's connection has (one made with
  `sqlite3_create_collation`) cannot be fingerprinted: a Master over it
  throws an error that names the collation. Replicating such a table is not supported; a
  subscription on one, through `QueryWatch` on that connection, is
  re-evaluated on every change.
- A table is SQLite's or sqlpipe's own, and so not replicated or
  migrated, when its name starts with `sqlite_`, `_sqlpipe_` or
  `_sqlift_` in any case, and only then. Tables such as `"SQLite Users"`
  and `xsqlpipeData`, which the old `LIKE` patterns also took, used to
  replicate no rows while the replica reported Live, and were never
  created by a migration; they are ordinary tables now. A database that
  holds one will see it join the schema fingerprint and replication.
- **Reserved names across versions.** Releases through v0.39.0 hide
  such a table from the schema they report, so their schema for a
  database that holds one lacks it. A replica that adopted that schema
  would drop the table and its rows. A schema that includes a table the
  old rule hid therefore carries fingerprint id `0x03`
  (`SchemaFingerprintAlgo::SqliftSha256LiteralNames`) in place of `0x01`,
  and a replica that holds such a table adopts a schema only from a
  master whose fingerprint carries `0x03`; from any other it adopts
  nothing, keeps its rows, logs an error naming the table and stops in
  Error. A mixed-version pair refuses; it never deletes. Schemas without
  such a table keep `0x01` and are compatible in both directions. Two
  limits: a current master with no such table cannot be told from an
  old one, so a replica holding one refuses it under `Adopt` too (drop
  the table by hand to adopt; 🎯T141); and a v0.39.0 replica under `Adopt`
  facing a current master that has such a table retries without end
  and never goes Live, keeping its rows (that release's own fault; it
  needs the upgrade). `scripts/check-upgrade.py` runs v0.39.0 and the
  working tree as separate processes in all four pairings, under both
  policies, in the gate.
- Go: whether a table is sqlpipe's own is the same literal-prefix rule
  as C++ (`reservedTable`), whatever `PRAGMA case_sensitive_like` is.
  With the pragma on, `Migrate` used to plan `DROP TABLE` for
  `_SQLPIPE_`-prefixed tables spelt in capitals.
- Postgres: a subscription is told by table only for a `SELECT` of the
  narrowed shape above (any join) over stored tables (`relkind` `r`)
  that no table inherits from; one that reads a view, a subquery, an
  inheritance parent, or calls any function is re-evaluated on every
  notification. A subscription on a view, or on a parent when its child
  changed, used to miss the change. A child added to a table after a
  subscription on it was made is not seen until the subscription is
  made again.
- Postgres: a subscription is told of the table it names as Postgres
  reads the name. `"Users"` and `users` are two tables, and a bare
  `Users` is `users`; a query whose spelling cannot be decided from its
  text is told of both.
- A complete diff is refused for a foreign key violation only when a
  replicated table is involved; rows of two of the application's own
  tables that already disagreed no longer clear the replicated ones.
- Go: `Database.Query` with arguments, and `Database.Migrate`, return the
  error of a step that fails; `Query` used to return the rows read so far.
  Swift: `query` returns nil for it.
- No exception inside the library ends a Go or Swift process any more,
  with one exception, memory exhaustion in a schema operation: the
  bundled JSON library does not survive a failed allocation (it asserts,
  or throws from a `noexcept` function), so `Migrate`, `sqlift_extract`,
  `sqlift_diff`, `sqlift_schema_hash` and a `sqlift_parse` that succeeds
  can still end the process when memory runs out. The other sqlift entry
  points return an error then, built without a C++ allocation, and none
  lets an exception of any type out. Go: `Migrate` returns the error of a
  hash reconciliation that fails. `Replica.Reset`, `Peer.Reset` and
  `QueryWatch.Unsubscribe` now return `error`, and `Master.SchemaVersion`
  and `Replica.SchemaVersion` return `(SchemaVersion, error)`: a locked
  database is an error to handle, where v0.39.0 ended the process. A
  caller of `SchemaVersion` has to take the second value. Swift:
  `SyncPeer.reset()` logs it. TypeScript: `reset()`, `schemaVersion`, `new QueryWatch` and
  `unsubscribe` throw `SqlpipeError`. C++: `current_seq()`, `state()`,
  `scoped()`, `empty()`, `owned_tables()`, `remote_tables()`,
  `prediction_queue_size()` and `queues_while_predicting()` are
  `noexcept`.
- `flush()` can return `ErrorMsg` entries among its messages, ahead of the
  changesets: `SchemaMismatch` when the master's schema changed, and
  `ResyncNeeded` when another connection committed, when a schema change may
  have taken rows with it, and once after a master is opened on a database an
  earlier one used. A Live replica that
  refuses schema changes stops on the first, and a Peer fails on it.
- The SQLite engine speaks protocol 10 and still serves 9 and 7;
  `kProtocolVersion` is 10 (parts and withheld counts), and
  `kPartialDiffProtocolVersion` 9. A replica refused offers the version
  before its own by itself over `hello()`: 10, 9, 7. The Postgres engine
  speaks 11 and still serves 8; a Postgres replica refused at 11 offers 8.
  Schema as rows (🎯T155.4) is to take 12. Over
  `converge()` it cannot: a master older than v0.38.0 cannot read a round
  id, so it never answers. Upgrade masters first, or set
  `ReplicaConfig::protocol_version` to 7 on replicas that must reach one.
- `Database` opened with a schema drops indexes, views and triggers that
  the schema does not declare.
- npm: the package has an `exports` map with one entry, so deep imports no
  longer resolve.
- Go: `ChangesetMsg`, `BucketHashesMsg`, `DiffReadyMsg`, `ErrorMsg`,
  `NeedBucketsMsg`, `RowHashesMsg`, `MasterConfig`, `ReplicaConfig` and
  `PeerConfig` gained fields, so unkeyed struct literals of them no longer
  compile.
- C: `sqlpipe_master_config` gained `max_flush_bytes`, last. It is passed by
  value: recompile, and zero-initialise it.
- Wasm: `sqlpipe_replica_new` and `sqlpipe_peer_new` in the shim gained
  parameters.

Eligible: 2027-04-21.

## Interaction surface catalogue

Snapshot as of v0.50.0. Items annotated with stability assessments.

### Version macros

| Macro | Value | Stability |
|---|---|---|
| `SQLPIPE_VERSION` | `"0.50.0"` | **Stable** |
| `SQLPIPE_VERSION_MAJOR` | `0` | **Stable** |
| `SQLPIPE_VERSION_MINOR` | `50` | **Stable** |
| `SQLPIPE_VERSION_PATCH` | `0` | **Stable** |
| `SQLDEEP_VERSION` | `"0.23.0"` | **Stable** (bundled) |
| `SQLIFT_VERSION` | `"0.21.0"` | **Stable** (bundled) |

### Type aliases

| Name | Definition | Stability |
|---|---|---|
| `Seq` | `std::int64_t` | **Stable** |
| `SchemaVersion` | `std::vector<std::uint8_t>` (opaque `[algo-id][digest]` fingerprint) | **Fluid** (was `std::int32_t` through v0.25.0; widened to the full structural hash in v0.26.0) |
| `Changeset` | `std::vector<std::uint8_t>` | **Stable** |
| `Value` | `std::variant<monostate, int64_t, double, string, vector<uint8_t>>` | **Stable** |
| `SubscriptionId` | `std::uint64_t` | **Stable** |
| `RoundId` | `std::uint64_t` (a diff round's id; 0 means none) | **Fluid** (new, protocol 9) |
| `ConflictCallback` | `std::function<ConflictAction(ConflictType, const ChangeEvent&)>` | **Stable** |
| `ProgressCallback` | `std::function<void(const DiffProgress&)>` | **Stable** |
| `LogCallback` | `std::function<void(LogLevel, std::string_view)>` | **Stable** |
| `SchemaMismatchCallback` | `std::function<bool(const SchemaVersion& remote, const SchemaVersion& local, const std::string& remote_schema_sql)>` | **Fluid** (fingerprints became opaque bytes, passed by const-ref, in v0.26.0) |
| `ApproveOwnershipCallback` | `std::function<bool(const std::set<std::string>&)>` | **Stable** |
| `FlushCallback` | `std::function<void(const std::vector<OutMessage>&)>` | **Fluid** (took `Message` v0.17.0–v0.23.0; restored `OutMessage` in v0.24.0) |
| `SinkCallback` | `std::function<void(const OutMessage&)>` | **Fluid** (took `Message` v0.17.0–v0.23.0; restored `OutMessage` in v0.24.0) |
| `SubscriptionCallback` | `std::function<void(const QueryResult&)>` | **Fluid** (new in v0.19.0) |
| `ChangesCallback` | `std::function<void(const std::set<std::string>& tables)>` | **Fluid** (new) |
| `BlobReadCallback` | `std::function<std::size_t(std::span<std::uint8_t> dst)>` | **Fluid** (new) |

### Enums

| Enum | Variants | Stability |
|---|---|---|
| `OpType` | `Insert=1, Update=2, Delete=3` | **Stable** |
| `Delivery` | `Reliable=0, BestEffort=1` | **Fluid** (introduced v0.15.0, removed v0.17.0, reinstated v0.24.0) |
| `ConflictAction` | `Omit, Replace, Abort` | **Stable** |
| `ConflictType` | `Data, NotFound, Conflict, Constraint, ForeignKey` | **Stable** |
| `ErrorCode` | `Ok=0, SqliteError, ProtocolError, SchemaMismatch, InvalidState, OwnershipRejected, WithoutRowidTable, PostgresError, UnsupportedTable, QueryFailed, ResyncNeeded, ScopeRefused` | **Stable** (`QueryFailed` is local; it is not a wire `ErrorMsg`. `ScopeRefused` is new and local too: `query_scope` refusing a query's shape. `ResyncNeeded` is new and is a request to converge, not a failure) |
| `DiffPhase` | `ComputingBuckets, ComparingBuckets, ComputingRowHashes, BuildingPatchset, ApplyingPatchset` | **Stable** |
| `LogLevel` | `Debug=0, Info, Warn, Error` | **Stable** |
| `MessageTag` | `Hello=0x01, Changeset=0x03, Ack=0x08, Error=0x09, BucketHashes=0x0A, NeedBuckets=0x0B, RowHashes=0x0C, DiffReady=0x0D` | **Stable** |
| `SenderRole` | `AsMaster=0, AsReplica=1` | **Stable** |
| `PeerRole` | `Client, Server` | **Stable** |
| `SchemaPolicy` | `Refuse, Adopt` | **Fluid** (new; `Refuse` is the default, where a replica used to adopt) |
| `SchemaFingerprintAlgo` | `SqliftSha256=0x01, SqliftSha256LiteralNames=0x03` | **Fluid** (`0x03` is new: the first byte of a fingerprint whose schema has a table releases through v0.39.0 hid) |
| `Replica::State` | `Init, Handshake, DiffBuckets, DiffRows, Live, Error` | **Stable** |
| `Peer::State` | `Init, Negotiating, Diffing, Live, Error` | **Stable** |
| `BlobStatus` | `Absent=0, Partial=1, Complete=2` | **Fluid** (new) |

### Structs (data types)

| Struct | Fields | Stability |
|---|---|---|
| `ChangeEvent` | `table, op, pk_flags, old_values, new_values` | **Stable** |
| `QueryResult` | `id, columns, rows, delta` | **Stable** (`delta` new: set only for a subscription made with `SubscribeOptions::deltas`) |
| `QueryDelta` | `added, removed, changed` | **Fluid** (new) |
| `SubscribeOptions` | `params, deltas, key` | **Fluid** (new) |
| `DiffProgress` | `phase, table, items_done, items_total` | **Stable** |
| `HashStats` | `rows_hashed, full_scans` | **Fluid** (new) |
| `Scope`, `TableScope`, `ScopeClause`, `ScopeTerm`, `ScopeFollow`, `ScopeOp` | Scoped replication (docs/scoped-replication.md) | **Fluid** (new) |
| `MasterViewConfig` | `limit, fixed` | **Fluid** (new) |
| `BlobInfo` | `status, size, chunks_have, chunks_total, bytes_have` | **Fluid** (new) |
| `HandleResult` | `messages: vector<OutMessage>, changes` | **Fluid** (carried `vector<Message>` v0.17.0–v0.23.0; `subscriptions` removed) |
| `PeerHandleResult` | `messages: vector<PeerOutMessage>, changes` | **Fluid** (carried `vector<PeerMessage>` v0.17.0–v0.23.0; `subscriptions` removed) |
| `PeerMessage` | `sender_role, payload` | **Stable** |
| `OutMessage` | `msg: Message, delivery: Delivery` | **Fluid** (introduced v0.15.0, removed v0.17.0, reinstated v0.24.0) |
| `PeerOutMessage` | `msg: PeerMessage, delivery: Delivery` | **Fluid** (introduced v0.15.0, removed v0.17.0, reinstated v0.24.0) |

### Message structs

| Struct | Fields | Stability |
|---|---|---|
| `HelloMsg` | `protocol_version, schema_version, owned_tables, last_seq` | **Stable** |
| `ChangesetMsg` | `seq, data, scoped, deletes, part, parts` | **Stable** (`scoped`, `deletes` new: a MasterView's share for a scoped replica; absent from the wire otherwise. `part`, `parts` **Fluid** (new): one changeset larger than a message, as parts under one sequence number, protocol 10 and Postgres 11 only, after empty changesets that hold the commit's other sequence numbers; `share_for_version` gives an older session its own form; absent from the wire when `parts` is 1) |
| `AckMsg` | `seq` | **Stable** |
| `ErrorMsg` | `code, detail, remote_schema_version, remote_schema_sql, round` | **Stable** (`round` is protocol 9, absent from the wire when 0) |
| `BucketHashEntry` | `table, bucket_lo, bucket_hi, hash, row_count` | **Stable** |
| `BucketHashesMsg` | `buckets, last_seq, protocol_version, schema_version, round, scope` | **Stable** (last_seq/protocol_version/schema_version added v0.16.0; `round` and `scope` are protocol 9, absent from the wire when unset) |
| `NeedBucketRange` | `table, lo, hi` | **Stable** |
| `NeedBucketsMsg` | `ranges, round` | **Stable** (`round` is protocol 9, absent from the wire when 0) |
| `RowHashRun` | `start_rowid, count, hashes` | **Stable** |
| `RowHashesEntry` | `table, lo, hi, runs` | **Stable** |
| `RowHashesMsg` | `entries, round` | **Stable** (`round` is protocol 9, absent from the wire when 0) |
| `TableDeletes` | `table, rowids` | **Stable** |
| `DiffReadyMsg` | `seq, patchset, deletes, partial, round, scoped, withheld` | **Stable** (`partial`, `round`, `scoped` are protocol 9, absent from the wire when unset; `withheld` **Fluid** (new): rows a complete diff left out because no message carries them, protocol 10 and Postgres 11, absent from the wire when 0) |
| `Message` | `variant<HelloMsg, ChangesetMsg, AckMsg, ErrorMsg, BucketHashesMsg, NeedBucketsMsg, RowHashesMsg, DiffReadyMsg>` | **Stable** |

### Config structs

| Struct | Fields | Stability |
|---|---|---|
| `MasterConfig` | `table_filter, seq_key, bucket_size, diff_chunk_bytes, incremental_hashes, resync_on_foreign_commit, on_progress, on_schema_mismatch, on_log, on_flush, changeset_queue_size, exclusive_replica, origin, origin_columns, schema, max_flush_bytes` | **Stable** (`exclusive_replica` added for single-replica masters; Peer sets it; `origin` and `origin_columns` are new; `schema` and `max_flush_bytes` are new, last so positional initialisation is unchanged) |
| `ReplicaConfig` | `on_conflict, table_filter, seq_key, bucket_size, incremental_hashes, on_progress, on_schema_mismatch, on_log, on_changes, queue_while_predicting, protocol_version, schema_policy, origin, origin_columns, receiver, schema, schema_role` | **Stable** (`queue_while_predicting` added for prediction hold; `on_changes`, `protocol_version`, `schema_policy`, `origin`, `origin_columns` and `receiver` are new; `schema` and `schema_role` are new, last so positional initialisation is unchanged) |
| `Origin`, `Master::origin()`, `origin_tables_sql()`, `stable_row_id()` | row-partitioned shared tables, and the two reserved tables `sqlpipe_origin_claim` and `sqlpipe_origin_grant` | **New** (SQLite engine) |
| `blob_tables_sql()`, `put_blob()`, `BlobWriter`, `blob_state()`, `open_blob()`, `BlobStream`, `garbage_collect()` (and `Database` methods), `blob_master_config()`, `blob_replica_config()` | content-addressed blob store over `sqlpipe_blob` and `sqlpipe_blob_chunk` (64 KiB chunks, ~1 MiB commits, verified streaming reads, connection-close lifetime safety) | **New** (SQLite engine) |
| `SchemaRole`, `migrate_schema()`, `define()`, `schema_tables()`, `schema_sql()` | named schemas on one database (docs/schema-as-rows.md section 4), and the local tables `_sqlpipe_member` and `_sqlpipe_kept` | **New** (SQLite engine; C++ only until protocol 12) |
| `set_authorizer()` | the application's authorizer, put back after each moment sqlpipe sets its own (SQLite cannot read one back) | **New** |
| `PeerConfig` | `role, owned_tables, table_filter, approve_ownership, on_conflict, on_changes, on_progress, on_schema_mismatch, on_log, schema_policy, approve_any_ownership` | **Stable** (owned_tables accepts glob patterns since v0.18.0, and an entry without `*`, `?` or `[` is a name in any case; `on_changes` and `schema_policy` are new; `approve_any_ownership` is new, last so positional initialisation is unchanged: since 0.46.0 a peer without `approve_ownership` refuses a claim unless it is set, and `table_filter` bounds a claim without approving it) |
| `RelayConfig` | `table_filter, on_conflict, on_schema_mismatch, on_log` | **Stable** |

### Constants

| Name | Value | Stability |
|---|---|---|
| `kProtocolVersion` | `10` | **Stable** (newest version offered; 10 adds `ChangesetMsg::parts` and `DiffReadyMsg::withheld`) |
| `kPartialDiffProtocolVersion` | `9` | **Fluid** (new: the first version with round ids, scopes and `DiffReadyMsg::partial`) |
| `kPostgresProtocolVersion`, `kPostgresBaseProtocolVersion` | `11`, `8` | **Fluid** (11 adds parts and withheld counts on the Postgres engine; `postgres_protocol_supported(v)` names the set) |
| `kMaxChangesetParts`, `kMaxGatheredChangesetBytes` | `1024`, `256 << 20` | **Fluid** (new: the most parts, and bytes, a replica gathers for one changeset) |
| `kBaseProtocolVersion` | `7` | **Stable** (oldest version still served; `protocol_supported(v)` names the set) |
| `kDefaultBucketSize` | `1024` | **Stable** |
| `kDefaultDiffChunkBytes` | `16 * 1024 * 1024` (16 MiB) | **Fluid** (new) |
| `kMaxMessageSize` | `64 * 1024 * 1024` (64 MB) | **Stable** |
| `kMessageOverheadBytes` | `1024 * 1024` (1 MiB) | **Fluid** (new) |
| `kMaxChangesetBytes` | `kMaxMessageSize - kMessageOverheadBytes` (63 MiB) | **Fluid** (new: the largest changeset or patchset in one message; a row larger than this as an insert is never sent) |
| `kMaxArrayCount` | `10'000'000` (10 M) | **Stable** |
| `kBlobChunkSize`, `kBlobTxnBytes` | `64 * 1024`, `1024 * 1024` | **Fluid** (new) |

### Error class

```cpp
class Error : public std::runtime_error {
    Error(ErrorCode code, const std::string& msg);
    ErrorCode code() const noexcept;
};
```

**Stability**: **Stable**

### Master class

```cpp
class Master {
    explicit Master(sqlite3* db, const MasterConfig& config = {});
    ~Master();
    Master(Master&&) noexcept;
    Master& operator=(Master&&) noexcept;

    void exec(const std::string& sql);
    std::vector<OutMessage> flush();
    std::vector<OutMessage> handle_message(const Message& msg);
    Seq current_seq() const noexcept;
    SchemaVersion schema_version() const;
    HashStats hash_stats() const;
    std::uint64_t rows_too_large() const noexcept;  // Fluid (new)
};
```

**Stability**: **Stable** (`rows_too_large` **Fluid**, new: rows left out because no message carries them; Go `Master.RowsTooLarge`, Swift `Master.rowsTooLarge`, C `sqlpipe_master_rows_too_large`)

### Replica class

```cpp
class Replica {
    explicit Replica(sqlite3* db, ReplicaConfig config = {});
    ~Replica();
    Replica(Replica&&) noexcept;
    Replica& operator=(Replica&&) noexcept;

    OutMessage hello() const;
    std::vector<OutMessage> converge();
    HandleResult handle_message(const Message& msg);
    HandleResult handle_messages(std::span<const Message> msgs);
    void begin_prediction();
    void commit_prediction();
    HandleResult end_prediction();
    void rollback_prediction();
    std::size_t prediction_queue_size() const noexcept;
    bool queues_while_predicting() const noexcept;
    void reset();
    Seq current_seq() const noexcept;
    std::uint64_t rows_withheld() const;  // Fluid (new); throws Error when it cannot be read
    HashStats hash_stats() const;
    void set_scope(std::optional<Scope> scope);
    void set_scope_queries(std::vector<std::string> queries);  // new; replaces scope_from_subscriptions
    const std::optional<Scope>& scope() const;
    std::optional<Seq> observed_remote_seq() const;
    SchemaVersion schema_version() const;
    State state() const noexcept;
    SyncStatus sync_status() const;
};
```

**Stability**: **Stable** (`rows_withheld` **Fluid**, new: rows the last
complete diff left out because no message carries them; Go
`Replica.RowsWithheld` (returns an error), Swift `TruthReplica.rowsWithheld`
(throws), C `sqlpipe_replica_rows_withheld` (returns `sqlpipe_error`, count
through an out parameter); converge() added v0.16.0; `end_prediction` /
`prediction_queue_size` / `queues_while_predicting` /
`queue_while_predicting` added for optional inbound queue during prediction)

### Peer class

```cpp
class Peer {
    explicit Peer(sqlite3* db, PeerConfig config = {});
    ~Peer();
    Peer(Peer&&) noexcept;
    Peer& operator=(Peer&&) noexcept;

    std::vector<PeerOutMessage> start();
    std::vector<PeerOutMessage> flush();
    PeerHandleResult handle_message(const PeerMessage& msg);
    void reset();
    State state() const noexcept;
    SyncStatus sync_status() const;
    const std::set<std::string>& owned_tables() const noexcept;
    const std::set<std::string>& remote_tables() const noexcept;
};
```

**Stability**: **Stable**

### Relay class

```cpp
class Relay {
    explicit Relay(sqlite3* db, RelayConfig config = {});
    ~Relay();
    Relay(Relay&&) noexcept;
    Relay& operator=(Relay&&) noexcept;

    std::size_t add_sink(SinkCallback cb);
    void remove_sink(std::size_t id);
    OutMessage hello();
    std::vector<OutMessage> handle_upstream(const Message& msg);
    std::vector<OutMessage> handle_downstream(const Message& msg);
    void reset();
};
```

**Stability**: **Stable**

### QueryWatch class

```cpp
class QueryWatch {
    explicit QueryWatch(sqlite3* db);
    ~QueryWatch();
    QueryWatch(QueryWatch&&) noexcept;
    QueryWatch& operator=(QueryWatch&&) noexcept;

    SubscriptionId subscribe(const std::string& sql);
    SubscriptionId subscribe(const std::string& sql, std::vector<Value> params);  // new
    SubscriptionId subscribe(const std::string& sql, SubscribeOptions options);   // new
    void unsubscribe(SubscriptionId id);
    std::vector<QueryResult> notify(const std::set<std::string>& affected_tables);
    std::vector<QueryResult> notify(const std::set<std::string>& affected_tables,
                                    const Changeset& changeset_data);
    bool empty() const noexcept;
    std::size_t subscription_count() const;
    std::optional<std::chrono::system_clock::time_point>
        next_time_boundary() const;                                               // new
    std::vector<QueryResult> tick();                                              // new
};
```

**Stability**: **Stable**; `next_time_boundary` and `tick` are **Fluid** (new).

Subscribing a query that reads SQLite's clock throws `QueryFailed` naming
`sqlpipe_now`: see the migration list at the top.

### Database class

```cpp
class Database {
    explicit Database(const std::string& path, const std::string& schema_ddl = {});
    ~Database();
    Database(Database&&) noexcept;
    Database& operator=(Database&&) noexcept;

    void exec(const std::string& sql);
    void exec(const std::string& sql, const std::vector<Value>& params);          // new
    QueryResult query(const std::string& sql) const;
    QueryResult query(const std::string& sql,
                      const std::vector<Value>& params) const;                   // new
    Subscription subscribe(const std::string& sql, SubscriptionCallback cb);
    Subscription subscribe(const std::string& sql, std::vector<Value> params,
                           SubscriptionCallback cb);                              // new
    Subscription subscribe(const std::string& sql, SubscribeOptions options,
                           SubscriptionCallback cb);                              // new
    Replica replica();                                                            // new
    Replica replica(ReplicaConfig config);                                        // new
    Peer peer(PeerConfig config);                                                 // new
    void notify(const std::set<std::string>& affected_tables);
    void notify();
    std::optional<std::chrono::system_clock::time_point>
        next_time_boundary() const;                                               // new
    void tick();                                                                  // new
    std::size_t subscription_count() const;
    sqlite3* handle() const;
    std::string put_blob(std::span<const std::uint8_t> data);                     // new
    std::string put_blob(const BlobReadCallback& reader);                         // new
    BlobInfo blob_state(std::string_view sha256) const;                           // new
    BlobStream open_blob(std::string_view sha256) const;                          // new
    std::size_t garbage_collect(const std::set<std::string>& keep);               // new
    static std::string migration(const std::string& from_ddl, const std::string& to_ddl);
};
```

**Stability**: **Fluid** (new in v0.19.0 — API shape may evolve before 1.0)

### Subscription class

```cpp
class Subscription {
    ~Subscription();  // auto-unsubscribes
    Subscription(Subscription&&) noexcept;
    Subscription& operator=(Subscription&&) noexcept;
};
```

**Stability**: **Fluid** (new in v0.19.0)

### Free functions

| Signature | Stability |
|---|---|
| `std::vector<uint8_t> serialize(const Message&)` | **Stable** |
| `Message deserialize(std::span<const uint8_t>)` | **Stable** |
| `std::vector<uint8_t> serialize(const PeerMessage&)` | **Stable** |
| `PeerMessage deserialize_peer(std::span<const uint8_t>)` | **Stable** |
| `Scope scope_of_query(sqlite3*, const std::string& sql)`, `Scope scope_union(const Scope&, const Scope&)` | **Fluid** (new) |
| `Scope query_scope(sqlite3*, const std::string& sql)`, `Scope query_scope(sqlite3*, const std::vector<std::string>&)`, `Replica::set_query_scope(queries)`, `MasterViewConfig::limit_queries`, `fixed_queries`, `TableScope::columns`, `Scope::project(table, columns)` | **Fluid** (new: column projection and scopes stated as SQL; a query of a shape not accepted throws `ScopeRefused` and is never widened; a list of queries is one scope or is refused; a `MasterView` sends rows only under a scope it has granted, and a grant ends with the schema it was made under; the accepted shapes grow by rungs, docs/scoped-replication.md. C++, C and Go; not yet Swift or TypeScript) |
| `std::string scope_to_json(const Scope&)`, `Scope scope_from_json(std::string_view)` | **Fluid** (new; the form the bindings pass a scope in) |
| `class MasterView` — `MasterView(Master&, MasterViewConfig = {})`, `handle_message`, `filter`, `scoped` | **Fluid** (new; SQLite only; also in Go, Swift and TypeScript) |
| `std::uint32_t session_version(const Message&, std::uint32_t so_far)`, `std::vector<OutMessage> share_for_version(const std::vector<OutMessage>&, std::uint32_t)` | **Fluid** (new: one session's share of a flush for its protocol version; Go `SessionVersion`, `ShareForVersion`; Swift `shareForVersion`; C `sqlpipe_share_for_version`) |
| `void sync_handshake(Master&, Replica&)` | **Stable** (throws if the replica is in `Error` when the exchange stops; an auto-migration back to `Init` does not) |
| `void sync_handshake(Peer& client, Peer& server)` | **Stable** (throws if the exchange stops before both peers are `Live`) |
| `void sync_handshake(Master&, Relay&)` | **Stable** (throws if the exchange includes an `ErrorMsg`) |
| `QueryResult query(sqlite3* db, const std::string& sql)` | **Stable** |
| `QueryResult query(sqlite3* db, const std::string& sql, const std::vector<Value>& params)` | **Fluid** (new) |
| `constexpr bool protocol_supported(std::uint32_t v)` | **Fluid** (new) |
| SQL function `sqlpipe_now('<step>')` (`kNowFunction`): the time floored to a UTC step of whole seconds, minutes, hours or days, as `datetime('now')` writes it; registered by `Database`, `QueryWatch(sqlite3*)` and `set_clock` | **Fluid** (new; SQLite only) |
| `using WallClock`, `void set_clock(sqlite3*, WallClock)`, `void set_time(sqlite3*, std::int64_t unix_ms)`, `std::chrono::system_clock::time_point clock_now(sqlite3*)`, `kFirstTimeMs`, `kEndTimeMs` (the years 1678 to 2261) | **Fluid** (new; see "Time in the bindings") |
| `std::string generate_migration(const std::string&, const std::string&)` | **Fluid** (new in v0.19.0) |

### Time in the bindings

Every binding has the same four calls, and runs one shared scenario over them
(`go/sqlpipe/testdata/granular-time.json`). All are **Fluid** (new).

| C++ | C | Go | Swift | TypeScript |
|---|---|---|---|---|
| `QueryWatch::next_time_boundary()` | `sqlpipe_query_watch_next_time` | `QueryWatch.NextTimeBoundary` | `QueryWatch.nextTimeBoundary()` | `QueryWatch.nextTimeBoundary()` |
| `QueryWatch::tick()` | `sqlpipe_query_watch_tick` | `QueryWatch.Tick` | `QueryWatch.tick()` | `QueryWatch.tick()` |
| `set_time(db, unix_ms)` | `sqlpipe_set_time` | `Database.SetTime` | `QueryWatch.setTime(_:)` | `Database.setTime(time)` |
| `set_clock(db, {})` | `sqlpipe_clear_time` | `Database.ClearTime` | `QueryWatch.clearTime()` | `Database.clearTime()` |

### Bundled C APIs (sqldeep, sqlift)

The following C APIs are bundled into `dist/sqlpipe.h` and available to consumers. They are pass-through wrappers of the standalone sqldeep and sqlift libraries.

| Function | Stability |
|---|---|
| `sqldeep_transpile()` | **Stable** (matches sqldeep 0.8.0) |
| `sqldeep_transpile_fk()` | **Stable** |
| `sqldeep_transpile_backend()` | **Stable** |
| `sqldeep_transpile_fk_backend()` | **Stable** |
| `sqldeep_backend` enum (`SQLDEEP_SQLITE`, `SQLDEEP_POSTGRES`, `SQLDEEP_SQLITE_VANILLA`) | **Stable** (`_VANILLA` added in sqldeep 0.21.0) |
| `sqldeep_version()` / `sqldeep_free()` | **Stable** |
| `sqldeep_register_sqlite(db)` | **Fluid** (renamed from `sqldeep_register_sqlite_xml` in v0.24.0; now also registers `sqldeep_json*`) |
| SQLite: `xml_element()`, `xml_attrs()`, `xml_agg()` | **Fluid** (BLOB output since sqldeep 0.17.0) |
| SQLite: `xml_element_jsonml()`, `xml_attrs_jsonml()`, `jsonml_agg()` | **Fluid** (BLOB output since sqldeep 0.17.0) |
| SQLite: `xml_element_jsx()`, `xml_attrs_jsx()`, `jsx_agg()` | **Fluid** (new in v0.24.0, JSX BLOB output) |
| SQLite: `sqldeep_json()`, `sqldeep_json_object()`, `sqldeep_json_array()`, `sqldeep_json_group_array()` | **Fluid** (new in v0.24.0, BLOB output for JSON aggregates) |
| `sqlift_parse()` / `sqlift_diff()` | **Stable** (matches sqlift 0.20.0; data-dependent changes are tagged on plan ops rather than thrown by `sqlift_diff`; a column in the desired schema may carry `fill`, the expression existing rows get, **Fluid**) |
| `sqlift_apply()` | **Fluid** (signature stable since v0.22.0; v0.23.0 added `SQLIFT_ALLOW_LOOSEN` and `SQLIFT_ALLOW_DATA_DEPENDENT` opt-ins; `BreakingChangeError` is now an apply-time policy gate) |
| `sqlift_extract()` / `sqlift_db_wrap()` / `sqlift_db_close()` | **Stable** |
| `sqlift_schema_hash()` / `sqlift_detect_redundant_indexes()` | **Stable** (the hash string gained a `v2:` prefix in sqlift 0.19.0) |
| `sqlift_schema_hash_v1()` | **Fluid** (new in sqlift 0.19.0: the hash as sqlift 0.18.0 computed it; sqlpipe's schema fingerprint uses it) |
| `SQLIFT_ALLOW_DROP_DERIVED` | **Fluid** (new in sqlift 0.19.0) |
| `sqlift_free()` | **Stable** |

### Wire format

| Format | Description | Stability |
|---|---|---|
| Message frame | `[4B LE length][1B tag][payload]` | **Stable** |
| PeerMessage frame | `[4B LE length][1B sender_role][1B tag][payload]` | **Stable** |
| Changeset compression | `[u32 len][u8 type][data]` — `0x00` uncompressed, `0x01` LZ4 | **Stable** |

### Internal storage

| Table | Schema | Stability |
|---|---|---|
| `_sqlpipe_meta` | `CREATE TABLE _sqlpipe_meta(key TEXT PRIMARY KEY, value)` | **Stable** |
| `_sqlpipe_brought` | `CREATE TABLE _sqlpipe_brought(tbl, key, hash, PRIMARY KEY (tbl, key)) WITHOUT ROWID`; only where a Replica has an `origin`: a hash of each row of a partitioned table as a channel brought it in | **New** |

Keys: `seq` (Master/Replica solo), `master_seq` / `replica_seq` (Peer mode),
`relay_up_seq` / `relay_down_seq` (Relay). An older relay's single `seq` key
is not migrated; the next handshake resyncs. Beside a Replica's key are
`<key>_dirty` and `<key>_schema`, the schema it last saw. A store without the
second (made before 0.43) compares once when it is opened.

## Recovery contract

Normative text for resynchronization versus transport reconnect, replication
progress versus source freshness, and latest-state subscriptions versus
exactly-once events lives in `README.md` ("Recovery, health, and
subscriptions"). `SyncStatus::Live` is not source freshness. Subscription
delivery is synchronous backpressure with no result queue;
`handle_messages` coalesces a burst to the latest result and may omit
intermediates. The C++ fault suite claims are listed there. They include
delayed NeedBuckets after an earlier DiffReady, a scalar override after
peer closure, and raw watch query failures that report a diagnostic,
retain the registration, and deliver again after repair. Go `RunPeer`
serializes native peer calls and joins its receivers before returning.
That runner has no stall timer. Swift, Wasm, Postgres fault injection,
one-shot `Query`, provider auth, and a
separate OS process per endpoint remain outside that evidence.

## Language bindings (outside the C++ 1.0 contract)

The catalogue above is `dist/sqlpipe.h`. Bindings are copies and FFI shims,
not a second stability contract:

| Surface | vs C++ HEAD |
|---|---|
| Go (`go/sqlpipe`) | C-API encodes HandleResult as `[u32 count][[serialized msg][u8 delivery]]…`. Go also has its own `Serialize`/`Deserialize`. Prediction is present. `transport/ws` (`Conn`, `Server`, `Client`), a separate Go module since the release after v0.50.0, is new and **Fluid**. The blob store is present, with `BlobMasterConfig` and `BlobReplicaConfig`. |
| Swift (`Package.swift`, `swift/`) | SPM `CSqlpipe` + `Sqlpipe`. Prediction and `converge()` via `TruthReplica`; both take a `SchemaPolicy`, and `TruthReplica` a protocol version. The owner gate runs `swift test`, including independent logs and live replication. The blob store is present; `Master` takes no configuration, so it has no `max_flush_bytes`, and `TruthReplica` takes a `bucketSize`. |
| Wasm/TS (`web/`) | `Replica.converge()` is present. **Reduced surface:** no prediction API (`begin_prediction` / `queue_while_predicting` are absent from `sqlpipe_wapi.cpp`). HandleResult uses the shared C-API encoding `[u32 count][[serialized msg][u8 delivery]]…`. Rebuild the Wasm module and TS wrapper together: older modules omit delivery bytes. The blob store is present; `MasterConfig` has no `max_flush_bytes` or `diff_chunk_bytes`. |
| Relay | C++ only; no C ABI. |

`scripts/bundle-deps.sh` copies `dist/sqlpipe.{h,cpp}` into Go and Swift.
The owner gate checks every generated wrapper copy with `scripts/sync-wrappers.py --check`.

## Gaps

- Replication apply refuses connections with TEMP triggers. SQLite's trigger
  disable setting deliberately leaves TEMP triggers enabled; refusing the
  connection prevents their side effects from silently diverging rows.
- Database and Subscription APIs are new and marked Fluid — need real-world
  usage to validate the design before stabilising.
- Database does not yet expose sqldeep FK-guided transpilation (only
  convention-based). May need a method to register foreign keys.

## Out of scope for 1.0

- Subscription prepared statement sharing (statement cache keyed by SQL text
  for duplicate queries).
- Multi-master replication (more than two peers).
- WITHOUT ROWID tables, and any table whose primary key is not a single
  ascending `INTEGER PRIMARY KEY` rowid alias (composite, non-`INTEGER`, or
  `INTEGER PRIMARY KEY DESC`). Diff sync is rowid-keyed and requires a rowid
  alias; such tables are rejected at construction.
- Incremental View Maintenance for subscriptions.


Unreleased T30 remediation changes the Wasm binding buffer framing to the shared
native FFI format, adding delivery bytes. Rebuild the Wasm module and TS wrapper
together. This resets settling for that binding when shipped; it does not change
the transport protocol or the C++ API. Prediction remains unsupported on Wasm.
