# Scoped replication

> Design principles: [principles.md](principles.md), principle 2 and 4: a scope is a view of the shared facts, not a subscription to a message stream.

A replica normally holds every row of every table it tracks. A **scope**
lets it hold part of the database: the rows its subscriptions read, the
rows one user may see, or a set the server fixes. The master sends such a
replica only those rows, live and in diffs.

This note settles the design (🎯T113, 🎯T128). The API is in
`dist/sqlpipe.h` (`Scope`, `MasterView`, `Replica::set_scope`,
`scope_of_query`); the tests are `tests/test_scoped.cpp`. Go, Swift and
TypeScript have the same API (see "Bindings" below).

## The idea in one paragraph

A scoped replica's rows are its claim. In a diff round it hashes every row
it holds, as any replica does, and sends its scope along. The master
hashes only the rows the scope admits and compares. A row the replica
lacks is sent; a row the replica holds that the scope no longer admits
looks, to the comparison, like a row the master does not have, and is
deleted. Nothing else is needed for the two to agree: no predicate is
evaluated on the replica, no change log is kept, and the master keeps no
per-replica state that a lost message could leave stale.

## What a scope is

```cpp
Scope s;
s.where("customers", {{"region", ScopeOp::Eq, {std::string("EU")}}});
s.where("orders", {}, {{"customer_id", "customers"}});   // follows customers
s.whole("notes");
```

Per table, a scope is a list of clauses; a row is in scope if any clause
holds. A clause is a conjunction of:

- **terms**: `column <op> literal`, with `=`, `<>`, `<`, `<=`, `>`, `>=`,
  `IS NULL`, `IS NOT NULL` and `IN (...)`;
- **follows**: `column` holds the rowid of a row of a parent table, and
  that parent row is in the parent's scope. This is how "the orders of
  the customers I can see" is said. Follows chain (items follow orders
  follow customers) and must not form a cycle.

A table the scope does not list has no rows in scope. `nullopt` in place
of a scope means everything.

A scope is data, not SQL. The master checks every table and column name
against its own schema, quotes them, and writes every value as a literal.
A name the database does not have is refused with a `ProtocolError` for
that round.

### Supported query shapes

`scope_of_query(db, sql)` derives a scope from a query. It lists every
table SQLite reads to run the query, and narrows a table to the literal
comparisons the query makes on it, including one that carries across an
equijoin (`JOIN customers c ON o.customer_id = c.id WHERE c.id = 3` also
gives `orders.customer_id = 3`). A table joined by an inner equijoin to
the key of a narrowed table follows it:

```sql
SELECT o.id FROM orders o JOIN customers c ON o.customer_id = c.id
WHERE c.region = 'EU'
-- customers: region = 'EU'      orders: customer_id follows customers
```

The join may be written with `JOIN ... ON` or as a comparison in `WHERE`,
and follows chain through several joins. A follow is derived only for a
join on the parent's `INTEGER PRIMARY KEY`, only when the parent is
narrowed (following a whole table gains nothing), and never so as to form
a cycle.

It narrows only a query of one small shape, which it must positively
recognise: one `SELECT` of plain column references (or `*`) from one
stored table of the main database, or from several distinct ones joined
on column equality; a `WHERE` of `AND`, `OR` and `NOT` over comparisons,
`BETWEEN` and `IN (list)` between columns and literals; no function, no
expression; an `ORDER BY` only over one table and ending on its
`INTEGER PRIMARY KEY`, and a `LIMIT` only under one; and the tables and
columns found in its text equal to the ones SQLite reports reading. Any
other query leaves every table it reads whole and derives no follow.
That includes:

| Shape | Why |
|---|---|
| An outer join | Rows that fail a comparison still decide which rows are padded with NULLs |
| A subquery, `EXISTS`, `IN t` or `IN (SELECT ...)` | It may read the same table without the comparison |
| A view or a CTE | Its tables are read out of sight of the text (the scope lists the tables, not the view) |
| `USING` or `NATURAL` | The join columns are not written in the text |
| A table scanned twice (a self-join) | The comparison restricts one side only |
| `UNION`, `INTERSECT`, `EXCEPT` | Each branch restricts its own scan |
| An aggregate, `GROUP BY`, `DISTINCT`, `INDEXED BY` | The answer follows the order of the index SQLite reads |
| An `ORDER BY` with ties, or a `LIMIT` without a total order | Ties are broken by that same order |
| Any function call or expression (`lower(v)`, `id + 1`, `LIKE`, `COLLATE`) | What it depends on is not established |
| A name the temporary database or an attached one also uses | What the name means is SQLite's to say |
| A bound parameter | Its value is not in the text |
| A comparison with a literal that is not finite (`1e999`) | A scope cannot say it |

A query that calls a function other than one of SQLite's pure built-ins
(an application's function, `changes()`, `random()`) gets every
replicated table, whole: the function may read any of them.

The list is not the rule: a shape that is not recognised is left whole
whether or not it appears here. A replica whose scope is derived from
its subscriptions derives it again when the schema changes.

The result is always a superset of what the query needs: the query gives
the same answer on the rows its scope admits as on the whole database
(`tests/test_scoped.cpp`, "a query answers the same on the rows its scope
admits").

`scope_union` joins two scopes. If the follows of one run against the
follows of the other (orders follow customers in one, customers follow
orders in the other), the union drops the follows that would close the
cycle, which only widens it.

## How a row leaves scope

It is deleted from the replica, by whichever comes first:

- the live message for the flush that moved it (see below), or
- the next diff round, where the master's scoped rows no longer include
  it.

Rows that follow it go with it, though they were not written.

## How converge agrees on a partial replica

The replica sends `BucketHashesMsg` with bucket hashes over all its rows
and its scope. The master, through the replica's `MasterView`:

1. compiles the scope (narrowed to the view's limit) into one SQL
   predicate per table;
2. hashes the rows each predicate selects, in buckets, and compares;
3. on `RowHashesMsg`, builds the diff from the same predicate: inserts
   and updates for rows in scope, deletes for rows the replica holds that
   are not.

The scope compiled in step 1 is kept with the round, so the diff answers
the scope the round was started with even if the replica has asked for
another since. A `DiffReadyMsg` from a scoped round carries a flag that
tells the replica to skip its foreign-key check: a replica that holds
part of the database can hold a row whose parent it was not sent.

A scoped replica is never answered from its sequence number or the
changeset queue. Neither says which rows it holds.

## Live changes

`Master::flush()` returns one list of messages for every replica.
`MasterView::filter()` turns it into one replica's share. For each
changeset it takes the rows the changeset touched and, reading the
database as it now stands:

- a touched row the scope admits is sent whole, to insert or replace;
- a touched row the scope does not admit is named as gone. The replica
  deletes it if it holds it.

Reading the row rather than the changeset is what makes entering and
leaving scope work: a row that just entered arrives complete, not as the
update that moved it.

A row that others follow can move them without their being written. When
a touched row is inserted, deleted, or updated in a column its scope
reads, the rows that follow it are added to the touched set, and the rows
that follow those. An update to any other column adds nothing.

The share is a `ChangesetMsg` marked `scoped`, with the same sequence
number as the changeset it came from. A replica is sent one for every
flush, empty if none of its rows changed, so its sequence stays in step.

If the rows to send exceed `MasterConfig::diff_chunk_bytes`, or more than
100,000 rows moved by following, the share is sent empty and followed by
`ErrorMsg{ResyncNeeded}`. The replica converges, and the diff, which is
chunked, carries the rows.

## Who decides the scope

| | How |
|---|---|
| The replica | `Replica::set_scope(scope)`, then `converge()` |
| The replica's subscriptions | `ReplicaConfig::scope_from_subscriptions`: each `converge()` asks for the union of `scope_of_query` over the queries subscribed then, naming only tables the replica replicates (its `table_filter`, if it has one) |
| The server, as an upper bound | `MasterViewConfig::limit`: whatever the replica asks for is ANDed with it, and a follow in the request reads the limited parent |
| The server alone | `MasterViewConfig::fixed`: the replica's own scope is ignored |

These are one mechanism. A server-defined set of queries and a client's
ad hoc subscriptions differ only in who writes the scope.

Adding or removing a subscription, or changing the scope in any way, is
served by the next `converge()`: it fetches the rows now in scope and
deletes the rest. It compares the whole scope, not only the part that
changed; rows already held are not sent again.

## What a local query outside the scope returns

What the replica holds, which for rows outside its scope is nothing. A
query on the replica that reads beyond the scope is not an error and is
not forwarded: it gives the answer the held rows give. A subscription's
own query is always answered correctly when the scope came from
`scope_of_query` for it.

## What a round costs

A replica and a master each keep the bucket hashes of the last round and
rehash only the buckets written since (`MasterConfig::incremental_hashes`).
The master keeps them per table and predicate, so:

- a scoped round on a database that has not changed hashes no rows;
- a write to a scoped table rehashes the buckets written, through the
  predicate;
- a write to a table that others follow drops the hashes of the tables
  that follow it, since their rows can move without being written;
- after a scope change, only the tables whose predicate changed are
  hashed afresh. Going back to an earlier scope finds its hashes kept.

A master keeps at most 256 such entries and drops the least recently
used. A commit by another connection, a schema change, or a round inside
an open transaction falls back to reading the rows, as for whole tables.
`hash_stats().rows_hashed` counts the rows read.

## Bindings

A scope crosses into the native library as JSON (`scope_to_json`,
`scope_from_json` in C++):

```json
{"tables": [
  {"table": "customers", "any_of": [
    {"terms": [{"column": "region", "op": "=", "values": ["EU"]}]}]},
  {"table": "orders", "any_of": [
    {"follows": [{"column": "customer_id", "parent": "customers"}]}]}]}
```

`op` is one of `=`, `<>`, `<`, `<=`, `>`, `>=`, `is null`, `is not null`,
`in`. A value is an integer, a string, `{"real": n}`, `{"int": "…"}` for
an integer beyond 2^53, or `{"blob": "hex"}`.

| | Scope | Replica | Master side |
|---|---|---|---|
| Go | `sqlpipe.Scope` | `Replica.SetScope`, `Replica.Scope`, `ReplicaConfig.ScopeFromSubscriptions`, `ScopeOfQuery` | `NewMasterView`, `MasterView.HandleMessage`, `MasterView.Filter` |
| Swift | `Scope` | `TruthReplica.setScope`, `scope()`, `scopeOfQuery`, `scopeFromSubscriptions:` | `Master`, `MasterView` |
| TypeScript | `Scope` | `Replica.setScope`, `Replica.scope`, `scopeFromSubscriptions`, `Sqlpipe.scopeOfQuery` | `Sqlpipe.createMasterView`, `MasterView.handleMessage`, `MasterView.filter` |

The Go WebSocket server serves each connection through its own view when
`ws.Server.View` is set: it is called with the upgrade request and
returns that replica's `MasterViewConfig`, or an error to refuse it.

```go
server := &ws.Server{Master: master, View: func(r *http.Request) (*sqlpipe.MasterViewConfig, error) {
    tenant, err := authenticate(r)
    if err != nil {
        return nil, err // 403
    }
    limit := &sqlpipe.Scope{}
    limit.Where("documents", []sqlpipe.ScopeTerm{
        {Column: "tenant_id", Op: sqlpipe.ScopeEq, Values: []sqlpipe.Value{tenant}}}, nil)
    return &sqlpipe.MasterViewConfig{Limit: limit}, nil
}}
```

## What is unchanged

A replica that sets no scope, served directly or through a `MasterView`
with no limit, exchanges the same bytes as before. The scope, the
`scoped` flag on a changeset and the flag on a diff are optional trailing
fields, present only when used, and only in a protocol-9 session.

## Limits of this version

- SQLite engine only. A `MasterView` on a Postgres master is refused.
- A follow must reference the parent's rowid, and `scope_of_query`
  derives one only from a join on it.
- A write to a followed table drops the kept hashes of every table that
  follows it, however few rows moved.
- `filter()` must see every flush, in order.
- `transport.Link` (the stream-plus-datagram runners) serves a Master
  directly, with no view; scoped replication over Go's transports is
  `transport/ws`.
- The session machines are unchanged, so the model in `formal/Sync.tla`
  says nothing about scopes.
