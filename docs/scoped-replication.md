# Scoped replication

A replica normally holds every row of every table it tracks. A **scope**
lets it hold part of the database: the rows its subscriptions read, the
rows one user may see, or a set the server fixes. The master sends such a
replica only those rows, live and in diffs.

This note settles the design (🎯T113). The API is in `dist/sqlpipe.h`
(`Scope`, `MasterView`, `Replica::set_scope`, `scope_of_query`); the tests
are `tests/test_scoped.cpp`.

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
gives `orders.customer_id = 3`). It narrows only when it can account for
the whole query. Each of these leaves every table whole:

| Shape | Why |
|---|---|
| An outer join | Rows that fail a comparison still decide which rows are padded with NULLs |
| A subquery, anywhere | It may read the same table without the comparison |
| A bound parameter | Its value is not in the text |

and a table that the query scans twice (a self-join) is left whole,
because the comparison restricts one side only.

The result is always a superset of what the query needs: the query gives
the same answer on the rows its scope admits as on the whole database
(`tests/test_scoped.cpp`, "a query answers the same on the rows its scope
admits").

It does not derive follows. A join filtered on a non-key column of the
parent (`WHERE c.region = 'EU'`) narrows `customers` and leaves `orders`
whole. To narrow the child, write the follow by hand, as above.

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
| The replica's subscriptions | `ReplicaConfig::scope_from_subscriptions`: each `converge()` asks for the union of `scope_of_query` over the queries subscribed then |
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

## What is unchanged

A replica that sets no scope, served directly or through a `MasterView`
with no limit, exchanges the same bytes as before. The scope, the
`scoped` flag on a changeset and the flag on a diff are optional trailing
fields, present only when used, and only in a protocol-9 session.

## Limits of this version

- SQLite engine and C++ only. `MasterView` and `set_scope` are not in the
  C API, so not in Go, Swift or TypeScript. The Go wire codec does not
  carry the new fields and refuses a message that has them.
- A scoped round hashes the scope's rows afresh on the master; the
  incremental bucket cache holds whole tables only.
- A scope change compares the whole new scope.
- A follow must reference the parent's rowid.
- `filter()` must see every flush, in order.
- The session machines are unchanged, so the model in `formal/Sync.tla`
  says nothing about scopes.
