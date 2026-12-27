# Scoped replication

> Design principles: [principles.md](principles.md), principle 2 and 4: a scope is a view of the shared facts, not a subscription to a message stream.

A replica normally holds every row of every table it tracks. A **scope**
lets it hold part of the database: the rows a set of queries reads, the
rows one user may see, or a set the server fixes. The master sends such a
replica only those rows, live and in diffs.

This note settles the design (🎯T113, 🎯T128, 🎯T168). The API is in
`dist/sqlpipe.h` (`Scope`, `MasterView`, `Replica::set_scope`,
`scope_of_query`, `query_scope`); the tests are `tests/test_scoped.cpp`
and `tests/test_query_scopes.cpp`. Go, Swift and TypeScript have the row
API; column projection and query scopes are in C++, C and Go so far (see
"Bindings" below).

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
against its own schema, quotes them (reading each table as `main`'s, so a
`TEMP` table of the same name is never read), and writes every value as a
literal
(a real in a form that does not depend on the process's locale). A name
the database does not have is refused with a `ProtocolError` for that
round.

Names are SQLite's: `T` and `t` are one table, and `V` and `v` one
column, in the builders (`whole`, `where`, `project`), in a scope read
from the wire or from JSON, and in everything the master does with one.
`project` on a table the scope does not list is an error (`InvalidState`;
in Go the scope keeps it and `SetScope` and `NewMasterView` return it):
it is not a projection of nothing. A scope that lists a table more than
once must say the same of its columns each time, or it is refused.

## A scope is an access boundary

A replica must never hold a row or a column outside its scope, even for
a moment. One rule carries that, in `MasterView`:

> **Rows reach a replica only through a grant. No grant, nothing sent.**

A *grant* is a scope that compiled, against the schema as it is, from
the view's limit (or fixed scope) and from what the replica asked for in
a round the master took. There is no other way to make one, and nothing
is delivered by a scope that is merely stored, requested or remembered.
It follows that:

- **Before the first grant** `filter()` passes notices and no changeset.
  A connection that is in the server's broadcast before its first
  request is sent no rows.
- **A refused request changes nothing.** The request is compiled before
  anything is replaced. If it does not compile (a name the database does
  not have, a column the limit withholds, a view query the schema
  refuses), the round is refused with a `ProtocolError` and the replica
  goes on under the grant it had, or under none. It is never reset to
  the limit alone or to everything.
- **A grant is of one schema.** It records the schema it was compiled
  against. When the master's schema changes, the grant ends: `filter()`
  passes no changeset, and the replica is told to converge (by the
  master's own notice of the change, or by `ResyncNeeded`). The round
  that follows grants again under the new schema, or is refused. A
  change that leaves the replicated tables as they were (an index, an
  `ATTACH`) has the grant compiled again from the same sources, and ends
  it if that fails. A scope derived under an earlier schema is never
  kept: a query that named `p.id` as a key does not go on granting rows
  after `id` has become another column.
- **A row of a round that outlived its grant is not sent.** Row hashes
  that arrive for a round whose grant has ended are refused, and the
  replica converges again.
- **A round belongs to the view that took it.** Row hashes are answered
  only for a round the sender's own view opened (the `Master`'s own
  `handle_message` counts as one more owner); for any other they are
  refused with a `ProtocolError`, and that round is left as it was. What
  one replica sends never reads, replaces or ends another's round,
  whatever ids they chose (at protocol 7 every id is 0). A view has one
  round: the one it takes ends the one before.
- **Only notices pass unfiltered.** Under a scope, or before one,
  `filter()` passes this view's share of each changeset and, of anything
  else, only `flush()`'s notices (`ResyncNeeded`, `SchemaMismatch`).

A view with no limit and no fixed scope, whose replica asks for no
scope, is granted everything by its handshake or first round, and from
then on exchanges the same bytes as a replica served by the `Master`
directly.

The replica's side of the rule: a replica whose scope is stated as
queries (`set_query_scope`) sends a scope only if the queries state one
under its schema as it is. If they do not, it sends nothing (see "A
master's limit bounds a query").

A scope that would not fit one message (more than 1024 tables, 256
alternatives for a table, 256 terms in one, 65536 values in a term) is
refused where it is set or derived, not later when a master fails to
read it.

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
its scope queries derives it again when the schema changes.

The result is always a superset of what the query needs: the query gives
the same answer on the rows its scope admits as on the whole database
(`tests/test_scoped.cpp`, "a query answers the same on the rows its scope
admits").

`scope_union` joins two scopes. If the follows of one run against the
follows of the other (orders follow customers in one, customers follow
orders in the other), the union drops the follows that would close the
cycle, which only widens it. For a table both list it holds the rows of
either with the columns of both, which is wider than either when their
columns differ: `v` of row 1 joined with `secret` of row 2 holds `secret`
of row 1. It is for scopes that are supersets by design
(`scope_of_query`), not for joining grants; a list of query scopes is
not joined this way (see "Several queries").

## Columns: a scope projects as well as filters

A table's scope may name the columns the replica holds
(`TableScope::columns`, `Scope::project(table, columns)`, `"columns"` in
the JSON). With none named it holds them all, as before.

**What crosses the wire.** The master sends the row *as the replica holds
it*, the masked row: the key, the named columns, and for every other
column a fixed stand-in that depends on the schema alone, never on the
row.

| Column left out | The replica holds |
|---|---|
| nullable | `NULL` |
| `NOT NULL` with a constant `DEFAULT` | that default, as SQLite stores it |
| `NOT NULL` with no default, or a default that is not a constant | refused: the round fails with a `ProtocolError` naming the column |
| generated | not sent or hashed, as ever: the replica computes it from the columns it holds, so it is the master's value only if every column it reads is held. A scope that names one is refused |

A value of a column left out is in no changeset, diff or live share, so
it is in no byte of the replica's file. The test reads the tapped wire
and the replica's database file for marker values written only to such
columns.

**The key is always held.** A table in a scope has an `INTEGER PRIMARY
KEY`; it is the row's identity in buckets and changesets, so it is sent
whether named or not. `project(table, {})` holds keys alone.

**A foreign key left out is NULL** on the replica (or its default), which
violates nothing: a NULL child key references no parent. A follow on that
column still works, because the master reads its own column to decide
which rows are in scope; the replica never evaluates a scope.

**How converge agrees.** The replica hashes its rows as it always has,
every column. The master hashes the masked row, which is byte for byte
the row the replica holds, so equal rows give equal bucket hashes with no
change on the replica and no new message. The master keeps bucket hashes
per (table, predicate, projection).

**Live changes.** A flushed change to a row in scope is re-read and sent
masked. An `UPDATE` that touches no held column and no column the scope's
predicate reads sends no row, live or in a diff round it lands in the
middle of. It is not invisible, though: every flush sends each scoped
replica one message with the flush's sequence number, so a replica sees
*that* the master committed something, and when. What it cannot see is
what: the message for a write to a column left out is, but for its
sequence number, byte for byte the message for a write to a table the
replica holds nothing of: a changeset with no row. A deployment that
must hide commit timing as well has to hide it from every replica of the
master, which is outside this design. (A write that moves the row across
the predicate is visible as the row arriving or leaving; that is what
the predicate grants.)

**Under a master's limit.** The columns a replica holds are the limit's
intersected with its request's: a limit of `name, region` and a request
for everything hold `name, region`. A request may not *compare or follow*
a column the limit withholds: `WHERE secret = 'x'` would otherwise say
which rows have that secret by which rows arrive. Such a round is refused
(`ProtocolError`: "scope compares or follows a column the view does not
grant: t.c"). The limit's own predicate may read any column; it is the
master's. A fixed scope is used as given.

**A union** of two scopes on one table (`scope_union`) holds the columns
of both, for the rows of both; all columns on either side is all
columns. That widens, as said above.

## Query scopes: a scope stated as SQL

`query_scope(db, sql)` reads a query and gives the scope that holds
exactly what the query reads: the rows its `WHERE` and joins admit and
the columns its text names. It only reads the text and the schema; it
never runs the query. `Replica::set_query_scope(queries)` asks for the
scope of the list at each `converge()`, and
`MasterViewConfig::limit_queries` / `fixed_queries` state a view's limit
or fixed scope the same way. (Give a view a `Scope` or queries for each,
not both.)

The text is read by sqlpipe's own parser first. Only a text that parser
reads as one `SELECT` of an accepted shape is then given to SQLite to
prepare (which is what says which columns SQLite reads). A text that is
refused is never prepared, so it changes nothing on the caller's
connection: `PRAGMA reverse_unordered_selects = ON`, alone or after a
`SELECT;`, is refused as text. (`scope_of_query`, the older call, does
prepare whatever it is given; SQLite runs some `PRAGMA`s as it prepares
them, so give it only queries.)

The promise: **a replica that converges under `query_scope(q)` answers
`q` exactly as the master does**. It holds no column `q` does not read,
and no row `q` does not read but one kind: in a join, a row of a
joined-to table that passes every comparison and that nothing in the
result joins to (a customer of the region asked for who has no orders;
see "What rung 2 holds, exactly").

A query whose shape is not accepted is **refused**, never widened. This
is the difference from `scope_of_query`, which answers anything by
holding whole tables, and which stays as it is for callers who want
that. The error is `ErrorCode::ScopeRefused` (local; never a wire
message), and its text has one form:

```
query scope refused [<rule>]: <construct>: <what the rule requires>
```

for example

```
query scope refused [no-limit]: a LIMIT: which rows a LIMIT keeps depends on rows the replica would not hold
```

### The ladder

Accepted shapes are rungs. Each rung is a set of rules in
`detail::query_scope` (`dist/sqlpipe.cpp`) and a generator of random
queries of that shape in `tests/test_query_scopes.cpp` (`kQueryRungs`).
The property test runs every rung's generator against random data and
random writes and requires the promise above after converge, after each
live flush, and after a second converge (which must send nothing).

| Rung | Shape | What the scope is |
|---|---|---|
| 1 | One stored table with an `INTEGER PRIMARY KEY`. `SELECT` of plain columns (or `*`). `WHERE` is an `AND` of comparisons of a column with literals: `=`, `<>`, `<`, `<=`, `>`, `>=`, `IS NULL`, `IS NOT NULL`, `IS literal` (which is `=`), `IN (literals)`, `BETWEEN`, or an `OR` of equalities (`=` or `IS`, not `IN` or `IS NULL`) on one column. A literal is a finite number or a string, and a number may carry one sign (`-1`, `+2.5`): not a blob, `TRUE`, `FALSE` or `NULL` (a null test is `IS NULL`). Optional `ORDER BY` over plain columns ending in the key. | The comparisons as terms; the columns the text reads (selected, compared, ordered by) |
| 2 | Rung 1 over several such tables, inner-joined (`JOIN … ON`, `CROSS JOIN … ON`, which SQLite reads as the same join, or comma with `WHERE`). Each join is one equality of a column with **another table's key**; each key is joined to by one column of one table; the tables are connected and no table is reached from itself. Every comparison is on each table that is joined to by its key, or on a table that one joins to in turn. No `ORDER BY`. | Each table's own terms; a table joined to a parent's key follows it, whether or not the parent is narrowed; the join columns are held so the replica can run the join |

Rules, by name (the name is in the error):

| Rule | Requires |
|---|---|
| `one-select` | a text sqlpipe's parser reads as one plain `SELECT`: no second statement, compound, `DISTINCT`, `GROUP BY`, `WITH`, subquery in `FROM`, and nothing that is not a `SELECT`. Checked before SQLite sees the text |
| `valid-sql` | SQLite prepares the text against this schema |
| `literals-only` | no bound parameters: a scope is a fixed statement |
| `stored-tables` | each source is a stored table of the main database, once: no view, virtual or table-valued source, self-join or other database |
| `plain-columns` | each result is a column, not a function, operator, `CASE` or subquery |
| `literal-comparisons` | each `WHERE` conjunct compares one column with literals, with the column's own collation; no `OR` across columns, `NOT`, `LIKE`, function or subquery |
| `keyed-tables` | each table has an `INTEGER PRIMARY KEY`: it is the row's identity in buckets and changesets, and what a join follows |
| `key-joins` | each join is an inner join on one equality with another table's key, with one column joined to each key and no cycle; no outer, `USING` or `NATURAL` join, no cross product |
| `narrowed-parents` | in a join, no table that is joined to is less narrowed than the table joining to it: each comparison is on every joined-to table or on one it joins to in turn |
| `total-order` | an `ORDER BY` is over the plain columns of one table and ends in its key, so the order does not depend on rows left out; none over a join |
| `no-limit` | no `LIMIT` or `OFFSET` |
| `replicated-tables` | (on a replica) every table read is one the replica replicates |
| `as-sqlite-reads` | the columns the text names are stored columns (not generated ones) |
| `same-columns` | (a list) two queries that read one table read the same columns of it |
| `one-parent-scope` | (a list) a table that one query joins to by its key is read with the same comparisons by every query that reads it |
| `fits-one-message` | the scope fits the message that carries it to a master |

**Adding a rung** is local: relax or add the one check in
`detail::query_scope` that refuses the shape, state how the shape maps to
a `Scope` (adding to `Scope` itself only if the shape needs a new kind of
term), add a generator to `kQueryRungs`, move the shape's line from the
refusal table in the test (`kRefused`) to the generator, and add the row
above. Nothing in hashing, diffing or the wire changes unless `Scope`
does. Candidates, in rough order of use: `OR` as alternatives (a scope's
`any_of` already holds them); a grant per query, so that queries with
different columns of one table can share a list (needs `Scope` to hold a
column set per alternative, and the master to mask each row by the
alternatives it passes); a child narrowed and its parents followed
"upwards"; an `ORDER BY` over a join; `LIMIT` over a total order (needs
the master to keep a boundary); parameters bound at `set_query_scope`.

**What rung 2 holds, exactly.** The join's equalities run from a child's
column to a parent's key. Each becomes a follow on the child, always:
also when the parent has no comparison of its own, since a child whose
column is NULL, or names a parent that is not there, is not in the join
and is not held. (Dropping the follow for an unnarrowed parent sent such
children to the replica.) The shape is held to what a follow can say: a
follow reads one column, so a parent's key is joined to by one column
(`b.aid = a.id AND b.other = a.id` is refused, not read as two parents);
follows do not form cycles, so neither may the joins.

**A parent is narrowed from above only.** A follow runs from a child to
its parent's key and not back, so a parent holds the rows that pass its
own comparisons and its own parents' and no other test. A comparison
anywhere else in the join would narrow what the query reads of that
parent without narrowing what the replica is sent: under
`documents d JOIN shares s ON s.doc_id = d.id WHERE s.user = 'bob'`,
every document's title. Such a join is refused (`narrowed-parents`)
rather than taken wide. So:

- in a chain (`items` → `orders` → `customers`), comparisons go on the
  table at the top, here `customers`, and narrow everything below it;
- where one table joins to two others (`items` to `orders` and to
  `products`), the join takes no comparison at all;
- where a key is set equal to a key, either table can be the parent, and
  the one with the comparisons is.

With that, the table no other table joins to (the one at the bottom of
the joins) holds exactly the rows the query reads of it. A parent holds
the rows the query would read of it *with the tables that join to it
left out*, so also a parent that nothing in the result joins to:
`orders o JOIN customers c ON o.customer_id = c.id WHERE c.region = 'EU'`
holds every EU customer (the columns the query reads of them), with or
without orders. No child outside the join is held.

A join therefore does not keep a parent row from a replica, in a
replica's own query or in a master's `limit_queries`:

```sql
SELECT d.title, p.url FROM documents d
JOIN published p ON p.doc_id = d.id WHERE d.tenant = 't1'
```

holds every document of `t1`, the unpublished ones too. Taking a
comparison lower down, or leaving a childless parent out, needs a follow
that runs upwards, which a `Scope` does not have yet. Where a parent row
must not be sent, the parent needs its own comparison (a tenant, owner
or published column), or one on a table it joins to.

### Several queries

`query_scope(db, queries)`, `set_query_scope`, `limit_queries` and
`fixed_queries` take a list. A `Scope` holds one set of columns for a
table and one scope for a table that others follow, so a list is taken
only where one scope says exactly what the queries do, and is refused,
by rule, where it would say more:

- `same-columns`: two queries that read one table must read the same
  columns of it (the key, which is always held, does not count).
  `SELECT v FROM t WHERE id = 1` with `SELECT secret FROM t WHERE id = 2`
  is refused: the columns of both for the rows of both would hold
  `secret` of row 1, which neither query reads.
- `one-parent-scope`: a table that one query joins to by its key must be
  read with the same comparisons by every query that reads it. The
  children follow the parent's whole scope, so another query's rows of
  the parent would bring their children with them.

Queries that are equal count once. The scope of a list that passes is
the rows of each query, with the columns they all read. To hold two
different column sets of one table, use two replicas, or one query that
reads both. (This was chosen over a grant per query, which would be
exact for any list but needs a new kind of scope; see "Adding a rung".)

### A master's limit bounds a query

A replica's query is a request like any other scope. The view intersects
it with its limit, rows and columns, as above: a query cannot widen the
rows, cannot add a column, and cannot compare or join through a column
the limit withholds. A refused or over-reaching query never falls back to
something wider; the round fails and the replica keeps what it had.

When the schema changes, a replica and a view derive their queries'
scopes again, and a list the new schema refuses states **no scope**. The
scope it gave under the old schema is of other tables and keys, and is
not kept:

- A view (`limit_queries`, `fixed_queries`) ends its grant, as any grant
  ends with its schema, sends its replica no rows, and refuses each round
  with the rule's name (`query scope refused [key-joins]: …`) until the
  schema takes the queries again. The refusal is logged at Error.
- A replica (`set_query_scope`) starts no round: `converge()` throws
  `ScopeRefused` with nothing changed. When a message from the master
  would start one (its notice of a schema change), the message is
  handled, the round is not sent, and `handle_message` throws
  `ScopeRefused`; to the master that is a round lost on the way. The
  application sets queries the schema takes and converges.

### On the wire

A scope with no projection is written exactly as before (form byte 1
after the round id). A scope in which some table names columns is written
with form byte 2, and each table then ends with `[u8 0]` (all columns) or
`[u8 1][u32 n][n names]`. A master older than this refuses form 2 by its
existing rule for an unknown extension, which is right: it would
otherwise send whole rows to a replica that asked for less. The wire
corpus (`go/sqlpipe/testdata/wire.json`) keeps every earlier case byte
for byte and adds two for form 2.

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
the scope the round was started with. The round is the view's own: no
other connection's row hashes are answered by it, and the next round the
view takes replaces it. A `DiffReadyMsg` from a scoped round carries a flag that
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
| The replica's queries, widely | `Replica::set_scope_queries(queries)`: each `converge()` asks for the union of `scope_of_query` over the queries set then, naming only tables the replica replicates (its `table_filter`, if it has one). A superset by design: a query it cannot narrow is whole tables |
| The replica's queries, exactly | `Replica::set_query_scope(queries)`: the scope of the list, or a refusal |
| The server, as an upper bound | `MasterViewConfig::limit`: whatever the replica asks for is ANDed with it, and a follow in the request reads the limited parent |
| The server alone | `MasterViewConfig::fixed`: the replica's own scope is ignored |

These are one mechanism. A server-defined set of queries and a client's
ad hoc queries differ only in who writes the scope.

Setting the queries, or changing the scope in any way, is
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

A table may also carry `"columns": ["name", …]`, the columns held; absent
means all, and `[]` means the key alone.

`op` is one of `=`, `<>`, `<`, `<=`, `>`, `>=`, `is null`, `is not null`,
`in`. A value is an integer, a string, `{"real": n}`, `{"int": "…"}` for
an integer beyond 2^53, or `{"blob": "hex"}`.

| | Scope | Replica | Master side |
|---|---|---|---|
| Go | `sqlpipe.Scope` | `Replica.SetScope`, `Replica.SetScopeQueries`, `Replica.Scope`, `ScopeOfQuery` | `NewMasterView`, `MasterView.HandleMessage`, `MasterView.Filter` |
| Swift | `Scope` | `TruthReplica.setScope`, `setScopeQueries`, `scope()`, `scopeOfQuery` | `Master`, `MasterView` |
| TypeScript | `Scope` | `Replica.setScope`, `Replica.setScopeQueries`, `Replica.scope`, `Sqlpipe.scopeOfQuery` | `Sqlpipe.createMasterView`, `MasterView.handleMessage`, `MasterView.filter` |

Column projection and query scopes:

| | Projection | Query scopes |
|---|---|---|
| C++ | `TableScope::columns`, `Scope::project` | `query_scope`, `Replica::set_query_scope`, `MasterViewConfig::limit_queries`, `fixed_queries`, `ErrorCode::ScopeRefused` |
| C | `"columns"` in scope JSON | `sqlpipe_query_scope`, `sqlpipe_replica_set_query_scope`, `sqlpipe_master_view_new_queries` |
| Go | `TableScope.Columns`, `Scope.Project` | `QueryScope`, `Replica.SetQueryScope`, `MasterViewConfig.LimitQueries`, `FixedQueries`, `ErrScopeRefused` |
| Swift, TypeScript | not yet: their `Scope` types do not carry `columns`, so a projected scope read back through them loses it | not yet |

The Go WebSocket server serves each connection through its own view when
`ws.Server.View` is set: it is called with the upgrade request and
returns that replica's `MasterViewConfig`, or an error to refuse it. A
connection is in the server's broadcast from the moment it is accepted;
its view sends it no rows until it has been granted a scope. A message
the server cannot read (a scope in a form it does not know, from a newer
replica) is answered with an `ErrorMsg` (`ProtocolError`, "the server
could not read a message: …") before the connection is closed.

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
with no limit, exchanges the same bytes as before (through a view, from
its handshake or first round on: a view passes no changeset before it). The scope, the
`scoped` flag on a changeset and the flag on a diff are optional trailing
fields, present only when used, and only in a protocol-9 session. A scope
that names no columns is written as it was before projection existed.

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
- A table in a query scope needs an `INTEGER PRIMARY KEY`, and a column
  left out must be nullable or have a constant default. A `CHECK` or a
  `UNIQUE` that a stand-in value breaks is not foreseen by the master
  (two rows whose `UNIQUE NOT NULL` column is left out both hold its
  default). The replica refuses the rows when they arrive, takes none of
  that diff or changeset, goes to `Error` and throws from
  `handle_message` ("… refused: a constraint failed"): the failure is
  visible, and the fix is the schema's or the scope's (name the column,
  or do not constrain it on the replica).
- Several queries in one list must read the same columns of a table they
  share ("Several queries").
- With `ws.Server.View` unset, or a `Master` served with no
  `MasterView`, a replica's scope is ignored and it is sent everything:
  a boundary needs a view.
- Column projection and query scopes are not in the Swift or TypeScript
  wrappers yet.
- The session machines are unchanged, so the model in `formal/Sync.tla`
  says nothing about scopes.
