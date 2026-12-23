# Row-partitioned shared tables

> Design principles: [principles.md](principles.md), principles 2 and 4: the origin column is a fact of the shared schema (who said this row), and each channel owns the facts it said.

🎯T152. Builds on 🎯T151, which allows any
number of incoming and outgoing channels on one database but lets a table
be written by at most one incoming channel. That rule exists because two
replicas writing one table fight: each one's diff round sees the other's
rows as rows its master lacks and deletes them. This note relaxes the rule.
Several incoming channels may write one table when each owns a disjoint
**origin partition** of it.

Built for the SQLite engine, in C++ and Go, with no wire change. Tests:
`tests/test_origins.cpp`, `go/sqlpipe/origin_test.go`. What is left is at
the [end](#not-built).

## The idea in one paragraph

A shared table has a column that records who said the row. Each incoming
channel owns the rows of one origin. Everything a channel does to the
table goes through that predicate: it hashes only its own rows in a diff
round, so its master never hears of the others' rows and never deletes
them. It deletes and clears only its own rows. It refuses any incoming row
of another origin, and any row that would write over or delete a row it
does not own. The diff machinery is the scoped-replication machinery
(docs/scoped-replication.md) pointed the other way. A scope narrows what a
master sends. An origin narrows what a replica claims to hold.

## 1. Declaration

**The column belongs to the shared schema.** Every side (sender, receiver
and anyone downstream) has the same table with the same column. No
receiver-only column is added. Schema fingerprints therefore match
everywhere, and the column means one thing in every database.

**By convention, the name marks it.** A column named `sqlpipe_origin`, or
one starting `sqlpipe_origin_` (`sqlpipe_origin_device`), is a table's
origin column. Every side recognises it from the schema alone.
`origin_columns` (table → column, in either config) names one for a schema
that cannot follow the convention. A table with two candidate columns is
refused. The column must be stored, not generated, outside the primary
key, and with no collation of its own (one that ignores case would call two
origins one).

The `sqlpipe_` prefix (no leading underscore) is sqlpipe's
**replicated** namespace. `_sqlpipe_` stays the local-only one
(`_sqlpipe_meta`, never replicated).

**What a channel owns** is `ReplicaConfig::origin`:

| | Owns | For |
|---|---|---|
| `Origin::fixed("fold")` | rows whose origin is `fold` | a channel whose sender is known when it is made (configuration, or the authenticated peer) |
| `Origin::learn()` | the origin the sender's first rows carry, kept from then on | a sender that picks its own meaningful key |
| `Origin::allocate()` | as `learn()`, and until the sender has said, a kept UUID is offered to it | a sender that may have no key of its own |
| `Origin::except("fold")` | every origin but `fold` | a relay's return path: rows coming back must never overwrite the local device's own |
| `Origin::except_granted("in_7")` | every origin but the one granted to the receiver's channel `in_7` | the return path of a sender that takes the key it is offered |

`except_granted` does not know which rows are the device's until the grant
arrives. Until then it leaves alone every row here that is not as a channel
brought it (section 3): some may be the device's. The grant is usually in the very
diff being applied. It is read from it first, and kept in the transaction
that applies the diff.

**What a device sends** is `MasterConfig::origin`: `Origin::fixed("fold")`,
or `Origin::granted("in_7")`, the origin its receiver granted (section 4).

Values are text: a meaningful key (a device name) or an allocated one (a
UUID). A row whose origin is NULL or not text belongs to no channel. One that
arrives is refused. One already here is in no hash and no changeset, so no
round sees it: a Master and a Replica each name the table, the count, and the
first key in the log (Error), once until that changes.

**Claims** (extending T151's per-connection registry). A table is written
either by one channel that owns it whole, or by any number of channels
partitioned on the same column with disjoint origins. These are refused at
construction, naming the table, the column and both seq_keys:

- a whole-table writer beside a partitioned one;
- partitions on different columns;
- overlapping origins: `fixed(v)` twice, two `except`s, or `except(v)`
  beside anything other than `fixed(v)`;
- an incoming channel that owns the origin a Master on the connection sends
  as its own;
- a Replica with no `table_filter` beside any other, origin or not: it
  writes every table, now and later.

A learning channel is checked again when it binds.

**Tables made later.** A table created or altered while channels live is
looked at before the next message is handled or the next flush: it is
partitioned if it has an origin column, and refused (visibly, and again
until it is resolved) if a channel may then not write it beside another.
Rows already written to it are checked too. So are the origin columns of a
renamed or rebuilt table.

**Bindings are durable.** A channel's origin is kept with its sequence
(`_sqlpipe_meta`, key `origin:<seq_key>`). A restart keeps it. While a
device is offline, no other channel may take its value in a table both
write (refused with the holding seq_key named). One device may use several
channels for different tables. A `fixed` value that differs from the kept one is
refused as a rename (see below).

## 2. Enforcement on apply

Enforcement runs first in the transaction that would apply the message,
before any row is written, so no other connection can write in between. A
refusal is a `ProtocolError` raised from `handle_message`. The
replica's rows and sequence are unchanged, and the replica is **not**
cleared and retried. Retrying cannot fix a sender that writes the wrong
origin, and clearing would only invite the same rows again.

**The whole message is refused, not the row.** A changeset is one
transaction on the sender. Applying part of it would leave the receiver in
a state the sender never had.

What is checked, for every change to an origin table, in a live changeset,
a scoped share or a diff's patchset:

- the origin value the change writes (insert, the new value of an update)
  or names (the old values of a delete or update) must be one this channel
  owns;
- a row a diff would drop or write over must still be as a channel brought
  it here (section 3);
- the row the change would write over or delete, as this database holds it
  (looked up by key), must be one this channel owns. This catches an
  update that does not touch the origin column, since a changeset carries
  only changed columns. It also catches an insert whose id collides with
  another channel's row.

The error says what happened, for example: "table 'pad_state': the insert
of key 5 has sqlpipe_origin_device = 'pippa', but the channel on seq_key
'fold' owns origin 'fold'". Or: "... would replace a row with
sqlpipe_origin_device = 'pippa', which the channel on seq_key 'fold' does
not own".

**Resync (the diff round, sqlpipe's full snapshot).** The replica's bucket
hashes and row hashes cover only its own rows (`BucketCache::scoped` with
the partition predicate, incremental as usual). The master compares what
it has with what this channel holds, so it never asks to delete another
channel's rows. Belt and braces: rowid-only deletes (a diff's deletes, a
scoped share's "gone") are confined to the partition in the DELETE itself.
A scoped share's "gone" can legitimately name a row of another origin that
the master does not admit.

**Clearing** after a rejected diff (a constraint the rows break) clears
only the channel's own partition, and of it only rows that are still as a
channel brought them, which the master can send again.

**Conflicts.** A clash across partitions never reaches `on_conflict`: it is
refused before anything is applied. Within the partition, `on_conflict` behaves as
before.

**Primary keys.** sqlpipe requires one `INTEGER PRIMARY KEY` per table
(principle 2: the key is the fact's own identity), and the diff protocol is
keyed by rowid. The origin cannot join the key. Ids must therefore be
unique across origins. That is already the principle: a row's id is its
own identity, not a counter one device keeps. Ways that satisfy it:

- the id of the thing itself (one row per device: the device's id);
- a random 63-bit id;
- a stable 63-bit hash of `(origin, local key)`.

A collision is refused loudly, never merged. Allowing composite keys would
reach into every rowid-keyed path (buckets, row hashes, deletes) and is
not proposed.

## 3. What a channel can prove

**The invariant.** *A channel removes a row, or writes over one, only when
the row held now is, value for value, one that a sender had. It judges
nothing by an origin it has not established, and what it establishes is kept
in the transaction that acts on it.*

A diff says "delete row 7" when the master does not have row 7. That is
evidence of a deletion only if row 7 once came from there. Otherwise the row
was written here and never left, and this may be the only copy. The origin
does not settle it: on a pad, a row tagged `pippa` is normally the hub's
copy, but it may be one this pad's application mis-tagged before its Master
was made, or that another process wrote. After a restart the two look the
same.

**The key does not settle it either.** That a row with key 7 was brought here
says nothing of the row that has key 7 now: it may have been replaced in one
transaction, or by another connection, or in a table dropped and made again
under the same name. No hook or trigger sees all of those, so sqlpipe does
not try to end a proof when its row goes. The proof is of the content.

**The record.** `_sqlpipe_brought (tbl, key, hash)`, local: for each row a
channel brought into a partitioned table, the hash of the row *as it was
brought* (the row hash of the diff protocol). A row is **proven** while it
still hashes to that. A different row under the same key has no proof, and an
identical one is what a sender had. The record says a sender had the row, not
which channel it came by.

- An insert, live or in a diff, records the row as the sender sent it. If a
  conflict handler left it out (`Omit`), the record does not match the row
  kept in its place, and proves nothing of it.
- A live update says only what it changes. The row it leaves is recorded if
  the row was proven before it, and not otherwise: a row edited here in
  another column is still this side's.
- Rows that a round finds the same on both sides are never sent, so nothing
  records them as they are applied. While hashing, the channel lists the rows
  it holds with no proof, with the hashes it is sending. When a complete diff
  has answered those hashes without asking for a row to go, the master has
  it, *as hashed*, and that hash is recorded. A row written or edited while
  the round is under way is not proven by it.

**When the schema changes** the same row has another hash. The record keeps,
by table, the columns its hashes are of (`_sqlpipe_meta`, key
`brought:<table>`). When a channel next looks at a table whose columns have
changed, each record is checked against its row over the *old* columns. If
that matches, the record becomes the hash of those values with each added
column's default, as the table stores it: what the same change made of the
sender's own copy. It is never the hash of the row held here, so what this
side wrote in a new column is refused like any other edit, even where SQL
calls it equal to the default (1.0 and 1). So a row the hub drops while a pad is being upgraded is still
dropped. Any other record goes, and the next complete round records again
every row that is the same on both sides.

**When the change took a column's values away**, no row can be checked, though
nobody wrote it, and refusing the sender's next edit of each would stop the
channel. So a row that had a record gets one of itself as it stands. A column
that is dropped or renamed shows this. One dropped and added again alike is
found by its default standing in every row of the table, and only if more was
done to the schema than can be seen (`detail::SchemaMark`, kept under
`brought_schema`; a doubt waits before the columns in `brought:<table>` until
some channel looks at that table). *What this gives up:* a row of the sender's
part that was edited here before such a change is the sender's again after it.
So is one in a table with a column nobody ever filled in, when a schema change
that cannot be accounted for came by. Any other schema change keeps the edit.

**What it decides:**

| The sender says | The row here | Outcome |
|---|---|---|
| it does not have it | proven | deleted |
| it does not have it | not proven | the whole message is refused, naming table, key and origin; the replica does not go Live |
| it does not have it | not proven, and a return path has no grant yet | kept, not recorded: it may be the device's own |
| here is another version | proven | replaced |
| here is another version | not proven | the whole message is refused, in the same way |
| here is the very same row | not proven | taken: nothing is lost by it. (An origin only now being learned, or not yet granted, is refused) |
| (the round's rows were refused by a constraint, and are cleared) | proven | cleared |
| | not proven | kept |

"Not proven" is a row never brought in, one that took the key of a row that
was, and one that was brought in and then edited here. They are one case:
this database holds something no sender is known to have had.

The table is about a diff. In a live changeset a row that is not as the
sender last saw it is a conflict, and goes to `on_conflict` as before. By
default it stops the replica, with nothing changed.

**A mirrored row edited here** is therefore refused by name, whether the
master dropped it, changed it, or only still has it as it was. Before, a round
put the sender's version back, and the edit was gone. On the writing
connection the Master's flush refuses first, but an edit from another process
is seen only here. Putting the row back as it was, exactly, makes it the
sender's again.

A refusal gives the number of such rows and the first five keys of each kind.
It is put right by the application: write the row under this database's own
origin (it then goes up; where the sender has that key, under another key), or
delete it (the sender's version then arrives, if it has one). The next round
completes. sqlpipe's own claim and grant tables are exempt: they are worked
out from state and are never an only copy.

**Pruning** is for space alone, since a stale record proves nothing. Records
of rows that are gone go when a round next hashes that part of the table, and
those of a table that is gone go the next time a channel sees the schema
change.

**Why refuse, and not keep the row and carry on?** A replica that said Live
while holding a row the hub lacks would be wrong in silence, round after
round. A Master refuses to flush a stray for the same reason.

**Why every partitioned channel, and not only the return path?** The hub has
the same case: a row its own application wrote under a pad's name was
deleted by that pad's next round. One rule covers both.

**Cost.** No wire change. Measured on an M4 Max, in memory, a table of
100,000 short rows, medians of three:

| | no record | keys only | content (now) |
|---|---|---|---|
| first full sync | 0.35 s | 0.41 s | 0.40 s |
| a live row | 52 µs | 58 µs | 59 µs |
| storage added | | 13 bytes a row | 25 bytes a row |
| a round with nothing changed | 0.06 ms | 0.06 ms | 0.06 ms |
| the first round after a column is added | | 80 ms | 180 ms |

The table's name is in every record, so a longer one adds its length. A round
with nothing changed still reads no rows, because only the rows being hashed
are looked at.
The alternatives were cheaper and did not work. Scanning by origin cannot tell
a stray from a mirrored row. The capture session begins with the Master and
sees one connection. A record of keys alone outlives its rows. Leaving
unproven rows out of the hashes would keep them, but the replica would go Live
without them.

**What it does not protect.** The proof is a 64-bit hash, not made to resist
an adversary, like the hashes a round compares. A channel that held the table
whole under an earlier release has no records. Rows that are the same on both
sides are recorded by its first complete round. Any the master dropped or
changed before that are refused once, and are to be deleted by hand.

**State by event.** "Established" means kept in this database.

| Channel | Knows its origin | First rows arrive | The rows are rejected or the process dies | Restart |
|---|---|---|---|---|
| `fixed`, `except` | from configuration | judged by it | nothing kept | as configured |
| `learn`, unbound | no; owns nothing, removes nothing | bound to the one origin they carry. Refused if another channel holds it, or if it would replace a row that is not proven | binding, claim and grant roll back with the rows; another channel may take the value | unbound |
| `learn`, bound | yes | judged by it | the binding stays: it committed with earlier rows | bound; the claim is taken before any message |
| `allocate` | no; its offer is kept | as `learn`, and the offer goes | as `learn`; the offer stands | the same offer |
| `except_granted`, no grant | no; removes and replaces only what is proven | the grant is read from them first, then as the next row | the grant rolls back with the rows, and is in the next round again | reads the grant table and the kept grant first |
| `except_granted`, granted in this session | yes, but the hub was asked before | the device's own rows are left out, as the hub leaves them out of a round that asks with the grant | as above | asks with the grant |
| `except_granted`, granted | yes | judged by it | the grant stays | asks with the grant |

A binding may outlive its rows: a sender may delete them all, and clearing
after a rejected diff may remove them. Its key is still its own. What
cannot happen is a binding made by rows that never committed.

A diff that carries the grant beside rows of the origin it grants is the
usual case for a device that lost its database: the hub still holds what it
sent. Those rows are left out, not taken: a return path never brings a
device its own rows.

## 4. Outgoing

**A hub publishing a partitioned table.** A plain Master publishes every
partition, and a downstream replica owns the table whole. To publish one
partition, or some of them, use a `MasterView` with `fixed` or `limit`
scope `sqlpipe_origin_device = 'fold'`. This exists today.

**A pad sending its own partition upstream** sets `MasterConfig::origin`.
The Master then:

- publishes only rows of that origin, in changesets, diffs and replays,
  whatever else the table holds. A row that enters the origin goes as an
  insert and one that leaves it as a delete. Others' rows take no sequence
  number, so a relay does not echo.
- refuses to flush while the application has written a row of another
  origin, or changed or deleted a row an incoming channel brought in. The
  error names the table, key and values. **Nothing** is sent, the good rows
  included, because one transaction would otherwise leave in part. Once the
  row is put right (or its channel converges) everything goes. With
  `on_flush`, `exec()` is what throws.
- claims those rows as this database's own, so no incoming channel on the
  connection may own them.

It refuses for what this connection wrote since the Master was made. A stray
row from before that, or from another connection, does not hold up the
flush and is never sent. It is named in the log (Warn) when the Master is
made, when another connection commits and when the schema changes, and the
return path refuses to delete or replace it (section 3). The same goes for one written
just before its origin column is renamed, when an incoming channel could own
it.

**The return path** must be `Origin::except("fold")`, so an echo of the
pad's rows can never overwrite what it writes. Serve it through a
`MasterView`: the replica sends its partition as its scope and the view
leaves the pad's own rows out. A plain Master would send them, and they are
refused with that advice.

## 5. Hashing, sequence, fingerprints, wire

- **Sequence:** per channel, as now (one seq_key each).
  A Master's own origin does not disturb its sequence: every replica is sent
  the same rows, so replay from the changeset queue still works, at
  protocol 7 too.
- **Hashing:** per channel's partition: one predicate per table, kept
  incrementally by `BucketCache::scoped`, keyed by (table, predicate).
- **Fingerprints:** unchanged. The column is in the shared schema, so they
  match.
- **Wire:** no change. A partitioned replica sends its partition as a
  scope only in a protocol-9 session (the existing optional field). An
  older session relies on the master holding only that origin, and
  enforcement refuses anything else. A partitioned replica, like any scoped
  one, is always answered by a diff round, never from its sequence or the
  changeset queue. This only matters when the master is a MasterView.
- **Protocol 12 / 🎯T136:** not needed by any of this. T136 is related only
  in that the reserved `sqlpipe_` tables of section 8 must be in the table
  set of a channel that carries them, and T136 is the work that lets a filtered replica
  follow a master with more tables.

## 6. Relational fit

The origin is a fact: *this device said this row*. It is not routing
metadata. It is true wherever the row is copied: on the hub, downstream,
in a cockpit that shows per-device state. Queries use it like any column
(`WHERE sqlpipe_origin_device = 'fold'`, `GROUP BY` it). One table with an
origin column models "pad state, per device". The alternative is one table
or file per device, which bakes the topology into the schema, so adding a
device means a new table (principle 4). The convention's prefix is the one
concession to sqlpipe. The suffix (`_device`) names the domain fact.

## 7. Jevons example

Today each pad's state comes in on its own channel into its own table (or
file), because a table could have only one incoming writer. With origins:

```sql
CREATE TABLE pad_state (
    id                     INTEGER PRIMARY KEY,  -- stable_row_id({device, slot})
    sqlpipe_origin_device  TEXT NOT NULL,         -- 'fold', 'pippa'
    slot                   TEXT NOT NULL,         -- 'dictation', 'page', ...
    value                  TEXT,
    UNIQUE (sqlpipe_origin_device, slot)
);
```

- **Mac:** `in_fold` = `Origin::fixed("fold")` (or `learn()`), `in_pippa`
  = `Origin::learn()`, both writing `pad_state`. Cockpit subscriptions use
  `Database::subscribe` (T151) over `pad_state` and see both devices in one
  query. The Mac's Master to the cockpit or to other pads publishes all of
  `pad_state`.
- **Fold:** writes its own rows locally with `sqlpipe_origin_device =
  'fold'`. It sends them up on a Master with `Origin::fixed("fold")` and
  takes everyone else's back on a Replica with `Origin::except("fold")`,
  which the Mac serves through a MasterView.
- A forged or misconfigured pad (Pippa's build writing `fold`) is refused
  at the Mac with both values named, rather than overwriting the Fold's
  state. The Fold's own build fails sooner, at its flush.

"The Jevons shape" in `tests/test_origins.cpp`, and `TestOriginsJevonsShape`
in Go, run this with both pads going offline and coming back.

## 8. Binding by convention: sqlpipe's own metadata as facts

The owner's steers: the receiver tells each sender which column to set and
which value. This travels through reserved tables that sqlpipe replicates
like any other, by convention, with no change to the low-level protocol.
The metadata is modelled as facts, not as request and response. The same
applies to any similar metadata.

### Schema

`origin_tables_sql()` returns it. The application adds it to the schema
every side shares and names the tables in the `table_filter` of each
channel that carries them. Without the tables everything above still works,
and only these facts are missing.

```sql
-- Written by a sender: "I write table tbl, stamping column col."
CREATE TABLE sqlpipe_origin_claim (
    id INTEGER PRIMARY KEY,         -- stable_row_id({sqlpipe_origin, tbl})
    sqlpipe_origin TEXT NOT NULL,   -- the sender
    tbl TEXT NOT NULL, col TEXT NOT NULL,
    UNIQUE (sqlpipe_origin, tbl));

-- Written by a receiver: "On me, channel owns origin of tbl."
CREATE TABLE sqlpipe_origin_grant (
    id INTEGER PRIMARY KEY,         -- stable_row_id({sqlpipe_origin, channel, tbl, origin})
    sqlpipe_origin TEXT NOT NULL,   -- the receiver (ReplicaConfig::receiver)
    channel TEXT NOT NULL,          -- its channel's seq_key
    tbl TEXT NOT NULL, col TEXT NOT NULL, origin TEXT NOT NULL,
    state TEXT NOT NULL,            -- 'bound', 'offered' or 'refused'
    reason TEXT NOT NULL,
    UNIQUE (sqlpipe_origin, channel, tbl, origin));
```

Both are partitioned by the same mechanism: a sender may write only claims
for its own origin, and a receiver only grants under its own name.
Enforcement therefore protects sqlpipe's metadata exactly as it protects
the application's rows.

Both say what is so now. They are worked out from the channel's state, and
only what differs is written, so a restart writes nothing. A `refused` row
goes when the sender's rows are next taken. There is no request, no reply
and no retry.

### Flows

- **Meaningful key (the sender says).** The sender's claim travels with its
  first rows, on the channel it already has. The receiver binds if the
  value is free on that database and records `bound`, or records `refused`
  with the reason. A sender that stamps another column than the receiver
  reads is `refused` too. The sender's log says so when the grant arrives,
  and the application can subscribe to the table.
- **Allocated key (the receiver says).** `Origin::allocate()` records
  `offered`, with a UUID it keeps. The sender is `Origin::granted("in_7")`,
  and needs the name of its channel on the receiver from configuration.
  When the grant arrives `Master::origin()` returns the value to stamp.
  Before that the Master has no origin and refuses every row. A sender with
  a key of its own uses it, and the offer goes.
- **The receiver loses its database.** The sender keeps the identity its
  rows carry. The new receiver takes that over its own new offer.
- **Collision.** A value already bound on that receiver is `refused`,
  naming the holder. Nothing is overwritten.
- **Rename.** Refused, not done (see the end).

### Without a reverse path

A Master→Replica channel carries rows one way. Claims still reach the
receiver, `learn()` still binds, and everything is still enforced. But a
grant needs a path from the receiver to the sender (a Peer, or the
receiver's own outgoing channel). With none:

- the sender is never told it was refused. The refusal is an exception and
  a grant row **at the receiver**, and the sender goes on sending;
- an `Origin::granted` sender never learns its origin and never sends.

So a one-way topology should use keys the sender has. Jevons has the
reverse path.

### It is still a contract

1. **The reserved schema is versioned by convention.** Both sides must have
   the same reserved tables or the schema fingerprints differ. Changing
   their shape later is a protocol change in all but name.
2. **Ordering is eventual.** A grant may arrive after the rows, so the
   receiver enforces on the data: rows that arrive before a binding are
   bound on sight or refused, never applied unchecked.

### What a handshake field could do that the convention cannot

- Refuse before any data moves (at hello), rather than on the first
  message that carries rows.
- Deliver a receiver-allocated value over a one-way channel.
- Answer the sender in a structured reply, rather than a fact the sender
  must have a path to read.

None of these is needed in Jevons, which has the reverse path. The
recommendation is the convention, kept out of protocol 12.

### Other metadata that could move onto reserved tables

Settled since by [schema-as-rows.md](schema-as-rows.md) (2026-12-21): all of
it that is a fact moves to a system channel whose layout is compiled in. The
last two rows used to say that table sets and schemas could not travel as
rows, "because rows cannot be read until these agree". That is true only of
the application's rows. A table whose layout is fixed by the protocol
version can always be read, and `tests/test_schema_rows.cpp` shows schemas
arriving that way.

| Metadata today | Could it move? | Cost / why not |
|---|---|---|
| Origin bindings (`_sqlpipe_meta origin:<key>`, local) | **Done**: `sqlpipe_origin_grant` | The local copy stays, so a binding does not depend on the reserved tables. |
| Channel claims (T151, in memory per connection) | **Yes, as observability**: `sqlpipe_channel(name, role, tables)` | Low. Lets a hub's topology be queried and replicated. The refusal itself stays local: it is about one connection. |
| Peer table ownership (each side configured with what it owns) | **Yes**: the same claim facts, or partitioned Peer tables | Medium. Peer's split by whole tables becomes a special case of origins. |
| Replica scope (`BucketHashesMsg.scope`, replica→master) | Only over a reverse path | The replica→master direction carries no rows. Over a Peer it could be a fact (`sqlpipe_scope`). Gains little over the field. |
| Published table set (T136) | **Yes**: a channel belongs to a named schema, and each round names that schema's version | A wire change, in protocol 12. |
| Schema definitions | **Yes**: one row per table, index and trigger, on the system channel | A wire change, in protocol 12. The rows' channel must still name the version it needs. |
| Schema fingerprint | **Partly**: it stays on each round as the version its rows need, and covers one schema | Without it, rows for a newer layout are skipped in silence. |
| Protocol version, sequence, bucket and row hashes | **No** | The version says how to read the system tables. The rest is the transport's own position, not facts. |

## Not built

- A rename API (re-tagging both sides). A changed key is refused.
- Swift and TypeScript. Swift's Master and replica expose no `table_filter`
  or `seq_key`, without which several channels cannot share a database, so
  that comes first.
- The Postgres engine, which refuses an origin when a channel is made: the
  checks are SQLite's.
- The `formal/` model says nothing about origins, as it says nothing about
  scopes.
