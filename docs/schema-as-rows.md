# The system channel, named schemas and parameters

> Design principles: [principles.md](principles.md), principles 1 and 4: what sqlpipe knows of itself is state too, so it travels as rows.

🎯T155. Decided by the owner, 2026-12-21. This is the handover to the
builders. The prototype is `tests/test_schema_rows.cpp`: real Masters and
Replicas, with the new parts as a wrapper on the wire.

## The design in short

1. Every connection has a **system channel**. It carries sqlpipe's own facts
   as rows, in both directions. Its tables are compiled into sqlpipe.
2. The application's tables belong to **named schemas**. Each has its own
   definition, version, policy and channels, and fails by itself.
3. A definition arrives on the system channel and its rows on another, in
   any order. So **a round names the version its rows need**. Until the two
   sides have the same version, the rows' channel does not run.
4. Single values travel in a **parameters** table. A parameter can be marked
   "must be understood".
5. A column default can be a parameter: `DEFAULT (sqlpipe_param('origin'))`.

An application with one schema and one channel writes the code it writes now.
Its tables are in the schema `main`.

## 1. The system tables

They are never described by their own rows and never migrated by the schema
mechanism. Names start `_sqlpipe_`, which every release already leaves out of
the application's tables and fingerprints (tested against v0.42.0).

```sql
-- "I define this object of this schema."
CREATE TABLE _sqlpipe_sys_object (
    id INTEGER PRIMARY KEY,   -- stable_row_id({origin, schema, type, name})
    origin TEXT NOT NULL,     -- the database that says so
    schema TEXT NOT NULL,
    type TEXT NOT NULL,       -- table, index, trigger, view
    name TEXT NOT NULL,
    tbl TEXT NOT NULL,
    sql TEXT NOT NULL);

-- "I send rows of this schema on this channel."
CREATE TABLE _sqlpipe_sys_channel (
    id INTEGER PRIMARY KEY,   -- stable_row_id({origin, name})
    origin TEXT NOT NULL,
    name TEXT NOT NULL,
    schema TEXT NOT NULL,
    part TEXT NOT NULL);      -- '' = every row; else the row origin it sends

-- "On me, this channel or schema of `peer` stands so."
CREATE TABLE _sqlpipe_sys_answer (
    id INTEGER PRIMARY KEY,   -- stable_row_id({origin, peer, kind, name})
    origin TEXT NOT NULL,
    peer TEXT NOT NULL,
    kind TEXT NOT NULL,       -- channel, schema
    name TEXT NOT NULL,
    state TEXT NOT NULL,      -- bound, offered, refused, waiting, held
    value TEXT NOT NULL,      -- the row origin bound or offered
    reason TEXT NOT NULL);

-- "Of `about`, I say `name` is `value`."
CREATE TABLE _sqlpipe_sys_param (
    id INTEGER PRIMARY KEY,   -- stable_row_id({origin, about, name})
    origin TEXT NOT NULL,
    about TEXT NOT NULL,      -- '', 'schema:chat', 'channel:chat'
    name TEXT NOT NULL,
    value TEXT NOT NULL,      -- text, or JSON
    must INTEGER NOT NULL);
```

- **Each side writes only its own rows.** The tables are partitioned by
  `origin` with v0.42.0's machinery, so both sides can write them.
- **Objects are worked out** from `sqlite_master` when `PRAGMA
  schema_version` moves, in a transaction after the application's own.
  Whatever stops that, the next call puts it right.
- **The digest is not stored.** Each side computes it from the rows.
- `channel` replaces the ownership in HelloMsg and `sqlpipe_origin_claim`.
  `answer` replaces `sqlpipe_origin_grant` and says which peers hold a
  schema back and why, for the application to query.
- Rows about one peer go to that peer only (a `MasterView` limit).

**Adding a fact later**, in this order of preference:

1. a parameter;
2. a new system table. Each side asks for the system tables it knows. An
   unknown one that is asked for is answered with no rows. v0.42.0 answers
   with an error, so **this rule must be in the first release**;
3. a new protocol version.

Never add a column. A side with the older layout skips every row of the wider
table and reports success (tested).

## 2. The handshake

Each side sends one message: **the protocol version and its database's name**.
The name is there because a hub must know whose facts to compare before it can
read any. Without it, every connect would resend all of them. The name is a
claim and proves nothing: the transport authenticates the peer, and a name
bound to another peer is refused. A database that is given no name makes a
UUID and keeps it.

Every other message carries its channel's name. The system channel has no
version check, because the protocol version vouches for its layout.

**One-way links.** A Replica already sends hashes and acks upstream, so the
link itself is two-way. The replica's side gains a small Master for its own
system rows, and the master's side a Replica for them, one for each peer. Both
databases must then be writable. sqlpipe makes these inside `Master`,
`Replica` and `Peer`, and the application sees none of it.

## 3. Ordering

- **Version** = what reading the rows needs: today's fingerprint
  (`sqlift_schema_hash_v1`) over the schema's tables, and the parameters about
  it that must be understood. UNIQUE constraints, indexes and triggers are not
  in it, because rows can be read without them.
- **The full definition** (`sqlift_schema_hash`, everything included) is
  compared by the receiver alone, stated against actual, to decide whether to
  migrate. It never travels.
- **A round names it** in `BucketHashesMsg`. If the master has another
  version it answers with an error that names its own.
- **On that error** the replica starts a round if it has the version by now.
  Otherwise it marks the schema `waiting`, stops that channel, and starts a
  round on the system channel.
- **When a definition arrives**, the replica brings its tables to it and
  *always* starts a round on that schema's channels. The round answers for
  everything sent before it, so nothing has to be buffered.
- **Definitions are read only from a system channel that is Live**, so never
  half of a change.
- **Live changesets need no version.** At a schema change the master already
  takes a sequence number that no changeset carries. A replica on the old
  version meets the gap and starts a round, which names the version.
- **Reconnect:** all channels start their rounds together, one round each when
  nothing changed.

What the prototype showed:

| | |
|---|---|
| 1,500 random runs, 16,014 schema changes; messages lost, reordered within and between channels, links cut, both sides restarted, changes and rows in one transaction | all converged, and a Live schema never held a state the hub had not had at that sequence |
| the same without the version on the round | 11 of 50 runs wrong. In the plain case the replica is Live, at the master's sequence, with rows missing |
| the same without the round after a definition | 7 of 150 runs wrong |

## 4. Named schemas

- **In SQLite, a schema is a membership list**: a local table
  `_sqlpipe_schema (tbl, schema)`. Tables keep their names, so no query
  changes. A name prefix would rename every table. Attached files would be
  separate databases in all but name, and sqlpipe works on `main` throughout.
- **A table belongs to exactly one schema.** Tables not listed are in `main`.
- **One schema, one or more channels.** Several channels are for a table
  shared by producers, one for each row origin. A channel carries one schema.
- **One database defines a schema**; a second that states objects for it is
  refused in its `answer`. The definer need not be the sender of the rows: a
  hub defines the table its pads write.
- **Orthogonal** means no foreign key, trigger or stated view reaches another
  schema. Foreign keys come from `PRAGMA foreign_key_list`. Triggers and views
  are found by compiling a write or a read under `sqlite3_set_authorizer`,
  which reports every table touched, so no SQL is parsed (tested for
  triggers). One that crosses is refused by name where the schema is
  declared. A local view for the application's own queries may cross, and is
  not stated.
- **A transaction that spans schemas arrives in parts.** Facts that must
  arrive together belong in one schema. This is the cost of independence, and
  the documentation must say so.
- **The schema is the unit that is held back**, not the table. Inside one,
  foreign keys, triggers and transactions make holding a single table unsafe.

**Bringing tables to a definition:**

- `Refuse` stays the default, and changes nothing. The schema is `held`, and
  the reason names the table.
- `Adopt` migrates that schema's tables only.
- If the rows here break a new index but the columns agree, the channel runs,
  the rows arrive, and the index is tried again when the channel is Live
  (tested). Otherwise the hub could never send the rows that cure it.
- If the columns cannot be migrated (a new NOT NULL column with no default),
  the schema is `held` by name with its rows as they were. The application may
  then call `rebuild(schema)` to drop the copy and fetch it again. sqlpipe
  does not do that by itself.
- A table no longer in the definition is left where it is, unsynced. v0.42.0
  drops it with its rows.
- A migration that would drop or retype a column of a table holding rows not
  proven to have come by a channel is refused by name.

**Trust.** Adopt already runs the sender's schema in v0.42.0, triggers
included. Stated objects are no more dangerous, and are narrower: objects of
one schema, from the one database allowed to define it. Accept only an
object row whose SQL parses to one CREATE statement of the type, name and
table it claims.

## 5. Parameters

- **Key:** who says it, what it is about, and its name. Both sides may state
  the same parameter. Each states its own, and the parameter's documentation
  says how two values combine (normally each describes its speaker).
- **A name a peer does not know** is ignored if it is a hint. With `must` set,
  the schema, or every schema when it is about the connection, is held by
  name. It is part of the version, so rows that need it cannot be read before
  it arrives (tested). It must never change how the system channel is read.
- **Parameter or table?** A value has one writer and is replaced whole.
  Anything that grows, or that several parties write, gets rows.
- **Reserved for sqlpipe.** An application's own settings are its own table in
  its own schema: one CREATE TABLE.

| Now | Becomes |
|---|---|
| `origin_columns` in both configs | parameter about the schema, must |
| `bucket_size` (T137's fault is two sides that differ) | parameter about the channel, must |
| release name, policy, largest message | parameters, hints |
| owned tables, claims, grants | rows (`channel`, `answer`) |
| scope | stays in each round, where a lost message cannot leave it stale |
| sequence, hashes, round id | stay in messages: positions, not facts |

## 6. `sqlpipe_param` defaults

`sqlpipe_origin TEXT NOT NULL DEFAULT (sqlpipe_param('origin'))` fills in who
wrote a row. The schema text is the same on every side, so versions agree and
nothing is masked. The value is read at each insert, and changing it is no
schema change. Tested, STRICT tables included.

- **Whose value:** this database's own, about `''`. A peer's parameters never
  change a default here. `origin` is the granted origin where one is granted.
- **Not set:** the insert fails with `sqlpipe parameter 'origin' is not set`,
  and nothing is stored.
- **Registration:** for each connection given to sqlpipe, with
  `SQLITE_INNOCUOUS` (without it a connection with `trusted_schema = OFF`
  refuses the insert) and **not** `SQLITE_DETERMINISTIC`. Never through
  `sqlite3_auto_extension`: v0.42.0's proof works defaults out on a scratch
  connection, which must not know the function.
- **Bindings:** Go, Swift and Wasm share the C++ core, so they get it by
  opening the database through sqlpipe. Not yet tested in them. Postgres:
  nothing now, since that engine refuses origins. It would need an SQL
  function reading the parameters table.
- **The key is not covered.** `INTEGER PRIMARY KEY` ignores defaults and takes
  the next number, so two producers that leave it out collide. They must still
  choose ids (`stable_row_id`, or random).
- **Worth having beyond origin:** the site or tenant, the release that wrote
  the row, the current run. **Not worth it:** anything that differs from row
  to row (time, random ids: SQLite has functions), or that a query should
  join to.

**Adding such a column to a table that has rows.** sqlift rebuilds the table
for it (since 0.20.0; before, it failed when the column was the last). Left to
itself the rebuild *fills every row with the local value*, so another
producer's row says it was written here. The rule:

> A row is given its writer's parameter. The writer is the row's origin, or
> the sender of the channel that owns the table, or this database when neither
> applies. A writer that has not stated the parameter: the migration is held
> by name.

So sqlpipe gives sqlift an expression for the existing rows: `fill` on the
new column, SQL over the row as it was, in the schema passed to `sqlift_diff`
(0.20.0). sqlift does not insist on one, because `DEFAULT (lower(x))` needs
none. The refusal when there are rows and no expression is sqlpipe's, and
belongs to step 3, which knows which defaults are parameters.

**The proof of brought rows** (partitioned-tables.md, section 3): v0.42.0
cannot work such a default out afterwards, so it drops the table's records.
Nothing is lost, but the next round that would delete or replace a row is
refused. So the rebuild itself carries the proof: in its own transaction, a
row that was proven before gets the hash of the row it became. A row edited
here stays unproven. Tested: two producers' rows on a hub took their own
values, none had to travel again, a producer's delete was applied, and a row
edited on the hub was still refused.

**The command-line tool.** There is no `sqlpipe` command, on this Mac or in
the tree. The tool in use is the **`sqldeep` shell** (0.23.0), a SQLite shell
with sqldeep's functions. On a database with such a default it reads, and
inserts when given the value. Otherwise it fails with `unknown function:
sqlpipe_param()`. It already registers functions on every connection
(`cmd/sqldeep.c`), so it needs one more, of about 30 lines, that reads
`_sqlpipe_sys_param` and this database's name. Jevons's scripts use Python's
`sqlite3`, for reads and whole-file copies, and need nothing.

## 7. Jevons

The service gives a pad a database of 37 tables (`chat.sql` and two more),
and a pad gives the service one of 28. Each is one schema on one link. No
foreign key or trigger joins any of them.

| Schema | Tables |
|---|---|
| `talk` | thread, message, landing, picture, reactions, drafts, owner_message |
| `topics` | topic*, snooze_wish, device_view |
| `voice` | voice*, dictation*, learned_term*, ears |
| `usage`, `machine` | usage_*; machine_* |
| `location`, `car`, `applets` | their own |

The split is mine, from the table names. Jevons decides.

- **Prevented:** on 2026-12-14 new tables stopped chat on every installed
  device. A new `usage` table would have touched `usage` alone. The same
  holds for a refused row: today it clears and refetches the whole database.
- **Simplified:** the service asks each pad's copy which columns it has
  before each newer query (`hasDeviceColumns`). Pads' versions become rows it
  can query. Per-device files and links could become one database with origin
  columns that fill themselves in.
- **Not gained:** Jevons already adopts and only adds columns, so the original
  outage is already fixed there.

## 8. Build steps

All wire changes are in step 4, one release, protocol 10. Every step runs the
gate and moves its cases out of the prototype file into the suite.

1. **Four faults in v0.42.0 that this rests on. Done**
   (`tests/test_schema_change.cpp`). No wire change.
   - A column or table dropped under rows the Master has captured, even an
     insert that was deleted again, made every later `flush()` throw, for
     all tables. Now: a mark, and a new session.
   - A table dropped and made again, replaced by a rename, or changed and
     changed back, left the fingerprint as it was. Its rows were lost and the
     replica said Live. Now "the same layout" and "capture was continuous"
     are two questions (`detail::SchemaMark`), and a no to either is a mark.
   - Adoption failed with "Schema drift detected" once any unrelated table was
     created here after an earlier adoption. Now each table has its own
     record (below).
   - sqlift 0.20.0: brackets on expression defaults; rebuild instead of ADD
     COLUMN; `fill`.
   - The prototype passes with its two workarounds removed.
   **What is recorded about a migration**, for step 2 to build on. In
   `_sqlpipe_meta`, written in the transaction of the migration itself:

   | Key | Value |
   |---|---|
   | `adopted:<table>` | sqlift's hash of that table, its indexes and its triggers, as the adoption left them |
   | `adopted-view:<view>` | the hash of a view the master sent (replicas without a filter) |

   Names are folded. A record answers one question: *was this changed here
   since an adoption left it?* It is per table, so membership is not in it:
   a table can join, leave or change schemas and its record stays true. It
   does **not** say which schema or version the table has, who defines it, or
   that its rows are in step. Step 2 needs its own rows for those. No record
   means nobody knows, and is treated as a first adoption. sqlift's own record
   (`_sqlift_state`) covers the whole file; it still guards `Database` opened
   with a schema, and no longer decides an adoption.
2. **Named schemas, locally.** No wire change. Membership, the orthogonality
   check, policy per schema, channels opened by schema name. `BucketCache` and
   the fingerprint cache keyed by the schema's version: today any schema
   change makes every channel rescan its rows (tested).
   - *Accept:* two schemas over two links; a mismatch, a failed migration and
     a refused row in one leave the other Live with 0 rows rehashed. An
     application with one schema compiles and runs unchanged.
3. **System tables, parameters and `sqlpipe_param`, locally.** No wire
   change: the tables are written and can be queried, but do not travel.
   Includes the row rule and proof of section 6, and the `sqldeep` function.
   - *Accept:* section 6's tests against the real function, in C++, Go, Swift
     and Wasm; a v0.42.0 peer still syncs with such a database.
4. **Protocol 10. Breaks the wire.** Handshake, channel names, the system
   channel both ways, versions on rounds, definitions, claims and grants as
   rows, unknown system tables answered with no rows. T154 and T136 close
   here. Any other wire change that is ready, such as the text-key work
   (branch `pipes`), should ship in this release.
   - *First* prove the one case the prototype did not cover: a schema defined
     by the side that receives its rows (a hub with two pads).
   - *Then* extend `formal/Sync.tla` to a system and a data channel, with
     mutants for the two faults in section 3's table.
   - *Accept:* the prototype's random test against the real library with no
     wrapper; first contact, reconnect and one-way links over `ws`; v0.42.0
     interop in both directions, from `tests/upgrade`.
   - *Deletes:* protocol 7 and its table-only schema SQL; `origin_tables_sql()`
     and `sqlpipe_origin_claim`/`_grant` in application schemas.
5. **Delete protocol 9**, when no peer uses it. No further break for
   protocol 10. *Deletes:* `HelloMsg` ownership, schema fingerprint and
   sequence; `ErrorMsg`'s schema SQL; `on_schema_mismatch`; the machines'
   schema-mismatch paths; the compatibility Master below.
   - *Accept:* a protocol-9 peer is refused by name.

**A v0.42.0 peer** speaks protocol 9. A protocol-10 side offers 10, is told
"unsupported protocol version" (tested), and offers 9, as 9 falls back to 7
today. For such a peer the hub keeps one compatibility Master over the tables
it published before, all as one schema, so the split is invisible to it.
Between the two, everything works as in v0.42.0, faults included. An iPad that
returns after weeks offers 9 and syncs. The hub logs each peer that connects
on 9 with the date, and step 5 waits until Jevons's iPad has connected on 10.

Until step 4, Jevons should not put `origin_tables_sql()` in its schema: it
would only have to take it out again.

**What each earlier target gains**

| | |
|---|---|
| T136 | Solved by schemas. It never needed schema rows: only the check had to cover the replica's tables. |
| T154 | Solved between protocol-10 peers, where an adopted schema is not an error message. Protocol-9 sessions keep the fault until step 5. |
| Ownership | Moves to `channel` and `answer` rows. `approve_ownership` answers a row. Costs one more round trip at first contact. |

**Cost.** Two more small channels for each connection and one system Replica
for each peer on a hub. A second copy of each definition (17 KB for Jevons's
largest file). One more round trip at first contact and at a schema change,
none at a plain reconnect. The machines, their TLA+ model, five bindings and
the interop tests all change in step 4, which is most of the work.
