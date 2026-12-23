# The system channel, named schemas and parameters

> Design principles: [principles.md](principles.md), principles 1 and 4: what sqlpipe knows of itself is state too, so it travels as rows.

🎯T155. Decided by the owner, 2026-12-21. This is what the builders work from.
`tests/test_two_pads.cpp` is the working prototype: the library's own Masters
and Replicas (v0.42.0) inside the frames below, on files that are closed,
reopened and put back from backups. Its travelling tables lack the leading
underscore, because v0.42.0 hides every `_sqlpipe_` table from its channels.
`tests/test_schema_rows.cpp` is an earlier layout, kept for its tests of
ordering and parameter defaults.

## For whoever designs the tables

> **What you receive from another database is a mirror of it, and ephemeral.
> If it must last, copy it into a table your side owns.**

When a sender comes back rebuilt, restored from a backup or as a copy, its
receivers follow it, deletions included. Nobody is asked, nothing is merged,
and nothing that only the receiver still had is kept. What sqlpipe does
promise: a receiver never says Live while it differs from its sender, and the
rows a database wrote while it was offline arrive when it is back.

## The design in short

1. Every connection has a **system channel**, both ways. It carries sqlpipe's
   own facts as rows, in tables compiled into sqlpipe.
2. The application's tables belong to **named schemas**. Each has one definer,
   its own policy and channel, and fails by itself.
3. A channel runs while both sides have applied **the same definition**, and
   every round names it.
4. **A sequence number counts only within the run that gave it.** Every
   message carries that run, its epoch.
5. Single values travel as **parameters**. A column default can be one:
   `DEFAULT (sqlpipe_param('origin'))`.

An application with one schema and one channel writes the code it writes now.
Its tables are in the schema `main`.

## 1. The system tables

```sql
-- "Schema `name` stands so on me."
CREATE TABLE _sqlpipe_sys_schema (
    id INTEGER PRIMARY KEY,    -- stable_row_id({origin, name})
    origin TEXT NOT NULL,      -- the database that says so
    name TEXT NOT NULL,
    follows TEXT NOT NULL,     -- the database that defines it; '' = this one
    definition TEXT NOT NULL,  -- digest of the one applied here; '' = none yet
    requires TEXT NOT NULL,    -- JSON: what a reader of the rows must understand
    sends TEXT NOT NULL,       -- no, all, part
    part TEXT NOT NULL,        -- the row origin sent, for `part`
    state TEXT NOT NULL,       -- ready, held
    reason TEXT NOT NULL);

-- "This object is part of schema `schema` as I define it."
CREATE TABLE _sqlpipe_sys_object (
    id INTEGER PRIMARY KEY,    -- stable_row_id({origin, schema, type, name})
    origin TEXT NOT NULL,
    schema TEXT NOT NULL,
    type TEXT NOT NULL,        -- table, index, trigger, view
    name TEXT NOT NULL,
    tbl TEXT NOT NULL,
    sql TEXT NOT NULL);

-- "What `peer` sends of `schema` stands so on me."
CREATE TABLE _sqlpipe_sys_answer (
    id INTEGER PRIMARY KEY,    -- stable_row_id({origin, peer, schema})
    origin TEXT NOT NULL,
    peer TEXT NOT NULL,
    schema TEXT NOT NULL,
    part TEXT NOT NULL,        -- the row origin that is the peer's, for good
    state TEXT NOT NULL,       -- ready, held
    reason TEXT NOT NULL);

-- "Of me, `name` is `value`."
CREATE TABLE _sqlpipe_sys_param (
    id INTEGER PRIMARY KEY,    -- stable_row_id({origin, name})
    origin TEXT NOT NULL,
    name TEXT NOT NULL,
    value TEXT NOT NULL);      -- text, or JSON
```

- Each side writes only its own rows, by v0.42.0's partitions (`origin`). A
  row whose id is not the hash of its key, or whose name differs from
  another's only in case, is refused.
- **Only the definer states objects.** `follows` names the definer and nobody
  else. A database cannot pass a schema on to a third one.
- **A follower always has a row**, from its start: `held`, "H does not define
  talk", until H does. The same goes for a schema that is withdrawn, and for
  two that follow each other.
- **A row origin belongs to the first peer that sends it.** Another that
  claims it, or a peer that changes its own, is held by name. A sender does
  not wait for a grant: its origin is its database's name, or what the
  application set, from its first insert. One granted on protocol 9 is kept.
- Answers about a peer go to that peer only.

**The digest of a definition** is compared across releases, so it is exact:
SHA-256, in lower-case hex, of these strings, each as its length in bytes (32
bits, little-endian) and then its UTF-8 bytes:

> `sqlpipe definition 1`, `requires`, then for each object, ordered by the
> bytes of (type, name): type, name, tbl, sql

`sql` is what the definer's `sqlite_master` has. **Only the definer works it
out from tables.** A follower adds up the rows it was sent, uses them only if
they come to the digest, and then states that digest as its own. So a
definition cut short is not used, and other spacing on another side does not
matter. `requires` is hashed as it stands; the definer writes it with sorted
keys, no spaces, and no fractions, so that one requirement has one spelling.

| Vector | Digest |
|---|---|
| `requires` = `{"sealed":1}`; index `by_v` on `note`, `CREATE INDEX by_v ON note (v)`; table `note`, `CREATE TABLE note (id INTEGER PRIMARY KEY, v TEXT)` | `2f17fab042b8b97517a3f84cb4d8363d56f8ae909f8ad592c4182b501ad72d5d` |
| `requires` = `{}`, no objects | `2812707dc829f263815a937d538375a1772fe00b387f4a60661fc3696c01f83a` |

**Local tables**, which never travel: `_sqlpipe_member (tbl, schema)`, where
`''` is a table that left its schema; `_sqlpipe_kept` (section 4);
`_sqlpipe_peer (name, protocol, seen, retry)` (section 2). In
`_sqlpipe_meta`, each channel's place and dirty mark (section 3) and the
schema version sqlpipe last saw (section 4).

**Adding a fact later**, in this order of preference: a parameter; a key in
`requires`, if rows cannot be read without it; a new system table, which takes
a new protocol version. Never a column: a side with the older layout skips
every row of the wider table and reports success (tested).

## 2. The wire

**Hello.** Each side sends the newest protocol version it speaks and its
database's name, and the session runs at the lower version. It is v0.42.0's
Hello, byte for byte, with the name where the fingerprint was, no tables and
no sequence. For a database named `pad`:

```
18 00 00 00   length            01            Hello
0c 00 00 00   version 12        03 00 00 00 70 61 64   the name
00 00 00 00   no tables         ff ff ff ff ff ff ff ff   no sequence
```

A Peer puts its role byte after the length, as now. A database given no name
makes a UUID and keeps it. The transport says who the peer is, and the
application may refuse a name that is not that peer's: `Error`, in v0.42.0's
layout, with the new code **11, `NameTaken`**, before any system row. A new
link under a name replaces the old one.

**Every later message** is one frame, integers little-endian:

```
[length: 4][role: 1][schema: length 4, bytes][epoch: 8][tag: 1][payload]
```

The empty schema is the system channel. A Master puts its own epoch, and a
Replica that of the place it holds, or 0. The payloads are protocol 9's, with
these changes and no others:

| Message | Change |
|---|---|
| BucketHashes | the fingerprint is the definition's digest, as its hex text (on the system channel, empty); the sequence is that of the place held, or -1 if there is none or the rows have moved since |
| Changeset | one byte at the end: 1 = rows were left out of this, compare |
| Error | the schema SQL is always empty; code 11 |

A receiver that does not know an error's code holds the channel with the
error's text.

**Who speaks 9.** Whoever speaks first today offers: the Replica, or the Peer
that starts.

- *Listening:* the first message decides. A Hello of version 12 or more is
  answered with 12. Anything else, a bare BucketHashes included (v0.42.0's
  transport opens with one), is served as today (10, 9 or 7).
- *Offering:* an Error other than `NameTaken` means the other end speaks 9.
  The link is closed, and the next one speaks 9 from its first byte. That is
  remembered in `_sqlpipe_peer.retry`, under the name the application has for
  the peer, and is **used up when that link opens**, so the one after offers
  12 again. An application may make a new Peer for each connection. While the
  other end is old, every second link is a refused offer. Upgrade hubs first.
  (This was planned as protocol 10. Large values took 10 for the parts of a
  changeset on SQLite and 11 on Postgres (docs/design/large-values.md), so
  the refused link speaks the newest of 10, 9 and 7 the other end takes,
  as a Replica already falls back today.)

## 3. One rule for histories, and the order of things

**A sequence number means something only together with the epoch that gave
it.** An epoch is a random number, not 0, that a Master draws when it is made.
It is never stored on the sender. A receiver stores its *place*, (epoch,
sequence), in the transaction that applies the rows.

- **A changeset goes on from the rows of its own epoch.** One of another epoch
  is not applied, and the receiver compares. The same goes for one that waited
  for a round to end. System channel included.
- **A sender uses the sequence in BucketHashes only if the epoch is its own.**
  Otherwise it compares.
- **The answer to an open round is taken whatever its sequence is.** Rounds
  have ids, so it cannot be an old one. (v0.42.0 stops at a lower sequence.)

That is all there is for a sender that was rebuilt, restored, copied or just
restarted: it has another epoch, so the two compare, and the mirror becomes
what the sender now has. No list of old epochs, no holding, no `accept`.

**When a side's tables change**

- A receiver marks the place `dirty` in the same transaction: it then sends -1.
  A partial diff does the same.
- A sender makes a new Master, or takes a sequence that no changeset carries,
  and says ResyncNeeded.
- **What is here of a part another database sends is the mirror's, whatever
  the change made of it.** v0.42.0 refuses to replace a row that is not as it
  was brought (`_sqlpipe_brought`), so the change records the rows as they are
  now.
  *As built in step 1, narrower:* only where the change took a column's values
  away, or may have, and only for rows with a record. An ordinary ADD COLUMN
  keeps v0.42.0's promise that a row edited here is not written over
  (`docs/partitioned-tables.md`). Step 2 decides whether `define` goes further.
- **DDL that sqlpipe did not do counts too**, on either side, also when it
  ends as it began, and also when another program did it while this one was
  closed. sqlpipe stores the schema it last saw (`detail::SchemaMark`: `PRAGMA
  schema_version`, and the place, root page and SQL of every entry) and looks
  wherever it begins to work. If it is not the same, every channel whose tables
  cannot be shown untouched is treated as changed. *An equal `schema_version`
  proves nothing*, since an application may set it: the entries decide, and
  `detail::SchemaWatch` says from SQLite's own signs when they must be read, so
  that an ordinary write reads none.
  **The limit:** a table dropped and made again with the same SQL, that lands
  on the same place and root page, *and* a `schema_version` set back by hand.
  Nothing in the catalogue differs then. A program that does this converges
  again by itself (`Replica::reset`, a new Master).

**When a channel runs**

- It starts a round when the two rows about the schema come to name one
  definition, on connecting, and at a gap. It stops when they come to differ.
- A row may be old news, so **the sender checks the definition in each round**,
  and again in the read transaction that builds the diff. The receiver checks
  its own in the transaction that applies.
- **A refused round is asked again** once the system channel has compared
  afresh, *even if the sender's row says what it said before*: the sender may
  have gone to another definition and back unseen.
- **Some tables of a schema (T136).** A replica with a table filter follows
  the whole definition, applies it to its tables, and states its digest. Its
  rounds carry the scope, filled in from the filter, and it is always served
  through a view. When another table changes, only its row does. This works
  with `Refuse` too.

## 4. Named schemas

- **In SQLite, a schema is a membership list**, `_sqlpipe_member`. Tables keep
  their names, so no query changes. A table belongs to exactly one schema;
  those not listed are in `main`. In a schema that several databases send,
  every table needs an origin column.
- **Orthogonal** means no foreign key, trigger or stated view reaches another
  schema, or a table of sqlpipe's own. Foreign keys come from `PRAGMA
  foreign_key_list`. The rest is found by compiling, under
  `sqlite3_set_authorizer`, a read, an insert, a delete and an update of
  *every column that can be written*, for each table and each stated view, and
  allowing only names of this schema. A statement that does not compile is a
  refusal. It is checked where a schema is declared and before one is adopted.
- **A transaction that spans schemas arrives in parts.** Facts that must
  arrive together belong in one schema. The documentation must say so.

**Migrating** is one function, used by a follower and by the definer
(`define(schema, sql)`), and one transaction: the tables, the values set
aside, the dirty mark, the membership and the `schema` row. It all happens or
none does.

- `Refuse` stays the default and changes nothing: the schema is `held`.
- `Adopt` migrates that schema's tables only, and checks that they came out as
  stated.
- **If that fails on a follower that only receives the schema**, all its rows
  are the sender's. In the same transaction they are cleared and the
  migration is made again, and the next round fetches them. This covers a
  UNIQUE index that the old rows break.
- **Any other failure holds the schema by name**, its rows as they were. It is
  tried again when the definition changes, at the application's periodic
  check, or at a restart, and not at every message.
- **A dropped column's values are set aside** in `_sqlpipe_kept`, on a follower
  that sends, for the rows it wrote. Such a value may be the only copy.
- **A table that leaves the definition** stays, with membership `''`. It does
  not fall into `main`.
- Objects are accepted only from the definer, and only if the SQL parses to
  one CREATE statement of the type, name and table it claims. An unknown
  `type` holds the schema.

## 5. Parameters and `sqlpipe_param` defaults

- **A parameter is a value a database says of itself:** its site, its release.
  It has one writer and is replaced whole. A name a peer does not know is
  ignored. An application's own settings are its own table.
- **What a reader must understand is in `requires`**, part of the definition,
  so it cannot arrive apart from it. A key *or a value* this release does not
  know holds the schema by name. v0.42.0's `origin_columns` becomes one.
- `sqlpipe_origin TEXT NOT NULL DEFAULT (sqlpipe_param('origin'))` fills in who
  wrote a row. The value is this database's own, read at each insert. The
  definition is the same on every side.
- **Not set:** the insert fails with `sqlpipe parameter 'origin' is not set`.
  Two different origins granted on protocol 9 leave it unset.
- **Registration:** on each connection given to sqlpipe, with
  `SQLITE_INNOCUOUS` (without it a connection with `trusted_schema = OFF`
  refuses the insert) and **not** `SQLITE_DETERMINISTIC`. Never through
  `sqlite3_auto_extension`: v0.42.0's proof works defaults out on a scratch
  connection, which must not know the function.
- **The key is not covered.** `INTEGER PRIMARY KEY` ignores defaults, so
  producers still choose ids (`stable_row_id`, or random).
- **Added to a table that has rows, such a column is refused by name** on a
  follower: the parameter says who writes now, not who wrote those rows. Use
  a new table, a nullable column or a constant default. A follower that only
  receives clears and fetches, as above. The definer knows the past, so
  `define()` takes an expression for the rows already there, which stays
  local (sqlift's `fill`).
- **The `sqldeep` shell** needs the function too, about 30 lines beside those
  it registers already (`cmd/sqldeep.c`). Without it, it reads such a
  database, and inserts only when given the value.

## 6. Applications

**Jevons.** The service's chat database is the truth, and a pad's copy of it
is a mirror. The pad's own database matters for what is not yet sent; the
service's copy of that is in memory, so the rule at the top is how it already
works. To check before step 4: everything the service must remember of a pad's
rows is copied into a table of the service's.

| Schema | Tables |
|---|---|
| `talk` | thread, message, landing, picture, reactions, drafts, owner_message |
| `topics` | topic*, snooze_wish, device_view |
| `voice` | voice*, dictation*, learned_term*, ears |
| `usage`, `machine` | usage_*; machine_* |
| `location`, `car`, `applets` | their own |

The split is by table name, and Jevons decides. A new `usage` table then
touches `usage` alone (on 2026-12-14 new tables stopped chat everywhere), and
the service can query which version a pad has. Until step 5 Jevons should not
put `origin_tables_sql()` in its schema.

**ge** plans a player whose file is the durable one and a server in memory.
Rows the server sends are ephemeral on the player, and a new server starts
empty. The saved state must be tables the player owns and sends.

## 7. Build steps

All wire changes are in step 4, one release, protocol 12. Every step runs the
gate and moves its cases out of the prototype files into the suite. The
acceptance of each step is in `bullseye.yaml` (T155.1 to T155.5).

1. **Faults in v0.42.0 that this rests on. Done**
   (`tests/test_schema_change.cpp`). No wire change. DDL under captured rows
   and under received ones; adoption after unrelated changes and of a last
   index dropped; sqlift's expression defaults (0.20.0); a repeated
   NeedBuckets; a reopened Master tells replicas that stayed Live.

   **What is recorded**, for step 2 to build on, in `_sqlpipe_meta`:

   | Key | Value | Written |
   |---|---|---|
   | `<seq_key>_schema` | the schema as this Replica last saw it (`detail::SchemaMark`: version, and each object's place, root page and hash of its SQL) | with `dirty` and the proofs, when the schema moved |
   | `brought_schema` | the same, as whoever last looked at the proofs saw it; one for the database | with the doubt it puts before each `brought:<table>` |
   | `adopted:<table>` | sqlift's hash of the table, its indexes and triggers, as an adoption left them | in the migration's transaction |
   | `adopted-view:<view>` | the hash of a view the sender stated | the same |

   Names are folded. The first two say *whose rows may have moved*. The others
   say *was this changed here since an adoption left it?*, per table, so
   membership is not in them: a table can change schemas and its record stays
   true. None says which schema or version a table has or who defines it: step
   2 needs its own rows for that. No record means nobody knows. sqlift's own
   record (`_sqlift_state`) covers the whole file. It still guards `Database`
   opened with a schema, and no longer decides an adoption.
2. **Named schemas, locally. Built** (`tests/test_named_schemas.cpp`). No
   wire change. Section 4: membership, the orthogonality check, policy,
   channels and caches per schema, `define`, one migration transaction.

   **What it is.** `_sqlpipe_member (tbl, schema)` says which schema each
   table and view is in; `''` is no schema. `MasterConfig::schema` and
   `ReplicaConfig::schema` name a channel's schema instead of a
   `table_filter`, and the channel follows the members as they change.
   `migrate_schema(db, name, sql, role)` takes a schema to a definition in one
   transaction (`define` is it with `defines`): the definition is built in a
   scratch database, migrated by sqlift, each table checked against it, then
   checked for reaching outside the schema (foreign keys, and everything the
   authorizer sees a trigger or view touch), with `PRAGMA foreign_key_check`
   last. A refusal names the table and leaves the file as it was. A follower
   that sends first copies the values of columns that go into
   `_sqlpipe_kept (tbl, key, col, value, definition)` (its own rows' only, by
   the origin column, when it has one); one that only receives clears rows in
   the way and fetches them again. A follower tries a definition once: a
   refusal is held until the definition, or its own schema, changes. A table
   that leaves a definition stays, with its rows, in no schema; the
   `main`-less tracked set skips every table listed in `_sqlpipe_member`, so
   it does not fall into the default channel.

   **Costs.** DDL on one schema leaves another schema's bucket cache whole
   (`BucketCache::sync` asks `SchemaWatch::Seen::touched` with the channel's
   tables). Where step 1's mark cannot vouch for a change (a table dropped and
   made again alike), every cache drops, as before.

   **Not in step 2.** A view, or a change to indexes only, does not reach a
   follower on protocol 9 (the v0.42 fingerprint does not see either, and
   views do not travel); `Peer` and the Postgres engine refuse a schema; the C,
   Go, Swift and Wasm bindings do not have the new calls; members changed by
   raw SQL on the connection of a running channel are not seen until it is
   remade; scoped bucket caches still drop on any schema change.
3. **System tables, parameters and `sqlpipe_param`, locally.** No wire change:
   the tables are written and can be queried, but do not travel.
4. **Protocol 12. Breaks the wire.** Sections 1 to 3. Any other wire change
   that is ready, such as text keys (branch `pipes`), ships with it. First
   extend `formal/Sync.tla`. *Deletes* protocol 7.
5. **Delete protocol 9**, once every device is seen on 10.

**A v0.42.0 peer** is served as it is today, faults included, with the same
sequence keys and bindings. For what the hub sends, one compatibility Master
covers the tables it published before, as one schema. For what it receives, a
Replica that never adopts, since the hub is the definer. If the hub has moved
on, a pad's upload stops with both sides as they were, and finishes when the
pad's application is updated. A protocol-9 session deletes the channel's
place, so the next one at 10 compares; nothing is carried over when one old
channel becomes several schemas.

**Left out, and what adding it would take**

| | |
|---|---|
| More than one channel for a schema from one database, or a database that sends two origins of one | **protocol 11**: a system table for channels, and the channel's name in the frame |
| Passing a schema on to a third database | no wire change: `follows` and `definition` can say it |
| Telling an application that a sender started over, or holding it until someone agrees | no wire change if the sender stores its old epochs: the place asked from is in the round, except while it is dirty |
| Restoring into a file while a Master is open on it | not noticed. Close it first |

**Cost.** Two small channels for each connection. A second copy of each
definition (17 KB for Jevons's largest file). 12 bytes and the schema's name
on each message. One more round trip at first contact and at a schema change.
The machines, their TLA+ model, five bindings and the interop tests all change
in step 4, which is most of the work.
