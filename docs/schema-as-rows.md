# The system channel, named schemas and parameters

> Design principles: [principles.md](principles.md), principles 1 and 4: what sqlpipe knows of itself is state too, so it travels as rows.

🎯T155. Decided by the owner, 2026-12-21; second round the same day, after an
independent review. This is the handover to the builders. The prototypes run
the library's own Masters and Replicas (v0.42.0), with the new parts as a
wrapper on the wire:

- `tests/test_two_pads.cpp`: this layout, a hub that defines what its pads
  write, files closed and reopened. It is the one to build from. Its
  travelling tables lack the leading underscore, because v0.42.0 hides every
  `_sqlpipe_` table from its channels.
- `tests/test_schema_rows.cpp`: the first round, with an older layout. Its
  evidence on ordering, constraints and parameter defaults still holds.

## The design in short

1. Every connection has a **system channel**. It carries sqlpipe's own facts
   as rows, in both directions. Its tables are compiled into sqlpipe.
2. The application's tables belong to **named schemas**. Each has its own
   definition, version, policy and channel, and fails by itself.
3. For each schema, each database writes **one row saying how it stands
   there**: whose definition it follows, which one it has, and what it sends.
4. **A channel runs while the two sides' rows name the same definition.** A
   round still names the version its rows need, and the sender checks it,
   because a row may be old news.
5. A receiver's place in a sender's history is a pair, **(epoch, sequence)**.
   A sender that has no such point was rebuilt, restored or copied, and
   nothing is deleted on its word.
6. Single values travel in a **parameters** table. A column default can be
   one: `DEFAULT (sqlpipe_param('origin'))`.

An application with one schema and one channel writes the code it writes now.
Its tables are in the schema `main`.

## 1. The system tables

They are never described by their own rows and never migrated by the schema
mechanism. Names start `_sqlpipe_`, which every release already leaves out of
the application's tables and fingerprints (tested against v0.42.0).

```sql
-- "Schema `name` stands so on me."
CREATE TABLE _sqlpipe_sys_schema (
    id INTEGER PRIMARY KEY,    -- stable_row_id({origin, name})
    origin TEXT NOT NULL,      -- the database that says so
    name TEXT NOT NULL,
    follows TEXT NOT NULL,     -- whose definition; '' = it is defined here
    definition TEXT NOT NULL,  -- digest of the one this database has in full
    requires TEXT NOT NULL,    -- JSON: what a reader of the rows must understand
    sends TEXT NOT NULL,       -- no, all, part
    part TEXT NOT NULL,        -- the row origin sent; '' = none granted yet
    state TEXT NOT NULL,       -- ready, held
    reason TEXT NOT NULL);

-- "This object is part of schema `schema` as I define it."
CREATE TABLE _sqlpipe_sys_object (
    id INTEGER PRIMARY KEY,    -- stable_row_id({origin, schema, type, name})
    origin TEXT NOT NULL,
    schema TEXT NOT NULL,
    type TEXT NOT NULL,        -- table, index, trigger, view, fill (section 6)
    name TEXT NOT NULL,
    tbl TEXT NOT NULL,
    sql TEXT NOT NULL);

-- "What `peer` sends of `schema` stands so on me."
CREATE TABLE _sqlpipe_sys_answer (
    id INTEGER PRIMARY KEY,    -- stable_row_id({origin, peer, schema})
    origin TEXT NOT NULL,
    peer TEXT NOT NULL,
    schema TEXT NOT NULL,
    part TEXT NOT NULL,        -- the row origin that is the peer's
    bound INTEGER NOT NULL,    -- 0 = offered, 1 = bound for good
    state TEXT NOT NULL,       -- ready, held
    reason TEXT NOT NULL);

-- "Of me, `name` is `value`."
CREATE TABLE _sqlpipe_sys_param (
    id INTEGER PRIMARY KEY,    -- stable_row_id({origin, name})
    origin TEXT NOT NULL,
    name TEXT NOT NULL,
    value TEXT NOT NULL);      -- text, or JSON
```

- **Each side writes only its own rows**, by v0.42.0's partitions (`origin`).
- **The id must be the hash of its key.** A row whose id is not, or whose name
  differs from another's only in case, is refused.
- **Three facts, one row.** "Defined here", "applied here" and "sent from
  here" are different columns of `schema`. So a hub can define what its pads
  send, and a pad can say it is not there yet.
- **`definition` says when a definition is whole.** It is the digest of the
  object rows and `requires`. A receiver uses them only when they add up to
  it. Nothing has to record that a snapshot is complete, and a definition cut
  short by a lost message or a killed process is just not used (tested; used
  without the check, half the tables are adopted).
- **An empty definition is a row with no objects.** An unknown schema has no
  row. A withdrawn one had a row that went, and its followers are held.
- **`answer` is separate** because its writer is the receiver. `part` and
  `bound` are the lasting right, and `state` is how things are today. An
  answer about another `part` than the peer now sends is not yet an answer.
  Answers inform; nothing is allowed because of one.
- Rows about one peer go to that peer only. Objects go to every peer but the
  one that schema is followed from.
- **Objects are worked out** from `sqlite_master` when `PRAGMA
  schema_version` moves, in one transaction with the `schema` row.

**Local tables**, which never travel: `_sqlpipe_member (tbl, schema)`, where
`''` is a table that left its schema; `_sqlpipe_epoch` (section 5);
`_sqlpipe_kept` (section 4); `_sqlpipe_peer (name, protocol, seen)`, what each
peer last spoke and when (section 9).

**Adding a fact later**, in this order of preference: a parameter; a key in
`requires`, if rows cannot be read without it; a new system table. Never a
column: a side with the older layout skips every row of the wider table and
reports success (tested).

**A new system table takes the next protocol version**, and both sides run at
the lower of the two they speak. So nobody is asked for a table it does not
know, and "no rows" always means no rows. Rows kept from a peer in a table its
present version lacks are dropped when it connects.

## 2. The handshake

Each side sends one message: **the newest protocol version it speaks and its
database's name**. The session runs at the lower version. It is v0.42.0's
Hello, byte for byte, with the name where the fingerprint was, no tables and
no sequence. For a database named `pad`:

```
18 00 00 00   length            01            Hello
0a 00 00 00   version 10        03 00 00 00 70 61 64   the name
00 00 00 00   no tables         ff ff ff ff ff ff ff ff   no sequence
```

A Peer puts its role byte after the length, as now. **Whoever speaks first
today offers**: the Replica, or the Peer that starts. The other side answers
with its own, or serves protocol 9 if that is what it hears. What v0.42.0
makes of the offer (all tested):

| v0.42.0 end | Its answer | Then |
|---|---|---|
| Master | `unsupported protocol version: 10`; it is not disturbed | 9 on the same link |
| Peer | `peer hello must include owned_tables`; the application is not asked; it stays in Error | the link is opened again, and 9 from its first byte |
| Replica, or a Peer that starts | nothing is offered to it: it speaks first | it is served at 9 |

After the two Hellos every message is `[length][role][schema name][tag and
payload]`. The empty name is the system channel. The payloads are protocol
9's, with these changes and no others:

| Message | Change | Without it |
|---|---|---|
| BucketHashes | the fingerprint is the version (section 3); then epoch and sequence last held | rows of another kind are taken as this one; a rebuilt database deletes the hub's rows |
| DiffReady | the epoch | the receiver cannot say which history it holds |
| Changeset | a flag: rows were left out, compare | today a separate message says so, and if it is lost the replica is Live without them |
| Error | a code for "no such point in my history"; the schema SQL is always empty | |

- **A channel is a schema sent by a database.** v0.42.0 already holds that a
  database is one origin of a table, so there is never a second channel to
  tell apart, and channels need no names.
- **The name is a claim.** The transport authenticates the peer. A name bound
  to another peer is refused. A database given no name makes a UUID and keeps
  it.
- **The system channel keeps no place in its peer's history.** Each link
  begins it with a comparison, so a peer that has gone back is still heard. Its
  bucket size and layout are fixed by the protocol version.
- **One-way links.** A Replica already sends upstream, so the link is
  two-way. The replica's side gains a small Master for its own system rows, and
  the master's side a Replica for them. Both databases must be writable.

## 3. Ordering

- **Version** = the columns of the schema's tables (`sqlift_schema_hash_v1`)
  and `requires` as applied here. Indexes and constraints are not in it. If a
  round's scope names some of the tables, the version covers those, so a
  replica of part of a schema needs nothing more (T136, tested).
- **A channel starts a round** when the two rows come to name one definition,
  when its own version changes, on connecting, and at a gap. It stops when they
  come to differ.
- **A refused round is asked again** once the system channel has been compared
  afresh, *even if the sender's row says what it said before*: the sender may
  have gone to another version and back unseen (tested; without this the
  channel waits for ever).
- **When a side's version changes**, it closes its rounds. As a sender it takes
  a sequence number that no changeset carries. As a receiver it records, in the
  transaction that changed the tables, that its rows are not what its sequence
  says (v0.42.0's `dirty`), and compares. So **live changesets need no
  version**: whoever is behind meets a gap, and whoever is ahead is comparing.
- **The check is made again** before the sender builds a diff, in its read
  transaction, and before the receiver applies a diff or a changeset, in its
  write transaction.
- **A change to a table ends what was captured of it.** After any DDL that may
  have touched a channel's tables, the sender drops its capture session and
  hashes for them and takes a mark, even if the definition ends as it began (a
  table dropped and made again alike loses its rows without a word). Caches of
  other schemas stay. Fixed in the library by T155.1.
- **Reconnect:** all channels compare together, one round each when nothing
  changed.

## 4. Named schemas

- **In SQLite, a schema is a membership list**, `_sqlpipe_member`. Tables keep
  their names, so no query changes. A prefix would rename every table.
  Attached files would be separate databases in all but name.
- **A table belongs to exactly one schema.** Tables not listed are in `main`.
  In a schema that several databases send, every table needs an origin column.
- **One database defines a schema** and the rest follow a neighbour. A relay
  states what it has applied. Two that follow each other are held.
- **Orthogonal** means no foreign key, trigger or stated view reaches another
  schema. Foreign keys come from `PRAGMA foreign_key_list`. Triggers and views
  are found by compiling a read, an insert, a delete and *an update of every
  column* under `sqlite3_set_authorizer` (`UPDATE OF name` is missed
  otherwise; tested). A statement that does not compile is a refusal. It is
  checked where a schema is declared and before one is adopted.
- **A transaction that spans schemas arrives in parts.** Facts that must
  arrive together belong in one schema. The documentation must say so.
- **The schema is the unit that is held back**, not the table.

**Migrating** is one function, used by a follower and by the definer
(`define(schema, sql)`), and one transaction: the tables, the proofs of
brought rows, the values set aside, `dirty`, the membership and the `schema`
row. It all happens or none does (tested with a second table that fails).

- `Refuse` stays the default and changes nothing. The schema is `held`, and
  the reason names the table.
- `Adopt` migrates that schema's tables only, and checks that they came out as
  stated. If not they are held, and not tried at every message.
- **Proofs are carried.** v0.42.0 deletes or replaces a brought row only while
  it is as it was brought. A dropped column changes that, so without this the
  first edit a pad made while away is refused (tested: 7 of 8 random runs). The
  definer's *own* `DROP COLUMN` cannot be seen in time and still ends that way:
  held by name, nothing lost. Hence `define`.
- **A dropped column's values are set aside**, in `_sqlpipe_kept`, for rows
  that no channel brought. Such a value may be the only copy. Otherwise either
  it goes in silence, or every pad is held whenever a hub drops a column.
- **One failure lets the channel run:** a UNIQUE index that the rows here
  break, in a schema this side only receives. Everything else is applied, the
  schema is `ready` with the index as its reason, and the index is tried again
  when the channel is Live. Otherwise the hub could never send the cure.
- Any other failure holds the schema with its rows as they were. The
  application may call `rebuild(schema)` to fetch them again. sqlpipe does not
  do that by itself.
- **A table that leaves the definition** stays, with membership `''`. It does
  not fall into `main`. v0.42.0 drops it with its rows.

**Trust.** Adopt already runs the sender's schema in v0.42.0, triggers
included. Stated objects are narrower: objects of one schema, from the
neighbour it is followed from. A row is accepted only if its SQL parses to one
CREATE statement of the type, name and table it claims. An unknown `type`
holds the schema.

### The two pads

A hub defines `talk`; its rows come from pads A and B. The prototype runs this
on files. A restart here means that a side's connection, Masters and Replicas
are destroyed and its file is opened again, inside one test process:

| | |
|---|---|
| B leaves with an insert, an edit and a delete unsent. The hub goes to version 2 | the hub does not ask A until A's row says 2. An old row that arrives is not applied. B's rows and binding stay |
| A migrates late | its row changes, and the hub asks. No reconnect |
| The hub restarts twice while B comes back | B adopts, its edit, delete and insert arrive, and all three are Live |
| `requires` changes, and B's release does not understand it | B is held by name, with its new rows. A is Live, and B's other schema too |
| B leaves; the hub goes back to version 1; B returns from a version between | B's rows all arrive. The values of the dropped column are in `_sqlpipe_kept` |
| A definition of 42 objects comes in parts, and the pad restarts between two | the part is not used. The rest comes, and it migrates once |

At random, 450 runs: 3,574 definitions (577 reverts), 10,351 migrations, 3,574
restarts, 704 packets lost, 1,524 repeated, 3,084 delivered after a reconnect.
No pad lost a row it wrote. A Live hub never held what the pad had not had at
that sequence. All converged; 22 needed one of the application's periodic
checks (`converge()`), none needed two, and none a clean reconnect.

The runs found three things that reading had not: the definition check alone
does not stop a channel that is refused on old news; an epoch must be kept by
the diff that was applied, or a late one makes a true history look foreign; and
v0.42.0's adoption leaves the last index of a table in place, because it reads
"no indexes" as "not told", so the migration was tried at every message.

## 5. Histories: rebuilt, restored and copied databases

A name says who. It does not say that what is there now follows from what was
there before.

- **Each run of a sender is an epoch.** When a Master is made it takes a mark,
  as today, and draws a random number, kept with that sequence in
  `_sqlpipe_epoch (schema, epoch, first)`. The receiver keeps the epoch with
  its sequence, in the transaction that applies the diff, and names both when
  it asks.
- **The sender looks the point up.** It is known if that epoch is there and the
  sequence is below the next one's first. Everything before the first epoch is
  epoch 0. The first is drawn at the first protocol-10 round, so a history that
  began on protocol 9 carries on (tested).
- **If not, it says so and sends nothing.** The receiver keeps every row, and
  its answer is `held` with the reason, on both sides, through restarts. The
  pad's other schemas and the other pads go on.
- **`accept(peer, schema)`** is the application's word that what the peer has
  now is its history. The next round compares, and may delete.

| What happened to pad B | v0.42.0's sequence alone | With epochs |
|---|---|---|
| rebuilt empty under its name | stopped, no reason | held by name |
| rebuilt, then written past the hub's sequence | **the hub's rows deleted** | held |
| restored from a backup | **the hub's rows deleted** | held |
| restored, then written past it | **Live, and wrong** | held |
| a copy of the file runs too | **Live, and wrong** | the second to connect after the first has written is held; the first still syncs |
| the *hub* restored | | it takes the pads' rows again; as a sender it is held by the pads, which may have the only copy |

This needs no UUID for the file: a copy draws its own epoch as soon as it is
opened. **Not detected:** a copy or restore that the hub has seen nothing past.
Nothing the hub holds is lost then, and of two copies the first to write is
taken as the device. A process whose memory is duplicated with its file is not
detected either.

**In the first release:** the check, `held`, and `accept`. Nothing is lost in
silence, on either side. **Later, with no wire change:** a pad that takes its
own rows back from the hub (the hub sends that part as it sends any other),
a merge of two copies, a new name for a clone. Growth is one small row for
each start of a sender; pruning can follow.

## 6. Parameters and `sqlpipe_param` defaults

- **A parameter is a value a database says of itself:** its site, its release.
  It has one writer and is replaced whole. Anything that grows, or that several
  parties write, gets rows. A name a peer does not know is ignored.
- **What a reader must understand is not a parameter.** It is in `requires`, a
  part of the definition, so it cannot arrive apart from it. The object is
  compared as canonical JSON (sorted keys). A key *or a value* this release does
  not know holds the schema by name. It never changes how the system channel
  is read.
- **Reserved for sqlpipe.** An application's own settings are its own table in
  its own schema.

| Now | Becomes |
|---|---|
| `origin_columns` in both configs | a key in `requires` |
| owned tables, claims, grants | rows (`schema`, `answer`) |
| release name | a parameter |
| `bucket_size`, scope, sequence, hashes, round id, epoch | stay in messages: how one round is run, not facts. A master already honours the ranges it is sent |

`sqlpipe_origin TEXT NOT NULL DEFAULT (sqlpipe_param('origin'))` fills in who
wrote a row. The schema text is the same on every side, so versions agree and
nothing is masked. The value is read at each insert, and changing it is no
schema change. Tested, STRICT tables included.

- **Whose value:** this database's own. A peer's parameters never change a
  default here. `origin` is the granted origin where one is granted. A
  database granted two different ones has no single `origin`: the insert fails
  and says so.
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

**Adding such a column to a table that has rows.** The parameter says who is
writing *now*. It cannot say who wrote a row that is already there: a pad that
wrote under site X and now says Y would fill in Y, and the hub, which last
heard X, would fill in X. (The first round's rule, "a row is given its writer's
parameter", is withdrawn: its test gave every database the same parameters.)

> The definition gives a value for the rows already there: an expression over
> the row's own columns, such as `'site of ' || sqlpipe_origin`, or a constant.
> Without one, a table that has rows is refused by name.

- It is an object row of type `fill`, named `table.column`. Every side then
  makes the same row by itself, so no row travels again and the proofs carry.
- SQLite checks it: the expression must do as a generated column, which rules
  out other tables, `sqlpipe_param` and `random()` (tested).
- sqlift (0.20.0) takes the expression as the new column's `fill` and rebuilds
  the table. It refuses, by name, only a default that depends on when or where
  it is evaluated: `DEFAULT (lower('N'))` needs no expression.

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
- **Jevons must decide** what a reinstalled pad does: it comes back under its
  old name with an empty file, so its upload is held until `accept`.
- **Not gained:** Jevons already adopts and only adds columns, so the original
  outage is already fixed there.

Until step 5, Jevons should not put `origin_tables_sql()` in its schema: it
would only have to take it out again.

## 8. The review, finding by finding

The reviewer's findings are numbered as in the report on commit 3d95282. All
but three close with three rules: a round is bound to all that gives it meaning
(2, 13); defined, applied and sent are separate facts (3, 4, 6, 12); a place in
a history is more than a sequence (5, 9). Findings 7, 8 and 10 are separate:
who can know a past value, how old software reads new bytes, and what silence
means.

| | Finding | | Rule | Test (`test_two_pads.cpp` unless named) |
|---|---|---|---|---|
| 1 | a table dropped and made again hides lost rows | accepted | DDL ends capture and takes a mark, whatever the definition ends as | T155.1's own |
| 2 | version checked only as a round opens | accepted, smaller | a version change closes rounds, marks and sets `dirty`; checked again in both transactions; nothing on live traffic | "the stored sequence still trusted", "the version without what it requires", random |
| 3 | a Live system channel may hold half a definition | accepted | the row carries the digest; a cut-short share is one message | "cut short by a restart"; T155.4 for the share |
| 4 | a schema defined by its receiver | accepted | `follows`, `definition` and `sends` in one row for each database; ask when they agree, and again after a refusal | "while one pad is away", "not asked for again" |
| 5 | a name is not a history | accepted | (epoch, sequence); held until `accept` | "history: ..." (5 ways, with and without) |
| 6 | the four tables omit facts | accepted; still four | `channel` became `schema`; `answer` splits right from state; `param` lost its scopes, which nothing needs yet | the two-pad tests; T155.4 for ids and withdrawal |
| 7 | a parameter cannot give past authorship | accepted; the old rule withdrawn | an expression over the row, or refuse | "comes from the row" |
| 8 | the new Hello cannot be read by old ends | accepted | v0.42.0's bytes; whoever speaks first offers; only a Peer reopens; pin rounds, parts and scopes to version 9 | "byte for byte" |
| 9 | an offline producer on protocol 9 | accepted | both directions stay at 9, with the same keys; the receiving side never adopts; the origin tables stay until step 5; an inventory of every device | "returns on protocol 9". No projection of old layouts: the upload stops, loses nothing, and finishes on 10 |
| 10 | unknown tables, required values | accepted, by removing the case | run at the lower version; `requires` compares values too | "while one pad is away"; T155.4 for the version rule |
| 11 | the first prototype proves too much | accepted | files, repeats, late packets, no forced reconnect, faults told apart by what they break. A repeated NeedBuckets does stop v0.42.0 | random; "arrives twice" |
| 12 | isolation and migration incomplete | accepted | one transaction; one named exception; every column compiled; detached is a membership | "keeps every table as it was", "every column is written" |
| 13 | wire and public state missing | accepted, but no new field | the scope already names the tables; a channel is (sender, schema); a refusal is not a failure (section 9) | "some tables of a schema"; T155.4 for Peer |
| | T137 cited for the wrong fault | accepted | the citation is gone, and so is the parameter | |

## 9. Build steps

All wire changes are in step 4, one release, protocol 10. Every step runs the
gate and moves its cases out of the prototype files into the suite.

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
   - Adoption left the last index, trigger or view in place, and migrated
     again at every message. Only a protocol-7 peer sends none without meaning
     it, so the session's version decides.
   - sqlift 0.20.0: brackets on expression defaults; rebuild instead of ADD
     COLUMN; `fill`. In a table that is all the sender's, adoption supplies the
     default itself, because the round brings the sender's values. In a
     partitioned one it is refused by name until step 3 gives the expression.
   - A repeated NeedBuckets in an open round is ignored (`need_repeated`).
   - A Master opened on a database an earlier one used says so at its first
     flush. Its mark alone left a Live replica stale until the next write.
   - Both prototypes pass with their workarounds for these removed.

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
   check, policy per schema, channels opened by schema name, `define`, and the
   one migration transaction of section 4 (proofs carried, values set aside,
   `dirty`). Caches keyed by the schema's version: today any schema change
   makes every channel rescan its rows (tested).
   - *Accept:* two schemas over two links; a mismatch, a failed migration and a
     refused row in one leave the other Live with 0 rows rehashed. A migration
     that fails at its second table changes nothing. A hub that drops a column
     takes a pad's offline edit and delete. A table that leaves is kept and
     unsynced. An application with one schema compiles and runs unchanged.
3. **System tables, parameters and `sqlpipe_param`, locally.** No wire change:
   the tables are written and can be queried, but do not travel. `fill`, the
   epoch table, and the `sqldeep` function.
   - *Accept:* section 6's tests against the real function, in C++, Go, Swift
     and Wasm; a v0.42.0 peer still syncs with such a database.
4. **Protocol 10. Breaks the wire.** Sections 1 to 5. Any other wire change
   that is ready, such as the text-key work (branch `pipes`), should ship in
   this release.
   - *First* extend `formal/Sync.tla` to a system and a data channel, the
     receiver as definer, with mutants for the rules of section 3 and the
     epoch.
   - *Public state.* Status is kept for each channel: comparing, Live, waiting
     (for the other side's definition), held (with a reason). `Peer::state()`
     is the least of them, so an application that looks only there is not told
     Live too soon. A refused version is waiting, not a failure; a channel in
     trouble stops no other. A partial diff does not finish the Peer's
     handshake (v0.42.0 counts it).
   - *Accept:* both prototypes' tests against the library with no wrapper. First
     contact, reconnect and one-way links over `ws`. The offer's bytes in the
     wire corpus of every binding. **An independently built v0.42.0 process**
     against each kind of end, both ways, from `tests/upgrade`. A pad on 9 with
     an unsent insert, edit and delete, killed on the way, finishes on 10 with
     the same file, both directions; and a pad updated *before* its hub.
     A Hello of version 11 is answered with 10. A withdrawn schema, an empty
     one, an id that is not its key's hash.
   - *Deletes:* protocol 7 and its table-only schema SQL.
5. **Delete protocol 9.** No further break for protocol 10. *Deletes:*
   `HelloMsg` ownership, fingerprint and sequence; `ErrorMsg`'s schema SQL;
   `on_schema_mismatch`; the machines' schema-mismatch paths; the compatibility
   side; `origin_tables_sql()` and `sqlpipe_origin_claim`/`_grant`.
   - *Before it:* `_sqlpipe_peer` on the hub, which is written from step 4 on
     and survives restarts, lists **every** device, checked against the owner's
     own list, each last seen on 10; no channel in `_sqlpipe_meta` has a
     sequence and no such row; and none has gone back to 9 since.
   - *Accept:* a protocol-9 peer is refused by name. Enough of its Hello is
     still read to do that.

**A v0.42.0 peer** is served as it is today, in both directions, faults
included, with the same sequence keys, bindings and proofs. For what the hub
sends, one compatibility Master covers the tables it published before as one
schema. For what it receives, a Replica that never adopts, since the hub is the
definer. If the hub has moved on, a pad's upload stops with both sides as they
were (tested). It finishes when the pad's application is updated.

**What each earlier target gains**

| | |
|---|---|
| T136 | A round's scope names its tables, and the version covers those. Works inside one schema too. |
| T154 | Between protocol-10 peers a mismatch is a wait. Protocol-9 sessions keep the fault until step 5. |
| Ownership | Moves to `schema` and `answer` rows. `approve_ownership` answers a row. One more round trip at first contact. |

**Cost.** Two small channels for each connection, and one system Replica for
each peer on a hub. A second copy of each definition (17 KB for Jevons's
largest file). One more round trip at first contact and at a schema change,
none at a plain reconnect. One small row for each start of a sender. The
machines, their TLA+ model, five bindings and the interop tests all change in
step 4, which is most of the work.
