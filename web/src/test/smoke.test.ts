// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

import { createSqlpipe, ReplicaState, LogLevel, OpType, SqlpipeError, scopeFromJSON, scopeToJSON } from '../index.js';
import type { Scope } from '../index.js';

function assert(cond: boolean, msg: string): asserts cond {
  if (!cond) throw new Error(`assertion failed: ${msg}`);
}

const sp = await createSqlpipe();
console.log(`sqlpipe ${sp.version}, protocol v${sp.protocolVersion}`);
console.log(`sqldeep ${sp.sqldeepVersion}`);

// ── Database + schema ───────────────────────────────────────────

const masterDb = sp.openDatabase(':memory:');
const replicaDb = sp.openDatabase(':memory:');

const schema = 'CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT, value REAL)';
masterDb.exec(schema);
replicaDb.exec(schema);
console.log('databases created');

// ── Master + Replica ────────────────────────────────────────────

const logs: string[] = [];
const master = sp.createMaster(masterDb, {
  onLog: (level, msg) => logs.push(`[master ${LogLevel[level]}] ${msg}`),
});
const replica = sp.createReplica(replicaDb, {
  onLog: (level, msg) => logs.push(`[replica ${LogLevel[level]}] ${msg}`),
});

// ── Handshake ───────────────────────────────────────────────────

sp.syncHandshake(master, replica);
assert(replica.state === ReplicaState.Live, `expected Live, got ${ReplicaState[replica.state]}`);
console.log('handshake complete — replica is Live');

// ── Insert + replicate ──────────────────────────────────────────

masterDb.exec("INSERT INTO items VALUES (1, 'hello', 3.14)");
masterDb.exec("INSERT INTO items VALUES (2, 'world', 2.72)");

const msgs = master.flush();
assert(msgs.length === 1, `expected 1 flush message, got ${msgs.length}`);

const result = replica.handleMessage(msgs[0].data);
assert(result.changes.length === 2, `expected 2 changes, got ${result.changes.length}`);
assert(result.messages.length === 1, `expected 1 ack, got ${result.messages.length}`);
console.log(`replicated ${result.changes.length} changes`);

// ── Seq check ───────────────────────────────────────────────────

assert(master.currentSeq === 1n, `master seq ${master.currentSeq}`);
assert(replica.currentSeq === 1n, `replica seq ${replica.currentSeq}`);
console.log(`seq: master=${master.currentSeq}, replica=${replica.currentSeq}`);

// ── QueryWatch ──────────────────────────────────────────────────

const watch = sp.createQueryWatch(replicaDb);
const subId1 = watch.subscribe('SELECT count(*) as cnt FROM items');
const subId2 = watch.subscribe('SELECT id, name, value FROM items ORDER BY id');
assert(typeof subId1 === 'bigint', `expected bigint, got ${typeof subId1}`);
assert(typeof subId2 === 'bigint', `expected bigint, got ${typeof subId2}`);

// First notify delivers initial results for both subscriptions.
const initial = watch.notify(['items']);
assert(initial.length === 2, `expected 2 initial results, got ${initial.length}`);
const countResult = initial.find(r => r.id === subId1);
assert(countResult !== undefined, 'count subscription not found in initial results');
assert(countResult.rows[0][0] === 2n, `expected count=2, got ${countResult.rows[0][0]}`);
console.log(`QueryWatch: count=${countResult!.rows[0][0]}`);

// Insert another row on master and replicate.
masterDb.exec("INSERT INTO items VALUES (3, 'sqlpipe', 1.0)");
const msgs2 = master.flush();
const result2 = replica.handleMessage(msgs2[0].data);
assert(result2.changes.length === 1, `expected 1 change`);

// Notify the watch — both subscriptions should fire (data changed).
const changed = watch.notify(['items']);
assert(changed.length === 2, `expected 2 changed subscriptions, got ${changed.length}`);
console.log('QueryWatch notified after replication');

// Time: a query reads it through sqlpipe_now('<step>'), and the watch says
// when the clock next makes one due. SQLite's own clock is refused, with an
// error that names the function to use.
assert(watch.nextTimeBoundary() === null, 'nothing depends on the time yet');
const daily = watch.subscribe("SELECT sqlpipe_now('1 day')");
const beforeDaily = Date.now();
const today = watch.notify([]).find(r => r.id === daily);
const afterDaily = Date.now();
assert(today !== undefined, 'time subscription: no initial result');
assert(/^\d{4}-\d\d-\d\d 00:00:00$/.test(String(today.rows[0][0])),
  `sqlpipe_now('1 day') gave ${today.rows[0][0]}`);
const DAY_MS = 24 * 60 * 60 * 1000;
const boundary = watch.nextTimeBoundary();
assert(boundary !== null, 'a time subscription has a next boundary');
assert(boundary.getTime() % DAY_MS === 0, `boundary ${boundary.toISOString()} is not a UTC midnight`);
assert(boundary.getTime() > beforeDaily && boundary.getTime() <= afterDaily + DAY_MS,
  `boundary ${boundary.toISOString()} is not the end of today`);
let refusedClock = '';
try {
  watch.subscribe("SELECT datetime('now')");
} catch (e) {
  refusedClock = (e as Error).message;
}
assert(refusedClock.includes('sqlpipe_now'), `built-in clock not refused by name: "${refusedClock}"`);
watch.unsubscribe(daily);
assert(watch.nextTimeBoundary() === null, 'the boundary goes with its subscription');
console.log(`QueryWatch time: next boundary ${boundary.toISOString()}`);

watch.unsubscribe(subId1);
watch.unsubscribe(subId2);
assert(watch.empty, 'watch should be empty after unsubscribe');

// ── Serialize / Deserialize ──────────────────────────────────────

// Serialize the replica database, open a new one, deserialize into it,
// and verify the data survived the round-trip.
const snapshot = replicaDb.serialize();
assert(snapshot.length > 0, 'serialize produced empty buffer');
console.log(`serialized replica: ${snapshot.length} bytes`);

const restoredDb = sp.openDatabase(':memory:');
restoredDb.deserialize(snapshot);

// Verify data via QueryWatch on the restored database.
const rWatch = sp.createQueryWatch(restoredDb);
const rSubId = rWatch.subscribe('SELECT count(*) FROM items');
// notify to get the initial result
const rInitial = rWatch.notify(['items']);
assert(rInitial.length === 1, `expected 1 result, got ${rInitial.length}`);
assert(rInitial[0].rows[0][0] === 3n, `expected 3 rows after restore, got ${rInitial[0].rows[0][0]}`);
rWatch.unsubscribe(rSubId);
rWatch.close();
restoredDb.close();
console.log('serialize/deserialize round-trip OK');

// ── converge ────────────────────────────────────────────────────

// A replica that has never spoken to this master and holds none of its
// rows. No hello: converge finds what differs and brings it over.
const lateDb = sp.openDatabase(':memory:');
lateDb.exec(schema);
const late = sp.createReplica(lateDb);
let toMaster = [late.converge()];
for (let round = 0; round < 16 && toMaster.length > 0; round++) {
  const next = [];
  for (const out of toMaster) {
    for (const reply of master.handleMessage(out.data)) {
      next.push(...late.handleMessage(reply.data).messages);
    }
  }
  toMaster = next;
}
assert(late.state === ReplicaState.Live, `converge: expected Live, got ${ReplicaState[late.state]}`);
const lateRows = lateDb.query('SELECT count(*) FROM items').rows[0][0];
const masterRows = masterDb.query('SELECT count(*) FROM items').rows[0][0];
assert(lateRows === masterRows && typeof lateRows === 'bigint' && lateRows > 0n, `converge: replica has ${lateRows} rows, master ${masterRows}`);
assert(late.currentSeq === master.currentSeq, `converge: seq ${late.currentSeq} vs ${master.currentSeq}`);
// A row lost on the replica is found by the next converge, in any state.
lateDb.exec('DELETE FROM items WHERE id = 1');
toMaster = [late.converge()];
for (let round = 0; round < 16 && toMaster.length > 0; round++) {
  const next = [];
  for (const out of toMaster) {
    for (const reply of master.handleMessage(out.data)) {
      next.push(...late.handleMessage(reply.data).messages);
    }
  }
  toMaster = next;
}
assert(lateDb.query('SELECT count(*) FROM items').rows[0][0] === masterRows, 'converge: lost row not repaired');
late.close();
lateDb.close();
console.log(`converge: ${lateRows} rows without a handshake, and a lost row repaired`);

// ── scoped replication ──────────────────────────────────────────

// A replica that holds part of the database, served through a MasterView.
// The oracle is SQL on the master.
{
  const scopedSchema = `
    CREATE TABLE customers (id INTEGER PRIMARY KEY, name TEXT, region TEXT);
    CREATE TABLE orders (id INTEGER PRIMARY KEY, customer_id INTEGER, total REAL);
    CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT);`;
  const mDb = sp.openDatabase(':memory:');
  mDb.exec(scopedSchema);
  mDb.exec(`
    INSERT INTO customers VALUES (1, 'Ada', 'EU'), (2, 'Grace', 'US'), (3, 'Linus', 'EU');
    INSERT INTO orders VALUES (10, 1, 5.0), (11, 1, 6.5), (12, 2, 7.0), (13, 3, 8.0);
    INSERT INTO notes VALUES (1, 'public');`);
  const rDb = sp.openDatabase(':memory:');
  rDb.exec(scopedSchema);
  const scopedMaster = sp.createMaster(mDb);
  const view = sp.createMasterView(scopedMaster);
  const scopedReplica = sp.createReplica(rDb);

  const pump = (first: { data: Uint8Array }[]) => {
    let pending = first;
    for (let round = 0; round < 32 && pending.length > 0; round++) {
      const next = [];
      for (const out of pending) {
        for (const reply of view.handleMessage(out.data)) {
          next.push(...scopedReplica.handleMessage(reply.data).messages);
        }
      }
      pending = next;
    }
    assert(pending.length === 0, 'scoped: replica and view did not quiesce');
  };
  const write = (sql: string) => {
    mDb.exec(sql);
    const back = [];
    for (const m of view.filter(scopedMaster.flush())) {
      back.push(...scopedReplica.handleMessage(m.data).messages);
    }
    pump(back);
  };
  const ids = (table: string) =>
    rDb.query(`SELECT id FROM ${table} ORDER BY id`).rows.map((r) => Number(r[0])).join(',');

  const scope: Scope = {
    tables: [
      { table: 'customers', anyOf: [{ terms: [{ column: 'region', op: '=', values: ['EU'] }], follows: [] }] },
      { table: 'orders', anyOf: [{ terms: [], follows: [{ column: 'customer_id', parent: 'customers' }] }] },
    ],
  };
  assert(!view.scoped, 'scoped: a view with nothing to restrict is scoped');
  scopedReplica.setScope(scope);
  pump([scopedReplica.converge()]);
  assert(scopedReplica.state === ReplicaState.Live, 'scoped: replica not Live');
  assert(view.scoped, 'scoped: view not scoped after a scoped round');
  assert(ids('customers') === '1,3', `scoped: customers ${ids('customers')}`);
  assert(ids('orders') === '10,11,13', `scoped: orders ${ids('orders')}`);
  assert(ids('notes') === '', `scoped: notes ${ids('notes')}`);
  assert(JSON.stringify(scopedReplica.scope) === JSON.stringify(scope),
    `scoped: scope read back as ${JSON.stringify(scopedReplica.scope)}`);

  // Live: a row enters by its parent, a row leaves, a row is written.
  write("UPDATE customers SET region = 'EU' WHERE id = 2");
  assert(ids('customers') === '1,2,3' && ids('orders') === '10,11,12,13', 'scoped: row did not enter');
  write("UPDATE customers SET region = 'US' WHERE id = 1");
  assert(ids('customers') === '2,3' && ids('orders') === '12,13', 'scoped: row did not leave');
  write('INSERT INTO orders VALUES (20, 3, 1.0), (21, 1, 2.0)');
  assert(ids('orders') === '12,13,20', `scoped: orders after insert ${ids('orders')}`);
  assert(scopedReplica.currentSeq === scopedMaster.currentSeq, 'scoped: seq out of step');

  // The scope a query needs.
  const derived = sp.scopeOfQuery(mDb,
    "SELECT o.id FROM orders o JOIN customers c ON o.customer_id = c.id WHERE c.region = 'EU'");
  assert(JSON.stringify(derived) === JSON.stringify(scope), `scoped: derived ${JSON.stringify(derived)}`);

  // The queries a replica holds data for, in place of a scope.
  scopedReplica.setScope(null);
  scopedReplica.setScopeQueries([
    "SELECT o.id FROM orders o JOIN customers c ON o.customer_id = c.id WHERE c.region = 'EU'"]);
  pump([scopedReplica.converge()]);
  assert(JSON.stringify(scopedReplica.scope) === JSON.stringify(scope),
    `scoped: scope from queries ${JSON.stringify(scopedReplica.scope)}`);
  assert(ids('customers') === '2,3' && ids('orders') === '12,13,20', 'scoped: queries did not scope the rows');
  let badQuery = false;
  try { scopedReplica.setScopeQueries(['SELECT * FROM nowhere']); } catch (e) { badQuery = e instanceof SqlpipeError; }
  assert(badQuery, 'scoped: a query that cannot be derived was accepted');
  assert(JSON.stringify(scopedReplica.scope) === JSON.stringify(scope), 'scoped: a refused query changed the scope');

  // Every kind of value survives the JSON form.
  const values: Scope = { tables: [{ table: 't', anyOf: [{
    terms: [{ column: 'a', op: 'in', values: [-7, 2.5, { real: 3 }, "it's", 9007199254740993n, new Uint8Array([0, 255])] }],
    follows: [] }] }] };
  const back = scopeFromJSON(scopeToJSON(values)).tables[0].anyOf[0].terms![0].values!;
  assert(back[0] === -7 && back[1] === 2.5 && (back[2] as { real: number }).real === 3 &&
    back[3] === "it's" && back[4] === 9007199254740993n &&
    (back[5] as Uint8Array)[1] === 255, `scoped: values came back as ${scopeToJSON({ tables: [{ table: 't', anyOf: [{ terms: [{ column: 'a', op: 'in', values: back }] }] }] })}`);

  // null goes back to everything; a limit bounds whatever is asked for.
  scopedReplica.setScope(null);
  pump([scopedReplica.converge()]);
  assert(ids('customers') === '1,2,3' && ids('notes') === '1', 'scoped: null scope did not restore everything');
  assert(scopedReplica.scope === null, 'scoped: scope not null');

  let refused = false;
  try {
    sp.createMasterView(scopedMaster, { limit: { tables: [{ table: 'nowhere', anyOf: [{}] }] } });
  } catch (e) {
    refused = e instanceof SqlpipeError;
  }
  assert(refused, 'scoped: a limit on a missing table was accepted');

  view.close();
  scopedReplica.close();
  scopedMaster.close();
  mDb.close();
  rDb.close();
  console.log('scoped: a replica held its scope through converge, live changes and a scope change');
}

// ── sqldeep ─────────────────────────────────────────────────────

const transpiled = sp.transpile('SELECT {name, value} FROM items');
assert(
  transpiled.includes('json_object'),
  `expected json_object in output, got: ${transpiled}`
);
console.log(`sqldeep: "${transpiled}"`);

// ── Cleanup ─────────────────────────────────────────────────────

watch.close();
// The protocol version and the schema policy reach the replica. A round
// offered at protocol 7 carries no round id, which is eight bytes.
{
  const at9 = sp.openDatabase(':memory:');
  const at7 = sp.openDatabase(':memory:');
  at9.exec(schema);
  at7.exec(schema);
  const newest = sp.createReplica(at9);
  const older = sp.createReplica(at7, { protocolVersion: 7 });
  const bytes9 = newest.converge().data.length;
  const bytes7 = older.converge().data.length;
  assert(bytes9 - bytes7 === 8, `protocolVersion: converge is ${bytes9} bytes at 9 and ${bytes7} at 7`);
  let toMaster7 = [older.converge()];
  for (let round = 0; round < 16 && toMaster7.length > 0; round++) {
    const next = [];
    for (const out of toMaster7) {
      for (const reply of master.handleMessage(out.data)) {
        next.push(...older.handleMessage(reply.data).messages);
      }
    }
    toMaster7 = next;
  }
  assert(older.state === ReplicaState.Live, 'protocolVersion: a protocol-7 replica did not go Live');
  newest.close();
  older.close();

  // A replica whose table lacks a column the master has: refused by
  // default, adopted on request. Adopting writes no row, yet SELECT * now
  // returns more columns: the result says so with a Schema change, and the
  // documented rule (notify the watch when `changes` is not empty) is the
  // whole of what a reader does.
  const narrow = 'CREATE TABLE items (id INTEGER PRIMARY KEY)';
  for (const policy of ['refuse', 'adopt'] as const) {
    const db = sp.openDatabase(':memory:');
    db.exec(narrow);
    const r = sp.createReplica(db, { schemaPolicy: policy });
    const rw = sp.createQueryWatch(db);
    rw.subscribe('SELECT * FROM items');
    assert(rw.notify([]).length === 1, 'schemaPolicy: no initial result');
    const told: number[] = [];
    const ops: OpType[] = [];
    let toldBeforeRows = 0;
    const round = () => {
      let out = [r.converge()];
      for (let i = 0; i < 16 && out.length > 0; i++) {
        const next = [];
        for (const m of out) {
          for (const reply of master.handleMessage(m.data)) {
            const hr = r.handleMessage(reply.data);
            next.push(...hr.messages);
            if (hr.changes.length > 0) {
              for (const c of hr.changes) ops.push(c.op);
              const rows = ops.some(op => op !== OpType.Schema);
              for (const res of rw.notify([...new Set(hr.changes.map(c => c.table))])) {
                told.push(res.columns.length);
                if (!rows) toldBeforeRows++;
              }
            }
          }
        }
        out = next;
      }
    };
    round();
    if (policy === 'refuse') {
      assert(r.state === ReplicaState.Error, `schemaPolicy: refuse left the replica ${r.state}`);
    } else {
      round();
      assert(r.state === ReplicaState.Live, `schemaPolicy: adopt left the replica ${r.state}`);
      // The first thing the watch is told is the new shape, before any row
      // arrives; the rows the master holds follow and are told as rows.
      assert(toldBeforeRows === 1, `schemaPolicy: told ${toldBeforeRows} times before any row arrived`);
      assert(told.length >= 1 && told.every(n => n === 3),
        `schemaPolicy: the watch was told ${JSON.stringify(told)} columns; want the new shape`);
      assert(ops[0] === OpType.Schema && ops.filter(op => op === OpType.Schema).length === 1,
        `schemaPolicy: adopting reported ${JSON.stringify(ops)}; want one Schema change, first`);
    }
    rw.close();
    r.close();
    db.close();
  }
  at9.close();
  at7.close();
}

// A round that finds nothing reports nothing, however often it runs.
{
  let changes = 0;
  for (let again = 0; again < 3; again++) {
    let out = [replica.converge()];
    for (let i = 0; i < 16 && out.length > 0; i++) {
      const next = [];
      for (const m of out) {
        for (const reply of master.handleMessage(m.data)) {
          const hr = replica.handleMessage(reply.data);
          changes += hr.changes.length;
          next.push(...hr.messages);
        }
      }
      out = next;
    }
    assert(replica.state === ReplicaState.Live, `resync: replica is ${replica.state}`);
  }
  assert(changes === 0, `resync: an identical resync reported ${changes} changes`);
}

// A table dropped and made again exactly as it was: the schema reads the
// same, and the rows that went with it are gone from the replica too. Then a
// column dropped from under rows already captured, which must not stop flush.
{
  const deliver = (from: { data: Uint8Array }[]) => {
    let down = from;
    for (let i = 0; i < 32 && down.length > 0; i++) {
      const next = [];
      for (const m of down) {
        for (const up of replica.handleMessage(m.data).messages) next.push(...master.handleMessage(up.data));
      }
      down = next;
    }
  };
  masterDb.exec(`DROP TABLE items; ${schema}; INSERT INTO items VALUES (77, 'again', 1.5)`);
  deliver(master.flush());
  const rows = replicaDb.query('SELECT id FROM items').rows;
  assert(replica.state === ReplicaState.Live && rows.length === 1 && Number(rows[0][0]) === 77,
    `schema change: state ${replica.state}, rows ${rows.length}; want the one row the master has`);
  // The same under the replica, which asks for the rows at the next message.
  replicaDb.exec(`DROP TABLE items; ${schema}`);
  masterDb.exec(`INSERT INTO items VALUES (79, 'more', 2)`);
  deliver(master.flush());
  const ids = replicaDb.query('SELECT id FROM items ORDER BY id').rows.map((r) => Number(r[0])).join();
  assert(replica.state === ReplicaState.Live && ids === '77,79',
    `schema change on the replica: state ${replica.state}, rows ${ids}; want 77,79`);
  masterDb.exec(`INSERT INTO items VALUES (78, 'x', 1); ALTER TABLE items DROP COLUMN value`);
  master.flush();
}

master.close();
replica.close();
masterDb.close();
replicaDb.close();

if (logs.length > 0) {
  console.log(`\nLog output (${logs.length} entries):`);
  for (const l of logs.slice(0, 5)) console.log(`  ${l}`);
  if (logs.length > 5) console.log(`  ... and ${logs.length - 5} more`);
}

console.log('\n✓ All TypeScript smoke tests passed');
