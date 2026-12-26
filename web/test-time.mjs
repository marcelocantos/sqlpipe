// SPDX-License-Identifier: Apache-2.0
// The scenario every binding runs for time in a subscribed query, on a clock
// moved by hand (go/sqlpipe/testdata/granular-time.json).
import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';
import { createSqlpipe } from './dist/index.js';

const { steps } = JSON.parse(readFileSync('../go/sqlpipe/testdata/granular-time.json'));
const sp = await createSqlpipe();
const names = new Map();
const text = rows => rows.map(row => row.map(String));
const told = results => Object.fromEntries(results.map(r => [names.get(r.id), text(r.rows)]));

const db = sp.openDatabase(':memory:');
const watch = sp.createQueryWatch(db);
const run = {
  exec: s => db.exec(s.sql),
  set: s => db.setTime(s.ms),
  'set refused': s => assert.throws(() => db.setTime(s.ms), /1678 to 2261/),
  clear: () => db.clearTime(),
  refused: s => assert.throws(() => watch.subscribe(s.sql), /sqlpipe_now\('1 minute'\)/),
  subscribe: s => {
    const id = watch.subscribe(s.sql);
    names.set(id, s.as);
    assert.deepEqual(told(watch.notify([])), { [s.as]: s.rows });
  },
  notify: s => assert.deepEqual(told(watch.notify(s.tables)), s.told),
  tick: s => assert.deepEqual(told(watch.tick()), s.told),
  next: s => assert.equal(watch.nextTimeBoundary()?.getTime() ?? null, s.ms),
  'next past': () => assert(watch.nextTimeBoundary() <= new Date()),
};
steps.forEach((step, i) => {
  assert(run[step.do], `step ${i}: no way to do "${step.do}"`);
  try {
    run[step.do](step);
  } catch (e) {
    e.message = `step ${i} ${JSON.stringify(step)}: ${e.message}`;
    throw e;
  }
});
// What a number can be and a time cannot.
for (const ms of [NaN, Infinity, -Infinity, 1e300, new Date(NaN)]) {
  assert.throws(() => db.setTime(ms), /1678 to 2261/);
}
// The error gives the time that was refused.
assert.throws(() => db.setTime(-9214560000001), /-9214560000001 ms/);
assert.throws(() => db.setTime(1e300), /1e\+300 ms/);
watch.close();
db.close();
console.log(`time scenario: ${steps.length} steps passed`);
