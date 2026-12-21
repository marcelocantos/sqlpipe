// SPDX-License-Identifier: Apache-2.0
import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';
import { decodeHandleResult } from './dist/decode.js';
import { OpType } from './dist/types.js';
const bytes = Uint8Array.from(JSON.parse(readFileSync('../go/sqlpipe/testdata/handle-result.json')));
const hr = decodeHandleResult(bytes);
assert.equal(hr.messages.length, 2);
assert.deepEqual(hr.messages.map(m => m.delivery), [0, 1]);
assert.equal(new DataView(hr.messages[1].data.buffer).getBigInt64(5, true), 56n);
assert.equal(hr.changes.length, 0);
assert.equal('subscriptions' in hr, false);
assert.match(readFileSync('../STABILITY.md', 'utf8'), /Wasm\/TS[^\n]*no prediction API/);
// A table whose shape changed is a change of op 4 with no values; a byte
// this decoder does not know is an error, not an event to pass on.
const schemaBytes = Uint8Array.from(JSON.parse(readFileSync('../go/sqlpipe/testdata/handle-result-schema.json')));
const schema = decodeHandleResult(schemaBytes);
assert.equal(schema.changes.length, 1);
assert.equal(schema.changes[0].table, 't');
assert.equal(schema.changes[0].op, OpType.Schema);
assert.equal(schema.changes[0].oldValues.length + schema.changes[0].newValues.length, 0);
for (const op of [0, 5, 255]) {
  const bad = Uint8Array.from(schemaBytes);
  bad[bad.length - 1 - 12] = op;
  assert.throws(() => decodeHandleResult(bad), /unknown change op/);
}
console.log('shared HandleResult corpus: passed');
