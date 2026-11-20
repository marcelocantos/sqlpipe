// SPDX-License-Identifier: Apache-2.0
import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';
import { decodeHandleResult } from './dist/decode.js';
const bytes = Uint8Array.from(JSON.parse(readFileSync('../go/sqlpipe/testdata/handle-result.json')));
const hr = decodeHandleResult(bytes);
assert.equal(hr.messages.length, 2);
assert.deepEqual(hr.messages.map(m => m.delivery), [0, 1]);
assert.equal(new DataView(hr.messages[1].data.buffer).getBigInt64(5, true), 56n);
assert.equal(hr.subscriptions[0].id, 42n);
assert.deepEqual(hr.subscriptions[0].rows, [[7n, 'ok']]);
assert.match(readFileSync('../STABILITY.md', 'utf8'), /Wasm\/TS[^\n]*no prediction API/);
console.log('shared HandleResult corpus: passed');
