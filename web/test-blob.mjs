// SPDX-License-Identifier: Apache-2.0
// Shared content-addressed blob store scenario run by every binding
// (go/sqlpipe/testdata/blob-store.json), plus JS async streaming & lifetimes.
import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';
import { BlobStatus, SqlpipeError, createSqlpipe } from './dist/index.js';

const scenario = JSON.parse(readFileSync('../go/sqlpipe/testdata/blob-store.json', 'utf8'));
const sp = await createSqlpipe();

const payloads = new Map();
for (const [name, spec] of Object.entries(scenario.payloads)) {
  if (spec.kind === 'text') {
    payloads.set(name, new TextEncoder().encode(spec.text));
  } else {
    const buf = new Uint8Array(spec.len);
    for (let i = 0; i < spec.len; i++) {
      buf[i] = Number((BigInt(i) * BigInt(spec.mul) + BigInt(spec.add)) & 0xffn);
    }
    payloads.set(name, buf);
  }
}

const statusName = (s) =>
  s === BlobStatus.Absent ? 'absent'
  : s === BlobStatus.Partial ? 'partial'
  : s === BlobStatus.Complete ? 'complete'
  : `unknown(${s})`;

function* chunkIterable(data, step) {
  for (let off = 0; off < data.length; off += step) {
    yield data.subarray(off, Math.min(off + step, data.length));
  }
}

const ddl = sp.blobTablesSQL();
const db = sp.openDatabase(':memory:');

for (let i = 0; i < scenario.steps.length; i++) {
  const s = scenario.steps[i];
  const at = `step ${i} (${s.do})`;
  switch (s.do) {
    case 'init':
      db.exec(ddl);
      db.exec('PRAGMA foreign_keys = ON');
      break;
    case 'state': {
      const info = db.blobState(s.sha);
      assert.equal(statusName(info.status), s.status, at);
      assert.equal(info.size, s.size, at);
      assert.equal(info.chunksHave, s.chunks_have, at);
      assert.equal(info.chunksTotal, s.chunks_total, at);
      assert.equal(info.bytesHave, s.bytes_have, at);
      break;
    }
    case 'open_refused':
      assert.throws(() => db.openBlob(s.sha), (e) =>
        e instanceof SqlpipeError && e.message.includes(s.error_contains), at);
      break;
    case 'put':
      assert.equal(db.putBlob(payloads.get(s.payload)), s.sha, at);
      break;
    case 'put_stream':
      assert.equal(db.putBlob(chunkIterable(payloads.get(s.payload), s.step)), s.sha, at);
      break;
    case 'read_verify': {
      const want = payloads.get(s.payload);
      const reader = db.openBlob(s.sha);
      assert.equal(reader.size, want.length, at);
      assert.equal(reader.sha256, s.sha, at);
      const parts = [];
      let total = 0;
      for (;;) {
        const chunk = reader.read(s.step);
        if (chunk === null) break;
        parts.push(chunk);
        total += chunk.length;
      }
      const got = new Uint8Array(total);
      let off = 0;
      for (const p of parts) { got.set(p, off); off += p.length; }
      assert.deepEqual(got, want, at);
      reader.close();
      reader.close();
      break;
    }
    case 'exec':
      db.exec(s.sql);
      break;
    case 'read_fails': {
      const reader = db.openBlob(s.sha);
      try {
        assert.throws(() => {
          while (reader.read(s.step) !== null) {}
        }, (e) => e instanceof SqlpipeError && e.message.includes(s.error_contains), at);
      } finally {
        reader.close();
      }
      break;
    }
    case 'open_read_delete_read_fails': {
      const reader = db.openBlob(s.sha);
      try {
        const first = reader.read(s.first_bytes);
        assert.equal(first.length, s.first_bytes, at);
        db.exec(s.sql);
        assert.throws(() => reader.readAll(), (e) =>
          e instanceof SqlpipeError && e.message.includes(s.error_contains), at);
      } finally {
        reader.close();
      }
      break;
    }
    case 'gc':
      assert.equal(db.garbageCollect(s.keep), s.deleted, at);
      break;
    case 'close_stream_mid_read': {
      const reader = db.openBlob(s.sha);
      const first = reader.read(s.first_bytes);
      assert.equal(first.length, s.first_bytes, at);
      reader.close();
      reader.close();
      assert.throws(() => reader.read(64), (e) =>
        e instanceof SqlpipeError && e.message.includes(s.error_contains), at);
      break;
    }
    case 'close_db_before_read': {
      const tmp = sp.openDatabase(':memory:');
      tmp.exec(ddl);
      const sha = tmp.putBlob(payloads.get(s.payload));
      assert.equal(sha, s.sha, at);
      const reader = tmp.openBlob(sha);
      tmp.close();
      assert.throws(() => reader.read(64), (e) =>
        e instanceof SqlpipeError && e.message.includes(s.error_contains), at);
      reader.close();
      break;
    }
    case 'close_db_mid_read': {
      const tmp = sp.openDatabase(':memory:');
      tmp.exec(ddl);
      const sha = tmp.putBlob(payloads.get(s.payload));
      assert.equal(sha, s.sha, at);
      const reader = tmp.openBlob(sha);
      const first = reader.read(s.first_bytes);
      assert.equal(first.length, s.first_bytes, at);
      tmp.close();
      assert.throws(() => reader.read(4096), (e) =>
        e instanceof SqlpipeError && e.message.includes(s.error_contains), at);
      reader.close();
      break;
    }
    default:
      assert.fail(`unhandled scenario step: ${at}`);
  }
}

// Async iterable streaming (putBlobStream) + for-of BlobReader iteration.
async function* asyncChunks(data, step) {
  for (let off = 0; off < data.length; off += step) {
    await Promise.resolve();
    yield data.subarray(off, Math.min(off + step, data.length));
  }
}
const multi = payloads.get('multi');
const shaAsync = await db.putBlobStream(asyncChunks(multi, 12345));
assert.equal(shaAsync, '6737c280b0a58bca2b6fa672bbbf05029041783e75785e4494982265905a2f2a');
{
  const reader = db.openBlob(shaAsync);
  const parts = [];
  for (const chunk of reader) parts.push(chunk);
  reader.close();
  const joined = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let off = 0;
  for (const p of parts) { joined.set(p, off); off += p.length; }
  assert.deepEqual(joined, multi);
}

db.close();
console.log(`blob scenario: ${scenario.steps.length} steps + async stream passed`);
