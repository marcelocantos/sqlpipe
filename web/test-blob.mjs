// SPDX-License-Identifier: Apache-2.0
// Shared content-addressed blob store scenario run by every binding
// (go/sqlpipe/testdata/blob-store.json), plus JS async streaming & lifetimes.
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { Readable } from 'node:stream';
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

// Only the caller's bytes are stored (T164): a chunk that is not bytes ends
// the put with a TypeError, and nothing (no prefix, no zeros) is published.
const stored = () => db.query('SELECT count(*) AS n FROM sqlpipe_blob').rows[0][0];
{
  const head = new TextEncoder().encode('head');
  async function* later(bad) { yield head; yield bad; }
  const text = () => Readable.from([Buffer.from('hello'), Buffer.from(' world')]).setEncoding('utf8');
  const detached = new Uint8Array([1, 2, 3]);
  structuredClone(detached.buffer, { transfer: [detached.buffer] });
  const refused = {
    'string stream with setEncoding': () => db.putBlobStream(text()),
    'string in place of a stream': () => db.putBlobStream('hello'),
    'empty string in place of a stream': () => db.putBlobStream(''),
    'mixed stream': () => db.putBlobStream(later('256')),
    'mixed iterable': () => db.putBlob([head, '256']),
    'number array chunk': () => db.putBlob([head, [1, 2]]),
    'plain object chunk': () => db.putBlobStream(later({ byteLength: 4 })),
    'null chunk': () => db.putBlobStream(later(null)),
    'detached chunk': () => db.putBlobStream(later(detached)),
    'detached value': () => db.putBlob(detached),
    'putBlob("hello")': () => db.putBlob('hello'),
    'putBlob("")': () => db.putBlob(''),
  };
  const before = stored();
  const wrong = [];
  for (const [name, put] of Object.entries(refused)) {
    try {
      wrong.push(`${name}: stored ${await put()}`);
    } catch (e) {
      if (!(e instanceof TypeError)) wrong.push(`${name}: ${e}`);
    }
  }
  assert.deepEqual(wrong, []);
  assert.equal(stored(), before);
}

// An ArrayBuffer or any view of one is the caller's bytes, and is stored so.
{
  const bytes = new Uint8Array(4000);
  for (let i = 0; i < bytes.length; i++) bytes[i] = (i * 7 + 3) & 0xff;
  const sha = (b) => createHash('sha256').update(b).digest('hex');
  const read = (name) => { const r = db.openBlob(name); const all = r.readAll(); r.close(); return all; };
  const buffer = () => bytes.slice().buffer;
  const view = () => new DataView(bytes.slice().buffer, 8, 1000);
  const words = () => new Uint16Array(bytes.slice().buffer, 2, 100);
  const cases = {
    'ArrayBuffer': [buffer, bytes],
    'DataView': [view, bytes.subarray(8, 1008)],
    'Uint16Array': [words, bytes.subarray(2, 202)],
    'Buffer': [() => Buffer.from(bytes.slice().buffer, 5, 50), bytes.subarray(5, 55)],
  };
  const wrong = [];
  for (const [name, [make, want]] of Object.entries(cases)) {
    const twice = new Uint8Array([...want, ...want]);
    async function* stream() { yield make(); yield make(); }
    const puts = {
      value: [() => db.putBlob(make()), want],
      iterable: [() => db.putBlob([make(), make()]), twice],
      stream: [() => db.putBlobStream(stream()), twice],
    };
    for (const [how, [put, expect]] of Object.entries(puts)) {
      try {
        const got = await put();
        if (got !== sha(expect)) wrong.push(`${name} ${how}: other bytes`);
        else assert.deepEqual(read(got), expect);
      } catch (e) {
        wrong.push(`${name} ${how}: ${e.message}`);
      }
    }
  }
  assert.deepEqual(wrong, []);
}

// The C boundary: a write refused for a null pointer ends the writer, so a
// later finish does not publish what came before it.
{
  const M = db._M;
  const err = M._malloc(8), out = M._malloc(4), buf = M._malloc(8), data = M._malloc(3);
  const code = () => M.getValue(err, 'i32');
  const before = stored();
  M.HEAPU8.set([1, 2, 3], data);
  M._sqlpipe_blob_writer_new(db._ptr, out, err);
  const writer = M.getValue(out, 'i32');
  M._sqlpipe_blob_writer_write(writer, data, 3, err);
  assert.equal(code(), 0);
  M._sqlpipe_blob_writer_write(writer, 0, 3, err);
  assert.notEqual(code(), 0, 'null data is refused');
  M._sqlpipe_blob_writer_write(writer, data, 3, err);
  assert.notEqual(code(), 0, 'a write after the refusal');
  M._sqlpipe_blob_writer_finish(writer, buf, err);
  assert.notEqual(code(), 0, 'finish after a refused write');
  assert.equal(stored(), before);
  M._sqlpipe_blob_writer_free(writer);
  for (const p of [err, out, buf, data]) M._free(p);
}

db.close();
console.log(`blob scenario: ${scenario.steps.length} steps + async stream + input checks passed`);
