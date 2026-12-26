// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

export * from './types.js';

import type {
  ApproveOwnershipCallback, BlobInfo, ConflictCallback, HandleResult,
  LogCallback, MasterConfig, WireMessage, PeerConfig, PeerHandleResult,
  MasterViewConfig, ProgressCallback, QueryFailure, QueryResult, ReplicaConfig, SchemaMismatchCallback, Scope,
} from './types.js';
import { scopeFromJSON, scopeToJSON } from './scope.js';
import { BlobStatus, ConflictAction, PeerState, ReplicaState, SqldeepBackend } from './types.js';
import { decodeHandleResult, decodeMessages, decodePeerHandleResult, decodeQueryResult, decodeQueryFailures, decodeChangeEvent, Reader } from './decode.js';
import { type WasmModule, SqlpipeError, readBuf, checkError, withStack } from './wasm.js';

export { SqlpipeError, scopeFromJSON, scopeToJSON };

// Re-export for tree-shaking convenience.
export { Reader, decodeHandleResult, decodeMessages, decodePeerHandleResult, decodeQueryResult };

// ── Callback registration ───────────────────────────────────────

type RegisteredFn = number; // Emscripten function pointer

function registerLogCb(M: WasmModule, cb: LogCallback | undefined, fns: RegisteredFn[]): number {
  if (!cb) return 0;
  const ptr = M.addFunction((ctx: number, level: number, msgPtr: number) => {
    cb(level, M.UTF8ToString(msgPtr));
  }, 'viii');
  fns.push(ptr);
  return ptr;
}

function registerProgressCb(M: WasmModule, cb: ProgressCallback | undefined, fns: RegisteredFn[]): number {
  if (!cb) return 0;
  const ptr = M.addFunction(
    (ctx: number, phase: number, tablePtr: number, done: number, total: number) => {
      cb(phase, M.UTF8ToString(tablePtr), done, total);
    }, 'viiiii');
  fns.push(ptr);
  return ptr;
}

function registerSchemaMismatchCb(
  M: WasmModule, cb: SchemaMismatchCallback | undefined, fns: RegisteredFn[]
): number {
  if (!cb) return 0;
  const ptr = M.addFunction(
    (ctx: number, rsvPtr: number, rsvLen: number,
     lsvPtr: number, lsvLen: number, rsqlPtr: number) => {
      const remote = M.HEAPU8.slice(rsvPtr, rsvPtr + rsvLen);
      const local = M.HEAPU8.slice(lsvPtr, lsvPtr + lsvLen);
      return cb(remote, local, M.UTF8ToString(rsqlPtr)) ? 1 : 0;
    }, 'iiiiiii');
  fns.push(ptr);
  return ptr;
}

function registerConflictCb(
  M: WasmModule, cb: ConflictCallback | undefined, fns: RegisteredFn[]
): number {
  if (!cb) return 0;
  const ptr = M.addFunction(
    (ctx: number, ctype: number, dataPtr: number, dataLen: number) => {
      const buf = new Uint8Array(M.HEAPU8.buffer, dataPtr, dataLen).slice();
      const event = decodeChangeEvent(new Reader(buf));
      return cb(ctype, event);
    }, 'iiiii');
  fns.push(ptr);
  return ptr;
}

function registerApproveOwnershipCb(
  M: WasmModule, cb: ApproveOwnershipCallback | undefined, fns: RegisteredFn[]
): number {
  if (!cb) return 0;
  const ptr = M.addFunction(
    (ctx: number, tablesPtr: number, count: number) => {
      const tables: string[] = [];
      for (let i = 0; i < count; i++) {
        const sPtr = M.getValue(tablesPtr + i * 4, 'i32');
        tables.push(M.UTF8ToString(sPtr));
      }
      return cb(tables) ? 1 : 0;
    }, 'iiii');
  fns.push(ptr);
  return ptr;
}

function unregisterAll(M: WasmModule, fns: RegisteredFn[]): void {
  for (const ptr of fns) M.removeFunction(ptr);
  fns.length = 0;
}

// ── BlobReader ──────────────────────────────────────────────────

function isArrayBuffer(value: unknown): value is ArrayBuffer {
  return Object.prototype.toString.call(value) === '[object ArrayBuffer]';
}

/**
 * The bytes of one piece of a blob, without copying them. Anything else is
 * refused: HEAPU8.set would take a string as zeros or digits, and an
 * ArrayBuffer as nothing, and the hash of that would be handed back.
 */
function blobBytes(value: unknown): Uint8Array {
  // Constructing the view also refuses a detached buffer, which would
  // otherwise read as empty.
  if (ArrayBuffer.isView(value)) {
    return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  }
  if (isArrayBuffer(value)) return new Uint8Array(value);
  const got = value === null ? 'null' : typeof value;
  throw new TypeError(`blob data must be bytes (Uint8Array or ArrayBuffer), not ${got}`);
}

/**
 * Streaming verified reader for a stored blob, returned by Database.openBlob().
 *
 * Reads chunks in idx order (up to 64 KiB at a time) and verifies the running
 * SHA-256 before delivering the final chunk's bytes. Safe across database
 * close: if the database closes before EOF, subsequent read() calls throw
 * SqlpipeError and close() remains a safe no-op.
 */
export class BlobReader implements Iterable<Uint8Array> {
  private M: WasmModule;
  private ptr: number;
  private errPtr: number;
  private bufPtr: number;
  readonly sha256: string;
  readonly size: number;

  /** @internal */
  constructor(M: WasmModule, ptr: number, sha256: string) {
    this.M = M;
    this.ptr = ptr;
    this.sha256 = sha256;
    this.errPtr = M._malloc(8);
    this.bufPtr = M._malloc(8);
    this.size = Number(M._sqlpipe_blob_reader_size(ptr));
  }

  /**
   * Read up to maxBytes verified bytes (at most one 64 KiB chunk per call).
   * Returns null at verified EOF. Throws SqlpipeError on closed reader,
   * closed database, missing chunk, size mismatch, or SHA-256 mismatch.
   */
  read(maxBytes = 65536): Uint8Array | null {
    if (this.ptr === 0) throw new SqlpipeError(4, 'blob reader is closed');
    if (maxBytes < 0) throw new SqlpipeError(4, 'negative maxBytes');
    this.M._sqlpipe_blob_reader_read(this.ptr, maxBytes >>> 0, this.bufPtr, this.errPtr);
    checkError(this.M, this.errPtr);
    const chunk = readBuf(this.M, this.bufPtr);
    if (chunk.length === 0 && maxBytes > 0) return null;
    return chunk;
  }

  /** Read all remaining verified bytes into a single Uint8Array. */
  readAll(): Uint8Array {
    const parts: Uint8Array[] = [];
    let total = 0;
    for (;;) {
      const chunk = this.read(65536);
      if (chunk === null) break;
      parts.push(chunk);
      total += chunk.length;
    }
    const out = new Uint8Array(total);
    let offset = 0;
    for (const part of parts) {
      out.set(part, offset);
      offset += part.length;
    }
    return out;
  }

  [Symbol.iterator](): Iterator<Uint8Array> {
    return {
      next: (): IteratorResult<Uint8Array> => {
        const chunk = this.read(65536);
        return chunk === null
          ? { value: undefined, done: true }
          : { value: chunk, done: false };
      },
    };
  }

  /** Close and release native resources. Idempotent and safe after db.close(). */
  close(): void {
    if (this.ptr !== 0) {
      this.M._sqlpipe_blob_reader_close(this.ptr);
      this.M._sqlpipe_blob_reader_free(this.ptr);
      this.ptr = 0;
      this.M._free(this.errPtr);
      this.M._free(this.bufPtr);
    }
  }
}

// ── Database ────────────────────────────────────────────────────

/** A SQLite database handle managed by the Wasm module. */
export class Database {
  /** @internal */ readonly _M: WasmModule;
  /** @internal */ readonly _ptr: number;
  /** @internal */ readonly _transpile: (sql: string) => string;
  private _closed = false;

  /** @internal */
  constructor(M: WasmModule, ptr: number, transpile: (sql: string) => string) {
    this._M = M;
    this._ptr = ptr;
    this._transpile = transpile;
  }

  private _ensureOpen(): void {
    if (this._closed) throw new SqlpipeError(4, 'database is closed');
  }

  /** Execute SQL (no result). Auto-transpiles sqldeep syntax. Throws on error. */
  exec(sql: string): void {
    const tsql = this._transpile(sql);
    const rc = withStack(this._M, () =>
      this._M._sqlpipe_db_exec(this._ptr, this._M.stringToUTF8OnStack(tsql))
    );
    if (rc !== 0) {
      const msg = this._M.UTF8ToString(this._M._sqlpipe_db_errmsg(this._ptr));
      throw new SqlpipeError(rc, msg);
    }
  }

  /** Execute a one-shot SQL query and return the result set. Auto-transpiles sqldeep syntax. */
  query(sql: string): QueryResult {
    const tsql = this._transpile(sql);
    const errPtr = this._M._malloc(8);
    const bufPtr = this._M._malloc(8);
    try {
      withStack(this._M, () => {
        this._M._sqlpipe_db_query(this._ptr, this._M.stringToUTF8OnStack(tsql),
                                   bufPtr, errPtr);
      });
      checkError(this._M, errPtr);
      const raw = readBuf(this._M, bufPtr);
      return decodeQueryResult(new Reader(raw));
    } finally {
      this._M._free(errPtr);
      this._M._free(bufPtr);
    }
  }

  /**
   * Have `sqlpipe_now()` on this database read `time` (a Date, or
   * milliseconds since 1970) and stay there, for a test that moves the time
   * by hand. A time outside the years 1678 to 2261 is refused.
   */
  setTime(time: Date | number): void {
    this.time(err => this._M._sqlpipe_set_time(this._ptr, Number(time), err));
  }

  /** Undo `setTime`: the system's clock again. */
  clearTime(): void {
    this.time(err => this._M._sqlpipe_clear_time(this._ptr, err));
  }

  private time(call: (errPtr: number) => void): void {
    const errPtr = this._M._malloc(8);
    try {
      call(errPtr);
      checkError(this._M, errPtr);
    } finally {
      this._M._free(errPtr);
    }
  }

  /** Serialize the database to a byte array. */
  serialize(): Uint8Array {
    const dataPtr = this._M._malloc(4);
    const lenPtr = this._M._malloc(8);
    try {
      const rc = this._M._sqlpipe_db_serialize(this._ptr, dataPtr, lenPtr);
      if (rc !== 0) throw new SqlpipeError(rc, 'serialize failed');
      const data = this._M.getValue(dataPtr, 'i32');
      const len = this._M.getValue(lenPtr, 'i32');
      const copy = new Uint8Array(this._M.HEAPU8.buffer, data, len).slice();
      this._M._sqlpipe_db_free_serialized(data);
      return copy;
    } finally {
      this._M._free(dataPtr);
      this._M._free(lenPtr);
    }
  }

  /** Deserialize a byte array into this database, replacing its contents. */
  deserialize(data: Uint8Array): void {
    const ptr = this._M._malloc(data.length);
    this._M.HEAPU8.set(data, ptr);
    const rc = this._M._sqlpipe_db_deserialize(this._ptr, ptr, BigInt(data.length));
    this._M._free(ptr);
    if (rc !== 0) {
      const msg = this._M.UTF8ToString(this._M._sqlpipe_db_errmsg(this._ptr));
      throw new SqlpipeError(rc, `deserialize failed: ${msg}`);
    }
  }

  /** Save database to OPFS. Requires browser with File System API. */
  async saveToOPFS(filename: string): Promise<void> {
    const root = await navigator.storage.getDirectory();
    const handle = await root.getFileHandle(filename, { create: true });
    const writable = await handle.createWritable();
    const data = this.serialize();
    await writable.write(data.buffer as ArrayBuffer);
    await writable.close();
  }

  /** Load database contents from OPFS. */
  async loadFromOPFS(filename: string): Promise<void> {
    const root = await navigator.storage.getDirectory();
    const handle = await root.getFileHandle(filename);
    const file = await handle.getFile();
    const buf = new Uint8Array(await file.arrayBuffer());
    this.deserialize(buf);
  }

  /**
   * Store a blob in sqlpipe_blob / sqlpipe_blob_chunk in bounded ~1 MiB
   * transactions and return its lowercase 64-hex SHA-256. Accepts a single
   * Uint8Array or any synchronous iterable of Uint8Array chunks. An
   * ArrayBuffer or another view of one is stored as its bytes; anything else,
   * a string included, is a TypeError and nothing is stored.
   */
  putBlob(data: Uint8Array | Iterable<Uint8Array>): string {
    this._ensureOpen();
    // A string is iterable, and "" would be stored as the empty value.
    if (typeof data === 'string' || ArrayBuffer.isView(data) || isArrayBuffer(data)) {
      data = blobBytes(data);
    }
    const errPtr = this._M._malloc(8);
    const bufPtr = this._M._malloc(8);
    try {
      if (data instanceof Uint8Array) {
        const ptr = data.length > 0 ? this._M._malloc(data.length) : 0;
        try {
          if (ptr) this._M.HEAPU8.set(data, ptr);
          this._M._sqlpipe_put_blob(this._ptr, ptr, data.length, bufPtr, errPtr);
          checkError(this._M, errPtr);
          return new TextDecoder().decode(readBuf(this._M, bufPtr));
        } finally {
          if (ptr) this._M._free(ptr);
        }
      }
      const outPtr = this._M._malloc(4);
      let writerPtr = 0;
      try {
        this._M._sqlpipe_blob_writer_new(this._ptr, outPtr, errPtr);
        checkError(this._M, errPtr);
        writerPtr = this._M.getValue(outPtr, 'i32');
        for (const item of data) {
          const chunk = blobBytes(item);
          if (chunk.length === 0) continue;
          const p = this._M._malloc(chunk.length);
          try {
            this._M.HEAPU8.set(chunk, p);
            this._M._sqlpipe_blob_writer_write(writerPtr, p, chunk.length, errPtr);
            checkError(this._M, errPtr);
          } finally {
            this._M._free(p);
          }
        }
        this._M._sqlpipe_blob_writer_finish(writerPtr, bufPtr, errPtr);
        checkError(this._M, errPtr);
        return new TextDecoder().decode(readBuf(this._M, bufPtr));
      } finally {
        if (writerPtr) this._M._sqlpipe_blob_writer_free(writerPtr);
        this._M._free(outPtr);
      }
    } finally {
      this._M._free(errPtr);
      this._M._free(bufPtr);
    }
  }

  /**
   * Stream bytes from an async iterable (e.g. Web ReadableStream or Node
   * stream) into sqlpipe_blob / sqlpipe_blob_chunk and return SHA-256. Chunks
   * are bytes, as for putBlob: leave a Node stream without setEncoding.
   */
  async putBlobStream(stream: AsyncIterable<Uint8Array>): Promise<string> {
    this._ensureOpen();
    if (typeof stream === 'string') blobBytes(stream);  // throws
    const errPtr = this._M._malloc(8);
    const bufPtr = this._M._malloc(8);
    const outPtr = this._M._malloc(4);
    let writerPtr = 0;
    try {
      this._M._sqlpipe_blob_writer_new(this._ptr, outPtr, errPtr);
      checkError(this._M, errPtr);
      writerPtr = this._M.getValue(outPtr, 'i32');
      for await (const item of stream) {
        const chunk = blobBytes(item);
        if (chunk.length === 0) continue;
        const p = this._M._malloc(chunk.length);
        try {
          this._M.HEAPU8.set(chunk, p);
          this._M._sqlpipe_blob_writer_write(writerPtr, p, chunk.length, errPtr);
          checkError(this._M, errPtr);
        } finally {
          this._M._free(p);
        }
      }
      this._M._sqlpipe_blob_writer_finish(writerPtr, bufPtr, errPtr);
      checkError(this._M, errPtr);
      return new TextDecoder().decode(readBuf(this._M, bufPtr));
    } finally {
      if (writerPtr) this._M._sqlpipe_blob_writer_free(writerPtr);
      this._M._free(outPtr);
      this._M._free(errPtr);
      this._M._free(bufPtr);
    }
  }

  /** Query completeness of sha256 from sqlpipe_blob / sqlpipe_blob_chunk alone. */
  blobState(sha256: string): BlobInfo {
    this._ensureOpen();
    const errPtr = this._M._malloc(8);
    const bufPtr = this._M._malloc(8);
    try {
      withStack(this._M, () => {
        this._M._sqlpipe_blob_state(
          this._ptr, this._M.stringToUTF8OnStack(sha256), bufPtr, errPtr);
      });
      checkError(this._M, errPtr);
      const r = new Reader(readBuf(this._M, bufPtr));
      return {
        status: r.u8() as BlobStatus,
        size: Number(r.i64()),
        chunksHave: Number(r.i64()),
        chunksTotal: Number(r.i64()),
        bytesHave: Number(r.i64()),
      };
    } finally {
      this._M._free(errPtr);
      this._M._free(bufPtr);
    }
  }

  /** Open a complete blob for verified streaming reads. */
  openBlob(sha256: string): BlobReader {
    this._ensureOpen();
    const errPtr = this._M._malloc(8);
    const outPtr = this._M._malloc(4);
    try {
      withStack(this._M, () => {
        this._M._sqlpipe_open_blob(
          this._ptr, this._M.stringToUTF8OnStack(sha256), outPtr, errPtr);
      });
      checkError(this._M, errPtr);
      return new BlobReader(this._M, this._M.getValue(outPtr, 'i32'), sha256);
    } finally {
      this._M._free(errPtr);
      this._M._free(outPtr);
    }
  }

  /** Delete every blob whose sha256 is not in keep. Returns blobs deleted. */
  garbageCollect(keep: string[]): number {
    this._ensureOpen();
    const errPtr = this._M._malloc(8);
    const bufPtr = this._M._malloc(8);
    try {
      withStack(this._M, () => {
        const [arrPtr, count] = keep.length > 0 ? allocStringArray(this._M, keep) : [0, 0];
        try {
          this._M._sqlpipe_garbage_collect(this._ptr, arrPtr, count, bufPtr, errPtr);
        } finally {
          if (arrPtr) this._M._free(arrPtr);
        }
      });
      checkError(this._M, errPtr);
      return Number(new Reader(readBuf(this._M, bufPtr)).u64());
    } finally {
      this._M._free(errPtr);
      this._M._free(bufPtr);
    }
  }

  close(): void {
    if (!this._closed) {
      this._closed = true;
      this._M._sqlpipe_db_close(this._ptr);
    }
  }
}

// ── Master ──────────────────────────────────────────────────────

export class Master {
  private M: WasmModule;
  private ptr: number;
  /** @internal */ get _ptr(): number { return this.ptr; }
  private fns: RegisteredFn[] = [];
  private errPtr: number;
  private bufPtr: number;

  /** @internal */
  constructor(M: WasmModule, db: Database, config: MasterConfig = {}) {
    this.M = M;
    this.errPtr = M._malloc(8);
    this.bufPtr = M._malloc(8);

    const outPtr = M._malloc(4);
    try {
      withStack(M, () => {
        const [tfPtr, tfCount] = config.tableFilter
          ? allocStringArray(M, config.tableFilter) : [0, 0];
        const seqKeyPtr = config.seqKey ? M.stringToUTF8OnStack(config.seqKey) : 0;

        M._sqlpipe_master_new(
          db._ptr,
          tfPtr, tfCount,
          seqKeyPtr, BigInt(config.bucketSize ?? 0),
          registerProgressCb(M, config.onProgress, this.fns), 0,
          registerSchemaMismatchCb(M, config.onSchemaMismatch, this.fns), 0,
          registerLogCb(M, config.onLog, this.fns), 0,
          outPtr, this.errPtr);
        checkError(M, this.errPtr);

        if (tfPtr) M._free(tfPtr);
      });
      this.ptr = M.getValue(outPtr, 'i32');
    } finally {
      M._free(outPtr);
    }
  }

  /** Flush pending changes. Returns tagged messages to send to replicas. */
  flush(): WireMessage[] {
    this.M._sqlpipe_master_flush(this.ptr, this.bufPtr, this.errPtr);
    checkError(this.M, this.errPtr);
    const raw = readBuf(this.M, this.bufPtr);
    return raw.length > 0 ? decodeMessages(raw) : [];
  }

  /** Handle a message from a replica. Returns tagged response messages. */
  handleMessage(msg: Uint8Array): WireMessage[] {
    const msgPtr = this.M._malloc(msg.length);
    this.M.HEAPU8.set(msg, msgPtr);
    try {
      this.M._sqlpipe_master_handle_message(
        this.ptr, msgPtr, msg.length, this.bufPtr, this.errPtr);
      checkError(this.M, this.errPtr);
      const raw = readBuf(this.M, this.bufPtr);
      return raw.length > 0 ? decodeMessages(raw) : [];
    } finally {
      this.M._free(msgPtr);
    }
  }

  get currentSeq(): bigint {
    return this.M._sqlpipe_master_current_seq(this.ptr);
  }

  get schemaVersion(): Uint8Array {
    this.M._sqlpipe_master_schema_version(this.ptr, this.bufPtr, this.errPtr);
    checkError(this.M, this.errPtr);
    return readBuf(this.M, this.bufPtr);
  }

  close(): void {
    this.M._sqlpipe_master_free(this.ptr);
    unregisterAll(this.M, this.fns);
    this.M._free(this.errPtr);
    this.M._free(this.bufPtr);
  }
}

// ── MasterView ──────────────────────────────────────────────────

/**
 * One replica's view of a Master: it answers that replica's messages from
 * the rows its scope admits, and turns each flush into the replica's
 * share. One per connected replica; close it before its Master.
 */
export class MasterView {
  private M: WasmModule;
  private ptr: number;
  private errPtr: number;
  private bufPtr: number;

  /** @internal */
  constructor(M: WasmModule, master: Master, config: MasterViewConfig = {}) {
    this.M = M;
    this.errPtr = M._malloc(8);
    this.bufPtr = M._malloc(8);
    const outPtr = M._malloc(4);
    try {
      withStack(M, () => {
        M._sqlpipe_master_view_new(
          master._ptr,
          config.limit ? M.stringToUTF8OnStack(scopeToJSON(config.limit)) : 0,
          config.fixed ? M.stringToUTF8OnStack(scopeToJSON(config.fixed)) : 0,
          outPtr, this.errPtr);
      });
      checkError(M, this.errPtr);
      this.ptr = M.getValue(outPtr, 'i32');
    } catch (e) {
      M._free(this.errPtr);
      M._free(this.bufPtr);
      throw e;
    } finally {
      M._free(outPtr);
    }
  }

  /** Handle a message from this view's replica. Returns the responses. */
  handleMessage(msg: Uint8Array): WireMessage[] {
    return this.call('_sqlpipe_master_view_handle_message', msg);
  }

  /**
   * This replica's share of what Master.flush() returned. Call it for
   * every flush, in order: a scoped replica is sent a message for each,
   * empty if none of its rows changed, so its sequence stays in step.
   */
  filter(flushed: WireMessage[]): WireMessage[] {
    if (flushed.length === 0) return [];
    const packed = new Uint8Array(flushed.reduce((n, m) => n + m.data.length, 0));
    let at = 0;
    for (const m of flushed) {
      packed.set(m.data, at);
      at += m.data.length;
    }
    return this.call('_sqlpipe_master_view_filter', packed);
  }

  private call(fn: `_${string}`, bytes: Uint8Array): WireMessage[] {
    const ptr = this.M._malloc(bytes.length);
    this.M.HEAPU8.set(bytes, ptr);
    try {
      this.M[fn](this.ptr, ptr, bytes.length, this.bufPtr, this.errPtr);
      checkError(this.M, this.errPtr);
      const raw = readBuf(this.M, this.bufPtr);
      return raw.length > 0 ? decodeMessages(raw) : [];
    } finally {
      this.M._free(ptr);
    }
  }

  /** Whether this view restricts its replica. */
  get scoped(): boolean {
    return this.M._sqlpipe_master_view_scoped(this.ptr) !== 0;
  }

  close(): void {
    this.M._sqlpipe_master_view_free(this.ptr);
    this.M._free(this.errPtr);
    this.M._free(this.bufPtr);
  }
}

// ── Replica ─────────────────────────────────────────────────────

export class Replica {
  private M: WasmModule;
  private ptr: number;
  private fns: RegisteredFn[] = [];
  private errPtr: number;
  private bufPtr: number;

  /** @internal */
  constructor(M: WasmModule, db: Database, config: ReplicaConfig = {}) {
    this.M = M;
    this.errPtr = M._malloc(8);
    this.bufPtr = M._malloc(8);

    const outPtr = M._malloc(4);
    try {
      withStack(M, () => {
        const [tfPtr, tfCount] = config.tableFilter
          ? allocStringArray(M, config.tableFilter) : [0, 0];
        const seqKeyPtr = config.seqKey ? M.stringToUTF8OnStack(config.seqKey) : 0;

        M._sqlpipe_replica_new(
          db._ptr,
          registerConflictCb(M, config.onConflict, this.fns), 0,
          tfPtr, tfCount,
          seqKeyPtr, BigInt(config.bucketSize ?? 0),
          registerProgressCb(M, config.onProgress, this.fns), 0,
          registerSchemaMismatchCb(M, config.onSchemaMismatch, this.fns), 0,
          registerLogCb(M, config.onLog, this.fns), 0,
          config.schemaPolicy === 'adopt' ? 1 : 0,
          config.protocolVersion ?? 0,
          outPtr, this.errPtr);
        checkError(M, this.errPtr);

        if (tfPtr) M._free(tfPtr);
      });
      this.ptr = M.getValue(outPtr, 'i32');
    } finally {
      M._free(outPtr);
    }
  }

  /**
   * Hold only the rows `scope` admits; null goes back to holding
   * everything. Takes effect at the next converge(), which fetches the
   * rows now in scope and deletes the rest. The master must serve this
   * replica through a MasterView, or it is sent everything.
   */
  setScope(scope: Scope | null): void {
    withStack(this.M, () => {
      this.M._sqlpipe_replica_set_scope(
        this.ptr, scope ? this.M.stringToUTF8OnStack(scopeToJSON(scope)) : 0, this.errPtr);
    });
    checkError(this.M, this.errPtr);
  }

  /**
   * Hold exactly what these queries read: each converge() asks for the
   * union of scopeOfQuery() over them, naming only tables this replica
   * replicates, and derives it again when the schema has changed. The list
   * replaces the one before and any scope set; setScope() replaces it in
   * turn. An empty list holds nothing. Throws, changing nothing, when a
   * query's scope cannot be derived. The master must serve this replica
   * through a MasterView. To read the replica's rows, use a QueryWatch: the
   * two lists are independent.
   */
  setScopeQueries(queries: string[]): void {
    withStack(this.M, () => {
      const [arrPtr, count] = allocStringArray(this.M, queries);
      try {
        this.M._sqlpipe_replica_set_scope_queries(this.ptr, arrPtr, count, this.errPtr);
      } finally {
        this.M._free(arrPtr);
      }
    });
    checkError(this.M, this.errPtr);
  }

  /** The scope in effect: the last set, or derived by the last converge() from setScopeQueries(); null when the replica holds everything. */
  get scope(): Scope | null {
    this.M._sqlpipe_replica_scope(this.ptr, this.bufPtr, this.errPtr);
    checkError(this.M, this.errPtr);
    const raw = readBuf(this.M, this.bufPtr);
    return raw.length > 0 ? scopeFromJSON(new TextDecoder().decode(raw)) : null;
  }

  /** Generate the HelloMsg to send to the master. */
  hello(): WireMessage {
    this.M._sqlpipe_replica_hello(this.ptr, this.bufPtr, this.errPtr);
    checkError(this.M, this.errPtr);
    const data = readBuf(this.M, this.bufPtr);
    return { data };
  }

  /**
   * Start a convergence round: the message to send to the master. This is
   * the preferred way to sync and to resync. It needs no handshake first,
   * may be called in any state, and finds whatever differs between the two
   * databases, so call it on connect, on reconnect, and whenever a message
   * may have been lost.
   */
  converge(): WireMessage {
    this.M._sqlpipe_replica_converge(this.ptr, this.bufPtr, this.errPtr);
    checkError(this.M, this.errPtr);
    const data = readBuf(this.M, this.bufPtr);
    return { data };
  }

  /** Handle a message from the master. */
  handleMessage(msg: Uint8Array): HandleResult {
    const msgPtr = this.M._malloc(msg.length);
    this.M.HEAPU8.set(msg, msgPtr);
    try {
      this.M._sqlpipe_replica_handle_message(
        this.ptr, msgPtr, msg.length, this.bufPtr, this.errPtr);
      checkError(this.M, this.errPtr);
      const raw = readBuf(this.M, this.bufPtr);
      return decodeHandleResult(raw);
    } finally {
      this.M._free(msgPtr);
    }
  }

  /** Reset to Init state for reconnection. */
  reset(): void {
    this.M._sqlpipe_replica_reset(this.ptr, this.errPtr);
    checkError(this.M, this.errPtr);
  }

  get state(): ReplicaState {
    return this.M._sqlpipe_replica_state(this.ptr);
  }

  get currentSeq(): bigint {
    return this.M._sqlpipe_replica_current_seq(this.ptr);
  }

  get schemaVersion(): Uint8Array {
    this.M._sqlpipe_replica_schema_version(this.ptr, this.bufPtr, this.errPtr);
    checkError(this.M, this.errPtr);
    return readBuf(this.M, this.bufPtr);
  }

  close(): void {
    this.M._sqlpipe_replica_free(this.ptr);
    unregisterAll(this.M, this.fns);
    this.M._free(this.errPtr);
    this.M._free(this.bufPtr);
  }
}

// ── Peer ────────────────────────────────────────────────────────

export class Peer {
  private M: WasmModule;
  private ptr: number;
  private fns: RegisteredFn[] = [];
  private errPtr: number;
  private bufPtr: number;

  /** @internal */
  constructor(M: WasmModule, db: Database, config: PeerConfig) {
    this.M = M;
    this.errPtr = M._malloc(8);
    this.bufPtr = M._malloc(8);

    const outPtr = M._malloc(4);
    try {
      withStack(M, () => {
        const [otPtr, otCount] = allocStringArray(M, config.ownedTables);
        const [tfPtr, tfCount] = config.tableFilter
          ? allocStringArray(M, config.tableFilter) : [0, 0];

        M._sqlpipe_peer_new(
          db._ptr,
          otPtr, otCount,
          tfPtr, tfCount,
          registerApproveOwnershipCb(M, config.approveOwnership, this.fns), 0,
          registerConflictCb(M, config.onConflict, this.fns), 0,
          registerProgressCb(M, config.onProgress, this.fns), 0,
          registerSchemaMismatchCb(M, config.onSchemaMismatch, this.fns), 0,
          registerLogCb(M, config.onLog, this.fns), 0,
          config.schemaPolicy === 'adopt' ? 1 : 0,
          config.approveAnyOwnership ? 1 : 0,
          outPtr, this.errPtr);
        checkError(M, this.errPtr);

        M._free(otPtr);
        if (tfPtr) M._free(tfPtr);
      });
      this.ptr = M.getValue(outPtr, 'i32');
    } finally {
      M._free(outPtr);
    }
  }

  /** Initiate the handshake (client only). Returns tagged messages to send. */
  start(): WireMessage[] {
    this.M._sqlpipe_peer_start(this.ptr, this.bufPtr, this.errPtr);
    checkError(this.M, this.errPtr);
    const raw = readBuf(this.M, this.bufPtr);
    return raw.length > 0 ? decodeMessages(raw) : [];
  }

  /** Flush local changes on owned tables. Returns tagged messages to send. */
  flush(): WireMessage[] {
    this.M._sqlpipe_peer_flush(this.ptr, this.bufPtr, this.errPtr);
    checkError(this.M, this.errPtr);
    const raw = readBuf(this.M, this.bufPtr);
    return raw.length > 0 ? decodeMessages(raw) : [];
  }

  /** Handle an incoming PeerMessage. */
  handleMessage(msg: Uint8Array): PeerHandleResult {
    const msgPtr = this.M._malloc(msg.length);
    this.M.HEAPU8.set(msg, msgPtr);
    try {
      this.M._sqlpipe_peer_handle_message(
        this.ptr, msgPtr, msg.length, this.bufPtr, this.errPtr);
      checkError(this.M, this.errPtr);
      const raw = readBuf(this.M, this.bufPtr);
      return decodePeerHandleResult(raw);
    } finally {
      this.M._free(msgPtr);
    }
  }

  reset(): void {
    this.M._sqlpipe_peer_reset(this.ptr, this.errPtr);
    checkError(this.M, this.errPtr);
  }

  get state(): PeerState {
    return this.M._sqlpipe_peer_state(this.ptr);
  }

  close(): void {
    this.M._sqlpipe_peer_free(this.ptr);
    unregisterAll(this.M, this.fns);
    this.M._free(this.errPtr);
    this.M._free(this.bufPtr);
  }
}

// ── QueryWatch ──────────────────────────────────────────────────

export class QueryWatch {
  private lastFailures: QueryFailure[] = [];

  /** Query errors from the last published notify or tick. */
  get failures(): readonly QueryFailure[] { return this.lastFailures; }

  private M: WasmModule;
  private ptr: number;
  private errPtr: number;
  private bufPtr: number;

  /** @internal */
  constructor(M: WasmModule, db: Database) {
    this.M = M;
    this.errPtr = M._malloc(8);
    this.bufPtr = M._malloc(8);
    const outPtr = M._malloc(4);
    try {
      M._sqlpipe_query_watch_new(db._ptr, outPtr, this.errPtr);
      checkError(M, this.errPtr);
      this.ptr = M.getValue(outPtr, 'i32');
    } catch (e) {
      M._free(this.errPtr);
      M._free(this.bufPtr);
      throw e;
    } finally {
      M._free(outPtr);
    }
  }

  /** Subscribe to a query. Returns the subscription ID.
   *  Results arrive via notify(). */
  subscribe(sql: string): bigint {
    const idPtr = this.M._malloc(8);
    try {
      withStack(this.M, () => {
        this.M._sqlpipe_query_watch_subscribe(
          this.ptr, this.M.stringToUTF8OnStack(sql), idPtr, this.errPtr);
      });
      checkError(this.M, this.errPtr);
      const lo = this.M.getValue(idPtr, 'i32') >>> 0;
      const hi = this.M.getValue(idPtr + 4, 'i32') >>> 0;
      return BigInt(lo) | (BigInt(hi) << 32n);
    } finally {
      this.M._free(idPtr);
    }
  }

  unsubscribe(id: bigint): void {
    this.M._sqlpipe_query_watch_unsubscribe(this.ptr, id, this.errPtr);
    checkError(this.M, this.errPtr);
  }

  /**
   * Re-evaluate subscriptions affected by changes to the given tables: the
   * tables of a HandleResult's `changes`, whenever that is not empty (a
   * `Schema` change re-evaluates every subscription, whatever tables it
   * names).
   */
  notify(tables: string[]): QueryResult[] {
    const [arrPtr, count] = allocStringArray(this.M, tables);
    try {
      this.M._sqlpipe_query_watch_notify(
        this.ptr, arrPtr, count, this.bufPtr, this.errPtr);
      return this.handedOver();
    } finally {
      this.M._free(arrPtr);
    }
  }

  /**
   * Evaluate the subscriptions whose answer the clock has run out, and no
   * other: call it at the time `nextTimeBoundary()` gives. Unlike
   * `notify([])` it does not run the queries that run at every notify.
   * Called early it evaluates nothing.
   */
  tick(): QueryResult[] {
    this.M._sqlpipe_query_watch_tick(this.ptr, this.bufPtr, this.errPtr);
    return this.handedOver();
  }

  /** Reads and frees what a notify or a tick gave, or throws its error. */
  private handedOver(): QueryResult[] {
    checkError(this.M, this.errPtr);
    const raw = readBuf(this.M, this.bufPtr);
    if (raw.length === 0) return [];
    const r = new Reader(raw);
    const n = r.u32();
    const results: QueryResult[] = [];
    for (let i = 0; i < n; i++) results.push(decodeQueryResult(r));
    this.lastFailures = decodeQueryFailures(r);
    return results;
  }

  /**
   * When the first subscription falls due because of the clock. A subscribed
   * query reads the time with `sqlpipe_now('<step>')` and is evaluated again
   * when the clock leaves the step its answer was given in. SQLite's own
   * clock is refused at subscribe. A date function's time must be a fixed
   * value, a call to `sqlpipe_now`, or a direct reference to a stored table
   * column. Null when no subscription depends on the
   * time; a time already past means now. Arm one timer for it, call
   * `tick()` when it fires, and read this again after every subscribe,
   * notify and tick. (`setTimeout` fires at once for a delay past 24.8
   * days: cap the delay and tick early, which evaluates nothing.)
   */
  nextTimeBoundary(): Date | null {
    const hasPtr = this.M._malloc(4);
    const msPtr = this.M._malloc(8);
    try {
      this.M._sqlpipe_query_watch_next_time(this.ptr, hasPtr, msPtr, this.errPtr);
      checkError(this.M, this.errPtr);
      if (this.M.getValue(hasPtr, 'i32') === 0) return null;
      return new Date(this.M.getValue(msPtr, 'double'));
    } finally {
      this.M._free(hasPtr);
      this.M._free(msPtr);
    }
  }

  get empty(): boolean {
    return this.M._sqlpipe_query_watch_empty(this.ptr) !== 0;
  }

  close(): void {
    this.M._sqlpipe_query_watch_free(this.ptr);
    this.M._free(this.errPtr);
    this.M._free(this.bufPtr);
  }
}

// ── Sqlpipe (top-level) ─────────────────────────────────────────

export class Sqlpipe {
  /** @internal */
  readonly _M: WasmModule;
  private errPtr: number;

  /** @internal */
  constructor(M: WasmModule) {
    this._M = M;
    this.errPtr = M._malloc(8);
  }

  /** Library version string. */
  get version(): string {
    return this._M.UTF8ToString(this._M._sqlpipe_version());
  }

  /** Wire protocol version. */
  get protocolVersion(): number {
    return this._M._sqlpipe_protocol_version();
  }

  /** Open a SQLite database. Use ":memory:" for in-memory. */
  openDatabase(path: string): Database {
    const ptr = withStack(this._M, () =>
      this._M._sqlpipe_db_open(this._M.stringToUTF8OnStack(path))
    );
    if (!ptr) throw new SqlpipeError(1, `failed to open database: ${path}`);
    return new Database(this._M, ptr, (sql) => this.transpile(sql));
  }

  createMaster(db: Database, config?: MasterConfig): Master {
    return new Master(this._M, db, config);
  }

  createReplica(db: Database, config?: ReplicaConfig): Replica {
    return new Replica(this._M, db, config);
  }

  /** One replica's view of `master`, for scoped replication. */
  createMasterView(master: Master, config?: MasterViewConfig): MasterView {
    return new MasterView(this._M, master, config);
  }

  /**
   * The CREATE TABLE statements (IF NOT EXISTS) of sqlpipe's blob tables
   * (`sqlpipe_blob` and `sqlpipe_blob_chunk`).
   */
  blobTablesSQL(): string {
    const bufPtr = this._M._malloc(8);
    try {
      this._M._sqlpipe_blob_tables_sql(bufPtr, this.errPtr);
      checkError(this._M, this.errPtr);
      return new TextDecoder().decode(readBuf(this._M, bufPtr));
    } finally {
      this._M._free(bufPtr);
    }
  }

  /**
   * A scope that holds every row `sql` can read on `db`: always a superset
   * of what the query needs.
   */
  scopeOfQuery(db: Database, sql: string): Scope {
    const bufPtr = this._M._malloc(8);
    try {
      withStack(this._M, () => {
        this._M._sqlpipe_scope_of_query(
          db._ptr, this._M.stringToUTF8OnStack(sql), bufPtr, this.errPtr);
      });
      checkError(this._M, this.errPtr);
      return scopeFromJSON(new TextDecoder().decode(readBuf(this._M, bufPtr)));
    } finally {
      this._M._free(bufPtr);
    }
  }

  createPeer(db: Database, config: PeerConfig): Peer {
    return new Peer(this._M, db, config);
  }

  createQueryWatch(db: Database): QueryWatch {
    return new QueryWatch(this._M, db);
  }

  /** Drive the Master/Replica handshake to completion (same-process). */
  syncHandshake(master: Master, replica: Replica): void {
    (this._M as any)._sqlpipe_sync_handshake(
      (master as any).ptr, (replica as any).ptr, this.errPtr);
    checkError(this._M, this.errPtr);
  }

  /** Drive the Peer handshake to completion (same-process). */
  syncHandshakePeer(client: Peer, server: Peer): void {
    (this._M as any)._sqlpipe_sync_handshake_peer(
      (client as any).ptr, (server as any).ptr, this.errPtr);
    checkError(this._M, this.errPtr);
  }

  /** Transpile sqldeep syntax to standard SQL (SQLite backend). */
  transpile(input: string, backend: SqldeepBackend = SqldeepBackend.SQLite): string {
    const errMsgPtr = this._M._malloc(4);
    const errLinePtr = this._M._malloc(4);
    const errColPtr = this._M._malloc(4);
    this._M.setValue(errMsgPtr, 0, 'i32');

    try {
      const resultPtr = withStack(this._M, () =>
        this._M._wasm_sqldeep_transpile_backend(
          this._M.stringToUTF8OnStack(input), backend,
          errMsgPtr, errLinePtr, errColPtr)
      );

      if (resultPtr) {
        const result = this._M.UTF8ToString(resultPtr);
        this._M._wasm_sqldeep_free(resultPtr);
        return result;
      } else {
        const msgPtr = this._M.getValue(errMsgPtr, 'i32');
        const msg = msgPtr ? this._M.UTF8ToString(msgPtr) : 'transpile failed';
        const line = this._M.getValue(errLinePtr, 'i32');
        const col = this._M.getValue(errColPtr, 'i32');
        if (msgPtr) this._M._wasm_sqldeep_free(msgPtr);
        throw new SqlpipeError(1, `${msg} at line ${line}, col ${col}`);
      }
    } finally {
      this._M._free(errMsgPtr);
      this._M._free(errLinePtr);
      this._M._free(errColPtr);
    }
  }

  /** sqldeep version string. */
  get sqldeepVersion(): string {
    return this._M.UTF8ToString(this._M._wasm_sqldeep_version());
  }
}

// ── Helpers ─────────────────────────────────────────────────────

/** Allocate a heap string array (caller must free the array pointer). */
function allocStringArray(M: WasmModule, strings: string[]): [number, number] {
  const arr = M._malloc(strings.length * 4);
  for (let i = 0; i < strings.length; i++) {
    // Each string needs its own heap allocation since stack strings
    // may be invalidated. Use a simple approach: stringToUTF8OnStack
    // inside a withStack and immediately copy the C function call.
    // Actually — for the C API, the strings are read immediately
    // during the _new() call, so stack allocation is fine as long
    // as this is called inside withStack.
    const sPtr = M.stringToUTF8OnStack(strings[i]);
    M.setValue(arr + i * 4, sPtr, 'i32');
  }
  return [arr, strings.length];
}

// ── Module initialisation ───────────────────────────────────────

/** Initialise the Wasm module and return a Sqlpipe instance. */
export async function createSqlpipe(
  wasmModuleFactory?: () => Promise<WasmModule>
): Promise<Sqlpipe> {
  let M: WasmModule;
  if (wasmModuleFactory) {
    M = await wasmModuleFactory();
  } else {
    // Default: the Emscripten-generated ES module that ships beside this
    // file in the package (`cv wasm` builds it into dist/). It loads
    // sqlpipe.wasm from its own directory. Provide a factory if the files
    // are hosted somewhere else.
    // eslint-disable-next-line @typescript-eslint/ban-ts-comment
    // @ts-ignore — Emscripten-generated JS module
    const mod = await import('./sqlpipe.mjs');
    M = await mod.default();
  }
  return new Sqlpipe(M);
}
