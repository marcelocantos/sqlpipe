// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

/** Column value — mirrors SQLite types. */
export type Value = null | bigint | number | string | Uint8Array;

/** What a ChangeEvent reports: a row operation, or a table whose shape changed. */
export enum OpType {
  Insert = 1,
  Update = 2,
  Delete = 3,
  /**
   * Not a row: the table (or view) named in `table` has a different shape
   * since the last report, because the replica adopted a schema (a column
   * added, removed or retyped, a table created or dropped). `SELECT *` over
   * it returns something else though no row was written. `pkFlags` and the
   * values are empty. Reported once, in the result of the message that
   * changed it, so "act when `changes` is not empty" covers it.
   */
  Schema = 4,
}

/** A serialized wire-format protocol message. */
export interface WireMessage {
  /** Serialized message (including 4-byte length prefix). */
  data: Uint8Array;
}

/** A change a replica reports: a row (Insert, Update, Delete), or a table whose shape changed (Schema). */
export interface ChangeEvent {
  table: string;
  op: OpType;
  pkFlags: boolean[];
  oldValues: Value[];
  newValues: Value[];
}

/** Result set of a subscribed query. */
export interface QueryResult {
  id: bigint;
  columns: string[];
  rows: Value[][];
}

/** Conflict resolution action. */
export enum ConflictAction {
  Omit = 0,
  Replace = 1,
  Abort = 2,
}

/** Conflict type during changeset application. */
export enum ConflictType {
  Data = 0,
  NotFound = 1,
  Conflict = 2,
  Constraint = 3,
  ForeignKey = 4,
}

/** Diff sync progress phase. */
export enum DiffPhase {
  ComputingBuckets = 0,
  ComparingBuckets = 1,
  ComputingRowHashes = 2,
  BuildingPatchset = 3,
  ApplyingPatchset = 4,
}

/** Log severity level. */
export enum LogLevel {
  Debug = 0,
  Info = 1,
  Warn = 2,
  Error = 3,
}

/** Replica connection state. */
export enum ReplicaState {
  Init = 0,
  Handshake = 1,
  DiffBuckets = 2,
  DiffRows = 3,
  Live = 4,
  Error = 5,
}

/** Peer connection state. */
export enum PeerState {
  Init = 0,
  Negotiating = 1,
  Diffing = 2,
  Live = 3,
  Error = 4,
}

/** sqldeep target backend. */
export enum SqldeepBackend {
  SQLite = 0,
  Postgres = 1,
}

/** Progress callback. */
export type ProgressCallback = (
  phase: DiffPhase, table: string, done: number, total: number
) => void;

/** Log callback. */
export type LogCallback = (level: LogLevel, message: string) => void;

/** Schema mismatch callback. Return true to retry after ALTER.
 * The schema fingerprints are opaque bytes (algorithm-agnostic). */
export type SchemaMismatchCallback = (
  remoteSchemaVersion: Uint8Array, localSchemaVersion: Uint8Array,
  remoteSchemaSQL: string
) => boolean;

/** Conflict callback. Return the desired action. */
export type ConflictCallback = (
  type: ConflictType, event: ChangeEvent
) => ConflictAction;

/** Approve ownership callback (peer server side). Return true to approve. */
export type ApproveOwnershipCallback = (tables: string[]) => boolean;

/** Master configuration. */
export interface MasterConfig {
  tableFilter?: string[];
  seqKey?: string;
  bucketSize?: number;
  onProgress?: ProgressCallback;
  onSchemaMismatch?: SchemaMismatchCallback;
  onLog?: LogCallback;
}

/** Replica configuration. */
export interface ReplicaConfig {
  onConflict?: ConflictCallback;
  tableFilter?: string[];
  seqKey?: string;
  bucketSize?: number;
  onProgress?: ProgressCallback;
  onSchemaMismatch?: SchemaMismatchCallback;
  onLog?: LogCallback;
  /**
   * What to do when the master's schema differs from this database's and
   * onSchemaMismatch does not decide. The default refuses.
   */
  schemaPolicy?: SchemaPolicy;
  /**
   * The protocol version to offer. Omit for the newest this build speaks;
   * 7 converges against a master older than v0.38.0.
   */
  protocolVersion?: number;
}

/** What a replica does about a schema mismatch no callback decides. */
export type SchemaPolicy = 'refuse' | 'adopt';

// ── Scoped replication ──────────────────────────────────────────

/**
 * A literal in a scope. A number that is an integer is an INTEGER and any
 * other number a REAL; write `{real: 3}` for a REAL with an integral value
 * and a bigint for an integer beyond 2^53. Never null: use `'is null'`.
 */
export type ScopeValue = number | bigint | string | Uint8Array | { real: number };

/** The comparison in a ScopeTerm. `'is null'` and `'is not null'` take no value; `'in'` takes one or more. */
export type ScopeOp = '=' | '<>' | '<' | '<=' | '>' | '>=' | 'is null' | 'is not null' | 'in';

/** `column <op> literal`. */
export interface ScopeTerm {
  column: string;
  op: ScopeOp;
  values?: ScopeValue[];
}

/** Admits a row only if the row of `parent` whose rowid `column` holds is in scope. */
export interface ScopeFollow {
  column: string;
  parent: string;
}

/** Holds when every term and every follow does. An empty clause admits every row. */
export interface ScopeClause {
  terms?: ScopeTerm[];
  follows?: ScopeFollow[];
}

/** Admits a row of `table` when any clause holds. */
export interface TableScope {
  table: string;
  anyOf: ScopeClause[];
}

/**
 * Which rows a replica holds. A table it does not list has no rows in
 * scope. Set one with Replica.setScope and serve the replica through a
 * MasterView.
 */
export interface Scope {
  tables: TableScope[];
}

/** Configuration of a MasterView. */
export interface MasterViewConfig {
  /** The rows this replica may ever be sent; whatever it asks for is narrowed to it. */
  limit?: Scope;
  /** The replica's scope, decided here; a scope the replica sends is ignored. */
  fixed?: Scope;
}

/** Peer configuration. */
export interface PeerConfig {
  ownedTables: string[];
  tableFilter?: string[];
  /**
   * Decides the tables the other side may own, on the peer that accepts its
   * hello. Without it a claim is refused unless `approveAnyOwnership` is
   * set: `tableFilter` bounds a claim and approves nothing.
   */
  approveOwnership?: ApproveOwnershipCallback;
  /**
   * Accept any claim when `approveOwnership` is not set: whoever connects
   * may become master of every table it names (within `tableFilter`, when
   * that is set). The behaviour before 0.46.0. Default false.
   */
  approveAnyOwnership?: boolean;
  onConflict?: ConflictCallback;
  onProgress?: ProgressCallback;
  onSchemaMismatch?: SchemaMismatchCallback;
  onLog?: LogCallback;
  /** What the inner replica does about a schema mismatch. Default refuses. */
  schemaPolicy?: SchemaPolicy;
}

/** A watched query that failed to produce rows. */
export interface QueryFailure {
  id: bigint;
  message: string;
}

/**
 * Result from Replica.handleMessage().
 *
 * `changes` is what the call changed that a query can see: rows applied, and
 * a table whose shape changed (`OpType.Schema`). Empty means nothing a query
 * reads is different. The rule for a `QueryWatch` is one line: call
 * `notify(tables)` with the tables of `changes` when it is not empty.
 */
export interface HandleResult {
  messages: WireMessage[];
  changes: ChangeEvent[];
}

/** Result from Peer.handleMessage(). */
export interface PeerHandleResult {
  messages: WireMessage[];
  changes: ChangeEvent[];
}

// ── Content-addressed blob store ────────────────────────────────

/** Completeness of a blob in a database, judged from the rows alone. */
export enum BlobStatus {
  Absent = 0,
  Partial = 1,
  Complete = 2,
}

/** Completeness and transfer progress of a stored blob. */
export interface BlobInfo {
  status: BlobStatus;
  size: number;
  chunksHave: number;
  chunksTotal: number;
  bytesHave: number;
}
