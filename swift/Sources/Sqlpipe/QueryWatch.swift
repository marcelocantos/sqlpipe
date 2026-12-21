// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

import Foundation
import CSqlpipe

/// Query subscriptions on a database, whatever changes it: local writes and
/// every replication channel on it. This is the one way to subscribe.
///
/// Make one over a `SyncPeer` or `TruthReplica`, `subscribe` to queries, and
/// call `notify()` after a batch of writes and whenever a `handleMessage`
/// result has changes (`SyncPeer`: `hasChanges`; `TruthReplica`:
/// `TruthReplica.hasChanges(in:)`). That is the one rule: rows applied and a
/// schema the replica adopted both count, and a message that changed nothing
/// needs no call. One watch serves any number of subscriptions. Serialize access
/// with every other use of the database. Tables must have explicit primary
/// keys, as replication requires.
public final class QueryWatch: @unchecked Sendable {
    private var watch: OpaquePointer?
    /// Keeps the database open for the life of the watch.
    private let owner: AnyObject?

    /// Failures reported by the last `notify()`. Other subscriptions may
    /// have delivered results in the same notification.
    public private(set) var failures: [QueryFailure] = []

    /// A watch over a sqlite3 handle. Close it (let it go) before the handle.
    public init(db: OpaquePointer) throws {
        owner = nil
        try open(db)
    }

    /// A watch over a peer's database; keeps the peer alive.
    public convenience init(peer: SyncPeer) throws {
        guard let db = peer.sqliteHandle else { throw SqlpipeError.closed }
        try self.init(db: db, owner: peer)
    }

    /// A watch over a replica's database; keeps the replica alive.
    public convenience init(replica: TruthReplica) throws {
        guard let db = replica.sqliteHandle else { throw SqlpipeError.closed }
        try self.init(db: db, owner: replica)
    }

    private init(db: OpaquePointer, owner: AnyObject) throws {
        self.owner = owner
        try open(db)
    }

    private func open(_ db: OpaquePointer) throws {
        var ptr: OpaquePointer?
        try check(sqlpipe_query_watch_new(db, &ptr), SqlpipeError.openFailed)
        watch = ptr
    }

    deinit {
        if let watch { sqlpipe_query_watch_free(watch) }
    }

    /// Register a query (SQL or sqldeep) and return its initial result. It
    /// does not drain pending changes or notify other subscriptions.
    public func subscribe(_ sql: String) throws -> QueryResult {
        guard let watch else { throw SqlpipeError.closed }
        var buf = sqlpipe_buf()
        try check(sqlpipe_query_watch_subscribe(watch, transpile(sql), &buf), SqlpipeError.subscribeFailed)
        defer { sqlpipe_free_buf(buf) }
        guard let data = buf.data, buf.len > 0 else { throw SqlpipeError.subscribeFailed("no initial result") }
        let bytes = UnsafeBufferPointer(start: data, count: buf.len)
        var offset = 0
        return try decodeQueryResult(bytes, offset: &offset)
    }

    /// Remove a subscription.
    public func unsubscribe(_ id: UInt64) throws {
        guard let watch else { return }
        try check(sqlpipe_query_watch_unsubscribe(watch, id), SqlpipeError.execFailed)
    }

    /// The subscriptions whose result changed since the last notification,
    /// including by replication, and every subscription whose query reads a
    /// table whose schema changed since. Call it after a complete local
    /// batch, and after each `handleMessage` whose result `hasChanges` (rows
    /// applied, or a table's shape changed). When `hasChanges` is false
    /// there is nothing to notify. An open transaction defers notification;
    /// rollbacks and same-value writes emit nothing.
    public func notify() throws -> [QueryResult] {
        guard let watch else { throw SqlpipeError.closed }
        var buf = sqlpipe_buf()
        try check(sqlpipe_query_watch_notify(watch, &buf), SqlpipeError.execFailed)
        guard let data = buf.data, buf.len > 0 else { return [] }
        defer { sqlpipe_free_buf(buf) }
        let bytes = UnsafeBufferPointer(start: data, count: buf.len)
        var offset = 0
        let count = try readU32(bytes, offset: &offset)
        var results: [QueryResult] = []
        for _ in 0..<count {
            results.append(try decodeQueryResult(bytes, offset: &offset))
        }
        var found: [QueryFailure] = []
        if offset < bytes.count {
            let n = try readU32(bytes, offset: &offset)
            for _ in 0..<n {
                let id = try readU64(bytes, offset: &offset)
                found.append(QueryFailure(id: id, message: try readString(bytes, offset: &offset)))
            }
        }
        failures = found
        return results
    }
}
