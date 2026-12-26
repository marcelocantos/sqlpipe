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
    private var database: OpaquePointer?
    /// Keeps the database open for the life of the watch.
    private let owner: AnyObject?

    /// Failures reported by the last `notify()` or `tick()`. Other subscriptions may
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
        database = db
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
        return try handedOver(buf)
    }

    /// The subscriptions whose answer the clock has run out and whose result
    /// changed, and no other: call it at the time `nextTimeBoundary()`
    /// gives. Unlike `notify()` it looks for no writes, leaves them for the
    /// next `notify()`, and does not run the queries that run at every
    /// `notify()`. Called early it evaluates nothing, and an open
    /// transaction defers it as it does `notify()`.
    ///
    /// Serialize it with every other use of the watch and its database: a
    /// timer's callback on another queue does not call it directly.
    public func tick() throws -> [QueryResult] {
        guard let watch else { throw SqlpipeError.closed }
        var buf = sqlpipe_buf()
        try check(sqlpipe_query_watch_tick(watch, &buf), SqlpipeError.execFailed)
        return try handedOver(buf)
    }

    /// Reads and frees what a notify or a tick gave.
    private func handedOver(_ buf: sqlpipe_buf) throws -> [QueryResult] {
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

    /// When the first subscription that reads the time falls due, or nil
    /// when none depends on the time.
    ///
    /// A subscribed query reads the time with `sqlpipe_now('<step>')`, for
    /// example `sqlpipe_now('15 minutes')`: the current time rounded down to
    /// that step, as `datetime('now')` writes it. Such a subscription is
    /// evaluated again when the clock leaves the step its answer was given
    /// in, and at no other time because of the clock. A query that reads
    /// SQLite's own clock (`datetime('now')`, `unixepoch()`,
    /// `CURRENT_TIMESTAMP`) is refused by `subscribe`, and so is one that
    /// gives a date function a time other than a literal, `sqlpipe_now()`
    /// or a column of a stored table.
    ///
    /// Keep one timer for the date returned and call `tick()` when it
    /// fires; read this again after every `subscribe`, `notify` and `tick`.
    /// A date already past means a subscription is due now.
    public func nextTimeBoundary() throws -> Date? {
        guard let watch else { throw SqlpipeError.closed }
        var has: Int32 = 0
        var unixMs: Int64 = 0
        try check(sqlpipe_query_watch_next_time(watch, &has, &unixMs), SqlpipeError.execFailed)
        return has == 0 ? nil : Date(timeIntervalSince1970: Double(unixMs) / 1000)
    }

    /// Have `sqlpipe_now()` on this watch's database read `date`, to the
    /// millisecond, and stay there: for a test that moves the time by hand.
    /// A date outside the years 1678 to 2261 is refused. The clock is the
    /// database's, so every watch on it reads the same.
    public func setTime(_ date: Date) throws {
        guard let database else { throw SqlpipeError.closed }
        // Part of a millisecond is dropped, as every binding drops it. A Date
        // counts seconds in a Double, good to about a microsecond, and may
        // give back 0.999 of the millisecond it was made from: a hundredth
        // of one is added first. What Int64 cannot hold is out of range too,
        // and is refused with the rest.
        let ms = (date.timeIntervalSince1970 * 1000 + 0.01).rounded(.down)
        let unixMs = Int64(exactly: ms) ?? .max
        try check(sqlpipe_set_time(database, unixMs), SqlpipeError.execFailed)
    }

    /// Undo `setTime`: the system's clock again.
    public func clearTime() throws {
        guard let database else { throw SqlpipeError.closed }
        try check(sqlpipe_clear_time(database), SqlpipeError.execFailed)
    }
}
