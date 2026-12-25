// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

import Foundation
import CSqlpipe

/// Truth-side sqlpipe **Replica** with optimistic prediction for low-latency
/// paint over server-owned tables (see sqlpipe-agents-guide § Optimistic prediction).
///
/// Transport is caller's responsibility (message-in / message-out).
public final class TruthReplica: @unchecked Sendable {
    private var db: OpaquePointer?
    private var replica: OpaquePointer?

    /// Open a truth database as a Replica.
    /// - Parameters:
    ///   - dbPath: File path or ":memory:".
    ///   - queueWhilePredicting: Hold inbound truth during a gesture (freehand).
    ///   - schemaPolicy: What to do when the master's schema differs from
    ///     this database's. The default refuses and changes nothing.
    ///   - protocolVersion: The protocol version to offer; 0 is the newest
    ///     this build speaks. Pass 7 to converge against a master older
    ///     than v0.38.0.
    ///   - bucketSize: Rows per bucket of a diff; 0 is the default (1024).
    ///     Pass 16 for a database of blobs (`blobTablesSQL`), whose rows
    ///     are 64 KiB: a bucket is read again for each round that writes in
    ///     it.
    public init(dbPath: String, queueWhilePredicting: Bool = true,
                schemaPolicy: SchemaPolicy = .refuse,
                protocolVersion: UInt32 = 0,
                bucketSize: Int64 = 0) throws {
        // FULLMUTEX: the class is Sendable, so its calls may come from any
        // thread, and sqlpipe holds the connection's mutex for each call so
        // that a write on one thread is never lost to a flush on another.
        // Without a mutex (NOMUTEX) two threads on the connection race.
        let rc = sqlite3_open_v2(
            dbPath,
            &db,
            SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX,
            nil
        )
        guard rc == SQLITE_OK, let db else {
            let msg = db.flatMap { String(cString: sqlite3_errmsg($0)) } ?? "unknown"
            sqlite3_close(db)
            self.db = nil
            throw SqlpipeError.openFailed(msg)
        }
        sqlite3_exec(db, "PRAGMA journal_mode=WAL", nil, nil, nil)
        if sqldeep_register_sqlite(db) != SQLITE_OK {
            let msg = String(cString: sqlite3_errmsg(db))
            sqlite3_close(db)
            self.db = nil
            throw SqlpipeError.openFailed(msg)
        }

        var cfg = sqlpipe_replica_config()
        cfg.queue_while_predicting = queueWhilePredicting ? 1 : 0
        cfg.schema_policy = schemaPolicy.rawValue
        cfg.protocol_version = protocolVersion
        cfg.bucket_size = bucketSize
        var rep: OpaquePointer?
        let err = sqlpipe_replica_new(db, cfg, &rep)
        if err.code != 0 {
            let msg = err.msg.flatMap { String(cString: $0) } ?? "unknown"
            sqlpipe_free_error(err)
            throw SqlpipeError.peerCreateFailed(msg)
        }
        self.replica = rep
    }

    deinit {
        close()
    }

    /// Close the replica and its SQLite database. Idempotent.
    public func close() {
        if let replica { sqlpipe_replica_free(replica); self.replica = nil }
        if let db { sqlite3_close(db); self.db = nil }
    }

    /// Raw sqlite3* for advanced use (schema migrate, etc.).
    public var sqliteHandle: OpaquePointer? { db }

    /// Rows the master holds that this replica does not, because no message
    /// carries one of them, as of the last complete diff
    /// (Replica::rows_withheld). While it is not zero the replica is Live but
    /// incomplete; each such diff is logged as an error. Throws when the
    /// count cannot be read, never a guessed zero.
    public var rowsWithheld: UInt64 {
        get throws {
            guard let replica else { throw SqlpipeError.closed }
            var n: UInt64 = 0
            try check(sqlpipe_replica_rows_withheld(replica, &n), SqlpipeError.execFailed)
            return n
        }
    }

    public func beginPrediction() throws {
        guard let replica else { throw SqlpipeError.closed }
        let err = sqlpipe_replica_begin_prediction(replica)
        if err.code != 0 {
            let msg = err.msg.flatMap { String(cString: $0) } ?? "unknown"
            sqlpipe_free_error(err)
            throw SqlpipeError.execFailed(msg)
        }
    }

    public func commitPrediction() throws {
        guard let replica else { throw SqlpipeError.closed }
        let err = sqlpipe_replica_commit_prediction(replica)
        if err.code != 0 {
            let msg = err.msg.flatMap { String(cString: $0) } ?? "unknown"
            sqlpipe_free_error(err)
            throw SqlpipeError.execFailed(msg)
        }
    }

    /// Ends prediction: rolls back savepoint and applies queued inbound.
    /// Returns opaque response bytes to forward to the master (acks).
    @discardableResult
    public func endPrediction() throws -> Data? {
        guard let replica else { throw SqlpipeError.closed }
        var buf = sqlpipe_buf()
        let err = sqlpipe_replica_end_prediction(replica, &buf)
        defer { sqlpipe_free_buf(buf) }
        if err.code != 0 {
            let msg = err.msg.flatMap { String(cString: $0) } ?? "unknown"
            sqlpipe_free_error(err)
            throw SqlpipeError.execFailed(msg)
        }
        guard buf.data != nil, buf.len > 0 else { return nil }
        return Data(bytes: buf.data, count: Int(buf.len))
    }

    public func rollbackPrediction() throws {
        guard let replica else { throw SqlpipeError.closed }
        let err = sqlpipe_replica_rollback_prediction(replica)
        if err.code != 0 {
            let msg = err.msg.flatMap { String(cString: $0) } ?? "unknown"
            sqlpipe_free_error(err)
            throw SqlpipeError.execFailed(msg)
        }
    }

    public func execute(_ sql: String) throws {
        guard let db else { throw SqlpipeError.closed }
        var errMsg: UnsafeMutablePointer<CChar>?
        let rc = sqlite3_exec(db, sql, nil, nil, &errMsg)
        if rc != SQLITE_OK {
            let msg = errMsg.flatMap { String(cString: $0) } ?? "unknown"
            sqlite3_free(errMsg)
            throw SqlpipeError.execFailed(msg)
        }
    }

    public func query(_ sql: String) -> [[String: Any]]? {
        guard let db else { return nil }
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { return nil }
        defer { sqlite3_finalize(stmt) }
        var results: [[String: Any]] = []
        let colCount = sqlite3_column_count(stmt)
        while true {
            // A step that fails is not the end of the rows.
            guard let more = stepRow(stmt) else { return nil }
            if !more { break }
            var row: [String: Any] = [:]
            for i in 0..<colCount {
                let name = String(cString: sqlite3_column_name(stmt, i))
                switch sqlite3_column_type(stmt, i) {
                case SQLITE_INTEGER: row[name] = sqlite3_column_int64(stmt, i)
                case SQLITE_FLOAT: row[name] = sqlite3_column_double(stmt, i)
                case SQLITE_TEXT: row[name] = String(cString: sqlite3_column_text(stmt, i))
                case SQLITE_BLOB:
                    let len = sqlite3_column_bytes(stmt, i)
                    if let ptr = sqlite3_column_blob(stmt, i) {
                        row[name] = Data(bytes: ptr, count: Int(len))
                    }
                default: row[name] = NSNull()
                }
            }
            results.append(row)
        }
        return results
    }

    /// Hello wire bytes to send to the master (single message).
    public func hello() -> Data? {
        guard let replica else { return nil }
        var buf = sqlpipe_buf()
        let err = sqlpipe_replica_hello(replica, &buf)
        defer { sqlpipe_free_buf(buf) }
        if err.code != 0 { return nil }
        return Data(bytes: buf.data, count: Int(buf.len))
    }

    public func converge() -> Data? {
        guard let replica else { return nil }
        var buf = sqlpipe_buf()
        let err = sqlpipe_replica_converge(replica, &buf)
        defer { sqlpipe_free_buf(buf) }
        if err.code != 0 { return nil }
        return Data(bytes: buf.data, count: Int(buf.len))
    }

    /// Whether the message that produced `response` (what `handleMessage`
    /// returned) changed anything a query can see: rows applied, or a table
    /// whose shape changed (a schema this replica adopted, which writes no
    /// row). When true, call `QueryWatch.notify()`; when false there is
    /// nothing to notify. Throws if `response` does not parse.
    public static func hasChanges(in response: Data?) throws -> Bool {
        guard let response, !response.isEmpty else { return false }
        return try response.withUnsafeBytes { raw in
            try decodeHandleResult(raw.bindMemory(to: UInt8.self)).changeCount > 0
        }
    }

    /// Handle master wire message. Returns the encoded result: the messages
    /// to send back and the changes applied (see `hasChanges(in:)`).
    @discardableResult
    public func handleMessage(_ data: Data) -> Data? {
        guard let replica, !data.isEmpty else { return nil }
        return data.withUnsafeBytes { raw -> Data? in
            let bytes = raw.bindMemory(to: UInt8.self)
            var outBuf = sqlpipe_buf()
            let err = sqlpipe_replica_handle_message(
                replica, bytes.baseAddress, data.count, &outBuf
            )
            defer { sqlpipe_free_buf(outBuf) }
            if err.code != 0 { return nil }
            guard outBuf.data != nil, outBuf.len > 0 else { return nil }
            return Data(bytes: outBuf.data, count: Int(outBuf.len))
        }
    }

    /// Hold only the rows `scope` admits; nil goes back to holding
    /// everything. Takes effect at the next `converge()`, which fetches
    /// the rows now in scope and deletes the rest. The master must serve
    /// this replica through a `MasterView`, or it is sent everything.
    public func setScope(_ scope: Scope?) throws {
        guard let replica else { throw SqlpipeError.closed }
        try withScopeJSON(scope) { json in
            try check(sqlpipe_replica_set_scope(replica, json), SqlpipeError.execFailed)
        }
    }

    /// The scope in effect: the last set, or derived by the last
    /// `converge()` from `setScopeQueries`; nil when the replica holds
    /// everything.
    public func scope() throws -> Scope? {
        guard let replica else { throw SqlpipeError.closed }
        var buf = sqlpipe_buf()
        try check(sqlpipe_replica_scope(replica, &buf), SqlpipeError.execFailed)
        return try take(buf).map { try Scope(json: $0) }
    }

    /// A scope that holds every row `sql` can read on this database:
    /// always a superset of what the query needs.
    public func scopeOfQuery(_ sql: String) throws -> Scope {
        guard let db else { throw SqlpipeError.closed }
        var buf = sqlpipe_buf()
        try check(sqlpipe_scope_of_query(db, sql, &buf), SqlpipeError.execFailed)
        return try take(buf).map { try Scope(json: $0) } ?? Scope()
    }

    /// Hold exactly what these queries read: each `converge()` asks for the
    /// union of `scopeOfQuery` over them, naming only tables this replica
    /// replicates, and derives it again when the schema has changed. The
    /// list replaces the one before and any scope set; `setScope` replaces
    /// it in turn. An empty list holds nothing. Throws, changing nothing,
    /// when a query's scope cannot be derived. The master must serve this
    /// replica through a `MasterView`. To read the replica's rows, use a
    /// `QueryWatch`: the two lists are independent.
    public func setScopeQueries(_ queries: [String]) throws {
        guard let replica else { throw SqlpipeError.closed }
        let cStrings = queries.map { strdup($0) }
        defer { cStrings.forEach { free($0) } }
        let pointers = cStrings.map { UnsafePointer($0) }
        try pointers.withUnsafeBufferPointer { buf in
            try check(sqlpipe_replica_set_scope_queries(replica, buf.baseAddress, buf.count),
                      SqlpipeError.execFailed)
        }
    }
}
