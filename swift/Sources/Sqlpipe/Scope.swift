// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

import Foundation
import CSqlpipe

// MARK: - Scope

/// Which rows a replica holds (docs/scoped-replication.md). A table the
/// scope does not list has no rows in scope. Set one with
/// `TruthReplica.setScope` and serve the replica through a `MasterView`.
///
/// It encodes to the JSON the native library reads (`scope_from_json`).
public struct Scope: Codable, Sendable, Equatable {
    /// The comparison in a `Term`.
    public enum Op: String, Codable, Sendable {
        case eq = "="
        case ne = "<>"
        case lt = "<"
        case le = "<="
        case gt = ">"
        case ge = ">="
        case isNull = "is null"        // takes no value
        case isNotNull = "is not null" // takes no value
        case isIn = "in"               // takes one or more values
    }

    /// `column <op> literal`. A value is never `.null`: use `.isNull`.
    public struct Term: Codable, Sendable, Equatable {
        public var column: String
        public var op: Op
        public var values: [SQLValue]

        public init(_ column: String, _ op: Op, _ values: [SQLValue] = []) {
            self.column = column
            self.op = op
            self.values = values
        }

        private enum CodingKeys: String, CodingKey { case column, op, values }

        public init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            column = try c.decode(String.self, forKey: .column)
            op = try c.decode(Op.self, forKey: .op)
            values = try (c.decodeIfPresent([ScopeValue].self, forKey: .values) ?? []).map(\.value)
        }

        public func encode(to encoder: Encoder) throws {
            var c = encoder.container(keyedBy: CodingKeys.self)
            try c.encode(column, forKey: .column)
            try c.encode(op, forKey: .op)
            try c.encode(values.map(ScopeValue.init), forKey: .values)
        }
    }

    /// Admits a row only if the row of `parent` it refers to is in scope:
    /// `column` holds that parent row's rowid.
    public struct Follow: Codable, Sendable, Equatable {
        public var column: String
        public var parent: String

        public init(_ column: String, parent: String) {
            self.column = column
            self.parent = parent
        }
    }

    /// Holds when every term and every follow does. An empty clause admits
    /// every row.
    public struct Clause: Codable, Sendable, Equatable {
        public var terms: [Term]
        public var follows: [Follow]

        public init(terms: [Term] = [], follows: [Follow] = []) {
            self.terms = terms
            self.follows = follows
        }

        private enum CodingKeys: String, CodingKey { case terms, follows }

        public init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            terms = try c.decodeIfPresent([Term].self, forKey: .terms) ?? []
            follows = try c.decodeIfPresent([Follow].self, forKey: .follows) ?? []
        }
    }

    /// Admits a row of `table` when any clause holds.
    public struct Table: Codable, Sendable, Equatable {
        public var table: String
        public var anyOf: [Clause]

        private enum CodingKeys: String, CodingKey {
            case table
            case anyOf = "any_of"
        }
    }

    public var tables: [Table]

    public init(tables: [Table] = []) {
        self.tables = tables
    }

    /// Adds every row of `table`.
    @discardableResult
    public mutating func whole(_ table: String) -> Scope {
        self.where(table)
    }

    /// Adds the rows of `table` for which every term and follow holds. A
    /// second call for the same table adds an alternative.
    @discardableResult
    public mutating func `where`(_ table: String, _ terms: [Term] = [], follows: [Follow] = []) -> Scope {
        let clause = Clause(terms: terms, follows: follows)
        if let i = tables.firstIndex(where: { $0.table == table }) {
            tables[i].anyOf.append(clause)
        } else {
            tables.append(Table(table: table, anyOf: [clause]))
        }
        return self
    }

    /// The JSON the native library reads.
    public func json() throws -> String {
        String(decoding: try JSONEncoder().encode(self), as: UTF8.self)
    }

    /// Reads the JSON the native library writes.
    public init(json: Data) throws {
        self = try JSONDecoder().decode(Scope.self, from: json)
    }
}

/// A scope literal in its JSON form: an integer, a string, `{"real": n}`,
/// `{"int": "…"}` for an integer a JSON number cannot hold exactly, or
/// `{"blob": "hex"}`.
private struct ScopeValue: Codable {
    let value: SQLValue

    init(_ value: SQLValue) { self.value = value }

    /// The largest magnitude a JSON number holds exactly in every reader.
    private static let maxSafeInteger: Int64 = 1 << 53

    private enum CodingKeys: String, CodingKey { case int, real, blob }

    init(from decoder: Decoder) throws {
        if let single = try? decoder.singleValueContainer() {
            if let n = try? single.decode(Int64.self) { value = .integer(n); return }
            if let d = try? single.decode(Double.self) { value = .real(d); return }
            if let s = try? single.decode(String.self) { value = .text(s); return }
        }
        let c = try decoder.container(keyedBy: CodingKeys.self)
        if let text = try c.decodeIfPresent(String.self, forKey: .int) {
            guard let n = Int64(text) else {
                throw DecodingError.dataCorruptedError(
                    forKey: .int, in: c, debugDescription: "not a 64-bit integer")
            }
            value = .integer(n)
        } else if let d = try c.decodeIfPresent(Double.self, forKey: .real) {
            value = .real(d)
        } else if let hex = try c.decodeIfPresent(String.self, forKey: .blob) {
            guard hex.count % 2 == 0 else {
                throw DecodingError.dataCorruptedError(
                    forKey: .blob, in: c, debugDescription: "odd number of hex digits")
            }
            var bytes = Data()
            var rest = Substring(hex)
            while !rest.isEmpty {
                guard let byte = UInt8(rest.prefix(2), radix: 16) else {
                    throw DecodingError.dataCorruptedError(
                        forKey: .blob, in: c, debugDescription: "not hex")
                }
                bytes.append(byte)
                rest = rest.dropFirst(2)
            }
            value = .blob(bytes)
        } else {
            throw DecodingError.dataCorrupted(.init(
                codingPath: decoder.codingPath, debugDescription: "unsupported scope value"))
        }
    }

    func encode(to encoder: Encoder) throws {
        switch value {
        case .integer(let n) where abs(n) < Self.maxSafeInteger:
            var c = encoder.singleValueContainer()
            try c.encode(n)
        case .integer(let n):
            var c = encoder.container(keyedBy: CodingKeys.self)
            try c.encode(String(n), forKey: .int)
        case .real(let d):
            var c = encoder.container(keyedBy: CodingKeys.self)
            try c.encode(d, forKey: .real)
        case .text(let s):
            var c = encoder.singleValueContainer()
            try c.encode(s)
        case .blob(let b):
            var c = encoder.container(keyedBy: CodingKeys.self)
            try c.encode(b.map { String(format: "%02x", $0) }.joined(), forKey: .blob)
        case .null:
            throw EncodingError.invalidValue(value, .init(
                codingPath: encoder.codingPath,
                debugDescription: "a scope value cannot be NULL; use .isNull"))
        }
    }
}

// MARK: - Shared C helpers

/// Throws `make(message)` if `err` is an error, freeing it.
func check(_ err: sqlpipe_error, _ make: (String) -> SqlpipeError) throws {
    guard err.code != 0 else { return }
    let msg = err.msg.flatMap { String(cString: $0) } ?? "unknown"
    sqlpipe_free_error(err)
    throw make(msg)
}

/// Copies a C buffer into Data and frees it. nil for an empty buffer.
func take(_ buf: sqlpipe_buf) -> Data? {
    defer { sqlpipe_free_buf(buf) }
    guard let base = buf.data, buf.len > 0 else { return nil }
    return Data(bytes: base, count: Int(buf.len))
}

/// Calls `body` with the scope as a C string, or nil for no scope.
func withScopeJSON<R>(_ scope: Scope?, _ body: (UnsafePointer<CChar>?) throws -> R) throws -> R {
    guard let scope else { return try body(nil) }
    return try scope.json().withCString { try body($0) }
}

// MARK: - Master and MasterView

/// A sqlpipe **Master** over its own SQLite database: the side that is
/// written to. Transport is the caller's responsibility.
///
/// `flush()` and `handleMessage(_:)` return the native packed form:
/// `[u32 count]`, then each length-prefixed message followed by one
/// delivery byte.
public final class Master: @unchecked Sendable {
    private var db: OpaquePointer?
    fileprivate var master: OpaquePointer?

    /// Open a database as a Master. The tables to replicate are read at
    /// construction: pass `schema` to have it applied first.
    public init(dbPath: String, schema: String? = nil) throws {
        // FULLMUTEX, as SyncPeer and TruthReplica: the class is Sendable, and
        // sqlpipe holds the connection's mutex for each call.
        guard sqlite3_open_v2(dbPath, &db,
                              SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX,
                              nil) == SQLITE_OK, let db else {
            let msg = db.flatMap { String(cString: sqlite3_errmsg($0)) } ?? "unknown"
            sqlite3_close(db)
            self.db = nil
            throw SqlpipeError.openFailed(msg)
        }
        if let schema {
            var errMsg: UnsafeMutablePointer<CChar>?
            if sqlite3_exec(db, schema, nil, nil, &errMsg) != SQLITE_OK {
                let msg = errMsg.flatMap { String(cString: $0) } ?? "unknown"
                sqlite3_free(errMsg)
                sqlite3_close(db)
                self.db = nil
                throw SqlpipeError.execFailed(msg)
            }
        }
        do {
            try check(sqlpipe_master_new(db, sqlpipe_master_config(), &master),
                      SqlpipeError.peerCreateFailed)
        } catch {
            sqlite3_close(db)
            self.db = nil
            throw error
        }
    }

    deinit {
        close()
    }

    /// Close the master and its SQLite database. Idempotent.
    public func close() {
        if let master { sqlpipe_master_free(master); self.master = nil }
        if let db { sqlite3_close(db); self.db = nil }
    }

    /// Raw sqlite3* for advanced use.
    public var sqliteHandle: OpaquePointer? { db }

    public func execute(_ sql: String) throws {
        var errMsg: UnsafeMutablePointer<CChar>?
        if sqlite3_exec(db, sql, nil, nil, &errMsg) != SQLITE_OK {
            let msg = errMsg.flatMap { String(cString: $0) } ?? "unknown"
            sqlite3_free(errMsg)
            throw SqlpipeError.execFailed(msg)
        }
    }

    /// What was written since the last flush, for every replica. Hand it
    /// to each replica's `MasterView.filter`, or send it as is to a
    /// replica that holds everything.
    public func flush() throws -> Data? {
        var buf = sqlpipe_buf()
        try check(sqlpipe_master_flush(master, &buf), SqlpipeError.execFailed)
        return take(buf)
    }

    /// Answer one length-prefixed message from a replica that holds
    /// everything.
    public func handleMessage(_ message: Data) throws -> Data? {
        var buf = sqlpipe_buf()
        try check(message.withUnsafeBytes { raw in
            sqlpipe_master_handle_message(
                master, raw.bindMemory(to: UInt8.self).baseAddress, message.count, &buf)
        }, SqlpipeError.execFailed)
        return take(buf)
    }

    /// How many times this master left a row out of a diff or a changeset
    /// because no message can carry it (Master::rows_too_large). Each is
    /// also logged with its table and key.
    public var rowsTooLarge: UInt64 { sqlpipe_master_rows_too_large(master) }
}

/// One replica's view of a `Master`: it answers that replica's messages
/// from the rows its scope admits, and turns each flush into the replica's
/// share. One per connected replica. SQLite engine only.
public final class MasterView: @unchecked Sendable {
    private let owner: Master  // keeps the master alive for the view
    private var view: OpaquePointer?

    /// - Parameters:
    ///   - limit: The rows this replica may ever be sent; whatever scope
    ///     it asks for is narrowed to it.
    ///   - fixed: The replica's scope, decided here; a scope the replica
    ///     sends is ignored.
    public init(master: Master, limit: Scope? = nil, fixed: Scope? = nil) throws {
        owner = master
        try withScopeJSON(limit) { limitJSON in
            try withScopeJSON(fixed) { fixedJSON in
                try check(sqlpipe_master_view_new(master.master, limitJSON, fixedJSON, &view),
                          SqlpipeError.peerCreateFailed)
            }
        }
    }

    deinit {
        if let view { sqlpipe_master_view_free(view) }
    }

    /// Answer one length-prefixed message from this view's replica.
    public func handleMessage(_ message: Data) throws -> Data? {
        var buf = sqlpipe_buf()
        try check(message.withUnsafeBytes { raw in
            sqlpipe_master_view_handle_message(
                view, raw.bindMemory(to: UInt8.self).baseAddress, message.count, &buf)
        }, SqlpipeError.execFailed)
        return take(buf)
    }

    /// This replica's share of what `Master.flush()` returned. Call it for
    /// every flush, in order.
    public func filter(_ flushed: Data?) throws -> Data? {
        guard let flushed, !flushed.isEmpty else { return nil }
        var buf = sqlpipe_buf()
        try check(flushed.withUnsafeBytes { raw in
            sqlpipe_master_view_filter(
                view, raw.bindMemory(to: UInt8.self).baseAddress, flushed.count, &buf)
        }, SqlpipeError.execFailed)
        return take(buf)
    }

    /// Whether this view restricts its replica.
    public var scoped: Bool { sqlpipe_master_view_scoped(view) != 0 }
}

/// One session's share of a `Master.flush()`, for a replica at
/// `protocolVersion` (0 while it is unknown; sqlpipe::share_for_version).
/// A transport that sends one master's flush to several replicas that hold
/// everything calls it for each; `MasterView.filter` already does.
public func shareForVersion(_ flushed: Data?, protocolVersion: UInt32) throws -> Data? {
    guard let flushed, !flushed.isEmpty else { return nil }
    var buf = sqlpipe_buf()
    try check(flushed.withUnsafeBytes { raw in
        sqlpipe_share_for_version(
            raw.bindMemory(to: UInt8.self).baseAddress, flushed.count, protocolVersion, &buf)
    }, SqlpipeError.execFailed)
    return take(buf)
}
