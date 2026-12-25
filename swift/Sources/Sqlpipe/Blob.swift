// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

import Foundation
import CSqlpipe

// MARK: - Content-addressed blob store

/// Completeness of a blob in a database, judged from sqlpipe_blob and
/// sqlpipe_blob_chunk alone.
public enum BlobStatus: UInt8, Sendable, Equatable {
    case absent = 0
    case partial = 1
    case complete = 2
}

/// Completeness and transfer progress of a stored blob.
public struct BlobInfo: Sendable, Equatable {
    public let status: BlobStatus
    public let size: Int64
    public let chunksHave: Int64
    public let chunksTotal: Int64
    public let bytesHave: Int64
}

/// The CREATE TABLE statements (IF NOT EXISTS) of sqlpipe's blob tables
/// (`sqlpipe_blob` and `sqlpipe_blob_chunk`).
public func blobTablesSQL() throws -> String {
    var buf = sqlpipe_buf()
    try check(sqlpipe_blob_tables_sql(&buf), SqlpipeError.execFailed)
    guard let data = take(buf), let sql = String(data: data, encoding: .utf8) else {
        throw SqlpipeError.malformedResult("empty blob_tables_sql")
    }
    return sql
}

private final class BlobReadContext {
    let reader: (Int) throws -> Data
    var pending = Data()
    var pendingOffset = 0
    var eof = false
    init(_ reader: @escaping (Int) throws -> Data) {
        self.reader = reader
    }
}

/// Streaming verified reader for a stored blob, returned by `openBlob`.
///
/// Safe across connection lifetime: holds no open SQLite statement between
/// reads, so closing the database never fails with SQLITE_BUSY. If the
/// underlying connection is closed before EOF, subsequent `read` calls throw
/// and `close()` / `deinit` remain safe. `lock` makes `read` and `close` from
/// different threads take turns.
public final class BlobReader: @unchecked Sendable {
    private let lock = NSLock()
    private var reader: OpaquePointer?
    public let sha256: String
    public let size: Int64

    fileprivate init(reader: OpaquePointer, sha256: String) {
        self.reader = reader
        self.sha256 = sha256
        self.size = sqlpipe_blob_reader_size(reader)
    }

    deinit {
        close()
    }

    /// Read up to `maxLength` verified bytes. Returns empty `Data()` at
    /// verified EOF. Throws on closed reader, closed database, missing chunk,
    /// size mismatch, or SHA-256 mismatch.
    public func read(maxLength: Int = 65536) throws -> Data {
        lock.lock()
        defer { lock.unlock() }
        guard let reader else { throw SqlpipeError.closed }
        guard maxLength >= 0 else {
            throw SqlpipeError.execFailed("negative maxLength")
        }
        var buf = [UInt8](repeating: 0, count: maxLength)
        var got: Int = 0
        try buf.withUnsafeMutableBufferPointer { ptr in
            try check(
                sqlpipe_blob_reader_read(reader, ptr.baseAddress, maxLength, &got),
                SqlpipeError.execFailed
            )
        }
        return Data(buf.prefix(got))
    }

    /// Read all remaining verified bytes into memory.
    public func readAll() throws -> Data {
        var result = Data()
        if size > 0 && size <= 256 * 1024 * 1024 {
            result.reserveCapacity(Int(size))
        }
        while true {
            let chunk = try read(maxLength: 65536)
            if chunk.isEmpty { break }
            result.append(chunk)
        }
        return result
    }

    /// Close and release the native reader. Idempotent and safe after database close.
    public func close() {
        lock.lock()
        defer { lock.unlock() }
        if let reader {
            sqlpipe_blob_reader_close(reader)
            sqlpipe_blob_reader_free(reader)
            self.reader = nil
        }
    }
}

// MARK: - Raw sqlite3* blob operations

/// Store `data` in `sqlpipe_blob` / `sqlpipe_blob_chunk` in bounded ~1 MiB
/// transactions, returning its lowercase 64-hex SHA-256.
public func putBlob(db: OpaquePointer, data: Data) throws -> String {
    var out = sqlpipe_buf()
    try data.withUnsafeBytes { raw in
        let base = raw.bindMemory(to: UInt8.self).baseAddress
        try check(sqlpipe_put_blob(db, base, data.count, &out), SqlpipeError.execFailed)
    }
    guard let bytes = take(out), let sha = String(data: bytes, encoding: .utf8) else {
        throw SqlpipeError.malformedResult("empty sha256 from putBlob")
    }
    return sha
}

/// Stream bytes from `reading` into `sqlpipe_blob` / `sqlpipe_blob_chunk`
/// without holding the whole value in memory. Return empty `Data()` at EOF.
public func putBlob(db: OpaquePointer, reading: @escaping (Int) throws -> Data) throws -> String {
    let ctx = BlobReadContext(reading)
    let unmanaged = Unmanaged.passRetained(ctx)
    defer { unmanaged.release() }

    let callback: sqlpipe_blob_read_fn = { rawCtx, dst, maxLen, outN, errBuf, errBufLen in
        guard let rawCtx, let outN else { return 1 }
        let state = Unmanaged<BlobReadContext>.fromOpaque(rawCtx).takeUnretainedValue()
        do {
            while state.pendingOffset >= state.pending.count {
                if state.eof {
                    outN.pointee = 0
                    return 0
                }
                let next = try state.reader(Int(maxLen))
                if next.isEmpty {
                    state.eof = true
                    outN.pointee = 0
                    return 0
                }
                state.pending = next
                state.pendingOffset = 0
            }
            let avail = state.pending.count - state.pendingOffset
            let take = min(avail, Int(maxLen))
            if take > 0, let dst {
                state.pending.withUnsafeBytes { raw in
                    let src = raw.baseAddress!.advanced(by: state.pendingOffset)
                    memcpy(dst, src, take)
                }
                state.pendingOffset += take
            }
            outN.pointee = take
            return 0
        } catch {
            outN.pointee = 0
            if let errBuf, errBufLen > 1 {
                let msg = Array(error.localizedDescription.utf8)
                let n = min(msg.count, Int(errBufLen) - 1)
                for i in 0..<n {
                    errBuf[i] = CChar(bitPattern: msg[i])
                }
                errBuf[n] = 0
            }
            return 1
        }
    }

    var out = sqlpipe_buf()
    try check(
        sqlpipe_put_blob_stream(db, callback, unmanaged.toOpaque(), &out),
        SqlpipeError.execFailed
    )
    guard let bytes = take(out), let sha = String(data: bytes, encoding: .utf8) else {
        throw SqlpipeError.malformedResult("empty sha256 from putBlob")
    }
    return sha
}

/// Query completeness of `sha256` from the rows alone.
public func blobState(db: OpaquePointer, sha256: String) throws -> BlobInfo {
    var raw = sqlpipe_blob_info()
    try sha256.withCString { csha in
        try check(sqlpipe_blob_state(db, csha, &raw), SqlpipeError.execFailed)
    }
    guard let status = BlobStatus(rawValue: raw.status) else {
        throw SqlpipeError.malformedResult("unknown blob status \(raw.status)")
    }
    return BlobInfo(
        status: status,
        size: raw.size,
        chunksHave: raw.chunks_have,
        chunksTotal: raw.chunks_total,
        bytesHave: raw.bytes_have
    )
}

/// Open a complete blob for verified streaming reads.
public func openBlob(db: OpaquePointer, sha256: String) throws -> BlobReader {
    var ptr: OpaquePointer?
    try sha256.withCString { csha in
        try check(sqlpipe_open_blob(db, csha, &ptr), SqlpipeError.execFailed)
    }
    guard let ptr else {
        throw SqlpipeError.malformedResult("openBlob returned null reader")
    }
    return BlobReader(reader: ptr, sha256: sha256)
}

/// Delete every blob whose sha256 is not in `keep`. Returns blobs deleted.
public func garbageCollect(db: OpaquePointer, keeping keep: [String]) throws -> UInt64 {
    let cStrings = keep.map { strdup($0) }
    defer { cStrings.forEach { free($0) } }
    let ptrs = cStrings.map { UnsafePointer<CChar>($0) }
    var deleted: UInt64 = 0
    try ptrs.withUnsafeBufferPointer { buf in
        try check(
            sqlpipe_garbage_collect(db, buf.baseAddress, buf.count, &deleted),
            SqlpipeError.execFailed
        )
    }
    return deleted
}

// MARK: - Convenience extensions on SyncPeer, TruthReplica, Master

public extension SyncPeer {
    func putBlob(_ data: Data) throws -> String {
        guard let db = sqliteHandle else { throw SqlpipeError.closed }
        return try Sqlpipe.putBlob(db: db, data: data)
    }

    func putBlob(reading: @escaping (Int) throws -> Data) throws -> String {
        guard let db = sqliteHandle else { throw SqlpipeError.closed }
        return try Sqlpipe.putBlob(db: db, reading: reading)
    }

    func blobState(_ sha256: String) throws -> BlobInfo {
        guard let db = sqliteHandle else { throw SqlpipeError.closed }
        return try Sqlpipe.blobState(db: db, sha256: sha256)
    }

    func openBlob(_ sha256: String) throws -> BlobReader {
        guard let db = sqliteHandle else { throw SqlpipeError.closed }
        return try Sqlpipe.openBlob(db: db, sha256: sha256)
    }

    func garbageCollect(keeping keep: [String]) throws -> UInt64 {
        guard let db = sqliteHandle else { throw SqlpipeError.closed }
        return try Sqlpipe.garbageCollect(db: db, keeping: keep)
    }
}

public extension TruthReplica {
    func putBlob(_ data: Data) throws -> String {
        guard let db = sqliteHandle else { throw SqlpipeError.closed }
        return try Sqlpipe.putBlob(db: db, data: data)
    }

    func putBlob(reading: @escaping (Int) throws -> Data) throws -> String {
        guard let db = sqliteHandle else { throw SqlpipeError.closed }
        return try Sqlpipe.putBlob(db: db, reading: reading)
    }

    func blobState(_ sha256: String) throws -> BlobInfo {
        guard let db = sqliteHandle else { throw SqlpipeError.closed }
        return try Sqlpipe.blobState(db: db, sha256: sha256)
    }

    func openBlob(_ sha256: String) throws -> BlobReader {
        guard let db = sqliteHandle else { throw SqlpipeError.closed }
        return try Sqlpipe.openBlob(db: db, sha256: sha256)
    }

    func garbageCollect(keeping keep: [String]) throws -> UInt64 {
        guard let db = sqliteHandle else { throw SqlpipeError.closed }
        return try Sqlpipe.garbageCollect(db: db, keeping: keep)
    }
}

public extension Master {
    func putBlob(_ data: Data) throws -> String {
        guard let db = sqliteHandle else { throw SqlpipeError.closed }
        return try Sqlpipe.putBlob(db: db, data: data)
    }

    func putBlob(reading: @escaping (Int) throws -> Data) throws -> String {
        guard let db = sqliteHandle else { throw SqlpipeError.closed }
        return try Sqlpipe.putBlob(db: db, reading: reading)
    }

    func blobState(_ sha256: String) throws -> BlobInfo {
        guard let db = sqliteHandle else { throw SqlpipeError.closed }
        return try Sqlpipe.blobState(db: db, sha256: sha256)
    }

    func openBlob(_ sha256: String) throws -> BlobReader {
        guard let db = sqliteHandle else { throw SqlpipeError.closed }
        return try Sqlpipe.openBlob(db: db, sha256: sha256)
    }

    func garbageCollect(keeping keep: [String]) throws -> UInt64 {
        guard let db = sqliteHandle else { throw SqlpipeError.closed }
        return try Sqlpipe.garbageCollect(db: db, keeping: keep)
    }
}
