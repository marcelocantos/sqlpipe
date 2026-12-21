// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

import Foundation
import CSqlpipe

// Decoders for sqlpipe's binary result format, shared by SyncPeer and
// QueryWatch.

/// A buffer shorter than its own framing says is a fault in the library or
/// its caller, never an empty value: every reader throws rather than read
/// zeros past the end.
func truncated(_ what: String) -> SqlpipeError {
    .malformedResult("result truncated reading \(what)")
}

func decodeQueryResult(
    _ bytes: UnsafeBufferPointer<UInt8>, offset: inout Int
) throws -> QueryResult {
    let id = try readU64(bytes, offset: &offset)
    let colCount = try readU32(bytes, offset: &offset)
    var columns: [String] = []
    for _ in 0..<colCount { columns.append(try readString(bytes, offset: &offset)) }
    let rowCount = try readU32(bytes, offset: &offset)
    var rows: [[SQLValue]] = []
    for _ in 0..<rowCount {
        var row: [SQLValue] = []
        for _ in 0..<colCount { row.append(try readValue(bytes, offset: &offset)) }
        rows.append(row)
    }
    return QueryResult(id: id, columns: columns, rows: rows)
}

func readValue(
    _ bytes: UnsafeBufferPointer<UInt8>, offset: inout Int
) throws -> SQLValue {
    guard offset < bytes.count else { throw truncated("a value") }
    let tag = bytes[offset]; offset += 1
    switch tag {
    case 0x00: return .null
    case 0x01: return .integer(try readI64(bytes, offset: &offset))
    case 0x02: return .real(Double(bitPattern: try readU64(bytes, offset: &offset)))
    case 0x03: return .text(try readString(bytes, offset: &offset))
    case 0x04:
        let len = try readU32(bytes, offset: &offset)
        guard Int(len) <= bytes.count - offset else { throw truncated("a blob") }
        let data = Data(bytes: bytes.baseAddress!.advanced(by: offset), count: Int(len))
        offset += Int(len)
        return .blob(data)
    default:
        throw SqlpipeError.malformedResult("unknown value tag \(tag)")
    }
}

// MARK: - Primitive readers (little-endian)

func readU8(_ b: UnsafeBufferPointer<UInt8>, offset: inout Int) throws -> UInt8 {
    guard offset < b.count else { throw truncated("a byte") }
    defer { offset += 1 }
    return b[offset]
}

func readU32(_ b: UnsafeBufferPointer<UInt8>, offset: inout Int) throws -> UInt32 {
    guard offset >= 0, offset + 4 <= b.count else { throw truncated("a u32") }
    let v = UInt32(b[offset]) | (UInt32(b[offset+1]) << 8)
        | (UInt32(b[offset+2]) << 16) | (UInt32(b[offset+3]) << 24)
    offset += 4; return v
}

func readU64(_ b: UnsafeBufferPointer<UInt8>, offset: inout Int) throws -> UInt64 {
    guard offset >= 0, offset + 8 <= b.count else { throw truncated("a u64") }
    var v: UInt64 = 0
    for i in 0..<8 { v |= UInt64(b[offset + i]) << (i * 8) }
    offset += 8; return v
}

func readI64(_ b: UnsafeBufferPointer<UInt8>, offset: inout Int) throws -> Int64 {
    Int64(bitPattern: try readU64(b, offset: &offset))
}

func readString(_ b: UnsafeBufferPointer<UInt8>, offset: inout Int) throws -> String {
    let len = try readU32(b, offset: &offset)
    guard Int(len) <= b.count - offset else { throw truncated("a string") }
    let str = String(bytes: UnsafeBufferPointer(
        start: b.baseAddress!.advanced(by: offset), count: Int(len)),
        encoding: .utf8) ?? ""
    offset += Int(len); return str
}

/// The ops a change event can carry. 4 is a table whose shape changed (a
/// schema the replica adopted), not a row.
let changeOps: ClosedRange<UInt8> = 1...4

/// Reads one change event, keeping nothing of it.
func skipChangeEvent(_ bytes: UnsafeBufferPointer<UInt8>, offset: inout Int) throws {
    _ = try readString(bytes, offset: &offset)
    let op = try readU8(bytes, offset: &offset)
    guard changeOps.contains(op) else {
        throw SqlpipeError.malformedResult("unknown change op \(op)")
    }
    let pkCount = try readU32(bytes, offset: &offset)
    guard Int(pkCount) <= bytes.count - offset else { throw truncated("primary key flags") }
    offset += Int(pkCount)
    let oldCount = try readU32(bytes, offset: &offset)
    for _ in 0..<oldCount { _ = try readValue(bytes, offset: &offset) }
    let newCount = try readU32(bytes, offset: &offset)
    for _ in 0..<newCount { _ = try readValue(bytes, offset: &offset) }
}

/// The wire messages and the number of changes of an encoded handle result:
/// `[u32 count][[4B len][payload][u8 delivery]]...[u32 changes][change]...`.
/// Messages come back without the delivery bytes, back to back, ready to
/// send. A change is a row or a table whose shape changed, so a count above
/// zero is the one signal to notify a `QueryWatch`.
func decodeHandleResult(
    _ bytes: UnsafeBufferPointer<UInt8>
) throws -> (messages: Data?, changeCount: Int) {
    var offset = 0
    let msgCount = try readU32(bytes, offset: &offset)
    var msgs = Data()
    for _ in 0..<msgCount {
        let start = offset
        let len = try readU32(bytes, offset: &offset)
        guard Int(len) <= bytes.count - offset - 1 else { throw truncated("a message") }
        offset += Int(len)
        msgs.append(Data(bytes: bytes.baseAddress!.advanced(by: start), count: offset - start))
        offset += 1  // the delivery hint
    }
    let changeCount = try readU32(bytes, offset: &offset)
    for _ in 0..<changeCount { try skipChangeEvent(bytes, offset: &offset) }
    return (msgs.isEmpty ? nil : msgs, Int(changeCount))
}

/// sqldeep to SQL; text sqldeep does not accept is returned unchanged.
func transpile(_ input: String) -> String {
    var error: UnsafeMutablePointer<CChar>?
    var errLine: Int32 = 0
    var errCol: Int32 = 0
    guard let result = sqldeep_transpile(input, &error, &errLine, &errCol) else {
        if let error { sqldeep_free(error) }
        return input
    }
    defer { sqldeep_free(result) }
    return String(cString: result)
}
