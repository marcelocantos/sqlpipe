// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

import Foundation
import CSqlpipe

// Decoders for sqlpipe's binary result format, shared by SyncPeer and
// QueryWatch.

func decodeQueryResult(
    _ bytes: UnsafeBufferPointer<UInt8>, offset: inout Int
) -> QueryResult? {
    guard offset + 12 <= bytes.count else { return nil }
    let id = readU64(bytes, offset: &offset)
    let colCount = readU32(bytes, offset: &offset)
    var columns: [String] = []
    for _ in 0..<colCount { columns.append(readString(bytes, offset: &offset)) }
    let rowCount = readU32(bytes, offset: &offset)
    var rows: [[SQLValue]] = []
    for _ in 0..<rowCount {
        var row: [SQLValue] = []
        for _ in 0..<colCount { row.append(readValue(bytes, offset: &offset)) }
        rows.append(row)
    }
    return QueryResult(id: id, columns: columns, rows: rows)
}

func readValue(
    _ bytes: UnsafeBufferPointer<UInt8>, offset: inout Int
) -> SQLValue {
    guard offset < bytes.count else { return .null }
    let tag = bytes[offset]; offset += 1
    switch tag {
    case 0x01: return .integer(readI64(bytes, offset: &offset))
    case 0x02: return .real(Double(bitPattern: readU64(bytes, offset: &offset)))
    case 0x03: return .text(readString(bytes, offset: &offset))
    case 0x04:
        let len = readU32(bytes, offset: &offset)
        guard offset + Int(len) <= bytes.count else { return .null }
        let data = Data(bytes: bytes.baseAddress!.advanced(by: offset), count: Int(len))
        offset += Int(len)
        return .blob(data)
    default: return .null
    }
}

// MARK: - Primitive readers (little-endian)

func readU32(_ b: UnsafeBufferPointer<UInt8>, offset: inout Int) -> UInt32 {
    guard offset + 4 <= b.count else { return 0 }
    let v = UInt32(b[offset]) | (UInt32(b[offset+1]) << 8)
        | (UInt32(b[offset+2]) << 16) | (UInt32(b[offset+3]) << 24)
    offset += 4; return v
}

func readU64(_ b: UnsafeBufferPointer<UInt8>, offset: inout Int) -> UInt64 {
    guard offset + 8 <= b.count else { return 0 }
    var v: UInt64 = 0
    for i in 0..<8 { v |= UInt64(b[offset + i]) << (i * 8) }
    offset += 8; return v
}

func readI64(_ b: UnsafeBufferPointer<UInt8>, offset: inout Int) -> Int64 {
    Int64(bitPattern: readU64(b, offset: &offset))
}

func readString(_ b: UnsafeBufferPointer<UInt8>, offset: inout Int) -> String {
    let len = readU32(b, offset: &offset)
    guard offset + Int(len) <= b.count else { return "" }
    let str = String(bytes: UnsafeBufferPointer(
        start: b.baseAddress!.advanced(by: offset), count: Int(len)),
        encoding: .utf8) ?? ""
    offset += Int(len); return str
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
