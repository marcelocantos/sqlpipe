// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0
import XCTest
import Foundation
import CSqlpipe
@testable import Sqlpipe

/// The other end of the quick start's connection: a server peer driven
/// through the C API, as a Go or C++ server would be.
private final class ServerPeer {
    var db: OpaquePointer?
    var peer: OpaquePointer?

    init(schema: String) {
        precondition(sqlite3_open(":memory:", &db) == SQLITE_OK)
        precondition(sqlite3_exec(db, schema, nil, nil, nil) == SQLITE_OK)
        var config = sqlpipe_peer_config()
        config.approve_ownership = { _, _, _ in 1 }
        precondition(sqlpipe_peer_new(db, config, &peer).code == 0)
    }

    deinit {
        sqlpipe_peer_free(peer)
        sqlite3_close(db)
    }

    /// Strip a packed reply (`[u32 count]`, then each message followed by
    /// a delivery byte) down to the messages themselves.
    private func unpack(_ buf: sqlpipe_buf) -> Data {
        guard let base = buf.data, buf.len >= 4 else { return Data() }
        let bytes = [UInt8](UnsafeBufferPointer(start: base, count: buf.len))
        func u32(_ at: Int) -> Int {
            Int(bytes[at]) | Int(bytes[at + 1]) << 8 | Int(bytes[at + 2]) << 16 | Int(bytes[at + 3]) << 24
        }
        var out = Data()
        var pos = 4
        for _ in 0..<u32(0) {
            let n = u32(pos) + 4
            out.append(contentsOf: bytes[pos..<pos + n])
            pos += n + 1
        }
        return out
    }

    /// Hand the server one or more length-prefixed messages; returns what
    /// it sends back.
    func receive(_ data: Data) -> Data {
        let bytes = [UInt8](data)
        var response = Data()
        var offset = 0
        while offset < bytes.count {
            let length = (Int(bytes[offset]) | Int(bytes[offset + 1]) << 8 |
                          Int(bytes[offset + 2]) << 16 | Int(bytes[offset + 3]) << 24) + 4
            var buf = sqlpipe_buf()
            let error = bytes.withUnsafeBufferPointer {
                sqlpipe_peer_handle_message(peer, $0.baseAddress! + offset, length, &buf)
            }
            precondition(error.code == 0)
            response.append(unpack(buf))
            sqlpipe_free_buf(buf)
            offset += length
        }
        return response
    }

    func execute(_ sql: String) {
        precondition(sqlite3_exec(db, sql, nil, nil, nil) == SQLITE_OK)
    }

    func flush() -> Data {
        var buf = sqlpipe_buf()
        precondition(sqlpipe_peer_flush(peer, &buf).code == 0)
        defer { sqlpipe_free_buf(buf) }
        return unpack(buf)
    }

    func count(_ table: String) -> Int {
        var stmt: OpaquePointer?
        precondition(sqlite3_prepare_v2(db, "SELECT count(*) FROM \(table)", -1, &stmt, nil) == SQLITE_OK)
        defer { sqlite3_finalize(stmt) }
        precondition(sqlite3_step(stmt) == SQLITE_ROW)
        return Int(sqlite3_column_int64(stmt, 0))
    }
}

/// The README's Swift quick start is the body of this test between the
/// markers; scripts/check-docs.py fails if the two differ.
final class QuickStartTests: XCTestCase {
    func testQuickStart() throws {
        let schema = """
            CREATE TABLE drafts(id INTEGER PRIMARY KEY, body TEXT);
            CREATE TABLE notices(id INTEGER PRIMARY KEY, body TEXT)
            """
        let server = ServerPeer(schema: schema)
        var outbox: [Data] = []
        var seen: [[SQLValue]] = []
        func send(_ data: Data) { outbox.append(data) }

        // quickstart:begin
        // A peer owns some tables and replicates the rest from the other side.
        let peer = try SyncPeer(dbPath: ":memory:", ownedTables: ["drafts"])
        try peer.execute(schema)

        // Subscribe on the database, not the channel: the watch sees what
        // this peer writes and what it replicates, however it arrives.
        let watch = try QueryWatch(peer: peer)
        _ = try watch.subscribe("SELECT body FROM notices ORDER BY id")

        // Transport is yours: `send` writes bytes to the other peer, and
        // whatever arrives from it goes to `receive`.
        func receive(_ data: Data) throws {
            let result = peer.handleMessage(data)
            if let response = result.response { send(response) }
            if result.hasChanges {
                for update in try watch.notify() { seen = update.rows }
            }
        }

        if let hello = peer.start() { send(hello) }  // on connect

        // Write to a table this peer owns, then flush to send the change.
        try peer.execute("INSERT INTO drafts VALUES (1, 'hello')")
        if let changes = peer.flush() { send(changes) }
        // quickstart:end

        func deliver() {
            for _ in 0..<64 {
                if outbox.isEmpty { return }
                let batch = outbox
                outbox = []
                for data in batch {
                    let reply = server.receive(data)
                    if !reply.isEmpty { try! receive(reply) }
                }
            }
            XCTFail("the exchange did not quiesce")
        }
        deliver()
        XCTAssertTrue(peer.isLive)
        if let changes = peer.flush() { send(changes) }
        deliver()
        XCTAssertEqual(server.count("drafts"), 1)

        // The server writes to a table it owns; the subscription sees it.
        server.execute("INSERT INTO notices VALUES (1, 'welcome')")
        try receive(server.flush())
        XCTAssertEqual(seen, [[.text("welcome")]])
        peer.close()
    }
}
