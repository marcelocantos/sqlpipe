// SPDX-License-Identifier: Apache-2.0
import XCTest
import Foundation
import CSqlpipe
@testable import Sqlpipe

private final class Logs: @unchecked Sendable {
    var messages: [String] = []
}

final class SqlpipeTests: XCTestCase {
    func testPeerLogContextsAreIndependent() throws {
        let a = Logs(), b = Logs()
        let first = try SyncPeer(dbPath: ":memory:", ownedTables: ["a"], logHandler: { _, text in a.messages.append(text) })
        let second = try SyncPeer(dbPath: ":memory:", ownedTables: ["b"], logHandler: { _, text in b.messages.append(text) })
        defer { first.close(); second.close() }
        XCTAssertFalse(a.messages.isEmpty)
        XCTAssertFalse(b.messages.isEmpty)
        let beforeA = a.messages.count, beforeB = b.messages.count
        first.reset()
        XCTAssertGreaterThan(a.messages.count, beforeA)
        XCTAssertEqual(b.messages.count, beforeB)
        second.close()
        let afterClose = a.messages.count
        first.reset()
        XCTAssertGreaterThan(a.messages.count, afterClose)
    }

    /// The messages in a packed reply: `[u32 count]` then, for each, the
    /// length-prefixed message followed by one delivery byte. Anything
    /// after the messages (changes, subscription results) is ignored.
    private func messages(in packed: Data?) -> [Data] {
        guard let packed, packed.count >= 4 else { return [] }
        let bytes = [UInt8](packed)
        func u32(_ at: Int) -> Int {
            Int(bytes[at]) | Int(bytes[at + 1]) << 8 | Int(bytes[at + 2]) << 16 | Int(bytes[at + 3]) << 24
        }
        var out: [Data] = []
        var pos = 4
        for _ in 0..<u32(0) {
            let n = u32(pos) + 4
            out.append(Data(bytes[pos..<pos + n]))
            pos += n + 1
        }
        return out
    }

    func testTruthReplicaConvergesWithoutHello() throws {
        let schema = "CREATE TABLE items(id INTEGER PRIMARY KEY, value TEXT)"
        var db: OpaquePointer?
        XCTAssertEqual(sqlite3_open(":memory:", &db), SQLITE_OK)
        defer { sqlite3_close(db) }
        XCTAssertEqual(sqlite3_exec(db, schema + "; INSERT INTO items VALUES (1, 'a'), (2, 'b')", nil, nil, nil), SQLITE_OK)
        var master: OpaquePointer?
        XCTAssertEqual(sqlpipe_master_new(db, sqlpipe_master_config(), &master).code, 0)
        defer { sqlpipe_master_free(master) }

        let replica = try TruthReplica(dbPath: ":memory:", queueWhilePredicting: false)
        try replica.execute(schema)

        // Hand each message to the master, and the master's answers to the
        // replica, until neither has more to say.
        func pump(_ first: Data) throws {
            var toMaster = [first]
            for _ in 0..<32 {
                if toMaster.isEmpty { return }
                var next: [Data] = []
                for message in toMaster {
                    var buf = sqlpipe_buf()
                    let error = message.withUnsafeBytes { raw in
                        sqlpipe_master_handle_message(master, raw.bindMemory(to: UInt8.self).baseAddress, message.count, &buf)
                    }
                    XCTAssertEqual(error.code, 0)
                    if error.code != 0 { sqlpipe_free_error(error); throw SqlpipeError.closed }
                    defer { sqlpipe_free_buf(buf) }
                    let replies = buf.data == nil ? nil : Data(bytes: buf.data!, count: buf.len)
                    for reply in messages(in: replies) {
                        next += messages(in: replica.handleMessage(reply))
                    }
                }
                toMaster = next
            }
            XCTFail("converge did not quiesce")
        }
        // converge() returns the message followed by its delivery byte.
        func converge() throws -> Data {
            let probe = try XCTUnwrap(replica.converge())
            return probe.dropLast()
        }

        // No hello first: converge alone brings the rows over.
        try pump(converge())
        XCTAssertEqual(replica.query("SELECT count(*) AS n FROM items")?.first?["n"] as? Int64, 2)

        // A row lost on the replica is found by the next converge.
        try replica.execute("DELETE FROM items WHERE id = 1")
        try pump(converge())
        XCTAssertEqual(replica.query("SELECT value FROM items WHERE id = 1")?.first?["value"] as? String, "a")
    }

    func testPeerHandshakeAndLiveInsert() throws {
        let schema = "CREATE TABLE client_items(id INTEGER PRIMARY KEY, value TEXT); CREATE TABLE server_items(id INTEGER PRIMARY KEY, value TEXT)"
        let client = try SyncPeer(dbPath: ":memory:", ownedTables: ["client_items"])
        defer { client.close() }
        try client.execute(schema)
        var db: OpaquePointer?
        XCTAssertEqual(sqlite3_open(":memory:", &db), SQLITE_OK)
        defer { sqlite3_close(db) }
        XCTAssertEqual(sqlite3_exec(db, schema, nil, nil, nil), SQLITE_OK)
        var config = sqlpipe_peer_config()
        config.approve_ownership = { _, _, _ in 1 }
        var server: OpaquePointer?
        let err = sqlpipe_peer_new(db, config, &server)
        XCTAssertEqual(err.code, 0)
        defer { sqlpipe_peer_free(server) }

        func exchange(_ initial: Data?) throws {
            var pending = initial
            for _ in 0..<32 {
                guard let data = pending, !data.isEmpty else { return }
                var response = Data()
                var offset = 0
                while offset < data.count {
                    let length = data.withUnsafeBytes { Int($0.loadUnaligned(fromByteOffset: offset, as: UInt32.self).littleEndian) } + 4
                    var buf = sqlpipe_buf()
                    let error = data.withUnsafeBytes { raw in
                        sqlpipe_peer_handle_message(server, raw.baseAddress!.advanced(by: offset).assumingMemoryBound(to: UInt8.self), length, &buf)
                    }
                    XCTAssertEqual(error.code, 0)
                    if error.code != 0 { sqlpipe_free_error(error); throw SqlpipeError.closed }
                    defer { sqlpipe_free_buf(buf) }
                    let packed = Data(bytes: buf.data!, count: buf.len)
                    let count = packed.withUnsafeBytes { $0.loadUnaligned(as: UInt32.self).littleEndian }
                    var pos = 4
                    for _ in 0..<count {
                        let n = packed.withUnsafeBytes { Int($0.loadUnaligned(fromByteOffset: pos, as: UInt32.self).littleEndian) } + 4
                        response.append(packed[pos..<pos+n]); pos += n+1
                    }
                    offset += length
                }
                pending = client.handleMessage(response).response
            }
            XCTFail("handshake did not quiesce")
        }
        try exchange(client.start())
        XCTAssertTrue(client.isLive)
        try client.execute("INSERT INTO client_items VALUES(1, 'hello')")
        try exchange(client.flush())
        var stmt: OpaquePointer?
        XCTAssertEqual(sqlite3_prepare_v2(db, "SELECT value FROM client_items WHERE id=1", -1, &stmt, nil), SQLITE_OK)
        defer { sqlite3_finalize(stmt) }
        XCTAssertEqual(sqlite3_step(stmt), SQLITE_ROW)
        XCTAssertEqual(String(cString: sqlite3_column_text(stmt, 0)), "hello")
    }

    func testExplainSqldeepObjectProjection() throws {
        let peer = try SyncPeer(dbPath: ":memory:", ownedTables: ["items"])
        defer { peer.close() }
        try peer.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)")
        try peer.execute("INSERT INTO items VALUES (1, 'Widget')")
        let projection = """
            WITH visible_items AS MATERIALIZED (
                SELECT id, name FROM items WHERE id > 0
            )
            SELECT {items: SELECT {item.id, item.name} FROM visible_items AS item}
            """
        let rows = peer.query(projection)
        XCTAssertEqual(rows?.count, 1)
        let plan = peer.query("EXPLAIN QUERY PLAN " + projection)
        XCTAssertFalse(plan?.isEmpty ?? true)
        XCTAssertFalse((plan?.first?["detail"] as? String ?? "").isEmpty)
        let bytecode = peer.query("EXPLAIN " + projection)
        XCTAssertEqual(bytecode?.first?["opcode"] as? String != nil, true)
        XCTAssertFalse(bytecode?.isEmpty ?? true)
    }
}
