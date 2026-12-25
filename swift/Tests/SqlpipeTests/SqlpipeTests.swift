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

    func testTruthReplicaOffersTheProtocolVersionAsked() throws {
        let schema = "CREATE TABLE items(id INTEGER PRIMARY KEY, value TEXT)"
        let newest = try TruthReplica(dbPath: ":memory:", queueWhilePredicting: false)
        let older = try TruthReplica(dbPath: ":memory:", queueWhilePredicting: false,
                                     schemaPolicy: .adopt, protocolVersion: 7)
        try newest.execute(schema)
        try older.execute(schema)
        let at9 = try XCTUnwrap(newest.converge())
        let at7 = try XCTUnwrap(older.converge())
        // A round offered at protocol 7 carries no round id: eight bytes.
        XCTAssertEqual(at9.count - at7.count, 8)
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

    /// Master and replica, with each result the replica returns handed to
    /// `after` as the documented loop does: `hasChanges(in:)`, then notify.
    private func run(_ master: Master, _ replica: TruthReplica, _ first: Data,
                     after: (Data?) throws -> Void) throws {
        var toMaster = [first]
        for _ in 0..<32 {
            if toMaster.isEmpty { return }
            var next: [Data] = []
            for message in toMaster {
                for reply in messages(in: try master.handleMessage(message)) {
                    let response = replica.handleMessage(reply)
                    try after(response)
                    next += messages(in: response)
                }
            }
            toMaster = next
        }
        XCTFail("the exchange did not quiesce")
    }

    // One rule says when to notify a watch: when the result has changes. A
    // replica that adopts a schema writes no row, yet SELECT * over the
    // table now returns another column.
    func testAdoptedSchemaIsAChangeThatNotifiesAWatch() throws {
        let master = try Master(
            dbPath: ":memory:", schema: "CREATE TABLE t (id INTEGER PRIMARY KEY, a TEXT, b TEXT)")
        let replica = try TruthReplica(dbPath: ":memory:", queueWhilePredicting: false, schemaPolicy: .adopt)
        try replica.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, a TEXT)")
        let watch = try QueryWatch(replica: replica)
        let initial = try watch.subscribe("SELECT * FROM t")
        XCTAssertEqual(initial.columns.count, 2)

        var told: [[String]] = []
        func after(_ response: Data?) throws {
            if try TruthReplica.hasChanges(in: response) {
                for update in try watch.notify() { told.append(update.columns) }
            }
        }
        try run(master, replica, try XCTUnwrap(replica.hello()).dropLast(), after: after)
        // Adopting reset the replica to Init: a round brings it Live.
        try run(master, replica, try XCTUnwrap(replica.converge()).dropLast(), after: after)
        XCTAssertEqual(told.count, 1, "the new shape is told once: \(told)")
        XCTAssertEqual(told.first?.count, 3)
        XCTAssertEqual(replica.query("SELECT count(*) AS n FROM t")?.first?["n"] as? Int64, 0)
    }

    func testResyncThatFindsNothingReportsNothing() throws {
        let schema = "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)"
        let master = try Master(dbPath: ":memory:", schema: schema)
        try master.execute("INSERT INTO t VALUES (1, 'one'), (2, 'two')")
        let replica = try TruthReplica(dbPath: ":memory:", queueWhilePredicting: false)
        try replica.execute(schema)
        var changed = 0
        func after(_ response: Data?) throws {
            if try TruthReplica.hasChanges(in: response) { changed += 1 }
        }
        try run(master, replica, try XCTUnwrap(replica.converge()).dropLast(), after: after)
        XCTAssertGreaterThan(changed, 0, "the first round brings rows")
        changed = 0
        for _ in 0..<3 {
            try run(master, replica, try XCTUnwrap(replica.converge()).dropLast(), after: after)
        }
        XCTAssertEqual(changed, 0, "an identical resync reports nothing")
    }

    // A parent no message carries, there before the Master, and a child
    // that refers to it: the replica enforces foreign keys, holds every
    // other row, stays live, and rowsWithheld says what it lacks. Before,
    // it cleared every replicated row and stopped.
    func testWithheldParentIsCountedNotCleared() throws {
        let schema = "CREATE TABLE parent (id INTEGER PRIMARY KEY, v BLOB);" +
            "CREATE TABLE child (id INTEGER PRIMARY KEY, p INTEGER REFERENCES parent(id))"
        let big = 64 * 1024 * 1024 + 1024
        let master = try Master(dbPath: ":memory:", schema: schema +
            "; INSERT INTO parent VALUES (1, randomblob(\(big))), (2, x'02')" +
            "; INSERT INTO child VALUES (1, 1), (2, 2)")
        let replica = try TruthReplica(dbPath: ":memory:", queueWhilePredicting: false)
        try replica.execute(schema)
        try replica.execute("PRAGMA foreign_keys = ON")
        XCTAssertEqual(try replica.rowsWithheld, 0)
        try run(master, replica, try XCTUnwrap(replica.converge()).dropLast()) { _ in }
        XCTAssertEqual(replica.query("SELECT count(*) AS n FROM child")?.first?["n"] as? Int64, 2)
        XCTAssertEqual(replica.query("SELECT count(*) AS n FROM parent")?.first?["n"] as? Int64, 1)
        XCTAssertEqual(try replica.rowsWithheld, 1)
    }

    // One commit larger than a message reaches a replica at 9, which takes
    // no parts, through its share of the flush, and a replica at 10 that
    // shares the master with it still gets the commit as it was flushed.
    func testEachReplicaGetsTheShareForItsVersion() throws {
        let schema = "CREATE TABLE t (id INTEGER PRIMARY KEY, v BLOB)"
        let master = try Master(dbPath: ":memory:", schema: schema)
        var replicas: [(TruthReplica, UInt32)] = []
        for version: UInt32 in [9, 10] {
            let replica = try TruthReplica(dbPath: ":memory:", queueWhilePredicting: false,
                                           protocolVersion: version)
            try replica.execute(schema)
            try run(master, replica, try XCTUnwrap(replica.converge()).dropLast()) { _ in }
            replicas.append((replica, version))
        }
        let half = 40 * 1024 * 1024
        try master.execute("INSERT INTO t VALUES (1, randomblob(\(half))), (2, randomblob(\(half)))")
        let flushed = try master.flush()
        XCTAssertEqual(try shareForVersion(flushed, protocolVersion: 10), flushed)
        XCTAssertNotEqual(try shareForVersion(flushed, protocolVersion: 9), flushed)
        for (replica, version) in replicas {
            for message in messages(in: try shareForVersion(flushed, protocolVersion: version)) {
                for reply in messages(in: replica.handleMessage(message)) {
                    try run(master, replica, reply) { _ in }
                }
            }
            XCTAssertEqual(replica.query("SELECT count(*) AS n FROM t")?.first?["n"] as? Int64, 2,
                           "the replica at \(version)")
            XCTAssertEqual(try replica.rowsWithheld, 0)
        }
    }

    // A buffer shorter than its framing says is an error, not zeros.
    func testWireReadersFailVisiblyPastTheBuffer() throws {
        let short: [UInt8] = [1, 2, 3]
        try short.withUnsafeBufferPointer { bytes in
            var offset = 0
            XCTAssertThrowsError(try readU32(bytes, offset: &offset))
            XCTAssertThrowsError(try readU64(bytes, offset: &offset))
            XCTAssertEqual(offset, 0, "a failed read moves nothing")
            offset = 3
            XCTAssertThrowsError(try readU8(bytes, offset: &offset))
        }
        // [u32 msgs = 0][u32 changes = 1]["t"][op][no pk flags, no values]
        func result(op: UInt8) -> [UInt8] {
            [0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 116, op, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        }
        for op: UInt8 in [1, 2, 3, 4] {
            try result(op: op).withUnsafeBufferPointer { bytes in
                XCTAssertEqual(try decodeHandleResult(bytes).changeCount, 1)
            }
        }
        for op: UInt8 in [0, 5, 255] {
            try result(op: op).withUnsafeBufferPointer { bytes in
                XCTAssertThrowsError(try decodeHandleResult(bytes), "op \(op)")
            }
        }
        var truncated = result(op: 4)
        truncated.removeLast(5)
        try truncated.withUnsafeBufferPointer { bytes in
            XCTAssertThrowsError(try decodeHandleResult(bytes))
        }
    }

    // 🎯T128: a replica that holds part of the database, served through a
    // MasterView. The oracle is SQL on the master.
    func testScopedReplicaHoldsItsScope() throws {
        let schema = """
            CREATE TABLE customers (id INTEGER PRIMARY KEY, name TEXT, region TEXT);
            CREATE TABLE orders (id INTEGER PRIMARY KEY, customer_id INTEGER, total REAL);
            CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT);
            """
        let master = try Master(dbPath: ":memory:", schema: schema)
        try master.execute("""
            INSERT INTO customers VALUES (1, 'Ada', 'EU'), (2, 'Grace', 'US'), (3, 'Linus', 'EU');
            INSERT INTO orders VALUES (10, 1, 5.0), (11, 1, 6.5), (12, 2, 7.0), (13, 3, 8.0);
            INSERT INTO notes VALUES (1, 'public');
            """)
        let view = try MasterView(master: master)
        let replica = try TruthReplica(dbPath: ":memory:", queueWhilePredicting: false)
        try replica.execute(schema)

        func pump(_ first: [Data]) throws {
            var toMaster = first
            for _ in 0..<32 {
                if toMaster.isEmpty { return }
                var next: [Data] = []
                for message in toMaster {
                    for reply in messages(in: try view.handleMessage(message)) {
                        next += messages(in: replica.handleMessage(reply))
                    }
                }
                toMaster = next
            }
            XCTFail("replica and view did not quiesce")
        }
        func converge() throws {
            try pump([try XCTUnwrap(replica.converge()).dropLast()])
        }
        // Run sql on the master and hand the replica its share of the flush.
        func write(_ sql: String) throws {
            try master.execute(sql)
            var back: [Data] = []
            for message in messages(in: try view.filter(try master.flush())) {
                back += messages(in: replica.handleMessage(message))
            }
            try pump(back)
        }
        func ids(_ table: String) -> [Int64] {
            (replica.query("SELECT id FROM \(table) ORDER BY id") ?? []).compactMap { $0["id"] as? Int64 }
        }

        var scope = Scope()
        scope.where("customers", [.init("region", .eq, [.text("EU")])])
        scope.where("orders", follows: [.init("customer_id", parent: "customers")])
        XCTAssertFalse(view.scoped)
        try replica.setScope(scope)
        try converge()
        XCTAssertTrue(view.scoped)
        XCTAssertEqual(ids("customers"), [1, 3])
        XCTAssertEqual(ids("orders"), [10, 11, 13])
        XCTAssertEqual(ids("notes"), [])
        XCTAssertEqual(try replica.scope(), scope)

        // Live: a row enters by its parent, a row leaves, a row is written.
        try write("UPDATE customers SET region = 'EU' WHERE id = 2")
        XCTAssertEqual(ids("customers"), [1, 2, 3])
        XCTAssertEqual(ids("orders"), [10, 11, 12, 13])
        try write("UPDATE customers SET region = 'US' WHERE id = 1")
        XCTAssertEqual(ids("customers"), [2, 3])
        XCTAssertEqual(ids("orders"), [12, 13])
        try write("INSERT INTO orders VALUES (20, 3, 1.0), (21, 1, 2.0)")
        XCTAssertEqual(ids("orders"), [12, 13, 20])

        // The scope a query needs, derived on the replica's own schema.
        let derived = try replica.scopeOfQuery(
            "SELECT o.id FROM orders o JOIN customers c ON o.customer_id = c.id WHERE c.region = 'EU'")
        XCTAssertEqual(derived, scope)

        // The queries a replica holds data for, in place of a scope: the next
        // converge derives the scope from them.
        let query = "SELECT o.id FROM orders o JOIN customers c ON o.customer_id = c.id WHERE c.region = 'EU'"
        try replica.setScope(nil)
        try replica.setScopeQueries([query])
        try converge()
        XCTAssertEqual(try replica.scope(), scope)
        XCTAssertEqual(ids("customers"), [2, 3])
        XCTAssertEqual(ids("orders"), [12, 13, 20])
        XCTAssertThrowsError(try replica.setScopeQueries(["SELECT * FROM nowhere"]))
        XCTAssertEqual(try replica.scope(), scope, "a refused query changes nothing")

        // One way to subscribe: a watch on the replica's database sees what
        // replication writes to it.
        let watch = try QueryWatch(replica: replica)
        let initial = try watch.subscribe("SELECT count(*) AS n FROM orders")
        XCTAssertEqual(initial.rows, [[.integer(3)]])
        try write("INSERT INTO orders VALUES (30, 3, 1.0)")
        let updates = try watch.notify()
        XCTAssertEqual(updates.map(\.rows), [[[.integer(4)]]])

        // nil goes back to everything.
        try replica.setScope(nil)
        try converge()
        XCTAssertEqual(ids("customers"), [1, 2, 3])
        XCTAssertEqual(ids("notes"), [1])
        XCTAssertNil(try replica.scope())

        // A server-side limit bounds whatever is asked for.
        var limit = Scope()
        limit.where("orders", [.init("total", .gt, [.real(6.0)])])
        limit.whole("customers")
        let limited = try MasterView(master: master, limit: limit)
        let second = try TruthReplica(dbPath: ":memory:", queueWhilePredicting: false)
        try second.execute(schema)
        var pending = [try XCTUnwrap(second.converge()).dropLast()]
        for _ in 0..<32 where !pending.isEmpty {
            var next: [Data] = []
            for message in pending {
                for reply in messages(in: try limited.handleMessage(message)) {
                    next += messages(in: second.handleMessage(reply))
                }
            }
            pending = next
        }
        XCTAssertEqual((second.query("SELECT id FROM orders ORDER BY id") ?? []).compactMap { $0["id"] as? Int64 },
                       [11, 12, 13])
        XCTAssertEqual(second.query("SELECT count(*) AS n FROM notes")?.first?["n"] as? Int64, 0)
    }

    func testScopeJSONRoundTrips() throws {
        var scope = Scope()
        scope.where("t", [
            .init("a", .isIn, [.integer(-7), .real(2.5), .real(3), .text("it's"), .blob(Data([0, 255]))]),
            .init("b", .isNotNull),
            .init("c", .ge, [.integer(9_007_199_254_740_993)]),
        ], follows: [.init("p", parent: "u")])
        scope.whole("u")
        let json = try scope.json()
        XCTAssertEqual(try Scope(json: Data(json.utf8)), scope)
        XCTAssertTrue(json.contains(#""int":"9007199254740993""#), json)
        XCTAssertTrue(json.contains(#""real":3"#), json)
        // What the native side writes by hand-written rules: lists may be absent.
        let hand = try Scope(json: Data(#"{"tables":[{"table":"t","any_of":[{}]}]}"#.utf8))
        XCTAssertEqual(hand.tables[0].anyOf[0], Scope.Clause())
        var bad = Scope()
        bad.where("t", [.init("a", .eq, [.null])])
        XCTAssertThrowsError(try bad.json())
        XCTAssertThrowsError(try Scope(json: Data(#"{"tables":[{"table":"t","any_of":[{"terms":[{"column":"a","op":"like"}]}]}]}"#.utf8)))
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

    // The same rule through SyncPeer, as the quick start writes it: notify
    // when `result.hasChanges`. The server's table has a column the client's
    // lacks; the client adopts it, and no row is written.
    func testPeerAdoptingASchemaHasChangesAndNotifiesAWatch() throws {
        let client = try SyncPeer(dbPath: ":memory:", ownedTables: ["client_items"], schemaPolicy: .adopt)
        defer { client.close() }
        try client.execute("CREATE TABLE client_items(id INTEGER PRIMARY KEY, value TEXT); CREATE TABLE server_items(id INTEGER PRIMARY KEY, value TEXT)")
        var db: OpaquePointer?
        XCTAssertEqual(sqlite3_open(":memory:", &db), SQLITE_OK)
        defer { sqlite3_close(db) }
        XCTAssertEqual(sqlite3_exec(db, "CREATE TABLE client_items(id INTEGER PRIMARY KEY, value TEXT); CREATE TABLE server_items(id INTEGER PRIMARY KEY, value TEXT, extra TEXT)", nil, nil, nil), SQLITE_OK)
        var config = sqlpipe_peer_config()
        config.approve_ownership = { _, _, _ in 1 }
        var server: OpaquePointer?
        XCTAssertEqual(sqlpipe_peer_new(db, config, &server).code, 0)
        defer { sqlpipe_peer_free(server) }

        let watch = try QueryWatch(peer: client)
        let initial = try watch.subscribe("SELECT * FROM server_items")
        XCTAssertEqual(initial.columns.count, 2)
        var told: [[String]] = []

        func send(_ initial: Data?) throws {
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
                // The documented loop: notify when the result has changes.
                let result = client.handleMessage(response)
                if result.hasChanges {
                    for update in try watch.notify() { told.append(update.columns) }
                }
                pending = result.response
            }
            XCTFail("the exchange did not quiesce")
        }
        try send(client.start())
        XCTAssertEqual(client.query("SELECT count(*) AS n FROM pragma_table_info('server_items')")?.first?["n"] as? Int64, 3)
        XCTAssertEqual(told.count, 1, "the new shape is told once: \(told)")
        XCTAssertEqual(told.first?.count, 3)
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

    // A schema change never stops flush() or leaves a Live replica with
    // other rows (T155.1). The C++ suite has every kind of change; this is
    // that they reach a Swift caller.
    func testSchemaChangesBetweenFlushesReachAnAdoptingReplica() throws {
        let master = try Master(dbPath: ":memory:", schema: "CREATE TABLE t (id INTEGER PRIMARY KEY, a TEXT, b TEXT)")
        let replica = try TruthReplica(dbPath: ":memory:", queueWhilePredicting: false, schemaPolicy: .adopt)
        for _ in 0..<2 {
            try run(master, replica, try XCTUnwrap(replica.converge()).dropLast()) { _ in }
        }
        for change in [
            "INSERT INTO t VALUES (1, 'a', 'b'); DELETE FROM t; INSERT INTO t VALUES (2, 'x', 'y'); ALTER TABLE t DROP COLUMN b",
            "DROP TABLE t; CREATE TABLE t (id INTEGER PRIMARY KEY, a TEXT); INSERT INTO t VALUES (7, 'new')",
        ] {
            try master.execute(change)
            for message in messages(in: try master.flush()) {
                for up in messages(in: replica.handleMessage(message)) {
                    try run(master, replica, up) { _ in }
                }
            }
            let rows = try XCTUnwrap(replica.query("SELECT * FROM t"))
            XCTAssertEqual(rows.count, 1)
            XCTAssertEqual(rows.first?.count, 2)
        }
        XCTAssertEqual(replica.query("SELECT a FROM t")?.first?["a"] as? String, "new")

        // The same under the replica: the next message finds it.
        try replica.execute("DROP TABLE t; CREATE TABLE t (id INTEGER PRIMARY KEY, a TEXT)")
        try master.execute("INSERT INTO t VALUES (8, 'more')")
        for message in messages(in: try master.flush()) {
            for up in messages(in: replica.handleMessage(message)) {
                try run(master, replica, up) { _ in }
            }
        }
        XCTAssertEqual(replica.query("SELECT a FROM t")?.count, 2)
    }

    /// The scenario every binding runs for time in a subscribed query, on a
    /// clock moved by hand (go/sqlpipe/testdata/granular-time.json).
    func testGranularTimeScenario() throws {
        struct Step: Decodable {
            let `do`: String
            let sql: String?
            let `as`: String?
            let ms: Int64?
            let rows: [[String]]?
            let told: [String: [[String]]]?
        }
        struct Scenario: Decodable { let steps: [Step] }
        var root = URL(fileURLWithPath: #filePath)
        for _ in 0..<4 { root.deleteLastPathComponent() }
        let file = root.appendingPathComponent("go/sqlpipe/testdata/granular-time.json")
        let steps = try JSONDecoder().decode(Scenario.self, from: Data(contentsOf: file)).steps
        XCTAssertFalse(steps.isEmpty)

        func text(_ rows: [[SQLValue]]) -> [[String]] {
            rows.map { $0.map { value in
                switch value {
                case .integer(let n): return String(n)
                case .text(let s): return s
                default: return "\(value)"
                }
            } }
        }
        func date(_ ms: Int64) -> Date { Date(timeIntervalSince1970: Double(ms) / 1000) }

        var db: OpaquePointer?
        XCTAssertEqual(sqlite3_open(":memory:", &db), SQLITE_OK)
        defer { sqlite3_close(db) }
        do {
            let watch = try QueryWatch(db: db!)
            var names: [UInt64: String] = [:]
            func told(_ results: [QueryResult]) -> [String: [[String]]] {
                Dictionary(uniqueKeysWithValues: results.map { (names[$0.id] ?? "?", text($0.rows)) })
            }
            for (i, step) in steps.enumerated() {
                let at = "step \(i): \(step)"
                switch step.do {
                case "exec":
                    XCTAssertEqual(sqlite3_exec(db, step.sql, nil, nil, nil), SQLITE_OK, at)
                case "set":
                    try watch.setTime(date(step.ms!))
                case "set refused":
                    XCTAssertThrowsError(try watch.setTime(date(step.ms!)), at) { error in
                        XCTAssertTrue("\(error)".contains("1678 to 2261"), "\(error)")
                    }
                case "clear":
                    try watch.clearTime()
                case "refused":
                    XCTAssertThrowsError(try watch.subscribe(step.sql!), at) { error in
                        XCTAssertTrue("\(error)".contains("sqlpipe_now"), "\(error)")
                    }
                case "subscribe":
                    let result = try watch.subscribe(step.sql!)
                    names[result.id] = step.as
                    XCTAssertEqual(text(result.rows), step.rows, at)
                case "notify":
                    XCTAssertEqual(told(try watch.notify()), step.told, at)
                case "tick":
                    XCTAssertEqual(told(try watch.tick()), step.told, at)
                case "next":
                    XCTAssertEqual(try watch.nextTimeBoundary(), step.ms.map(date), at)
                case "next past":
                    XCTAssertLessThanOrEqual(try XCTUnwrap(try watch.nextTimeBoundary()), Date(), at)
                default:
                    XCTFail("no way to do \(at)")
                }
            }
            // What a Date can be and a time cannot.
            for seconds in [Double.nan, .infinity, -.infinity, 1e300] {
                XCTAssertThrowsError(try watch.setTime(Date(timeIntervalSince1970: seconds)))
            }
            // Part of a millisecond is dropped, as in every binding: at the
            // last one the range has, and before the first.
            XCTAssertNoThrow(try watch.setTime(Date(timeIntervalSince1970: 9_214_646_399.9996)))
            XCTAssertThrowsError(try watch.setTime(Date(timeIntervalSince1970: -9_214_560_000.0004)))
        }
    }


    /// Shared scenario test for the content-addressed blob store
    /// (go/sqlpipe/testdata/blob-store.json), plus Swift streaming and
    /// SyncPeer / TruthReplica lifetime checks.
    func testBlobStoreScenarioAndLifetimes() throws {
        struct PayloadSpec: Decodable {
            let kind: String
            let text: String?
            let len: Int?
            let mul: UInt64?
            let add: UInt64?
        }
        struct Step: Decodable {
            let `do`: String
            let payload: String?
            let sha: String?
            let status: String?
            let size: Int64?
            let chunks_have: Int64?
            let chunks_total: Int64?
            let bytes_have: Int64?
            let step: Int?
            let sql: String?
            let keep: [String]?
            let deleted: UInt64?
            let first_bytes: Int?
            let error_contains: String?
        }
        struct Scenario: Decodable {
            let payloads: [String: PayloadSpec]
            let steps: [Step]
        }

        var root = URL(fileURLWithPath: #filePath)
        for _ in 0..<4 { root.deleteLastPathComponent() }
        let file = root.appendingPathComponent("go/sqlpipe/testdata/blob-store.json")
        let scenario = try JSONDecoder().decode(Scenario.self, from: Data(contentsOf: file))
        XCTAssertFalse(scenario.steps.isEmpty)

        var payloads: [String: Data] = [:]
        for (name, spec) in scenario.payloads {
            if spec.kind == "text" {
                payloads[name] = Data((spec.text ?? "").utf8)
            } else {
                let len = spec.len ?? 0
                let mul = spec.mul ?? 1
                let add = spec.add ?? 0
                var bytes = [UInt8](repeating: 0, count: len)
                for i in 0..<len {
                    bytes[i] = UInt8((UInt64(i) &* mul &+ add) & 0xff)
                }
                payloads[name] = Data(bytes)
            }
        }

        func statusName(_ s: BlobStatus) -> String {
            switch s {
            case .absent: return "absent"
            case .partial: return "partial"
            case .complete: return "complete"
            }
        }

        let ddl = try blobTablesSQL()
        let peer = try SyncPeer(dbPath: ":memory:", ownedTables: ["sqlpipe_blob", "sqlpipe_blob_chunk"])
        defer { peer.close() }

        for (i, step) in scenario.steps.enumerated() {
            let at = "step \(i): \(step.do)"
            switch step.do {
            case "init":
                try peer.execute(ddl)
                try peer.execute("PRAGMA foreign_keys = ON")
            case "state":
                let info = try peer.blobState(step.sha!)
                XCTAssertEqual(statusName(info.status), step.status, at)
                XCTAssertEqual(info.size, step.size, at)
                XCTAssertEqual(info.chunksHave, step.chunks_have, at)
                XCTAssertEqual(info.chunksTotal, step.chunks_total, at)
                XCTAssertEqual(info.bytesHave, step.bytes_have, at)
            case "open_refused":
                XCTAssertThrowsError(try peer.openBlob(step.sha!), at) { error in
                    XCTAssertTrue("\(error.localizedDescription)".contains(step.error_contains!), "\(at): \(error)")
                }
            case "put":
                let sha = try peer.putBlob(payloads[step.payload!]!)
                XCTAssertEqual(sha, step.sha, at)
            case "put_stream":
                let data = payloads[step.payload!]!
                let chunkStep = step.step!
                var pos = 0
                let sha = try peer.putBlob { maxLen in
                    if pos >= data.count { return Data() }
                    let n = min(maxLen, chunkStep, data.count - pos)
                    let slice = data.subdata(in: pos..<(pos + n))
                    pos += n
                    return slice
                }
                XCTAssertEqual(sha, step.sha, at)
            case "read_verify":
                let want = payloads[step.payload!]!
                let reader = try peer.openBlob(step.sha!)
                XCTAssertEqual(reader.size, Int64(want.count), at)
                XCTAssertEqual(reader.sha256, step.sha, at)
                var got = Data()
                while true {
                    let chunk = try reader.read(maxLength: step.step!)
                    if chunk.isEmpty { break }
                    got.append(chunk)
                }
                XCTAssertEqual(got, want, at)
                reader.close()
                reader.close()
            case "exec":
                try peer.execute(step.sql!)
            case "read_fails":
                let reader = try peer.openBlob(step.sha!)
                defer { reader.close() }
                var caught: Error?
                do {
                    while !(try reader.read(maxLength: step.step!)).isEmpty {}
                } catch {
                    caught = error
                }
                XCTAssertNotNil(caught, at)
                XCTAssertTrue("\(caught?.localizedDescription ?? "")".contains(step.error_contains!), "\(at): \(String(describing: caught))")
            case "open_read_delete_read_fails":
                let reader = try peer.openBlob(step.sha!)
                defer { reader.close() }
                let first = try reader.read(maxLength: step.first_bytes!)
                XCTAssertEqual(first.count, step.first_bytes!, at)
                try peer.execute(step.sql!)
                XCTAssertThrowsError(try reader.readAll(), at) { error in
                    XCTAssertTrue("\(error.localizedDescription)".contains(step.error_contains!), "\(at): \(error)")
                }
            case "gc":
                let deleted = try peer.garbageCollect(keeping: step.keep!)
                XCTAssertEqual(deleted, step.deleted, at)
            case "close_stream_mid_read":
                let reader = try peer.openBlob(step.sha!)
                let first = try reader.read(maxLength: step.first_bytes!)
                XCTAssertEqual(first.count, step.first_bytes!, at)
                reader.close()
                reader.close()
                XCTAssertThrowsError(try reader.read(maxLength: 64), at)
            case "close_db_before_read":
                var reader: BlobReader!
                do {
                    let temp = try SyncPeer(dbPath: ":memory:", ownedTables: ["sqlpipe_blob", "sqlpipe_blob_chunk"])
                    try temp.execute(ddl)
                    let sha = try temp.putBlob(payloads[step.payload!]!)
                    XCTAssertEqual(sha, step.sha, at)
                    reader = try temp.openBlob(sha)
                    temp.close()
                }
                XCTAssertThrowsError(try reader.read(maxLength: 64), at) { error in
                    XCTAssertTrue("\(error.localizedDescription)".contains(step.error_contains!), "\(at): \(error)")
                }
                reader.close()
            case "close_db_mid_read":
                var reader: BlobReader!
                do {
                    let temp = try TruthReplica(dbPath: ":memory:", queueWhilePredicting: false)
                    try temp.execute(ddl)
                    let sha = try temp.putBlob(payloads[step.payload!]!)
                    XCTAssertEqual(sha, step.sha, at)
                    reader = try temp.openBlob(sha)
                    let first = try reader.read(maxLength: step.first_bytes!)
                    XCTAssertEqual(first.count, step.first_bytes!, at)
                    temp.close()
                }
                XCTAssertThrowsError(try reader.read(maxLength: 4096), at) { error in
                    XCTAssertTrue("\(error.localizedDescription)".contains(step.error_contains!), "\(at): \(error)")
                }
                reader.close()
            default:
                XCTFail("unhandled scenario step: \(at)")
            }
        }

        // Stream outliving implicit deinit of SyncPeer (without explicit close()).
        var leakedReader: BlobReader!
        do {
            let ephemeral = try SyncPeer(dbPath: ":memory:", ownedTables: ["sqlpipe_blob", "sqlpipe_blob_chunk"])
            try ephemeral.execute(ddl)
            let sha = try ephemeral.putBlob(payloads["multi"]!)
            leakedReader = try ephemeral.openBlob(sha)
            _ = try leakedReader.read(maxLength: 2048)
            // ephemeral deallocates here and calls sqlite3_close.
        }
        XCTAssertThrowsError(try leakedReader.read(maxLength: 2048)) { error in
            XCTAssertTrue("\(error.localizedDescription)".contains("closed"), "\(error)")
        }
        leakedReader.close()
    }
}
