// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0
#include <doctest.h>
#include <sqlpipe.h>

#include <sqlite3.h>

#include <optional>

using namespace sqlpipe;

namespace {

struct DB {
    sqlite3* db = nullptr;
    DB() { sqlite3_open(":memory:", &db); }
    ~DB() { if (db) sqlite3_close(db); }
    void exec(const char* sql) {
        char* err = nullptr;
        int rc = sqlite3_exec(db, sql, nullptr, nullptr, &err);
        if (rc != SQLITE_OK) {
            std::string msg = err ? err : "error";
            sqlite3_free(err);
            throw std::runtime_error(msg);
        }
    }
    int count(const char* table) {
        std::string sql = std::string("SELECT COUNT(*) FROM ") + table;
        sqlite3_stmt* stmt = nullptr;
        sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, nullptr);
        sqlite3_step(stmt);
        int n = sqlite3_column_int(stmt, 0);
        sqlite3_finalize(stmt);
        return n;
    }
    std::string query_val(const char* sql) {
        sqlite3_stmt* stmt = nullptr;
        sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr);
        std::string result;
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            auto* text = reinterpret_cast<const char*>(
                sqlite3_column_text(stmt, 0));
            if (text) result = text;
        }
        sqlite3_finalize(stmt);
        return result;
    }
};

// Deliver all PeerOutMessages from one peer to another, returning aggregated result.
PeerHandleResult deliver(const std::vector<PeerOutMessage>& msgs, Peer& handler) {
    PeerHandleResult result;
    for (const auto& m : msgs) {
        auto resp = handler.handle_message(m.msg);
        result.messages.insert(result.messages.end(),
                               resp.messages.begin(), resp.messages.end());
        result.changes.insert(result.changes.end(),
                              resp.changes.begin(), resp.changes.end());
    }
    return result;
}

// Exchange messages between two peers until no more messages are produced.
void exchange(Peer& a, Peer& b, const std::vector<PeerOutMessage>& initial) {
    auto msgs = initial;
    while (!msgs.empty()) {
        // Deliver to b, collect responses.
        auto resp_b = deliver(msgs, b);
        // Deliver b's responses to a.
        msgs.clear();
        if (!resp_b.messages.empty()) {
            auto resp_a = deliver(resp_b.messages, a);
            msgs = std::move(resp_a.messages);
        }
    }
}

} // namespace

TEST_CASE("peer: client start produces hello with owned_tables") {
    DB d;
    d.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");
    d.exec("CREATE TABLE t2 (id INTEGER PRIMARY KEY, val TEXT)");

    PeerConfig cfg;
    cfg.approve_any_ownership = true;  // the tests own both ends
    cfg.owned_tables = {"t1"};
    Peer client(d.db, cfg);

    auto msgs = client.start();
    REQUIRE(msgs.size() == 1);
    CHECK(msgs[0].msg.sender_role == SenderRole::AsReplica);
    auto& hello = std::get<HelloMsg>(msgs[0].msg.payload);
    CHECK(hello.owned_tables == std::set<std::string>{"t1"});
    CHECK(client.state() == Peer::State::Negotiating);
}

TEST_CASE("peer: server rejects start()") {
    DB d;
    PeerConfig cfg;
    cfg.approve_any_ownership = true;  // the tests own both ends
    cfg.role = PeerRole::Server;
    cfg.approve_ownership = [](const std::set<std::string>&) { return true; };
    Peer server(d.db, cfg);

    CHECK_THROWS_AS(server.start(), Error);
}

TEST_CASE("peer: fresh handshake both sides go live") {
    DB client_db, server_db;
    const char* schema =
        "CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT);"
        "CREATE TABLE t2 (id INTEGER PRIMARY KEY, val TEXT)";
    client_db.exec(schema);
    server_db.exec(schema);

    PeerConfig client_cfg;
    client_cfg.approve_any_ownership = true;  // the tests own both ends
    client_cfg.owned_tables = {"t1"};
    Peer client(client_db.db, client_cfg);

    PeerConfig server_cfg;
    server_cfg.approve_any_ownership = true;  // the tests own both ends
    server_cfg.role = PeerRole::Server;
    server_cfg.approve_ownership = [](const std::set<std::string>& t) {
        return t == std::set<std::string>{"t1"};
    };
    Peer server(server_db.db, server_cfg);

    auto initial = client.start();
    exchange(client, server, initial);

    CHECK(client.state() == Peer::State::Live);
    CHECK(server.state() == Peer::State::Live);
    CHECK(client.owned_tables() == std::set<std::string>{"t1"});
    CHECK(client.remote_tables() == std::set<std::string>{"t2"});
    CHECK(server.owned_tables() == std::set<std::string>{"t2"});
    CHECK(server.remote_tables() == std::set<std::string>{"t1"});
}

TEST_CASE("peer: ownership rejection") {
    DB client_db, server_db;
    const char* schema =
        "CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)";
    client_db.exec(schema);
    server_db.exec(schema);

    PeerConfig client_cfg;
    client_cfg.approve_any_ownership = true;  // the tests own both ends
    client_cfg.owned_tables = {"t1"};
    Peer client(client_db.db, client_cfg);

    PeerConfig server_cfg;
    server_cfg.approve_any_ownership = true;  // the tests own both ends
    server_cfg.role = PeerRole::Server;
    server_cfg.approve_ownership = [](const std::set<std::string>&) {
        return false;
    };
    Peer server(server_db.db, server_cfg);

    auto initial = client.start();
    auto resp = deliver(initial, server);

    CHECK(server.state() == Peer::State::Error);
    REQUIRE(!resp.messages.empty());
    auto* err = std::get_if<ErrorMsg>(&resp.messages[0].msg.payload);
    REQUIRE(err != nullptr);
    CHECK(err->code == ErrorCode::OwnershipRejected);
}

TEST_CASE("peer: client-owned table live streaming") {
    DB client_db, server_db;
    const char* schema =
        "CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT);"
        "CREATE TABLE t2 (id INTEGER PRIMARY KEY, val TEXT)";
    client_db.exec(schema);
    server_db.exec(schema);

    PeerConfig client_cfg;
    client_cfg.approve_any_ownership = true;  // the tests own both ends
    client_cfg.owned_tables = {"t1"};
    Peer client(client_db.db, client_cfg);

    PeerConfig server_cfg;
    server_cfg.approve_any_ownership = true;  // the tests own both ends
    server_cfg.role = PeerRole::Server;
    server_cfg.approve_ownership = [](const std::set<std::string>&) {
        return true;
    };
    Peer server(server_db.db, server_cfg);

    auto initial = client.start();
    exchange(client, server, initial);

    // Client writes to t1 (its owned table).
    client_db.exec("INSERT INTO t1 VALUES (1, 'hello')");
    auto flush_msgs = client.flush();
    REQUIRE(!flush_msgs.empty());

    auto result = deliver(flush_msgs, server);
    // Server should see the change event.
    REQUIRE(!result.changes.empty());
    CHECK(result.changes[0].table == "t1");
    CHECK(result.changes[0].op == OpType::Insert);

    // Server's DB should have the row.
    CHECK(server_db.count("t1") == 1);
    CHECK(server_db.query_val("SELECT val FROM t1 WHERE id=1") == "hello");
}

TEST_CASE("peer: server-owned table live streaming") {
    DB client_db, server_db;
    const char* schema =
        "CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT);"
        "CREATE TABLE t2 (id INTEGER PRIMARY KEY, val TEXT)";
    client_db.exec(schema);
    server_db.exec(schema);

    PeerConfig client_cfg;
    client_cfg.approve_any_ownership = true;  // the tests own both ends
    client_cfg.owned_tables = {"t1"};
    Peer client(client_db.db, client_cfg);

    PeerConfig server_cfg;
    server_cfg.approve_any_ownership = true;  // the tests own both ends
    server_cfg.role = PeerRole::Server;
    server_cfg.approve_ownership = [](const std::set<std::string>&) {
        return true;
    };
    Peer server(server_db.db, server_cfg);

    auto initial = client.start();
    exchange(client, server, initial);

    // Server writes to t2 (its owned table).
    server_db.exec("INSERT INTO t2 VALUES (1, 'world')");
    auto flush_msgs = server.flush();
    REQUIRE(!flush_msgs.empty());

    auto result = deliver(flush_msgs, client);
    REQUIRE(!result.changes.empty());
    CHECK(result.changes[0].table == "t2");
    CHECK(result.changes[0].op == OpType::Insert);

    CHECK(client_db.count("t2") == 1);
    CHECK(client_db.query_val("SELECT val FROM t2 WHERE id=1") == "world");
}

TEST_CASE("peer: bidirectional live streaming") {
    DB client_db, server_db;
    const char* schema =
        "CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT);"
        "CREATE TABLE t2 (id INTEGER PRIMARY KEY, val TEXT)";
    client_db.exec(schema);
    server_db.exec(schema);

    PeerConfig client_cfg;
    client_cfg.approve_any_ownership = true;  // the tests own both ends
    client_cfg.owned_tables = {"t1"};
    Peer client(client_db.db, client_cfg);

    PeerConfig server_cfg;
    server_cfg.approve_any_ownership = true;  // the tests own both ends
    server_cfg.role = PeerRole::Server;
    server_cfg.approve_ownership = [](const std::set<std::string>&) {
        return true;
    };
    Peer server(server_db.db, server_cfg);

    auto initial = client.start();
    exchange(client, server, initial);

    // Client writes to t1.
    client_db.exec("INSERT INTO t1 VALUES (1, 'from_client')");
    auto client_msgs = client.flush();
    deliver(client_msgs, server);

    // Server writes to t2.
    server_db.exec("INSERT INTO t2 VALUES (1, 'from_server')");
    auto server_msgs = server.flush();
    deliver(server_msgs, client);

    // Both databases should have both rows.
    CHECK(client_db.count("t1") == 1);
    CHECK(client_db.count("t2") == 1);
    CHECK(server_db.count("t1") == 1);
    CHECK(server_db.count("t2") == 1);
    CHECK(client_db.query_val("SELECT val FROM t2 WHERE id=1") == "from_server");
    CHECK(server_db.query_val("SELECT val FROM t1 WHERE id=1") == "from_client");
}

TEST_CASE("peer: approve_any_ownership approves when there is no callback") {
    DB client_db, server_db;
    const char* schema =
        "CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT);"
        "CREATE TABLE t2 (id INTEGER PRIMARY KEY, val TEXT)";
    client_db.exec(schema);
    server_db.exec(schema);

    PeerConfig client_cfg;
    client_cfg.approve_any_ownership = true;  // the tests own both ends
    client_cfg.owned_tables = {"t1"};
    Peer client(client_db.db, client_cfg);

    // Server with no approve_ownership callback and no table_filter: it
    // approves only when asked to (test_peer_input.cpp: refused otherwise).
    PeerConfig server_cfg;
    server_cfg.approve_any_ownership = true;
    server_cfg.role = PeerRole::Server;
    Peer server(server_db.db, server_cfg);

    auto initial = client.start();
    exchange(client, server, initial);

    CHECK(client.state() == Peer::State::Live);
    CHECK(server.state() == Peer::State::Live);
    CHECK(server.owned_tables() == std::set<std::string>{"t2"});
}

TEST_CASE("peer: flush on non-owned table produces nothing") {
    DB client_db, server_db;
    const char* schema =
        "CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT);"
        "CREATE TABLE t2 (id INTEGER PRIMARY KEY, val TEXT)";
    client_db.exec(schema);
    server_db.exec(schema);

    PeerConfig client_cfg;
    client_cfg.approve_any_ownership = true;  // the tests own both ends
    client_cfg.owned_tables = {"t1"};
    Peer client(client_db.db, client_cfg);

    PeerConfig server_cfg;
    server_cfg.approve_any_ownership = true;  // the tests own both ends
    server_cfg.role = PeerRole::Server;
    Peer server(server_db.db, server_cfg);
    auto initial = client.start();
    exchange(client, server, initial);

    // Client writes to t2 (NOT its owned table).
    client_db.exec("INSERT INTO t2 VALUES (1, 'sneaky')");
    auto flush_msgs = client.flush();

    // Should produce nothing — Master only tracks t1.
    CHECK(flush_msgs.empty());
}

TEST_CASE("peer: one side owns all tables") {
    DB client_db, server_db;
    const char* schema =
        "CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT);"
        "CREATE TABLE t2 (id INTEGER PRIMARY KEY, val TEXT)";
    client_db.exec(schema);
    server_db.exec(schema);

    // Client owns both tables.
    PeerConfig client_cfg;
    client_cfg.approve_any_ownership = true;  // the tests own both ends
    client_cfg.owned_tables = {"t1", "t2"};
    Peer client(client_db.db, client_cfg);

    PeerConfig server_cfg;
    server_cfg.approve_any_ownership = true;  // the tests own both ends
    server_cfg.role = PeerRole::Server;
    Peer server(server_db.db, server_cfg);
    auto initial = client.start();
    exchange(client, server, initial);

    CHECK(client.state() == Peer::State::Live);
    CHECK(server.state() == Peer::State::Live);
    CHECK(server.owned_tables().empty());
    CHECK(server.remote_tables() == std::set<std::string>{"t1", "t2"});

    // Client writes, server receives.
    client_db.exec("INSERT INTO t1 VALUES (1, 'a')");
    client_db.exec("INSERT INTO t2 VALUES (1, 'b')");
    auto msgs = client.flush();
    deliver(msgs, server);

    CHECK(server_db.count("t1") == 1);
    CHECK(server_db.count("t2") == 1);

    // Server flush produces nothing (owns no tables).
    server_db.exec("INSERT INTO t1 VALUES (2, 'c')");
    auto server_msgs = server.flush();
    CHECK(server_msgs.empty());
}

TEST_CASE("peer: diff sync after reconnect") {
    DB client_db, server_db;
    const char* schema =
        "CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT);"
        "CREATE TABLE t2 (id INTEGER PRIMARY KEY, val TEXT)";
    client_db.exec(schema);
    server_db.exec(schema);

    // First connection: exchange some data.
    {
        PeerConfig client_cfg;
        client_cfg.approve_any_ownership = true;  // the tests own both ends
        client_cfg.owned_tables = {"t1"};
        Peer client(client_db.db, client_cfg);
        PeerConfig server_cfg;
        server_cfg.approve_any_ownership = true;  // the tests own both ends
        server_cfg.role = PeerRole::Server;
        Peer server(server_db.db, server_cfg);
        auto initial = client.start();
        exchange(client, server, initial);

        client_db.exec("INSERT INTO t1 VALUES (1, 'a')");
        auto msgs = client.flush();
        auto resp = deliver(msgs, server);
        deliver(resp.messages, client);  // acks

        server_db.exec("INSERT INTO t2 VALUES (1, 'b')");
        msgs = server.flush();
        resp = deliver(msgs, client);
        deliver(resp.messages, server);  // acks
    }

    // After disconnect, server adds more data.
    {
        // Use raw Master to add data to server's t2 while client is disconnected.
        MasterConfig mc;
        mc.table_filter = std::set<std::string>{"t2"};
        mc.seq_key = "master_seq";
        Master m(server_db.db, mc);
        server_db.exec("INSERT INTO t2 VALUES (2, 'c')");
        m.flush();
    }

    // Second connection: diff sync discovers the missing data.
    {
        PeerConfig client_cfg;
        client_cfg.approve_any_ownership = true;  // the tests own both ends
        client_cfg.owned_tables = {"t1"};
        Peer client(client_db.db, client_cfg);
        PeerConfig server_cfg;
        server_cfg.approve_any_ownership = true;  // the tests own both ends
        server_cfg.role = PeerRole::Server;
        server_cfg.approve_ownership =
            [](const std::set<std::string>&) { return true; };
        Peer server(server_db.db, server_cfg);
        sync_handshake(client, server);

        CHECK(client.state() == Peer::State::Live);
        CHECK(server.state() == Peer::State::Live);

        // Client should have caught up on t2.
        CHECK(client_db.count("t2") == 2);
        CHECK(client_db.query_val("SELECT val FROM t2 WHERE id=2") == "c");
    }
}

TEST_CASE("peer: reset and reconnect") {
    DB client_db, server_db;
    const char* schema =
        "CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT);"
        "CREATE TABLE t2 (id INTEGER PRIMARY KEY, val TEXT)";
    client_db.exec(schema);
    server_db.exec(schema);

    PeerConfig client_cfg;
    client_cfg.approve_any_ownership = true;  // the tests own both ends
    client_cfg.owned_tables = {"t1"};
    Peer client(client_db.db, client_cfg);

    PeerConfig server_cfg;
    server_cfg.approve_any_ownership = true;  // the tests own both ends
    server_cfg.role = PeerRole::Server;
    server_cfg.approve_ownership = [](const std::set<std::string>&) {
        return true;
    };
    Peer server(server_db.db, server_cfg);

    // First session.
    auto initial = client.start();
    exchange(client, server, initial);
    CHECK(client.state() == Peer::State::Live);

    client_db.exec("INSERT INTO t1 VALUES (1, 'a')");
    auto resp = deliver(client.flush(), server);
    deliver(resp.messages, client);

    // Simulate disconnect: reset both peers.
    client.reset();
    server.reset();
    CHECK(client.state() == Peer::State::Init);
    CHECK(server.state() == Peer::State::Init);

    // Server adds data while "disconnected" (via raw Master).
    {
        MasterConfig mc;
        mc.table_filter = std::set<std::string>{"t2"};
        mc.seq_key = "master_seq";
        Master m(server_db.db, mc);
        server_db.exec("INSERT INTO t2 VALUES (1, 'b')");
        m.flush();
    }

    // Reconnect via reset peers.
    sync_handshake(client, server);
    CHECK(client.state() == Peer::State::Live);
    CHECK(server.state() == Peer::State::Live);

    // Client should have the new t2 row via diff sync.
    CHECK(client_db.count("t2") == 1);
    CHECK(client_db.query_val("SELECT val FROM t2 WHERE id=1") == "b");

    // Server should still have the t1 row.
    CHECK(server_db.count("t1") == 1);
}

TEST_CASE("peer: table_filter excludes tables from replication") {
    DB client_db, server_db;
    const char* schema =
        "CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT);"
        "CREATE TABLE t2 (id INTEGER PRIMARY KEY, val TEXT);"
        "CREATE TABLE t3 (id INTEGER PRIMARY KEY, val TEXT)";
    client_db.exec(schema);
    server_db.exec(schema);

    // Client owns t1, filter includes only t1 and t2; t3 is excluded.
    PeerConfig client_cfg;
    client_cfg.approve_any_ownership = true;  // the tests own both ends
    client_cfg.owned_tables = {"t1"};
    client_cfg.table_filter = std::set<std::string>{"t1", "t2"};
    Peer client(client_db.db, client_cfg);

    PeerConfig server_cfg;
    server_cfg.approve_any_ownership = true;  // the tests own both ends
    server_cfg.role = PeerRole::Server;
    server_cfg.table_filter = std::set<std::string>{"t1", "t2"};
    server_cfg.approve_ownership = [](const std::set<std::string>&) {
        return true;
    };
    Peer server(server_db.db, server_cfg);

    auto initial = client.start();
    exchange(client, server, initial);

    CHECK(client.state() == Peer::State::Live);
    CHECK(server.state() == Peer::State::Live);

    // Only t1 and t2 are replicated; t3 is outside the filter.
    CHECK(client.owned_tables() == std::set<std::string>{"t1"});
    CHECK(client.remote_tables() == std::set<std::string>{"t2"});
    CHECK(server.owned_tables() == std::set<std::string>{"t2"});
    CHECK(server.remote_tables() == std::set<std::string>{"t1"});

    // Server writes to t2, client receives.
    server_db.exec("INSERT INTO t2 VALUES (1, 'hello')");
    auto msgs = server.flush();
    deliver(msgs, client);
    CHECK(client_db.count("t2") == 1);

    // Server writes to t3 (outside filter) — not tracked by server's Master.
    server_db.exec("INSERT INTO t3 VALUES (1, 'ignored')");
    auto t3_msgs = server.flush();
    CHECK(t3_msgs.empty());
}

TEST_CASE("peer: server rejects client ownership outside table_filter") {
    DB client_db, server_db;
    const char* schema =
        "CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT);"
        "CREATE TABLE t2 (id INTEGER PRIMARY KEY, val TEXT)";
    client_db.exec(schema);
    server_db.exec(schema);

    PeerConfig client_cfg;
    client_cfg.approve_any_ownership = true;  // the tests own both ends
    client_cfg.owned_tables = {"t1"};
    Peer client(client_db.db, client_cfg);

    // Server filter only includes t2 — t1 is outside.
    PeerConfig server_cfg;
    server_cfg.approve_any_ownership = true;  // the tests own both ends
    server_cfg.role = PeerRole::Server;
    server_cfg.table_filter = std::set<std::string>{"t2"};
    server_cfg.approve_ownership = [](const std::set<std::string>&) {
        return true;
    };
    Peer server(server_db.db, server_cfg);

    auto initial = client.start();
    auto resp = deliver(initial, server);

    CHECK(server.state() == Peer::State::Error);
    REQUIRE(!resp.messages.empty());
    auto* err = std::get_if<ErrorMsg>(&resp.messages[0].msg.payload);
    REQUIRE(err != nullptr);
    CHECK(err->code == ErrorCode::OwnershipRejected);
}

TEST_CASE("peer: owned_tables patterns respect table_filter") {
    DB d;
    d.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT);"
           "CREATE TABLE t2 (id INTEGER PRIMARY KEY, val TEXT)");

    SUBCASE("pattern resolves within filter") {
        PeerConfig cfg;
        cfg.approve_any_ownership = true;  // the tests own both ends
        cfg.owned_tables = {"t*"};
        cfg.table_filter = std::set<std::string>{"t1"};
        Peer peer(d.db, cfg);
        auto msgs = peer.start();
        CHECK(peer.owned_tables() == std::set<std::string>{"t1"});
    }

    SUBCASE("pattern matches nothing → error") {
        PeerConfig cfg;
        cfg.approve_any_ownership = true;  // the tests own both ends
        cfg.owned_tables = {"nonexistent"};
        Peer peer(d.db, cfg);
        CHECK_THROWS_AS(peer.start(), Error);
    }
}

TEST_CASE("peer: owned_tables glob patterns") {
    DB client_db, server_db;
    const char* schema =
        "CREATE TABLE drafts (id INTEGER PRIMARY KEY, val TEXT);"
        "CREATE TABLE docs (id INTEGER PRIMARY KEY, val TEXT);"
        "CREATE TABLE settings (id INTEGER PRIMARY KEY, val TEXT)";
    client_db.exec(schema);
    server_db.exec(schema);

    SUBCASE("wildcard * owns all tables") {
        PeerConfig client_cfg;
        client_cfg.approve_any_ownership = true;  // the tests own both ends
        client_cfg.owned_tables = {"*"};
        Peer client(client_db.db, client_cfg);

        PeerConfig server_cfg;
        server_cfg.approve_any_ownership = true;  // the tests own both ends
        server_cfg.role = PeerRole::Server;
        server_cfg.approve_ownership =
            [](const std::set<std::string>&) { return true; };
        Peer server(server_db.db, server_cfg);

        sync_handshake(client, server);
        CHECK(client.owned_tables() ==
            std::set<std::string>{"docs", "drafts", "settings"});
        CHECK(server.owned_tables().empty());
    }

    SUBCASE("prefix glob d*") {
        PeerConfig client_cfg;
        client_cfg.approve_any_ownership = true;  // the tests own both ends
        client_cfg.owned_tables = {"d*"};
        Peer client(client_db.db, client_cfg);

        PeerConfig server_cfg;
        server_cfg.approve_any_ownership = true;  // the tests own both ends
        server_cfg.role = PeerRole::Server;
        server_cfg.approve_ownership =
            [](const std::set<std::string>&) { return true; };
        Peer server(server_db.db, server_cfg);

        sync_handshake(client, server);
        CHECK(client.owned_tables() ==
            std::set<std::string>{"docs", "drafts"});
        CHECK(server.owned_tables() ==
            std::set<std::string>{"settings"});
    }

    SUBCASE("? single-char glob") {
        PeerConfig client_cfg;
        client_cfg.approve_any_ownership = true;  // the tests own both ends
        client_cfg.owned_tables = {"doc?"};
        Peer client(client_db.db, client_cfg);

        PeerConfig server_cfg;
        server_cfg.approve_any_ownership = true;  // the tests own both ends
        server_cfg.role = PeerRole::Server;
        server_cfg.approve_ownership =
            [](const std::set<std::string>&) { return true; };
        Peer server(server_db.db, server_cfg);

        sync_handshake(client, server);
        CHECK(client.owned_tables() == std::set<std::string>{"docs"});
    }

    SUBCASE("multiple patterns combine") {
        PeerConfig client_cfg;
        client_cfg.approve_any_ownership = true;  // the tests own both ends
        client_cfg.owned_tables = {"draft*", "settings"};
        Peer client(client_db.db, client_cfg);

        PeerConfig server_cfg;
        server_cfg.approve_any_ownership = true;  // the tests own both ends
        server_cfg.role = PeerRole::Server;
        server_cfg.approve_ownership =
            [](const std::set<std::string>&) { return true; };
        Peer server(server_db.db, server_cfg);

        sync_handshake(client, server);
        CHECK(client.owned_tables() ==
            std::set<std::string>{"drafts", "settings"});
        CHECK(server.owned_tables() == std::set<std::string>{"docs"});
    }

    SUBCASE("* excludes sqlpipe internal tables") {
        // Create _sqlpipe_meta to verify * doesn't match it.
        client_db.exec(
            "CREATE TABLE IF NOT EXISTS _sqlpipe_meta ("
            "  key TEXT PRIMARY KEY, value TEXT)");
        PeerConfig cfg;
        cfg.approve_any_ownership = true;  // the tests own both ends
        cfg.owned_tables = {"*"};
        Peer peer(client_db.db, cfg);
        auto msgs = peer.start();
        CHECK(peer.owned_tables() ==
            std::set<std::string>{"docs", "drafts", "settings"});
    }
}

TEST_CASE("peer: subscribe receives updates through handle_message") {
    const char* schema =
        "CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT);"
        "CREATE TABLE t2 (id INTEGER PRIMARY KEY, val TEXT)";
    Database client_db(":memory:", schema);
    Database server_db(":memory:", schema);

    PeerConfig client_cfg;
    client_cfg.approve_any_ownership = true;  // the tests own both ends
    client_cfg.owned_tables = {"t1"};
    Peer client = client_db.peer(client_cfg);

    PeerConfig server_cfg;
    server_cfg.approve_any_ownership = true;  // the tests own both ends
    server_cfg.role = PeerRole::Server;
    server_cfg.approve_ownership =
        [](const std::set<std::string>&) { return true; };
    Peer server = server_db.peer(server_cfg);

    sync_handshake(client, server);
    CHECK(client.state() == Peer::State::Live);

    // Client subscribes to t2 (server-owned, replicated to client).
    std::vector<QueryResult> results;
    std::optional<Subscription> sub = client_db.subscribe(
        "SELECT count(*) AS cnt FROM t2",
        [&](const QueryResult& r) { results.push_back(r); });
    REQUIRE(results.size() == 1);  // the initial (empty) result
    CHECK(std::get<int64_t>(results[0].rows[0][0]) == 0);

    // Server inserts into t2 and flushes.
    server_db.exec("INSERT INTO t2 VALUES (1, 'hello')");
    auto msgs = server.flush();
    CHECK(!msgs.empty());

    // Client handles the changeset: the database fires the subscription.
    PeerHandleResult result;
    for (auto& m : msgs) {
        auto r = client.handle_message(m.msg);
        result.messages.insert(result.messages.end(),
            r.messages.begin(), r.messages.end());
        result.changes.insert(result.changes.end(),
            r.changes.begin(), r.changes.end());
    }

    CHECK(result.changes.size() == 1);
    REQUIRE(results.size() == 2);
    CHECK(std::get<int64_t>(results[1].rows[0][0]) == 1);

    // Unsubscribe and verify no more notifications.
    sub.reset();
    server_db.exec("INSERT INTO t2 VALUES (2, 'world')");
    msgs = server.flush();
    for (auto& m : msgs) client.handle_message(m.msg);
    CHECK(results.size() == 2);
}

TEST_CASE("peer schema mismatch does not finish the handshake in Diffing") {
    DB client_db, server_db;
    client_db.exec("CREATE TABLE mine(id INTEGER PRIMARY KEY, v TEXT);"
                   "CREATE TABLE theirs(id INTEGER PRIMARY KEY, val TEXT);");
    server_db.exec("CREATE TABLE mine(id INTEGER PRIMARY KEY, v TEXT);"
                   "CREATE TABLE theirs(id INTEGER PRIMARY KEY, val NUMERIC);");
    PeerConfig cc;
    cc.approve_any_ownership = true;  // the tests own both ends
    cc.role = PeerRole::Client;
    cc.owned_tables = {"mine"};
    PeerConfig sc;
    sc.approve_any_ownership = true;  // the tests own both ends
    sc.role = PeerRole::Server;
    Peer client(client_db.db, cc);
    Peer server(server_db.db, sc);
    CHECK_THROWS_AS(sync_handshake(client, server), Error);
    CHECK(client.state() == Peer::State::Error);
    CHECK(server.state() == Peer::State::Error);
}

TEST_CASE("review: peer reflects a thrown inner replica failure") {
    DB client_db, server_db;
    for (auto* db : {&client_db, &server_db}) {
        db->exec("CREATE TABLE mine(id INTEGER PRIMARY KEY, v TEXT);"
                 "CREATE TABLE theirs(id INTEGER PRIMARY KEY, v TEXT)");
    }
    PeerConfig cc;
    cc.approve_any_ownership = true;  // the tests own both ends
    cc.owned_tables = {"mine"};
    PeerConfig sc;
    sc.approve_any_ownership = true;  // the tests own both ends
    sc.role = PeerRole::Server;
    Peer client(client_db.db, cc);
    Peer server(server_db.db, sc);
    sync_handshake(client, server);
    REQUIRE(server.state() == Peer::State::Live);
    server_db.exec("CREATE UNIQUE INDEX mine_v ON mine(v)");
    client_db.exec("INSERT INTO mine VALUES (1, 'same'), (2, 'same')");
    const auto msgs = client.flush();
    REQUIRE(msgs.size() == 1);
    CHECK_THROWS_AS(server.handle_message(msgs.front().msg), Error);
    CHECK(server.state() == Peer::State::Error);
}

TEST_CASE("peer: a changeset or diff on a table the sender does not own is refused") {
    // 🎯T106: ownership was negotiated but not enforced on apply, so a client
    // could rewrite server-owned rows by sending a changeset that named them.
    DB client_db, server_db, forger_db;
    const char* schema =
        "CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT);"
        "CREATE TABLE t2 (id INTEGER PRIMARY KEY, val TEXT)";
    for (auto* d : {&client_db, &server_db, &forger_db}) d->exec(schema);
    server_db.exec("INSERT INTO t2 VALUES (1, 'server truth')");
    forger_db.exec("INSERT INTO t2 VALUES (1, 'server truth')");

    PeerConfig client_cfg;
    client_cfg.approve_any_ownership = true;  // the tests own both ends
    client_cfg.owned_tables = {"t1"};
    Peer client(client_db.db, client_cfg);
    PeerConfig server_cfg;
    server_cfg.approve_any_ownership = true;  // the tests own both ends
    server_cfg.role = PeerRole::Server;
    Peer server(server_db.db, server_cfg);
    exchange(client, server, client.start());
    REQUIRE(server.state() == Peer::State::Live);

    // A master over every table produces what a hostile client would send.
    Master forger(forger_db.db);
    forger_db.exec("UPDATE t2 SET val = 'pwned' WHERE id = 1;"
                   "INSERT INTO t2 VALUES (2, 'forged')");
    auto forged = forger.flush();
    REQUIRE(forged.size() == 1);
    auto& changeset = std::get<ChangesetMsg>(forged[0].msg);

    auto refused = [&](Message msg) {
        try {
            auto res = server.handle_message(
                PeerMessage{SenderRole::AsMaster, std::move(msg)});
            for (const auto& m : res.messages) {
                if (auto* e = std::get_if<ErrorMsg>(&m.msg.payload))
                    return e->code == ErrorCode::ProtocolError;
            }
            return false;
        } catch (const Error& e) {
            return e.code() == ErrorCode::ProtocolError;
        }
    };

    SUBCASE("live changeset") {
        CHECK(refused(changeset));
    }
    SUBCASE("diff patchset") {
        DiffReadyMsg diff;
        diff.seq = changeset.seq;
        diff.patchset = changeset.data;
        CHECK(refused(std::move(diff)));
    }
    SUBCASE("diff delete") {
        DiffReadyMsg diff;
        diff.seq = changeset.seq;
        diff.deletes.push_back({"t2", {1}});
        CHECK(refused(std::move(diff)));
    }

    CHECK(server_db.count("t2") == 1);
    CHECK(server_db.query_val("SELECT val FROM t2 WHERE id=1") == "server truth");
    CHECK(server.state() == Peer::State::Live);

    // The link still works for what the client does own.
    client_db.exec("INSERT INTO t1 VALUES (1, 'mine')");
    deliver(client.flush(), server);
    CHECK(server_db.query_val("SELECT val FROM t1 WHERE id=1") == "mine");
}

TEST_CASE("peer: a schema mismatch on their table never touches ours") {
    // 🎯T125. With no on_schema_mismatch callback the inner Replica used to
    // adopt the server's schema by comparing it against every local table,
    // with drops allowed. The server's schema lists only its own tables, so
    // the plan dropped the client's table and its rows, and the peer still
    // went Live.
    for (bool adopt : {false, true}) {
        CAPTURE(adopt);
        DB client_db, server_db;
        client_db.exec("CREATE TABLE mine (id INTEGER PRIMARY KEY, v TEXT);"
                       "CREATE INDEX ix_mine ON mine(v);"
                       "INSERT INTO mine VALUES (1, 'precious');"
                       "CREATE TABLE theirs (id INTEGER PRIMARY KEY, v TEXT)");
        server_db.exec("CREATE TABLE mine (id INTEGER PRIMARY KEY, v TEXT);"
                       "CREATE TABLE theirs (id INTEGER PRIMARY KEY, v TEXT, extra TEXT);"
                       "INSERT INTO theirs VALUES (1, 'x', 'y')");
        PeerConfig client_cfg;
        client_cfg.approve_any_ownership = true;  // the tests own both ends
        client_cfg.owned_tables = {"mine"};
        if (adopt) client_cfg.schema_policy = SchemaPolicy::Adopt;
        Peer client(client_db.db, client_cfg);
        PeerConfig server_cfg;
        server_cfg.approve_any_ownership = true;  // the tests own both ends
        server_cfg.role = PeerRole::Server;
        Peer server(server_db.db, server_cfg);

        std::vector<ChangeEvent> reported;
        auto to_server = client.start();
        for (int i = 0; i < 20 && !to_server.empty(); ++i) {
            std::vector<PeerOutMessage> to_client;
            for (const auto& m : to_server) {
                auto r = server.handle_message(m.msg);
                to_client.insert(to_client.end(), r.messages.begin(), r.messages.end());
            }
            to_server.clear();
            for (const auto& m : to_client) {
                auto r = client.handle_message(m.msg);
                to_server.insert(to_server.end(), r.messages.begin(), r.messages.end());
                reported.insert(reported.end(), r.changes.begin(), r.changes.end());
            }
        }

        // A schema a peer adopts is a change in its result, once, for the
        // one table it migrated; refusing changes nothing and says nothing
        // about a schema. (The row on the server arrives as a row.)
        std::size_t schema_changes = 0;
        for (const auto& ev : reported) {
            if (ev.op == OpType::Schema) {
                CHECK(ev.table == "theirs");
                ++schema_changes;
            }
        }
        CHECK(schema_changes == (adopt ? 1u : 0u));

        CHECK(client_db.query_val("SELECT v FROM mine WHERE id = 1") == "precious");
        CHECK(client_db.query_val(
            "SELECT count(*) FROM sqlite_master WHERE name = 'ix_mine'") == "1");
        // Refusing leaves their table as it was; adopting gives it the
        // server's columns.
        CHECK(client_db.query_val("SELECT count(*) FROM pragma_table_info('theirs')")
              == (adopt ? "3" : "2"));
        if (!adopt) CHECK(client.state() == Peer::State::Error);
    }
}

// Found missing by the step coverage check (formal/StepTrace.tla): no test
// took these three transitions of the Peer machine.
TEST_CASE("peer: start() twice is refused") {
    DB d;
    d.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");
    PeerConfig cfg;
    cfg.approve_any_ownership = true;  // the tests own both ends
    cfg.owned_tables = {"t1"};
    Peer client(d.db, cfg);
    REQUIRE(client.start().size() == 1);
    CHECK_THROWS_AS(client.start(), Error);
    CHECK(client.state() == Peer::State::Negotiating);
}

TEST_CASE("peer: a message before ownership is settled is answered with an error") {
    DB d;
    d.exec("CREATE TABLE t1 (id INTEGER PRIMARY KEY, val TEXT)");
    PeerConfig cfg;
    cfg.approve_any_ownership = true;  // the tests own both ends
    cfg.role = PeerRole::Server;
    Peer server(d.db, cfg);

    SUBCASE("for our Master") {
        auto out = server.handle_message(
            PeerMessage{SenderRole::AsReplica, Message{AckMsg{1}}});
        REQUIRE(out.messages.size() == 1);
        CHECK(out.messages[0].msg.sender_role == SenderRole::AsMaster);
        CHECK(std::get<ErrorMsg>(out.messages[0].msg.payload).code ==
              ErrorCode::InvalidState);
    }
    SUBCASE("for our Replica") {
        auto out = server.handle_message(
            PeerMessage{SenderRole::AsMaster, Message{ChangesetMsg{1, {}}}});
        REQUIRE(out.messages.size() == 1);
        CHECK(out.messages[0].msg.sender_role == SenderRole::AsReplica);
        CHECK(std::get<ErrorMsg>(out.messages[0].msg.payload).code ==
              ErrorCode::InvalidState);
    }
    CHECK(server.state() == Peer::State::Init);
}

// The two handshake completions are phases. Either one may finish first,
// and the public state stays off Live until both have. Holding one
// direction of the client's mail forces each order.
TEST_CASE("peer: either handshake may finish first without going Live") {
    const char* schema =
        "CREATE TABLE c_rows (id INTEGER PRIMARY KEY, val TEXT);"
        "CREATE TABLE s_rows (id INTEGER PRIMARY KEY, val TEXT)";

    auto run = [&](bool replica_first) {
        DB client_db, server_db;
        client_db.exec(schema);
        server_db.exec(schema);
        client_db.exec("INSERT INTO c_rows VALUES (1, 'c')");
        server_db.exec("INSERT INTO s_rows VALUES (1, 's')");

        PeerConfig cc;
        cc.approve_any_ownership = true;  // the tests own both ends
        cc.owned_tables = {"c_rows"};
        Peer client(client_db.db, cc);
        PeerConfig sc;
        sc.approve_any_ownership = true;  // the tests own both ends
        sc.role = PeerRole::Server;
        sc.approve_ownership = [](const std::set<std::string>& t) {
            return t == std::set<std::string>{"c_rows"};
        };
        Peer server(server_db.db, sc);

        struct Flight {
            bool to_server;
            PeerMessage msg;
        };
        std::vector<Flight> ready;
        std::vector<Flight> held;
        auto enqueue = [&](bool to_server, const std::vector<PeerOutMessage>& out) {
            for (const auto& m : out) {
                Flight f{to_server, m.msg};
                // Only the client's inbound mail is held, and only the
                // direction this order is saving for second.
                bool hold = !to_server &&
                    (replica_first
                         ? m.msg.sender_role == SenderRole::AsReplica
                         : m.msg.sender_role == SenderRole::AsMaster);
                (hold ? held : ready).push_back(std::move(f));
            }
        };

        enqueue(true, client.start());
        bool saw_one_sided = false;
        bool client_sent_diff = false;
        bool client_got_diff = false;
        for (int step = 0; step < 80; ++step) {
            if (ready.empty()) {
                if (held.empty()) break;
                ready.swap(held);
            }
            Flight f = std::move(ready.front());
            ready.erase(ready.begin());
            PeerHandleResult hr = f.to_server ? server.handle_message(f.msg)
                                              : client.handle_message(f.msg);
            if (!f.to_server) {
                if (std::holds_alternative<DiffReadyMsg>(f.msg.payload) &&
                    f.msg.sender_role == SenderRole::AsMaster) {
                    client_got_diff = true;
                }
                for (const auto& m : hr.messages) {
                    if (m.msg.sender_role == SenderRole::AsMaster &&
                        std::holds_alternative<DiffReadyMsg>(m.msg.payload)) {
                        client_sent_diff = true;
                    }
                }
                const bool one_sided =
                    client_got_diff != client_sent_diff;
                if (one_sided) {
                    saw_one_sided = true;
                    CHECK(client.state() != Peer::State::Live);
                    // The master's diff has not gone out, so a flush must
                    // not publish a changeset ahead of it. Once it has,
                    // flush is allowed and the public state is still not Live.
                    if (!client_sent_diff) {
                        CHECK(client.flush().empty());
                    }
                }
                if (client.state() == Peer::State::Live) {
                    CHECK(client_sent_diff);
                    CHECK(client_got_diff);
                }
            }
            enqueue(!f.to_server, hr.messages);
        }
        CAPTURE(replica_first);
        CHECK(saw_one_sided);
        CHECK(client.state() == Peer::State::Live);
        CHECK(server.state() == Peer::State::Live);
        CHECK(client_db.query_val("SELECT val FROM s_rows WHERE id = 1") == "s");
        CHECK(server_db.query_val("SELECT val FROM c_rows WHERE id = 1") == "c");
    };

    run(true);
    run(false);
}
