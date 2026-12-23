// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0
//
// Live Postgres Master/Replica loopback (protocol v8). Built with
// -DSQLPIPE_HAVE_POSTGRES when libpq is available. `make gate` starts an
// ephemeral postgres:16 container and points PG* at it. Bare `cv test`
// without PG* skips so the SQLite suite stays green.

#include <doctest.h>
#include <sqlpipe.h>

#include <cstdlib>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <variant>

#ifndef SQLPIPE_HAVE_POSTGRES

TEST_CASE("postgres sync (T34)") {
    MESSAGE("SQLPIPE_HAVE_POSTGRES not set — live Postgres suite skipped "
            "(install libpq and rebuild)");
}

#else

#include <libpq-fe.h>

using namespace sqlpipe;

namespace {

std::string conninfo_for(const char* dbname) {
    std::string s = "dbname=";
    s += dbname;
    return s;
}

void pq_must(PGconn* c, const char* sql) {
    PGresult* r = PQexec(c, sql);
    auto st = PQresultStatus(r);
    if (st != PGRES_COMMAND_OK && st != PGRES_TUPLES_OK) {
        std::string msg = PQresultErrorMessage(r);
        PQclear(r);
        throw std::runtime_error(msg + " [" + sql + "]");
    }
    PQclear(r);
}

bool ensure_database(const char* name) {
    const char* admin = std::getenv("PGDATABASE");
    std::string info = "dbname=";
    info += (admin && *admin) ? admin : "postgres";
    PGconn* c = PQconnectdb(info.c_str());
    if (!c || PQstatus(c) != CONNECTION_OK) {
        if (c) PQfinish(c);
        return false;
    }
    std::string sql = "SELECT 1 FROM pg_database WHERE datname = '";
    sql += name;
    sql += "'";
    PGresult* r = PQexec(c, sql.c_str());
    bool exists = PQresultStatus(r) == PGRES_TUPLES_OK && PQntuples(r) > 0;
    PQclear(r);
    if (!exists) {
        std::string create = "CREATE DATABASE ";
        create += name;
        PGresult* cr = PQexec(c, create.c_str());
        if (PQresultStatus(cr) != PGRES_COMMAND_OK) {
            PQclear(cr);
            PQfinish(c);
            return false;
        }
        PQclear(cr);
    }
    PQfinish(c);
    return true;
}

struct Pg {
    PGconn* conn = nullptr;
    explicit Pg(const char* dbname) {
        conn = PQconnectdb(conninfo_for(dbname).c_str());
        if (!conn || PQstatus(conn) != CONNECTION_OK) {
            std::string msg = conn ? PQerrorMessage(conn) : "no conn";
            if (conn) PQfinish(conn);
            conn = nullptr;
            throw std::runtime_error("PQconnectdb: " + msg);
        }
        reset();
    }
    ~Pg() {
        if (conn) PQfinish(conn);
    }
    Pg(const Pg&) = delete;
    Pg& operator=(const Pg&) = delete;

    void reset() {
        pq_must(conn, "DROP SCHEMA IF EXISTS sqlpipe CASCADE");
        pq_must(conn, "DROP SCHEMA public CASCADE");
        pq_must(conn, "CREATE SCHEMA public");
        pq_must(conn, "SET search_path TO public");
    }

    void exec(const char* sql) { pq_must(conn, sql); }

    std::string scalar(const char* sql) {
        PGresult* r = PQexec(conn, sql);
        if (PQresultStatus(r) != PGRES_TUPLES_OK || PQntuples(r) < 1) {
            std::string msg = PQresultErrorMessage(r);
            PQclear(r);
            throw std::runtime_error(msg);
        }
        std::string v = PQgetisnull(r, 0, 0) ? "" : PQgetvalue(r, 0, 0);
        PQclear(r);
        return v;
    }

    int count(const char* table) {
        std::string sql = "SELECT COUNT(*) FROM ";
        sql += table;
        return std::stoi(scalar(sql.c_str()));
    }
};

void handshake(Master& master, Replica& replica) {
    auto hello = replica.hello();
    auto resp = master.handle_message(hello.msg);
    HandleResult r;
    for (const auto& m : resp) {
        auto result = replica.handle_message(m.msg);
        r.messages.insert(r.messages.end(),
                          result.messages.begin(), result.messages.end());
    }
    for (const auto& m : r.messages) {
        auto result = master.handle_message(m.msg);
        HandleResult r2;
        for (const auto& m2 : result) {
            auto result2 = replica.handle_message(m2.msg);
            r2.messages.insert(r2.messages.end(),
                               result2.messages.begin(), result2.messages.end());
        }
        for (const auto& m3 : r2.messages) {
            auto result3 = master.handle_message(m3.msg);
            for (const auto& m4 : result3) {
                replica.handle_message(m4.msg);
            }
        }
    }
}

HandleResult deliver(const std::vector<OutMessage>& msgs, Replica& handler) {
    HandleResult result;
    for (const auto& om : msgs) {
        auto r = handler.handle_message(om.msg);
        result.messages.insert(result.messages.end(),
                               r.messages.begin(), r.messages.end());
        result.changes.insert(result.changes.end(),
                              r.changes.begin(), r.changes.end());
    }
    return result;
}

bool server_ready() {
    return ensure_database("sqlpipe_m") && ensure_database("sqlpipe_r");
}

const char* kItems =
    "CREATE TABLE items ("
    "id BIGINT PRIMARY KEY, name TEXT NOT NULL, qty INTEGER)";

} // namespace

TEST_CASE("postgres stale DiffReady reports an interrupted round (T52)") {
    if (!std::getenv("PGPORT")) {
        MESSAGE("no isolated PGPORT — run with scripts/with-postgres.sh");
        return;
    }
    REQUIRE(server_ready());
    for (bool batch : {false, true}) {
        for (auto state : {Replica::State::DiffBuckets,
                           Replica::State::DiffRows, Replica::State::Live}) {
            CAPTURE(batch);
            CAPTURE(static_cast<int>(state));
            Pg source("sqlpipe_m"), target("sqlpipe_r");
            source.exec(kItems);
            target.exec(kItems);
            source.exec("INSERT INTO items VALUES (1, 'old', 1)");
            Master master(source.conn);
            Replica replica(target.conn);
            auto probe = replica.converge();
            auto rows = deliver(master.handle_message(probe.front().msg), replica);
            REQUIRE(rows.messages.size() == 1);
            auto old_diff = master.handle_message(rows.messages.front().msg);
            REQUIRE(old_diff.size() == 1);
            REQUIRE(std::holds_alternative<DiffReadyMsg>(old_diff.front().msg));
            REQUIRE(std::get<DiffReadyMsg>(old_diff.front().msg).seq == 0);
            deliver(old_diff, replica);
            source.exec("UPDATE items SET name = 'current' WHERE id = 1");
            deliver(master.flush(), replica);
            source.exec("INSERT INTO items VALUES (2, 'two', 2)");
            deliver(master.flush(), replica);
            REQUIRE(replica.current_seq() == 2);
            REQUIRE(replica.state() == Replica::State::Live);
            // At 11 rounds have ids, as on SQLite: the stale diff is one a
            // master with restored history sends in answer to the current
            // round, so it carries that round's id.
            if (state != Replica::State::Live) {
                auto current_probe = replica.converge();
                std::get<DiffReadyMsg>(old_diff.front().msg).round =
                    std::get<BucketHashesMsg>(current_probe.front().msg).round;
                if (state == Replica::State::DiffRows) {
                    auto need = master.handle_message(current_probe.front().msg);
                    REQUIRE(!need.empty());
                    REQUIRE(std::holds_alternative<NeedBucketsMsg>(need.front().msg));
                    replica.handle_message(need.front().msg);
                }
            }
            REQUIRE(replica.state() == state);
            const std::vector<Message> stale{old_diff.front().msg};
            auto result = batch ? replica.handle_messages(stale)
                                : replica.handle_message(stale.front());
            CHECK(result.changes.empty());
            CHECK(replica.current_seq() == 2);
            CHECK(target.scalar("SELECT name FROM items WHERE id = 1") == "current");
            CHECK(target.count("items") == 2);
            if (state == Replica::State::Live) {
                CHECK(result.messages.empty());
                CHECK(replica.state() == Replica::State::Live);
            } else {
                CHECK(replica.state() == Replica::State::Error);
                CHECK(replica.sync_status() == SyncStatus::Failed);
                CHECK(result.messages.size() == 1);
                if (result.messages.size() == 1) {
                    REQUIRE(std::holds_alternative<ErrorMsg>(result.messages.front().msg));
                    const auto& error = std::get<ErrorMsg>(result.messages.front().msg);
                    CHECK(error.code == ErrorCode::ProtocolError);
                    CHECK(error.detail.find("0") != std::string::npos);
                    CHECK(error.detail.find("2") != std::string::npos);
                }
                auto retry = replica.converge();
                deliver(master.handle_message(retry.front().msg), replica);
                CHECK(replica.state() == Replica::State::Live);
            }
            source.exec("INSERT INTO items VALUES (3, 'three', 3)");
            deliver(master.flush(), replica);
            CHECK(replica.state() == Replica::State::Live);
            CHECK(replica.current_seq() == 3);
            CHECK(target.count("items") == 3);
        }
    }
}

// Same hole as the SQLite all-match round: a second copy of the empty
// NeedBuckets arrives after DiffReady has already reached Live.
TEST_CASE("postgres: duplicate empty NeedBuckets does not wait") {
    if (!std::getenv("PGPORT")) {
        MESSAGE("no isolated PGPORT — run with scripts/with-postgres.sh");
        return;
    }
    REQUIRE(server_ready());
    Pg source("sqlpipe_m"), target("sqlpipe_r");
    source.exec(kItems);
    target.exec(kItems);
    Master master(source.conn);
    Replica replica(target.conn);
    handshake(master, replica);

    auto probe = replica.converge();
    auto response = master.handle_message(probe.front().msg);
    REQUIRE(response.size() == 2);
    REQUIRE(std::holds_alternative<NeedBucketsMsg>(response[0].msg));
    REQUIRE(std::holds_alternative<DiffReadyMsg>(response[1].msg));
    REQUIRE(std::get<NeedBucketsMsg>(response[0].msg).ranges.empty());
    replica.handle_message(response[0].msg);
    replica.handle_message(response[1].msg);
    replica.handle_message(response[0].msg);
    CHECK(replica.state() == Replica::State::Live);

    if (replica.state() == Replica::State::Live) {
        source.exec("INSERT INTO items VALUES (1, 'a', 1)");
        deliver(master.flush(), replica);
        CHECK(replica.state() == Replica::State::Live);
        CHECK(replica.current_seq() == 1);
        CHECK(target.count("items") == 1);
    }
}

TEST_CASE("postgres fingerprint uses SqliftPgSha256 (T34.2)") {
    if (!server_ready()) {
        MESSAGE("no Postgres server — skipped");
        return;
    }
    Pg a("sqlpipe_m");
    Pg b("sqlpipe_r");
    a.exec(kItems);
    b.exec(kItems);
    Master ma(a.conn);
    Master mb(b.conn);
    auto fa = ma.schema_version();
    auto fb = mb.schema_version();
    REQUIRE_FALSE(fa.empty());
    CHECK(fa[0] == static_cast<std::uint8_t>(
        SchemaFingerprintAlgo::SqliftPgSha256));
    CHECK(fa == fb);
    b.exec("CREATE TABLE extra (id BIGINT PRIMARY KEY, v TEXT)");
    REQUIRE(b.scalar("SELECT to_regclass('public.extra')") == "extra");
    Master mb2(b.conn);
    CHECK(ma.schema_version() != mb2.schema_version());
}

TEST_CASE("postgres live insert/update/delete (T34.3)") {
    if (!server_ready()) {
        MESSAGE("no Postgres server — skipped");
        return;
    }
    Pg master_db("sqlpipe_m");
    Pg replica_db("sqlpipe_r");
    master_db.exec(kItems);
    replica_db.exec(kItems);

    Master master(master_db.conn);
    Replica replica(replica_db.conn);
    handshake(master, replica);
    CHECK(replica.state() == Replica::State::Live);
    CHECK(master.schema_version()[0] ==
          static_cast<std::uint8_t>(SchemaFingerprintAlgo::SqliftPgSha256));

    master.exec("INSERT INTO items (id, name, qty) VALUES (1, 'apple', 3)");
    auto flushed = master.flush();
    REQUIRE(flushed.size() == 1);
    REQUIRE(std::holds_alternative<ChangesetMsg>(flushed[0].msg));
    const auto& cs = std::get<ChangesetMsg>(flushed[0].msg);
    REQUIRE_FALSE(cs.data.empty());
    CHECK(cs.data[0] == 1); // v1 DML patch, not a SQLite session blob
    deliver(flushed, replica);
    CHECK(replica_db.count("items") == 1);
    CHECK(replica_db.scalar("SELECT name FROM items WHERE id = 1") == "apple");

    master.exec("UPDATE items SET qty = 9 WHERE id = 1");
    deliver(master.flush(), replica);
    CHECK(replica_db.scalar("SELECT qty FROM items WHERE id = 1") == "9");

    master.exec("DELETE FROM items WHERE id = 1");
    deliver(master.flush(), replica);
    CHECK(replica_db.count("items") == 0);
}

TEST_CASE("postgres: a batch announces each message's tables once") {
    if (!server_ready()) {
        MESSAGE("no Postgres server — skipped");
        return;
    }
    Pg master_db("sqlpipe_m");
    Pg replica_db("sqlpipe_r");
    master_db.exec(kItems);
    replica_db.exec(kItems);

    Master master(master_db.conn);
    std::size_t announced = 0;
    ReplicaConfig config;
    config.on_changes = [&](const std::set<std::string>& tables) {
        ++announced;
        CHECK(tables == std::set<std::string>{"items"});
    };
    Replica replica(replica_db.conn, config);
    handshake(master, replica);
    REQUIRE(replica.state() == Replica::State::Live);
    announced = 0;

    std::vector<Message> batch;
    for (int id = 1; id <= 2; ++id) {
        master.exec(("INSERT INTO items (id, name, qty) VALUES (" + std::to_string(id) +
                     ", 'x', 1)").c_str());
        for (const auto& out : master.flush()) batch.push_back(out.msg);
    }
    REQUIRE(batch.size() == 2);
    auto result = replica.handle_messages(batch);
    CHECK(result.changes.size() == 2);
    // Once per message that changed rows: the batch is not announced again
    // on top of them.
    CHECK(announced == 2);
}

TEST_CASE("postgres diff sync after disconnect (T34.3)") {
    if (!server_ready()) {
        MESSAGE("no Postgres server — skipped");
        return;
    }
    Pg master_db("sqlpipe_m");
    Pg replica_db("sqlpipe_r");
    master_db.exec(kItems);
    replica_db.exec(kItems);

    {
        Master master(master_db.conn);
        Replica replica(replica_db.conn);
        handshake(master, replica);
        master.exec("INSERT INTO items (id, name, qty) VALUES (1, 'a', 1)");
        deliver(master.flush(), replica);
    }

    master_db.exec("INSERT INTO items (id, name, qty) VALUES (2, 'b', 2)");
    master_db.exec("UPDATE items SET name = 'A' WHERE id = 1");
    master_db.exec("INSERT INTO items (id, name, qty) VALUES (3, 'c', 3)");

    Master master2(master_db.conn);
    Replica replica2(replica_db.conn);
    handshake(master2, replica2);
    CHECK(replica2.state() == Replica::State::Live);
    CHECK(replica_db.count("items") == 3);
    CHECK(replica_db.scalar("SELECT name FROM items WHERE id = 1") == "A");
    CHECK(replica_db.scalar("SELECT name FROM items WHERE id = 2") == "b");
}

// A key near 2^52 once meant 2^42 bucket queries: buckets are now found
// from the rows that exist (tests/test_field_faults.cpp has the SQLite side).
TEST_CASE("postgres: a sparse key costs what its rows cost") {
    if (!server_ready()) {
        MESSAGE("no Postgres server — skipped");
        return;
    }
    Pg master_db("sqlpipe_m");
    Pg replica_db("sqlpipe_r");
    master_db.exec(kItems);
    replica_db.exec(kItems);
    master_db.exec("INSERT INTO items (id, name, qty) VALUES "
                   "(1, 'low', 1), (4503599627370496, 'high', 2), "
                   "(-4503599627370496, 'negative', 3)");
    Master master(master_db.conn);
    Replica replica(replica_db.conn);
    handshake(master, replica);
    CHECK(replica.state() == Replica::State::Live);
    CHECK(replica_db.count("items") == 3);
}

// A diff that moves a UNIQUE value between rows: the deletes and the old
// rows go first (tests/test_field_faults.cpp has the SQLite side).
TEST_CASE("postgres: a diff that moves a unique value between rows applies") {
    if (!server_ready()) {
        MESSAGE("no Postgres server — skipped");
        return;
    }
    const char* topics = "CREATE TABLE topics (pk BIGINT PRIMARY KEY, id TEXT UNIQUE)";
    for (int swap = 0; swap < 2; ++swap) {
        CAPTURE(swap);
        Pg master_db("sqlpipe_m");
        Pg replica_db("sqlpipe_r");
        master_db.exec(topics);
        replica_db.exec(topics);
        if (swap) {
            replica_db.exec("INSERT INTO topics VALUES (1, 'a'), (2, 'b')");
            master_db.exec("INSERT INTO topics VALUES (1, 'b'), (2, 'a')");
        } else {
            replica_db.exec("INSERT INTO topics VALUES (1, 'a'), (2, 'b'), (3, 'c')");
            master_db.exec("INSERT INTO topics VALUES (1, 'a'), (2, 'c')");
        }
        Master master(master_db.conn);
        Replica replica(replica_db.conn);
        handshake(master, replica);
        CHECK(replica.state() == Replica::State::Live);
        CHECK(replica_db.scalar("SELECT string_agg(pk || id, ',' ORDER BY pk) FROM topics") ==
              master_db.scalar("SELECT string_agg(pk || id, ',' ORDER BY pk) FROM topics"));
    }
}

TEST_CASE("postgres already-in-sync reconnect (T34.3)") {
    if (!server_ready()) {
        MESSAGE("no Postgres server — skipped");
        return;
    }
    Pg master_db("sqlpipe_m");
    Pg replica_db("sqlpipe_r");
    master_db.exec(kItems);
    replica_db.exec(kItems);
    Master master(master_db.conn);
    Replica replica(replica_db.conn);
    handshake(master, replica);
    master.exec("INSERT INTO items (id, name, qty) VALUES (1, 'x', 1)");
    deliver(master.flush(), replica);
    auto seq = master.current_seq();
    CHECK(replica.current_seq() == seq);

    replica.reset();
    handshake(master, replica);
    CHECK(replica.state() == Replica::State::Live);
    CHECK(replica.current_seq() == seq);
    CHECK(replica_db.count("items") == 1);
}

TEST_CASE("postgres schema mismatch (T34.3)") {
    if (!server_ready()) {
        MESSAGE("no Postgres server — skipped");
        return;
    }
    Pg master_db("sqlpipe_m");
    Pg replica_db("sqlpipe_r");
    master_db.exec(kItems);
    replica_db.exec("CREATE TABLE items (id BIGINT PRIMARY KEY, name TEXT)");
    Master master(master_db.conn);
    Replica replica(replica_db.conn);
    auto hello = replica.hello();
    auto resp = master.handle_message(hello.msg);
    REQUIRE(resp.size() == 1);
    REQUIRE(std::holds_alternative<ErrorMsg>(resp[0].msg));
    CHECK(std::get<ErrorMsg>(resp[0].msg).code == ErrorCode::SchemaMismatch);
}

TEST_CASE("postgres rejects non-bigint PK (T34.3)") {
    if (!server_ready()) {
        MESSAGE("no Postgres server — skipped");
        return;
    }
    Pg db("sqlpipe_m");
    db.exec("CREATE TABLE bad (id TEXT PRIMARY KEY, v TEXT)");
    try {
        Master m(db.conn);
        FAIL("expected UnsupportedTable");
    } catch (const Error& e) {
        CHECK(e.code() == ErrorCode::UnsupportedTable);
    }
}

TEST_CASE("postgres Database::postgres + subscribe (T34.4)") {
    if (!server_ready()) {
        MESSAGE("no Postgres server — skipped");
        return;
    }
    ensure_database("sqlpipe_m");
    {
        Pg wipe("sqlpipe_m");
        (void)wipe;
    }
    auto db = Database::postgres(conninfo_for("sqlpipe_m"), kItems);
    CHECK(db.engine() == Engine::Postgres);
    CHECK(db.postgres_handle() != nullptr);
    CHECK(db.sqlite_handle() == nullptr);
    db.exec("INSERT INTO items (id, name, qty) VALUES (1, 'z', 4)");
    auto q = db.query("SELECT name FROM items WHERE id = 1");
    REQUIRE(q.rows.size() == 1);
    CHECK(std::get<std::string>(q.rows[0][0]) == "z");

    int fires = 0;
    QueryResult last;
    auto sub = db.subscribe("SELECT name FROM items ORDER BY id",
                            [&](const QueryResult& r) {
                                ++fires;
                                last = r;
                            });
    CHECK(fires >= 1);
    db.exec("INSERT INTO items (id, name, qty) VALUES (2, 'y', 1)");
    CHECK(fires >= 2);
    (void)sub;
}

TEST_CASE("postgres Database query runs sqldeep JSON join RECURSE") {
    if (!server_ready()) {
        MESSAGE("no Postgres server — skipped");
        return;
    }
    ensure_database("sqlpipe_m");
    // Earlier cases leave tables in sqlpipe_m. Database::postgres migrates
    // onto that database and refuses to drop them.
    {
        Pg wipe("sqlpipe_m");
    }
    auto db = Database::postgres(conninfo_for("sqlpipe_m"),
        "CREATE TABLE categories ("
        "id BIGINT PRIMARY KEY, name TEXT NOT NULL, parent_id BIGINT)");
    CHECK(db.sqlite_handle() == nullptr);
    CHECK(db.postgres_handle() != nullptr);
    db.exec("INSERT INTO categories (id, name, parent_id) VALUES "
            "(1, 'root', NULL), (2, 'child', 1)");
    db.exec("CREATE TABLE customers ("
            "customers_id BIGINT PRIMARY KEY, name TEXT)");
    db.exec("CREATE TABLE orders ("
            "orders_id BIGINT PRIMARY KEY, customers_id BIGINT, total INT)");
    db.exec("INSERT INTO customers (customers_id, name) VALUES (1, 'ada')");
    db.exec("INSERT INTO orders (orders_id, customers_id, total) "
            "VALUES (10, 1, 5)");

    auto obj = db.query("SELECT { name } FROM customers");
    REQUIRE(obj.rows.size() == 1);
    auto obj_s = std::get<std::string>(obj.rows[0][0]);
    CHECK(obj_s.find("ada") != std::string::npos);

    auto joined = db.query(
        "SELECT { name, orders: SELECT { total } FROM c->orders o } "
        "FROM customers c");
    REQUIRE(joined.rows.size() == 1);
    auto joined_s = std::get<std::string>(joined.rows[0][0]);
    CHECK(joined_s.find("ada") != std::string::npos);
    CHECK(joined_s.find("5") != std::string::npos);

    auto tree = db.query(
        "SELECT/1 { id, name, children: * } FROM categories "
        "RECURSE ON (parent_id) WHERE parent_id IS NULL");
    REQUIRE(tree.rows.size() == 1);
    auto tree_s = std::get<std::string>(tree.rows[0][0]);
    CHECK(tree_s.find("root") != std::string::npos);
    CHECK(tree_s.find("child") != std::string::npos);
    CHECK(tree_s.find("children") != std::string::npos);
}

TEST_CASE("postgres prediction rejects caller txn (T34.4)") {
    if (!server_ready()) {
        MESSAGE("no Postgres server — skipped");
        return;
    }
    Pg db("sqlpipe_r");
    db.exec(kItems);
    Replica replica(db.conn);
    replica.begin_prediction();
    replica.rollback_prediction();

    db.exec("BEGIN");
    CHECK_THROWS_AS(replica.begin_prediction(), Error);
    db.exec("ROLLBACK");
}

TEST_CASE("postgres peer ownership handshake (T34.4)") {
    if (!server_ready()) {
        MESSAGE("no Postgres server — skipped");
        return;
    }
    Pg a("sqlpipe_m");
    Pg b("sqlpipe_r");
    a.exec("CREATE TABLE left_t (id BIGINT PRIMARY KEY, v TEXT)");
    a.exec("CREATE TABLE right_t (id BIGINT PRIMARY KEY, v TEXT)");
    b.exec("CREATE TABLE left_t (id BIGINT PRIMARY KEY, v TEXT)");
    b.exec("CREATE TABLE right_t (id BIGINT PRIMARY KEY, v TEXT)");

    PeerConfig client_cfg;
    client_cfg.approve_any_ownership = true;  // the tests own both ends
    client_cfg.role = PeerRole::Client;
    client_cfg.owned_tables = {"left_t"};
    PeerConfig server_cfg;
    server_cfg.approve_any_ownership = true;  // the tests own both ends
    server_cfg.role = PeerRole::Server;

    Peer client(a.conn, client_cfg);
    Peer server(b.conn, server_cfg);
    sync_handshake(client, server);
    CHECK(client.state() == Peer::State::Live);
    CHECK(server.state() == Peer::State::Live);

    a.exec("INSERT INTO left_t (id, v) VALUES (1, 'from-a')");
    auto flushed = client.flush();
    for (const auto& om : flushed) {
        auto r = server.handle_message(om.msg);
        for (const auto& back : r.messages)
            client.handle_message(back.msg);
    }
    CHECK(b.scalar("SELECT v FROM left_t WHERE id = 1") == "from-a");
}

TEST_CASE("postgres: signed bucket limits retain mathematical ranges") {
    if (!std::getenv("PGPORT")) {
        MESSAGE("no isolated PGPORT — run with scripts/with-postgres.sh");
        return;
    }
    REQUIRE(server_ready());
    for (const auto rid : {INT64_MAX - 10, INT64_MIN}) {
        CAPTURE(rid);
        Pg source("sqlpipe_m"), target("sqlpipe_r");
        source.exec("CREATE TABLE t(id BIGINT PRIMARY KEY, v TEXT)");
        target.exec("CREATE TABLE t(id BIGINT PRIMARY KEY, v TEXT)");
        source.exec(("INSERT INTO t VALUES (" + std::to_string(rid) + ", 'master')").c_str());
        MasterConfig mc;
        ReplicaConfig rc;
        mc.bucket_size = rc.bucket_size = 1000;
        Master master(source.conn, mc);
        Replica replica(target.conn, rc);
        auto probe = replica.converge();
        REQUIRE(probe.size() == 1);
        auto response = master.handle_message(probe.front().msg);
        REQUIRE(response.size() == 1);
        auto decoded = deserialize(serialize(response.front().msg));
        const auto& ranges = std::get<NeedBucketsMsg>(decoded).ranges;
        REQUIRE(ranges.size() == 1);
        CHECK(ranges.front().lo == (rid < 0 ? INT64_MIN : 9223372036854775000LL));
        CHECK(ranges.front().hi == (rid < 0 ? -9223372036854775001LL : INT64_MAX));
        replica.reset();
        sync_handshake(master, replica);
        CHECK(replica.state() == Replica::State::Live);
        CHECK(target.scalar("SELECT v FROM t") == "master");
    }
}

TEST_CASE("postgres: a changeset on a table outside the replica's set is refused (T106)") {
    if (!server_ready()) {
        MESSAGE("no Postgres server — skipped");
        return;
    }
    Pg master_db("sqlpipe_m");
    Pg replica_db("sqlpipe_r");
    const char* secret = "CREATE TABLE secret(id BIGINT PRIMARY KEY, v TEXT)";
    for (auto* d : {&master_db, &replica_db}) {
        d->exec(kItems);
        d->exec(secret);
    }
    replica_db.exec("INSERT INTO secret VALUES (1, 'kept')");

    // What a hostile sender would produce: a changeset over every table.
    Changeset forged;
    {
        Master forger(master_db.conn);
        forger.exec("INSERT INTO secret VALUES (1, 'pwned')");
        auto out = forger.flush();
        REQUIRE(out.size() == 1);
        forged = std::get<ChangesetMsg>(out[0].msg).data;
    }
    // Leave the master as the replica has it: no row, no capture trigger.
    master_db.exec("DELETE FROM secret");
    master_db.exec("DROP TRIGGER IF EXISTS sqlpipe_outbox_secret ON secret");

    MasterConfig mc;
    ReplicaConfig rc;
    mc.table_filter = rc.table_filter = std::set<std::string>{"items"};
    Master master(master_db.conn, mc);
    Replica replica(replica_db.conn, rc);
    sync_handshake(master, replica);
    REQUIRE(replica.state() == Replica::State::Live);
    auto seq = replica.current_seq();

    CHECK_THROWS_AS(
        replica.handle_message(Message{ChangesetMsg{seq + 1, forged}}), Error);
    DiffReadyMsg diff;
    diff.seq = seq + 1;
    diff.patchset = forged;
    CHECK_THROWS_AS(replica.handle_message(Message{diff}), Error);

    CHECK(replica_db.scalar("SELECT v FROM secret WHERE id = 1") == "kept");
    CHECK(replica.current_seq() == seq);
}

// Third review, finding 3. To Postgres "Users" and users are two tables,
// and a bare Users is the second of them. One index that took them for
// one name told a watcher of either about a write to the other, told
// nobody when the other was then named, and ran a query on a dropped
// table when an unrelated one changed.
TEST_CASE("postgres: a subscription is told of its own table, by the name Postgres gives it") {
    if (!server_ready()) {
        MESSAGE("no Postgres server — skipped");
        return;
    }
    Pg db("sqlpipe_m");
    db.exec("CREATE TABLE \"Users\" (id BIGINT PRIMARY KEY, name TEXT)");
    db.exec("CREATE TABLE users (id BIGINT PRIMARY KEY, name TEXT)");

    QueryWatch watch(db.conn);
    auto quoted = watch.subscribe("SELECT id FROM \"Users\" ORDER BY id");
    auto lower = watch.subscribe("SELECT id FROM users ORDER BY id");
    auto bare = watch.subscribe("SELECT id FROM Users ORDER BY id");  // users, to Postgres
    auto ids = [](const std::vector<QueryResult>& results) {
        std::set<SubscriptionId> out;
        for (const auto& r : results) out.insert(r.id);
        return out;
    };
    CHECK(ids(watch.notify(std::set<std::string>{})) ==
          std::set<SubscriptionId>{quoted, lower, bare});

    db.exec("INSERT INTO \"Users\" VALUES (1, 'a')");
    db.exec("INSERT INTO users VALUES (2, 'b')");
    CHECK(ids(watch.notify({"users"})) == std::set<SubscriptionId>{lower, bare});
    auto told = watch.notify({"Users"});
    REQUIRE(told.size() == 1);
    CHECK(told[0].id == quoted);
    CHECK(told[0].rows.size() == 1);

    // A watcher of a table that is gone is not run for another's change.
    db.exec("DROP TABLE \"Users\"");
    db.exec("INSERT INTO users VALUES (3, 'c')");
    std::vector<QueryResult> after;
    CHECK_NOTHROW(after = watch.notify({"users"}));
    CHECK(ids(after) == std::set<SubscriptionId>{lower, bare});
}

// The same through a replica, which names the tables a changeset touched.
TEST_CASE("postgres: a replica's subscribers are told of the table that changed, not its namesake") {
    if (!server_ready()) {
        MESSAGE("no Postgres server — skipped");
        return;
    }
    Pg master_db("sqlpipe_m");
    Pg replica_db("sqlpipe_r");
    for (Pg* db : {&master_db, &replica_db}) {
        db->exec("CREATE TABLE \"Users\" (id BIGINT PRIMARY KEY, name TEXT)");
        db->exec("CREATE TABLE users (id BIGINT PRIMARY KEY, name TEXT)");
    }
    Master master(master_db.conn);
    Replica replica(replica_db.conn);
    handshake(master, replica);
    REQUIRE(replica.state() == Replica::State::Live);
    QueryWatch watch(replica_db.conn);
    auto quoted = watch.subscribe("SELECT id FROM \"Users\" ORDER BY id");
    auto lower = watch.subscribe("SELECT id FROM users ORDER BY id");
    auto bare = watch.subscribe("SELECT id FROM USERS ORDER BY id");
    // What the watch tells of the tables a delivery changed.
    auto told_of = [&](const HandleResult& hr) {
        std::set<std::string> tables;
        for (const auto& ev : hr.changes) tables.insert(ev.table);
        return watch.notify(tables);
    };
    std::set<SubscriptionId> got;
    // Each new subscription's first result comes with the first notify.
    for (const auto& r : watch.notify(std::set<std::string>{})) got.insert(r.id);
    CHECK(got == std::set<SubscriptionId>{quoted, lower, bare});

    master.exec("INSERT INTO users (id, name) VALUES (1, 'a')");
    got.clear();
    for (const auto& r : told_of(deliver(master.flush(), replica))) got.insert(r.id);
    CHECK(got == std::set<SubscriptionId>{lower, bare});

    master.exec("INSERT INTO \"Users\" (id, name) VALUES (5, 'q')");
    auto second = told_of(deliver(master.flush(), replica));
    REQUIRE(second.size() == 1);
    CHECK(second[0].id == quoted);

    master.exec("INSERT INTO users (id, name) VALUES (2, 'b')");
    got.clear();
    for (const auto& r : told_of(deliver(master.flush(), replica))) got.insert(r.id);
    CHECK(got == std::set<SubscriptionId>{lower, bare});
}

// Fourth review. The tables of a Postgres query were taken from its text,
// so a view, or a table read in a subquery, was a table nobody wrote to:
// its subscriber was never told. Only a plain SELECT over stored tables
// is told by table; anything else runs again at every notify.
TEST_CASE("postgres: a subscription on a view or a subquery is told when its table changes") {
    if (!server_ready()) {
        MESSAGE("no Postgres server — skipped");
        return;
    }
    Pg db("sqlpipe_m");
    db.exec("CREATE TABLE users (id BIGINT PRIMARY KEY, name TEXT)");
    db.exec("CREATE TABLE other (id BIGINT PRIMARY KEY)");
    db.exec("CREATE VIEW seen AS SELECT id, name FROM users");

    QueryWatch watch(db.conn);
    auto view = watch.subscribe("SELECT id FROM seen ORDER BY id");
    auto inner = watch.subscribe(
        "SELECT id FROM other WHERE id IN (SELECT id FROM users) ORDER BY id");
    auto plain = watch.subscribe("SELECT id FROM other ORDER BY id");
    auto ids = [](const std::vector<QueryResult>& results) {
        std::set<SubscriptionId> out;
        for (const auto& r : results) out.insert(r.id);
        return out;
    };
    CHECK(ids(watch.notify(std::set<std::string>{})) ==
          std::set<SubscriptionId>{view, inner, plain});

    db.exec("INSERT INTO other VALUES (1)");
    CHECK(ids(watch.notify({"other"})) == std::set<SubscriptionId>{plain});

    // Only users changed; neither query names it as a table of its own.
    db.exec("INSERT INTO users VALUES (1, 'a')");
    auto told = watch.notify({"users"});
    CHECK(ids(told) == std::set<SubscriptionId>{view, inner});
    for (const auto& r : told) CHECK(r.rows.size() == 1);

    // The plain one is still told by table: nothing for it here.
    db.exec("INSERT INTO users VALUES (2, 'b')");
    CHECK(ids(watch.notify({"users"})) == std::set<SubscriptionId>{view});
}

// Fifth review. A table others inherit from returns their rows too, and
// a notify for a child names only the child.
TEST_CASE("postgres: a subscription on an inheritance parent is told of its children") {
    if (!server_ready()) {
        MESSAGE("no Postgres server — skipped");
        return;
    }
    Pg db("sqlpipe_m");
    db.exec("CREATE TABLE parent (id BIGINT PRIMARY KEY)");
    db.exec("CREATE TABLE child () INHERITS (parent)");
    db.exec("CREATE TABLE apart (id BIGINT PRIMARY KEY)");

    QueryWatch watch(db.conn);
    auto parent = watch.subscribe("SELECT id FROM parent ORDER BY id");
    auto child = watch.subscribe("SELECT id FROM child ORDER BY id");
    auto apart = watch.subscribe("SELECT id FROM apart ORDER BY id");
    // A function may read anything.
    auto counted = watch.subscribe("SELECT id FROM apart WHERE id <= length('ab') ORDER BY id");
    auto ids = [](const std::vector<QueryResult>& results) {
        std::set<SubscriptionId> out;
        for (const auto& r : results) out.insert(r.id);
        return out;
    };
    CHECK(ids(watch.notify(std::set<std::string>{})) ==
          std::set<SubscriptionId>{parent, child, apart, counted});

    db.exec("INSERT INTO child VALUES (2)");
    auto told = watch.notify({"child"});
    CHECK(ids(told) == std::set<SubscriptionId>{parent, child});
    for (const auto& r : told) CHECK(r.rows.size() == 1);

    // A plain table is still told by its own name alone.
    db.exec("INSERT INTO apart VALUES (1)");
    CHECK(ids(watch.notify({"apart"})) == std::set<SubscriptionId>{apart, counted});
    db.exec("INSERT INTO child VALUES (3)");
    CHECK(ids(watch.notify({"child"})) == std::set<SubscriptionId>{parent, child});
}


// ── Large values on the Postgres engine (docs/design/large-values.md) ──

namespace {

const char* kBlobs = "CREATE TABLE blobs (id BIGINT PRIMARY KEY, v TEXT)";

/// Run a replica's messages to the master and back until neither has more.
void pg_pump(Master& master, Replica& replica, std::vector<OutMessage> to_master) {
    while (!to_master.empty()) {
        std::vector<OutMessage> next;
        for (const auto& out : to_master) {
            for (const auto& reply : master.handle_message(deserialize(serialize(out.msg)))) {
                auto r = replica.handle_message(deserialize(serialize(reply.msg)));
                next.insert(next.end(), r.messages.begin(), r.messages.end());
            }
        }
        to_master = std::move(next);
    }
}

constexpr std::size_t kMiB = 1024 * 1024;

} // namespace

// A flush larger than one message goes as parts of one changeset, under one
// sequence number, and the replica applies them in one transaction. Before,
// the engine's changeset was cut as if it were SQLite's, which it is not,
// and the flush threw with the outbox already drained.
TEST_CASE("postgres: a flush larger than one message goes as parts, applied together") {
    if (!server_ready()) {
        MESSAGE("no Postgres server — skipped");
        return;
    }
    Pg master_db("sqlpipe_m");
    Pg replica_db("sqlpipe_r");
    master_db.exec(kBlobs);
    replica_db.exec(kBlobs);
    Master master(master_db.conn);
    Replica replica(replica_db.conn);
    handshake(master, replica);
    REQUIRE(replica.state() == Replica::State::Live);

    const Seq before = master.current_seq();
    master.exec(("BEGIN; INSERT INTO blobs SELECT i, repeat(chr(64 + i::int), " +
                 std::to_string(17 * kMiB) + ") FROM generate_series(1, 4) AS i; COMMIT")
                    .c_str());
    std::vector<OutMessage> msgs;
    REQUIRE_NOTHROW(msgs = master.flush());
    REQUIRE(msgs.size() >= 3);
    // n parts take n sequence numbers: n - 1 empty changesets, then the
    // parts under the last.
    const auto n = std::get<ChangesetMsg>(msgs.back().msg).parts;
    REQUIRE(n >= 2);
    REQUIRE(msgs.size() == 2 * n - 1);
    CHECK(master.current_seq() == before + static_cast<Seq>(n));
    for (std::size_t i = 0; i < msgs.size(); ++i) {
        auto* cs = std::get_if<ChangesetMsg>(&msgs[i].msg);
        REQUIRE(cs);
        if (i + 1 < n) {
            CHECK(cs->parts == 1);
            CHECK(cs->seq == before + 1 + static_cast<Seq>(i));
        } else {
            CHECK(cs->parts == n);
            CHECK(cs->part == i + 1 - n);
            CHECK(cs->seq == before + static_cast<Seq>(n));
        }
        auto wire = serialize(msgs[i].msg);
        CHECK(wire.size() <= kMaxMessageSize + 4);
        replica.handle_message(deserialize(wire));
        if (i + 1 < msgs.size()) CHECK(replica_db.count("blobs") == 0);
    }
    CHECK(replica.state() == Replica::State::Live);
    CHECK(replica.current_seq() == master.current_seq());
    CHECK(replica_db.count("blobs") == 4);
    CHECK(replica_db.scalar("SELECT sum(length(v)) FROM blobs") ==
          std::to_string(4 * 17 * kMiB));
}

// A write no message could carry is refused where it is made, in any
// session: the outbox trigger raises program_limit_exceeded (54000) and
// the transaction fails, so the row never exists to be withheld. Before,
// the commit was accepted, the flush left a gap and asked replicas to
// converge, and the diff left the row out for ever.
TEST_CASE("postgres: a write no message could carry is refused") {
    if (!server_ready()) {
        MESSAGE("no Postgres server — skipped");
        return;
    }
    Pg master_db("sqlpipe_m");
    Pg replica_db("sqlpipe_r");
    master_db.exec(kBlobs);
    replica_db.exec(kBlobs);
    Master master(master_db.conn);
    Replica replica(replica_db.conn);
    handshake(master, replica);
    REQUIRE(replica.state() == Replica::State::Live);
    const Seq before = master.current_seq();

    const auto big = std::to_string(kMaxMessageSize + 1024);
    std::string what;
    try {
        master.exec(("BEGIN; INSERT INTO blobs VALUES (1, repeat('x', " + big + ")); "
                     "INSERT INTO blobs VALUES (2, 'small'); COMMIT").c_str());
    } catch (const std::exception& e) {
        what = e.what();
    }
    CHECK(what.find("could never be replicated") != std::string::npos);
    master_db.exec("ROLLBACK");
    // An update that grows a row past the limit is refused as well.
    master.exec("INSERT INTO blobs VALUES (3, 'small')");
    what.clear();
    try {
        master.exec(("UPDATE blobs SET v = repeat('y', " + big + ") WHERE id = 3").c_str());
    } catch (const std::exception& e) {
        what = e.what();
    }
    CHECK(what.find("could never be replicated") != std::string::npos);
    master_db.exec("ROLLBACK");
    CHECK(master_db.count("blobs") == 1);
    deliver(master.flush(), replica);
    CHECK(replica.state() == Replica::State::Live);
    CHECK(master.current_seq() == before + 1);
    CHECK(replica_db.count("blobs") == 1);
    CHECK(master.rows_too_large() == 0);
}

// A parent no message carries, there before the Master (so no trigger
// refused it), and a child that refers to it. The diff leaves the parent
// out and says so (DiffReadyMsg::withheld, protocol 11): the replica holds
// every other row, stays Live, and reports what it lacks. Before, the
// replica committed the orphan and reported nothing; only the master's
// rows_too_large told anyone.
TEST_CASE("postgres: a parent no message carries leaves the replica Live and says what it lacks") {
    if (!server_ready()) {
        MESSAGE("no Postgres server — skipped");
        return;
    }
    const char* schema =
        "CREATE TABLE parent (id BIGINT PRIMARY KEY, v TEXT);"
        "CREATE TABLE child (id BIGINT PRIMARY KEY, p BIGINT REFERENCES parent(id))";
    Pg master_db("sqlpipe_m");
    Pg replica_db("sqlpipe_r");
    master_db.exec(schema);
    replica_db.exec(schema);
    master_db.exec(("INSERT INTO parent VALUES (1, repeat('x', " +
                    std::to_string(kMaxMessageSize + 1024) + ")), (2, 'small')").c_str());
    master_db.exec("INSERT INTO child VALUES (1, 1), (2, 2)");
    Master master(master_db.conn);
    Replica replica(replica_db.conn);
    CHECK(replica.rows_withheld() == 0);
    REQUIRE_NOTHROW(pg_pump(master, replica, replica.converge()));
    CHECK(replica.state() == Replica::State::Live);
    CHECK(replica_db.scalar("SELECT string_agg(id::text, ',') FROM parent") == "2");
    CHECK(replica_db.count("child") == 2);
    CHECK(replica.rows_withheld() == 1);
    CHECK(master.rows_too_large() >= 1);
    // Kept with the rows: a new Replica on the same database reads it.
    {
        Replica again(replica_db.conn);
        CHECK(again.rows_withheld() == 1);
    }
    // Once the master's rows fit, the next complete diff clears it.
    master_db.exec("UPDATE parent SET v = 'small now' WHERE id = 1");
    deliver(master.flush(), replica);
    REQUIRE_NOTHROW(pg_pump(master, replica, replica.converge()));
    CHECK(replica.state() == Replica::State::Live);
    CHECK(replica_db.count("parent") == 2);
    CHECK(replica.rows_withheld() == 0);
}

// Protocol 11 tells a Postgres replica that takes parts from one built
// before them (8). A session at 8 gets a commit larger than one message as
// consecutive sequence numbers, each a whole changeset, as an 8 applies
// them (share_for_version); a refused 11 offers 8. Before, both spoke 8,
// and the older replica was sent parts it could not take.
TEST_CASE("postgres: a replica at 8 gets a large commit as consecutive sequences") {
    if (!server_ready()) {
        MESSAGE("no Postgres server — skipped");
        return;
    }
    Pg master_db("sqlpipe_m");
    Pg replica_db("sqlpipe_r");
    master_db.exec(kBlobs);
    replica_db.exec(kBlobs);
    Master master(master_db.conn);
    {
        // What an older replica says.
        auto answer = master.handle_message(
            HelloMsg{kPostgresBaseProtocolVersion, master.schema_version(), {}, -1});
        REQUIRE(answer.size() == 1);
        auto* hello = std::get_if<HelloMsg>(&answer[0].msg);
        REQUIRE(hello);
        CHECK(hello->protocol_version == kPostgresBaseProtocolVersion);
        auto refused = master.handle_message(
            HelloMsg{kProtocolVersion, master.schema_version(), {}, -1});
        auto* e = std::get_if<ErrorMsg>(&refused.at(0).msg);
        REQUIRE(e);
        CHECK(e->detail == "unsupported protocol version: 10 (this side speaks 8 and 11)");
    }
    Replica replica(replica_db.conn);
    CHECK(std::get<HelloMsg>(replica.hello().msg).protocol_version == kPostgresProtocolVersion);
    // An older master refuses 11; the replica offers 8 next, and then stops.
    auto hr = replica.handle_message(Message{ErrorMsg{ErrorCode::ProtocolError,
        "unsupported protocol version: 11 (this side speaks 8)"}});
    REQUIRE(hr.messages.size() == 1);
    CHECK(std::get<HelloMsg>(hr.messages[0].msg).protocol_version ==
          kPostgresBaseProtocolVersion);
    replica.reset();
    handshake(master, replica);
    REQUIRE(replica.state() == Replica::State::Live);

    const Seq before = master.current_seq();
    master.exec(("BEGIN; INSERT INTO blobs SELECT i, repeat(chr(64 + i::int), " +
                 std::to_string(17 * kMiB) + ") FROM generate_series(1, 4) AS i; COMMIT")
                    .c_str());
    std::vector<OutMessage> msgs;
    REQUIRE_NOTHROW(msgs = share_for_version(master.flush(), kPostgresBaseProtocolVersion));
    REQUIRE(msgs.size() >= 2);
    Seq expect = before;
    for (auto& out : msgs) {
        auto* cs = std::get_if<ChangesetMsg>(&out.msg);
        REQUIRE(cs);
        CHECK(cs->parts <= 1);
        CHECK(cs->seq == ++expect);
        CHECK(serialize(out.msg).size() <= kMaxMessageSize + 4);
    }
    CHECK(master.current_seq() == expect);
    deliver(msgs, replica);
    CHECK(replica.state() == Replica::State::Live);
    CHECK(replica.current_seq() == master.current_seq());
    CHECK(replica_db.count("blobs") == 4);
}

// Children ahead of their parents (a deferred key) in a commit larger than
// one message. A replica at 8 and a Peer (which runs at 8) take each part
// as a changeset of its own; Postgres applies them with its triggers off,
// foreign key checks included, so the children's part is not refused and
// the rows all arrive. A replica at 11 takes the parts as one.
TEST_CASE("postgres: a foreign key across the split reaches a replica at 8 and a Peer") {
    if (!server_ready()) {
        MESSAGE("no Postgres server — skipped");
        return;
    }
    const char* schema =
        "CREATE TABLE parent (id BIGINT PRIMARY KEY, v TEXT);"
        "CREATE TABLE child (id BIGINT PRIMARY KEY, "
        "p BIGINT REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED, v TEXT);"
        "CREATE TABLE notes (id BIGINT PRIMARY KEY, v TEXT)";
    const std::string big = std::to_string(17 * kMiB);
    const std::string commit =
        "BEGIN; INSERT INTO child SELECT i, i, repeat('c', " + big +
        ") FROM generate_series(1, 4) AS i; INSERT INTO parent SELECT i, 'p' "
        "FROM generate_series(1, 4) AS i; COMMIT";
    auto holds_all = [](Pg& db) {
        CHECK(db.count("child") == 4);
        CHECK(db.count("parent") == 4);
        CHECK(db.count("child WHERE p NOT IN (SELECT id FROM parent)") == 0);
    };

    SUBCASE("a replica at 8") {
        Pg master_db("sqlpipe_m");
        Pg replica_db("sqlpipe_r");
        master_db.exec(schema);
        replica_db.exec(schema);
        Master master(master_db.conn);
        ReplicaConfig rc;
        rc.protocol_version = kPostgresBaseProtocolVersion;
        Replica replica(replica_db.conn, rc);
        handshake(master, replica);
        REQUIRE(replica.state() == Replica::State::Live);
        master.exec(commit.c_str());
        auto share = share_for_version(master.flush(), kPostgresBaseProtocolVersion);
        REQUIRE(share.size() >= 2);
        for (auto& out : share) CHECK(std::get<ChangesetMsg>(out.msg).parts == 1);
        auto hr = deliver(share, replica);
        pg_pump(master, replica, std::move(hr.messages));
        CHECK(replica.state() == Replica::State::Live);
        CHECK(replica.current_seq() == master.current_seq());
        holds_all(replica_db);
    }
    SUBCASE("a Peer") {
        Pg a("sqlpipe_m");
        Pg b("sqlpipe_r");
        a.exec(schema);
        b.exec(schema);
        PeerConfig cc, sc;
        cc.approve_any_ownership = true;  // the tests own both ends
        sc.approve_any_ownership = true;  // the tests own both ends
        cc.role = PeerRole::Client;
        cc.owned_tables = {"parent", "child"};
        sc.role = PeerRole::Server;
        sc.owned_tables = {"notes"};
        Peer client(a.conn, cc);
        Peer server(b.conn, sc);
        sync_handshake(client, server);
        REQUIRE(client.state() == Peer::State::Live);
        a.exec(commit.c_str());
        std::vector<PeerOutMessage> msgs = client.flush();
        REQUIRE(msgs.size() >= 2);
        for (int n = 0; n < 50 && !msgs.empty(); ++n) {
            std::vector<PeerOutMessage> back;
            for (auto& x : msgs) {
                auto* receiver = n % 2 == 0 ? &server : &client;
                for (auto& y : receiver->handle_message(x.msg).messages) back.push_back(y);
            }
            msgs = std::move(back);
        }
        CHECK(client.state() == Peer::State::Live);
        CHECK(server.state() == Peer::State::Live);
        holds_all(b);
    }
}

#endif
