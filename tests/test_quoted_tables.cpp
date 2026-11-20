// SPDX-License-Identifier: Apache-2.0
#include <doctest.h>
#include <sqlpipe.h>
using namespace sqlpipe;
TEST_CASE("quoted table names survive schema inspection and live replication") {
    Database source(":memory:"), target(":memory:");
    const char* schema = "CREATE TABLE \"owner's rows\" (id INTEGER PRIMARY KEY, value TEXT)";
    source.exec(schema); target.exec(schema);
    Master master(source.handle());
    Replica replica(target.handle());
    sync_handshake(master, replica);
    source.exec("INSERT INTO \"owner's rows\" VALUES (1, 'ok')");
    for (auto& msg : master.flush()) replica.handle_message(msg.msg);
    CHECK(query(source.handle(), "SELECT * FROM \"owner's rows\"").rows ==
          query(target.handle(), "SELECT * FROM \"owner's rows\"").rows);
}

TEST_CASE("diff sync handles a newly created table with an embedded double quote") {
    Database master_db(":memory:");
    Database replica_db(":memory:");
    Master master(master_db.handle());
    constexpr auto schema = R"(CREATE TABLE "a""b" (id INTEGER PRIMARY KEY, value TEXT))";
    master_db.exec(schema);
    replica_db.exec(schema);
    master_db.exec(R"(INSERT INTO "a""b" VALUES (1, 'new'))");
    replica_db.exec(R"(INSERT INTO "a""b" VALUES (2, 'remove'))");
    Replica replica(replica_db.handle());

    sync_handshake(master, replica);

    REQUIRE(replica.state() == Replica::State::Live);
    auto rows = replica_db.query(R"(SELECT id, value FROM "a""b")");
    REQUIRE(rows.rows.size() == 1);
    CHECK(rows.rows[0] == std::vector<Value>{int64_t{1}, std::string{"new"}});
}
