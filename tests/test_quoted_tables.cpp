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
