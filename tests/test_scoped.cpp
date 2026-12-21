// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0
//
// 🎯T113: a replica that holds part of the database. Its scope travels in
// every round; the master, through a MasterView, compares, diffs and
// streams only the rows in scope. The oracle throughout is SQL run on the
// master: the replica must hold exactly the rows the scope's predicate
// selects there.
#include <doctest.h>
#include <sqlpipe.h>

#include <cstdint>
#include <cstdio>
#include <limits>
#include <random>
#include <sqlite3.h>
#include <string>
#include <unistd.h>
#include <vector>

using namespace sqlpipe;

namespace {

struct DB {
    sqlite3* db = nullptr;
    DB() { sqlite3_open(":memory:", &db); }
    explicit DB(const std::string& path) { sqlite3_open(path.c_str(), &db); }
    ~DB() { if (db) sqlite3_close(db); }
    void exec(const std::string& sql) {
        char* err = nullptr;
        if (sqlite3_exec(db, sql.c_str(), nullptr, nullptr, &err) != SQLITE_OK) {
            std::string msg = err ? err : "error";
            sqlite3_free(err);
            throw std::runtime_error(msg + ": " + sql);
        }
    }
    // Every row of a query as text, one per line.
    std::string dump(const std::string& sql) {
        std::string out;
        for (const auto& row : query(db, sql).rows) {
            for (const auto& v : row) {
                if (auto* i = std::get_if<std::int64_t>(&v)) out += std::to_string(*i);
                else if (auto* d = std::get_if<double>(&v)) out += std::to_string(*d);
                else if (auto* s = std::get_if<std::string>(&v)) out += *s;
                else out += "NULL";
                out += '|';
            }
            out += '\n';
        }
        return out;
    }
    std::int64_t count(const std::string& table, const std::string& where = "1") {
        auto r = query(db, "SELECT count(*) FROM " + table + " WHERE " + where);
        return std::get<std::int64_t>(r.rows[0][0]);
    }
};

const char* kSchema =
    "CREATE TABLE customers (id INTEGER PRIMARY KEY, name TEXT, region TEXT);"
    "CREATE TABLE orders (id INTEGER PRIMARY KEY,"
    "                     customer_id INTEGER REFERENCES customers(id), total REAL);"
    "CREATE TABLE items (id INTEGER PRIMARY KEY,"
    "                    order_id INTEGER REFERENCES orders(id), sku TEXT);"
    "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT);";

const char* kData =
    "INSERT INTO customers VALUES (1, 'Ada', 'EU'), (2, 'Grace', 'US'),"
    "                             (3, 'Linus', 'EU'), (4, 'Ken', 'APAC');"
    "INSERT INTO orders VALUES (10, 1, 5.0), (11, 1, 6.5), (12, 2, 7.0),"
    "                          (13, 3, 8.0), (14, 4, 9.0);"
    "INSERT INTO items VALUES (100, 10, 'a'), (101, 11, 'b'), (102, 12, 'c'),"
    "                         (103, 13, 'd'), (104, 14, 'e');"
    "INSERT INTO notes VALUES (1, 'public'), (2, 'also public');";

Message wire(const Message& m) { return deserialize(serialize(m)); }

// Replica and view talk until both are quiet. Every message crosses the
// wire format.
void pump(MasterView& view, Replica& replica, std::vector<OutMessage> to_master) {
    for (int guard = 0; !to_master.empty(); ++guard) {
        REQUIRE(guard < 200);
        std::vector<OutMessage> next;
        for (auto& out : to_master) {
            for (auto& reply : view.handle_message(wire(out.msg))) {
                auto hr = replica.handle_message(wire(reply.msg));
                next.insert(next.end(), hr.messages.begin(), hr.messages.end());
            }
        }
        to_master = std::move(next);
    }
}

void converge(MasterView& view, Replica& replica) {
    pump(view, replica, replica.converge());
}

// Hand a replica its share of a flush, and carry on whatever that starts.
void deliver(MasterView& view, Replica& replica,
             const std::vector<OutMessage>& flushed) {
    std::vector<OutMessage> back;
    for (auto& m : view.filter(flushed)) {
        auto hr = replica.handle_message(wire(m.msg));
        back.insert(back.end(), hr.messages.begin(), hr.messages.end());
    }
    pump(view, replica, std::move(back));
}

ScopeTerm eq(std::string column, Value v) {
    return ScopeTerm{std::move(column), ScopeOp::Eq, {std::move(v)}};
}

// EU customers, their orders, and those orders' items.
Scope eu_scope() {
    Scope s;
    s.where("customers", {eq("region", std::string("EU"))});
    s.where("orders", {}, {{"customer_id", "customers"}});
    s.where("items", {}, {{"order_id", "orders"}});
    return s;
}

const char* kEuCustomers = "region = 'EU'";
const char* kEuOrders =
    "customer_id IN (SELECT id FROM customers WHERE region = 'EU')";
const char* kEuItems =
    "order_id IN (SELECT id FROM orders WHERE customer_id IN "
    "(SELECT id FROM customers WHERE region = 'EU'))";

// The replica holds exactly what the predicates select on the master.
void check_eu(DB& m, DB& r) {
    CHECK(r.dump("SELECT * FROM customers ORDER BY id") ==
          m.dump(std::string("SELECT * FROM customers WHERE ") + kEuCustomers + " ORDER BY id"));
    CHECK(r.dump("SELECT * FROM orders ORDER BY id") ==
          m.dump(std::string("SELECT * FROM orders WHERE ") + kEuOrders + " ORDER BY id"));
    CHECK(r.dump("SELECT * FROM items ORDER BY id") ==
          m.dump(std::string("SELECT * FROM items WHERE ") + kEuItems + " ORDER BY id"));
    CHECK(r.count("notes") == 0);
}

struct Pair {
    DB m, r;
    Pair() {
        m.exec(kSchema);
        m.exec(kData);
        r.exec(kSchema);
    }
};

}  // namespace

TEST_CASE("scoped: a replica holds the rows its scope admits, and no others") {
    Pair p;
    Master master(p.m.db);
    MasterView view(master);
    Replica replica(p.r.db);
    replica.set_scope(eu_scope());
    converge(view, replica);
    REQUIRE(replica.state() == Replica::State::Live);
    CHECK(view.scoped());
    check_eu(p.m, p.r);
    CHECK(p.r.count("customers") == 2);
    CHECK(p.r.count("orders") == 3);
    CHECK(replica.current_seq() == master.current_seq());

    SUBCASE("live changes: only rows in scope arrive") {
        p.m.exec("INSERT INTO customers VALUES (5, 'Edsger', 'EU'), (6, 'Barbara', 'US')");
        p.m.exec("INSERT INTO orders VALUES (15, 5, 1.0), (16, 6, 2.0)");
        p.m.exec("UPDATE orders SET total = 55 WHERE id = 10");
        p.m.exec("DELETE FROM orders WHERE id = 11");
        deliver(view, replica, master.flush());
        CHECK(replica.state() == Replica::State::Live);
        check_eu(p.m, p.r);
        CHECK(p.r.count("customers", "id = 6") == 0);
        CHECK(p.r.count("orders", "id = 16") == 0);
        CHECK(replica.current_seq() == master.current_seq());
    }

    SUBCASE("a row that leaves the scope is removed, with what follows it") {
        p.m.exec("UPDATE customers SET region = 'US' WHERE id = 1");
        deliver(view, replica, master.flush());
        check_eu(p.m, p.r);
        CHECK(p.r.count("customers", "id = 1") == 0);
        // Ada's orders and their items were not written, and are gone.
        CHECK(p.r.count("orders", "customer_id = 1") == 0);
        CHECK(p.r.count("items", "order_id IN (10, 11)") == 0);
    }

    SUBCASE("a row that enters the scope arrives whole, with what follows it") {
        p.m.exec("UPDATE customers SET region = 'EU' WHERE id = 2");
        deliver(view, replica, master.flush());
        check_eu(p.m, p.r);
        CHECK(p.r.dump("SELECT name, region FROM customers WHERE id = 2") == "Grace|EU|\n");
        CHECK(p.r.count("orders", "id = 12") == 1);
        CHECK(p.r.count("items", "id = 102") == 1);
    }

    SUBCASE("an order moved to another customer moves in or out") {
        p.m.exec("UPDATE orders SET customer_id = 2 WHERE id = 10");  // out
        p.m.exec("UPDATE orders SET customer_id = 3 WHERE id = 14");  // in
        deliver(view, replica, master.flush());
        check_eu(p.m, p.r);
        CHECK(p.r.count("items", "id = 100") == 0);
        CHECK(p.r.count("items", "id = 104") == 1);
    }

    SUBCASE("a flush that touches nothing in scope still advances the sequence") {
        p.m.exec("UPDATE customers SET name = 'Grace H' WHERE id = 2");
        p.m.exec("INSERT INTO notes VALUES (3, 'x')");
        auto share = view.filter(master.flush());
        REQUIRE(share.size() == 1);
        auto& cs = std::get<ChangesetMsg>(share[0].msg);
        CHECK(cs.scoped);
        CHECK(cs.data.empty());
        // The touched rows that are not in scope are named as gone; the
        // replica never held them, and dropping them again is harmless.
        REQUIRE(cs.deletes.size() == 1);
        CHECK(cs.deletes[0].table == "customers");
        CHECK(cs.deletes[0].rowids == std::vector<std::int64_t>{2});
        replica.handle_message(wire(share[0].msg));
        CHECK(replica.state() == Replica::State::Live);
        CHECK(replica.current_seq() == master.current_seq());
        check_eu(p.m, p.r);
    }

    SUBCASE("an update to a column the scope does not read leaves followers alone") {
        p.m.exec("UPDATE customers SET name = 'Ada L' WHERE id = 1");
        auto share = view.filter(master.flush());
        REQUIRE(share.size() == 1);
        // One customer row; her orders and items are not resent.
        CHECK(std::get<ChangesetMsg>(share[0].msg).deletes.empty());
        auto hr = replica.handle_message(wire(share[0].msg));
        CHECK(hr.changes.size() == 1);
        check_eu(p.m, p.r);
    }

    SUBCASE("widening and narrowing the scope is served by the next converge") {
        Scope wider = eu_scope();
        wider.where("customers", {eq("region", std::string("US"))});
        wider.whole("notes");
        replica.set_scope(wider);
        converge(view, replica);
        CHECK(replica.state() == Replica::State::Live);
        CHECK(p.r.count("customers") == 3);
        CHECK(p.r.count("orders") == 4);
        CHECK(p.r.count("notes") == 2);

        Scope narrower;
        narrower.where("customers", {eq("id", std::int64_t{3})});
        replica.set_scope(narrower);
        converge(view, replica);
        CHECK(p.r.dump("SELECT id FROM customers") == "3|\n");
        // Tables the scope no longer lists are emptied.
        CHECK(p.r.count("orders") == 0);
        CHECK(p.r.count("notes") == 0);

        replica.set_scope(std::nullopt);
        converge(view, replica);
        CHECK(!view.scoped());
        CHECK(p.r.dump("SELECT * FROM customers ORDER BY id") ==
              p.m.dump("SELECT * FROM customers ORDER BY id"));
        CHECK(p.r.count("items") == 5);
        // And it is an ordinary replica again.
        p.m.exec("INSERT INTO notes VALUES (9, 'all')");
        auto flushed = master.flush();
        auto share = view.filter(flushed);
        REQUIRE(share.size() == flushed.size());
        CHECK(serialize(share[0].msg) == serialize(flushed[0].msg));
        deliver(view, replica, flushed);
        CHECK(p.r.count("notes", "id = 9") == 1);
    }

    SUBCASE("a round started over a stale scope does not decide the diff") {
        // The replica narrows its scope while a round for the old one is
        // open. Each round is answered against the scope it was sent with.
        p.m.exec("UPDATE orders SET total = 99 WHERE id = 13");
        (void)master.flush();  // lost: the replica now differs
        auto old_round = replica.converge();
        Scope narrower;
        narrower.where("customers", {eq("id", std::int64_t{3})});
        replica.set_scope(narrower);
        auto new_round = replica.converge();
        auto a = view.handle_message(wire(old_round[0].msg));
        auto b = view.handle_message(wire(new_round[0].msg));
        std::vector<OutMessage> back;
        for (auto* batch : {&a, &b}) {
            for (auto& m : *batch) {
                auto hr = replica.handle_message(wire(m.msg));
                back.insert(back.end(), hr.messages.begin(), hr.messages.end());
            }
        }
        pump(view, replica, std::move(back));
        CHECK(replica.state() == Replica::State::Live);
        CHECK(p.r.dump("SELECT id FROM customers") == "3|\n");
        CHECK(p.r.count("orders") == 0);
    }
}

TEST_CASE("scoped: the server's limit cannot be widened") {
    Pair p;
    Master master(p.m.db);
    MasterViewConfig cfg;
    cfg.limit = Scope{};
    cfg.limit->where("customers", {eq("region", std::string("EU"))});
    cfg.limit->where("orders", {}, {{"customer_id", "customers"}});
    MasterView view(master, cfg);
    Replica replica(p.r.db);

    SUBCASE("a replica that asks for nothing in particular gets the limit") {
        converge(view, replica);
        CHECK(replica.state() == Replica::State::Live);
        CHECK(p.r.count("customers") == 2);
        CHECK(p.r.count("orders") == 3);
        CHECK(p.r.count("notes") == 0);
        CHECK(p.r.count("items") == 0);
    }

    SUBCASE("a replica that asks for everything gets the limit") {
        Scope all;
        all.whole("customers").whole("orders").whole("notes").whole("items");
        replica.set_scope(all);
        converge(view, replica);
        CHECK(p.r.count("customers") == 2);
        CHECK(p.r.count("customers", "region <> 'EU'") == 0);
        CHECK(p.r.count("orders") == 3);
        CHECK(p.r.count("notes") == 0);
        // Live changes too.
        p.m.exec("INSERT INTO customers VALUES (7, 'Out', 'US'), (8, 'In', 'EU')");
        p.m.exec("INSERT INTO notes VALUES (5, 'secret')");
        deliver(view, replica, master.flush());
        CHECK(p.r.count("customers") == 3);
        CHECK(p.r.count("customers", "id = 7") == 0);
        CHECK(p.r.count("notes") == 0);
    }

    SUBCASE("a replica may narrow inside the limit") {
        Scope one;
        one.where("customers", {eq("id", std::int64_t{1})});
        one.where("customers", {eq("id", std::int64_t{2})});  // outside the limit
        replica.set_scope(one);
        converge(view, replica);
        CHECK(p.r.dump("SELECT id FROM customers") == "1|\n");
        CHECK(p.r.count("orders") == 0);
    }

    SUBCASE("a follow in the request reads the limited parent") {
        // "Orders of any customer I hold" cannot reach a US customer's.
        Scope s;
        s.whole("customers");
        s.where("orders", {{"total", ScopeOp::Gt, {6.0}}}, {{"customer_id", "customers"}});
        replica.set_scope(s);
        converge(view, replica);
        CHECK(p.r.dump("SELECT id FROM orders ORDER BY id") == "11|\n13|\n");
    }
}

TEST_CASE("scoped: a scope fixed by the server ignores what the replica asks for") {
    Pair p;
    MasterConfig mc;
    mc.table_filter = std::set<std::string>{"notes", "customers"};
    Master master(p.m.db, mc);
    MasterViewConfig cfg;
    cfg.fixed = Scope{};
    cfg.fixed->whole("notes");
    MasterView view(master, cfg);
    ReplicaConfig rc;
    rc.table_filter = mc.table_filter;
    Replica replica(p.r.db, rc);
    Scope greedy;
    greedy.whole("customers").whole("notes");
    replica.set_scope(greedy);
    converge(view, replica);
    CHECK(replica.state() == Replica::State::Live);
    CHECK(p.r.count("notes") == 2);
    CHECK(p.r.count("customers") == 0);
    p.m.exec("INSERT INTO customers VALUES (9, 'x', 'EU')");
    p.m.exec("INSERT INTO notes VALUES (3, 'more')");
    deliver(view, replica, master.flush());
    CHECK(p.r.count("notes") == 3);
    CHECK(p.r.count("customers") == 0);
}

TEST_CASE("scoped: a view with nothing to restrict changes nothing on the wire") {
    Pair a, b;
    Master master_a(a.m.db), master_b(b.m.db);
    MasterView view(master_a);
    Replica via_view(a.r.db), direct(b.r.db);

    // The same exchange through a view and straight to a master.
    auto step = [&](std::vector<OutMessage> x, std::vector<OutMessage> y) {
        while (!x.empty() || !y.empty()) {
            REQUIRE(x.size() == y.size());
            std::vector<OutMessage> nx, ny;
            for (std::size_t i = 0; i < x.size(); ++i) {
                auto rx = view.handle_message(x[i].msg);
                auto ry = master_b.handle_message(y[i].msg);
                REQUIRE(rx.size() == ry.size());
                for (std::size_t j = 0; j < rx.size(); ++j) {
                    // Round ids are random; everything else must agree.
                    CHECK(rx[j].msg.index() == ry[j].msg.index());
                    auto hx = via_view.handle_message(rx[j].msg);
                    auto hy = direct.handle_message(ry[j].msg);
                    nx.insert(nx.end(), hx.messages.begin(), hx.messages.end());
                    ny.insert(ny.end(), hy.messages.begin(), hy.messages.end());
                }
            }
            x = std::move(nx);
            y = std::move(ny);
        }
    };
    step(via_view.converge(), direct.converge());
    CHECK(!view.scoped());
    CHECK(a.r.dump("SELECT * FROM orders ORDER BY id") ==
          b.r.dump("SELECT * FROM orders ORDER BY id"));
    a.m.exec("INSERT INTO notes VALUES (7, 'n')");
    b.m.exec("INSERT INTO notes VALUES (7, 'n')");
    auto fa = master_a.flush();
    auto fb = master_b.flush();
    auto share = view.filter(fa);
    REQUIRE(share.size() == 1);
    CHECK(serialize(share[0].msg) == serialize(fb[0].msg));
    CHECK(!std::get<ChangesetMsg>(share[0].msg).scoped);
}

TEST_CASE("scoped: a scope is data, and a bad one is refused") {
    Pair p;
    Master master(p.m.db);
    MasterView view(master);
    Replica replica(p.r.db);

    auto refused = [&](Scope s) {
        Replica r(p.r.db);
        r.set_scope(std::move(s));
        auto replies = view.handle_message(wire(r.converge()[0].msg));
        REQUIRE(replies.size() == 1);
        auto* e = std::get_if<ErrorMsg>(&replies[0].msg);
        REQUIRE(e);
        CHECK(e->code == ErrorCode::ProtocolError);
        // Nothing of it sticks to the view.
        CHECK(!view.scoped());
        return e->detail;
    };

    SUBCASE("a column the table does not have") {
        CHECK(refused(Scope().where("customers", {eq("nope", std::int64_t{1})}))
              .find("nope") != std::string::npos);
    }
    SUBCASE("SQL in place of a column name") {
        refused(Scope().where("customers",
            {eq("id\" = 1 OR \"id", std::int64_t{1})}));
        refused(Scope().where("customers", {eq("1=1 --", std::int64_t{1})}));
    }
    SUBCASE("a table that is not replicated") {
        // set_scope drops it from what the replica hashes; sent raw, the
        // master refuses it.
        BucketHashesMsg raw;
        raw.protocol_version = kProtocolVersion;
        raw.round = 77;
        raw.scope = Scope().whole("sqlite_master");
        auto replies = view.handle_message(wire(Message{raw}));
        REQUIRE(replies.size() == 1);
        auto& e = std::get<ErrorMsg>(replies[0].msg);
        CHECK(e.code == ErrorCode::ProtocolError);
        CHECK(e.round == 77);
    }
    SUBCASE("follows that form a cycle") {
        Scope s;
        s.where("orders", {}, {{"customer_id", "customers"}});
        s.where("customers", {}, {{"id", "orders"}});
        CHECK(refused(s).find("cycle") != std::string::npos);
    }
    SUBCASE("a comparison with the wrong number of values") {
        refused(Scope().where("customers", {ScopeTerm{"id", ScopeOp::Eq, {}}}));
        refused(Scope().where("customers", {ScopeTerm{"id", ScopeOp::IsNull, {std::int64_t{1}}}}));
        refused(Scope().where("customers", {ScopeTerm{"id", ScopeOp::In, {}}}));
    }
    SUBCASE("a value is a literal, whatever is in it") {
        p.m.exec("INSERT INTO customers VALUES (20, 'O''Brien', 'x'' OR 1=1 --')");
        Scope s;
        s.where("customers", {eq("region", std::string("x' OR 1=1 --"))});
        replica.set_scope(s);
        converge(view, replica);
        CHECK(replica.state() == Replica::State::Live);
        CHECK(p.r.dump("SELECT id FROM customers") == "20|\n");

        Scope by_name;
        by_name.where("customers", {eq("name", std::string("O'Brien"))});
        replica.set_scope(by_name);
        converge(view, replica);
        CHECK(p.r.dump("SELECT id FROM customers") == "20|\n");
    }
    SUBCASE("every operator means what SQL means by it") {
        auto ids = [&](ScopeTerm t) {
            Replica r(p.r.db);
            Scope s;
            s.where("orders", {std::move(t)});
            r.set_scope(s);
            converge(view, r);
            return p.r.dump("SELECT id FROM orders ORDER BY id");
        };
        auto oracle = [&](const std::string& where) {
            return p.m.dump("SELECT id FROM orders WHERE " + where + " ORDER BY id");
        };
        p.m.exec("INSERT INTO orders VALUES (30, NULL, NULL)");
        CHECK(ids({"total", ScopeOp::Eq, {7.0}}) == oracle("total = 7.0"));
        CHECK(ids({"total", ScopeOp::Ne, {7.0}}) == oracle("total <> 7.0"));
        CHECK(ids({"total", ScopeOp::Lt, {7.0}}) == oracle("total < 7.0"));
        CHECK(ids({"total", ScopeOp::Le, {7.0}}) == oracle("total <= 7.0"));
        CHECK(ids({"total", ScopeOp::Gt, {7.0}}) == oracle("total > 7.0"));
        CHECK(ids({"total", ScopeOp::Ge, {7.0}}) == oracle("total >= 7.0"));
        CHECK(ids({"total", ScopeOp::IsNull, {}}) == oracle("total IS NULL"));
        CHECK(ids({"total", ScopeOp::IsNotNull, {}}) == oracle("total IS NOT NULL"));
        CHECK(ids({"customer_id", ScopeOp::In, {std::int64_t{1}, std::int64_t{4}}}) ==
              oracle("customer_id IN (1, 4)"));
        CHECK(ids({"total", ScopeOp::Gt, {std::int64_t{6}}}) == oracle("total > 6"));
    }
    SUBCASE("a limit that does not fit the database is reported at once") {
        MasterViewConfig cfg;
        cfg.limit = Scope().where("customers", {eq("nope", std::int64_t{1})});
        CHECK_THROWS_AS(MasterView(master, cfg), Error);
    }
}

TEST_CASE("scoped: the new fields survive the wire, and old messages keep their bytes") {
    BucketHashesMsg b;
    b.protocol_version = kProtocolVersion;
    b.round = 5;
    b.scope = eu_scope();
    b.scope->where("notes", {
        ScopeTerm{"id", ScopeOp::In, {std::int64_t{-3}, 2.5, std::string("t'x"),
                                      std::vector<std::uint8_t>{0, 255}}},
        ScopeTerm{"body", ScopeOp::IsNotNull, {}}});
    auto back = std::get<BucketHashesMsg>(wire(Message{b}));
    REQUIRE(back.scope);
    REQUIRE(back.scope->tables.size() == 4);
    CHECK(back.scope->tables[1].any_of[0].follows[0].parent == "customers");
    auto& term = back.scope->tables[3].any_of[0].terms[0];
    CHECK(term.op == ScopeOp::In);
    CHECK(term.values == b.scope->tables[3].any_of[0].terms[0].values);
    CHECK(serialize(Message{back}) == serialize(Message{b}));

    // Without a scope the message is what it was.
    BucketHashesMsg plain = b;
    plain.scope.reset();
    auto with = serialize(Message{b});
    auto without = serialize(Message{plain});
    CHECK(without.size() < with.size());
    CHECK(!std::get<BucketHashesMsg>(wire(Message{plain})).scope);

    ChangesetMsg c{9, {}, true, {{"orders", {1, 2}}}};
    auto cb = std::get<ChangesetMsg>(wire(Message{c}));
    CHECK(cb.scoped);
    REQUIRE(cb.deletes.size() == 1);
    CHECK(cb.deletes[0].rowids == std::vector<std::int64_t>{1, 2});
    ChangesetMsg old{9, {}};
    CHECK(serialize(Message{old}).size() + 1 + 4 + 4 + 6 + 4 + 16 ==
          serialize(Message{c}).size());

    DiffReadyMsg d{3, {}, {}};
    d.scoped = true;
    d.round = 8;
    auto db = std::get<DiffReadyMsg>(wire(Message{d}));
    CHECK(db.scoped);
    CHECK(!db.partial);
    CHECK(db.round == 8);

    // A scope that is too large to be a scope is refused before it is read.
    auto bytes = serialize(Message{b});
    auto hostile = serialize(Message{plain});
    hostile.push_back(1);                       // "a scope follows"
    for (int i = 0; i < 4; ++i) hostile.push_back(0xff);  // table count
    auto len = static_cast<std::uint32_t>(hostile.size() - 4);
    for (int i = 0; i < 4; ++i) hostile[i] = static_cast<std::uint8_t>(len >> (8 * i));
    CHECK_THROWS_AS(deserialize(hostile), Error);
}

TEST_CASE("scoped: two replicas of one master with different scopes") {
    Pair p;
    DB us, all;
    us.exec(kSchema);
    all.exec(kSchema);
    Master master(p.m.db);
    MasterView eu_view(master), us_view(master);
    Replica eu(p.r.db), us_replica(us.db), everything(all.db);
    eu.set_scope(eu_scope());
    Scope us_scope;
    us_scope.where("customers", {eq("region", std::string("US"))});
    us_replica.set_scope(us_scope);
    converge(eu_view, eu);
    converge(us_view, us_replica);
    sync_handshake(master, everything);

    std::mt19937 rng(7);
    const char* regions[] = {"EU", "US", "APAC"};
    for (int step = 0; step < 40; ++step) {
        int id = 1 + static_cast<int>(rng() % 12);
        p.m.exec("INSERT OR REPLACE INTO customers VALUES (" + std::to_string(id) +
                 ", 'c" + std::to_string(step) + "', '" + regions[rng() % 3] + "')");
        auto flushed = master.flush();
        deliver(eu_view, eu, flushed);
        deliver(us_view, us_replica, flushed);
        for (auto& m : flushed) everything.handle_message(wire(m.msg));
    }
    CHECK(p.r.dump("SELECT * FROM customers ORDER BY id") ==
          p.m.dump("SELECT * FROM customers WHERE region = 'EU' ORDER BY id"));
    CHECK(us.dump("SELECT * FROM customers ORDER BY id") ==
          p.m.dump("SELECT * FROM customers WHERE region = 'US' ORDER BY id"));
    CHECK(all.dump("SELECT * FROM customers ORDER BY id") ==
          p.m.dump("SELECT * FROM customers ORDER BY id"));
    CHECK(eu.state() == Replica::State::Live);
    CHECK(us_replica.state() == Replica::State::Live);
    CHECK(everything.state() == Replica::State::Live);
}

TEST_CASE("scoped: random writes keep the replica equal to the scope's rows") {
    Pair p;
    Master master(p.m.db);
    MasterView view(master);
    Replica replica(p.r.db);
    replica.set_scope(eu_scope());
    converge(view, replica);
    check_eu(p.m, p.r);

    std::mt19937 rng(20261211);
    auto pick = [&](int n) { return static_cast<int>(rng() % n); };
    const char* regions[] = {"EU", "US", "APAC"};
    for (int step = 0; step < 400; ++step) {
        CAPTURE(step);
        int c = 1 + pick(8), o = 10 + pick(16), i = 100 + pick(24);
        switch (pick(10)) {
        case 0:
            p.m.exec("INSERT OR REPLACE INTO customers VALUES (" + std::to_string(c) +
                     ", 'n', '" + regions[pick(3)] + "')");
            break;
        case 1:
            p.m.exec("UPDATE customers SET region = '" + std::string(regions[pick(3)]) +
                     "' WHERE id = " + std::to_string(c));
            break;
        case 2:
            p.m.exec("UPDATE customers SET name = name || 'x' WHERE id = " + std::to_string(c));
            break;
        case 3:
            p.m.exec("DELETE FROM customers WHERE id = " + std::to_string(c));
            break;
        case 4:
            p.m.exec("INSERT OR REPLACE INTO orders VALUES (" + std::to_string(o) + ", " +
                     std::to_string(1 + pick(8)) + ", " + std::to_string(pick(50)) + ")");
            break;
        case 5:
            p.m.exec("UPDATE orders SET customer_id = " + std::to_string(1 + pick(8)) +
                     " WHERE id = " + std::to_string(o));
            break;
        case 6:
            p.m.exec("DELETE FROM orders WHERE id = " + std::to_string(o));
            break;
        case 7:
            p.m.exec("INSERT OR REPLACE INTO items VALUES (" + std::to_string(i) + ", " +
                     std::to_string(10 + pick(16)) + ", 's')");
            break;
        case 8:
            p.m.exec("UPDATE items SET order_id = " + std::to_string(10 + pick(16)) +
                     " WHERE id = " + std::to_string(i));
            break;
        case 9:
            p.m.exec("INSERT OR REPLACE INTO notes VALUES (" + std::to_string(pick(5)) + ", 'n')");
            break;
        }
        // Sometimes several writes go out in one flush.
        if (pick(3) == 0) continue;
        if (pick(15) == 0) {
            // The flush is lost; a converge has to find it all.
            (void)master.flush();
            converge(view, replica);
        } else {
            deliver(view, replica, master.flush());
        }
        REQUIRE(replica.state() == Replica::State::Live);
        check_eu(p.m, p.r);
        REQUIRE(replica.current_seq() == master.current_seq());
    }
    // A full comparison finds nothing left to do.
    auto probe = replica.converge();
    auto replies = view.handle_message(wire(probe[0].msg));
    REQUIRE(!replies.empty());
    CHECK(std::get<NeedBucketsMsg>(replies[0].msg).ranges.empty());
}

// 🎯T128: a scoped round costs what changed. The master keeps the bucket
// hashes of the rows a scope admits, per table and predicate. The measure
// is rows hashed, not time.
TEST_CASE("scoped: the master keeps a scope's bucket hashes between rounds") {
    Pair p;
    p.m.exec("WITH RECURSIVE n(i) AS (SELECT 1000 UNION ALL SELECT i + 1 FROM n WHERE i < 3999) "
             "INSERT INTO customers SELECT i, 'c', CASE i % 2 WHEN 0 THEN 'EU' ELSE 'US' END FROM n");
    p.m.exec("WITH RECURSIVE n(i) AS (SELECT 1000 UNION ALL SELECT i + 1 FROM n WHERE i < 6999) "
             "INSERT INTO orders SELECT i, 1000 + i % 3000, 1.0 FROM n");
    Master master(p.m.db);
    MasterView view(master);
    Replica replica(p.r.db);

    auto scope_with = [](bool all_notes) {
        Scope s;
        s.where("customers", {eq("region", std::string("EU"))});
        s.where("orders", {}, {{"customer_id", "customers"}});
        if (all_notes) s.whole("notes");
        else s.where("notes", {eq("id", std::int64_t{1})});
        return s;
    };
    auto check = [&](const char* notes) {
        REQUIRE(replica.state() == Replica::State::Live);
        CHECK(p.r.dump("SELECT * FROM customers ORDER BY id") ==
              p.m.dump(std::string("SELECT * FROM customers WHERE ") + kEuCustomers + " ORDER BY id"));
        CHECK(p.r.dump("SELECT * FROM orders ORDER BY id") ==
              p.m.dump(std::string("SELECT * FROM orders WHERE ") + kEuOrders + " ORDER BY id"));
        CHECK(p.r.dump("SELECT * FROM notes ORDER BY id") ==
              p.m.dump(std::string("SELECT * FROM notes WHERE ") + notes + " ORDER BY id"));
    };
    // Rows the master hashed for bucket hashes during one converge.
    auto round = [&] {
        auto before = master.hash_stats().rows_hashed;
        converge(view, replica);
        return master.hash_stats().rows_hashed - before;
    };
    const auto eu_customers = static_cast<std::uint64_t>(p.m.count("customers", kEuCustomers));
    const auto eu_orders = static_cast<std::uint64_t>(p.m.count("orders", kEuOrders));
    const auto notes = static_cast<std::uint64_t>(p.m.count("notes"));
    const std::uint64_t bucket = kDefaultBucketSize;
    REQUIRE(eu_orders > 2 * bucket);

    replica.set_scope(scope_with(true));
    CHECK(round() == eu_customers + eu_orders + notes);
    check("1");

    SUBCASE("nothing changed: nothing is hashed") {
        CHECK(round() == 0);
        CHECK(round() == 0);
    }
    SUBCASE("a write to a scoped table rehashes its bucket") {
        p.m.exec("UPDATE orders SET total = 2.0 WHERE id = 1500");
        (void)master.flush();  // lost
        auto hashed = round();
        CHECK(hashed > 0);
        CHECK(hashed <= bucket);
        check("1");
        CHECK(round() == 0);
    }
    SUBCASE("a row that leaves scope by its own column rehashes its bucket") {
        p.m.exec("UPDATE customers SET region = 'US' WHERE id = 1000");
        (void)master.flush();
        // customers: one bucket. orders follow customers, so all of them.
        auto hashed = round();
        CHECK(hashed >= static_cast<std::uint64_t>(p.m.count("orders", kEuOrders)));
        CHECK(hashed <= bucket + eu_orders);
        check("1");
        CHECK(p.r.count("customers", "id = 1000") == 0);
        CHECK(p.r.count("orders", "customer_id = 1000") == 0);
        CHECK(round() == 0);
    }
    SUBCASE("a scope change hashes the tables whose scope changed") {
        replica.set_scope(scope_with(false));
        CHECK(round() == 1);  // the one note now in scope
        check("id = 1");
        // And back: the earlier entry is still kept.
        replica.set_scope(scope_with(true));
        CHECK(round() == 0);
        check("1");
    }
    SUBCASE("incremental_hashes = false reads the scope's rows every round") {
        MasterConfig mc;
        mc.incremental_hashes = false;
        DB m2;
        m2.exec(kSchema);
        m2.exec(kData);
        DB r2;
        r2.exec(kSchema);
        Master plain(m2.db, mc);
        MasterView plain_view(plain);
        Replica rep(r2.db);
        rep.set_scope(scope_with(true));
        converge(plain_view, rep);
        auto before = plain.hash_stats().rows_hashed;
        converge(plain_view, rep);
        CHECK(plain.hash_stats().rows_hashed - before > 0);
    }
}

TEST_CASE("scoped: a commit by another connection drops the kept scope hashes") {
    std::string path = "/tmp/sqlpipe_scoped_" + std::to_string(::getpid()) + ".db";
    std::remove(path.c_str());
    {
        DB m(path), other(path), r;
        m.exec(kSchema);
        m.exec(kData);
        r.exec(kSchema);
        Master master(m.db);
        MasterView view(master);
        Replica replica(r.db);
        replica.set_scope(eu_scope());
        converge(view, replica);
        check_eu(m, r);
        auto before = master.hash_stats().rows_hashed;
        converge(view, replica);
        CHECK(master.hash_stats().rows_hashed == before);

        // No session on the master's connection sees this row move.
        other.exec("UPDATE customers SET region = 'EU' WHERE id = 2");
        converge(view, replica);
        CHECK(master.hash_stats().rows_hashed > before);
        check_eu(m, r);
        CHECK(r.count("customers", "id = 2") == 1);
        CHECK(r.count("orders", "customer_id = 2") == 1);
    }
    std::remove(path.c_str());
}

TEST_CASE("scoped: more rows moving than one message holds becomes a converge") {
    DB m, r;
    m.exec(kSchema);
    r.exec(kSchema);
    m.exec("INSERT INTO customers VALUES (1, 'Big', 'US')");
    m.exec("BEGIN");
    for (int i = 0; i < 600; ++i) {
        m.exec("INSERT INTO orders VALUES (" + std::to_string(1000 + i) + ", 1, " +
               std::to_string(i) + ")");
    }
    m.exec("COMMIT");
    MasterConfig mc;
    mc.diff_chunk_bytes = 2000;  // a message this small holds a few dozen orders
    Master master(m.db, mc);
    MasterView view(master);
    Replica replica(r.db);
    replica.set_scope(eu_scope());
    converge(view, replica);
    REQUIRE(r.count("orders") == 0);

    m.exec("UPDATE customers SET region = 'EU' WHERE id = 1");
    auto share = view.filter(master.flush());
    REQUIRE(share.size() == 2);
    auto& cs = std::get<ChangesetMsg>(share[0].msg);
    CHECK(cs.scoped);
    CHECK(cs.data.empty());
    CHECK(std::get<ErrorMsg>(share[1].msg).code == ErrorCode::ResyncNeeded);
    std::vector<OutMessage> back;
    for (auto& msg : share) {
        auto hr = replica.handle_message(wire(msg.msg));
        back.insert(back.end(), hr.messages.begin(), hr.messages.end());
    }
    pump(view, replica, std::move(back));
    CHECK(replica.state() == Replica::State::Live);
    CHECK(r.count("customers") == 1);
    CHECK(r.count("orders") == 600);
    CHECK(replica.current_seq() == master.current_seq());
}

TEST_CASE("scoped: a replica that enforces foreign keys can hold children without parents") {
    Pair p;
    p.r.exec("PRAGMA foreign_keys = ON");
    Master master(p.m.db);
    MasterView view(master);
    Replica replica(p.r.db);
    Scope s;
    s.whole("orders");
    replica.set_scope(s);
    converge(view, replica);
    CHECK(replica.state() == Replica::State::Live);
    CHECK(p.r.count("orders") == 5);
    CHECK(p.r.count("customers") == 0);
    p.m.exec("INSERT INTO customers VALUES (50, 'p', 'EU')");
    p.m.exec("INSERT INTO orders VALUES (60, 50, 1.0)");
    deliver(view, replica, master.flush());
    CHECK(replica.state() == Replica::State::Live);
    CHECK(p.r.count("orders") == 6);
}

TEST_CASE("scoped: scope_of_query narrows only what it can account for") {
    DB d;
    d.exec(kSchema);
    auto clause_count = [](const Scope& s, const std::string& table) {
        for (auto& t : s.tables) {
            if (t.table == table) {
                REQUIRE(t.any_of.size() == 1);
                return static_cast<int>(t.any_of[0].terms.size());
            }
        }
        return -1;  // not listed
    };

    auto one = scope_of_query(d.db, "SELECT name FROM customers WHERE region = 'EU'");
    REQUIRE(one.tables.size() == 1);
    REQUIRE(clause_count(one, "customers") == 1);
    auto& t = one.tables[0].any_of[0].terms[0];
    CHECK(t.column == "region");
    CHECK(t.op == ScopeOp::Eq);
    CHECK(t.values == std::vector<Value>{std::string("EU")});

    // A comparison on the key carries across an equijoin.
    auto joined = scope_of_query(d.db,
        "SELECT o.total FROM orders o JOIN customers c ON o.customer_id = c.id "
        "WHERE c.id = 3");
    CHECK(clause_count(joined, "customers") == 1);
    CHECK(clause_count(joined, "orders") == 1);

    // An inner equijoin on the key of a narrowed parent: the child follows.
    auto follows_of = [](const Scope& s, const std::string& table) {
        std::string out;
        for (auto& t : s.tables) {
            if (t.table != table) continue;
            for (auto& f : t.any_of[0].follows) out += f.column + ">" + f.parent + " ";
        }
        return out;
    };
    auto followed = scope_of_query(d.db,
        "SELECT o.total FROM orders o JOIN customers c ON o.customer_id = c.id "
        "WHERE c.region = 'EU'");
    CHECK(clause_count(followed, "customers") == 1);
    CHECK(clause_count(followed, "orders") == 0);
    CHECK(follows_of(followed, "orders") == "customer_id>customers ");
    CHECK(follows_of(followed, "customers") == "");
    // Through a chain, written with commas, and with the key on the left.
    auto chain = scope_of_query(d.db,
        "SELECT i.sku FROM items i, orders o, customers c "
        "WHERE o.id = i.order_id AND o.customer_id = c.id AND c.region = 'EU'");
    CHECK(follows_of(chain, "items") == "order_id>orders ");
    CHECK(follows_of(chain, "orders") == "customer_id>customers ");
    // A parent that is not narrowed is not worth following.
    auto whole_parent = scope_of_query(d.db,
        "SELECT o.total FROM orders o JOIN customers c ON o.customer_id = c.id "
        "WHERE o.total > 5");
    CHECK(follows_of(whole_parent, "orders") == "");
    CHECK(clause_count(whole_parent, "customers") == 0);
    CHECK(follows_of(whole_parent, "customers") == "");
    // A join that is not on the parent's key says nothing about rowids.
    auto off_key = scope_of_query(d.db,
        "SELECT o.total FROM orders o JOIN customers c ON o.total = c.name "
        "WHERE c.region = 'EU'");
    CHECK(follows_of(off_key, "orders") == "");
    // Key to key, both narrowed: one follows the other, never both.
    auto keys = scope_of_query(d.db,
        "SELECT o.id FROM orders o JOIN customers c ON o.id = c.id "
        "WHERE c.region = 'EU' AND o.total > 5");
    CHECK((follows_of(keys, "orders") + follows_of(keys, "customers")).size() ==
          std::string("id>customers ").size());
    // An outer join's unmatched rows matter: nothing is derived.
    auto outer = scope_of_query(d.db,
        "SELECT o.total FROM orders o LEFT JOIN customers c ON o.customer_id = c.id "
        "WHERE c.region = 'EU'");
    CHECK(follows_of(outer, "orders") == "");

    // Shapes it cannot account for: whole tables.
    for (const char* sql : {
            "SELECT c.name FROM customers c LEFT JOIN orders o ON o.customer_id = c.id "
            "WHERE c.region = 'EU'",
            "SELECT name FROM customers WHERE region = 'EU' AND id IN "
            "(SELECT customer_id FROM orders)",
            "SELECT a.name FROM customers a JOIN customers b ON a.id = b.id "
            "WHERE a.region = 'EU'",
            "SELECT name FROM customers WHERE region = ?",
            "SELECT name, (SELECT count(*) FROM customers) FROM customers WHERE region = 'EU'"}) {
        CAPTURE(sql);
        CHECK(clause_count(scope_of_query(d.db, sql), "customers") == 0);
    }
    // A word inside a string or a comment is not a keyword.
    CHECK(clause_count(scope_of_query(d.db,
        "SELECT name FROM customers WHERE region = 'LEFT OUTER SELECT' -- LEFT JOIN ?"),
        "customers") == 1);
    // A set operation is not a shape narrowing is for: whole tables.
    auto both = scope_of_query(d.db,
        "SELECT id FROM customers WHERE region = 'EU' UNION "
        "SELECT id FROM orders WHERE total > 5");
    CHECK(clause_count(both, "customers") == 0);
    CHECK(clause_count(both, "orders") == 0);

    CHECK_THROWS_AS(scope_of_query(d.db, "SELECT * FROM nowhere"), Error);
}

TEST_CASE("scoped: a scope goes to JSON and back unchanged") {
    Scope s = eu_scope();
    s.where("orders", {{"total", ScopeOp::In, {1.5, std::int64_t{2}, std::string("it's")}},
                       {"total", ScopeOp::IsNotNull, {}},
                       {"id", ScopeOp::Ge, {std::numeric_limits<std::int64_t>::min()}},
                       {"id", ScopeOp::Ne, {std::vector<std::uint8_t>{0x00, 0xab, 0xff}}},
                       {"total", ScopeOp::Lt, {2.0}}});
    s.whole("notes");
    auto json = scope_to_json(s);
    CHECK(serialize(Message{BucketHashesMsg{.scope = scope_from_json(json)}}) ==
          serialize(Message{BucketHashesMsg{.scope = s}}));
    CHECK(scope_to_json(scope_from_json(json)) == json);
    CHECK(scope_to_json(Scope{}) == R"({"tables":[]})");

    // What a binding may write by hand.
    auto hand = scope_from_json(R"({"tables": [
        {"table": "customers", "any_of": [{"terms": [
            {"column": "region", "op": "=", "values": ["EU"]},
            {"column": "id", "op": "in", "values": [1, {"int": "9007199254740993"}, 2.5]}]}]},
        {"table": "orders", "any_of": [{"follows": [
            {"column": "customer_id", "parent": "customers"}]}]},
        {"table": "notes", "any_of": [{}]}]})");
    REQUIRE(hand.tables.size() == 3);
    CHECK(hand.tables[0].any_of[0].terms[1].values ==
          std::vector<Value>{std::int64_t{1}, std::int64_t{9007199254740993}, 2.5});
    CHECK(hand.tables[1].any_of[0].follows[0].parent == "customers");
    CHECK(hand.tables[2].any_of[0].terms.empty());

    for (const char* bad : {
            "", "[]", "nonsense", R"({"tables": {}})", R"({"tables": [1]})",
            R"({"tables": [{"any_of": []}]})",
            R"({"tables": [{"table": "t", "any_of": [{"terms": [{"column": "c", "op": "like", "values": ["x"]}]}]}]})",
            R"({"tables": [{"table": "t", "any_of": [{"terms": [{"column": "c", "op": "=", "values": [null]}]}]}]})",
            R"({"tables": [{"table": "t", "any_of": [{"terms": [{"column": "c", "op": "=", "values": [{"blob": "abc"}]}]}]}]})",
            R"({"tables": [{"table": "t", "any_of": [{"terms": [{"column": "c", "op": "=", "values": [18446744073709551615]}]}]}]})",
            R"({"tables": [{"table": "t", "any_of": [{"follows": [{"column": "c"}]}]}]})"}) {
        CAPTURE(bad);
        CHECK_THROWS_AS(scope_from_json(bad), Error);
    }
}

TEST_CASE("scoped: a union of scopes that follow each other still compiles") {
    Pair p;
    p.m.exec("ALTER TABLE customers ADD COLUMN last_order INTEGER");
    p.r.exec("ALTER TABLE customers ADD COLUMN last_order INTEGER");
    p.m.exec("UPDATE customers SET last_order = 13 WHERE id = 2");
    Scope a, b;
    a.where("customers", {eq("region", std::string("EU"))});
    a.where("orders", {}, {{"customer_id", "customers"}});
    b.where("orders", {{"total", ScopeOp::Gt, {7.5}}});
    b.where("customers", {}, {{"last_order", "orders"}});
    Master master(p.m.db);
    MasterView view(master);
    Replica replica(p.r.db);
    replica.set_scope(scope_union(a, b));
    converge(view, replica);
    REQUIRE(replica.state() == Replica::State::Live);
    // Everything either scope admits is there.
    CHECK(p.r.count("customers", "region = 'EU'") == p.m.count("customers", "region = 'EU'"));
    CHECK(p.r.count("customers", "id = 2") == 1);
    CHECK(p.r.count("orders", "total > 7.5") == p.m.count("orders", "total > 7.5"));
    CHECK(p.r.count("orders", kEuOrders) == p.m.count("orders", kEuOrders));
}

// The property that makes a derived scope usable: run on the rows the
// scope admits, the query gives the answer it gives on the whole database.
TEST_CASE("scoped: a query answers the same on the rows its scope admits") {
    Pair p;
    p.m.exec("INSERT INTO orders VALUES (40, NULL, 3.0), (41, 3, NULL)");
    Master master(p.m.db);
    MasterView view(master);
    // A derived follow narrows: the replica is not sent every order.
    {
        DB r;
        r.exec(kSchema);
        Replica replica(r.db);
        replica.set_scope(scope_of_query(p.m.db,
            "SELECT o.id FROM orders o JOIN customers c ON o.customer_id = c.id "
            "WHERE c.region = 'EU'"));
        converge(view, replica);
        CHECK(r.dump("SELECT id FROM orders ORDER BY id") ==
              p.m.dump(std::string("SELECT id FROM orders WHERE ") + kEuOrders + " ORDER BY id"));
        CHECK(r.count("orders") < p.m.count("orders"));
    }
    for (const char* sql : {
            "SELECT o.id FROM orders o JOIN customers c ON o.customer_id = c.id "
            "WHERE c.region = 'EU' ORDER BY o.id",
            "SELECT c.region, count(*), sum(o.total) FROM orders o JOIN customers c "
            "ON o.customer_id = c.id WHERE c.region <> 'US' GROUP BY c.region ORDER BY 1",
            "SELECT i.sku, c.name FROM items i, orders o, customers c "
            "WHERE o.id = i.order_id AND o.customer_id = c.id AND c.region = 'EU' ORDER BY i.id",
            "SELECT i.sku FROM items i JOIN orders o ON i.order_id = o.id "
            "WHERE o.total > 6 ORDER BY i.id",
            "SELECT o.id FROM orders o JOIN customers c ON o.id = c.id + 9 "
            "WHERE c.region = 'EU' ORDER BY o.id",
            "SELECT o.id, c.id FROM orders o JOIN customers c ON o.id = c.id "
            "WHERE c.region = 'EU' AND o.total > 0 ORDER BY 1",
            "SELECT o.id FROM orders o JOIN customers c ON o.customer_id = c.id "
            "WHERE c.region = 'EU' UNION SELECT id FROM items WHERE sku > 'b' ORDER BY 1",
            "SELECT o.id FROM orders o JOIN customers c ON o.customer_id = c.id "
            "WHERE c.region = 'EU' OR o.total > 8 ORDER BY o.id",
            "SELECT name FROM customers WHERE region = 'EU' ORDER BY id",
            "SELECT id FROM orders WHERE total >= 6.5 AND customer_id = 1 ORDER BY id",
            "SELECT id FROM orders WHERE total IS NULL ORDER BY id",
            "SELECT id FROM orders WHERE customer_id IN (1, 4) ORDER BY id",
            "SELECT id FROM orders WHERE NOT (total < 7) ORDER BY id",
            "SELECT id FROM orders WHERE total > 5 AND (customer_id = 1 OR customer_id = 3) ORDER BY id",
            "SELECT region, count(*) FROM customers WHERE region <> 'US' GROUP BY region ORDER BY region",
            "SELECT o.id, c.name FROM orders o JOIN customers c ON o.customer_id = c.id "
            "WHERE c.id = 1 ORDER BY o.id",
            "SELECT o.id FROM orders o JOIN customers c ON o.customer_id = c.id "
            "WHERE c.region = 'EU' AND o.total > 6 ORDER BY o.id",
            "SELECT c.name, o.id FROM customers c LEFT JOIN orders o ON o.customer_id = c.id "
            "AND o.total > 100 WHERE c.region = 'EU' ORDER BY c.id",
            "SELECT name FROM customers WHERE id NOT IN (SELECT customer_id FROM orders "
            "WHERE customer_id IS NOT NULL AND total > 6) ORDER BY id",
            "SELECT id FROM customers WHERE region = 'EU' UNION SELECT id FROM orders "
            "WHERE total > 8 ORDER BY 1",
            "SELECT i.sku FROM items i JOIN orders o ON i.order_id = o.id "
            "JOIN customers c ON o.customer_id = c.id WHERE c.id = 3 ORDER BY i.id",
            // An anti-join: the orders that are there decide who is left out.
            "SELECT c.name FROM customers c LEFT JOIN orders o ON o.customer_id = c.id "
            "AND o.total > 6 WHERE o.id IS NULL ORDER BY c.id",
            // A subquery reads the same table without the comparison.
            "SELECT name FROM customers WHERE region = 'EU' AND "
            "(SELECT count(*) FROM customers) > 3 ORDER BY id",
            // A self-join: the other side is not restricted.
            "SELECT b.name FROM customers a JOIN customers b ON a.region = b.region "
            "WHERE a.id = 1 ORDER BY b.id"}) {
        CAPTURE(sql);
        DB r;
        r.exec(kSchema);
        Replica replica(r.db);
        replica.set_scope(scope_of_query(p.m.db, sql));
        converge(view, replica);
        REQUIRE(replica.state() == Replica::State::Live);
        CHECK(r.dump(sql) == p.m.dump(sql));
    }
}

TEST_CASE("scoped: a replica can hold exactly what its scope queries read") {
    Pair p;
    Master master(p.m.db);
    MasterView view(master);
    Replica replica(p.r.db);
    // The database-wide subscription reads the rows; the scope queries say
    // which rows to hold. They are separate lists.
    QueryWatch watch(p.r.db);
    const std::string eu_sql = "SELECT name FROM customers WHERE region = 'EU' ORDER BY id";
    const std::string big_sql = "SELECT id FROM orders WHERE total > 7.5";

    // No queries: nothing held.
    replica.set_scope_queries({});
    converge(view, replica);
    CHECK(replica.state() == Replica::State::Live);
    CHECK(p.r.count("customers") == 0);

    const auto eu = watch.subscribe(eu_sql);
    replica.set_scope_queries({eu_sql});
    converge(view, replica);
    CHECK(p.r.dump("SELECT id FROM customers ORDER BY id") == "1|\n3|\n");
    CHECK(p.r.count("orders") == 0);

    const auto big = watch.subscribe(big_sql);
    replica.set_scope_queries({eu_sql, big_sql});
    converge(view, replica);
    CHECK(p.r.dump("SELECT id FROM orders ORDER BY id") == "13|\n14|\n");

    watch.notify({});  // the results the watch was made with

    // Live: a new EU customer reaches the subscription; a US one is not sent.
    p.m.exec("INSERT INTO customers VALUES (5, 'Edsger', 'EU'), (6, 'Barbara', 'US')");
    std::set<std::string> changed;
    for (auto& m : view.filter(master.flush())) {
        for (const auto& ev : replica.handle_message(wire(m.msg)).changes) changed.insert(ev.table);
    }
    const auto seen = watch.notify(changed);
    REQUIRE(seen.size() == 1);
    CHECK(seen[0].id == eu);
    CHECK(seen[0].rows.size() == 3);
    CHECK(p.r.count("customers", "id = 6") == 0);

    // Dropping a query drops its rows at the next converge.
    replica.set_scope_queries({big_sql});
    converge(view, replica);
    CHECK(p.r.count("customers") == 0);
    CHECK(p.r.count("orders") == 2);
    (void)big;
}
