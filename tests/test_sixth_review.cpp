// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0
//
// The sixth confirming review (Astra, at e5500ab, 2026-12-15): each
// finding from the reviewer's own reproduction, and the oracle for the
// class three of them share.
//
// The class: a notify changed what the subscriptions are held to be
// (their analysis, the schema it is of, who is owed an evaluation, what
// each was told) one piece at a time, between steps that can fail. The
// rule (QueryWatch::Impl::evaluate_invalidated in dist/sqlpipe.cpp): a
// notify stages everything, ends its read transaction and checks that,
// and only then publishes; a failure anywhere publishes nothing, rolls
// the read transaction back and leaves every subscription owed.
//
// The oracle replays the same operation from the same fixture for every
// fault. The progress handler, statement trace, SQL function and allocator
// hooks count the fault sites on the operation itself. A failed run also
// inventories its cleanup and, separately, the next notify's recovery.
// Principles: docs/principles.md.
#include <doctest.h>
#include <sqlpipe.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <map>
#include <new>
#include <random>
#include <set>
#include <sqlite3.h>
#include <string>
#include <vector>

using namespace sqlpipe;

namespace sqlpipe {
const char* database_notify_state(const Database&) noexcept;
const char* query_watch_state(const QueryWatch&) noexcept;
}
namespace sqlpipe::detail {
extern void (*machine_trace)(const char*, const std::string&);
}

namespace {

enum class Heap { Cpp, Sqlite };

struct AllocationProbe {
    Heap heap = Heap::Cpp;
    long at = -1;
    bool sustained = false;
    long cpp = 0;
    long sqlite = 0;
    bool fired = false;

    bool fail(Heap source) noexcept {
        const auto index = source == Heap::Cpp ? cpp++ : sqlite++;
        if (at < 0 || source != heap || index < at || (index != at && !sustained)) {
            return false;
        }
        fired = true;
        return true;
    }
};

thread_local AllocationProbe* allocation_probe = nullptr;

struct Uninstrumented {
    AllocationProbe* previous = allocation_probe;
    Uninstrumented() { allocation_probe = nullptr; }
    ~Uninstrumented() { allocation_probe = previous; }
};

// Measure the shipped path under allocation faults. The trace harness
// formats strings and stores records, which would otherwise introduce
// allocation sites and change failure handling during this test.
struct ProductionNotify {
    decltype(detail::machine_trace) trace = detail::machine_trace;
    ProductionNotify() { detail::machine_trace = nullptr; }
    ~ProductionNotify() { detail::machine_trace = trace; }
};

sqlite3_mem_methods sqlite_allocator{};

bool fail_allocation(Heap heap) noexcept {
    return allocation_probe && allocation_probe->fail(heap);
}

}  // namespace

void install_subscription_test_allocator() {
    if (sqlite3_config(SQLITE_CONFIG_GETMALLOC, &sqlite_allocator) != SQLITE_OK) std::abort();
    auto hooks = sqlite_allocator;
    hooks.xMalloc = [](int size) -> void* {
        return fail_allocation(Heap::Sqlite) ? nullptr : sqlite_allocator.xMalloc(size);
    };
    hooks.xRealloc = [](void* p, int size) -> void* {
        return fail_allocation(Heap::Sqlite) ? nullptr : sqlite_allocator.xRealloc(p, size);
    };
    if (sqlite3_config(SQLITE_CONFIG_MALLOC, &hooks) != SQLITE_OK) std::abort();
}

bool fail_subscription_test_allocation() noexcept { return fail_allocation(Heap::Cpp); }

namespace {

struct DB {
    sqlite3* db = nullptr;
    DB() { sqlite3_open(":memory:", &db); }
    explicit DB(const std::filesystem::path& file) { sqlite3_open(file.c_str(), &db); }
    ~DB() { if (db) sqlite3_close(db); }
    DB(const DB&) = delete;
    DB& operator=(const DB&) = delete;
    void exec(const std::string& sql) {
        char* err = nullptr;
        if (sqlite3_exec(db, sql.c_str(), nullptr, nullptr, &err) != SQLITE_OK) {
            std::string msg = err ? err : "error";
            sqlite3_free(err);
            throw std::runtime_error(msg + ": " + sql);
        }
    }
    bool tries(const std::string& sql) {
        return sqlite3_exec(db, sql.c_str(), nullptr, nullptr, nullptr) == SQLITE_OK;
    }
};

// A directory of this process's own, removed with it. Tests run in
// parallel processes, so a fixed name is two tests' file.
struct TempDir {
    std::filesystem::path path;
    TempDir() {
        std::random_device seed;
        path = std::filesystem::temp_directory_path() /
               ("sqlpipe-sixth-" + std::to_string(seed()) + "-" + std::to_string(seed()));
        std::filesystem::create_directories(path);
    }
    ~TempDir() {
        std::error_code ignored;
        std::filesystem::remove_all(path, ignored);
    }
};

Message wire(const Message& m) { return deserialize(serialize(m)); }

template <typename MasterSide>
std::string pump(MasterSide& master, Replica& replica, std::vector<OutMessage> to_master) {
    std::string refused;
    for (int round = 0; round < 32 && !to_master.empty(); ++round) {
        std::vector<OutMessage> next;
        for (auto& out : to_master) {
            for (auto& reply : master.handle_message(wire(out.msg))) {
                if (auto* error = std::get_if<ErrorMsg>(&reply.msg)) refused = error->detail;
                auto hr = replica.handle_message(wire(reply.msg));
                next.insert(next.end(), hr.messages.begin(), hr.messages.end());
            }
        }
        to_master = std::move(next);
    }
    return refused;
}

using Rows = std::vector<std::vector<Value>>;

Rows sorted(Rows rows) {
    std::sort(rows.begin(), rows.end());
    return rows;
}

// What a subscriber holds: the last result of each subscription, and for
// one that asked for deltas, the rows it has patched together from them.
struct Told {
    std::map<SubscriptionId, QueryResult> last;
    std::map<SubscriptionId, Rows> patched;

    void take(std::vector<QueryResult> results) {
        std::set<SubscriptionId> seen;
        for (auto& result : results) {
            REQUIRE(seen.insert(result.id).second);
            if (result.delta) {
                auto& rows = patched[result.id];
                auto drop = [&](const std::vector<Value>& row) {
                    auto at = std::find(rows.begin(), rows.end(), row);
                    REQUIRE(at != rows.end());
                    rows.erase(at);
                };
                for (const auto& row : result.delta->removed) drop(row);
                for (const auto& [before, after] : result.delta->changed) {
                    drop(before);
                    rows.push_back(after);
                }
                for (const auto& row : result.delta->added) rows.push_back(row);
            }
            last[result.id] = std::move(result);
        }
    }
};

constexpr const char* kLookup = "SELECT v FROM t WHERE id = 1";
constexpr const char* kSetup =
    "CREATE TABLE t(id INTEGER PRIMARY KEY, v INTEGER); INSERT INTO t VALUES(1, 1);"
    "CREATE TABLE u(id INTEGER PRIMARY KEY, v INTEGER); INSERT INTO u VALUES(1, 1)";

std::int64_t value(const QueryResult& result) {
    return std::get<std::int64_t>(result.rows.at(0).at(0));
}

bool is_commit(const char* sql) {
    return std::strcmp(sql, "COMMIT") == 0 || std::strncmp(sql, "RELEASE ", 8) == 0;
}

TEST_CASE("seventh review: recovery never ends a replacement application transaction") {
    for (bool empty : {false, true}) {
        CAPTURE(empty);
        DB a;
        a.exec(kSetup);
        QueryWatch watch(a.db);
        const auto id = watch.subscribe(kLookup);
        watch.notify({"t"});
        a.exec("UPDATE t SET v = 2");
        bool interrupt = false;
        sqlite3_trace_v2(a.db, SQLITE_TRACE_STMT, [](unsigned, void* p, void*, void* sql) {
            if (is_commit(static_cast<const char*>(sql))) *static_cast<bool*>(p) = true;
            return 0;
        }, &interrupt);
        sqlite3_progress_handler(a.db, 1, [](void* p) -> int {
            return *static_cast<bool*>(p);
        }, &interrupt);
        bool threw = false;
        try {
            watch.notify({"t"});
        } catch (const Error&) {
            threw = true;
        }
        sqlite3_progress_handler(a.db, 0, nullptr, nullptr);
        sqlite3_trace_v2(a.db, 0, nullptr, nullptr);
        CHECK(threw == interrupt);
        if (empty) {
            watch.unsubscribe(id);
            CHECK(sqlite3_next_stmt(a.db, nullptr) == nullptr);
        }
        if (sqlite3_get_autocommit(a.db) == 0) {
            if (empty) CHECK_THROWS_AS(watch.notify({}), Error);
            a.exec("ROLLBACK");
        }
        a.exec("BEGIN; UPDATE t SET v = 3");
        try {
            watch.notify({"t"});
        } catch (const Error& e) {
            CHECK(std::string(e.what()).find("restore autocommit") != std::string::npos);
        }
        CHECK(sqlite3_get_autocommit(a.db) == 0);
        CHECK(value(query(a.db, kLookup)) == 3);
        CHECK(a.tries("ROLLBACK"));
        CHECK(value(query(a.db, kLookup)) == 2);
        CHECK_NOTHROW(watch.notify({}));
    }
}

TEST_CASE("seventh review: SQL that replaces the read transaction keeps its own transaction") {
    DB db;
    db.exec(kSetup);
    struct Context { DB& db; bool armed = false; int rc = SQLITE_OK; };
    Context context{db};
    REQUIRE(sqlite3_create_function(db.db, "replace_transaction", 0, SQLITE_UTF8, &context,
        [](sqlite3_context* result, int, sqlite3_value**) {
            auto& c = *static_cast<Context*>(sqlite3_user_data(result));
            if (c.armed) {
                c.armed = false;
                if (sqlite3_get_autocommit(c.db.db) == 0) {
                    c.rc = sqlite3_exec(c.db.db, "ROLLBACK; BEGIN; UPDATE t SET v = 3",
                                        nullptr, nullptr, nullptr);
                }
            }
            sqlite3_result_int(result, 1);
        }, nullptr, nullptr) == SQLITE_OK);
    QueryWatch watch(db.db);
    watch.subscribe("SELECT replace_transaction() FROM u");
    watch.notify({"u"});
    context.armed = true;
    try {
        watch.notify({"u"});
    } catch (const Error&) {
    }
    CHECK(context.rc == SQLITE_OK);
    // v0.39.0 did not start a read transaction, so the function did not
    // replace one. On versions that do, the function's write remains
    // private and the application can roll it back.
    if (sqlite3_get_autocommit(db.db) == 0) {
        CHECK(value(query(db.db, kLookup)) == 3);
        CHECK(db.tries("ROLLBACK"));
    }
    CHECK(value(query(db.db, kLookup)) == 1);
    CHECK_NOTHROW(watch.notify({}));
}

TEST_CASE("seventh review: nested callback writes preserve snapshot and delta order") {
    for (bool throwing : {false, true}) {
        CAPTURE(throwing);
        Database db(":memory:");
        db.exec(kSetup);
        auto a = db.subscribe(kLookup, [&](const QueryResult& r) {
            if (value(r) != 2) return;
            db.exec("UPDATE t SET v = 3");
            db.exec("UPDATE t SET v = 4 WHERE id = ?", {std::int64_t{1}});
            if (throwing) throw std::runtime_error("subscriber failed");
        });
        std::vector<std::int64_t> snapshots;
        auto b = db.subscribe(kLookup, [&](const QueryResult& r) { snapshots.push_back(value(r)); });
        std::vector<std::int64_t> deltas;
        std::int64_t last = 0;
        SubscribeOptions options;
        options.deltas = true;
        options.key = {"id"};
        auto c = db.subscribe("SELECT id, v FROM t WHERE id = 1", options,
            [&](const QueryResult& r) {
                REQUIRE(r.delta);
                auto v = [](const auto& row) { return std::get<std::int64_t>(row.at(1)); };
                if (last == 0) {
                    REQUIRE(r.delta->added.size() == 1);
                    last = v(r.delta->added.front());
                } else {
                    REQUIRE(r.delta->changed.size() == 1);
                    CHECK(v(r.delta->changed.front().first) == last);
                    last = v(r.delta->changed.front().second);
                }
                deltas.push_back(last);
            });
        if (throwing) {
            CHECK_THROWS_WITH(db.exec("UPDATE t SET v = 2"), "subscriber failed");
        } else {
            CHECK_NOTHROW(db.exec("UPDATE t SET v = 2"));
        }
        db.notify();
        // Both nested writes precede the deferred reading.
        CHECK(snapshots == std::vector<std::int64_t>{1, 2, 4});
        CHECK(deltas == snapshots);
        CHECK(last == value(db.query(kLookup)));
    }
}

TEST_CASE("seventh review: registration dispatches the whole watch and unwinds on failure") {
    Database db(":memory:");
    db.exec(kSetup);
    std::int64_t first = 0, second = 0;
    auto a = db.subscribe(kLookup, [&](const QueryResult& r) { first = value(r); });
    {
        auto bad = db.subscribe("SELECT abs(v) FROM u", [](const QueryResult&) {});
        CHECK_THROWS_AS(db.exec("BEGIN; UPDATE t SET v = 2; "
                                "UPDATE u SET v = -9223372036854775808; COMMIT"), Error);
    }
    CHECK_THROWS_AS(db.subscribe("SELECT abs(v) FROM u", [](const QueryResult&) {}), Error);
    CHECK(db.subscription_count() == 1);
    auto b = db.subscribe(kLookup, [&](const QueryResult& r) { second = value(r); });
    CHECK(first == 2);
    CHECK(second == 2);
    db.notify();
    CHECK(first == value(db.query(kLookup)));
    CHECK_THROWS_WITH(db.subscribe(kLookup, [](const QueryResult&) {
        throw std::runtime_error("initial callback failed");
    }), "initial callback failed");
    CHECK(db.subscription_count() == 2);
}

TEST_CASE("seventh review: allocation failure neither leaves a busy statement nor loses delivery") {
    ProductionNotify production;
    for (bool sustained : {false, true}) {
        CAPTURE(sustained);
        TempDir dir;
        DB a(dir.path / "db"), b(dir.path / "db");
        a.exec(kSetup);
        QueryWatch watch(a.db);
        const auto id = watch.subscribe(kLookup);
        Told told;
        told.take(watch.notify({"t"}));
        a.exec("UPDATE t SET v = 2");
        AllocationProbe faults{.at = 0, .sustained = sustained};
        sqlite3_trace_v2(a.db, SQLITE_TRACE_ROW, [](unsigned, void* p, void* stmt, void*) {
            if (std::strcmp(sqlite3_sql(static_cast<sqlite3_stmt*>(stmt)), kLookup) == 0) {
                allocation_probe = static_cast<AllocationProbe*>(p);
            }
            return 0;
        }, &faults);
        bool threw = false;
        try {
            watch.notify({"t"});
        } catch (const std::bad_alloc&) {
            threw = true;
        }
        allocation_probe = nullptr;
        sqlite3_trace_v2(a.db, 0, nullptr, nullptr);
        REQUIRE(threw);
        for (auto* s = sqlite3_next_stmt(a.db, nullptr); s; s = sqlite3_next_stmt(a.db, s)) {
            CHECK(sqlite3_stmt_busy(s) == 0);
        }
        CHECK(b.tries("UPDATE t SET v = 3"));
        told.take(watch.notify({}));
        CHECK(told.last.at(id).rows == query(b.db, kLookup).rows);
    }
}

TEST_CASE("seventh review: a SQL function cannot mutate an evaluating watch") {
    DB db;
    db.exec(kSetup);
    QueryWatch watch(db.db);
    struct Context { QueryWatch& watch; int rejected = 0; SubscriptionId id = 0; };
    Context context{watch};
    REQUIRE(sqlite3_create_function(db.db, "mutate_watch", 0, SQLITE_UTF8, &context,
        [](sqlite3_context* result, int, sqlite3_value**) {
            auto& c = *static_cast<Context*>(sqlite3_user_data(result));
            auto must_reject = [&](auto action) {
                try {
                    action();
                } catch (const Error& e) {
                    if (e.code() == ErrorCode::InvalidState) ++c.rejected;
                }
            };
            must_reject([&] { if (!c.id) c.id = c.watch.subscribe(kLookup); });
            // Keep baseline reproducers safe: only attempt the two other
            // mutations once refusal of reentrant evaluation is in effect.
            if (c.rejected != 0) {
                must_reject([&] { c.watch.unsubscribe(c.id); });
                must_reject([&] { c.watch.notify({}); });
            }
            sqlite3_result_int(result, 1);
        }, nullptr, nullptr) == SQLITE_OK);
    watch.subscribe("SELECT mutate_watch() FROM u");
    REQUIRE(watch.notify({"u"}).size() == 1);
    CHECK(context.rejected == 3);
    CHECK(watch.subscription_count() == 1);
    const auto id = watch.subscribe(kLookup);
    const auto results = watch.notify({});
    REQUIRE(results.size() == 1);
    CHECK(results.front().id == id);
    CHECK(value(results.front()) == value(query(db.db, kLookup)));
}

TEST_CASE("seventh review: cancellations during staging and dispatch take effect safely") {
    Database db(":memory:");
    db.exec(kSetup);
    std::optional<Subscription> staged, dispatched;
    struct Context { std::optional<Subscription>& sub; bool armed = false; } context{staged};
    REQUIRE(sqlite3_create_function(db.handle(), "cancel_sub", 0, SQLITE_UTF8, &context,
        [](sqlite3_context* result, int, sqlite3_value**) {
            auto& c = *static_cast<Context*>(sqlite3_user_data(result));
            if (c.armed) c.sub.reset();
            sqlite3_result_int(result, 1);
        }, nullptr, nullptr) == SQLITE_OK);
    auto sql_callback = db.subscribe("SELECT cancel_sub() FROM u", [](const QueryResult&) {});
    auto callback = db.subscribe(kLookup, [&](const QueryResult& result) {
        if (value(result) > 1) {
            dispatched.reset();
            // A new handle destroyed in this batch must never get its
            // deferred initial delivery. Invalid SQL still fails locally.
            auto transient = db.subscribe(kLookup, [](const QueryResult&) { FAIL("cancelled"); });
            CHECK_THROWS_AS(db.subscribe("SELECT no_such_column FROM t",
                                         [](const QueryResult&) {}), Error);
        }
    });
    std::int64_t a = 0, b = 0;
    staged.emplace(db.subscribe(kLookup, [&](const QueryResult& r) { a = value(r); }));
    dispatched.emplace(db.subscribe(kLookup, [&](const QueryResult& r) { b = value(r); }));
    context.armed = true;
    db.exec("UPDATE t SET v = 2");
    CHECK(a == 1);
    CHECK(b == 1);
    CHECK(db.subscription_count() == 2);
}

TEST_CASE("round nine: callback replaces a detail subscription after the current batch") {
    Database db(":memory:");
    db.exec("CREATE TABLE t(id INTEGER PRIMARY KEY, v INTEGER); "
            "INSERT INTO t VALUES(1, 10), (10, 10), (20, 20)");
    std::optional<Subscription> detail;
    std::vector<std::int64_t> detail_values, selected;
    std::vector<std::string> order;
    auto root = db.subscribe(kLookup, [&](const QueryResult& r) {
        detail.reset();
        detail.emplace(db.subscribe("SELECT v FROM t WHERE id = ?", {value(r)},
            [&](const QueryResult& row) {
                detail_values.push_back(value(row));
                order.push_back("detail");
            }));
    });
    auto peer = db.subscribe(kLookup, [&](const QueryResult& r) {
        selected.push_back(value(r));
        order.push_back("root");
    });
    order.clear();
    db.exec("UPDATE t SET v = 20 WHERE id = 1");
    db.exec("UPDATE t SET v = 21 WHERE id = 20");
    CHECK(detail_values == std::vector<std::int64_t>{10, 20, 21});
    CHECK(selected == std::vector<std::int64_t>{10, 20});
    CHECK(order == std::vector<std::string>{"root", "detail", "detail"});
    CHECK(db.subscription_count() == 3);
}

TEST_CASE("round nine: a deferred initial evaluation that fails removes its registration") {
    for (bool batch_failure : {false, true}) {
        CAPTURE(batch_failure);
        Database db(":memory:");
        db.exec(kSetup);
        REQUIRE(sqlite3_create_function(db.handle(), "fail_initial", 0, SQLITE_UTF8,
            &batch_failure, [](sqlite3_context* context, int, sqlite3_value**) {
                if (*static_cast<bool*>(sqlite3_user_data(context))) {
                    sqlite3_result_error_code(context, SQLITE_INTERRUPT);
                } else {
                    sqlite3_result_error(context, "initial query failed", -1);
                }
            }, nullptr, nullptr) == SQLITE_OK);
        std::optional<Subscription> rejected;
        auto a = db.subscribe(kLookup, [&](const QueryResult& r) {
            if (value(r) == 2) {
                rejected.emplace(db.subscribe("SELECT fail_initial()", [](const QueryResult&) {
                    FAIL("the query did not produce a result");
                }));
            }
        });
        std::int64_t seen = 0;
        auto b = db.subscribe(kLookup, [&](const QueryResult& r) { seen = value(r); });
        CHECK_THROWS_AS(db.exec("UPDATE t SET v = 2"), Error);
        CHECK(seen == 2);
        CHECK(db.subscription_count() == 2);
        CHECK(std::string_view(database_notify_state(db)) == "Idle");
        CHECK_NOTHROW(db.exec("UPDATE t SET v = 3"));
        CHECK(seen == 3);
    }
}

TEST_CASE("round nine: replica delivers healthy subscriptions when another query fails") {
    constexpr const char* bad_query = "SELECT json_extract(doc, '$.a') FROM u";
    DB m, r;
    for (DB* db : {&m, &r}) {
        db->exec("CREATE TABLE t(id INTEGER PRIMARY KEY, v INTEGER); "
                 "CREATE TABLE u(id INTEGER PRIMARY KEY, doc TEXT)");
    }
    m.exec("INSERT INTO t VALUES(1, 1); INSERT INTO u VALUES(1, '{\"a\":7}')");
    Master master(m.db);
    MasterView view(master);
    Replica replica(r.db);
    const auto healthy = replica.subscribe(kLookup);
    const auto broken = replica.subscribe(bad_query);
    CHECK(pump(view, replica, replica.converge()).empty());
    REQUIRE(replica.state() == Replica::State::Live);

    auto apply = [&](const char* sql, bool batched, bool fails, bool good) {
        m.exec(sql);
        auto outbound = master.flush();
        REQUIRE(outbound.size() == 1);
        auto msg = wire(outbound.front().msg);
        auto out = batched ? replica.handle_messages(std::span<const Message>(&msg, 1))
                           : replica.handle_message(msg);
        CHECK(out.subscription_failures.size() == (fails ? 1 : 0));
        CHECK_FALSE(out.changes.empty());
        if (fails) {
            REQUIRE(out.subscription_failures.size() == 1);
            CHECK(out.subscription_failures.front().id == broken);
            CHECK(out.subscription_failures.front().message.find("malformed JSON") != std::string::npos);
        }
        REQUIRE(out.subscriptions.size() == 1);
        CHECK(out.subscriptions.front().id == (good ? healthy : broken));
        CHECK(out.subscriptions.front().rows == query(m.db, good ? kLookup : bad_query).rows);
    };
    apply("UPDATE t SET v = 2; UPDATE u SET doc = 'not json'", true, true, true);
    apply("UPDATE t SET v = 3", false, false, true);
    apply("UPDATE u SET doc = '{\"a\":7}'", false, false, false);
}

// ── Finding 1: a COMMIT that did not happen ─────────────────────

TEST_CASE("sixth review: a notify whose COMMIT is interrupted leaves no transaction") {
    // The reviewer's reproduction: two connections to one WAL database;
    // the notify's own COMMIT is interrupted; the other connection then
    // writes. The subscriber read the old snapshot from then on.
    for (bool evaluation_fails : {false, true}) {
        CAPTURE(evaluation_fails);
        TempDir dir;
        DB a(dir.path / "wal.db"), b(dir.path / "wal.db");
        a.exec("PRAGMA journal_mode=WAL; "
               "CREATE TABLE t(id INTEGER PRIMARY KEY, v INTEGER); INSERT INTO t VALUES(1, 1)");
        QueryWatch watch(a.db);
        const auto plain = watch.subscribe("SELECT v FROM t WHERE id = 1");
        const auto failing = watch.subscribe("SELECT abs(v) FROM t");
        Told told;
        told.take(watch.notify({"t"}));

        a.exec(evaluation_fails ? "UPDATE t SET v = -9223372036854775808" : "UPDATE t SET v = 2");
        struct CommitFault { bool interrupt = false; bool fired = false; bool cleaning = false; } commit;
        sqlite3_trace_v2(a.db, SQLITE_TRACE_STMT,
            [](unsigned, void* p, void*, void* sql) {
                auto& fault = *static_cast<CommitFault*>(p);
                auto* text = static_cast<const char*>(sql);
                fault.cleaning = fault.cleaning || std::string_view(text).starts_with("ROLLBACK TO ");
                fault.interrupt = !fault.cleaning && !fault.fired && is_commit(text);
                fault.fired = fault.fired || fault.interrupt;
                return 0;
            }, &commit);
        sqlite3_progress_handler(a.db, 1,
            [](void* p) -> int { return static_cast<CommitFault*>(p)->interrupt; }, &commit);
        // The interrupted COMMIT is reported, whatever else failed.
        CHECK_THROWS_AS(told.take(watch.notify({"t"})), Error);
        sqlite3_trace_v2(a.db, 0, nullptr, nullptr);
        sqlite3_progress_handler(a.db, 0, nullptr, nullptr);
        CHECK(sqlite3_get_autocommit(a.db) == 1);

        watch.unsubscribe(failing);
        b.exec("UPDATE t SET v = 3");
        told.take(watch.notify({"t"}));
        CHECK(sqlite3_get_autocommit(a.db) == 1);
        CHECK(told.last.at(plain).rows == query(b.db, "SELECT v FROM t WHERE id = 1").rows);
        // In a rollback journal the leaked reading locked writers out.
        CHECK(b.tries("UPDATE t SET v = 4"));
    }
}

TEST_CASE("sixth review: a read transaction that cannot be ended requires explicit recovery") {
    // An interrupt that goes on, as a cancel flag does, stops the
    // rollback too. The watch waits for the caller to restore autocommit.
    DB a;
    a.exec("CREATE TABLE t(id INTEGER PRIMARY KEY, v INTEGER); INSERT INTO t VALUES(1, 1)");
    QueryWatch watch(a.db);
    const auto id = watch.subscribe("SELECT v FROM t WHERE id = 1");
    Told told;
    told.take(watch.notify({"t"}));
    a.exec("UPDATE t SET v = 2");

    struct Cancel { bool armed = false; bool on = false; } cancel;
    sqlite3_trace_v2(a.db, SQLITE_TRACE_STMT,
        [](unsigned, void* p, void*, void* sql) {
            auto& c = *static_cast<Cancel*>(p);
            if (c.armed && is_commit(static_cast<const char*>(sql))) c.on = true;
            return 0;
        }, &cancel);
    sqlite3_progress_handler(a.db, 1,
        [](void* p) -> int { return static_cast<Cancel*>(p)->on ? 1 : 0; }, &cancel);
    cancel.armed = true;
    std::string error;
    try {
        told.take(watch.notify({"t"}));
    } catch (const Error& e) {
        error = e.what();
    }
    cancel = {};
    CAPTURE(error);
    CHECK(error.find("could not be ended") != std::string::npos);
    CHECK(sqlite3_get_autocommit(a.db) == 0);

    CHECK_THROWS_AS(watch.notify({}), Error);
    a.exec("ROLLBACK; UPDATE t SET v = 3");
    told.take(watch.notify({"t"}));
    CHECK(sqlite3_get_autocommit(a.db) == 1);
    CHECK(told.last.at(id).rows == query(a.db, "SELECT v FROM t WHERE id = 1").rows);
    CHECK(std::get<std::int64_t>(told.last.at(id).rows.at(0).at(0)) == 3);
    sqlite3_trace_v2(a.db, 0, nullptr, nullptr);
    sqlite3_progress_handler(a.db, 0, nullptr, nullptr);
}

// ── Finding 2: a rebuild installed, then rolled back ────────────

TEST_CASE("sixth review: a schema change that fails to deliver and is rolled back") {
    for (std::string alter : {"ADD COLUMN note TEXT", "RENAME COLUMN v TO val", "DROP COLUMN v"}) {
        CAPTURE(alter);
        DB d;
        d.exec("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT); INSERT INTO t VALUES(1, 'old'); "
               "CREATE TABLE u(id INTEGER PRIMARY KEY, v INTEGER); INSERT INTO u VALUES(1, 1)");
        QueryWatch watch(d.db);
        const std::string sql = "SELECT * FROM t";
        const auto id = watch.subscribe(sql);
        REQUIRE(sqlite3_create_function(d.db, "interrupt_negative", 1, SQLITE_UTF8, nullptr,
            [](sqlite3_context* context, int, sqlite3_value** values) {
                if (sqlite3_value_int(values[0]) < 0) {
                    sqlite3_result_error_code(context, SQLITE_INTERRUPT);
                } else {
                    sqlite3_result_value(context, values[0]);
                }
            }, nullptr, nullptr) == SQLITE_OK);
        watch.subscribe("SELECT interrupt_negative(v) FROM u");
        Told told;
        told.take(watch.notify({"t", "u"}));

        d.exec("BEGIN; ALTER TABLE t " + alter + "; UPDATE u SET v = -1");
        CHECK_THROWS_AS(watch.notify({"t", "u"}), Error);
        // The transaction is the application's, and still open.
        CHECK(sqlite3_get_autocommit(d.db) == 0);
        d.exec("ROLLBACK; UPDATE t SET v = 'new' WHERE id = 1");
        for (std::string next : {"SELECT 1", "UPDATE t SET v = 'later'"}) {
            CAPTURE(next);
            d.exec(next);
            told.take(watch.notify({"t"}));
            CHECK(told.last.at(id).columns == query(d.db, sql).columns);
            CHECK(told.last.at(id).rows == query(d.db, sql).rows);
        }
    }
}

TEST_CASE("sixth review: a schema number SQLite gives out twice is two schemas") {
    // A schema change rolled back gives its number to the next one. The
    // notify inside the transaction succeeds here, so the analysis it
    // installed is of a schema that then never was.
    for (bool subscribed_inside : {false, true}) {
        CAPTURE(subscribed_inside);
        DB d;
        d.exec("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT); INSERT INTO t VALUES(1, 'old')");
        QueryWatch watch(d.db);
        const std::string sql = "SELECT * FROM t";
        Told told;
        SubscriptionId id = 0;
        if (!subscribed_inside) {
            id = watch.subscribe(sql);
            told.take(watch.notify({"t"}));
        }
        d.exec("BEGIN; ALTER TABLE t ADD COLUMN ghost TEXT");
        if (subscribed_inside) id = watch.subscribe(sql);
        told.take(watch.notify({"t"}));
        CHECK(told.last.at(id).columns == std::vector<std::string>{"id", "v", "ghost"});
        d.exec("ROLLBACK; ALTER TABLE t ADD COLUMN real TEXT");
        // No row changed, and the schema's number is the ghost's.
        told.take(watch.notify({}));
        CHECK(told.last.at(id).columns == query(d.db, sql).columns);
        CHECK(told.last.at(id).rows == query(d.db, sql).rows);
        // Settled: the next notify, with nothing changed, tells nothing.
        CHECK(watch.notify({}).empty());
    }
}

// ── Finding 3: the catalogue under an application's name ────────

TEST_CASE("sixth review: a table named as a pragma's table form hides no catalogue") {
    // SQLite offers each pragma as a table, and an application table of
    // that name is what a query then reads. The scope of an ordinary
    // query came out empty with a table named pragma_table_list.
    for (std::string name : {"", "pragma_table_list", "pragma_table_xinfo", "pragma_index_list",
                             "pragma_index_xinfo", "pragma_foreign_key_list",
                             "pragma_function_list", "pragma_database_list"}) {
        CAPTURE(name);
        DB m, r;
        for (DB* d : {&m, &r}) {
            d->exec("CREATE TABLE p(id INTEGER PRIMARY KEY); "
                    "CREATE TABLE t(id INTEGER PRIMARY KEY, p INTEGER REFERENCES p(id), v TEXT)");
            if (!name.empty()) {
                d->exec("CREATE TABLE " + name +
                        "(id INTEGER PRIMARY KEY, name, schema, type, strict)");
            }
        }
        m.exec("INSERT INTO p VALUES(1); INSERT INTO t VALUES(1, 1, 'a'), (2, 1, 'b')");
        Master master(m.db);
        MasterView view(master);
        ReplicaConfig config;
        config.scope_from_subscriptions = true;
        Replica replica(r.db, config);
        replica.subscribe("SELECT id, v FROM t WHERE id = 1");
        auto to_master = replica.converge();
        REQUIRE(replica.scope());
        // One table, narrowed to the row: {"tables":[{"table":"t",...id = 1}]}.
        Scope wanted;
        wanted.tables.push_back({"t", {ScopeClause{{{"id", ScopeOp::Eq, {Value{std::int64_t{1}}}}}, {}}}});
        CHECK(scope_to_json(*replica.scope()) == scope_to_json(wanted));
        CHECK(pump(view, replica, std::move(to_master)).empty());
        CHECK(replica.state() == Replica::State::Live);
        CHECK(query(r.db, "SELECT id FROM t").rows ==
              query(m.db, "SELECT id FROM t WHERE id = 1").rows);
        // A function of SQLite's own that answers from its arguments is
        // still known for one: the query's table, and no other.
        CHECK(scope_of_query(r.db, "SELECT upper(v) FROM t").tables.size() == 1);
    }
}

// ── Finding 4: a scope names what the replica replicates ────────

TEST_CASE("sixth review: a derived scope names only tables the replica replicates") {
    struct Query { std::string label, sql; };
    const std::vector<Query> queries = {
        {"a function that may read anything",
         "SELECT id FROM t WHERE id = 1 AND randomblob(1) IS NOT NULL"},
        {"a query that reads the replica's own table",
         "SELECT id FROM t WHERE id = 1 AND (SELECT count(*) FROM local) >= 0"},
    };
    for (std::string local : {"", "CREATE TABLE local(id INTEGER PRIMARY KEY)",
                              "CREATE TABLE local(k TEXT PRIMARY KEY)",
                              "CREATE TABLE local(k)"}) {
        for (const auto& q : queries) {
            if (local.empty() && q.sql.find("local") != std::string::npos) continue;
            CAPTURE(local);
            CAPTURE(q.label);
            DB m, r;
            for (DB* d : {&m, &r}) d->exec("CREATE TABLE t(id INTEGER PRIMARY KEY)");
            if (!local.empty()) r.exec(local);
            m.exec("INSERT INTO t VALUES(1), (2)");
            Master master(m.db);
            MasterView view(master);
            ReplicaConfig config;
            config.table_filter = std::set<std::string>{"t"};
            config.scope_from_subscriptions = true;
            Replica replica(r.db, config);
            REQUIRE_NOTHROW(replica.subscribe(q.sql));
            auto to_master = replica.converge();
            REQUIRE(replica.scope());
            for (const auto& table : replica.scope()->tables) CHECK(table.table == "t");
            CHECK(pump(view, replica, std::move(to_master)).empty());
            CHECK(replica.state() == Replica::State::Live);
            CHECK(query(r.db, "SELECT count(*) FROM t WHERE id = 1").rows ==
                  query(m.db, "SELECT count(*) FROM t WHERE id = 1").rows);
        }
    }
}

TEST_CASE("sixth review: a subscribe whose scope cannot be derived registers nothing") {
    // No filter, and a table that cannot be replicated arrives after the
    // replica was made: what the replica replicates cannot be said.
    DB r;
    r.exec("CREATE TABLE t(id INTEGER PRIMARY KEY)");
    ReplicaConfig config;
    config.scope_from_subscriptions = true;
    Replica replica(r.db, config);
    replica.subscribe("SELECT id FROM t");
    r.exec("CREATE TABLE odd(k TEXT PRIMARY KEY)");
    CHECK_THROWS_AS(replica.subscribe("SELECT id FROM t WHERE randomblob(1) IS NOT NULL"), Error);
    CHECK(replica.subscription_count() == 1);
    r.exec("DROP TABLE odd");
    CHECK_NOTHROW(replica.subscribe("SELECT id FROM t WHERE randomblob(1) IS NOT NULL"));
    CHECK(replica.subscription_count() == 2);
}

TEST_CASE("sixth review: a scope derived inside a transaction is derived again") {
    // The schema number again: a scope names columns of a schema that
    // was rolled back, and the next schema has its number.
    DB r;
    r.exec("CREATE TABLE t(id INTEGER PRIMARY KEY)");
    ReplicaConfig config;
    config.scope_from_subscriptions = true;
    Replica replica(r.db, config);
    r.exec("BEGIN; ALTER TABLE t ADD COLUMN ghost INTEGER");
    replica.subscribe("SELECT id FROM t WHERE ghost = 1");
    r.exec("ROLLBACK; ALTER TABLE t ADD COLUMN real INTEGER");
    replica.converge();
    REQUIRE(replica.scope());
    // The query no longer prepares: its table, whole.
    Scope whole;
    whole.tables.push_back({"t", {ScopeClause{}}});
    CHECK(scope_to_json(*replica.scope()) == scope_to_json(whole));
}

// ── Finding 5: a failure before anyone was marked owed ──────────

TEST_CASE("sixth review: a notify that cannot read the schema still owes its deliveries") {
    for (bool attached : {true, false}) {
        CAPTURE(attached);
        TempDir dir;
        const auto file = dir.path / (attached ? "attached.db" : "main.db");
        DB memory, on_file(file), b(file);
        DB& a = attached ? memory : on_file;
        if (attached) a.exec("ATTACH '" + file.string() + "' AS other");
        a.exec("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT); INSERT INTO t VALUES(1, 'old')");
        QueryWatch watch(a.db);
        const std::string sql = "SELECT v FROM t WHERE id = 1";
        const auto id = watch.subscribe(sql);
        Told told;
        told.take(watch.notify({"t"}));

        a.exec("UPDATE t SET v = 'new' WHERE id = 1");
        b.exec("BEGIN EXCLUSIVE");
        CHECK_THROWS_AS(told.take(watch.notify({"t"})), Error);
        CHECK(sqlite3_get_autocommit(a.db) == 1);
        b.exec("COMMIT");
        told.take(watch.notify({}));
        CHECK(told.last.at(id).rows == query(a.db, sql).rows);
        CHECK(sqlite3_get_autocommit(a.db) == 1);
    }
}

TEST_CASE("sixth review: a subscriber that throws costs no other its delivery") {
    // The same class one layer up: the watch has published the results,
    // and handing them over is a step that can fail.
    Database db(":memory:", "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)");
    db.exec("INSERT INTO t VALUES (1, 'old')");
    bool fail = false;
    std::string second;
    auto a = db.subscribe("SELECT v FROM t", [&](const QueryResult&) {
        if (fail) throw std::runtime_error("subscriber failed");
    });
    auto b = db.subscribe("SELECT v FROM t WHERE id = 1", [&](const QueryResult& result) {
        second = std::get<std::string>(result.rows.at(0).at(0));
    });
    fail = true;
    CHECK_THROWS(db.exec("UPDATE t SET v = 'new' WHERE id = 1"));
    CHECK(second == "new");
}

// ── Follow-up: the clock ────────────────────────────────────────

TEST_CASE("sixth review: a query that may read the clock depends on more than its tables") {
    DB d;
    d.exec("CREATE TABLE t(id INTEGER PRIMARY KEY, at TEXT); INSERT INTO t VALUES(1, '2026-01-01'); "
           "CREATE TABLE u(id INTEGER PRIMARY KEY)");
    // By scope: such a query takes every table, as any query does whose
    // functions may read what its tables do not say.
    for (std::string call : {"date('now')", "time()", "datetime(at)", "julianday(at, 'now')",
                             "unixepoch()", "strftime('%f', 'now')", "timediff('now', at)",
                             "current_date", "current_time", "current_timestamp"}) {
        CAPTURE(call);
        const auto scope = scope_of_query(d.db, "SELECT id FROM t WHERE id = 1 AND " + call +
                                                " IS NOT NULL");
        CHECK(scope.tables.size() == 2);
    }
    CHECK(scope_of_query(d.db, "SELECT id FROM t WHERE id = 1 AND length(at) > 0").tables.size() == 1);

    // And by delivery (the reviewer's reproduction): the clock moves, a
    // notify names another table, and the subscriber is told.
    QueryWatch watch(d.db);
    const std::string sql = "SELECT strftime('%f', 'now') FROM t";
    watch.subscribe(sql);
    Told told;
    told.take(watch.notify({"t"}));
    const auto first = told.last.begin()->second.rows;
    const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (query(d.db, sql).rows == first && std::chrono::steady_clock::now() < until) {}
    d.exec("INSERT INTO u DEFAULT VALUES");
    CHECK(watch.notify({"u"}).size() == 1);
}

// ── The oracle: a notify that fails loses nothing ───────────────

// What SQLite did for a notify, counted, and one fault put at a count.
struct Probe {
    enum class Kind {
        None,
        Interrupt,   // the progress handler says stop, once, at a step
        Cancel,      // and goes on saying so until the notify returns
        Throw,       // an application function fails at a call
        LockMain,    // another connection locks the main file at a statement
        LockOther,   // or the attached one
        Cpp,
        Sqlite,
    };
    struct Fault { Kind kind = Kind::None; long at = -1; long in_cleanup = -1; };
    Kind kind = Kind::None;
    long at = -1;
    long in_cleanup = -1;

    bool active = false;
    long steps = 0;
    long calls = 0;
    long cleanup_steps = 0;
    long rollbacks = 0;
    bool cleaning = false;
    bool second_fired = false;
    AllocationProbe allocations;
    std::vector<std::string> statements;   // each statement started, in order
    bool fired = false;
    long fired_in = -1;                    // the statement a step fault fell in
    sqlite3* locker = nullptr;
    bool locked = false;

    static int on_step(void* p) {
        auto& probe = *static_cast<Probe*>(p);
        if (!probe.active) return 0;
        const long step = probe.steps++;
        if (probe.cleaning && probe.cleanup_steps++ == probe.in_cleanup) {
            probe.second_fired = true;
            return 1;
        }
        const bool stop = (probe.kind == Kind::Interrupt && step == probe.at) ||
                          (probe.kind == Kind::Cancel && step >= probe.at);
        if (stop && !probe.fired) {
            probe.fired = true;
            probe.fired_in = static_cast<long>(probe.statements.size()) - 1;
        }
        return stop ? 1 : 0;
    }
    static int on_statement(unsigned, void* p, void*, void* sql) {
        auto& probe = *static_cast<Probe*>(p);
        if (!probe.active) return 0;
        Uninstrumented uninstrumented;
        const long index = static_cast<long>(probe.statements.size());
        auto text = std::string_view(static_cast<const char*>(sql));
        if (text.starts_with("ROLLBACK TO _sqlpipe_notify_")) probe.cleaning = true;
        if (text.starts_with("SAVEPOINT _sqlpipe_notify_")) text = "BEGIN";
        if (text.starts_with("RELEASE _sqlpipe_notify_")) text = "COMMIT";
        if (text.starts_with("ROLLBACK TO _sqlpipe_notify_")) text = "ROLLBACK TO";
        probe.statements.emplace_back(text);
        if ((probe.kind == Kind::LockMain || probe.kind == Kind::LockOther) &&
            index == probe.at) {
            probe.lock();
        }
        return 0;
    }
    static void on_call(sqlite3_context* ctx, int, sqlite3_value** args) {
        auto& probe = *static_cast<Probe*>(sqlite3_user_data(ctx));
        if (probe.active) {
            const long call = probe.calls++;
            if (probe.kind == Kind::Throw && call == probe.at) {
                probe.fired = true;
                sqlite3_result_error_code(ctx, SQLITE_INTERRUPT);
                return;
            }
        }
        sqlite3_result_value(ctx, args[0]);
    }
    void lock() {
        locked = sqlite3_exec(locker, "BEGIN EXCLUSIVE", nullptr, nullptr, nullptr) == SQLITE_OK;
        fired = fired || locked;
    }
    void arm(Fault fault) {
        kind = fault.kind;
        at = fault.at;
        in_cleanup = fault.in_cleanup;
        active = true;
        steps = calls = cleanup_steps = rollbacks = 0;
        cleaning = second_fired = false;
        statements.clear();
        fired = locked = false;
        fired_in = -1;
        if ((kind == Kind::LockMain || kind == Kind::LockOther) && at < 0) lock();
        allocations = {.heap = kind == Kind::Sqlite ? Heap::Sqlite : Heap::Cpp,
                       .at = kind == Kind::Cpp || kind == Kind::Sqlite ? at : -1};
        allocation_probe = &allocations;
    }
    void disarm() {
        allocation_probe = nullptr;
        active = false;
        kind = Kind::None;
        if (locked) sqlite3_exec(locker, "COMMIT", nullptr, nullptr, nullptr);
        locked = false;
    }
};

// What the application does before a notify, and around it.
enum class Step {
    Rows,       // rows change
    Schema,     // and a column comes or goes
    RolledBack, // in a transaction that is rolled back after the notify
    Redone,     // and then another schema change takes the lost one's number
};

struct World {
    ProductionNotify production;
    struct Options {
        bool files = false;     // on disk, with a second connection to each file
        bool wal = false;
        bool attached = false;  // a second database, and a subscription that reads it
        bool unread = false;    // or none that does: its schema is still asked for
        bool changesets = false;  // notify with the changeset of the rows changed
        bool cold = false;        // first notify also prepares the transaction statements
    };
    Options options;
    std::optional<TempDir> dir;
    std::unique_ptr<DB> a, b, c;  // the watched connection; main's other; the attached file's
    std::unique_ptr<QueryWatch> watch;
    Probe probe;
    Told told;
    struct Sub { SubscriptionId id; std::string sql; bool deltas; bool main_only; };
    std::vector<Sub> subs;

    explicit World(Options o) : options(o) {
        if (options.files) {
            dir.emplace();
            a = std::make_unique<DB>(dir->path / "main.db");
            b = std::make_unique<DB>(dir->path / "main.db");
            c = std::make_unique<DB>(dir->path / "other.db");
        } else {
            a = std::make_unique<DB>();
        }
        if (options.wal) a->exec("PRAGMA journal_mode=WAL");
        a->exec("PRAGMA synchronous=OFF");
        // Exercise the real SQLite allocator instead of satisfying small
        // requests from the connection's lookaside slots.
        if (sqlite3_db_config(a->db, SQLITE_DBCONFIG_LOOKASIDE, nullptr, 0, 0) != SQLITE_OK) {
            throw std::runtime_error("cannot disable lookaside for the allocation oracle");
        }
        a->exec("CREATE TABLE t(id INTEGER PRIMARY KEY, v INTEGER); "
                "INSERT INTO t VALUES(1, 0), (2, 0); "
                "CREATE TABLE u(id INTEGER PRIMARY KEY, v INTEGER); "
                "INSERT INTO u VALUES(1, 0), (2, 0), (3, 0)");
        if (options.attached) {
            a->exec("ATTACH '" + (options.files ? (dir->path / "other.db").string()
                                                : std::string(":memory:")) + "' AS other");
            a->exec("CREATE TABLE other.x(id INTEGER PRIMARY KEY, v INTEGER); "
                    "INSERT INTO other.x VALUES(1, 0)");
        }
        sqlite3_create_function(a->db, "fault", 1, SQLITE_UTF8, &probe, Probe::on_call,
                                nullptr, nullptr);
        sqlite3_trace_v2(a->db, SQLITE_TRACE_STMT, Probe::on_statement, &probe);
        sqlite3_progress_handler(a->db, 1, Probe::on_step, &probe);
        sqlite3_rollback_hook(a->db, [](void* p) {
            auto& probe = *static_cast<Probe*>(p);
            if (probe.active) ++probe.rollbacks;
        }, &probe);

        watch = std::make_unique<QueryWatch>(a->db);
        auto subscribe = [&](const std::string& sql, bool main_only, SubscribeOptions how = {}) {
            const bool deltas = how.deltas;
            subs.push_back({watch->subscribe(sql, std::move(how)), sql, deltas, main_only});
        };
        subscribe("SELECT v FROM t WHERE id = 1", true);           // the narrowed shape
        subscribe("SELECT * FROM t", true);                        // names from the schema
        subscribe("SELECT count(*), sum(v) FROM t", true);         // any change to its table
        SubscribeOptions keyed;
        keyed.deltas = true;
        keyed.key = {"id"};
        subscribe("SELECT id, v FROM u ORDER BY id", true, keyed); // patched from deltas
        subscribe("SELECT fault(v) FROM u", false);                // every notify; can fail
        if (options.attached && !options.unread) {
            subscribe("SELECT v FROM other.x", false);             // analysed every notify
        }
        if (!options.cold) told.take(watch->notify({"t", "u"}));
    }

    ~World() {
        sqlite3_trace_v2(a->db, 0, nullptr, nullptr);
        sqlite3_progress_handler(a->db, 0, nullptr, nullptr);
        sqlite3_rollback_hook(a->db, nullptr, nullptr);
        watch.reset();
    }

    // Every subscription is told what SQLite answers, on this connection
    // and (for a query of main's tables alone) on the other.
    std::string mismatch() {
        for (const auto& sub : subs) {
            const auto now = query(a->db, sub.sql);
            const auto held = told.last.find(sub.id);
            if (held == told.last.end()) return "never told: " + sub.sql;
            if (held->second.columns != now.columns) return "column names: " + sub.sql;
            if (held->second.rows != now.rows) return "rows: " + sub.sql;
            if (sub.deltas && sorted(told.patched[sub.id]) != sorted(now.rows)) {
                return "rows patched from deltas: " + sub.sql;
            }
            if (b && sub.main_only && sqlite3_get_autocommit(a->db) != 0 &&
                held->second.rows != query(b->db, sub.sql).rows) {
                return "rows as another connection reads them: " + sub.sql;
            }
        }
        return {};
    }

    struct Reading {
        long steps, calls, cpp, sqlite, statements, cleanup_steps, rollbacks, transaction_statements;
        bool fired, second_fired, threw;
        std::string failed_in;
    };

    template <class Notify>
    Reading attempt(Probe::Fault fault, Notify notify) {
        std::vector<QueryResult> results;
        bool threw = false;
        probe.locker = fault.kind == Probe::Kind::LockOther ? (c ? c->db : nullptr)
                                                            : (b ? b->db : nullptr);
        probe.arm(fault);
        try {
            results = notify();
        } catch (const Error&) {
            threw = true;
        } catch (const std::bad_alloc&) {
            threw = true;
        } catch (...) {
            probe.disarm();
            throw;
        }
        probe.disarm();
        const std::string_view state = query_watch_state(*watch);
        REQUIRE((state == "Idle" || (threw && state == "Stranded" &&
                                      sqlite3_get_autocommit(a->db) == 0)));
        told.take(std::move(results));
        const auto controls = std::count_if(probe.statements.begin(), probe.statements.end(),
            [](const auto& sql) {
                return sql == "BEGIN" || sql == "COMMIT" || sql.starts_with("ROLLBACK") ||
                       sql.starts_with("SAVEPOINT") || sql.starts_with("RELEASE");
            });
        return {
            probe.steps, probe.calls, probe.allocations.cpp, probe.allocations.sqlite,
            static_cast<long>(probe.statements.size()), probe.cleanup_steps, probe.rollbacks, controls,
            probe.fired || probe.allocations.fired, probe.second_fired, threw,
            probe.fired_in >= 0 ? probe.statements.at(probe.fired_in) : "<before statement>",
        };
    }

    // Run before any retry can accidentally reset the evidence of a leak.
    std::string reset_check() {
        for (auto* s = sqlite3_next_stmt(a->db, nullptr); s; s = sqlite3_next_stmt(a->db, s)) {
            if (sqlite3_stmt_busy(s)) return "a statement is still busy";
        }
        return {};
    }

    std::string writer_check() {
        if (b && !b->tries("UPDATE t SET v = v WHERE id = 2")) {
            return "another connection cannot write main";
        }
        if (c && options.attached && !c->tries("UPDATE x SET v = v WHERE id = 1")) {
            return "another connection cannot write attached";
        }
        return {};
    }

    struct Outcome {
        std::string wrong;
        Reading first{};
        Reading retry{};
        bool sqlite_aborted = false;
    };
    Outcome run(Step step, Probe::Fault first, Probe::Fault retry = {}) {
        Outcome out;
        const bool in_transaction = step == Step::RolledBack || step == Step::Redone;
        sqlite3_session* session = nullptr;
        if (options.changesets && step == Step::Rows) {
            sqlite3session_create(a->db, "main", &session);
            sqlite3session_attach(session, nullptr);
        }
        if (in_transaction) a->exec("BEGIN; ALTER TABLE t ADD COLUMN ghost");
        if (step == Step::Schema) a->exec("ALTER TABLE t ADD COLUMN note");
        a->exec("UPDATE t SET v = 1 WHERE id = 1; UPDATE u SET v = 1");
        if (options.attached) a->exec("UPDATE other.x SET v = 1");
        Changeset changes;
        const bool use_changeset = session != nullptr;
        if (session) {
            int size = 0;
            void* bytes = nullptr;
            sqlite3session_changeset(session, &size, &bytes);
            changes.assign(static_cast<std::uint8_t*>(bytes),
                           static_cast<std::uint8_t*>(bytes) + size);
            sqlite3_free(bytes);
            sqlite3session_delete(session);
        }

        const std::set<std::string> tables{"t", "u"};
        const std::set<std::string> none;
        out.first = attempt(first, [&] {
            return use_changeset ? watch->notify(tables, changes) : watch->notify(tables);
        });
        out.wrong = reset_check();
        if (!out.wrong.empty()) return out;

        if (in_transaction) {
            // The transaction is the application's: a notify that fails
            // issues no transaction-control SQL. SQLite itself can abort
            // even a read-only VDBE on NOMEM (sqlite3VdbeHalt). Require a
            // rollback hook, a reported fault and the pre-transaction rows
            // when that happens.
            out.sqlite_aborted = sqlite3_get_autocommit(a->db) != 0;
            if (out.first.transaction_statements != 0 ||
                (b && value(query(b->db, kLookup)) != 0)) {
                out.wrong = "the notify controlled the application's transaction";
                return out;
            }
            if (out.sqlite_aborted &&
                (first.kind != Probe::Kind::Sqlite || !out.first.fired ||
                 !out.first.threw || out.first.rollbacks != 1)) {
                out.wrong = "the application's transaction ended without a SQLite allocation error";
                return out;
            }
            if (value(query(a->db, kLookup)) != (out.sqlite_aborted ? 0 : 1)) {
                out.wrong = "the application's transaction has unexpected rows";
                return out;
            }
        } else if (sqlite3_get_autocommit(a->db) == 0) {
            if (!out.first.threw ||
                (first.kind != Probe::Kind::Cancel && !out.first.second_fired)) {
                out.wrong = "the notify left a transaction open without a cleanup fault";
                return out;
            }
            if (!a->tries("ROLLBACK")) {
                out.wrong = "the application could not restore autocommit";
                return out;
            }
        }
        // A notify that returned has told every subscription.
        if (!out.first.threw) {
            if (auto wrong = mismatch(); !wrong.empty()) {
                out.wrong = "after a notify that returned, " + wrong;
                return out;
            }
        }
        if (in_transaction && !out.sqlite_aborted) {
            a->exec("ROLLBACK");
            if (value(query(a->db, kLookup)) != 0) {
                out.wrong = "the application's rollback did not restore its row";
                return out;
            }
        }
        if (step == Step::Redone) {
            a->exec("ALTER TABLE t ADD COLUMN note");
        }
        out.wrong = writer_check();
        if (!out.wrong.empty()) return out;

        // A notify that names nothing must repair whatever the first one
        // owed. On the second-fault pass, that exact retry is also probed.
        out.retry = attempt(retry, [&] { return watch->notify(none); });
        if (sqlite3_get_autocommit(a->db) == 0) {
            out.wrong = "the retry left a transaction open";
            return out;
        }
        out.wrong = reset_check();
        if (out.wrong.empty()) out.wrong = writer_check();
        if (!out.wrong.empty()) return out;
        if (out.retry.threw && !out.retry.fired) {
            out.wrong = "the unfaulted retry failed";
            return out;
        }
        if (out.retry.threw) told.take(watch->notify(none));
        if (auto wrong = mismatch(); !wrong.empty()) {
            out.wrong = "after the notify that follows the fault, " + wrong;
            return out;
        }
        if (b) {
            // Nothing of the watch's keeps another connection out or
            // reads past what it then writes.
            if (!b->tries("UPDATE t SET v = v + 1000 WHERE id = 2")) {
                out.wrong = "another connection cannot write after the notify";
                return out;
            }
            told.take(watch->notify({"t"}));
            if (auto wrong = mismatch(); !wrong.empty()) {
                out.wrong = "after another connection's write, " + wrong;
                return out;
            }
        }
        return out;
    }
};

const char* name_of(Step step) {
    switch (step) {
        case Step::Rows: return "rows change";
        case Step::Schema: return "schema changes";
        case Step::RolledBack: return "schema change rolled back";
        case Step::Redone: return "schema change rolled back and another made";
    }
    return "";
}

// A statement's kind, for saying where faults fell: its text without
// what varies from one to the next.
std::string kind_of(const std::string& statement) {
    if (statement.rfind("PRAGMA", 0) == 0) {
        auto paren = statement.find('(');
        return statement.substr(0, paren);
    }
    return statement;
}

struct Inventory {
    long step_points = 0, cancel_points = 0;
    long call_points = 0, call_throws = 0;
    long statement_points = 0, lock_faults = 0, lock_throws = 0;
    long cpp_points = 0, sqlite_points = 0, allocation_throws = 0;
    long sqlite_aborts = 0;
    long cleanup_points = 0;
    std::map<std::string, long> failed_in;
    std::map<std::string, long> unreported_in;
};

// A fresh fixture gives the clean measurement and each replay the same
// query, schema, dirty rows and (when used) changeset. A failed execution
// exposes the cleanup path. Replay one failure per statement and cleanup
// length for each fixture, interrupting every measured cleanup step.
void inject_each(World::Options options, Step step, Probe::Kind kind, Inventory& inventory) {
    const std::string doing = name_of(step);
    CAPTURE(doing);
    const auto clean = World(options).run(step, {});
    REQUIRE_MESSAGE(clean.wrong.empty(), clean.wrong);
    REQUIRE_FALSE(clean.first.threw);
    const bool locks = kind == Probe::Kind::LockMain || kind == Probe::Kind::LockOther;
    long points = 0;
    switch (kind) {
        case Probe::Kind::Interrupt:
        case Probe::Kind::Cancel: points = clean.first.steps; break;
        case Probe::Kind::Throw: points = clean.first.calls; break;
        case Probe::Kind::LockMain:
        case Probe::Kind::LockOther: points = clean.first.statements; break;
        case Probe::Kind::Cpp: points = clean.first.cpp; break;
        case Probe::Kind::Sqlite: points = clean.first.sqlite; break;
        case Probe::Kind::None: FAIL("missing injection kind"); return;
    }
    std::set<std::pair<std::string, long>> cleanup_paths;
    for (long at = locks ? -1 : 0; at < points; ++at) {
        const auto out = World(options).run(step, {kind, at});
        CAPTURE(at);
        CAPTURE(out.first.failed_in);
        REQUIRE_MESSAGE(out.wrong.empty(), out.wrong);
        if (!locks) REQUIRE(out.first.fired);
        switch (kind) {
            case Probe::Kind::Interrupt: {
                ++inventory.step_points;
                const auto statement = kind_of(out.first.failed_in);
                ++inventory.failed_in[statement];
                if (!out.first.threw) ++inventory.unreported_in[statement];
                if (out.first.cleanup_steps &&
                    cleanup_paths.emplace(statement, out.first.cleanup_steps).second) {
                    for (long during = 0; during < out.first.cleanup_steps; ++during) {
                        CAPTURE(during);
                        const auto second = World(options).run(step, {kind, at, during});
                        REQUIRE_MESSAGE(second.wrong.empty(), second.wrong);
                        REQUIRE(second.first.second_fired);
                        ++inventory.cleanup_points;
                    }
                }
                break;
            }
            case Probe::Kind::Cancel:
                ++inventory.cancel_points;
                break;
            case Probe::Kind::Throw:
                ++inventory.call_points;
                if (out.first.threw) ++inventory.call_throws;
                break;
            case Probe::Kind::LockMain:
            case Probe::Kind::LockOther:
                ++inventory.statement_points;
                if (out.first.fired) ++inventory.lock_faults;
                if (out.first.threw) ++inventory.lock_throws;
                break;
            case Probe::Kind::Cpp:
                ++inventory.cpp_points;
                if (out.first.threw) ++inventory.allocation_throws;
                break;
            case Probe::Kind::Sqlite:
                ++inventory.sqlite_points;
                if (out.first.threw) ++inventory.allocation_throws;
                if (out.sqlite_aborted) ++inventory.sqlite_aborts;
                break;
            case Probe::Kind::None:
                break;
        }
    }
}

TEST_CASE("sixth review: a notify that fails loses nothing, at every step SQLite takes") {
    // Every virtual-machine step of a notify, interrupted: once, and as
    // a cancel flag that stays up (which stops the ROLLBACK too).
    Inventory inventory;
    for (bool attached : {false, true}) {
        for (bool changesets : {false, true}) {
            for (Step step : {Step::Rows, Step::Schema, Step::RolledBack, Step::Redone}) {
                if (changesets && step != Step::Rows) continue;
                for (auto kind : {Probe::Kind::Interrupt, Probe::Kind::Cancel}) {
                    CAPTURE(attached);
                    CAPTURE(changesets);
                    CAPTURE(kind == Probe::Kind::Cancel);
                    inject_each({.attached = attached, .changesets = changesets},
                                step, kind, inventory);
                }
            }
        }
    }
    // The enumeration reached what it is for. Each of these is a step
    // the reviews found a fault at.
    CHECK(inventory.step_points > 0);
    CHECK(inventory.cancel_points == inventory.step_points);
    // An interrupt is reported, except where the library reads a number
    // out of the query's own text (`SELECT 1`): unread is unknown there,
    // and the query is then not narrowed by it, which is the wide answer.
    for (const auto& [statement, faults] : inventory.unreported_in) {
        CAPTURE(statement);
        CHECK(statement == "SELECT 1");
    }
    for (const char* statement : {"BEGIN", "COMMIT", "PRAGMA database_list",
                                  "PRAGMA \"main\".schema_version", "PRAGMA main.table_list",
                                  "SELECT v FROM t WHERE id = 1", "SELECT * FROM t",
                                  "SELECT fault(v) FROM u", "SELECT v FROM other.x"}) {
        CAPTURE(statement);
        CHECK(inventory.failed_in[statement] > 0);
    }
    std::string where;
    for (const auto& [statement, faults] : inventory.failed_in) {
        where += "\n  " + std::to_string(faults) + "  " + statement;
    }
    for (const auto& [statement, faults] : inventory.unreported_in) {
        where += "\n  unreported: " + std::to_string(faults) + "  " + statement;
    }
    CHECK(inventory.cleanup_points > 0);
    MESSAGE("interrupts injected: " << inventory.step_points << " single, "
            << inventory.cancel_points << " held, and " << inventory.cleanup_points
            << " second faults in cleanup; by the statement they fell in:" << where);
}

TEST_CASE("sixth review: a notify that fails loses nothing, at every call of a function") {
    Inventory inventory;
    for (bool attached : {false, true}) {
        for (Step step : {Step::Rows, Step::Schema, Step::RolledBack, Step::Redone}) {
            CAPTURE(attached);
            inject_each({.attached = attached}, step, Probe::Kind::Throw, inventory);
        }
    }
    CHECK(inventory.call_points > 0);
    CHECK(inventory.call_throws == inventory.call_points);
    MESSAGE("function failures injected: " << inventory.call_points);
}

TEST_CASE("sixth review: a notify that fails loses nothing, with a file locked at any statement") {
    // Another connection takes a file whole (BEGIN EXCLUSIVE) before the
    // notify, or as any statement of it starts, and lets go after. It
    // gets the lock only while the notify has not yet read that file.
    Inventory inventory;
    for (bool wal : {false, true}) {
        for (bool unread : {false, true}) {
            for (auto kind : {Probe::Kind::LockMain, Probe::Kind::LockOther}) {
                for (Step step : {Step::Rows, Step::Schema, Step::RolledBack, Step::Redone}) {
                    CAPTURE(wal);
                    CAPTURE(unread);
                    CAPTURE(kind == Probe::Kind::LockOther);
                    inject_each({.files = true, .wal = wal, .attached = true, .unread = unread},
                                step, kind, inventory);
                }
            }
        }
    }
    CHECK(inventory.lock_faults > 0);
    CHECK(inventory.lock_throws > 0);
    MESSAGE("locks tried at " << inventory.statement_points << " statements, taken at "
            << inventory.lock_faults << ", failing " << inventory.lock_throws << " notifies");
}

TEST_CASE("sixth review: a notify that fails loses nothing, interrupted on files") {
    // The interrupts again where a second connection can tell: a
    // transaction left open is a snapshot that never moves (WAL) or a
    // lock nobody else gets past (a rollback journal).
    Inventory inventory;
    for (bool wal : {false, true}) {
        for (auto kind : {Probe::Kind::Interrupt, Probe::Kind::Cancel}) {
            CAPTURE(wal);
            CAPTURE(kind == Probe::Kind::Cancel);
            inject_each({.files = true, .wal = wal, .attached = true}, Step::Rows, kind, inventory);
        }
    }
    CHECK(inventory.failed_in["COMMIT"] > 0);
    MESSAGE("file interrupts: " << inventory.step_points << " single, " << inventory.cancel_points
            << " held, and " << inventory.cleanup_points << " second faults in cleanup");
}

TEST_CASE("seventh oracle: notify and its retry withstand allocation failures") {
    Inventory inventory;
    for (auto kind : {Probe::Kind::Cpp, Probe::Kind::Sqlite}) {
        CAPTURE(static_cast<int>(kind));
        for (auto step : {Step::Rows, Step::Schema, Step::RolledBack, Step::Redone}) {
            inject_each({.files = true, .attached = true, .unread = true}, step, kind, inventory);
        }
        inject_each({.files = true, .attached = true, .changesets = true},
                    Step::Rows, kind, inventory);
        inject_each({.files = true, .attached = true, .unread = true, .cold = true},
                    Step::Rows, kind, inventory);
    }
    CHECK(inventory.cpp_points > 0);
    CHECK(inventory.sqlite_points > 0);
    CHECK(inventory.allocation_throws > 0);

    // The first failure reaches a SQL function. Measure the exact
    // notify({}) that retries its work, then replay both faults.
    const World::Options options{.files = true, .attached = true, .unread = true};
    const Probe::Fault primary{Probe::Kind::Throw, 0};
    const auto clean = World(options).run(Step::Schema, primary);
    REQUIRE_MESSAGE(clean.wrong.empty(), clean.wrong);
    REQUIRE(clean.first.threw);
    REQUIRE_FALSE(clean.retry.threw);
    for (auto [kind, count] : {std::pair{Probe::Kind::Cpp, clean.retry.cpp},
                              std::pair{Probe::Kind::Sqlite, clean.retry.sqlite},
                              std::pair{Probe::Kind::Interrupt, clean.retry.steps}}) {
        for (long at = 0; at < count; ++at) {
            CAPTURE(static_cast<int>(kind));
            CAPTURE(at);
            const auto out = World(options).run(Step::Schema, primary, {kind, at});
            REQUIRE_MESSAGE(out.wrong.empty(), out.wrong);
            REQUIRE(out.first.threw);
            REQUIRE(out.retry.fired);
        }
    }
    MESSAGE("primary allocations: " << inventory.cpp_points << " C++, " << inventory.sqlite_points
            << " SQLite, " << inventory.allocation_throws << " failures reported, "
            << inventory.sqlite_aborts << " SQLite-initiated application rollbacks");
    MESSAGE("retry faults: " << clean.retry.cpp << " C++ allocations, " << clean.retry.sqlite
            << " SQLite allocations, " << clean.retry.steps << " VM interrupts");
}

TEST_CASE("round nine: Database fault oracle for registration and failure isolation") {
    auto run = [](long at, bool local_error) {
        TempDir dir;
        Database db((dir.path / "db").string());
        DB writer(dir.path / "db");
        db.exec("CREATE TABLE t(id INTEGER PRIMARY KEY, v INTEGER); "
                "CREATE TABLE u(id INTEGER PRIMARY KEY, doc TEXT); "
                "INSERT INTO t VALUES(1, 1); INSERT INTO u VALUES(1, '{\"a\":7}')");
        std::optional<Subscription> detail;
        std::vector<std::int64_t> snapshots, initial, json;
        AllocationProbe allocations{.at = at};
        const std::set<std::string> affected{"t"};
        auto a = db.subscribe(kLookup, [&](const QueryResult& result) {
            if (value(result) != 2) return;
            if (!local_error) allocation_probe = &allocations;
            try {
                detail.emplace(db.subscribe(kLookup, [&](const QueryResult& r) {
                    initial.push_back(value(r));
                }));
                db.notify(affected);
            } catch (...) {
                allocation_probe = nullptr;
                throw;
            }
            allocation_probe = nullptr;
        });
        auto b = db.subscribe(kLookup, [&](const QueryResult& r) { snapshots.push_back(value(r)); });
        auto c = db.subscribe("SELECT json_extract(doc, '$.a') FROM u",
                              [&](const QueryResult& r) { json.push_back(value(r)); });

        writer.exec(local_error ? "UPDATE t SET v=2; UPDATE u SET doc='not json'"
                                : "UPDATE t SET v=2");
        db.exec("BEGIN");
        bool failed = false;
        try { db.notify({"t", "u"}); }
        catch (...) { failed = true; }
        CHECK(sqlite3_get_autocommit(db.handle()) == 0);
        db.exec("ROLLBACK");
        CHECK(failed == (local_error || allocations.fired));
        CHECK(std::string_view(database_notify_state(db)) == "Idle");
        CHECK(snapshots == std::vector<std::int64_t>{1, 2});
        CHECK(db.subscription_count() == (detail ? 4 : 3));
        if (detail) CHECK(initial == std::vector<std::int64_t>{2});
        CHECK(writer.tries("UPDATE t SET v=3"));
        CHECK_NOTHROW(db.notify({"t"}));
        CHECK(snapshots == std::vector<std::int64_t>{1, 2, 3});
        CHECK(snapshots.back() == value(db.query(kLookup)));
        if (detail) CHECK(initial == std::vector<std::int64_t>{2, 3});
        CHECK(writer.tries("UPDATE u SET doc='{\"a\":7}'"));
        CHECK_NOTHROW(db.notify({"u"}));
        if (local_error) CHECK(json == std::vector<std::int64_t>{7, 7});
        return allocations.cpp;
    };
    run(-1, true);
    // Keep the allocator inventory free of tracing allocations. The
    // production trace is still checked by the non-injected run above.
    ProductionNotify production;
    const long points = run(-1, false);
    REQUIRE(points > 0);
    for (long at = 0; at < points; ++at) {
        CAPTURE(at);
        CHECK(run(at, false) > at);
    }
    MESSAGE("Database callback registration/deferral C++ allocation points: " << points);
}

TEST_CASE("round nine: failed deferred invalidation records a whole-batch obligation") {
    Database db(":memory:");
    db.exec(kSetup);
    AllocationProbe allocations{.at = 0};
    const std::set<std::string> tables{"t"};
    auto a = db.subscribe(kLookup, [&](const QueryResult& result) {
        if (value(result) == 2) db.notify(tables);
    });
    std::int64_t seen = 0;
    auto b = db.subscribe(kLookup, [&](const QueryResult& result) { seen = value(result); });

    // Arm after recording the deferral decision, so the fault hits
    // insertion into the deferred tables rather than the trace itself.
    struct Trace {
        using Sink = decltype(detail::machine_trace);
        Sink next;
        AllocationProbe& probe;
        bool armed = false;
        static Trace*& current() { static thread_local Trace* active = nullptr; return active; }
        explicit Trace(AllocationProbe& probe) : next(detail::machine_trace), probe(probe) {
            current() = this;
            detail::machine_trace = [](const char* machine, const std::string& record) {
                auto& trace = *current();
                if (trace.next) trace.next(machine, record);
                if (!trace.armed && std::string_view(machine) == "Notify" &&
                    record.find("defer_notify") != std::string::npos) {
                    trace.armed = true;
                    allocation_probe = &trace.probe;
                }
            };
        }
        ~Trace() {
            allocation_probe = nullptr;
            detail::machine_trace = next;
            current() = nullptr;
        }
    };
    bool failed = false;
    {
        Trace trace(allocations);
        try { db.exec("UPDATE t SET v = 2"); }
        catch (const std::bad_alloc&) { failed = true; }
    }
    CHECK(failed);
    CHECK(allocations.fired);
    CHECK(seen == 2);
    CHECK(std::string_view(database_notify_state(db)) == "Idle");
    CHECK_NOTHROW(db.exec("UPDATE t SET v = 3"));
    CHECK(seen == 3);
}

}  // namespace
