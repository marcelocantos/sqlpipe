// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0
//
// Time in a subscribed query (🎯T166): sqlpipe_now(step) gives the time
// rounded down to a step, a subscription that called it is evaluated again
// when the clock leaves that step and at no other time because of the
// clock, and a query that reads SQLite's own clock is refused when it is
// subscribed. Every test moves a clock by hand: none sleeps.
#include <doctest.h>
#include <sqlpipe.h>

#include <nlohmann/json.hpp>

#include <sqlite3.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <fstream>
#include <functional>
#include <iterator>
#include <map>
#include <memory>
#include <optional>
#include <regex>
#include <set>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

using namespace sqlpipe;
using namespace std::chrono_literals;

namespace {

using TimePoint = std::chrono::system_clock::time_point;

// 2026-12-25 10:22:33.500 UTC.
const TimePoint kStart = std::chrono::sys_days{std::chrono::year{2026} / 12 / 25} +
                         10h + 22min + 33s + 500ms;

/// A connection whose clock the test moves, and a count of how often each
/// statement was run on it.
struct Timed {
    sqlite3* db = nullptr;
    TimePoint now = kStart;
    std::map<std::string, int> runs;

    Timed() {
        REQUIRE(sqlite3_open(":memory:", &db) == SQLITE_OK);
        set_clock(db, [this] { return now; });
        sqlite3_trace_v2(db, SQLITE_TRACE_STMT, &Timed::traced, this);
    }
    ~Timed() { sqlite3_close(db); }
    Timed(const Timed&) = delete;
    Timed& operator=(const Timed&) = delete;

    static int traced(unsigned, void* self, void* stmt, void* text) {
        // A trigger's steps are reported as comments; the statement is not.
        const char* sql = static_cast<const char*>(text);
        if (sql && sql[0] == '-' && sql[1] == '-') return 0;
        ++static_cast<Timed*>(self)->runs[sqlite3_sql(static_cast<sqlite3_stmt*>(stmt))];
        return 0;
    }

    void exec(const std::string& sql) {
        char* err = nullptr;
        if (sqlite3_exec(db, sql.c_str(), nullptr, nullptr, &err) != SQLITE_OK) {
            std::string msg = err ? err : "error";
            sqlite3_free(err);
            throw std::runtime_error(msg);
        }
    }

    std::string text(const std::string& sql) {
        const auto result = query(db, sql);
        REQUIRE(result.rows.size() == 1);
        return std::get<std::string>(result.rows[0][0]);
    }
};

std::string refusal(QueryWatch& watch, const std::string& sql,
                    std::vector<Value> params = {}) {
    try {
        watch.subscribe(sql, std::move(params));
    } catch (const Error& e) {
        CHECK(e.code() == ErrorCode::QueryFailed);
        return e.what();
    }
    return "";
}

} // namespace

TEST_CASE("granular time: sqlpipe_now gives the time rounded down to the step") {
    Timed t;
    CHECK(t.text("SELECT sqlpipe_now('1 second')") == "2026-12-25 10:22:33");
    CHECK(t.text("SELECT sqlpipe_now('30 seconds')") == "2026-12-25 10:22:30");
    CHECK(t.text("SELECT sqlpipe_now('1 minute')") == "2026-12-25 10:22:00");
    CHECK(t.text("SELECT sqlpipe_now('15 minutes')") == "2026-12-25 10:15:00");
    CHECK(t.text("SELECT sqlpipe_now('1 hour')") == "2026-12-25 10:00:00");
    CHECK(t.text("SELECT sqlpipe_now('6 hours')") == "2026-12-25 06:00:00");
    CHECK(t.text("SELECT sqlpipe_now('1 day')") == "2026-12-25 00:00:00");
    // Written as SQLite writes a duration: any case, one or many.
    CHECK(t.text("SELECT sqlpipe_now('1 Minutes')") == "2026-12-25 10:22:00");
    CHECK(t.text("SELECT sqlpipe_now(' 2  HOURS ')") == "2026-12-25 10:00:00");

    // The text is what SQLite's own functions take as a time, and what
    // they would have made of the same instant.
    const auto seconds = std::chrono::duration_cast<std::chrono::seconds>(
        kStart.time_since_epoch()).count();
    const auto minute = std::to_string(seconds - seconds % 60);
    CHECK(query(t.db, "SELECT unixepoch(sqlpipe_now('1 minute')) = " + minute)
              .rows[0][0] == Value{std::int64_t{1}});
    CHECK(t.text("SELECT sqlpipe_now('1 minute')") ==
          t.text("SELECT datetime(" + minute + ", 'unixepoch')"));
    CHECK(t.text("SELECT datetime(sqlpipe_now('1 day'), '-7 days')") == "2026-12-18 00:00:00");

    // Steps are counted from 1970-01-01 UTC: a step that does not divide
    // a day turns over where that count puts it, the same on every device.
    CHECK(t.text("SELECT sqlpipe_now('7 days')") == "2026-12-24 00:00:00");
    // And before 1970 the time is still rounded down, not towards it.
    t.now = TimePoint{} - 1500ms;
    CHECK(t.text("SELECT sqlpipe_now('1 minute')") == "1969-12-31 23:59:00");
}

TEST_CASE("granular time: a step sqlpipe_now cannot read is an error, never NULL") {
    Timed t;
    for (std::string step : {"''", "'minutes'", "'0 seconds'", "'1.5 seconds'", "'500 milliseconds'",
                             "'1 month'", "'1 year'", "'-1 minute'", "'+1 minute'", "'1minute'",
                             "'1 minute ago'", "'9999999999999 days'", "NULL", "15", "x'31'"}) {
        CAPTURE(step);
        CHECK_THROWS_WITH_AS(query(t.db, "SELECT sqlpipe_now(" + step + ")"),
                             doctest::Contains("sqlpipe_now('15 minutes')"), Error);
    }
    // No step at all is not a call of this function.
    CHECK_THROWS_AS(query(t.db, "SELECT sqlpipe_now()"), Error);
    // SQLite keeps a time that moves out of what must not move.
    t.exec("CREATE TABLE t(id INTEGER PRIMARY KEY, at TEXT)");
    CHECK_THROWS(t.exec("CREATE INDEX t_now ON t(sqlpipe_now('1 day'))"));
    CHECK_THROWS(t.exec("CREATE TABLE g(id INTEGER PRIMARY KEY, "
                        "d TEXT GENERATED ALWAYS AS (sqlpipe_now('1 day')))"));
}

TEST_CASE("granular time: a subscription is evaluated when the clock crosses its step, and not between") {
    Timed t;
    t.exec("CREATE TABLE task(id INTEGER PRIMARY KEY, due TEXT); "
           "CREATE TABLE other(id INTEGER PRIMARY KEY); "
           "INSERT INTO task VALUES (1, '2026-12-25 10:00:00'), (2, '2026-12-25 10:23:00'), "
           "(3, '2026-12-25 10:30:00')");
    QueryWatch watch(t.db);
    const std::string sql = "SELECT id FROM task WHERE due <= sqlpipe_now('1 minute') ORDER BY id";
    const auto id = watch.subscribe(sql);
    CHECK_FALSE(watch.next_time_boundary());  // not evaluated yet

    auto told = watch.notify({});
    REQUIRE(told.size() == 1);
    CHECK(told[0].id == id);
    CHECK(told[0].rows == std::vector<std::vector<Value>>{{std::int64_t{1}}});
    CHECK(t.runs[sql] == 1);
    // One boundary, the end of the minute the answer was given in.
    const TimePoint minute = std::chrono::floor<std::chrono::minutes>(kStart);
    CHECK(watch.next_time_boundary() == minute + 1min);

    // Between boundaries nothing runs it: not the clock moving, not a
    // notify, not a write to a table it does not read.
    t.now = minute + 59s + 999ms;
    CHECK(watch.notify({}).empty());
    t.exec("INSERT INTO other DEFAULT VALUES");
    CHECK(watch.notify({"other"}).empty());
    CHECK(t.runs[sql] == 1);
    CHECK(watch.next_time_boundary() == minute + 1min);

    // The clock crosses the boundary: evaluated once, and the subscriber
    // is told once.
    t.now = minute + 1min;
    told = watch.notify({});
    REQUIRE(told.size() == 1);
    CHECK(told[0].rows ==
          std::vector<std::vector<Value>>{{std::int64_t{1}}, {std::int64_t{2}}});
    CHECK(t.runs[sql] == 2);
    CHECK(watch.next_time_boundary() == minute + 2min);
    CHECK(watch.notify({}).empty());
    CHECK(t.runs[sql] == 2);

    // A boundary that changes nothing is evaluated once and tells nobody.
    t.now = minute + 2min + 10s;
    CHECK(watch.notify({}).empty());
    CHECK(t.runs[sql] == 3);
    CHECK(watch.next_time_boundary() == minute + 3min);

    // A write to its own table still runs it, as for any query, and the
    // boundary stays the clock's.
    t.exec("INSERT INTO task VALUES (4, '2026-12-25 09:00:00')");
    CHECK(watch.notify({"task"}).size() == 1);
    CHECK(t.runs[sql] == 4);
    CHECK(watch.next_time_boundary() == minute + 3min);
}

TEST_CASE("granular time: a one-minute query runs once a minute however often the clock is read") {
    Timed t;
    t.exec("CREATE TABLE task(id INTEGER PRIMARY KEY, due INTEGER); "
           "INSERT INTO task VALUES (1, 0)");
    QueryWatch watch(t.db);
    // The time taken through one of SQLite's functions, as a number.
    const std::string sql =
        "SELECT count(*) FROM task WHERE due <= unixepoch(sqlpipe_now('1 minute')) * 1000";
    watch.subscribe(sql);
    watch.notify({});
    const int before = t.runs[sql];
    // Three minutes, a notify every second, as a host that polled would.
    for (int second = 1; second <= 180; ++second) {
        t.now = kStart + std::chrono::seconds(second);
        watch.notify({});
    }
    CHECK(t.runs[sql] - before == 3);
}

TEST_CASE("granular time: subscriptions at different steps share one boundary, the nearest") {
    Timed t;
    t.exec("CREATE TABLE t(id INTEGER PRIMARY KEY)");
    QueryWatch watch(t.db);
    const std::string by_minute = "SELECT sqlpipe_now('1 minute')";
    const std::string by_quarter = "SELECT sqlpipe_now('15 minutes')";
    const std::string both = "SELECT sqlpipe_now('1 hour') || sqlpipe_now('10 seconds')";
    const std::string none = "SELECT count(*) FROM t";
    watch.subscribe(by_minute);
    watch.subscribe(by_quarter);
    watch.subscribe(both);
    watch.subscribe(none);
    CHECK(watch.notify({}).size() == 4);

    const TimePoint minute = std::chrono::floor<std::chrono::minutes>(kStart);
    // 10:22:33.5: the ten-second step ends first, at 10:22:40.
    CHECK(watch.next_time_boundary() == minute + 40s);
    t.now = minute + 40s;
    auto told = watch.tick();
    CHECK(told.size() == 1);
    CHECK(t.runs[both] == 2);
    CHECK(t.runs[by_minute] == 1);
    CHECK(t.runs[by_quarter] == 1);
    CHECK(watch.next_time_boundary() == minute + 50s);

    // A host that slept through several boundaries catches up in one
    // tick: each query once, whatever its step.
    t.now = minute + 8min + 1s;  // 10:30:01
    told = watch.tick();
    CHECK(told.size() == 3);
    CHECK(t.runs[both] == 3);
    CHECK(t.runs[by_minute] == 2);
    CHECK(t.runs[by_quarter] == 2);
    CHECK(t.runs[none] == 1);
    CHECK(watch.next_time_boundary() == minute + 8min + 10s);

    // The boundary follows the subscriptions that are left.
    watch = QueryWatch(t.db);
    watch.subscribe(by_quarter);
    watch.subscribe(none);
    watch.notify({});
    CHECK(watch.next_time_boundary() == minute + 23min);  // 10:45
}

TEST_CASE("granular time: a tick runs what the clock made due and nothing else") {
    Timed t;
    t.exec("CREATE TABLE t(id INTEGER PRIMARY KEY, at TEXT); INSERT INTO t VALUES (1, '2026-01-01')");
    // An application's function: its query may read anything, so every
    // notify runs it. So does one whose time is data, and one that reads
    // no table at all.
    REQUIRE(sqlite3_create_function(
                t.db, "anything", 0, SQLITE_UTF8, nullptr,
                [](sqlite3_context* ctx, int, sqlite3_value**) { sqlite3_result_int(ctx, 1); },
                nullptr, nullptr) == SQLITE_OK);
    QueryWatch watch(t.db);
    const std::string timed = "SELECT id FROM t WHERE at < sqlpipe_now('1 minute')";
    const std::string opaque = "SELECT anything() FROM t";
    const std::string data = "SELECT datetime(at) FROM t";
    const std::string tableless = "SELECT 1";
    for (const auto& sql : {timed, opaque, data, tableless}) watch.subscribe(sql);
    CHECK(watch.notify({}).size() == 4);
    t.runs.clear();

    // Early: no subscribed query at all. (The watch still asks SQLite
    // whether the schema changed, as every notify does.)
    CHECK(watch.tick().empty());
    for (const auto& sql : {timed, opaque, data, tableless}) CHECK(t.runs[sql] == 0);
    // At the boundary: the one query the clock made due.
    t.now = kStart + 1min;
    CHECK(watch.tick().empty());  // its answer is the same
    CHECK(t.runs[timed] == 1);
    CHECK(t.runs[opaque] == 0);
    CHECK(t.runs[data] == 0);
    CHECK(t.runs[tableless] == 0);
    // A notify runs the others, as it always did, and not the timed one.
    CHECK(watch.notify({}).empty());
    CHECK(t.runs[timed] == 1);
    CHECK(t.runs[opaque] == 1);
    CHECK(t.runs[data] == 1);
    CHECK(t.runs[tableless] == 1);

    // A subscription made since is owed its first answer, and a tick gives it.
    const auto late = watch.subscribe("SELECT count(*) FROM t");
    const auto told = watch.tick();
    REQUIRE(told.size() == 1);
    CHECK(told[0].id == late);
}

TEST_CASE("granular time: a query is held to the calls its last evaluation made") {
    Timed t;
    t.exec("CREATE TABLE flag(id INTEGER PRIMARY KEY, timed INTEGER); INSERT INTO flag VALUES (1, 0)");
    QueryWatch watch(t.db);
    const std::string sql =
        "SELECT CASE WHEN timed THEN sqlpipe_now('1 minute') ELSE 'untimed' END FROM flag";
    watch.subscribe(sql);
    watch.notify({});
    // The branch that reads the time was not taken: the answer does not
    // depend on it, and no boundary is owed.
    CHECK_FALSE(watch.next_time_boundary());
    t.now = kStart + 1h;
    CHECK(watch.notify({}).empty());
    CHECK(t.runs[sql] == 1);

    // The row changes, the query runs for that, and now it reads the time.
    t.exec("UPDATE flag SET timed = 1");
    CHECK(watch.notify({"flag"}).size() == 1);
    CHECK(watch.next_time_boundary() ==
          std::chrono::floor<std::chrono::minutes>(t.now) + 1min);
    t.now += 1min;
    CHECK(watch.notify({}).size() == 1);

    // Through a view, a CTE and a subquery the call is noted all the same.
    t.exec("CREATE VIEW hourly AS SELECT sqlpipe_now('1 hour') AS at");
    for (std::string through : {"SELECT at FROM hourly",
                                "WITH c AS (SELECT sqlpipe_now('1 hour') AS at) SELECT at FROM c",
                                "SELECT (SELECT sqlpipe_now('1 hour'))"}) {
        CAPTURE(through);
        QueryWatch w(t.db);
        w.subscribe(through);
        w.notify({});
        CHECK(w.next_time_boundary() == std::chrono::floor<std::chrono::hours>(t.now) + 1h);
    }
}

TEST_CASE("granular time: a clock set back makes the query due, as one that ran on does") {
    Timed t;
    QueryWatch watch(t.db);
    const std::string sql = "SELECT sqlpipe_now('1 hour')";
    watch.subscribe(sql);
    auto told = watch.notify({});
    CHECK(std::get<std::string>(told[0].rows[0][0]) == "2026-12-25 10:00:00");

    t.now = kStart - 2h;
    // Due now, not at the end of an hour that has not begun.
    CHECK(watch.next_time_boundary() == t.now);
    told = watch.notify({});
    REQUIRE(told.size() == 1);
    CHECK(std::get<std::string>(told[0].rows[0][0]) == "2026-12-25 08:00:00");
    CHECK(watch.next_time_boundary() == std::chrono::floor<std::chrono::hours>(t.now) + 1h);
}

TEST_CASE("granular time: every query of one notify sees one reading of the clock") {
    Timed t;
    QueryWatch watch(t.db);
    // The clock moves each time it is read, across a minute.
    int reads = 0;
    set_clock(t.db, [&] {
        ++reads;
        return kStart + std::chrono::seconds(40 * reads);
    });
    const auto a = watch.subscribe("SELECT sqlpipe_now('1 minute')");
    const auto b = watch.subscribe(
        "SELECT sqlpipe_now('1 minute') UNION ALL SELECT sqlpipe_now('1 minute')");
    const auto told = watch.notify({});
    REQUIRE(told.size() == 2);
    CHECK(reads == 1);
    for (const auto& result : told) {
        CHECK((result.id == a || result.id == b));
        for (const auto& row : result.rows) CHECK(row == told[0].rows[0]);
    }
}

TEST_CASE("granular time: a query that reads SQLite's clock is refused when subscribed") {
    Timed t;
    t.exec("CREATE TABLE t(id INTEGER PRIMARY KEY, at TEXT); INSERT INTO t VALUES (1, '2026-01-01'); "
           "CREATE VIEW late AS SELECT id FROM t WHERE at < datetime('now'); "
           "CREATE VIEW later AS SELECT id FROM late; "
           "CREATE VIEW stamped AS SELECT id, CURRENT_TIMESTAMP AS seen FROM t; "
           "CREATE TEMP VIEW today AS SELECT date() AS d");
    QueryWatch watch(t.db);
    for (std::string sql : {
             "SELECT id FROM t WHERE at < datetime('now')",
             "SELECT id FROM t WHERE at < date('NOW', '-1 day')",
             "SELECT date()",
             "SELECT time()",
             "SELECT julianday('now') - julianday(at) FROM t",
             "SELECT id FROM t WHERE unixepoch(at) < unixepoch()",
             "SELECT strftime('%s', 'now')",
             "SELECT strftime('%Y')",
             "SELECT timediff('now', at) FROM t",
             "SELECT timediff(at, 'now') FROM t",
             "SELECT CURRENT_TIMESTAMP",
             "SELECT id FROM t WHERE at < current_date",
             "SELECT Current_Time",
             // A time that may be the clock: the literal is in the expression.
             "SELECT datetime(coalesce(at, 'now')) FROM t",
             "SELECT datetime(CASE WHEN id = 1 THEN 'now' ELSE at END) FROM t",
             // Wherever in the query it is written.
             "SELECT id FROM t WHERE id IN (SELECT id FROM t WHERE at < datetime('now'))",
             "WITH c AS (SELECT datetime('now') AS n) SELECT id FROM t, c WHERE at < n",
             "SELECT id FROM t ORDER BY abs(julianday('now') - julianday(at))",
             // And in a view the query reads, at any depth, in any database.
             "SELECT id FROM late",
             "SELECT id FROM later",
             "SELECT seen FROM stamped",
             "SELECT d FROM today",
             // sqlpipe_now elsewhere in the query excuses nothing.
             "SELECT sqlpipe_now('1 minute'), datetime('now')",
         }) {
        CAPTURE(sql);
        const auto why = refusal(watch, sql);
        CHECK(why.find("may not read the clock") != std::string::npos);
        CHECK(why.find("sqlpipe_now('1 minute')") != std::string::npos);
    }
    // A bound value is the subscription's for life, and is looked at.
    CHECK(refusal(watch, "SELECT datetime(?)", {std::string("now")})
              .find("sqlpipe_now") != std::string::npos);
    CHECK(refusal(watch, "SELECT datetime(?)", {std::string("NOW")})
              .find("sqlpipe_now") != std::string::npos);
    // Nothing refused was registered.
    CHECK(watch.empty());

    // One-shot queries may read the clock: only a subscription is stale
    // without knowing.
    CHECK(query(t.db, "SELECT datetime('now')").rows.size() == 1);

    // Through a Database the same, at subscribe.
    Database db(":memory:", "CREATE TABLE t (id INTEGER PRIMARY KEY, at TEXT)");
    CHECK_THROWS_WITH_AS(
        db.subscribe("SELECT id FROM t WHERE at < datetime('now')", [](const QueryResult&) {}),
        doctest::Contains("sqlpipe_now('1 minute')"), Error);
    CHECK(db.subscription_count() == 0);
}

TEST_CASE("granular time: SQLite's date functions on a time that is not the clock are allowed") {
    Timed t;
    t.exec("CREATE TABLE t(id INTEGER PRIMARY KEY, at TEXT, "
           "day TEXT GENERATED ALWAYS AS (date(at)) VIRTUAL); "
           "CREATE INDEX t_month ON t(strftime('%Y-%m', at)); "
           "CREATE TABLE other(id INTEGER PRIMARY KEY); "
           "INSERT INTO t(id, at) VALUES (1, '2026-01-01 08:00:00')");
    QueryWatch watch(t.db);
    // The time is fixed by the text: a literal, a bound value, the answer
    // of sqlpipe_now(). These are functions of their arguments, and a write
    // elsewhere does not run the query.
    const std::vector<std::string> fixed = {
        "SELECT date('2026-01-01', '+1 month') FROM t",
        "SELECT strftime('%Y', 1767225600, 'unixepoch') FROM t",
        "SELECT datetime(sqlpipe_now('1 minute'), '-1 hour') FROM t",
        "SELECT date(sqlpipe_now('15 minutes'), 'localtime') FROM t",
        "SELECT julianday(NULL) FROM t",
        "SELECT julianday(-1.5), \"datetime\"(\"sqlpipe_now\"('1 minute')) FROM t",
        "SELECT day FROM t",
    };
    for (const auto& sql : fixed) {
        CAPTURE(sql);
        CHECK(refusal(watch, sql) == "");
    }
    const std::string bound = "SELECT id FROM t WHERE at < datetime(?)";
    CHECK(refusal(watch, bound, {std::string("2026-06-01")}) == "");
    // The time is a column of a table: allowed, and evaluated at every
    // notify, since a row may hold the text 'now' and nothing would say
    // when it did.
    const std::vector<std::string> data = {
        "SELECT datetime(at) FROM t",
        "SELECT strftime('%Y', at, 'localtime') FROM t",
        "SELECT id FROM t WHERE strftime('%Y-%m', at) = '2026-01'",
        "SELECT julianday(at) - julianday('2026-01-01') FROM t",
        "SELECT timediff(at, '2026-01-01') FROM t",
        "SELECT \"date\"(\"t\".`at`) FROM t",
    };
    for (const auto& sql : data) {
        CAPTURE(sql);
        CHECK(refusal(watch, sql) == "");
    }
    watch.notify({});
    t.runs.clear();
    t.exec("INSERT INTO other DEFAULT VALUES");
    watch.notify({"other"});
    for (const auto& sql : fixed) {
        CAPTURE(sql);
        CHECK(t.runs[sql] == 0);
    }
    CHECK(t.runs[bound] == 0);
    for (const auto& sql : data) {
        CAPTURE(sql);
        CHECK(t.runs[sql] == 1);
    }

    // The local day, from a step every zone's offset is a multiple of:
    // what SQLite makes of the same instant.
    const auto seconds = std::chrono::duration_cast<std::chrono::seconds>(
        kStart.time_since_epoch()).count();
    CHECK(t.text("SELECT date(sqlpipe_now('15 minutes'), 'localtime')") ==
          t.text("SELECT date(" + std::to_string(seconds - seconds % 900) +
                 ", 'unixepoch', 'localtime')"));
}

TEST_CASE("granular time: a view changed to read the clock stops its subscription with the reason") {
    Timed t;
    t.exec("CREATE TABLE t(id INTEGER PRIMARY KEY, at TEXT); "
           "CREATE VIEW recent AS SELECT id FROM t WHERE at > '2026-01-01'");
    QueryWatch watch(t.db);
    watch.subscribe("SELECT id FROM recent");
    CHECK(watch.notify({}).size() == 1);
    t.exec("DROP VIEW recent; CREATE VIEW recent AS SELECT id FROM t WHERE at > date('now', '-7 days')");
    CHECK_THROWS_WITH_AS(watch.notify({}), doctest::Contains("sqlpipe_now('1 minute')"), Error);
    // Put right, it runs again, and is held to the time it now reads.
    t.exec("DROP VIEW recent; "
           "CREATE VIEW recent AS SELECT id FROM t WHERE at > date(sqlpipe_now('1 day'), '-7 days'); "
           "INSERT INTO t VALUES (1, '2026-12-24')");
    CHECK(watch.notify({"t"}).size() == 1);
    CHECK(watch.next_time_boundary() == std::chrono::floor<std::chrono::days>(kStart) + 24h);
}

TEST_CASE("granular time: a Database's subscriber is told once at the boundary") {
    Database db(":memory:", "CREATE TABLE task (id INTEGER PRIMARY KEY, due TEXT)");
    TimePoint now = kStart;
    set_clock(db.handle(), [&] { return now; });
    db.exec("INSERT INTO task VALUES (1, '2026-12-25 10:23:00')");
    CHECK_FALSE(db.next_time_boundary());

    std::vector<std::size_t> told;
    auto sub = db.subscribe("SELECT id FROM task WHERE due <= sqlpipe_now('1 minute')",
                            [&](const QueryResult& result) { told.push_back(result.rows.size()); });
    CHECK(told == std::vector<std::size_t>{0});
    const TimePoint boundary = std::chrono::floor<std::chrono::minutes>(kStart) + 1min;
    CHECK(db.next_time_boundary() == boundary);

    // Early ticks, and writes that leave the answer as it was, tell nobody.
    now = boundary - 1ms;
    db.tick();
    db.exec("INSERT INTO task VALUES (2, '2026-12-25 11:00:00')");
    CHECK(told.size() == 1);

    now = boundary;
    db.tick();
    CHECK(told == std::vector<std::size_t>{0, 1});
    db.tick();
    CHECK(told.size() == 2);
    CHECK(db.next_time_boundary() == boundary + 1min);

    // A write is also a look at the clock: the next boundary needs no tick
    // if something else fired subscriptions after it.
    now = boundary + 37min;  // 11:00
    db.exec("INSERT INTO task VALUES (3, '2026-12-26 00:00:00')");
    CHECK(told == std::vector<std::size_t>{0, 1, 2});

    // The watch a caller makes on the same handle reads the same clock.
    QueryWatch watch(db.handle());
    watch.subscribe("SELECT sqlpipe_now('1 hour')");
    const auto first = watch.notify({});
    REQUIRE(first.size() == 1);
    CHECK(std::get<std::string>(first[0].rows[0][0]) == "2026-12-25 11:00:00");

    sub = db.subscribe("SELECT count(*) FROM task", [](const QueryResult&) {});
    CHECK_FALSE(db.next_time_boundary());
}

TEST_CASE("granular time: a clock that fails fails the notify, and the next one makes it good") {
    Timed t;
    QueryWatch watch(t.db);
    const std::string sql = "SELECT sqlpipe_now('1 minute')";
    watch.subscribe(sql);
    CHECK(watch.notify({}).size() == 1);

    bool broken = true;
    set_clock(t.db, [&]() -> TimePoint {
        if (broken) throw std::runtime_error("no clock");
        return kStart + 5min;
    });
    CHECK_THROWS_WITH(watch.notify({}), "no clock");
    broken = false;
    const auto told = watch.notify({});
    REQUIRE(told.size() == 1);
    CHECK(std::get<std::string>(told[0].rows[0][0]) == "2026-12-25 10:27:00");

    // A step the query computes wrongly is that query's failure, said at
    // the notify, and it is tried again when the table it came from changes.
    t.exec("CREATE TABLE step(id INTEGER PRIMARY KEY, s TEXT); INSERT INTO step VALUES (1, '1 minute')");
    const auto id = watch.subscribe("SELECT sqlpipe_now(s) FROM step");
    CHECK(watch.notify({}).size() == 1);
    t.exec("UPDATE step SET s = 'soon'");
    CHECK(watch.notify({"step"}).empty());
    REQUIRE(watch.failures().size() == 1);
    CHECK(watch.failures()[0].id == id);
    CHECK(watch.failures()[0].message.find("sqlpipe_now('15 minutes')") != std::string::npos);
    t.exec("UPDATE step SET s = '1 hour'");
    CHECK(watch.notify({"step"}).size() == 1);
}

// ── What SQLite takes for its clock ─────────────────────────────

namespace {

std::string whole_file(const char* path) {
    std::ifstream in(path);
    REQUIRE_MESSAGE(in.good(), path);
    return {std::istreambuf_iterator<char>(in), {}};
}

/// The text of a function or table of the vendored SQLite, comments out.
std::string sqlite_source(const std::string& opening, const std::string& closing) {
    static const std::string source = whole_file("vendor/src/sqlite3.c");
    const auto from = source.find(opening);
    REQUIRE_MESSAGE(from != std::string::npos, opening);
    const auto to = source.find(closing, from);
    REQUIRE(to != std::string::npos);
    std::string text = source.substr(from, to - from);
    for (auto at = text.find("/*"); at != std::string::npos; at = text.find("/*", at)) {
        text.erase(at, text.find("*/", at) + 2 - at);
    }
    return text;
}

std::set<std::string> captures(const std::string& text, const char* pattern) {
    const std::regex re(pattern);
    std::set<std::string> found;
    for (std::sregex_iterator it(text.begin(), text.end(), re), end; it != end; ++it) {
        found.insert((*it)[1]);
    }
    return found;
}

/// Whether the SQLite this is linked with reads the clock for a time
/// given as `word`: it says so itself, by refusing it in a generated column.
bool sqlite_reads_clock(const std::string& word) {
    Timed t;
    t.exec("CREATE TABLE probe(id INTEGER PRIMARY KEY, v, "
           "at REAL GENERATED ALWAYS AS (julianday(v)) VIRTUAL)");
    try {
        query(t.db, "INSERT INTO probe(v) VALUES (?)", {word});
        query(t.db, "SELECT at FROM probe");
    } catch (const Error& e) {
        CHECK(std::string(e.what()).find("non-deterministic") != std::string::npos);
        return true;
    }
    return false;
}

} // namespace

TEST_CASE("granular time: every word and function SQLite reads its clock for is refused") {
    // Read from SQLite's own source, so that a word or a function a later
    // SQLite adds fails here rather than being let through. Every literal
    // in parseDateOrTime is a word compared with the time; the format of a
    // time is read by other functions.
    const auto words = captures(sqlite_source("static int parseDateOrTime(\n", "\n}\n"),
                                "\"([^\"]*)\"");
    CHECK(words.contains("now"));
    CHECK(words.size() >= 3);
    const auto table = sqlite_source("FuncDef aDateTimeFuncs[] = {", "\n  };");
    auto dated = captures(table, "PURE_DATE\\((\\w+)");
    dated.erase("datedebug");  // SQLITE_DEBUG builds only
    const auto keywords = captures(table, "DFUNCTION\\((\\w+)");
    CHECK(dated.size() >= 7);
    CHECK(keywords.size() == 3);

    Timed t;
    t.exec("CREATE TABLE t(id INTEGER PRIMARY KEY, at TEXT)");
    QueryWatch watch(t.db);
    for (const auto& word : words) {
        CAPTURE(word);
        CHECK(sqlite_reads_clock(word));
        for (const auto& fn : dated) {
            // Where each takes its time: strftime after the format,
            // timediff in both places.
            std::vector<std::string> calls;
            for (const std::string& time : {"'" + word + "'", std::string("?")}) {
                if (fn == "strftime") calls = {fn + "('%s', " + time + ")"};
                else if (fn == "timediff") calls = {fn + "(" + time + ", at)", fn + "(at, " + time + ")"};
                else calls = {fn + "(" + time + ")", fn + "(" + time + ", '+1 day')"};
                for (const auto& call : calls) {
                    CAPTURE(call);
                    std::vector<Value> params;
                    if (time == "?") params = {word};
                    CHECK(refusal(watch, "SELECT id, " + call + " FROM t", params)
                              .find("may not read the clock") != std::string::npos);
                }
            }
        }
    }
    for (const auto& keyword : keywords) {
        CAPTURE(keyword);
        CHECK(refusal(watch, "SELECT " + keyword).find("may not read") != std::string::npos);
    }
    for (const auto& fn : dated) {
        if (fn == "timediff") continue;  // always given two times
        CAPTURE(fn);
        CHECK(refusal(watch, "SELECT " + fn + (fn == "strftime" ? "('%s')" : "()"))
                  .find("may not read") != std::string::npos);
    }
    CHECK(watch.empty());

    // And no more than SQLite does.
    for (std::string word : {"today", "current", "sub", "subseconds", "2026-01-01"}) {
        CAPTURE(word);
        CHECK_FALSE(sqlite_reads_clock(word));
        CHECK(refusal(watch, "SELECT datetime(?)", {word}) == "");
    }
    // 'subsec' after the time asks for milliseconds and reads no clock.
    CHECK(refusal(watch, "SELECT unixepoch('2026-01-01', 'subsec')") == "");
    CHECK(refusal(watch, "SELECT unixepoch(at, 'subsec', ?) FROM t",
                  {std::string("subsec")}) == "");
}

TEST_CASE("granular time: SQLite's clock is refused however the word reaches the time") {
    Timed t;
    t.exec("CREATE TABLE t(id INTEGER PRIMARY KEY, at TEXT); "
           "CREATE TABLE other(id INTEGER PRIMARY KEY)");
    QueryWatch watch(t.db);
    const std::string now = "now";
    const std::vector<std::uint8_t> now_bytes = {'n', 'o', 'w'};
    const std::vector<std::pair<std::string, std::vector<Value>>> clock = {
        {"SELECT datetime(coalesce(at, ?)) FROM t", {now}},
        {"SELECT datetime(CASE WHEN id = 1 THEN ? ELSE at END) FROM t", {now}},
        {"SELECT datetime(CAST(? AS TEXT))", {now}},
        {"SELECT datetime((SELECT ?))", {now}},
        // Each way SQLite numbers a parameter.
        {"SELECT id FROM t WHERE at = ? AND at < datetime(?)", {std::string("x"), now}},
        {"SELECT id FROM t WHERE at = ?2 AND at < datetime(?1)", {now, std::string("x")}},
        {"SELECT id FROM t WHERE at = :a AND at < datetime(@b)", {std::string("x"), now}},
        {"SELECT id FROM t WHERE at = :a OR id = :b OR at < datetime(:a)", {now, std::int64_t{1}}},
        {"SELECT id FROM t WHERE at < datetime(?3) LIMIT ?", {std::monostate{}, std::monostate{}, now, std::int64_t{1}}},
        // The clause written first is not the clause SQLite numbers first
        // unless the text is what is counted.
        {"SELECT datetime(?) FROM t WHERE at = ?", {now, std::string("x")}},
        {"WITH c AS (SELECT ? AS n) SELECT datetime(?) FROM c", {std::string("x"), now}},
        // SQLite reads a time as text up to its first zero byte, and a
        // blob as the text of its bytes.
        {"SELECT datetime(?)", {std::string("now\0later", 9)}},
        {"SELECT datetime(?)", {now_bytes}},
        {"SELECT datetime(x'6e6F77')", {}},
        // A string in double quotes, which SQLite takes where no column
        // has the name; and strftime, which writes what its format says.
        {"SELECT datetime(\"now\")", {}},
        {"SELECT datetime(strftime('now', '2026-01-01'))", {}},
    };
    for (const auto& [sql, params] : clock) {
        CAPTURE(sql);
        CHECK(refusal(watch, sql, params).find("may not read the clock") != std::string::npos);
    }
    CHECK(watch.empty());

    // The word in a parameter or a literal that no time is taken from.
    const std::vector<std::pair<std::string, std::vector<Value>>> allowed = {
        {"SELECT id FROM t WHERE at = ? AND at < datetime(?)", {now, std::string("2026-01-01")}},
        {"SELECT id FROM t WHERE at = ?2 AND at < datetime(?1)", {std::string("2026-01-01"), now}},
        {"SELECT id FROM t WHERE at = :a AND at < datetime(@b)", {now, std::string("2026-01-01")}},
        {"SELECT datetime(?) FROM t WHERE at = ?", {std::string("2026-01-01"), now}},
        {"SELECT id FROM t WHERE at IN ('now', 'subsec') AND at < date('2026-01-01')", {}},
        {"SELECT (SELECT max(datetime(at)) FROM t WHERE at <> ?)", {now}},
    };
    for (const auto& [sql, params] : allowed) {
        CAPTURE(sql);
        CHECK(refusal(watch, sql, params) == "");
    }
    // Text the parser cannot read shows nothing, and a call of the same
    // function that it can read does not speak for it. (`recurse` is a word
    // of sqldeep's, which SQLite takes for a name.)
    t.exec("CREATE VIEW odd AS SELECT recurse, datetime('now') AS d FROM (SELECT 1 AS \"recurse\")");
    CHECK(refusal(watch, "SELECT d, datetime('2026-02-01') FROM odd").find("may not read the clock") !=
          std::string::npos);
}

TEST_CASE("granular time: a date function in quotes is the same function") {
    Timed t;
    t.exec("CREATE TABLE t(id INTEGER PRIMARY KEY, at TEXT); "
           "CREATE VIEW quoted_clock AS SELECT id, `datetime`('now') AS seen FROM t");
    QueryWatch watch(t.db);
    // The call that is not in quotes must not speak for the one that is.
    for (std::string sql : {
             "SELECT datetime('2026-01-01'), \"datetime\"('now')",
             "SELECT datetime('2026-01-01'), [datetime]('now')",
             "SELECT datetime('2026-01-01'), `datetime`('now')",
             "SELECT datetime('2026-01-01'), \"datetime\"()",
             "SELECT strftime('%s', '2026-01-01'), \"strftime\"('%s')",
             "SELECT unixepoch('2026-01-01'), \"unixepoch\"('subsec')",
             "SELECT datetime('2026-01-01'), \"DateTime\"(\"strftime\"('now', '2026-01-01'))",
             "SELECT datetime('2026-01-01'), \"datetime\"(\"iif\"(id, 'now', at)) FROM t",
             "SELECT datetime('2026-01-01'), \"datetime\"(\"nullif\"('now', at)) FROM t",
             "SELECT datetime('2026-01-01'), \"datetime\"(\"if\"(id, 'now', at)) FROM t",
             "SELECT datetime('2026-01-01'), seen FROM quoted_clock",
             // No argument at all, written with a star.
             "SELECT datetime('2026-01-01'), datetime(*)",
         }) {
        CAPTURE(sql);
        REQUIRE_NOTHROW(query(t.db, sql));
        CHECK(refusal(watch, sql).find("may not read the clock") != std::string::npos);
    }
    CHECK(watch.empty());
}

TEST_CASE("granular time: a time is a fixed one or a column of a table, and any other is refused") {
    Timed t;
    // Each table has the name that a subquery, a CTE or an alias borrows.
    t.exec("CREATE TABLE t(id INTEGER PRIMARY KEY, at TEXT); "
           "INSERT INTO t VALUES (1, '2026-01-01 08:00:00'); "
           "CREATE TABLE t1(id INTEGER PRIMARY KEY, now TEXT); "
           "CREATE TABLE t2(id INTEGER PRIMARY KEY, x TEXT); INSERT INTO t2 VALUES (1, 'x'); "
           "CREATE TABLE at(id INTEGER PRIMARY KEY, at TEXT); "
           "CREATE TABLE stamp(id INTEGER PRIMARY KEY, ms INTEGER, s AS (ms / 1000)); "
           "CREATE VIEW v AS SELECT 'now' AS x; "
           "CREATE VIEW named(x) AS VALUES ('now'); "
           "CREATE VIEW same AS SELECT id, at FROM t; "
           "CREATE TABLE hidden(id INTEGER PRIMARY KEY, at TEXT); "
           "CREATE TEMP VIEW hidden AS SELECT 'now' AS at; "
           "CREATE VIEW over_hidden AS SELECT datetime(at) AS d FROM hidden; "
           "CREATE TEMP VIEW temp_over_hidden AS SELECT datetime(at) AS d FROM hidden; "
           "CREATE VIEW fine AS SELECT id, datetime(at) AS d FROM t; "
           "ATTACH ':memory:' AS more; "
           "CREATE TABLE more.far(id INTEGER PRIMARY KEY, at TEXT); "
           "CREATE VIEW more.far_view AS SELECT 'now' AS at");
    QueryWatch watch(t.db);
    const std::string now = "now";
    const std::vector<std::pair<std::string, std::vector<Value>>> refused = {
        // A column that no table has: a subquery's, a CTE's, a view's.
        {"SELECT datetime(x) FROM (SELECT 'now' AS x)", {}},
        {"WITH c AS (SELECT 'now' AS x) SELECT datetime(x) FROM c", {}},
        {"WITH c(x) AS (SELECT 'now') SELECT datetime(c.x) FROM c", {}},
        {"WITH c AS (SELECT ? AS x) SELECT datetime(x) FROM c", {now}},
        {"SELECT datetime(x) FROM (SELECT ? AS x)", {now}},
        {"SELECT datetime(column1) FROM (VALUES ('now'))", {}},
        {"SELECT datetime(x) FROM v", {}},
        {"SELECT datetime(x) FROM named", {}},
        {"SELECT datetime(at) FROM same", {}},
        {"SELECT datetime(at) FROM more.far_view", {}},
        {"SELECT datetime(value) FROM json_each('[\"now\"]')", {}},
        {"SELECT datetime(j.value) FROM t, json_each('[\"now\"]') AS j", {}},
        {"WITH RECURSIVE r(x) AS (SELECT 'now' UNION SELECT datetime(x) FROM r LIMIT 2) SELECT x FROM r", {}},
        // An expression that comes to a word for now, or could.
        {"SELECT datetime('n' || 'ow')", {}},
        {"SELECT datetime(unhex('6e6f77'))", {}},
        {"SELECT datetime(char(110, 111, 119))", {}},
        {"SELECT datetime(trim(' now '))", {}},
        {"SELECT datetime(substr('xnow', 2))", {}},
        {"SELECT datetime('{\"a\":\"now\"}' ->> '$.a')", {}},
        {"SELECT datetime(replace('nXw', 'X', 'o'))", {}},
        {"SELECT datetime(at || '') FROM t", {}},
        {"SELECT datetime(coalesce(at, '2026-01-01')) FROM t", {}},
        {"SELECT datetime((SELECT max(at) FROM t))", {}},
        {"SELECT datetime(datetime(at)) FROM t", {}},
        {"SELECT strftime('%s', 'n' || 'ow')", {}},
        {"SELECT timediff(at, 'n' || 'ow') FROM t", {}},
        // A name in double quotes that is no column of the query it is in,
        // which SQLite takes for a string: another table has the column.
        {"SELECT datetime(\"now\") FROM t2 WHERE EXISTS (SELECT now FROM t1)", {}},
        {"SELECT datetime(\"now\"), (SELECT max(now) FROM t1) FROM t2", {}},
        // The name of a table's column, where SQLite takes it from elsewhere.
        {"WITH t AS (SELECT 'now' AS at) SELECT datetime(at) FROM t", {}},
        {"WITH t AS (SELECT 'now' AS at) SELECT datetime(t.at) FROM t, main.t2", {}},
        {"SELECT datetime(t.at) FROM t AS a, (SELECT 'now' AS at) AS t", {}},
        {"SELECT datetime(a.at) FROM ((SELECT 'now' AS at) a JOIN t2) AS z", {}},
        {"SELECT datetime(at) FROM t FULL JOIN (SELECT 'now' AS at) c USING (at)", {}},
        {"SELECT datetime(at) FROM (SELECT 'now' AS at) c NATURAL JOIN t", {}},
        {"SELECT 'now' AS x FROM t WHERE datetime(x) > '2010'", {}},
        {"SELECT (SELECT 'now' AS at WHERE datetime(at) > '2010') FROM t", {}},
        {"SELECT (SELECT d FROM (SELECT datetime(at) AS d) x) FROM (SELECT 'now' AS at)", {}},
        {"SELECT (SELECT d FROM t AS q, (SELECT datetime(at) AS d) x) FROM (SELECT 'now' AS at)", {}},
        {"SELECT (SELECT d FROM t AS q, (VALUES (datetime(at))) x, (SELECT 1 AS d)) FROM (SELECT 'now' AS at)", {}},
        {"WITH c AS (SELECT datetime(at) AS d) SELECT (SELECT d FROM c) FROM (SELECT 'now' AS at)", {}},
        {"SELECT * FROM t JOIN ((SELECT 'now' AS at) a JOIN t2 b ON datetime(at) > '2010')", {}},
        {"SELECT (SELECT 1 FROM t JOIN (t2 a JOIN t2 b ON datetime(at) > '2010')) FROM (SELECT 'now' AS at)", {}},
        {"SELECT datetime(at) FROM hidden", {}},
        // The same with the borrowed name in quotes, of each kind.
        {"WITH \"t\" AS (SELECT 'now' AS at) SELECT datetime(at) FROM t", {}},
        {"WITH `t` AS (SELECT 'now' AS at) SELECT datetime(at) FROM t", {}},
        {"WITH 't' AS (SELECT 'now' AS at) SELECT datetime(at) FROM t", {}},
        {"SELECT (SELECT datetime(t.at) FROM (SELECT 'now' AS at) AS \"t\") FROM t", {}},
        {"SELECT (SELECT datetime(t.at) FROM (SELECT 'now' AS at) AS 't') FROM t", {}},
        {"SELECT (SELECT datetime(t.at) FROM v AS \"t\", (SELECT 'now' AS at) AS `t`) FROM t", {}},
        {"SELECT (SELECT 'now' AS \"at\" WHERE datetime(at) > '2010') FROM t", {}},
        {"SELECT (SELECT 'now' AS 'at' WHERE datetime(at) > '2010') FROM t", {}},
        {"SELECT (SELECT 'now' 'at' WHERE datetime(at) > '2010') FROM t", {}},
        {"SELECT d FROM temp_over_hidden", {}},
    };
    for (const auto& [sql, params] : refused) {
        CAPTURE(sql);
        REQUIRE_NOTHROW(query(t.db, sql, params));
        const auto why = refusal(watch, sql, params);
        CHECK(why.find("may not read the clock") != std::string::npos);
        CHECK(why.find("sqlpipe_now('1 minute')") != std::string::npos);
    }
    CHECK(watch.empty());
    // The error shows which call, and says what is accepted.
    const auto why = refusal(watch, "SELECT id, date(at), datetime(coalesce(at, '2026-01-01')) FROM t");
    CHECK(why.find("datetime(coalesce(at, '2026-01-01'))") != std::string::npos);
    CHECK(why.find("a column of a stored table") != std::string::npos);

    const std::vector<std::string> allowed = {
        // The column by any name SQLite has for it.
        "SELECT datetime(at) FROM t",
        "SELECT datetime(AT) FROM T",
        "SELECT datetime(t.at), datetime(main.t.at), datetime(\"t\".\"at\") FROM t",
        "SELECT datetime(a.at) FROM t AS a JOIN t2 AS b ON a.id = b.id AND datetime(a.at) > '2010'",
        "SELECT datetime(\"now\") FROM t1",
        "SELECT datetime(\"a \"\"b\"\"\".at) FROM t AS \"a \"\"b\"\"\"",
        "SELECT datetime(a.at) FROM t AS 'a'",
        "SELECT datetime(\"now\" /* c */ .at) FROM t AS \"now\"",
        "SELECT datetime(at) FROM more.far",
        "SELECT datetime(at) FROM far",
        "SELECT datetime(at) FROM main.hidden",
        "SELECT datetime(at) FROM t JOIN at USING (at)",
        // What the documents say to write in place of an expression.
        "SELECT max(datetime(at)), coalesce(max(datetime(at)), '2000-01-01 00:00:00') FROM t",
        "SELECT datetime(s, 'unixepoch') FROM stamp",
        // Beside a subquery, a CTE or a view, or inside one.
        "SELECT datetime(at) FROM t JOIN (SELECT 1 AS n) c ON c.n = t.id",
        "SELECT datetime(t.at) FROM t JOIN same USING (id)",
        "WITH c AS (SELECT datetime(at) AS d FROM t) SELECT d FROM c",
        "WITH t AS (SELECT datetime(at) AS d FROM main.t) SELECT d FROM t",
        "WITH c AS (SELECT (SELECT max(b.id) FROM t2 b WHERE datetime(t.at) > '2010') AS n FROM t) SELECT n FROM c",
        "SELECT d FROM (SELECT datetime(at) AS d FROM t)",
        "SELECT d FROM fine",
        "SELECT d FROM over_hidden",
        // From the query around it, and an alias of the column's name.
        "SELECT id FROM t WHERE EXISTS (SELECT 1 FROM t2 WHERE datetime(t.at) > '2010')",
        "SELECT id FROM t WHERE EXISTS (SELECT 1 FROM t2 WHERE datetime(at) > '2010')",
        "SELECT datetime(at) AS at FROM t ORDER BY datetime(at)",
        "SELECT date(at) AS day, count(*) FROM t GROUP BY date(at) HAVING date(at) > '2010'",
        "SELECT datetime(at) FROM t UNION ALL SELECT datetime(now) FROM t1",
        "SELECT row_number() OVER (PARTITION BY date(at) ORDER BY time(at)) FROM t",
    };
    for (const auto& sql : allowed) {
        CAPTURE(sql);
        REQUIRE_NOTHROW(query(t.db, sql));
        CHECK(refusal(watch, sql) == "");
    }
}

TEST_CASE("granular time: a qualified time column follows its database through query scopes") {
    Timed t;
    t.exec("CREATE TABLE main.t(at TEXT); INSERT INTO main.t VALUES ('2010-01-01'); "
           "ATTACH ':memory:' AS other; "
           "CREATE VIEW other.t AS SELECT 'now' AS at; "
           "CREATE TEMP VIEW t AS SELECT 'now' AS at; "
           "CREATE VIEW main.tv AS SELECT 'now' AS at; "
           "CREATE TEMP TABLE tv(at TEXT); INSERT INTO temp.tv VALUES ('2010-01-01')");
    QueryWatch watch(t.db);
    const char* refused[] = {
        "SELECT datetime(other.t.at) FROM main.t, other.t",
        "SELECT datetime(other.t.at) FROM main.t JOIN other.t ON 1",
        "SELECT datetime(temp.t.at) FROM main.t, temp.t",
        "SELECT datetime(temp.t.at) FROM main.t, t",
        "SELECT datetime(main.tv.at) FROM tv, main.tv",
        "SELECT (SELECT datetime(temp.t.at) FROM main.t) FROM temp.t",
        "SELECT (SELECT datetime(other.t.at) FROM main.t) FROM other.t",
        "SELECT (SELECT datetime(main.tv.at) FROM tv) FROM main.tv",
        "SELECT (SELECT datetime(main.t.at) FROM main.tv AS t) FROM main.t",
    };
    for (const std::string sql : refused) {
        CAPTURE(sql);
        REQUIRE_NOTHROW(query(t.db, sql));
        CHECK(refusal(watch, sql).find("a column of a stored table") != std::string::npos);
    }
    CHECK(watch.empty());

    const char* allowed[] = {
        "SELECT datetime(main.t.at) FROM main.t, t",
        "SELECT datetime(\"TEMP\".tv.at) FROM tv, main.tv",
        "SELECT (SELECT datetime(main.t.at) FROM temp.t) FROM main.t",
        "SELECT (SELECT datetime(main.t.at) FROM temp.t AS t) FROM main.t",
        "SELECT (SELECT datetime(temp.tv.at) FROM main.tv) FROM tv",
        "SELECT datetime(main.a.at) FROM main.t AS a",
    };
    for (const std::string sql : allowed) {
        CAPTURE(sql);
        CHECK(t.text(sql) == "2010-01-01 00:00:00");
        CHECK(refusal(watch, sql).empty());
    }
}

// ── The range of the clock ──────────────────────────────────────

TEST_CASE("granular time: a clock or a step outside the years every binding can hold is refused") {
    using namespace std::chrono;
    Timed t;
    auto at = [](int y) { return TimePoint(sys_days{year{y} / 1 / 1}); };
    auto why = [&](const std::string& step) {
        try {
            query(t.db, "SELECT sqlpipe_now('" + step + "')");
        } catch (const Error& e) {
            return std::string(e.what());
        }
        return std::string();
    };
    // A step that begins inside the range and ends beyond what a clock of
    // nanoseconds can say, as Linux's is: 2269 was the next boundary.
    t.now = at(2170);
    CHECK(why("36500 days").find("1678 to 2261") != std::string::npos);
    CHECK(why("1 day") == "");
    // The first moment of the range is given; the step before it is not
    // rounded down to.
    t.now = at(1678);
    CHECK(t.text("SELECT sqlpipe_now('1 day')") == "1678-01-01 00:00:00");
    CHECK(why("7 days").find("1678 to 2261") != std::string::npos);
    t.now = at(1678) - 1ms;
    CHECK(why("1 second").find("1678 to 2261") != std::string::npos);
    t.now = at(2262) - 1ms;
    CHECK(t.text("SELECT sqlpipe_now('1 second')") == "2261-12-31 23:59:59");
    t.now = at(2262);
    CHECK(why("1 second").find("1678 to 2261") != std::string::npos);

    // Every time given is one SQLite can read.
    for (int y : {1678, 1700, 1969, 1970, 2026, 2261}) {
        CAPTURE(y);
        t.now = at(y) + days{40};
        CHECK(query(t.db, "SELECT datetime(sqlpipe_now('1 day')) = sqlpipe_now('1 day')").rows[0][0] ==
              Value{std::int64_t{1}});
    }
    // The extremes of the clock's own type.
    for (auto extreme : {TimePoint::min(), TimePoint::max()}) {
        t.now = extreme;
        CHECK(why("1 day").find("1678 to 2261") != std::string::npos);
        QueryWatch watch(t.db);
        watch.subscribe("SELECT sqlpipe_now('1 day')");
        CHECK(watch.notify({}).empty());
        CHECK(watch.failures().size() == 1);
        CHECK_NOTHROW(watch.next_time_boundary());
    }
}

TEST_CASE("granular time: a subscription outlives a clock that was out of range for a while") {
    Timed t;
    QueryWatch watch(t.db);
    watch.subscribe("SELECT sqlpipe_now('1 minute')");
    CHECK(watch.notify({}).size() == 1);
    for (int y : {1600, 2300}) {
        CAPTURE(y);
        // A clock of nanoseconds cannot be set there, and has no need.
        const auto there = std::chrono::sys_days{std::chrono::year{y} / 1 / 1};
        const auto days = there.time_since_epoch().count();
        if (days < std::chrono::duration_cast<std::chrono::days>(TimePoint::min().time_since_epoch()).count() ||
            days > std::chrono::duration_cast<std::chrono::days>(TimePoint::max().time_since_epoch()).count()) {
            continue;
        }
        t.now = there;
        CHECK(watch.tick().empty());
        CHECK(watch.failures().size() == 1);
        // Told once, and not asked again until the clock is back.
        t.runs.clear();
        CHECK(watch.tick().empty());
        CHECK(t.runs["SELECT sqlpipe_now('1 minute')"] == 0);
        t.now = kStart;
        CHECK(watch.next_time_boundary() == t.now);
        CHECK(watch.tick().size() == 1);
        CHECK(watch.failures().empty());
    }
}

// ── Threads ─────────────────────────────────────────────────────

TEST_CASE("granular time: sqlpipe calls the clock with the connection free for other threads") {
    Timed t;
    QueryWatch watch(t.db);
    // A clock that takes a lock of the application's waits for a thread that
    // holds it. If that thread is setting the clock or running a statement,
    // it waits for the connection, which the caller of the clock must not
    // have. SQLite has it while a statement of the application's runs.
    int open = 0, reads = 0;
    set_clock(t.db, [&] {
        ++reads;
        std::thread([&] {
            auto* mutex = sqlite3_db_mutex(t.db);
            if (sqlite3_mutex_try(mutex) == SQLITE_OK) {
                ++open;
                sqlite3_mutex_leave(mutex);
            }
        }).join();
        return t.now;
    });
    auto freely = [&](auto call) {
        open = reads = 0;
        call();
        CHECK(reads == 1);
        CHECK(open == 1);
    };
    watch.subscribe("SELECT sqlpipe_now('1 minute')");
    freely([&] { CHECK(watch.notify({}).size() == 1); });
    freely([&] { CHECK(watch.next_time_boundary()); });
    t.now += 1min;
    freely([&] { CHECK(watch.tick().size() == 1); });
    freely([&] { CHECK(clock_now(t.db) == t.now); });
}

TEST_CASE("granular time: a clock may set another clock while it is being read") {
    // What the clock holds must outlive the call, though the connection
    // has let go of it.
    struct Held {
        bool* gone;
        ~Held() { *gone = true; }
    };
    Timed t;
    QueryWatch watch(t.db);
    watch.subscribe("SELECT sqlpipe_now('1 minute')");
    watch.notify({});
    const auto later = kStart + 1h;
    const std::vector<std::pair<const char*, std::function<void()>>> readers = {
        {"clock_now", [&] { CHECK(clock_now(t.db) == later); }},
        {"next_time_boundary", [&] { CHECK(watch.next_time_boundary() == later); }},
        {"notify", [&] { CHECK(watch.notify({}).size() == 1); }},
        {"tick", [&] { CHECK(watch.tick().size() == 1); }},
        {"a statement", [&] {
             CHECK(t.text("SELECT sqlpipe_now('1 hour')") == "2026-12-25 11:00:00");
         }},
    };
    for (bool fixed : {false, true}) {
        for (const auto& [name, read] : readers) {
            CAPTURE(name);
            CAPTURE(fixed);
            set_clock(t.db, [] { return kStart; });
            watch.notify({});
            bool gone = false;
            int gone_early = 0;
            set_clock(t.db, [&t, &gone, &gone_early, fixed, later,
                             held = std::make_shared<Held>(Held{&gone})] {
                // The captures by reference, taken before what holds them
                // may go.
                bool& gone_now = gone;
                int& early = gone_early;
                const auto at = later;
                if (fixed) set_time(t.db, 0);
                else set_clock(t.db, {});
                if (gone_now) ++early;
                return at;
            });
            gone = false;
            read();
            CHECK(gone_early == 0);
            CHECK(gone);  // and is let go of when the call is over
        }
    }
}

TEST_CASE("granular time: a clock that asks for its own time is refused, not called for ever") {
    Timed t;
    QueryWatch watch(t.db);
    watch.subscribe("SELECT sqlpipe_now('1 minute')");
    const std::vector<std::pair<const char*, std::function<void()>>> readers = {
        {"clock_now", [&] { clock_now(t.db); }},
        {"next_time_boundary", [&] { watch.next_time_boundary(); }},
        {"notify", [&] { watch.notify({}); }},
        {"tick", [&] { watch.tick(); }},
        {"a statement", [&] { query(t.db, "SELECT sqlpipe_now('1 hour')"); }},
    };
    watch.notify({});
    for (const auto& [name, ask] : readers) {
        CAPTURE(name);
        set_clock(t.db, [&ask] { ask(); return kStart; });
        for (const auto& [from, read] : readers) {
            CAPTURE(from);
            CHECK_THROWS_WITH_AS(read(), doctest::Contains("asked for the time it gives"), Error);
        }
    }
    // Another connection's clock is another clock.
    Timed other;
    other.now = kStart + 1h;
    set_clock(t.db, [&] { return clock_now(other.db); });
    CHECK(clock_now(t.db) == other.now);
    CHECK(watch.notify({}).size() == 1);
}

TEST_CASE("granular time: a time call with no database is an error") {
    auto code = [](auto call) -> std::optional<ErrorCode> {
        try {
            call();
        } catch (const Error& e) {
            return e.code();
        }
        return std::nullopt;
    };
    CHECK(code([] { set_time(nullptr, 0); }) == ErrorCode::InvalidState);
    CHECK(code([] { set_clock(nullptr, {}); }) == ErrorCode::InvalidState);
    CHECK(code([] { set_clock(nullptr, [] { return kStart; }); }) == ErrorCode::InvalidState);
    CHECK(code([] { clock_now(nullptr); }) == ErrorCode::InvalidState);
}

TEST_CASE("granular time: a query on another thread leaves a subscription's boundary alone") {
    Timed t;
    t.exec("CREATE TABLE t(id INTEGER PRIMARY KEY); "
           "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 200) "
           "INSERT INTO t SELECT i FROM n");
    const auto day = std::chrono::floor<std::chrono::days>(kStart) + 24h;
    std::atomic<bool> stop = false;
    std::atomic<int> asked = 0;
    // One-shot queries at a finer step, and the clock set again, on a
    // connection opened with a mutex, as SQLite opens one by default.
    std::thread other([&] {
        while (!stop) {
            sqlite3_exec(t.db, "SELECT sqlpipe_now('1 second')", nullptr, nullptr, nullptr);
            set_clock(t.db, [&] { return kStart; });
            ++asked;
        }
    });
    while (asked == 0) std::this_thread::yield();
    int wrong = 0;
    for (int i = 0; i < 200; ++i) {
        QueryWatch watch(t.db);
        watch.subscribe("SELECT id, sqlpipe_now('1 day') FROM t");
        watch.notify({});
        if (watch.next_time_boundary() != day) ++wrong;
    }
    stop = true;
    other.join();
    CHECK(wrong == 0);
}

// ── The bindings ────────────────────────────────────────────────

TEST_CASE("granular time: the scenario every binding runs") {
    // The same file is run by the Go, Swift and TypeScript tests, each
    // through its own API: a step a binding has no call for fails there.
    std::ifstream in("go/sqlpipe/testdata/granular-time.json");
    REQUIRE(in.good());
    const auto scenario = nlohmann::json::parse(in);
    using Rows = std::vector<std::vector<std::string>>;
    using Told = std::map<std::string, Rows>;
    Timed t;
    QueryWatch watch(t.db);
    std::map<SubscriptionId, std::string> names;
    auto told = [&](const std::vector<QueryResult>& results) {
        Told out;
        for (const auto& result : results) {
            auto& rows = out[names[result.id]];
            for (const auto& row : result.rows) {
                auto& line = rows.emplace_back();
                for (const auto& value : row) {
                    const auto* number = std::get_if<std::int64_t>(&value);
                    line.push_back(number ? std::to_string(*number) : std::get<std::string>(value));
                }
            }
        }
        return out;
    };
    auto next = [&]() -> std::optional<std::int64_t> {
        const auto at = watch.next_time_boundary();
        if (!at) return std::nullopt;
        return std::chrono::floor<std::chrono::milliseconds>(*at).time_since_epoch().count();
    };
    REQUIRE(scenario.at("steps").size() > 0);
    for (const auto& step : scenario.at("steps")) {
        const auto line = step.dump();
        CAPTURE(line);
        const auto what = step.at("do").get<std::string>();
        auto sql = [&] { return step.at("sql").get<std::string>(); };
        if (what == "exec") {
            t.exec(sql());
        } else if (what == "set") {
            set_time(t.db, step.at("ms"));
        } else if (what == "set refused") {
            CHECK_THROWS_WITH_AS(set_time(t.db, step.at("ms")), doctest::Contains("1678 to 2261"), Error);
        } else if (what == "clear") {
            set_clock(t.db, {});
        } else if (what == "refused") {
            CHECK(refusal(watch, sql()).find("sqlpipe_now('1 minute')") != std::string::npos);
        } else if (what == "subscribe") {
            const auto name = step.at("as").get<std::string>();
            names[watch.subscribe(sql())] = name;
            CHECK(told(watch.notify({})) == Told{{name, step.at("rows")}});
        } else if (what == "notify") {
            CHECK(told(watch.notify(step.at("tables").get<std::set<std::string>>())) ==
                  step.at("told").get<Told>());
        } else if (what == "tick") {
            CHECK(told(watch.tick()) == step.at("told").get<Told>());
        } else if (what == "next") {
            const auto& ms = step.at("ms");
            CHECK(next() == (ms.is_null() ? std::nullopt : std::optional(ms.get<std::int64_t>())));
        } else if (what == "next past") {
            CHECK(watch.next_time_boundary().value() <= std::chrono::system_clock::now());
            CHECK(clock_now(t.db) <= std::chrono::system_clock::now());
        } else {
            FAIL("no way to do ", what);
        }
    }
}
