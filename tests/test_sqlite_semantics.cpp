// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0
//
// The third confirming review (Astra, at e9b20ea, 2026-12-14) and the
// oracle the earlier rounds lacked. Principles: docs/principles.md.
//
// Class: an optimisation or a filter that works from its own account of
// what SQLite means (how two values compare, which columns a query reads,
// which name is reserved) and says nothing where that account and SQLite
// part. A subscription narrowed by a comparison it evaluated byte for byte
// missed a row a NOCASE column matched; one narrowed to the columns its
// own parse found missed a generated column's inputs; a scope carried a
// comparison across a join whose two sides compare differently; a LIKE
// pattern took `_` for any character and left out a table that only looked
// reserved. In each the wide answer (re-run the query, send the row) was
// right, and the narrow one was wrong without an error.
//
// Rule: SQLite is the authority. A narrowing is applied only where
// sqlpipe can show that it decides as SQLite does, and that showing is in
// one place (detail::narrowing in dist/sqlpipe.cpp): nothing else can
// make a comparison a subscription or a scope acts on, carry one across a
// join, or say which columns a query reads. Everything it cannot show
// takes the wide path. Whether a table is one of sqlpipe's own is
// decided by detail::reserved_table alone.
//
// The oracle is differential: seeded schemas, queries and writes go
// through SQLite directly and through a subscription and a derived scope,
// and the two must agree after every write.
#include <doctest.h>
#include <sqlpipe.h>

#include <algorithm>
#include <cstdint>
#include <map>
#include <optional>
#include <random>
#include <set>
#include <sqlite3.h>
#include <string>
#include <vector>

using namespace sqlpipe;

namespace {

struct DB {
    sqlite3* db = nullptr;
    DB() { sqlite3_open(":memory:", &db); }
    ~DB() { if (db) sqlite3_close(db); }
    void exec(const std::string& sql) {
        char* err = nullptr;
        if (sqlite3_exec(db, sql.c_str(), nullptr, nullptr, &err) != SQLITE_OK) {
            std::string msg = err ? err : "error";
            sqlite3_free(err);
            throw std::runtime_error(msg + ": " + sql);
        }
    }
};

Message wire(const Message& m) { return deserialize(serialize(m)); }

using Rows = std::vector<std::vector<Value>>;

// A result as a bag of rows: the order of a query with no ORDER BY is
// not part of what it means.
Rows sorted(Rows rows) {
    std::sort(rows.begin(), rows.end());
    return rows;
}

std::string show(const Rows& rows) {
    std::string out;
    for (const auto& row : rows) {
        out += '(';
        for (const auto& v : row) {
            if (auto* i = std::get_if<std::int64_t>(&v)) out += std::to_string(*i);
            else if (auto* d = std::get_if<double>(&v)) out += std::to_string(*d) + "r";
            else if (auto* s = std::get_if<std::string>(&v)) out += "'" + *s + "'";
            else if (std::holds_alternative<std::monostate>(v)) out += "NULL";
            else out += "blob";
            out += ',';
        }
        out += ") ";
    }
    return out;
}

void pump(Master& master, Replica& replica, std::vector<OutMessage> to_master) {
    for (int guard = 0; !to_master.empty(); ++guard) {
        REQUIRE(guard < 200);
        std::vector<OutMessage> next;
        for (auto& out : to_master) {
            for (auto& reply : master.handle_message(wire(out.msg))) {
                auto hr = replica.handle_message(wire(reply.msg));
                next.insert(next.end(), hr.messages.begin(), hr.messages.end());
            }
        }
        to_master = std::move(next);
    }
}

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

// ── What the seeds draw from ────────────────────────────────────

// The standard library's distributions differ between implementations;
// this does not, so a seed names the same case on every platform.
struct Dice {
    std::mt19937 rng;
    explicit Dice(std::uint32_t seed) : rng(seed) {}
    std::size_t below(std::size_t n) { return rng() % n; }
    bool chance(unsigned percent) { return rng() % 100 < percent; }
    template <typename T>
    const T& of(const std::vector<T>& from) { return from[below(from.size())]; }
};

// Names as SQLite takes them: any case, and some that only look like the
// prefixes sqlpipe keeps for itself (`_` is a wildcard to LIKE).
const std::vector<std::string> kTableNames = {
    "Users", "regions", "SQLite Users", "xsqlpipeData", "xsqliftData",
    "Order Items", "sqliteXrows", "T",
};
const std::vector<std::string> kColumnNames = {"name", "Label", "kind", "n", "Val", "note"};

// Declared types, by the affinity SQLite reads from them. "FLOATING POINT"
// has INTEGER affinity (it contains INT) and "ANY" NUMERIC.
const std::vector<std::string> kTypes = {
    "", "TEXT", "TEXT", "INTEGER", "REAL", "NUMERIC", "BLOB", "VARCHAR(10)",
    "INT", "DOUBLE", "ANY", "FLOATING POINT", "CHARINT",
};
const std::vector<std::string> kCollations = {
    "", "", "", "COLLATE NOCASE", "COLLATE RTRIM", "COLLATE BINARY",
};

// Values chosen to meet each other under one collation or affinity and
// not under another.
const std::vector<std::string> kValues = {
    "'bob'", "'BOB'", "'Bob'", "'bob '", "'rob'", "'1'", "'01'", "'1.0'", "' 1'",
    "'1e0'", "1", "2", "1.0", "1.5", "0", "100", "9007199254740993",
    "9007199254740992.0", "X'626F62'", "X'01'", "NULL", "''", "'\xC3\xA9'",
    "'\xC3\x89'", "'a''b'",
};
// What a query may compare with, beyond those.
const std::vector<std::string> kLiterals = {
    "0x1", "1e2", "9223372036854775807", "9223372036854775808", "TRUE", "0.1",
    "1.50", "'100'", "'2'", "'B'",
};

std::string quoted(const std::string& name) {
    std::string out = "\"";
    for (char c : name) {
        if (c == '"') out += '"';
        out += c;
    }
    return out + "\"";
}

// A name as a query's author might spell it: quoted, in some other case.
std::string respell(Dice& dice, const std::string& name) {
    std::string out = name;
    if (dice.chance(60)) {
        for (auto& c : out) {
            if (c >= 'a' && c <= 'z' && dice.chance(50)) c = static_cast<char>(c - 32);
            else if (c >= 'A' && c <= 'Z' && dice.chance(50)) c = static_cast<char>(c + 32);
        }
    }
    return quoted(out);
}

struct Column {
    std::string name;
    std::string declared;   // type and collation
    std::string generated;  // the expression clause, or empty
};

struct Table {
    std::string name;
    std::vector<Column> columns;  // after id
    std::set<int> ids;

    std::string create() const {
        std::string sql = "CREATE TABLE " + quoted(name) + " (id INTEGER PRIMARY KEY";
        for (const auto& c : columns) {
            sql += ", " + quoted(c.name) + " " + c.declared + " " + c.generated;
        }
        return sql + ")";
    }
    std::vector<const Column*> stored() const {
        std::vector<const Column*> out;
        for (const auto& c : columns) {
            if (c.generated.empty()) out.push_back(&c);
        }
        return out;
    }
};

Table make_table(Dice& dice, const std::string& name) {
    Table t;
    t.name = name;
    auto names = kColumnNames;
    std::shuffle(names.begin(), names.end(), dice.rng);
    std::size_t n = 2 + dice.below(2);
    for (std::size_t i = 0; i < n; ++i) {
        t.columns.push_back({names[i], dice.of(kTypes) + " " + dice.of(kCollations), ""});
    }
    if (dice.chance(35)) {
        const auto a = quoted(t.columns[0].name);
        const auto b = quoted(t.columns[1].name);
        const std::vector<std::string> exprs = {
            "upper(" + a + ")", a + " || " + b, "length(" + a + ")", b + " + 1",
        };
        // Anywhere among the columns: a changeset's columns are then not
        // the table's.
        Column gen{"gen", dice.of(kTypes),
                   "GENERATED ALWAYS AS (" + dice.of(exprs) + ") " +
                       (dice.chance(50) ? "VIRTUAL" : "STORED")};
        t.columns.insert(t.columns.begin() + static_cast<std::ptrdiff_t>(
                             dice.below(t.columns.size() + 1)), std::move(gen));
    }
    return t;
}

struct World {
    std::vector<Table> tables;
};

World make_world(Dice& dice) {
    auto names = kTableNames;
    std::shuffle(names.begin(), names.end(), dice.rng);
    World w;
    w.tables.push_back(make_table(dice, names[0]));
    w.tables.push_back(make_table(dice, names[1]));
    return w;
}

// One write that changes something: a new row, a changed row or a
// deleted one.
std::string make_write(Dice& dice, World& w) {
    auto& t = w.tables[dice.below(w.tables.size())];
    auto stored = t.stored();
    int id = 1 + static_cast<int>(dice.below(6));
    if (!t.ids.contains(id)) {
        t.ids.insert(id);
        std::string cols = "id", vals = std::to_string(id);
        for (const auto* c : stored) {
            cols += ", " + quoted(c->name);
            vals += ", " + dice.of(kValues);
        }
        return "INSERT INTO " + respell(dice, t.name) + " (" + cols + ") VALUES (" + vals + ")";
    }
    if (dice.chance(20)) {
        t.ids.erase(id);
        return "DELETE FROM " + respell(dice, t.name) + " WHERE id = " + std::to_string(id);
    }
    std::string sets;
    std::size_t changes = 1 + dice.below(2);
    for (std::size_t i = 0; i < changes; ++i) {
        if (!sets.empty()) sets += ", ";
        sets += quoted(stored[(dice.below(stored.size()) + i) % stored.size()]->name) + " = " +
                dice.of(kValues);
    }
    return "UPDATE " + respell(dice, t.name) + " SET " + sets +
           " WHERE id = " + std::to_string(id);
}

std::string make_literal(Dice& dice) {
    return dice.chance(75) ? dice.of(kValues) : dice.of(kLiterals);
}

// A condition on one column of `alias`.
std::string make_condition(Dice& dice, const std::string& alias, const Table& t) {
    const auto& column = dice.chance(15) ? Column{"id", "", ""} : dice.of(t.columns);
    std::string c = alias + "." + respell(dice, column.name);
    static const std::vector<std::string> ops = {
        "=", "=", "=", "==", "!=", "<>", "<", "<=", ">", ">=", "IS", "IS NOT",
    };
    switch (dice.below(12)) {
    case 0: case 1: case 2: case 3:
        return c + " " + dice.of(ops) + " " + make_literal(dice);
    case 4:
        return make_literal(dice) + " " + dice.of(ops) + " " + c;
    case 5:
        return c + (dice.chance(30) ? " NOT" : "") + " IN (" + make_literal(dice) + ", " +
               make_literal(dice) + ", " + make_literal(dice) + ")";
    case 6:
        return c + " BETWEEN " + make_literal(dice) + " AND " + make_literal(dice);
    case 7:
        return c + (dice.chance(50) ? " IS NULL" : " IS NOT NULL");
    case 8:
        return "(" + c + " = " + make_literal(dice) + " OR " + c + " = " +
               make_literal(dice) + ")";
    case 9:
        return c + " LIKE " + make_literal(dice);
    case 10:
        return c + " = " + make_literal(dice) + " COLLATE NOCASE";
    default:
        return "(" + c + " = " + make_literal(dice) + ")";
    }
}

std::string make_conditions(Dice& dice, const std::string& alias, const Table& t) {
    std::string out = make_condition(dice, alias, t);
    if (dice.chance(35)) out += " AND " + make_condition(dice, alias, t);
    return out;
}

std::string make_query(Dice& dice, const World& w) {
    const Table& a = w.tables[dice.below(2)];
    const Table& b = &a == &w.tables[0] ? w.tables[1] : w.tables[0];
    auto col = [&](const std::string& alias, const Table& t) {
        return alias + "." + respell(dice, dice.of(t.columns).name);
    };
    // A join's two sides: columns, and now and then a key.
    auto key = [&](const std::string& alias, const Table& t) {
        return dice.chance(25) ? alias + ".id" : col(alias, t);
    };
    auto from = [&](const Table& t, const std::string& alias) {
        return respell(dice, t.name) + " " + alias;
    };
    switch (dice.below(10)) {
    case 0: case 1: case 2: {
        std::string cols = "x.id";
        for (const auto& c : a.columns) {
            if (dice.chance(40)) cols += ", x." + respell(dice, c.name);
        }
        return "SELECT " + cols + " FROM " + from(a, "x") + " WHERE " +
               make_conditions(dice, "x", a);
    }
    case 3:
        return "SELECT * FROM " + from(a, "x") + " WHERE " + make_conditions(dice, "x", a);
    case 4: {
        // Whatever a generated column is computed from, when there is one.
        std::string cols = "x.id";
        for (const auto& c : a.columns) {
            if (!c.generated.empty() || dice.chance(25)) cols += ", x." + respell(dice, c.name);
        }
        return "SELECT " + cols + " FROM " + from(a, "x");
    }
    case 5:
        return "SELECT count(*), max(" + col("x", a) + ") FROM " + from(a, "x") +
               " WHERE " + make_conditions(dice, "x", a);
    case 6: case 7:
        return "SELECT y.id, " + col("y", b) + " FROM " + from(a, "x") + " JOIN " +
               from(b, "y") + " ON " + key("x", a) + " = " + key("y", b) + " WHERE " +
               make_conditions(dice, "x", a) +
               (dice.chance(30) ? " AND " + make_condition(dice, "y", b) : "");
    case 8:
        return "SELECT x.id, y.id FROM " + from(a, "x") + ", " + from(b, "y") + " WHERE " +
               key("x", a) + " = " + key("y", b) + " AND " + make_conditions(dice, "x", a);
    default:
        return "SELECT x.id FROM " + from(a, "x") + " WHERE " + col("x", a) +
               " IN (SELECT " + col("y", b) + " FROM " + from(b, "y") + " WHERE " +
               make_conditions(dice, "y", b) + ")";
    }
}

int seeds() {
    // SQLPIPE_SEMANTIC_SEEDS widens a run by hand; the gate runs the default.
    if (const char* s = std::getenv("SQLPIPE_SEMANTIC_SEEDS")) return std::atoi(s);
    return 400;
}

} // namespace

// The oracle for subscriptions: what a subscriber was last told is what
// the query returns now, after every write. A write that changes the
// result and brings no notification leaves the two apart.
TEST_CASE("semantics: a subscription is told whenever SQLite's answer changes") {
    int failures = 0;
    for (int seed = 1; seed <= seeds() && failures < 5; ++seed) {
        Dice dice(static_cast<std::uint32_t>(seed));
        World w = make_world(dice);
        DB mdb, rdb;
        for (const auto& t : w.tables) {
            mdb.exec(t.create());
            rdb.exec(t.create());
        }
        Master master(mdb.db);
        Replica replica(rdb.db);
        pump(master, replica, replica.converge());
        REQUIRE(replica.state() == Replica::State::Live);

        // A write that changes nothing (a value set to itself) sends
        // nothing, and a subscription's first result comes with the first
        // changeset after it.
        bool sent = false;
        auto deliver = [&](const std::string& statement) {
            mdb.exec(statement);
            std::vector<QueryResult> told;
            for (auto& out : master.flush()) {
                sent = true;
                auto hr = replica.handle_message(wire(out.msg));
                told.insert(told.end(), hr.subscriptions.begin(), hr.subscriptions.end());
            }
            return told;
        };
        for (int i = 0; i < 6; ++i) deliver(make_write(dice, w));

        std::map<SubscriptionId, std::string> queries;
        std::map<SubscriptionId, Rows> last;
        for (int i = 0; i < 4; ++i) {
            auto sql = make_query(dice, w);
            queries[replica.subscribe(sql)] = sql;
        }
        std::string history;
        sent = false;
        for (int step = 0; step < 24 && failures < 5; ++step) {
            auto write = make_write(dice, w);
            history += write + ";\n";
            for (auto& result : deliver(write)) last[result.id] = result.rows;
            if (!sent) continue;
            for (const auto& [id, sql] : queries) {
                auto now = sorted(query(rdb.db, sql).rows);
                auto told = sorted(last[id]);
                if (now != told) {
                    ++failures;
                    std::string schema = w.tables[0].create() + ";\n" + w.tables[1].create();
                    CAPTURE(seed);
                    CAPTURE(schema);
                    CAPTURE(sql);
                    CAPTURE(history);
                    CAPTURE(show(now));
                    CAPTURE(show(told));
                    CHECK_MESSAGE(false, "the subscriber was not told of SQLite's answer");
                    last[id] = query(rdb.db, sql).rows;  // one report for one miss
                }
            }
        }
        // And every tracked table arrived whole, whatever it is called.
        for (const auto& t : w.tables) {
            auto all = "SELECT * FROM " + quoted(t.name);
            CAPTURE(seed);
            CAPTURE(t.name);
            CHECK(sorted(query(rdb.db, all).rows) == sorted(query(mdb.db, all).rows));
        }
    }
}

// The oracle for derived scopes: a replica scoped by a query's own scope
// answers that query as the master does, at the start and after every
// write.
TEST_CASE("semantics: a replica scoped by a query answers it as the master does") {
    int failures = 0;
    for (int seed = 1; seed <= seeds() && failures < 5; ++seed) {
        Dice dice(static_cast<std::uint32_t>(seed) + 100000);
        World w = make_world(dice);
        DB mdb, rdb;
        for (const auto& t : w.tables) {
            mdb.exec(t.create());
            rdb.exec(t.create());
        }
        for (int i = 0; i < 10; ++i) mdb.exec(make_write(dice, w));
        auto sql = make_query(dice, w);
        std::string schema = w.tables[0].create() + ";\n" + w.tables[1].create();

        Master master(mdb.db);
        MasterView view(master);
        Replica replica(rdb.db);
        auto scope = scope_of_query(mdb.db, sql);
        replica.set_scope(scope);
        std::string failure;
        try {
            pump(view, replica, replica.converge());
        } catch (const std::exception& e) {
            failure = e.what();
        }
        if (replica.state() != Replica::State::Live) {
            ++failures;
            CAPTURE(seed);
            CAPTURE(schema);
            CAPTURE(sql);
            CAPTURE(scope_to_json(scope));
            CAPTURE(failure);
            CHECK_MESSAGE(false, "the scoped replica did not go Live");
            continue;
        }
        // The scoped replica's own subscription to the query: a share of
        // a flush is rows as they now stand, not a record of the change.
        auto sub = replica.subscribe(sql);
        std::optional<Rows> told;
        // And one to a query the scope was not derived from, which the
        // replica answers from the rows it holds: a row that leaves the
        // scope leaves that answer too, and the share's rows do not say so.
        auto other_sql = make_query(dice, w);
        auto other = replica.subscribe(other_sql);
        std::optional<Rows> other_told;

        std::string history;
        for (int step = 0; step <= 12 && failures < 5; ++step) {
            if (step > 0) {
                // One write, or several in one transaction and so one share.
                mdb.exec("BEGIN");
                for (int n = dice.chance(35) ? 3 : 1; n > 0; --n) {
                    auto write = make_write(dice, w);
                    history += write + ";\n";
                    mdb.exec(write);
                }
                mdb.exec("COMMIT");
                history += "-- flush\n";
                // The replica's share, and whatever that starts (an ack,
                // a round when too many rows changed scope).
                auto to_replica = view.filter(master.flush());
                for (int guard = 0; !to_replica.empty(); ++guard) {
                    REQUIRE(guard < 200);
                    std::vector<OutMessage> next;
                    for (auto& m : to_replica) {
                        auto hr = replica.handle_message(wire(m.msg));
                        for (auto& result : hr.subscriptions) {
                            if (result.id == sub) told = result.rows;
                            if (result.id == other) other_told = result.rows;
                        }
                        for (auto& back : hr.messages) {
                            auto replies = view.handle_message(wire(back.msg));
                            next.insert(next.end(), replies.begin(), replies.end());
                        }
                    }
                    to_replica = std::move(next);
                }
            }
            auto there = sorted(query(mdb.db, sql).rows);
            auto here = sorted(query(rdb.db, sql).rows);
            if (told && sorted(*told) != here) {
                ++failures;
                CAPTURE(seed);
                CAPTURE(schema);
                CAPTURE(sql);
                CAPTURE(history);
                CAPTURE(show(here));
                CAPTURE(show(sorted(*told)));
                CHECK_MESSAGE(false, "the scoped replica's subscriber was not told");
                break;
            }
            auto other_here = sorted(query(rdb.db, other_sql).rows);
            if (other_told && sorted(*other_told) != other_here) {
                ++failures;
                CAPTURE(seed);
                CAPTURE(schema);
                CAPTURE(sql);
                CAPTURE(other_sql);
                CAPTURE(history);
                CAPTURE(show(other_here));
                CAPTURE(show(sorted(*other_told)));
                CHECK_MESSAGE(false, "the scoped replica's other subscriber was not told");
                break;
            }
            if (there != here) {
                ++failures;
                CAPTURE(seed);
                CAPTURE(schema);
                CAPTURE(sql);
                CAPTURE(scope_to_json(scope));
                CAPTURE(history);
                CAPTURE(show(there));
                CAPTURE(show(here));
                CHECK_MESSAGE(false, "the scoped replica answers its own query differently");
                break;
            }
        }
    }
}
