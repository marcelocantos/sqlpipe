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
//
// The fourth review (Astra, at b008dc2, 2026-12-15) found the class again
// in queries this file could not generate, and the rule became positive:
// narrowing is for the queries AccountedShape (dist/sqlpipe.cpp)
// recognises, and every other query is run again. So the generator makes
// both kinds: queries that read a table out of sight (`x IN table`, a
// view), scan one twice, join by USING or NATURAL, or are compound; tables
// whose key is not their first column; and a schema that changes while
// subscriptions watch it. What a subscriber was told is compared with
// SQLite's answer row for row in SQLite's order, with the column names,
// after every write from the first.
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

// An application's function, which reads a table by itself: how many
// rows "One" has. A query that calls it depends on a table it may never
// name.
void rows_of_one(sqlite3_context* ctx, int, sqlite3_value**) {
    const auto answer = query(sqlite3_context_db_handle(ctx), "SELECT count(*) FROM \"One\"");
    sqlite3_result_int64(ctx, std::get<std::int64_t>(answer.rows.at(0).at(0)));
}

struct DB {
    sqlite3* db = nullptr;
    DB() {
        sqlite3_open(":memory:", &db);
        sqlite3_create_function(db, "rows_of_one", 0, SQLITE_UTF8, nullptr, rows_of_one,
                                nullptr, nullptr);
    }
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

// A result as a bag of rows: every row as often as it is returned. The
// order of a query with no ORDER BY is not part of what it means.
using Bag = std::multiset<std::vector<Value>>;
Bag bag(const Rows& rows) { return Bag(rows.begin(), rows.end()); }

// Whether two answers to `sql` are one answer: the same rows as often,
// and in the same order where the query asks for an order.
bool same_answer(const std::string& sql, const Rows& a, const Rows& b) {
    return sql.find("ORDER BY") != std::string::npos ? a == b : bag(a) == bag(b);
}

Rows sorted(Rows rows) {  // for showing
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

// Not `quoted`: with <iomanip> in scope (libstdc++ brings it in through
// <chrono>) a call on a std::string finds std::quoted first.
std::string quote_name(const std::string& name) {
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
    return quote_name(out);
}

struct Column {
    std::string name;
    std::string declared;   // type and collation
    std::string generated;  // the expression clause, or empty
};

struct Table {
    std::string name;
    std::vector<Column> columns;  // all but id
    std::set<int> ids;
    // How many columns are declared ahead of id: a changeset's first
    // column is then not the key.
    std::size_t key_at = 0;

    std::string create() const {
        std::string sql = "CREATE TABLE " + quote_name(name) + " (";
        for (std::size_t i = 0; i <= columns.size(); ++i) {
            if (i == key_at) sql += std::string(i ? ", " : "") + "id INTEGER PRIMARY KEY";
            if (i == columns.size()) break;
            const auto& c = columns[i];
            sql += std::string(i || key_at == 0 ? ", " : "") + quote_name(c.name) + " " +
                   c.declared + " " + c.generated;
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
        const auto a = quote_name(t.columns[0].name);
        const auto b = quote_name(t.columns[1].name);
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
    if (dice.chance(40)) t.key_at = dice.below(t.columns.size() + 1);
    return t;
}

std::string make_conditions(Dice& dice, const std::string& alias, const Table& t);

// Two tables with columns, a third that is its key alone (what `x IN
// "One"` reads), and a view over one of the first two.
struct World {
    std::vector<Table> tables;
    std::string view;      // its name
    std::string view_sql;  // CREATE VIEW
    int extras = 0;        // columns and indexes added since

    const Table& one() const { return tables[2]; }
    std::string schema() const {
        std::string sql;
        for (const auto& t : tables) sql += t.create() + ";\n";
        return sql + view_sql;
    }
    void create_in(DB& db) const {
        for (const auto& t : tables) db.exec(t.create());
        db.exec(view_sql);
    }
};

World make_world(Dice& dice) {
    auto names = kTableNames;
    std::shuffle(names.begin(), names.end(), dice.rng);
    World w;
    w.tables.push_back(make_table(dice, names[0]));
    w.tables.push_back(make_table(dice, names[1]));
    w.tables.push_back(Table{"One", {}, {}, 0});
    const Table& under = w.tables[dice.below(2)];
    w.view = "Seen Rows";
    w.view_sql = "CREATE VIEW " + quote_name(w.view) + " AS SELECT x.id AS id, x." +
                 quote_name(dice.of(under.columns).name) + " AS item FROM " + quote_name(under.name) +
                 " x WHERE " + make_conditions(dice, "x", under);
    return w;
}

// A change to the schema that leaves every query preparing: a column
// added (which `SELECT *` and a NATURAL join then read), or an index
// (which may change the order SQLite answers in).
std::string make_ddl(Dice& dice, World& w) {
    auto& t = w.tables[dice.below(2)];
    const std::string n = std::to_string(++w.extras);
    if (dice.chance(70)) {
        Column added{"extra" + std::string(dice.chance(50) ? "" : n),
                     dice.of(kTypes) + " " + dice.of(kCollations), ""};
        for (const auto& c : t.columns) {
            if (c.name == added.name) added.name += "_" + n;
        }
        t.columns.push_back(added);
        return "ALTER TABLE " + quote_name(t.name) + " ADD COLUMN " + quote_name(added.name) + " " +
               added.declared;
    }
    return "CREATE INDEX " + quote_name("ix" + n) + " ON " + quote_name(t.name) + " (" +
           quote_name(dice.of(t.stored())->name) + ")";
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
            cols += ", " + quote_name(c->name);
            vals += ", " + dice.of(kValues);
        }
        return "INSERT INTO " + respell(dice, t.name) + " (" + cols + ") VALUES (" + vals + ")";
    }
    if (stored.empty() || dice.chance(20)) {
        t.ids.erase(id);
        return "DELETE FROM " + respell(dice, t.name) + " WHERE id = " + std::to_string(id);
    }
    std::string sets;
    std::size_t changes = 1 + dice.below(2);
    for (std::size_t i = 0; i < changes; ++i) {
        if (!sets.empty()) sets += ", ";
        sets += quote_name(stored[(dice.below(stored.size()) + i) % stored.size()]->name) + " = " +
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

// The shapes make_query draws from. The first ten are the third review's.
constexpr std::size_t kQueryShapes = 30;

std::string make_query(Dice& dice, const World& w,
                       std::optional<std::size_t> shape = std::nullopt) {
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
    const std::string one = respell(dice, w.one().name);
    const std::string view = respell(dice, w.view);
    static const std::vector<std::string> compound = {
        "UNION", "UNION ALL", "INTERSECT", "EXCEPT",
    };
    switch (shape ? *shape : dice.below(kQueryShapes)) {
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
    case 9:
        return "SELECT x.id FROM " + from(a, "x") + " WHERE " + col("x", a) +
               " IN (SELECT " + col("y", b) + " FROM " + from(b, "y") + " WHERE " +
               make_conditions(dice, "y", b) + ")";
    // Joined on columns the authorizer does not report.
    case 10:
        return "SELECT x.id, " + col("y", b) + " FROM " + from(a, "x") + " JOIN " +
               from(b, "y") + " USING (id) WHERE " + make_conditions(dice, "x", a);
    case 11:
        return "SELECT x.id, y.id FROM " + from(a, "x") + " NATURAL JOIN " + from(b, "y") +
               (dice.chance(60) ? " WHERE " + make_conditions(dice, "x", a) : "");
    // A table read with no SELECT to show for it.
    case 12:
        return "SELECT x.id FROM " + from(a, "x") + " WHERE " +
               make_conditions(dice, "x", a) + " AND " +
               (dice.chance(50) ? std::string("x.id") : dice.of(kValues)) +
               (dice.chance(30) ? " NOT" : "") + " IN " + one;
    // A table scanned twice, with a comparison on one scan.
    case 13:
        return "SELECT y.id FROM " + from(a, "x") + " JOIN " + from(b, "y") + " ON " +
               key("x", a) + " = " + key("y", b) + " CROSS JOIN " + from(a, "z") +
               " WHERE " + make_conditions(dice, "z", a);
    case 14:
        return "SELECT x.id, z.id FROM " + from(a, "x") + " JOIN " + from(a, "z") + " ON " +
               col("x", a) + " = " + col("z", a) + " WHERE " + make_conditions(dice, "x", a);
    // Compound: a comparison in one branch says nothing of the other.
    case 15:
        return "SELECT x.id FROM " + from(a, "x") + " WHERE " +
               make_conditions(dice, "x", a) + " " + dice.of(compound) + " SELECT y.id FROM " +
               from(b, "y") +
               (dice.chance(50)
                    ? " JOIN " + from(a, "z") + " ON " + key("y", b) + " = " + key("z", a)
                    : " WHERE " + make_conditions(dice, "y", b));
    // A view: scans behind a name.
    case 16:
        return "SELECT v.id, v.item FROM " + view + " v WHERE v.item " +
               (dice.chance(50) ? "= " : "<> ") + make_literal(dice);
    case 17:
        return "SELECT v.id, x.id FROM " + from(a, "x") + " CROSS JOIN " + view +
               " v WHERE " + make_conditions(dice, "x", a);
    // An outer join's unmatched rows.
    case 18:
        return "SELECT x.id, y.id FROM " + from(a, "x") + " LEFT JOIN " + from(b, "y") +
               " ON " + key("x", a) + " = " + key("y", b) + " WHERE " +
               make_conditions(dice, "x", a);
    // Aliases, an order and a limit: recognised, and the order is the answer.
    case 19:
        return "SELECT x.id AS k, " + col("x", a) + " AS c FROM " + from(a, "x") +
               " WHERE " + make_conditions(dice, "x", a) + " ORDER BY c, k" +
               (dice.chance(60) ? " LIMIT 3" : "");
    // A limit with nothing to order by, or ties: not recognised.
    case 23:
        return "SELECT x.id FROM " + from(a, "x") + " WHERE " +
               make_conditions(dice, "x", a) +
               (dice.chance(50) ? " ORDER BY " + col("x", a) : std::string()) + " LIMIT 2";
    case 20:
        return "SELECT x.id FROM " + from(a, "x") + " WHERE " +
               make_conditions(dice, "x", a) + " AND EXISTS (SELECT 1 FROM " + from(b, "y") +
               " WHERE " + key("y", b) + " = " + key("x", a) + ")";
    case 21:
        return "SELECT x.id, (SELECT count(*) FROM " + from(b, "y") + ") FROM " +
               from(a, "x") + " WHERE " + make_conditions(dice, "x", a);
    // The fifth review's: answers that follow the order of an index.
    case 24:
        return "SELECT group_concat(x.id) FROM " + from(a, "x") +
               (dice.chance(50) ? " WHERE " + make_conditions(dice, "x", a) : std::string());
    case 25:
        return dice.chance(50)
            ? "SELECT DISTINCT " + col("x", a) + " FROM " + from(a, "x")
            : "SELECT x.id FROM " + from(a, "x") + " GROUP BY " + col("x", a);
    // An order with ties and no limit: the ties go as the index goes.
    case 26:
        return "SELECT x.id FROM " + from(a, "x") + " WHERE " +
               make_conditions(dice, "x", a) + " ORDER BY " + col("x", a);
    // An application's function, which reads a table the query may not.
    case 27:
        return "SELECT x.id FROM " + from(a, "x") + " WHERE x.id <= rows_of_one() AND " +
               make_conditions(dice, "x", a);
    // An alias with the key's name: ORDER BY takes the alias.
    case 28:
        return "SELECT " + col("x", a) + " AS id, x.id AS real_id FROM " + from(a, "x") +
               " WHERE " + make_conditions(dice, "x", a) + " ORDER BY id LIMIT 1";
    // The shape narrowing is for, with a total order under a limit.
    case 29:
        return "SELECT x.id, " + col("x", a) + " FROM " + from(a, "x") + " WHERE " +
               make_conditions(dice, "x", a) + " ORDER BY " + col("x", a) + ", x.id" +
               (dice.chance(50) ? " DESC" : "") + " LIMIT 3";
    case 22:
        return "WITH w AS (SELECT y.id AS id FROM " + from(b, "y") + " WHERE " +
               make_conditions(dice, "y", b) + ") SELECT x.id FROM " + from(a, "x") +
               ", w WHERE x.id = w.id AND " + make_conditions(dice, "x", a);
    }
    return {};
}

// A temporary index that has a table's name (on a table of its own).
std::string shadow_of(const Table& t) {
    return "CREATE TEMP TABLE \"aux of shadow\"(id INTEGER PRIMARY KEY, h INTEGER);"
           "CREATE INDEX temp." + quote_name(t.name) + " ON \"aux of shadow\"(h)";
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
        w.create_in(mdb);
        w.create_in(rdb);
        const std::string schema = w.schema();
        Master master(mdb.db);
        // The schema changes under the subscriptions below; the replica
        // takes the master's.
        ReplicaConfig config;
        config.schema_policy = SchemaPolicy::Adopt;
        Replica replica(rdb.db, config);
        pump(master, replica, replica.converge());
        REQUIRE(replica.state() == Replica::State::Live);
        // Now and then something temporary has a table's name: it hides
        // nothing, and nothing may be concluded from it.
        if (dice.chance(15)) rdb.exec(shadow_of(w.tables[dice.below(2)]));
        QueryWatch watch(rdb.db);

        // One statement on the master, and everything it starts: the
        // changeset, and a round when the replica finds the schema moved.
        auto deliver = [&](const std::string& statement) {
            mdb.exec(statement);
            std::vector<QueryResult> told;
            auto to_replica = master.flush();
            for (int guard = 0; !to_replica.empty(); ++guard) {
                REQUIRE(guard < 200);
                std::vector<OutMessage> next;
                for (auto& out : to_replica) {
                    auto hr = replica.handle_message(wire(out.msg));
                    std::set<std::string> tables;
                    for (const auto& ev : hr.changes) tables.insert(ev.table);
                    auto results = watch.notify(tables);
                    told.insert(told.end(), results.begin(), results.end());
                    for (auto& back : hr.messages) {
                        auto replies = master.handle_message(wire(back.msg));
                        next.insert(next.end(), replies.begin(), replies.end());
                    }
                }
                to_replica = std::move(next);
            }
            return told;
        };
        for (int i = 0; i < 6; ++i) deliver(make_write(dice, w));

        std::map<SubscriptionId, std::string> queries;
        std::map<SubscriptionId, QueryResult> last;
        for (int i = 0; i < 5; ++i) {
            auto sql = make_query(dice, w);
            queries[watch.subscribe(sql)] = sql;
        }
        std::string history;
        // Every subscriber is told its first result at once.
        for (auto& result : watch.notify({})) last[result.id] = result;
        int ddl_left = 2;
        for (int step = 0; step < 24 && failures < 5; ++step) {
            std::string write = ddl_left > 0 && dice.chance(8) ? (--ddl_left, make_ddl(dice, w))
                : make_write(dice, w);
            history += write + ";\n";
            std::string thrown;
            try {
                for (auto& result : deliver(write)) last[result.id] = result;
            } catch (const std::exception& e) {
                thrown = e.what();
            }
            if (!thrown.empty() || replica.state() != Replica::State::Live) {
                ++failures;
                CAPTURE(seed);
                CAPTURE(schema);
                CAPTURE(history);
                CAPTURE(thrown);
                CHECK_MESSAGE(false, "the replica did not take the write and stay Live");
                break;
            }
            for (const auto& [id, sql] : queries) {
                // Every row as often as SQLite returns it, under its
                // column names; and in SQLite's order where the query
                // asks for one (every ORDER BY here ends on the key).
                // Without one the order is that of whichever index
                // SQLite reads, and is no part of the answer.
                const auto now = query(rdb.db, sql);
                const auto& told = last[id];
                if (!same_answer(sql, now.rows, told.rows) || now.columns != told.columns) {
                    ++failures;
                    CAPTURE(seed);
                    CAPTURE(schema);
                    CAPTURE(sql);
                    CAPTURE(history);
                    CAPTURE(show(now.rows));
                    CAPTURE(show(told.rows));
                    CHECK_MESSAGE(false, "the subscriber was not told of SQLite's answer");
                    last[id] = now;  // one report for one miss
                }
            }
        }
        // And every tracked table arrived whole, whatever it is called.
        for (const auto& t : w.tables) {
            auto all = "SELECT * FROM " + quote_name(t.name);
            CAPTURE(seed);
            CAPTURE(t.name);
            CHECK(bag(query(rdb.db, all).rows) == bag(query(mdb.db, all).rows));
        }
    }
}

// Every shape the generator knows is drawn, and both kinds are among
// them: a list that lost its unrecognised shapes would test nothing new.
TEST_CASE("semantics: the generator makes queries of every shape") {
    Dice dice(7);
    World w = make_world(dice);
    DB d;
    w.create_in(d);
    int narrowed = 0, whole = 0;
    for (std::size_t shape = 0; shape < kQueryShapes; ++shape) {
        for (int i = 0; i < 20; ++i) {
            const auto sql = make_query(dice, w, shape);
            CAPTURE(sql);
            Scope scope;
            REQUIRE_NOTHROW(scope = scope_of_query(d.db, sql));
            bool terms = false;
            for (const auto& t : scope.tables) {
                for (const auto& clause : t.any_of) {
                    terms = terms || !clause.terms.empty() || !clause.follows.empty();
                }
            }
            ++(terms ? narrowed : whole);
        }
    }
    CHECK(narrowed > 0);
    CHECK(whole > 0);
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
        w.create_in(mdb);
        w.create_in(rdb);
        for (int i = 0; i < 10; ++i) mdb.exec(make_write(dice, w));
        if (dice.chance(15)) {
            const auto shadow = shadow_of(w.tables[dice.below(2)]);
            mdb.exec(shadow);
            rdb.exec(shadow);
        }
        auto sql = make_query(dice, w);
        std::string schema = w.schema();

        Master master(mdb.db);
        MasterView view(master);
        Replica replica(rdb.db);
        auto scope = scope_of_query(mdb.db, sql);
        replica.set_scope(scope);
        // A watch on the scoped replica's database, subscribed to the query: a share of
        // a flush is rows as they now stand, not a record of the change.
        // And one to a query the scope was not derived from, which the
        // replica answers from the rows it holds: a row that leaves the
        // scope leaves that answer too, and the share's rows do not say
        // so. Both are made before the replica converges and told their
        // first result at once, and are checked from then on. The watch
        // is notified of the tables each applied message changed.
        QueryWatch watch(rdb.db);
        auto sub = watch.subscribe(sql);
        std::optional<QueryResult> told;
        auto other_sql = make_query(dice, w);
        auto other = watch.subscribe(other_sql);
        std::optional<QueryResult> other_told;
        for (auto& result : watch.notify({})) {
            if (result.id == sub) told = result;
            if (result.id == other) other_told = result;
        }
        // What the replica is sent, and whatever that starts (an ack, a
        // round when too many rows changed scope).
        auto exchange = [&](std::vector<OutMessage> to_replica) {
            for (int guard = 0; !to_replica.empty(); ++guard) {
                REQUIRE(guard < 200);
                std::vector<OutMessage> next;
                for (auto& m : to_replica) {
                    auto hr = replica.handle_message(wire(m.msg));
                    std::set<std::string> tables;
                    for (const auto& ev : hr.changes) tables.insert(ev.table);
                    for (auto& result : watch.notify(tables)) {
                        if (result.id == sub) told = result;
                        if (result.id == other) other_told = result;
                    }
                    for (auto& back : hr.messages) {
                        auto replies = view.handle_message(wire(back.msg));
                        next.insert(next.end(), replies.begin(), replies.end());
                    }
                }
                to_replica = std::move(next);
            }
        };
        std::string failure;
        try {
            std::vector<OutMessage> opening;
            for (auto& out : replica.converge()) {
                auto replies = view.handle_message(wire(out.msg));
                opening.insert(opening.end(), replies.begin(), replies.end());
            }
            exchange(std::move(opening));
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
        // Rows as a bag, unless the query orders them; and the names.
        auto agrees = [&](const std::string& query_sql, const std::optional<QueryResult>& said) {
            if (!said) return false;
            const auto now = query(rdb.db, query_sql);
            return now.columns == said->columns && same_answer(query_sql, now.rows, said->rows);
        };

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
                exchange(view.filter(master.flush()));
            }
            // The master's answer and the replica's, as they come: every
            // row as often, and in the order the query asks for.
            const auto there = query(mdb.db, sql).rows;
            const auto here = query(rdb.db, sql).rows;
            if (!agrees(sql, told)) {
                ++failures;
                CAPTURE(seed);
                CAPTURE(schema);
                CAPTURE(sql);
                CAPTURE(history);
                CAPTURE(show(here));
                CAPTURE(told ? show(sorted(told->rows)) : std::string("nothing"));
                CHECK_MESSAGE(false, "the scoped replica's subscriber was not told");
                break;
            }
            if (!agrees(other_sql, other_told)) {
                ++failures;
                CAPTURE(seed);
                CAPTURE(schema);
                CAPTURE(sql);
                CAPTURE(other_sql);
                CAPTURE(history);
                CAPTURE(show(sorted(query(rdb.db, other_sql).rows)));
                CAPTURE(other_told ? show(sorted(other_told->rows)) : std::string("nothing"));
                CHECK_MESSAGE(false, "the scoped replica's other subscriber was not told");
                break;
            }
            if (!same_answer(sql, there, here)) {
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
