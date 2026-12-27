// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0
//
// 🎯T168: a scope stated as a query, rows and columns alike. A query of an
// accepted shape (the ladder in docs/scoped-replication.md) gives a scope;
// any other is refused by name. The oracle throughout is SQL run on the
// master: a replica that holds a query's scope answers the query as the
// master does, holds no column the query does not read, and nothing of
// such a column crosses the wire. The last test seeds one fault for each
// rule and requires the checks here to notice it.
#include <doctest.h>
#include <sqlpipe.h>

#include <algorithm>
#include <clocale>
#include <cstdint>
#include <cstring>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <random>
#include <set>
#include <sqlite3.h>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <variant>
#include <vector>

using namespace sqlpipe;

// The library's test seam (dist/sqlpipe.cpp). Not in sqlpipe.h.
namespace sqlpipe::detail {
extern unsigned scope_faults;
}

namespace {

struct DB {
    sqlite3* db = nullptr;
    DB() { sqlite3_open(":memory:", &db); }
    DB(const DB&) = delete;
    DB& operator=(const DB&) = delete;
    ~DB() { if (db) sqlite3_close(db); }
    void exec(const std::string& sql) {
        char* err = nullptr;
        if (sqlite3_exec(db, sql.c_str(), nullptr, nullptr, &err) != SQLITE_OK) {
            std::string msg = err ? err : "error";
            sqlite3_free(err);
            throw std::runtime_error(msg + ": " + sql);
        }
    }
    // Every row of a query, one per line, each value with its type and
    // exactly: a real by its bits and a blob by its bytes, so that two
    // values print alike only when they are the same value.
    std::vector<std::string> rows(const std::string& sql) {
        static const char* hex = "0123456789abcdef";
        std::vector<std::string> out;
        for (const auto& row : query(db, sql).rows) {
            std::string line;
            for (const auto& v : row) {
                if (auto* i = std::get_if<std::int64_t>(&v)) {
                    line += "i" + std::to_string(*i);
                } else if (auto* d = std::get_if<double>(&v)) {
                    std::uint64_t bits;
                    std::memcpy(&bits, d, sizeof bits);
                    line += "r";
                    for (int shift = 60; shift >= 0; shift -= 4) line += hex[(bits >> shift) & 15];
                } else if (auto* s = std::get_if<std::string>(&v)) {
                    line += "t" + *s;
                } else if (auto* b = std::get_if<std::vector<std::uint8_t>>(&v)) {
                    line += "b";
                    for (auto byte : *b) {
                        line += hex[byte >> 4];
                        line += hex[byte & 15];
                    }
                } else {
                    line += "NULL";
                }
                line += '|';
            }
            out.push_back(std::move(line));
        }
        return out;
    }
    std::string dump(const std::string& sql) {
        std::string out;
        for (const auto& line : rows(sql)) out += line + "\n";
        return out;
    }
    std::int64_t count(const std::string& table, const std::string& where = "1") {
        auto r = query(db, "SELECT count(*) FROM " + table + " WHERE " + where);
        return std::get<std::int64_t>(r.rows[0][0]);
    }
    // The database as the bytes of its file.
    std::string bytes() {
        sqlite3_int64 n = 0;
        unsigned char* p = sqlite3_serialize(db, "main", &n, 0);
        std::string out(reinterpret_cast<const char*>(p), static_cast<std::size_t>(n));
        sqlite3_free(p);
        return out;
    }
    // A copy of `other`, to change without touching it.
    void copy_of(DB& other) {
        auto image = other.bytes();
        auto* p = static_cast<unsigned char*>(sqlite3_malloc64(image.size()));
        std::copy(image.begin(), image.end(), p);
        sqlite3_deserialize(db, "main", p, static_cast<sqlite3_int64>(image.size()),
                            static_cast<sqlite3_int64>(image.size()),
                            SQLITE_DESERIALIZE_FREEONCLOSE | SQLITE_DESERIALIZE_RESIZEABLE);
    }
};

// A master, one replica's view of it and the replica, with a record of
// everything that crossed from the master's side to the replica's.
struct Link {
    DB m, r;
    std::unique_ptr<Master> master;
    std::unique_ptr<MasterView> view;
    std::unique_ptr<Replica> replica;
    /// Every message sent to the replica: its wire bytes, and the
    /// changeset or patchset it carries as it is before compression.
    std::string crossed;
    /// Messages to the replica that carried a row or a delete.
    int carried_rows = 0;
    /// Refusals sent to the replica.
    std::vector<std::string> refusals;
    /// Every row sent to the replica to hold, as "table:rowid", and every
    /// row it was told is gone, as "-table:rowid".
    std::vector<std::string> sent;
    /// The changesets sent, with rows or without.
    int changesets = 0;
    /// The messages of the last flush(), as their wire bytes.
    std::vector<std::vector<std::uint8_t>> last_flush;
    /// Notices that asked the replica to converge.
    int resyncs = 0;
    /// Called once, when the replica's row hashes are about to reach the
    /// master: the middle of a round, after the buckets were compared.
    std::function<void()> mid_round;

    Link(const std::string& schema, const std::string& data, MasterViewConfig config = {}) {
        m.exec(schema);
        m.exec(data);
        r.exec(schema);
        master = std::make_unique<Master>(m.db);
        view = std::make_unique<MasterView>(*master, std::move(config));
        replica = std::make_unique<Replica>(r.db);
    }

    // The rows of a changeset or patchset, by table and key.
    void note_rows(const Changeset& data, const std::vector<TableDeletes>& deletes) {
        if (!data.empty()) {
            sqlite3_changeset_iter* it = nullptr;
            REQUIRE(sqlite3changeset_start(&it, static_cast<int>(data.size()),
                                           const_cast<void*>(static_cast<const void*>(data.data()))) ==
                    SQLITE_OK);
            while (sqlite3changeset_next(it) == SQLITE_ROW) {
                const char* table = nullptr;
                int ncol = 0, op = 0, indirect = 0;
                sqlite3changeset_op(it, &table, &ncol, &op, &indirect);
                unsigned char* is_pk = nullptr;
                int npk = 0;
                sqlite3changeset_pk(it, &is_pk, &npk);
                for (int c = 0; c < npk; ++c) {
                    if (!is_pk[c]) continue;
                    sqlite3_value* v = nullptr;
                    if (op == SQLITE_DELETE) sqlite3changeset_old(it, c, &v);
                    else sqlite3changeset_new(it, c, &v);
                    if (!v) sqlite3changeset_old(it, c, &v);
                    sent.push_back(std::string(op == SQLITE_DELETE ? "-" : "") + table + ":" +
                                   std::to_string(v ? sqlite3_value_int64(v) : -1));
                    break;
                }
            }
            sqlite3changeset_finalize(it);
        }
        for (const auto& t : deletes) {
            for (auto rid : t.rowids) sent.push_back("-" + t.table + ":" + std::to_string(rid));
        }
    }
    bool was_sent(const std::string& row) const {
        return std::find(sent.begin(), sent.end(), row) != sent.end();
    }
    // Whether the last flush's messages are `other`'s but for the
    // sequence number each changeset carries. "" when they are.
    std::string same_but_for_seq(const std::vector<std::vector<std::uint8_t>>& other) const {
        if (last_flush.size() != other.size()) return "the two flushes differ in their messages";
        for (std::size_t i = 0; i < other.size(); ++i) {
            auto mine = deserialize(last_flush[i]), theirs = deserialize(other[i]);
            auto* a = std::get_if<ChangesetMsg>(&mine);
            auto* b = std::get_if<ChangesetMsg>(&theirs);
            if (!a || !b) return "a flush sent something that is not a changeset";
            b->seq = a->seq;
            if (serialize(mine) != serialize(theirs)) {
                return "the two flushes differ beyond their sequence numbers";
            }
        }
        return "";
    }

    std::vector<OutMessage> to_replica(const Message& msg) {
        auto bytes = serialize(msg);
        crossed.append(bytes.begin(), bytes.end());
        auto raw = [&](const Changeset& data) { crossed.append(data.begin(), data.end()); };
        if (auto* cs = std::get_if<ChangesetMsg>(&msg)) {
            ++changesets;
            raw(cs->data);
            note_rows(cs->data, cs->deletes);
            if (!cs->data.empty() || !cs->deletes.empty()) ++carried_rows;
        } else if (auto* diff = std::get_if<DiffReadyMsg>(&msg)) {
            raw(diff->patchset);
            note_rows(diff->patchset, diff->deletes);
            if (!diff->patchset.empty() || !diff->deletes.empty()) ++carried_rows;
        } else if (auto* err = std::get_if<ErrorMsg>(&msg)) {
            if (err->code != ErrorCode::ResyncNeeded) refusals.push_back(err->detail);
            else ++resyncs;
        }
        return replica->handle_message(deserialize(bytes)).messages;
    }

    void pump(std::vector<OutMessage> to_master) {
        for (int guard = 0; !to_master.empty(); ++guard) {
            if (guard > 200) throw std::runtime_error("the round never ends");
            std::vector<OutMessage> next;
            for (auto& out : to_master) {
                if (mid_round && std::holds_alternative<RowHashesMsg>(out.msg)) {
                    std::exchange(mid_round, nullptr)();
                }
                for (auto& reply : view->handle_message(deserialize(serialize(out.msg)))) {
                    auto more = to_replica(reply.msg);
                    next.insert(next.end(), more.begin(), more.end());
                }
            }
            to_master = std::move(next);
        }
    }
    void converge() { pump(replica->converge()); }
    // The replica's share of what the master has written since the last
    // flush, and whatever that starts.
    void flush() {
        std::vector<OutMessage> back;
        last_flush.clear();
        for (auto& out : view->filter(master->flush())) {
            last_flush.push_back(serialize(out.msg));
            auto more = to_replica(out.msg);
            back.insert(back.end(), more.begin(), more.end());
        }
        pump(std::move(back));
    }
};

// A view's configuration with one of its four members given.
MasterViewConfig with_limit(Scope limit) {
    MasterViewConfig config;
    config.limit = std::move(limit);
    return config;
}
MasterViewConfig with_fixed(Scope fixed) {
    MasterViewConfig config;
    config.fixed = std::move(fixed);
    return config;
}
MasterViewConfig with_limit_queries(std::vector<std::string> queries) {
    MasterViewConfig config;
    config.limit_queries = std::move(queries);
    return config;
}
MasterViewConfig with_fixed_queries(std::vector<std::string> queries) {
    MasterViewConfig config;
    config.fixed_queries = std::move(queries);
    return config;
}

bool contains(const std::string& haystack, const std::string& needle) {
    return haystack.find(needle) != std::string::npos;
}

// ── The schema the rungs are tried on ──────────────────────────
//
// Every value of note, token and memo starts with ZQX, and no other value
// does: a ZQX on the wire or in the replica's file is one of those columns.

const char* kMarker = "ZQX";

const char* kSchema =
    "CREATE TABLE customers (id INTEGER PRIMARY KEY, name TEXT, region TEXT, tier INTEGER,"
    "                        note TEXT, token TEXT NOT NULL DEFAULT '');"
    "CREATE TABLE orders (id INTEGER PRIMARY KEY, customer_id INTEGER REFERENCES customers(id),"
    "                     total REAL, status TEXT, memo TEXT);"
    "CREATE TABLE items (id INTEGER PRIMARY KEY, order_id INTEGER REFERENCES orders(id),"
    "                    sku TEXT, qty INTEGER, memo TEXT);";

const std::map<std::string, std::vector<std::string>> kColumns = {
    {"customers", {"id", "name", "region", "tier", "note", "token"}},
    {"orders", {"id", "customer_id", "total", "status", "memo"}},
    {"items", {"id", "order_id", "sku", "qty", "memo"}},
};
bool is_marker(const std::string& column) {
    return column == "note" || column == "token" || column == "memo";
}

using Rng = std::mt19937;
int pick(Rng& rng, int n) { return static_cast<int>(rng() % static_cast<unsigned>(n)); }

std::string maybe(Rng& rng, const std::string& value) {
    return pick(rng, 5) == 0 ? "NULL" : value;
}
std::string text(const std::string& s) { return "'" + s + "'"; }
std::string region(Rng& rng) {
    static const char* names[] = {"EU", "US", "APAC"};
    return maybe(rng, text(names[pick(rng, 3)]));
}
std::string marker(Rng& rng) { return text(kMarker + std::to_string(rng() % 100000)); }

std::string customer_row(Rng& rng, int id) {
    return "(" + std::to_string(id) + ", " + maybe(rng, text("n" + std::to_string(id))) + ", " +
           region(rng) + ", " + maybe(rng, std::to_string(pick(rng, 4))) + ", " +
           maybe(rng, marker(rng)) + ", " + marker(rng) + ")";
}
std::string order_row(Rng& rng, int id) {
    static const char* status[] = {"open", "closed"};
    return "(" + std::to_string(id) + ", " + maybe(rng, std::to_string(1 + pick(rng, 16))) + ", " +
           maybe(rng, std::to_string(pick(rng, 20) - 5) + ".5") + ", " +
           maybe(rng, text(status[pick(rng, 2)])) + ", " + maybe(rng, marker(rng)) + ")";
}
std::string item_row(Rng& rng, int id) {
    static const char* sku[] = {"a", "b", "c"};
    return "(" + std::to_string(id) + ", " + maybe(rng, std::to_string(98 + pick(rng, 40))) +
           ", " + maybe(rng, text(sku[pick(rng, 3)])) + ", " +
           maybe(rng, std::to_string(pick(rng, 6) - 1)) + ", " + maybe(rng, marker(rng)) + ")";
}

std::string random_data(Rng& rng) {
    std::string sql;
    for (int id = 1; id <= 12; ++id) sql += "INSERT INTO customers VALUES " + customer_row(rng, id) + ";";
    for (int id = 100; id < 130; ++id) sql += "INSERT INTO orders VALUES " + order_row(rng, id) + ";";
    for (int id = 1000; id < 1040; ++id) sql += "INSERT INTO items VALUES " + item_row(rng, id) + ";";
    return sql;
}

// One write to the master: a row added, changed in any column, or gone.
std::string random_write(Rng& rng, int& next_id) {
    const int id = ++next_id;
    switch (pick(rng, 14)) {
    case 0: return "INSERT INTO customers VALUES " + customer_row(rng, 20 + id);
    case 1: return "INSERT INTO orders VALUES " + order_row(rng, 200 + id);
    case 2: return "INSERT INTO items VALUES " + item_row(rng, 2000 + id);
    case 3: return "UPDATE customers SET region = " + region(rng) + " WHERE id = " + std::to_string(1 + pick(rng, 12));
    case 4: return "UPDATE customers SET tier = " + maybe(rng, std::to_string(pick(rng, 4))) + " WHERE id = " + std::to_string(1 + pick(rng, 12));
    case 5: return "UPDATE customers SET note = " + marker(rng) + ", token = " + marker(rng) + " WHERE id = " + std::to_string(1 + pick(rng, 12));
    case 6: return "UPDATE orders SET customer_id = " + maybe(rng, std::to_string(1 + pick(rng, 16))) + " WHERE id = " + std::to_string(100 + pick(rng, 30));
    case 7: return "UPDATE orders SET total = " + maybe(rng, std::to_string(pick(rng, 20) - 5) + ".5") + ", status = 'open' WHERE id = " + std::to_string(100 + pick(rng, 30));
    case 8: return "UPDATE orders SET memo = " + marker(rng) + " WHERE id = " + std::to_string(100 + pick(rng, 30));
    case 9: return "UPDATE items SET order_id = " + maybe(rng, std::to_string(98 + pick(rng, 40))) + " WHERE id = " + std::to_string(1000 + pick(rng, 40));
    case 10: return "UPDATE items SET qty = " + maybe(rng, std::to_string(pick(rng, 6))) + ", memo = " + marker(rng) + " WHERE id = " + std::to_string(1000 + pick(rng, 40));
    case 11: return "DELETE FROM customers WHERE id = " + std::to_string(1 + pick(rng, 12));
    case 12: return "DELETE FROM orders WHERE id = " + std::to_string(100 + pick(rng, 30));
    default: return "DELETE FROM items WHERE id = " + std::to_string(1000 + pick(rng, 40));
    }
}

// ── Queries of each rung ───────────────────────────────────────

struct Query {
    std::string sql;
    std::map<std::string, std::set<std::string>> reads;  // table → columns
    bool ordered = false;
    /// Table → a query for the keys of the rows of it a replica must hold,
    /// and no others: the oracle's own statement of the scope, in SQL the
    /// master runs. For the table a join starts from that is the rows the
    /// query reads. For a table joined to by its key it is the rows the
    /// query would read with the tables that name it left out (the
    /// documented over-hold: a parent row no child names is still held).
    std::map<std::string, std::string> rows;
    /// The rule the query is to be refused by; empty when it is taken.
    std::string refused;
};

// A comparison a WHERE may make; @ stands for the table's qualifier.
struct Cond {
    const char* text;
    std::vector<const char*> columns;
};
const std::map<std::string, std::vector<Cond>> kConds = {
    {"customers",
     {{"@region = 'EU'", {"region"}},
      {"@region IN ('EU', 'US')", {"region"}},
      {"(@region = 'EU' OR @region = 'APAC')", {"region"}},
      {"@region IS NULL", {"region"}},
      {"@region <> 'US'", {"region"}},
      {"@region IS 'US'", {"region"}},
      {"@tier >= 2", {"tier"}},
      {"@tier BETWEEN 1 AND 2", {"tier"}},
      {"1 < @tier", {"tier"}},
      {"@tier IS 2", {"tier"}},
      {"@tier > -1", {"tier"}},
      {"@name IS NOT NULL", {"name"}},
      {"@id < 8", {"id"}},
      {"@id IN (2, 3, 5, 7, 11, 40)", {"id"}}}},
    {"orders",
     {{"@total > 5.5", {"total"}},
      {"@total >= -2.5", {"total"}},
      {"@total IN (-1.5, 0.5, 2.5, 7.5)", {"total"}},
      {"@total BETWEEN -3.5 AND +4.5", {"total"}},
      {"@total IS NULL", {"total"}},
      {"@status = 'open'", {"status"}},
      {"@status IN ('open', 'closed')", {"status"}},
      {"@customer_id = 3", {"customer_id"}},
      {"@customer_id IS NOT NULL", {"customer_id"}},
      {"@id >= 110", {"id"}}}},
    {"items",
     {{"@qty <= 3", {"qty"}},
      {"@qty IS NULL", {"qty"}},
      {"@qty <> -1", {"qty"}},
      {"@sku = 'a'", {"sku"}},
      {"@order_id IN (100, 101, 102, 110, 120)", {"order_id"}},
      {"@id > 1010", {"id"}}}},
};

std::string qualified(std::string cond, const std::string& qualifier) {
    for (std::size_t at; (at = cond.find('@')) != std::string::npos;) {
        cond.replace(at, 1, qualifier);
    }
    return cond;
}

// Some of a table's columns, never none. `markers`: note, token and memo
// may be among them.
std::vector<std::string> some_columns(Rng& rng, const std::string& table, bool markers) {
    std::vector<std::string> out;
    for (const auto& column : kColumns.at(table)) {
        if ((markers || !is_marker(column)) && pick(rng, 2)) out.push_back(column);
    }
    if (out.empty()) out.push_back(kColumns.at(table)[1]);
    return out;
}

// Rung 1: plain columns of one table, a WHERE of comparisons with literals.
Query rung_one(Rng& rng, bool markers) {
    static const char* tables[] = {"customers", "orders", "items"};
    Query q;
    const std::string table = tables[pick(rng, 3)];
    auto& reads = q.reads[table];
    std::string list, where;
    if (markers && pick(rng, 6) == 0) {
        list = "*";
        reads.insert(kColumns.at(table).begin(), kColumns.at(table).end());
    } else {
        for (const auto& column : some_columns(rng, table, markers)) {
            list += (list.empty() ? "" : ", ") + column;
            reads.insert(column);
        }
    }
    const auto& conds = kConds.at(table);
    for (int i = pick(rng, 4); i > 0; --i) {
        const auto& cond = conds[static_cast<std::size_t>(pick(rng, static_cast<int>(conds.size())))];
        where += (where.empty() ? "" : " AND ") + qualified(cond.text, "");
        reads.insert(cond.columns.begin(), cond.columns.end());
    }
    q.sql = "SELECT " + list + " FROM " + table;
    if (!where.empty()) q.sql += " WHERE " + where;
    q.rows[table] = "SELECT id FROM " + table + " WHERE " + (where.empty() ? "1" : where);
    if (pick(rng, 3) == 0) {
        const auto& by = kColumns.at(table)[1 + static_cast<std::size_t>(pick(rng, 3))];
        q.sql += " ORDER BY " + by + ", id";
        reads.insert(by);
        reads.insert("id");
        q.ordered = true;
    }
    return q;
}

// Rung 2: tables joined on a parent's key, by ON or in the WHERE.
Query rung_two(Rng& rng, bool markers) {
    struct Shape {
        /// The tables from the one the join starts from up through the
        /// keys it names: each names the key of the next.
        std::vector<const char*> chain;
        const char* from;
        const char* join;  // equalities for the WHERE; empty when FROM has them
    };
    static const std::map<std::string, std::string> alias = {
        {"customers", "c"}, {"orders", "o"}, {"items", "i"}};
    // How a table names the key of the one above it in a chain.
    static const std::map<std::string, std::pair<std::string, std::string>> names = {
        {"orders", {"customer_id", "o.customer_id = c.id"}},
        {"items", {"order_id", "i.order_id = o.id"}}};
    static const std::vector<Shape> shapes = {
        {{"orders", "customers"}, "orders o JOIN customers c ON o.customer_id = c.id", ""},
        {{"items", "orders"}, "items i INNER JOIN orders o ON i.order_id = o.id", ""},
        {{"items", "orders", "customers"},
         "items i JOIN orders o ON i.order_id = o.id JOIN customers c ON o.customer_id = c.id", ""},
        {{"orders", "customers"}, "orders o, customers c", "c.id = o.customer_id"},
        {{"items", "orders", "customers"},
         "customers c, orders o, items i", "o.customer_id = c.id AND i.order_id = o.id"},
        {{"orders", "customers"}, "orders o CROSS JOIN customers c ON o.customer_id = c.id", ""},
        {{"orders", "customers"}, "customers c JOIN orders o ON c.id = o.customer_id", ""},
        {{"items", "orders", "customers"},
         "customers c JOIN orders o ON c.id = o.customer_id, items i", "o.id = i.order_id"},
    };
    const auto& shape = shapes[static_cast<std::size_t>(pick(rng, static_cast<int>(shapes.size())))];
    Query q;
    std::string list, where = shape.join;
    std::map<std::string, std::string> own;  // table → its own comparisons
    // Comparisons go on the table the chain ends at, which the others
    // narrow by following it. One query in four may put them lower down,
    // and then it is one that must be refused.
    const bool below = pick(rng, 4) == 0;
    for (std::size_t k = 0; k < shape.chain.size(); ++k) {
        const std::string table = shape.chain[k];
        const std::string a = alias.at(table);
        auto& reads = q.reads[table];
        if (k + 1 < shape.chain.size()) reads.insert(names.at(table).first);
        if (k > 0) reads.insert("id");
        for (const auto& column : some_columns(rng, table, markers)) {
            if (pick(rng, 2)) continue;
            list += (list.empty() ? "" : ", ") + a + "." + column;
            reads.insert(column);
        }
        const auto& conds = kConds.at(table);
        const bool top = k + 1 == shape.chain.size();
        for (int i = top || below ? pick(rng, 3) : 0; i > 0; --i) {
            const auto& cond = conds[static_cast<std::size_t>(pick(rng, static_cast<int>(conds.size())))];
            const auto text = qualified(cond.text, a + ".");
            if (!top) q.refused = "narrowed-parents";
            where += (where.empty() ? "" : " AND ") + text;
            own[table] += " AND " + text;
            reads.insert(cond.columns.begin(), cond.columns.end());
        }
    }
    if (list.empty()) {
        const std::string first = shape.chain[0];
        list = alias.at(first) + ".id";
        q.reads[first].insert("id");
    }
    q.sql = "SELECT " + list + " FROM " + shape.from;
    if (!where.empty()) q.sql += " WHERE " + where;
    // A table's rows: the join of it and the tables above it, written here
    // with commas whatever the query's own spelling.
    for (std::size_t k = 0; k < shape.chain.size(); ++k) {
        std::string from, on = "1";
        for (std::size_t j = k; j < shape.chain.size(); ++j) {
            const std::string table = shape.chain[j];
            from += (from.empty() ? "" : ", ") + table + " " + alias.at(table);
            if (j + 1 < shape.chain.size()) on += " AND " + names.at(table).second;
            on += own[table];
        }
        const std::string table = shape.chain[k];
        q.rows[table] = "SELECT " + alias.at(table) + ".id FROM " + from + " WHERE " + on;
    }
    return q;
}

// The ladder, a rung to a row: its number, its name in the documentation
// and a maker of queries of that shape. A new rung adds a row, and the
// property below then holds it to the master.
struct Rung {
    int number;
    const char* name;
    Query (*make)(Rng&, bool markers);
};
const Rung kQueryRungs[] = {
    {1, "single table", rung_one},
    {2, "key joins", rung_two},
};

// What a view limited to kLimit lets a replica see of the master: a copy
// with the rows outside the limit gone and the columns outside it as the
// replica holds them.
MasterViewConfig limit_config() {
    Scope limit;
    limit.where("customers", {{"region", ScopeOp::In, {std::string("EU"), std::string("US")}}});
    limit.where("orders", {}, {{"customer_id", "customers"}});
    limit.where("items", {}, {{"order_id", "orders"}});
    limit.project("customers", {"name", "region", "tier"});
    limit.project("orders", {"customer_id", "total", "status"});
    limit.project("items", {"order_id", "sku", "qty"});
    return with_limit(std::move(limit));
}
void limit_copy(DB& master, DB& out) {
    out.copy_of(master);
    out.exec("DELETE FROM customers WHERE region IS NULL OR region NOT IN ('EU', 'US');"
             "DELETE FROM orders WHERE customer_id IS NULL OR"
             "  customer_id NOT IN (SELECT id FROM customers);"
             "DELETE FROM items WHERE order_id IS NULL OR order_id NOT IN (SELECT id FROM orders);"
             "UPDATE customers SET note = NULL, token = '';"
             "UPDATE orders SET memo = NULL; UPDATE items SET memo = NULL;");
}

// Whether the replica holds exactly `q`'s scope and answers `q` as the
// master does. Exactly, per table: the rows the oracle's own SQL selects
// on the master (Query::rows) and no others; of those rows the columns the
// query reads, value for value; and in every other column what a replica
// holds of a column it was not sent. And nothing of a column left out
// crossed the wire or is in the replica's file. "" when all of it holds;
// otherwise what did not.
std::string holds(Link& link, const Query& q, bool limited) {
    DB seen;
    if (limited) limit_copy(link.m, seen);
    DB& truth = limited ? seen : link.m;
    bool reads_marker = false;
    for (const auto& [table, columns] : kColumns) {
        auto read = q.reads.find(table);
        if (read == q.reads.end()) {
            if (link.r.count(table) != 0) return "the replica holds rows of " + table;
            continue;
        }
        std::string list;
        for (const auto& column : columns) {
            const bool held = column == "id" || read->second.contains(column);
            reads_marker = reads_marker || (held && is_marker(column));
            list += (list.empty() ? "" : ", ") +
                    (held ? column : column == "token" ? std::string("''") : std::string("NULL"));
        }
        const auto expected = truth.rows("SELECT " + list + " FROM " + table + " WHERE id IN (" +
                                         q.rows.at(table) + ") ORDER BY id");
        const auto got = link.r.rows("SELECT * FROM " + table + " ORDER BY id");
        if (expected != got) {
            return "the replica's rows of " + table + " are not the scope's: " +
                   std::to_string(got.size()) + " held for " + std::to_string(expected.size());
        }
    }
    auto expected = truth.rows(q.sql), got = link.r.rows(q.sql);
    if (!q.ordered) {
        std::sort(expected.begin(), expected.end());
        std::sort(got.begin(), got.end());
    }
    if (expected != got) {
        return "the replica answers differently: " + std::to_string(got.size()) + " rows for " +
               std::to_string(expected.size());
    }
    if (!reads_marker || limited) {
        if (contains(link.crossed, kMarker)) return "a column left out crossed the wire";
        if (contains(link.r.bytes(), kMarker)) return "a column left out is in the replica's file";
    }
    if (!link.refusals.empty()) return "refused: " + link.refusals[0];
    return "";
}

// One seeded run of a rung: the scope of a query, converged, then kept up
// through writes of every kind, then converged again, which must find
// nothing to send. "" when the replica held to the master throughout.
std::string run_rung(const Rung& rung, unsigned seed, bool limited) {
    Rng rng(seed * 7919u + static_cast<unsigned>(rung.number) * 104729u + (limited ? 1 : 0));
    const Query q = rung.make(rng, !limited && pick(rng, 4) == 0);
    try {
        Link link(kSchema, random_data(rng), limited ? limit_config() : MasterViewConfig{});
        if (!q.refused.empty()) {
            try {
                link.replica->set_query_scope({q.sql});
            } catch (const Error& e) {
                if (contains(e.what(), "[" + q.refused + "]")) return "";
                throw;
            }
            return "taken, though it would hold rows it does not read: " + q.sql;
        }
        link.replica->set_query_scope({q.sql});
        link.converge();
        if (auto bad = holds(link, q, limited); !bad.empty()) return bad + " [converge] " + q.sql;
        int next_id = 0;
        for (int round = 0; round < 3; ++round) {
            for (int i = 0; i < 5; ++i) link.m.exec(random_write(rng, next_id));
            link.flush();
            if (auto bad = holds(link, q, limited); !bad.empty()) return bad + " [live] " + q.sql;
        }
        const int before = link.carried_rows;
        link.converge();
        if (link.carried_rows != before) return "a second converge sent rows: " + q.sql;
        if (auto bad = holds(link, q, limited); !bad.empty()) return bad + " [settled] " + q.sql;
    } catch (const std::exception& e) {
        return std::string(e.what()) + ": " + q.sql;
    }
    return "";
}

std::string run_rungs(unsigned seeds, bool limited) {
    for (const auto& rung : kQueryRungs) {
        for (unsigned seed = 0; seed < seeds; ++seed) {
            if (auto bad = run_rung(rung, seed, limited); !bad.empty()) {
                return std::string("rung ") + std::to_string(rung.number) + " (" + rung.name +
                       "), seed " + std::to_string(seed) + ": " + bad;
            }
        }
    }
    return "";
}

// ── A table with every kind of column a projection may leave out ──

const char* kWide =
    "CREATE TABLE jobs (id INTEGER PRIMARY KEY, state TEXT, owner TEXT, secret TEXT,"
    "                   token TEXT NOT NULL DEFAULT '',"
    "                   kind TEXT NOT NULL DEFAULT 'std',"
    "                   tries INTEGER NOT NULL DEFAULT '7',"
    "                   weight REAL NOT NULL DEFAULT 1);"
    "CREATE TABLE runs (id INTEGER PRIMARY KEY, job_id INTEGER REFERENCES jobs(id),"
    "                   log TEXT);";
const char* kWideData =
    "INSERT INTO jobs VALUES (1, 'done', 'ann', 'ZQX-one', 'ZQX-t1', 'ZQX-k1', 3, 2.5),"
    "                        (2, 'running', 'bob', 'ZQX-two', 'ZQX-t2', 'ZQX-k2', 4, 3.5),"
    "                        (3, 'done', 'ann', NULL, 'ZQX-t3', 'ZQX-k3', 5, 4.5);"
    "INSERT INTO runs VALUES (10, 1, 'ZQX-log1'), (11, 2, 'ZQX-log2'), (12, 3, 'ZQX-log3');";
// What a replica holds of jobs when it is sent id, state and owner alone.
const char* kWideSeen = "SELECT id, state, owner, NULL, '', 'std', 7, 1.0 FROM jobs";

// A projection given as a scope: the replica's rows are the master's
// projected rows, converge agrees on them, a write to a column left out
// sends nothing, and no byte of such a column crosses.
std::string projection_holds() {
    try {
        Link link(kWide, kWideData);
        Scope scope;
        scope.whole("jobs").project("jobs", {"state", "owner"});
        link.replica->set_scope(scope);
        link.converge();
        auto same = [&](const char* when) -> std::string {
            if (link.r.dump("SELECT * FROM jobs ORDER BY id") !=
                link.m.dump(std::string(kWideSeen) + " ORDER BY id")) {
                return std::string("the replica's rows are not the projected rows ") + when;
            }
            if (contains(link.crossed, kMarker)) return std::string("a column left out crossed ") + when;
            if (contains(link.r.bytes(), kMarker)) return std::string("a column left out is held ") + when;
            return "";
        };
        if (auto bad = same("after converge"); !bad.empty()) return bad;
        int sent = link.carried_rows;
        link.converge();
        if (link.carried_rows != sent) return "converge does not agree on projected rows";
        // A write to columns left out is no change to this replica. What
        // it is sent for that flush is what it is sent for any flush that
        // touches none of its rows: the same messages, the same bytes but
        // for the sequence number. (That a flush happened does show: every
        // replica is sent one message a flush, to keep its sequence.)
        link.m.exec("UPDATE runs SET log = 'elsewhere' WHERE id = 10");
        link.flush();
        const auto unrelated = link.last_flush;
        const auto rows_before = link.sent.size();
        link.m.exec("UPDATE jobs SET secret = 'ZQX-new', token = 'ZQX-t9', tries = 9 WHERE id = 1");
        link.flush();
        if (link.carried_rows != sent || link.sent.size() != rows_before) {
            return "a write to a column left out was sent";
        }
        if (link.last_flush.size() != unrelated.size()) {
            return "a write to a column left out is told apart by its messages";
        }
        if (auto bad = link.same_but_for_seq(unrelated); !bad.empty()) return bad;
        if (auto bad = same("after a hidden write"); !bad.empty()) return bad;
        // A write to a column held arrives, with the others still left out.
        link.m.exec("UPDATE jobs SET state = 'failed', secret = 'ZQX-x' WHERE id = 2;"
                    "INSERT INTO jobs VALUES (4, 'queued', 'cy', 'ZQX-four', 'ZQX-t4', 'ZQX-k4', 1, 9.5);"
                    "DELETE FROM jobs WHERE id = 3");
        link.flush();
        if (link.carried_rows == sent) return "a write to a column held was not sent";
        if (auto bad = same("after live writes"); !bad.empty()) return bad;
        sent = link.carried_rows;
        link.converge();
        if (link.carried_rows != sent) return "converge does not agree after live writes";
    } catch (const std::exception& e) {
        return e.what();
    }
    return "";
}

// A master-imposed limit holds against whatever the replica asks, columns
// included.
std::string limit_holds() {
    try {
        Scope limit;
        limit.where("jobs", {{"owner", ScopeOp::Eq, {std::string("ann")}}});
        limit.project("jobs", {"state"});
        // Asking for every column of every row gets the limit's.
        {
            Link link(kWide, kWideData, with_limit(limit));
            link.replica->set_query_scope({"SELECT * FROM jobs"});
            link.converge();
            if (link.r.dump("SELECT * FROM jobs ORDER BY id") !=
                link.m.dump("SELECT id, state, NULL, NULL, '', 'std', 7, 1.0 FROM jobs "
                            "WHERE owner = 'ann' ORDER BY id")) {
                return "a request for every column got more or less than the limit's";
            }
            if (contains(link.crossed, kMarker)) return "a column the limit leaves out crossed";
            link.m.exec("UPDATE jobs SET secret = 'ZQX-s', state = 'held' WHERE id = 1");
            link.flush();
            if (contains(link.crossed, kMarker)) return "a column the limit leaves out crossed live";
            if (link.r.count("jobs", "state = 'held'") != 1) return "a live write inside the limit was lost";
        }
        // Rows cannot be picked by a column the limit withholds: which
        // rows came back would say what the column holds.
        for (const char* probe : {"SELECT id FROM jobs WHERE secret = 'ZQX-one'",
                                  "SELECT id FROM jobs WHERE secret IS NULL",
                                  "SELECT id, state FROM jobs WHERE owner = 'ann'"}) {
            Link link(kWide, kWideData, with_limit(limit));
            link.replica->set_query_scope({probe});
            link.converge();
            if (link.refusals.empty() ||
                !contains(link.refusals[0], "a column the view does not grant")) {
                return std::string("a comparison on a withheld column was answered: ") + probe;
            }
            if (link.r.count("jobs") != 0) return std::string("rows came back for: ") + probe;
        }
        // Nor by following one.
        {
            Scope runs = limit;
            runs.whole("runs").project("runs", {"log"});
            Link link(kWide, kWideData, with_limit(runs));
            Scope ask;
            ask.whole("jobs");
            ask.where("runs", {}, {{"job_id", "jobs"}});
            link.replica->set_scope(ask);
            link.converge();
            if (link.refusals.empty()) return "a follow on a withheld column was answered";
        }
    } catch (const std::exception& e) {
        return e.what();
    }
    return "";
}

// ── Refusals ────────────────────────────────────────────────────

struct Refused {
    const char* sql;
    const char* rule;
    const char* construct;  // a part of what the refusal names
};
const Refused kRefused[] = {
    // one-select
    {"SELECT id FROM jobs UNION SELECT id FROM runs", "one-select", "compound"},
    {"SELECT DISTINCT state FROM jobs", "one-select", "DISTINCT"},
    {"SELECT state FROM jobs GROUP BY state", "one-select", "GROUP BY"},
    {"WITH j AS (SELECT * FROM jobs) SELECT id FROM j", "one-select", "WITH"},
    {"SELECT id FROM (SELECT * FROM jobs)", "one-select", "subquery in FROM"},
    {"SELECT id FROM jobs; DROP TABLE jobs", "one-select", "second statement"},
    {"SELECT id FROM jobs; SELECT id FROM runs", "one-select", "second statement"},
    {"DELETE FROM jobs", "one-select", "not one SELECT"},
    {"DROP TABLE jobs", "one-select", "not one SELECT"},
    {"UPDATE jobs SET state = 'x'", "one-select", "not one SELECT"},
    {"INSERT INTO jobs (id) VALUES (99)", "one-select", "not one SELECT"},
    {"PRAGMA writable_schema = 1", "one-select", ""},
    {"ATTACH ':memory:' AS other", "one-select", ""},
    // Nothing is prepared for a text that is not one SELECT of the shape,
    // so what SQLite would say of it is never asked.
    {"SELECT missing FROM nowhere", "stored-tables", "nowhere"},
    {"SELEC id FROM jobs", "one-select", "does not read as one SELECT"},
    {"", "", ""},
    // Statements SQLite carries out as it prepares them, first or after a
    // `;`: refused from the text, with the connection as it was.
    {"PRAGMA reverse_unordered_selects = ON", "one-select", ""},
    {"SELECT id FROM jobs; PRAGMA reverse_unordered_selects = ON", "one-select", "second statement"},
    {"SELECT id FROM jobs;;; /* */ PRAGMA foreign_keys = ON -- x", "one-select", "second statement"},
    {"PRAGMA foreign_keys = ON", "one-select", ""},
    {"PRAGMA case_sensitive_like = ON", "one-select", ""},
    {"DETACH scratchpad", "one-select", ""},
    // stored-tables
    {"SELECT id FROM done_jobs", "stored-tables", "view"},
    {"SELECT name FROM sqlite_master", "", ""},
    {"SELECT a.id FROM jobs a JOIN jobs b ON a.id = b.id", "stored-tables", "twice"},
    {"SELECT id FROM temp.scratch", "stored-tables", "another database"},
    {"SELECT value FROM json_each('[1]')", "", ""},
    {"SELECT 1", "stored-tables", "no FROM"},
    // plain-columns
    {"SELECT count(*) FROM jobs", "plain-columns", "function"},
    {"SELECT id + 1 FROM jobs", "plain-columns", "operator"},
    {"SELECT lower(state) FROM jobs", "plain-columns", "function"},
    {"SELECT (SELECT max(id) FROM runs) FROM jobs", "plain-columns", "subquery"},
    {"SELECT CASE WHEN id > 1 THEN state END FROM jobs", "plain-columns", "CASE"},
    {"SELECT rowid FROM jobs", "", ""},
    // literal-comparisons
    {"SELECT id FROM jobs WHERE lower(state) = 'done'", "literal-comparisons", "function"},
    {"SELECT id FROM jobs WHERE state LIKE 'd%'", "literal-comparisons", ""},
    {"SELECT id FROM jobs WHERE id + 1 = 2", "literal-comparisons", ""},
    {"SELECT id FROM jobs WHERE id IN (SELECT job_id FROM runs)", "literal-comparisons", "IN"},
    {"SELECT id FROM jobs WHERE EXISTS (SELECT 1 FROM runs)", "literal-comparisons", "EXISTS"},
    {"SELECT id FROM jobs WHERE state = 'done' OR owner = 'ann'", "literal-comparisons", "OR"},
    {"SELECT id FROM jobs WHERE NOT (state = 'done')", "literal-comparisons", ""},
    {"SELECT id FROM jobs WHERE state NOT IN ('done', 'failed')", "literal-comparisons", ""},
    {"SELECT id FROM jobs WHERE state IS NOT 'done'", "literal-comparisons", ""},
    {"SELECT id FROM jobs WHERE state = owner", "literal-comparisons", ""},
    {"SELECT id FROM jobs WHERE state = 'done' COLLATE NOCASE", "literal-comparisons", ""},
    {"SELECT id FROM jobs WHERE random() > 0", "literal-comparisons", ""},
    {"SELECT id FROM jobs WHERE id NOT BETWEEN 1 AND 2", "literal-comparisons", ""},
    {"SELECT id FROM jobs WHERE id < 2 OR id > 5", "literal-comparisons", "OR"},
    {"SELECT id FROM jobs WHERE id = 1 OR id IS NULL", "literal-comparisons", "OR"},
    {"SELECT id FROM jobs WHERE id = - -1", "literal-comparisons", ""},
    // literals-only
    {"SELECT id FROM jobs WHERE state = ?", "literals-only", "parameter"},
    {"SELECT id FROM jobs WHERE state = :state", "literals-only", "parameter"},
    // key-joins
    {"SELECT j.id FROM jobs j LEFT JOIN runs r ON r.job_id = j.id", "key-joins", "outer"},
    {"SELECT j.id FROM jobs j JOIN runs r USING (id)", "key-joins", "USING"},
    {"SELECT j.id FROM jobs j NATURAL JOIN runs r", "key-joins", ""},
    {"SELECT j.id FROM jobs j JOIN runs r ON r.log = j.state", "key-joins", "runs.log"},
    {"SELECT j.id FROM jobs j, runs r", "key-joins", "no equality"},
    {"SELECT j.id FROM jobs j JOIN runs r ON r.job_id > j.id", "key-joins", ""},
    // Two columns set equal to one key, by one table or by two; a cycle.
    {"SELECT r.id FROM runs r JOIN jobs j ON r.job_id = j.id AND r.other = j.id", "key-joins",
     "second column"},
    {"SELECT r.id FROM runs r, jobs j WHERE r.job_id = j.id AND r.other = j.id", "key-joins",
     "second column"},
    {"SELECT r.id FROM runs r JOIN jobs j ON r.job_id = j.id JOIN marks k ON k.job_id = j.id",
     "key-joins", "second column"},
    {"SELECT r.id FROM runs r JOIN jobs j ON r.job_id = j.id AND j.tries = r.id", "key-joins",
     "back to it"},
    // narrowed-parents
    {"SELECT j.state FROM runs r JOIN jobs j ON r.job_id = j.id WHERE r.id = 10",
     "narrowed-parents", "runs.id"},
    {"SELECT j.state FROM runs r JOIN jobs j ON r.job_id = j.id WHERE r.job_id = 1",
     "narrowed-parents", "runs.job_id"},
    {"SELECT j.state FROM runs r, jobs j WHERE r.job_id = j.id AND j.owner = 'ann' "
     "AND r.id > 10", "narrowed-parents", "runs.id"},
    // keyed-tables
    {"SELECT name FROM loose", "keyed-tables", "no INTEGER PRIMARY KEY"},
    {"SELECT name FROM lettered", "keyed-tables", "no INTEGER PRIMARY KEY"},
    // total-order and no-limit
    {"SELECT id FROM jobs ORDER BY state", "total-order", "ORDER BY"},
    {"SELECT r.id FROM runs r JOIN jobs j ON r.job_id = j.id ORDER BY r.id", "total-order",
     "over a join"},
    {"SELECT id FROM jobs ORDER BY id LIMIT 1", "no-limit", "LIMIT"},
    {"SELECT id FROM jobs LIMIT 1", "", "LIMIT"},
    // as-sqlite-reads
    {"SELECT label FROM tagged", "", ""},
    // injection through names and literals: read as names and literals
    {"SELECT id FROM jobs WHERE state = 'x''; DROP TABLE jobs; --' OR 1 = 1", "literal-comparisons", ""},
    {"SELECT \"id\"\"; DROP TABLE jobs; --\" FROM jobs", "", ""},
    {"SELECT id FROM jobs -- ; DROP TABLE jobs\n; DELETE FROM runs", "one-select", "second statement"},
    {"SELECT id FROM jobs /* */ WHERE 1 = 1 OR state = 'done'", "", ""},
    {"SELECT id FROM \"jobs\" WHERE (((((((((id = 1 OR 1)))))))))", "", ""},
};

// The connection's own state, which a statement can change without
// touching a row or the schema: the settings a PRAGMA writes, and the
// databases attached.
std::string connection_state(DB& db) {
    std::string out;
    for (const char* pragma : {"reverse_unordered_selects", "foreign_keys", "writable_schema",
                               "recursive_triggers", "query_only", "defer_foreign_keys",
                               "ignore_check_constraints", "legacy_alter_table",
                               "trusted_schema", "cell_size_check", "read_uncommitted",
                               "synchronous", "cache_size", "automatic_index", "temp_store",
                               "user_version", "application_id", "database_list"}) {
        out += std::string(pragma) + "=" + db.dump(std::string("PRAGMA ") + pragma) + ";";
    }
    // case_sensitive_like has no reader: what LIKE does is its state.
    out += "like=" + db.dump("SELECT 'a' LIKE 'A'");
    return out;
}

// Every query of kRefused is refused with ScopeRefused, by the rule and
// naming the construct, and none of them does anything to the database
// or to the connection.
std::string refusals_hold() {
    DB db;
    try {
        db.exec(kWide);
        db.exec(kWideData);
        db.exec("CREATE VIEW done_jobs AS SELECT * FROM jobs WHERE state = 'done';"
                "CREATE TEMP TABLE scratch (id INTEGER PRIMARY KEY);"
                "ATTACH ':memory:' AS scratchpad;"
                "ALTER TABLE runs ADD COLUMN other INTEGER;"
                "CREATE TABLE marks (id INTEGER PRIMARY KEY, job_id INTEGER);"
                "CREATE TABLE loose (name TEXT);"
                "CREATE TABLE lettered (code TEXT PRIMARY KEY, name TEXT);"
                "CREATE TABLE tagged (id INTEGER PRIMARY KEY, tag TEXT,"
                "                     label TEXT GENERATED ALWAYS AS (tag || '!') VIRTUAL);");
        const auto schema = db.dump("SELECT type, name, sql FROM sqlite_master ORDER BY name");
        const auto jobs = db.dump("SELECT * FROM jobs ORDER BY id");
        const auto runs = db.dump("SELECT * FROM runs ORDER BY id");
        const auto connection = connection_state(db);
        for (const auto& r : kRefused) {
            try {
                (void)query_scope(db.db, r.sql);
                return std::string("accepted: ") + r.sql;
            } catch (const Error& e) {
                const std::string what = e.what();
                if (e.code() != ErrorCode::ScopeRefused) {
                    return std::string("not a ScopeRefused (") + what + "): " + r.sql;
                }
                if (what.rfind("query scope refused [", 0) != 0 ||
                    (*r.rule && !contains(what, std::string("[") + r.rule + "]")) ||
                    !contains(what, r.construct)) {
                    return "refused as \"" + what + "\", wanted [" + r.rule + "] naming \"" +
                           r.construct + "\": " + r.sql;
                }
            }
            if (db.dump("SELECT type, name, sql FROM sqlite_master ORDER BY name") != schema ||
                db.dump("SELECT * FROM jobs ORDER BY id") != jobs ||
                db.dump("SELECT * FROM runs ORDER BY id") != runs) {
                return std::string("changed the database: ") + r.sql;
            }
            if (connection_state(db) != connection) {
                return std::string("changed the connection: ") + r.sql;
            }
        }
        // An IN list longer than a scope may carry.
        std::string list;
        for (int i = 0; i < 65537; ++i) list += (i ? "," : "") + std::to_string(i);
        try {
            (void)query_scope(db.db, "SELECT id FROM jobs WHERE id IN (" + list + ")");
            return "accepted an IN list no message carries";
        } catch (const Error& e) {
            if (e.code() != ErrorCode::ScopeRefused) return std::string("long IN list: ") + e.what();
        }
    } catch (const std::exception& e) {
        return std::string("threw: ") + e.what();
    }
    return "";
}

// scope_union of two scopes on one table holds the rows of either and the
// columns of both (it widens, and says so), so each query is still
// answered as on the master.
std::string union_holds() {
    try {
        Link link(kWide, kWideData);
        const std::string one = "SELECT state FROM jobs WHERE owner = 'ann'";
        const std::string two = "SELECT id, tries FROM jobs WHERE state = 'running'";
        link.replica->set_scope(scope_union(query_scope(link.r.db, one), query_scope(link.r.db, two)));
        link.converge();
        for (const auto& q : {one, two}) {
            if (link.r.dump(q) != link.m.dump(q)) return "the union does not answer " + q;
        }
        if (link.r.count("jobs", "secret IS NOT NULL OR token <> ''") != 0) {
            return "the union holds a column neither query reads";
        }
    } catch (const std::exception& e) {
        return e.what();
    }
    return "";
}

// ── The rule: no compiled scope, nothing sent ───────────────────
//
// The cases below were each reproduced against the code before the rule
// (Astra review, 2026-12-27). Those that a seeded fault can take back are
// functions, so the last test can show the check notices.

const char* kTenants =
    "CREATE TABLE docs (id INTEGER PRIMARY KEY, tenant TEXT, title TEXT, secret TEXT);";
const char* kTenantData =
    "INSERT INTO docs VALUES (1, 'a', 'one', 'ZQX-1'), (2, 'a', 'two', 'ZQX-2'),"
    "                        (3, 'b', 'three', 'ZQX-3');";

// A request the view refuses leaves the replica with the scope it was
// last granted: not the limit, and not the whole database.
std::string refused_request_keeps_grant(bool limited) {
    try {
        MasterViewConfig config;
        if (limited) {
            Scope limit;
            limit.whole("docs").project("docs", {"tenant", "title"});
            config.limit = std::move(limit);
        }
        Link link(kTenants, kTenantData, std::move(config));
        Scope mine;
        mine.where("docs", {{"tenant", ScopeOp::Eq, {std::string("a")}}})
            .project("docs", {"tenant", "title"});
        link.replica->set_scope(mine);
        link.converge();
        if (link.r.count("docs") != 2) return "the first scope was not granted";
        // A request this database cannot answer.
        Scope bad;
        bad.where("docs", {{"no_such_column", ScopeOp::Eq, {std::string("x")}}});
        link.replica->set_scope(bad);
        link.converge();
        if (link.refusals.empty()) return "the bad request was not refused";
        // Writes inside the limit, and outside the scope last granted.
        link.sent.clear();
        link.m.exec("INSERT INTO docs VALUES (4, 'b', 'four', 'ZQX-4');"
                    "INSERT INTO docs VALUES (5, 'a', 'five', 'ZQX-5')");
        link.flush();
        if (link.was_sent("docs:4")) return "a row outside the granted scope crossed after a refusal";
        if (!link.was_sent("docs:5")) return "a row inside the granted scope was not sent";
        if (contains(link.crossed, kMarker)) return "a column left out crossed after a refusal";
    } catch (const std::exception& e) {
        return e.what();
    }
    return "";
}

const char* kFamily =
    "CREATE TABLE parent (id INTEGER PRIMARY KEY, region TEXT);"
    "CREATE TABLE child (id INTEGER PRIMARY KEY, pid INTEGER, v TEXT);";
const char* kFamilyData =
    "INSERT INTO parent VALUES (1, 'EU'), (2, 'US');"
    "INSERT INTO child VALUES (10, 1, 'eu-child'), (11, 2, 'us-child');";
const char* kFamilyQuery =
    "SELECT c.v FROM child c JOIN parent p ON c.pid = p.id WHERE p.region = 'EU'";
// After this the query no longer says what it said: `p.id` is a new, plain
// column, and the key it was written for has another name.
const char* kFamilyRekey =
    "ALTER TABLE parent RENAME COLUMN id TO old_id; ALTER TABLE parent ADD COLUMN id INTEGER";

// A view whose queries the new schema refuses sends nothing more by the
// scope they gave under the old one, and tells its replica.
std::string stale_scope_is_suspended(bool as_limit) {
    try {
        Link link(kFamily, kFamilyData, as_limit ? with_limit_queries({kFamilyQuery})
                                                 : with_fixed_queries({kFamilyQuery}));
        link.converge();
        if (link.r.count("child") != 1) return "the scope was not granted";
        link.m.exec(kFamilyRekey);
        link.sent.clear();
        // A child of the EU parent by the old key: under the old follow on
        // rowid it is in scope, and by the query as it now reads it is not.
        link.m.exec("INSERT INTO child VALUES (12, 1, 'ZQX-new-child')");
        const auto share = link.view->filter(link.master->flush());
        bool told = false;
        for (const auto& out : share) {
            const auto bytes = serialize(out.msg);
            link.crossed.append(bytes.begin(), bytes.end());
            if (auto* cs = std::get_if<ChangesetMsg>(&out.msg)) {
                link.crossed.append(cs->data.begin(), cs->data.end());
                link.note_rows(cs->data, cs->deletes);
            }
            if (auto* e = std::get_if<ErrorMsg>(&out.msg)) told = told || e->round == 0;
        }
        if (link.was_sent("child:12") || contains(link.crossed, kMarker)) {
            return "a row crossed under a scope the new schema refuses";
        }
        if (!told) return "the replica was not told that its scope is suspended";
    } catch (const std::exception& e) {
        return e.what();
    }
    return "";
}

const char* kChain =
    "CREATE TABLE a (id INTEGER PRIMARY KEY, live INTEGER, note TEXT);"
    "CREATE TABLE b (id INTEGER PRIMARY KEY, a_id INTEGER, note TEXT);"
    "CREATE TABLE c (id INTEGER PRIMARY KEY, b_id INTEGER, note TEXT);";
const char* kChainData =
    "INSERT INTO a VALUES (1, 1, 'a1'), (2, 1, 'a2');"
    "INSERT INTO b VALUES (10, 1, 'b10'), (20, 2, 'b20');"
    "INSERT INTO c VALUES (100, 10, 'c100'), (200, 20, 'c200');";
Scope chain_scope() {
    Scope scope;
    scope.where("a", {{"live", ScopeOp::Eq, {std::int64_t{1}}}});
    scope.where("b", {}, {{"a_id", "a"}});
    scope.where("c", {}, {{"b_id", "b"}});
    return scope;
}
std::string chain_state(DB& db) {
    return db.dump("SELECT 'a', id, note FROM a WHERE live = 1 UNION ALL "
                   "SELECT 'b', id, note FROM b WHERE a_id IN (SELECT id FROM a WHERE live = 1) "
                   "UNION ALL SELECT 'c', id, note FROM c WHERE b_id IN "
                   "(SELECT id FROM b WHERE a_id IN (SELECT id FROM a WHERE live = 1)) "
                   "ORDER BY 1, 2");
}
std::string chain_held(DB& db) {
    return db.dump("SELECT 'a', id, note FROM a UNION ALL SELECT 'b', id, note FROM b "
                   "UNION ALL SELECT 'c', id, note FROM c ORDER BY 1, 2");
}

// A row at the top of a chain leaves the scope, and comes back, in the
// same flush as a write to the row between it and the leaf. The leaf goes
// and comes back with them, live and when the writes land mid-round.
std::string chain_follows(bool mid_round) {
    try {
        Link link(kChain, kChainData);
        link.replica->set_scope(chain_scope());
        link.converge();
        if (chain_held(link.r) != chain_state(link.m)) return "the chain did not converge";
        const char* steps[] = {
            // a1 leaves; b10, between a1 and c100, is written too.
            "UPDATE a SET live = 0 WHERE id = 1; UPDATE b SET note = 'b10-x' WHERE id = 10",
            // a1 comes back; b10 is written again.
            "UPDATE a SET live = 1 WHERE id = 1; UPDATE b SET note = 'b10-y' WHERE id = 10",
        };
        for (const char* step : steps) {
            if (mid_round) {
                // Something for the round to find, so that it asks for row
                // hashes; the step lands after the buckets were compared.
                link.m.exec("UPDATE a SET note = note || '+' WHERE id = 2");
                link.mid_round = [&] { link.m.exec(step); };
                link.converge();
                if (link.mid_round) return "the round asked for no row hashes";
                // The flush that follows carries the same writes; nothing
                // it says may undo what the diff said.
                link.flush();
            } else {
                link.m.exec(step);
                link.flush();
            }
            if (chain_held(link.r) != chain_state(link.m)) {
                return std::string("the leaf did not follow its grandparent after: ") + step;
            }
        }
    } catch (const std::exception& e) {
        return e.what();
    }
    return "";
}

// A child that names no parent, or one that is not there, is not in a
// join and is not held, whether or not the parent has a comparison.
std::string join_is_exact() {
    try {
        const char* data =
            "INSERT INTO parent VALUES (1, 'EU'), (2, 'US');"
            "INSERT INTO child VALUES (10, 1, 'joined'), (11, NULL, 'ZQX-null'),"
            "                         (12, 99, 'ZQX-dangling'), (13, 2, 'joined-too');";
        const std::string q = "SELECT c.v FROM child c JOIN parent p ON c.pid = p.id";
        const std::string truth = "SELECT c.id FROM child c JOIN parent p ON c.pid = p.id ORDER BY c.id";
        Link link(kFamily, data);
        link.replica->set_query_scope({q});
        link.converge();
        if (!link.refusals.empty()) return link.refusals[0];
        if (link.r.dump("SELECT id FROM child ORDER BY id") != "i10|\ni13|\n") {
            return "a child that is not in the join is held";
        }
        if (contains(link.crossed, kMarker)) return "a child that is not in the join crossed";
        // Live: a child gains a parent that then goes, one loses its
        // parent, a parent goes, and children arrive with and without one.
        link.m.exec("UPDATE child SET pid = 2, v = 'ZQX-joined-and-gone' WHERE id = 11;"
                    "UPDATE child SET pid = NULL, v = 'ZQX-unjoined' WHERE id = 10;"
                    "DELETE FROM parent WHERE id = 2;"
                    "INSERT INTO child VALUES (14, 98, 'ZQX-dangling-too'), (15, 1, 'joined-live')");
        link.flush();
        if (link.r.dump("SELECT id FROM child ORDER BY id") != link.m.dump(truth)) {
            return "after writes the replica's children are not the join's";
        }
        if (link.r.count("child") != 1) return "the join is not the one child expected";
        if (contains(link.crossed, kMarker)) return "a child that left the join crossed";
    } catch (const std::exception& e) {
        return e.what();
    }
    return "";
}

// ── A join narrowed below a table it joins to ───────────────────
//
// A follow runs from a child up to its parent, so a comparison on the
// child does not narrow the parent: the replica held every document's
// title under a query that read bob's (review, 2026-12-27).

const char* kShared =
    "CREATE TABLE documents (id INTEGER PRIMARY KEY, title TEXT, body TEXT);"
    "CREATE TABLE shares (id INTEGER PRIMARY KEY, doc_id INTEGER, user TEXT);";
const char* kSharedData =
    "INSERT INTO documents VALUES (1, 'bobs', 'b1'), (2, 'ZQX-alices', 'b2'),"
    "                             (3, 'ZQX-nobodys', 'b3');"
    "INSERT INTO shares VALUES (10, 1, 'bob'), (11, 2, 'alice');";
const char* kThree =
    "CREATE TABLE a (id INTEGER PRIMARY KEY, x TEXT);"
    "CREATE TABLE b (id INTEGER PRIMARY KEY, aid INTEGER, y TEXT);"
    "CREATE TABLE c (id INTEGER PRIMARY KEY, bid INTEGER, z TEXT);";
const char* kThreeData =
    "INSERT INTO a VALUES (1, 'a1'), (2, 'ZQX-a2');"
    "INSERT INTO b VALUES (1, 1, 'b1'), (2, 2, 'ZQX-b2'), (3, 2, 'ZQX-b3');"
    "INSERT INTO c VALUES (1, 1, 'keep'), (2, 3, 'other');";

// "" when `q` is refused by narrowed-parents wherever a query states a
// scope; otherwise what a replica under it as a limit came to hold.
std::string narrowed_below_is_refused(const char* schema, const char* data, const std::string& q) {
    try {
        Link link(schema, data);
        auto refused = [](const std::function<void()>& state) -> std::string {
            try {
                state();
            } catch (const Error& e) {
                if (e.code() == ErrorCode::ScopeRefused && contains(e.what(), "[narrowed-parents]")) {
                    return "";
                }
                return e.what();
            }
            return "taken";
        };
        if (refused([&] { (void)query_scope(link.m.db, q); }) == "taken") {
            Link held(schema, data, with_limit_queries({q}));
            held.converge();
            return contains(held.crossed, kMarker)
                       ? "taken, and rows the query does not read crossed: " + q
                       : "taken: " + q;
        }
        for (const auto& bad :
             {refused([&] { (void)query_scope(link.m.db, q); }),
              refused([&] { MasterView view(*link.master, with_limit_queries({q})); }),
              refused([&] { MasterView view(*link.master, with_fixed_queries({q})); }),
              refused([&] { link.replica->set_query_scope({q}); })}) {
            if (!bad.empty()) return bad + ": " + q;
        }
    } catch (const std::exception& e) {
        return e.what();
    }
    return "";
}

std::string parents_are_not_over_held() {
    const std::pair<const char*, const char*> shared = {kShared, kSharedData};
    const std::pair<const char*, const char*> three = {kThree, kThreeData};
    const std::vector<std::pair<std::pair<const char*, const char*>, const char*>> cases = {
        // Narrowed on the child alone, on three tables at the bottom alone,
        // on both but for a comparison of the child's own, and in the middle.
        {shared, "SELECT d.title, s.user FROM documents d JOIN shares s ON s.doc_id = d.id "
                 "WHERE s.user = 'bob'"},
        {shared, "SELECT d.title, s.user FROM documents d JOIN shares s ON s.doc_id = d.id "
                 "WHERE d.body <> 'b9' AND s.user = 'bob'"},
        {three, "SELECT a.x, b.y, c.z FROM a JOIN b ON b.aid = a.id JOIN c ON c.bid = b.id "
                "WHERE c.z = 'keep'"},
        {three, "SELECT a.x, b.y, c.z FROM a JOIN b ON b.aid = a.id JOIN c ON c.bid = b.id "
                "WHERE b.y = 'b1'"},
        // Two parents of one child: a comparison on either leaves the other
        // held whole.
        {three, "SELECT a.x, b.y, c.z FROM c JOIN b ON c.bid = b.id JOIN a ON c.id = a.id "
                "WHERE b.y = 'b1'"},
    };
    for (const auto& [db, q] : cases) {
        if (auto bad = narrowed_below_is_refused(db.first, db.second, q); !bad.empty()) return bad;
    }
    return "";
}

// ── Two connections' rounds ─────────────────────────────────────

const char* kOwned = "CREATE TABLE t (id INTEGER PRIMARY KEY, owner TEXT, v TEXT);";
const char* kOwnedData =
    "INSERT INTO t VALUES (1, 'a', 'a-one'), (2, 'a', 'a-two'), (3, 'b', 'b-one');";

Scope owned_by(const std::string& who) {
    Scope scope;
    scope.where("t", {{"owner", ScopeOp::Eq, {who}}});
    return scope;
}

Message over_the_wire(const Message& msg) { return deserialize(serialize(msg)); }

// Whether any of the messages carries a row or a delete.
bool carries_rows(const std::vector<OutMessage>& out) {
    return std::ranges::any_of(out, [](const OutMessage& om) {
        if (auto* d = std::get_if<DiffReadyMsg>(&om.msg)) {
            return !d->patchset.empty() || !d->deletes.empty();
        }
        if (auto* c = std::get_if<ChangesetMsg>(&om.msg)) {
            return !c->data.empty() || !c->deletes.empty();
        }
        return false;
    });
}

bool is_refusal(const std::vector<OutMessage>& out) {
    if (out.size() != 1) return false;
    auto* e = std::get_if<ErrorMsg>(&out[0].msg);
    return e && e->code == ErrorCode::ProtocolError;
}

// One replica of kOwned behind its own view of a shared master, delivering
// a message at a time so that rounds can be interleaved.
struct Seat {
    DB r;
    std::unique_ptr<MasterView> view;
    std::unique_ptr<Replica> replica;
    std::vector<Message> to_master;

    Seat(Master& master, MasterViewConfig config, std::uint32_t version = kProtocolVersion) {
        r.exec(kOwned);
        view = std::make_unique<MasterView>(master, std::move(config));
        ReplicaConfig rc;
        rc.protocol_version = version;
        replica = std::make_unique<Replica>(r.db, rc);
    }
    void take(const std::vector<OutMessage>& out) {
        for (const auto& om : out) to_master.push_back(over_the_wire(om.msg));
    }
    void start() { take(replica->converge()); }
    void receive(const std::vector<OutMessage>& replies) {
        for (const auto& reply : replies) {
            take(replica->handle_message(over_the_wire(reply.msg)).messages);
        }
    }
    void step() {
        const Message next = to_master.front();
        to_master.erase(to_master.begin());
        receive(view->handle_message(next));
    }
    void run() {
        for (int guard = 0; !to_master.empty(); ++guard) {
            if (guard > 100) throw std::runtime_error("the round never ends");
            step();
        }
    }
    // Opens a round and stops with its row hashes ready to be sent.
    RowHashesMsg open_round() {
        start();
        step();
        if (to_master.size() != 1) throw std::runtime_error("the round asked for no row hashes");
        return std::get<RowHashesMsg>(to_master.front());
    }
    std::string held() { return r.dump("SELECT id, owner, v FROM t ORDER BY id"); }
};

std::string rows_of_owner(DB& m, const std::string& who) {
    return m.dump("SELECT id, owner, v FROM t WHERE owner = '" + who + "' ORDER BY id");
}

// Two replicas behind two views, their rounds delivered in a seeded order,
// converging twice with writes between: each holds its own rows and no
// others. At protocol 7 every round's id is 0.
std::string rounds_stay_apart() {
    for (std::uint32_t version : {kBaseProtocolVersion, kProtocolVersion}) {
        for (unsigned seed = 0; seed < 40; ++seed) {
            Rng rng(seed);
            const std::string at = " (version " + std::to_string(version) + ", seed " +
                                   std::to_string(seed) + ")";
            try {
                DB m;
                m.exec(kOwned);
                m.exec(kOwnedData);
                Master master(m.db);
                Seat a(master, with_limit(owned_by("a")), version);
                Seat b(master, with_limit(owned_by("b")), version);
                Seat* seats[] = {&a, &b};
                for (int pass = 0; pass < 2; ++pass) {
                    // One of the two may start late, and on the second pass
                    // may find that nothing differs.
                    const int first = pick(rng, 2);
                    seats[first]->start();
                    bool other_started = false;
                    for (int guard = 0;; ++guard) {
                        if (guard > 100) return "the rounds never end" + at;
                        Seat* second = seats[1 - first];
                        if (!other_started && (seats[first]->to_master.empty() || pick(rng, 2))) {
                            second->start();
                            other_started = true;
                        }
                        std::vector<Seat*> ready;
                        for (Seat* s : seats) {
                            if (!s->to_master.empty()) ready.push_back(s);
                        }
                        if (ready.empty()) break;
                        ready[static_cast<std::size_t>(pick(rng, static_cast<int>(ready.size())))]->step();
                    }
                    if (a.held() != rows_of_owner(m, "a")) return "a does not hold its own rows" + at;
                    if (b.held() != rows_of_owner(m, "b")) return "b does not hold its own rows" + at;
                    m.exec("UPDATE t SET v = v || '!' WHERE owner = 'a';"
                           "INSERT OR IGNORE INTO t VALUES (" + std::to_string(4 + pick(rng, 3)) +
                           ", 'a', 'new')");
                    if (pick(rng, 2)) m.exec("UPDATE t SET v = v || '?' WHERE owner = 'b'");
                }
            } catch (const std::exception& e) {
                return e.what() + at;
            }
        }
    }
    return "";
}

}  // namespace

// ── The ladder ──────────────────────────────────────────────────

TEST_CASE("query scopes: every rung of the ladder answers as the master does") {
    // SQLPIPE_SCOPE_SEEDS sets how many seeded runs each rung gets.
    unsigned seeds = 120;
    if (const char* env = std::getenv("SQLPIPE_SCOPE_SEEDS")) seeds = static_cast<unsigned>(std::atoi(env));
    for (const auto& rung : kQueryRungs) {
        CAPTURE(rung.number);
        CAPTURE(rung.name);
        for (unsigned seed = 0; seed < seeds; ++seed) {
            CAPTURE(seed);
            CHECK(run_rung(rung, seed, false) == "");
        }
    }
}

TEST_CASE("query scopes: under a master's limit a replica answers as the limited master does") {
    unsigned seeds = 80;
    if (const char* env = std::getenv("SQLPIPE_SCOPE_SEEDS")) seeds = static_cast<unsigned>(std::atoi(env));
    for (const auto& rung : kQueryRungs) {
        CAPTURE(rung.number);
        for (unsigned seed = 0; seed < seeds; ++seed) {
            CAPTURE(seed);
            CHECK(run_rung(rung, seed, true) == "");
        }
    }
}

TEST_CASE("query scopes: the scope a query states") {
    DB db;
    db.exec(kSchema);
    // Rung 1: the WHERE's comparisons, and the columns the query reads.
    CHECK(scope_to_json(query_scope(
              db.db, "SELECT name FROM customers WHERE region = 'EU' AND tier >= 2")) ==
          R"({"tables":[{"any_of":[{"follows":[],"terms":[)"
          R"({"column":"tier","op":">=","values":[2]},)"
          R"({"column":"region","op":"=","values":["EU"]}]}],)"
          R"("columns":["name","region","tier"],"table":"customers"}]})");
    // Rung 2: a table joined to a narrowed parent's key follows it.
    const auto joined = query_scope(
        db.db, "SELECT o.total FROM orders o JOIN customers c ON o.customer_id = c.id "
               "WHERE c.region = 'EU'");
    REQUIRE(joined.tables.size() == 2);
    for (const auto& t : joined.tables) {
        REQUIRE(t.any_of.size() == 1);
        REQUIRE(t.columns);
        if (t.table == "orders") {
            REQUIRE(t.any_of[0].follows.size() == 1);
            CHECK(t.any_of[0].follows[0].column == "customer_id");
            CHECK(t.any_of[0].follows[0].parent == "customers");
            CHECK(*t.columns == std::vector<std::string>{"customer_id", "total"});
        } else {
            CHECK(t.table == "customers");
            CHECK(t.any_of[0].terms.size() == 1);
            CHECK(*t.columns == std::vector<std::string>{"id", "region"});
        }
    }
    // No queries hold nothing.
    CHECK(query_scope(db.db, std::vector<std::string>{}).tables.empty());
}

// ── Projection ──────────────────────────────────────────────────

TEST_CASE("query scopes: a projection's columns are all that cross, and converge agrees on them") {
    CHECK(projection_holds() == "");
}

TEST_CASE("query scopes: a column left out needs a value the replica can hold") {
    const char* schema =
        "CREATE TABLE t (id INTEGER PRIMARY KEY, a TEXT, must TEXT NOT NULL,"
        "                made TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,"
        "                dice INTEGER NOT NULL DEFAULT (random()),"
        "                twice TEXT GENERATED ALWAYS AS (a || a) VIRTUAL)";
    auto refused = [&](std::vector<std::string> columns) {
        Link link(schema, "INSERT INTO t (id, a, must) VALUES (1, 'x', 'y')");
        Scope scope;
        scope.whole("t").project("t", std::move(columns));
        link.replica->set_scope(scope);
        link.converge();
        if (link.refusals.empty()) return std::string();
        CHECK(link.r.count("t") == 0);
        return link.refusals[0];
    };
    // NOT NULL with no default, a default that is the clock's, one that is
    // random: none is a value the master could say the replica holds.
    CHECK(contains(refused({"a", "made", "dice"}), "t.must, which is NOT NULL"));
    CHECK(contains(refused({"a", "must", "dice"}), "t.made, which is NOT NULL"));
    CHECK(contains(refused({"a", "must", "made"}), "t.dice, which is NOT NULL"));
    // A generated column is the replica's own arithmetic over what it holds.
    CHECK(contains(refused({"a", "must", "made", "dice", "twice"}), "generated column"));
    CHECK(contains(refused({"a", "must", "made", "dice", "nope"}), "does not have"));
    CHECK(contains(refused({"a\"; DROP TABLE t; --", "must", "made", "dice"}), "does not have"));
    CHECK(refused({"a", "must", "made", "dice"}).empty());
    // The server's own scope is refused when the view is made.
    Link link(schema, "");
    Scope fixed;
    fixed.whole("t").project("t", {"a"});
    CHECK_THROWS_AS(MasterView(*link.master, with_fixed(fixed)), Error);
}

TEST_CASE("query scopes: the key is always held, and a foreign key left out is NULL") {
    Link link(kWide, kWideData);
    link.r.exec("PRAGMA foreign_keys = ON");
    Scope scope;
    scope.whole("jobs").project("jobs", {});
    scope.whole("runs").project("runs", {"log"});
    link.replica->set_scope(scope);
    link.converge();
    CHECK(link.refusals.empty());
    // No column asked for: the rows are there by their key.
    CHECK(link.r.dump("SELECT id FROM jobs ORDER BY id") == "i1|\ni2|\ni3|\n");
    CHECK(link.r.count("jobs", "state IS NOT NULL OR owner IS NOT NULL") == 0);
    // runs.job_id is left out: NULL, which refers to nothing and breaks no
    // foreign key, with the check on.
    CHECK(link.r.dump("SELECT id, job_id, log FROM runs ORDER BY id") ==
          link.m.dump("SELECT id, NULL, log FROM runs ORDER BY id"));
    link.m.exec("INSERT INTO runs VALUES (13, 2, 'more'); DELETE FROM jobs WHERE id = 3");
    link.flush();
    CHECK(link.refusals.empty());
    CHECK(link.r.count("runs") == 4);
    CHECK(link.r.count("jobs") == 2);
    // A follow reads the column on the master, where it is, though the
    // replica does not hold it.
    Scope follows;
    follows.where("jobs", {{"owner", ScopeOp::Eq, {std::string("bob")}}}).project("jobs", {});
    follows.where("runs", {}, {{"job_id", "jobs"}}).project("runs", {"log"});
    link.replica->set_scope(follows);
    link.converge();
    CHECK(link.r.dump("SELECT id, job_id FROM runs ORDER BY id") == "i11|NULL|\ni13|NULL|\n");
}

// ── Who bounds whom ─────────────────────────────────────────────

TEST_CASE("query scopes: a master's limit bounds a replica's query, columns included") {
    CHECK(limit_holds() == "");
}

TEST_CASE("query scopes: a view's scope given as queries") {
    const std::vector<std::string> done{"SELECT id, state FROM jobs WHERE state = 'done'"};
    // Fixed: the replica's own request is ignored.
    {
        Link link(kWide, kWideData, with_fixed_queries(done));
        link.replica->set_query_scope({"SELECT * FROM jobs", "SELECT * FROM runs"});
        link.converge();
        CHECK(link.r.dump("SELECT * FROM jobs ORDER BY id") ==
              link.m.dump("SELECT id, state, NULL, NULL, '', 'std', 7, 1.0 FROM jobs "
                          "WHERE state = 'done' ORDER BY id"));
        CHECK(link.r.count("runs") == 0);
        CHECK_FALSE(contains(link.crossed, kMarker));
    }
    // Limit: the replica chooses inside it.
    {
        Link link(kWide, kWideData, with_limit_queries(done));
        link.replica->set_query_scope({"SELECT state FROM jobs WHERE id = 1"});
        link.converge();
        CHECK(link.r.dump("SELECT id, state, owner FROM jobs") == "i1|tdone|NULL|\n");
    }
    // A query that gives no scope is refused when the view is made.
    Link link(kWide, kWideData);
    try {
        MasterView view(*link.master, with_fixed_queries({"SELECT count(*) FROM jobs"}));
        FAIL("accepted");
    } catch (const Error& e) {
        CHECK(e.code() == ErrorCode::ScopeRefused);
        CHECK(contains(e.what(), "[plain-columns]"));
    }
    // A scope and its queries: one or the other.
    Scope whole;
    whole.whole("jobs");
    try {
        auto both = with_fixed_queries(done);
        both.fixed = whole;
        MasterView view(*link.master, both);
        FAIL("accepted");
    } catch (const Error& e) {
        CHECK(e.code() == ErrorCode::InvalidState);
    }
    // A table the master does not replicate.
    link.m.exec("CREATE TABLE _sqlpipe_private (id INTEGER PRIMARY KEY)");
    CHECK_THROWS_AS(MasterView(*link.master, with_fixed_queries({"SELECT id FROM _sqlpipe_private"})), Error);
}

TEST_CASE("query scopes: a view's queries are read again when the schema changes") {
    Link link(kWide, kWideData, with_fixed_queries({"SELECT * FROM runs"}));
    link.converge();
    CHECK(link.r.count("runs") == 3);
    // `*` is the columns as they are: a column added later is one of them.
    link.m.exec("ALTER TABLE runs ADD COLUMN exit_code INTEGER");
    link.r.exec("ALTER TABLE runs ADD COLUMN exit_code INTEGER");
    link.m.exec("UPDATE runs SET exit_code = 3 WHERE id = 10");
    link.flush();
    link.converge();
    CHECK(link.r.dump("SELECT id, exit_code FROM runs ORDER BY id") ==
          link.m.dump("SELECT id, exit_code FROM runs ORDER BY id"));
}

// ── Refusals ────────────────────────────────────────────────────

TEST_CASE("query scopes: a query of another shape is refused by name, and runs nothing") {
    CHECK(refusals_hold() == "");
}

TEST_CASE("query scopes: a refused query changes nothing on a replica") {
    Link link(kWide, kWideData);
    link.replica->set_query_scope({"SELECT state FROM jobs WHERE id = 1"});
    const auto before =
        scope_to_json(query_scope(link.r.db, "SELECT state FROM jobs WHERE id = 1"));
    link.converge();
    REQUIRE(link.replica->scope());
    CHECK(scope_to_json(*link.replica->scope()) == before);
    for (const char* sql : {"SELECT count(*) FROM jobs", "SELECT id FROM jobs LIMIT 1",
                            "SELECT id FROM nowhere"}) {
        try {
            link.replica->set_query_scope({"SELECT id FROM runs", sql});
            FAIL("accepted");
        } catch (const Error& e) {
            CHECK(e.code() == ErrorCode::ScopeRefused);
        }
    }
    link.converge();
    CHECK(scope_to_json(*link.replica->scope()) == before);
    CHECK(link.r.count("runs") == 0);
    CHECK(link.r.count("jobs") == 1);
    // set_scope_queries, the older call, still widens what it cannot narrow.
    link.replica->set_scope_queries({"SELECT count(*) FROM jobs"});
    link.converge();
    CHECK(link.r.count("jobs") == 3);
}

TEST_CASE("query scopes: scope_union holds the rows of either and the columns of both") {
    CHECK(union_holds() == "");
}

// ── Wire and JSON ───────────────────────────────────────────────

TEST_CASE("query scopes: a projection on the wire and as JSON") {
    Scope scope;
    scope.where("jobs", {{"state", ScopeOp::Eq, {std::string("done")}}}).project("jobs", {"state", "owner"});
    scope.whole("runs");
    scope.whole("notes").project("notes", {});
    BucketHashesMsg msg{{}, -1, kProtocolVersion, {1, 3}, 7, scope};
    const auto bytes = serialize(Message{msg});
    const auto back = std::get<BucketHashesMsg>(deserialize(bytes));
    REQUIRE(back.scope);
    REQUIRE(back.scope->tables.size() == 3);
    CHECK(*back.scope->tables[0].columns == std::vector<std::string>{"state", "owner"});
    CHECK_FALSE(back.scope->tables[1].columns);
    REQUIRE(back.scope->tables[2].columns);
    CHECK(back.scope->tables[2].columns->empty());
    CHECK(serialize(Message{back}) == bytes);
    CHECK(scope_to_json(scope_from_json(scope_to_json(scope))) == scope_to_json(scope));
    CHECK(scope_from_json(scope_to_json(scope)).tables[2].columns->empty());

    // A scope with no projection is the bytes it always was: the form a
    // master that predates projections reads.
    Scope plain;
    plain.whole("runs");
    const auto old_form = serialize(Message{BucketHashesMsg{{}, -1, kProtocolVersion, {1, 3}, 7, plain}});
    const auto new_form = serialize(Message{BucketHashesMsg{{}, -1, kProtocolVersion, {1, 3}, 7, scope}});
    // The byte after everything a round with no scope carries says which
    // form of scope follows.
    const std::size_t form_at =
        serialize(Message{BucketHashesMsg{{}, -1, kProtocolVersion, {1, 3}, 7, {}}}).size();
    CHECK(old_form.at(form_at) == 1);
    CHECK(new_form.at(form_at) == 2);

    // Bytes from the other side: a flag that is neither, a count the
    // message cannot hold, a message cut anywhere.
    auto bad = bytes;
    bad.back() = 9;  // the last table's count of columns
    CHECK_THROWS_AS(deserialize(bad), Error);
    for (std::size_t cut = form_at; cut < bytes.size(); ++cut) {
        std::vector<std::uint8_t> part(bytes.begin(), bytes.begin() + static_cast<std::ptrdiff_t>(cut));
        const auto len = static_cast<std::uint32_t>(part.size() - 4);
        for (int i = 0; i < 4; ++i) part[static_cast<std::size_t>(i)] = static_cast<std::uint8_t>(len >> (8 * i));
        if (cut == form_at) continue;  // cut before the form: a round with no scope
        CHECK_THROWS_AS(deserialize(part), Error);
    }
    CHECK_THROWS_AS(scope_from_json(R"({"tables":[{"table":"t","any_of":[],"columns":"a"}]})"), Error);
    CHECK_THROWS_AS(scope_from_json(R"({"tables":[{"table":"t","any_of":[],"columns":[1]}]})"), Error);
}

// ── The rule: no compiled scope, nothing sent ───────────────────

TEST_CASE("query scopes: a table is one table however its name is spelled") {
    // `whole("T")` and `project("t", ...)` were two tables: the projection
    // named nothing, and T crossed with every column.
    const char* schema = "CREATE TABLE T (id INTEGER PRIMARY KEY, v TEXT, secret TEXT)";
    const char* data = "INSERT INTO T VALUES (1, 'shown', 'ZQX-hidden')";
    {
        Scope limit;
        limit.whole("T").project("t", {"v"});
        REQUIRE(limit.tables.size() == 1);
        Link link(schema, data, with_limit(limit));
        link.converge();
        CHECK(link.r.dump("SELECT id, v, secret FROM T") == "i1|tshown|NULL|\n");
        CHECK_FALSE(contains(link.crossed, kMarker));
    }
    // The builders agree with each other in any spelling.
    Scope scope;
    scope.whole("T").where("t", {{"v", ScopeOp::Eq, {std::string("x")}}}).whole("T");
    REQUIRE(scope.tables.size() == 1);
    CHECK(scope.tables[0].any_of.size() == 3);
    // A projection of a table the scope does not list is refused, not dropped.
    CHECK_THROWS_AS(scope.project("u", {"v"}), Error);
    CHECK_THROWS_AS(Scope{}.project("T", {"v"}), Error);
    // A scope built by hand (or read from JSON) that lists a table twice
    // and says two things of its columns is refused: an entry with no
    // projection beside one with is not "every column".
    Scope twice;
    twice.tables.push_back({"T", {ScopeClause{}}, {}});
    twice.tables.push_back({"t", {ScopeClause{}}, std::vector<std::string>{"v"}});
    {
        Link link(schema, data);
        CHECK_THROWS_AS(MasterView(*link.master, with_limit(twice)), Error);
        link.replica->set_scope(twice);
        link.converge();
        REQUIRE_FALSE(link.refusals.empty());
        CHECK(contains(link.refusals[0], "more than once with different columns"));
        CHECK(link.r.count("T") == 0);
        CHECK_FALSE(contains(link.crossed, kMarker));
    }
    // Columns too: a term, a follow and a projection in another case.
    {
        Scope ask;
        ask.where("t", {{"V", ScopeOp::Eq, {std::string("shown")}}}).project("T", {"V"});
        Link link(schema, data);
        link.replica->set_scope(ask);
        link.converge();
        CHECK(link.refusals.empty());
        CHECK(link.r.dump("SELECT id, v, secret FROM T") == "i1|tshown|NULL|\n");
        CHECK_FALSE(contains(link.crossed, kMarker));
    }
}

TEST_CASE("query scopes: a real is written the same in every locale") {
    // Under a locale that writes 1,25 for 1.25, `x IN (1.25)` became
    // `x IN (1,25)`, the rows x = 1 and x = 25, and a default of 1.25 for a
    // column left out became two expressions.
    const std::string before = std::setlocale(LC_ALL, nullptr);
    const char* found = nullptr;
    for (const char* name : {"de_DE.UTF-8", "de_DE", "fr_FR.UTF-8", "fr_FR", "de_DE.utf8",
                             "fr_FR.utf8", "nl_NL.UTF-8", "es_ES.UTF-8", "it_IT.UTF-8"}) {
        if (std::setlocale(LC_ALL, name) && *std::localeconv()->decimal_point == ',') {
            found = name;
            break;
        }
    }
    struct Restore {
        std::string name;
        ~Restore() { std::setlocale(LC_ALL, name.c_str()); }
    } restore{before};
    if (!found) {
        std::setlocale(LC_ALL, before.c_str());
        WARN_MESSAGE(false, "no locale with a decimal comma is installed: the locale half of "
                            "this test did not run");
    }
    const char* schema =
        "CREATE TABLE m (id INTEGER PRIMARY KEY, x REAL, y TEXT,"
        "                w REAL NOT NULL DEFAULT 1.25, z REAL NOT NULL DEFAULT 1e-7)";
    const char* data =
        "INSERT INTO m VALUES (1, 1.25, 'want', 9.5, 9.5), (2, 1, 'ZQX-one', 9.5, 9.5),"
        "                     (3, 25, 'ZQX-twentyfive', 9.5, 9.5), (4, 0.1, 'tenth', 9.5, 9.5),"
        "                     (5, 12345678.900000001, 'long', 9.5, 9.5)";
    Link link(schema, data);
    Scope scope;
    scope.where("m", {{"x", ScopeOp::In, {1.25, 0.1, 12345678.900000001}}}).project("m", {"x", "y"});
    link.replica->set_scope(scope);
    link.converge();
    CHECK(link.refusals.empty());
    CHECK(link.r.dump("SELECT id, x, y, w, z FROM m ORDER BY id") ==
          link.m.dump("SELECT id, x, y, 1.25, 1e-7 FROM m WHERE id IN (1, 4, 5) ORDER BY id"));
    CHECK_FALSE(contains(link.crossed, kMarker));
    // And live, and as a query's literal.
    link.m.exec("INSERT INTO m VALUES (6, 1, 'ZQX-live', 9.5, 9.5), (7, 1.25, 'live', 9.5, 9.5)");
    link.flush();
    CHECK(link.r.count("m") == 4);
    CHECK_FALSE(contains(link.crossed, kMarker));
    Link asked(schema, data);
    asked.replica->set_query_scope({"SELECT y FROM m WHERE x IN (1.25, 0.1) AND x > -0.5"});
    asked.converge();
    CHECK(asked.refusals.empty());
    CHECK(asked.r.dump("SELECT id, y FROM m ORDER BY id") == "i1|twant|\ni4|ttenth|\n");
    CHECK_FALSE(contains(asked.crossed, kMarker));
}

TEST_CASE("query scopes: a refused request leaves the scope last granted") {
    CHECK(refused_request_keeps_grant(true) == "");
    CHECK(refused_request_keeps_grant(false) == "");
}

TEST_CASE("query scopes: a view sends no rows before it has granted a scope") {
    Scope limit;
    limit.whole("docs").project("docs", {"tenant", "title"});
    for (const bool limited : {true, false}) {
        CAPTURE(limited);
        Link link(kTenants, kTenantData, limited ? with_limit(limit) : MasterViewConfig{});
        // The replica has said nothing yet: a flush is not its to see.
        link.m.exec("INSERT INTO docs VALUES (4, 'a', 'early', 'ZQX-early')");
        link.flush();
        CHECK(link.changesets == 0);
        CHECK(link.sent.empty());
        CHECK_FALSE(contains(link.crossed, "early"));
        // Nor after a first request that is refused.
        Scope bad;
        bad.whole("no_such_table");
        link.replica->set_scope(bad);
        link.converge();
        CHECK_FALSE(link.refusals.empty());
        link.m.exec("INSERT INTO docs VALUES (5, 'a', 'still-early', 'ZQX-still')");
        link.flush();
        CHECK(link.changesets == 0);
        CHECK(link.sent.empty());
        CHECK_FALSE(contains(link.crossed, "early"));
        // The first round taken grants, and then the flushes are sent.
        Scope mine;
        mine.where("docs", {{"tenant", ScopeOp::Eq, {std::string("a")}}})
            .project("docs", {"tenant", "title"});
        link.replica->set_scope(mine);
        link.converge();
        CHECK(link.r.count("docs") == 4);
        link.m.exec("INSERT INTO docs VALUES (6, 'a', 'granted', 'ZQX-6')");
        link.flush();
        CHECK(link.was_sent("docs:6"));
        CHECK_FALSE(contains(link.crossed, kMarker));
    }
}

TEST_CASE("query scopes: a scope the new schema refuses is suspended, not kept") {
    // A view's fixed queries and its limit's.
    CHECK(stale_scope_is_suspended(false) == "");
    CHECK(stale_scope_is_suspended(true) == "");
    // A round under the new schema is refused by name while the query
    // stands refused, and granted again once the schema takes it back.
    {
        Link link(kFamily, kFamilyData, with_fixed_queries({kFamilyQuery}));
        link.converge();
        link.m.exec(kFamilyRekey);
        link.r.exec(kFamilyRekey);
        link.flush();
        link.converge();
        REQUIRE_FALSE(link.refusals.empty());
        CHECK(contains(link.refusals.back(), "query scope refused [key-joins]"));
        link.m.exec("INSERT INTO child VALUES (13, 1, 'ZQX-later')");
        link.flush();
        CHECK_FALSE(link.was_sent("child:13"));
        CHECK_FALSE(contains(link.crossed, kMarker));
        const char* back = "ALTER TABLE parent DROP COLUMN id;"
                           "ALTER TABLE parent RENAME COLUMN old_id TO id";
        link.m.exec(back);
        link.r.exec(back);
        link.m.exec("UPDATE child SET v = 'later' WHERE id = 13");
        link.flush();
        link.refusals.clear();
        link.converge();
        CHECK(link.refusals.empty());
        CHECK(link.r.dump("SELECT id FROM child ORDER BY id") == "i10|\ni13|\n");
    }
    // A replica's own queries: converge throws, and sends no scope from
    // the schema before.
    {
        Link link(kFamily, kFamilyData);
        link.replica->set_query_scope({kFamilyQuery});
        link.converge();
        CHECK(link.r.count("child") == 1);
        link.m.exec(kFamilyRekey);
        link.r.exec(kFamilyRekey);
        link.m.exec("INSERT INTO child VALUES (12, 1, 'ZQX-new-child')");
        // The master's notice of its new schema would start a round: the
        // replica has no scope to state, and says so to its caller.
        const auto asked = link.crossed.size();
        try {
            link.flush();
            FAIL("a round was started under a scope the schema refuses");
        } catch (const Error& e) {
            CHECK(e.code() == ErrorCode::ScopeRefused);
            CHECK(contains(e.what(), "[key-joins]"));
        }
        CHECK(link.crossed.size() > asked);  // the notice did arrive
        try {
            link.converge();
            FAIL("a round was started under a scope the schema refuses");
        } catch (const Error& e) {
            CHECK(e.code() == ErrorCode::ScopeRefused);
            CHECK(contains(e.what(), "[key-joins]"));
        }
        CHECK_FALSE(link.was_sent("child:12"));
        CHECK_FALSE(contains(link.crossed, kMarker));
        // Queries the schema takes start rounds again.
        link.replica->set_query_scope({"SELECT c.v FROM child c JOIN parent p ON c.pid = p.old_id "
                                       "WHERE p.region = 'EU'"});
        link.m.exec("UPDATE child SET v = 'new-child' WHERE id = 12");
        link.flush();
        link.converge();
        CHECK(link.r.dump("SELECT id FROM child ORDER BY id") == "i10|\ni12|\n");
    }
    // A replica's request that is a scope, not queries: it was stated
    // under the schema of its round, and ends with that schema.
    {
        Link link(kFamily, kFamilyData);
        Scope ask;
        ask.where("parent", {{"region", ScopeOp::Eq, {std::string("EU")}}});
        ask.where("child", {}, {{"pid", "parent"}});
        link.replica->set_scope(ask);
        link.converge();
        CHECK(link.r.count("child") == 1);
        link.m.exec(kFamilyRekey);
        link.m.exec("INSERT INTO child VALUES (12, 1, 'ZQX-new-child')");
        link.sent.clear();
        for (const auto& out : link.view->filter(link.master->flush())) {
            if (auto* cs = std::get_if<ChangesetMsg>(&out.msg)) link.note_rows(cs->data, cs->deletes);
        }
        CHECK(link.sent.empty());
    }
}

TEST_CASE("query scopes: a join holds the rows it joins and no others") {
    CHECK(join_is_exact() == "");
    // The scope states the follow whatever the parent's comparisons.
    DB db;
    db.exec(kFamily);
    const auto scope = query_scope(db.db, "SELECT c.v FROM child c JOIN parent p ON c.pid = p.id");
    bool follows = false;
    for (const auto& t : scope.tables) {
        if (t.table != "child") continue;
        REQUIRE(t.any_of.size() == 1);
        follows = t.any_of[0].follows.size() == 1;
    }
    CHECK(follows);
}

TEST_CASE("query scopes: a row follows its grandparent through a row written in the same flush") {
    CHECK(chain_follows(false) == "");
    CHECK(chain_follows(true) == "");
}

TEST_CASE("query scopes: a write to a column left out sends no row in the middle of a round") {
    Link link(kWide, kWideData);
    Scope scope;
    scope.whole("jobs").project("jobs", {"state", "owner"});
    scope.where("runs", {}, {{"job_id", "jobs"}}).project("runs", {"job_id"});
    link.replica->set_scope(scope);
    link.converge();
    // Something for the round to find, and then, after the buckets were
    // compared, writes to columns the replica does not hold: of a row, and
    // of a row that others follow.
    link.m.exec("UPDATE jobs SET state = 'paused' WHERE id = 3");
    link.mid_round = [&] {
        link.m.exec("UPDATE jobs SET secret = 'ZQX-mid', tries = 12 WHERE id = 1;"
                    "UPDATE runs SET log = 'ZQX-mid-log' WHERE id = 11");
    };
    link.sent.clear();
    link.converge();
    REQUIRE_FALSE(link.mid_round);
    CHECK(link.was_sent("jobs:3"));
    CHECK_FALSE(link.was_sent("jobs:1"));
    CHECK_FALSE(link.was_sent("runs:10"));
    CHECK_FALSE(link.was_sent("runs:11"));
    CHECK_FALSE(contains(link.crossed, kMarker));
    // A write the replica does hold still arrives when it lands mid-round.
    link.m.exec("UPDATE jobs SET state = 'again' WHERE id = 3");
    link.mid_round = [&] { link.m.exec("UPDATE jobs SET owner = 'dee' WHERE id = 1"); };
    link.sent.clear();
    link.converge();
    REQUIRE_FALSE(link.mid_round);
    CHECK(link.was_sent("jobs:1"));
    CHECK(link.r.dump("SELECT id, state, owner FROM jobs ORDER BY id") ==
          link.m.dump("SELECT id, state, owner FROM jobs ORDER BY id"));
}

TEST_CASE("query scopes: a list of queries is taken only where it is exactly their scopes") {
    const char* schema = "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT, secret TEXT)";
    const char* data = "INSERT INTO t VALUES (1, 'v1', 'ZQX-s1'), (2, 'v2', 's2-granted')";
    // `v` of row 1 and `secret` of row 2 is not `secret` of row 1.
    auto refused = [&](std::vector<std::string> queries, const char* rule) {
        Link link(schema, data);
        try {
            (void)query_scope(link.m.db, queries);
            return std::string("accepted");
        } catch (const Error& e) {
            if (e.code() != ErrorCode::ScopeRefused) return std::string("not a ScopeRefused");
            if (!contains(e.what(), std::string("[") + rule + "]")) return std::string(e.what());
        }
        // The same list as a view's limit, its fixed scope and a replica's own.
        CHECK_THROWS_AS(MasterView(*link.master, with_limit_queries(queries)), Error);
        CHECK_THROWS_AS(MasterView(*link.master, with_fixed_queries(queries)), Error);
        CHECK_THROWS_AS(link.replica->set_query_scope(queries), Error);
        return std::string();
    };
    CHECK(refused({"SELECT v FROM t WHERE id = 1", "SELECT secret FROM t WHERE id = 2"},
                  "same-columns") == "");
    // Queries that read the same columns of a table are the rows of each.
    {
        Link link(schema, data + std::string("; INSERT INTO t VALUES (3, 'v3', 'ZQX-s3')"),
                  with_limit_queries({"SELECT id, v FROM t WHERE id = 1",
                                      "SELECT v, id FROM t WHERE id = 2",
                                      "SELECT id, v FROM t WHERE id = 1"}));
        link.converge();
        CHECK(link.r.dump("SELECT * FROM t ORDER BY id") == "i1|tv1|NULL|\ni2|tv2|NULL|\n");
        CHECK_FALSE(contains(link.crossed, kMarker));
    }
    // A table one query joins to is read with the same comparisons by the
    // others: its rows bring the rows that follow them.
    Link family(kFamily, kFamilyData);
    try {
        (void)query_scope(family.m.db, std::vector<std::string>{
            kFamilyQuery, "SELECT id, region FROM parent WHERE region = 'US'"});
        FAIL("accepted");
    } catch (const Error& e) {
        CHECK(e.code() == ErrorCode::ScopeRefused);
        CHECK(contains(e.what(), "[one-parent-scope]"));
    }
    CHECK_NOTHROW((void)query_scope(family.m.db, std::vector<std::string>{
        kFamilyQuery, "SELECT region, id FROM parent WHERE region = 'EU'",
        "SELECT v, pid FROM child WHERE id > 10"}));
    {
        Link link(kFamily, kFamilyData);
        link.replica->set_query_scope({kFamilyQuery, "SELECT v, pid FROM child WHERE id > 10"});
        link.converge();
        CHECK(link.refusals.empty());
        CHECK(link.r.dump("SELECT id FROM child ORDER BY id") == "i10|\ni11|\n");
        CHECK(link.r.dump("SELECT id FROM parent ORDER BY id") == "i1|\n");
    }
}

TEST_CASE("query scopes: a scope that is taken is one a master can read") {
    const char* schema = "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)";
    std::string data;
    for (int i = 1; i <= 300; ++i) {
        data += "INSERT INTO t VALUES (" + std::to_string(i) + ", 'v" + std::to_string(i) + "');";
    }
    // The same query many times is one query.
    {
        Link link(schema, data);
        link.replica->set_query_scope(std::vector<std::string>(257, "SELECT v FROM t WHERE id < 4"));
        link.converge();
        CHECK(link.refusals.empty());
        CHECK(link.r.count("t") == 3);
    }
    // As many alternatives as a message carries are taken, and cross.
    auto distinct = [](int n) {
        std::vector<std::string> queries;
        for (int i = 1; i <= n; ++i) queries.push_back("SELECT v FROM t WHERE id = " + std::to_string(i));
        return queries;
    };
    {
        Link link(schema, data);
        link.replica->set_query_scope(distinct(256));
        link.converge();
        CHECK(link.refusals.empty());
        CHECK(link.r.count("t") == 256);
    }
    // One more is refused where it is set, by name, with nothing changed:
    // before, it was taken there and lost when the master read it.
    {
        Link link(schema, data);
        link.replica->set_query_scope({"SELECT v FROM t WHERE id = 7"});
        try {
            link.replica->set_query_scope(distinct(257));
            FAIL("accepted");
        } catch (const Error& e) {
            CHECK(e.code() == ErrorCode::ScopeRefused);
            CHECK(contains(e.what(), "[fits-one-message]"));
        }
        link.converge();
        CHECK(link.r.count("t") == 1);
        CHECK_THROWS_AS(MasterView(*link.master, with_limit_queries(distinct(257))), Error);
    }
    // A scope given as a scope is held to the same.
    Scope wide;
    for (int i = 0; i < 257; ++i) wide.where("t", {{"id", ScopeOp::Eq, {std::int64_t{i}}}});
    Link link(schema, data);
    CHECK_THROWS_AS(link.replica->set_scope(wide), Error);
    auto asking = [](Scope scope) {
        BucketHashesMsg msg;
        msg.protocol_version = kProtocolVersion;
        msg.round = 7;
        msg.scope = std::move(scope);
        return Message{std::move(msg)};
    };
    CHECK_THROWS_AS(serialize(asking(wide)), Error);
    // What is written is read back, at the limit.
    Scope most;
    for (int i = 0; i < 256; ++i) most.where("t", {{"id", ScopeOp::Eq, {std::int64_t{i}}}});
    CHECK_NOTHROW(deserialize(serialize(asking(most))));
}

TEST_CASE("query scopes: a constraint a stand-in value breaks is a refusal the replica shows") {
    // A column left out holds its stand-in on the replica: NULL, or its
    // DEFAULT. A UNIQUE or a CHECK over such a column is the replica's own
    // to keep, and the master does not foresee what it will say. When the
    // stand-in breaks one, the replica refuses the rows as they arrive,
    // takes none of them, and says so: it does not go on without them.
    struct Case {
        const char* what;
        const char* schema;
        const char* data;
    };
    const Case cases[] = {
        // Two rows, one stand-in, and the column is UNIQUE.
        {"UNIQUE",
         "CREATE TABLE u (id INTEGER PRIMARY KEY, name TEXT,"
         "                code TEXT NOT NULL DEFAULT 'none' UNIQUE)",
         "INSERT INTO u VALUES (1, 'one', 'ZQX-c1'), (2, 'two', 'ZQX-c2')"},
        // A CHECK the stand-in does not pass.
        {"CHECK",
         "CREATE TABLE u (id INTEGER PRIMARY KEY, name TEXT,"
         "                code TEXT CHECK (code IS NOT NULL))",
         "INSERT INTO u VALUES (1, 'one', 'ZQX-c1')"},
    };
    for (const auto& c : cases) {
        CAPTURE(c.what);
        Link link(c.schema, c.data);
        Scope scope;
        scope.whole("u").project("u", {"name"});
        link.replica->set_scope(scope);
        try {
            link.converge();
            FAIL("the replica took rows its constraint refuses");
        } catch (const Error& e) {
            CHECK(contains(e.what(), "constraint failed"));
        }
        CHECK(link.replica->state() == Replica::State::Error);
        CHECK(link.r.count("u") == 0);
        CHECK_FALSE(contains(link.crossed, kMarker));
    }
}

// ── The second review (2026-12-27) ──────────────────────────────

TEST_CASE("query scopes: a join narrowed below a table it joins to is refused") {
    CHECK(parents_are_not_over_held() == "");
    // Narrowed on the table at the top, the join is taken and is exact.
    Link link(kShared, kSharedData);
    link.replica->set_query_scope({"SELECT d.title, s.user FROM documents d "
                                   "JOIN shares s ON s.doc_id = d.id WHERE d.title = 'bobs'"});
    link.converge();
    CHECK(link.r.dump("SELECT id FROM documents ORDER BY id") == "i1|\n");
    CHECK(link.r.dump("SELECT id FROM shares ORDER BY id") == "i10|\n");
    CHECK_FALSE(contains(link.crossed, kMarker));
    // Where a key is set equal to a key either table may be the parent,
    // and it is the narrowed one however the equality is written.
    for (const char* on : {"a.id = b.id", "b.id = a.id"}) {
        for (const char* where : {"a.x = 'a1'", "b.y = 'b1'"}) {
            CAPTURE(on);
            CAPTURE(where);
            Link pair(kThree, kThreeData);
            pair.replica->set_query_scope({std::string("SELECT a.x, b.y FROM a JOIN b ON ") + on +
                                           " WHERE " + where});
            pair.converge();
            CHECK(pair.r.dump("SELECT id FROM a ORDER BY id") == "i1|\n");
            CHECK(pair.r.dump("SELECT id FROM b ORDER BY id") == "i1|\n");
        }
    }
}

TEST_CASE("query scopes: two views' rounds are kept apart") {
    CHECK(rounds_stay_apart() == "");
}

TEST_CASE("query scopes: row hashes are answered only for a round their sender opened") {
    for (std::uint32_t version : {kBaseProtocolVersion, kProtocolVersion}) {
        CAPTURE(version);
        DB m;
        m.exec(kOwned);
        m.exec(kOwnedData);
        Master master(m.db);
        Seat a(master, with_limit(owned_by("a")), version);
        Seat b(master, with_limit(owned_by("b")), version);
        b.start();
        b.run();  // b has a grant of its own
        const Message rows = a.open_round();
        const auto to_b = b.view->handle_message(rows);
        CHECK_FALSE(carries_rows(to_b));
        CHECK(is_refusal(to_b));
        // Nor through the master itself, which is no view.
        const auto direct = master.handle_message(rows);
        CHECK_FALSE(carries_rows(direct));
        CHECK(is_refusal(direct));
        // A view that has granted nothing may not end the round either.
        Seat c(master, with_limit(owned_by("b")), version);
        const auto to_c = c.view->handle_message(rows);
        CHECK_FALSE(carries_rows(to_c));
        // Nor a view's own round that finds nothing to fetch.
        b.start();
        b.run();
        // a's round was left as it was.
        a.run();
        CHECK(a.held() == rows_of_owner(m, "a"));
        CHECK(b.held() == rows_of_owner(m, "b"));
    }
}

TEST_CASE("query scopes: a round opened with no view is not answered through a view") {
    DB m, whole;
    m.exec(kOwned);
    m.exec(kOwnedData);
    whole.exec(kOwned);
    Master master(m.db);
    Seat b(master, with_limit(owned_by("b")));
    b.start();
    b.run();
    Replica unbounded(whole.db);
    auto asked = master.handle_message(over_the_wire(unbounded.converge().at(0).msg));
    REQUIRE(asked.size() == 1);
    auto rows = unbounded.handle_message(over_the_wire(asked[0].msg)).messages;
    REQUIRE(rows.size() == 1);
    REQUIRE(std::holds_alternative<RowHashesMsg>(rows[0].msg));
    const auto to_b = b.view->handle_message(over_the_wire(rows[0].msg));
    CHECK_FALSE(carries_rows(to_b));
    CHECK(is_refusal(to_b));
    for (const auto& reply : master.handle_message(over_the_wire(rows[0].msg))) {
        (void)unbounded.handle_message(over_the_wire(reply.msg));
    }
    CHECK(whole.count("t") == 3);
}

TEST_CASE("query scopes: one view's new rounds do not crowd out another's") {
    DB m;
    m.exec(kOwned);
    m.exec(kOwnedData);
    Master master(m.db);
    Seat a(master, with_limit(owned_by("a")));
    Seat b(master, with_limit(owned_by("b")));
    (void)a.open_round();
    b.start();
    auto request = std::get<BucketHashesMsg>(b.to_master.front());
    std::vector<OutMessage> last;
    for (int i = 0; i < 200; ++i) {
        ++request.round;
        last = b.view->handle_message(Message{request});
        REQUIRE(last.size() == 1);
        REQUIRE(std::holds_alternative<NeedBucketsMsg>(last[0].msg));
    }
    a.run();
    CHECK(a.held() == rows_of_owner(m, "a"));
}

TEST_CASE("query scopes: a TEMP table of a replicated table's name is never read") {
    DB m;
    m.exec(kOwned);
    m.exec(kOwnedData);
    Master master(m.db);
    Seat b(master, with_limit(owned_by("b")));
    const char* temp = "CREATE TEMP TABLE t (id INTEGER PRIMARY KEY, owner TEXT, v TEXT);"
                       "INSERT INTO temp.t VALUES (7, 'b', 'TEMP-PRIVATE')";
    // The replica has a row the master has not, and a TEMP table of its
    // own, which sync is not to touch.
    b.r.exec("INSERT INTO t VALUES (9, 'b', 'stale')");
    b.r.exec("CREATE TEMP TABLE t (id INTEGER PRIMARY KEY, owner TEXT, v TEXT);"
             "INSERT INTO temp.t VALUES (9, 'b', 'the-application''s')");
    (void)b.open_round();
    // The master's appears in the middle of the round.
    m.exec(temp);
    b.run();
    const std::string mine = "SELECT id, v FROM main.t ORDER BY id";
    CHECK(b.r.dump(mine) == "i3|tb-one|\n");
    // Live.
    m.exec("UPDATE main.t SET v = 'b-two' WHERE id = 3");
    b.receive(b.view->filter(master.flush()));
    CHECK(b.r.dump(mine) == "i3|tb-two|\n");
    // And a round from the start, which hashes both sides' rows.
    b.start();
    b.run();
    CHECK(b.r.dump(mine) == "i3|tb-two|\n");
    CHECK(b.r.dump("SELECT id, v FROM temp.t") == "i9|tthe-application's|\n");
}

TEST_CASE("query scopes: a follow reads the parent in main, whatever TEMP has") {
    Link link(kFamily, kFamilyData);
    link.m.exec("CREATE TEMP TABLE parent (id INTEGER PRIMARY KEY, region TEXT);"
                "INSERT INTO temp.parent VALUES (2, 'EU')");
    Scope scope;
    scope.where("parent", {{"region", ScopeOp::Eq, {std::string("EU")}}});
    scope.where("child", {}, {{"pid", "parent"}});
    link.replica->set_scope(scope);
    link.converge();
    CHECK(link.r.dump("SELECT id FROM child ORDER BY id") == "i10|\n");
    CHECK(link.r.dump("SELECT id FROM parent ORDER BY id") == "i1|\n");
    link.m.exec("UPDATE main.child SET v = 'live' WHERE id IN (10, 11)");
    link.sent.clear();
    link.flush();
    CHECK(link.was_sent("child:10"));
    CHECK_FALSE(link.was_sent("child:11"));
}

TEST_CASE("query scopes: a view passes a flush's notices and nothing else unfiltered") {
    DB m;
    m.exec(kOwned);
    m.exec(kOwnedData);
    Master master(m.db);
    Seat a(master, with_limit(owned_by("a")));
    Seat b(master, with_limit(owned_by("b")));
    a.start();
    a.run();
    m.exec("UPDATE t SET v = v || '!'");
    const auto flushed = master.flush();
    const auto as_a = a.view->filter(flushed);
    REQUIRE(carries_rows(as_a));
    // b has no grant.
    DiffReadyMsg diff{1, std::get<ChangesetMsg>(as_a.at(0).msg).data, {}};
    const std::vector<OutMessage> mixed = {
        {Message{diff}, Delivery::Reliable},
        {as_a.at(0).msg, Delivery::Reliable},
        {Message{ErrorMsg{ErrorCode::ResyncNeeded, "a notice", {}, {}}}, Delivery::Reliable},
    };
    const auto without = b.view->filter(mixed);
    CHECK_FALSE(carries_rows(without));
    REQUIRE(without.size() == 1);
    CHECK(std::holds_alternative<ErrorMsg>(without[0].msg));
    // And with one, another view's share and a diff are still not passed.
    b.start();
    b.run();
    const auto with = b.view->filter(mixed);
    CHECK_FALSE(carries_rows(with));
    REQUIRE(with.size() == 1);
    CHECK(std::holds_alternative<ErrorMsg>(with[0].msg));
}

// ── Seeded faults ───────────────────────────────────────────────
//
// Each rule of projection and of query scopes is taken away in turn
// (detail::scope_faults). The check named beside it must then fail: a
// check that passes without the rule proves nothing about it.

TEST_CASE("query scopes: each seeded fault fails the check that guards its rule") {
    struct Fault {
        unsigned bit;
        const char* rule;
        std::function<std::string()> check;
    };
    auto rungs = [] { return run_rungs(25, false); };
    auto limited = [] { return run_rungs(25, true); };
    const std::vector<Fault> faults = {
        {1, "rows are hashed as the replica holds them", projection_holds},
        {2, "a column left out is not sent", projection_holds},
        {4, "a request's columns stay inside the limit's", limit_holds},
        {8, "a request does not compare a withheld column", limit_holds},
        {16, "a LIMIT is refused", refusals_hold},
        {32, "a WHERE term a scope cannot state is refused", refusals_hold},
        {64, "a write to a column left out is not sent", projection_holds},
        {128, "a union holds both sides' columns", union_holds},
        {256, "a join on no key is refused", refusals_hold},
        {512, "a row's followers are looked for though it is already due to be sent",
         [] { return chain_follows(false) + chain_follows(true); }},
        {1024, "a child follows a parent that has no comparison of its own", join_is_exact},
        {2048, "a refused request leaves the scope last granted",
         [] { return refused_request_keeps_grant(true); }},
        {4096, "a grant ends with the schema it was made under",
         [] { return stale_scope_is_suspended(false) + stale_scope_is_suspended(true); }},
        {8192, "a join narrowed below a table it joins to is refused", parents_are_not_over_held},
        {16384, "a view's rounds are its own", rounds_stay_apart},
    };
    // With no fault every check passes; the rung properties among them.
    REQUIRE(sqlpipe::detail::scope_faults == 0);
    for (const auto& fault : faults) CHECK(fault.check() == "");
    CHECK(rungs() == "");
    CHECK(limited() == "");
    struct Restore {
        ~Restore() { sqlpipe::detail::scope_faults = 0; }
    } restore;
    for (const auto& fault : faults) {
        const std::string rule = fault.rule;
        CAPTURE(rule);
        sqlpipe::detail::scope_faults = fault.bit;
        const auto found = fault.check();
        sqlpipe::detail::scope_faults = 0;
        CHECK_MESSAGE(!found.empty(), "the fault went unnoticed: ", rule);
        MESSAGE(rule << " -> " << found);
    }
    // The rung properties notice the faults that reach them, by themselves.
    for (unsigned bit : {1u, 2u, 8192u}) {
        sqlpipe::detail::scope_faults = bit;
        const auto found = rungs();
        sqlpipe::detail::scope_faults = 0;
        CHECK_MESSAGE(!found.empty(), "the rung property missed fault ", bit);
    }
}
