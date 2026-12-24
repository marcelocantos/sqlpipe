// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0
//
// Postgres engine: transactional outbox capture, DML changeset, bigint-PK
// diff. Compiled into dist/sqlpipe.cpp when SQLPIPE_HAVE_POSTGRES is set.

#ifndef EMSCRIPTEN
#ifdef SQLPIPE_HAVE_POSTGRES

#include <libpq-fe.h>
#include <cctype>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <map>
#include <sstream>

namespace sqlpipe {
namespace {

void pg_throw(PGresult* r, const std::string& what) {
    std::string msg = r ? PQresultErrorMessage(r) : "no result";
    if (r) PQclear(r);
    throw Error(ErrorCode::PostgresError, what + ": " + msg);
}

void pg_exec(PGconn* c, const std::string& sql) {
    PGresult* r = PQexec(c, sql.c_str());
    auto st = PQresultStatus(r);
    if (st != PGRES_COMMAND_OK && st != PGRES_TUPLES_OK)
        pg_throw(r, "exec");
    PQclear(r);
}

PGresult* pg_query(PGconn* c, const std::string& sql) {
    PGresult* r = PQexec(c, sql.c_str());
    if (PQresultStatus(r) != PGRES_TUPLES_OK)
        pg_throw(r, "query");
    return r;
}

std::string pg_quote_id(const std::string& name) {
    std::string out = "\"";
    for (char ch : name) {
        if (ch == '"') out += "\"\"";
        else out += ch;
    }
    out += '"';
    return out;
}

std::string pg_quote_lit(const std::string& s) {
    std::string out = "'";
    for (char ch : s) {
        if (ch == '\'') out += "''";
        else out += ch;
    }
    out += "'";
    return out;
}

bool pg_type_allowed(const std::string& t) {
    static const char* ok[] = {
        "bigint", "integer", "smallint", "int8", "int4", "int2",
        "text", "varchar", "character varying", "bytea",
        "double precision", "real", "float8", "float4",
        "boolean", "bool",
        "date",
        "timestamp without time zone", "timestamp with time zone",
        "timestamp", "timestamptz",
        "uuid", "jsonb", "json",
    };
    std::string lower;
    lower.reserve(t.size());
    for (char ch : t)
        lower.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(ch))));
    auto paren = lower.find('(');
    if (paren != std::string::npos) lower = lower.substr(0, paren);
    while (!lower.empty() && lower.back() == ' ') lower.pop_back();
    for (auto* a : ok)
        if (lower == a) return true;
    return false;
}

bool pg_type_int(const std::string& t) {
    std::string lower;
    for (char ch : t)
        lower.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(ch))));
    return lower == "bigint" || lower == "integer" || lower == "smallint"
        || lower == "int8" || lower == "int4" || lower == "int2";
}

struct PgCol {
    std::string name;
    std::string type;
};

struct PgTable {
    std::string name;
    std::string pk;
    std::vector<PgCol> cols;
};

std::vector<PgTable> pg_discover(PGconn* c, const std::set<std::string>* filter) {
    auto* r = pg_query(c,
        "SELECT c.relname FROM pg_class c "
        "JOIN pg_namespace n ON n.oid = c.relnamespace "
        "WHERE n.nspname = 'public' AND c.relkind = 'r' "
        "AND c.relname NOT LIKE '\\_%' "
        "ORDER BY c.relname");
    std::vector<std::string> names;
    for (int i = 0; i < PQntuples(r); ++i)
        names.emplace_back(PQgetvalue(r, i, 0));
    PQclear(r);

    std::vector<PgTable> tables;
    for (const auto& name : names) {
        if (filter && !filter->count(name)) continue;
        PgTable t;
        t.name = name;
        auto* pk = pg_query(c,
            "SELECT a.attname, format_type(a.atttypid, a.atttypmod) "
            "FROM pg_index i "
            "JOIN pg_attribute a ON a.attrelid = i.indrelid "
            " AND a.attnum = ANY (i.indkey) "
            "JOIN pg_class c ON c.oid = i.indrelid "
            "JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE n.nspname = 'public' AND c.relname = " + pg_quote_lit(name) +
            " AND i.indisprimary ORDER BY array_position(i.indkey, a.attnum)");
        int npk = PQntuples(pk);
        if (npk != 1) {
            PQclear(pk);
            throw Error(ErrorCode::UnsupportedTable,
                        "table " + name + " must have a single BIGINT-compatible PK");
        }
        t.pk = PQgetvalue(pk, 0, 0);
        std::string pk_type = PQgetvalue(pk, 0, 1);
        PQclear(pk);
        if (!pg_type_int(pk_type)) {
            throw Error(ErrorCode::UnsupportedTable,
                        "table " + name + " PK '" + t.pk +
                        "' is not BIGINT-compatible (" + pk_type + ")");
        }

        auto* cols = pg_query(c,
            "SELECT a.attname, format_type(a.atttypid, a.atttypmod) "
            "FROM pg_attribute a "
            "JOIN pg_class c ON c.oid = a.attrelid "
            "JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE n.nspname = 'public' AND c.relname = " + pg_quote_lit(name) +
            " AND a.attnum > 0 AND NOT a.attisdropped "
            "ORDER BY a.attnum");
        for (int i = 0; i < PQntuples(cols); ++i) {
            PgCol col{PQgetvalue(cols, i, 0), PQgetvalue(cols, i, 1)};
            if (!pg_type_allowed(col.type)) {
                PQclear(cols);
                throw Error(ErrorCode::UnsupportedTable,
                            "table " + name + " column '" + col.name +
                            "' has unsupported type " + col.type);
            }
            t.cols.push_back(std::move(col));
        }
        PQclear(cols);
        tables.push_back(std::move(t));
    }
    return tables;
}

int pq_exec_cb(void* ctx, const char* sql, char** err_msg) {
    auto* c = static_cast<PGconn*>(ctx);
    PGresult* r = PQexec(c, sql);
    auto st = PQresultStatus(r);
    if (st != PGRES_COMMAND_OK && st != PGRES_TUPLES_OK) {
        if (err_msg) *err_msg = strdup(PQresultErrorMessage(r));
        PQclear(r);
        return 1;
    }
    PQclear(r);
    return 0;
}

int pq_query_cb(void* ctx, const char* sql,
                void (*row)(void* row_ctx, int ncols, const char* const* cols),
                void* row_ctx, char** err_msg) {
    auto* c = static_cast<PGconn*>(ctx);
    PGresult* r = PQexec(c, sql);
    if (PQresultStatus(r) != PGRES_TUPLES_OK) {
        if (err_msg) *err_msg = strdup(PQresultErrorMessage(r));
        PQclear(r);
        return 1;
    }
    int nt = PQntuples(r);
    int nc = PQnfields(r);
    std::vector<const char*> cols(static_cast<size_t>(nc));
    for (int i = 0; i < nt; ++i) {
        for (int j = 0; j < nc; ++j)
            cols[static_cast<size_t>(j)] =
                PQgetisnull(r, i, j) ? nullptr : PQgetvalue(r, i, j);
        row(row_ctx, nc, cols.data());
    }
    PQclear(r);
    return 0;
}

sqlift_exec make_sqlift_exec(PGconn* c) {
    return sqlift_exec{c, pq_exec_cb, pq_query_cb};
}

void pg_ensure_catalog(PGconn* c) {
    pg_exec(c, "CREATE SCHEMA IF NOT EXISTS sqlpipe");
    // Default search_path is `"$user", public`. If the connecting role is
    // also named sqlpipe, unqualified DDL after this point would create
    // user tables inside the catalog schema. sqlift fingerprints `public`.
    pg_exec(c, "SET search_path TO public");
    pg_exec(c,
        "CREATE TABLE IF NOT EXISTS sqlpipe.meta ("
        "key text PRIMARY KEY, value text NOT NULL)");
    pg_exec(c,
        "CREATE TABLE IF NOT EXISTS sqlpipe.outbox ("
        "id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,"
        "table_name text NOT NULL,"
        "op smallint NOT NULL,"
        "pk bigint NOT NULL,"
        "old_row jsonb,"
        "new_row jsonb)");
    // A row too large for any message, as an insert in this engine's
    // changeset (encode_pg_ops), is refused at the write, by any
    // connection: the application sees the error, and no replica is left
    // without a row it can never get. The bound first, from the row's JSON
    // text, which is never shorter than the values (a number is short in
    // JSON and nine bytes here: at most 16 bytes a column, for 1600
    // columns); only a row near the limit is measured as encode_pg_ops
    // would write it.
    const auto limit = std::to_string(kMaxChangesetBytes);
    pg_exec(c,
        "CREATE OR REPLACE FUNCTION sqlpipe.outbox_trig() RETURNS trigger AS $$\n"
        "DECLARE pk bigint; j jsonb; n bigint; k text; t regtype; s text;\n"
        "BEGIN\n"
        "  IF TG_OP <> 'DELETE' THEN\n"
        "    j := to_jsonb(NEW);\n"
        "    IF octet_length(j::text) + 25600 + 64 + octet_length(TG_TABLE_NAME) > " + limit + " THEN\n"
        "      n := 22 + octet_length(TG_TABLE_NAME);\n"
        "      FOR k, t IN SELECT a.attname, a.atttypid::regtype FROM pg_attribute a\n"
        "          WHERE a.attrelid = TG_RELID AND a.attnum > 0 AND NOT a.attisdropped LOOP\n"
        "        s := j ->> k;\n"
        "        n := n + 4 + octet_length(k) + CASE\n"
        "          WHEN s IS NULL THEN 1\n"
        "          WHEN t IN ('int2'::regtype, 'int4'::regtype, 'int8'::regtype,\n"
        "                     'float4'::regtype, 'float8'::regtype, 'bool'::regtype) THEN 9\n"
        "          WHEN t = 'bytea'::regtype THEN 5 + (octet_length(s) - 2) / 2\n"
        "          ELSE 5 + octet_length(s) END;\n"
        "      END LOOP;\n"
        "      IF n > " + limit + " THEN\n"
        "        RAISE EXCEPTION 'sqlpipe: a row of table % is % bytes, more than one message "
        "carries (" + limit + " bytes): it could never be replicated, so it is not written',\n"
        "          TG_TABLE_NAME, n USING ERRCODE = 'program_limit_exceeded';\n"
        "      END IF;\n"
        "    END IF;\n"
        "  END IF;\n"
        "  IF TG_OP = 'DELETE' THEN\n"
        "    pk := (to_jsonb(OLD) ->> TG_ARGV[0])::bigint;\n"
        "    INSERT INTO sqlpipe.outbox(table_name, op, pk, old_row, new_row)\n"
        "    VALUES (TG_TABLE_NAME, 3, pk, to_jsonb(OLD), NULL);\n"
        "    RETURN OLD;\n"
        "  ELSIF TG_OP = 'UPDATE' THEN\n"
        "    pk := (to_jsonb(NEW) ->> TG_ARGV[0])::bigint;\n"
        "    INSERT INTO sqlpipe.outbox(table_name, op, pk, old_row, new_row)\n"
        "    VALUES (TG_TABLE_NAME, 2, pk, to_jsonb(OLD), to_jsonb(NEW));\n"
        "    RETURN NEW;\n"
        "  ELSE\n"
        "    pk := (to_jsonb(NEW) ->> TG_ARGV[0])::bigint;\n"
        "    INSERT INTO sqlpipe.outbox(table_name, op, pk, old_row, new_row)\n"
        "    VALUES (TG_TABLE_NAME, 1, pk, NULL, to_jsonb(NEW));\n"
        "    RETURN NEW;\n"
        "  END IF;\n"
        "END;\n"
        "$$ LANGUAGE plpgsql");
}

void pg_install_triggers(PGconn* c, const std::vector<PgTable>& tables) {
    for (const auto& t : tables) {
        std::string trig = "sqlpipe_outbox_" + t.name;
        pg_exec(c, "DROP TRIGGER IF EXISTS " + pg_quote_id(trig) +
                       " ON " + pg_quote_id(t.name));
        pg_exec(c,
            "CREATE TRIGGER " + pg_quote_id(trig) +
            " AFTER INSERT OR UPDATE OR DELETE ON " + pg_quote_id(t.name) +
            " FOR EACH ROW EXECUTE FUNCTION sqlpipe.outbox_trig(" +
            pg_quote_lit(t.pk) + ")");
    }
}

Seq pg_read_seq(PGconn* c, const std::string& key) {
    auto* r = pg_query(c,
        "SELECT value FROM sqlpipe.meta WHERE key = " + pg_quote_lit(key));
    Seq s = 0;
    if (PQntuples(r) == 1)
        s = static_cast<Seq>(std::stoll(PQgetvalue(r, 0, 0)));
    PQclear(r);
    return s;
}

void pg_write_seq(PGconn* c, Seq seq, const std::string& key) {
    pg_exec(c,
        "INSERT INTO sqlpipe.meta (key, value) VALUES (" +
        pg_quote_lit(key) + ", " + pg_quote_lit(std::to_string(seq)) + ") "
        "ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value");
}

void pg_put_u16(std::vector<std::uint8_t>& buf, std::uint16_t v) {
    buf.push_back(static_cast<std::uint8_t>(v));
    buf.push_back(static_cast<std::uint8_t>(v >> 8));
}

void pg_put_u64(std::vector<std::uint8_t>& buf, std::uint64_t v) {
    for (int i = 0; i < 8; ++i)
        buf.push_back(static_cast<std::uint8_t>(v >> (i * 8)));
}

void pg_put_str(std::vector<std::uint8_t>& buf, const std::string& s) {
    auto n = static_cast<std::uint32_t>(s.size());
    for (int i = 0; i < 4; ++i)
        buf.push_back(static_cast<std::uint8_t>(n >> (i * 8)));
    buf.insert(buf.end(), s.begin(), s.end());
}

std::uint16_t pg_get_u16(const std::uint8_t*& p, const std::uint8_t* end) {
    if (end - p < 2) throw Error(ErrorCode::ProtocolError, "short u16");
    std::uint16_t v = static_cast<std::uint16_t>(p[0] | (p[1] << 8));
    p += 2;
    return v;
}

std::uint32_t pg_get_u32(const std::uint8_t*& p, const std::uint8_t* end) {
    if (end - p < 4) throw Error(ErrorCode::ProtocolError, "short u32");
    std::uint32_t v = static_cast<std::uint32_t>(
        p[0] | (p[1] << 8) | (p[2] << 16) | (p[3] << 24));
    p += 4;
    return v;
}

std::int64_t pg_get_i64(const std::uint8_t*& p, const std::uint8_t* end) {
    if (end - p < 8) throw Error(ErrorCode::ProtocolError, "short i64");
    std::uint64_t u = 0;
    for (int i = 0; i < 8; ++i)
        u |= static_cast<std::uint64_t>(p[i]) << (i * 8);
    p += 8;
    return static_cast<std::int64_t>(u);
}

std::string pg_get_str(const std::uint8_t*& p, const std::uint8_t* end) {
    auto n = pg_get_u32(p, end);
    if (static_cast<std::size_t>(end - p) < n) throw Error(ErrorCode::ProtocolError, "short str");
    std::string s(reinterpret_cast<const char*>(p), n);
    p += n;
    return s;
}

Value value_from_text(const PgCol& col, const char* text, bool isnull) {
    if (isnull || !text) return std::monostate{};
    if (pg_type_int(col.type))
        return static_cast<std::int64_t>(std::stoll(text));
    std::string lower;
    for (char ch : col.type)
        lower.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(ch))));
    if (lower == "double precision" || lower == "real" ||
        lower == "float8" || lower == "float4")
        return std::stod(text);
    if (lower == "boolean" || lower == "bool")
        return static_cast<std::int64_t>(text[0] == 't' || text[0] == '1');
    if (lower == "bytea") {
        // PQgetvalue for bytea text is \xHEX
        std::vector<std::uint8_t> bytes;
        if (text[0] == '\\' && text[1] == 'x') {
            const char* h = text + 2;
            auto nib = [](char c) {
                if (c >= '0' && c <= '9') return c - '0';
                if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                if (c >= 'A' && c <= 'F') return c - 'A' + 10;
                return 0;
            };
            while (h[0] && h[1]) {
                bytes.push_back(static_cast<std::uint8_t>((nib(h[0]) << 4) | nib(h[1])));
                h += 2;
            }
        }
        return bytes;
    }
    return std::string(text);
}

void put_pg_value(std::vector<std::uint8_t>& buf, const Value& v) {
    std::visit([&](const auto& val) {
        using T = std::decay_t<decltype(val)>;
        if constexpr (std::is_same_v<T, std::monostate>) {
            buf.push_back(0x00);
        } else if constexpr (std::is_same_v<T, std::int64_t>) {
            buf.push_back(0x01);
            pg_put_u64(buf, static_cast<std::uint64_t>(val));
        } else if constexpr (std::is_same_v<T, double>) {
            buf.push_back(0x02);
            std::uint64_t bits = 0;
            std::memcpy(&bits, &val, 8);
            pg_put_u64(buf, bits);
        } else if constexpr (std::is_same_v<T, std::string>) {
            buf.push_back(0x03);
            pg_put_str(buf, val);
        } else if constexpr (std::is_same_v<T, std::vector<std::uint8_t>>) {
            buf.push_back(0x04);
            auto n = static_cast<std::uint32_t>(val.size());
            for (int i = 0; i < 4; ++i)
                buf.push_back(static_cast<std::uint8_t>(n >> (i * 8)));
            buf.insert(buf.end(), val.begin(), val.end());
        }
    }, v);
}

Value get_pg_value(const std::uint8_t*& p, const std::uint8_t* end) {
    if (p >= end) throw Error(ErrorCode::ProtocolError, "short tag");
    auto tag = *p++;
    switch (tag) {
    case 0x00: return std::monostate{};
    case 0x01: return pg_get_i64(p, end);
    case 0x02: {
        auto bits = static_cast<std::uint64_t>(pg_get_i64(p, end));
        double d;
        std::memcpy(&d, &bits, 8);
        return d;
    }
    case 0x03: return pg_get_str(p, end);
    case 0x04: {
        auto n = pg_get_u32(p, end);
        if (static_cast<std::size_t>(end - p) < n) throw Error(ErrorCode::ProtocolError, "short bytes");
        std::vector<std::uint8_t> b(p, p + n);
        p += n;
        return b;
    }
    case 0x05: {
        if (p >= end) throw Error(ErrorCode::ProtocolError, "short bool");
        return static_cast<std::int64_t>(*p++);
    }
    default:
        throw Error(ErrorCode::ProtocolError,
                    "unknown pg value tag " + std::to_string(tag));
    }
}

struct PgField {
    std::string name;
    Value value;
};

struct PgOp {
    OpType op;
    std::string table;
    std::int64_t pk;
    std::vector<PgField> old_row;
    std::vector<PgField> new_row;
};

Changeset encode_pg_ops(const std::vector<PgOp>& ops) {
    std::vector<std::uint8_t> buf;
    buf.push_back(1); // changeset_version
    auto n = static_cast<std::uint32_t>(ops.size());
    for (int i = 0; i < 4; ++i)
        buf.push_back(static_cast<std::uint8_t>(n >> (i * 8)));
    for (const auto& op : ops) {
        buf.push_back(static_cast<std::uint8_t>(op.op));
        pg_put_str(buf, op.table);
        pg_put_u64(buf, static_cast<std::uint64_t>(op.pk));
        pg_put_u16(buf, static_cast<std::uint16_t>(op.old_row.size()));
        for (const auto& f : op.old_row) {
            pg_put_str(buf, f.name);
            put_pg_value(buf, f.value);
        }
        pg_put_u16(buf, static_cast<std::uint16_t>(op.new_row.size()));
        for (const auto& f : op.new_row) {
            pg_put_str(buf, f.name);
            put_pg_value(buf, f.value);
        }
    }
    return buf;
}

std::vector<PgOp> decode_pg_ops(const Changeset& data) {
    if (data.empty()) return {};
    const auto* p = data.data();
    const auto* end = p + data.size();
    if (p >= end || *p++ != 1)
        throw Error(ErrorCode::ProtocolError, "bad pg changeset version");
    auto n = pg_get_u32(p, end);
    // The least an op takes: its kind, a name's length, its key and two
    // field counts. Nothing is reserved for ops the bytes cannot hold.
    constexpr std::size_t kMinOpBytes = 1 + 4 + 8 + 2 + 2;
    if (n > static_cast<std::size_t>(end - p) / kMinOpBytes)
        throw Error(ErrorCode::ProtocolError, "pg changeset op count is more than it holds");
    std::vector<PgOp> ops;
    // What is reserved is held to the bytes too: an op holds more than the
    // least it takes on the wire.
    ops.reserve(std::min<std::size_t>(n, static_cast<std::size_t>(end - p) / sizeof(PgOp)));
    for (std::uint32_t i = 0; i < n; ++i) {
        if (p >= end) throw Error(ErrorCode::ProtocolError, "short op");
        PgOp op;
        const auto kind = *p++;
        if (kind != static_cast<std::uint8_t>(OpType::Insert) &&
            kind != static_cast<std::uint8_t>(OpType::Update) &&
            kind != static_cast<std::uint8_t>(OpType::Delete))
            throw Error(ErrorCode::ProtocolError, "unknown pg changeset op " + std::to_string(kind));
        op.op = static_cast<OpType>(kind);
        op.table = pg_get_str(p, end);
        op.pk = pg_get_i64(p, end);
        auto nold = pg_get_u16(p, end);
        for (std::uint16_t j = 0; j < nold; ++j)
            op.old_row.push_back({pg_get_str(p, end), get_pg_value(p, end)});
        auto nnew = pg_get_u16(p, end);
        for (std::uint16_t j = 0; j < nnew; ++j)
            op.new_row.push_back({pg_get_str(p, end), get_pg_value(p, end)});
        ops.push_back(std::move(op));
    }
    if (p != end) throw Error(ErrorCode::ProtocolError, "trailing bytes after pg changeset ops");
    return ops;
}

const PgTable* find_table(const std::vector<PgTable>& tables,
                          const std::string& name) {
    for (const auto& t : tables)
        if (t.name == name) return &t;
    return nullptr;
}

std::vector<PgField> fields_from_jsonb(PGconn* c, const PgTable& t,
                                       const char* jsonb, bool isnull) {
    std::vector<PgField> out;
    if (isnull || !jsonb) return out;
    for (const auto& col : t.cols) {
        std::string sql = "SELECT (" + pg_quote_lit(jsonb) + "::jsonb ->> " +
                          pg_quote_lit(col.name) + ") IS NULL, " +
                          pg_quote_lit(jsonb) + "::jsonb ->> " +
                          pg_quote_lit(col.name);
        auto* r = pg_query(c, sql);
        bool is_null = PQgetvalue(r, 0, 0)[0] == 't';
        const char* text = PQgetvalue(r, 0, 1);
        out.push_back({col.name, value_from_text(col, text, is_null)});
        PQclear(r);
    }
    return out;
}

std::string bind_value_sql(const Value& v) {
    return std::visit([](const auto& val) -> std::string {
        using T = std::decay_t<decltype(val)>;
        if constexpr (std::is_same_v<T, std::monostate>)
            return "NULL";
        else if constexpr (std::is_same_v<T, std::int64_t>)
            return std::to_string(val);
        else if constexpr (std::is_same_v<T, double>) {
            std::ostringstream oss;
            oss.precision(17);
            oss << val;
            return oss.str();
        } else if constexpr (std::is_same_v<T, std::string>)
            return pg_quote_lit(val);
        else {
            std::string hex = "'\\x";
            static const char* d = "0123456789abcdef";
            for (auto b : val) {
                hex.push_back(d[b >> 4]);
                hex.push_back(d[b & 0xf]);
            }
            hex += "'::bytea";
            return hex;
        }
    }, v);
}

void apply_pg_op(PGconn* c, const PgOp& op, ReplicaConfig& cfg,
                 const std::vector<PgTable>& tables) {
    auto* tbl = find_table(tables, op.table);
    auto pk_col = [&]() -> std::string {
        if (tbl && !tbl->pk.empty()) return tbl->pk;
        if (!op.new_row.empty()) {
            for (const auto& f : op.new_row) {
                if (auto* i = std::get_if<std::int64_t>(&f.value);
                    i && *i == op.pk)
                    return f.name;
            }
            return op.new_row[0].name;
        }
        if (!op.old_row.empty()) {
            for (const auto& f : op.old_row) {
                if (auto* i = std::get_if<std::int64_t>(&f.value);
                    i && *i == op.pk)
                    return f.name;
            }
            return op.old_row[0].name;
        }
        return "id";
    };

    if (op.op == OpType::Insert) {
        auto* r = pg_query(c,
            "SELECT 1 FROM " + pg_quote_id(op.table) + " WHERE " +
            pg_quote_id(pk_col()) + " = " + std::to_string(op.pk));
        bool conflict = PQntuples(r) > 0;
        PQclear(r);
        if (conflict) {
            if (!cfg.on_conflict) {
                throw Error(ErrorCode::ProtocolError,
                            "insert conflict on " + op.table);
            }
            ChangeEvent ev;
            ev.table = op.table;
            ev.op = OpType::Insert;
            if (cfg.on_conflict(ConflictType::Conflict, ev) == ConflictAction::Abort)
                throw Error(ErrorCode::ProtocolError, "insert conflict aborted");
            return;
        }
        std::string sql = "INSERT INTO " + pg_quote_id(op.table) + " (";
        std::string vals = " VALUES (";
        for (size_t i = 0; i < op.new_row.size(); ++i) {
            if (i) { sql += ", "; vals += ", "; }
            sql += pg_quote_id(op.new_row[i].name);
            vals += bind_value_sql(op.new_row[i].value);
        }
        sql += ")" + vals + ")";
        pg_exec(c, sql);
    } else if (op.op == OpType::Update) {
        auto* r = pg_query(c,
            "SELECT 1 FROM " + pg_quote_id(op.table) + " WHERE " +
            pg_quote_id(pk_col()) + " = " + std::to_string(op.pk));
        bool found = PQntuples(r) > 0;
        PQclear(r);
        if (!found) {
            if (!cfg.on_conflict) {
                throw Error(ErrorCode::ProtocolError,
                            "update not found on " + op.table);
            }
            ChangeEvent ev;
            ev.table = op.table;
            ev.op = OpType::Update;
            if (cfg.on_conflict(ConflictType::NotFound, ev) == ConflictAction::Abort)
                throw Error(ErrorCode::ProtocolError, "update not found aborted");
            return;
        }
        std::string sql = "UPDATE " + pg_quote_id(op.table) + " SET ";
        for (size_t i = 0; i < op.new_row.size(); ++i) {
            if (i) sql += ", ";
            sql += pg_quote_id(op.new_row[i].name) + " = " +
                   bind_value_sql(op.new_row[i].value);
        }
        sql += " WHERE " + pg_quote_id(pk_col()) + " = " + std::to_string(op.pk);
        pg_exec(c, sql);
    } else {
        pg_exec(c, "DELETE FROM " + pg_quote_id(op.table) +
                       " WHERE " + pg_quote_id(pk_col()) + " = " +
                       std::to_string(op.pk));
    }
}

std::uint64_t hash_pg_row(const std::vector<Value>& vals) {
    std::uint64_t h = detail::kFnv64Offset;
    for (const auto& v : vals)
        detail::hash_value(h, v);
    return h;
}

std::vector<Value> load_row_values(PGconn* c, const PgTable& t,
                                   std::int64_t pk) {
    std::string sql = "SELECT ";
    for (size_t i = 0; i < t.cols.size(); ++i) {
        if (i) sql += ", ";
        sql += pg_quote_id(t.cols[i].name);
    }
    sql += " FROM " + pg_quote_id(t.name) + " WHERE " +
           pg_quote_id(t.pk) + " = " + std::to_string(pk);
    auto* r = pg_query(c, sql);
    std::vector<Value> vals;
    if (PQntuples(r) == 1) {
        for (size_t i = 0; i < t.cols.size(); ++i)
            vals.push_back(value_from_text(
                t.cols[i], PQgetvalue(r, 0, static_cast<int>(i)),
                PQgetisnull(r, 0, static_cast<int>(i))));
    }
    PQclear(r);
    return vals;
}

std::vector<detail::RowHashInfo> pg_row_hashes(PGconn* c, const PgTable& t,
                                       std::int64_t lo, std::int64_t hi) {
    std::string sql = "SELECT " + pg_quote_id(t.pk);
    for (const auto& col : t.cols)
        sql += ", " + pg_quote_id(col.name);
    sql += " FROM " + pg_quote_id(t.name) + " WHERE " + pg_quote_id(t.pk) +
           " >= " + std::to_string(lo) + " AND " + pg_quote_id(t.pk) +
           " <= " + std::to_string(hi) + " ORDER BY " + pg_quote_id(t.pk);
    auto* r = pg_query(c, sql);
    std::vector<detail::RowHashInfo> out;
    int n = PQntuples(r);
    for (int i = 0; i < n; ++i) {
        std::int64_t pk = std::stoll(PQgetvalue(r, i, 0));
        std::vector<Value> vals;
        for (size_t c = 0; c < t.cols.size(); ++c)
            vals.push_back(value_from_text(
                t.cols[c], PQgetvalue(r, i, static_cast<int>(c + 1)),
                PQgetisnull(r, i, static_cast<int>(c + 1))));
        out.push_back({pk, hash_pg_row(vals)});
    }
    PQclear(r);
    return out;
}

// As compute_table_buckets: each step seeks the first key past the bucket
// just hashed, so the cost follows the rows, not the span of the keys, and
// no empty bucket is sent.
std::vector<BucketHashEntry> pg_all_buckets(PGconn* c,
                                            const std::vector<PgTable>& tables,
                                            std::int64_t bucket_size) {
    detail::require_positive_bucket_size(bucket_size);
    std::vector<BucketHashEntry> out;
    for (const auto& t : tables) {
        std::string seek_sql = "SELECT MIN(" + pg_quote_id(t.pk) + ") FROM " +
                               pg_quote_id(t.name);
        std::optional<std::int64_t> after;
        for (;;) {
            auto* r = pg_query(c, after ? seek_sql + " WHERE " + pg_quote_id(t.pk) +
                                              " > " + std::to_string(*after)
                                        : seek_sql);
            if (PQntuples(r) == 0 || PQgetisnull(r, 0, 0)) {
                PQclear(r);
                break;
            }
            auto pk = std::stoll(PQgetvalue(r, 0, 0));
            PQclear(r);
            auto blo = detail::saturating_mul_bucket(
                detail::floor_div_bucket(pk, bucket_size), bucket_size);
            auto bhi = detail::bucket_hi_inclusive(blo, bucket_size);
            auto rows = pg_row_hashes(c, t, blo, bhi);
            std::uint64_t bh = 0;
            for (const auto& row : rows)
                bh ^= detail::hash_bucket_entry(row.rowid, row.hash);
            out.push_back({t.name, blo, bhi, bh,
                           static_cast<std::int64_t>(rows.size())});
            if (bhi == std::numeric_limits<std::int64_t>::max()) break;
            after = bhi;
        }
    }
    return out;
}

ChangeEvent event_from_op(const PgOp& op) {
    ChangeEvent ev;
    ev.table = op.table;
    ev.op = op.op;
    for (const auto& f : op.old_row) ev.old_values.push_back(f.value);
    for (const auto& f : op.new_row) ev.new_values.push_back(f.value);
    return ev;
}

} // namespace

inline std::vector<std::string> pg_list_user_tables(
        PGconn* c, const std::set<std::string>* filter) {
    std::vector<std::string> names;
    for (const auto& t : pg_discover(c, filter))
        names.push_back(t.name);
    return names;
}

// ── Engine operations ───────────────────────────────────────────
//
// What the Postgres engine does for a session: read and write the
// sequence, hash, capture, build and apply. It decides nothing. Which
// message follows which, and in what state, is machine::master_step and
// machine::replica_step for both engines; the executors in sqlpipe.cpp
// (Master::Impl, Replica::Impl) call these in place of their SQLite
// counterparts.

struct PgMasterState {
    PGconn* pg;
    MasterConfig config;
    std::vector<PgTable> tables;
    SchemaVersion cached_sv;

    explicit PgMasterState(PGconn* c, const MasterConfig& cfg)
        : pg(c), config(cfg) {
        pg_ensure_catalog(pg);
        rescan();
        cached_sv = fingerprint();
        SQLPIPE_LOG(config.on_log, LogLevel::Info,
                    "pg master initialized at seq={}", read_seq());
    }

    const std::set<std::string>* filter() const {
        return config.table_filter ? &*config.table_filter : nullptr;
    }

    void rescan() {
        tables = pg_discover(pg, filter());
        pg_install_triggers(pg, tables);
    }

    SchemaVersion fingerprint() {
        return detail::compute_schema_fingerprint_pg(make_sqlift_exec(pg));
    }

    Seq read_seq() { return pg_read_seq(pg, config.seq_key); }
    void write_seq(Seq seq) { pg_write_seq(pg, seq, config.seq_key); }
    void exec(const std::string& sql) { pg_exec(pg, sql); }
    bool tracks(const std::string& table) const {
        return find_table(tables, table) != nullptr;
    }

    std::vector<BucketHashEntry> buckets() {
        return pg_all_buckets(pg, tables, config.bucket_size);
    }

    Changeset drain_outbox() {
        auto* r = pg_query(pg,
            "SELECT id, table_name, op, pk, old_row::text, new_row::text "
            "FROM sqlpipe.outbox ORDER BY id");
        std::vector<PgOp> ops;
        std::vector<std::string> ids;
        int n = PQntuples(r);
        for (int i = 0; i < n; ++i) {
            ids.emplace_back(PQgetvalue(r, i, 0));
            PgOp op;
            op.table = PQgetvalue(r, i, 1);
            op.op = static_cast<OpType>(std::stoi(PQgetvalue(r, i, 2)));
            op.pk = std::stoll(PQgetvalue(r, i, 3));
            auto* tbl = find_table(tables, op.table);
            if (!tbl) continue;
            op.old_row = fields_from_jsonb(pg, *tbl, PQgetvalue(r, i, 4),
                                           PQgetisnull(r, i, 4));
            op.new_row = fields_from_jsonb(pg, *tbl, PQgetvalue(r, i, 5),
                                           PQgetisnull(r, i, 5));
            ops.push_back(std::move(op));
        }
        PQclear(r);
        if (ops.empty()) return {};
        pg_exec(pg, "DELETE FROM sqlpipe.outbox");
        return encode_pg_ops(ops);
    }

    /// What the outbox has recorded since it was last drained, as one
    /// changeset (empty if nothing). The outbox is written in the same
    /// transaction as the rows, by any connection, so nothing committed
    /// is ever missing from it.
    Changeset capture() {
        auto sv = fingerprint();
        if (sv != cached_sv) {
            cached_sv = sv;
            rescan();
        }
        return drain_outbox();
    }

    /// Rows build_diff left out because no message carries them
    /// (Master::rows_too_large).
    std::uint64_t rows_too_large = 0;

    /// `cs` (this engine's format) as changesets of at most `limit` bytes,
    /// cut between changes, as detail::split_changeset does for SQLite's.
    /// A change larger than `limit` by itself is in none; `too_big` is told
    /// its table, operation and size.
    /// A changeset that changes nothing, in this engine's format.
    Changeset empty_changeset() const { return encode_pg_ops({}); }

    std::vector<Changeset> split(
            const Changeset& cs, std::size_t limit,
            const std::function<void(const std::string&, int, std::size_t)>& too_big) {
        if (cs.size() <= limit) return {cs};
        std::vector<Changeset> parts;
        std::vector<PgOp> part;
        std::size_t bytes = 0;
        constexpr std::size_t kHeader = 5;  // version and count
        for (auto& op : decode_pg_ops(cs)) {
            const std::size_t size = encode_pg_ops({op}).size() - kHeader;
            if (size + kHeader > limit) {
                too_big(op.table,
                        op.op == OpType::Insert ? SQLITE_INSERT
                        : op.op == OpType::Delete ? SQLITE_DELETE : SQLITE_UPDATE,
                        size + kHeader);
                continue;
            }
            if (!part.empty() && kHeader + bytes + size > limit) {
                parts.push_back(encode_pg_ops(part));
                part.clear();
                bytes = 0;
            }
            bytes += size;
            part.push_back(std::move(op));
        }
        if (!part.empty()) parts.push_back(encode_pg_ops(part));
        return parts;
    }

    /// The diff for the ranges the replica hashed: rows to insert or
    /// replace, and rowids to delete. A row too large for one message is
    /// left out, logged and counted, so the rest still go. Returns how
    /// many were left out (DiffReadyMsg::withheld).
    std::uint64_t build_diff(const RowHashesMsg& msg, Changeset& patchset,
                             std::vector<TableDeletes>& deletes) {
        std::uint64_t withheld = 0;
        std::vector<PgOp> upserts;
        for (const auto& e : msg.entries) {
            auto* tbl = find_table(tables, e.table);
            if (!tbl) continue;
            std::map<std::int64_t, std::uint64_t> replica;
            for (const auto& run : e.runs) {
                for (std::int64_t i = 0; i < run.count; ++i)
                    replica[run.start_rowid + i] = run.hashes[static_cast<size_t>(i)];
            }
            auto mine = pg_row_hashes(pg, *tbl, e.lo, e.hi);
            std::set<std::int64_t> master_pks;
            for (const auto& row : mine) {
                master_pks.insert(row.rowid);
                auto it = replica.find(row.rowid);
                if (it == replica.end() || it->second != row.hash) {
                    auto vals = load_row_values(pg, *tbl, row.rowid);
                    PgOp op;
                    op.op = OpType::Insert;
                    op.table = tbl->name;
                    op.pk = row.rowid;
                    for (size_t i = 0; i < tbl->cols.size(); ++i)
                        op.new_row.push_back({tbl->cols[i].name, vals[i]});
                    if (const auto size = encode_pg_ops({op}).size();
                            size > kMaxChangesetBytes) {
                        ++rows_too_large;
                        ++withheld;
                        SQLPIPE_LOG(config.on_log, LogLevel::Error,
                                    "row {} of table '{}' is {} bytes, larger than one "
                                    "message carries ({} bytes): it is not sent",
                                    row.rowid, tbl->name, size, kMaxChangesetBytes);
                        continue;
                    }
                    upserts.push_back(std::move(op));
                }
            }
            std::vector<std::int64_t> del;
            for (const auto& [pk, _] : replica)
                if (!master_pks.count(pk)) del.push_back(pk);
            if (!del.empty())
                deletes.push_back({e.table, std::move(del)});
        }
        patchset = encode_pg_ops(upserts);
        return withheld;
    }
};

struct PgReplicaState {
    PGconn* pg;
    ReplicaConfig config;
    std::vector<PgTable> tables;

    explicit PgReplicaState(PGconn* c, ReplicaConfig cfg)
        : pg(c), config(std::move(cfg)) {
        pg_ensure_catalog(pg);
        rescan();
        SQLPIPE_LOG(config.on_log, LogLevel::Info,
                    "pg replica initialized at seq={}", read_seq());
    }

    /// Same triggers as the master so sqlift fingerprints match. Apply
    /// uses session_replication_role = replica so these do not fire.
    void rescan() {
        tables = pg_discover(pg, config.table_filter ? &*config.table_filter
                                                     : nullptr);
        pg_install_triggers(pg, tables);
    }

    SchemaVersion fingerprint() {
        return detail::compute_schema_fingerprint_pg(make_sqlift_exec(pg));
    }

    Seq read_seq() { return pg_read_seq(pg, config.seq_key); }
    /// Where the last complete diff's DiffReadyMsg::withheld is stored.
    std::string withheld_key() const { return config.seq_key + "_withheld"; }
    std::uint64_t read_withheld() {
        return static_cast<std::uint64_t>(pg_read_seq(pg, withheld_key()));
    }

    std::set<std::string> tracked() const {
        std::set<std::string> names;
        for (const auto& t : tables) names.insert(t.name);
        return names;
    }

    std::vector<BucketHashEntry> buckets() {
        return pg_all_buckets(pg, tables, config.bucket_size);
    }

    /// Row hashes for the ranges a NeedBuckets asks for, run-length encoded.
    RowHashesMsg row_hashes(const NeedBucketsMsg& m) {
        RowHashesMsg rh;
        for (const auto& range : m.ranges) {
            auto* tbl = find_table(tables, range.table);
            if (!tbl) continue;
            auto rows = pg_row_hashes(pg, *tbl, range.lo, range.hi);
            RowHashesEntry entry;
            entry.table = range.table;
            entry.lo = range.lo;
            entry.hi = range.hi;
            if (!rows.empty()) {
                RowHashRun run;
                run.start_rowid = rows.front().rowid;
                run.count = 0;
                std::int64_t expect = rows.front().rowid;
                for (const auto& row : rows) {
                    if (row.rowid != expect && run.count > 0) {
                        entry.runs.push_back(std::move(run));
                        run = RowHashRun{};
                        run.start_rowid = row.rowid;
                        run.count = 0;
                        expect = row.rowid;
                    }
                    run.hashes.push_back(row.hash);
                    run.count++;
                    expect = row.rowid + 1;
                }
                if (run.count > 0)
                    entry.runs.push_back(std::move(run));
            }
            rh.entries.push_back(std::move(entry));
        }
        return rh;
    }

    // The sender may only change tables this replica takes from it (T106).
    void require_tables(const std::vector<PgOp>& ops, const char* what) const {
        for (const auto& op : ops) {
            if (!find_table(tables, op.table)) {
                throw Error(ErrorCode::ProtocolError,
                            std::string(what) + " names a table this side "
                            "does not replicate from the sender: " + op.table);
            }
        }
    }

    /// Throws if the changeset cannot be read or names a table this side
    /// does not take from the sender. Changes nothing.
    void check_changeset(const Changeset& data) const {
        require_tables(decode_pg_ops(data), "changeset");
    }

    /// Rows and sequence of one live changeset, in one transaction.
    /// The parts of one changeset (ChangesetMsg::parts) as one, to apply
    /// in one transaction.
    Changeset join(const std::vector<Changeset>& parts) const {
        std::vector<PgOp> ops;
        for (const auto& part : parts) {
            for (auto& op : decode_pg_ops(part)) ops.push_back(std::move(op));
        }
        return encode_pg_ops(ops);
    }

    std::vector<ChangeEvent> apply_changeset(const Changeset& data, Seq new_seq) {
        auto ops = decode_pg_ops(data);
        pg_exec(pg, "BEGIN");
        try {
            pg_exec(pg, "SET LOCAL session_replication_role = replica");
            for (const auto& op : ops)
                apply_pg_op(pg, op, config, tables);
            pg_write_seq(pg, new_seq, config.seq_key);
            pg_exec(pg, "COMMIT");
        } catch (...) {
            try { pg_exec(pg, "ROLLBACK"); } catch (...) {}
            throw;
        }
        std::vector<ChangeEvent> evs;
        for (const auto& op : ops)
            evs.push_back(event_from_op(op));
        return evs;
    }

    /// Throws if the diff names a table this side does not take from the
    /// sender. Changes nothing.
    void check_diff(const DiffReadyMsg& m) const {
        for (const auto& td : m.deletes) {
            if (!find_table(tables, td.table)) {
                throw Error(ErrorCode::ProtocolError,
                            "diff delete names an untracked table");
            }
        }
        require_tables(decode_pg_ops(m.patchset), "diff patchset");
    }

    /// The upserts and deletes of a diff, in one transaction. A complete
    /// diff also stores its sequence.
    std::vector<ChangeEvent> apply_diff(const DiffReadyMsg& m) {
        auto ops = decode_pg_ops(m.patchset);
        pg_exec(pg, "BEGIN");
        try {
            pg_exec(pg, "SET CONSTRAINTS ALL DEFERRED");
            pg_exec(pg, "SET LOCAL session_replication_role = replica");
            // Every row the diff deletes or rewrites goes before any row
            // goes in, as in the SQLite engine: an insert that ran first
            // could collide on a UNIQUE value the diff is moving between
            // rows, a state the master never had.
            for (const auto& td : m.deletes) {
                auto* tbl = find_table(tables, td.table);
                std::string pk = tbl ? tbl->pk : "id";
                for (auto rid : td.rowids)
                    pg_exec(pg, "DELETE FROM " + pg_quote_id(td.table) +
                                    " WHERE " + pg_quote_id(pk) + " = " +
                                    std::to_string(rid));
            }
            for (const auto& op : ops) {
                if (op.op != OpType::Insert) continue;
                auto* tbl = find_table(tables, op.table);
                pg_exec(pg, "DELETE FROM " + pg_quote_id(op.table) + " WHERE " +
                                pg_quote_id(tbl ? tbl->pk : "id") + " = " +
                                std::to_string(op.pk));
            }
            for (const auto& op : ops) {
                try {
                    apply_pg_op(pg, op, config, tables);
                } catch (const Error& e) {
                    throw Error(e.code(), "diff row of table '" + op.table +
                                              "' with key " + std::to_string(op.pk) +
                                              " refused: " + e.what());
                }
            }
            if (!m.partial) {
                pg_write_seq(pg, m.seq, config.seq_key);
                pg_write_seq(pg, static_cast<Seq>(m.withheld), withheld_key());
            }
            pg_exec(pg, "COMMIT");
        } catch (...) {
            try { pg_exec(pg, "ROLLBACK"); } catch (...) {}
            throw;
        }
        std::vector<ChangeEvent> evs;
        for (const auto& op : ops)
            evs.push_back(event_from_op(op));
        return evs;
    }

    bool in_caller_txn() const {
        return PQtransactionStatus(pg) != PQTRANS_IDLE;
    }

    void begin_prediction() {
        if (in_caller_txn()) {
            throw Error(ErrorCode::InvalidState,
                        "prediction rejected: connection already in a transaction");
        }
        pg_exec(pg, "BEGIN");
        pg_exec(pg, "SAVEPOINT _sqlpipe_prediction");
    }

    void rollback_prediction() {
        try { pg_exec(pg, "ROLLBACK TO SAVEPOINT _sqlpipe_prediction"); }
        catch (...) {}
        try { pg_exec(pg, "ROLLBACK"); } catch (...) {}
    }
};

} // namespace sqlpipe

#endif // SQLPIPE_HAVE_POSTGRES
#endif // !EMSCRIPTEN
