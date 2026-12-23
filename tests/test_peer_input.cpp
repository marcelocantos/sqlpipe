// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0
//
// Bytes from the other side of a link never reach code written for trusted
// input (Mythos deep scan, 2026-12-24: S1 to S4). A malformed changeset is
// refused before SQLite's session reader sees it, a count is held to the
// bytes that follow it before anything is allocated for it, and a peer that
// says nothing about ownership does not hand the other side every table.
#include <doctest.h>
#include <sqlpipe.h>

#include <sqlite3.h>

#include <chrono>
#include <cstring>
#include <random>
#include <span>
#include <string>
#include <vector>

using namespace sqlpipe;

namespace sqlpipe::detail {
// Not in the header: the checker every received changeset passes.
void check_changeset_format(std::span<const std::uint8_t> data, const char* what);
}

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
            throw std::runtime_error(msg);
        }
    }
    std::string rows(const std::string& sql) {
        sqlite3_stmt* stmt = nullptr;
        sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, nullptr);
        std::string out;
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            for (int c = 0; c < sqlite3_column_count(stmt); ++c) {
                auto* t = sqlite3_column_text(stmt, c);
                out += t ? reinterpret_cast<const char*>(t) : "NULL";
                out += ",";
            }
            out += ";";
        }
        sqlite3_finalize(stmt);
        return out;
    }
};

using Bytes = std::vector<std::uint8_t>;

Bytes hex(const char* h) {
    Bytes b;
    for (std::size_t i = 0; h[i] && h[i + 1]; i += 2) {
        b.push_back(static_cast<std::uint8_t>(std::stoi(std::string(h + i, 2), nullptr, 16)));
    }
    return b;
}

const char* kSchema =
    "CREATE TABLE t (id INTEGER PRIMARY KEY, a TEXT, b BLOB);"
    "CREATE TABLE k (x TEXT, y INTEGER, v REAL, PRIMARY KEY (x, y));";

// Everything a session records of `writes` on a database holding kSchema:
// the changeset, or the patchset.
Bytes record(const std::string& writes, bool patchset) {
    DB d;
    d.exec(kSchema);
    d.exec("INSERT INTO t VALUES (1,'one',x'01'),(2,'two',NULL),(3,'',x'');"
           "INSERT INTO k VALUES ('a',1,1.5),('b',2,-0.0);");
    sqlite3_session* s = nullptr;
    sqlite3session_create(d.db, "main", &s);
    sqlite3session_attach(s, nullptr);
    d.exec(writes);
    int n = 0;
    void* p = nullptr;
    if (patchset) sqlite3session_patchset(s, &n, &p);
    else sqlite3session_changeset(s, &n, &p);
    Bytes out(static_cast<std::uint8_t*>(p), static_cast<std::uint8_t*>(p) + n);
    sqlite3_free(p);
    sqlite3session_delete(s);
    return out;
}

std::vector<std::string> writes() {
    return {
        "INSERT INTO t VALUES (4, 'four', x'00ff00'), (5, NULL, NULL)",
        "INSERT INTO t VALUES (6, '" + std::string(300, 'x') + "', randomblob(70000))",
        "UPDATE t SET a = 'uno' WHERE id = 1",
        "UPDATE t SET a = NULL, b = x'' WHERE id = 2",
        "DELETE FROM t WHERE id = 3",
        "INSERT INTO k VALUES ('c', 3, 2.25)",
        "UPDATE k SET v = 9.5 WHERE x = 'a'",
        "DELETE FROM k WHERE x = 'b'",
        "UPDATE t SET a = 'z' WHERE id = 1; DELETE FROM k; INSERT INTO t VALUES (9,'n',NULL)",
    };
}

// SQLite reads `data` to its end without error.
bool sqlite_reads(const Bytes& data) {
    sqlite3_changeset_iter* it = nullptr;
    if (sqlite3changeset_start(&it, static_cast<int>(data.size()),
                               const_cast<std::uint8_t*>(data.data())) != SQLITE_OK) {
        return false;
    }
    int rc;
    while ((rc = sqlite3changeset_next(it)) == SQLITE_ROW) {}
    sqlite3changeset_finalize(it);
    return rc == SQLITE_DONE;
}

bool accepted(const Bytes& data) {
    try {
        detail::check_changeset_format(data, "test");
        return true;
    } catch (const Error& e) {
        CHECK(e.code() == ErrorCode::ProtocolError);
        return false;
    }
}

// sqlpipe replicates tables keyed by their rowid.
const char* kLinkSchema = "CREATE TABLE t (id INTEGER PRIMARY KEY, a TEXT, b BLOB);";

// A Master and a Live Replica of kLinkSchema, rows in both.
struct Link {
    DB m, r;
    std::unique_ptr<Master> master;
    std::unique_ptr<Replica> replica;
    Link() {
        m.exec(kLinkSchema);
        r.exec(kLinkSchema);
        m.exec("INSERT INTO t VALUES (1,'one',NULL)");
        master = std::make_unique<Master>(m.db);
        replica = std::make_unique<Replica>(r.db);
        sync_handshake(*master, *replica);
        REQUIRE(replica->state() == Replica::State::Live);
    }
};

} // namespace

TEST_CASE("peer input: every changeset and patchset a session writes passes the check") {
    for (const auto& w : writes()) {
        for (bool patchset : {false, true}) {
            CAPTURE(w);
            CAPTURE(patchset);
            auto cs = record(w, patchset);
            REQUIRE(!cs.empty());
            CHECK(accepted(cs));
        }
    }
    // A changegroup's output, of several, and an inverted changeset.
    sqlite3_changegroup* g = nullptr;
    sqlite3changegroup_new(&g);
    for (const auto& w : writes()) {
        auto cs = record(w, false);
        sqlite3changegroup_add(g, static_cast<int>(cs.size()), cs.data());
    }
    int n = 0;
    void* p = nullptr;
    sqlite3changegroup_output(g, &n, &p);
    Bytes grouped(static_cast<std::uint8_t*>(p), static_cast<std::uint8_t*>(p) + n);
    sqlite3_free(p);
    sqlite3changegroup_delete(g);
    CHECK(accepted(grouped));
    auto cs = record(writes()[8], false);
    sqlite3changeset_invert(static_cast<int>(cs.size()), cs.data(), &n, &p);
    Bytes inverted(static_cast<std::uint8_t*>(p), static_cast<std::uint8_t*>(p) + n);
    sqlite3_free(p);
    CHECK(accepted(inverted));
}

TEST_CASE("peer input: a cut or changed changeset that passes the check is one SQLite reads") {
    // Every prefix, and many single-byte changes, of real changesets. What
    // the check lets through SQLite must read to its end: under the
    // sanitizers this is also the proof that nothing it passes reads out of
    // bounds.
    std::mt19937 rng(20261224);
    std::size_t passed = 0, refused = 0;
    for (const auto& w : writes()) {
        for (bool patchset : {false, true}) {
            const auto cs = record(w, patchset);
            const std::size_t cut_limit = std::min<std::size_t>(cs.size(), 600);
            for (std::size_t cut = 1; cut < cut_limit; ++cut) {
                Bytes prefix(cs.begin(), cs.begin() + static_cast<std::ptrdiff_t>(cut));
                if (accepted(prefix)) {
                    ++passed;
                    CHECK(sqlite_reads(prefix));
                } else {
                    ++refused;
                }
            }
            for (int i = 0; i < 400; ++i) {
                Bytes changed = cs;
                const auto at = std::uniform_int_distribution<std::size_t>(
                    0, std::min<std::size_t>(changed.size(), 600) - 1)(rng);
                changed[at] = static_cast<std::uint8_t>(rng());
                if (accepted(changed)) {
                    ++passed;
                    CHECK(sqlite_reads(changed));
                } else {
                    ++refused;
                }
            }
        }
    }
    CHECK(passed > 0);
    CHECK(refused > 0);
}

TEST_CASE("peer input: the check refuses what SQLite's reader would trip on") {
    // t(id PK, a, b): 'T', 3 columns, key flags, "t", NUL.
    const std::string head = "540301000074" "00";
    auto bytes = [&](const std::string& rest) { return hex((head + rest).c_str()); };

    // Sound, for contrast: an insert of (1, NULL, NULL), and an update of
    // row 1's a to 'z' whose old a is undefined.
    CHECK(accepted(bytes("1200" "010000000000000001" "05" "05")));
    CHECK(accepted(bytes("1700" "010000000000000001" "00" "00"
                         "00" "03017a" "00")));

    SUBCASE("a table name with no NUL (the endless loop)") {
        CHECK_FALSE(accepted(hex("5403ffffffffffffffffffffffffffffffffffffffffffffffffffffff")));
        CHECK_FALSE(accepted(hex("5403010000747474")));
    }
    SUBCASE("an update whose old key is undefined (the null read)") {
        CHECK_FALSE(accepted(bytes("1700" "00" "00" "00" "01000000000000000105" "00")));
    }
    SUBCASE("a record cut short (the over-read)") {
        CHECK_FALSE(accepted(bytes("1200" "01000000000000")));          // integer short
        CHECK_FALSE(accepted(bytes("1200" "010000000000000001" "03ff")));  // varint cut
        CHECK_FALSE(accepted(bytes("1200" "010000000000000001" "0305ab" "05")));  // text short
        CHECK_FALSE(accepted(bytes("1200" "010000000000000001" "05")));  // a value missing
    }
    SUBCASE("an insert or delete with an undefined value") {
        CHECK_FALSE(accepted(bytes("1200" "010000000000000001" "00" "05")));
        CHECK_FALSE(accepted(bytes("0900" "010000000000000001" "05" "00")));
    }
    SUBCASE("a header without a key, columns, or name") {
        CHECK_FALSE(accepted(hex("5403000000740012000100000000000000010505")));
        CHECK_FALSE(accepted(hex("540000")));
        CHECK_FALSE(accepted(hex("5403010000" "00" "1200" "010000000000000001" "05" "05")));
        CHECK_FALSE(accepted(hex("54ffffffff0f")));  // more columns than SQLite allows
    }
    SUBCASE("a change before a header, an unknown operation, type or flag") {
        CHECK_FALSE(accepted(hex("1200010000000000000001")));
        CHECK_FALSE(accepted(bytes("1300" "010000000000000001" "05" "05")));
        CHECK_FALSE(accepted(bytes("1200" "010000000000000001" "06" "05")));
        CHECK_FALSE(accepted(bytes("1260" "010000000000000001" "05" "05")));
        CHECK_FALSE(accepted(bytes("12")));
    }
    SUBCASE("a patchset's delete carries its key alone, and that key is defined") {
        const std::string phead = "500301000074" "00";
        CHECK(accepted(hex((phead + "0900" "010000000000000001").c_str())));
        CHECK_FALSE(accepted(hex((phead + "0900" "00").c_str())));
        // A patchset update names its key.
        CHECK(accepted(hex((phead + "1700" "010000000000000001" "03017a" "00").c_str())));
        CHECK_FALSE(accepted(hex((phead + "1700" "00" "03017a" "00").c_str())));
    }
}

TEST_CASE("peer input: the scan's three messages are refused and the replica goes on") {
    // The inputs repro/ found (hang, null-deref, over-read), as the master's
    // changeset seq 2. Each used to hang or crash the replica.
    const char* inputs[] = {
        "5403ffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "540301000074001760000106000000000000000000001e000000005403",
        "540301000074001700010000000000ffffff020000001e000000005403",
        // The second with a sound indirect flag, so the undefined key is
        // what is refused.
        "540301000074001700000106000000000000000000001e000000005403",
    };
    for (const char* h : inputs) {
        CAPTURE(h);
        Link link;
        const auto seq = link.replica->current_seq();
        const auto before = link.r.rows("SELECT * FROM t");
        const auto started = std::chrono::steady_clock::now();
        ChangesetMsg cs;
        cs.seq = seq + 1;
        cs.data = hex(h);
        Message wire = deserialize(serialize(Message{cs}));
        CHECK_THROWS_AS(link.replica->handle_message(wire), Error);
        CHECK(std::chrono::steady_clock::now() - started < std::chrono::seconds(5));
        // Nothing moved, and the link still works.
        CHECK(link.replica->state() == Replica::State::Live);
        CHECK(link.replica->current_seq() == seq);
        CHECK(link.r.rows("SELECT * FROM t") == before);
        link.m.exec("INSERT INTO t VALUES (2,'two',NULL)");
        for (auto& om : link.master->flush()) {
            for (auto& back : link.replica->handle_message(om.msg).messages) {
                for (auto& again : link.master->handle_message(back.msg)) {
                    link.replica->handle_message(again.msg);
                }
            }
        }
        CHECK(link.r.rows("SELECT * FROM t") == link.m.rows("SELECT * FROM t"));
    }
}

TEST_CASE("peer input: a batch with one malformed changeset applies none of it") {
    Link link;
    link.m.exec("INSERT INTO t VALUES (2,'two',NULL)");
    auto flushed = link.master->flush();
    REQUIRE(flushed.size() == 1);
    ChangesetMsg bad;
    bad.seq = link.replica->current_seq() + 2;
    bad.data = hex("5403010000747474");
    std::vector<Message> batch{flushed[0].msg, bad};
    CHECK_THROWS_AS(link.replica->handle_messages(batch), Error);
    CHECK(link.r.rows("SELECT id FROM t") == "1,;");
}

TEST_CASE("peer input: a malformed changeset or diff is refused in every phase, and changes nothing") {
    // Refused as it arrives, before the session looks at it: the state and
    // the sequence stay, and the error says it is the sender's.
    const auto bad = hex("5403010000747474");  // a table name with no NUL
    for (int phase = 0; phase < 4; ++phase) {
        CAPTURE(phase);
        DB m, r;
        m.exec(kLinkSchema);
        r.exec(kLinkSchema);
        Master master(m.db);
        Replica replica(r.db);
        if (phase == 1) replica.hello();
        if (phase == 2) replica.converge();
        if (phase == 3) sync_handshake(master, replica);
        const auto state = replica.state();
        const auto seq = replica.current_seq();
        ChangesetMsg cs;
        cs.seq = seq + 1;
        cs.data = bad;
        DiffReadyMsg diff{seq + 1, bad, {}};
        for (const Message& msg : {Message{cs}, Message{diff}}) {
            try {
                replica.handle_message(msg);
                FAIL("accepted a malformed message");
            } catch (const Error& e) {
                CHECK(e.code() == ErrorCode::ProtocolError);
            }
            CHECK(replica.state() == state);
            CHECK(replica.current_seq() == seq);
        }
    }
}

TEST_CASE("peer input: a count is held to the bytes that follow it") {
    // [u32 len][tag][...][u32 count] and nothing after: before, each of
    // these allocated count elements (612 MB for RowHashes) before the
    // first read failed.
    auto msg = [](std::uint8_t tag, Bytes body) {
        Bytes out(4);
        body.insert(body.begin(), tag);
        const auto n = static_cast<std::uint32_t>(body.size());
        std::memcpy(out.data(), &n, 4);  // little-endian hosts only, as the suite
        out.insert(out.end(), body.begin(), body.end());
        return out;
    };
    const Bytes many{0x7f, 0x96, 0x98, 0x00};  // 9,999,999
    auto refused = [&](const Bytes& wire) {
        try {
            deserialize(wire);
        } catch (const Error& e) {
            CHECK(e.code() == ErrorCode::ProtocolError);
            return std::string(e.what()).find("more than the message holds") != std::string::npos;
        }
        return false;
    };
    const Bytes seq8(8, 0);
    const Bytes empty_fp{0, 0, 0, 0};
    const Bytes empty_cs{0, 0, 0, 0};
    auto cat = [](std::initializer_list<Bytes> parts) {
        Bytes out;
        for (const auto& p : parts) out.insert(out.end(), p.begin(), p.end());
        return out;
    };
    CHECK(refused(msg(0x0C, many)));                                          // RowHashes entries
    CHECK(refused(msg(0x0B, many)));                                          // NeedBuckets
    CHECK(refused(msg(0x0A, cat({seq8, {7, 0, 0, 0}, empty_fp, many}))));     // BucketHashes
    CHECK(refused(msg(0x01, cat({{7, 0, 0, 0}, empty_fp, many}))));           // Hello tables
    CHECK(refused(msg(0x0D, cat({seq8, empty_cs, many}))));                   // DiffReady deletes
    CHECK(refused(msg(0x0D, cat({seq8, empty_cs, {1, 0, 0, 0}, {1, 0, 0, 0, 't'}, many}))));
    // A RowHashes run: one entry, one run, then a hash count with no hashes.
    CHECK(refused(msg(0x0C, cat({{1, 0, 0, 0}, {1, 0, 0, 0, 't'}, seq8, seq8, many}))));
    CHECK(refused(msg(0x0C, cat({{1, 0, 0, 0}, {1, 0, 0, 0, 't'}, seq8, seq8, {1, 0, 0, 0},
                                 seq8, {0x7f, 0x96, 0x98, 0, 0, 0, 0, 0}}))));
    // A BucketHashes scope claiming a thousand tables in four bytes.
    CHECK(refused(msg(0x0A, cat({seq8, {7, 0, 0, 0}, empty_fp, {0, 0, 0, 0}, seq8, {1},
                                 {0xe8, 0x03, 0, 0}}))));
    // An LZ4 changeset too short to say its length.
    CHECK_THROWS_AS(deserialize(msg(0x03, cat({seq8, {2, 0, 0, 0}, {0x01, 0x00}}))), Error);
}

TEST_CASE("peer input: a peer that says nothing about ownership refuses the claim") {
    auto setup = [](DB& d) {
        d.exec("CREATE TABLE accounts (id INTEGER PRIMARY KEY, owner TEXT);"
               "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT);");
    };
    DB s, c;
    setup(s);
    setup(c);
    s.exec("INSERT INTO accounts VALUES (1,'alice'),(2,'bob'); INSERT INTO notes VALUES (1,'n')");
    c.exec("INSERT INTO accounts VALUES (9,'mallory')");

    auto run = [&](PeerConfig sc) {
        sc.role = PeerRole::Server;
        PeerConfig cc;
        cc.role = PeerRole::Client;
        cc.owned_tables = {"*"};
        Peer server(s.db, sc), client(c.db, cc);
        std::optional<ErrorMsg> failure;
        auto to_server = client.start();
        for (int round = 0; round < 40 && !to_server.empty(); ++round) {
            std::vector<PeerOutMessage> next;
            for (auto& m : to_server) {
                for (auto& r : server.handle_message(m.msg).messages) {
                    if (auto* e = std::get_if<ErrorMsg>(&r.msg.payload)) failure = *e;
                    for (auto& back : client.handle_message(r.msg).messages) {
                        next.push_back(back);
                    }
                }
            }
            to_server = std::move(next);
        }
        return failure;
    };

    SUBCASE("default: refused, and the server's rows stay") {
        auto failure = run(PeerConfig{});
        REQUIRE(failure);
        CHECK(failure->code == ErrorCode::OwnershipRejected);
        CHECK(s.rows("SELECT * FROM accounts ORDER BY id") == "1,alice,;2,bob,;");
        CHECK(s.rows("SELECT * FROM notes") == "1,n,;");
    }
    SUBCASE("a table_filter holds the claim to it") {
        PeerConfig sc;
        sc.table_filter = std::set<std::string>{"notes"};
        auto failure = run(sc);
        REQUIRE(failure);
        CHECK(failure->code == ErrorCode::OwnershipRejected);
        CHECK(s.rows("SELECT * FROM accounts ORDER BY id") == "1,alice,;2,bob,;");
    }
    SUBCASE("approve_any_ownership: the old behaviour, asked for") {
        PeerConfig sc;
        sc.approve_any_ownership = true;
        CHECK_FALSE(run(sc));
        CHECK(s.rows("SELECT * FROM accounts ORDER BY id") == "9,mallory,;");
    }
    SUBCASE("approve_ownership decides") {
        PeerConfig sc;
        sc.approve_ownership = [](const std::set<std::string>& t) { return t.size() == 1; };
        auto failure = run(sc);
        REQUIRE(failure);
        CHECK(failure->code == ErrorCode::OwnershipRejected);
    }
}
