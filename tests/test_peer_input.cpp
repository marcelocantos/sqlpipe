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

#include <algorithm>
#include <chrono>
#include <memory>
#include <cstring>
#include <random>
#include <span>
#include <string>
#include <vector>

using namespace sqlpipe;

namespace sqlpipe::detail {
// Not in the header: the checker every received changeset passes.
enum class ChangesetKind { Any, Changeset, InsertPatchset };
void check_changeset_format(std::span<const std::uint8_t> data, const char* what,
                            ChangesetKind kind);
// Not in the header: what a held message costs, the one charge for every
// kind a peer can send.
std::size_t held_bytes(const Message& msg);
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

// Everything else of SQLite's that reads a received changeset: a
// changegroup joining it to `other` (as a replica joins a changeset's
// parts), and an apply to a database holding kSchema and its rows. Under
// the sanitizers, what the check passes must be safe for each; the result
// of each is not this test's business.
//
// One byte of slack after each copy given to the changegroup: SQLite 3.48
// itself reads one past a patchset that ends in a delete, whatever wrote it
// (sessionChangeHash reads a column's type before it asks whether the
// column is in the key). sqlpipe never gives a changegroup a patchset
// delete: a diff and a scoped share carry inserts alone (ChangesetKind).
void sqlite_takes(const Bytes& data, const Bytes& other) {
    auto padded = [](const Bytes& b) {
        auto out = std::make_unique<std::uint8_t[]>(b.size() + 1);
        std::copy(b.begin(), b.end(), out.get());
        return out;
    };
    const auto data_copy = padded(data), other_copy = padded(other);
    sqlite3_changegroup* g = nullptr;
    sqlite3changegroup_new(&g);
    if (sqlite3changegroup_add(g, static_cast<int>(data.size()), data_copy.get()) == SQLITE_OK &&
        !other.empty()) {
        sqlite3changegroup_add(g, static_cast<int>(other.size()), other_copy.get());
    }
    int n = 0;
    void* p = nullptr;
    sqlite3changegroup_output(g, &n, &p);
    sqlite3_free(p);
    sqlite3changegroup_delete(g);

    DB d;
    d.exec(kSchema);
    d.exec("INSERT INTO t VALUES (1,'one',x'01'),(2,'two',NULL),(3,'',x'');"
           "INSERT INTO k VALUES ('a',1,1.5),('b',2,-0.0);");
    for (int action : {SQLITE_CHANGESET_OMIT, SQLITE_CHANGESET_REPLACE}) {
        d.exec("SAVEPOINT s");
        sqlite3changeset_apply(
            d.db, static_cast<int>(data.size()), const_cast<std::uint8_t*>(data.data()),
            nullptr,
            [](void* ctx, int conflict, sqlite3_changeset_iter*) -> int {
                if (conflict == SQLITE_CHANGESET_DATA || conflict == SQLITE_CHANGESET_CONFLICT) {
                    return *static_cast<int*>(ctx);
                }
                return SQLITE_CHANGESET_OMIT;
            },
            &action);
        d.exec("ROLLBACK TO s; RELEASE s");
    }
}

bool accepted(const Bytes& data) {
    try {
        detail::check_changeset_format(data, "test", detail::ChangesetKind::Any);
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
    // Every prefix, many single-byte changes, and changes to its structure
    // (a table section repeated, under another case or not; a header's kind
    // or width changed; a key's type changed) of real changesets. What the
    // check lets through SQLite must read to its end, join to another in a
    // changegroup, and apply: under the sanitizers this is also the proof
    // that nothing it passes reads or writes out of bounds.
    std::mt19937 rng(20261224);
    std::size_t passed = 0, refused = 0;
    const auto all = writes();
    auto try_one = [&](const Bytes& data, const Bytes& other) {
        if (accepted(data)) {
            ++passed;
            CHECK(sqlite_reads(data));
            sqlite_takes(data, other);
        } else {
            ++refused;
        }
    };
    for (std::size_t wi = 0; wi < all.size(); ++wi) {
        for (bool patchset : {false, true}) {
            const auto cs = record(all[wi], patchset);
            const auto other = record(all[(wi + 1) % all.size()], patchset);
            const std::size_t cut_limit = std::min<std::size_t>(cs.size(), 600);
            for (std::size_t cut = 1; cut < cut_limit; ++cut) {
                try_one(Bytes(cs.begin(), cs.begin() + static_cast<std::ptrdiff_t>(cut)), other);
            }
            for (int i = 0; i < 400; ++i) {
                Bytes changed = cs;
                const auto at = std::uniform_int_distribution<std::size_t>(
                    0, std::min<std::size_t>(changed.size(), 600) - 1)(rng);
                changed[at] = static_cast<std::uint8_t>(rng());
                try_one(changed, other);
            }
            // Structure: the whole repeated, and repeated with its table's
            // name in capitals; a header's kind flipped; a byte that is a
            // type 1 to 4 made a NULL; the column count moved by one.
            Bytes twice = cs;
            twice.insert(twice.end(), cs.begin(), cs.end());
            try_one(twice, other);
            Bytes upper = cs;  // the first table's name; its width fits a byte
            for (std::size_t j = 2u + cs[1]; j < cs.size() && cs[j]; ++j) {
                if (cs[j] >= 'a' && cs[j] <= 'z') upper[j] = static_cast<std::uint8_t>(cs[j] - 32);
            }
            Bytes twice_upper = cs;
            twice_upper.insert(twice_upper.end(), upper.begin(), upper.end());
            try_one(twice_upper, other);
            Bytes flipped = cs;
            flipped[0] = flipped[0] == 'T' ? 'P' : 'T';
            try_one(flipped, other);
            Bytes mixed = cs;
            mixed.insert(mixed.end(), flipped.begin(), flipped.end());
            try_one(mixed, other);
            for (std::size_t i = 0; i < std::min<std::size_t>(cs.size(), 300); ++i) {
                if (cs[i] < SQLITE_INTEGER || cs[i] > SQLITE_BLOB) continue;
                Bytes nulled = cs;
                nulled[i] = SQLITE_NULL;
                try_one(nulled, other);
            }
            for (int delta : {-1, 1}) {
                Bytes wider = cs;
                wider[1] = static_cast<std::uint8_t>(wider[1] + delta);
                try_one(wider, other);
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
    // row 1's a from 'y' to 'z' (a changeset's update names the old value
    // of each column it sets, and leaves the new key undefined).
    CHECK(accepted(bytes("1200" "010000000000000001" "05" "05")));
    CHECK(accepted(bytes("1700" "010000000000000001" "030179" "00"
                         "00" "03017a" "00")));
    // Not what a writer makes: the old a undefined (SQLite's reader drops
    // the new one), the key's new value given, nothing changed.
    CHECK_FALSE(accepted(bytes("1700" "010000000000000001" "00" "00"
                               "00" "03017a" "00")));
    CHECK_FALSE(accepted(bytes("1700" "010000000000000001" "030179" "00"
                               "010000000000000001" "03017a" "00")));
    CHECK_FALSE(accepted(bytes("1700" "010000000000000001" "00" "00" "00" "00" "00")));
    CHECK_FALSE(accepted(bytes("1700" "010000000000000001" "030179" "00"
                               "00" "030179" "00")));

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
    SUBCASE("a table_filter bounds a claim but does not approve it") {
        PeerConfig sc;
        sc.table_filter = std::set<std::string>{"accounts", "notes"};
        auto failure = run(sc);
        REQUIRE(failure);
        CHECK(failure->code == ErrorCode::OwnershipRejected);
        CHECK(s.rows("SELECT * FROM accounts ORDER BY id") == "1,alice,;2,bob,;");
        // Approved, and still held to the filter.
        sc.approve_any_ownership = true;
        CHECK_FALSE(run(sc));
        sc.table_filter = std::set<std::string>{"notes"};
        auto outside = run(sc);
        REQUIRE(outside);
        CHECK(outside->code == ErrorCode::OwnershipRejected);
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

// ── What SQLite's own writers guarantee, and its readers assume ─────────
//
// Mythos review of the first round (2026-12-24): the check held each piece
// of a changeset to the format alone, while SQLite's apply and changegroup,
// and sqlpipe's own walkers, carry state from one piece to the next and
// trust what a session writer always does. Each case below crashed, read
// out of bounds, or cost far more than its bytes before the check held the
// writer's invariants too.

namespace {

// A changeset or patchset written by hand, byte by byte.
struct Writer {
    Bytes b;
    Writer& header(char kind, const Bytes& key_flags, const std::string& name) {
        b.push_back(static_cast<std::uint8_t>(kind));
        varint(key_flags.size());
        b.insert(b.end(), key_flags.begin(), key_flags.end());
        b.insert(b.end(), name.begin(), name.end());
        b.push_back(0);
        return *this;
    }
    Writer& op(int code) {
        b.push_back(static_cast<std::uint8_t>(code));
        b.push_back(0);
        return *this;
    }
    Writer& integer(std::int64_t v) {
        b.push_back(SQLITE_INTEGER);
        for (int i = 7; i >= 0; --i) b.push_back(static_cast<std::uint8_t>(static_cast<std::uint64_t>(v) >> (8 * i)));
        return *this;
    }
    Writer& real_bits(std::uint64_t bits) {
        b.push_back(SQLITE_FLOAT);
        for (int i = 7; i >= 0; --i) b.push_back(static_cast<std::uint8_t>(bits >> (8 * i)));
        return *this;
    }
    Writer& text(const std::string& s) {
        b.push_back(SQLITE_TEXT);
        varint(s.size());
        b.insert(b.end(), s.begin(), s.end());
        return *this;
    }
    Writer& null() { b.push_back(SQLITE_NULL); return *this; }
    Writer& undefined() { b.push_back(0); return *this; }
    Writer& varint(std::uint64_t v) {
        std::uint8_t tmp[10];
        int n = 0;
        do { tmp[n++] = static_cast<std::uint8_t>(v & 0x7f); v >>= 7; } while (v);
        for (int i = n - 1; i >= 0; --i) b.push_back(static_cast<std::uint8_t>(tmp[i] | (i ? 0x80 : 0)));
        return *this;
    }
};

Bytes flags(std::size_t ncol, std::size_t key = 0) {
    Bytes f(ncol, 0);
    f[key] = 1;
    return f;
}

// Values the events of a result hold: what a message made this side build.
std::size_t values_in(const HandleResult& r) {
    std::size_t n = 0;
    for (const auto& ev : r.changes) n += ev.old_values.size() + ev.new_values.size();
    return n;
}

// The replica's answer to `msg`: refused with ProtocolError (true), or
// handled (false).
bool refused_by(Replica& replica, const Message& msg, HandleResult* out = nullptr) {
    try {
        auto r = replica.handle_message(msg);
        if (out) *out = std::move(r);
        return false;
    } catch (const Error& e) {
        CHECK(e.code() == ErrorCode::ProtocolError);
        return true;
    }
}

ChangesetMsg next_changeset(Link& link, Bytes data, bool scoped = false) {
    ChangesetMsg cs;
    cs.seq = link.replica->current_seq() + 1;
    cs.data = std::move(data);
    cs.scoped = scoped;
    // As a transport delivers it: decoded from the wire, sized exactly.
    return std::get<ChangesetMsg>(deserialize(serialize(Message{cs})));
}

}  // namespace

TEST_CASE("peer input: a table named in two headers is refused, whatever its case or shape") {
    // SQLite's apply reads a table's shape when the name changes, ignoring
    // case. A second header for the same table with more columns wrote past
    // the update mask it sized for the first (sessionUpdateFind).
    for (const char* again : {"t", "T"}) {
        CAPTURE(again);
        Link link;
        Writer w;
        w.header('T', flags(3), "t").op(SQLITE_UPDATE)
            .integer(1).text("one").undefined()
            .undefined().text("x").undefined();
        w.header('T', flags(64), again).op(SQLITE_UPDATE).integer(1);
        for (int c = 1; c < 64; ++c) w.text("o" + std::to_string(c));
        w.undefined();
        for (int c = 1; c < 64; ++c) w.text("n" + std::to_string(c));
        const auto before = link.r.rows("SELECT * FROM t");
        CHECK(refused_by(*link.replica, next_changeset(link, w.b)));
        CHECK(link.r.rows("SELECT * FROM t") == before);
        // The same twice in a diff: sqlpipe's own walker kept the first
        // header's key columns by name.
        Writer d;
        d.header('P', flags(3), "t").op(SQLITE_INSERT).integer(7).text("a").null();
        d.header('P', flags(2, 1), again).op(SQLITE_INSERT).text("k").integer(8);
        CHECK(refused_by(*link.replica, next_changeset(link, d.b, /*scoped=*/true)));
        CHECK(link.r.rows("SELECT * FROM t") == before);
    }
}

TEST_CASE("peer input: changeset and patchset tables are not mixed in one buffer") {
    // SQLite retries a table's deferred changes in the form of the header it
    // is reading by then; its writers never mix the two.
    Writer w;
    w.header('T', flags(3), "t").op(SQLITE_INSERT).integer(7).text("a").null();
    w.header('P', flags(3), "u").op(SQLITE_INSERT).integer(8).text("b").null();
    CHECK_FALSE(accepted(w.b));
    Writer p;
    p.header('P', flags(3), "t").op(SQLITE_INSERT).integer(7).text("a").null();
    p.header('T', flags(3), "u").op(SQLITE_INSERT).integer(8).text("b").null();
    CHECK_FALSE(accepted(p.b));
}

TEST_CASE("peer input: a key value is never NULL") {
    // SQLite does not record a row whose key is NULL, and hashes a key as
    // a number or a string: a NULL there was read as a length (a wild read
    // in sqlite3changegroup_add, which joins a changeset's parts).
    Link link;
    Writer a, b;
    a.header('T', flags(3), "t").op(SQLITE_INSERT).integer(7).text("a").null();
    b.header('T', flags(3), "t").op(SQLITE_INSERT).null().null().null();
    auto first = next_changeset(link, a.b);
    auto second = first;
    second.data = b.b;
    first.parts = second.parts = 2;
    second.part = 1;
    const auto before = link.r.rows("SELECT * FROM t");
    CHECK_FALSE(refused_by(*link.replica, Message{first}));
    CHECK(refused_by(*link.replica, Message{std::get<ChangesetMsg>(
        deserialize(serialize(Message{second})))}));
    CHECK(link.r.rows("SELECT * FROM t") == before);
    // In every record that carries the key.
    const auto head = [](char kind) { Writer w; w.header(kind, flags(3), "t"); return w; };
    CHECK_FALSE(accepted(head('T').op(SQLITE_DELETE).null().text("a").null().b));
    CHECK_FALSE(accepted(head('T').op(SQLITE_UPDATE).null().text("a").undefined()
                              .undefined().text("b").undefined().b));
    CHECK_FALSE(accepted(head('P').op(SQLITE_DELETE).null().b));
    CHECK_FALSE(accepted(head('P').op(SQLITE_UPDATE).null().text("b").undefined().b));
}

TEST_CASE("peer input: a message materialises no more values than it has bytes") {
    // A header may claim up to 32767 columns, and a patchset's delete
    // carries its key alone: eleven bytes made the replica build a
    // 4096-value event for a table SQLite then skipped, and report deletes
    // that never happened (1,369 bytes compressed cost 328 MB).
    Link link;
    Writer w;
    w.header('P', flags(4096), "t");
    for (int i = 0; i < 200; ++i) w.op(SQLITE_DELETE).integer(1);
    const auto before = link.r.rows("SELECT * FROM t");
    HandleResult r;
    const bool refused = refused_by(*link.replica, next_changeset(link, w.b, /*scoped=*/true), &r);
    CHECK(values_in(r) <= w.b.size());
    CHECK(refused);
    CHECK(link.r.rows("SELECT * FROM t") == before);
}

TEST_CASE("peer input: rows of a table whose shape SQLite skips are not reported") {
    // A header wider than this side's table (a column the sender has and
    // this side does not yet) is skipped by SQLite's apply. Its rows were
    // reported all the same, as deletes and inserts that never happened.
    Link link;
    Writer w;
    w.header('T', flags(4), "t").op(SQLITE_DELETE).integer(1).text("one").null().null();
    const auto before = link.r.rows("SELECT * FROM t");
    HandleResult r;
    REQUIRE_FALSE(refused_by(*link.replica, next_changeset(link, w.b), &r));
    CHECK(r.changes.empty());
    CHECK(link.r.rows("SELECT * FROM t") == before);
    // Narrower is SQLite's to take: a column this side has and the sender
    // does not yet gets its default.
    Writer n;
    n.header('T', flags(2), "t").op(SQLITE_INSERT).integer(5).text("five");
    REQUIRE_FALSE(refused_by(*link.replica, next_changeset(link, n.b), &r));
    CHECK(r.changes.size() == 1);
    CHECK(link.r.rows("SELECT * FROM t WHERE id = 5") == "5,five,NULL,;");
}

TEST_CASE("peer input: what else a session writer always does") {
    const auto head = [](char kind) { Writer w; w.header(kind, flags(3), "t"); return w; };
    // Sound, for contrast.
    CHECK(accepted(head('T').op(SQLITE_INSERT).integer(1).real_bits(0x3ff8000000000000ULL)
                       .null().b));
    SUBCASE("a REAL is never NaN: SQLite stores none, and reads one back as NULL") {
        CHECK_FALSE(accepted(head('T').op(SQLITE_INSERT).integer(1)
                                 .real_bits(0x7ff8000000000000ULL).null().b));
        CHECK_FALSE(accepted(head('T').op(SQLITE_INSERT).integer(1)
                                 .real_bits(0xfff0000000000001ULL).null().b));
        CHECK(accepted(head('T').op(SQLITE_INSERT).integer(1)
                           .real_bits(0x7ff0000000000000ULL).null().b));  // infinity
    }
    SUBCASE("a length is in its shortest form") {
        Writer w = head('T');
        w.op(SQLITE_INSERT).integer(1);
        w.b.insert(w.b.end(), {SQLITE_TEXT, 0x80, 0x01, 'a'});  // 1, in two bytes
        w.null();
        CHECK_FALSE(accepted(w.b));
        Writer c;
        c.b = {'T', 0x80, 0x03, 1, 0, 0, 't', 0};
        c.op(SQLITE_INSERT).integer(1).null().null();
        CHECK_FALSE(accepted(c.b));
    }
    SUBCASE("a header has a change after it") {
        CHECK_FALSE(accepted(head('T').b));
        Writer w = head('T');
        w.header('T', flags(3), "u").op(SQLITE_INSERT).integer(1).null().null();
        CHECK_FALSE(accepted(w.b));
    }
    SUBCASE("key flags are the key's column numbers, 1 to its width") {
        Writer w;
        w.header('T', {1, 1, 0}, "k").op(SQLITE_INSERT).integer(1).integer(2).null();
        CHECK_FALSE(accepted(w.b));
        Writer x;
        x.header('T', {2, 0, 0}, "k").op(SQLITE_INSERT).integer(1).null().null();
        CHECK_FALSE(accepted(x.b));
        Writer ok;
        ok.header('T', {2, 1, 0}, "k").op(SQLITE_INSERT).integer(1).integer(2).null();
        CHECK(accepted(ok.b));
    }
    SUBCASE("a diff, and a scoped share, carry inserts in a patchset; a changeset is a changeset") {
        Link link;
        Writer del;
        del.header('P', flags(3), "t").op(SQLITE_DELETE).integer(1);
        CHECK(refused_by(*link.replica, next_changeset(link, del.b, /*scoped=*/true)));
        Writer upd;
        upd.header('P', flags(3), "t").op(SQLITE_UPDATE).integer(1).text("z").undefined();
        CHECK(refused_by(*link.replica, next_changeset(link, upd.b, /*scoped=*/true)));
        CHECK(refused_by(*link.replica, next_changeset(link, upd.b)));
        Writer ins;
        ins.header('T', flags(3), "t").op(SQLITE_INSERT).integer(7).text("a").null();
        CHECK(refused_by(*link.replica, next_changeset(link, ins.b, /*scoped=*/true)));
        CHECK(link.r.rows("SELECT * FROM t") == "1,one,NULL,;");
        CHECK_FALSE(refused_by(*link.replica, next_changeset(link, ins.b)));
        CHECK(link.r.rows("SELECT id FROM t") == "1,;7,;");
    }
}

TEST_CASE("peer input: an LZ4 changeset says no more than LZ4 can make of its bytes") {
    // LZ4 makes at most 255 bytes of each one it reads. A length past that
    // is refused before anything is allocated for it.
    ChangesetMsg cs;
    cs.seq = 1;
    cs.data = Bytes(1000, 0);
    auto wire = serialize(Message{cs});
    const Bytes mark{0x01, 0xe8, 0x03, 0x00, 0x00};  // LZ4, 1000 bytes
    auto at = std::search(wire.begin(), wire.end(), mark.begin(), mark.end());
    REQUIRE(at != wire.end());
    const std::uint32_t claimed = 60u << 20;
    std::memcpy(&*(at + 1), &claimed, 4);
    try {
        deserialize(wire);
        FAIL("accepted");
    } catch (const Error& e) {
        CHECK(e.code() == ErrorCode::ProtocolError);
        CHECK(std::string(e.what()).find("more than LZ4") != std::string::npos);
    }
}

TEST_CASE("peer input: a message held behind a prediction is checked as it arrives") {
    // Held unchecked, a malformed message failed the whole queue when the
    // prediction ended, and the good messages queued with it were lost.
    DB m, r;
    m.exec(kLinkSchema);
    r.exec(kLinkSchema);
    m.exec("INSERT INTO t VALUES (1,'one',NULL)");
    Master master(m.db);
    ReplicaConfig rc;
    rc.queue_while_predicting = true;
    Replica replica(r.db, rc);
    sync_handshake(master, replica);
    replica.begin_prediction();
    ChangesetMsg bad;
    bad.seq = replica.current_seq() + 1;
    bad.data = hex("5403010000747474");
    CHECK_THROWS_AS(replica.handle_message(bad), Error);
    CHECK(replica.prediction_queue_size() == 0);
    m.exec("INSERT INTO t VALUES (2,'two',NULL)");
    for (auto& om : master.flush()) replica.handle_message(om.msg);
    CHECK(replica.prediction_queue_size() == 1);
    replica.end_prediction();
    CHECK(r.rows("SELECT id FROM t") == "1,;2,;");
}

TEST_CASE("peer input: a prediction queue past its bound is dropped, and the replica converges") {
    DB m, r;
    m.exec(kLinkSchema);
    r.exec(kLinkSchema);
    Master master(m.db);
    ReplicaConfig rc;
    rc.queue_while_predicting = true;
    Replica replica(r.db, rc);
    sync_handshake(master, replica);
    replica.begin_prediction();
    std::size_t sent = 0;
    for (int i = 0; i < 5000; ++i) {
        m.exec("INSERT INTO t VALUES (" + std::to_string(i + 1) + ",'v',NULL)");
        for (auto& om : master.flush()) {
            replica.handle_message(om.msg);
            ++sent;
        }
    }
    CHECK(sent == 5000);
    CHECK(replica.prediction_queue_size() < 5000);
    auto out = replica.end_prediction();
    std::vector<OutMessage> to_master = out.messages;
    for (int round = 0; round < 50 && !to_master.empty(); ++round) {
        std::vector<OutMessage> next;
        for (auto& om : to_master) {
            for (auto& back : master.handle_message(om.msg)) {
                auto hr = replica.handle_message(back.msg);
                next.insert(next.end(), hr.messages.begin(), hr.messages.end());
            }
        }
        to_master = std::move(next);
    }
    CHECK(r.rows("SELECT count(*) FROM t") == "5000,;");
}

// Every byte a peer sends counts against a bound, whatever kind of message
// carries it. Before, an ErrorMsg (or a Hello, BucketHashes and the rest)
// was charged 64 bytes whatever its text: 4,000 of them held 1.1 GiB.
TEST_CASE("peer input: a flood of large Error messages drops the prediction queue") {
    DB m, r;
    m.exec(kLinkSchema);
    r.exec(kLinkSchema);
    Master master(m.db);
    ReplicaConfig rc;
    rc.queue_while_predicting = true;
    Replica replica(r.db, rc);
    sync_handshake(master, replica);
    replica.begin_prediction();
    // 300 KiB each: 1,000 of them are 293 MiB, past the 256 MiB bound,
    // and far below the 4096-message one.
    ErrorMsg flood{ErrorCode::ProtocolError, std::string(300 * 1024, 'e')};
    std::size_t peak = 0;
    for (int i = 0; i < 1000; ++i) {
        replica.handle_message(flood);
        peak = std::max(peak, replica.prediction_queue_size());
    }
    CHECK(replica.prediction_queue_size() == 0);
    CHECK(peak < 1000);
}

// A Hello's schema fingerprint is peer bytes like any other: 1,000 Hellos of
// 1 MiB were all held, 1 GiB past a 256 MiB bound, because only the owned
// tables were charged.
TEST_CASE("peer input: a flood of Hellos with large fingerprints drops the prediction queue") {
    DB m, r;
    m.exec(kLinkSchema);
    r.exec(kLinkSchema);
    Master master(m.db);
    ReplicaConfig rc;
    rc.queue_while_predicting = true;
    Replica replica(r.db, rc);
    sync_handshake(master, replica);
    replica.begin_prediction();
    HelloMsg flood;
    flood.protocol_version = kProtocolVersion;
    flood.schema_version.assign(1 << 20, 0x5a);
    std::size_t peak = 0;
    for (int i = 0; i < 1000; ++i) {
        replica.handle_message(flood);
        peak = std::max(peak, replica.prediction_queue_size());
    }
    CHECK(replica.prediction_queue_size() == 0);
    CHECK(peak < 1000);
}

TEST_CASE("peer input: a schema fingerprint longer than a fingerprint is refused on decode") {
    HelloMsg hello;
    hello.protocol_version = kProtocolVersion;
    hello.schema_version.assign(kMaxSchemaFingerprintBytes, 1);
    CHECK_NOTHROW(deserialize(serialize(hello)));
    hello.schema_version.assign(kMaxSchemaFingerprintBytes + 1, 1);
    CHECK_THROWS_AS(deserialize(serialize(hello)), Error);
    ErrorMsg err{ErrorCode::SchemaMismatch, "x", SchemaVersion(1 << 20, 1)};
    CHECK_THROWS_AS(deserialize(serialize(err)), Error);
}

// The charge is complete when it is at least what the message weighs on the
// wire: a variable-length field it leaves out makes the held cost smaller
// than the serialized size. Every field below carries 100 KiB (a scope blob
// 100 KiB too), so a field added to a message and not charged fails here
// once it is filled in below. Add it to the message here in the same change.
TEST_CASE("peer input: a held message is charged at least its serialized size") {
    const std::string big(100 * 1024, 'x');
    const Bytes blob(100 * 1024, 7);
    std::vector<Message> msgs;

    HelloMsg hello;
    hello.protocol_version = kProtocolVersion;
    hello.schema_version.assign(blob.size(), 1);
    hello.owned_tables = {big, big + "y"};
    msgs.push_back(hello);

    ChangesetMsg cs;
    cs.seq = 1;
    cs.data = blob;
    cs.deletes = {TableDeletes{big, std::vector<std::int64_t>(10000, 3)}};
    msgs.push_back(cs);

    msgs.push_back(AckMsg{1});

    msgs.push_back(ErrorMsg{ErrorCode::SchemaMismatch, big, SchemaVersion(blob.size(), 2), big});

    BucketHashesMsg bh;
    bh.schema_version.assign(blob.size(), 1);
    bh.buckets = {BucketHashEntry{big, 0, 1, 2, 3}, BucketHashEntry{big, 0, 1, 2, 3}};
    Scope scope;
    scope.where(big, {ScopeTerm{big, ScopeOp::In, {Value{blob}, Value{big}}}},
                {ScopeFollow{big, big}});
    bh.scope = scope;
    msgs.push_back(bh);

    NeedBucketsMsg nb;
    nb.ranges = {NeedBucketRange{big, 0, 1}, NeedBucketRange{big, 0, 1}};
    msgs.push_back(nb);

    RowHashesMsg rh;
    rh.entries = {RowHashesEntry{big, 0, 1, {RowHashRun{0, 10000, std::vector<std::uint64_t>(10000, 9)}}}};
    msgs.push_back(rh);

    DiffReadyMsg diff;
    diff.seq = 1;
    diff.patchset = blob;
    diff.deletes = {TableDeletes{big, std::vector<std::int64_t>(10000, 3)}};
    msgs.push_back(diff);

    // One message of every kind: a new alternative of Message fails to build
    // here until it is listed.
    REQUIRE(msgs.size() == std::variant_size_v<Message>);
    for (const auto& msg : msgs) {
        CAPTURE(msg.index());
        CHECK(sqlpipe::detail::held_bytes(msg) >= serialize(msg).size());
    }
}

// A QueryWatch's caller hands it changeset bytes: they are checked as the
// ones a peer sends are. The eight bytes that hung SQLite's session reader
// are refused, and nothing is evaluated.
TEST_CASE("peer input: QueryWatch::notify refuses a malformed changeset") {
    DB d;
    d.exec(kLinkSchema);
    QueryWatch watch(d.db);
    watch.subscribe("SELECT id FROM t");
    watch.notify({});
    CHECK_THROWS_AS(watch.notify({"t"}, hex("5403010000747474")), Error);
    // A well-formed one still goes through.
    CHECK_NOTHROW(watch.notify({"t"}, record("INSERT INTO t VALUES (7,'x',NULL)", false)));
}

// Changesets held before a replica is Live are bounded in bytes, not only
// in count: 64 changesets of 64 MiB were 4 GiB.
TEST_CASE("peer input: changesets held before Live are bounded by bytes") {
    DB m, r;
    m.exec(kLinkSchema);
    r.exec(kLinkSchema);
    Master master(m.db);
    std::vector<std::string> logs;
    ReplicaConfig rc;
    rc.on_log = [&](LogLevel, std::string_view msg) { logs.emplace_back(msg); };
    Replica replica(r.db, rc);
    // Hello sent, no answer yet: not Live.
    auto hello = replica.hello();
    Bytes big = record("INSERT INTO t VALUES (100,'x',zeroblob(40000000))", false);
    for (Seq seq = 5; seq < 13; ++seq) {  // 8 x 40 MB = 320 MB > 256 MiB
        ChangesetMsg cs;
        cs.seq = seq;
        cs.data = big;
        replica.handle_message(cs);
    }
    bool shed = false;
    for (const auto& l : logs) shed |= l.find("shedding the highest") != std::string::npos;
    CHECK(shed);
    // The bound sheds; it does not break the link. The handshake finishes
    // and the replica holds what the master holds.
    m.exec("INSERT INTO t VALUES (1,'one',NULL)");
    auto pending = master.handle_message(hello.msg);
    for (int round = 0; round < 50 && !pending.empty(); ++round) {
        std::vector<OutMessage> to_master;
        for (const auto& out : pending) {
            auto hr = replica.handle_message(out.msg);
            to_master.insert(to_master.end(), hr.messages.begin(), hr.messages.end());
        }
        pending.clear();
        for (const auto& out : to_master) {
            auto resp = master.handle_message(out.msg);
            pending.insert(pending.end(), resp.begin(), resp.end());
        }
    }
    CHECK(replica.state() == Replica::State::Live);
    CHECK(r.rows("SELECT id FROM t ORDER BY id") == m.rows("SELECT id FROM t ORDER BY id"));
}
