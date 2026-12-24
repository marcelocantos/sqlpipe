// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0
//
// libFuzzer harness for the message handlers: a Replica, a Master and both
// sides of a Peer, each after a real handshake, fed messages the fuzzer
// makes. Every message is deserialized first, as a transport would, so what
// reaches a handler is anything the decoder lets through. Bytes from the
// other side must never reach code written for trusted input: a crash, a
// hang, an allocation past the fuzzer's limit, or an exception other than
// sqlpipe::Error is a finding.
//
// Adapted from the 2026-12-24 deep scan's scratch harness, which found a
// changeset that hangs the replica, one that reads null and one that reads
// past its buffer (tests/fuzz-seeds/handlers/, kept as regression seeds).
// The review of that fix found more past its check: a table under two
// headers, a NULL key in a commit's parts, and a header wider than its
// bytes; those seeds (replica-*, peer-*) are written by MAKE_SEEDS too.
// Over one input, the values a side reports may not pass the rows' bytes
// it was given by more than the harness's own rows hold (check_values).
//
// Input: byte 0 picks the target (bits 0-1: replica, master, peer server,
// peer client; bit 2: complete a peer handshake first). The rest is frames
// of [u16 length][payload] (peer targets: [u16 length][u8 role][payload]),
// each payload a message without its length prefix.
//
// Run with: cv fuzz. Build with -DMAKE_SEEDS for a program that writes
// honest traffic in this format to the directory it is given.

#include "sqlpipe.h"

#include <sqlite3.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <memory>
#include <set>
#include <string>
#include <typeinfo>
#include <vector>

using namespace sqlpipe;

namespace {

const char* kSchema =
    "CREATE TABLE t (id INTEGER PRIMARY KEY, a TEXT, b BLOB);"
    "CREATE TABLE u (id INTEGER PRIMARY KEY, t_id INTEGER REFERENCES t(id), v REAL);";
const char* kRows =
    "INSERT INTO t VALUES (1,'x',x'00ff'),(2,'yy',NULL),(3,NULL,x'');"
    "INSERT INTO u VALUES (1,1,1.5),(2,2,-2.0);";

struct Db {
    sqlite3* db = nullptr;
    explicit Db(bool rows) {
        sqlite3_open(":memory:", &db);
        sqlite3_exec(db, kSchema, nullptr, nullptr, nullptr);
        if (rows) sqlite3_exec(db, kRows, nullptr, nullptr, nullptr);
    }
    ~Db() { sqlite3_close(db); }
};

// sqlpipe::Error is the contract for anything a message can cause.
template <typename F> void guarded(const char* where, F f) {
    try {
        f();
    } catch (const Error&) {
    } catch (const std::exception& e) {
        std::fprintf(stderr, "%s: escaped %s: %s\n", where, typeid(e).name(), e.what());
        std::abort();
    }
}

std::vector<std::uint8_t> frame(const std::uint8_t* p, std::size_t n, bool peer,
                                std::uint8_t role) {
    std::vector<std::uint8_t> buf;
    const auto total = static_cast<std::uint32_t>(n + (peer ? 1 : 0));
    for (int i = 0; i < 4; ++i) buf.push_back(static_cast<std::uint8_t>(total >> (8 * i)));
    if (peer) buf.push_back(role);
    buf.insert(buf.end(), p, p + n);
    return buf;
}

// The bytes of rows a message carries (after LZ4), and a rowid's worth for
// each row it names to delete.
std::size_t changeset_bytes(const Message& m) {
    std::size_t n = 0;
    auto deletes = [&](const std::vector<TableDeletes>& ds) {
        for (const auto& d : ds) n += d.rowids.size() * sizeof(std::int64_t);
    };
    if (auto* cs = std::get_if<ChangesetMsg>(&m)) {
        n += cs->data.size();
        deletes(cs->deletes);
    } else if (auto* diff = std::get_if<DiffReadyMsg>(&m)) {
        n += diff->patchset.size();
        deletes(diff->deletes);
    }
    return n;
}

// The server takes only the table an honest client claims.
PeerConfig server_config() {
    PeerConfig sc;
    sc.role = PeerRole::Server;
    sc.approve_ownership = [](const std::set<std::string>& t) {
        return t == std::set<std::string>{"u"};
    };
    return sc;
}

PeerConfig client_config() {
    PeerConfig cc;
    cc.role = PeerRole::Client;
    cc.owned_tables = {"u"};
    return cc;
}

constexpr int kMaxMessagesPerInput = 16;
constexpr int kMaxHandshakeRounds = 40;

// A message makes a side build no more values than it has bytes: the
// replica's events come from the rows a message carries, plus the few rows
// the harness's databases hold (a cleared or deleted row is reported whole).
// Past that, something reads a header's claimed width, not its bytes.
constexpr std::size_t kHeldRowValues = 1024;
template <typename Result> std::size_t values_in(const Result& r) {
    std::size_t n = 0;
    for (const auto& ev : r.changes) n += ev.old_values.size() + ev.new_values.size();
    return n;
}
void check_values(std::size_t values, std::size_t bytes) {
    if (values > bytes + kHeldRowValues) {
        std::fprintf(stderr, "%zu values made of %zu bytes\n", values, bytes);
        std::abort();
    }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size < 1) return 0;
    const std::uint8_t mode = data[0] & 3;
    const bool handshake = (data[0] & 4) != 0;
    const std::uint8_t* p = data + 1;
    std::size_t left = size - 1;

    Db a(true), b(mode >= 1);
    // Rows' bytes given, and values made, over the whole input: a commit in
    // parts is applied, and reported, at its last part.
    std::size_t bytes_in = 0, values_out = 0;
    if (mode < 2) {
        std::unique_ptr<Master> master;
        std::unique_ptr<Replica> replica;
        try {
            master = std::make_unique<Master>(a.db);
            replica = std::make_unique<Replica>(b.db);
            sync_handshake(*master, *replica);
            sqlite3_exec(a.db, "UPDATE t SET a='z' WHERE id=1", nullptr, nullptr, nullptr);
            for (auto& om : master->flush()) replica->handle_message(om.msg);
        } catch (const std::exception&) {
            return 0;
        }
        for (int n = 0; left >= 2 && n < kMaxMessagesPerInput; ++n) {
            std::size_t len = p[0] | (p[1] << 8);
            p += 2;
            left -= 2;
            if (len > left) len = left;
            auto buf = frame(p, len, false, 0);
            p += len;
            left -= len;
            guarded(mode == 0 ? "replica" : "master", [&] {
                Message m = deserialize(buf);
                if (mode == 0) {
                    bytes_in += changeset_bytes(m);
                    auto hr = replica->handle_message(m);
                    values_out += values_in(hr);
                    check_values(values_out, bytes_in);
                    for (auto& om : hr.messages) {
                        guarded("master-echo", [&] { master->handle_message(om.msg); });
                    }
                } else {
                    (void)master->handle_message(m);
                    guarded("master-flush", [&] { (void)master->flush(); });
                }
            });
        }
    } else {
        std::unique_ptr<Peer> server, client;
        try {
            server = std::make_unique<Peer>(a.db, server_config());
            client = std::make_unique<Peer>(b.db, client_config());
            if (handshake) {
                std::vector<PeerOutMessage> to_server = client->start(), to_client;
                for (int round = 0; round < kMaxHandshakeRounds &&
                                    (!to_server.empty() || !to_client.empty());
                     ++round) {
                    std::vector<PeerOutMessage> ns, nc;
                    for (auto& m : to_server) {
                        for (auto& x : server->handle_message(m.msg).messages) nc.push_back(x);
                    }
                    for (auto& m : to_client) {
                        for (auto& x : client->handle_message(m.msg).messages) ns.push_back(x);
                    }
                    to_server = std::move(ns);
                    to_client = std::move(nc);
                }
            } else if (mode == 3) {
                (void)client->start();
            }
        } catch (const std::exception&) {
            return 0;
        }
        Peer& target = mode == 2 ? *server : *client;
        for (int n = 0; left >= 3 && n < kMaxMessagesPerInput; ++n) {
            std::size_t len = p[0] | (p[1] << 8);
            const std::uint8_t role = p[2] & 1;
            p += 3;
            left -= 3;
            if (len > left) len = left;
            auto buf = frame(p, len, true, role);
            p += len;
            left -= len;
            guarded(mode == 2 ? "peer-server" : "peer-client", [&] {
                PeerMessage m = deserialize_peer(buf);
                bytes_in += changeset_bytes(m.payload);
                auto hr = target.handle_message(m);
                values_out += values_in(hr);
                check_values(values_out, bytes_in);
                guarded("peer-flush", [&] { (void)target.flush(); });
            });
        }
    }
    return 0;
}

#ifdef MAKE_SEEDS
// Honest traffic in the harness's input format, one file per seed.
namespace {
void put(std::vector<std::uint8_t>& out, const std::vector<std::uint8_t>& ser, bool peer) {
    const std::size_t skip = peer ? 5 : 4;
    const std::size_t n = ser.size() - skip;
    if (n > 0xffff) return;
    out.push_back(static_cast<std::uint8_t>(n & 0xff));
    out.push_back(static_cast<std::uint8_t>(n >> 8));
    if (peer) out.push_back(ser[4]);
    out.insert(out.end(), ser.begin() + static_cast<std::ptrdiff_t>(skip), ser.end());
}
void save(const std::string& dir, int& idx, std::uint8_t mode,
          const std::vector<std::uint8_t>& body) {
    std::vector<std::uint8_t> f{mode};
    f.insert(f.end(), body.begin(), body.end());
    FILE* fp = std::fopen((dir + "/honest" + std::to_string(idx++)).c_str(), "wb");
    if (!fp) return;
    std::fwrite(f.data(), 1, f.size(), fp);
    std::fclose(fp);
}
std::vector<std::uint8_t> one(const std::vector<std::uint8_t>& ser, bool peer) {
    std::vector<std::uint8_t> out;
    put(out, ser, peer);
    return out;
}

// A changeset or patchset written by hand (the format:
// https://sqlite.org/session/changesetfmt).
struct Writer {
    std::vector<std::uint8_t> b;
    Writer& header(char kind, std::size_t ncol, const std::string& name, std::size_t key = 0) {
        b.push_back(static_cast<std::uint8_t>(kind));
        varint(ncol);
        for (std::size_t c = 0; c < ncol; ++c) b.push_back(c == key ? 1 : 0);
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

// The shapes the 2026-12-24 review of the first fix found past its check,
// and their honest neighbours (scoped, in parts), each as changesets for a
// Replica in the harness's state and for a Peer client's inner Replica.
// Each crashed, read past its buffer, or cost far more than its bytes.
std::vector<std::pair<std::string, std::vector<ChangesetMsg>>> crafted(Seq seq,
                                                                      const std::string& a1) {
    std::vector<std::pair<std::string, std::vector<ChangesetMsg>>> out;
    auto one = [&](const std::string& name, const Writer& w, bool scoped = false) {
        ChangesetMsg m{seq, w.b, scoped, {}};
        out.push_back({name, {m}});
    };
    for (const char* again : {"t", "T"}) {
        Writer w;
        // Row 1's a as the target holds it, so the first update applies
        // and the apply reaches the second header.
        w.header('T', 3, "t").op(SQLITE_UPDATE).integer(1).text(a1).undefined()
            .undefined().text("w").undefined();
        w.header('T', 64, again).op(SQLITE_UPDATE).integer(1);
        for (int c = 1; c < 64; ++c) w.text("o");
        w.undefined();
        for (int c = 1; c < 64; ++c) w.text("n");
        one(std::string("repeated-header-") + (again[0] == 't' ? "same" : "case"), w);
    }
    {
        Writer w;
        w.header('T', 3, "t").op(SQLITE_INSERT).integer(7).text("a").null();
        w.header('P', 3, "u").op(SQLITE_INSERT).integer(8).integer(1).null();
        one("mixed-forms", w);
    }
    {
        Writer w;
        // As wide as SQLite allows, and as many deletes as compress into a
        // frame: billions of values before the fix.
        w.header('P', 32767, "t");
        for (int i = 0; i < 3000; ++i) w.op(SQLITE_DELETE).integer(1);
        one("wide-patchset-delete-scoped", w, true);
    }
    {
        Writer w;
        w.header('T', 4, "t").op(SQLITE_DELETE).integer(1).text("x").null().null();
        one("shape-skipped", w);
    }
    {
        Writer w;
        w.header('P', 3, "t").op(SQLITE_INSERT).integer(9).text("s").null();
        one("scoped-insert", w, true);
    }
    for (bool null_key : {false, true}) {
        Writer a, b;
        a.header('T', 3, "t").op(SQLITE_INSERT).integer(7).text("a").null();
        b.header('T', 3, "t").op(SQLITE_INSERT);
        if (null_key) b.null().null().null();
        else b.integer(8).text("b").null();
        ChangesetMsg p0{seq, a.b, false, {}}, p1{seq, b.b, false, {}};
        p0.parts = p1.parts = 2;
        p1.part = 1;
        out.push_back({null_key ? "parts-null-key" : "parts", {p0, p1}});
    }
    return out;
}
}  // namespace

int main(int argc, char** argv) {
    const std::string dir = argc > 1 ? argv[1] : "corpus";
    int idx = 0;
    {
        // The Replica and the Peer client as the harness leaves them, for
        // the sequence number their next changeset takes.
        Db a(true), b(false);
        Master master(a.db);
        Replica replica(b.db);
        sync_handshake(master, replica);
        sqlite3_exec(a.db, "UPDATE t SET a='z' WHERE id=1", nullptr, nullptr, nullptr);
        for (auto& om : master.flush()) replica.handle_message(om.msg);
        for (const auto& [name, msgs] : crafted(replica.current_seq() + 1, "z")) {
            std::vector<std::uint8_t> body;
            for (const auto& m : msgs) put(body, serialize(Message{m}), false);
            save(dir, idx, 0, body);
        }
        Db pa(true), pb(true);
        Peer server(pa.db, server_config()), client(pb.db, client_config());
        std::vector<PeerOutMessage> to_server = client.start(), to_client;
        for (int round = 0; round < kMaxHandshakeRounds &&
                            (!to_server.empty() || !to_client.empty());
             ++round) {
            std::vector<PeerOutMessage> ns, nc;
            for (auto& m : to_server) {
                for (auto& x : server.handle_message(m.msg).messages) nc.push_back(x);
            }
            for (auto& m : to_client) {
                for (auto& x : client.handle_message(m.msg).messages) ns.push_back(x);
            }
            to_server = std::move(ns);
            to_client = std::move(nc);
        }
        // The server owns t and has written nothing since the handshake:
        // its next changeset, to the client's inner Replica, is 1.
        for (const auto& [name, msgs] : crafted(1, "x")) {
            std::vector<std::uint8_t> body;
            for (const auto& m : msgs) {
                put(body, serialize(PeerMessage{SenderRole::AsMaster, Message{m}}), true);
            }
            save(dir, idx, 7, body);
        }
    }
    {
        Db a(true), b(false);
        Master master(a.db);
        Replica replica(b.db);
        std::vector<std::uint8_t> to_replica, to_master;
        std::vector<OutMessage> rq{replica.hello()};
        for (int round = 0; round < kMaxHandshakeRounds && !rq.empty(); ++round) {
            std::vector<OutMessage> next;
            for (auto& m : rq) {
                save(dir, idx, 1, one(serialize(m.msg), false));
                put(to_master, serialize(m.msg), false);
                for (auto& om : master.handle_message(m.msg)) {
                    save(dir, idx, 0, one(serialize(om.msg), false));
                    put(to_replica, serialize(om.msg), false);
                    for (auto& x : replica.handle_message(om.msg).messages) next.push_back(x);
                }
            }
            rq = std::move(next);
        }
        const char* writes[] = {"INSERT INTO t VALUES (9,'q',x'01')",
                                "UPDATE t SET a='zz' WHERE id=2", "DELETE FROM u WHERE id=2",
                                "INSERT INTO u VALUES (7,1,3.25)"};
        for (auto* w : writes) {
            sqlite3_exec(a.db, w, nullptr, nullptr, nullptr);
            for (auto& om : master.flush()) {
                save(dir, idx, 0, one(serialize(om.msg), false));
                for (auto& x : replica.handle_message(om.msg).messages) {
                    save(dir, idx, 1, one(serialize(x.msg), false));
                    (void)master.handle_message(x.msg);
                }
            }
        }
        save(dir, idx, 0, to_replica);
        save(dir, idx, 1, to_master);
    }
    {
        Db a(true), b(true);
        Peer server(a.db, server_config()), client(b.db, client_config());
        std::vector<PeerOutMessage> to_server = client.start(), to_client;
        std::vector<std::uint8_t> all_s, all_c;
        for (int round = 0; round < kMaxHandshakeRounds &&
                            (!to_server.empty() || !to_client.empty());
             ++round) {
            std::vector<PeerOutMessage> ns, nc;
            for (auto& m : to_server) {
                save(dir, idx, 2, one(serialize(m.msg), true));
                save(dir, idx, 6, one(serialize(m.msg), true));
                put(all_s, serialize(m.msg), true);
                for (auto& x : server.handle_message(m.msg).messages) nc.push_back(x);
            }
            for (auto& m : to_client) {
                save(dir, idx, 3, one(serialize(m.msg), true));
                save(dir, idx, 7, one(serialize(m.msg), true));
                put(all_c, serialize(m.msg), true);
                for (auto& x : client.handle_message(m.msg).messages) ns.push_back(x);
            }
            to_server = std::move(ns);
            to_client = std::move(nc);
        }
        save(dir, idx, 2, all_s);
        save(dir, idx, 3, all_c);
        sqlite3_exec(b.db, "INSERT INTO u VALUES (5,1,9.0)", nullptr, nullptr, nullptr);
        for (auto& m : client.flush()) save(dir, idx, 6, one(serialize(m.msg), true));
        sqlite3_exec(a.db, "INSERT INTO t VALUES (5,'p',NULL)", nullptr, nullptr, nullptr);
        for (auto& m : server.flush()) save(dir, idx, 7, one(serialize(m.msg), true));
    }
    std::printf("wrote %d seeds\n", idx);
    return 0;
}
#endif
