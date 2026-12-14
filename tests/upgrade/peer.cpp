// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0
//
// One end of a master and replica pair that hold a table whose name
// releases before 0.40 took for a reserved one. scripts/check-upgrade.py
// builds this file against two revisions of the library and joins the two
// programs by their standard input and output, as two installed versions
// are joined by a wire. It uses only what both revisions declare.
//
//   peer master          answers what it reads until the replica is done
//   peer adopt|refuse    a replica (SchemaPolicy::Adopt, or the default)
//                        converges, then reports on standard error
//                        whether it stopped and what it still holds
//
// A batch on the wire is a count, then each message as a length and its
// serialized bytes; both numbers are four bytes, low byte first. A
// replica with nothing more to say sends an empty batch.
#include <sqlpipe.h>

#include <cstdint>
#include <cstdio>
#include <exception>
#include <sqlite3.h>
#include <stdexcept>
#include <string>
#include <vector>

using namespace sqlpipe;

namespace {

const char* kSchema =
    "CREATE TABLE t(id INTEGER PRIMARY KEY);"
    R"(CREATE TABLE "SQLite Users"(id INTEGER PRIMARY KEY, v TEXT);)"
    R"(INSERT INTO "SQLite Users" VALUES(1, 'kept');)";

constexpr int kNumberBytes = 4;
constexpr int kMaxExchanges = 16;

void put_number(std::uint32_t n) {
    unsigned char bytes[kNumberBytes];
    for (int i = 0; i < kNumberBytes; ++i) bytes[i] = static_cast<unsigned char>(n >> (8 * i));
    if (std::fwrite(bytes, 1, kNumberBytes, stdout) != kNumberBytes) {
        throw std::runtime_error("cannot write");
    }
}

bool get_number(std::uint32_t& n) {
    unsigned char bytes[kNumberBytes];
    if (std::fread(bytes, 1, kNumberBytes, stdin) != kNumberBytes) return false;
    n = 0;
    for (int i = 0; i < kNumberBytes; ++i) n |= static_cast<std::uint32_t>(bytes[i]) << (8 * i);
    return true;
}

void send(const std::vector<OutMessage>& batch) {
    put_number(static_cast<std::uint32_t>(batch.size()));
    for (const auto& out : batch) {
        auto bytes = serialize(out.msg);
        put_number(static_cast<std::uint32_t>(bytes.size()));
        if (std::fwrite(bytes.data(), 1, bytes.size(), stdout) != bytes.size()) {
            throw std::runtime_error("cannot write");
        }
    }
    std::fflush(stdout);
}

// False at the end of input.
bool receive(std::vector<Message>& batch) {
    batch.clear();
    std::uint32_t count = 0;
    if (!get_number(count)) return false;
    for (std::uint32_t i = 0; i < count; ++i) {
        std::uint32_t size = 0;
        if (!get_number(size)) throw std::runtime_error("short batch");
        std::vector<std::uint8_t> bytes(size);
        if (std::fread(bytes.data(), 1, size, stdin) != size) {
            throw std::runtime_error("short message");
        }
        batch.push_back(deserialize(bytes));
    }
    return true;
}

} // namespace

int main(int argc, char** argv) {
    if (argc != 2) return 2;
    const std::string command = argv[1];
    sqlite3* db = nullptr;
    if (sqlite3_open(":memory:", &db) != SQLITE_OK) return 2;
    if (sqlite3_exec(db, kSchema, nullptr, nullptr, nullptr) != SQLITE_OK) return 2;
    int status = 0;
    try {
        std::vector<Message> in;
        if (command == "master") {
            Master master(db);
            while (receive(in) && !in.empty()) {
                std::vector<OutMessage> replies;
                for (const auto& message : in) {
                    auto answered = master.handle_message(message);
                    replies.insert(replies.end(), answered.begin(), answered.end());
                }
                send(replies);
            }
        } else {
            ReplicaConfig config;
            if (command == "adopt") config.schema_policy = SchemaPolicy::Adopt;
            Replica replica(db, config);
            auto out = replica.converge();
            for (int exchange = 0; exchange < kMaxExchanges; ++exchange) {
                send(out);
                if (out.empty() || !receive(in)) break;
                out.clear();
                for (const auto& message : in) {
                    try {
                        auto handled = replica.handle_message(message);
                        out.insert(out.end(), handled.messages.begin(), handled.messages.end());
                    } catch (const std::exception&) {
                        // A refusal a replica throws leaves it in a state
                        // that says so.
                    }
                }
            }
            const char* state = replica.state() == Replica::State::Live ? "live"
                              : replica.state() == Replica::State::Error ? "stopped"
                              : "unfinished";
            const auto table = query(db,
                "SELECT 1 FROM sqlite_master WHERE name = 'SQLite Users'");
            std::size_t rows = 0;
            if (!table.rows.empty()) {
                rows = query(db, R"(SELECT 1 FROM "SQLite Users" WHERE v = 'kept')").rows.size();
            }
            std::fprintf(stderr, "%s table=%zu rows=%zu\n", state, table.rows.size(), rows);
        }
    } catch (const std::exception& e) {
        std::fprintf(stderr, "%s: %s\n", command.c_str(), e.what());
        status = 1;
    }
    sqlite3_close(db);
    return status;
}
