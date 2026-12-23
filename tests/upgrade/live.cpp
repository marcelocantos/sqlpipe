// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0
//
// One end of two Peers that stay connected while a schema changes.
// scripts/check-upgrade.py builds this file against two releases and carries
// the messages. It uses only what both declare.
//
//   live client|server     the client owns c, the server s
//
// It obeys one command a line and ends each answer with a line ".":
//   sql TEXT     run it             query TEXT   "row a|b" for each row
//   start        begin (client)     reset        as after a lost link
//   flush        send what is new   msg HEX      a message from the other end
//   state        "state live", "state error" or "state other"
// A message to carry is a line "msg HEX", what went wrong a line "error TEXT".
#include <sqlpipe.h>

#include <exception>
#include <iostream>
#include <sqlite3.h>
#include <stdexcept>
#include <string>
#include <vector>

using namespace sqlpipe;

namespace {

constexpr const char* kDigits = "0123456789abcdef";

void say(const std::vector<PeerOutMessage>& messages) {
    for (const auto& out : messages) {
        std::string hex;
        for (const auto byte : serialize(out.msg)) {
            hex += kDigits[byte >> 4];
            hex += kDigits[byte & 0xf];
        }
        std::cout << "msg " << hex << "\n";
    }
}

std::vector<std::uint8_t> bytes_of(const std::string& hex) {
    std::vector<std::uint8_t> bytes;
    for (std::size_t i = 0; i + 1 < hex.size(); i += 2) {
        bytes.push_back(static_cast<std::uint8_t>(std::stoi(hex.substr(i, 2), nullptr, 16)));
    }
    return bytes;
}

void run(sqlite3* db, const std::string& sql) {
    if (sqlite3_exec(db, sql.c_str(), nullptr, nullptr, nullptr) != SQLITE_OK) {
        throw std::runtime_error(std::string(sqlite3_errmsg(db)) + ": " + sql);
    }
}

void show(sqlite3* db, const std::string& sql) {
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK) {
        throw std::runtime_error(std::string(sqlite3_errmsg(db)) + ": " + sql);
    }
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        std::cout << "row ";
        for (int i = 0; i < sqlite3_column_count(stmt); ++i) {
            const auto* text = sqlite3_column_text(stmt, i);
            std::cout << (i ? "|" : "") << (text ? reinterpret_cast<const char*>(text) : "NULL");
        }
        std::cout << "\n";
    }
    sqlite3_finalize(stmt);
}

} // namespace

int main(int argc, char** argv) {
    if (argc != 2) return 2;
    sqlite3* db = nullptr;
    if (sqlite3_open(":memory:", &db) != SQLITE_OK) return 2;
    {
        PeerConfig config;
        const bool client = std::string(argv[1]) == "client";
        config.role = client ? PeerRole::Client : PeerRole::Server;
        if (client) config.owned_tables = {"c"};
        // The server approves what its client owns, as an application does:
        // since 0.46.0 a server with no approval refuses every claim.
        else config.approve_ownership = [](const auto& tables) {
            return tables.size() == 1 && *tables.begin() == "c";
        };
        config.schema_policy = SchemaPolicy::Adopt;
        run(db, "CREATE TABLE c (id INTEGER PRIMARY KEY AUTOINCREMENT, v TEXT, w);"
                "CREATE TABLE s (id INTEGER PRIMARY KEY AUTOINCREMENT, v TEXT, w)");
        Peer peer(db, config);
        std::string line;
        while (std::getline(std::cin, line)) {
            const auto space = line.find(' ');
            const auto command = line.substr(0, space);
            const auto rest = space == std::string::npos ? "" : line.substr(space + 1);
            try {
                if (command == "sql") run(db, rest);
                else if (command == "query") show(db, rest);
                else if (command == "start") say(peer.start());
                else if (command == "reset") peer.reset();
                else if (command == "flush") say(peer.flush());
                else if (command == "msg") say(peer.handle_message(deserialize_peer(bytes_of(rest))).messages);
                else if (command == "state") {
                    std::cout << "state " << (peer.state() == Peer::State::Live ? "live"
                                            : peer.state() == Peer::State::Error ? "error" : "other") << "\n";
                } else throw std::runtime_error("no such command: " + command);
            } catch (const std::exception& e) {
                std::cout << "error " << e.what() << "\n";
            }
            std::cout << "." << std::endl;
        }
    }
    sqlite3_close(db);
    return 0;
}
