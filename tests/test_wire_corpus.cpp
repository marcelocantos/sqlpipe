// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0
#include <doctest.h>
#include <sqlpipe.h>
#include <nlohmann/json.hpp>
#include <fstream>
#include <cstdlib>
#include <sqlpipe_ffi.h>
using namespace sqlpipe;

TEST_CASE("wire corpus matches shipped C++ encoder") {
    Changeset large(256);
    for (size_t i = 0; i < large.size(); ++i) large[i] = i % 7;
    constexpr RoundId kRound = 0x1122334455667788ULL;
    ErrorMsg round_error{ErrorCode::InvalidState, "round"};
    round_error.round = kRound;
    Scope scope;
    scope.where("customers", {{"region", ScopeOp::Eq, {std::string("EU")}},
                              {"id", ScopeOp::In, {std::int64_t{-7}, 2.5,
                                                   std::vector<std::uint8_t>{0, 255}}},
                              {"name", ScopeOp::IsNotNull, {}}});
    scope.where("customers", {{"id", ScopeOp::Ge, {std::int64_t{9007199254740993}}}});
    scope.where("orders", {}, {{"customer_id", "customers"}});
    scope.whole("notes");
    // A scope that projects columns: one table with columns named, one
    // with none (the key alone), one with them all.
    Scope projected;
    projected.where("customers", {{"region", ScopeOp::Eq, {std::string("EU")}}});
    projected.project("customers", {"name", "region"});
    projected.whole("orders");
    projected.project("orders", {});
    projected.whole("notes");
    Scope keys_only;
    keys_only.whole("notes");
    keys_only.project("notes", {});
    ChangesetMsg scoped_changeset{7, {1, 2, 255}};
    scoped_changeset.scoped = true;
    scoped_changeset.deletes = {{"t", {-2, 4}}, {"u", {}}};
    DiffReadyMsg scoped_diff{99, {1, 2, 255}, {{"t", {-2, 4}}}, true, kRound};
    scoped_diff.scoped = true;
    // Parts of one changeset (ChangesetMsg::parts), whole and scoped.
    ChangesetMsg part{7, {1, 2, 255}};
    part.part = 1;
    part.parts = 3;
    ChangesetMsg scoped_part = scoped_changeset;
    scoped_part.part = 0;
    scoped_part.parts = 2;
    // A complete diff that left rows out (DiffReadyMsg::withheld).
    DiffReadyMsg withheld_diff{99, {1, 2, 255}, {{"t", {-2, 4}}}, false, kRound};
    withheld_diff.withheld = 3;
    std::vector<Message> cases{
        HelloMsg{kProtocolVersion, {1, 3}, {"a", "z"}, -1},
        ChangesetMsg{7, {1, 2, 255}},
        ChangesetMsg{99, large},
        AckMsg{55},
        ErrorMsg{ErrorCode::SchemaMismatch, "schema differs", {1, 42}, "CREATE TABLE t(id INTEGER PRIMARY KEY)"},
        BucketHashesMsg{{{"t", -2, 1023, 0xabcdef0123456789ULL, 100}}, 42, kProtocolVersion, {1, 3}},
        NeedBucketsMsg{{{"t", -2, 1023}}},
        RowHashesMsg{{{"t", -2, 1023, {{-2, 2, {0xaa, 0xffffffffffffffffULL}}}}}},
        DiffReadyMsg{99, large, {{"t", {-2, 4}}}},
        DiffReadyMsg{99, {1, 2, 255}, {{"t", {-2, 4}}}, true},
        // Protocol 9: the same messages carrying a round id.
        BucketHashesMsg{{{"t", -2, 1023, 0xabcdef0123456789ULL, 100}}, 42, kProtocolVersion, {1, 3}, kRound},
        NeedBucketsMsg{{{"t", -2, 1023}}, kRound},
        RowHashesMsg{{{"t", -2, 1023, {{-2, 2, {0xaa, 0xffffffffffffffffULL}}}}}, kRound},
        DiffReadyMsg{99, {1, 2, 255}, {{"t", {-2, 4}}}, false, kRound},
        DiffReadyMsg{99, {1, 2, 255}, {{"t", {-2, 4}}}, true, kRound},
        round_error,
        // Scoped replication: a scope with every kind of value, a scoped
        // changeset, and a scoped diff.
        BucketHashesMsg{{{"t", -2, 1023, 0xabcdef0123456789ULL, 100}}, 42, kProtocolVersion,
                        {1, 3}, kRound, scope},
        BucketHashesMsg{{}, -1, kProtocolVersion, {1, 3}, 0, Scope{}},
        scoped_changeset,
        scoped_diff,
        part,
        scoped_part,
        withheld_diff,
        // A scope that projects columns (appended: the cases above are
        // the bytes peers without projection write and read).
        BucketHashesMsg{{{"t", -2, 1023, 0xabcdef0123456789ULL, 100}}, 42, kProtocolVersion,
                        {1, 3}, kRound, projected},
        BucketHashesMsg{{}, -1, kProtocolVersion, {1, 3}, 0, keys_only}
    };
    // Cover every source variant, plus raw and compressed Changesets.
    std::set<size_t> variants;
    for (const auto& msg : cases) variants.insert(msg.index());
    REQUIRE(variants.size() == std::variant_size_v<Message>);
    REQUIRE(cases.size() == std::variant_size_v<Message> + 17);
    nlohmann::json actual = nlohmann::json::array();
    for (const auto& msg : cases) {
        auto bytes = serialize(msg);
        REQUIRE(serialize(deserialize(bytes)) == bytes);
        std::string hex;
        for (auto b : bytes) { hex += "0123456789abcdef"[b >> 4]; hex += "0123456789abcdef"[b & 15]; }
        actual.push_back(hex);
    }
    const char* path = "go/sqlpipe/testdata/wire.json";
    if (std::getenv("SQLPIPE_WRITE_WIRE_CORPUS")) {
        std::ofstream(path) << actual.dump(2) << "\n";
    }
    std::ifstream input(path);
    REQUIRE(input.good());
    nlohmann::json expected;
    input >> expected;
    CHECK(actual == expected);
}


TEST_CASE("FFI corpus matches shared HandleResult encoder") {
    HandleResult hr;
    hr.messages = {{AckMsg{55}, Delivery::Reliable}, {AckMsg{56}, Delivery::BestEffort}};
    auto bytes = ffi::encode_handle_result(hr);
    const char* path = "go/sqlpipe/testdata/handle-result.json";
    if (std::getenv("SQLPIPE_WRITE_WIRE_CORPUS")) {
        std::ofstream(path) << nlohmann::json(bytes).dump() << "\n";
    }
    std::ifstream input(path);
    REQUIRE(input.good());
    nlohmann::json expected; input >> expected;
    CHECK(nlohmann::json(bytes) == expected);
}

// A table whose shape changed is a change event of its own op, with no
// values. The bindings decode this file; see TestHandleResultSchemaCorpus in
// go/sqlpipe/wire_corpus_test.go.
TEST_CASE("FFI corpus carries a Schema change") {
    HandleResult hr;
    hr.messages = {{AckMsg{55}, Delivery::Reliable}};
    ChangeEvent schema;
    schema.table = "t";
    schema.op = OpType::Schema;
    hr.changes.push_back(schema);
    auto bytes = ffi::encode_handle_result(hr);
    const char* path = "go/sqlpipe/testdata/handle-result-schema.json";
    if (std::getenv("SQLPIPE_WRITE_WIRE_CORPUS")) {
        std::ofstream(path) << nlohmann::json(bytes).dump() << "\n";
    }
    std::ifstream input(path);
    REQUIRE(input.good());
    nlohmann::json expected; input >> expected;
    CHECK(nlohmann::json(bytes) == expected);
}

// 🎯T115: bytes recorded from a protocol-7 build. This build must read them,
// write them back unchanged, and answer a version-7 offer at version 7.
TEST_CASE("a protocol-7 peer is still served") {
    std::ifstream input("go/sqlpipe/testdata/wire-v7.json");
    REQUIRE(input.good());
    nlohmann::json recorded;
    input >> recorded;
    std::vector<Message> messages;
    for (const auto& hex : recorded) {
        std::vector<std::uint8_t> bytes;
        const auto text = hex.get<std::string>();
        for (size_t i = 0; i + 1 < text.size(); i += 2)
            bytes.push_back(static_cast<std::uint8_t>(
                std::stoi(text.substr(i, 2), nullptr, 16)));
        messages.push_back(deserialize(bytes));
        CHECK(serialize(messages.back()) == bytes);
    }
    const auto& hello = std::get<HelloMsg>(messages.at(0));
    REQUIRE(hello.protocol_version == 7);

    sqlite3* db = nullptr;
    sqlite3_open(":memory:", &db);
    sqlite3_exec(db, "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)",
                 nullptr, nullptr, nullptr);
    {
        Master master(db);
        // The recorded hello carries a made-up fingerprint; send ours so the
        // reply is the hello itself.
        auto reply = master.handle_message(
            Message{HelloMsg{7, master.schema_version(), {}, -1}});
        REQUIRE(reply.size() == 1);
        CHECK(std::get<HelloMsg>(reply[0].msg).protocol_version == 7);

        // A version this build never spoke is named in the refusal.
        auto refused = master.handle_message(
            Message{HelloMsg{6, master.schema_version(), {}, -1}});
        REQUIRE(refused.size() == 1);
        const auto& err = std::get<ErrorMsg>(refused[0].msg);
        CHECK(err.code == ErrorCode::ProtocolError);
        CHECK(err.detail == "unsupported protocol version: 6 "
                            "(this side speaks 7, 9 and 10)");
        // 8 is the Postgres engine's protocol, not a SQLite version.
        refused = master.handle_message(
            Message{HelloMsg{8, master.schema_version(), {}, -1}});
        CHECK(std::holds_alternative<ErrorMsg>(refused.at(0).msg));
    }
    sqlite3_close(db);
}
