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
    std::vector<Message> cases{
        HelloMsg{kProtocolVersion, {1, 3}, {"a", "z"}, -1},
        ChangesetMsg{7, {1, 2, 255}},
        ChangesetMsg{99, large},
        AckMsg{55},
        ErrorMsg{ErrorCode::SchemaMismatch, "schema differs", {1, 42}, "CREATE TABLE t(id INTEGER PRIMARY KEY)"},
        BucketHashesMsg{{{"t", -2, 1023, 0xabcdef0123456789ULL, 100}}, 42, kProtocolVersion, {1, 3}},
        NeedBucketsMsg{{{"t", -2, 1023}}},
        RowHashesMsg{{{"t", -2, 1023, {{-2, 2, {0xaa, 0xffffffffffffffffULL}}}}}},
        DiffReadyMsg{99, large, {{"t", {-2, 4}}}}
    };
    // Cover every source variant, plus raw and compressed Changesets.
    std::set<size_t> variants;
    for (const auto& msg : cases) variants.insert(msg.index());
    REQUIRE(variants.size() == std::variant_size_v<Message>);
    REQUIRE(cases.size() == std::variant_size_v<Message> + 1);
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
    hr.subscriptions = {{42, {"n", "label"}, {{int64_t{7}, std::string{"ok"}}}}};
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
