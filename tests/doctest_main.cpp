// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0
//
// The suite's main. With SQLPIPE_STEP_TRACE=<file> it also records every
// step the session machines take while the tests run and writes them, each
// once, as the TLA+ module StepRecords. scripts/check-traces.sh has TLC
// compare each with what the TLA+ operator generated from the same
// definition returns (formal/StepTrace.tla).
#define DOCTEST_CONFIG_IMPLEMENT
#include <doctest.h>
#include <sqlpipe.h>

#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <map>
#include <set>
#include <string>

// The library's test seam (dist/sqlpipe.cpp). Not in sqlpipe.h.
namespace sqlpipe::detail {
extern void (*machine_trace)(const char* machine, const std::string& record);
extern std::int64_t (*machine_trace_round)(sqlpipe::RoundId);
}

namespace {

std::map<std::string, std::set<std::string>> g_records;
std::map<sqlpipe::RoundId, std::int64_t> g_rounds;
std::size_t g_unreadable = 0;

// TLC's integers are 32 bits. A step that carries a larger number (the
// tests that probe sequence limits) cannot be written for it.
bool tlc_can_read(const std::string& record) {
    const std::int64_t limit = 2'000'000'000;
    for (std::size_t i = 0; i < record.size();) {
        if (!std::isdigit(static_cast<unsigned char>(record[i]))) {
            ++i;
            continue;
        }
        std::size_t end = i;
        while (end < record.size() &&
               std::isdigit(static_cast<unsigned char>(record[end]))) ++end;
        if (end - i > 10 || std::stoll(record.substr(i, end - i)) > limit) {
            return false;
        }
        i = end;
    }
    return true;
}

// Round ids are random 64-bit numbers. Steps compare them only for
// equality and with 0, so numbering them in order of appearance within
// one record keeps every comparison as it was, and lets two steps that
// differ only in their ids be one record.
void record_step(const char* machine, const std::string& record) {
    if (tlc_can_read(record)) g_records[machine].insert(record);
    else ++g_unreadable;
    g_rounds.clear();
}

std::int64_t small_round(sqlpipe::RoundId id) {
    if (id == 0) return 0;
    auto [it, fresh] = g_rounds.try_emplace(
        id, static_cast<std::int64_t>(g_rounds.size()) + 1);
    (void)fresh;
    return it->second;
}

}  // namespace

void install_subscription_test_allocator();

int main(int argc, char** argv) {
    install_subscription_test_allocator();
    const char* path = std::getenv("SQLPIPE_STEP_TRACE");
    if (path) {
        sqlpipe::detail::machine_trace = record_step;
        sqlpipe::detail::machine_trace_round = small_round;
    }

    doctest::Context context(argc, argv);
    int result = context.run();

    if (path) {
        std::ofstream out(path);
        out << "---- MODULE StepRecords ----\n"
            << "\\* Steps recorded from the C++ suite (tests/doctest_main.cpp). "
            << g_unreadable << " left out:\n"
            << "\\* they carry a number TLC cannot read.\n"
            << "EXTENDS Integers\n";
        for (const char* machine : {"Master", "Notify", "Peer", "Replica"}) {
            out << machine << "Records == <<\n";
            const auto& records = g_records[machine];
            for (auto it = records.begin(); it != records.end(); ++it) {
                out << (it == records.begin() ? "  " : ", ") << *it << "\n";
            }
            out << ">>\n";
        }
        out << "====\n";
        if (!out.flush()) return 1;
    }
    return result;
}
