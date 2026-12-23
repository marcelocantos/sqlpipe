// Copyright 2026 The sqlpipe Authors
// SPDX-License-Identifier: Apache-2.0
//
// Characterisation ratchet for the session machines (🎯T100).
// Each row drives one transition and asserts today's state, error code,
// and whether seq moves. Expected values are literals. A change of
// behaviour fails the named row.

#include <doctest.h>
#include <sqlpipe.h>

#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include <sqlite3.h>

using namespace sqlpipe;

namespace {

struct DB {
    sqlite3* db = nullptr;
    DB() { sqlite3_open(":memory:", &db); }
    ~DB() { if (db) sqlite3_close(db); }
    DB(const DB&) = delete;
    DB& operator=(const DB&) = delete;
    void exec(const char* sql) {
        char* err = nullptr;
        int rc = sqlite3_exec(db, sql, nullptr, nullptr, &err);
        if (rc != SQLITE_OK) {
            std::string msg = err ? err : "error";
            sqlite3_free(err);
            throw std::runtime_error(msg);
        }
    }
};

const char* kSchema = "CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)";

const char* state_name(Replica::State state) {
    switch (state) {
    case Replica::State::Init: return "Init";
    case Replica::State::Handshake: return "Handshake";
    case Replica::State::DiffBuckets: return "DiffBuckets";
    case Replica::State::DiffRows: return "DiffRows";
    case Replica::State::Live: return "Live";
    case Replica::State::Error: return "Error";
    }
    return "?";
}

const char* code_name(ErrorCode code) {
    switch (code) {
    case ErrorCode::Ok: return "Ok";
    case ErrorCode::SqliteError: return "SqliteError";
    case ErrorCode::ProtocolError: return "ProtocolError";
    case ErrorCode::SchemaMismatch: return "SchemaMismatch";
    case ErrorCode::InvalidState: return "InvalidState";
    case ErrorCode::OwnershipRejected: return "OwnershipRejected";
    case ErrorCode::WithoutRowidTable: return "WithoutRowidTable";
    case ErrorCode::PostgresError: return "PostgresError";
    case ErrorCode::UnsupportedTable: return "UnsupportedTable";
    case ErrorCode::QueryFailed: return "QueryFailed";
    case ErrorCode::ResyncNeeded: return "ResyncNeeded";
    }
    return "?";
}

std::string reply_shape(const std::vector<OutMessage>& msgs) {
    std::string shape;
    for (const auto& om : msgs) {
        if (!shape.empty()) shape += "+";
        std::visit([&](const auto& m) {
            using T = std::decay_t<decltype(m)>;
            if constexpr (std::is_same_v<T, ErrorMsg>) {
                shape += "Error:";
                shape += code_name(m.code);
            } else if constexpr (std::is_same_v<T, HelloMsg>) {
                shape += "Hello:";
                shape += std::to_string(m.last_seq);
            } else if constexpr (std::is_same_v<T, NeedBucketsMsg>) {
                shape += "NeedBuckets:";
                shape += std::to_string(m.ranges.size());
            } else if constexpr (std::is_same_v<T, DiffReadyMsg>) {
                shape += "DiffReady";
            } else if constexpr (std::is_same_v<T, ChangesetMsg>) {
                shape += "Changeset";
            } else if constexpr (std::is_same_v<T, AckMsg>) {
                shape += "Ack";
            } else if constexpr (std::is_same_v<T, BucketHashesMsg>) {
                shape += "BucketHashes";
            } else if constexpr (std::is_same_v<T, RowHashesMsg>) {
                shape += "RowHashes";
            }
        }, om.msg);
    }
    if (shape.empty()) shape = "none";
    return shape;
}

ChangesetMsg valid_insert_changeset() {
    DB src;
    src.exec(kSchema);
    Master master(src.db);
    src.exec("INSERT INTO t VALUES (1, 'a')");
    auto flushed = master.flush();
    REQUIRE(flushed.size() == 1);
    return std::get<ChangesetMsg>(flushed[0].msg);
}

// A well-formed change whose apply SQLite refuses: a text key for t's
// INTEGER PRIMARY KEY ("datatype mismatch", not a conflict). A malformed
// one no longer reaches apply: it is refused as it arrives
// (test_peer_input.cpp).
// 'T' or 'P', two columns, the first the key, "t"; INSERT ('x', 'a').
const std::vector<std::uint8_t> kUnappliable{0x54, 2, 1, 0, 't', 0, SQLITE_INSERT, 0,
                                             SQLITE_TEXT, 1, 'x', SQLITE_TEXT, 1, 'a'};
std::vector<std::uint8_t> unappliable(bool patchset) {
    auto out = kUnappliable;
    if (patchset) out[0] = 0x50;
    return out;
}

void reach(Replica& replica, Replica::State phase) {
    switch (phase) {
    case Replica::State::Init:
        return;
    case Replica::State::Handshake:
        replica.hello();
        return;
    case Replica::State::DiffBuckets:
        replica.converge();
        return;
    case Replica::State::DiffRows:
        replica.converge();
        replica.handle_message(Message{NeedBucketsMsg{}});
        return;
    case Replica::State::Live:
        replica.converge();
        replica.handle_message(Message{NeedBucketsMsg{}});
        replica.handle_message(Message{DiffReadyMsg{0, {}, {}}});
        return;
    case Replica::State::Error:
        replica.handle_message(Message{ErrorMsg{ErrorCode::ProtocolError, "setup"}});
        return;
    }
}

// Replica at `phase` whose sequence is `seq`. seq 0 is the fresh machine.
// A positive seq is applied by an empty DiffReady, which lands in Live,
// and the requested phase is then entered without clearing that sequence.
void reach_at_seq(Replica& replica, Replica::State phase, Seq seq) {
    if (seq == 0) {
        reach(replica, phase);
        return;
    }
    replica.converge();
    replica.handle_message(Message{NeedBucketsMsg{}});
    replica.handle_message(Message{DiffReadyMsg{seq, {}, {}}});
    switch (phase) {
    case Replica::State::Live:
        return;
    case Replica::State::Init:
        replica.reset();
        return;
    case Replica::State::Handshake:
        replica.reset();
        replica.hello();
        return;
    case Replica::State::DiffBuckets:
        replica.converge();
        return;
    case Replica::State::DiffRows:
        replica.converge();
        replica.handle_message(Message{NeedBucketsMsg{}});
        return;
    case Replica::State::Error:
        replica.handle_message(Message{ErrorMsg{ErrorCode::ProtocolError, "setup"}});
        return;
    }
}

enum class Event : int {
    HelloCall = 0,
    Converge,
    Reset,
    HelloMsg,
    EmptyNeed,
    NonEmptyNeed,
    StaleDiff,
    FreshDiff,
    Changeset,
    SchemaResolve,
    OtherError,
    Unexpected,
    ApplyFail,
    Count
};

struct Cell {
    const char* name;
    Replica::State phase;
    Event ev;
    bool batch;
    Replica::State state;
    std::optional<ErrorCode> returned;
    std::optional<ErrorCode> thrown;
    bool seq_moves;
};

struct Seen {
    Replica::State state = Replica::State::Init;
    std::optional<ErrorCode> returned;
    std::optional<ErrorCode> thrown;
    bool seq_moves = false;
};

int phase_index(Replica::State state) {
    switch (state) {
    case Replica::State::Init: return 0;
    case Replica::State::Handshake: return 1;
    case Replica::State::DiffBuckets: return 2;
    case Replica::State::DiffRows: return 3;
    case Replica::State::Live: return 4;
    case Replica::State::Error: return 5;
    }
    return -1;
}

bool apply_fail_unreachable(Replica::State phase) {
    // ChangesetMsg returns before apply outside Live (dist/sqlpipe.cpp:6294).
    // DiffReadyMsg returns before LatchError outside DiffBuckets, DiffRows,
    // and Live (dist/sqlpipe.cpp:6004). Neither path can be forced to apply
    // from Init, Handshake, or Error without a product change.
    return phase == Replica::State::Init ||
           phase == Replica::State::Handshake ||
           phase == Replica::State::Error;
}

Message stimulus(Replica& replica, const Cell& cell) {
    switch (cell.ev) {
    case Event::HelloMsg:
        // Literal 10 is today's kProtocolVersion: the master answers at the
        // version the replica offered. The boundary rows send 8, 9 and 11,
        // and a replica pinned to 7 accepts 7.
        return HelloMsg{10, {}, {}, -1};
    case Event::EmptyNeed:
        return NeedBucketsMsg{};
    case Event::NonEmptyNeed:
        return NeedBucketsMsg{{{"t", 0, 1023}}};
    case Event::StaleDiff:
        return DiffReadyMsg{-1, {}, {}};
    case Event::FreshDiff:
        return DiffReadyMsg{replica.current_seq() + 1, {}, {}};
    case Event::Changeset:
        if (cell.phase == Replica::State::Live) return valid_insert_changeset();
        {
            auto cs = valid_insert_changeset();
            cs.seq = replica.current_seq() + 1;
            return cs;
        }
    case Event::SchemaResolve:
        return ErrorMsg{ErrorCode::SchemaMismatch, "schema"};
    case Event::OtherError:
        return ErrorMsg{ErrorCode::ProtocolError, "other"};
    case Event::Unexpected:
        return AckMsg{0};
    case Event::ApplyFail:
        if (cell.phase == Replica::State::Live)
            return ChangesetMsg{replica.current_seq() + 1, unappliable(false), false, {}};
        return DiffReadyMsg{replica.current_seq(), unappliable(true), {}};
    case Event::HelloCall:
    case Event::Converge:
    case Event::Reset:
    case Event::Count:
        break;
    }
    throw std::logic_error("not a message event");
}

std::optional<ErrorCode> first_error(const HandleResult& hr) {
    if (hr.messages.empty()) return std::nullopt;
    if (const auto* err = std::get_if<ErrorMsg>(&hr.messages[0].msg))
        return err->code;
    return std::nullopt;
}

Seen drive(const Cell& cell) {
    DB db;
    db.exec(kSchema);
    ReplicaConfig cfg;
    if (cell.ev == Event::SchemaResolve) {
        cfg.on_schema_mismatch = [](const SchemaVersion&, const SchemaVersion&,
                                    const std::string&) { return true; };
    }
    Replica replica(db.db, cfg);
    reach(replica, cell.phase);
    REQUIRE(replica.state() == cell.phase);
    Seen seen;
    const Seq before = replica.current_seq();
    try {
        if (cell.ev == Event::HelloCall) {
            replica.hello();
            seen.returned = std::nullopt;
        } else if (cell.ev == Event::Converge) {
            replica.converge();
            seen.returned = std::nullopt;
        } else if (cell.ev == Event::Reset) {
            replica.reset();
            seen.returned = std::nullopt;
        } else {
            Message msg = stimulus(replica, cell);
            HandleResult hr = cell.batch
                ? replica.handle_messages(std::span<const Message>(&msg, 1))
                : replica.handle_message(msg);
            seen.returned = first_error(hr);
        }
        seen.thrown = std::nullopt;
    } catch (const Error& err) {
        seen.thrown = err.code();
        seen.returned = std::nullopt;
    }
    seen.state = replica.state();
    seen.seq_moves = replica.current_seq() != before;
    return seen;
}

using St = Replica::State;
using Ec = ErrorCode;
const auto kNone = std::nullopt;

// 6 phases × 13 event classes. Message events are driven through both
// handle_message and handle_messages. Apply-failure is absent for Init,
// Handshake, and Error on both entry points (see apply_fail_unreachable).
const Cell kReplicaCells[] = {
    {"Init/hello-call", St::Init, Event::HelloCall, false, St::Handshake, kNone, kNone, false},
    {"Handshake/hello-call", St::Handshake, Event::HelloCall, false, St::Handshake, kNone, kNone, false},
    {"DiffBuckets/hello-call", St::DiffBuckets, Event::HelloCall, false, St::Handshake, kNone, kNone, false},
    {"DiffRows/hello-call", St::DiffRows, Event::HelloCall, false, St::Handshake, kNone, kNone, false},
    {"Live/hello-call", St::Live, Event::HelloCall, false, St::Handshake, kNone, kNone, false},
    {"Error/hello-call", St::Error, Event::HelloCall, false, St::Handshake, kNone, kNone, false},

    {"Init/converge", St::Init, Event::Converge, false, St::DiffBuckets, kNone, kNone, false},
    {"Handshake/converge", St::Handshake, Event::Converge, false, St::DiffBuckets, kNone, kNone, false},
    {"DiffBuckets/converge", St::DiffBuckets, Event::Converge, false, St::DiffBuckets, kNone, kNone, false},
    {"DiffRows/converge", St::DiffRows, Event::Converge, false, St::DiffBuckets, kNone, kNone, false},
    {"Live/converge", St::Live, Event::Converge, false, St::DiffBuckets, kNone, kNone, false},
    {"Error/converge", St::Error, Event::Converge, false, St::DiffBuckets, kNone, kNone, false},

    {"Init/reset", St::Init, Event::Reset, false, St::Init, kNone, kNone, false},
    {"Handshake/reset", St::Handshake, Event::Reset, false, St::Init, kNone, kNone, false},
    {"DiffBuckets/reset", St::DiffBuckets, Event::Reset, false, St::Init, kNone, kNone, false},
    {"DiffRows/reset", St::DiffRows, Event::Reset, false, St::Init, kNone, kNone, false},
    {"Live/reset", St::Live, Event::Reset, false, St::Init, kNone, kNone, false},
    {"Error/reset", St::Error, Event::Reset, false, St::Init, kNone, kNone, false},

    {"Init/HelloMsg/single", St::Init, Event::HelloMsg, false, St::Error, Ec::InvalidState, kNone, false},
    {"Handshake/HelloMsg/single", St::Handshake, Event::HelloMsg, false, St::DiffBuckets, kNone, kNone, false},
    {"DiffBuckets/HelloMsg/single", St::DiffBuckets, Event::HelloMsg, false, St::Error, Ec::InvalidState, kNone, false},
    {"DiffRows/HelloMsg/single", St::DiffRows, Event::HelloMsg, false, St::Error, Ec::InvalidState, kNone, false},
    {"Live/HelloMsg/single", St::Live, Event::HelloMsg, false, St::Error, Ec::InvalidState, kNone, false},
    {"Error/HelloMsg/single", St::Error, Event::HelloMsg, false, St::Error, Ec::InvalidState, kNone, false},
    {"Init/HelloMsg/batch", St::Init, Event::HelloMsg, true, St::Error, Ec::InvalidState, kNone, false},
    {"Handshake/HelloMsg/batch", St::Handshake, Event::HelloMsg, true, St::DiffBuckets, kNone, kNone, false},
    {"DiffBuckets/HelloMsg/batch", St::DiffBuckets, Event::HelloMsg, true, St::Error, Ec::InvalidState, kNone, false},
    {"DiffRows/HelloMsg/batch", St::DiffRows, Event::HelloMsg, true, St::Error, Ec::InvalidState, kNone, false},
    {"Live/HelloMsg/batch", St::Live, Event::HelloMsg, true, St::Error, Ec::InvalidState, kNone, false},
    {"Error/HelloMsg/batch", St::Error, Event::HelloMsg, true, St::Error, Ec::InvalidState, kNone, false},

    {"Init/empty-NeedBuckets/single", St::Init, Event::EmptyNeed, false, St::Error, Ec::InvalidState, kNone, false},
    {"Handshake/empty-NeedBuckets/single", St::Handshake, Event::EmptyNeed, false, St::Error, Ec::InvalidState, kNone, false},
    {"DiffBuckets/empty-NeedBuckets/single", St::DiffBuckets, Event::EmptyNeed, false, St::DiffRows, kNone, kNone, false},
    {"DiffRows/empty-NeedBuckets/single", St::DiffRows, Event::EmptyNeed, false, St::Error, Ec::InvalidState, kNone, false},
    {"Live/empty-NeedBuckets/single", St::Live, Event::EmptyNeed, false, St::Live, kNone, kNone, false},
    {"Error/empty-NeedBuckets/single", St::Error, Event::EmptyNeed, false, St::Error, Ec::InvalidState, kNone, false},
    {"Init/empty-NeedBuckets/batch", St::Init, Event::EmptyNeed, true, St::Error, Ec::InvalidState, kNone, false},
    {"Handshake/empty-NeedBuckets/batch", St::Handshake, Event::EmptyNeed, true, St::Error, Ec::InvalidState, kNone, false},
    {"DiffBuckets/empty-NeedBuckets/batch", St::DiffBuckets, Event::EmptyNeed, true, St::DiffRows, kNone, kNone, false},
    {"DiffRows/empty-NeedBuckets/batch", St::DiffRows, Event::EmptyNeed, true, St::Error, Ec::InvalidState, kNone, false},
    {"Live/empty-NeedBuckets/batch", St::Live, Event::EmptyNeed, true, St::Live, kNone, kNone, false},
    {"Error/empty-NeedBuckets/batch", St::Error, Event::EmptyNeed, true, St::Error, Ec::InvalidState, kNone, false},

    {"Init/NeedBuckets/single", St::Init, Event::NonEmptyNeed, false, St::Error, Ec::InvalidState, kNone, false},
    {"Handshake/NeedBuckets/single", St::Handshake, Event::NonEmptyNeed, false, St::Error, Ec::InvalidState, kNone, false},
    {"DiffBuckets/NeedBuckets/single", St::DiffBuckets, Event::NonEmptyNeed, false, St::DiffRows, kNone, kNone, false},
    {"DiffRows/NeedBuckets/single", St::DiffRows, Event::NonEmptyNeed, false, St::Error, Ec::InvalidState, kNone, false},
    {"Live/NeedBuckets/single", St::Live, Event::NonEmptyNeed, false, St::DiffRows, kNone, kNone, false},
    {"Error/NeedBuckets/single", St::Error, Event::NonEmptyNeed, false, St::Error, Ec::InvalidState, kNone, false},
    {"Init/NeedBuckets/batch", St::Init, Event::NonEmptyNeed, true, St::Error, Ec::InvalidState, kNone, false},
    {"Handshake/NeedBuckets/batch", St::Handshake, Event::NonEmptyNeed, true, St::Error, Ec::InvalidState, kNone, false},
    {"DiffBuckets/NeedBuckets/batch", St::DiffBuckets, Event::NonEmptyNeed, true, St::DiffRows, kNone, kNone, false},
    {"DiffRows/NeedBuckets/batch", St::DiffRows, Event::NonEmptyNeed, true, St::Error, Ec::InvalidState, kNone, false},
    {"Live/NeedBuckets/batch", St::Live, Event::NonEmptyNeed, true, St::DiffRows, kNone, kNone, false},
    {"Error/NeedBuckets/batch", St::Error, Event::NonEmptyNeed, true, St::Error, Ec::InvalidState, kNone, false},

    {"Init/stale-DiffReady/single", St::Init, Event::StaleDiff, false, St::Init, kNone, kNone, false},
    {"Handshake/stale-DiffReady/single", St::Handshake, Event::StaleDiff, false, St::Handshake, kNone, kNone, false},
    {"DiffBuckets/stale-DiffReady/single", St::DiffBuckets, Event::StaleDiff, false, St::Error, Ec::ProtocolError, kNone, false},
    {"DiffRows/stale-DiffReady/single", St::DiffRows, Event::StaleDiff, false, St::Error, Ec::ProtocolError, kNone, false},
    {"Live/stale-DiffReady/single", St::Live, Event::StaleDiff, false, St::Live, kNone, kNone, false},
    {"Error/stale-DiffReady/single", St::Error, Event::StaleDiff, false, St::Error, kNone, kNone, false},
    {"Init/stale-DiffReady/batch", St::Init, Event::StaleDiff, true, St::Init, kNone, kNone, false},
    {"Handshake/stale-DiffReady/batch", St::Handshake, Event::StaleDiff, true, St::Handshake, kNone, kNone, false},
    {"DiffBuckets/stale-DiffReady/batch", St::DiffBuckets, Event::StaleDiff, true, St::Error, Ec::ProtocolError, kNone, false},
    {"DiffRows/stale-DiffReady/batch", St::DiffRows, Event::StaleDiff, true, St::Error, Ec::ProtocolError, kNone, false},
    {"Live/stale-DiffReady/batch", St::Live, Event::StaleDiff, true, St::Live, kNone, kNone, false},
    {"Error/stale-DiffReady/batch", St::Error, Event::StaleDiff, true, St::Error, kNone, kNone, false},

    {"Init/DiffReady/single", St::Init, Event::FreshDiff, false, St::Error, Ec::InvalidState, kNone, false},
    {"Handshake/DiffReady/single", St::Handshake, Event::FreshDiff, false, St::Error, Ec::InvalidState, kNone, false},
    {"DiffBuckets/DiffReady/single", St::DiffBuckets, Event::FreshDiff, false, St::Live, kNone, kNone, true},
    {"DiffRows/DiffReady/single", St::DiffRows, Event::FreshDiff, false, St::Live, kNone, kNone, true},
    {"Live/DiffReady/single", St::Live, Event::FreshDiff, false, St::Live, kNone, kNone, true},
    {"Error/DiffReady/single", St::Error, Event::FreshDiff, false, St::Error, Ec::InvalidState, kNone, false},
    {"Init/DiffReady/batch", St::Init, Event::FreshDiff, true, St::Error, Ec::InvalidState, kNone, false},
    {"Handshake/DiffReady/batch", St::Handshake, Event::FreshDiff, true, St::Error, Ec::InvalidState, kNone, false},
    {"DiffBuckets/DiffReady/batch", St::DiffBuckets, Event::FreshDiff, true, St::Live, kNone, kNone, true},
    {"DiffRows/DiffReady/batch", St::DiffRows, Event::FreshDiff, true, St::Live, kNone, kNone, true},
    {"Live/DiffReady/batch", St::Live, Event::FreshDiff, true, St::Live, kNone, kNone, true},
    {"Error/DiffReady/batch", St::Error, Event::FreshDiff, true, St::Error, Ec::InvalidState, kNone, false},

    // A changeset outside Live is held until the replica is Live, with no
    // reply (machines/replica.yaml, changeset_early). It used to be refused
    // with InvalidState, which lost it; TLC showed a replica that never
    // caught up when its transport kept delivering the replayed changeset
    // ahead of the DiffReady.
    {"Init/Changeset/single", St::Init, Event::Changeset, false, St::Init, kNone, kNone, false},
    {"Handshake/Changeset/single", St::Handshake, Event::Changeset, false, St::Handshake, kNone, kNone, false},
    {"DiffBuckets/Changeset/single", St::DiffBuckets, Event::Changeset, false, St::DiffBuckets, kNone, kNone, false},
    {"DiffRows/Changeset/single", St::DiffRows, Event::Changeset, false, St::DiffRows, kNone, kNone, false},
    {"Live/Changeset/single", St::Live, Event::Changeset, false, St::Live, kNone, kNone, true},
    {"Error/Changeset/single", St::Error, Event::Changeset, false, St::Error, kNone, kNone, false},
    {"Init/Changeset/batch", St::Init, Event::Changeset, true, St::Init, kNone, kNone, false},
    {"Handshake/Changeset/batch", St::Handshake, Event::Changeset, true, St::Handshake, kNone, kNone, false},
    {"DiffBuckets/Changeset/batch", St::DiffBuckets, Event::Changeset, true, St::DiffBuckets, kNone, kNone, false},
    {"DiffRows/Changeset/batch", St::DiffRows, Event::Changeset, true, St::DiffRows, kNone, kNone, false},
    {"Live/Changeset/batch", St::Live, Event::Changeset, true, St::Live, kNone, kNone, true},
    {"Error/Changeset/batch", St::Error, Event::Changeset, true, St::Error, kNone, kNone, false},

    // A SchemaMismatch that arrives while Live is the master announcing
    // that its schema changed (machines/replica.yaml, error_schema_changed).
    // A replica that resolves it starts a round at once, so the Live cells
    // end in DiffBuckets; in every other state it still returns to Init.
    {"Init/schema-mismatch-resolves/single", St::Init, Event::SchemaResolve, false, St::Init, kNone, kNone, false},
    {"Handshake/schema-mismatch-resolves/single", St::Handshake, Event::SchemaResolve, false, St::Init, kNone, kNone, false},
    {"DiffBuckets/schema-mismatch-resolves/single", St::DiffBuckets, Event::SchemaResolve, false, St::DiffBuckets, kNone, kNone, false},
    {"DiffRows/schema-mismatch-resolves/single", St::DiffRows, Event::SchemaResolve, false, St::DiffBuckets, kNone, kNone, false},
    {"Live/schema-mismatch-resolves/single", St::Live, Event::SchemaResolve, false, St::DiffBuckets, kNone, kNone, false},
    {"Error/schema-mismatch-resolves/single", St::Error, Event::SchemaResolve, false, St::Init, kNone, kNone, false},
    {"Init/schema-mismatch-resolves/batch", St::Init, Event::SchemaResolve, true, St::Init, kNone, kNone, false},
    {"Handshake/schema-mismatch-resolves/batch", St::Handshake, Event::SchemaResolve, true, St::Init, kNone, kNone, false},
    {"DiffBuckets/schema-mismatch-resolves/batch", St::DiffBuckets, Event::SchemaResolve, true, St::DiffBuckets, kNone, kNone, false},
    {"DiffRows/schema-mismatch-resolves/batch", St::DiffRows, Event::SchemaResolve, true, St::DiffBuckets, kNone, kNone, false},
    {"Live/schema-mismatch-resolves/batch", St::Live, Event::SchemaResolve, true, St::DiffBuckets, kNone, kNone, false},
    {"Error/schema-mismatch-resolves/batch", St::Error, Event::SchemaResolve, true, St::Init, kNone, kNone, false},

    {"Init/ErrorMsg/single", St::Init, Event::OtherError, false, St::Error, kNone, kNone, false},
    {"Handshake/ErrorMsg/single", St::Handshake, Event::OtherError, false, St::Error, kNone, kNone, false},
    {"DiffBuckets/ErrorMsg/single", St::DiffBuckets, Event::OtherError, false, St::Error, kNone, kNone, false},
    {"DiffRows/ErrorMsg/single", St::DiffRows, Event::OtherError, false, St::Error, kNone, kNone, false},
    {"Live/ErrorMsg/single", St::Live, Event::OtherError, false, St::Error, kNone, kNone, false},
    {"Error/ErrorMsg/single", St::Error, Event::OtherError, false, St::Error, kNone, kNone, false},
    {"Init/ErrorMsg/batch", St::Init, Event::OtherError, true, St::Error, kNone, kNone, false},
    {"Handshake/ErrorMsg/batch", St::Handshake, Event::OtherError, true, St::Error, kNone, kNone, false},
    {"DiffBuckets/ErrorMsg/batch", St::DiffBuckets, Event::OtherError, true, St::Error, kNone, kNone, false},
    {"DiffRows/ErrorMsg/batch", St::DiffRows, Event::OtherError, true, St::Error, kNone, kNone, false},
    {"Live/ErrorMsg/batch", St::Live, Event::OtherError, true, St::Error, kNone, kNone, false},
    {"Error/ErrorMsg/batch", St::Error, Event::OtherError, true, St::Error, kNone, kNone, false},

    {"Init/unexpected/single", St::Init, Event::Unexpected, false, St::Init, Ec::InvalidState, kNone, false},
    {"Handshake/unexpected/single", St::Handshake, Event::Unexpected, false, St::Handshake, Ec::InvalidState, kNone, false},
    {"DiffBuckets/unexpected/single", St::DiffBuckets, Event::Unexpected, false, St::DiffBuckets, Ec::InvalidState, kNone, false},
    {"DiffRows/unexpected/single", St::DiffRows, Event::Unexpected, false, St::DiffRows, Ec::InvalidState, kNone, false},
    {"Live/unexpected/single", St::Live, Event::Unexpected, false, St::Live, Ec::InvalidState, kNone, false},
    {"Error/unexpected/single", St::Error, Event::Unexpected, false, St::Error, Ec::InvalidState, kNone, false},
    {"Init/unexpected/batch", St::Init, Event::Unexpected, true, St::Init, Ec::InvalidState, kNone, false},
    {"Handshake/unexpected/batch", St::Handshake, Event::Unexpected, true, St::Handshake, Ec::InvalidState, kNone, false},
    {"DiffBuckets/unexpected/batch", St::DiffBuckets, Event::Unexpected, true, St::DiffBuckets, Ec::InvalidState, kNone, false},
    {"DiffRows/unexpected/batch", St::DiffRows, Event::Unexpected, true, St::DiffRows, Ec::InvalidState, kNone, false},
    {"Live/unexpected/batch", St::Live, Event::Unexpected, true, St::Live, Ec::InvalidState, kNone, false},
    {"Error/unexpected/batch", St::Error, Event::Unexpected, true, St::Error, Ec::InvalidState, kNone, false},

    // Apply-failure omitted for Init, Handshake, and Error (both entry
    // points): the handlers reject those phases before apply. See
    // apply_fail_unreachable.
    // The cells' rows cannot be applied (kUnappliable): a failure that says
    // nothing about the rows, so the replica stops with them as they were. Only rows its
    // tables refuse clear them and start a round from empty
    // (machines/replica.yaml, `rejected`; test_field_faults.cpp).
    {"DiffBuckets/apply-fail/single", St::DiffBuckets, Event::ApplyFail, false, St::Error, kNone, Ec::SqliteError, false},
    {"DiffRows/apply-fail/single", St::DiffRows, Event::ApplyFail, false, St::Error, kNone, Ec::SqliteError, false},
    {"Live/apply-fail/single", St::Live, Event::ApplyFail, false, St::Error, kNone, Ec::SqliteError, false},
    {"DiffBuckets/apply-fail/batch", St::DiffBuckets, Event::ApplyFail, true, St::Error, kNone, Ec::SqliteError, false},
    {"DiffRows/apply-fail/batch", St::DiffRows, Event::ApplyFail, true, St::Error, kNone, Ec::SqliteError, false},
    {"Live/apply-fail/batch", St::Live, Event::ApplyFail, true, St::Error, kNone, Ec::SqliteError, false},
};

void check_code(const char* what, const std::optional<ErrorCode>& got,
                const std::optional<ErrorCode>& want) {
    INFO(what);
    CHECK(got.has_value() == want.has_value());
    if (got && want) {
        INFO(code_name(*got));
        INFO(code_name(*want));
        CHECK(*got == *want);
    }
}

void check_seen(const char* name, const Seen& seen, Replica::State state,
                std::optional<ErrorCode> returned, std::optional<ErrorCode> thrown,
                bool seq_moves) {
    INFO(std::string(name));
    INFO(std::string(state_name(seen.state)));
    CHECK(seen.state == state);
    check_code("returned", seen.returned, returned);
    check_code("thrown", seen.thrown, thrown);
    CHECK(seen.seq_moves == seq_moves);
}

HelloMsg master_hello(const Master& master, std::uint32_t version, Seq last_seq) {
    return HelloMsg{version, master.schema_version(), {}, last_seq};
}

BucketHashesMsg buckets_of(const Master& master, std::uint32_t version,
                           SchemaVersion schema, bool differ) {
    BucketHashesMsg msg;
    msg.protocol_version = version;
    msg.schema_version = std::move(schema);
    msg.last_seq = -1;
    if (differ) msg.buckets.push_back({"t", 0, 1023, 0xdead, 1});
    (void)master;
    return msg;
}

void open_row_round(Master& master) {
    auto open = master.handle_message(
        Message{buckets_of(master, 7, master.schema_version(), true)});
    REQUIRE(reply_shape(open) == "NeedBuckets:1");
}

} // namespace

TEST_CASE("session ratchet: sqlite replica cells") {
    // Apply-failure cells not driven, because the handler returns before
    // apply and a failing apply cannot be forced without a product change:
    //   Init/apply-fail, Handshake/apply-fail, Error/apply-fail
    //   on both handle_message and handle_messages.
    int covered[6][static_cast<int>(Event::Count)][2] = {};
    for (const auto& cell : kReplicaCells) {
        const int phase = phase_index(cell.phase);
        const int ev = static_cast<int>(cell.ev);
        REQUIRE(phase >= 0);
        REQUIRE(ev >= 0);
        REQUIRE(ev < static_cast<int>(Event::Count));
        covered[phase][ev][cell.batch ? 1 : 0]++;

        Seen seen = drive(cell);
        check_seen(cell.name, seen, cell.state, cell.returned, cell.thrown,
                   cell.seq_moves);
    }

    const Replica::State phases[] = {
        St::Init, St::Handshake, St::DiffBuckets, St::DiffRows, St::Live, St::Error};
    for (auto phase : phases) {
        for (int ev = 0; ev < static_cast<int>(Event::Count); ++ev) {
            const bool method = ev <= static_cast<int>(Event::Reset);
            const bool skip_apply = ev == static_cast<int>(Event::ApplyFail) &&
                                    apply_fail_unreachable(phase);
            INFO(state_name(phase));
            INFO(ev);
            if (method) {
                CHECK(covered[phase_index(phase)][ev][0] == 1);
                CHECK(covered[phase_index(phase)][ev][1] == 0);
            } else if (skip_apply) {
                CHECK(covered[phase_index(phase)][ev][0] == 0);
                CHECK(covered[phase_index(phase)][ev][1] == 0);
            } else {
                CHECK(covered[phase_index(phase)][ev][0] == 1);
                CHECK(covered[phase_index(phase)][ev][1] == 1);
            }
        }
    }
    CHECK(std::size(kReplicaCells) == 132);
}

TEST_CASE("session ratchet: sqlite replica boundaries") {
    // kProtocolVersion is 10. One cell on the value, one on each side.
    {
        DB db;
        db.exec(kSchema);
        Replica replica(db.db);
        reach(replica, St::Handshake);
        auto hr = replica.handle_message(Message{HelloMsg{11, {}, {}, -1}});
        check_seen("Handshake/HelloMsg/version-11",
                   Seen{replica.state(), first_error(hr), std::nullopt, false},
                   St::Error, Ec::ProtocolError, kNone, false);
    }
    {
        DB db;
        db.exec(kSchema);
        Replica replica(db.db);
        reach(replica, St::Handshake);
        auto hr = replica.handle_message(Message{HelloMsg{8, {}, {}, -1}});
        check_seen("Handshake/HelloMsg/version-8",
                   Seen{replica.state(), first_error(hr), std::nullopt, false},
                   St::Error, Ec::ProtocolError, kNone, false);
    }
    // A master that answers 7 or 9 to an offer of 10 is refused; a replica
    // pinned to 7 accepts 7, and refuses 9.
    for (std::uint32_t version : {7u, 9u}) {
        DB db;
        db.exec(kSchema);
        Replica replica(db.db);
        reach(replica, St::Handshake);
        auto hr = replica.handle_message(Message{HelloMsg{version, {}, {}, -1}});
        check_seen("Handshake/HelloMsg/version-7-or-9-to-offer-10",
                   Seen{replica.state(), first_error(hr), std::nullopt, false},
                   St::Error, Ec::ProtocolError, kNone, false);
    }
    for (std::uint32_t version : {7u, 9u}) {
        DB db;
        db.exec(kSchema);
        ReplicaConfig cfg;
        cfg.protocol_version = kBaseProtocolVersion;
        Replica replica(db.db, cfg);
        CHECK(std::get<HelloMsg>(replica.hello().msg).protocol_version == 7);
        auto hr = replica.handle_message(Message{HelloMsg{version, {}, {}, -1}});
        if (version == 7) {
            check_seen("Handshake/HelloMsg/pinned-7-gets-7",
                       Seen{replica.state(), first_error(hr), std::nullopt, false},
                       St::DiffBuckets, kNone, kNone, false);
        } else {
            check_seen("Handshake/HelloMsg/pinned-7-gets-9",
                       Seen{replica.state(), first_error(hr), std::nullopt, false},
                       St::Error, Ec::ProtocolError, kNone, false);
        }
    }
    // Fast reconnect requires last_seq > 0. seq 0 with last_seq 0 stays off it.
    {
        DB db;
        db.exec(kSchema);
        Replica replica(db.db);
        reach_at_seq(replica, St::Handshake, 0);
        REQUIRE(replica.current_seq() == 0);
        const Seq before = replica.current_seq();
        auto hr = replica.handle_message(Message{HelloMsg{10, {}, {}, 0}});
        check_seen("Handshake/HelloMsg/last-seq-0-at-seq-0",
                   Seen{replica.state(), first_error(hr), std::nullopt,
                        replica.current_seq() != before},
                   St::DiffBuckets, kNone, kNone, false);
    }
    {
        DB db;
        db.exec(kSchema);
        Replica replica(db.db);
        reach_at_seq(replica, St::Handshake, 5);
        REQUIRE(replica.current_seq() == 5);
        REQUIRE(replica.state() == St::Handshake);
        const Seq before = replica.current_seq();
        auto hr = replica.handle_message(Message{HelloMsg{10, {}, {}, 0}});
        check_seen("Handshake/HelloMsg/last-seq-0-at-seq-5",
                   Seen{replica.state(), first_error(hr), std::nullopt,
                        replica.current_seq() != before},
                   St::DiffBuckets, kNone, kNone, false);
    }
    {
        DB db;
        db.exec(kSchema);
        Replica replica(db.db);
        reach_at_seq(replica, St::Handshake, 5);
        const Seq before = replica.current_seq();
        auto hr = replica.handle_message(Message{HelloMsg{10, {}, {}, 5}});
        check_seen("Handshake/HelloMsg/last-seq-5-at-seq-5",
                   Seen{replica.state(), first_error(hr), std::nullopt,
                        replica.current_seq() != before},
                   St::Live, kNone, kNone, false);
    }
    // Changeset sequence: <= current is a duplicate, +1 applies, +2 is a gap.
    {
        DB db;
        db.exec(kSchema);
        Replica replica(db.db);
        reach(replica, St::Live);
        REQUIRE(replica.current_seq() == 0);
        const Seq before = replica.current_seq();
        auto hr = replica.handle_message(Message{ChangesetMsg{0, {}}});
        check_seen("Live/Changeset/seq-equal",
                   Seen{replica.state(), first_error(hr), std::nullopt,
                        replica.current_seq() != before},
                   St::Live, kNone, kNone, false);
    }
    {
        DB db;
        db.exec(kSchema);
        Replica replica(db.db);
        reach(replica, St::Live);
        const Seq before = replica.current_seq();
        std::optional<ErrorCode> thrown;
        std::optional<ErrorCode> returned;
        try {
            auto hr = replica.handle_message(Message{ChangesetMsg{2, {}}});
            returned = first_error(hr);
        } catch (const Error& err) {
            thrown = err.code();
        }
        // A gap is not a failure: the replica holds the changeset and
        // converges (a restarted master's first sequence is a mark).
        check_seen("Live/Changeset/seq-plus-2",
                   Seen{replica.state(), returned, thrown,
                        replica.current_seq() != before},
                   St::DiffBuckets, kNone, kNone, false);
    }
    // DiffReady: m.seq < current is stale. The equal value still applies.
    {
        DB db;
        db.exec(kSchema);
        Replica replica(db.db);
        reach_at_seq(replica, St::Live, 5);
        const Seq before = replica.current_seq();
        auto hr = replica.handle_message(Message{DiffReadyMsg{5, {}, {}}});
        check_seen("Live/DiffReady/seq-equal-at-5",
                   Seen{replica.state(), first_error(hr), std::nullopt,
                        replica.current_seq() != before},
                   St::Live, kNone, kNone, false);
    }
    {
        DB db;
        db.exec(kSchema);
        Replica replica(db.db);
        reach_at_seq(replica, St::Live, 5);
        const Seq before = replica.current_seq();
        auto hr = replica.handle_message(Message{DiffReadyMsg{4, {}, {}}});
        check_seen("Live/DiffReady/seq-4-at-5",
                   Seen{replica.state(), first_error(hr), std::nullopt,
                        replica.current_seq() != before},
                   St::Live, kNone, kNone, false);
    }
    {
        DB db;
        db.exec(kSchema);
        Replica replica(db.db);
        reach_at_seq(replica, St::DiffBuckets, 5);
        REQUIRE(replica.state() == St::DiffBuckets);
        REQUIRE(replica.current_seq() == 5);
        const Seq before = replica.current_seq();
        auto hr = replica.handle_message(Message{DiffReadyMsg{5, {}, {}}});
        check_seen("DiffBuckets/DiffReady/seq-equal-at-5",
                   Seen{replica.state(), first_error(hr), std::nullopt,
                        replica.current_seq() != before},
                   St::Live, kNone, kNone, false);
    }
    {
        DB db;
        db.exec(kSchema);
        Replica replica(db.db);
        reach_at_seq(replica, St::DiffBuckets, 5);
        const Seq before = replica.current_seq();
        auto hr = replica.handle_message(Message{DiffReadyMsg{4, {}, {}}});
        check_seen("DiffBuckets/DiffReady/seq-4-at-5",
                   Seen{replica.state(), first_error(hr), std::nullopt,
                        replica.current_seq() != before},
                   St::Error, Ec::ProtocolError, kNone, false);
    }
    {
        DB db;
        db.exec(kSchema);
        Replica replica(db.db);
        reach_at_seq(replica, St::DiffRows, 5);
        REQUIRE(replica.state() == St::DiffRows);
        const Seq before = replica.current_seq();
        auto hr = replica.handle_message(Message{DiffReadyMsg{5, {}, {}}});
        check_seen("DiffRows/DiffReady/seq-equal-at-5",
                   Seen{replica.state(), first_error(hr), std::nullopt,
                        replica.current_seq() != before},
                   St::Live, kNone, kNone, false);
    }
    {
        DB db;
        db.exec(kSchema);
        Replica replica(db.db);
        reach_at_seq(replica, St::DiffRows, 5);
        const Seq before = replica.current_seq();
        auto hr = replica.handle_message(Message{DiffReadyMsg{4, {}, {}}});
        check_seen("DiffRows/DiffReady/seq-4-at-5",
                   Seen{replica.state(), first_error(hr), std::nullopt,
                        replica.current_seq() != before},
                   St::Error, Ec::ProtocolError, kNone, false);
    }
    // unpaired_early_diff_ready > 0 keeps an empty NeedBuckets in DiffBuckets.
    {
        DB db;
        db.exec(kSchema);
        Replica replica(db.db);
        replica.converge();
        replica.handle_message(Message{DiffReadyMsg{0, {}, {}}});
        REQUIRE(replica.state() == St::Live);
        replica.converge();
        REQUIRE(replica.state() == St::DiffBuckets);
        const Seq before = replica.current_seq();
        auto hr = replica.handle_message(Message{NeedBucketsMsg{}});
        check_seen("DiffBuckets/empty-NeedBuckets/early-counter",
                   Seen{replica.state(), first_error(hr), std::nullopt,
                        replica.current_seq() != before},
                   St::DiffBuckets, kNone, kNone, false);
    }
    {
        DB db;
        db.exec(kSchema);
        Replica replica(db.db);
        reach(replica, St::DiffBuckets);
        const Seq before = replica.current_seq();
        auto hr = replica.handle_message(
            Message{NeedBucketsMsg{{{"missing", 0, 1023}}}});
        check_seen("DiffBuckets/NeedBuckets/unknown-table",
                   Seen{replica.state(), first_error(hr), std::nullopt,
                        replica.current_seq() != before},
                   St::DiffBuckets, Ec::ProtocolError, kNone, false);
    }
    {
        DB db;
        db.exec(kSchema);
        Replica replica(db.db);
        reach(replica, St::Live);
        const Seq before = replica.current_seq();
        auto hr = replica.handle_message(
            Message{NeedBucketsMsg{{{"missing", 0, 1023}}}});
        check_seen("Live/NeedBuckets/unknown-table",
                   Seen{replica.state(), first_error(hr), std::nullopt,
                        replica.current_seq() != before},
                   St::Live, Ec::ProtocolError, kNone, false);
    }
    {
        DB db;
        db.exec(kSchema);
        ReplicaConfig cfg;
        cfg.on_schema_mismatch = [](const SchemaVersion&, const SchemaVersion&,
                                    const std::string&) { return false; };
        Replica replica(db.db, cfg);
        reach(replica, St::Handshake);
        const Seq before = replica.current_seq();
        auto hr = replica.handle_message(
            Message{ErrorMsg{ErrorCode::SchemaMismatch, "schema"}});
        check_seen("Handshake/schema-mismatch-unresolved",
                   Seen{replica.state(), first_error(hr), std::nullopt,
                        replica.current_seq() != before},
                   St::Error, kNone, kNone, false);
    }
    {
        DB db;
        db.exec(kSchema);
        Replica replica(db.db);
        reach(replica, St::Live);
        const Seq before = replica.current_seq();
        std::optional<ErrorCode> thrown;
        std::optional<ErrorCode> returned;
        try {
            DiffReadyMsg diff;
            diff.seq = replica.current_seq();
            diff.deletes.push_back({"missing", {1}});
            auto hr = replica.handle_message(Message{std::move(diff)});
            returned = first_error(hr);
        } catch (const Error& err) {
            thrown = err.code();
        }
        check_seen("Live/DiffReady/untracked-delete",
                   Seen{replica.state(), returned, thrown,
                        replica.current_seq() != before},
                   St::Live, kNone, Ec::ProtocolError, false);
    }
}

TEST_CASE("session ratchet: sqlite master replies") {
    const auto queue_inside = [] {
        std::string expect = "Hello:2";
        for (int i = 0; i < 64; ++i) expect += "+Changeset";
        return expect;
    }();

    {
        DB db;
        db.exec(kSchema);
        Master master(db.db);
        auto msgs = master.handle_message(Message{master_hello(master, 6, -1)});
        INFO("hello/version-6");
        CHECK(reply_shape(msgs) == "Error:ProtocolError");
    }
    {
        DB db;
        db.exec(kSchema);
        Master master(db.db);
        auto msgs = master.handle_message(Message{master_hello(master, 7, -1)});
        INFO("hello/version-7");
        CHECK(reply_shape(msgs) == "Hello:-1");
    }
    {
        DB db;
        db.exec(kSchema);
        Master master(db.db);
        auto msgs = master.handle_message(Message{master_hello(master, 8, -1)});
        INFO("hello/version-8");
        CHECK(reply_shape(msgs) == "Error:ProtocolError");
    }
    {
        DB db;
        db.exec(kSchema);
        Master master(db.db);
        HelloMsg hello = master_hello(master, 7, -1);
        hello.schema_version = {0x01};
        auto msgs = master.handle_message(Message{std::move(hello)});
        INFO("hello/schema-mismatch");
        CHECK(reply_shape(msgs) == "Error:SchemaMismatch");
    }
    {
        DB db;
        db.exec(kSchema);
        Master master(db.db);
        REQUIRE(master.current_seq() == 0);
        auto msgs = master.handle_message(Message{master_hello(master, 7, 0)});
        INFO("hello/last-seq-0-at-seq-0");
        CHECK(reply_shape(msgs) == "Hello:-1");
    }
    {
        DB db;
        db.exec(kSchema);
        Master master(db.db);
        db.exec("INSERT INTO t VALUES (1, 'a')");
        REQUIRE(master.flush().size() == 1);
        REQUIRE(master.current_seq() == 1);
        auto fast = master.handle_message(Message{master_hello(master, 7, 1)});
        INFO("hello/last-seq-1-at-seq-1");
        CHECK(reply_shape(fast) == "Hello:1");
    }
    {
        DB db;
        db.exec(kSchema);
        Master master(db.db);
        db.exec("INSERT INTO t VALUES (1, 'a')");
        REQUIRE(master.flush().size() == 1);
        auto msgs = master.handle_message(Message{master_hello(master, 7, 0)});
        INFO("hello/last-seq-0-at-seq-1");
        CHECK(reply_shape(msgs) == "Hello:-1");
    }
    {
        DB db;
        db.exec(kSchema);
        Master master(db.db);
        for (int i = 0; i < 66; ++i) {
            db.exec(("INSERT INTO t VALUES (" + std::to_string(i + 1) +
                     ", 'a')").c_str());
            REQUIRE(master.flush().size() == 1);
        }
        REQUIRE(master.current_seq() == 66);
        auto inside = master.handle_message(Message{master_hello(master, 7, 2)});
        INFO("hello/queue-last-seq-2-after-66");
        CHECK(reply_shape(inside) == queue_inside);
    }
    {
        DB db;
        db.exec(kSchema);
        Master master(db.db);
        for (int i = 0; i < 66; ++i) {
            db.exec(("INSERT INTO t VALUES (" + std::to_string(i + 1) +
                     ", 'a')").c_str());
            REQUIRE(master.flush().size() == 1);
        }
        auto outside = master.handle_message(Message{master_hello(master, 7, 1)});
        INFO("hello/queue-last-seq-1-after-66");
        CHECK(reply_shape(outside) == "Hello:-1");
    }
    {
        DB db;
        db.exec(kSchema);
        Master master(db.db);
        auto msgs = master.handle_message(
            Message{buckets_of(master, 7, master.schema_version(), false)});
        INFO("buckets/match-version-7");
        CHECK(reply_shape(msgs) == "NeedBuckets:0+DiffReady");
    }
    {
        DB db;
        db.exec(kSchema);
        Master master(db.db);
        auto msgs = master.handle_message(
            Message{buckets_of(master, 7, master.schema_version(), true)});
        INFO("buckets/differ");
        CHECK(reply_shape(msgs) == "NeedBuckets:1");
    }
    {
        DB db;
        db.exec(kSchema);
        Master master(db.db);
        auto msgs = master.handle_message(
            Message{buckets_of(master, 0, {}, false)});
        INFO("buckets/version-0");
        CHECK(reply_shape(msgs) == "NeedBuckets:0+DiffReady");
    }
    {
        DB db;
        db.exec(kSchema);
        Master master(db.db);
        auto msgs = master.handle_message(
            Message{buckets_of(master, 1, {}, false)});
        INFO("buckets/version-1");
        CHECK(reply_shape(msgs) == "Error:ProtocolError");
    }
    {
        DB db;
        db.exec(kSchema);
        Master master(db.db);
        auto msgs = master.handle_message(
            Message{buckets_of(master, 6, master.schema_version(), false)});
        INFO("buckets/version-6");
        CHECK(reply_shape(msgs) == "Error:ProtocolError");
    }
    {
        DB db;
        db.exec(kSchema);
        Master master(db.db);
        auto msgs = master.handle_message(
            Message{buckets_of(master, 8, master.schema_version(), false)});
        INFO("buckets/version-8");
        CHECK(reply_shape(msgs) == "Error:ProtocolError");
    }
    {
        DB db;
        db.exec(kSchema);
        Master master(db.db);
        auto msgs = master.handle_message(Message{buckets_of(master, 7, {}, false)});
        INFO("buckets/empty-schema");
        CHECK(reply_shape(msgs) == "NeedBuckets:0+DiffReady");
    }
    {
        DB db;
        db.exec(kSchema);
        Master master(db.db);
        auto msgs = master.handle_message(
            Message{buckets_of(master, 7, SchemaVersion{0x01}, false)});
        INFO("buckets/schema-mismatch");
        CHECK(reply_shape(msgs) == "Error:SchemaMismatch");
    }
    {
        DB db;
        db.exec(kSchema);
        Master master(db.db);
        open_row_round(master);
        auto bad = master.handle_message(
            Message{buckets_of(master, 6, master.schema_version(), false)});
        auto rows = master.handle_message(Message{RowHashesMsg{}});
        INFO("buckets/version-6-while-row-round-open");
        CHECK(reply_shape(bad) == "Error:ProtocolError");
        CHECK(reply_shape(rows) == "Error:InvalidState");
    }
    {
        DB db;
        db.exec(kSchema);
        Master master(db.db);
        open_row_round(master);
        auto bad = master.handle_message(
            Message{buckets_of(master, 7, SchemaVersion{0x01}, false)});
        auto rows = master.handle_message(Message{RowHashesMsg{}});
        INFO("buckets/schema-mismatch-while-row-round-open");
        CHECK(reply_shape(bad) == "Error:SchemaMismatch");
        CHECK(reply_shape(rows) == "Error:InvalidState");
    }
    {
        DB db;
        db.exec(kSchema);
        Master master(db.db);
        open_row_round(master);
        auto again = master.handle_message(
            Message{buckets_of(master, 0, {}, false)});
        auto rows = master.handle_message(Message{RowHashesMsg{}});
        INFO("buckets/version-0-while-row-round-open");
        CHECK(reply_shape(again) == "NeedBuckets:0+DiffReady");
        CHECK(reply_shape(rows) == "Error:InvalidState");
    }
    {
        DB db;
        db.exec(kSchema);
        Master master(db.db);
        auto msgs = master.handle_message(Message{RowHashesMsg{}});
        INFO("row-hashes/without-pending");
        CHECK(reply_shape(msgs) == "Error:InvalidState");
    }
    {
        DB db;
        db.exec(kSchema);
        Master master(db.db);
        open_row_round(master);
        RowHashesMsg rows;
        RowHashesEntry entry;
        entry.table = "t";
        entry.lo = 0;
        entry.hi = 1023;
        rows.entries.push_back(std::move(entry));
        auto msgs = master.handle_message(Message{std::move(rows)});
        INFO("row-hashes/with-pending");
        CHECK(reply_shape(msgs) == "DiffReady");
    }
}

TEST_CASE("session ratchet: sqlite peer public state") {
    {
        DB db;
        db.exec(kSchema);
        PeerConfig cfg;
        cfg.approve_any_ownership = true;  // the tests own both ends
        cfg.owned_tables = {"t"};
        Peer client(db.db, cfg);
        CHECK(client.state() == Peer::State::Init);
        auto msgs = client.start();
        INFO("client-start");
        CHECK(msgs.size() == 1);
        CHECK(client.state() == Peer::State::Negotiating);
    }
    {
        DB db;
        db.exec(kSchema);
        PeerConfig cfg;
        cfg.approve_any_ownership = true;  // the tests own both ends
        cfg.role = PeerRole::Server;
        Peer server(db.db, cfg);
        std::optional<ErrorCode> thrown;
        try {
            server.start();
        } catch (const Error& err) {
            thrown = err.code();
        }
        INFO("server-start");
        CHECK(thrown == Ec::InvalidState);
        CHECK(server.state() == Peer::State::Init);
    }
    {
        DB db;
        db.exec(kSchema);
        PeerConfig cfg;
        cfg.approve_any_ownership = true;  // the tests own both ends
        cfg.owned_tables = {"missing"};
        Peer client(db.db, cfg);
        std::optional<ErrorCode> thrown;
        try {
            client.start();
        } catch (const Error& err) {
            thrown = err.code();
        }
        INFO("client-start-no-match");
        CHECK(thrown == Ec::InvalidState);
        CHECK(client.state() == Peer::State::Negotiating);
    }
    {
        DB client_db, server_db;
        client_db.exec(kSchema);
        server_db.exec(kSchema);
        PeerConfig cc;
        cc.approve_any_ownership = true;  // the tests own both ends
        cc.owned_tables = {"t"};
        Peer client(client_db.db, cc);
        PeerConfig sc;
        sc.approve_any_ownership = true;  // the tests own both ends
        sc.role = PeerRole::Server;
        sc.approve_ownership = [](const std::set<std::string>&) { return false; };
        Peer server(server_db.db, sc);
        auto hello = client.start();
        REQUIRE(client.state() == Peer::State::Negotiating);
        auto resp = server.handle_message(hello[0].msg);
        INFO("ownership-reject");
        CHECK(server.state() == Peer::State::Error);
        REQUIRE(resp.messages.size() == 1);
        const auto* err = std::get_if<ErrorMsg>(&resp.messages[0].msg.payload);
        REQUIRE(err != nullptr);
        CHECK(err->code == Ec::OwnershipRejected);
        client.handle_message(resp.messages[0].msg);
        CHECK(client.state() == Peer::State::Error);
    }
    {
        DB client_db, server_db;
        client_db.exec("CREATE TABLE mine(id INTEGER PRIMARY KEY, v TEXT);"
                       "CREATE TABLE theirs(id INTEGER PRIMARY KEY, v TEXT)");
        server_db.exec("CREATE TABLE mine(id INTEGER PRIMARY KEY, v TEXT);"
                       "CREATE TABLE theirs(id INTEGER PRIMARY KEY, v TEXT)");
        PeerConfig cc;
        cc.approve_any_ownership = true;  // the tests own both ends
        cc.owned_tables = {"mine"};
        Peer client(client_db.db, cc);
        PeerConfig sc;
        sc.approve_any_ownership = true;  // the tests own both ends
        sc.role = PeerRole::Server;
        Peer server(server_db.db, sc);
        auto hello = client.start();
        auto accepted = server.handle_message(hello[0].msg);
        INFO("server-after-client-hello");
        CHECK(server.state() == Peer::State::Diffing);
        CHECK(!accepted.messages.empty());
    }
    {
        DB client_db, server_db;
        client_db.exec("CREATE TABLE mine(id INTEGER PRIMARY KEY, v TEXT);"
                       "CREATE TABLE theirs(id INTEGER PRIMARY KEY, v TEXT)");
        server_db.exec("CREATE TABLE mine(id INTEGER PRIMARY KEY, v TEXT);"
                       "CREATE TABLE theirs(id INTEGER PRIMARY KEY, v TEXT)");
        PeerConfig cc;
        cc.approve_any_ownership = true;  // the tests own both ends
        cc.owned_tables = {"mine"};
        Peer client(client_db.db, cc);
        PeerConfig sc;
        sc.approve_any_ownership = true;  // the tests own both ends
        sc.role = PeerRole::Server;
        Peer server(server_db.db, sc);
        sync_handshake(client, server);
        INFO("both-sides-live");
        CHECK(client.state() == Peer::State::Live);
        CHECK(server.state() == Peer::State::Live);
        client.reset();
        server.reset();
        INFO("reset-from-live");
        CHECK(client.state() == Peer::State::Init);
        CHECK(server.state() == Peer::State::Init);
    }
    {
        DB client_db, server_db;
        client_db.exec("CREATE TABLE mine(id INTEGER PRIMARY KEY, v TEXT);"
                       "CREATE TABLE theirs(id INTEGER PRIMARY KEY, v TEXT);");
        server_db.exec("CREATE TABLE mine(id INTEGER PRIMARY KEY, v TEXT);"
                       "CREATE TABLE theirs(id INTEGER PRIMARY KEY, v NUMERIC);");
        PeerConfig cc;
        cc.approve_any_ownership = true;  // the tests own both ends
        cc.owned_tables = {"mine"};
        Peer client(client_db.db, cc);
        PeerConfig sc;
        sc.approve_any_ownership = true;  // the tests own both ends
        sc.role = PeerRole::Server;
        Peer server(server_db.db, sc);
        std::optional<ErrorCode> thrown;
        try {
            sync_handshake(client, server);
        } catch (const Error& err) {
            thrown = err.code();
        }
        INFO("schema-mismatch");
        CHECK(thrown == Ec::SchemaMismatch);
        CHECK(client.state() == Peer::State::Error);
        CHECK(server.state() == Peer::State::Error);
        client.reset();
        INFO("reset-from-error");
        CHECK(client.state() == Peer::State::Init);
    }
}

#ifndef SQLPIPE_HAVE_POSTGRES

TEST_CASE("session ratchet: postgres replica and master") {
    MESSAGE("SQLPIPE_HAVE_POSTGRES not set — postgres session ratchet skipped");
}

#else

#include <libpq-fe.h>
#include <cstdlib>

namespace {

std::string conninfo_for(const char* dbname) {
    std::string s = "dbname=";
    s += dbname;
    return s;
}

void pq_must(PGconn* c, const char* sql) {
    PGresult* r = PQexec(c, sql);
    auto st = PQresultStatus(r);
    if (st != PGRES_COMMAND_OK && st != PGRES_TUPLES_OK) {
        std::string msg = PQresultErrorMessage(r);
        PQclear(r);
        throw std::runtime_error(msg + " [" + sql + "]");
    }
    PQclear(r);
}

bool ensure_database(const char* name) {
    const char* admin = std::getenv("PGDATABASE");
    std::string info = "dbname=";
    info += (admin && *admin) ? admin : "postgres";
    PGconn* c = PQconnectdb(info.c_str());
    if (!c || PQstatus(c) != CONNECTION_OK) {
        if (c) PQfinish(c);
        return false;
    }
    std::string sql = "SELECT 1 FROM pg_database WHERE datname = '";
    sql += name;
    sql += "'";
    PGresult* r = PQexec(c, sql.c_str());
    bool exists = PQresultStatus(r) == PGRES_TUPLES_OK && PQntuples(r) > 0;
    PQclear(r);
    if (!exists) {
        std::string create = "CREATE DATABASE ";
        create += name;
        PGresult* cr = PQexec(c, create.c_str());
        if (PQresultStatus(cr) != PGRES_COMMAND_OK) {
            PQclear(cr);
            PQfinish(c);
            return false;
        }
        PQclear(cr);
    }
    PQfinish(c);
    return true;
}

struct Pg {
    PGconn* conn = nullptr;
    explicit Pg(const char* dbname) {
        conn = PQconnectdb(conninfo_for(dbname).c_str());
        if (!conn || PQstatus(conn) != CONNECTION_OK) {
            std::string msg = conn ? PQerrorMessage(conn) : "no conn";
            if (conn) PQfinish(conn);
            conn = nullptr;
            throw std::runtime_error("PQconnectdb: " + msg);
        }
        reset();
    }
    ~Pg() { if (conn) PQfinish(conn); }
    Pg(const Pg&) = delete;
    Pg& operator=(const Pg&) = delete;
    void reset() {
        pq_must(conn, "DROP SCHEMA IF EXISTS sqlpipe CASCADE");
        pq_must(conn, "DROP SCHEMA public CASCADE");
        pq_must(conn, "CREATE SCHEMA public");
        pq_must(conn, "SET search_path TO public");
    }
    void exec(const char* sql) { pq_must(conn, sql); }
};

const char* kPgSchema = "CREATE TABLE t (id BIGINT PRIMARY KEY, v TEXT)";

void pg_reach(Replica& replica, Replica::State phase) {
    switch (phase) {
    case Replica::State::Init:
        return;
    case Replica::State::Handshake:
        replica.hello();
        return;
    case Replica::State::DiffBuckets:
        replica.converge();
        return;
    case Replica::State::DiffRows:
        replica.converge();
        replica.handle_message(Message{NeedBucketsMsg{}});
        return;
    case Replica::State::Live:
        replica.converge();
        replica.handle_message(Message{NeedBucketsMsg{}});
        replica.handle_message(Message{DiffReadyMsg{0, {}, {}}});
        return;
    case Replica::State::Error:
        replica.handle_message(Message{ErrorMsg{ErrorCode::ProtocolError, "setup"}});
        return;
    }
}

// Live at sequence 1, by the one changeset that takes it there. A changeset
// or diff is applied only where the machine expects one.
void pg_live_at_seq_1(Replica& replica) {
    pg_reach(replica, Replica::State::Live);
    replica.handle_message(Message{ChangesetMsg{1, {}}});
    REQUIRE(replica.state() == Replica::State::Live);
    REQUIRE(replica.current_seq() == 1);
}

Message pg_stimulus(Replica& replica, Event ev) {
    switch (ev) {
    case Event::HelloMsg:
        // kPostgresProtocolVersion: the master answers at what was offered.
        return HelloMsg{11, {}, {}, -1};
    case Event::EmptyNeed:
        return NeedBucketsMsg{};
    case Event::NonEmptyNeed:
        return NeedBucketsMsg{{{"t", 0, 1023}}};
    case Event::StaleDiff:
        return DiffReadyMsg{-1, {}, {}};
    case Event::FreshDiff:
        return DiffReadyMsg{replica.current_seq() + 1, {}, {}};
    case Event::Changeset:
        return ChangesetMsg{replica.current_seq() + 1, {}};
    case Event::SchemaResolve:
        return ErrorMsg{ErrorCode::SchemaMismatch, "schema"};
    case Event::OtherError:
        return ErrorMsg{ErrorCode::ProtocolError, "other"};
    case Event::Unexpected:
        return AckMsg{0};
    case Event::ApplyFail:
        return DiffReadyMsg{replica.current_seq(), {0x00}, {}};
    case Event::HelloCall:
    case Event::Converge:
    case Event::Reset:
    case Event::Count:
        break;
    }
    throw std::logic_error("not a message event");
}

Seen pg_drive(PGconn* conn, const Cell& cell) {
    Replica replica(conn);
    pg_reach(replica, cell.phase);
    Seen seen;
    const Seq before = replica.current_seq();
    try {
        if (cell.ev == Event::HelloCall) {
            replica.hello();
        } else if (cell.ev == Event::Converge) {
            replica.converge();
        } else if (cell.ev == Event::Reset) {
            replica.reset();
        } else {
            Message msg = pg_stimulus(replica, cell.ev);
            auto hr = replica.handle_message(msg);
            seen.returned = first_error(hr);
            seen.thrown = std::nullopt;
            seen.state = replica.state();
            seen.seq_moves = replica.current_seq() != before;
            return seen;
        }
        seen.returned = std::nullopt;
        seen.thrown = std::nullopt;
    } catch (const Error& err) {
        seen.thrown = err.code();
        seen.returned = std::nullopt;
    }
    seen.state = replica.state();
    seen.seq_moves = replica.current_seq() != before;
    return seen;
}

// Both engines run machine::replica_step, so a Postgres replica is held to
// the SQLite cell for the same state and event (kReplicaCells). Two events
// are driven differently here and keep cells of their own:
//   SchemaResolve  This engine has no on_schema_mismatch and no adoption,
//                  so its resolve_schema effect is always `unresolved`.
//   ApplyFail      The drive is a patchset that cannot be decoded, which
//                  the check refuses before anything is applied (the
//                  `refused` outcome: thrown, state kept). SQLite's drive
//                  makes the apply itself fail.
// For every other event the expectations written in this table are not
// read: it is the list of cells to drive.
bool pg_differs(Event ev) {
    return ev == Event::SchemaResolve || ev == Event::ApplyFail;
}

const Cell kPgReplicaCells[] = {
    {"pg-Init/hello-call", St::Init, Event::HelloCall, false, St::Handshake, kNone, kNone, false},
    {"pg-Handshake/hello-call", St::Handshake, Event::HelloCall, false, St::Handshake, kNone, kNone, false},
    {"pg-DiffBuckets/hello-call", St::DiffBuckets, Event::HelloCall, false, St::Handshake, kNone, kNone, false},
    {"pg-DiffRows/hello-call", St::DiffRows, Event::HelloCall, false, St::Handshake, kNone, kNone, false},
    {"pg-Live/hello-call", St::Live, Event::HelloCall, false, St::Handshake, kNone, kNone, false},
    {"pg-Error/hello-call", St::Error, Event::HelloCall, false, St::Handshake, kNone, kNone, false},

    {"pg-Init/converge", St::Init, Event::Converge, false, St::DiffBuckets, kNone, kNone, false},
    {"pg-Handshake/converge", St::Handshake, Event::Converge, false, St::DiffBuckets, kNone, kNone, false},
    {"pg-DiffBuckets/converge", St::DiffBuckets, Event::Converge, false, St::DiffBuckets, kNone, kNone, false},
    {"pg-DiffRows/converge", St::DiffRows, Event::Converge, false, St::DiffBuckets, kNone, kNone, false},
    {"pg-Live/converge", St::Live, Event::Converge, false, St::DiffBuckets, kNone, kNone, false},
    {"pg-Error/converge", St::Error, Event::Converge, false, St::DiffBuckets, kNone, kNone, false},

    {"pg-Init/reset", St::Init, Event::Reset, false, St::Init, kNone, kNone, false},
    {"pg-Handshake/reset", St::Handshake, Event::Reset, false, St::Init, kNone, kNone, false},
    {"pg-DiffBuckets/reset", St::DiffBuckets, Event::Reset, false, St::Init, kNone, kNone, false},
    {"pg-DiffRows/reset", St::DiffRows, Event::Reset, false, St::Init, kNone, kNone, false},
    {"pg-Live/reset", St::Live, Event::Reset, false, St::Init, kNone, kNone, false},
    {"pg-Error/reset", St::Error, Event::Reset, false, St::Init, kNone, kNone, false},

    {"pg-Init/HelloMsg", St::Init, Event::HelloMsg, false, St::Error, Ec::InvalidState, kNone, false},
    {"pg-Handshake/HelloMsg", St::Handshake, Event::HelloMsg, false, St::DiffBuckets, kNone, kNone, false},
    {"pg-DiffBuckets/HelloMsg", St::DiffBuckets, Event::HelloMsg, false, St::Error, Ec::InvalidState, kNone, false},
    {"pg-DiffRows/HelloMsg", St::DiffRows, Event::HelloMsg, false, St::Error, Ec::InvalidState, kNone, false},
    {"pg-Live/HelloMsg", St::Live, Event::HelloMsg, false, St::Error, Ec::InvalidState, kNone, false},
    {"pg-Error/HelloMsg", St::Error, Event::HelloMsg, false, St::Error, Ec::InvalidState, kNone, false},

    {"pg-Init/empty-NeedBuckets", St::Init, Event::EmptyNeed, false, St::Error, Ec::InvalidState, kNone, false},
    {"pg-Handshake/empty-NeedBuckets", St::Handshake, Event::EmptyNeed, false, St::Error, Ec::InvalidState, kNone, false},
    {"pg-DiffBuckets/empty-NeedBuckets", St::DiffBuckets, Event::EmptyNeed, false, St::DiffRows, kNone, kNone, false},
    {"pg-DiffRows/empty-NeedBuckets", St::DiffRows, Event::EmptyNeed, false, St::Error, Ec::InvalidState, kNone, false},
    {"pg-Live/empty-NeedBuckets", St::Live, Event::EmptyNeed, false, St::Live, kNone, kNone, false},
    {"pg-Error/empty-NeedBuckets", St::Error, Event::EmptyNeed, false, St::Error, Ec::InvalidState, kNone, false},

    {"pg-Init/NeedBuckets", St::Init, Event::NonEmptyNeed, false, St::Error, Ec::InvalidState, kNone, false},
    {"pg-Handshake/NeedBuckets", St::Handshake, Event::NonEmptyNeed, false, St::Error, Ec::InvalidState, kNone, false},
    {"pg-DiffBuckets/NeedBuckets", St::DiffBuckets, Event::NonEmptyNeed, false, St::DiffRows, kNone, kNone, false},
    {"pg-DiffRows/NeedBuckets", St::DiffRows, Event::NonEmptyNeed, false, St::Error, Ec::InvalidState, kNone, false},
    {"pg-Live/NeedBuckets", St::Live, Event::NonEmptyNeed, false, St::DiffRows, kNone, kNone, false},
    {"pg-Error/NeedBuckets", St::Error, Event::NonEmptyNeed, false, St::Error, Ec::InvalidState, kNone, false},

    {"pg-Init/stale-DiffReady", St::Init, Event::StaleDiff, false, St::Init, kNone, kNone, false},
    {"pg-Handshake/stale-DiffReady", St::Handshake, Event::StaleDiff, false, St::Handshake, kNone, kNone, false},
    {"pg-DiffBuckets/stale-DiffReady", St::DiffBuckets, Event::StaleDiff, false, St::Error, Ec::ProtocolError, kNone, false},
    {"pg-DiffRows/stale-DiffReady", St::DiffRows, Event::StaleDiff, false, St::Error, Ec::ProtocolError, kNone, false},
    {"pg-Live/stale-DiffReady", St::Live, Event::StaleDiff, false, St::Live, kNone, kNone, false},
    {"pg-Error/stale-DiffReady", St::Error, Event::StaleDiff, false, St::Error, kNone, kNone, false},

    // No phase gate. A fresh DiffReady applies from every phase and enters Live.
    {"pg-Init/DiffReady", St::Init, Event::FreshDiff, false, St::Live, kNone, kNone, true},
    {"pg-Handshake/DiffReady", St::Handshake, Event::FreshDiff, false, St::Live, kNone, kNone, true},
    {"pg-DiffBuckets/DiffReady", St::DiffBuckets, Event::FreshDiff, false, St::Live, kNone, kNone, true},
    {"pg-DiffRows/DiffReady", St::DiffRows, Event::FreshDiff, false, St::Live, kNone, kNone, true},
    {"pg-Live/DiffReady", St::Live, Event::FreshDiff, false, St::Live, kNone, kNone, true},
    {"pg-Error/DiffReady", St::Error, Event::FreshDiff, false, St::Live, kNone, kNone, true},

    // No phase gate. seq+1 applies from every phase and enters Live.
    {"pg-Init/Changeset", St::Init, Event::Changeset, false, St::Live, kNone, kNone, true},
    {"pg-Handshake/Changeset", St::Handshake, Event::Changeset, false, St::Live, kNone, kNone, true},
    {"pg-DiffBuckets/Changeset", St::DiffBuckets, Event::Changeset, false, St::Live, kNone, kNone, true},
    {"pg-DiffRows/Changeset", St::DiffRows, Event::Changeset, false, St::Live, kNone, kNone, true},
    {"pg-Live/Changeset", St::Live, Event::Changeset, false, St::Live, kNone, kNone, true},
    {"pg-Error/Changeset", St::Error, Event::Changeset, false, St::Live, kNone, kNone, true},

    // SchemaMismatch does not resolve. dist/sqlpipe_pg.cpp handle_message
    // sets Error for every ErrorMsg and never calls on_schema_mismatch.
    {"pg-Init/schema-mismatch", St::Init, Event::SchemaResolve, false, St::Error, kNone, kNone, false},
    {"pg-Handshake/schema-mismatch", St::Handshake, Event::SchemaResolve, false, St::Error, kNone, kNone, false},
    {"pg-DiffBuckets/schema-mismatch", St::DiffBuckets, Event::SchemaResolve, false, St::Error, kNone, kNone, false},
    {"pg-DiffRows/schema-mismatch", St::DiffRows, Event::SchemaResolve, false, St::Error, kNone, kNone, false},
    {"pg-Live/schema-mismatch", St::Live, Event::SchemaResolve, false, St::Error, kNone, kNone, false},
    {"pg-Error/schema-mismatch", St::Error, Event::SchemaResolve, false, St::Error, kNone, kNone, false},

    {"pg-Init/ErrorMsg", St::Init, Event::OtherError, false, St::Error, kNone, kNone, false},
    {"pg-Handshake/ErrorMsg", St::Handshake, Event::OtherError, false, St::Error, kNone, kNone, false},
    {"pg-DiffBuckets/ErrorMsg", St::DiffBuckets, Event::OtherError, false, St::Error, kNone, kNone, false},
    {"pg-DiffRows/ErrorMsg", St::DiffRows, Event::OtherError, false, St::Error, kNone, kNone, false},
    {"pg-Live/ErrorMsg", St::Live, Event::OtherError, false, St::Error, kNone, kNone, false},
    {"pg-Error/ErrorMsg", St::Error, Event::OtherError, false, St::Error, kNone, kNone, false},

    {"pg-Init/unexpected", St::Init, Event::Unexpected, false, St::Error, Ec::InvalidState, kNone, false},
    {"pg-Handshake/unexpected", St::Handshake, Event::Unexpected, false, St::Error, Ec::InvalidState, kNone, false},
    {"pg-DiffBuckets/unexpected", St::DiffBuckets, Event::Unexpected, false, St::Error, Ec::InvalidState, kNone, false},
    {"pg-DiffRows/unexpected", St::DiffRows, Event::Unexpected, false, St::Error, Ec::InvalidState, kNone, false},
    {"pg-Live/unexpected", St::Live, Event::Unexpected, false, St::Error, Ec::InvalidState, kNone, false},
    {"pg-Error/unexpected", St::Error, Event::Unexpected, false, St::Error, Ec::InvalidState, kNone, false},

    // A DiffReady is not expected in Init, Handshake or Error, whatever
    // it carries. Where one is expected, a patchset that cannot be decoded
    // is refused: it throws and the state stays.
    {"pg-Init/apply-fail", St::Init, Event::ApplyFail, false, St::Error, Ec::InvalidState, kNone, false},
    {"pg-Handshake/apply-fail", St::Handshake, Event::ApplyFail, false, St::Error, Ec::InvalidState, kNone, false},
    {"pg-DiffBuckets/apply-fail", St::DiffBuckets, Event::ApplyFail, false, St::DiffBuckets, kNone, Ec::ProtocolError, false},
    {"pg-DiffRows/apply-fail", St::DiffRows, Event::ApplyFail, false, St::DiffRows, kNone, Ec::ProtocolError, false},
    {"pg-Live/apply-fail", St::Live, Event::ApplyFail, false, St::Live, kNone, Ec::ProtocolError, false},
    {"pg-Error/apply-fail", St::Error, Event::ApplyFail, false, St::Error, Ec::InvalidState, kNone, false},
};

} // namespace

TEST_CASE("session ratchet: postgres replica cells") {
    // Each cell is checked against the SQLite cell for the same state and
    // event, except the two event classes pg_differs names. Before 🎯T124
    // this engine had hand-written sessions and its own table; the cells
    // that changed when it moved onto the generated machine are:
    //   Changeset before Live   was applied in any state; now held until
    //                           Live, as on SQLite.
    //   DiffReady in Init, Handshake, Error   was applied; now refused.
    //   An unexpected message   stopped the replica; now answered with an
    //                           error and the state kept.
    // handle_messages on a postgres replica calls handle_message once per
    // message, so the batch entry point is not a second copy.
    if (!std::getenv("PGPORT")) {
        MESSAGE("no isolated PGPORT — run with scripts/with-postgres.sh");
        return;
    }
    REQUIRE(ensure_database("sqlpipe_r"));
    Pg pg("sqlpipe_r");
    CHECK(std::size(kPgReplicaCells) == 78);
    for (const auto& cell : kPgReplicaCells) {
        pg.reset();
        pg.exec(kPgSchema);
        Seen seen = pg_drive(pg.conn, cell);
        const Cell* sqlite = nullptr;
        for (const auto& c : kReplicaCells) {
            if (c.phase == cell.phase && c.ev == cell.ev && !c.batch) sqlite = &c;
        }
        const Cell& want = (sqlite && !pg_differs(cell.ev)) ? *sqlite : cell;
        check_seen(cell.name, seen, want.state, want.returned, want.thrown,
                   want.seq_moves);
    }
}

TEST_CASE("session ratchet: postgres replica boundaries") {
    if (!std::getenv("PGPORT")) {
        MESSAGE("no isolated PGPORT — run with scripts/with-postgres.sh");
        return;
    }
    REQUIRE(ensure_database("sqlpipe_r"));
    Pg pg("sqlpipe_r");
    {
        pg.reset();
        pg.exec(kPgSchema);
        Replica replica(pg.conn);
        pg_reach(replica, St::Handshake);
        auto hr = replica.handle_message(Message{HelloMsg{7, {}, {}, -1}});
        check_seen("pg-Handshake/HelloMsg/version-7",
                   Seen{replica.state(), first_error(hr), std::nullopt, false},
                   St::Error, Ec::ProtocolError, kNone, false);
    }
    {
        pg.reset();
        pg.exec(kPgSchema);
        Replica replica(pg.conn);
        pg_reach(replica, St::Handshake);
        auto hr = replica.handle_message(Message{HelloMsg{9, {}, {}, -1}});
        check_seen("pg-Handshake/HelloMsg/version-9",
                   Seen{replica.state(), first_error(hr), std::nullopt, false},
                   St::Error, Ec::ProtocolError, kNone, false);
    }
    // A master that answers 8 to an offer of 11 is refused, as 7 is to 9.
    {
        pg.reset();
        pg.exec(kPgSchema);
        Replica replica(pg.conn);
        pg_reach(replica, St::Handshake);
        auto hr = replica.handle_message(Message{HelloMsg{8, {}, {}, -1}});
        check_seen("pg-Handshake/HelloMsg/version-8-to-offer-11",
                   Seen{replica.state(), first_error(hr), std::nullopt, false},
                   St::Error, Ec::ProtocolError, kNone, false);
    }
    {
        pg.reset();
        pg.exec(kPgSchema);
        Replica replica(pg.conn);
        pg_reach(replica, St::Handshake);
        REQUIRE(replica.current_seq() == 0);
        auto hr = replica.handle_message(Message{HelloMsg{11, {}, {}, 0}});
        check_seen("pg-Handshake/HelloMsg/last-seq-0-at-seq-0",
                   Seen{replica.state(), first_error(hr), std::nullopt,
                        replica.current_seq() != 0},
                   St::DiffBuckets, kNone, kNone, false);
    }
    {
        pg.reset();
        pg.exec(kPgSchema);
        Replica replica(pg.conn);
        pg_live_at_seq_1(replica);
        replica.reset();
        replica.hello();
        REQUIRE(replica.state() == St::Handshake);
        REQUIRE(replica.current_seq() == 1);
        auto hr = replica.handle_message(Message{HelloMsg{11, {}, {}, 0}});
        check_seen("pg-Handshake/HelloMsg/last-seq-0-at-seq-1",
                   Seen{replica.state(), first_error(hr), std::nullopt,
                        replica.current_seq() != 1},
                   St::DiffBuckets, kNone, kNone, false);
    }
    {
        pg.reset();
        pg.exec(kPgSchema);
        Replica replica(pg.conn);
        pg_live_at_seq_1(replica);
        replica.reset();
        replica.hello();
        auto hr = replica.handle_message(Message{HelloMsg{11, {}, {}, 1}});
        check_seen("pg-Handshake/HelloMsg/last-seq-1-at-seq-1",
                   Seen{replica.state(), first_error(hr), std::nullopt,
                        replica.current_seq() != 1},
                   St::Live, kNone, kNone, false);
    }
    {
        pg.reset();
        pg.exec(kPgSchema);
        Replica replica(pg.conn);
        pg_reach(replica, St::Live);
        std::optional<ErrorCode> thrown;
        try {
            replica.handle_message(Message{ChangesetMsg{0, {}}});
        } catch (const Error& err) {
            thrown = err.code();
        }
        // As on SQLite: a changeset at or below the current sequence is a
        // duplicate and is dropped. (It used to throw a sequence gap.)
        check_seen("pg-Live/Changeset/seq-equal",
                   Seen{replica.state(), std::nullopt, thrown,
                        replica.current_seq() != 0},
                   St::Live, kNone, kNone, false);
    }
    {
        pg.reset();
        pg.exec(kPgSchema);
        Replica replica(pg.conn);
        pg_reach(replica, St::Init);
        std::optional<ErrorCode> thrown;
        try {
            replica.handle_message(Message{ChangesetMsg{2, {}}});
        } catch (const Error& err) {
            thrown = err.code();
        }
        // Before Live a changeset is held, whatever its sequence; the gap
        // is judged when it is released.
        check_seen("pg-Init/Changeset/seq-plus-2",
                   Seen{replica.state(), std::nullopt, thrown, false},
                   St::Init, kNone, kNone, false);
    }
    {
        pg.reset();
        pg.exec(kPgSchema);
        Replica replica(pg.conn);
        pg_reach(replica, St::Live);
        std::optional<ErrorCode> thrown;
        try {
            replica.handle_message(Message{ChangesetMsg{2, {}}});
        } catch (const Error& err) {
            thrown = err.code();
        }
        check_seen("pg-Live/Changeset/seq-plus-2",
                   Seen{replica.state(), std::nullopt, thrown,
                        replica.current_seq() != 0},
                   St::DiffBuckets, kNone, kNone, false);
    }
    {
        pg.reset();
        pg.exec(kPgSchema);
        Replica replica(pg.conn);
        pg_live_at_seq_1(replica);
        replica.converge();
        REQUIRE(replica.state() == St::DiffBuckets);
        auto hr = replica.handle_message(Message{DiffReadyMsg{1, {}, {}}});
        check_seen("pg-DiffBuckets/DiffReady/seq-equal-at-1",
                   Seen{replica.state(), first_error(hr), std::nullopt,
                        replica.current_seq() != 1},
                   St::Live, kNone, kNone, false);
    }
    {
        pg.reset();
        pg.exec(kPgSchema);
        Replica replica(pg.conn);
        pg_live_at_seq_1(replica);
        replica.converge();
        auto hr = replica.handle_message(Message{DiffReadyMsg{0, {}, {}}});
        check_seen("pg-DiffBuckets/DiffReady/seq-0-at-1",
                   Seen{replica.state(), first_error(hr), std::nullopt,
                        replica.current_seq() != 1},
                   St::Error, Ec::ProtocolError, kNone, false);
    }
    // As on SQLite: the empty NeedBuckets that pairs with an early
    // DiffReady is recognised and the replica stays in DiffBuckets. (This
    // engine had no such counter and entered DiffRows, to wait for a
    // DiffReady that had already come.)
    {
        pg.reset();
        pg.exec(kPgSchema);
        Replica replica(pg.conn);
        replica.converge();
        replica.handle_message(Message{DiffReadyMsg{0, {}, {}}});
        REQUIRE(replica.state() == St::Live);
        replica.converge();
        REQUIRE(replica.state() == St::DiffBuckets);
        auto hr = replica.handle_message(Message{NeedBucketsMsg{}});
        check_seen("pg-DiffBuckets/empty-NeedBuckets/after-early-diffready",
                   Seen{replica.state(), first_error(hr), std::nullopt, false},
                   St::DiffBuckets, kNone, kNone, false);
    }
}

TEST_CASE("session ratchet: postgres master replies") {
    if (!std::getenv("PGPORT")) {
        MESSAGE("no isolated PGPORT — run with scripts/with-postgres.sh");
        return;
    }
    REQUIRE(ensure_database("sqlpipe_m"));
    const auto queue_inside = [] {
        std::string expect = "Hello:2";
        for (int i = 0; i < 64; ++i) expect += "+Changeset";
        return expect;
    }();

    auto with_master = [](auto&& body) {
        Pg pg("sqlpipe_m");
        pg.exec(kPgSchema);
        Master master(pg.conn);
        body(pg, master);
    };

    with_master([&](Pg&, Master& master) {
        auto msgs = master.handle_message(Message{master_hello(master, 7, -1)});
        INFO("pg-hello/version-7");
        CHECK(reply_shape(msgs) == "Error:ProtocolError");
    });
    with_master([&](Pg&, Master& master) {
        auto msgs = master.handle_message(Message{master_hello(master, 8, -1)});
        INFO("pg-hello/version-8");
        CHECK(reply_shape(msgs) == "Hello:-1");
    });
    with_master([&](Pg&, Master& master) {
        auto msgs = master.handle_message(Message{master_hello(master, 9, -1)});
        INFO("pg-hello/version-9");
        CHECK(reply_shape(msgs) == "Error:ProtocolError");
    });
    with_master([&](Pg&, Master& master) {
        HelloMsg hello = master_hello(master, 8, -1);
        hello.schema_version = {0x01};
        auto msgs = master.handle_message(Message{std::move(hello)});
        INFO("pg-hello/schema-mismatch");
        CHECK(reply_shape(msgs) == "Error:SchemaMismatch");
    });
    with_master([&](Pg&, Master& master) {
        auto msgs = master.handle_message(Message{master_hello(master, 8, 0)});
        INFO("pg-hello/last-seq-0-at-seq-0");
        CHECK(reply_shape(msgs) == "Hello:-1");
    });
    with_master([&](Pg& pg, Master& master) {
        pg.exec("INSERT INTO t VALUES (1, 'a')");
        REQUIRE(master.flush().size() == 1);
        REQUIRE(master.current_seq() == 1);
        auto msgs = master.handle_message(Message{master_hello(master, 8, 1)});
        INFO("pg-hello/last-seq-1-at-seq-1");
        CHECK(reply_shape(msgs) == "Hello:1");
    });
    with_master([&](Pg& pg, Master& master) {
        for (int i = 0; i < 66; ++i) {
            pg.exec(("INSERT INTO t VALUES (" + std::to_string(i + 1) +
                     ", 'a')").c_str());
            REQUIRE(master.flush().size() == 1);
        }
        REQUIRE(master.current_seq() == 66);
        auto inside = master.handle_message(Message{master_hello(master, 8, 2)});
        INFO("pg-hello/queue-last-seq-2-after-66");
        CHECK(reply_shape(inside) == queue_inside);
        // A second master is required for the outside edge. This connection
        // has already consumed nothing; the queue is unchanged by a read.
        auto outside = master.handle_message(Message{master_hello(master, 8, 1)});
        INFO("pg-hello/queue-last-seq-1-after-66");
        CHECK(reply_shape(outside) == "Hello:-1");
    });
    with_master([&](Pg&, Master& master) {
        auto msgs = master.handle_message(
            Message{buckets_of(master, 8, master.schema_version(), false)});
        INFO("pg-buckets/match-version-8");
        CHECK(reply_shape(msgs) == "NeedBuckets:0+DiffReady");
    });
    with_master([&](Pg&, Master& master) {
        auto msgs = master.handle_message(
            Message{buckets_of(master, 8, master.schema_version(), true)});
        INFO("pg-buckets/differ");
        CHECK(reply_shape(msgs) == "NeedBuckets:1");
    });
    with_master([&](Pg&, Master& master) {
        auto msgs = master.handle_message(Message{buckets_of(master, 0, {}, false)});
        INFO("pg-buckets/version-0");
        CHECK(reply_shape(msgs) == "NeedBuckets:0+DiffReady");
    });
    with_master([&](Pg&, Master& master) {
        auto msgs = master.handle_message(Message{buckets_of(master, 1, {}, false)});
        INFO("pg-buckets/version-1");
        CHECK(reply_shape(msgs) == "Error:ProtocolError");
    });
    with_master([&](Pg&, Master& master) {
        auto msgs = master.handle_message(
            Message{buckets_of(master, 7, master.schema_version(), false)});
        INFO("pg-buckets/version-7");
        CHECK(reply_shape(msgs) == "Error:ProtocolError");
    });
    with_master([&](Pg&, Master& master) {
        auto msgs = master.handle_message(
            Message{buckets_of(master, 9, master.schema_version(), false)});
        INFO("pg-buckets/version-9");
        CHECK(reply_shape(msgs) == "Error:ProtocolError");
    });
    with_master([&](Pg&, Master& master) {
        auto open = master.handle_message(
            Message{buckets_of(master, 8, master.schema_version(), true)});
        REQUIRE(reply_shape(open) == "NeedBuckets:1");
        auto bad = master.handle_message(
            Message{buckets_of(master, 7, master.schema_version(), false)});
        auto rows = master.handle_message(Message{RowHashesMsg{}});
        // As on SQLite: the refused BucketHashes closed the round, and row
        // hashes for no round are an error. (Before 🎯T124 this engine
        // built a diff from any RowHashes, round or not.)
        INFO("pg-buckets/version-7-while-row-round-open");
        CHECK(reply_shape(bad) == "Error:ProtocolError");
        CHECK(reply_shape(rows) == "Error:InvalidState");
    });
    with_master([&](Pg&, Master& master) {
        auto open = master.handle_message(
            Message{buckets_of(master, 8, master.schema_version(), true)});
        REQUIRE(reply_shape(open) == "NeedBuckets:1");
        auto bad = master.handle_message(
            Message{buckets_of(master, 8, SchemaVersion{0x01}, false)});
        auto rows = master.handle_message(Message{RowHashesMsg{}});
        INFO("pg-buckets/schema-mismatch-while-row-round-open");
        CHECK(reply_shape(bad) == "Error:SchemaMismatch");
        CHECK(reply_shape(rows) == "Error:InvalidState");
    });
    with_master([&](Pg&, Master& master) {
        auto msgs = master.handle_message(Message{RowHashesMsg{}});
        INFO("pg-row-hashes/without-pending");
        CHECK(reply_shape(msgs) == "Error:InvalidState");
    });
}

#endif
