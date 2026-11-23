#!/usr/bin/env python3
# Copyright 2026 The sqlpipe Authors
# SPDX-License-Identifier: Apache-2.0
"""Write a copy of dist/sqlpipe.cpp with the smallest fixes of the report's
section 7 applied, for checking them against repro/probes.cpp. Never touches
the repository's dist/. Usage: fixes.py SRC_CPP OUT_CPP

Fixes applied (report section 7): D1 by option C (fast path and queue replay
only above the sequence this Master started at), D3/D10 (DiffReady guard), D4
(Relay keys), D6 (refuse a changeset for an untracked table), D7 (RowHashes
must answer the pending ranges), D8 (Live ignores an empty NeedBuckets), D9
(master ignores a replica's ErrorMsg), D11 (persist the sequence before
restarting the session), D12 (escape the LIKE patterns). Not applied: D2
(needs a public link id) and D5 (needs a session table filter).
"""
import sys

src, out = sys.argv[1], sys.argv[2]
s = open(src).read()


def rep(old, new, count=1):
    global s
    found = s.count(old)
    if found < count:
        raise SystemExit(f"anchor not found ({found}x): {old[:70]!r}")
    s = s.replace(old, new, count)


rep('#include <unordered_set>', '#include <unordered_set>\n#include <tuple>')

# D1, option C: remember the sequence this Master instance started at.
rep('''    bool flush_pending = false;''',
    '''    bool flush_pending = false;
    Seq start_seq = 0;  // analysis fix D1 (option C)''')
rep('''        SQLPIPE_LOG(config.on_log, LogLevel::Info, "master initialized at seq={}", seq);''',
    '''        start_seq = seq;
        SQLPIPE_LOG(config.on_log, LogLevel::Info, "master initialized at seq={}", seq);''')
rep('''        if (hello.last_seq > 0 && hello.last_seq == seq) {''',
    '''        if (hello.last_seq > start_seq && hello.last_seq == seq) {''')
rep('''        if (hello.last_seq > 0 && !changeset_queue.empty() &&''',
    '''        if (hello.last_seq > start_seq && !changeset_queue.empty() &&''')
rep('''        if (msg.last_seq > 0 && msg.last_seq < seq &&''',
    '''        if (msg.last_seq > start_seq && msg.last_seq < seq &&''')

# D11: persist the next sequence before anything changes in memory.
rep('''        auto cs = extract_changeset();
        if (cs.empty()) return;
        recreate_session();
        seq++;
        detail::write_seq(db, seq, config.seq_key);''',
    '''        auto cs = extract_changeset();
        if (cs.empty()) return;
        detail::write_seq(db, seq + 1, config.seq_key);  // analysis fix D11
        recreate_session();
        seq++;''')

# D7: a RowHashes must answer exactly the pending ranges.
rep('''        if (pending_ranges.empty()) {
            return {tagged(Message{ErrorMsg{ErrorCode::InvalidState,
                "RowHashesMsg without pending ranges"}})};
        }''',
    '''        if (pending_ranges.empty()) {
            return {tagged(Message{ErrorMsg{ErrorCode::InvalidState,
                "RowHashesMsg without pending ranges"}})};
        }
        {   // analysis fix D7
            std::set<std::tuple<std::string, std::int64_t, std::int64_t>> asked, got;
            for (const auto& r : pending_ranges) asked.insert({r.table, r.lo, r.hi});
            for (const auto& e : msg.entries) got.insert({e.table, e.lo, e.hi});
            if (asked != got) return {};
        }''')

# D9: the master does not answer a replica's ErrorMsg.
rep('''        else if constexpr (std::is_same_v<T, AckMsg>) {
            SQLPIPE_LOG(impl_->config.on_log, LogLevel::Debug, "replica acked seq={}", m.seq);
            return {};
        }''',
    '''        else if constexpr (std::is_same_v<T, AckMsg>) {
            SQLPIPE_LOG(impl_->config.on_log, LogLevel::Debug, "replica acked seq={}", m.seq);
            return {};
        }
        else if constexpr (std::is_same_v<T, ErrorMsg>) {  // analysis fix D9
            return {};
        }''')

# D3/D10: the replica's rows must be the ones its last BucketHashes described.
rep('''    int unpaired_early_diff_ready = 0;''',
    '''    int unpaired_early_diff_ready = 0;
    bool fresh = false;  // analysis fix D3: rows unchanged since last BucketHashes''')
rep('''        state = Replica::State::DiffBuckets;
        SQLPIPE_LOG(config.on_log, LogLevel::Info, "sending {} bucket hashes (seq={})", buckets.size(), seq);''',
    '''        state = Replica::State::DiffBuckets;
        fresh = true;
        SQLPIPE_LOG(config.on_log, LogLevel::Info, "sending {} bucket hashes (seq={})", buckets.size(), seq);''')
rep('''    impl_->state = State::DiffBuckets;''',
    '''    impl_->state = State::DiffBuckets;
    impl_->fresh = true;''')
rep('''        detail::write_seq(db, new_seq, config.seq_key);
        detail::exec(db, "COMMIT");
        committed = true;
        seq = new_seq;''',
    '''        detail::write_seq(db, new_seq, config.seq_key);
        detail::exec(db, "COMMIT");
        committed = true;
        fresh = false;
        seq = new_seq;''')
rep('''        // Accept in DiffRows, DiffBuckets (normal handshake), or Live (re-convergence).
        // DiffRows means the NeedBuckets for this round was already consumed.''',
    '''        if (!fresh) return {};  // analysis fix D3
        // Accept in DiffRows, DiffBuckets (normal handshake), or Live (re-convergence).
        // DiffRows means the NeedBuckets for this round was already consumed.''')
rep('''        state = Replica::State::Live;
        if (arrived_before_need) ++unpaired_early_diff_ready;''',
    '''        state = Replica::State::Live;
        fresh = false;
        if (arrived_before_need) ++unpaired_early_diff_ready;''')
rep('''    impl_->unpaired_early_diff_ready = 0;''',
    '''    impl_->unpaired_early_diff_ready = 0;
    impl_->fresh = false;''')

# D8: a Live replica ignores every NeedBuckets. A replica starts a round
# with converge(), which leaves Live, so a NeedBuckets that reaches a Live
# replica belongs to a round it is not in (a duplicate, or a late answer to
# an earlier BucketHashes).
rep('''        if (m.ranges.empty() && unpaired_early_diff_ready > 0) {''',
    '''        if ((m.ranges.empty() && unpaired_early_diff_ready > 0) ||
            state == Replica::State::Live) {  // analysis fix D8
            if (m.ranges.empty() && unpaired_early_diff_ready > 0) {''')
rep('''            --unpaired_early_diff_ready;
            SQLPIPE_LOG(config.on_log, LogLevel::Info,
                        "ignoring NeedBuckets already satisfied by DiffReady");
            return {};''',
    '''            --unpaired_early_diff_ready;
            }
            SQLPIPE_LOG(config.on_log, LogLevel::Info,
                        "ignoring NeedBuckets already satisfied by DiffReady");
            return {};''')

# D6: refuse a changeset that names a table the replica does not track.
rep('''        // One transaction for the rows and the sequence. A failure rolls
        // both back so a partial apply is not committed and the persisted
        // sequence does not move past unapplied data.''',
    '''        {   // analysis fix D6
            auto tracked = detail::get_tracked_tables(db, filter());
            std::set<std::string> known(tracked.begin(), tracked.end());
            for (const auto& ev : detail::collect_events(data)) {
                if (!known.contains(ev.table)) {
                    throw Error(ErrorCode::SchemaMismatch,
                                "changeset names an untracked table: " + ev.table);
                }
            }
        }
        // One transaction for the rows and the sequence. A failure rolls
        // both back so a partial apply is not committed and the persisted
        // sequence does not move past unapplied data.''')

# D12: '_' is a LIKE wildcard; escape it.
rep('''        "  AND name NOT LIKE '_sqlpipe_%' "
        "  AND name NOT LIKE '_sqlift_%' "
        "  AND name NOT LIKE 'sqlite_%' "''',
    '''        "  AND name NOT LIKE '\\\\_sqlpipe\\\\_%' ESCAPE '\\\\' "
        "  AND name NOT LIKE '\\\\_sqlift\\\\_%' ESCAPE '\\\\' "
        "  AND name NOT LIKE 'sqlite\\\\_%' ESCAPE '\\\\' "''')

# D4: the Relay's halves get their own keys.
rep('''        MasterConfig mc;
        mc.table_filter = config.table_filter;
        mc.on_log = config.on_log;
        return mc;''',
    '''        MasterConfig mc;
        mc.table_filter = config.table_filter;
        mc.on_log = config.on_log;
        mc.seq_key = "relay_downstream_seq";  // analysis fix D4
        return mc;''')
rep('''        ReplicaConfig rc;
        rc.table_filter = config.table_filter;
        rc.on_conflict = config.on_conflict;''',
    '''        ReplicaConfig rc;
        rc.seq_key = "relay_upstream_seq";  // analysis fix D4
        rc.table_filter = config.table_filter;
        rc.on_conflict = config.on_conflict;''')

open(out, "w").write(s)
print("wrote", out)
