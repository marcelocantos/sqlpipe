---- MODULE MasterMachine ----
\* The Master session machine as a pure step operator.
\* Generated from machines/master.yaml by tools/machgen. Do not edit:
\* change the definition and regenerate. The shipped C++ step function
\* is generated from the same definition.

EXTENDS Integers, Sequences

MasterStates == {"Idle", "AwaitingRowHashes"}
MasterInitialState == "Idle"

MasterInitialVars == [version |-> 7]

\* Every input field at its zero value. The model fills in the ones an
\* event defines with EXCEPT.
MasterNoInput == [version |-> 0, version_supported |-> FALSE, last_seq |-> 0, trusted |-> FALSE, round |-> 0, ranges_match |-> FALSE, schema_moved |-> FALSE]

MasterEvents == {"recv_hello", "recv_bucket_hashes", "recv_row_hashes", "recv_ack", "recv_error", "recv_other", "evict"}

MasterTransitions == {"hello_unsupported_version", "hello", "buckets_duplicate", "buckets_unsupported_version", "buckets", "rows_for_closed_round", "rows_without_round", "rows_after_schema_change", "rows_for_other_ranges", "rows_bounded", "rows_whole", "ack", "error_report", "unexpected_message", "evicted"}

MasterCheckSchemaOutcomes == {"match", "mismatch"}
MasterCompareBucketsOutcomes == {"all_match", "differ"}
MasterBuildBoundedDiffOutcomes == {"complete", "partial", "untracked", "failed"}
MasterBuildWholeDiffOutcomes == {"complete", "untracked", "failed"}

\* One step. `fx` gives each effect's outcome and each extern's value.
\* The result says where the machine goes (next, vars), which commands it
\* emits in order (cmds), which transition was taken, and which effects
\* were consulted (ran).
MasterStep(state, v, event, msg, fx) ==
  CASE event = "recv_hello" ->
        IF ~(msg.version_supported) THEN
          [next |-> state, vars |-> v, cmds |-> <<"reply_version_refusal">>, transition |-> "hello_unsupported_version", ran |-> <<>>]
        ELSE
        (CASE fx.check_schema = "mismatch" ->
                 [next |-> state, vars |-> v, cmds |-> <<"reply_schema_mismatch">>, transition |-> "hello", ran |-> <<"check_schema">>]
            [] fx.check_schema = "match" ->
                 IF ((msg.trusted /\ (msg.last_seq > 0)) /\ (msg.last_seq = fx.master_seq)) THEN
                   [next |-> state, vars |-> v, cmds |-> <<"send_hello_synced">>, transition |-> "hello", ran |-> <<"check_schema">>]
                 ELSE
                 IF ((msg.trusted /\ (msg.last_seq > 0)) /\ fx.replayable) THEN
                   [next |-> state, vars |-> v, cmds |-> <<"send_hello_replay">>, transition |-> "hello", ran |-> <<"check_schema">>]
                 ELSE
                 [next |-> state, vars |-> v, cmds |-> <<"send_hello_unknown">>, transition |-> "hello", ran |-> <<"check_schema">>])
    [] event = "recv_bucket_hashes" ->
        IF state \in {"AwaitingRowHashes"} /\ (msg.round /= 0) THEN
          [next |-> state, vars |-> v, cmds |-> <<>>, transition |-> "buckets_duplicate", ran |-> <<>>]
        ELSE
        IF ((msg.version /= 0) /\ ~(msg.version_supported)) THEN
          [next |-> "Idle", vars |-> v, cmds |-> <<"reply_version_refusal">>, transition |-> "buckets_unsupported_version", ran |-> <<>>]
        ELSE
        (CASE fx.check_schema = "mismatch" ->
                 [next |-> "Idle", vars |-> v, cmds |-> <<"reply_schema_mismatch">>, transition |-> "buckets", ran |-> <<"check_schema">>]
            [] fx.check_schema = "match" ->
                 IF (((msg.trusted /\ (msg.last_seq > 0)) /\ (msg.last_seq < fx.master_seq)) /\ fx.replayable) THEN
                   [next |-> "Idle", vars |-> v, cmds |-> <<"send_replay">>, transition |-> "buckets", ran |-> <<"check_schema">>]
                 ELSE
                 (CASE fx.compare_buckets = "all_match" ->
                          [next |-> "Idle", vars |-> v, cmds |-> <<"restart_session", "send_all_match">>, transition |-> "buckets", ran |-> <<"check_schema", "compare_buckets">>]
                     [] fx.compare_buckets = "differ" ->
                          [next |-> "AwaitingRowHashes", vars |-> [v EXCEPT !.version = (IF (msg.version /= 0) THEN msg.version ELSE 7)], cmds |-> <<"open_round", "send_need_buckets">>, transition |-> "buckets", ran |-> <<"check_schema", "compare_buckets">>]))
    [] event = "recv_row_hashes" ->
        IF state \in {"Idle"} /\ (msg.round /= 0) THEN
          [next |-> state, vars |-> v, cmds |-> <<>>, transition |-> "rows_for_closed_round", ran |-> <<>>]
        ELSE
        IF state \in {"Idle"} THEN
          [next |-> state, vars |-> v, cmds |-> <<"reply_error">>, transition |-> "rows_without_round", ran |-> <<>>]
        ELSE
        IF state \in {"AwaitingRowHashes"} /\ msg.schema_moved THEN
          [next |-> "Idle", vars |-> v, cmds |-> <<"reply_schema_mismatch">>, transition |-> "rows_after_schema_change", ran |-> <<>>]
        ELSE
        IF state \in {"AwaitingRowHashes"} /\ ~(msg.ranges_match) THEN
          [next |-> state, vars |-> v, cmds |-> <<>>, transition |-> "rows_for_other_ranges", ran |-> <<>>]
        ELSE
        IF state \in {"AwaitingRowHashes"} /\ ((v.version >= 9) /\ fx.chunking) THEN
          (CASE fx.build_bounded_diff = "complete" ->
                 [next |-> "Idle", vars |-> v, cmds |-> <<"restart_session", "send_diff">>, transition |-> "rows_bounded", ran |-> <<"build_bounded_diff">>]
            [] fx.build_bounded_diff = "partial" ->
                 [next |-> "Idle", vars |-> v, cmds |-> <<"send_partial_diff">>, transition |-> "rows_bounded", ran |-> <<"build_bounded_diff">>]
            [] fx.build_bounded_diff = "untracked" ->
                 [next |-> state, vars |-> v, cmds |-> <<"reply_error">>, transition |-> "rows_bounded", ran |-> <<"build_bounded_diff">>]
            [] fx.build_bounded_diff = "failed" ->
                 [next |-> state, vars |-> v, cmds |-> <<"rethrow">>, transition |-> "rows_bounded", ran |-> <<"build_bounded_diff">>])
        ELSE
        IF state \in {"AwaitingRowHashes"} THEN
          (CASE fx.build_whole_diff = "complete" ->
                 [next |-> "Idle", vars |-> v, cmds |-> <<"restart_session", "send_diff">>, transition |-> "rows_whole", ran |-> <<"build_whole_diff">>]
            [] fx.build_whole_diff = "untracked" ->
                 [next |-> state, vars |-> v, cmds |-> <<"reply_error">>, transition |-> "rows_whole", ran |-> <<"build_whole_diff">>]
            [] fx.build_whole_diff = "failed" ->
                 [next |-> state, vars |-> v, cmds |-> <<"rethrow">>, transition |-> "rows_whole", ran |-> <<"build_whole_diff">>])
        ELSE
        [next |-> state, vars |-> v, cmds |-> <<>>, transition |-> "none", ran |-> <<>>]
    [] event = "recv_ack" ->
        [next |-> state, vars |-> v, cmds |-> <<>>, transition |-> "ack", ran |-> <<>>]
    [] event = "recv_error" ->
        [next |-> state, vars |-> v, cmds |-> <<>>, transition |-> "error_report", ran |-> <<>>]
    [] event = "recv_other" ->
        [next |-> state, vars |-> v, cmds |-> <<"reply_error">>, transition |-> "unexpected_message", ran |-> <<>>]
    [] event = "evict" ->
        [next |-> "Idle", vars |-> v, cmds |-> <<>>, transition |-> "evicted", ran |-> <<>>]

\* The machine's own properties (machines/master.yaml, `properties:`).
\* Checked in MasterAny.tla against an environment that does anything.
\* A round opens on a BucketHashes and on nothing else.
MasterStepProp_only_bucket_hashes_open_a_round(state, v, event, msg, next, nv) ==
    (((next /= "AwaitingRowHashes") \/ (state = "AwaitingRowHashes")) \/ (event = "recv_bucket_hashes"))

\* An open round runs at the version it was opened at until a BucketHashes
\* starts it again (replicas without round ids share one round, and a new
\* BucketHashes restarts it).
MasterStepProp_a_round_keeps_its_version(state, v, event, msg, next, nv) ==
    ((((state /= "AwaitingRowHashes") \/ (next /= "AwaitingRowHashes")) \/ (nv.version = v.version)) \/ (event = "recv_bucket_hashes"))

\* A round never runs below the oldest version this build speaks.
MasterInv_round_version_is_spoken(state, v) ==
    (v.version >= 7)

====
