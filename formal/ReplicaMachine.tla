---- MODULE ReplicaMachine ----
\* The Replica session machine as a pure step operator.
\* Generated from machines/replica.yaml by tools/machgen. Do not edit:
\* change the definition and regenerate. The shipped C++ step function
\* is generated from the same definition.

EXTENDS Integers, Sequences

ReplicaStates == {"Init", "Handshake", "DiffBuckets", "DiffRows", "Live", "Error"}
ReplicaInitialState == "Init"

ReplicaInitialVars == [seq |-> 0, round |-> 0, round_open |-> FALSE, wire_version |-> 10, dirty |-> FALSE, cleared |-> FALSE, unpaired |-> 0]

\* Every input field at its zero value. The model fills in the ones an
\* event defines with EXCEPT.
ReplicaNoInput == [version |-> 0, last_seq |-> 0, seq |-> 0, round |-> 0, partial |-> FALSE, ranges_empty |-> FALSE, tables_known |-> FALSE, schema_mismatch |-> FALSE, resync_needed |-> FALSE, version_refusal |-> FALSE]

ReplicaClaimedSeq(v) == (IF v.dirty THEN (0 - 1) ELSE v.seq)

ReplicaEvents == {"start", "call_hello", "call_converge", "call_reset", "schema_moved", "recv_hello", "recv_need_buckets", "recv_diff_ready", "recv_changeset", "recv_held", "recv_shed", "recv_error", "recv_other"}

ReplicaTransitions == {"started", "hello_called", "converge_called", "reset_called", "schema_moved", "schema_moved_not_syncing", "hello_wrong_version", "hello_fast_reconnect", "hello_begin_round", "hello_unexpected", "need_stale", "need_already_satisfied", "need_repeated", "need_unexpected", "need_untracked_table", "need_all_match", "need_rows", "diff_stale", "diff_below_seq_in_round", "diff_below_seq", "diff_partial_out_of_round", "diff_unexpected", "diff_partial", "diff_complete", "changeset_duplicate", "changeset_gap", "changeset_apply", "changeset_early_stale", "changeset_early", "held_stale", "held_apply", "held_gap", "held_later", "shed_covered", "shed_behind", "shed_later", "error_stale", "error_resync", "error_resync_not_syncing", "error_schema_changed", "error_schema_mismatch_in_round", "error_schema_mismatch", "error_version_refused_hello", "error_version_refused_round", "error_fatal", "unexpected_message"}

ReplicaApplyDiffOutcomes == {"ok", "refused", "rejected", "failed"}
ReplicaApplyPartialDiffOutcomes == {"ok", "refused", "rejected", "failed"}
ReplicaApplyChangesetOutcomes == {"ok", "refused", "failed"}
ReplicaClearRowsOutcomes == {"ok", "failed"}
ReplicaResolveSchemaOutcomes == {"resolved", "unresolved"}

\* One step. `fx` gives each effect's outcome and each extern's value.
\* The result says where the machine goes (next, vars), which commands it
\* emits in order (cmds), which transition was taken, and which effects
\* were consulted (ran).
ReplicaStep(state, v, event, msg, fx) ==
  CASE event = "start" ->
        [next |-> "Init", vars |-> [v EXCEPT !.seq = fx.stored_seq, !.dirty = fx.stored_dirty], cmds |-> <<>>, transition |-> "started", ran |-> <<>>]
    [] event = "call_hello" ->
        [next |-> "Handshake", vars |-> [v EXCEPT !.dirty = fx.stored_dirty], cmds |-> <<"send_hello">>, transition |-> "hello_called", ran |-> <<>>]
    [] event = "call_converge" ->
        [next |-> "DiffBuckets", vars |-> [v EXCEPT !.round = ((IF (v.wire_version >= 9) THEN fx.fresh_round ELSE 0)), !.round_open = TRUE, !.dirty = fx.stored_dirty], cmds |-> <<"drop_held", "send_bucket_hashes">>, transition |-> "converge_called", ran |-> <<>>]
    [] event = "call_reset" ->
        [next |-> "Init", vars |-> [v EXCEPT !.unpaired = 0, !.round = 0, !.round_open = FALSE, !.seq = fx.stored_seq, !.dirty = fx.stored_dirty], cmds |-> <<"drop_held">>, transition |-> "reset_called", ran |-> <<>>]
    [] event = "schema_moved" ->
        IF state \in {"DiffBuckets", "DiffRows", "Live"} THEN
          [next |-> "DiffBuckets", vars |-> [v EXCEPT !.round = ((IF (v.wire_version >= 9) THEN fx.fresh_round ELSE 0)), !.round_open = TRUE, !.dirty = TRUE], cmds |-> <<"drop_held", "send_bucket_hashes">>, transition |-> "schema_moved", ran |-> <<>>]
        ELSE
        [next |-> state, vars |-> [v EXCEPT !.dirty = TRUE], cmds |-> <<>>, transition |-> "schema_moved_not_syncing", ran |-> <<>>]
    [] event = "recv_hello" ->
        IF state \in {"Handshake"} /\ (msg.version /= v.wire_version) THEN
          [next |-> "Error", vars |-> v, cmds |-> <<"reply_error">>, transition |-> "hello_wrong_version", ran |-> <<>>]
        ELSE
        IF state \in {"Handshake"} /\ (((msg.last_seq > 0) /\ (msg.last_seq = v.seq)) /\ ~(v.dirty)) THEN
          [next |-> "Live", vars |-> v, cmds |-> <<"note_remote_seq", "send_ack_seq", "release_held">>, transition |-> "hello_fast_reconnect", ran |-> <<>>]
        ELSE
        IF state \in {"Handshake"} THEN
          [next |-> "DiffBuckets", vars |-> [v EXCEPT !.round = ((IF (v.wire_version >= 9) THEN fx.fresh_round ELSE 0)), !.round_open = TRUE], cmds |-> <<"note_remote_seq", "drop_held", "send_bucket_hashes">>, transition |-> "hello_begin_round", ran |-> <<>>]
        ELSE
        [next |-> "Error", vars |-> v, cmds |-> <<"reply_error">>, transition |-> "hello_unexpected", ran |-> <<>>]
    [] event = "recv_need_buckets" ->
        IF (((msg.round /= 0) /\ ((msg.round /= v.round) \/ ~(v.round_open)))) THEN
          [next |-> state, vars |-> v, cmds |-> <<>>, transition |-> "need_stale", ran |-> <<>>]
        ELSE
        IF (msg.ranges_empty /\ ((v.unpaired > 0) \/ (state = "Live"))) THEN
          [next |-> state, vars |-> [v EXCEPT !.unpaired = (IF (v.unpaired > 0) THEN (v.unpaired - 1) ELSE 0)], cmds |-> <<>>, transition |-> "need_already_satisfied", ran |-> <<>>]
        ELSE
        IF state \in {"DiffRows"} /\ (msg.round /= 0) THEN
          [next |-> state, vars |-> v, cmds |-> <<>>, transition |-> "need_repeated", ran |-> <<>>]
        ELSE
        IF state \in {"Init", "Handshake", "DiffRows", "Error"} THEN
          [next |-> "Error", vars |-> v, cmds |-> <<"reply_error">>, transition |-> "need_unexpected", ran |-> <<>>]
        ELSE
        IF state \in {"DiffBuckets", "Live"} /\ ~(msg.tables_known) THEN
          [next |-> state, vars |-> v, cmds |-> <<"reply_error">>, transition |-> "need_untracked_table", ran |-> <<>>]
        ELSE
        IF state \in {"DiffBuckets", "Live"} /\ msg.ranges_empty THEN
          [next |-> "DiffRows", vars |-> v, cmds |-> <<>>, transition |-> "need_all_match", ran |-> <<>>]
        ELSE
        IF state \in {"DiffBuckets", "Live"} THEN
          [next |-> "DiffRows", vars |-> v, cmds |-> <<"send_row_hashes">>, transition |-> "need_rows", ran |-> <<>>]
        ELSE
        [next |-> state, vars |-> v, cmds |-> <<>>, transition |-> "none", ran |-> <<>>]
    [] event = "recv_diff_ready" ->
        IF (((msg.round /= 0) /\ ((msg.round /= v.round) \/ ~(v.round_open)))) THEN
          [next |-> state, vars |-> v, cmds |-> <<>>, transition |-> "diff_stale", ran |-> <<>>]
        ELSE
        IF state \in {"DiffBuckets", "DiffRows"} /\ (msg.seq < v.seq) THEN
          [next |-> "Error", vars |-> v, cmds |-> <<"reply_stale_diff">>, transition |-> "diff_below_seq_in_round", ran |-> <<>>]
        ELSE
        IF (msg.seq < v.seq) THEN
          [next |-> state, vars |-> [v EXCEPT !.unpaired = (IF (state = "Live") THEN (v.unpaired + 1) ELSE v.unpaired)], cmds |-> <<>>, transition |-> "diff_below_seq", ran |-> <<>>]
        ELSE
        IF (msg.partial /\ (state /= "DiffRows")) THEN
          [next |-> state, vars |-> v, cmds |-> <<>>, transition |-> "diff_partial_out_of_round", ran |-> <<>>]
        ELSE
        IF state \in {"Init", "Handshake", "Error"} THEN
          [next |-> "Error", vars |-> v, cmds |-> <<"reply_error">>, transition |-> "diff_unexpected", ran |-> <<>>]
        ELSE
        IF state \in {"DiffRows"} /\ msg.partial THEN
          (CASE fx.apply_partial_diff = "ok" ->
                 [next |-> "DiffBuckets", vars |-> [v EXCEPT !.round = ((IF (v.wire_version >= 9) THEN fx.fresh_round ELSE 0)), !.round_open = TRUE, !.dirty = TRUE], cmds |-> <<"drop_held", "send_bucket_hashes">>, transition |-> "diff_partial", ran |-> <<"apply_partial_diff">>]
            [] fx.apply_partial_diff = "refused" ->
                 [next |-> state, vars |-> v, cmds |-> <<"rethrow">>, transition |-> "diff_partial", ran |-> <<"apply_partial_diff">>]
            [] fx.apply_partial_diff = "rejected" ->
                 IF ~(v.cleared) THEN
                   (CASE fx.clear_rows = "ok" ->
                          [next |-> "DiffBuckets", vars |-> [v EXCEPT !.round = ((IF (v.wire_version >= 9) THEN fx.fresh_round ELSE 0)), !.round_open = TRUE, !.dirty = TRUE, !.cleared = TRUE], cmds |-> <<"drop_held", "send_bucket_hashes">>, transition |-> "diff_partial", ran |-> <<"apply_partial_diff", "clear_rows">>]
                     [] fx.clear_rows = "failed" ->
                          [next |-> "Error", vars |-> v, cmds |-> <<"rethrow">>, transition |-> "diff_partial", ran |-> <<"apply_partial_diff", "clear_rows">>])
                 ELSE
                 [next |-> "Error", vars |-> v, cmds |-> <<"rethrow">>, transition |-> "diff_partial", ran |-> <<"apply_partial_diff">>]
            [] fx.apply_partial_diff = "failed" ->
                 [next |-> "Error", vars |-> v, cmds |-> <<"rethrow">>, transition |-> "diff_partial", ran |-> <<"apply_partial_diff">>])
        ELSE
        IF state \in {"DiffRows", "DiffBuckets", "Live"} THEN
          (CASE fx.apply_diff = "ok" ->
                 [next |-> "Live", vars |-> [v EXCEPT !.seq = msg.seq, !.round_open = FALSE, !.dirty = FALSE, !.cleared = FALSE, !.unpaired = (IF ((state /= "DiffRows") /\ (msg.round = 0)) THEN (v.unpaired + 1) ELSE v.unpaired)], cmds |-> <<"send_ack_msg", "release_held">>, transition |-> "diff_complete", ran |-> <<"apply_diff">>]
            [] fx.apply_diff = "refused" ->
                 [next |-> state, vars |-> v, cmds |-> <<"rethrow">>, transition |-> "diff_complete", ran |-> <<"apply_diff">>]
            [] fx.apply_diff = "rejected" ->
                 IF ~(v.cleared) THEN
                   (CASE fx.clear_rows = "ok" ->
                          [next |-> "DiffBuckets", vars |-> [v EXCEPT !.round = ((IF (v.wire_version >= 9) THEN fx.fresh_round ELSE 0)), !.round_open = TRUE, !.dirty = TRUE, !.cleared = TRUE], cmds |-> <<"drop_held", "send_bucket_hashes">>, transition |-> "diff_complete", ran |-> <<"apply_diff", "clear_rows">>]
                     [] fx.clear_rows = "failed" ->
                          [next |-> "Error", vars |-> v, cmds |-> <<"rethrow">>, transition |-> "diff_complete", ran |-> <<"apply_diff", "clear_rows">>])
                 ELSE
                 [next |-> "Error", vars |-> v, cmds |-> <<"rethrow">>, transition |-> "diff_complete", ran |-> <<"apply_diff">>]
            [] fx.apply_diff = "failed" ->
                 [next |-> "Error", vars |-> v, cmds |-> <<"rethrow">>, transition |-> "diff_complete", ran |-> <<"apply_diff">>])
        ELSE
        [next |-> state, vars |-> v, cmds |-> <<>>, transition |-> "none", ran |-> <<>>]
    [] event = "recv_changeset" ->
        IF state \in {"Live"} /\ (msg.seq <= v.seq) THEN
          [next |-> state, vars |-> v, cmds |-> <<"send_ack_msg">>, transition |-> "changeset_duplicate", ran |-> <<>>]
        ELSE
        IF state \in {"Live"} /\ (msg.seq /= (v.seq + 1)) THEN
          [next |-> "DiffBuckets", vars |-> [v EXCEPT !.round = ((IF (v.wire_version >= 9) THEN fx.fresh_round ELSE 0)), !.round_open = TRUE], cmds |-> <<"drop_held", "send_bucket_hashes">>, transition |-> "changeset_gap", ran |-> <<>>]
        ELSE
        IF state \in {"Live"} THEN
          (CASE fx.apply_changeset = "ok" ->
                 [next |-> state, vars |-> [v EXCEPT !.seq = msg.seq], cmds |-> <<"send_ack_msg", "release_held">>, transition |-> "changeset_apply", ran |-> <<"apply_changeset">>]
            [] fx.apply_changeset = "refused" ->
                 [next |-> state, vars |-> v, cmds |-> <<"rethrow">>, transition |-> "changeset_apply", ran |-> <<"apply_changeset">>]
            [] fx.apply_changeset = "failed" ->
                 [next |-> "Error", vars |-> v, cmds |-> <<"rethrow">>, transition |-> "changeset_apply", ran |-> <<"apply_changeset">>])
        ELSE
        IF (msg.seq <= v.seq) THEN
          [next |-> state, vars |-> v, cmds |-> <<>>, transition |-> "changeset_early_stale", ran |-> <<>>]
        ELSE
        [next |-> state, vars |-> v, cmds |-> <<"hold_changeset">>, transition |-> "changeset_early", ran |-> <<>>]
    [] event = "recv_held" ->
        IF state \in {"Live"} /\ (msg.seq <= v.seq) THEN
          [next |-> state, vars |-> v, cmds |-> <<"forget_held">>, transition |-> "held_stale", ran |-> <<>>]
        ELSE
        IF state \in {"Live"} /\ (msg.seq = (v.seq + 1)) THEN
          (CASE fx.apply_changeset = "ok" ->
                 [next |-> state, vars |-> [v EXCEPT !.seq = msg.seq], cmds |-> <<"send_ack_msg", "forget_held">>, transition |-> "held_apply", ran |-> <<"apply_changeset">>]
            [] fx.apply_changeset = "refused" ->
                 [next |-> state, vars |-> v, cmds |-> <<"forget_held", "rethrow">>, transition |-> "held_apply", ran |-> <<"apply_changeset">>]
            [] fx.apply_changeset = "failed" ->
                 [next |-> "Error", vars |-> v, cmds |-> <<"forget_held", "rethrow">>, transition |-> "held_apply", ran |-> <<"apply_changeset">>])
        ELSE
        IF state \in {"Live"} /\ (msg.seq > (v.seq + 1)) THEN
          [next |-> "DiffBuckets", vars |-> [v EXCEPT !.round = ((IF (v.wire_version >= 9) THEN fx.fresh_round ELSE 0)), !.round_open = TRUE], cmds |-> <<"drop_held", "send_bucket_hashes">>, transition |-> "held_gap", ran |-> <<>>]
        ELSE
        [next |-> state, vars |-> v, cmds |-> <<>>, transition |-> "held_later", ran |-> <<>>]
    [] event = "recv_shed" ->
        IF state \in {"Live"} /\ (msg.seq <= v.seq) THEN
          [next |-> state, vars |-> v, cmds |-> <<"forget_shed">>, transition |-> "shed_covered", ran |-> <<>>]
        ELSE
        IF state \in {"Live"} THEN
          [next |-> "DiffBuckets", vars |-> [v EXCEPT !.round = ((IF (v.wire_version >= 9) THEN fx.fresh_round ELSE 0)), !.round_open = TRUE], cmds |-> <<"drop_held", "send_bucket_hashes">>, transition |-> "shed_behind", ran |-> <<>>]
        ELSE
        [next |-> state, vars |-> v, cmds |-> <<>>, transition |-> "shed_later", ran |-> <<>>]
    [] event = "recv_error" ->
        IF (((msg.round /= 0) /\ ((msg.round /= v.round) \/ ~(v.round_open)))) THEN
          [next |-> state, vars |-> v, cmds |-> <<>>, transition |-> "error_stale", ran |-> <<>>]
        ELSE
        IF state \in {"DiffBuckets", "DiffRows", "Live"} /\ msg.resync_needed THEN
          [next |-> "DiffBuckets", vars |-> [v EXCEPT !.round = ((IF (v.wire_version >= 9) THEN fx.fresh_round ELSE 0)), !.round_open = TRUE], cmds |-> <<"drop_held", "send_bucket_hashes">>, transition |-> "error_resync", ran |-> <<>>]
        ELSE
        IF msg.resync_needed THEN
          [next |-> state, vars |-> v, cmds |-> <<>>, transition |-> "error_resync_not_syncing", ran |-> <<>>]
        ELSE
        IF state \in {"Live"} /\ msg.schema_mismatch THEN
          (CASE fx.resolve_schema = "resolved" ->
                 [next |-> "DiffBuckets", vars |-> [v EXCEPT !.round = ((IF (v.wire_version >= 9) THEN fx.fresh_round ELSE 0)), !.round_open = TRUE, !.dirty = fx.stored_dirty], cmds |-> <<"drop_held", "send_bucket_hashes">>, transition |-> "error_schema_changed", ran |-> <<"resolve_schema">>]
            [] fx.resolve_schema = "unresolved" ->
                 [next |-> "Error", vars |-> v, cmds |-> <<>>, transition |-> "error_schema_changed", ran |-> <<"resolve_schema">>])
        ELSE
        IF state \in {"DiffBuckets", "DiffRows"} /\ msg.schema_mismatch THEN
          (CASE fx.resolve_schema = "resolved" ->
                 [next |-> "DiffBuckets", vars |-> [v EXCEPT !.round = ((IF (v.wire_version >= 9) THEN fx.fresh_round ELSE 0)), !.round_open = TRUE, !.dirty = fx.stored_dirty], cmds |-> <<"drop_held", "send_bucket_hashes">>, transition |-> "error_schema_mismatch_in_round", ran |-> <<"resolve_schema">>]
            [] fx.resolve_schema = "unresolved" ->
                 [next |-> "Error", vars |-> v, cmds |-> <<>>, transition |-> "error_schema_mismatch_in_round", ran |-> <<"resolve_schema">>])
        ELSE
        IF msg.schema_mismatch THEN
          (CASE fx.resolve_schema = "resolved" ->
                 [next |-> "Init", vars |-> [v EXCEPT !.seq = fx.stored_seq, !.dirty = fx.stored_dirty], cmds |-> <<>>, transition |-> "error_schema_mismatch", ran |-> <<"resolve_schema">>]
            [] fx.resolve_schema = "unresolved" ->
                 [next |-> "Error", vars |-> v, cmds |-> <<>>, transition |-> "error_schema_mismatch", ran |-> <<"resolve_schema">>])
        ELSE
        IF state \in {"Handshake"} /\ ((msg.version_refusal /\ (v.wire_version /= 7)) /\ (v.wire_version /= 8)) THEN
          [next |-> "Handshake", vars |-> [v EXCEPT !.wire_version = ((IF (v.wire_version = 10) THEN 9 ELSE (IF (v.wire_version = 11) THEN 8 ELSE 7)))], cmds |-> <<"send_hello">>, transition |-> "error_version_refused_hello", ran |-> <<>>]
        ELSE
        IF state \in {"DiffBuckets"} /\ ((msg.version_refusal /\ (v.wire_version /= 7)) /\ (v.wire_version /= 8)) THEN
          [next |-> "DiffBuckets", vars |-> [v EXCEPT !.wire_version = ((IF (v.wire_version = 10) THEN 9 ELSE (IF (v.wire_version = 11) THEN 8 ELSE 7))), !.round = (IF (((IF (v.wire_version = 10) THEN 9 ELSE (IF (v.wire_version = 11) THEN 8 ELSE 7))) >= 9) THEN fx.fresh_round ELSE 0), !.round_open = TRUE], cmds |-> <<"drop_held", "send_bucket_hashes">>, transition |-> "error_version_refused_round", ran |-> <<>>]
        ELSE
        [next |-> "Error", vars |-> v, cmds |-> <<>>, transition |-> "error_fatal", ran |-> <<>>]
    [] event = "recv_other" ->
        [next |-> state, vars |-> v, cmds |-> <<"reply_error">>, transition |-> "unexpected_message", ran |-> <<>>]

\* The machine's own properties (machines/replica.yaml, `properties:`).
\* Checked in ReplicaAny.tla against an environment that does anything.
\* No message, call or outcome takes the sequence back.
ReplicaStepProp_seq_never_backwards(state, v, event, msg, next, nv) ==
    (nv.seq >= v.seq)

\* A Live replica's rows correspond to its sequence: it never goes Live on
\* rows a partial diff moved.
ReplicaInv_live_holds_its_sequence(state, v) ==
    ((state /= "Live") \/ ~(v.dirty))

\* A replica that has stopped stays stopped until the application calls it,
\* or resolves a schema mismatch it is asked about.
ReplicaStepProp_only_the_application_leaves_error(state, v, event, msg, next, nv) ==
    (((((((state /= "Error") \/ (next = "Error")) \/ (event = "call_hello")) \/ (event = "call_converge")) \/ (event = "call_reset")) \/ (event = "start")) \/ ((event = "recv_error") /\ msg.schema_mismatch))

\* The sequence moves by a complete diff, or by a changeset applied while
\* Live. Nothing else moves it.
ReplicaStepProp_a_message_changes_the_sequence_only_when_live_or_by_a_diff(state, v, event, msg, next, nv) ==
    (((nv.seq = v.seq) \/ (event = "recv_diff_ready")) \/ (((event = "recv_changeset") \/ (event = "recv_held")) /\ (state = "Live")))

\* A round in progress at the current protocol version has an id, so answers
\* to an earlier round can be told from its own.
ReplicaInv_open_round_has_an_id(state, v) ==
    ((~(v.round_open) \/ (v.round /= 0)) \/ (v.wire_version < 9))

====
