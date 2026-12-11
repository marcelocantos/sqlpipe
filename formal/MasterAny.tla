---- MODULE MasterAny ----
\* Generated from machines/master.yaml by tools/machgen. Do not edit.
\*
\* The Master machine alone, against an environment that does anything: it
\* picks every event, every fact about the message that the event's
\* transitions read, and every effect outcome and extern value they
\* consult. The machine's own properties must hold whatever it picks, so
\* they hold of the shipped code under every executor and every peer.
\* Values are tried from small sets: a sequence from -1 to 2, a round id
\* from 0 to 2, a version from 0, the named versions and the one after
\* each. An extern that mirrors a variable returns that variable.

EXTENDS MasterMachine, TLC

VARIABLES state, v

vars == <<state, v>>

Init ==
    /\ state = MasterInitialState
    /\ v = MasterInitialVars

Base == [check_schema |-> "match", compare_buckets |-> "all_match", build_bounded_diff |-> "complete", build_whole_diff |-> "complete", master_seq |-> 0, replayable |-> FALSE, chunking |-> FALSE]

\* One step, and what every step must satisfy.
Take(event, msg, fx) ==
    LET step == MasterStep(state, v, event, msg, fx) IN
    /\ Assert(MasterStepProp_only_bucket_hashes_open_a_round(state, v, event, msg, step.next, step.vars),
              <<"step property only_bucket_hashes_open_a_round fails", state, v, event, msg, fx, step>>)
    /\ Assert(MasterStepProp_a_round_keeps_its_version(state, v, event, msg, step.next, step.vars),
              <<"step property a_round_keeps_its_version fails", state, v, event, msg, fx, step>>)
    /\ state' = step.next
    /\ v' = step.vars

Next ==
    \/ \E m_version_supported \in BOOLEAN, m_last_seq \in (0 - 1)..2, m_trusted \in BOOLEAN, o_check_schema \in MasterCheckSchemaOutcomes, x_master_seq \in (0 - 1)..2, x_replayable \in BOOLEAN :
         Take("recv_hello", [MasterNoInput EXCEPT !.version_supported = m_version_supported, !.last_seq = m_last_seq, !.trusted = m_trusted],
              [Base EXCEPT !.check_schema = o_check_schema, !.master_seq = x_master_seq, !.replayable = x_replayable])
    \/ \E m_version \in {0, 9, (9 + 1), 7, (7 + 1)}, m_version_supported \in BOOLEAN, m_last_seq \in (0 - 1)..2, m_trusted \in BOOLEAN, m_round \in 0..2, o_check_schema \in MasterCheckSchemaOutcomes, o_compare_buckets \in MasterCompareBucketsOutcomes, x_master_seq \in (0 - 1)..2, x_replayable \in BOOLEAN :
         Take("recv_bucket_hashes", [MasterNoInput EXCEPT !.version = m_version, !.version_supported = m_version_supported, !.last_seq = m_last_seq, !.trusted = m_trusted, !.round = m_round],
              [Base EXCEPT !.check_schema = o_check_schema, !.compare_buckets = o_compare_buckets, !.master_seq = x_master_seq, !.replayable = x_replayable])
    \/ \E m_round \in 0..2, m_ranges_match \in BOOLEAN, m_schema_moved \in BOOLEAN, o_build_bounded_diff \in MasterBuildBoundedDiffOutcomes, o_build_whole_diff \in MasterBuildWholeDiffOutcomes, x_chunking \in BOOLEAN :
         Take("recv_row_hashes", [MasterNoInput EXCEPT !.round = m_round, !.ranges_match = m_ranges_match, !.schema_moved = m_schema_moved],
              [Base EXCEPT !.build_bounded_diff = o_build_bounded_diff, !.build_whole_diff = o_build_whole_diff, !.chunking = x_chunking])
    \/ Take("recv_ack", MasterNoInput, Base)
    \/ Take("recv_error", MasterNoInput, Base)
    \/ Take("recv_other", MasterNoInput, Base)
    \/ Take("evict", MasterNoInput, Base)

Spec == Init /\ [][Next]_vars

Inv_round_version_is_spoken == MasterInv_round_version_is_spoken(state, v)

====
