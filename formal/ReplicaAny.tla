---- MODULE ReplicaAny ----
\* Generated from machines/replica.yaml by tools/machgen. Do not edit.
\*
\* The Replica machine alone, against an environment that does anything: it
\* picks every event, every fact about the message that the event's
\* transitions read, and every effect outcome and extern value they
\* consult. The machine's own properties must hold whatever it picks, so
\* they hold of the shipped code under every executor and every peer.
\* Values are tried from small sets: a sequence from -1 to 2, a round id
\* from 0 to 2, a version from 0, the named versions and the one after
\* each. An extern that mirrors a variable returns that variable.

EXTENDS ReplicaMachine, TLC

VARIABLES state, v

vars == <<state, v>>

Init ==
    /\ state = ReplicaInitialState
    /\ \E c_wire_version \in {10, 9, 7, 11, 8} :
        v = [ReplicaInitialVars EXCEPT !.wire_version = c_wire_version]

Base == [apply_diff |-> "ok", apply_partial_diff |-> "ok", apply_changeset |-> "ok", clear_rows |-> "ok", resolve_schema |-> "resolved", fresh_round |-> 1, stored_seq |-> v.seq, stored_dirty |-> v.dirty]

\* One step, and what every step must satisfy.
Take(event, msg, fx) ==
    LET step == ReplicaStep(state, v, event, msg, fx) IN
    /\ Assert(ReplicaStepProp_seq_never_backwards(state, v, event, msg, step.next, step.vars),
              <<"step property seq_never_backwards fails", state, v, event, msg, fx, step>>)
    /\ Assert(ReplicaStepProp_only_the_application_leaves_error(state, v, event, msg, step.next, step.vars),
              <<"step property only_the_application_leaves_error fails", state, v, event, msg, fx, step>>)
    /\ Assert(ReplicaStepProp_a_message_changes_the_sequence_only_when_live_or_by_a_diff(state, v, event, msg, step.next, step.vars),
              <<"step property a_message_changes_the_sequence_only_when_live_or_by_a_diff fails", state, v, event, msg, fx, step>>)
    /\ state' = step.next
    /\ v' = step.vars

Next ==
    \/ \E m_schema_mismatch \in BOOLEAN :
         Take("start", [ReplicaNoInput EXCEPT !.schema_mismatch = m_schema_mismatch],
              Base)
    \/ \E m_schema_mismatch \in BOOLEAN :
         Take("call_hello", [ReplicaNoInput EXCEPT !.schema_mismatch = m_schema_mismatch],
              Base)
    \/ \E m_schema_mismatch \in BOOLEAN, x_fresh_round \in 1..2 :
         Take("call_converge", [ReplicaNoInput EXCEPT !.schema_mismatch = m_schema_mismatch],
              [Base EXCEPT !.fresh_round = x_fresh_round])
    \/ \E m_schema_mismatch \in BOOLEAN :
         Take("call_reset", [ReplicaNoInput EXCEPT !.schema_mismatch = m_schema_mismatch],
              Base)
    \/ \E m_schema_mismatch \in BOOLEAN, x_fresh_round \in 1..2 :
         Take("schema_moved", [ReplicaNoInput EXCEPT !.schema_mismatch = m_schema_mismatch],
              [Base EXCEPT !.fresh_round = x_fresh_round])
    \/ \E m_version \in {0, 10, (10 + 1), 9, (9 + 1), 7, (7 + 1), 11, (11 + 1), 8, (8 + 1)}, m_last_seq \in (0 - 1)..2, m_schema_mismatch \in BOOLEAN, x_fresh_round \in 1..2 :
         Take("recv_hello", [ReplicaNoInput EXCEPT !.version = m_version, !.last_seq = m_last_seq, !.schema_mismatch = m_schema_mismatch],
              [Base EXCEPT !.fresh_round = x_fresh_round])
    \/ \E m_round \in 0..2, m_ranges_empty \in BOOLEAN, m_tables_known \in BOOLEAN, m_schema_mismatch \in BOOLEAN :
         Take("recv_need_buckets", [ReplicaNoInput EXCEPT !.round = m_round, !.ranges_empty = m_ranges_empty, !.tables_known = m_tables_known, !.schema_mismatch = m_schema_mismatch],
              Base)
    \/ \E m_seq \in (0 - 1)..2, m_round \in 0..2, m_partial \in BOOLEAN, m_schema_mismatch \in BOOLEAN, o_apply_diff \in ReplicaApplyDiffOutcomes, o_apply_partial_diff \in ReplicaApplyPartialDiffOutcomes, o_clear_rows \in ReplicaClearRowsOutcomes, x_fresh_round \in 1..2 :
         Take("recv_diff_ready", [ReplicaNoInput EXCEPT !.seq = m_seq, !.round = m_round, !.partial = m_partial, !.schema_mismatch = m_schema_mismatch],
              [Base EXCEPT !.apply_diff = o_apply_diff, !.apply_partial_diff = o_apply_partial_diff, !.clear_rows = o_clear_rows, !.fresh_round = x_fresh_round])
    \/ \E m_seq \in (0 - 1)..2, m_schema_mismatch \in BOOLEAN, o_apply_changeset \in ReplicaApplyChangesetOutcomes, x_fresh_round \in 1..2 :
         Take("recv_changeset", [ReplicaNoInput EXCEPT !.seq = m_seq, !.schema_mismatch = m_schema_mismatch],
              [Base EXCEPT !.apply_changeset = o_apply_changeset, !.fresh_round = x_fresh_round])
    \/ \E m_seq \in (0 - 1)..2, m_schema_mismatch \in BOOLEAN, o_apply_changeset \in ReplicaApplyChangesetOutcomes, x_fresh_round \in 1..2 :
         Take("recv_held", [ReplicaNoInput EXCEPT !.seq = m_seq, !.schema_mismatch = m_schema_mismatch],
              [Base EXCEPT !.apply_changeset = o_apply_changeset, !.fresh_round = x_fresh_round])
    \/ \E m_seq \in (0 - 1)..2, m_schema_mismatch \in BOOLEAN, x_fresh_round \in 1..2 :
         Take("recv_shed", [ReplicaNoInput EXCEPT !.seq = m_seq, !.schema_mismatch = m_schema_mismatch],
              [Base EXCEPT !.fresh_round = x_fresh_round])
    \/ \E m_round \in 0..2, m_schema_mismatch \in BOOLEAN, m_resync_needed \in BOOLEAN, m_version_refusal \in BOOLEAN, o_resolve_schema \in ReplicaResolveSchemaOutcomes, x_fresh_round \in 1..2 :
         Take("recv_error", [ReplicaNoInput EXCEPT !.round = m_round, !.schema_mismatch = m_schema_mismatch, !.resync_needed = m_resync_needed, !.version_refusal = m_version_refusal],
              [Base EXCEPT !.resolve_schema = o_resolve_schema, !.fresh_round = x_fresh_round])
    \/ \E m_schema_mismatch \in BOOLEAN :
         Take("recv_other", [ReplicaNoInput EXCEPT !.schema_mismatch = m_schema_mismatch],
              Base)

Spec == Init /\ [][Next]_vars

\* A counter the environment can push up for ever is followed this far.
Bounded == v.unpaired <= 3

Inv_live_holds_its_sequence == ReplicaInv_live_holds_its_sequence(state, v)
Inv_open_round_has_an_id == ReplicaInv_open_round_has_an_id(state, v)

====
