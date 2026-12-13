---- MODULE PeerMachine ----
\* The Peer session machine as a pure step operator.
\* Generated from machines/peer.yaml by tools/machgen. Do not edit:
\* change the definition and regenerate. The shipped C++ step function
\* is generated from the same definition.

EXTENDS Integers, Sequences

PeerStates == {"Init", "Negotiating", "NegotiatingMaster", "NegotiatingReplica", "Diffing", "DiffingMaster", "DiffingReplica", "Live", "Error", "ErrorMaster", "ErrorReplica", "ErrorBoth"}
PeerInitialState == "Init"

PeerInitialVars == [has_roles |-> FALSE]

\* Every input field at its zero value. The model fills in the ones an
\* event defines with EXCEPT.
PeerNoInput == [is_hello |-> FALSE, is_server |-> FALSE]

PeerEvents == {"call_start", "call_flush", "call_reset", "recv_as_replica", "recv_as_master"}

PeerTransitions == {"start_again", "start_on_server", "start", "flush", "flush_not_ready", "reset", "negotiate", "for_master_without_roles", "for_master", "for_replica_without_roles", "hello_for_replica", "for_replica"}

PeerChooseOwnershipOutcomes == {"ok", "none"}
PeerNegotiateOutcomes == {"accepted", "no_tables", "outside_filter", "rejected"}
PeerOpenAndForwardHelloOutcomes == {"ok", "diff_sent", "failed", "threw", "threw_fatal", "not_opened"}
PeerForwardToMasterOutcomes == {"ok", "diff_sent", "failed", "threw", "threw_fatal"}
PeerForwardToReplicaOutcomes == {"ok", "live", "failed", "threw", "threw_fatal"}

\* One step. `fx` gives each effect's outcome and each extern's value.
\* The result says where the machine goes (next, vars), which commands it
\* emits in order (cmds), which transition was taken, and which effects
\* were consulted (ran).
PeerStep(state, v, event, msg, fx) ==
  CASE event = "call_start" ->
        IF state \in {"Negotiating", "NegotiatingMaster", "NegotiatingReplica", "Diffing", "DiffingMaster", "DiffingReplica", "Live", "Error", "ErrorMaster", "ErrorReplica", "ErrorBoth"} THEN
          [next |-> state, vars |-> v, cmds |-> <<"raise">>, transition |-> "start_again", ran |-> <<>>]
        ELSE
        IF state \in {"Init"} /\ msg.is_server THEN
          [next |-> state, vars |-> v, cmds |-> <<"raise">>, transition |-> "start_on_server", ran |-> <<>>]
        ELSE
        IF state \in {"Init"} THEN
          (CASE fx.choose_ownership = "ok" ->
                 [next |-> "Negotiating", vars |-> [v EXCEPT !.has_roles = TRUE], cmds |-> <<"create_roles", "send_own_hello">>, transition |-> "start", ran |-> <<"choose_ownership">>]
            [] fx.choose_ownership = "none" ->
                 [next |-> "Negotiating", vars |-> v, cmds |-> <<"raise">>, transition |-> "start", ran |-> <<"choose_ownership">>])
        ELSE
        [next |-> state, vars |-> v, cmds |-> <<>>, transition |-> "none", ran |-> <<>>]
    [] event = "call_flush" ->
        IF state \in {"DiffingMaster", "Live"} /\ v.has_roles THEN
          [next |-> state, vars |-> v, cmds |-> <<"flush_master">>, transition |-> "flush", ran |-> <<>>]
        ELSE
        [next |-> state, vars |-> v, cmds |-> <<>>, transition |-> "flush_not_ready", ran |-> <<>>]
    [] event = "call_reset" ->
        [next |-> "Init", vars |-> [v EXCEPT !.has_roles = FALSE], cmds |-> <<"destroy_roles">>, transition |-> "reset", ran |-> <<>>]
    [] event = "recv_as_replica" ->
        IF ((msg.is_hello /\ ((state = "Init") \/ ((state = "Negotiating") /\ ~(v.has_roles))))) THEN
          (CASE fx.negotiate = "no_tables" ->
                 [next |-> "Error", vars |-> v, cmds |-> <<"reply_error_as_master">>, transition |-> "negotiate", ran |-> <<"negotiate">>]
            [] fx.negotiate = "outside_filter" ->
                 [next |-> "Error", vars |-> v, cmds |-> <<"reply_outside_filter">>, transition |-> "negotiate", ran |-> <<"negotiate">>]
            [] fx.negotiate = "rejected" ->
                 [next |-> "Error", vars |-> v, cmds |-> <<"reply_error_as_master">>, transition |-> "negotiate", ran |-> <<"negotiate">>]
            [] fx.negotiate = "accepted" ->
                 (CASE fx.open_and_forward_hello = "ok" ->
                          [next |-> "Diffing", vars |-> [v EXCEPT !.has_roles = TRUE], cmds |-> <<"send_forwarded">>, transition |-> "negotiate", ran |-> <<"negotiate", "open_and_forward_hello">>]
                     [] fx.open_and_forward_hello = "diff_sent" ->
                          [next |-> "DiffingMaster", vars |-> [v EXCEPT !.has_roles = TRUE], cmds |-> <<"send_forwarded">>, transition |-> "negotiate", ran |-> <<"negotiate", "open_and_forward_hello">>]
                     [] fx.open_and_forward_hello = "failed" ->
                          [next |-> "Error", vars |-> [v EXCEPT !.has_roles = TRUE], cmds |-> <<"send_forwarded">>, transition |-> "negotiate", ran |-> <<"negotiate", "open_and_forward_hello">>]
                     [] fx.open_and_forward_hello = "threw" ->
                          [next |-> "Diffing", vars |-> [v EXCEPT !.has_roles = TRUE], cmds |-> <<"rethrow">>, transition |-> "negotiate", ran |-> <<"negotiate", "open_and_forward_hello">>]
                     [] fx.open_and_forward_hello = "threw_fatal" ->
                          [next |-> "Error", vars |-> [v EXCEPT !.has_roles = TRUE], cmds |-> <<"rethrow">>, transition |-> "negotiate", ran |-> <<"negotiate", "open_and_forward_hello">>]
                     [] fx.open_and_forward_hello = "not_opened" ->
                          [next |-> "Diffing", vars |-> v, cmds |-> <<"rethrow">>, transition |-> "negotiate", ran |-> <<"negotiate", "open_and_forward_hello">>]))
        ELSE
        IF ~(v.has_roles) THEN
          [next |-> state, vars |-> v, cmds |-> <<"reply_error_as_master">>, transition |-> "for_master_without_roles", ran |-> <<>>]
        ELSE
        (CASE fx.forward_to_master = "ok" ->
                 IF ((~((((((state = "Error") \/ (state = "ErrorMaster")) \/ (state = "ErrorReplica")) \/ (state = "ErrorBoth")))) /\ ((((((state = "NegotiatingMaster") \/ (state = "DiffingMaster")) \/ (state = "Live")) \/ (state = "ErrorMaster")) \/ (state = "ErrorBoth")))) /\ ((((((state = "NegotiatingReplica") \/ (state = "DiffingReplica")) \/ (state = "Live")) \/ (state = "ErrorReplica")) \/ (state = "ErrorBoth")))) THEN
                   [next |-> "Live", vars |-> v, cmds |-> <<"send_forwarded">>, transition |-> "for_master", ran |-> <<"forward_to_master">>]
                 ELSE
                 [next |-> state, vars |-> v, cmds |-> <<"send_forwarded">>, transition |-> "for_master", ran |-> <<"forward_to_master">>]
            [] fx.forward_to_master = "diff_sent" ->
                 IF (~((((((state = "Error") \/ (state = "ErrorMaster")) \/ (state = "ErrorReplica")) \/ (state = "ErrorBoth")))) /\ ((((((state = "NegotiatingReplica") \/ (state = "DiffingReplica")) \/ (state = "Live")) \/ (state = "ErrorReplica")) \/ (state = "ErrorBoth")))) THEN
                   [next |-> "Live", vars |-> v, cmds |-> <<"send_forwarded">>, transition |-> "for_master", ran |-> <<"forward_to_master">>]
                 ELSE
                 IF ((((((state = "NegotiatingReplica") \/ (state = "DiffingReplica")) \/ (state = "Live")) \/ (state = "ErrorReplica")) \/ (state = "ErrorBoth"))) THEN
                   [next |-> "ErrorBoth", vars |-> v, cmds |-> <<"send_forwarded">>, transition |-> "for_master", ran |-> <<"forward_to_master">>]
                 ELSE
                 IF (((((state = "Error") \/ (state = "ErrorMaster")) \/ (state = "ErrorReplica")) \/ (state = "ErrorBoth"))) THEN
                   [next |-> "ErrorMaster", vars |-> v, cmds |-> <<"send_forwarded">>, transition |-> "for_master", ran |-> <<"forward_to_master">>]
                 ELSE
                 IF (((state = "Negotiating") \/ (state = "NegotiatingMaster")) \/ (state = "NegotiatingReplica")) THEN
                   [next |-> "NegotiatingMaster", vars |-> v, cmds |-> <<"send_forwarded">>, transition |-> "for_master", ran |-> <<"forward_to_master">>]
                 ELSE
                 [next |-> "DiffingMaster", vars |-> v, cmds |-> <<"send_forwarded">>, transition |-> "for_master", ran |-> <<"forward_to_master">>]
            [] fx.forward_to_master = "failed" ->
                 IF (((((((state = "NegotiatingMaster") \/ (state = "DiffingMaster")) \/ (state = "Live")) \/ (state = "ErrorMaster")) \/ (state = "ErrorBoth"))) /\ ((((((state = "NegotiatingReplica") \/ (state = "DiffingReplica")) \/ (state = "Live")) \/ (state = "ErrorReplica")) \/ (state = "ErrorBoth")))) THEN
                   [next |-> "ErrorBoth", vars |-> v, cmds |-> <<"send_forwarded">>, transition |-> "for_master", ran |-> <<"forward_to_master">>]
                 ELSE
                 IF ((((((state = "NegotiatingMaster") \/ (state = "DiffingMaster")) \/ (state = "Live")) \/ (state = "ErrorMaster")) \/ (state = "ErrorBoth"))) THEN
                   [next |-> "ErrorMaster", vars |-> v, cmds |-> <<"send_forwarded">>, transition |-> "for_master", ran |-> <<"forward_to_master">>]
                 ELSE
                 IF ((((((state = "NegotiatingReplica") \/ (state = "DiffingReplica")) \/ (state = "Live")) \/ (state = "ErrorReplica")) \/ (state = "ErrorBoth"))) THEN
                   [next |-> "ErrorReplica", vars |-> v, cmds |-> <<"send_forwarded">>, transition |-> "for_master", ran |-> <<"forward_to_master">>]
                 ELSE
                 [next |-> "Error", vars |-> v, cmds |-> <<"send_forwarded">>, transition |-> "for_master", ran |-> <<"forward_to_master">>]
            [] fx.forward_to_master = "threw" ->
                 [next |-> state, vars |-> v, cmds |-> <<"rethrow">>, transition |-> "for_master", ran |-> <<"forward_to_master">>]
            [] fx.forward_to_master = "threw_fatal" ->
                 IF (((((((state = "NegotiatingMaster") \/ (state = "DiffingMaster")) \/ (state = "Live")) \/ (state = "ErrorMaster")) \/ (state = "ErrorBoth"))) /\ ((((((state = "NegotiatingReplica") \/ (state = "DiffingReplica")) \/ (state = "Live")) \/ (state = "ErrorReplica")) \/ (state = "ErrorBoth")))) THEN
                   [next |-> "ErrorBoth", vars |-> v, cmds |-> <<"rethrow">>, transition |-> "for_master", ran |-> <<"forward_to_master">>]
                 ELSE
                 IF ((((((state = "NegotiatingMaster") \/ (state = "DiffingMaster")) \/ (state = "Live")) \/ (state = "ErrorMaster")) \/ (state = "ErrorBoth"))) THEN
                   [next |-> "ErrorMaster", vars |-> v, cmds |-> <<"rethrow">>, transition |-> "for_master", ran |-> <<"forward_to_master">>]
                 ELSE
                 IF ((((((state = "NegotiatingReplica") \/ (state = "DiffingReplica")) \/ (state = "Live")) \/ (state = "ErrorReplica")) \/ (state = "ErrorBoth"))) THEN
                   [next |-> "ErrorReplica", vars |-> v, cmds |-> <<"rethrow">>, transition |-> "for_master", ran |-> <<"forward_to_master">>]
                 ELSE
                 [next |-> "Error", vars |-> v, cmds |-> <<"rethrow">>, transition |-> "for_master", ran |-> <<"forward_to_master">>])
    [] event = "recv_as_master" ->
        IF ~(v.has_roles) THEN
          [next |-> state, vars |-> v, cmds |-> <<"reply_error_as_replica">>, transition |-> "for_replica_without_roles", ran |-> <<>>]
        ELSE
        IF state \in {"Negotiating", "NegotiatingMaster", "NegotiatingReplica"} /\ msg.is_hello THEN
          (CASE fx.forward_to_replica = "ok" ->
                 IF ((((((state = "NegotiatingMaster") \/ (state = "DiffingMaster")) \/ (state = "Live")) \/ (state = "ErrorMaster")) \/ (state = "ErrorBoth"))) THEN
                   [next |-> "DiffingMaster", vars |-> v, cmds |-> <<"send_forwarded">>, transition |-> "hello_for_replica", ran |-> <<"forward_to_replica">>]
                 ELSE
                 IF ((((((state = "NegotiatingReplica") \/ (state = "DiffingReplica")) \/ (state = "Live")) \/ (state = "ErrorReplica")) \/ (state = "ErrorBoth"))) THEN
                   [next |-> "DiffingReplica", vars |-> v, cmds |-> <<"send_forwarded">>, transition |-> "hello_for_replica", ran |-> <<"forward_to_replica">>]
                 ELSE
                 [next |-> "Diffing", vars |-> v, cmds |-> <<"send_forwarded">>, transition |-> "hello_for_replica", ran |-> <<"forward_to_replica">>]
            [] fx.forward_to_replica = "live" ->
                 IF ((((((state = "NegotiatingMaster") \/ (state = "DiffingMaster")) \/ (state = "Live")) \/ (state = "ErrorMaster")) \/ (state = "ErrorBoth"))) THEN
                   [next |-> "Live", vars |-> v, cmds |-> <<"send_forwarded">>, transition |-> "hello_for_replica", ran |-> <<"forward_to_replica">>]
                 ELSE
                 [next |-> "DiffingReplica", vars |-> v, cmds |-> <<"send_forwarded">>, transition |-> "hello_for_replica", ran |-> <<"forward_to_replica">>]
            [] fx.forward_to_replica = "failed" ->
                 IF (((((((state = "NegotiatingMaster") \/ (state = "DiffingMaster")) \/ (state = "Live")) \/ (state = "ErrorMaster")) \/ (state = "ErrorBoth"))) /\ ((((((state = "NegotiatingReplica") \/ (state = "DiffingReplica")) \/ (state = "Live")) \/ (state = "ErrorReplica")) \/ (state = "ErrorBoth")))) THEN
                   [next |-> "ErrorBoth", vars |-> v, cmds |-> <<"send_forwarded">>, transition |-> "hello_for_replica", ran |-> <<"forward_to_replica">>]
                 ELSE
                 IF ((((((state = "NegotiatingMaster") \/ (state = "DiffingMaster")) \/ (state = "Live")) \/ (state = "ErrorMaster")) \/ (state = "ErrorBoth"))) THEN
                   [next |-> "ErrorMaster", vars |-> v, cmds |-> <<"send_forwarded">>, transition |-> "hello_for_replica", ran |-> <<"forward_to_replica">>]
                 ELSE
                 IF ((((((state = "NegotiatingReplica") \/ (state = "DiffingReplica")) \/ (state = "Live")) \/ (state = "ErrorReplica")) \/ (state = "ErrorBoth"))) THEN
                   [next |-> "ErrorReplica", vars |-> v, cmds |-> <<"send_forwarded">>, transition |-> "hello_for_replica", ran |-> <<"forward_to_replica">>]
                 ELSE
                 [next |-> "Error", vars |-> v, cmds |-> <<"send_forwarded">>, transition |-> "hello_for_replica", ran |-> <<"forward_to_replica">>]
            [] fx.forward_to_replica = "threw" ->
                 IF ((((((state = "NegotiatingMaster") \/ (state = "DiffingMaster")) \/ (state = "Live")) \/ (state = "ErrorMaster")) \/ (state = "ErrorBoth"))) THEN
                   [next |-> "DiffingMaster", vars |-> v, cmds |-> <<"rethrow">>, transition |-> "hello_for_replica", ran |-> <<"forward_to_replica">>]
                 ELSE
                 IF ((((((state = "NegotiatingReplica") \/ (state = "DiffingReplica")) \/ (state = "Live")) \/ (state = "ErrorReplica")) \/ (state = "ErrorBoth"))) THEN
                   [next |-> "DiffingReplica", vars |-> v, cmds |-> <<"rethrow">>, transition |-> "hello_for_replica", ran |-> <<"forward_to_replica">>]
                 ELSE
                 [next |-> "Diffing", vars |-> v, cmds |-> <<"rethrow">>, transition |-> "hello_for_replica", ran |-> <<"forward_to_replica">>]
            [] fx.forward_to_replica = "threw_fatal" ->
                 IF (((((((state = "NegotiatingMaster") \/ (state = "DiffingMaster")) \/ (state = "Live")) \/ (state = "ErrorMaster")) \/ (state = "ErrorBoth"))) /\ ((((((state = "NegotiatingReplica") \/ (state = "DiffingReplica")) \/ (state = "Live")) \/ (state = "ErrorReplica")) \/ (state = "ErrorBoth")))) THEN
                   [next |-> "ErrorBoth", vars |-> v, cmds |-> <<"rethrow">>, transition |-> "hello_for_replica", ran |-> <<"forward_to_replica">>]
                 ELSE
                 IF ((((((state = "NegotiatingMaster") \/ (state = "DiffingMaster")) \/ (state = "Live")) \/ (state = "ErrorMaster")) \/ (state = "ErrorBoth"))) THEN
                   [next |-> "ErrorMaster", vars |-> v, cmds |-> <<"rethrow">>, transition |-> "hello_for_replica", ran |-> <<"forward_to_replica">>]
                 ELSE
                 IF ((((((state = "NegotiatingReplica") \/ (state = "DiffingReplica")) \/ (state = "Live")) \/ (state = "ErrorReplica")) \/ (state = "ErrorBoth"))) THEN
                   [next |-> "ErrorReplica", vars |-> v, cmds |-> <<"rethrow">>, transition |-> "hello_for_replica", ran |-> <<"forward_to_replica">>]
                 ELSE
                 [next |-> "Error", vars |-> v, cmds |-> <<"rethrow">>, transition |-> "hello_for_replica", ran |-> <<"forward_to_replica">>])
        ELSE
        (CASE fx.forward_to_replica = "ok" ->
                 IF ((~((((((state = "Error") \/ (state = "ErrorMaster")) \/ (state = "ErrorReplica")) \/ (state = "ErrorBoth")))) /\ ((((((state = "NegotiatingMaster") \/ (state = "DiffingMaster")) \/ (state = "Live")) \/ (state = "ErrorMaster")) \/ (state = "ErrorBoth")))) /\ ((((((state = "NegotiatingReplica") \/ (state = "DiffingReplica")) \/ (state = "Live")) \/ (state = "ErrorReplica")) \/ (state = "ErrorBoth")))) THEN
                   [next |-> "Live", vars |-> v, cmds |-> <<"send_forwarded">>, transition |-> "for_replica", ran |-> <<"forward_to_replica">>]
                 ELSE
                 [next |-> state, vars |-> v, cmds |-> <<"send_forwarded">>, transition |-> "for_replica", ran |-> <<"forward_to_replica">>]
            [] fx.forward_to_replica = "live" ->
                 IF (~((((((state = "Error") \/ (state = "ErrorMaster")) \/ (state = "ErrorReplica")) \/ (state = "ErrorBoth")))) /\ ((((((state = "NegotiatingMaster") \/ (state = "DiffingMaster")) \/ (state = "Live")) \/ (state = "ErrorMaster")) \/ (state = "ErrorBoth")))) THEN
                   [next |-> "Live", vars |-> v, cmds |-> <<"send_forwarded">>, transition |-> "for_replica", ran |-> <<"forward_to_replica">>]
                 ELSE
                 IF ((((((state = "NegotiatingMaster") \/ (state = "DiffingMaster")) \/ (state = "Live")) \/ (state = "ErrorMaster")) \/ (state = "ErrorBoth"))) THEN
                   [next |-> "ErrorBoth", vars |-> v, cmds |-> <<"send_forwarded">>, transition |-> "for_replica", ran |-> <<"forward_to_replica">>]
                 ELSE
                 IF (((((state = "Error") \/ (state = "ErrorMaster")) \/ (state = "ErrorReplica")) \/ (state = "ErrorBoth"))) THEN
                   [next |-> "ErrorReplica", vars |-> v, cmds |-> <<"send_forwarded">>, transition |-> "for_replica", ran |-> <<"forward_to_replica">>]
                 ELSE
                 IF (((state = "Negotiating") \/ (state = "NegotiatingMaster")) \/ (state = "NegotiatingReplica")) THEN
                   [next |-> "NegotiatingReplica", vars |-> v, cmds |-> <<"send_forwarded">>, transition |-> "for_replica", ran |-> <<"forward_to_replica">>]
                 ELSE
                 [next |-> "DiffingReplica", vars |-> v, cmds |-> <<"send_forwarded">>, transition |-> "for_replica", ran |-> <<"forward_to_replica">>]
            [] fx.forward_to_replica = "failed" ->
                 IF (((((((state = "NegotiatingMaster") \/ (state = "DiffingMaster")) \/ (state = "Live")) \/ (state = "ErrorMaster")) \/ (state = "ErrorBoth"))) /\ ((((((state = "NegotiatingReplica") \/ (state = "DiffingReplica")) \/ (state = "Live")) \/ (state = "ErrorReplica")) \/ (state = "ErrorBoth")))) THEN
                   [next |-> "ErrorBoth", vars |-> v, cmds |-> <<"send_forwarded">>, transition |-> "for_replica", ran |-> <<"forward_to_replica">>]
                 ELSE
                 IF ((((((state = "NegotiatingMaster") \/ (state = "DiffingMaster")) \/ (state = "Live")) \/ (state = "ErrorMaster")) \/ (state = "ErrorBoth"))) THEN
                   [next |-> "ErrorMaster", vars |-> v, cmds |-> <<"send_forwarded">>, transition |-> "for_replica", ran |-> <<"forward_to_replica">>]
                 ELSE
                 IF ((((((state = "NegotiatingReplica") \/ (state = "DiffingReplica")) \/ (state = "Live")) \/ (state = "ErrorReplica")) \/ (state = "ErrorBoth"))) THEN
                   [next |-> "ErrorReplica", vars |-> v, cmds |-> <<"send_forwarded">>, transition |-> "for_replica", ran |-> <<"forward_to_replica">>]
                 ELSE
                 [next |-> "Error", vars |-> v, cmds |-> <<"send_forwarded">>, transition |-> "for_replica", ran |-> <<"forward_to_replica">>]
            [] fx.forward_to_replica = "threw" ->
                 [next |-> state, vars |-> v, cmds |-> <<"rethrow">>, transition |-> "for_replica", ran |-> <<"forward_to_replica">>]
            [] fx.forward_to_replica = "threw_fatal" ->
                 IF (((((((state = "NegotiatingMaster") \/ (state = "DiffingMaster")) \/ (state = "Live")) \/ (state = "ErrorMaster")) \/ (state = "ErrorBoth"))) /\ ((((((state = "NegotiatingReplica") \/ (state = "DiffingReplica")) \/ (state = "Live")) \/ (state = "ErrorReplica")) \/ (state = "ErrorBoth")))) THEN
                   [next |-> "ErrorBoth", vars |-> v, cmds |-> <<"rethrow">>, transition |-> "for_replica", ran |-> <<"forward_to_replica">>]
                 ELSE
                 IF ((((((state = "NegotiatingMaster") \/ (state = "DiffingMaster")) \/ (state = "Live")) \/ (state = "ErrorMaster")) \/ (state = "ErrorBoth"))) THEN
                   [next |-> "ErrorMaster", vars |-> v, cmds |-> <<"rethrow">>, transition |-> "for_replica", ran |-> <<"forward_to_replica">>]
                 ELSE
                 IF ((((((state = "NegotiatingReplica") \/ (state = "DiffingReplica")) \/ (state = "Live")) \/ (state = "ErrorReplica")) \/ (state = "ErrorBoth"))) THEN
                   [next |-> "ErrorReplica", vars |-> v, cmds |-> <<"rethrow">>, transition |-> "for_replica", ran |-> <<"forward_to_replica">>]
                 ELSE
                 [next |-> "Error", vars |-> v, cmds |-> <<"rethrow">>, transition |-> "for_replica", ran |-> <<"forward_to_replica">>])

\* The machine's own properties (machines/peer.yaml, `properties:`).
\* Checked in PeerAny.tla against an environment that does anything.
\* Live is the phase in which both handshakes are done, and the inner
\* sessions exist. A Live with either handshake still open is not a state.
PeerInv_live_needs_both(state, v) ==
    ((state /= "Live") \/ v.has_roles)

\* An inner session that does not exist has not finished a handshake. The
\* other eight phases each record one.
PeerInv_handshakes_need_roles(state, v) ==
    ((((v.has_roles \/ (state = "Init")) \/ (state = "Negotiating")) \/ (state = "Diffing")) \/ (state = "Error"))

\* A Peer that has failed says so until reset(). Moving between the error
\* phases, as a later handshake completes, is still failing.
PeerStepProp_only_reset_leaves_error(state, v, event, msg, next, nv) ==
    ((~((((((state = "Error") \/ (state = "ErrorMaster")) \/ (state = "ErrorReplica")) \/ (state = "ErrorBoth")))) \/ ((((next = "Error") \/ (next = "ErrorMaster")) \/ (next = "ErrorReplica")) \/ (next = "ErrorBoth"))) \/ (event = "call_reset"))

\* Entering Live is a step out of a phase that already records one handshake,
\* or a step that stays in Live. The other handshake completes on this same
\* step.
PeerStepProp_live_from_a_handshake(state, v, event, msg, next, nv) ==
    ((((next /= "Live") \/ (state = "Live")) \/ ((((((state = "NegotiatingMaster") \/ (state = "DiffingMaster")) \/ (state = "Live")) \/ (state = "ErrorMaster")) \/ (state = "ErrorBoth")))) \/ ((((((state = "NegotiatingReplica") \/ (state = "DiffingReplica")) \/ (state = "Live")) \/ (state = "ErrorReplica")) \/ (state = "ErrorBoth"))))

====
