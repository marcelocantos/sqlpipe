---- MODULE PeerAny ----
\* Generated from machines/peer.yaml by tools/machgen. Do not edit.
\*
\* The Peer machine alone, against an environment that does anything: it
\* picks every event, every fact about the message that the event's
\* transitions read, and every effect outcome and extern value they
\* consult. The machine's own properties must hold whatever it picks, so
\* they hold of the shipped code under every executor and every peer.
\* Values are tried from small sets: a sequence from -1 to 2, a round id
\* from 0 to 2, a version from 0, the named versions and the one after
\* each. An extern that mirrors a variable returns that variable.

EXTENDS PeerMachine, TLC

VARIABLES state, v

vars == <<state, v>>

Init ==
    /\ state = PeerInitialState
    /\ v = PeerInitialVars

Base == [choose_ownership |-> "ok", negotiate |-> "accepted", open_and_forward_hello |-> "ok", forward_to_master |-> "ok", forward_to_replica |-> "ok"]

\* One step, and what every step must satisfy.
Take(event, msg, fx) ==
    LET step == PeerStep(state, v, event, msg, fx) IN
    /\ Assert(PeerStepProp_only_reset_leaves_error(state, v, event, msg, step.next, step.vars),
              <<"step property only_reset_leaves_error fails", state, v, event, msg, fx, step>>)
    /\ Assert(PeerStepProp_live_from_a_handshake(state, v, event, msg, step.next, step.vars),
              <<"step property live_from_a_handshake fails", state, v, event, msg, fx, step>>)
    /\ state' = step.next
    /\ v' = step.vars

Next ==
    \/ \E m_is_server \in BOOLEAN, o_choose_ownership \in PeerChooseOwnershipOutcomes :
         Take("call_start", [PeerNoInput EXCEPT !.is_server = m_is_server],
              [Base EXCEPT !.choose_ownership = o_choose_ownership])
    \/ Take("call_flush", PeerNoInput, Base)
    \/ Take("call_reset", PeerNoInput, Base)
    \/ \E m_is_hello \in BOOLEAN, o_negotiate \in PeerNegotiateOutcomes, o_open_and_forward_hello \in PeerOpenAndForwardHelloOutcomes, o_forward_to_master \in PeerForwardToMasterOutcomes :
         Take("recv_as_replica", [PeerNoInput EXCEPT !.is_hello = m_is_hello],
              [Base EXCEPT !.negotiate = o_negotiate, !.open_and_forward_hello = o_open_and_forward_hello, !.forward_to_master = o_forward_to_master])
    \/ \E m_is_hello \in BOOLEAN, o_forward_to_replica \in PeerForwardToReplicaOutcomes :
         Take("recv_as_master", [PeerNoInput EXCEPT !.is_hello = m_is_hello],
              [Base EXCEPT !.forward_to_replica = o_forward_to_replica])

Spec == Init /\ [][Next]_vars

Inv_live_needs_both == PeerInv_live_needs_both(state, v)
Inv_handshakes_need_roles == PeerInv_handshakes_need_roles(state, v)

====
