---- MODULE Peer ----
(*****************************************************************************
 One Peer and an environment that does anything to it.

 A Peer is a Master for the tables it owns and a Replica for the rest. Its
 own machine (machines/peer.yaml, generated here as PeerStep) decides when
 the inner sessions exist and when the pair counts as Live; it learns what
 the inner sessions did only from how each forward ended.

 This model does not contain the inner sessions. The environment picks
 every event, every fact about the message and every effect outcome, so
 the inner sessions may behave in any way at all, in any order. Beside the
 machine's own variables the model keeps a record of what the outcomes
 actually said (`roles`, `master_diff`, `replica_live`, `failed`), and the
 properties compare the machine's state with that record.

 What this does and does not show. It shows that the Peer machine never
 reports Live without both inner sessions having reported their handshake
 done since they were created, and never reports Live after a failure
 without a reset() in between. It does not show that the inner sessions
 report truthfully (the Replica and Master machines are checked in
 Sync.tla), nor anything about two Peers talking to each other.
 *****************************************************************************)

EXTENDS PeerMachine, TLC

VARIABLES
    state,         \* the Peer machine's state
    v,             \* its variables
    is_server,     \* PeerConfig::role, fixed for a run
    roles,         \* the inner Master and Replica exist
    master_diff,   \* since they were created, our Master answered with a DiffReady
    replica_live,  \* since they were created, our Replica was Live after a forward
    failed         \* since the last reset(), a forward or a negotiation failed

vars == <<state, v, is_server, roles, master_diff, replica_live, failed>>

Init ==
    /\ state = PeerInitialState
    /\ v = PeerInitialVars
    /\ is_server \in BOOLEAN
    /\ roles = FALSE
    /\ master_diff = FALSE
    /\ replica_live = FALSE
    /\ failed = FALSE

Has(seq, x) == \E i \in 1..Len(seq) : seq[i] = x

\* One event, with any message facts and any effect outcomes.
Step ==
    \E event \in PeerEvents, hello \in BOOLEAN,
       own \in PeerChooseOwnershipOutcomes,
       neg \in PeerNegotiateOutcomes,
       open \in PeerOpenAndForwardHelloOutcomes,
       toMaster \in PeerForwardToMasterOutcomes,
       toReplica \in PeerForwardToReplicaOutcomes :
        LET msg == [PeerNoInput EXCEPT !.is_hello = hello, !.is_server = is_server]
            fx == [choose_ownership |-> own, negotiate |-> neg,
                   open_and_forward_hello |-> open,
                   forward_to_master |-> toMaster,
                   forward_to_replica |-> toReplica]
            step == PeerStep(state, v, event, msg, fx)
            created == Has(step.cmds, "create_roles")
            destroyed == Has(step.cmds, "destroy_roles")
            opened == Has(step.ran, "open_and_forward_hello") /\ open /= "not_opened"
            sentMaster == Has(step.ran, "forward_to_master")
            sentReplica == Has(step.ran, "forward_to_replica")
            refused == Has(step.ran, "negotiate") /\ neg /= "accepted"
        IN
        /\ state' = step.next
        /\ v' = step.vars
        /\ roles' = IF destroyed THEN FALSE
                    ELSE IF created \/ opened THEN TRUE ELSE roles
        /\ master_diff' =
            IF destroyed \/ created THEN FALSE
            ELSE IF opened THEN open = "diff_sent"
            ELSE IF sentMaster /\ toMaster = "diff_sent" THEN TRUE
            ELSE master_diff
        /\ replica_live' =
            IF destroyed \/ created \/ opened THEN FALSE
            ELSE IF sentReplica /\ toReplica = "live" THEN TRUE
            ELSE replica_live
        /\ failed' =
            IF destroyed THEN FALSE
            ELSE \/ failed
                 \/ refused
                 \/ opened /\ open \in {"failed", "threw_fatal"}
                 \/ sentMaster /\ toMaster \in {"failed", "threw_fatal"}
                 \/ sentReplica /\ toReplica \in {"failed", "threw_fatal"}
        /\ UNCHANGED is_server

Spec == Init /\ [][Step]_vars

----
\* The four phases whose public projection is Error.
ErrorPhase(s) == s \in {"Error", "ErrorMaster", "ErrorReplica", "ErrorBoth"}

TypeOK ==
    /\ state \in PeerStates
    /\ v \in [has_roles : BOOLEAN]

\* The machine's idea of whether the inner sessions exist is the truth.
RolesAgree == v.has_roles = roles

\* A message is forwarded only to a session that exists.
\* (Checked through RolesAgree: every forward is guarded by has_roles.)

\* Live means both inner sessions said their handshake was done.
LiveNeedsBoth == state = "Live" => roles /\ master_diff /\ replica_live

\* After a failure the Peer says so until reset(). Completing the other
\* handshake afterwards stays in an error phase.
FailedStaysFailed == failed => ErrorPhase(state)

\* And nothing takes it from an error phase to Live.
ErrorNeverPromoted == [][~(ErrorPhase(state) /\ state' = "Live")]_vars

====
