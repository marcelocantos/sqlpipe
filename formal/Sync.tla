---- MODULE Sync ----
(*****************************************************************************
 One master and several replicas converging over a network that loses,
 duplicates and reorders messages.

 The session logic is not written here. ReplicaStep and MasterStep come
 from ReplicaMachine.tla and MasterMachine.tla, which tools/machgen
 generates from machines/*.yaml, the same definitions the shipped C++ step
 functions are generated from. This module plays the part the hand-written
 C++ executor plays: it builds each event's facts, chooses effect outcomes,
 and gives commands and effects their meaning. What it abstracts:

   Rows       A table is the set of row ids present in it. Row values are
              not modelled, so a conflict between two values of one row is
              out of scope.
   Buckets    One bucket per row. BucketHashes carries the replica's row
              set; NeedBuckets the rows that differ; RowHashes the replica's
              rows among those.
   Diff       adds and dels, computed as the C++ does: by comparing the
              master's rows now against the replica's reported rows for the
              rows asked about, plus every row the capture session touched.
   Partial    A master may answer with any non-empty strict part of a diff
              that has at least two entries (diff_chunk_bytes).
   Master     Fan-out mode (exclusive_replica = false): completing a diff
              closes the capture session as the next changeset.
   Network    A set of messages. Delivering removes a message or, as the
              adversary, leaves a copy behind; the adversary may also drop
              one. Reordering is free.

 Not modelled: the hello handshake (converge() is the documented path),
 protocol 7, schema mismatch, reset(), failed effects, AckMsg, the
 Postgres engine, a master restart, and a commit by another connection
 (every sequence is `trusted`, and no ResyncNeeded is sent).
 *****************************************************************************)

EXTENDS ReplicaMachine, MasterMachine, FiniteSets, TLC

CONSTANTS
    Replicas,      \* replica identities
    Rows,          \* row ids
    MaxWrites,     \* master writes before it stops
    MaxRounds,     \* diff rounds each replica may start
    MaxDups,       \* duplicate deliveries the adversary may make
    MaxLosses,     \* messages the adversary may drop
    QueueLen,      \* changesets the master's replay queue retains
    FreeConverge,  \* TRUE: converge() at any moment. FALSE: only on timeout.
    StartEmpty     \* TRUE: replicas start with no rows. FALSE: with any rows.

VARIABLES
    m_rows,        \* the master's table
    m_seq,         \* the master's sequence
    m_session,     \* rows touched since the capture session last restarted
    m_hist,        \* m_hist[s]: the master's table as of sequence s
    m_withheld,    \* sequences closed at a diff and not yet broadcast
    m_rounds,      \* per round id: the Master machine's state and its data
    m_writes,      \* writes done
    r_state, r_vars,   \* per replica: the Replica machine's state and vars
    r_rows,        \* per replica: its table
    r_used,        \* per replica: rounds started
    r_held,        \* per replica: changesets held until it is Live
    net,           \* messages in flight
    dups, losses   \* what the adversary has spent

vars == <<m_rows, m_seq, m_session, m_hist, m_withheld, m_rounds, m_writes,
          r_state, r_vars, r_rows, r_used, r_held, net, dups, losses>>

MasterId == "master"

\* Round ids are positive integers, unique across replicas: 0 means none.
RoundBase == CHOOSE f \in [Replicas -> 1..Cardinality(Replicas)] :
                 \A a, b \in Replicas : a /= b => f[a] /= f[b]
RoundId(r, n) == RoundBase[r] * 100 + n
AllRounds == {RoundId(r, n) : r \in Replicas, n \in 1..MaxRounds}

IdleRound == [state |-> MasterInitialState, vars |-> MasterInitialVars,
              need |-> {}, closed |-> {}]

Has(cmds, c) == \E i \in DOMAIN cmds : cmds[i] = c

Max(a, b) == IF a > b THEN a ELSE b

----
\* Messages.

BucketsMsg(r, round, seq, rows) ==
    [type |-> "BucketHashes", to |-> MasterId, from |-> r, round |-> round,
     seq |-> seq, rows |-> rows]
NeedMsg(r, round, need) ==
    [type |-> "NeedBuckets", to |-> r, round |-> round, need |-> need]
RowsMsg(r, round, asked, rows) ==
    [type |-> "RowHashes", to |-> MasterId, from |-> r, round |-> round,
     asked |-> asked, rows |-> rows]
DiffMsg(r, round, seq, adds, dels, partial) ==
    [type |-> "DiffReady", to |-> r, round |-> round, seq |-> seq,
     adds |-> adds, dels |-> dels, partial |-> partial]
ChangesetMsg(r, seq, hist) ==
    [type |-> "Changeset", to |-> r, seq |-> seq,
     adds |-> hist[seq] \ hist[seq - 1], dels |-> hist[seq - 1] \ hist[seq]]
ErrorToMaster(r) == [type |-> "Error", to |-> MasterId, from |-> r]
ErrorToReplica(r, round) == [type |-> "Error", to |-> r, round |-> round]

----
\* The master's capture session. Closing it (stash_session in the C++)
\* turns the rows recorded since the last close into the next changeset,
\* and adds them to every open round so its diff carries them.

Closing == m_session /= {}
SeqAfterClose == IF Closing THEN m_seq + 1 ELSE m_seq
HistAfterClose == IF Closing THEN m_hist @@ ((m_seq + 1) :> m_rows) ELSE m_hist
WithheldAfterClose == IF Closing THEN m_withheld \cup {m_seq + 1} ELSE m_withheld
RoundsAfterClose(rounds) ==
    [id \in AllRounds |->
        IF rounds[id].state = "AwaitingRowHashes"
        THEN [rounds[id] EXCEPT !.closed = @ \cup m_session]
        ELSE rounds[id]]

CloseSession(rounds) ==
    /\ m_seq' = SeqAfterClose
    /\ m_hist' = HistAfterClose
    /\ m_withheld' = WithheldAfterClose
    /\ m_session' = {}
    /\ m_rounds' = RoundsAfterClose(rounds)

KeepSession(rounds) ==
    /\ m_rounds' = rounds
    /\ UNCHANGED <<m_seq, m_hist, m_withheld, m_session>>

----
Init ==
    /\ m_rows = {}
    /\ m_seq = 0
    /\ m_session = {}
    /\ m_hist = (0 :> {})
    /\ m_withheld = {}
    /\ m_rounds = [id \in AllRounds |-> IdleRound]
    /\ m_writes = 0
    /\ r_state = [r \in Replicas |-> ReplicaInitialState]
    /\ r_vars = [r \in Replicas |-> ReplicaInitialVars]
    /\ r_rows \in [Replicas -> IF StartEmpty THEN {{}} ELSE SUBSET Rows]
    /\ r_used = [r \in Replicas |-> 0]
    /\ r_held = [r \in Replicas |-> {}]
    /\ net = {}
    /\ dups = 0
    /\ losses = 0

----
\* The master's application.

\* A write inserts the row if absent and deletes it if present.
Write(x) ==
    /\ m_writes < MaxWrites
    /\ m_writes' = m_writes + 1
    /\ m_rows' = IF x \in m_rows THEN m_rows \ {x} ELSE m_rows \cup {x}
    /\ m_session' = m_session \cup {x}
    /\ UNCHANGED <<m_seq, m_hist, m_withheld, m_rounds,
                   r_state, r_vars, r_rows, r_used, r_held, net, dups, losses>>

\* flush(): close the session and broadcast every changeset not yet sent.
Flush ==
    /\ Closing \/ m_withheld /= {}
    /\ m_seq' = SeqAfterClose
    /\ m_hist' = HistAfterClose
    /\ m_session' = {}
    /\ m_rounds' = RoundsAfterClose(m_rounds)
    /\ m_withheld' = {}
    /\ net' = net \cup {ChangesetMsg(r, s, HistAfterClose) :
                           r \in Replicas, s \in WithheldAfterClose}
    /\ UNCHANGED <<m_rows, m_writes, r_state, r_vars, r_rows, r_used, r_held,
                   dups, losses>>

----
\* The master receives a message. `rest` is the network without it (or
\* with it, when the adversary duplicates).

MasterBuckets(m, rest) ==
    LET id == m.round
        rd == m_rounds[id]
        need == (m.rows \ m_rows) \cup (m_rows \ m.rows)
        qlo == Max(1, m_seq - QueueLen + 1)
        input == [MasterNoInput EXCEPT !.version = 9, !.version_supported = TRUE,
                                       !.last_seq = m.seq, !.round = id,
                                       !.trusted = TRUE]
        fx == [check_schema |-> "match",
               compare_buckets |-> IF need = {} THEN "all_match" ELSE "differ",
               build_bounded_diff |-> "complete", build_whole_diff |-> "complete",
               master_seq |-> m_seq,
               replayable |-> m_seq >= 1 /\ m.seq >= qlo - 1 /\ m_seq > m.seq,
               chunking |-> TRUE]
        step == MasterStep(rd.state, rd.vars, "recv_bucket_hashes", input, fx)
        committed == [m_rounds EXCEPT ![id] =
            IF step.next = "Idle" THEN IdleRound
            ELSE [state |-> step.next, vars |-> step.vars,
                  need |-> IF Has(step.cmds, "open_round") THEN need ELSE rd.need,
                  closed |-> IF Has(step.cmds, "open_round") THEN {} ELSE rd.closed]]
    IN
    /\ IF Has(step.cmds, "restart_session")
       THEN CloseSession(committed) ELSE KeepSession(committed)
    /\ net' = rest \cup
         (IF Has(step.cmds, "send_replay")
          THEN {NeedMsg(m.from, id, {}), DiffMsg(m.from, id, m.seq, {}, {}, FALSE)}
               \cup {ChangesetMsg(m.from, s, m_hist) : s \in (m.seq + 1)..m_seq}
          ELSE {})
         \cup (IF Has(step.cmds, "send_all_match")
               THEN {NeedMsg(m.from, id, {}),
                     DiffMsg(m.from, id, SeqAfterClose, {}, {}, FALSE)}
               ELSE {})
         \cup (IF Has(step.cmds, "send_need_buckets")
               THEN {NeedMsg(m.from, id, need)} ELSE {})
    /\ UNCHANGED <<m_rows, m_writes>>

MasterRows(m, rest) ==
    LET id == m.round
        rd == m_rounds[id]
        touched == m_session \cup rd.closed
        adds == {x \in rd.need : x \in m_rows /\ x \notin m.rows}
                    \cup {x \in touched : x \in m_rows}
        dels == {x \in rd.need : x \notin m_rows /\ x \in m.rows}
                    \cup {x \in touched : x \notin m_rows}
        input == [MasterNoInput EXCEPT !.round = id,
                                       !.ranges_match = (m.asked = rd.need)]
    IN
    \* The build's outcome: complete, or partial when there is enough to split.
    \E outcome \in IF Cardinality(adds \cup dels) >= 2
                   THEN {"complete", "partial"} ELSE {"complete"} :
    \E part \in IF outcome = "partial"
                THEN (SUBSET (adds \cup dels)) \ {{}, adds \cup dels}
                ELSE {adds \cup dels} :
        LET fx == [check_schema |-> "match", compare_buckets |-> "differ",
                   build_bounded_diff |-> outcome, build_whole_diff |-> "complete",
                   master_seq |-> m_seq, replayable |-> FALSE, chunking |-> TRUE]
            step == MasterStep(rd.state, rd.vars, "recv_row_hashes", input, fx)
            committed == [m_rounds EXCEPT ![id] =
                IF step.next = "Idle" THEN IdleRound
                ELSE [rd EXCEPT !.state = step.next, !.vars = step.vars]]
        IN
        /\ IF Has(step.cmds, "restart_session")
           THEN CloseSession(committed) ELSE KeepSession(committed)
        /\ net' = rest \cup
             (IF Has(step.cmds, "send_diff")
              THEN {DiffMsg(m.from, id, SeqAfterClose, adds, dels, FALSE)} ELSE {})
             \cup (IF Has(step.cmds, "send_partial_diff")
                   THEN {DiffMsg(m.from, id, m_seq, adds \cap part, dels \cap part, TRUE)}
                   ELSE {})
             \cup (IF Has(step.cmds, "reply_error")
                   THEN {ErrorToReplica(m.from, id)} ELSE {})
        /\ UNCHANGED <<m_rows, m_writes>>

\* A replica's ErrorMsg: a report that it refused something.
MasterOther(m, rest) ==
    LET rd == IdleRound
        fx == [check_schema |-> "match", compare_buckets |-> "differ",
               build_bounded_diff |-> "complete", build_whole_diff |-> "complete",
               master_seq |-> m_seq, replayable |-> FALSE, chunking |-> TRUE]
        step == MasterStep(rd.state, rd.vars, "recv_error", MasterNoInput, fx)
    IN
    /\ net' = rest \cup (IF Has(step.cmds, "reply_error")
                         THEN {ErrorToReplica(m.from, 0)} ELSE {})
    /\ UNCHANGED <<m_rows, m_seq, m_session, m_hist, m_withheld, m_rounds, m_writes>>

MasterRecv(m, rest) ==
    /\ m.to = MasterId
    /\ CASE m.type = "BucketHashes" -> MasterBuckets(m, rest)
         [] m.type = "RowHashes" -> MasterRows(m, rest)
         [] OTHER -> MasterOther(m, rest)
    /\ UNCHANGED <<r_state, r_vars, r_rows, r_used, r_held>>

----
\* A replica receives a message, or its application calls converge().

\* Effects that cannot fail in this model; the round id a new round takes.
ReplicaFx(r) ==
    [apply_diff |-> "ok", apply_partial_diff |-> "ok", apply_changeset |-> "ok",
     resolve_schema |-> "unresolved",
     fresh_round |-> RoundId(r, r_used[r] + 1), stored_seq |-> r_vars[r].seq]

ReplicaInput(m) ==
    CASE m.type = "NeedBuckets" ->
           [ReplicaNoInput EXCEPT !.round = m.round, !.ranges_empty = (m.need = {}),
                                  !.tables_known = TRUE]
      [] m.type = "DiffReady" ->
           [ReplicaNoInput EXCEPT !.round = m.round, !.seq = m.seq,
                                  !.partial = m.partial]
      [] m.type \in {"Changeset", "Held"} -> [ReplicaNoInput EXCEPT !.seq = m.seq]
      [] m.type = "Error" -> [ReplicaNoInput EXCEPT !.round = m.round]

ReplicaEvent(m) ==
    CASE m.type = "NeedBuckets" -> "recv_need_buckets"
      [] m.type = "DiffReady" -> "recv_diff_ready"
      [] m.type = "Changeset" -> "recv_changeset"
      [] m.type = "Held" -> "recv_held"
      [] m.type = "Error" -> "recv_error"

\* release_held: the executor steps each held changeset, lowest sequence
\* first, in the same call. The machine says which are stale, which apply
\* and which stay held; the first that stays ends the pass, since every
\* later one would stay too.
RECURSIVE Released(_, _, _, _, _)
Released(r, st, v, rows, held) ==
    IF held = {} THEN [state |-> st, vars |-> v, rows |-> rows, held |-> held]
    ELSE
      LET h == CHOOSE x \in held : \A y \in held : x.seq <= y.seq
          step == ReplicaStep(st, v, "recv_held", ReplicaInput(h), ReplicaFx(r))
          applies == \E i \in DOMAIN step.ran : step.ran[i] = "apply_changeset"
      IN IF ~Has(step.cmds, "forget_held")
         THEN [state |-> st, vars |-> v, rows |-> rows, held |-> held]
         ELSE Released(r, step.next, step.vars,
                       IF applies THEN (rows \cup h.adds) \ h.dels ELSE rows,
                       held \ {h})

\* Carry out a step for replica r. The message's row change is taken only
\* if an apply effect ran.
ReplicaCommit(r, step, m, rest) ==
    LET applies == \E i \in DOMAIN step.ran :
                       step.ran[i] \in {"apply_diff", "apply_partial_diff",
                                        "apply_changeset"}
        rows0 == IF applies THEN (r_rows[r] \cup m.adds) \ m.dels ELSE r_rows[r]
        held0 == IF Has(step.cmds, "hold_changeset")
                 THEN r_held[r] \cup {[m EXCEPT !.type = "Held"]}
                 ELSE IF Has(step.cmds, "drop_held") THEN {}
                 ELSE r_held[r]
        after == IF Has(step.cmds, "release_held")
                 THEN Released(r, step.next, step.vars, rows0, held0)
                 ELSE [state |-> step.next, vars |-> step.vars,
                       rows |-> rows0, held |-> held0]
        rows == after.rows
        starts == Has(step.cmds, "send_bucket_hashes")
    IN
    /\ starts => r_used[r] < MaxRounds
    /\ r_state' = [r_state EXCEPT ![r] = after.state]
    /\ r_vars' = [r_vars EXCEPT ![r] = after.vars]
    /\ r_rows' = [r_rows EXCEPT ![r] = rows]
    /\ r_used' = [r_used EXCEPT ![r] = IF starts THEN @ + 1 ELSE @]
    /\ r_held' = [r_held EXCEPT ![r] = after.held]
    /\ net' = rest
         \cup (IF starts
               THEN {BucketsMsg(r, step.vars.round, ReplicaClaimedSeq(step.vars), rows)}
               ELSE {})
         \cup (IF Has(step.cmds, "send_row_hashes")
               THEN {RowsMsg(r, step.vars.round, m.need, rows \cap m.need)} ELSE {})
         \cup (IF Has(step.cmds, "reply_error") \/ Has(step.cmds, "reply_stale_diff")
               THEN {ErrorToMaster(r)} ELSE {})

ReplicaRecv(m, rest) ==
    /\ m.to \in Replicas
    /\ LET r == m.to
           step == ReplicaStep(r_state[r], r_vars[r], ReplicaEvent(m),
                               ReplicaInput(m), ReplicaFx(r))
       IN ReplicaCommit(r, step, m, rest)
    /\ UNCHANGED <<m_rows, m_seq, m_session, m_hist, m_withheld, m_rounds, m_writes>>

InSync(r) ==
    /\ r_state[r] = "Live"
    /\ r_rows[r] = m_rows
    /\ r_vars[r].seq = m_seq

\* Nothing addressed to or sent by r is in flight.
Quiet(r) == \A m \in net : m.to /= r /\ (m.to = MasterId => m.from /= r)

\* The application calls converge(): whenever it likes, or, in timeout
\* mode, when the replica is not in sync and nothing of its is in flight.
Converge(r) ==
    /\ r_used[r] < MaxRounds
    /\ FreeConverge \/ (Quiet(r) /\ ~InSync(r) /\ m_session = {} /\ m_withheld = {})
    /\ LET step == ReplicaStep(r_state[r], r_vars[r], "call_converge",
                               ReplicaNoInput, ReplicaFx(r))
           none == [adds |-> {}, dels |-> {}, need |-> {}]
       IN ReplicaCommit(r, step, none, net)
    /\ UNCHANGED <<m_rows, m_seq, m_session, m_hist, m_withheld, m_rounds,
                   m_writes, dups, losses>>

----
\* The network.

Deliver(m) ==
    /\ MasterRecv(m, net \ {m}) \/ ReplicaRecv(m, net \ {m})
    /\ UNCHANGED <<dups, losses>>

\* The adversary: deliver and leave a copy behind, or drop.
Duplicate(m) ==
    /\ dups < MaxDups
    /\ dups' = dups + 1
    /\ MasterRecv(m, net) \/ ReplicaRecv(m, net)
    /\ UNCHANGED losses

Lose(m) ==
    /\ losses < MaxLosses
    /\ losses' = losses + 1
    /\ net' = net \ {m}
    /\ UNCHANGED <<m_rows, m_seq, m_session, m_hist, m_withheld, m_rounds,
                   m_writes, r_state, r_vars, r_rows, r_used, r_held, dups>>

Next ==
    \/ \E x \in Rows : Write(x)
    \/ Flush
    \/ \E r \in Replicas : Converge(r)
    \/ \E m \in net : Deliver(m) \/ Duplicate(m) \/ Lose(m)

\* Fairness for the liveness check: what can be delivered eventually is,
\* the master eventually flushes, and a replica that is waiting on nothing
\* eventually asks again.
Fairness ==
    /\ WF_vars(Flush)
    /\ WF_vars(\E m \in net : Deliver(m))
    /\ \A r \in Replicas : WF_vars(Converge(r))

Spec == Init /\ [][Next]_vars
FairSpec == Spec /\ Fairness

----
\* Properties.

\* A Live replica holds exactly the master's table as of the sequence it
\* claims. This is what lets live changesets apply on top.
LiveMatchesHistory ==
    \A r \in Replicas :
        r_state[r] = "Live" => r_rows[r] = m_hist[r_vars[r].seq]

\* No replica claims a sequence the master has not reached.
SeqWithinMaster ==
    \A r \in Replicas : r_vars[r].seq <= m_seq

\* A replica's sequence never goes backwards.
SeqNeverBackwards ==
    [][\A r \in Replicas : r_vars'[r].seq >= r_vars[r].seq]_vars

\* Once the master stops writing and the adversary has spent its budget,
\* every replica ends up in sync and stays there.
Converged == \A r \in Replicas : InSync(r)
EventuallyConverged == <>[]Converged

====
