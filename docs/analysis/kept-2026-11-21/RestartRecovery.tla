-------------------------- MODULE RestartRecovery --------------------------
\* Copyright 2026 Marcelo Cantos
\* SPDX-License-Identifier: Apache-2.0
\* T53 projection. Rows are durable INSERTs; one exclusive owner and one subscriber.
\* Delivery and a collision-free completed diff are atomic in this projection.
\* The separate network model covers the transitions hidden by Compare.
EXTENDS Naturals, FiniteSets
CONSTANTS MaxRows, Mode
ASSUME MaxRows >= 2 /\ Mode \in {"actual", "dirty-naive", "dirty-safe", "compare"}
VARIABLES disk, session, seq, replica, rseq, dirty, tainted, restarted, stopped
vars == <<disk, session, seq, replica, rseq, dirty, tainted, restarted, stopped>>
Init == /\ disk = {1} /\ session = {} /\ seq = 1
        /\ replica = {1} /\ rseq = 1 /\ dirty = FALSE /\ tainted = FALSE
        /\ restarted = FALSE /\ stopped = FALSE

Write == /\ ~stopped /\ Cardinality(disk) < MaxRows
         /\ LET row == Cardinality(disk) + 1 IN
               /\ disk' = disk \cup {row}
               /\ session' = session \cup {row}
         /\ dirty' = TRUE
         /\ UNCHANGED <<seq, replica, rseq, tainted, restarted, stopped>>

\* stash_session: session reset, seq++, write_seq, then reliable delivery.
Flush == /\ session # {} /\ seq < MaxRows
         /\ seq' = seq + 1 /\ session' = {}
         /\ replica' = replica \cup session /\ rseq' = seq + 1
         /\ dirty' = IF Mode = "dirty-safe" /\ tainted THEN TRUE ELSE FALSE
         /\ UNCHANGED <<disk, tainted, restarted, stopped>>

Restart == /\ ~restarted
           /\ session' = {} /\ restarted' = TRUE /\ tainted' = dirty
           /\ UNCHANGED <<disk, seq, replica, rseq, dirty, stopped>>

Fast == rseq = seq /\ seq > 0 /\
        (Mode = "actual" \/
         (Mode \in {"dirty-naive", "dirty-safe"} /\ ~dirty /\ ~tainted))

\* For dirty-naive, the bad implementation also clears crash taint at flush.
\* This is expressed by its effective predicate, not by changing Restart.
NaiveFast == Mode = "dirty-naive" /\ rseq = seq /\ ~dirty

Hello == /\ IF Fast \/ NaiveFast
             THEN UNCHANGED <<replica, rseq, session, dirty, tainted>>
             ELSE /\ replica' = disk /\ rseq' = seq /\ session' = {}
                  /\ dirty' = FALSE /\ tainted' = FALSE
         /\ UNCHANGED <<disk, seq, restarted, stopped>>

Stop == /\ ~stopped /\ stopped' = TRUE
        /\ UNCHANGED <<disk, session, seq, replica, rseq, dirty, tainted, restarted>>
Next == Write \/ Flush \/ Restart \/ Hello \/ Stop
Spec == Init /\ [][Next]_vars /\ WF_vars(Flush) /\ WF_vars(Hello)
TypeOK == /\ disk \subseteq 1..MaxRows /\ session \subseteq disk
          /\ replica \subseteq disk /\ seq \in 1..MaxRows /\ rseq \in 1..MaxRows
NoRollback == [][seq' >= seq /\ rseq' >= rseq]_vars
Convergence == stopped ~> (replica = disk)
StableConvergence == stopped ~> [](replica = disk)
\* A committed owner row remains durable even when replication misses it.
OwnerDurability == [][disk \subseteq disk']_vars
=============================================================================
