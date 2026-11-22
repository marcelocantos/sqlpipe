--------------------------- MODULE LinkSequences ---------------------------
\* Copyright 2026 Marcelo Cantos
\* SPDX-License-Identifier: Apache-2.0
\* T54 projection: two outgoing links share one owner database. Delivery is
\* immediate. Atomic Compare isolates metadata failure from diff-round bugs.
EXTENDS Naturals, FiniteSets, TLC
CONSTANTS MaxRows, Namespaced, RefuseAmbiguous, DuplicatePolicy
Links == IF RefuseAmbiguous THEN {1} ELSE {1, 2}
VARIABLES disk, session, seq, stored, replica, rseq, restarted, stopped,
          rewound, discarded, raised
vars == <<disk, session, seq, stored, replica, rseq, restarted, stopped,
          rewound, discarded, raised>>
Init == /\ disk = {1} /\ session = [l \in Links |-> {}]
        /\ seq = [l \in Links |-> 1] /\ stored = seq
        /\ replica = [l \in Links |-> {1}] /\ rseq = seq
        /\ restarted = {} /\ stopped = FALSE
        /\ rewound = FALSE /\ discarded = FALSE /\ raised = {}
Write == /\ ~stopped /\ Cardinality(disk) < MaxRows
         /\ LET row == Cardinality(disk) + 1 IN
               /\ disk' = disk \cup {row}
               /\ session' = [l \in Links |-> session[l] \cup {row}]
         /\ UNCHANGED <<seq, stored, replica, rseq, restarted, stopped,
                        rewound, discarded, raised>>
Flush(l) ==
    /\ session[l] # {} /\ seq[l] < MaxRows
    /\ LET ns == seq[l] + 1
           duplicate == ns <= rseq[l]
           missing == ~(session[l] \subseteq replica[l])
       IN /\ seq' = [seq EXCEPT ![l] = ns]
          /\ stored' = IF Namespaced THEN [stored EXCEPT ![l] = ns]
                       ELSE [k \in Links |-> ns]
          /\ rewound' = (rewound \/ (\E k \in Links : stored'[k] < stored[k]))
          /\ session' = [session EXCEPT ![l] = {}]
          /\ IF duplicate
             THEN /\ replica' = replica /\ rseq' = rseq
                  /\ discarded' = (discarded \/ (missing /\ DuplicatePolicy = "ignore"))
                  /\ raised' = IF DuplicatePolicy = "raise" THEN raised \cup {l} ELSE raised
             ELSE IF ns = rseq[l] + 1
             THEN /\ replica' = [replica EXCEPT ![l] = @ \cup session[l]]
                  /\ rseq' = [rseq EXCEPT ![l] = ns]
                  /\ UNCHANGED <<discarded, raised>>
             ELSE /\ UNCHANGED <<replica, rseq, discarded>>
                  /\ raised' = raised \cup {l}
    /\ UNCHANGED <<disk, restarted, stopped>>
Restart(l) ==
    /\ l \notin restarted
    /\ seq' = [seq EXCEPT ![l] = stored[l]]
    /\ session' = [session EXCEPT ![l] = {}]
    /\ restarted' = restarted \cup {l}
    /\ rewound' = (rewound \/ stored[l] < seq[l])
    /\ UNCHANGED <<disk, stored, replica, rseq, stopped, discarded, raised>>
Compare(l) ==
    /\ IF seq[l] < rseq[l]
       THEN UNCHANGED <<replica, rseq, session>>
       ELSE /\ replica' = [replica EXCEPT ![l] = disk]
            /\ rseq' = [rseq EXCEPT ![l] = seq[l]]
            /\ session' = [session EXCEPT ![l] = {}]
    /\ UNCHANGED <<disk, seq, stored, restarted, stopped, rewound, discarded, raised>>
Stop == /\ ~stopped /\ stopped' = TRUE
        /\ UNCHANGED <<disk, session, seq, stored, replica, rseq, restarted,
                       rewound, discarded, raised>>
Next == Write \/ Stop \/ \E l \in Links : Flush(l) \/ Restart(l) \/ Compare(l)
Spec == Init /\ [][Next]_vars /\ \A l \in Links : WF_vars(Compare(l)) /\ WF_vars(Flush(l))
TypeOK == /\ disk \subseteq 1..MaxRows
          /\ seq \in [Links -> 1..MaxRows] /\ stored \in [Links -> 1..MaxRows]
          /\ rseq \in [Links -> 1..MaxRows]
          /\ \A l \in Links : replica[l] \subseteq disk /\ session[l] \subseteq disk
NoSequenceRewind == ~rewound
NoSilentDiscard == ~discarded
Convergence == stopped ~> (\A l \in Links : replica[l] = disk)
StableConvergence == stopped ~> [](\A l \in Links : replica[l] = disk)
=============================================================================
