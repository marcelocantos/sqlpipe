--------------------------- MODULE EpochRecovery ---------------------------
\* Copyright 2026 Marcelo Cantos
\* SPDX-License-Identifier: Apache-2.0
\* Proposed wire extension, NOT current code: durable link-local epochs and
\* an acknowledged authoritative snapshot before a receiver accepts an epoch.
\* Snapshot is atomic here; the network model's round-ID obligation remains.
EXTENDS Naturals, FiniteSets
CONSTANTS MaxRows, MaxInFlight, MaxEpoch
VARIABLES disk, session, epoch, seq, replica, re, rs, net, stopped
vars == <<disk, session, epoch, seq, replica, re, rs, net, stopped>>
Init == /\ disk = {1} /\ session = {} /\ epoch = 1 /\ seq = 1
        /\ replica = {1} /\ re = 1 /\ rs = 1 /\ net = {} /\ stopped = FALSE
Write == /\ ~stopped /\ Cardinality(disk) < MaxRows
         /\ LET n == Cardinality(disk) + 1 IN
            /\ disk' = disk \cup {n} /\ session' = session \cup {n}
         /\ UNCHANGED <<epoch, seq, replica, re, rs, net, stopped>>
Flush == /\ session # {} /\ seq < MaxRows /\ Cardinality(net) < MaxInFlight
         /\ net' = net \cup {[e |-> epoch, s |-> seq + 1, data |-> session]}
         /\ seq' = seq + 1 /\ session' = {}
         /\ UNCHANGED <<disk, epoch, replica, re, rs, stopped>>
Restart == /\ epoch < MaxEpoch /\ epoch' = epoch + 1 /\ seq' = 0 /\ session' = {}
           /\ UNCHANGED <<disk, replica, re, rs, net, stopped>>
Receive(m) ==
    /\ m \in net /\ net' \in {net, net \ {m}}
    /\ IF m.e = re /\ m.s = rs + 1
       THEN /\ replica' = replica \cup m.data /\ rs' = m.s
       ELSE UNCHANGED <<replica, rs>>
    /\ UNCHANGED <<disk, session, epoch, seq, re, stopped>>
Drop(m) == /\ m \in net /\ net' = net \ {m}
           /\ UNCHANGED <<disk, session, epoch, seq, replica, re, rs, stopped>>
Snapshot == /\ replica' = disk /\ re' = epoch /\ rs' = seq /\ session' = {}
            /\ UNCHANGED <<disk, epoch, seq, net, stopped>>
Stop == /\ ~stopped /\ stopped' = TRUE
        /\ UNCHANGED <<disk, session, epoch, seq, replica, re, rs, net>>
Next == Write \/ Flush \/ Restart \/ Snapshot \/ Stop \/
        \E m \in net : Receive(m) \/ Drop(m)
Spec == Init /\ [][Next]_vars /\ WF_vars(Snapshot)
ClockLE(e1, s1, e2, s2) == e1 < e2 \/ (e1 = e2 /\ s1 <= s2)
NoClockRollback == [][ClockLE(epoch, seq, epoch', seq') /\ ClockLE(re, rs, re', rs')]_vars
NoScalarRollback == [][seq' >= seq /\ rs' >= rs]_vars
NoCommittedRowRemoved == [][disk \subseteq disk' /\ replica \subseteq replica']_vars
StableConvergence == stopped ~> [](replica = disk)
=============================================================================
