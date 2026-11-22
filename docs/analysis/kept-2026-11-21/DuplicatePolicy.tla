------------------------- MODULE DuplicatePolicy -------------------------
\* Copyright 2026 Marcelo Cantos
\* SPDX-License-Identifier: Apache-2.0
\* T54 diagnostic-policy projection. Alias injects the same reused-sequence
\* condition demonstrated by LinkSequences; it is not an allowed producer
\* action after namespace isolation and durable counter guarantees hold.
EXTENDS Naturals, FiniteSets
CONSTANTS MaxSeq, HistoryLen, Policy
VARIABLES seq, retained, aliasSilent, retryRejected
vars == <<seq, retained, aliasSilent, retryRejected>>
Init == /\ seq = 0 /\ retained = {} /\ aliasSilent = FALSE /\ retryRejected = FALSE
Fresh == /\ seq < MaxSeq /\ seq' = seq + 1
         /\ retained' = {n \in 1..(seq + 1) : n > seq + 1 - HistoryLen}
         /\ UNCHANGED <<aliasSilent, retryRejected>>
\* Each n's original digest is n. A forged/reused n has digest MaxSeq+1.
Reject(n, alias) == Policy = "raise" \/
                   (Policy \in {"digest-ignore-unknown", "digest-reject-unknown"} /\
                    ((n \in retained /\ alias) \/
                     (n \notin retained /\ Policy = "digest-reject-unknown")))
Replay(n, alias) ==
    /\ n \in 1..seq
    /\ aliasSilent' = (aliasSilent \/ (alias /\ ~Reject(n, alias)))
    /\ retryRejected' = (retryRejected \/ (~alias /\ Reject(n, alias)))
    /\ UNCHANGED <<seq, retained>>
Next == Fresh \/ \E n \in 1..MaxSeq, alias \in BOOLEAN : Replay(n, alias)
Spec == Init /\ [][Next]_vars
NoSilentAlias == ~aliasSilent
RetryHarmless == ~retryRejected
=============================================================================
