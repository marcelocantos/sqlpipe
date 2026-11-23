---------------------------- MODULE Replication ----------------------------
\* Copyright 2026 The sqlpipe Authors
\* SPDX-License-Identifier: Apache-2.0
\*
\* The sqlpipe SQLite replication protocol as dist/sqlpipe.cpp implements it
\* at d8648a5. Analysis model for
\* docs/analysis/replication-protocol-2026-11-22.md; not part of the build.
\* Section numbers in comments (S1, S2, ...) refer to the mapping table in
\* section 3 of that report. Line numbers are dist/sqlpipe.cpp at d8648a5.
\*
\* Abstractions (each is argued in the report, section 3):
\*  - A row is one value. Value 0 means "absent"; a present row's value is the
\*    version number of the write that produced it, so two writes never leave
\*    the same value. A ghost version (mver, rver) also tracks deletions.
\*  - One row per diff bucket. Hashes are collision-free: a BucketHashes or
\*    RowHashes message carries the replica's values themselves.
\*  - Acks are not modelled: Master::handle_message ignores them (2369-2372).
\*  - Every database transaction is atomic; a process restart can happen
\*    between any two actions. The master's session, withheld list,
\*    changeset queue and diff state are memory; data and the persisted
\*    sequence keys are disk.
\*  - The Postgres engine (dist/sqlpipe_pg.cpp) and Relay are not modelled.

EXTENDS Integers, Sequences, FiniteSets, TLC

CONSTANTS
    Replicas,        \* replica ids, e.g. {1} or {1, 2}
    Rows,            \* row ids, e.g. {1} or {1, 2}
    MaxWrites,       \* number of master writes (also the largest version)
    PeerLinks,       \* TRUE: one exclusive Master per replica (Peer); FALSE: one Master
    Exclusive,       \* MasterConfig::exclusive_replica (forced TRUE by Peer)
    QueueSize,       \* MasterConfig::changeset_queue_size (0 disables replay)
    SharedKey,       \* TRUE: every link persists its seq under one key (T54)
    AllowSchema,     \* TRUE: row 2 lives in table B, created by a schema change
    Net,             \* "reliable" | "dual" | "lossy"
    ForwardErrors,   \* the transport forwards a replica's ErrorMsg to the master
    Recovery,        \* "converge" (periodic Replica::converge) | "hello" (reset + hello)
    RoundGate,       \* when the caller starts a converge round: "none" (any time),
                     \* "idle" (nothing in flight for that replica), "global"
                     \* (nothing in flight for any replica: one round per master),
                     \* "mid" (no replica in DiffBuckets/DiffRows: the gate of
                     \* tests/test_convergence_interleave.cpp, World::converge)
    MaxNet,          \* converge and duplication need room in the network
    MaxDup,          \* budget of duplications (messages in the bag only)
    MaxDrop,         \* budget of losses (messages in the bag only)
    MaxRestarts,     \* budget of master process restarts
    MaxReconnects,   \* budget of reconnects before the stop
    MaxUnpaired,     \* saturation bound of unpaired_early_diff_ready
    Policy,          \* ReplicaConfig::on_conflict: "abort" (nullptr) | "omit" | "replace"
    HelloPolicy,     \* T53: "actual" | "nofast" | "nofastnoreplay" | "dirtyhello" |
                     \* "dirtybump" | "restartdiff"
    DupPolicy,       \* T54/T43: "ignore" (actual) | "raise"
    StalePolicy,     \* T52: "ignore" (actual) | "adopt" | "error"
    \* Candidate fixes (section 6.3); FALSE is the code at d8648a5.
    FixDiffGuard,    \* D3/D10: apply a DiffReady only if the replica's rows have not
                     \* changed since the BucketHashes it last sent
    FixRowGuard,     \* D7: ignore a RowHashes whose ranges are not the pending ones
    FixEmptyNeed,    \* D8: a Live replica ignores an empty NeedBuckets
    FixNewTable,     \* D5: the session records every table from its first write
    FixMissingTable, \* D6: a changeset or diff row for a missing table is an error
    FixEcho,         \* D9: the master does not answer a replica's ErrorMsg
    FixNoReplayInConverge \* converge always diffs; queue replay only on hello

ASSUME Net \in {"reliable", "dual", "lossy"}
ASSUME Recovery \in {"converge", "hello"}
ASSUME RoundGate \in {"none", "idle", "global", "mid"}
ASSUME Policy \in {"abort", "omit", "replace"}
ASSUME HelloPolicy \in {"actual", "nofast", "nofastnoreplay", "dirtyhello", "dirtybump",
                        "restartdiff"}
ASSUME DupPolicy \in {"ignore", "raise"}
ASSUME StalePolicy \in {"ignore", "adopt", "error"}
ASSUME \A b \in {FixDiffGuard, FixRowGuard, FixEmptyNeed, FixNewTable,
                  FixMissingTable, FixEcho, FixNoReplayInConverge} : b \in BOOLEAN
ASSUME PeerLinks => Exclusive
ASSUME AllowSchema => 2 \in Rows

NoV == -1                                   \* "no value" / "no entry"
Vals == 0..MaxWrites
Links == IF PeerLinks THEN Replicas ELSE {1}
L(i) == IF PeerLinks THEN i ELSE 1          \* the Master instance serving replica i
Served(l) == {i \in Replicas : L(i) = l}
Keys == IF SharedKey THEN {1} ELSE Links
Key(l) == IF SharedKey THEN 1 ELSE l

Tbl(r) == IF AllowSchema /\ r = 2 THEN "B" ELSE "A"
TablesOf(sv) == IF sv = 1 THEN {"A", "B"} ELSE {"A"}

NoE == [o |-> NoV, n |-> NoV, ver |-> 0]    \* no changeset entry for a row
NoCS == [r \in Rows |-> NoE]
NoData == [r \in Rows |-> NoV]
EmptySess == [r \in Rows |-> NoV]

BE == {"BH", "NB", "RH"}                    \* delivery_for: BestEffort (header 697-708)

Msg(ty, i, up, s, sv, rs, d, w, cs) ==
    [ty |-> ty, i |-> i, up |-> up, s |-> s, sv |-> sv, rs |-> rs,
     d |-> d, w |-> w, cs |-> cs]
NoW == [r \in Rows |-> 0]
\* A DiffReady claims that, once applied, every row of the replica is at the
\* master's version of it when the diff was built (w = mver). The empty
\* DiffReady of a queue replay claims nothing (NoClaim).
NoClaim == [r \in Rows |-> NoV]

VARIABLES
    \* master database (disk)
    md, mver, clock, mschema, pkey, dirty,
    \* master process (memory), per link
    mseq, sess, satt, cached, withheld, queue, hs, pending, closed, hsdone, startSeq,
    \* replicas (rd, rseq, rschema on disk; the rest memory) and ghosts
    rd, rver, rseq, rstate, unpaired, rschema, alarm, fresh,
    \* network
    chan, bag,
    \* budgets and ghosts
    dups, drops, restarts, reconnects, stopped, discarded

mvars == <<md, mver, clock, mschema, pkey, dirty>>
lvars == <<mseq, sess, satt, cached, withheld, queue, hs, pending, closed, hsdone, startSeq>>
rvars == <<rd, rver, rseq, rstate, unpaired, rschema, alarm, fresh>>
nvars == <<chan, bag>>
gvars == <<dups, drops, restarts, reconnects, stopped, discarded>>
vars == <<mvars, lvars, rvars, nvars, gvars>>

-----------------------------------------------------------------------------
\* Network. Reliable messages go on a per-replica FIFO channel per direction
\* ("reliable" for every message, "dual" for the Reliable class only). The bag
\* is a sequence any element of which can be delivered next (reordering).

UseBag(m) == Net = "lossy" \/ (Net = "dual" /\ m.ty \in BE)

\* Add a sequence of messages to the network (c0, b0): the network as it is
\* after the delivered message, if any, was taken out.
OnChan(ms, i, u) == SelectSeq(ms, LAMBDA m : ~UseBag(m) /\ m.i = i /\ m.up = u)
SendFrom(c0, b0, ms) ==
    /\ bag' = b0 \o SelectSeq(ms, UseBag)
    /\ chan' = [i \in Replicas |-> [u \in BOOLEAN |-> c0[i][u] \o OnChan(ms, i, u)]]
SendAll(ms) == SendFrom(chan, bag, ms)

InFlight(i) == {k \in 1..Len(bag) : bag[k].i = i} # {}
               \/ chan[i][TRUE] # <<>> \/ chan[i][FALSE] # <<>>

RECURSIVE ChanLen(_)
ChanLen(S) == IF S = {} THEN 0
              ELSE LET x == CHOOSE x \in S : TRUE
                   IN Len(chan[x][TRUE]) + Len(chan[x][FALSE]) + ChanLen(S \ {x})
TotalNet == Len(bag) + ChanLen(Replicas)

RECURSIVE SetToSeq(_)
SetToSeq(S) == IF S = {} THEN <<>>
               ELSE LET x == CHOOSE x \in S : \A y \in S : x <= y
                    IN <<x>> \o SetToSeq(S \ {x})

Remove(q, k) == SubSeq(q, 1, k - 1) \o SubSeq(q, k + 1, Len(q))

\* Drop every message to or from replica i: a new connection (reconnect).
\* The bag keeps its messages only in the fully lossy model, where it stands
\* for arbitrary delay.
ClearLink(i) ==
    /\ chan' = [chan EXCEPT ![i] = [u \in BOOLEAN |-> <<>>]]
    /\ bag' = IF Net = "lossy" THEN bag ELSE SelectSeq(bag, LAMBDA m : m.i # i)

-----------------------------------------------------------------------------
\* Master session (S1). sess[l][r] is the value row r had when the session
\* first saw it change, NoV if untouched. The changeset is the net change:
\* SQLite drops an insert that is deleted again and an update that ends where
\* it started (here: equal values).

SessRows(l) == {r \in Rows : sess[l][r] # NoV /\ sess[l][r] # md[r]}
SessCS(l) == [r \in Rows |-> IF r \in SessRows(l)
                             THEN [o |-> sess[l][r], n |-> md[r], ver |-> mver[r]]
                             ELSE NoE]

\* stash_session (1723-1736): close the session as the next changeset.
\* Returns the new values of the link variables as a record.
StashRec(l, st) ==
    IF SessRows(l) = {} THEN st
    ELSE LET ns == st.seq + 1
             c == [s |-> ns, cs |-> SessCS(l)]
             q == IF QueueSize = 0 THEN st.queue
                  ELSE IF Len(st.queue) >= QueueSize THEN Append(Tail(st.queue), c)
                  ELSE Append(st.queue, c)
         IN [st EXCEPT !.seq = ns,
                       !.sess = EmptySess,
                       !.closed = IF st.hs = "WaitR" THEN st.closed \cup SessRows(l)
                                  ELSE st.closed,
                       !.queue = q,
                       !.withheld = Append(st.withheld, c),
                       !.stashed = TRUE]

LinkRec(l) == [seq |-> mseq[l], sess |-> sess[l], closed |-> closed[l],
               queue |-> queue[l], withheld |-> withheld[l], hs |-> hs[l],
               stashed |-> FALSE]

\* Write a link record back. The persisted key moves with the sequence
\* (write_seq at 1733, its own autocommit transaction); the dirty bit of
\* option A clears with it.
CommitLink(l, st) ==
    /\ mseq' = [mseq EXCEPT ![l] = st.seq]
    /\ sess' = [sess EXCEPT ![l] = st.sess]
    /\ closed' = [closed EXCEPT ![l] = st.closed]
    /\ queue' = [queue EXCEPT ![l] = st.queue]
    /\ withheld' = [withheld EXCEPT ![l] = st.withheld]
    /\ hs' = [hs EXCEPT ![l] = st.hs]
    /\ pkey' = IF st.seq # mseq[l] THEN [pkey EXCEPT ![Key(l)] = st.seq] ELSE pkey
    /\ dirty' = IF st.stashed /\ HelloPolicy \in {"dirtyhello", "dirtybump"} THEN FALSE ELSE dirty

-----------------------------------------------------------------------------
\* Replica-side changeset application (S6): sqlite3changeset_apply with the
\* conflict handler at 5665-5700. change_already_present (5544-5576) omits a
\* change whose result is already the row's value, and a delete of a row
\* that is absent.

HasTable(i, r) == Tbl(r) \in TablesOf(rschema[i])

\* Outcome for one entry against the current value c.
Classify(c, e) ==
    IF e.o = 0 THEN                               \* INSERT
        IF c = 0 THEN "apply" ELSE IF c = e.n THEN "present" ELSE "conflict"
    ELSE IF e.n = 0 THEN                          \* DELETE
        IF c = 0 THEN "present" ELSE IF c = e.o THEN "apply" ELSE "conflict"
    ELSE                                          \* UPDATE
        IF c = e.o THEN "apply" ELSE IF c = e.n THEN "present"
        ELSE IF c = 0 THEN "notfound" ELSE "conflict"

Outcome(i, cs) == [r \in Rows |->
    IF cs[r].o = NoV \/ ~HasTable(i, r) THEN "skip"   \* missing table: skipped (probe)
    ELSE Classify(rd[i][r], cs[r])]

Aborts(i, cs) ==
    \E r \in Rows : \/ Outcome(i, cs)[r] = "notfound" /\ Policy # "omit"
                    \/ Outcome(i, cs)[r] = "conflict" /\ Policy = "abort"

AppliedRd(i, cs) == [r \in Rows |->
    CASE Outcome(i, cs)[r] = "apply" -> cs[r].n
      [] Outcome(i, cs)[r] = "conflict" /\ Policy = "replace" -> cs[r].n
      [] OTHER -> rd[i][r]]

Max2(a, b) == IF a >= b THEN a ELSE b
Min2(a, b) == IF a <= b THEN a ELSE b
AppliedVer(i, cs) == [r \in Rows |->
    IF Outcome(i, cs)[r] \in {"apply", "present"}
       \/ (Outcome(i, cs)[r] = "conflict" /\ Policy = "replace")
    THEN Max2(rver[i][r], cs[r].ver) ELSE rver[i][r]]

\* Does cs carry a change the replica has neither seen (newer version) nor
\* already got by another route (same value)? Used for the ghost "discarded":
\* an old sequence ignored although it carries such a change. Ignoring a
\* change the replica has superseded or already holds is correct.
Changes(i, cs) == \E r \in Rows : /\ cs[r].o # NoV /\ HasTable(i, r)
                                   /\ rver[i][r] < cs[r].ver /\ rd[i][r] # cs[r].n

-----------------------------------------------------------------------------
Init ==
    /\ md = [r \in Rows |-> 0] /\ mver = [r \in Rows |-> 0] /\ clock = 0
    /\ mschema = 0
    /\ pkey = [k \in Keys |-> 0]
    /\ dirty = FALSE
    /\ mseq = [l \in Links |-> 0]
    /\ sess = [l \in Links |-> EmptySess]
    /\ satt = [l \in Links |-> {"A"}]
    /\ cached = [l \in Links |-> 0]
    /\ withheld = [l \in Links |-> <<>>]
    /\ queue = [l \in Links |-> <<>>]
    \* Both sides start handshaken and empty, as after sync_handshake.
    /\ hs = [l \in Links |-> "Live"]
    /\ pending = [l \in Links |-> {}]
    /\ closed = [l \in Links |-> {}]
    /\ hsdone = [l \in Links |-> TRUE]
    /\ startSeq = [l \in Links |-> 0]
    /\ rd = [i \in Replicas |-> [r \in Rows |-> 0]]
    /\ rver = [i \in Replicas |-> [r \in Rows |-> 0]]
    /\ rseq = [i \in Replicas |-> 0]
    /\ rstate = [i \in Replicas |-> "Live"]
    /\ unpaired = [i \in Replicas |-> 0]
    /\ rschema = [i \in Replicas |-> 0]
    /\ alarm = [i \in Replicas |-> FALSE]
    /\ fresh = [i \in Replicas |-> FALSE]
    /\ chan = [i \in Replicas |-> [u \in BOOLEAN |-> <<>>]]
    /\ bag = <<>>
    /\ dups = 0 /\ drops = 0 /\ restarts = 0 /\ reconnects = 0
    /\ stopped = FALSE /\ discarded = FALSE

-----------------------------------------------------------------------------
\* Application actions on the master.

\* A committed write: insert, update or delete of row r (S1). Every session
\* attached to r's table records the row's value before its first change.
\* Option A's dirty bit is set in the same transaction (tracked tables only).
Write ==
    /\ ~stopped /\ clock < MaxWrites
    /\ \E r \in Rows, del \in BOOLEAN :
        /\ Tbl(r) \in TablesOf(mschema)
        /\ del => md[r] # 0
        /\ LET v == clock + 1 IN
           /\ md' = [md EXCEPT ![r] = IF del THEN 0 ELSE v]
           /\ mver' = [mver EXCEPT ![r] = v]
           /\ clock' = v
           /\ sess' = [l \in Links |->
                IF (Tbl(r) \in satt[l] \/ FixNewTable) /\ sess[l][r] = NoV
                THEN [sess[l] EXCEPT ![r] = md[r]] ELSE sess[l]]
           /\ dirty' = (dirty \/ \E l \in Links : Tbl(r) \in satt[l])
    /\ UNCHANGED <<mschema, pkey, mseq, satt, cached, withheld, queue, hs,
                   pending, closed, hsdone, startSeq, rvars, nvars, gvars>>

\* CREATE TABLE B on the master (S2). The sessions keep their attachment
\* until the next scan.
SchemaChange ==
    /\ ~stopped /\ AllowSchema /\ mschema = 0
    /\ mschema' = 1
    /\ UNCHANGED <<md, mver, clock, pkey, dirty, lvars, rvars, nvars, gvars>>

\* One ChangesetMsg per withheld changeset per replica, in changeset order.
CSMsgs(ws, targets) ==
    LET ts == SetToSeq(targets)
        n == Len(ts)
    IN [k \in 1..(Len(ws) * n) |->
          LET w == ws[((k - 1) \div n) + 1]
              i == ts[((k - 1) % n) + 1]
          IN Msg("CS", i, FALSE, w.s, 0, {}, NoData, NoW, w.cs)]

\* Master::flush -> emit_pending (1746-1761). A changed fingerprint first
\* stashes the old session, then rescans and restarts the session on the
\* new table set (note_schema, 1739-1744); then the session is stashed and
\* every withheld changeset is sent to every replica of the link.
\* Peer::flush sends nothing until its Master has sent a DiffReady (6931).
Flush(l) ==
    /\ ~PeerLinks \/ hsdone[l]
    /\ LET schemaChanged == mschema # cached[l]
           s0 == LinkRec(l)
           s1 == IF schemaChanged THEN [StashRec(l, s0) EXCEPT !.sess = EmptySess] ELSE s0
           \* After the rescan the new session is empty; a second stash finds nothing.
           s2 == IF schemaChanged THEN s1 ELSE StashRec(l, s1)
           out == CSMsgs(s2.withheld, Served(l))
       IN /\ schemaChanged \/ s2.withheld # <<>>
          /\ CommitLink(l, [s2 EXCEPT !.withheld = <<>>])
          /\ satt' = IF schemaChanged THEN [satt EXCEPT ![l] = TablesOf(mschema)] ELSE satt
          /\ cached' = [cached EXCEPT ![l] = mschema]
          /\ SendAll(out)
    /\ UNCHANGED <<md, mver, clock, mschema, pending, hsdone, startSeq, rvars, gvars>>

\* A master process restart (S8): memory is lost; data, keys and the dirty
\* bit survive. Master::Impl::init (1778-1791) reads the sequence key.
\* Connections drop, so every replica's transport reports it (alarm).
\* Option A (dirtybump): a set dirty bit means committed rows that no
\* changeset carries; the restart advances the sequence past them so no
\* replica can take the fast path or a queue replay across them.
MasterRestart ==
    /\ ~stopped /\ restarts < MaxRestarts
    /\ restarts' = restarts + 1
    /\ LET bump == HelloPolicy = "dirtybump" /\ dirty
           base == [l \in Links |-> pkey[Key(l)]]
       IN /\ mseq' = [l \in Links |-> IF bump THEN base[l] + 1 ELSE base[l]]
          /\ startSeq' = [l \in Links |-> IF bump THEN base[l] + 1 ELSE base[l]]
          /\ pkey' = IF bump THEN [k \in Keys |-> pkey[k] + 1] ELSE pkey
          /\ dirty' = IF bump THEN FALSE ELSE dirty
    /\ sess' = [l \in Links |-> EmptySess]
    /\ satt' = [l \in Links |-> TablesOf(mschema)]
    /\ cached' = [l \in Links |-> mschema]
    /\ withheld' = [l \in Links |-> <<>>]
    /\ queue' = [l \in Links |-> <<>>]
    /\ hs' = [l \in Links |-> "Idle"]
    /\ pending' = [l \in Links |-> {}]
    /\ closed' = [l \in Links |-> {}]
    /\ hsdone' = [l \in Links |-> FALSE]
    /\ alarm' = [i \in Replicas |-> TRUE]
    /\ chan' = [i \in Replicas |-> [u \in BOOLEAN |-> <<>>]]
    /\ bag' = IF Net = "lossy" THEN bag ELSE <<>>
    /\ UNCHANGED <<md, mver, clock, mschema, rd, rver, rseq, rstate, unpaired,
                   rschema, fresh, dups, drops, reconnects, stopped, discarded>>

-----------------------------------------------------------------------------
\* Replica-initiated actions.

Mid(i) == rstate[i] \in {"DiffBuckets", "DiffRows"}

\* Replica::converge (6051-6077): any state, bucket hashes of local rows.
\* Peer has no converge(); in PeerLinks mode the only recovery is reconnect.
CanConverge(i) ==
    /\ ~PeerLinks /\ Recovery = "converge"
    /\ TotalNet < MaxNet
    /\ RoundGate = "idle" => ~InFlight(i)
    /\ RoundGate = "global" => \A j \in Replicas : ~InFlight(j)
    /\ RoundGate = "mid" => \A j \in Replicas : ~Mid(j)
    /\ stopped => ~InFlight(i)

Converge(i) ==
    /\ CanConverge(i)
    /\ rstate' = [rstate EXCEPT ![i] = "DiffBuckets"]
    /\ fresh' = [fresh EXCEPT ![i] = TRUE]
    /\ SendAll(<<Msg("BH", i, TRUE, rseq[i], rschema[i], {},
                     [r \in Rows |-> IF HasTable(i, r) THEN rd[i][r] ELSE 0], NoW, NoCS)>>)
    /\ UNCHANGED <<mvars, lvars, rd, rver, rseq, unpaired, rschema, alarm, gvars>>

\* Reconnect: the caller resets the replica (Replica::reset, 6429-6458) on a
\* new connection and sends hello (6037-6049). A Peer reconnect recreates the
\* link's Master too (Peer::reset + start; the server builds a new Peer) and
\* both hellos carry last_seq = -1 (6772, 6788, 6840, 6918).
CanReconnect(i) ==
    /\ TotalNet < MaxNet
    /\ IF stopped THEN (Recovery = "hello" \/ PeerLinks) /\ (rstate[i] # "Live" \/ alarm[i])
                       /\ ~InFlight(i)
       ELSE reconnects < MaxReconnects

Reconnect(i) ==
    /\ CanReconnect(i)
    /\ reconnects' = IF stopped THEN reconnects ELSE reconnects + 1
    /\ rstate' = [rstate EXCEPT ![i] = "Handshake"]
    /\ unpaired' = [unpaired EXCEPT ![i] = 0]
    /\ alarm' = [alarm EXCEPT ![i] = FALSE]
    /\ fresh' = [fresh EXCEPT ![i] = FALSE]
    /\ LET hello == Msg("HelloR", i, TRUE, IF PeerLinks THEN -1 ELSE rseq[i],
                        rschema[i], {}, NoData, NoW, NoCS)
       IN /\ chan' = [chan EXCEPT ![i] = [u \in BOOLEAN |->
                         IF u /\ ~UseBag(hello) THEN <<hello>> ELSE <<>>]]
          /\ bag' = LET kept == IF Net = "lossy" THEN bag ELSE SelectSeq(bag, LAMBDA m : m.i # i)
                    IN IF UseBag(hello) THEN Append(kept, hello) ELSE kept
    \* Peer: a fresh Master for this link reads its persisted key.
    /\ IF PeerLinks
       THEN LET l == L(i) IN
            /\ mseq' = [mseq EXCEPT ![l] = pkey[Key(l)]]
            /\ sess' = [sess EXCEPT ![l] = EmptySess]
            /\ withheld' = [withheld EXCEPT ![l] = <<>>]
            /\ queue' = [queue EXCEPT ![l] = <<>>]
            /\ hs' = [hs EXCEPT ![l] = "Idle"]
            /\ pending' = [pending EXCEPT ![l] = {}]
            /\ closed' = [closed EXCEPT ![l] = {}]
            /\ hsdone' = [hsdone EXCEPT ![l] = FALSE]
            /\ startSeq' = [startSeq EXCEPT ![l] = pkey[Key(l)]]
       ELSE UNCHANGED <<mseq, sess, withheld, queue, hs, pending, closed, hsdone, startSeq>>
    /\ UNCHANGED <<mvars, satt, cached, rd, rver, rseq, rschema, dups, drops, restarts,
                   stopped, discarded>>

-----------------------------------------------------------------------------
\* Master message handlers (link l, replica i).

\* Master::Impl::handle_hello (1861-1933).
MasterHello(l, m, c0, b0) ==
    LET i == m.i
        s0 == LinkRec(l)
        q == queue[l]
        fast == /\ \/ HelloPolicy \in {"actual", "dirtybump"}
                   \/ HelloPolicy = "dirtyhello" /\ ~dirty
                   \/ HelloPolicy = "restartdiff" /\ m.s > startSeq[l]
                /\ m.s > 0 /\ m.s = mseq[l]
        replayable == /\ HelloPolicy # "nofastnoreplay"
                      /\ HelloPolicy = "dirtyhello" => ~dirty
                      /\ HelloPolicy = "restartdiff" => m.s > startSeq[l]
                      /\ m.s > 0 /\ q # <<>> /\ m.s >= q[1].s - 1
                      /\ \E k \in 1..Len(q) : q[k].s > m.s
        replay == [k \in 1..Len(SelectSeq(q, LAMBDA c : c.s > m.s)) |->
                     LET c == SelectSeq(q, LAMBDA c : c.s > m.s)[k]
                     IN Msg("CS", i, FALSE, c.s, 0, {}, NoData, NoW, c.cs)]
    IN IF m.sv # mschema
       THEN /\ SendFrom(c0, b0, <<Msg("Err", i, FALSE, 0, mschema, {"Schema"}, NoData, NoW, NoCS)>>)
            /\ UNCHANGED <<mseq, sess, closed, queue, withheld, hs, pkey, dirty>>
       ELSE IF fast
       THEN /\ CommitLink(l, [s0 EXCEPT !.hs = "Live"])
            /\ SendFrom(c0, b0, <<Msg("HelloM", i, FALSE, mseq[l], mschema, {}, NoData, NoW, NoCS)>>)
       ELSE IF replayable
       THEN /\ CommitLink(l, [s0 EXCEPT !.hs = "Live"])
            /\ SendFrom(c0, b0, <<Msg("HelloM", i, FALSE, m.s, mschema, {}, NoData, NoW, NoCS)>> \o replay)
       ELSE /\ CommitLink(l, [s0 EXCEPT !.hs = "WaitB"])
            /\ SendFrom(c0, b0, <<Msg("HelloM", i, FALSE, -1, mschema, {}, NoData, NoW, NoCS)>>)

\* Master::Impl::handle_bucket_hashes (1935-2123).
MasterBuckets(l, m, c0, b0) ==
    LET i == m.i
        s0 == LinkRec(l)
        q == queue[l]
        replay == [k \in 1..Len(SelectSeq(q, LAMBDA c : c.s > m.s)) |->
                     LET c == SelectSeq(q, LAMBDA c : c.s > m.s)[k]
                     IN Msg("CS", i, FALSE, c.s, 0, {}, NoData, NoW, c.cs)]
        replayable == /\ ~FixNoReplayInConverge
                      /\ HelloPolicy = "restartdiff" => m.s > startSeq[l]
                      /\ HelloPolicy = "dirtyhello" => ~dirty
                      /\ m.s > 0 /\ m.s < mseq[l] /\ q # <<>> /\ m.s >= q[1].s - 1
                      /\ Len(replay) > 0
        differ == {r \in Rows : md[r] # m.d[r]}
        sAll == IF Exclusive THEN [s0 EXCEPT !.sess = EmptySess] ELSE StashRec(l, s0)
    IN /\ pending' = [pending EXCEPT ![l] = IF m.sv = mschema /\ ~replayable /\ differ # {}
                                            THEN differ ELSE {}]
       /\ IF m.sv # mschema
          THEN /\ SendFrom(c0, b0, <<Msg("Err", i, FALSE, 0, mschema, {"Schema"}, NoData, NoW, NoCS)>>)
               /\ UNCHANGED <<mseq, sess, closed, queue, withheld, hs, pkey, dirty, hsdone>>
          ELSE IF replayable
          THEN /\ CommitLink(l, [s0 EXCEPT !.hs = "Live"])
               /\ SendFrom(c0, b0, <<Msg("NB", i, FALSE, 0, 0, {}, NoData, NoW, NoCS),
                            Msg("DR", i, FALSE, m.s, 0, {}, NoData, NoClaim, NoCS)>> \o replay)
               /\ hsdone' = [hsdone EXCEPT ![l] = TRUE]
          ELSE IF differ = {}
          THEN /\ CommitLink(l, [sAll EXCEPT !.hs = "Live"])
               /\ SendFrom(c0, b0, <<Msg("NB", i, FALSE, 0, 0, {}, NoData, NoW, NoCS),
                            Msg("DR", i, FALSE, sAll.seq, 0, {}, NoData, mver, NoCS)>>)
               /\ hsdone' = [hsdone EXCEPT ![l] = TRUE]
          ELSE /\ CommitLink(l, [s0 EXCEPT !.hs = "WaitR", !.closed = {}])
               /\ SendFrom(c0, b0, <<Msg("NB", i, FALSE, 0, 0, differ, NoData, NoW, NoCS)>>)
               /\ UNCHANGED hsdone

\* Master::Impl::handle_row_hashes (2125-2279). m.rs is the set of rows the
\* RowHashes covers and m.d their values; a pending row the message does not
\* cover counts as absent on the replica.
MasterRows(l, m, c0, b0) ==
    LET i == m.i
        s0 == LinkRec(l)
        theirs(r) == IF r \in m.rs THEN m.d[r] ELSE 0
        changed == {r \in pending[l] : md[r] # theirs(r)}
        touched == SessRows(l) \cup closed[l]
        rows == changed \cup touched
        \* closed_during_diff is cleared (2238) before the stash (2251), which
        \* runs while hs is still WaitRowHashes.
        sAfter == IF Exclusive THEN [s0 EXCEPT !.sess = EmptySess, !.closed = {}]
                  ELSE StashRec(l, [s0 EXCEPT !.closed = {}])
        dd == [r \in Rows |-> IF r \in rows THEN md[r] ELSE NoV]
    IN IF FixRowGuard /\ pending[l] # {} /\ m.rs # pending[l]
       THEN /\ SendFrom(c0, b0, <<>>)
            /\ UNCHANGED <<mseq, sess, closed, queue, withheld, hs, pkey, dirty, pending, hsdone>>
       ELSE IF pending[l] = {}
       THEN /\ SendFrom(c0, b0, <<Msg("Err", i, FALSE, 0, 0, {"InvalidState"}, NoData, NoW, NoCS)>>)
            /\ UNCHANGED <<mseq, sess, closed, queue, withheld, hs, pkey, dirty, pending, hsdone>>
       ELSE /\ CommitLink(l, [sAfter EXCEPT !.hs = "Live"])
            /\ pending' = [pending EXCEPT ![l] = {}]
            /\ hsdone' = [hsdone EXCEPT ![l] = TRUE]
            /\ SendFrom(c0, b0, <<Msg("DR", i, FALSE, sAfter.seq, 0, rows, dd, mver, NoCS)>>)

\* Any other message from a replica (an ErrorMsg the transport forwarded)
\* is answered with ErrorMsg(InvalidState) (2373-2376).
MasterOther(l, m, c0, b0) ==
    /\ SendFrom(c0, b0, IF FixEcho THEN <<>>
                        ELSE <<Msg("Err", m.i, FALSE, 0, 0, {"InvalidState"}, NoData, NoW, NoCS)>>)
    /\ UNCHANGED <<mseq, sess, closed, queue, withheld, hs, pkey, dirty, pending, hsdone>>

MasterReceive(m, c0, b0) ==
    LET l == L(m.i) IN
    /\ CASE m.ty = "HelloR" -> MasterHello(l, m, c0, b0) /\ UNCHANGED <<pending, hsdone>>
         [] m.ty = "BH" -> MasterBuckets(l, m, c0, b0)
         [] m.ty = "RH" -> MasterRows(l, m, c0, b0)
         [] OTHER -> MasterOther(l, m, c0, b0)
    /\ UNCHANGED <<md, mver, clock, mschema, satt, cached, startSeq, rvars, gvars>>

-----------------------------------------------------------------------------
\* Replica message handlers (replica i). Each sets the replica variables and
\* the messages it returns; "out" goes to the master unless it is an
\* ErrorMsg the transport does not forward.

Fwd(ms) == SelectSeq(ms, LAMBDA m : m.ty # "Err" \/ ForwardErrors)
ErrUp(i) == Msg("Err", i, TRUE, 0, 0, {"InvalidState"}, NoData, NoW, NoCS)

\* Replica::Impl::handle_hello_from_master (5719-5754). A Peer patches the
\* master's hello to last_seq = -1 before its Replica sees it (6840).
ReplicaHello(i, m, c0, b0) ==
    LET s == IF PeerLinks THEN -1 ELSE m.s IN
    IF rstate[i] # "Handshake"
    THEN /\ rstate' = [rstate EXCEPT ![i] = "Error"]
         /\ SendFrom(c0, b0, Fwd(<<ErrUp(i)>>))
         /\ UNCHANGED <<rd, rver, rseq, unpaired, rschema, alarm, fresh>>
    ELSE IF s > 0 /\ s = rseq[i]
    THEN /\ rstate' = [rstate EXCEPT ![i] = "Live"]
         /\ SendFrom(c0, b0, <<>>)
         /\ UNCHANGED <<rd, rver, rseq, unpaired, rschema, alarm, fresh>>
    ELSE /\ rstate' = [rstate EXCEPT ![i] = "DiffBuckets"]
         /\ fresh' = [fresh EXCEPT ![i] = TRUE]
         /\ SendFrom(c0, b0, <<Msg("BH", i, TRUE, rseq[i], rschema[i], {},
                          [r \in Rows |-> IF HasTable(i, r) THEN rd[i][r] ELSE 0], NoW, NoCS)>>)
         /\ UNCHANGED <<rd, rver, rseq, unpaired, rschema, alarm>>

\* Replica::Impl::handle_need_buckets (5756-5839).
ReplicaNeed(i, m, c0, b0) ==
    IF m.rs = {} /\ (unpaired[i] > 0 \/ (FixEmptyNeed /\ rstate[i] = "Live"))
    THEN /\ unpaired' = [unpaired EXCEPT ![i] = IF @ > 0 THEN @ - 1 ELSE 0]
         /\ SendFrom(c0, b0, <<>>)
         /\ UNCHANGED <<rd, rver, rseq, rstate, rschema, alarm, fresh>>
    ELSE IF rstate[i] \notin {"DiffBuckets", "Live"}
    THEN /\ rstate' = [rstate EXCEPT ![i] = "Error"]
         /\ SendFrom(c0, b0, Fwd(<<ErrUp(i)>>))
         /\ UNCHANGED <<rd, rver, rseq, unpaired, rschema, alarm, fresh>>
    ELSE /\ rstate' = [rstate EXCEPT ![i] = "DiffRows"]
         /\ SendFrom(c0, b0, IF m.rs = {} THEN <<>>
                    ELSE <<Msg("RH", i, TRUE, 0, 0, m.rs,
                               [r \in Rows |-> IF r \in m.rs /\ HasTable(i, r)
                                               THEN rd[i][r] ELSE NoV], NoW, NoCS)>>)
         /\ UNCHANGED <<rd, rver, rseq, unpaired, rschema, alarm, fresh>>

\* Replica::Impl::handle_diff_ready (5841-6010). Rows of a table the replica
\* does not have are skipped by the patchset apply; a delete there is a
\* ProtocolError (5873-5883). StalePolicy "adopt" and "error" are the T52
\* alternatives; "ignore" is the code.
ReplicaDiff(i, m, c0, b0) ==
    LET stale == m.s < rseq[i]
        badDelete == \E r \in m.rs : (m.d[r] = 0 \/ FixMissingTable) /\ ~HasTable(i, r)
        newRd == [r \in Rows |-> IF r \in m.rs /\ HasTable(i, r) THEN m.d[r] ELSE rd[i][r]]
        newVer == [r \in Rows |-> IF HasTable(i, r) /\ m.w[r] # NoV THEN m.w[r] ELSE rver[i][r]]
        apply ==
            /\ rd' = [rd EXCEPT ![i] = newRd]
            /\ rver' = [rver EXCEPT ![i] = newVer]
            /\ rseq' = [rseq EXCEPT ![i] = m.s]
            /\ rstate' = [rstate EXCEPT ![i] = "Live"]
            /\ unpaired' = [unpaired EXCEPT ![i] =
                  IF rstate[i] \in {"DiffBuckets", "Live"} THEN Min2(@ + 1, MaxUnpaired) ELSE @]
            /\ fresh' = [fresh EXCEPT ![i] = FALSE]
            /\ SendFrom(c0, b0, <<>>)
            /\ UNCHANGED <<rschema, alarm>>
    IN IF FixDiffGuard /\ ~fresh[i] /\ ~stale
       THEN /\ SendFrom(c0, b0, <<>>)
            /\ UNCHANGED <<rd, rver, rseq, rstate, unpaired, rschema, alarm, fresh>>
       ELSE IF stale /\ ~(StalePolicy # "ignore" /\ Mid(i))
       THEN /\ unpaired' = [unpaired EXCEPT ![i] =
                  IF rstate[i] = "Live" THEN Min2(@ + 1, MaxUnpaired) ELSE @]
            /\ SendFrom(c0, b0, <<>>)
            /\ UNCHANGED <<rd, rver, rseq, rstate, rschema, alarm, fresh>>
       ELSE IF stale /\ StalePolicy = "error"
       THEN /\ rstate' = [rstate EXCEPT ![i] = "Error"]
            /\ alarm' = [alarm EXCEPT ![i] = TRUE]
            /\ SendFrom(c0, b0, <<>>)
            /\ UNCHANGED <<rd, rver, rseq, unpaired, rschema, fresh>>
       ELSE IF rstate[i] \notin {"DiffRows", "DiffBuckets", "Live"}
       THEN /\ rstate' = [rstate EXCEPT ![i] = "Error"]
            /\ SendFrom(c0, b0, Fwd(<<ErrUp(i)>>))
            /\ UNCHANGED <<rd, rver, rseq, unpaired, rschema, alarm, fresh>>
       ELSE IF badDelete
       THEN /\ alarm' = [alarm EXCEPT ![i] = TRUE]          \* exception to the caller
            /\ SendFrom(c0, b0, <<>>)
            /\ UNCHANGED <<rd, rver, rseq, rstate, unpaired, rschema, fresh>>
       ELSE apply

\* ChangesetMsg (6139-6151) and Replica::Impl::apply_changeset (5641-5717).
\* An exception (gap, abort, or a raised duplicate) leaves state and rows
\* as they were and reaches the caller (alarm).
ReplicaChangeset(i, m, c0, b0) ==
    IF rstate[i] # "Live"
    THEN /\ SendFrom(c0, b0, Fwd(<<ErrUp(i)>>))
         /\ UNCHANGED <<rd, rver, rseq, rstate, unpaired, rschema, alarm, fresh>>
    ELSE IF m.s <= rseq[i]
    THEN /\ alarm' = [alarm EXCEPT ![i] = IF DupPolicy = "raise" THEN TRUE ELSE @]
         /\ SendFrom(c0, b0, <<>>)
         /\ UNCHANGED <<rd, rver, rseq, rstate, unpaired, rschema, fresh>>
    ELSE IF m.s # rseq[i] + 1 \/ Aborts(i, m.cs)
            \/ (FixMissingTable /\ \E r \in Rows : m.cs[r].o # NoV /\ ~HasTable(i, r))
    THEN /\ alarm' = [alarm EXCEPT ![i] = TRUE]
         /\ SendFrom(c0, b0, <<>>)
         /\ UNCHANGED <<rd, rver, rseq, rstate, unpaired, rschema, fresh>>
    ELSE /\ rd' = [rd EXCEPT ![i] = AppliedRd(i, m.cs)]
         /\ rver' = [rver EXCEPT ![i] = AppliedVer(i, m.cs)]
         /\ rseq' = [rseq EXCEPT ![i] = m.s]
         /\ fresh' = [fresh EXCEPT ![i] = FALSE]
         /\ SendFrom(c0, b0, <<>>)
         /\ UNCHANGED <<rstate, unpaired, rschema, alarm>>

\* ErrorMsg from the master (6153-6180): a schema mismatch auto-migrates
\* (sqlift) and returns to Init; anything else latches Error.
ReplicaError(i, m, c0, b0) ==
    /\ IF "Schema" \in m.rs
       THEN /\ rschema' = [rschema EXCEPT ![i] = m.sv]
            /\ rstate' = [rstate EXCEPT ![i] = "Init"]
       ELSE /\ rstate' = [rstate EXCEPT ![i] = "Error"]
            /\ UNCHANGED rschema
    /\ SendFrom(c0, b0, <<>>)
    /\ UNCHANGED <<rd, rver, rseq, unpaired, alarm, fresh>>


ReplicaReceive(m, c0, b0) ==
    LET i == m.i IN
    /\ discarded' = (discarded \/ (m.ty = "CS" /\ rstate[i] = "Live" /\ m.s <= rseq[i]
                                   /\ DupPolicy = "ignore" /\ Changes(i, m.cs)))
    /\ CASE m.ty = "HelloM" -> ReplicaHello(i, m, c0, b0)
         [] m.ty = "NB" -> ReplicaNeed(i, m, c0, b0)
         [] m.ty = "DR" -> ReplicaDiff(i, m, c0, b0)
         [] m.ty = "CS" -> ReplicaChangeset(i, m, c0, b0)
         [] m.ty = "Err" -> ReplicaError(i, m, c0, b0)
    /\ UNCHANGED <<mvars, lvars, dups, drops, restarts, reconnects, stopped>>

\* Deliver message m, taken out of the network leaving (c0, b0).
Receive(m, c0, b0) ==
    IF m.up THEN MasterReceive(m, c0, b0) ELSE ReplicaReceive(m, c0, b0)

-----------------------------------------------------------------------------
\* Delivery and network faults.

DeliverChan(i, u) ==
    /\ chan[i][u] # <<>>
    /\ Receive(Head(chan[i][u]), [chan EXCEPT ![i][u] = Tail(chan[i][u])], bag)

DeliverBag(k) ==
    /\ k \in 1..Len(bag)
    /\ Receive(bag[k], chan, Remove(bag, k))

\* Best-effort duplication and loss: only messages in the bag.
Duplicate(k) ==
    /\ ~stopped /\ dups < MaxDup /\ TotalNet < MaxNet
    /\ k \in 1..Len(bag)
    /\ bag' = Append(bag, bag[k])
    /\ dups' = dups + 1
    /\ UNCHANGED <<mvars, lvars, rvars, chan, drops, restarts, reconnects, stopped, discarded>>

Drop(k) ==
    /\ ~stopped /\ drops < MaxDrop
    /\ k \in 1..Len(bag)
    /\ bag' = Remove(bag, k)
    /\ drops' = drops + 1
    /\ UNCHANGED <<mvars, lvars, rvars, chan, dups, restarts, reconnects, stopped, discarded>>

\* No more writes, schema changes, restarts or faults from here on.
Stop ==
    /\ ~stopped
    /\ stopped' = TRUE
    /\ UNCHANGED <<mvars, lvars, rvars, nvars, dups, drops, restarts, reconnects, discarded>>

Next ==
    \/ Write \/ SchemaChange \/ MasterRestart \/ Stop
    \/ \E l \in Links : Flush(l)
    \/ \E i \in Replicas : Converge(i) \/ Reconnect(i)
    \/ \E i \in Replicas, u \in BOOLEAN : DeliverChan(i, u)
    \/ \E k \in 1..Len(bag) : DeliverBag(k) \/ Duplicate(k) \/ Drop(k)

\* Recovery after the stop is what the caller's policy does (Recovery).
RecoverConverge(i) == stopped /\ Converge(i)
RecoverReconnect(i) == stopped /\ Reconnect(i)

Spec == Init /\ [][Next]_vars

FairSpec ==
    /\ Spec
    /\ WF_vars(Stop)
    /\ \A l \in Links : WF_vars(Flush(l))
    /\ \A i \in Replicas, u \in BOOLEAN : WF_vars(DeliverChan(i, u))
    /\ WF_vars(DeliverBag(1))
    /\ \A i \in Replicas : WF_vars(RecoverConverge(i)) /\ WF_vars(RecoverReconnect(i))

-----------------------------------------------------------------------------
\* Properties.

TypeOK ==
    /\ md \in [Rows -> Vals] /\ mver \in [Rows -> Vals] /\ clock \in Vals
    /\ rd \in [Replicas -> [Rows -> Vals]]
    /\ rstate \in [Replicas -> {"Init", "Handshake", "DiffBuckets", "DiffRows", "Live", "Error"}]
    /\ hs \in [Links -> {"Idle", "WaitB", "WaitR", "Live"}]

Synced(i) == rd[i] = md /\ rschema[i] = mschema /\ rseq[i] = mseq[L(i)]

\* Safety 1. A replica that is Live at its master's sequence, with nothing in
\* flight to or from it, nothing unflushed or withheld at the master, and no
\* broken connection reported to its caller (alarm), holds exactly the
\* master's rows. The hello fast path (1895, 5735) and the
\* duplicate skip (5644) rely on this.
QuiescentLiveIsExact ==
    \A i \in Replicas :
        (/\ rstate[i] = "Live" /\ ~alarm[i] /\ rseq[i] = mseq[L(i)] /\ rschema[i] = mschema
         /\ ~InFlight(i) /\ SessRows(L(i)) = {} /\ withheld[L(i)] = <<>>
         /\ mschema = cached[L(i)])
        => rd[i] = md

\* Safety 2. No changeset with rows the replica does not hold is dropped as
\* a duplicate (T54 acceptance; 5644).
NoSilentDiscard == ~discarded

\* Safety 3-5 (action properties). Sequence numbers never go backwards; a
\* replica's row never returns to an older version of itself.
ReplicaSeqMonotone == [][\A i \in Replicas : rseq'[i] >= rseq[i]]_vars
MasterSeqMonotone == [][\A l \in Links : mseq'[l] >= mseq[l]]_vars
\* Only a change of the row's value counts: a DiffReady may restate the
\* version of a row it does not change (an insert and a delete in between
\* move mver without moving the value).
RowVersionMonotone == [][\A i \in Replicas, r \in Rows :
                          rd'[i][r] # rd[i][r] => rver'[i][r] >= rver[i][r]]_vars

\* Liveness. Once writes, restarts and faults stop, every replica ends with
\* the master's rows, schema and sequence, and is Live infinitely often.
Convergence == <>[](\A i \in Replicas : Synced(i))
LiveAgain == \A i \in Replicas : []<>(rstate[i] = "Live")

=============================================================================
