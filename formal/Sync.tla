---- MODULE Sync ----
(*****************************************************************************
 One master and several replicas converging over a network that loses,
 duplicates and reorders messages, while effects fail, processes restart
 and another connection writes to the master's database.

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
              rows asked about, plus every row written since the buckets
              were compared that is not now as it was then.
   Partial    A master may answer with any non-empty strict part of a diff
              that has at least two entries (diff_chunk_bytes).
   Master     Fan-out mode (exclusive_replica = false): completing a diff
              closes the capture session as the next changeset.
   Network    A set of messages. Delivering removes a message or, as the
              adversary, leaves a copy behind; the adversary may also drop
              one. Reordering is free, between any two messages: more than
              a transport that keeps Delivery::Reliable messages in order
              would do. Under the constant Ordered the network is that
              transport instead: what the master sends a replica reaches it
              in the order sent, except NeedBuckets (Delivery::BestEffort),
              which still arrives whenever it likes.
   Held       A replica keeps at most MaxHeld early changesets, as the code
              keeps kMaxHeldChangesets, sheds the highest when one more
              arrives (Hold) and remembers the highest sequence it shed
              (r_shed). Where the bound can bite, no replica catches up
              against free reordering with a fixed number of rounds: a
              bounded buffer needs as many retries as the transport has
              ways to reorder. So the liveness runs under free reordering
              set MaxHeld where it cannot bite (as many as there are
              writes), and the run where it does is under Ordered
              (SyncLiveOrdered.cfg), the transport the header documents.
              The safety runs let it bite under free reordering, and there
              a replica that has shed must still not sit Live behind the
              master with nothing to tell it so (LiveKnowsItIsBehind).

 What the adversary may do besides, each bounded by a constant:

   Faults     An apply on the replica is refused or fails; a diff build on
              the master throws.
   Reset      reset() at any moment.
   Crash      The replica process restarts on its database.
   Restart    The master process restarts on its database, losing what the
              capture session had recorded, the replay queue and its rounds.
   Foreign    Another connection commits to the master's database.
   Ddl        A table is dropped and made again on a replica, and its rows
              go with it. The replica looks before it does anything else, so
              the change and the look are one action here. (Between the two
              state() still says Live, which nothing here can see.)
   Miss       A replica is not connected when the master broadcasts.
   Schema     The master's schema changes. A replica adopts it or refuses
              (the constant Adopt), and one that applies rows read under
              another schema takes any part of them and reports success.

 Not modelled: the hello handshake (converge() is the documented path, and
 hello assumes an ordered channel, which this network is not), protocol 7,
 on_schema_mismatch on either side, a migration that fails, a failure
 while applying a held changeset, a failure to clear the tables after a
 failed diff, an untracked table in a diff build, AckMsg, exclusive_replica,
 scopes, and the Postgres engine.
 *****************************************************************************)

EXTENDS ReplicaMachine, MasterMachine, FiniteSets, TLC

CONSTANTS
    Replicas,      \* replica identities
    Rows,          \* row ids
    MaxWrites,     \* master writes before it stops
    MaxRounds,     \* diff rounds each replica may start
    MaxDups,       \* duplicate deliveries the adversary may make
    MaxLosses,     \* messages the adversary may drop
    MaxFaults,     \* effects the adversary may make fail or be refused
    MaxResets,     \* reset() calls, over all replicas
    MaxCrashes,    \* replica process restarts, over all replicas
    MaxRestarts,   \* master process restarts
    MaxMisses,     \* broadcasts a replica is not sent (it was not connected)
    MaxForeign,    \* commits by another connection to the master's database
    MaxDdl,        \* schema changes on a replica that take its rows, over all
    MaxSchema,     \* changes of the master's schema
    Adopt,         \* TRUE: replicas migrate to the master's schema
                   \* (SchemaPolicy::Adopt). FALSE: they refuse a mismatch.
    QueueLen,      \* changesets the master's replay queue retains
    MaxHeld,       \* early changesets a replica keeps (kMaxHeldChangesets)
    Ordered,       \* TRUE: what the master sends a replica arrives in the
                   \* order sent (Delivery::Reliable on a stream). FALSE:
                   \* in any order.
    ConvergeWhen,  \* when the application calls converge(): see Converge
    StartEmpty     \* TRUE: replicas start with no rows. FALSE: with any rows.

VARIABLES
    m_rows,        \* the master's table
    m_seq,         \* the master's sequence (stored in the database)
    m_session,     \* rows the capture session has recorded since it restarted
    m_fresh,       \* those among them that were not there when first written
    m_hist,        \* m_hist[s]: the master's table when sequence s was closed
    m_cs,          \* m_cs[s]: the changeset that is sequence s
    m_withheld,    \* sequences closed at a diff and not yet broadcast
    m_rounds,      \* per round id: the Master machine's state and its data
    m_writes,      \* writes done
    m_qfloor,      \* the replay queue holds nothing at or below this sequence
    m_untrusted,   \* a replica at or below this sequence is made to diff
    m_unnoticed,   \* another connection has committed since the last flush
    m_reopened,    \* the master has restarted and not flushed since
    m_escaped,     \* rows that changed with no changeset, since the last mark
    m_escaped_ever, \* rows that ever did
    m_schema,      \* the master's schema, as a version number
    m_cached,      \* the schema as of the master's last flush
    m_ord,         \* per replica: ordered messages sent to it (Ordered only)
    r_state, r_vars,   \* per replica: the Replica machine's state and vars
    r_rows,        \* per replica: its table
    r_used,        \* per replica: rounds started
    r_held,        \* per replica: changesets held until it is Live
    r_shed,        \* per replica: the highest sequence shed from r_held
                   \* since it was last dropped, or 0
    r_alarm,       \* per replica: since its last converge(), a call threw
                   \* or its link dropped
    r_schema,      \* per replica: its schema
    net,           \* messages in flight
    adv            \* what the adversary has spent, by kind

mvars == <<m_rows, m_seq, m_session, m_fresh, m_hist, m_cs, m_withheld, m_rounds,
           m_writes, m_qfloor, m_untrusted, m_unnoticed, m_reopened, m_escaped,
           m_escaped_ever, m_schema, m_cached, m_ord>>
rvars == <<r_state, r_vars, r_rows, r_used, r_held, r_shed, r_alarm, r_schema>>
vars == <<mvars, rvars, net, adv>>

MasterId == "master"

\* Round ids are positive integers, unique across replicas: 0 means none.
RoundBase == CHOOSE f \in [Replicas -> 1..Cardinality(Replicas)] :
                 \A a, b \in Replicas : a /= b => f[a] /= f[b]
RoundId(r, n) == RoundBase[r] * 100 + n
AllRounds == {RoundId(r, n) : r \in Replicas, n \in 1..MaxRounds}

\* A round: the Master machine's state for it, the rows it asked about
\* (need), and its own capture session, begun when its buckets were
\* compared: the rows written since (seen) and, among them, those that
\* were not there when first written (fresh). And the schema its buckets
\* were compared under.
IdleRound == [state |-> MasterInitialState, vars |-> MasterInitialVars,
              need |-> {}, seen |-> {}, fresh |-> {}, schema |-> 0]

Has(cmds, c) == \E i \in DOMAIN cmds : cmds[i] = c

Max(a, b) == IF a > b THEN a ELSE b

Spend(kind) == adv' = [adv EXCEPT ![kind] = @ + 1]

----
\* Messages.

\* A message that carries rows also says which schema they were read
\* under, and a BucketHashes which schema its replica has.
BucketsMsg(r, round, seq, rows, schema) ==
    [type |-> "BucketHashes", to |-> MasterId, from |-> r, round |-> round,
     seq |-> seq, rows |-> rows, schema |-> schema]
NeedMsg(r, round, need) ==
    [type |-> "NeedBuckets", to |-> r, round |-> round, need |-> need]
RowsMsg(r, round, asked, rows) ==
    [type |-> "RowHashes", to |-> MasterId, from |-> r, round |-> round,
     asked |-> asked, rows |-> rows]
DiffMsg(r, round, seq, adds, dels, partial) ==
    [type |-> "DiffReady", to |-> r, round |-> round, seq |-> seq,
     adds |-> adds, dels |-> dels, partial |-> partial, schema |-> m_schema]
ChangesetMsg(r, seq, cs) ==
    [type |-> "Changeset", to |-> r, seq |-> seq,
     adds |-> cs[seq].adds, dels |-> cs[seq].dels, schema |-> cs[seq].schema]
ErrorToMaster(r) == [type |-> "Error", to |-> MasterId, from |-> r]
\* code: "fatal" (a refusal), "resync" (ErrorCode::ResyncNeeded), or
\* "schema" (SchemaMismatch, carrying the master's schema).
ErrorToReplica(r, round, code) ==
    [type |-> "Error", to |-> r, round |-> round, code |-> code,
     schema |-> IF code = "schema" THEN m_schema ELSE 0]

\* The order of what the master sends one replica. Under Ordered each
\* message of a batch takes the next number on that replica's link, and a
\* replica is given the lowest-numbered message first (ReplicaRecv). A
\* NeedBuckets is BestEffort: it takes no number and arrives whenever it
\* likes. Without Ordered nothing is numbered.
Stamped(r, batch) ==
    {IF Ordered THEN batch[i] @@ [ord |-> m_ord[r] + i] ELSE batch[i] :
        i \in DOMAIN batch}
Sent(r, batch) == IF Ordered THEN m_ord[r] + Len(batch) ELSE m_ord[r]

\* A set of sequence numbers, lowest first.
Ascending(S) ==
    CHOOSE f \in [1..Cardinality(S) -> S] :
        \A i, j \in 1..Cardinality(S) : i < j => f[i] < f[j]
Changesets(r, seqs, cs) ==
    [i \in 1..Cardinality(seqs) |-> ChangesetMsg(r, Ascending(seqs)[i], cs)]

\* Its turn has come: nothing the master sent this replica earlier is
\* still on the way.
InTurn(m) ==
    IF ~Ordered \/ m.type = "NeedBuckets" THEN TRUE
    ELSE \A n \in net :
             IF n.to = m.to /\ n.type /= "NeedBuckets" THEN n.ord >= m.ord ELSE TRUE

\* A held changeset is the message that carried it, without its place on
\* the link.
HeldOf(m) == [type |-> "Held", to |-> m.to, seq |-> m.seq, adds |-> m.adds,
              dels |-> m.dels, schema |-> m.schema]

\* hold_changeset: the replica keeps the changeset until it is Live. It
\* has room for MaxHeld. When one more arrives it sheds the highest: the
\* lowest are the ones it can apply next, and a higher one is found again
\* by the gap it leaves (Gemini review, 2026-12-14: refusing the arrival
\* instead kept a buffer of changesets past a gap and refused the one that
\* filled it, round after round).
SheddingHighest == TRUE
Highest(all) == CHOOSE h \in all : \A o \in all : o.seq <= h.seq
Full(all) == Cardinality({h.seq : h \in all}) > MaxHeld
Hold(held, m) ==
    LET all == held \cup {HeldOf(m)}
    IN IF ~Full(all) THEN all
       ELSE IF SheddingHighest THEN all \ {Highest(all)}
       ELSE held

\* What the replica remembers of what it shed: the highest sequence. The
\* next round answers for it, and so does a diff that reaches it. A
\* replica that goes Live below it has neither, and against free
\* reordering nothing else brings the changeset back (Astra review,
\* 2026-12-14: 65 changesets delivered in reverse ahead of their diff left
\* the replica Live one short of a master that had stopped writing).
RemembersShed == TRUE
Shed(held, mark, m) ==
    LET all == held \cup {HeldOf(m)}
    IN IF Full(all) /\ SheddingHighest /\ RemembersShed
       THEN Max(mark, Highest(all).seq) ELSE mark

----
\* The master's capture session. It remembers, for each row written
\* through the master's connection, whether the row was there before the
\* first such write. Closing it (stash_session in the C++) reads the table
\* as it stands and makes the next changeset of the net change: a row that
\* was not there and is, is written; one that was and is not, is deleted;
\* one back as it started is left out. A session with no net change is not
\* closed, and keeps what it recorded.

SessionAdds == {x \in m_fresh : x \in m_rows}
SessionDels == {x \in m_session \ m_fresh : x \notin m_rows}
Closing == SessionAdds \cup SessionDels /= {}
SeqAfterClose == IF Closing THEN m_seq + 1 ELSE m_seq
HistAfterClose == IF Closing THEN m_hist @@ ((m_seq + 1) :> m_rows) ELSE m_hist
CsAfterClose ==
    IF Closing
    THEN m_cs @@ ((m_seq + 1) :> [adds |-> SessionAdds, dels |-> SessionDels,
                                  schema |-> m_schema])
    ELSE m_cs
WithheldAfterClose == IF Closing THEN m_withheld \cup {m_seq + 1} ELSE m_withheld
SessionAfterClose == IF Closing THEN {} ELSE m_session
FreshAfterClose == IF Closing THEN {} ELSE m_fresh

CloseSession(rounds) ==
    /\ m_seq' = SeqAfterClose
    /\ m_hist' = HistAfterClose
    /\ m_cs' = CsAfterClose
    /\ m_withheld' = WithheldAfterClose
    /\ m_session' = SessionAfterClose
    /\ m_fresh' = FreshAfterClose
    /\ m_rounds' = rounds

KeepSession(rounds) ==
    /\ m_rounds' = rounds
    /\ UNCHANGED <<m_seq, m_hist, m_cs, m_withheld, m_session, m_fresh>>

\* The replay queue: the last QueueLen changesets made since this master
\* process started.
QueueLow == Max(m_qfloor + 1, m_seq - QueueLen + 1)
Replayable(last) == m_seq >= QueueLow /\ last >= QueueLow - 1 /\ m_seq > last

----
Init ==
    /\ m_rows = {}
    /\ m_seq = 0
    /\ m_session = {}
    /\ m_fresh = {}
    /\ m_hist = (0 :> {})
    /\ m_cs = <<>>
    /\ m_withheld = {}
    /\ m_rounds = [id \in AllRounds |-> IdleRound]
    /\ m_writes = 0
    /\ m_qfloor = 0
    /\ m_untrusted = 0
    /\ m_unnoticed = FALSE
    /\ m_reopened = FALSE
    /\ m_escaped = {}
    /\ m_escaped_ever = {}
    /\ m_schema = 0
    /\ m_cached = 0
    /\ m_ord = [r \in Replicas |-> 0]
    /\ r_state = [r \in Replicas |-> ReplicaInitialState]
    /\ r_vars = [r \in Replicas |-> ReplicaInitialVars]
    /\ r_rows \in [Replicas -> IF StartEmpty THEN {{}} ELSE SUBSET Rows]
    /\ r_used = [r \in Replicas |-> 0]
    /\ r_held = [r \in Replicas |-> {}]
    /\ r_shed = [r \in Replicas |-> 0]
    /\ r_alarm = [r \in Replicas |-> FALSE]
    /\ r_schema = [r \in Replicas |-> 0]
    /\ net = {}
    /\ adv = [dups |-> 0, losses |-> 0, faults |-> 0, resets |-> 0,
              crashes |-> 0, restarts |-> 0, foreign |-> 0, ddl |-> 0, misses |-> 0, schema |-> 0]

----
\* The master's application.

Toggled(x) == IF x \in m_rows THEN m_rows \ {x} ELSE m_rows \cup {x}

\* A write inserts the row if absent and deletes it if present.
Write(x) ==
    /\ m_writes < MaxWrites
    /\ m_writes' = m_writes + 1
    /\ m_rows' = Toggled(x)
    /\ m_session' = m_session \cup {x}
    /\ m_fresh' = IF x \in m_session \/ x \in m_rows THEN m_fresh ELSE m_fresh \cup {x}
    \* Every open round's session records the write too.
    /\ m_rounds' = [id \in AllRounds |->
          IF m_rounds[id].state /= "AwaitingRowHashes" THEN m_rounds[id]
          ELSE [m_rounds[id] EXCEPT
                  !.seen = @ \cup {x},
                  !.fresh = IF x \in m_rounds[id].seen \/ x \in m_rows
                            THEN @ ELSE @ \cup {x}]]
    /\ UNCHANGED <<m_seq, m_hist, m_cs, m_withheld, m_qfloor,
                   m_untrusted, m_unnoticed, m_reopened, m_escaped, m_escaped_ever,
                   m_schema, m_cached, m_ord, rvars, net, adv>>

\* Another connection commits to the master's database. The capture
\* session belongs to the master's connection and records nothing; the
\* master learns of it at its next flush (PRAGMA data_version).
ForeignWrite(x) ==
    /\ adv.foreign < MaxForeign
    /\ Spend("foreign")
    /\ m_rows' = Toggled(x)
    /\ m_unnoticed' = TRUE
    /\ m_escaped' = m_escaped \cup {x}
    /\ m_escaped_ever' = m_escaped_ever \cup {x}
    /\ UNCHANGED <<m_seq, m_session, m_fresh, m_hist, m_cs, m_withheld,
                   m_rounds, m_writes, m_qfloor, m_untrusted, m_reopened, m_schema,
                   m_cached, m_ord, rvars, net>>

\* The master's schema changes (ALTER TABLE, say). Nothing else happens
\* until the master next looks: at a flush, or when a round's message
\* arrives.
SchemaChange ==
    /\ adv.schema < MaxSchema
    /\ Spend("schema")
    /\ m_schema' = m_schema + 1
    /\ UNCHANGED <<m_rows, m_seq, m_session, m_fresh, m_hist, m_cs, m_withheld,
                   m_rounds, m_writes, m_qfloor, m_untrusted, m_unnoticed, m_reopened,
                   m_escaped, m_escaped_ever, m_cached, m_ord, rvars, net>>

\* Rows have changed with no changeset to carry the change. The master
\* takes the next sequence number and gives it to no changeset (a mark).
\* A replica below the mark cannot pass it by applying changesets, since
\* the one it would need does not exist: only a diff takes it past. So a
\* replica that reports a sequence above the mark holds rows from a diff
\* made after the mark, and may be answered from its sequence. `seq` is
\* the sequence the mark follows.
Mark(seq) == seq + 1

\* flush(): close the session and broadcast every changeset not yet sent.
\* Two things a changeset cannot carry a replica across: another
\* connection's commit, whose rows no changeset holds, and a change of
\* schema, after which a replica on the old one takes what still fits its
\* tables and skips the rest. For either the master first makes a mark,
\* drops the rounds it had open (their buckets were compared before it
\* knew), and tells the connected replicas, ahead of the changesets. The
\* adversary chooses which replicas are connected for this broadcast.
\* The first flush after a restart also tells them, if it carries nothing
\* else that would: a changeset past the restart's mark shows the gap, and
\* replicas that have compared since need no other round.
SchemaChanged == m_schema /= m_cached

Flush ==
    /\ Closing \/ m_withheld /= {} \/ m_unnoticed \/ m_reopened \/ SchemaChanged
    /\ \E sent \in SUBSET Replicas :
        LET missed == Cardinality(Replicas \ sent)
            marking == m_unnoticed \/ SchemaChanged
            base == IF marking THEN Mark(m_seq) ELSE m_seq
            last == IF Closing THEN base + 1 ELSE base
            marked == IF marking THEN m_hist @@ (base :> m_rows) ELSE m_hist
            cs == IF Closing
                  THEN m_cs @@ (last :> [adds |-> SessionAdds, dels |-> SessionDels,
                                         schema |-> m_schema])
                  ELSE m_cs
            sending == IF Closing THEN m_withheld \cup {last} ELSE m_withheld
            says_reopened == m_reopened /\ sending = {} /\ ~SchemaChanged
            \* What one connected replica is sent, in this order.
            batch(r) ==
                (IF SchemaChanged THEN <<ErrorToReplica(r, 0, "schema")>> ELSE <<>>)
                \o (IF m_unnoticed \/ says_reopened
                    THEN <<ErrorToReplica(r, 0, "resync")>> ELSE <<>>)
                \o Changesets(r, sending, cs)
        IN
        /\ adv.misses + missed <= MaxMisses
        /\ adv' = [adv EXCEPT !.misses = @ + missed]
        /\ m_seq' = last
        /\ m_hist' = IF Closing THEN marked @@ (last :> m_rows) ELSE marked
        /\ m_cs' = cs
        /\ m_session' = SessionAfterClose
        /\ m_fresh' = FreshAfterClose
        /\ m_rounds' = IF marking THEN [id \in AllRounds |-> IdleRound]
                       ELSE m_rounds
        /\ m_withheld' = {}
        /\ m_unnoticed' = FALSE
        /\ m_reopened' = FALSE
        /\ m_cached' = m_schema
        /\ m_untrusted' = IF marking THEN base ELSE m_untrusted
        /\ m_qfloor' = IF marking THEN base ELSE m_qfloor
        /\ m_escaped' = IF marking THEN {} ELSE m_escaped
        \* A replica misses a broadcast only while its link is down, and
        \* the application sees the link drop.
        /\ r_alarm' = [r \in Replicas |-> r_alarm[r] \/ r \notin sent]
        /\ net' = net \cup UNION {Stamped(r, batch(r)) : r \in sent}
        /\ m_ord' = [r \in Replicas |->
                        IF r \in sent THEN Sent(r, batch(r)) ELSE m_ord[r]]
    /\ UNCHANGED <<m_rows, m_writes, m_escaped_ever, m_schema, r_state, r_vars,
                   r_rows, r_used, r_held, r_shed, r_schema>>

\* The master process stops and starts again on the same database. What
\* the capture session had recorded is lost with it: those rows stay as
\* they are and no changeset will carry them, so the new process makes a
\* mark. The replay queue, the changesets given a sequence and not yet
\* sent, and every open round are lost too. Nothing is assumed of the
\* replicas or of the messages in flight: a transport may reconnect by
\* itself and deliver either side's old messages, and an application may
\* reopen its Master and keep the link, so that nobody at the replica sees
\* anything (Jevons upgrade review, 2026-12-21: this action used to assume
\* that every link drops). The next flush tells them (m_reopened).
MasterRestart ==
    /\ adv.restarts < MaxRestarts
    /\ Spend("restarts")
    /\ m_seq' = Mark(m_seq)
    /\ m_hist' = m_hist @@ (Mark(m_seq) :> m_rows)
    /\ m_session' = {}
    /\ m_fresh' = {}
    /\ m_escaped' = {}
    /\ m_escaped_ever' = m_escaped_ever \cup m_session \cup m_escaped
    /\ m_withheld' = {}
    /\ m_rounds' = [id \in AllRounds |-> IdleRound]
    /\ m_qfloor' = Mark(m_seq)
    /\ m_untrusted' = Mark(m_seq)
    /\ m_unnoticed' = FALSE
    /\ m_reopened' = TRUE
    /\ m_cached' = m_schema
    /\ UNCHANGED <<m_rows, m_cs, m_writes, m_schema, m_ord, r_state, r_vars,
                   r_rows, r_used, r_held, r_shed, r_alarm, r_schema, net>>

----
\* The master receives a message. `rest` is the network without it (or
\* with it, when the adversary duplicates).

\* The replicas offer kProtocolVersion (10); a master serves the round at it.
MasterBuckets(m, rest, base) ==
    LET id == m.round
        rd == m_rounds[id]
        need == (m.rows \ m_rows) \cup (m_rows \ m.rows)
        input == [MasterNoInput EXCEPT !.version = 10, !.version_supported = TRUE,
                                       !.last_seq = m.seq, !.round = id,
                                       \* Not while the schema has moved since the
                                       \* last flush: the queue holds changesets
                                       \* read under the old one.
                                       !.trusted = (m.seq > m_untrusted /\ ~SchemaChanged)]
        fx == [check_schema |-> IF m.schema = m_schema THEN "match" ELSE "mismatch",
               compare_buckets |-> IF need = {} THEN "all_match" ELSE "differ",
               build_bounded_diff |-> "complete", build_whole_diff |-> "complete",
               master_seq |-> m_seq,
               replayable |-> Replayable(m.seq),
               chunking |-> TRUE]
        step == MasterStep(rd.state, rd.vars, "recv_bucket_hashes", input, fx)
        committed == [m_rounds EXCEPT ![id] =
            IF step.next = "Idle" THEN IdleRound
            ELSE [state |-> step.next, vars |-> step.vars,
                  need |-> IF Has(step.cmds, "open_round") THEN need ELSE rd.need,
                  seen |-> IF Has(step.cmds, "open_round") THEN {} ELSE rd.seen,
                  fresh |-> IF Has(step.cmds, "open_round") THEN {} ELSE rd.fresh,
                  schema |-> IF Has(step.cmds, "open_round") THEN m_schema ELSE rd.schema]]
    IN
    /\ IF Has(step.cmds, "restart_session")
       THEN CloseSession(committed) ELSE KeepSession(committed)
    /\ LET \* The empty diff first, then the queued changesets, lowest
           \* first. A mark is a sequence with no changeset: there is none
           \* to send.
           batch ==
               (IF Has(step.cmds, "send_replay")
                THEN <<DiffMsg(m.from, id, m.seq, {}, {}, FALSE)>>
                     \o Changesets(m.from, ((m.seq + 1)..m_seq) \cap DOMAIN m_cs, m_cs)
                ELSE <<>>)
               \o (IF Has(step.cmds, "send_all_match")
                   THEN <<DiffMsg(m.from, id, SeqAfterClose, {}, {}, FALSE)>>
                   ELSE <<>>)
               \o (IF Has(step.cmds, "reply_schema_mismatch")
                   THEN <<ErrorToReplica(m.from, id, "schema")>> ELSE <<>>)
       IN /\ net' = rest \cup Stamped(m.from, batch)
               \cup (IF Has(step.cmds, "send_replay") \/ Has(step.cmds, "send_all_match")
                     THEN {NeedMsg(m.from, id, {})} ELSE {})
               \cup (IF Has(step.cmds, "send_need_buckets")
                     THEN {NeedMsg(m.from, id, need)} ELSE {})
          /\ m_ord' = [m_ord EXCEPT ![m.from] = Sent(m.from, batch)]
    /\ adv' = base

\* The build's outcome: complete; partial when there is enough to split;
\* or, as a fault, failed (the build threw: the round stays open and
\* nothing is sent).
MasterRows(m, rest, base) ==
    LET id == m.round
        rd == m_rounds[id]
        \* What the round's own session would send: the rows that are not
        \* now as they were when the buckets were compared.
        adds == {x \in rd.need : x \in m_rows /\ x \notin m.rows}
                    \cup {x \in rd.fresh : x \in m_rows}
        dels == {x \in rd.need : x \notin m_rows /\ x \in m.rows}
                    \cup {x \in rd.seen \ rd.fresh : x \notin m_rows}
        input == [MasterNoInput EXCEPT !.round = id,
                                       !.ranges_match = (m.asked = rd.need),
                                       !.schema_moved = (rd.schema /= m_schema)]
    IN
    \E outcome \in {"complete"}
                   \cup (IF Cardinality(adds \cup dels) >= 2 THEN {"partial"} ELSE {})
                   \cup (IF adv.faults < MaxFaults THEN {"failed"} ELSE {}) :
    \E part \in IF outcome = "partial"
                THEN (SUBSET (adds \cup dels)) \ {{}, adds \cup dels}
                ELSE {adds \cup dels} :
        LET fx == [check_schema |-> "match", compare_buckets |-> "differ",
                   build_bounded_diff |-> outcome, build_whole_diff |-> "complete",
                   master_seq |-> m_seq, replayable |-> FALSE, chunking |-> TRUE]
            step == MasterStep(rd.state, rd.vars, "recv_row_hashes", input, fx)
            built == \E i \in DOMAIN step.ran : step.ran[i] = "build_bounded_diff"
            committed == [m_rounds EXCEPT ![id] =
                IF step.next = "Idle" THEN IdleRound
                ELSE [rd EXCEPT !.state = step.next, !.vars = step.vars]]
        IN
        /\ outcome = "failed" => built
        /\ adv' = IF outcome = "failed" THEN [base EXCEPT !.faults = @ + 1] ELSE base
        /\ IF Has(step.cmds, "restart_session")
           THEN CloseSession(committed) ELSE KeepSession(committed)
        /\ LET batch ==
                   (IF Has(step.cmds, "send_diff")
                    THEN <<DiffMsg(m.from, id, SeqAfterClose, adds, dels, FALSE)>> ELSE <<>>)
                   \o (IF Has(step.cmds, "send_partial_diff")
                       THEN <<DiffMsg(m.from, id, m_seq, adds \cap part, dels \cap part, TRUE)>>
                       ELSE <<>>)
                   \o (IF Has(step.cmds, "reply_error")
                       THEN <<ErrorToReplica(m.from, id, "fatal")>> ELSE <<>>)
                   \o (IF Has(step.cmds, "reply_schema_mismatch")
                       THEN <<ErrorToReplica(m.from, id, "schema")>> ELSE <<>>)
           IN /\ net' = rest \cup Stamped(m.from, batch)
              /\ m_ord' = [m_ord EXCEPT ![m.from] = Sent(m.from, batch)]

\* A replica's ErrorMsg: a report that it refused something.
MasterOther(m, rest, base) ==
    LET rd == IdleRound
        fx == [check_schema |-> "match", compare_buckets |-> "differ",
               build_bounded_diff |-> "complete", build_whole_diff |-> "complete",
               master_seq |-> m_seq, replayable |-> FALSE, chunking |-> TRUE]
        step == MasterStep(rd.state, rd.vars, "recv_error", MasterNoInput, fx)
    IN
    /\ LET batch == IF Has(step.cmds, "reply_error")
                    THEN <<ErrorToReplica(m.from, 0, "fatal")>> ELSE <<>>
       IN /\ net' = rest \cup Stamped(m.from, batch)
          /\ m_ord' = [m_ord EXCEPT ![m.from] = Sent(m.from, batch)]
    /\ adv' = base
    /\ UNCHANGED <<m_seq, m_session, m_fresh, m_hist, m_cs, m_withheld, m_rounds>>

MasterRecv(m, rest, base) ==
    /\ m.to = MasterId
    /\ CASE m.type = "BucketHashes" -> MasterBuckets(m, rest, base)
         [] m.type = "RowHashes" -> MasterRows(m, rest, base)
         [] OTHER -> MasterOther(m, rest, base)
    /\ UNCHANGED <<m_rows, m_writes, m_qfloor, m_untrusted, m_unnoticed, m_reopened,
                   m_escaped, m_escaped_ever, m_schema, m_cached, rvars>>

----
\* A replica receives a message, or its application calls it.

\* `outcome` is how the step's apply effect ends, if it runs one, and
\* `resolve` how a schema mismatch is decided.
ReplicaFx(r, outcome, resolve) ==
    [apply_diff |-> outcome, apply_partial_diff |-> outcome,
     \* A changeset has no "rejected": ReplicaRecv drops that choice.
     apply_changeset |-> IF outcome = "rejected" THEN "failed" ELSE outcome,
     resolve_schema |-> resolve,
     \* Clearing the tables after a failed diff succeeds here (see the header).
     clear_rows |-> "ok",
     fresh_round |-> RoundId(r, r_used[r] + 1),
     \* What the database holds beside the rows: the machine's `seq` and
     \* `dirty` mirror it, each written in the transaction that moves it.
     stored_seq |-> r_vars[r].seq, stored_dirty |-> r_vars[r].dirty]

ReplicaInput(m) ==
    CASE m.type = "NeedBuckets" ->
           [ReplicaNoInput EXCEPT !.round = m.round, !.ranges_empty = (m.need = {}),
                                  !.tables_known = TRUE]
      [] m.type = "DiffReady" ->
           [ReplicaNoInput EXCEPT !.round = m.round, !.seq = m.seq,
                                  !.partial = m.partial]
      [] m.type \in {"Changeset", "Held"} -> [ReplicaNoInput EXCEPT !.seq = m.seq]
      [] m.type = "Error" ->
           [ReplicaNoInput EXCEPT !.round = m.round,
                                  !.resync_needed = (m.code = "resync"),
                                  !.schema_mismatch = (m.code = "schema")]

ReplicaEvent(m) ==
    CASE m.type = "NeedBuckets" -> "recv_need_buckets"
      [] m.type = "DiffReady" -> "recv_diff_ready"
      [] m.type = "Changeset" -> "recv_changeset"
      [] m.type = "Held" -> "recv_held"
      [] m.type = "Error" -> "recv_error"

Applies(step) ==
    \E i \in DOMAIN step.ran :
        step.ran[i] \in {"apply_diff", "apply_partial_diff", "apply_changeset"}

\* A round answers for everything before it. The master builds its answer
\* after the replica asked, so the answer covers every changeset the
\* replica had been sent by then: a diff reaches at least their sequence,
\* and a replay sends them again. What the replica holds when it starts a
\* round is therefore dropped. Kept, it reads as a gap the moment the
\* replay's empty diff arrives, ahead of the changesets that fill it, and
\* the replica starts the round again (Gemini review, 2026-12-14: two
\* rounds for every gap, and no end to them once the buffer was full).
\* Checked on every step a replica takes: the one a message or a call
\* causes (ReplicaCommit) and each one a release then steps (Released).
\* An earlier version checked only the first, and passed a held_gap that
\* kept what it held (Astra review, 2026-12-14).
RoundStartsHoldingNothing(step) ==
    Has(step.cmds, "send_bucket_hashes") =>
        (Has(step.cmds, "drop_held") /\ ~Has(step.cmds, "hold_changeset"))
HoldsNothing(step) ==
    Assert(RoundStartsHoldingNothing(step),
           <<"a round started with changesets still held", step>>)

ShedInput(seq) == [ReplicaNoInput EXCEPT !.seq = seq]

\* release_held: the executor steps each held changeset, lowest sequence
\* first, in the same call. The machine says which are stale, which apply
\* and which stay held; the first that stays ends the pass, since every
\* later one would stay too. (A held changeset's apply does not fail here.)
\* One made under another schema is applied in name only: the sequence
\* moves and no row does, the worst a replica's tables can make of it.
\* A held changeset that shows a gap starts a round instead; the pass
\* ends there too, and the record says so (`starts`). When every held
\* changeset has been stepped, the machine is shown the highest sequence
\* the buffer shed, if it shed any (recv_shed): the replica is at or past
\* it, or it starts a round.
RECURSIVE Released(_, _, _, _, _, _)
Released(r, st, v, rows, held, shed) ==
    IF held = {} THEN
      IF shed = 0 THEN [state |-> st, vars |-> v, rows |-> rows, held |-> held,
                        shed |-> shed, starts |-> FALSE]
      ELSE
        LET step == ReplicaStep(st, v, "recv_shed", ShedInput(shed),
                                ReplicaFx(r, "ok", "unresolved"))
        IN IF HoldsNothing(step) /\ Has(step.cmds, "send_bucket_hashes")
           THEN [state |-> step.next, vars |-> step.vars, rows |-> rows,
                 held |-> held,
                 shed |-> IF Has(step.cmds, "drop_held") THEN 0 ELSE shed,
                 starts |-> TRUE]
           ELSE [state |-> step.next, vars |-> step.vars, rows |-> rows,
                 held |-> held,
                 shed |-> IF Has(step.cmds, "forget_shed") THEN 0 ELSE shed,
                 starts |-> FALSE]
    ELSE
      LET h == CHOOSE x \in held : \A y \in held : x.seq <= y.seq
          step == ReplicaStep(st, v, "recv_held", ReplicaInput(h),
                              ReplicaFx(r, "ok", "unresolved"))
      IN IF HoldsNothing(step) /\ Has(step.cmds, "send_bucket_hashes")
         THEN [state |-> step.next, vars |-> step.vars, rows |-> rows,
               held |-> IF Has(step.cmds, "drop_held") THEN {} ELSE held,
               shed |-> IF Has(step.cmds, "drop_held") THEN 0 ELSE shed,
               starts |-> TRUE]
         ELSE IF ~Has(step.cmds, "forget_held")
         THEN [state |-> st, vars |-> v, rows |-> rows, held |-> held,
               shed |-> shed, starts |-> FALSE]
         ELSE Released(r, step.next, step.vars,
                       IF Applies(step) /\ h.schema = r_schema[r]
                       THEN (rows \cup h.adds) \ h.dels ELSE rows,
                       held \ {h}, shed)

\* Carry out a step for replica r. The message's row change is taken only
\* if an apply effect ran and succeeded: one that is refused changes
\* nothing, and one that fails is rolled back. `got` is what of the
\* message's rows the replica's tables took (see Takes). `resolve` is how
\* a schema mismatch was decided, if the step asked.
\*
\* `interrupted`: the step's effects committed (they are transactions of
\* their own), and then building what it sends threw, so nothing is sent
\* and the call throws. The executor installs the step's state and
\* variables before it builds any message (InstallsBeforeSending), so
\* they hold what the effects committed. The hashes a step sends may be
\* its own, or those of the round a released changeset starts: by then
\* the changesets released before it are applied, and they stay applied.
InstallsBeforeSending == TRUE

ReplicaCommit(r, step, outcome, resolve, m, got, rest, interrupted) ==
    LET applied == Applies(step) /\ outcome = "ok"
        \* A diff that failed was rolled back; clear_rows then empties the
        \* tables, in a transaction that also stores `dirty`.
        cleared == \E i \in DOMAIN step.ran : step.ran[i] = "clear_rows"
        rows0 == IF cleared THEN {}
                 ELSE IF applied THEN (r_rows[r] \cup got.adds) \ got.dels ELSE r_rows[r]
        \* Resolving a mismatch leaves the replica on the master's schema:
        \* it migrated, or it was there already.
        schema == IF (\E i \in DOMAIN step.ran : step.ran[i] = "resolve_schema")
                     /\ resolve = "resolved"
                  THEN m.schema ELSE r_schema[r]
        held0 == IF Has(step.cmds, "hold_changeset") THEN Hold(r_held[r], m)
                 ELSE IF Has(step.cmds, "drop_held") THEN {}
                 ELSE r_held[r]
        shed0 == IF Has(step.cmds, "hold_changeset") THEN Shed(r_held[r], r_shed[r], m)
                 ELSE IF Has(step.cmds, "drop_held") THEN 0
                 ELSE r_shed[r]
        after == IF Has(step.cmds, "release_held")
                 THEN Released(r, step.next, step.vars, rows0, held0, shed0)
                 ELSE [state |-> step.next, vars |-> step.vars, rows |-> rows0,
                       held |-> held0, shed |-> shed0, starts |-> FALSE]
        rows == after.rows
        starts == Has(step.cmds, "send_bucket_hashes") \/ after.starts
        sends == ~interrupted
    IN
    /\ HoldsNothing(step)
    \* Only a step that sends hashes can be interrupted computing them.
    /\ interrupted => (starts \/ Has(step.cmds, "send_row_hashes"))
    /\ starts => r_used[r] < MaxRounds
    /\ r_state' = [r_state EXCEPT ![r] =
                      IF interrupted /\ ~InstallsBeforeSending THEN @ ELSE after.state]
    /\ r_vars' = [r_vars EXCEPT ![r] =
                      IF interrupted /\ ~InstallsBeforeSending THEN @ ELSE after.vars]
    /\ r_rows' = [r_rows EXCEPT ![r] = rows]
    /\ r_used' = [r_used EXCEPT ![r] = IF starts THEN @ + 1 ELSE @]
    /\ r_held' = [r_held EXCEPT ![r] = after.held]
    /\ r_shed' = [r_shed EXCEPT ![r] = after.shed]
    /\ r_schema' = [r_schema EXCEPT ![r] = schema]
    \* handle_message throws when an effect is refused or fails and the
    \* replica does not recover by itself. The application then knows.
    /\ r_alarm' = [r_alarm EXCEPT ![r] =
                      IF interrupted THEN TRUE
                      ELSE IF starts THEN FALSE
                      ELSE @ \/ Has(step.cmds, "rethrow")]
    /\ net' = rest
         \cup (IF starts /\ sends
               THEN {BucketsMsg(r, after.vars.round, ReplicaClaimedSeq(after.vars),
                                rows, schema)}
               ELSE {})
         \cup (IF Has(step.cmds, "send_row_hashes") /\ sends
               THEN {RowsMsg(r, step.vars.round, m.need, rows \cap m.need)} ELSE {})
         \cup (IF (Has(step.cmds, "reply_error") \/ Has(step.cmds, "reply_stale_diff"))
                  /\ sends
               THEN {ErrorToMaster(r)} ELSE {})

\* What a replica's tables take of the rows a message carries. Rows read
\* under the replica's own schema, all of them. Rows read under another
\* schema: whatever still fits, which may be any part, and the apply
\* reports success all the same (SQLite skips a table whose columns do
\* not match).
Takes(r, m) ==
    IF m.type \notin {"DiffReady", "Changeset"} THEN {[adds |-> {}, dels |-> {}]}
    ELSE IF m.schema = r_schema[r] THEN {[adds |-> m.adds, dels |-> m.dels]}
    ELSE {[adds |-> a, dels |-> d] : a \in SUBSET m.adds, d \in SUBSET m.dels}

\* A schema mismatch is resolved when the master names the schema the
\* replica already has, or when the replica adopts.
Resolves(r, m) ==
    IF m.type = "Error" /\ (m.schema = r_schema[r] \/ Adopt)
    THEN "resolved" ELSE "unresolved"

\* Only a row the replica's tables refuse is a reason to empty them. Any
\* other failure (I/O, an interrupt, a commit hook, an application
\* callback) says nothing about the rows, and emptying the tables for it
\* destroys them for nothing, with what local tables hold against them
\* (Astra review, 2026-12-14). Checked on every step a replica takes.
ClearsOnlyForARejectedRow(step, outcome) ==
    (\E i \in DOMAIN step.ran : step.ran[i] = "clear_rows") => outcome = "rejected"

\* An apply effect ends ok, or, as a fault, is refused (the message names
\* a table this replica does not take), is rejected (the replica's tables
\* refuse one of a diff's rows) or fails (anything else went wrong).
ReplicaRecv(m, rest, base) ==
    /\ m.to \in Replicas
    /\ InTurn(m)
    /\ \E outcome \in {"ok"} \cup (IF adv.faults < MaxFaults
                                   THEN {"refused", "rejected", "failed"} ELSE {}),
          interrupted \in {FALSE} \cup (IF adv.faults < MaxFaults THEN {TRUE} ELSE {}),
          got \in Takes(m.to, m) :
        LET r == m.to
            step == ReplicaStep(r_state[r], r_vars[r], ReplicaEvent(m),
                                ReplicaInput(m), ReplicaFx(r, outcome, Resolves(r, m)))
        IN /\ outcome /= "ok" => Applies(step)
           /\ outcome = "rejected" =>
                \E i \in DOMAIN step.ran : step.ran[i] \in {"apply_diff", "apply_partial_diff"}
           /\ Assert(ClearsOnlyForARejectedRow(step, outcome),
                     <<"rows cleared for a failure no row caused", step, outcome>>)
           /\ LET cost == (IF outcome = "ok" THEN 0 ELSE 1) + (IF interrupted THEN 1 ELSE 0)
              IN /\ base.faults + cost <= MaxFaults
                 /\ adv' = [base EXCEPT !.faults = @ + cost]
           /\ ReplicaCommit(r, step, outcome, Resolves(r, m), m, got, rest, interrupted)
    /\ UNCHANGED mvars

\* A replica that holds the master's rows at the master's sequence.
InSync(r) ==
    /\ r_state[r] = "Live"
    /\ r_rows[r] = m_rows
    /\ r_vars[r].seq = m_seq

\* Nothing addressed to or sent by r is in flight.
Quiet(r) == \A m \in net : m.to /= r /\ (m.to = MasterId => m.from /= r)

\* The master has nothing left to send.
Flushed == ~Closing /\ m_withheld = {} /\ ~m_unnoticed /\ ~m_reopened /\ ~SchemaChanged

NoMessage == [adds |-> {}, dels |-> {}, need |-> {}, schema |-> 0]
NoRows == [adds |-> {}, dels |-> {}]

\* The application calls converge(). When it calls is the configuration's:
\*   "any"          at any moment;
\*   "idle"         whenever nothing of the replica's is in flight;
\*   "aware"        on a timeout, by an application that sees only what
\*                  the replica tells it: it is not Live, a call threw, or
\*                  its link dropped. Nothing tells it that a Live replica
\*                  is behind, so the replica must not be (Astra review,
\*                  2026-12-14: an earlier "out_of_sync" mode let the model
\*                  call converge() on knowing that, and hid a replica Live
\*                  on old rows with the gap held).
Converge(r) ==
    /\ r_used[r] < MaxRounds
    /\ CASE ConvergeWhen = "any" -> TRUE
         [] ConvergeWhen = "idle" -> Quiet(r)
         [] ConvergeWhen = "aware" ->
                Quiet(r) /\ Flushed /\ (r_state[r] /= "Live" \/ r_alarm[r])
    \* converge() throws when its hashes cannot be computed: the round is
    \* open, nothing was sent, and the application knows.
    /\ \E interrupted \in {FALSE} \cup (IF adv.faults < MaxFaults THEN {TRUE} ELSE {}) :
        LET step == ReplicaStep(r_state[r], r_vars[r], "call_converge",
                                ReplicaNoInput, ReplicaFx(r, "ok", "unresolved"))
        IN /\ adv' = [adv EXCEPT !.faults = @ + (IF interrupted THEN 1 ELSE 0)]
           /\ ReplicaCommit(r, step, "ok", "unresolved", NoMessage, NoRows, net, interrupted)
    /\ UNCHANGED mvars

\* The application calls reset(): the link went down. Messages of the old
\* link may still arrive.
Reset(r) ==
    /\ adv.resets < MaxResets
    /\ Spend("resets")
    /\ LET step == ReplicaStep(r_state[r], r_vars[r], "call_reset",
                               ReplicaNoInput, ReplicaFx(r, "ok", "unresolved"))
       IN ReplicaCommit(r, step, "ok", "unresolved", NoMessage, NoRows, net, FALSE)
    /\ UNCHANGED mvars

\* The replica process stops and starts again on the same database. It
\* keeps its rows and what is stored with them, and nothing else.
Crash(r) ==
    /\ adv.crashes < MaxCrashes
    /\ Spend("crashes")
    /\ LET step == ReplicaStep(ReplicaInitialState, ReplicaInitialVars, "start",
                               ReplicaNoInput, ReplicaFx(r, "ok", "unresolved"))
       IN /\ r_state' = [r_state EXCEPT ![r] = step.next]
          /\ r_vars' = [r_vars EXCEPT ![r] = step.vars]
    /\ r_held' = [r_held EXCEPT ![r] = {}]
    /\ r_shed' = [r_shed EXCEPT ![r] = 0]
    /\ r_alarm' = [r_alarm EXCEPT ![r] = FALSE]
    /\ UNCHANGED <<mvars, r_rows, r_used, r_schema, net>>

\* A table is made again on the replica's database, by its application or
\* another program, and the rows are gone. The sequence stored beside them
\* is not, so the database is made to say it no longer counts (`dirty`), in
\* the transaction that notices.
ReceiverDdl(r) ==
    /\ adv.ddl < MaxDdl
    /\ Spend("ddl")
    /\ LET step == ReplicaStep(r_state[r], r_vars[r], "schema_moved",
                               ReplicaNoInput, ReplicaFx(r, "ok", "unresolved"))
           starts == Has(step.cmds, "send_bucket_hashes")
           drops == Has(step.cmds, "drop_held")
       IN /\ HoldsNothing(step)
          /\ starts => r_used[r] < MaxRounds
          /\ r_state' = [r_state EXCEPT ![r] = step.next]
          /\ r_vars' = [r_vars EXCEPT ![r] = step.vars]
          /\ r_used' = [r_used EXCEPT ![r] = IF starts THEN @ + 1 ELSE @]
          /\ r_held' = [r_held EXCEPT ![r] = IF drops THEN {} ELSE @]
          /\ r_shed' = [r_shed EXCEPT ![r] = IF drops THEN 0 ELSE @]
          /\ r_alarm' = [r_alarm EXCEPT ![r] = IF starts THEN FALSE ELSE @]
          /\ net' = net \cup
                 (IF starts THEN {BucketsMsg(r, step.vars.round, ReplicaClaimedSeq(step.vars),
                                             {}, r_schema[r])}
                  ELSE {})
    /\ r_rows' = [r_rows EXCEPT ![r] = {}]
    /\ UNCHANGED <<mvars, r_schema>>

----
\* The network.

\* `base` is the adversary's account before any fault the step itself adds.
Deliver(m) == MasterRecv(m, net \ {m}, adv) \/ ReplicaRecv(m, net \ {m}, adv)

\* The adversary: deliver and leave a copy behind, or drop.
Duplicate(m) ==
    /\ adv.dups < MaxDups
    /\ LET spent == [adv EXCEPT !.dups = @ + 1]
       IN MasterRecv(m, net, spent) \/ ReplicaRecv(m, net, spent)

\* A transport that keeps order (TCP, a WebSocket) loses a message only by
\* dropping the link, and the application sees the link drop.
LinkOf(m) == IF m.to = MasterId THEN m.from ELSE m.to

Lose(m) ==
    /\ adv.losses < MaxLosses
    /\ Spend("losses")
    /\ net' = net \ {m}
    /\ r_alarm' = [r_alarm EXCEPT ![LinkOf(m)] = TRUE]
    /\ UNCHANGED <<mvars, r_state, r_vars, r_rows, r_used, r_held, r_shed, r_schema>>

Next ==
    \/ \E x \in Rows : Write(x) \/ ForeignWrite(x)
    \/ Flush
    \/ SchemaChange
    \/ MasterRestart
    \/ \E r \in Replicas : Converge(r) \/ Reset(r) \/ Crash(r) \/ ReceiverDdl(r)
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
\* claims. This is what lets live changesets apply on top. A row that
\* changed with no changeset has no place in the history until the next
\* mark gives it one: until then nothing is claimed of it, and of a
\* replica that is still below the mark nothing is claimed of any row
\* that ever changed that way.
LiveMatchesHistory ==
    \A r \in Replicas :
        r_state[r] = "Live" =>
            LET out == IF r_vars[r].seq >= m_untrusted
                       THEN m_escaped ELSE m_escaped_ever
            IN r_rows[r] \ out = m_hist[r_vars[r].seq] \ out

\* A Live replica at the master's sequence, with nothing in flight either
\* way and nothing left for the master to send, holds the master's rows:
\* all of them, however they came to change.
SettledAgrees ==
    \A r \in Replicas :
        (r_state[r] = "Live" /\ r_vars[r].seq = m_seq /\ Quiet(r) /\ Flushed)
            => r_rows[r] = m_rows

\* No replica claims a sequence the master has not reached.
SeqWithinMaster ==
    \A r \in Replicas : r_vars[r].seq <= m_seq

\* A Live replica holds no changeset: one it could apply it has applied,
\* and one past a gap has sent it into a round. A changeset held past a
\* gap while the replica sits Live waits for one that may never come
\* (Astra review, 2026-12-14; this replaces NoHeldReady, which allowed it).
LiveHoldsNothing ==
    \A r \in Replicas : r_state[r] = "Live" => (r_held[r] = {} /\ r_shed[r] = 0)

\* A Live replica that is behind has something to tell it so. With nothing
\* in flight either way and nothing left for the master to send, a Live
\* replica is at the master's sequence, unless its application has been
\* told to ask (a call threw, or the link dropped: r_alarm). This is what
\* an application that converges only when told relies on
\* (ConvergeWhen = "aware"), stated where the buffer's bound can bite.
\* Checked in the configurations that do not check liveness. In a SyncLive
\* configuration the same fault is a behaviour that never converges, and
\* the mutants there are named for that verdict: an invariant that caught
\* them first would leave the temporal properties with nothing that turns
\* them red.
LiveKnowsItIsBehind ==
    \A r \in Replicas :
        (r_state[r] = "Live" /\ ~r_alarm[r] /\ Quiet(r) /\ Flushed)
            => r_vars[r].seq = m_seq

\* Repeated, late and reordered messages stop no replica. Checked where
\* nothing else can: no effect fails and no schema changes.
NothingStopsAReplica == \A r \in Replicas : r_state[r] /= "Error"

\* A replica's sequence never goes backwards.
SeqNeverBackwards ==
    [][\A r \in Replicas : r_vars'[r].seq >= r_vars[r].seq]_vars

\* A replica that has stopped keeps its rows as they were, unless somebody
\* else takes them.
ErrorKeepsRows ==
    [][\A r \in Replicas :
          (r_state[r] = "Error" /\ r_state'[r] = "Error" /\ adv'.ddl = adv.ddl) => r_rows'[r] = r_rows[r]]_vars

\* Once the master stops writing and the adversary has spent its budget,
\* every replica ends up in sync and stays there.
Converged == \A r \in Replicas : InSync(r)
EventuallyConverged == <>[]Converged

====
