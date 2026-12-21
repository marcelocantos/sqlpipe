---- MODULE SyncTrace ----
(*****************************************************************************
 Recorded runs of the C++ against Sync.tla.

 tests/world_trace.cpp drives a real Master and two Replicas as Sync.tla's
 environment would, and writes the model's variables down after every
 action (the module SyncTraces, which it generates). This module walks
 each recorded run and asks, of every pair of consecutive states, that the
 second be reachable from the first by one step of Sync's Next, or be the
 same state. A run the model does not allow stops short, and TLC reports
 the deadlock with the trace number and the index of the state it could
 not reach.

 This is what holds the hand-written executor to the model. The generated
 step functions are the same on both sides; what Sync.tla says an effect
 or a command means is only true of the C++ if runs like these pass.

 What it does not show: anything about runs the schedule did not produce,
 effects that fail (the harness cannot make one fail), a change of schema
 (it makes none), or more than the one table with a key and no other
 column.
 *****************************************************************************)

EXTENDS SyncTraces

VARIABLES
    t,   \* which recorded run
    i    \* how far along it

\* The harness numbers a replica's rounds as RoundId does with these bases.
TraceRoundBase == ("r1" :> 1) @@ ("r2" :> 2)

TraceInit ==
    /\ t \in 1..Len(Traces)
    /\ i = 1
    /\ LET s == Traces[t][1] IN
        /\ m_rows = s.m_rows /\ m_seq = s.m_seq /\ m_session = s.m_session
        /\ m_fresh = s.m_fresh /\ m_hist = s.m_hist /\ m_cs = s.m_cs
        /\ m_withheld = s.m_withheld /\ m_rounds = s.m_rounds
        /\ m_writes = s.m_writes /\ m_qfloor = s.m_qfloor
        /\ m_untrusted = s.m_untrusted /\ m_unnoticed = s.m_unnoticed
        /\ m_reopened = s.m_reopened
        /\ m_escaped = s.m_escaped /\ m_escaped_ever = s.m_escaped_ever
        /\ m_schema = s.m_schema /\ m_cached = s.m_cached /\ r_schema = s.r_schema
        /\ m_ord = s.m_ord
        /\ r_state = s.r_state /\ r_vars = s.r_vars /\ r_rows = s.r_rows
        /\ r_used = s.r_used /\ r_held = s.r_held /\ r_alarm = s.r_alarm
        /\ r_shed = s.r_shed
        /\ net = s.net /\ adv = s.adv

\* The next recorded state is what this step produced.
Reaches(s) ==
    /\ m_rows' = s.m_rows /\ m_seq' = s.m_seq /\ m_session' = s.m_session
    /\ m_fresh' = s.m_fresh /\ m_hist' = s.m_hist /\ m_cs' = s.m_cs
    /\ m_withheld' = s.m_withheld /\ m_rounds' = s.m_rounds
    /\ m_writes' = s.m_writes /\ m_qfloor' = s.m_qfloor
    /\ m_untrusted' = s.m_untrusted /\ m_unnoticed' = s.m_unnoticed
    /\ m_reopened' = s.m_reopened
    /\ m_escaped' = s.m_escaped /\ m_escaped_ever' = s.m_escaped_ever
    /\ m_schema' = s.m_schema /\ m_cached' = s.m_cached /\ r_schema' = s.r_schema
    /\ m_ord' = s.m_ord
    /\ r_state' = s.r_state /\ r_vars' = s.r_vars /\ r_rows' = s.r_rows
    /\ r_used' = s.r_used /\ r_held' = s.r_held /\ r_alarm' = s.r_alarm
    /\ r_shed' = s.r_shed
    /\ net' = s.net /\ adv' = s.adv

TraceNext ==
    \/ /\ i < Len(Traces[t])
       /\ Next \/ UNCHANGED vars
       /\ Reaches(Traces[t][i + 1])
       /\ i' = i + 1
       /\ t' = t
    \/ /\ i = Len(Traces[t])
       /\ UNCHANGED <<vars, t, i>>

====
