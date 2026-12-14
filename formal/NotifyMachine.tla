---- MODULE NotifyMachine ----
\* The Notify session machine as a pure step operator.
\* Generated from machines/notify.yaml by tools/machgen. Do not edit:
\* change the definition and regenerate. The shipped C++ step function
\* is generated from the same definition.

EXTENDS Integers, Sequences

NotifyStates == {"Idle", "Registering", "RegisteringDuringDispatch", "Acquiring", "Staging", "StagingOwned", "Ending", "Publishing", "Dispatching", "Recovering", "Stranded"}
NotifyInitialState == "Idle"

NotifyInitialVars == [owe_all |-> FALSE, deferred |-> FALSE]

\* Every input field at its zero value. The model fills in the ones an
\* event defines with EXCEPT.
NotifyNoInput == [acquire |-> FALSE, autocommit |-> FALSE]

NotifyEvents == {"register_query", "registered", "registration_failed", "remove_query", "write", "request_notify", "evaluate", "acquired", "staged", "ended", "published", "dispatch", "dispatched", "query_failed", "callback_failed", "fault", "recovered", "cleanup_failed", "restore"}

NotifyTransitions == {"start_registration", "finish_registration", "fail_registration", "register_during_dispatch", "defer_initial", "fail_registration_during_dispatch", "remove", "accept_write", "accept_notify", "defer", "start_read", "start_staging", "stage_owned", "stage_query_failure", "finish_staging", "end_read", "finish_read", "finish_publication", "start_dispatch", "dispatch_deferred", "finish_dispatch", "fail_read", "fail_without_read", "report_callback_failure", "fail_dispatch", "finish_recovery", "strand", "restore"}


\* One step. `fx` gives each effect's outcome and each extern's value.
\* The result says where the machine goes (next, vars), which commands it
\* emits in order (cmds), which transition was taken, and which effects
\* were consulted (ran).
NotifyStep(state, v, event, msg, fx) ==
  CASE event = "register_query" ->
        IF state \in {"Idle"} THEN
          [next |-> "Registering", vars |-> v, cmds |-> <<>>, transition |-> "start_registration", ran |-> <<>>]
        ELSE
        IF state \in {"Dispatching"} THEN
          [next |-> "RegisteringDuringDispatch", vars |-> v, cmds |-> <<>>, transition |-> "register_during_dispatch", ran |-> <<>>]
        ELSE
        [next |-> state, vars |-> v, cmds |-> <<>>, transition |-> "none", ran |-> <<>>]
    [] event = "registered" ->
        IF state \in {"Registering"} THEN
          [next |-> "Idle", vars |-> v, cmds |-> <<>>, transition |-> "finish_registration", ran |-> <<>>]
        ELSE
        IF state \in {"RegisteringDuringDispatch"} THEN
          [next |-> "Dispatching", vars |-> [v EXCEPT !.deferred = TRUE], cmds |-> <<>>, transition |-> "defer_initial", ran |-> <<>>]
        ELSE
        [next |-> state, vars |-> v, cmds |-> <<>>, transition |-> "none", ran |-> <<>>]
    [] event = "registration_failed" ->
        IF state \in {"Registering"} THEN
          [next |-> "Idle", vars |-> v, cmds |-> <<>>, transition |-> "fail_registration", ran |-> <<>>]
        ELSE
        IF state \in {"RegisteringDuringDispatch"} THEN
          [next |-> "Dispatching", vars |-> v, cmds |-> <<>>, transition |-> "fail_registration_during_dispatch", ran |-> <<>>]
        ELSE
        [next |-> state, vars |-> v, cmds |-> <<>>, transition |-> "none", ran |-> <<>>]
    [] event = "remove_query" ->
        IF state \in {"Idle", "Stranded"} THEN
          [next |-> state, vars |-> v, cmds |-> <<>>, transition |-> "remove", ran |-> <<>>]
        ELSE
        [next |-> state, vars |-> v, cmds |-> <<>>, transition |-> "none", ran |-> <<>>]
    [] event = "write" ->
        IF state \in {"Idle", "Dispatching", "Stranded"} THEN
          [next |-> state, vars |-> v, cmds |-> <<>>, transition |-> "accept_write", ran |-> <<>>]
        ELSE
        [next |-> state, vars |-> v, cmds |-> <<>>, transition |-> "none", ran |-> <<>>]
    [] event = "request_notify" ->
        IF state \in {"Idle", "Stranded"} THEN
          [next |-> state, vars |-> v, cmds |-> <<>>, transition |-> "accept_notify", ran |-> <<>>]
        ELSE
        IF state \in {"Dispatching"} THEN
          [next |-> state, vars |-> [v EXCEPT !.deferred = TRUE], cmds |-> <<"defer_notify">>, transition |-> "defer", ran |-> <<>>]
        ELSE
        [next |-> state, vars |-> v, cmds |-> <<>>, transition |-> "none", ran |-> <<>>]
    [] event = "evaluate" ->
        IF state \in {"Idle"} /\ msg.acquire THEN
          [next |-> "Acquiring", vars |-> v, cmds |-> <<"acquire_read">>, transition |-> "start_read", ran |-> <<>>]
        ELSE
        IF state \in {"Idle"} THEN
          [next |-> "Staging", vars |-> v, cmds |-> <<>>, transition |-> "start_staging", ran |-> <<>>]
        ELSE
        [next |-> state, vars |-> v, cmds |-> <<>>, transition |-> "none", ran |-> <<>>]
    [] event = "acquired" ->
        IF state \in {"Acquiring"} THEN
          [next |-> "StagingOwned", vars |-> v, cmds |-> <<>>, transition |-> "stage_owned", ran |-> <<>>]
        ELSE
        [next |-> state, vars |-> v, cmds |-> <<>>, transition |-> "none", ran |-> <<>>]
    [] event = "staged" ->
        IF state \in {"Staging"} THEN
          [next |-> "Publishing", vars |-> v, cmds |-> <<>>, transition |-> "finish_staging", ran |-> <<>>]
        ELSE
        IF state \in {"StagingOwned"} THEN
          [next |-> "Ending", vars |-> v, cmds |-> <<"commit_read">>, transition |-> "end_read", ran |-> <<>>]
        ELSE
        [next |-> state, vars |-> v, cmds |-> <<>>, transition |-> "none", ran |-> <<>>]
    [] event = "ended" ->
        IF state \in {"Ending"} THEN
          [next |-> "Publishing", vars |-> v, cmds |-> <<>>, transition |-> "finish_read", ran |-> <<>>]
        ELSE
        [next |-> state, vars |-> v, cmds |-> <<>>, transition |-> "none", ran |-> <<>>]
    [] event = "published" ->
        IF state \in {"Publishing"} THEN
          [next |-> "Idle", vars |-> [v EXCEPT !.owe_all = FALSE], cmds |-> <<>>, transition |-> "finish_publication", ran |-> <<>>]
        ELSE
        [next |-> state, vars |-> v, cmds |-> <<>>, transition |-> "none", ran |-> <<>>]
    [] event = "dispatch" ->
        IF state \in {"Idle"} THEN
          [next |-> "Dispatching", vars |-> v, cmds |-> <<>>, transition |-> "start_dispatch", ran |-> <<>>]
        ELSE
        [next |-> state, vars |-> v, cmds |-> <<>>, transition |-> "none", ran |-> <<>>]
    [] event = "dispatched" ->
        IF state \in {"Dispatching"} /\ v.deferred THEN
          [next |-> "Idle", vars |-> [v EXCEPT !.deferred = FALSE], cmds |-> <<"evaluate_deferred">>, transition |-> "dispatch_deferred", ran |-> <<>>]
        ELSE
        IF state \in {"Dispatching"} THEN
          [next |-> "Idle", vars |-> v, cmds |-> <<>>, transition |-> "finish_dispatch", ran |-> <<>>]
        ELSE
        [next |-> state, vars |-> v, cmds |-> <<>>, transition |-> "none", ran |-> <<>>]
    [] event = "query_failed" ->
        IF state \in {"Staging", "StagingOwned"} THEN
          [next |-> state, vars |-> v, cmds |-> <<"record_query_failure">>, transition |-> "stage_query_failure", ran |-> <<>>]
        ELSE
        [next |-> state, vars |-> v, cmds |-> <<>>, transition |-> "none", ran |-> <<>>]
    [] event = "callback_failed" ->
        IF state \in {"Dispatching"} THEN
          [next |-> state, vars |-> v, cmds |-> <<>>, transition |-> "report_callback_failure", ran |-> <<>>]
        ELSE
        [next |-> state, vars |-> v, cmds |-> <<>>, transition |-> "none", ran |-> <<>>]
    [] event = "fault" ->
        IF state \in {"Acquiring", "StagingOwned", "Ending"} THEN
          [next |-> "Recovering", vars |-> [v EXCEPT !.owe_all = TRUE], cmds |-> <<"abort_read">>, transition |-> "fail_read", ran |-> <<>>]
        ELSE
        IF state \in {"Staging"} THEN
          [next |-> "Recovering", vars |-> [v EXCEPT !.owe_all = TRUE], cmds |-> <<>>, transition |-> "fail_without_read", ran |-> <<>>]
        ELSE
        IF state \in {"Dispatching"} THEN
          [next |-> state, vars |-> [v EXCEPT !.owe_all = TRUE], cmds |-> <<>>, transition |-> "fail_dispatch", ran |-> <<>>]
        ELSE
        [next |-> state, vars |-> v, cmds |-> <<>>, transition |-> "none", ran |-> <<>>]
    [] event = "recovered" ->
        IF state \in {"Recovering"} THEN
          [next |-> "Idle", vars |-> v, cmds |-> <<>>, transition |-> "finish_recovery", ran |-> <<>>]
        ELSE
        [next |-> state, vars |-> v, cmds |-> <<>>, transition |-> "none", ran |-> <<>>]
    [] event = "cleanup_failed" ->
        IF state \in {"Recovering"} THEN
          [next |-> "Stranded", vars |-> v, cmds |-> <<>>, transition |-> "strand", ran |-> <<>>]
        ELSE
        [next |-> state, vars |-> v, cmds |-> <<>>, transition |-> "none", ran |-> <<>>]
    [] event = "restore" ->
        IF state \in {"Stranded"} /\ msg.autocommit THEN
          [next |-> "Idle", vars |-> v, cmds |-> <<>>, transition |-> "restore", ran |-> <<>>]
        ELSE
        [next |-> state, vars |-> v, cmds |-> <<>>, transition |-> "none", ran |-> <<>>]

====
