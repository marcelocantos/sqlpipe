----------------------------- MODULE Notify -----------------------------
\* Copyright 2026 The sqlpipe Authors
\* SPDX-License-Identifier: Apache-2.0
EXTENDS NotifyMachine, Naturals, Sequences, FiniteSets

CONSTANT MaxPublications
VARIABLE x

Subscribers == {1, 2}
Facts(acquire) == [acquire |-> acquire]
Initial(ownedByApplication, brokenRows) ==
    [state |-> NotifyInitialState, v |-> NotifyInitialVars,
     owner |-> IF ownedByApplication THEN "application" ELSE "nobody",
     badRows |-> brokenRows, wanted |-> Subscribers, staged |-> {}, failed |-> {},
     generation |-> 0, batches |-> <<>>, delivered |-> [i \in Subscribers |-> 0],
     goodMissing |-> {}, requested |-> FALSE, runnable |-> TRUE, faults |-> 2,
     cancelled |-> FALSE, ownershipViolation |-> FALSE, orderViolation |-> FALSE, blocked |-> FALSE]

Init == \E app \in BOOLEAN, bad \in SUBSET Subscribers : x = Initial(app, bad)

OwnsRead == x.owner = "watch"

\* The generated commands drive the environment and the executor here.
\* Every callback batch holds its original publication even if a mutant
\* lets a second evaluation run before the batch is drained.
Cmds(t) == {t.cmds[i] : i \in DOMAIN t.cmds}

Core(t) ==
    \* Finishing owned statements does not run a VM. The held cancel
    \* flag in a fault schedule therefore cannot prevent discard_read.
    [x EXCEPT !.state = t.next, !.v = t.vars,
     !.owner = CASE "acquire_read" \in Cmds(t) -> "watch"
                 [] OwnsRead /\ Cmds(t) \cap {"release_read", "discard_read"} # {} -> "nobody"
                 [] OTHER -> @,
     !.ownershipViolation = @ \/
        (x.owner = "application" /\
            \E cmd \in Cmds(t) : cmd \in {"release_read", "discard_read"})]

Step(e, facts) == NotifyStep(x.state, x.v, e, facts, <<>>)
Take(e, facts) ==
    LET t == Step(e, facts) IN
    /\ t.transition # "none"
    /\ x' = Core(t)
Plain(e) == Take(e, Facts(FALSE))

Evaluate ==
    /\ x.state = "Idle"
    /\ x.runnable /\ x.wanted # {}
    /\ x.generation < MaxPublications
    /\ LET facts == Facts(x.owner = "nobody")
           t == Step("evaluate", facts)
       IN /\ t.transition # "none"
          /\ x' = [Core(t) EXCEPT
                    !.staged = IF x.v.owe_all THEN Subscribers ELSE x.wanted,
                    !.failed = {}, !.wanted = {}, !.requested = FALSE, !.runnable = FALSE,
                    !.cancelled = FALSE]

FailQuery ==
    /\ x.state \in {"Staging", "StagingOwned"}

    /\ \E i \in (x.staged \cap x.badRows) \ x.failed :
        LET t == Step("query_failed", Facts(FALSE))
            local == "record_query_failure" \in Cmds(t)
            fault == Step("fault", Facts(FALSE))
        IN IF local
           THEN x' = [Core(t) EXCEPT !.failed = @ \cup {i}]
           ELSE /\ fault.transition # "none"
                /\ x' = [Core(fault) EXCEPT
                           !.blocked = @ \/ (x.staged \ x.badRows # {}),
                           !.staged = {}, !.wanted = {i}, !.runnable = TRUE]

Publish ==
    LET t == Step("published", Facts(FALSE))
        healthy == x.staged \ x.failed
        batch == [gen |-> x.generation + 1, remaining |-> healthy]
    IN /\ t.transition # "none"
       /\ x' = [Core(t) EXCEPT
                  !.generation = @ + 1, !.batches = <<batch>> \o @,
                  !.goodMissing = @ \cup {<<i, batch.gen>> : i \in healthy}]

Deliver ==
    /\ x.state = "Dispatching"
    /\ Len(x.batches) > 0
    /\ \E i \in Head(x.batches).remaining :
        LET gen == Head(x.batches).gen IN
        x' = [x EXCEPT !.batches[1].remaining = @ \ {i},
                       !.delivered[i] = gen,
                       !.goodMissing = @ \ {<<i, gen>>},
                       !.orderViolation = @ \/ gen <= x.delivered[i]]

Nested(e, affected) ==
    /\ x.generation < MaxPublications
    /\ ~x.requested
    /\ LET t == Step(e, Facts(FALSE))
       IN /\ t.transition # "none"
          /\ x' = [Core(t) EXCEPT
                     !.wanted = @ \cup affected, !.requested = TRUE,
                     !.runnable = @ \/ "evaluate_deferred" \in Cmds(t)]

FinishDispatch ==
    /\ x.state = "Dispatching"
    /\ Len(x.batches) > 0
    /\ Head(x.batches).remaining = {}
    /\ LET t == Step("dispatched", Facts(FALSE))
       IN /\ t.transition # "none"
          /\ x' = [Core(t) EXCEPT
                     !.batches = Tail(@),
                     !.runnable = @ \/ "evaluate_deferred" \in Cmds(t),
                     !.blocked = @ \/ (x.wanted # {} /\ ~x.runnable /\
                                      "evaluate_deferred" \notin Cmds(t))
                                    \/ (\E pair \in x.goodMissing : pair[2] = Head(x.batches).gen)]

BatchFault ==
    /\ x.faults > 0
    /\ x.state \in {"Acquiring", "Staging", "StagingOwned", "Ending"}
    /\ LET t == Step("fault", Facts(FALSE))
       IN /\ t.transition # "none"
          /\ \E held \in BOOLEAN:
              x' = [Core(t) EXCEPT
                     !.wanted = @ \cup x.staged, !.staged = {}, !.faults = @ - 1,
                     !.runnable = TRUE, !.cancelled = held]

Next ==
    \/ Evaluate
    \/ Plain("acquired")
    \/ /\ x.staged \cap x.badRows \subseteq x.failed
       /\ Plain("staged")
    \/ Plain("ended")
    \/ FailQuery
    \/ Publish
    \/ /\ x.state = "Idle" /\ Len(x.batches) > 0 /\ Plain("dispatch")
    \/ Deliver
    \/ /\ x.state = "Dispatching" /\ Nested("request_notify", Subscribers)
    \/ /\ x.state = "Dispatching"
       /\ x.generation < MaxPublications /\ ~x.requested
       /\ Plain("register_query")
    \/ /\ x.state = "RegisteringDuringDispatch" /\ Nested("registered", {2})
    \/ /\ x.state = "RegisteringDuringDispatch" /\ Nested("registration_failed", {})
    \/ /\ x.state = "Idle" /\ x.generation = 0 /\ Nested("register_query", {})
    \/ /\ x.state = "Registering" /\ (Plain("registered") \/ Plain("registration_failed"))
    \/ FinishDispatch
    \/ BatchFault
    \/ /\ x.state = "Dispatching" /\ x.faults > 0
       /\ \E event \in {"fault", "callback_failed"} :
           LET t == Step(event, Facts(FALSE))
           IN /\ t.transition # "none"
              /\ x' = [Core(t) EXCEPT !.faults = @ - 1]
    \/ Plain("recovered")

Spec == Init /\ [][Next]_x /\ WF_x(Next)

ReturnsToIdle == (x.state # "Idle") ~> (x.state = "Idle")
MonotoneDelivery == ~x.orderViolation
OwnTransactionOnly == ~x.ownershipViolation
IndependentDelivery == ~x.blocked
NoOwnedReadAtRest ==
    OwnsRead => x.state \in {"Acquiring", "StagingOwned", "Ending", "Recovering"}
NoMutationWhileReading ==
    x.state \in {"Acquiring", "Staging", "StagingOwned", "Ending"} =>
        \A event \in {"register_query", "remove_query", "request_notify"} :
            Step(event, Facts(FALSE)).transition = "none"
=============================================================================
