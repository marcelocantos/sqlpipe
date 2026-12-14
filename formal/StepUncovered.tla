---- MODULE StepUncovered ----
\* Transitions the C++ suite is excused from taking, with the reason.
\* formal/StepTrace.tla fails for a transition that is neither taken nor
\* named here, and for one that is named here and taken.

MasterUncovered == {}
NotifyUncovered == {}
PeerUncovered == {}

\* held_later: a released changeset finds the replica no longer Live.
\* Nothing the executor does leads there now. The one step that leaves
\* Live during a release and carries on (held_gap) drops every held
\* changeset, since the round it starts answers for them; an apply that
\* fails or is refused throws, which ends the release. The transition
\* stays so that a released changeset has a defined step if either ever
\* changes, and this line fails the day the suite takes it.
\* shed_later: the same, for the sequence a full buffer shed. It is shown
\* to the machine after the held changesets, and a round started among
\* them has dropped it with them.
ReplicaUncovered == {"held_later", "shed_later"}

====
