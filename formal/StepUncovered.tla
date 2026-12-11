---- MODULE StepUncovered ----
\* Transitions the C++ suite is excused from taking, with the reason.
\* formal/StepTrace.tla fails for a transition that is neither taken nor
\* named here, and for one that is named here and taken.

MasterUncovered == {}
PeerUncovered == {}
ReplicaUncovered == {}

====
