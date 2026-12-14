# sqlpipe design principles

This is the canonical statement. Every public header and every document
in this repository points here; `scripts/check-principles.py` fails the
gate when one does not. Other pages summarise and link; they do not
restate.

sqlpipe replicates state. It is not a way to send messages. A system
built on it should be designed around the state the replicas share, not
around packets that carry that state from one side to the other.

## 1. State, not messages

sqlpipe is shared, converging state, not a transport for messages. The
common habit is to treat it as a message queue, and not an especially
efficient one. Much of the time the queue was only ever an artefact of
the messaging systems used before: they had to move a packet, check that
it arrived, retry it and back off. sqlpipe removes the need for that
whole semantic of delivering a packet. When you design a communication
system with sqlpipe as the substrate, rethink the flow of information
from the start. Do not port the old queue design onto it.

## 2. Rows keyed by stable identity

Each side writes its own facts as rows and reacts to the state it sees.
A row is keyed by a stable identity that belongs to the fact itself: a
message by its own id, a topic by its id, the id a thing landed as in
another system. Never key by list position, by arrival order or by an
index into a collection. Position changes when anything before it
changes, so two replicas that disagree about position collide on catch-up.
Every tracked table needs a primary key, and that key is the identity the
rest of the design stands on. An `INTEGER PRIMARY KEY` is the fast path; a
text or composite key, declared `NOT NULL`, is synced by a hash of its
values, so a natural key (a message's own id) never needs a surrogate
integer.

## 3. Convergence is the delivery

When the replicas converge, the fact has been delivered. Delivery
confirmation, acknowledgement, retries, backoff and timeouts are artefacts
of message systems, and they usually do not belong on top of sqlpipe. The
convergence loop already makes every wire message regenerable, so a lost
message is recovered by the next round; an application has no reason to
recover its own. A design that reaches for an outbox table, an ack table,
a "sent" flag or a resend control should first ask whether it is really a
queue (principle 5). If it is not, delete the machinery and let each side
read the state.

## 4. The schema models the domain

A core part of the thinking behind sqlpipe is to go back to the original
idea of the relational model: the data design is an abstraction of the
domain that exists independently of its intended use. Design the schema as
a model of the domain's facts, what is true and how things relate (messages,
topics, devices and how they connect), independent of any flow, screen or
exchange that uses it. Tables shaped around one flow are the queue habit in
another form: they bake in a use, and the next use needs a new table and a
new protocol.

## 5. When a queue is genuinely right

Sometimes a queue is the real model. An ordered log of commands, where
order and exactly-once execution are the point, is one. Then model it as
what it is: rows with a stable identity and a defined order, and a
consumer that records what it has executed in the state itself. Even
then, sqlpipe supplies the delivery; the design supplies the ordering and
the execution record. Ask the question first. Most flows that look like
queues are facts that were being carried.

## 6. Upgrades never wait for idle

Because the application's state lives in sqlpipe, the idea of waiting for
a system to go idle before an upgrade or restart should largely not exist.
Ship and restart the moment the change is ready. Nobody needs to know
whether a message has arrived or whether a call is in flight: the state is
the record, and it is still there afterwards. An upgrade that loses or
disrupts anything, such as a draft, a pending action or a selection, has
found a fault in what the state captures. Fix it there, by making that
thing part of the shared state as rows, and do not hold the upgrade until
things are quiet. This is one of the deepest consequences of the other
five principles: a design with no delivery to confirm has nothing to wait
for.

## How this relates to the library's own protocol

The library's wire protocol does have acks, a changeset queue and delivery
hints. They are how sqlpipe achieves convergence, and they stay inside the
library. These principles are about applications built on top of it.

## Worked example (2026-12-14)

Standalone Jevons sent pad messages by HTTP request and response with a
45 second wait. When the replica stalled, because topics stored by list
position broke a `UNIQUE(id)` on catch-up, messages that had been delivered
showed "Not sent", and a resend button invited duplicates. All three faults
are one habit: a delivery semantic (principle 3) layered on state, over
rows keyed by position (principle 2). Writing the message as a row keyed by
its own id and letting the replicas converge removes the wait, the false
"Not sent" and the resend.

## Origin

The owner, 2026-12-14:

> A common tendency is to think of it as just a way to implement message
> queues and not a particularly efficient way at that. While sometimes that
> is genuinely the mental model we want to capture, often the use of message
> queues was simply an artefact of the fact that previously we used actual
> message queuing systems to exchange information. SQLPipe completely
> eliminates that underlying requirement to have a semantic of delivering a
> packet, checking that it's arrived, handling retries and backoffs, etc.
> When designing communication systems that have sqlpipe as the underlying
> substrate, we need to completely rethink how we envisage the flow of
> information.

The owner, 2026-12-14:

> A core part of my thinking behind SQLPipe was to go back to the original
> ideas in the relational model around having the data design as an
> abstraction that exists independently of the intended use.

The owner, 2026-12-14:

> Another core principle here is that the concept of waiting for it to be
> idle to do an upgrade should largely not exist. because SQLPipe is very
> good at storing the current state of the application, there should almost
> never be a concern that triggering an update will cause a major disruption.
> I cannot overstate how deep this point is. I don't even have to worry about
> whether a message has arrived or whether it's in the middle of an API call.

The same day the owner asked for these principles to be embedded in the
product: in `AGENTS.md`, `README.md` and `docs/`, with every public header
and document pointing to them.
