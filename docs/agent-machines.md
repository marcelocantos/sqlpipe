# State machines and formal checks

Read [the design principles](principles.md) before designing on sqlpipe.

## Model obligations and limits, mutants, properties, traces, Postgres, Peer and effect coverage

- **The model.** `formal/Sync.tla` is the TLA+ counterpart of the
  executor: it wraps the generated `ReplicaStep`/`MasterStep` operators
  with a network that loses, duplicates and reorders, and tables as row
  sets. Beyond the network, its adversary fails effects, interrupts a
  step after its effects commit and before it sends, calls `reset()`,
  restarts the replica and the master, commits from another connection,
  changes the master's schema (under either policy) and keeps a replica
  off a broadcast. The liveness runs give the application only what a
  real one sees: the replica's state, a call that threw, and a dropped
  link (a lost message or a missed broadcast). Never let the model's
  application know that a Live replica is behind. `scripts/run-tlc.sh`
  checks `LiveMatchesHistory` (a Live replica holds exactly the master's
  rows as of the sequence it claims), `SettledAgrees` (a Live replica at
  the master's sequence with nothing in flight holds the master's rows,
  however they changed), `ErrorKeepsRows`, `LiveHoldsNothing`,
  `ClearsOnlyForARejectedRow` and `EventuallyConverged` (every replica
  ends in sync once the adversary has spent its budget), and pairs them
  with mutants that must fail. When you change
  a definition, run it; when you add an effect, command, input or extern,
  give it its meaning in `Sync.tla` too. What the model leaves out is
  listed at the top of that file: do not cite a green run for those.
- **A machine's own properties.** A definition may end with
  `properties:`: an `invariant` over the state and variables, or a `step`
  property that may also name `event`, `msg.<field>` and the machine
  after the step (`next.state`, `next.<var>`), written in the same
  expression form as guards. machgen prints them into `<Name>Machine.tla`
  and generates `formal/<Name>Any.tla`, in which the environment picks
  every event, every fact the event's transitions read and every outcome
  and extern value: the properties must hold whatever it picks, so they
  hold under any executor and any peer. An extern that reads back a
  variable's stored copy says so (`mirrors:`), and a variable the
  executor sets before the first step lists its values (`configured:`).
  `scripts/run-tlc.sh` checks each with a mutant. State here what must
  hold of the machine alone; what needs the network or the rows belongs
  in `Sync.tla`.
- **Recorded steps.** `scripts/check-traces.sh` runs the C++ suite with
  every machine step recorded (`SQLPIPE_STEP_TRACE`, through
  `<name>_step_traced` and the test seam `detail::machine_trace`, which
  is not in the header) and has TLC evaluate the generated TLA+ operator
  on each: the two printers of machgen must agree
  (`formal/StepTrace.tla`, generated). The suite must take every
  transition of every machine; one it cannot take is named, with the
  reason, in `formal/StepUncovered.tla`. The gate runs it.
- **Recorded runs.** The same script builds `tests/world_trace.cpp`,
  which drives a real Master and two Replicas as `Sync.tla`'s environment
  would (writes, another connection's commits, flush, restarts,
  converge, reset, and messages delivered, duplicated and dropped, on a
  seeded schedule) and writes the model's variables down after every
  action. TLC must accept each run as a behaviour of `Sync.tla`
  (`formal/SyncTrace.tla`): this is what holds the hand-written executor
  to what the model says its effects and commands mean. It reads what the
  code holds in memory through a second seam, `detail::probe_master` and
  `detail::probe_replica`, live only when `detail::world_probes` is set.
  The script also builds the harness on copies of `dist/sqlpipe.cpp` with
  one fault seeded in the executor, and TLC must refuse each. When you
  change what an effect or a command does, run it; when `Sync.tla` gains a
  variable, `world_trace.cpp` must write it. A rejected run names the run
  and the state: `build/world_trace 1 <steps> <seed> out.tla` records it
  again to read.
- Generated: Replica, Master (one instance per diff round, keyed by
  round id) and Peer (ownership, and when the pair counts as Live; it
  forwards to the two inner machines through effects). Both engines run
  them: `Master::Impl` and `Replica::Impl` are the only executors, and
  where one touches the database it asks `pg` (the engine operations in
  `dist/sqlpipe_pg.cpp`: read and write the sequence, hash, capture,
  build, apply) when that is set and SQLite otherwise. Do not put a
  session decision in `sqlpipe_pg.cpp`. What differs for Postgres is in
  the facts the executor supplies: one protocol version (8, so no round
  ids, partial diffs or version fallback), a sequence that is always
  trusted (the outbox is transactional and durable), no schema
  resolution, and diffs sent whole. `tests/test_session_ratchet.cpp`
  holds a Postgres replica to the SQLite cell for the same state and
  event.
  `formal/Sync.tla` models Replica and Master together. `formal/Peer.tla`
  checks the Peer machine alone, against an environment that picks every
  event and every effect outcome: it is Live only when both inner
  sessions have reported their handshake done since they were created,
  and after a failure it stays in Error until `reset()`. That model does
  not contain the inner sessions or a second Peer.
- A branch below an effect outcome may name another effect, so one
  transition can chain decisions (schema check, then bucket comparison).
  Each list of branches ends with one that has no guard, and machgen
  refuses a definition where some (state, event) could fall through.
