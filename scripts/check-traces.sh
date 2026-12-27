#!/usr/bin/env bash
# Copyright 2026 The sqlpipe Authors
# SPDX-License-Identifier: Apache-2.0
#
# Hold the shipped C++ to the TLA+ models.
#
# Steps. The C++ suite runs with every session-machine step recorded
# (tests/doctest_main.cpp, SQLPIPE_STEP_TRACE). TLC then evaluates the TLA+
# operator generated from the same definition on each recorded state,
# event, facts, outcomes and extern values, and the two must agree
# (formal/StepTrace.tla). The suite must also have taken every transition
# of every machine, apart from those formal/StepUncovered.tla excuses.
# This holds machgen's two printers to each other.
#
# Runs. tests/world_trace.cpp drives a real Master and two Replicas as
# formal/Sync.tla's environment would and writes the model's variables
# down after every action. TLC must accept every recorded run as a
# behaviour of Sync.tla (formal/SyncTrace.tla). This holds the hand-written
# executor to what the model says its effects and commands mean.
#
# Each check is also run against a seeded fault and must fail.
#
# Needs build/sqlpipe_tests (cv test builds it), cv and Java. Used by
# scripts/gate.sh. SQLPIPE_TRACE_RUNS, SQLPIPE_TRACE_STEPS and
# SQLPIPE_TRACE_SEED change how many runs are recorded, how long each is
# and where the schedule starts (100, 150 and 1). SQLPIPE_STEP_RECORDS
# names a StepRecords.tla a run of the suite has already written, to save
# running it again (the gate's own `cv test` writes one).
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
formal="$root/formal"
jar="$formal/tla2tools.jar"
[[ -f "$jar" ]] || { echo "error: $jar is missing; run scripts/run-tlc.sh once" >&2; exit 1; }
[[ -x "$root/build/sqlpipe_tests" ]] || { echo "error: build/sqlpipe_tests is missing; run cv test" >&2; exit 1; }

mkdir -p "$root/build/tlc-logs"
logs="$(mktemp -d "$root/build/tlc-logs/traces.XXXXXX")"
echo "traces: TLC logs in $logs"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# Every check below first records what TLC is to read, then declares itself
# into a plan. All of them are run together at the end, a few at a time
# (SQLPIPE_TRACE_JOBS, 2), each on one worker, and one whose recorded files
# and tools are byte-identical to a pass it already has is reused instead
# (scripts/tlc_exec.py says what a result depends on; SQLPIPE_GATE_FORCE=1
# runs everything). In practice only the two step checks are: world_trace
# records different round aliases in each process on the same seed, so its
# runs are new bytes each time. TLC's exit status is non-zero for a failed check and for
# a crash alike, so the logs are read.
plan="$work/plan"
: >"$plan"
declare_check() { printf '%s\0' "$@" >>"$plan"; }
sep=$'\x1f'

# record_steps DIR: put the suite's recorded steps in DIR.
record_steps() {
    local dir="$1"
    mkdir -p "$dir"
    if [[ -n "${SQLPIPE_STEP_RECORDS:-}" ]]; then
        cp "$SQLPIPE_STEP_RECORDS" "$dir/StepRecords.tla"
    elif ! SQLPIPE_STEP_TRACE="$dir/StepRecords.tla" "$root/build/sqlpipe_tests" \
            >"$dir/suite.log" 2>&1; then
        tail -40 "$dir/suite.log" >&2
        echo "error: the C++ suite failed while recording steps" >&2
        exit 1
    fi
}

record_steps "$work/steps"
declare_check pass steps StepTrace StepTrace "" \
    "error: a recorded C++ step is not what the TLA+ operator returns, or a transition is never taken" \
    "" 1 0 1 StepRecords.tla "$work/steps/StepRecords.tla"

# The same records against a TLA+ operator with one comparison changed: the
# check must say so, or it could not have caught the printers disagreeing.
declare_check mutant steps-mutant StepTrace StepTrace '"step disagrees"' \
    "error: a changed TLA+ operator still agrees with every recorded step: the check cannot go red" \
    "" 1 1 1 \
    ReplicaMachine 'IF state \in {"Live"} /\ (msg.seq <= v.seq) THEN' \
                   'IF state \in {"Live"} /\ (msg.seq < v.seq) THEN' \
    StepRecords.tla "$work/steps/StepRecords.tla"

# ── Whole runs against formal/Sync.tla ──────────────────────────────
runs="${SQLPIPE_TRACE_RUNS:-100}"
run_steps="${SQLPIPE_TRACE_STEPS:-150}"
seed="${SQLPIPE_TRACE_SEED:-1}"

# record_runs DIR HARNESS: record the runs into DIR.
record_runs() {
    local dir="$1" harness="$2"
    mkdir -p "$dir"
    if ! "$harness" "$runs" "$run_steps" "$seed" "$dir/SyncTraces.tla" >"$dir/harness.log" 2>&1; then
        cat "$dir/harness.log" >&2
        echo "error: the harness failed while recording runs" >&2
        exit 1
    fi
}

(cd "$root" && cv build/world_trace >"$work/build.log" 2>&1) || { cat "$work/build.log" >&2; exit 1; }
record_runs "$work/runs" "$root/build/world_trace"
declare_check pass runs SyncTrace SyncTrace "" \
    "error: a recorded C++ run is not a behaviour of formal/Sync.tla.
  TLC's last state gives the run (t) and the state it could not get past (i);
  record them again with build/world_trace to read what the code did there." \
    "" 1 0 1 SyncTraces.tla "$work/runs/SyncTraces.tla"

# reject_fault NAME FROM TO: build the harness on a copy of the library in
# which the one line containing the fixed string FROM contains TO instead,
# record the same runs, and require TLC to refuse one.
reject_fault() {
    local name="$1" from="$2" to="$3"
    mkdir -p "$root/build/mutant"
    if [[ "$(grep -cF -- "$from" "$root/dist/sqlpipe.cpp")" != 1 ]]; then
        echo "error: fault $name: site not found exactly once in dist/sqlpipe.cpp: $from" >&2
        exit 1
    fi
    FROM="$from" TO="$to" awk '
        {
            i = index($0, ENVIRON["FROM"])
            if (i > 0) $0 = substr($0, 1, i - 1) ENVIRON["TO"] substr($0, i + length(ENVIRON["FROM"]))
            print
        }' "$root/dist/sqlpipe.cpp" >"$root/build/mutant/sqlpipe.cpp"
    (cd "$root" && cv build/mutant/world_trace >"$work/build.log" 2>&1) || { cat "$work/build.log" >&2; exit 1; }
    record_runs "$work/fault-$name" "$root/build/mutant/world_trace"
    declare_check mutant "fault-$name" SyncTrace SyncTrace "Deadlock reached${sep}is violated" \
        "error: fault $name: TLC accepts every run of a broken executor: the check cannot go red" \
        "" 1 0 1 SyncTraces.tla "$work/fault-$name/SyncTraces.tla"
    faults="$faults $name"
}
faults=""

# A master that does not close its capture session when a diff completes.
reject_fault session-left-open 'else stash_session();' 'else {}'

# A master that reads "written since the buckets were compared" from its
# own session (the defect fixed with Round::since).
reject_fault round-reads-master-session \
    'const auto written = extract_changeset(round.since.get());' \
    'const auto written = extract_changeset(session.get());'

# A restarted master that takes no sequence number.
reject_fault restart-without-mark \
    'if (detail::read_seq(db, started_key()) != 0) {' 'if (false) {'

# A replica that keeps what it holds when a round starts: the model's
# replica begins every round holding nothing (drop_held), and a changeset
# kept across one is read as a second gap when the round is answered.
reject_fault round-keeps-held 'case K::drop_held:' 'case K::drop_held: break;'

python3 -I "$root/scripts/tlc_exec.py" --root "$root" --workers "${SQLPIPE_TRACE_JOBS:-2}" \
    --rule traces --plan "$plan" --logs "$logs" --summary "$root/build/tlc-summary.traces"

steps=$(grep -c '^[ ,] \[state' "$work/steps/StepRecords.tla" || true)
echo "traces: $steps distinct recorded steps agree with the generated TLA+ operators; every transition taken"
echo "traces: a changed TLA+ operator disagrees with a recorded step, as it must"
sed -n 's/^world_trace: /traces: /p' "$work/runs/harness.log"
echo "traces: every recorded run is a behaviour of formal/Sync.tla"
for name in $faults; do
    echo "traces: fault $name is refused, as it must be"
done
