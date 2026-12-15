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

# run_tlc DIR MODULE: TLC's exit status is non-zero for a failed check and
# for a crash alike, so the callers read the log. Its states go when it
# ends: the log holds the verdict, and kept states fill the disk.
run_tlc() {
    ln -s "$logs/${1##*/}.log" "$1/tlc.log"
    (cd "$1" && java -XX:+UseParallelGC -XX:ActiveProcessorCount=1 -cp "$jar" tlc2.TLC -workers 1 \
        -metadir "$1/states" -config "$2.cfg" "$2.tla" >"$1/tlc.log" 2>&1) || true
    rm -rf "$1/states"
}

# record_steps DIR: put the suite's recorded steps and their check in DIR.
record_steps() {
    local dir="$1"
    mkdir -p "$dir"
    cp "$formal"/StepTrace.tla "$formal"/StepTrace.cfg "$formal"/StepUncovered.tla \
        "$formal"/MasterMachine.tla "$formal"/NotifyMachine.tla "$formal"/PeerMachine.tla \
        "$formal"/ReplicaMachine.tla "$dir/"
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
run_tlc "$work/steps" StepTrace
if ! grep -q "Model checking completed. No error has been found" "$work/steps/tlc.log"; then
    grep -v '^Parsing\|^Semantic' "$work/steps/tlc.log" | cut -c1-2000 >&2
    echo "error: a recorded C++ step is not what the TLA+ operator returns, or a transition is never taken" >&2
    exit 1
fi
steps=$(grep -c '^[ ,] \[state' "$work/steps/StepRecords.tla" || true)
echo "traces: $steps distinct recorded steps agree with the generated TLA+ operators; every transition taken"

# The same records against a TLA+ operator with one comparison changed: the
# check must say so, or it could not have caught the printers disagreeing.
mkdir -p "$work/steps-mutant"
cp "$work"/steps/*.tla "$work"/steps/*.cfg "$work/steps-mutant/"
from='IF state \in {"Live"} /\ (msg.seq <= v.seq) THEN'
to='IF state \in {"Live"} /\ (msg.seq < v.seq) THEN'
if ! grep -qF -- "$from" "$work/steps-mutant/ReplicaMachine.tla"; then
    echo "error: step mutant: site not found in ReplicaMachine.tla" >&2
    exit 1
fi
FROM="$from" TO="$to" awk '
    {
        rest = $0; out = ""
        while ((i = index(rest, ENVIRON["FROM"])) > 0) {
            out = out substr(rest, 1, i - 1) ENVIRON["TO"]
            rest = substr(rest, i + length(ENVIRON["FROM"]))
        }
        print out rest
    }' "$work/steps-mutant/ReplicaMachine.tla" >"$work/steps-mutant/ReplicaMachine.tla.new"
mv "$work/steps-mutant/ReplicaMachine.tla.new" "$work/steps-mutant/ReplicaMachine.tla"
run_tlc "$work/steps-mutant" StepTrace
if ! grep -q '"step disagrees"' "$work/steps-mutant/tlc.log"; then
    grep -v '^Parsing\|^Semantic' "$work/steps-mutant/tlc.log" | cut -c1-2000 >&2
    echo "error: a changed TLA+ operator still agrees with every recorded step: the check cannot go red" >&2
    exit 1
fi
echo "traces: a changed TLA+ operator disagrees with a recorded step, as it must"

# ── Whole runs against formal/Sync.tla ──────────────────────────────
runs="${SQLPIPE_TRACE_RUNS:-100}"
run_steps="${SQLPIPE_TRACE_STEPS:-150}"
seed="${SQLPIPE_TRACE_SEED:-1}"

# record_runs DIR HARNESS: record the runs into DIR and have TLC walk them.
record_runs() {
    local dir="$1" harness="$2"
    mkdir -p "$dir"
    cp "$formal"/Sync.tla "$formal"/SyncTrace.tla "$formal"/SyncTrace.cfg \
        "$formal"/ReplicaMachine.tla "$formal"/MasterMachine.tla "$dir/"
    if ! "$harness" "$runs" "$run_steps" "$seed" "$dir/SyncTraces.tla" >"$dir/harness.log" 2>&1; then
        cat "$dir/harness.log" >&2
        echo "error: the harness failed while recording runs" >&2
        exit 1
    fi
    run_tlc "$dir" SyncTrace
}

(cd "$root" && cv build/world_trace >"$work/build.log" 2>&1) || { cat "$work/build.log" >&2; exit 1; }
record_runs "$work/runs" "$root/build/world_trace"
if ! grep -q "Model checking completed. No error has been found" "$work/runs/tlc.log"; then
    grep -v '^Parsing\|^Semantic' "$work/runs/tlc.log" | cut -c1-3000 >&2
    echo "error: a recorded C++ run is not a behaviour of formal/Sync.tla." >&2
    echo "  TLC's last state gives the run (t) and the state it could not get past (i);" >&2
    echo "  record them again with build/world_trace to read what the code did there." >&2
    exit 1
fi
sed -n 's/^world_trace: /traces: /p' "$work/runs/harness.log"
echo "traces: every recorded run is a behaviour of formal/Sync.tla"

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
    if ! grep -q "Deadlock reached\|is violated" "$work/fault-$name/tlc.log"; then
        grep -v '^Parsing\|^Semantic' "$work/fault-$name/tlc.log" | cut -c1-2000 >&2
        echo "error: fault $name: TLC accepts every run of a broken executor: the check cannot go red" >&2
        exit 1
    fi
    echo "traces: fault $name is refused, as it must be"
}

# A master that does not close its capture session when a diff completes.
reject_fault session-left-open 'else stash_session();' 'else {}'

# A master that reads "written since the buckets were compared" from its
# own session (the defect fixed with Round::since).
reject_fault round-reads-master-session \
    'auto touched = self.session_rowids(round->since.get());' \
    'auto touched = self.session_rowids(self.session.get());'

# A restarted master that takes no sequence number.
reject_fault restart-without-mark \
    'if (detail::read_seq(db, started_key()) != 0) {' 'if (false) {'

# A replica that keeps what it holds when a round starts: the model's
# replica begins every round holding nothing (drop_held), and a changeset
# kept across one is read as a second gap when the round is answered.
reject_fault round-keeps-held 'case K::drop_held:' 'case K::drop_held: break;'
