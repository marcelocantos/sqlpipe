#!/usr/bin/env bash
# Copyright 2026 The sqlpipe Authors
# SPDX-License-Identifier: Apache-2.0
#
# Hold the shipped C++ to the TLA+ it was generated beside.
#
# Steps. The C++ suite runs with every session-machine step recorded
# (tests/doctest_main.cpp, SQLPIPE_STEP_TRACE). TLC then evaluates the TLA+
# operator generated from the same definition on each recorded state,
# event, facts, outcomes and extern values, and the two must agree
# (formal/StepTrace.tla). The suite must also have taken every transition
# of every machine, apart from those formal/StepUncovered.tla excuses.
#
# Needs build/sqlpipe_tests (cv test builds it) and Java. Used by
# scripts/gate.sh.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
formal="$root/formal"
jar="$formal/tla2tools.jar"
[[ -f "$jar" ]] || { echo "error: $jar is missing; run scripts/run-tlc.sh once" >&2; exit 1; }
[[ -x "$root/build/sqlpipe_tests" ]] || { echo "error: build/sqlpipe_tests is missing; run cv test" >&2; exit 1; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# run_tlc DIR MODULE: TLC's exit status is non-zero for a failed check and
# for a crash alike, so the callers read the log.
run_tlc() {
    (cd "$1" && java -XX:+UseParallelGC -cp "$jar" tlc2.TLC -workers 1 \
        -metadir "$1/states" -config "$2.cfg" "$2.tla" >"$1/tlc.log" 2>&1) || true
}

# check_steps DIR: record the suite's steps into DIR and check them.
record_steps() {
    local dir="$1"
    mkdir -p "$dir"
    cp "$formal"/StepTrace.tla "$formal"/StepTrace.cfg "$formal"/StepUncovered.tla \
        "$formal"/MasterMachine.tla "$formal"/PeerMachine.tla "$formal"/ReplicaMachine.tla "$dir/"
    if ! SQLPIPE_STEP_TRACE="$dir/StepRecords.tla" "$root/build/sqlpipe_tests" \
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
