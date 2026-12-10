#!/usr/bin/env bash
# Copyright 2026 The sqlpipe Authors
# SPDX-License-Identifier: Apache-2.0
#
# Model-check the session machines (formal/Sync.tla over the generated
# ReplicaMachine.tla and MasterMachine.tla). Each configuration must pass,
# and a copy of the model with one seeded fault must violate a named
# invariant: a run that cannot go red proves nothing. The mutants are made
# from the current generated specs on every run, so they cannot drift.
#
# Used by scripts/gate.sh. One configuration alone:
#   scripts/run-tlc.sh SyncSafety
#
# The pattern, and the pinned TLC release, follow pigeon's
# scripts/ci-run-tlc.sh.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
formal="$root/formal"
jar="$formal/tla2tools.jar"

# v1.7.4 is a final release whose asset does not change. Do not pin a
# prerelease tag: those assets are rebuilt in place.
jar_url="https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar"
jar_sha="936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88"
sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    else
        shasum -a 256 "$1" | awk '{print $1}'
    fi
}
if [[ ! -f "$jar" ]] || [[ "$(sha256_of "$jar")" != "$jar_sha" ]]; then
    fetched="$(mktemp)"
    curl --fail --location --silent --show-error --proto '=https' \
        --max-time 300 -o "$fetched" "$jar_url"
    if [[ "$(sha256_of "$fetched")" != "$jar_sha" ]]; then
        rm -f "$fetched"
        echo "error: tla2tools.jar sha256 mismatch" >&2
        exit 1
    fi
    mv "$fetched" "$jar"
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# tlc DIR CONFIG LOG: check DIR/Sync.tla under DIR/CONFIG.cfg. TLC's exit
# status is not the result (it is non-zero for a violation and for a crash
# alike), so the callers read the log.
tlc() {
    local dir="$1" config="$2" log="$3"
    if ! java -XX:+UseParallelGC -cp "$jar" tlc2.TLC -deadlock -workers auto \
        -metadir "$work/states.$config.$$.$RANDOM" \
        -config "$dir/$config.cfg" "$dir/Sync.tla" >"$log" 2>&1; then
        echo "TLC exited non-zero" >>"$log"
    fi
}

check_passes() {
    local config="$1" log="$work/$1.log"
    tlc "$formal" "$config" "$log"
    if ! grep -q "Model checking completed. No error has been found" "$log"; then
        cat "$log" >&2
        echo "error: TLC did not pass $config" >&2
        exit 1
    fi
    echo "tlc: $config passed ($(grep -E 'distinct states found' "$log" | tail -1 | sed 's/^[^,]*, //;s/ found.*//'))"
}

# check_mutant NAME CONFIG VERDICT MODULE FROM TO [MODULE FROM TO ...]:
# copy the model, rewrite each line of MODULE.tla that contains the fixed
# string FROM so that it contains TO, and require TLC's log under CONFIG to
# contain VERDICT (the line that names what was violated).
check_mutant() {
    local name="$1" config="$2" verdict="$3"
    shift 3
    local dir="$work/$name" log="$work/$name.log"
    mkdir -p "$dir"
    cp "$formal"/Sync.tla "$formal"/ReplicaMachine.tla "$formal"/MasterMachine.tla \
        "$formal/$config.cfg" "$dir/"
    while [[ $# -ge 3 ]]; do
        local module="$1" from="$2" to="$3"
        shift 3
        if ! grep -qF -- "$from" "$dir/$module.tla"; then
            echo "error: mutant $name: site not found in $module.tla: $from" >&2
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
            }' "$dir/$module.tla" >"$dir/$module.tla.new"
        mv "$dir/$module.tla.new" "$dir/$module.tla"
    done
    tlc "$dir" "$config" "$log"
    if ! grep -qF -- "$verdict" "$log"; then
        cat "$log" >&2
        echo "error: mutant $name did not produce \"$verdict\": the run cannot go red" >&2
        exit 1
    fi
    echo "tlc: mutant $name fails as it must ($verdict)"
}

if [[ $# -gt 0 ]]; then
    for config in "$@"; do check_passes "$config"; done
    exit 0
fi

# The Peer machine is generated like the others but is not part of the
# Sync model; check that its step operator is at least well-formed TLA+.
parse_log="$work/PeerMachine.parse.log"
if ! java -cp "$jar" tla2sany.SANY "$formal/PeerMachine.tla" >"$parse_log" 2>&1 ||
    grep -qE "^\*\*\* Errors|Parse Error|Fatal errors" "$parse_log"; then
    cat "$parse_log" >&2
    echo "error: formal/PeerMachine.tla does not parse" >&2
    exit 1
fi
echo "tlc: PeerMachine parses"

check_passes SyncSafety
check_passes SyncRounds
check_passes SyncFanout
check_passes SyncLive

live_broken="Error: Invariant LiveMatchesHistory is violated."

# A master that restarts an open round on a duplicate BucketHashes and
# reads a RowHashes against ranges it did not answer: the replica goes Live
# holding a row the master deleted.
check_mutant duplicate-restarts-round SyncSafety "$live_broken" \
    MasterMachine 'IF state \in {"AwaitingRowHashes"} /\ (msg.round /= 0) THEN' \
                  'IF FALSE THEN' \
    MasterMachine 'IF state \in {"AwaitingRowHashes"} /\ ~(msg.ranges_match) THEN' \
                  'IF FALSE THEN'

# A replica that still claims its sequence after a partial diff: the master
# replays queued changesets onto rows that are already past them.
check_mutant partial-keeps-sequence SyncRounds "$live_broken" \
    ReplicaMachine 'ReplicaClaimedSeq(v) == (IF v.dirty THEN (0 - 1) ELSE v.seq)' \
                   'ReplicaClaimedSeq(v) == v.seq'

# A replica that drops a changeset arriving before it is Live: a transport
# that keeps delivering the replayed changeset first keeps it behind.
check_mutant early-changeset-dropped SyncLive \
    "Error: Temporal properties were violated." \
    ReplicaMachine 'cmds |-> <<"hold_changeset">>, transition |-> "changeset_early"' \
                   'cmds |-> <<>>, transition |-> "changeset_early"'

echo "tlc: 4 configurations passed; 3 mutants failed as they must"
