#!/usr/bin/env bash
# Copyright 2026 The sqlpipe Authors
# SPDX-License-Identifier: Apache-2.0
#
# Model-check the session machines: formal/Sync.tla over the generated
# ReplicaMachine.tla and MasterMachine.tla, and formal/Peer.tla over the
# generated PeerMachine.tla, and formal/Notify.tla over NotifyMachine.tla.
# Each configuration must pass,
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

# Use the recipe's CPU budget in cv's admission queue, TLC, and the JVM.
rule=tlc
if [[ "${1:-}" == --inner ]]; then
    rule=inner
    shift
fi
workers="$(awk -v target="!$rule" '$1 == target' "$root/cvfile" |
    sed -nE 's/.*\[needs:[^]]*[[:blank:]]cpu=([1-9][0-9]*)([[:blank:]][^]]*)?\].*/\1/p')"
if ! [[ "$workers" =~ ^[1-9][0-9]*$ ]]; then
    echo "error: cvfile needs a single integer cpu reservation for !$rule" >&2
    exit 1
fi
echo "tlc: using $workers workers"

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

mkdir -p "$root/build/tlc-logs"
logs="$(mktemp -d "$root/build/tlc-logs/models.XXXXXX")"
echo "tlc: logs in $logs"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# The model a configuration belongs to: <Name>Any.cfg checks the generated
# <Name>Any.tla, Peer.cfg and Notify.cfg check their named models. Other configs check Sync.tla.
model_of() {
    case "$1" in
        *Any) echo "$1" ;;
        Peer*) echo Peer ;;
        Notify*) echo Notify ;;
        *) echo Sync ;;
    esac
}

# tlc DIR CONFIG LOG: check the configuration's model in DIR under
# DIR/CONFIG.cfg. TLC's exit status is not the result (it is non-zero for a
# violation and for a crash alike), so the callers read the log.
tlc() {
    local dir="$1" config="$2" log="$3"
    if ! java -XX:+UseParallelGC "-XX:ActiveProcessorCount=$workers" \
        -cp "$jar" tlc2.TLC -deadlock -workers "$workers" \
        -metadir "$work/states.$config.$$.$RANDOM" \
        -config "$dir/$config.cfg" "$dir/$(model_of "$config").tla" >"$log" 2>&1; then
        echo "TLC exited non-zero" >>"$log"
    fi
}

check_passes() {
    local config="$1" log="$logs/$1.log"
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
    local dir="$work/$name" log="$logs/$name.log"
    mkdir -p "$dir"
    cp "$formal"/Sync.tla "$formal"/ReplicaMachine.tla "$formal"/MasterMachine.tla \
        "$formal"/Peer.tla "$formal"/PeerMachine.tla "$formal"/*Any.tla \
        "$formal"/Notify.tla "$formal"/NotifyMachine.tla \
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

check_notify() {
    check_passes Notify
    check_mutant notify-never-recovers Notify 'Error: Temporal properties were violated.' \
        NotifyMachine 'next |-> "Idle", vars |-> v, cmds |-> <<>>, transition |-> "finish_recovery"' \
                      'next |-> "Recovering", vars |-> v, cmds |-> <<>>, transition |-> "finish_recovery"'
    check_mutant notify-nested-overtakes Notify 'Error: Invariant MonotoneDelivery is violated.' \
        NotifyMachine 'next |-> state, vars |-> [v EXCEPT !.deferred = TRUE], cmds |-> <<"defer_notify">>' \
                      'next |-> "Idle", vars |-> [v EXCEPT !.deferred = TRUE], cmds |-> <<"evaluate_deferred">>'
    check_mutant notify-ends-app-transaction Notify 'Error: Invariant OwnTransactionOnly is violated.' \
        NotifyMachine 'cmds |-> <<>>, transition |-> "fail_without_read"' \
                      'cmds |-> <<"discard_read">>, transition |-> "fail_without_read"'
    check_mutant notify-retains-read-pin Notify 'Error: Invariant NoOwnedReadAtRest is violated.' \
        NotifyMachine 'cmds |-> <<"discard_read">>, transition |-> "fail_read"' \
                      'cmds |-> <<>>, transition |-> "fail_read"'
    check_mutant notify-mutates-while-reading Notify 'Error: Invariant NoMutationWhileReading is violated.' \
        Notify 'NotifyStep(x.state, x.v, e, facts, <<>>)' \
              'NotifyStep(IF x.state = "StagingOwned" /\ e = "register_query" THEN "Idle" ELSE x.state, x.v, e, facts, <<>>)'
    check_mutant notify-poisons-batch Notify 'Error: Invariant IndependentDelivery is violated.' \
        NotifyMachine 'cmds |-> <<"record_query_failure">>, transition |-> "stage_query_failure"' \
                      'cmds |-> <<>>, transition |-> "stage_query_failure"'
}

if [[ $# -gt 0 ]]; then
    for config in "$@"; do
        if [[ "$config" == Notify ]]; then check_notify; else check_passes "$config"; fi
    done
    exit 0
fi

check_notify

# The Peer machine against an environment that picks every event and
# every effect outcome (formal/Peer.tla).
check_passes Peer

# A Peer that goes Live on its Replica's word alone, before its Master has
# sent its handshake diff. The phase that records only the replica handshake
# is sent to Live.
check_mutant peer-live-without-master Peer \
    "Error: Invariant LiveNeedsBoth is violated." \
    PeerMachine '[next |-> "DiffingReplica", vars |-> v, cmds |-> <<"send_forwarded">>, transition |-> "hello_for_replica", ran |-> <<"forward_to_replica">>]' \
                '[next |-> "Live", vars |-> v, cmds |-> <<"send_forwarded">>, transition |-> "hello_for_replica", ran |-> <<"forward_to_replica">>]'

# A Peer that an ordinary message takes from an error phase back to Live,
# because the "not in error" conjunct was dropped.
check_mutant peer-error-promoted Peer \
    "Error: Invariant FailedStaysFailed is violated." \
    PeerMachine '~((((((state = "Error") \/ (state = "ErrorMaster")) \/ (state = "ErrorReplica")) \/ (state = "ErrorBoth")))) /\ ' \
                ''

# Each machine alone, against an environment that picks every event, fact
# and outcome: its own properties (machines/*.yaml, `properties:`), in the
# generated <Name>Any.tla.
check_passes ReplicaAny
check_passes MasterAny
check_passes PeerAny

# A replica that takes a Hello naming its sequence as proof its rows are
# there, after a partial diff has moved them.
check_mutant fast-reconnect-on-partial-rows ReplicaAny \
    "Error: Invariant Inv_live_holds_its_sequence is violated." \
    ReplicaMachine '((msg.last_seq > 0) /\ (msg.last_seq = v.seq)) /\ ~(v.dirty)' \
                   '((msg.last_seq > 0) /\ (msg.last_seq = v.seq)) /\ TRUE'

# A master that opens a round on row hashes.
check_mutant row-hashes-open-a-round MasterAny \
    "step property only_bucket_hashes_open_a_round fails" \
    MasterMachine '[next |-> state, vars |-> v, cmds |-> <<>>, transition |-> "rows_for_closed_round"' \
                  '[next |-> "AwaitingRowHashes", vars |-> v, cmds |-> <<>>, transition |-> "rows_for_closed_round"'

# The Peer that goes Live on its Replica's word alone, caught by the
# machine's own step property as well as by Peer.tla's record of the truth.
check_mutant peer-live-without-master-any PeerAny \
    "step property live_from_a_handshake fails" \
    PeerMachine '[next |-> "DiffingReplica", vars |-> v, cmds |-> <<"send_forwarded">>, transition |-> "hello_for_replica", ran |-> <<"forward_to_replica">>]' \
                '[next |-> "Live", vars |-> v, cmds |-> <<"send_forwarded">>, transition |-> "hello_for_replica", ran |-> <<"forward_to_replica">>]'

check_passes SyncSafety
check_passes SyncRounds
check_passes SyncFanout
check_passes SyncCrash
check_passes SyncFaults
check_passes SyncRestart
check_passes SyncForeign
check_passes SyncReceiver
check_passes SyncSchema
check_passes SyncSchemaRefuse
check_passes SyncLive
check_passes SyncLive2
check_passes SyncLiveForeign
check_passes SyncLiveFaults
check_passes SyncLiveRestart
check_passes SyncLiveSchema
check_passes SyncLiveOrdered
check_passes SyncLiveOrderedEven

live_broken="Error: Invariant LiveMatchesHistory is violated."
# LiveMatchesHistory or SettledAgrees, whichever TLC's workers reach first.
rows_broken="Error: Invariant "
never_converges="Error: Temporal properties were violated."

# A master that restarts an open round on a duplicate BucketHashes and
# reads a RowHashes against ranges it did not answer: the replica goes Live
# holding a row the master deleted.
check_mutant duplicate-restarts-round SyncSafety "$live_broken" \
    MasterMachine 'IF state \in {"AwaitingRowHashes"} /\ (msg.round /= 0) THEN' \
                  'IF FALSE THEN' \
    MasterMachine 'IF state \in {"AwaitingRowHashes"} /\ ~(msg.ranges_match) THEN' \
                  'IF FALSE THEN'

# A master that takes "written since the buckets were compared" from its
# own capture session, which began earlier: a row inserted before the
# comparison and deleted after it nets out to nothing there, and the
# replica keeps it.
check_mutant round-reads-master-session SyncSafety "$live_broken" \
    Sync '\cup {x \in rd.fresh : x \in m_rows}' '\cup SessionAdds' \
    Sync '\cup {x \in rd.seen \ rd.fresh : x \notin m_rows}' '\cup SessionDels'

# A replica that still claims its sequence after a partial diff: the master
# replays queued changesets onto rows that are already past them.
check_mutant partial-keeps-sequence SyncRounds "$live_broken" \
    ReplicaMachine 'ReplicaClaimedSeq(v) == (IF v.dirty THEN (0 - 1) ELSE v.seq)' \
                   'ReplicaClaimedSeq(v) == v.seq'

# The same claim made by a replica that restarted after the partial diff,
# because what it knew about its rows was only in memory.
check_mutant partial-forgotten-at-restart SyncCrash "$live_broken" \
    Sync 'stored_dirty |-> r_vars[r].dirty' 'stored_dirty |-> FALSE'

# A replica that takes the sequence of a changeset it refused.
check_mutant refused-changeset-counted SyncFaults "$live_broken" \
    ReplicaMachine '[next |-> state, vars |-> v, cmds |-> <<"rethrow">>, transition |-> "changeset_apply"' \
                   '[next |-> state, vars |-> [v EXCEPT !.seq = msg.seq], cmds |-> <<"rethrow">>, transition |-> "changeset_apply"'

# A replica that has stopped and still applies changesets.
check_mutant stopped-replica-applies SyncFaults \
    "Error: Action property ErrorKeepsRows is violated." \
    ReplicaMachine 'IF state \in {"Live"} THEN' 'IF state \in {"Live", "Error"} THEN'

# A master that takes no sequence number for rows that changed with no
# changeset. A replica applies the changesets that follow and reaches the
# master's sequence without those rows: after a restart,
check_mutant restart-without-mark SyncRestart "$rows_broken" \
    Sync 'Mark(seq) == seq + 1' 'Mark(seq) == seq'

# and after another connection's commit.
check_mutant foreign-commit-without-mark SyncForeign "$rows_broken" \
    Sync 'Mark(seq) == seq + 1' 'Mark(seq) == seq'

# A replica whose table was dropped and made again under it: one that was
# Live stays Live without the rows,
check_mutant receiver-ddl-unnoticed SyncReceiver "$rows_broken" \
    ReplicaMachine '[next |-> "DiffBuckets", vars |-> [v EXCEPT !.round = ((IF (v.wire_version >= 9) THEN fx.fresh_round ELSE 0)), !.round_open = TRUE, !.dirty = TRUE], cmds |-> <<"drop_held", "send_bucket_hashes">>, transition |-> "schema_moved"' \
                   '[next |-> state, vars |-> v, cmds |-> <<>>, transition |-> "schema_moved"'

# and one that was not is answered from its sequence.
check_mutant receiver-ddl-keeps-sequence SyncReceiver "$rows_broken" \
    ReplicaMachine '[next |-> state, vars |-> [v EXCEPT !.dirty = TRUE], cmds |-> <<>>, transition |-> "schema_moved_not_syncing"' \
                   '[next |-> state, vars |-> v, cmds |-> <<>>, transition |-> "schema_moved_not_syncing"'

# A master that keeps its open rounds across another connection's commit:
# their buckets were compared before it, and the diff leaves the rows out.
check_mutant foreign-commit-keeps-rounds SyncForeign "$rows_broken" \
    Sync 'IF marking THEN [id \in AllRounds |-> IdleRound]' \
         'IF FALSE THEN [id \in AllRounds |-> IdleRound]'

# A master that makes no mark when its schema changes: a replica on the
# old schema applies the changesets that follow, takes what still fits its
# tables, and counts them all.
check_mutant schema-change-without-mark SyncSchemaRefuse "$rows_broken" \
    Sync 'marking == m_unnoticed \/ SchemaChanged' 'marking == m_unnoticed'

# A master that builds a diff for a round opened under the old schema.
check_mutant round-survives-schema-change SyncSchema "$rows_broken" \
    MasterMachine 'IF state \in {"AwaitingRowHashes"} /\ msg.schema_moved THEN' 'IF FALSE THEN'

# A master that answers from its queue, which holds changesets read under
# the old schema, a replica that has already taken the new one.
check_mutant queue-replayed-across-schema SyncSchema "$rows_broken" \
    Sync '!.trusted = (m.seq > m_untrusted /\ ~SchemaChanged)]' \
         '!.trusted = (m.seq > m_untrusted)]'

# A master that does not announce its change of schema: a Live replica has
# no reason to converge.
check_mutant schema-change-unannounced SyncLiveSchema "$never_converges" \
    Sync '(IF SchemaChanged THEN <<ErrorToReplica(r, 0, "schema")>> ELSE <<>>)' '<<>>'

# A master that does not tell its replicas of another connection's commit:
# a Live replica has no reason to converge and never gets the rows.
check_mutant foreign-commit-unannounced SyncLiveForeign "$never_converges" \
    Sync 'IF m_unnoticed \/ says_reopened' 'IF says_reopened'

# A replica that drops a changeset arriving before it is Live: a transport
# that keeps delivering the replayed changeset first keeps it behind.
check_mutant early-changeset-dropped SyncLive "$never_converges" \
    ReplicaMachine 'cmds |-> <<"hold_changeset">>, transition |-> "changeset_early"' \
                   'cmds |-> <<>>, transition |-> "changeset_early"'

# The same fault with two replicas, where one replica's finished round is
# what puts the changeset on the wire for the other.
check_mutant early-changeset-dropped-two-replicas SyncLive2 "$never_converges" \
    ReplicaMachine 'cmds |-> <<"hold_changeset">>, transition |-> "changeset_early"' \
                   'cmds |-> <<>>, transition |-> "changeset_early"'

# A replica that clears its tables after a failed diff must run its next
# round dirty, or it acknowledges the master's history over rows it emptied.
check_mutant cleared-without-dirty SyncFaults "$live_broken" \
    ReplicaMachine '!.dirty = TRUE, !.cleared = TRUE' '!.cleared = TRUE'

# An executor that sends before it installs the step's state: a send that
# throws after a diff failed and the tables were cleared leaves the
# replica claiming its old sequence over empty tables, and the master
# answers it from its queue (LiveMatchesHistory); and a changeset gap whose
# round cannot send leaves the replica Live with the changeset held
# (LiveHoldsNothing). Whichever TLC's workers reach first (Astra review,
# 2026-12-14).
check_mutant dispatch-sends-before-installing SyncFaults "$rows_broken" \
    Sync 'InstallsBeforeSending == TRUE' 'InstallsBeforeSending == FALSE'

# A replica that keeps a changeset held past a gap when it goes Live, and
# waits for a live changeset to report the gap: a quiet master never
# sends one (Astra review, 2026-12-14).
check_mutant held-gap-waits SyncLive "Error: Invariant LiveHoldsNothing is violated." \
    ReplicaMachine '[next |-> "DiffBuckets", vars |-> [v EXCEPT !.round = ((IF (v.wire_version >= 9) THEN fx.fresh_round ELSE 0)), !.round_open = TRUE], cmds |-> <<"drop_held", "send_bucket_hashes">>, transition |-> "held_gap"' \
                   '[next |-> state, vars |-> v, cmds |-> <<>>, transition |-> "held_gap"'

# A replica that empties its tables for any failed diff, not only for a
# row its tables refuse (Astra review, 2026-12-14).
check_mutant clears-for-any-failure SyncFaults "rows cleared for a failure no row caused" \
    ReplicaMachine '[] fx.apply_diff = "rejected" ->' '[] fx.apply_diff \in {"rejected", "failed"} ->'

# A master that restarts and says nothing. What it had committed and not
# flushed is in no changeset, and a Live replica whose link stayed up is
# told nothing until the next write (Jevons upgrade review, 2026-12-21).
check_mutant restart-unannounced SyncLiveRestart "$never_converges" \
    Sync 'IF m_unnoticed \/ says_reopened' 'IF m_unnoticed'

# A replica that stops at a NeedBuckets repeated in an open round.
check_mutant need-twice-stops SyncSafety \
    "Error: Invariant NothingStopsAReplica is violated." \
    ReplicaMachine 'IF state \in {"DiffRows"} /\ (msg.round /= 0) THEN' 'IF FALSE THEN'

# A replica that keeps what it holds when a held changeset starts a round.
# A changeset past a gap is kept across the round the gap starts. The
# replay's empty diff arrives ahead of the changesets that fill the gap,
# so what was kept still reads as a gap and a second round starts: two
# rounds and two replays for every gap (Gemini review, 2026-12-14). The
# second round still converges, so only the rule itself can catch it.
check_mutant round-keeps-what-is-held SyncLiveOrdered \
    "a round started with changesets still held" \
    ReplicaMachine 'cmds |-> <<"drop_held", "send_bucket_hashes">>, transition |-> "changeset_gap"' \
                   'cmds |-> <<"hold_changeset", "send_bucket_hashes">>, transition |-> "changeset_gap"'

# The replica as it was at 8493b55: a changeset past a gap is held and
# kept across the round it starts, and a full buffer turns an arrival
# away. The buffer fills with changesets past the gap and refuses the one
# that fills it, in every round: the replica never catches up (Gemini
# review, 2026-12-14; a master with changeset_queue_size above 64). With
# room for every changeset in flight the same replica does catch up, in
# two rounds, which is why this needed the buffer's bound in the model.
check_mutant full-buffer-turns-away-the-gap SyncLiveOrdered "$never_converges" \
    ReplicaMachine 'cmds |-> <<"drop_held", "send_bucket_hashes">>, transition |-> "held_gap"' \
                   'cmds |-> <<"send_bucket_hashes">>, transition |-> "held_gap"' \
    ReplicaMachine 'cmds |-> <<"drop_held", "send_bucket_hashes">>, transition |-> "changeset_gap"' \
                   'cmds |-> <<"hold_changeset", "send_bucket_hashes">>, transition |-> "changeset_gap"' \
    Sync 'SheddingHighest == TRUE' 'SheddingHighest == FALSE' \
    Sync 'Assert(RoundStartsHoldingNothing(step),' 'Assert(TRUE,'

# The order is what the run above rests on. A transport that delivers in
# any order can hand a replica with room for one changeset the higher of
# two and then the lower, in every round it has.
check_mutant bounded-buffer-any-order SyncLiveOrdered "$never_converges" \
    Sync 'IF ~Ordered \/ m.type = "NeedBuckets" THEN TRUE' 'IF TRUE THEN TRUE'

# A held changeset past a gap starts a round from inside a release, a step
# the executor takes within another step. A replica that keeps what it
# holds there, and only there, converges all the same, so only the rule
# catches it, and the rule was first asserted on the outer step alone
# (Astra review, 2026-12-14). Under free reordering, where a held
# changeset can sit past a gap.
check_mutant held-gap-keeps-what-is-held SyncSafety \
    "a round started with changesets still held" \
    ReplicaMachine 'cmds |-> <<"drop_held", "send_bucket_hashes">>, transition |-> "held_gap"' \
                   'cmds |-> <<"send_bucket_hashes">>, transition |-> "held_gap"'

# The replica as it was at b9b2415: it forgets what its full buffer shed.
# Two changesets arrive in reverse ahead of their diff at a replica with
# room for one; it sheds the higher, applies the lower once Live, and sits
# there one short of a master that has nothing more to send (Astra review,
# 2026-12-14).
shed_unknown="Error: Invariant LiveKnowsItIsBehind is violated."
check_mutant shed-forgotten SyncSafety "$shed_unknown" \
    Sync 'RemembersShed == TRUE' 'RemembersShed == FALSE'

# A replica that remembers what it shed and does nothing about it.
check_mutant shed-behind-waits SyncSafety "Error: Invariant " \
    ReplicaMachine 'cmds |-> <<"drop_held", "send_bucket_hashes">>, transition |-> "shed_behind"' \
                   'cmds |-> <<>>, transition |-> "shed_behind"' \
    ReplicaMachine '[next |-> "DiffBuckets", vars |-> [v EXCEPT !.round = ((IF (v.wire_version >= 9) THEN fx.fresh_round ELSE 0)), !.round_open = TRUE], cmds |-> <<>>, transition |-> "shed_behind"' \
                   '[next |-> state, vars |-> v, cmds |-> <<>>, transition |-> "shed_behind"'

echo "tlc: 22 configurations passed; 35 mutants failed as they must"
