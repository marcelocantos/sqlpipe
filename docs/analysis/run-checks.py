#!/usr/bin/env python3
# Copyright 2026 The sqlpipe Authors
# SPDX-License-Identifier: Apache-2.0
"""Model-check docs/analysis/Replication.tla over the configurations below.

Writes one .cfg per configuration into docs/analysis/cfg/ (committed, so a
reader can rerun one by hand) and runs TLC on each in a fresh directory under
the path `scratch-root` prints. A configuration "matches" when TLC's outcome
is the one recorded with it; a run that hits --timeout reports "timeout"
(the report lists those as incomplete). The report (replication-protocol-2026-11-22.md,
section 4) quotes the summary this prints.

Usage (from the repository root, through Pueue on a shared machine):
    python3 docs/analysis/run-checks.py [--only NAME ...] [--workers N]
Set TLA2TOOLS_JAR if the jar is not at ~/.local/lib/tla2tools.jar.
"""
import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent

DEFAULTS = {
    "Replicas": "{1}", "Rows": "{1}", "MaxWrites": "2",
    "PeerLinks": "FALSE", "Exclusive": "FALSE", "QueueSize": "0",
    "SharedKey": "FALSE", "AllowSchema": "FALSE", "Net": '"reliable"',
    "ForwardErrors": "FALSE", "Recovery": '"converge"', "RoundGate": '"idle"',
    "MaxNet": "4", "MaxDup": "0", "MaxDrop": "0", "MaxRestarts": "0", "MaxReconnects": "0",
    "MaxUnpaired": "2", "Policy": '"abort"', "HelloPolicy": '"actual"',
    "DupPolicy": '"ignore"', "StalePolicy": '"ignore"',
    "FixDiffGuard": "FALSE", "FixRowGuard": "FALSE", "FixEmptyNeed": "FALSE",
    "FixNewTable": "FALSE", "FixMissingTable": "FALSE", "FixEcho": "FALSE",
    "FixNoReplayInConverge": "FALSE",
}
INVARIANTS = "TypeOK QuiescentLiveIsExact NoSilentDiscard"
PROPERTIES = ("ReplicaSeqMonotone MasterSeqMonotone RowVersionMonotone "
              "Convergence LiveAgain")

# name: (overrides, expected outcome, one-line purpose). Outcomes are
# "pass", "inv:<Name>", "action:<Name>" or "temporal".
CONFIGS = {}


def config(name, expect, purpose, **overrides):
    CONFIGS[name] = (overrides, expect, purpose)



# --- Assumption set under which the code is correct (section 4.1) ---------
config("ok-fanout-1", "pass",
       "fan-out, 1 replica, ordered reliable transport, one round at a time")
config("ok-fanout-2rows", "pass",
       "as ok-fanout-1 with two rows and three writes",
       Rows="{1, 2}", MaxWrites="3", MaxNet="5")
config("ok-fanout-2rep", "pass",
       "fan-out, 2 replicas, one round across the master at a time",
       Replicas="{1, 2}", RoundGate='"global"', MaxNet="5")
config("ok-fanout-queue", "pass",
       "fan-out with a changeset queue and hello reconnects (queue replay)",
       QueueSize="2", MaxReconnects="2", Recovery='"hello"', MaxNet="5")
config("ok-hello-2rep", "pass",
       "fan-out, 2 replicas, hello reconnects only, no queue",
       Replicas="{1, 2}", MaxReconnects="2", Recovery='"hello"', MaxNet="5")
config("ok-dual-drop", "pass",
       "dual channel, best-effort messages lost, never duplicated",
       Net='"dual"', MaxDrop="2", MaxNet="5")
config("ok-forward-errors", "pass",
       "the transport forwards the replica's ErrorMsg; periodic converge",
       ForwardErrors="TRUE", MaxNet="5")
config("ok-lossy", "pass",
       "every message may be lost or reordered (no duplicates); rounds do not overlap",
       Net='"lossy"', MaxDrop="2", MaxNet="5")
config("ok-peer-2links", "pass",
       "Peer links, per-link sequence keys, reconnects",
       Replicas="{1, 2}", PeerLinks="TRUE", Exclusive="TRUE",
       MaxReconnects="2", Recovery='"hello"', MaxNet="5")
config("ok-peer-restart", "pass",
       "Peer links, per-link keys, a server restart with unflushed rows",
       Replicas="{1, 2}", PeerLinks="TRUE", Exclusive="TRUE", MaxRestarts="1",
       MaxReconnects="1", Recovery='"hello"', MaxNet="5")

# --- Dropping one assumption at a time (section 4.2) -----------------------
config("f1-overlap", "inv:QuiescentLiveIsExact",
       "a replica starts a round while its previous round is in flight",
       RoundGate='"none"', MaxNet="3")
config("f1-overlap-queue", "temporal",
       "overlap as f1 with a changeset queue: converge cannot repair",
       RoundGate='"none"', QueueSize="1", MaxWrites="3", MaxNet="3",
       INV="TypeOK", PROPS="Convergence")
config("f2-dup-bh", "inv:QuiescentLiveIsExact",
       "best-effort messages duplicated (a BucketHashes answered twice)",
       Net='"dual"', MaxDup="1", MaxNet="5")
config("f2-dup-mid", "temporal",
       "duplicated best-effort messages under the test harness's round gate (T59)",
       Net='"dual"', MaxDup="1", RoundGate='"mid"', MaxNet="5",
       INV="TypeOK", PROPS="Convergence")
config("f3-restart-hello", "inv:QuiescentLiveIsExact",
       "master restarts with a committed unflushed row; hello reconnect (T53)",
       MaxRestarts="1", Recovery='"hello"')
config("f4-peer-shared-key", "action:MasterSeqMonotone",
       "two Peer links share one persisted sequence key (T54)",
       Replicas="{1, 2}", PeerLinks="TRUE", Exclusive="TRUE", SharedKey="TRUE",
       MaxReconnects="1", Recovery='"hello"', MaxWrites="3", MaxNet="5")
config("f5-schema", "inv:QuiescentLiveIsExact",
       "a table is created and written before the next flush; one hello reconnect",
       Rows="{1, 2}", AllowSchema="TRUE", MaxReconnects="1",
       INV="TypeOK QuiescentLiveIsExact NoSilentDiscard", PROPS="RowVersionMonotone")
config("f5-schema-hello-live", "temporal",
       "a schema change with hello-only recovery: a Live replica never learns it",
       Rows="{1, 2}", AllowSchema="TRUE", MaxReconnects="1", Recovery='"hello"',
       INV="TypeOK", PROPS="Convergence")
config("f6-lossy-overlap", "inv:QuiescentLiveIsExact",
       "any message lost or reordered, and rounds may overlap (D7)",
       Net='"lossy"', MaxDrop="1", RoundGate='"none"', MaxNet="4",
       INV="TypeOK QuiescentLiveIsExact NoSilentDiscard", PROPS="RowVersionMonotone")
config("f7-exclusive-dup", "action:RowVersionMonotone",
       "exclusive Master, a DiffReady delivered twice at an unchanged sequence",
       Exclusive="TRUE", Net='"lossy"', MaxDup="1", MaxNet="5", MaxWrites="2",
       INV="TypeOK", PROPS="RowVersionMonotone")

config("f8-fanout-two-rounds", "temporal",
       "fan-out, 2 replicas whose rounds may overlap each other (T50)",
       Replicas="{1, 2}", MaxNet="5", INV="TypeOK", PROPS="Convergence")
config("f8-fanout-two-rounds-safety", "pass",
       "as f8, safety only: does the interference corrupt data or only stall?",
       Replicas="{1, 2}", MaxNet="5",
       INV="TypeOK QuiescentLiveIsExact NoSilentDiscard",
       PROPS="RowVersionMonotone ReplicaSeqMonotone")

# --- T53 options: a master restart with unflushed rows (section 6.1) -------
T53 = dict(MaxRestarts="1", Recovery='"hello"', MaxReconnects="1",
           QueueSize="2", MaxWrites="3", MaxNet="5")
config("t53-actual", "inv:QuiescentLiveIsExact", "T53, code as is", **T53)
config("t53-nofast", "temporal",
       "T53 option B: no fast path, queue replay kept", HelloPolicy='"nofast"', **T53)
config("t53-nofastnoreplay", "temporal",
       "T53 option B': every hello diffs (no fast path, no replay)",
       HelloPolicy='"nofastnoreplay"', **T53)
config("t53-nofastnoreplay-converge", "pass",
       "T53 option B'': every hello diffs and the diff never replays the queue",
       HelloPolicy='"nofastnoreplay"', FixNoReplayInConverge="TRUE", **T53)
config("t53-dirtyhello", "inv:QuiescentLiveIsExact",
       "T53 option A as written: dirty bit blocks fast path and replay, cleared by the next flush",
       HelloPolicy='"dirtyhello"', **T53)
config("t53-dirtybump", "pass",
       "T53 option A': dirty bit; a restart that finds it set advances the sequence",
       HelloPolicy='"dirtybump"', **T53)
config("t53-restartdiff", "pass",
       "T53 option C: fast path and replay only above the sequence the Master started at",
       HelloPolicy='"restartdiff"', **T53)
config("t53-restartdiff-2rep", "pass",
       "option C with two replicas, one round per master at a time",
       HelloPolicy='"restartdiff"', Replicas="{1, 2}", RoundGate='"global"',
       MaxRestarts="1", Recovery='"hello"', QueueSize="2", MaxWrites="3", MaxNet="5")

# --- T54 options: links sharing a key (section 6.2) -------------------------
T54 = dict(Replicas="{1, 2}", PeerLinks="TRUE", Exclusive="TRUE",
           MaxReconnects="1", Recovery='"hello"', MaxWrites="3", MaxNet="5")
options54 = [
    ("t54-shared", "one key for both links (code as is)", dict(SharedKey="TRUE")),
    ("t54-shared-raise", "shared key; an old sequence raises (pre-7fa550d)",
     dict(SharedKey="TRUE", DupPolicy='"raise"')),
    ("t54-shared-adopt", "shared key; a stale DiffReady during a round is adopted (T52)",
     dict(SharedKey="TRUE", StalePolicy='"adopt"')),
    ("t54-shared-error", "shared key; a stale DiffReady during a round is an error (T52)",
     dict(SharedKey="TRUE", StalePolicy='"error"')),
    ("t54-namespaced", "one key per link", dict(SharedKey="FALSE")),
]
expect54 = {
    ("t54-shared", "mono"): "pass",
    ("t54-shared", "safety"): "pass", ("t54-shared", "live"): "temporal",
    ("t54-shared-raise", "mono"): "pass",
    ("t54-shared-raise", "safety"): "pass", ("t54-shared-raise", "live"): "temporal",
    ("t54-shared-adopt", "mono"): "action:ReplicaSeqMonotone",
    ("t54-shared-adopt", "safety"): "pass", ("t54-shared-adopt", "live"): "pass",
    ("t54-shared-error", "mono"): "pass",
    ("t54-shared-error", "safety"): "pass", ("t54-shared-error", "live"): "temporal",
    ("t54-namespaced", "mono"): "pass",
    ("t54-namespaced", "safety"): "pass", ("t54-namespaced", "live"): "pass",
}
checks54 = {
    "mono": dict(INV="TypeOK", PROPS="ReplicaSeqMonotone"),
    "safety": dict(INV="TypeOK QuiescentLiveIsExact NoSilentDiscard",
                   PROPS="RowVersionMonotone"),
    "live": dict(INV="TypeOK", PROPS="Convergence LiveAgain"),
}
for name, purpose, extra in options54:
    for check, props in checks54.items():
        config(f"{name}-{check}", expect54[(name, check)], f"T54: {purpose}; {check}",
               **T54, **extra, **props)
config("t54-namespaced-mastermono", "pass", "T54: one key per link; master sequence",
       SharedKey="FALSE", INV="TypeOK", PROPS="MasterSeqMonotone", **T54)


T54S = dict(T54, MaxWrites="2")
config("t54-shared-live-small", "temporal", "T54 code as is, two writes; liveness",
       SharedKey="TRUE", INV="TypeOK", PROPS="Convergence", **{k: v for k, v in T54S.items()})
config("t54-shared-adopt-live-small", "pass", "T54 adopt, two writes; liveness",
       SharedKey="TRUE", StalePolicy='"adopt"', INV="TypeOK", PROPS="Convergence",
       **{k: v for k, v in T54S.items()})
config("t54-namespaced-live-small", "pass", "T54 one key per link, two writes; liveness",
       SharedKey="FALSE", INV="TypeOK", PROPS="Convergence", **{k: v for k, v in T54S.items()})


# --- Candidate fixes, each against the case it targets (section 6.3) -------
config("fix-overlap", "pass", "f1-overlap with the DiffReady guard (D3); safety",
       RoundGate='"none"', MaxNet="3", FixDiffGuard="TRUE",
       INV="TypeOK QuiescentLiveIsExact NoSilentDiscard",
       PROPS="RowVersionMonotone ReplicaSeqMonotone")
config("fix-overlap-live", "pass", "f1-overlap with the DiffReady guard (D3); liveness",
       RoundGate='"none"', MaxNet="3", FixDiffGuard="TRUE",
       INV="TypeOK", PROPS="Convergence")
config("fix-overlap-queue", "pass",
       "f1-overlap-queue with the DiffReady guard and converge never replaying",
       RoundGate='"none"', QueueSize="1", MaxWrites="3", MaxNet="3",
       FixDiffGuard="TRUE", FixNoReplayInConverge="TRUE",
       INV="TypeOK QuiescentLiveIsExact", PROPS="Convergence")
config("fix-dup-bh", "pass", "f2-dup-bh with the DiffReady guard",
       Net='"dual"', MaxDup="1", MaxNet="5", FixDiffGuard="TRUE")
config("fix-dup-mid", "pass", "f2-dup-mid with Live ignoring an empty NeedBuckets (D8)",
       Net='"dual"', MaxDup="1", RoundGate='"mid"', MaxNet="5", FixEmptyNeed="TRUE",
       INV="TypeOK", PROPS="Convergence")
config("f2-dup-mid-small", "temporal", "f2-dup-mid at one write and four messages",
       Net='"dual"', MaxDup="1", RoundGate='"mid"', MaxNet="4", MaxWrites="1",
       INV="TypeOK", PROPS="Convergence")
config("fix-dup-mid-small", "pass", "fix-dup-mid at one write and four messages",
       Net='"dual"', MaxDup="1", RoundGate='"mid"', MaxNet="4", MaxWrites="1",
       FixEmptyNeed="TRUE", INV="TypeOK", PROPS="Convergence")
config("fix-schema", "pass", "f5-schema with sessions on every table and missing tables refused (D5, D6)",
       Rows="{1, 2}", AllowSchema="TRUE", MaxReconnects="1",
       FixNewTable="TRUE", FixMissingTable="TRUE")
config("fix-schema-newtable-only", "inv:QuiescentLiveIsExact",
       "f5-schema with sessions on every table but missing tables still skipped",
       Rows="{1, 2}", AllowSchema="TRUE", MaxReconnects="1",
       FixNewTable="TRUE", INV="TypeOK QuiescentLiveIsExact NoSilentDiscard",
       PROPS="RowVersionMonotone")
config("fix-lossy", "inv:QuiescentLiveIsExact",
       "f6-lossy-overlap with the DiffReady and RowHashes guards (D3, D7): the local guard is not enough",
       Net='"lossy"', MaxDrop="1", RoundGate='"none"', MaxNet="4",
       FixDiffGuard="TRUE", FixRowGuard="TRUE",
       INV="TypeOK QuiescentLiveIsExact NoSilentDiscard", PROPS="RowVersionMonotone")
config("fix-lossy-exclusive", "inv:QuiescentLiveIsExact",
       "fix-lossy on an exclusive master: a delayed DiffReady at an unchanged sequence",
       Exclusive="TRUE", Net='"lossy"', MaxDrop="1", RoundGate='"none"', MaxNet="4",
       FixDiffGuard="TRUE", FixRowGuard="TRUE",
       INV="TypeOK QuiescentLiveIsExact NoSilentDiscard", PROPS="RowVersionMonotone")
config("fix-exclusive-dup", "pass", "f7-exclusive-dup with the DiffReady guard (D10)",
       Exclusive="TRUE", Net='"lossy"', MaxDup="1", MaxNet="5", MaxWrites="2",
       FixDiffGuard="TRUE", INV="TypeOK", PROPS="RowVersionMonotone")
config("fix-all-lossy", "pass",
       "lossy network with drops and a duplicate, overlapping rounds, every guard",
       Net='"lossy"', MaxDrop="1", MaxDup="1", RoundGate='"none"', MaxNet="4",
       FixDiffGuard="TRUE", FixRowGuard="TRUE", FixEmptyNeed="TRUE", FixEcho="TRUE",
       FixNoReplayInConverge="TRUE", ForwardErrors="TRUE")


def tla_jar():
    return Path(os.environ.get("TLA2TOOLS_JAR",
                               "~/.local/lib/tla2tools.jar")).expanduser()


def write_cfg(name, overrides):
    values = dict(DEFAULTS)
    overrides = dict(overrides)
    invariants = overrides.pop("INV", INVARIANTS)
    properties = overrides.pop("PROPS", PROPERTIES)
    for key, value in overrides.items():
        if key not in values:
            raise SystemExit(f"{name}: unknown constant {key}")
        values[key] = value
    lines = ["\\* Generated by docs/analysis/run-checks.py; edit there, not here.",
             f"\\* {CONFIGS[name][2]}", "CONSTANTS"]
    lines += [f"    {key} = {value}" for key, value in values.items()]
    lines += ["SPECIFICATION FairSpec", f"INVARIANTS {invariants}",
              f"PROPERTIES {properties}", "CHECK_DEADLOCK FALSE", ""]
    path = HERE / "cfg" / f"{name}.cfg"
    path.parent.mkdir(exist_ok=True)
    path.write_text("\n".join(lines))
    return path


def outcome(text):
    if "Model checking completed. No error has been found." in text:
        return "pass"
    found = re.search(r"Invariant (\w+) is violated", text)
    if found:
        return f"inv:{found.group(1)}"
    found = re.search(r"Action property (\w+) is violated", text)
    if found:
        return f"action:{found.group(1)}"
    if "Temporal properties were violated" in text:
        return "temporal"
    if "Error:" in text:
        return "error"
    return "unknown"


def run(name, out, workers, timeout):
    cfg = write_cfg(name, CONFIGS[name][0])
    log = out / f"{name}.log"
    command = ["java", "-XX:+UseParallelGC", "-Xmx3g", "-cp", str(tla_jar()),
               "tlc2.TLC", "-workers", str(workers), "-deadlock",
               "-metadir", str(out / f"{name}.meta"),
               "-config", str(cfg), str(HERE / "Replication.tla")]
    start = time.monotonic()
    with log.open("w") as handle:
        try:
            subprocess.run(command, stdout=handle, stderr=subprocess.STDOUT,
                           cwd=out, timeout=timeout, check=False)
            timed_out = False
        except subprocess.TimeoutExpired:
            timed_out = True
    text = log.read_text()
    counts = re.findall(r"([\d,]+) states generated, ([\d,]+) distinct states found", text)
    depth = re.findall(r"The depth of the complete state graph search is (\d+)", text)
    got = "timeout" if timed_out else outcome(text)
    expect = CONFIGS[name][1]
    return {
        "case": name, "purpose": CONFIGS[name][2], "expected": expect, "got": got,
        "matched": got == expect,
        "distinct": int(counts[-1][1].replace(",", "")) if counts else None,
        "depth": int(depth[-1]) if depth else None,
        "seconds": round(time.monotonic() - start, 1), "log": str(log),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--only", nargs="*", default=None)
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--timeout", type=int, default=1800)
    parser.add_argument("--write-only", action="store_true",
                        help="write the .cfg files and stop")
    args = parser.parse_args()
    names = args.only or list(CONFIGS)
    for name in names:
        if name not in CONFIGS:
            raise SystemExit(f"unknown configuration {name}")
    if args.write_only:
        for name in names:
            write_cfg(name, CONFIGS[name][0])
        return 0
    root = Path(subprocess.check_output(["scratch-root"], text=True).strip())
    out = Path(tempfile.mkdtemp(prefix="sqlpipe-tlc-", dir=root))
    print(f"evidence: {out}", flush=True)
    results = []
    for name in names:
        result = run(name, out, args.workers, args.timeout)
        results.append(result)
        print(json.dumps(result), flush=True)
    (out / "results.json").write_text(json.dumps(results, indent=2) + "\n")
    print("\n| case | expected | got | distinct states | depth | seconds |")
    print("|---|---|---|---|---|---|")
    for r in results:
        print(f"| {r['case']} | {r['expected']} | {r['got']} | {r['distinct']} | "
              f"{r['depth']} | {r['seconds']} |")
    return 0 if all(r["matched"] for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
