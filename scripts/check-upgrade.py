#!/usr/bin/env python3
# Copyright 2026 The sqlpipe Authors
# SPDX-License-Identifier: Apache-2.0
"""A replica and a master of two releases, each holding a table the older
release hides, never delete its rows.

Releases before 0.40 decided whether a table was SQLite's or sqlpipe's own
with LIKE, whose `_` is any character, so a table named "SQLite Users" was
left out of replication and out of the schema. This release counts it. A
replica of this release under SchemaPolicy::Adopt read an older master's
schema as "the master has no such table" and dropped its own, rows and all
(Astra review, 2026-12-15).

The check builds tests/upgrade/peer.cpp twice, once against the library of
an older revision (taken from git) and once against this tree, and joins a
master of one to a replica of the other by pipes, in every pairing and
under both schema policies. In each, the replica must still have its row.
Two of one release agree on the schema and reach Live. Two releases do
not: neither reaches Live, and this tree's replica stops with an error
instead of adopting.

Usage:
  scripts/check-upgrade.py [--old REV] [--new REV]
      --old   defaults to the last release that hid such tables (v0.39.0)
      --new   defaults to this tree as it is on disk; a revision here shows
              what the check says of an earlier state of the fix
"""
import argparse
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LAST_RELEASE_THAT_HID = "v0.39.0"
# What the library is built from, in any revision that has them.
TREE = ["dist", "vendor/include", "vendor/src", "go/sqlpipe/internal/c/deepparser"]
DEEPPARSER = ["arena", "liteparser", "lp_tokenize", "lp_unparse", "parse"]
SQLITE_FLAGS = ["-DSQLITE_ENABLE_SESSION", "-DSQLITE_ENABLE_PREUPDATE_HOOK",
                "-DSQLITE_ENABLE_DESERIALIZE"]


def run(*command, cwd=None):
    done = subprocess.run(command, cwd=cwd, capture_output=True, text=True)
    if done.returncode != 0:
        sys.exit(f"check-upgrade: {' '.join(map(str, command))} failed:\n{done.stderr}{done.stdout}")
    return done.stdout


def build(tree: Path, out: Path) -> Path:
    """tests/upgrade/peer.cpp linked with the library sources under `tree`."""
    out.mkdir(parents=True, exist_ok=True)
    deepparser = tree / "go/sqlpipe/internal/c/deepparser"
    includes = [f"-I{tree / 'dist'}", f"-I{tree / 'vendor/include'}", f"-I{deepparser}"]
    c_sources = [tree / "vendor/src/sqlite3.c", tree / "vendor/src/lz4.c"]
    c_sources += [deepparser / f"{name}.c" for name in DEEPPARSER]
    objects = []
    jobs = []
    for source in c_sources:
        if not source.exists():
            continue
        obj = out / (source.stem + ".o")
        objects.append(obj)
        jobs.append(["cc", "-O1", "-w", *SQLITE_FLAGS, *includes, "-c", source, "-o", obj])
    for source in (tree / "dist/sqlpipe.cpp", ROOT / "tests/upgrade/peer.cpp"):
        obj = out / (source.stem + ".o")
        objects.append(obj)
        jobs.append(["c++", "-std=c++23", "-O1", "-w", *SQLITE_FLAGS, *includes,
                     "-c", source, "-o", obj])
    with ThreadPoolExecutor() as pool:
        list(pool.map(lambda job: run(*job), jobs))
    peer = out / "peer"
    run("c++", "-std=c++23", "-o", peer, *objects)
    return peer


NUMBER_BYTES = 4


def read_batch(stream) -> list:
    """One batch of tests/upgrade/peer.cpp's wire; None at the end of input."""
    head = stream.read(NUMBER_BYTES)
    if len(head) < NUMBER_BYTES:
        return None
    messages = []
    for _ in range(int.from_bytes(head, "little")):
        size = int.from_bytes(stream.read(NUMBER_BYTES), "little")
        messages.append(stream.read(size))
    return messages


def write_batch(stream, messages: list) -> None:
    stream.write(len(messages).to_bytes(NUMBER_BYTES, "little"))
    for message in messages:
        stream.write(len(message).to_bytes(NUMBER_BYTES, "little") + message)
    stream.flush()


def converse(master: Path, replica: Path, policy: str) -> str:
    """What the replica reports after talking to the master until it is done."""
    pipes = dict(stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    m = subprocess.Popen([master, "master"], **pipes)
    r = subprocess.Popen([replica, policy], **pipes)
    try:
        while (batch := read_batch(r.stdout)) is not None:
            write_batch(m.stdin, batch)
            if not batch:
                break
            answer = read_batch(m.stdout)
            if answer is None:
                break
            write_batch(r.stdin, answer)
    except BrokenPipeError:
        pass
    said = []
    for process in (m, r):
        for stream in (process.stdin, process.stdout):
            try:
                stream.close()
            except BrokenPipeError:
                pass
        said.append(process.stderr.read().decode().strip())
        process.stderr.close()
        if process.wait(timeout=60) != 0:
            return f"exit {process.returncode}: {' | '.join(said)}"
    return said[1]


def tree_of(revision: str, into: Path) -> Path:
    commit = run("git", "rev-parse", "--verify", f"{revision}^{{commit}}", cwd=ROOT).strip()
    into.mkdir()
    archive = subprocess.run(["git", "archive", commit, *TREE], cwd=ROOT, capture_output=True)
    if archive.returncode != 0:
        sys.exit(f"check-upgrade: git archive {revision} failed:\n{archive.stderr.decode()}")
    subprocess.run(["tar", "-x", "-C", into], input=archive.stdout, check=True)
    return into


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--old", default=LAST_RELEASE_THAT_HID)
    parser.add_argument("--new", default=None)
    args = parser.parse_args()

    (ROOT / "build").mkdir(exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="upgrade-", dir=ROOT / "build"))
    try:
        old_tree = tree_of(args.old, work / "old-tree")
        new_tree = tree_of(args.new, work / "new-tree") if args.new else ROOT
        with ThreadPoolExecutor() as pool:
            old, new = pool.map(lambda pair: build(*pair),
                                [(old_tree, work / "old"), (new_tree, work / "new")])

        failures = []
        versions = {"old": old, "new": new}
        named = {"old": args.old, "new": args.new or "this tree"}
        for master in versions:
            for replica in versions:
                for policy in ("adopt", "refuse"):
                    said = converse(versions[master], versions[replica], policy)
                    state, _, holds = said.partition(" ")
                    if master == replica:
                        wanted = ["live"]
                    elif replica == "new":
                        wanted = ["stopped"]
                    else:
                        # The older replica is what it is: told to adopt a
                        # schema it already has, it asks again without end
                        # (the fault this release's replica stops on).
                        wanted = ["stopped", "unfinished"]
                    ok = state in wanted and holds == "table=1 rows=1"
                    print(f"  master {named[master]}, replica {named[replica]}, {policy}: "
                          f"{said} [{'ok' if ok else 'FAILED'}]")
                    if not ok:
                        failures.append(f"master {named[master]}, replica {named[replica]}, "
                                        f"{policy}: {said!r}, wanted {' or '.join(wanted)} "
                                        f"with table=1 rows=1")
        if failures:
            print("check-upgrade: FAILED\n  " + "\n  ".join(failures), file=sys.stderr)
            return 1
        print(f"✓ upgrade: no pairing of {named['old']} and {named['new']} loses the hidden "
              f"table's rows")
        return 0
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
