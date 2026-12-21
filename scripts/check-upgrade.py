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

The second check is of two Peers that stay connected while schemas change
(tests/upgrade/live.cpp): the last release (v0.42.0) at one end and this tree
at the other, both ways round, each owning a table and adopting the other's.
After every change, and at most one redial, both ends are Live and hold the
same rows, it took few messages, and then a flush sends nothing and one written row is one message:
the ends do not go on comparing.

Usage:
  scripts/check-upgrade.py [--old REV] [--new REV] [--last REV]
      --old   defaults to the last release that hid such tables (v0.39.0)
      --new   defaults to this tree as it is on disk; a revision here shows
              what the check says of an earlier state of the fix
      --last  the release at the other end of the live check (v0.42.0)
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
LAST_RELEASE = "v0.42.0"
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


def build(tree: Path, out: Path, program: str = "peer") -> Path:
    """tests/upgrade/<program>.cpp linked with the library sources under `tree`."""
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
    for source in (tree / "dist/sqlpipe.cpp", ROOT / f"tests/upgrade/{program}.cpp"):
        obj = out / (source.stem + ".o")
        objects.append(obj)
        jobs.append(["c++", "-std=c++23", "-O1", "-w", *SQLITE_FLAGS, *includes,
                     "-c", source, "-o", obj])
    with ThreadPoolExecutor() as pool:
        list(pool.map(lambda job: run(*job), jobs))
    peer = out / program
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


class End:
    """One process of tests/upgrade/live.cpp."""

    def __init__(self, program: Path, role: str):
        self.process = subprocess.Popen([program, role], text=True, bufsize=1,
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.errors = []

    def do(self, command: str) -> list:
        """The answer's lines without their first word, errors apart."""
        self.process.stdin.write(command + "\n")
        self.process.stdin.flush()
        said = []
        while (line := self.process.stdout.readline().rstrip("\n")) != ".":
            if not line and self.process.poll() is not None:
                raise RuntimeError(f"exit {self.process.returncode} at: {command[:60]}")
            word, _, rest = line.partition(" ")
            (self.errors if word == "error" else said).append(rest)
        return said

    def close(self) -> None:
        self.process.stdin.close()
        self.process.wait(timeout=60)
        self.process.stdout.close()


# What a round takes, with room: a hello each way, a diff each way, and the
# schema's round. Ends that compare for ever pass any bound.
MOST_MESSAGES = 60


def carry(client: End, server: End, first: list) -> int:
    """Take messages, (receiver, message), across until neither end has more."""
    waiting, carried = list(first), 0
    while waiting:
        to, message = waiting.pop(0)
        carried += 1
        if carried > MOST_MESSAGES:
            raise RuntimeError(f"still talking after {MOST_MESSAGES} messages")
        back = server if to is client else client
        waiting += [(back, answer) for answer in to.do("msg " + message)]
    return carried


def redial(client: End, server: End) -> int:
    """What an application does with a Peer in Error, which is what one makes
    of a schema change it is told of while Live, though it adopts it."""
    if [end.do("state") for end in (client, server)] == [["live"], ["live"]]:
        return 0
    for end in (client, server):
        end.do("reset")
    return carry(client, server, [(server, m) for m in client.do("start")])


def flushed(client: End, server: End) -> list:
    return ([(server, m) for m in client.do("flush")] + [(client, m) for m in server.do("flush")])


# Each is run at the end that owns {t}, or, "other", at the end that receives it.
CHANGES = [
    ("a column added", "owner",
     "ALTER TABLE {t} ADD COLUMN x; INSERT INTO {t} (v, x) VALUES ('added', 1)"),
    ("a column dropped", "owner",
     "ALTER TABLE {t} DROP COLUMN w; UPDATE {t} SET v = v || '!'"),
    ("dropped and made again", "owner",
     "DROP TABLE {t}; CREATE TABLE {t} (id INTEGER PRIMARY KEY AUTOINCREMENT, v, z);"
     "INSERT INTO {t} (id, v, z) VALUES (50, 'again', 2), (51, 'gone', 2);"
     "DELETE FROM {t} WHERE id = 51"),
    ("another column type, by a rebuild", "owner",
     "CREATE TABLE n (id INTEGER PRIMARY KEY AUTOINCREMENT, v TEXT, w INTEGER);"
     "INSERT INTO n SELECT * FROM {t}; DROP TABLE {t}; ALTER TABLE n RENAME TO {t}"),
    ("emptied by a rebuild where it is received", "other",
     "CREATE TABLE n (id INTEGER PRIMARY KEY AUTOINCREMENT, v TEXT, w);"
     "DROP TABLE {t}; ALTER TABLE n RENAME TO {t}"),
]


def one_change(client: End, server: End, table: str, where: str, sql: str) -> tuple:
    """(what is wrong or None, messages it took) for one of CHANGES."""
    owner, other = (client, server) if table == "c" else (server, client)
    client.do("sql INSERT INTO c (v) VALUES ('one'), ('two')")
    server.do("sql INSERT INTO s (v) VALUES ('three')")
    carry(client, server, [(server, m) for m in client.do("start")])
    carry(client, server, flushed(client, server))
    (owner if where == "owner" else other).do("sql " + sql.format(t=table))
    took = carry(client, server, flushed(client, server)) + redial(client, server)
    # A Master that is new, as one is after a redial, says so once.
    took += carry(client, server, flushed(client, server))
    states = [end.do("state")[0] for end in (client, server)]
    rows = [end.do(f"query SELECT * FROM {table} ORDER BY id") for end in (client, server)]
    errors = client.errors + server.errors
    if states != ["live", "live"] or rows[0] != rows[1] or not rows[0] or errors:
        return f"{states} {rows} {errors}", took
    if again := carry(client, server, flushed(client, server)):
        return f"{again} messages when there was nothing to say", took
    owner.do(f"sql INSERT INTO {table} (v) VALUES ('after')")
    one = flushed(client, server)
    carry(client, server, one)
    if len(one) != 1:
        return f"{len(one)} messages for one row", took
    return None, took


def live(client_program: Path, server_program: Path, new: str) -> list:
    """What is wrong when these two stay connected through each of CHANGES.
    `new` says which of them is this tree: "client" or "server"."""
    wrong = []
    for what, where, sql in CHANGES:
        for table in ("c", "s"):
            receiver = "server" if table == "c" else "client"
            if where == "other" and receiver != new:
                continue  # The last release does not notice this.
            client, server = End(client_program, "client"), End(server_program, "server")
            try:
                fault, took = one_change(client, server, table, where, sql)
            except RuntimeError as e:
                fault, took = str(e), 0
            finally:
                client.close()
                server.close()
            print(f"    {what}, received by the {receiver}: {took} messages "
                  f"[{'FAILED' if fault else 'ok'}]")
            if fault:
                wrong.append(f"{what}, received by the {receiver}: {fault}")
    return wrong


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
    parser.add_argument("--last", default=LAST_RELEASE)
    args = parser.parse_args()

    (ROOT / "build").mkdir(exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="upgrade-", dir=ROOT / "build"))
    try:
        old_tree = tree_of(args.old, work / "old-tree")
        new_tree = tree_of(args.new, work / "new-tree") if args.new else ROOT
        last_tree = tree_of(args.last, work / "last-tree")
        with ThreadPoolExecutor() as pool:
            old, new, last_live, new_live = pool.map(lambda each: build(*each), [
                (old_tree, work / "old"), (new_tree, work / "new"),
                (last_tree, work / "last", "live"), (new_tree, work / "new-live", "live")])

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
        for title, client, server, new_end in (
                (f"client {args.last}, server {named['new']}", last_live, new_live, "server"),
                (f"client {named['new']}, server {args.last}", new_live, last_live, "client")):
            print(f"  {title}, connected through schema changes:")
            failures += [f"{title}: {what}" for what in live(client, server, new_end)]
        if failures:
            print("check-upgrade: FAILED\n  " + "\n  ".join(failures), file=sys.stderr)
            return 1
        print(f"✓ upgrade: no pairing of {named['old']} and {named['new']} loses the hidden "
              f"table's rows; {args.last} and {named['new']} converge through schema changes")
        return 0
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
