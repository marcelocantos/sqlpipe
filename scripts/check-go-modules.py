#!/usr/bin/env python3
# Copyright 2026 The sqlpipe Authors
# SPDX-License-Identifier: Apache-2.0
"""The WebSocket transport is its own Go module, and only its users pay for it.

go/sqlpipe is the core module; go/sqlpipe/transport/ws is a second one that
requires it. This checks what a consumer gets: a program that imports only
the core must not see coder/websocket in its module graph or go.sum, and one
that imports ws must. The graph is the test that bites: Go leaves a module no
package needs out of go.sum, but still lists it (and lets it raise the
version a consumer already uses) if a go.mod on the way requires it. It also checks that the requirements a release has to
bump name the version in types.go, because a consumer of ws@vX.Y.Z gets the
core that ws's go.mod names, not the one beside it in this repository.

    python3 scripts/check-go-modules.py [--root DIR]
"""
import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

CORE = "github.com/marcelocantos/sqlpipe/go/sqlpipe"
WS = CORE + "/transport/ws"
WEBSOCKET = "github.com/coder/websocket"


def go(cwd, *args):
    env = dict(os.environ, GOWORK="off", GOFLAGS="")
    done = subprocess.run(["go", *args], cwd=cwd, env=env, text=True,
                          capture_output=True)
    if done.returncode != 0:
        sys.exit(f"go {' '.join(args)} in {cwd} failed:\n{done.stderr}")
    return done.stdout


def read(path):
    return path.read_text() if path.is_file() else ""


def parsed(gomod):
    """gomod as Go reads it: a replace or exclude line, or a comment, is not
    a requirement."""
    return json.loads(go(gomod.parent, "mod", "edit", "-json", gomod.name))


def required(gomod, module):
    """The version gomod requires of module, or None."""
    for entry in parsed(gomod).get("Require") or []:
        if entry["Path"] == module:
            return entry["Version"]
    return None


def consumer(root, tmp, name, imports, modules):
    """Build a throwaway program against this tree; return the files and
    module list that name its dependencies."""
    where = Path(tmp) / name
    where.mkdir()
    go_version = parsed(root / "go/sqlpipe/go.mod")["Go"]
    lines = [f"module example.invalid/{name}", "", f"go {go_version}", ""]
    for module, rel in modules:
        lines += [f"require {module} v0.0.0",
                  f"replace {module} => {root / rel}"]
    (where / "go.mod").write_text("\n".join(lines) + "\n")
    body = "".join(f'import _ "{path}"\n' for path in imports)
    (where / "main.go").write_text(f"package main\n\n{body}\nfunc main() {{}}\n")
    go(where, "mod", "tidy")
    go(where, "build", "-o", os.devnull, ".")
    return (read(where / "go.mod") + read(where / "go.sum")
            + go(where, "list", "-m", "all"))


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=Path,
                        default=Path(__file__).resolve().parent.parent)
    root = parser.parse_args().root.resolve()
    core_dir = root / "go/sqlpipe"
    ws_dir = core_dir / "transport/ws"
    split = (ws_dir / "go.mod").is_file()
    failures = []

    if WEBSOCKET in go(core_dir, "list", "-m", "all"):
        failures.append(f"go/sqlpipe: `go list -m all` includes {WEBSOCKET}")
    if WEBSOCKET in read(core_dir / "go.sum"):
        failures.append(f"go/sqlpipe/go.sum mentions {WEBSOCKET}")

    modules = [(CORE, "go/sqlpipe")]
    with tempfile.TemporaryDirectory() as tmp:
        if WEBSOCKET in consumer(root, tmp, "coreonly", [CORE], modules):
            failures.append("a consumer of the core module alone gets "
                            f"{WEBSOCKET} in its module graph or go.sum")
        if not split:
            failures.append("go/sqlpipe/transport/ws is not its own module")
        else:
            modules.append((WS, "go/sqlpipe/transport/ws"))
            if WEBSOCKET not in consumer(root, tmp, "wsuser", [CORE, WS], modules):
                failures.append(f"a consumer of ws gets no {WEBSOCKET}: "
                                "the check is not measuring anything")

    if split:
        version = "v" + re.search(r'^\s*Version\s*=\s*"([^"]+)"',
                                  read(core_dir / "types.go"), re.M).group(1)
        for gomod in (ws_dir / "go.mod", root / "tools/blobbench/go.mod"):
            got = required(gomod, CORE)
            if got != version:
                failures.append(f"{gomod.relative_to(root)} requires the core at "
                                f"{got}, but types.go says {version}")

    if failures:
        for failure in failures:
            print(f"✗ {failure}", file=sys.stderr)
        sys.exit(1)
    print("✓ Go modules: the core carries no WebSocket dependency; ws does")


if __name__ == "__main__":
    main()
