#!/usr/bin/env python3
# Copyright 2026 The sqlpipe Authors
# SPDX-License-Identifier: Apache-2.0
"""Tag every published Go module of a release, together or not at all.

Run after the release tag vX.Y.Z exists (`make tag-go-modules VERSION=X.Y.Z`).
A nested Go module is found by a tag prefixed with its directory, so a release
needs one per module, all on the release commit. The list is fixed here: the
other go.mod files in this repository (tools, vendor) are never tagged.

The tags the remote lacks are pushed with `git push --atomic`, so it takes
all of them or none. Local tags are made only after that push succeeds.
Running it again is harmless; a tag already on another commit, or a
release commit whose versions disagree, stops it before anything is created.
"""
import argparse
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

CORE_DIR = "go/sqlpipe"
WS_DIR = CORE_DIR + "/transport/ws"
MODULE_DIRS = (CORE_DIR, WS_DIR)


def git(*args, check=True):
    done = subprocess.run(["git", *args], text=True, capture_output=True)
    if check and done.returncode != 0:
        sys.exit(f"git {' '.join(args)} failed:\n{done.stderr.strip()}")
    return done


def commit_of(ref):
    done = git("rev-parse", "--verify", "--quiet", ref + "^{commit}", check=False)
    return done.stdout.strip() if done.returncode == 0 else None


def remote_commit(remote, tag):
    """The commit the remote has tag on, or None."""
    out = git("ls-remote", remote, f"refs/tags/{tag}",
              f"refs/tags/{tag}^{{}}").stdout.split("\n")
    refs = dict(line.split("\t")[::-1] for line in out if line)
    return refs.get(f"refs/tags/{tag}^{{}}") or refs.get(f"refs/tags/{tag}")


def required(gomod, module):
    """The version this go.mod text requires of module, or None. Go parses
    it: a replace or exclude line, or a comment, is not a requirement."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "go.mod"
        path.write_text(gomod)
        done = subprocess.run(["go", "mod", "edit", "-json", str(path)],
                              cwd=tmp, text=True, capture_output=True)
    if done.returncode != 0:
        sys.exit(f"go mod edit -json failed:\n{done.stderr.strip()}")
    for entry in json.loads(done.stdout).get("Require") or []:
        if entry["Path"] == module:
            return entry["Version"]
    return None


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("version", help="X.Y.Z, without the leading v")
    parser.add_argument("--remote", default="origin")
    args = parser.parse_args()
    if not re.fullmatch(r"\d+\.\d+\.\d+", args.version):
        sys.exit(f"version must be X.Y.Z, not {args.version!r}")
    version = "v" + args.version

    released = remote_commit(args.remote, version)
    if released is None:
        sys.exit(f"{args.remote} has no tag {version}: create the release first")
    if commit_of(released) is None:
        git("fetch", "--quiet", args.remote, f"refs/tags/{version}")

    types = git("show", f"{released}:{CORE_DIR}/types.go").stdout
    if not re.search(rf'^\s*Version\s*=\s*"{re.escape(args.version)}"', types, re.M):
        sys.exit(f"{version}: {CORE_DIR}/types.go does not say {args.version}")
    gomod = git("show", f"{released}:{WS_DIR}/go.mod").stdout
    core = f"github.com/marcelocantos/sqlpipe/{CORE_DIR}"
    if required(gomod, core) != version:
        sys.exit(f"{version}: {WS_DIR}/go.mod does not require the core at {version}")

    tags = [f"{directory}/{version}" for directory in MODULE_DIRS]
    missing = []  # on the remote
    for tag in tags:
        here = commit_of(f"refs/tags/{tag}")
        there = remote_commit(args.remote, tag)
        for where, got in (("here", here), (f"on {args.remote}", there)):
            if got not in (None, released):
                sys.exit(f"{tag} {where} is on {got}, not on {version} ({released})")
        if there is None:
            missing.append((tag, here))
    if missing:  # A push with no refspec would push the current branch.
        # A tag already here goes as it is; otherwise the commit is pushed
        # under the tag's name, so a refused push leaves nothing behind.
        git("push", "--atomic", args.remote,
            *(f"{f'refs/tags/{tag}' if here else released}:refs/tags/{tag}"
              for tag, here in missing))
        for tag, here in missing:
            if here is None:
                git("tag", tag, released)
    print(f"✓ {args.remote} has {', '.join(tags)} on {released[:12]}")


if __name__ == "__main__":
    main()
