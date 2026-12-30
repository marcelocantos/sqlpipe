#!/usr/bin/env python3
# Copyright 2026 The sqlpipe Authors
# SPDX-License-Identifier: Apache-2.0
"""Tag every published Go module of a release, together or not at all.

Run after the release tag vX.Y.Z exists (`make tag-go-modules VERSION=X.Y.Z`).
A nested Go module is found by a tag prefixed with its directory, so a release
needs one per module, all on the release commit. The list is fixed here: the
other go.mod files in this repository (tools, vendor) are never tagged.

The tags are pushed with `git push --atomic`, so the remote takes both or
neither. Running it again is harmless; a tag already on another commit, or a
release commit whose versions disagree, stops it before anything is created.
"""
import argparse
import re
import subprocess
import sys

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
    if not re.search(rf'\bVersion\s*=\s*"{re.escape(args.version)}"', types):
        sys.exit(f"{version}: {CORE_DIR}/types.go does not say {args.version}")
    gomod = git("show", f"{released}:{WS_DIR}/go.mod").stdout
    want = rf"github\.com/marcelocantos/sqlpipe/{CORE_DIR} {re.escape(version)}(?!\S)"
    if not re.search(want, gomod):
        sys.exit(f"{version}: {WS_DIR}/go.mod does not require the core at {version}")

    tags = [f"{directory}/{version}" for directory in MODULE_DIRS]
    for tag in tags:
        for where, got in (("here", commit_of(f"refs/tags/{tag}")),
                           (f"on {args.remote}", remote_commit(args.remote, tag))):
            if got not in (None, released):
                sys.exit(f"{tag} {where} is on {got}, not on {version} ({released})")
    for tag in tags:
        if commit_of(f"refs/tags/{tag}") is None:
            git("tag", tag, released)
    git("push", "--atomic", args.remote, *(f"refs/tags/{tag}" for tag in tags))
    print(f"✓ {args.remote} has {', '.join(tags)} on {released[:12]}")


if __name__ == "__main__":
    main()
