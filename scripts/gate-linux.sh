#!/usr/bin/env bash
# Copyright 2026 The sqlpipe Authors
# SPDX-License-Identifier: Apache-2.0
#
# Linux verification in Docker. Part of `make gate` (scripts/gate.sh);
# `make gate-linux` runs it alone.
# Live Postgres stays on the host gate (ephemeral postgres:16).
# Usage: make gate-linux
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

if ! command -v docker >/dev/null 2>&1; then
    echo "gate-linux: docker is required" >&2
    exit 1
fi

PLATFORM="${GATE_LINUX_PLATFORM:-linux/arm64}"
IMAGE="${GATE_LINUX_IMAGE:-ubuntu:24.04}"
CV_REPO="marcelocantos/cv"

if ! command -v gh >/dev/null 2>&1; then
    echo "gate-linux: gh is required to fetch a cv release" >&2
    exit 1
fi
case "$PLATFORM" in
    linux/arm64) CV_ARCH=linux-arm64 ;;
    linux/amd64) CV_ARCH=linux-amd64 ;;
    *) echo "gate-linux: unsupported PLATFORM=$PLATFORM" >&2; exit 1 ;;
esac

# The newest cv release that has a binary for this platform. A release is
# tagged before its binaries are uploaded, so the latest tag alone can
# name a download that is not there yet.
CV_VERSION=""
for tag in $(gh release list --repo "$CV_REPO" --limit 10 --json tagName -q '.[].tagName'); do
    if gh release view "$tag" --repo "$CV_REPO" --json assets -q '.assets[].name' |
        grep -qx "cv-${tag#v}-${CV_ARCH}.tar.gz"; then
        CV_VERSION="$tag"
        break
    fi
done
if [ -z "$CV_VERSION" ]; then
    echo "gate-linux: no recent cv release has a ${CV_ARCH} binary" >&2
    exit 1
fi
CV_VER=${CV_VERSION#v}

# Only what git tracks, submodules included: the tree a clone has.
# Listed on the host. A linked worktree's gitdir lives outside the
# checkout, so git inside the container cannot see it, and a submodule's
# relative gitdir only resolves at this checkout's path depth. A copy of
# the whole directory also takes build output and anything else left
# lying in it (TLC state dumps ran to 19 GB).
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
#
# A submodule is found by its entry in the index and listed by its own
# git, not by `git ls-files --recurse-submodules`: that recurses only into
# submodules the repository's config calls active, and the config is
# shared by every worktree. One `git submodule deinit` in another worktree
# turned each submodule here into a single path that is a directory, and
# the copy stopped on it (2026-12-15).
python3 -c '
import os, shutil, subprocess, sys
stage, root = sys.argv[1], os.getcwd()

def tracked(directory, prefix=""):
    listing = subprocess.run(["git", "ls-files", "-z", "-s"], cwd=directory,
                             check=True, capture_output=True).stdout
    for entry in listing.split(b"\0"):
        if not entry:
            continue
        meta, path = entry.split(b"\t", 1)
        rel = path.decode()
        if meta.split()[0] != b"160000":
            yield prefix + rel
            continue
        sub = os.path.join(directory, rel)
        if not os.path.exists(os.path.join(sub, ".git")):
            sys.exit("gate-linux: submodule " + prefix + rel + " is not checked out: "
                     "git submodule update --init")
        yield from tracked(sub, prefix + rel + "/")

for rel in tracked(root):
    src = os.path.join(root, rel)
    dst = os.path.join(stage, rel)
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    if os.path.lexists(src):
        shutil.copy2(src, dst, follow_symlinks=False)
' "$stage"

echo "→ Linux $PLATFORM ($IMAGE, cv $CV_VERSION)"
docker run --rm --platform "$PLATFORM" \
    -v "$stage:/src:ro" \
    -e DEBIAN_FRONTEND=noninteractive \
    -e CV_VERSION="$CV_VERSION" \
    -e CV_VER="$CV_VER" \
    -e CV_ARCH="$CV_ARCH" \
    "$IMAGE" \
    bash -lc '
        set -euo pipefail
        apt-get update -qq
        apt-get install -y -qq build-essential curl ca-certificates pkg-config \
            libpq-dev git golang-go >/dev/null
        curl -fsSL "https://github.com/marcelocantos/cv/releases/download/${CV_VERSION}/cv-${CV_VER}-${CV_ARCH}.tar.gz" \
            | tar xz -C /usr/local/bin cv
        mkdir /work
        cp -a /src/. /work/
        cd /work
        cv test
        (cd go/sqlpipe && GOWORK=off go test -count=1 ./...)
        (cd go/sqlpipe/transport/ws && GOWORK=off go test -count=1 ./...)
    '
echo "✓ gate-linux"
