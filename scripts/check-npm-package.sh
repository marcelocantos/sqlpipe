#!/usr/bin/env bash
# Copyright 2026 The sqlpipe Authors
# SPDX-License-Identifier: Apache-2.0
#
# Pack web/ as npm would publish it, install the tarball in an empty
# project, and run a program that imports it by name. Catches a package
# that works in the repository only because of files outside it.
#
# Usage: scripts/check-npm-package.sh [directory]
# Given a directory, the tarball that passed is left there.
# scripts/publish-npm.py publishes that file, so what ships is what ran.
#
# Needs `cv wasm` and web/node_modules/.bin/tsc to have run
# (scripts/gate.sh does both). Copies LICENSE and NOTICE in first;
# both names are gitignored under web/.
set -euo pipefail
if [ "$#" -gt 1 ]; then
    echo "usage: $0 [directory to leave the tarball in]" >&2
    exit 2
fi
keep="${1:-}"
root="$(cd "$(dirname "$0")/.." && pwd)"
# Named in full: a bare `mktemp -d` ignores TMPDIR on macOS, and the
# publisher hands this script a directory of its own to work in.
work="$(mktemp -d "${TMPDIR:-/tmp}/sqlpipe-check.XXXXXX")"
# bash 3.2 does not run the EXIT trap when a signal ends the script.
trap 'rm -rf "$work"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# npm and node get this environment and this configuration, whatever the
# caller has set: no lifecycle scripts, no NPM_CONFIG_*, no NODE_OPTIONS.
# --no-workspaces keeps npm from adopting a workspace root above where it
# runs, and that root's .npmrc. --no-update-notifier stops the one request
# these commands could make: neither needs the network. Their temporary
# directory is one made here: npm keeps compiled code in it and runs what
# it finds there.
mkdir "$work/tmp"
clean() { env -i PATH="$PATH" HOME="$HOME" TMPDIR="$work/tmp" "$@"; }
registry=https://registry.npmjs.org/
printf 'registry=%s\n@marcelocantos:registry=%s\n' "$registry" "$registry" > "$work/npmrc"
npm_flags=(--ignore-scripts --userconfig "$work/npmrc" --globalconfig /dev/null
           --no-workspaces --no-update-notifier --strict-ssl=true
           "--registry=$registry" "--@marcelocantos:registry=$registry")

# Remove first: either name could be a stale link to somewhere else.
rm -f "$root/web/LICENSE" "$root/web/NOTICE"
cp "$root/LICENSE" "$root/web/LICENSE"
cp "$root/NOTICE" "$root/web/NOTICE"
(cd "$root/web" && clean npm pack --silent "${npm_flags[@]}" \
    --pack-destination "$work" >/dev/null)
tarball="$(ls "$work"/marcelocantos-sqlpipe-*.tgz)"

listing="$work/listing"
tar -tzf "$tarball" > "$listing"
for required in package/LICENSE package/NOTICE \
                package/dist/index.js package/dist/index.d.ts \
                package/dist/sqlpipe.mjs package/dist/sqlpipe.wasm; do
    if ! grep -qx "$required" "$listing"; then
        echo "error: the npm package lacks ${required#package/}" >&2
        exit 1
    fi
done

mkdir "$work/app"
cd "$work/app"
printf '{"name":"app","private":true,"type":"module"}\n' >package.json
clean npm install --silent --no-audit --no-fund --offline "${npm_flags[@]}" "$tarball"
cp "$root/web/test-package.mjs" "$root/web/quickstart.mjs" .
clean node test-package.mjs
# The README's quick start, as a user would run it.
if ! clean node quickstart.mjs | grep -q "hello"; then
    echo "error: web/quickstart.mjs did not print the replicated row" >&2
    exit 1
fi
echo "quick start: ok"

if [ -n "$keep" ]; then
    cp "$tarball" "$keep/"
fi
