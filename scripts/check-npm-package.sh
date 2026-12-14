#!/usr/bin/env bash
# Copyright 2026 The sqlpipe Authors
# SPDX-License-Identifier: Apache-2.0
#
# Pack web/ as npm would publish it, install the tarball in an empty
# project, and run a program that imports it by name. Catches a package
# that works in the repository only because of files outside it.
#
# Needs `cv wasm` and web/node_modules/.bin/tsc to have run
# (scripts/gate.sh does both). Copies LICENSE and NOTICE in first;
# both names are gitignored under web/.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

cp "$root/LICENSE" "$root/web/LICENSE"
cp "$root/NOTICE" "$root/web/NOTICE"
(cd "$root/web" && npm pack --silent --pack-destination "$work" >/dev/null)
tarball="$(ls "$work"/marcelocantos-sqlpipe-*.tgz)"

for required in package/LICENSE package/NOTICE \
                package/dist/index.js package/dist/index.d.ts \
                package/dist/sqlpipe.mjs package/dist/sqlpipe.wasm; do
    if ! tar -tzf "$tarball" | grep -qx "$required"; then
        echo "error: the npm package lacks ${required#package/}" >&2
        exit 1
    fi
done

mkdir "$work/app"
cd "$work/app"
printf '{"name":"app","private":true,"type":"module"}\n' >package.json
npm install --silent --no-audit --no-fund --offline "$tarball"
cp "$root/web/test-package.mjs" "$root/web/quickstart.mjs" .
node test-package.mjs
# The README's quick start, as a user would run it.
if ! node quickstart.mjs | grep -q "hello"; then
    echo "error: web/quickstart.mjs did not print the replicated row" >&2
    exit 1
fi
echo "quick start: ok"
