#!/usr/bin/env bash
# Copyright 2026 The sqlpipe Authors
# SPDX-License-Identifier: Apache-2.0
#
# Publish web/ to npm as part of /release, after the GitHub release exists
# and `git fetch --tags` has made HEAD an exact release tag.
# The token is the macOS keychain item sqlpipe-npm-publish (account
# marcelocantos). It is never written to a file and never exported.
# A failed npm publish fails this script, and so fails the release.
#
# Usage: scripts/publish-npm.sh [version]
# With no argument the version is the exact tag on HEAD, without a
# leading v. An argument must be that same version.
set -euo pipefail

# A traced shell would print the keychain token. Turn tracing off before
# anything else; refuse if it stays on.
case $- in
    *x*) set +x ;;
esac
case $- in
    *x*)
        echo "npm publish: refusing to run with xtrace on" >&2
        exit 1
        ;;
esac

root="$(cd "$(dirname "$0")/.." && pwd)"
pkg="$root/web/package.json"
work="$(mktemp -d)"
token=""
cleanup() {
    rm -rf "$work"
    unset token
    unset NPM_TOKEN
}
on_signal() {
    cleanup
    exit "$1"
}
trap cleanup EXIT
trap 'on_signal 130' INT
trap 'on_signal 143' TERM

if [ -n "$(git -C "$root" status --porcelain)" ]; then
    echo "npm publish: working tree is dirty" >&2
    git -C "$root" status --porcelain >&2
    exit 1
fi

if ! tag="$(git -C "$root" describe --tags --exact-match HEAD 2>/dev/null)"; then
    echo "npm publish: HEAD is not an exact release tag" >&2
    exit 1
fi
case "$tag" in
    v*) version="${tag#v}" ;;
    *) version="$tag" ;;
esac
case "$version" in
    ""|*[!0-9A-Za-z._+-]*)
        echo "npm publish: refusing version '${version}'" >&2
        exit 1
        ;;
esac

if [ "$#" -ge 1 ] && [ "$1" != "$version" ]; then
    echo "npm publish: asked for ${1}, release tag is ${version}" >&2
    exit 1
fi

name="$(node -e 'const fs=require("fs"); const p=JSON.parse(fs.readFileSync(process.argv[1],"utf8")); process.stdout.write(p.name)' "$pkg")"
pkg_version="$(node -e 'const fs=require("fs"); const p=JSON.parse(fs.readFileSync(process.argv[1],"utf8")); process.stdout.write(p.version)' "$pkg")"
header_version="$(awk '/^#define SQLPIPE_VERSION / { gsub(/"/, "", $3); print $3; exit }' "$root/dist/sqlpipe.h")"

if [ "$pkg_version" != "$version" ]; then
    echo "npm publish: web/package.json is ${pkg_version}, release tag is ${version}" >&2
    exit 1
fi
if [ "$header_version" != "$version" ]; then
    echo "npm publish: dist/sqlpipe.h SQLPIPE_VERSION is ${header_version}, release tag is ${version}" >&2
    exit 1
fi
if [ -z "$name" ]; then
    echo "npm publish: web/package.json has no name" >&2
    exit 1
fi

# Compare the registry's version string with the tag. Exit status alone
# is not enough: a package.json left on an older published version used
# to exit 0 here and publish nothing.
printf '%s\n' 'registry=https://registry.npmjs.org/' > "$work/view.npmrc"
view_out="$work/view.out"
view_err="$work/view.err"
set +e
npm view "${name}@${version}" version \
    --registry https://registry.npmjs.org/ \
    --userconfig "$work/view.npmrc" >"$view_out" 2>"$view_err"
view_rc=$?
set -e
if [ "$view_rc" -eq 0 ]; then
    reported="$(tr -d '[:space:]"' < "$view_out")"
    if [ "$reported" = "$version" ]; then
        echo "npm: ${name}@${version} is already published"
        exit 0
    fi
    echo "npm publish: registry reported '${reported}', want ${version}" >&2
    exit 1
fi

if ! security find-generic-password -a marcelocantos -s sqlpipe-npm-publish >/dev/null 2>&1; then
    echo "npm publish: keychain item sqlpipe-npm-publish (account marcelocantos) is missing" >&2
    exit 1
fi

echo "npm: building the Wasm package"
rm -rf "$root/web/dist"
mkdir -p "$root/web/dist"
(cd "$root" && cv wasm)
tsc="$root/web/node_modules/.bin/tsc"
if [ ! -x "$tsc" ]; then
    (cd "$root/web" && npm ci)
fi
if [ ! -x "$tsc" ]; then
    echo "npm publish: web/node_modules/.bin/tsc is missing after npm ci" >&2
    exit 1
fi
(cd "$root/web" && "$tsc")
cp "$root/LICENSE" "$root/web/LICENSE"
cp "$root/NOTICE" "$root/web/NOTICE"
"$root/scripts/check-npm-package.sh"

token="$(security find-generic-password -a marcelocantos -s sqlpipe-npm-publish -w)"
if [ -z "$token" ]; then
    echo "npm publish: keychain item sqlpipe-npm-publish was empty" >&2
    exit 1
fi
printf '%s\n' '//registry.npmjs.org/:_authToken=${NPM_TOKEN}' > "$work/publish.npmrc"

echo "npm: publishing ${name}@${version}"
(
    cd "$root/web"
    NPM_TOKEN="$token" npm publish \
        --ignore-scripts \
        --userconfig "$work/publish.npmrc" \
        --registry https://registry.npmjs.org/ \
        --access public
)
token=""
unset token
echo "npm: published ${name}@${version}"
