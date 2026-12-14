#!/usr/bin/env bash
# Copyright 2026 The sqlpipe Authors
# SPDX-License-Identifier: Apache-2.0
#
# Publish web/ to npm as part of /release, after the GitHub release exists.
# The token is the macOS keychain item sqlpipe-npm-publish (account
# marcelocantos). It is never written to a file. A failed npm publish
# fails this script, and so fails the release.
#
# Usage: scripts/publish-npm.sh [version]
# The optional version is the release version without a leading v.
# It must match web/package.json.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
pkg="$root/web/package.json"
name="$(node -p "require('$pkg').name")"
version="$(node -p "require('$pkg').version")"

if [ "$#" -ge 1 ] && [ "$1" != "$version" ]; then
    echo "npm publish: web/package.json is ${version}, asked for ${1}" >&2
    exit 1
fi

# A release retry must not fail after the registry already accepted this
# version. Any other npm view failure falls through to a real publish.
if npm view "${name}@${version}" version >/dev/null 2>&1; then
    echo "npm: ${name}@${version} is already published"
    exit 0
fi

if ! security find-generic-password -a marcelocantos -s sqlpipe-npm-publish >/dev/null 2>&1; then
    echo "npm publish: keychain item sqlpipe-npm-publish (account marcelocantos) is missing" >&2
    exit 1
fi

echo "npm: building the Wasm package"
(cd "$root" && cv wasm)
(cd "$root/web" && npx tsc)

cfg="$(mktemp)"
cleanup() {
    rm -f "$cfg"
    unset NPM_TOKEN
}
trap cleanup EXIT
printf '%s\n' '//registry.npmjs.org/:_authToken=${NPM_TOKEN}' > "$cfg"

NPM_TOKEN="$(security find-generic-password -a marcelocantos -s sqlpipe-npm-publish -w)"
if [ -z "$NPM_TOKEN" ]; then
    echo "npm publish: keychain item sqlpipe-npm-publish was empty" >&2
    exit 1
fi
export NPM_TOKEN

echo "npm: publishing ${name}@${version}"
(cd "$root/web" && npm publish --userconfig "$cfg" --access public)
echo "npm: published ${name}@${version}"
