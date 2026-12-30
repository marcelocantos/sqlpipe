#!/usr/bin/env bash
# Copyright 2026 The sqlpipe Authors
# SPDX-License-Identifier: Apache-2.0
#
# Build an empty Swift package that depends on this repository the way an
# application would: by URL and version, from a clean clone of HEAD. That
# is the case SwiftPM is strict about. It needs the manifest at the
# repository root, every source committed, and no unsafeFlags.
#
# The clone is of HEAD, so uncommitted changes are not checked. Submodules
# are not cloned: the Swift package builds from its own copies under
# swift/Sources.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

if grep -n 'unsafeFlags(' "$root/Package.swift"; then
    echo "error: Package.swift uses unsafeFlags, which SwiftPM refuses in a versioned dependency" >&2
    exit 1
fi

git clone --quiet --no-local "$root" "$work/sqlpipe"
# SwiftPM resolves a URL dependency by version tag and initialises the
# clone's submodules, which this package does not need and which may point
# at commits that are not published yet.
git -C "$work/sqlpipe" rm --quiet --cached -r vendor/github.com 2>/dev/null || true
rm -f "$work/sqlpipe/.gitmodules"
git -C "$work/sqlpipe" -c user.name=check -c user.email=check@example.invalid \
    commit --quiet --all --message "package check: without submodules"
git -C "$work/sqlpipe" tag 999.0.0

mkdir -p "$work/app/Sources/App"
cat >"$work/app/Package.swift" <<MANIFEST
// swift-tools-version: 6.0
import PackageDescription
let package = Package(
    name: "App",
    platforms: [.macOS(.v14)],
    dependencies: [.package(url: "file://$work/sqlpipe", exact: "999.0.0")],
    targets: [
        .executableTarget(
            name: "App",
            dependencies: [.product(name: "Sqlpipe", package: "sqlpipe")]
        ),
    ]
)
MANIFEST
cat >"$work/app/Sources/App/main.swift" <<'SWIFT'
import Sqlpipe
print("Sqlpipe resolved and linked")
SWIFT
# SWIFTPM_FLAGS: see the swift stage of gate.sh. Never applied silently.
if [ -n "${SWIFTPM_FLAGS:-}" ]; then
    echo "! package check: swift runs with $SWIFTPM_FLAGS"
fi
# shellcheck disable=SC2086 # empty or one flag
(cd "$work/app" && swift build ${SWIFTPM_FLAGS:-} 2>&1 | tail -5 && swift run ${SWIFTPM_FLAGS:-} --skip-build App)
