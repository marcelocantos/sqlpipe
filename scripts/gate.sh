#!/usr/bin/env bash
# Copyright 2026 The sqlpipe Authors
# SPDX-License-Identifier: Apache-2.0
#
# Owner gate. PG* must already point at a live server (make gate wraps
# this in scripts/with-postgres.sh). /release B.7 runs `make gate`.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

gate_tree=$(git rev-parse 'HEAD^{tree}')
gate_dirty=$(git status --porcelain)

if [ "$(uname -s)" = Darwin ]; then
    /bin/bash -c 'test "${BASH_VERSINFO[0]}" = 3'
    for script in scripts/*.sh scripts/hooks/pre-push; do
        /bin/bash -n "$script"
    done
fi

# Every suite below runs, or the gate fails. A suite whose toolchain is not
# on this machine is not skipped quietly: name it to run without it, e.g.
#   SQLPIPE_GATE_SKIP="swift wasm linux" make gate
# The attestation records what ran and what was skipped.
suites_ran=""
suites_skipped=""
ran() { suites_ran="${suites_ran:+$suites_ran,}$1"; }
# need SUITE TOOL...: succeed if every tool is present. Otherwise the suite
# must be named in SQLPIPE_GATE_SKIP; it is then recorded as skipped and
# `need` fails so the caller steps over it.
need() {
    local suite="$1" tool missing=""
    shift
    for tool in "$@"; do
        command -v "$tool" >/dev/null 2>&1 || missing="${missing:+$missing, }$tool"
    done
    [ -z "$missing" ] && return 0
    case " ${SQLPIPE_GATE_SKIP:-} " in
        *" $suite "*)
            echo "· $suite skipped by SQLPIPE_GATE_SKIP (missing: $missing)"
            suites_skipped="${suites_skipped:+$suites_skipped,}$suite"
            return 1 ;;
    esac
    echo "✗ $suite cannot run: missing $missing." >&2
    echo "  Install it, or run with SQLPIPE_GATE_SKIP=\"$suite\" to gate without it." >&2
    exit 1
}

python3 scripts/check-docs.py
python3 scripts/check-principles.py
python3 scripts/check-code.py

# Needs the real npm: the tests ask it how it resolves each call's settings.
if need npm-publish node npm; then
    echo "→ npm publish path: nothing ambient reaches the registry"
    python3 scripts/tests/test_publish_npm.py
    echo "✓ npm publish path"
    ran npm-publish
fi

echo "→ session machines generated from machines/*.yaml"
(cd tools/machgen && GOWORK=off go vet ./... && GOWORK=off go run . --root ../.. --check)

# A TLC pass is reused when every byte it reads, and the tools it runs under,
# are what they were when it passed (scripts/tlc_exec.py); the output names
# each reuse and when it ran. SQLPIPE_GATE_FORCE=1 runs everything: use it
# for a release (make gate-full).
if [ -n "${SQLPIPE_GATE_FORCE:-}" ] && [ "$SQLPIPE_GATE_FORCE" != 0 ]; then
    echo "· SQLPIPE_GATE_FORCE: no result is reused"
fi
echo "→ TLC: session machines model-checked, with mutants that must fail"
rm -f build/tlc-summary.tlc
# A run that reuses everything needs no CPU, so it does not queue for the
# rule's reservation; anything that has to run goes through cv.
if /bin/bash scripts/run-tlc.sh --dry-run | grep -q 'dry run: 0 would run'; then
    /bin/bash scripts/run-tlc.sh
else
    cv tlc
fi
tlc_reuse=$(head -1 build/tlc-summary.tlc)
echo "✓ TLC ($tlc_reuse)"
ran tlc
echo "→ TLC result reuse: one byte of each kind of input re-runs what reads it"
python3 scripts/tests/test_tlc_exec.py
echo "✓ TLC result reuse"

echo "→ generated wrapper lockstep"
python3 scripts/sync-wrappers.py --check
echo "→ cv test (SQLite + live Postgres, includes fault-suite:*)"
# The same run records every step the session machines take, for the
# trace check below.
step_records="$PWD/build/trace/StepRecords.tla"
mkdir -p build/trace
rm -f "$step_records"
SQLPIPE_STEP_TRACE="$step_records" cv test
echo "✓ cv test"
ran cpp

echo "→ recorded C++ steps and runs against the TLA+ models"
rm -f build/tlc-summary.traces
SQLPIPE_STEP_RECORDS="$step_records" /bin/bash scripts/check-traces.sh
traces_reuse=$(head -1 build/tlc-summary.traces)
echo "✓ traces ($traces_reuse)"

echo "→ cv test-sanitize (the same suite under ASan and UBSan)"
cv test-sanitize
echo "✓ cv test-sanitize"
ran cpp-sanitize

echo "→ upgrade: a master and a replica of the last release and of this tree"
python3 scripts/check-upgrade.py
echo "✓ upgrade"

echo "→ loopback example"
cv example
echo "✓ loopback example"

echo "→ fuzz smoke (60 seconds)"
cv fuzz
echo "✓ fuzz smoke"

echo "→ fault suite"
./build/sqlpipe_tests --list-test-cases --test-case='*fault-suite*'
./build/sqlpipe_tests --test-case='*fault-suite*'
echo "✓ fault suite"

echo "→ Go modules: only users of transport/ws depend on coder/websocket"
python3 scripts/check-go-modules.py
python3 scripts/tests/test_tag_go_modules.py
echo "✓ Go modules"

echo "→ go test"
(
    cd go/sqlpipe
    GOWORK=off go test -count=1 ./...
    echo "→ go test -race"
    GOWORK=off go test -race -count=1 ./...
    echo "→ transport/ws module: vet, test, race"
    (
        cd transport/ws
        GOWORK=off go vet ./...
        GOWORK=off go test -count=1 ./...
        GOWORK=off go test -race -count=1 ./...
    )
    echo "→ blobbench builds against both modules"
    (cd ../../tools/blobbench && GOWORK=off go build -o /dev/null .)
    echo "→ Go Postgres binding (live)"
    SQLPIPE_TEST_POSTGRES=1 GOWORK=off go test -tags postgres -count=1 ./...
)
echo "✓ go test"
ran go

echo "→ Go vulnerability scan"
(cd go/sqlpipe && GOWORK=off govulncheck ./...)
(cd go/sqlpipe/transport/ws && GOWORK=off govulncheck ./...)
echo "✓ Go vulnerability scan"

# Recorded in the attestation: "off" only when this shell is already sandboxed.
swift_sandbox=skipped
if need swift swift; then
    echo "→ swift test"
    python3 scripts/tests/test_swiftpm_sandbox.py
    swift_sandbox=$(/bin/bash scripts/swiftpm-sandbox.sh)
    swiftpm_flags=""
    if [ "$swift_sandbox" = off ]; then swiftpm_flags=--disable-sandbox; fi
    # shellcheck disable=SC2086 # empty or one flag
    swift test $swiftpm_flags
    SWIFTPM_FLAGS="$swiftpm_flags" ./scripts/check-swift-package.sh
    echo "✓ swift test"
    ran swift
fi

if need wasm emcc node; then
    echo "→ cv wasm + TypeScript smoke"
    cv wasm
    (
        cd web
        if [ ! -x node_modules/.bin/tsc ]; then npm ci --ignore-scripts; fi
        npm audit --audit-level=high
        ./node_modules/.bin/tsc
        node test-ffi.mjs
        node test-time.mjs
        node test-blob.mjs
        node dist/test/smoke.test.js
    )
    ./scripts/check-npm-package.sh
    echo "→ npm publish, real build, stand-in registry"
    SQLPIPE_PUBLISH_E2E=1 python3 scripts/tests/test_publish_npm.py RealBuild
    echo "✓ wasm"
    ran wasm
fi

if need linux docker gh; then
    echo "→ Linux (Ubuntu in Docker): cv test + go test"
    /bin/bash scripts/gate-linux.sh
    ran linux
fi

# The hook checks this record instead of keeping an idle git transport open
# while Docker and the language suites run. Bind it to the measured tree.
[ "$(git rev-parse 'HEAD^{tree}')" = "$gate_tree" ]
[ "$(git status --porcelain)" = "$gate_dirty" ]
attestation=$(git rev-parse --git-path gate-attestation)
record=$(mktemp "${attestation}.XXXXXX")
trap 'rm -f "$record"' EXIT
dirty_count=0
if [ -n "$gate_dirty" ]; then
    dirty_count=$(printf '%s\n' "$gate_dirty" | wc -l | tr -d ' ')
fi
# Fields: tree, dirty count, time, suites that ran, suites skipped by name,
# whether SwiftPM ran in its own sandbox, and how much TLC work was run and how much reused (no spaces: the hook
# reads the first three fields and ignores the rest). Reused means a result
# recorded earlier for byte-identical inputs: forced=1 means none was.
attest_reuse() { printf '%s' "$1" | sed 's/^rule=[a-z]* //; s/ elapsed=.*//; s/ /,/g'; }
printf '%s %s %s ran=%s skipped=%s swift_sandbox=%s tlc=%s traces=%s\n' "$gate_tree" "$dirty_count" \
    "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$suites_ran" "${suites_skipped:-none}" \
    "$swift_sandbox" "$(attest_reuse "$tlc_reuse")" "$(attest_reuse "$traces_reuse")" > "$record"
echo "gate: ran $suites_ran; skipped ${suites_skipped:-none}; swift_sandbox=$swift_sandbox"
mv "$record" "$attestation"
