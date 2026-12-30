#!/usr/bin/env bash
# Copyright 2026 The sqlpipe Authors
# SPDX-License-Identifier: Apache-2.0
#
# Print "on" or "off": whether SwiftPM can use its own sandbox here.
#
# SwiftPM wraps its manifest builds in sandbox-exec, which macOS refuses
# inside another sandbox (an agent's guarded shell). The outer one still
# applies then, so only that refusal turns SwiftPM's own off. Any other
# failure of the probe leaves it on, so a real fault surfaces from SwiftPM.
#
# Usage: scripts/swiftpm-sandbox.sh [sandbox-exec]   (the argument is for tests)
set -euo pipefail

probe=${1:-/usr/bin/sandbox-exec}
if [ "$(uname -s)" = Darwin ] &&
    ! said=$("$probe" -p '(version 1)(allow default)' /usr/bin/true 2>&1); then
    case "$said" in
        *"sandbox_apply: Operation not permitted"*)
            echo "! swift: already inside a sandbox, so SwiftPM's own sandbox is OFF" >&2
            echo off
            exit 0 ;;
    esac
    echo "! swift: the sandbox probe failed, SwiftPM stays sandboxed: $said" >&2
fi
echo on
