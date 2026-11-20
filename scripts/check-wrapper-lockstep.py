#!/usr/bin/env python3
# Copyright 2026 The sqlpipe Authors
# SPDX-License-Identifier: Apache-2.0
"""Fail when wrapper copies of the core disagree.

The three shipped sqlpipe.cpp trees must be byte-identical. Swift's
public C-API header is the Go header with the Postgres and standalone
QueryWatch declarations removed (Swift has no libpq and no QueryWatch
type). That removal is the only allowed difference.
"""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CPP_COPIES = (
    ROOT / "dist/sqlpipe.cpp",
    ROOT / "go/sqlpipe/internal/c/sqlpipe.cpp",
    ROOT / "swift/Sources/CSqlpipe/sqlpipe.cpp",
)
GO_CAPI = ROOT / "go/sqlpipe/sqlpipe_capi.h"
SWIFT_CAPI = ROOT / "swift/Sources/CSqlpipe/include/sqlpipe_capi.h"

_DROP_LINE_TOKENS = ("PGconn", "pg_conn", "sqlpipe_query_watch", "_new_pg(")
_WATCH_COMMENT = "// A database-lifetime native query watch"


def swift_capi_header(go_text: str) -> str:
    """Known transform: Go sqlpipe_capi.h → Swift public header."""
    lines = go_text.splitlines(keepends=True)
    out: list[str] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        if line.startswith(_WATCH_COMMENT):
            i += 1
            while i < len(lines) and (
                "sqlpipe_query_watch" in lines[i] or lines[i].startswith("//")
            ):
                i += 1
            if i < len(lines) and lines[i].strip() == "":
                i += 1
            continue
        if any(token in line for token in _DROP_LINE_TOKENS):
            i += 2 if "_new_pg(" in line else 1
            continue
        out.append(line)
        i += 1
    return "".join(out)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check() -> list[str]:
    errors: list[str] = []
    digests = {path: _sha256(path) for path in CPP_COPIES}
    unique = set(digests.values())
    if len(unique) != 1:
        errors.append("sqlpipe.cpp copies differ:")
        for path, digest in digests.items():
            errors.append(f"  {digest}  {path.relative_to(ROOT)}")
    expected = swift_capi_header(GO_CAPI.read_text())
    actual = SWIFT_CAPI.read_text()
    if actual != expected:
        errors.append(
            "swift/Sources/CSqlpipe/include/sqlpipe_capi.h is not the "
            "known transform of go/sqlpipe/sqlpipe_capi.h"
        )
    return errors


def main(argv: list[str]) -> int:
    if argv == ["--emit-swift-header"]:
        sys.stdout.write(swift_capi_header(GO_CAPI.read_text()))
        return 0
    errors = check()
    if errors:
        print("wrapper lockstep failed:", file=sys.stderr)
        for err in errors:
            print(err, file=sys.stderr)
        return 1
    print("wrapper lockstep ok")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
