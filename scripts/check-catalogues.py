#!/usr/bin/env python3
"""Fail when first-party catalogues drift from the tree.

Living docs must not name spdlog, cite a frozen test-case count, or list
a different set of tests/test_*.cpp than the directory. Historical audit
write-ups are not scanned: they quote the old text on purpose.
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

LIVING = [
    ROOT / "README.md",
    ROOT / "CLAUDE.md",
    ROOT / "AGENTS.md",
    ROOT / "STABILITY.md",
    ROOT / "compile_flags.txt",
    ROOT / "dist" / "sqlpipe-agents-guide.md",
    ROOT / "docs" / "convergence-report.md",
]

SKIP_DOC_PREFIXES = (
    ROOT / "docs" / "audits",
    ROOT / "docs" / "audit",
)
SKIP_DOCS = {ROOT / "docs" / "audit-log.md"}

TEST_NAME = re.compile(r"(?<![A-Za-z0-9_])test_[A-Za-z0-9_]+\.cpp")
FROZEN_COUNT = re.compile(
    r"\b\d+\s+(?:test\s+)?cases\b|\b\d+\s+assertions\b",
    re.IGNORECASE,
)
SPDLOG = re.compile(r"spdlog", re.IGNORECASE)


def living_docs():
    found = []
    for path in LIVING:
        if path.is_file():
            found.append(path)
    docs = ROOT / "docs"
    if docs.is_dir():
        for path in sorted(docs.rglob("*.md")):
            if path in SKIP_DOCS:
                continue
            if any(path.is_relative_to(prefix) for prefix in SKIP_DOC_PREFIXES):
                continue
            if path not in found:
                found.append(path)
    return found


def main():
    errors = []

    for path in living_docs():
        text = path.read_text()
        for i, line in enumerate(text.splitlines(), 1):
            if SPDLOG.search(line):
                errors.append(f"{path.relative_to(ROOT)}:{i}: names spdlog")
        if path.name != "compile_flags.txt":
            for i, line in enumerate(text.splitlines(), 1):
                if FROZEN_COUNT.search(line):
                    errors.append(
                        f"{path.relative_to(ROOT)}:{i}: frozen test count"
                    )

    flags = ROOT / "compile_flags.txt"
    flag_text = flags.read_text() if flags.is_file() else ""
    if "-std=c++23" not in flag_text:
        errors.append("compile_flags.txt: missing -std=c++23")
    if "c++20" in flag_text or SPDLOG.search(flag_text):
        errors.append("compile_flags.txt: stale standard or spdlog include")

    on_disk = {p.name for p in (ROOT / "tests").glob("test_*.cpp")}
    for name in ("CLAUDE.md", "AGENTS.md"):
        listed = set(TEST_NAME.findall((ROOT / name).read_text()))
        missing = sorted(on_disk - listed)
        extra = sorted(listed - on_disk)
        if missing or extra:
            errors.append(
                f"{name} test list != tests/test_*.cpp"
                f" missing={missing or '-'} extra={extra or '-'}"
            )

    cvfile = (ROOT / "cvfile").read_text()
    if re.search(r"(?m)^sqldeep\s*=", cvfile):
        errors.append("cvfile: unused sqldeep path assignment")

    if (ROOT / "docs" / "TODO.md").exists():
        errors.append("docs/TODO.md: live TODO file; track work in bullseye.yaml")

    fuzz = (ROOT / "tests" / "fuzz_deserialize.cpp").read_text()
    if "mk fuzz" in fuzz:
        errors.append("tests/fuzz_deserialize.cpp: build line still says mk fuzz")

    if errors:
        print("catalogue check failed:", file=sys.stderr)
        for err in errors:
            print(f"  {err}", file=sys.stderr)
        return 1
    print("catalogue check ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
