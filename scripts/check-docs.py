#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Guards for current instructions; historical audit reports are immutable evidence."""
import re
from pathlib import Path

root = Path(__file__).resolve().parent.parent
docs = ("AGENTS.md", "CLAUDE.md", "README.md", "STABILITY.md",
        "dist/sqlpipe-agents-guide.md", "docs/convergence-report.md")
for name in docs:
    for number, line in enumerate((root / name).read_text().splitlines(), 1):
        if re.search(r"spdlog", line, re.I):
            raise SystemExit(f"{name}:{number}: obsolete logger reference")
        if re.search(r"\b\d+\s+(?:(?:test\s+)?cases|assertions)\b", line, re.I):
            raise SystemExit(f"{name}:{number}: frozen test count; run cv test")
listed = set(re.findall(r"`(test_[A-Za-z0-9_]+\.cpp)`", (root / "AGENTS.md").read_text()))
actual = {p.name for p in (root / "tests").glob("test_*.cpp")}
if listed != actual:
    raise SystemExit(f"Test catalogue drift: missing={sorted(actual-listed)}, "
                     f"obsolete={sorted(listed-actual)}")
flags = (root / "compile_flags.txt").read_text().splitlines()
if [flag for flag in flags if flag.startswith("-std=")] != ["-std=c++23"]:
    raise SystemExit("clangd must use the shipped C++23 dialect")
if any("spdlog" in flag.lower() for flag in flags):
    raise SystemExit("compile_flags.txt: obsolete logger reference")
if re.search(r"(?m)^sqldeep\s*=", (root / "cvfile").read_text()):
    raise SystemExit("cvfile: unused sqldeep path assignment")
if (root / "docs/TODO.md").exists():
    raise SystemExit("Followable work belongs in bullseye")
print("current docs and test catalogue: checked")
