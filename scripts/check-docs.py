#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Guards for current instructions; historical audit reports are immutable evidence."""
import re
from pathlib import Path
root = Path(__file__).resolve().parent.parent
for name in ("AGENTS.md", "CLAUDE.md", "README.md", "STABILITY.md", "compile_flags.txt"):
    if re.search(r"spdlog", (root / name).read_text(), re.I):
        raise SystemExit(f"{name}: obsolete logger reference")
listed = set(re.findall(r"`(test_[a-z_]+\.cpp)`", (root / "AGENTS.md").read_text()))
actual = {p.name for p in (root / "tests").glob("test_*.cpp")}
if listed != actual:
    raise SystemExit(f"Test catalogue drift: missing={actual-listed}, obsolete={listed-actual}")
if "-std=c++23" not in (root / "compile_flags.txt").read_text():
    raise SystemExit("clangd must use the shipped C++23 dialect")
if (root / "docs/TODO.md").exists():
    raise SystemExit("Followable work belongs in bullseye")
print("current docs and test catalogue: checked")
