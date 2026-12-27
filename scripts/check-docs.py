#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Guards for current instructions; historical audit reports are immutable evidence."""
import re
import textwrap
from pathlib import Path

root = Path(__file__).resolve().parent.parent
catalogue = "docs/agent-tests.md"
docs = ("AGENTS.md", "CLAUDE.md", "README.md", "STABILITY.md",
        "dist/sqlpipe-agents-guide.md", "docs/convergence-report.md",
        "docs/agent-build.md", "docs/agent-machines.md", "docs/agent-replication.md",
        "docs/agent-subscriptions.md", catalogue)
instructions = (root / "AGENTS.md").read_text()
for name in docs:
    if name.startswith("docs/agent-") and f"]({name})" not in instructions:
        raise SystemExit(f"AGENTS.md: missing link to {name}")
    for number, line in enumerate((root / name).read_text().splitlines(), 1):
        if re.search(r"spdlog", line, re.I):
            raise SystemExit(f"{name}:{number}: obsolete logger reference")
        if re.search(r"\b\d+\s+(?:(?:test\s+)?cases|assertions)\b", line, re.I):
            raise SystemExit(f"{name}:{number}: frozen test count; run cv test")
listed = set(re.findall(r"`(test_[A-Za-z0-9_]+\.cpp)`", (root / catalogue).read_text()))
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
# The README's Go, TypeScript and Swift quick starts are programs the gate
# runs. The page must show them as they are.
readme = (root / "README.md").read_text()
for source in ("go/sqlpipe/transport/ws/example_test.go", "web/quickstart.mjs",
               "swift/Tests/SqlpipeTests/QuickStartTests.swift"):
    lines = (root / source).read_text().splitlines()
    begin = [i for i, l in enumerate(lines) if l.strip() == "// quickstart:begin"]
    end = [i for i, l in enumerate(lines) if l.strip() == "// quickstart:end"]
    if len(begin) != 1 or len(end) != 1 or end[0] <= begin[0]:
        raise SystemExit(f"{source}: expected one quickstart:begin/end pair")
    body = textwrap.dedent("\n".join(lines[begin[0] + 1:end[0]]))
    if "```\n" + body + "\n```" not in re.sub(r"```[a-z]+\n", "```\n", readme):
        raise SystemExit(f"README.md: the quick start differs from {source}")
# The agents guide's replication block is a test the gate compiles and runs.
guide = (root / "dist/sqlpipe-agents-guide.md").read_text()
lines = (root / "tests/test_channels.cpp").read_text().splitlines()
begin = [i for i, l in enumerate(lines) if l.strip() == "// guide-replication:begin"]
end = [i for i, l in enumerate(lines) if l.strip() == "// guide-replication:end"]
if len(begin) != 1 or len(end) != 1 or end[0] <= begin[0]:
    raise SystemExit("tests/test_channels.cpp: expected one guide-replication:begin/end pair")
body = textwrap.dedent("\n".join(lines[begin[0] + 1:end[0]]))
if "```cpp\n" + body + "\n```" not in guide:
    raise SystemExit("dist/sqlpipe-agents-guide.md: the replication block differs "
                     "from tests/test_channels.cpp")
if (root / "docs/TODO.md").exists():
    raise SystemExit("Followable work belongs in bullseye")
print("current docs and test catalogue: checked")
