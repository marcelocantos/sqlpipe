#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Every public header, document and example points to docs/principles.md.

The principles (shared converging state, not a message queue) are part of
the product. A pointer that is missing from a new file, or lost from an old
one, fails the gate. Headers that describe usage the principles bear on must
also name the specific principle next to that declaration.
"""
import re
from pathlib import Path

root = Path(__file__).resolve().parent.parent
POINTER = "principles.md"
TOP_LINES = 15

headers = ["dist/sqlpipe.h", "dist/sqlpipe_ffi.h", "go/sqlpipe/sqlpipe_capi.h", "go/sqlpipe/doc.go"]
docs = ["README.md", "AGENTS.md", "STABILITY.md", "dist/sqlpipe-agents-guide.md"]
docs += [str(p.relative_to(root)) for p in sorted((root / "docs").rglob("*.md"))
         if p.name != "principles.md"]
examples = [str(p.relative_to(root)) for p in sorted((root / "examples").rglob("*"))
            if p.suffix in (".cpp", ".md") and "node_modules" not in p.parts]

problems = []
def need_top(name, limit):
    path = root / name
    if not path.exists():
        problems.append(f"{name}: listed file is missing")
        return
    top = path.read_text().splitlines()[:limit]
    if not any(POINTER in line for line in top):
        problems.append(f"{name}: no pointer to docs/principles.md in its first {limit} lines")
for name in headers + docs + examples:
    need_top(name, TOP_LINES)

# Declarations the principles bear on carry a one-line pointer naming the
# principle, immediately above their doc comment.
declarations = {
    "/// Transport delivery hint for outgoing messages.": "Principle 3",
    "/// Unified database handle with schema migration and query subscriptions.": "Principles 1 and 4",
    "/// A message paired with a transport delivery hint.": "Principle 1",
    "/// The sending side of the replication protocol.": "Principle 3",
    "/// The receiving side of the replication protocol.": "Principle 3",
    "/// Bidirectional replication peer.": "Principle 2",
    "/// Configuration for a Relay node.": "Principle 3",
}
lines = (root / "dist/sqlpipe.h").read_text().splitlines()
for decl, principle in declarations.items():
    at = [i for i, line in enumerate(lines) if line == decl]
    if len(at) != 1:
        problems.append(f"dist/sqlpipe.h: expected one `{decl}`, found {len(at)}; update scripts/check-principles.py")
        continue
    above = lines[at[0] - 1]
    if not (above.startswith("// " + principle) and POINTER in above):
        problems.append(f"dist/sqlpipe.h: `{decl}` needs a `// {principle} ... docs/principles.md` line above it")

# The relative links in docs must reach the file.
for name in docs:
    if name.startswith("docs/") or name == "README.md":
        text = (root / name).read_text()
        for target in re.findall(r"\]\(([^)#]*principles\.md)\)", text):
            if target.startswith("http"):
                continue
            if not ((root / name).parent / target).resolve().exists():
                problems.append(f"{name}: link {target} does not reach docs/principles.md")

if problems:
    raise SystemExit("principles pointers:\n" + "\n".join(problems))
print(f"principles pointers: {len(headers)} headers, {len(docs)} docs, {len(examples)} examples checked")
