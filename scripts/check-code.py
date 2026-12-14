#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Code rules the compiler cannot hold, each with the fault that made it.

A read of rows steps through detail::step_row, which throws on any result
but a row or the end. Comparing sqlite3_step's result with SQLITE_ROW
directly takes a failed step (an interrupt, I/O, a busy database) for the
end of the rows: a hash scan that stopped early said rows were missing that
were not (Astra review, 2026-12-14). A step whose result is kept in `rc`
is assumed to check it.
"""
import re
from pathlib import Path

root = Path(__file__).resolve().parent.parent
direct = re.compile(r"(?<!rc = )sqlite3_step\(.*?\)\s*[!=]=\s*SQLITE_ROW")
problems = []
for path in sorted((root / "dist").glob("*.[ch]*")):
    for number, line in enumerate(path.read_text(errors="replace").splitlines(), 1):
        if direct.search(line):
            problems.append(f"{path.relative_to(root)}:{number}: compare sqlite3_step "
                            "with SQLITE_ROW only through detail::step_row")
if problems:
    raise SystemExit("\n".join(problems))
