#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Code rules the compiler cannot hold, each with the fault that made it.

Each rule is an allowlist: a name that may appear in the bodies of a few
named functions and nowhere else in sqlpipe's own source. An earlier
version of this script listed the shapes of code that were wrong (a
regular expression over single lines). It passed the fault it was written
for when the fault was spelled over two lines, with the comparison
reversed, or with the call split across lines (Gemini review, 2026-12-14).
A list of wrong shapes is never complete; a list of the places a name may
appear is.

The rules:

  sqlite3_step    A statement is stepped by detail::step_done and
                  detail::step_row (and stepRow in the Go and Swift
                  wrappers). A step that fails (an interrupt, I/O, a busy
                  database) is not the end of the rows: a hash scan that
                  stopped early said rows were missing that were not
                  (Astra review, 2026-12-14).

  catalogue names PRAGMA table_info and table_xinfo, foreign_key_list and
                  foreign_key_check, and sqlite_master.tbl_name are read
                  in the helpers that know what they return. table_info
                  leaves generated columns out, and a check made over it
                  did not see a generated column named rowid. The foreign
                  key pragmas and tbl_name spell a table as a statement
                  did, not as the table is named, and a byte comparison
                  took two spellings of one table for two tables (Gemini
                  review, 2026-12-14).

What this cannot see: a name assembled by the preprocessor (sqlite3_##step),
and code outside the files listed in SOURCES. Tests are not checked: they
drive SQLite directly to set a scene and to look at the result.

Usage:
  scripts/check-code.py              self-test, then check this checkout
  scripts/check-code.py --root DIR   the same, for another checkout
"""
import argparse
import re
import sys
from dataclasses import dataclass
from pathlib import Path

# Bundled third-party code follows this line of dist/sqlpipe.cpp.
BUNDLE_MARKER = "// ── BUNDLED DEPENDENCIES"

# sqlpipe's own source, by glob from the repository root.
SOURCES = [
    "dist/sqlpipe.cpp",
    "dist/sqlpipe_pg.cpp",
    "dist/sqlpipe.h",
    "dist/sqlpipe_ffi.h",
    "go/sqlpipe/sqlpipe_capi.cpp",
    "go/sqlpipe/sqlpipe_capi.h",
    "go/sqlpipe/*.go",
    "swift/Sources/Sqlpipe/*.swift",
    "web/src/*.ts",
    "examples/*.cpp",
]


@dataclass
class Rule:
    name: str
    token: re.Pattern
    # file -> the functions, defined at the left margin of that file, whose
    # bodies may use the name. A file that is not listed may not use it.
    allowed: dict
    remedy: str


RULES = [
    Rule(
        name="sqlite3_step",
        token=re.compile(r"\bsqlite3_step\b"),
        allowed={
            "dist/sqlpipe.cpp": ["step_done", "step_row"],
            "go/sqlpipe/wrapper.go": ["stepRow"],
            "swift/Sources/Sqlpipe/Sqlpipe.swift": ["stepRow"],
        },
        remedy="step a statement through detail::step_row or detail::step_done "
               "(stepRow in the Go and Swift wrappers)",
    ),
    Rule(
        name="catalogue names",
        token=re.compile(r"\b(?:pragma_)?(?:table_x?info|foreign_key_(?:check|list))\b|\btbl_name\b"),
        allowed={
            "dist/sqlpipe.cpp": ["table_columns", "foreign_keys", "foreign_key_violation",
                                 "get_adoptable_schema_sql"],
        },
        remedy="read columns through detail::table_columns and foreign keys through "
               "detail::foreign_keys or detail::foreign_key_violation, and compare the "
               "names they return with detail::same_name or a detail::NameSet",
    ),
]


def blank_comments(text: str, suffix: str) -> str:
    """The text with every comment turned to spaces, line breaks kept.

    String literals stay: SQL lives in them, and a rule's name in a string
    is as much a use as one in code.
    """
    out = []
    i, n = 0, len(text)

    def skip_string(close: str, escapes: bool) -> None:
        nonlocal i
        start = i
        i += len(close)
        while i < n and not text.startswith(close, i):
            i += 2 if escapes and text[i] == "\\" else 1
        i = min(n, i + len(close))
        out.append(text[start:i])

    while i < n:
        if text.startswith("//", i):
            end = text.find("\n", i)
            end = n if end < 0 else end
            out.append(" " * (end - i))
            i = end
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            end = n if end < 0 else end + 2
            out.append(re.sub(r"[^\n]", " ", text[i:end]))
            i = end
        elif suffix == ".swift" and text.startswith('"""', i):
            skip_string('"""', escapes=True)
        elif suffix in (".cpp", ".h") and (raw := re.compile(r'R"([^()\\\s]{0,16})\(').match(text, i)):
            end = text.find(")" + raw.group(1) + '"', raw.end())
            end = n if end < 0 else end + len(raw.group(1)) + 2
            out.append(text[i:end])
            i = end
        elif text[i] == '"':
            skip_string('"', escapes=True)
        elif text[i] == "'" and suffix != ".swift":
            # A character literal ('"' must not open a string). A digit
            # separator (1'000) has a word character before it.
            if i > 0 and (text[i - 1].isalnum() or text[i - 1] == "_"):
                out.append(text[i])
                i += 1
            else:
                skip_string("'", escapes=True)
        elif text[i] == "`" and suffix in (".go", ".ts"):
            skip_string("`", escapes=suffix == ".ts")
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


def matching(text: str, at: int, open_ch: str, close_ch: str) -> int:
    """The index after the bracket that closes the one at `at`, or -1."""
    depth = 0
    i, n = at, len(text)
    while i < n:
        ch = text[i]
        if ch in "\"'`":
            # Skip a literal: a bracket in a string is not a bracket.
            i += 1
            while i < n and text[i] != ch:
                i += 2 if text[i] == "\\" and ch != "`" else 1
        elif ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return -1


def bodies(code: str, function: str) -> list:
    """The spans of the bodies of `function`'s definitions at the left margin.

    Only a definition that starts in column 0 counts. Code inside another
    function is indented, so a call such as `while (step_row(s)) {` cannot
    pass for a definition and lend its block the function's licence.
    """
    spans = []
    head = re.compile(r"^(?![ \t])[^\n;{}()]*?\b" + re.escape(function) + r"\s*\(", re.MULTILINE)
    for match in head.finditer(code):
        params_end = matching(code, match.end() - 1, "(", ")")
        if params_end < 0:
            continue
        # Between the parameters and the body: a return type, qualifiers.
        brace = re.compile(r"[^;{}]*\{").match(code, params_end)
        if not brace:
            continue  # a declaration
        body_end = matching(code, brace.end() - 1, "{", "}")
        if body_end > 0:
            spans.append((brace.end() - 1, body_end))
    return spans


def check_text(relative: str, text: str) -> list:
    suffix = Path(relative).suffix
    if relative == "dist/sqlpipe.cpp":
        text = text.split(BUNDLE_MARKER)[0]
    code = blank_comments(text, suffix)
    problems = []
    for rule in RULES:
        spans = []
        for function in rule.allowed.get(relative, []):
            found = bodies(code, function)
            if not found:
                problems.append(f"{relative}: {function} is not defined at the left margin: "
                                f"the {rule.name} rule names it as a place the name may appear")
            spans += found
        for match in rule.token.finditer(code):
            if any(lo <= match.start() < hi for lo, hi in spans):
                continue
            line = code.count("\n", 0, match.start()) + 1
            problems.append(f"{relative}:{line}: {match.group(0)}: {rule.remedy}")
    return problems


def check_tree(root: Path) -> list:
    problems = []
    seen = set()
    for pattern in SOURCES:
        for path in sorted(root.glob(pattern)):
            relative = path.relative_to(root).as_posix()
            if relative.endswith("_test.go") or relative in seen:
                continue
            seen.add(relative)
            problems += check_text(relative, path.read_text(errors="replace"))
    for rule in RULES:
        for relative in rule.allowed:
            if relative not in seen:
                problems.append(f"{relative}: missing, and the {rule.name} rule names it")
    return problems


# What the rules must refuse and must let through. Each case is the body of
# dist/sqlpipe.cpp after the two step functions, or a whole wrapper file.
CPP_PRELUDE = """\
inline void step_done(sqlite3* db, sqlite3_stmt* stmt) {
    if (sqlite3_step(stmt) != SQLITE_DONE) throw Error(db);
}
inline bool step_row(sqlite3_stmt* stmt, ErrorCode code = ErrorCode::SqliteError,
                     const char* what = "") {
    int rc = sqlite3_step(stmt);  // the one read of rows
    return rc == SQLITE_ROW;
}
std::vector<TableColumn> table_columns(sqlite3* db, const std::string& table) {
    auto stmt = prepare(db, "SELECT name FROM pragma_table_xinfo(?1, 'main')");
    return {};
}
std::vector<ForeignKeyColumn> foreign_keys(sqlite3* db, const std::string& table) {
    auto stmt = prepare(db, "SELECT * FROM pragma_foreign_key_list(?1, 'main')");
    return {};
}
std::optional<ForeignKeyViolation> foreign_key_violation(
        sqlite3* db, const std::function<bool(const ForeignKeyViolation&)>& counts) {
    auto check = prepare(db, "PRAGMA main.foreign_key_check");
    return std::nullopt;
}
std::string get_adoptable_schema_sql(
        sqlite3* db, const std::set<std::string>* filter) {
    return "SELECT type, tbl_name, sql FROM sqlite_master";
}
"""

REFUSED = {
    # The three forms the line-based rule let through (Gemini review).
    "the result kept, then compared on the next line": """
void scan(sqlite3_stmt* stmt) {
    int rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) use(stmt);
}""",
    "the comparison reversed": """
void scan(sqlite3_stmt* stmt) {
    while (SQLITE_ROW == sqlite3_step(stmt)) use(stmt);
}""",
    "the call split across lines": """
void scan(sqlite3_stmt* stmt) {
    while (sqlite3_step(
               stmt) == SQLITE_ROW) use(stmt);
}""",
    # And forms nobody has written yet.
    "a result nobody looks at": """
void save(sqlite3_stmt* stmt) {
    sqlite3_step(stmt);
}""",
    "the function taken by address": """
void scan(sqlite3_stmt* stmt) {
    auto step = &sqlite3_step;
    while (step(stmt) == SQLITE_ROW) use(stmt);
}""",
    "a macro for it": """
#define STEP(s) sqlite3_step(s)
""",
    "a block after a call of an allowed function": """
void scan(sqlite3_stmt* stmt) {
    while (step_row(stmt)) {
        sqlite3_step(stmt);
    }
}""",
    "an indented function with an allowed name": """
struct Impl {
    bool step_row(sqlite3_stmt* stmt) {
        return sqlite3_step(stmt) == SQLITE_ROW;
    }
};""",
    "columns read past the helper": """
void columns(sqlite3* db) {
    auto stmt = prepare(db, "SELECT name FROM pragma_table_info(?1)");
}""",
    "columns read by the pragma statement": """
void columns(sqlite3* db, const std::string& table) {
    auto stmt = prepare(db, ("PRAGMA table_info(" + table + ")").c_str());
}""",
    "a foreign key check past the helper": """
void guard(sqlite3* db) {
    auto check = prepare(db, "PRAGMA main.foreign_key_check");
}""",
    "a trigger's table read past the helper": """
void triggers(sqlite3* db) {
    auto stmt = prepare(db, "SELECT tbl_name FROM sqlite_master WHERE type = 'trigger'");
}""",
}

ALLOWED = {
    "the helpers alone": "",
    "the names in comments": """
// Never call sqlite3_step here; PRAGMA table_info leaves columns out.
/* sqlite3_step(stmt) == SQLITE_ROW
   foreign_key_check */
void scan(sqlite3_stmt* stmt) {
    while (step_row(stmt)) use(stmt);  // not sqlite3_step
}""",
    "a quote in a character literal ahead of a comment": """
char quote() { return '"'; }  // sqlite3_step "
""",
    "a longer name": """
int my_sqlite3_step_count = 0;
""",
}

GO_REFUSED = """\
package sqlpipe
func stepRow(db *C.sqlite3, stmt *C.sqlite3_stmt) (bool, error) {
	return C.sqlite3_step(stmt) == C.SQLITE_ROW, nil
}
func rows(stmt *C.sqlite3_stmt) {
	for C.sqlite3_step(stmt) == C.SQLITE_ROW {
	}
}
"""

SWIFT_REFUSED = """\
func stepRow(_ stmt: OpaquePointer?) -> Bool? {
    return sqlite3_step(stmt) == SQLITE_ROW
}
func rows(_ stmt: OpaquePointer?) {
    while sqlite3_step(stmt) == SQLITE_ROW {}
}
"""


def self_test() -> list:
    failures = []
    for what, body in REFUSED.items():
        if not check_text("dist/sqlpipe.cpp", CPP_PRELUDE + body):
            failures.append(f"self-test: let through {what}")
    for what, body in ALLOWED.items():
        if problems := check_text("dist/sqlpipe.cpp", CPP_PRELUDE + body):
            failures.append(f"self-test: refused {what}: {problems}")
    if len(check_text("go/sqlpipe/wrapper.go", GO_REFUSED)) != 1:
        failures.append("self-test: the Go wrapper's second sqlite3_step")
    if len(check_text("swift/Sources/Sqlpipe/Sqlpipe.swift", SWIFT_REFUSED)) != 1:
        failures.append("self-test: the Swift wrapper's second sqlite3_step")
    if not check_text("swift/Sources/Sqlpipe/TruthReplica.swift", SWIFT_REFUSED):
        failures.append("self-test: sqlite3_step in a file the rule does not name")
    if not check_text("dist/sqlpipe.cpp", "void scan() {}\n"):
        failures.append("self-test: a file without the functions the rule names")
    return failures


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent,
                        help="the checkout to check (default: this one)")
    args = parser.parse_args()
    # The rules first prove they can refuse: a check that cannot fail
    # passes everything.
    problems = self_test() or check_tree(args.root)
    if problems:
        sys.exit("\n".join(problems))


if __name__ == "__main__":
    main()
