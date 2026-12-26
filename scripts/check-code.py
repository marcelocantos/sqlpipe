#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Code rules the compiler cannot hold, each with the fault that made it.

Each rule is an allowlist: a name that may appear in the bodies of a few
named functions and nowhere else in sqlpipe's own source (the last rule
turns that round: the few names an entry point's own code may use). An earlier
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
                  review, 2026-12-14). SQL does not care how these are
                  spelled, so the rule does not either: PRAGMA TABLE_INFO
                  and TBL_NAME passed an earlier version (Astra review,
                  2026-12-14).

  catalogue tables
                  SQLite offers each pragma as a table too (pragma_table_list,
                  pragma_table_xinfo(...)), and that name is a name like
                  any other: an application table called pragma_table_list
                  is what `FROM pragma_table_list` then reads. Every table
                  was so taken for one with no rows to replicate, and a
                  derived scope came out empty (Astra review, 2026-12-15).
                  So the catalogue is read by PRAGMA statement
                  (detail::catalogue), and no query reads FROM or JOINs a
                  pragma_ name.

  query names     The names a query's text gives its tables and columns
                  (the parser's from_table, column_ref and star fields, and
                  a join's using_columns) are read in the functions that
                  turn them into the catalogue's spelling at once. Counted
                  as written, `users a JOIN USERS b` was two tables, each
                  read once, and a subscription missed a change to its
                  result (Astra review, 2026-12-14).

  case folding    A name is compared by detail::same_name and nowhere else
                  does sqlpipe fold case, bar the functions listed, which
                  fold SQL keywords and Postgres type names. A comparison
                  that folds case its own way is a second opinion on what
                  a name is.

  reserved names  Whether a table is SQLite's or sqlpipe's own (sqlite_,
                  _sqlpipe_, _sqlift_) is decided by detail::reserved_table,
                  on the literal prefix. Asked of SQL as `name NOT LIKE
                  'sqlite_%'`, the `_` matched any character: tables named
                  "SQLite Users" and xsqlpipeData replicated no rows, and
                  the replica was Live (Astra review, 2026-12-14). Escaped,
                  LIKE still answered by PRAGMA case_sensitive_like, and
                  the Go wrapper took _SQLPIPE_LOCAL for the application's
                  (Astra review, 2026-12-15). So LIKE is not used on names:
                  it appears only in hidden_before_literal_names, which
                  asks what the old rule took, and in Postgres discovery.

  name patterns   GLOB and LIKE matching of names is in detail::pattern_owns.
                  A pattern folded to match in any case stopped being the
                  GLOB it was documented as: `log[ab]` took a table named
                  "log[ab]" (Astra review, 2026-12-14).

  foreign boundary
                  Go, Swift and JavaScript call functions with C linkage,
                  and a C++ exception that leaves one ends the process. So
                  the body of every such function may throw only inside
                  guard(...), which turns what is thrown into an error
                  code, or inside SQLPIPE_NOTHROW(...), which the compiler
                  refuses unless the expression cannot throw. Outside
                  those two a body may use its own parameters and locals,
                  the words in BOUNDARY_WORDS, and the C names listed in
                  BOUNDARY_C, and nothing else: any other name is a call
                  or a type that may throw. BOUNDARY_C is a list, name by
                  name: as the prefixes sqlite3_, SQLITE_ and sqldeep_ it
                  passed any helper given such a name (Astra review,
                  2026-12-15). An entry point written
                  as a bare call of reconcile_schema_hash ended a Go
                  process when that function began to throw (Astra review,
                  2026-12-14).
                  guard(...) licenses the body of the lambda it is given
                  and no more: a capture such as [copy = std::string(sql)]
                  runs in the entry point, ahead of the guard. Entry points
                  are found by walking everything with C linkage, however
                  it is indented, and the walk is held to the lists the
                  bindings keep of what they call (sqlpipe_capi.h, and
                  EMSCRIPTEN_KEEPALIVE): a definition this script cannot
                  read is reported, not passed. An earlier version looked
                  at the left margin only and took everything inside
                  guard(...) as guarded (Astra review, 2026-12-14).

What this cannot see: a name assembled by the preprocessor (sqlite3_##step),
and code outside the files listed in SOURCES. Tests are not checked: they
drive SQLite directly to set a scene and to look at the result. The name
rules hold the places where spellings enter and where case is folded; they
cannot see two names compared with == that should have gone through
same_name. The boundary rule covers calls into C++. It does not cover the
bundled sqlift and sqldeep C functions the wrappers also call, nor a
callback that C++ makes into Go or JavaScript.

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
    "web/sqlpipe_wapi.cpp",
    "web/sqldeep_wapi.cpp",
    "web/src/*.ts",
    "examples/*.cpp",
]

# The files that define functions with C linkage for another language to
# call. Each of them must be in SOURCES.
BOUNDARY_FILES = [
    "dist/sqlpipe.cpp",
    "go/sqlpipe/sqlpipe_capi.cpp",
    "web/sqlpipe_wapi.cpp",
    "web/sqldeep_wapi.cpp",
]

# What an entry point's body may use outside guard(...) and
# SQLPIPE_NOTHROW(...), beside its own parameters and locals.
BOUNDARY_WORDS = frozenset("""
    return if else for while do break continue
    auto const void bool char int long short unsigned signed float double
    size_t uint8_t uint32_t uint64_t int32_t int64_t
    static_cast reinterpret_cast const_cast sizeof struct
    nullptr NULL true false delete this
    std free memcpy
    code msg data len
    SQLPIPE_VERSION
""".split())
# C names, which cannot throw: SQLite's functions, types and constants,
# and the bundled sqldeep's C functions, each of which catches what its
# C++ throws. Each name an entry point uses is here by name. A new one is
# added after reading what it is.
BOUNDARY_C = frozenset("""
    sqlite3_close sqlite3_deserialize sqlite3_errmsg sqlite3_exec
    sqlite3_free sqlite3_int64 sqlite3_malloc64 sqlite3_open
    sqlite3_serialize
    SQLITE_DESERIALIZE_FREEONCLOSE SQLITE_DESERIALIZE_RESIZEABLE SQLITE_NOMEM
    sqldeep_free sqldeep_register_sqlite sqldeep_transpile
    sqldeep_transpile_backend sqldeep_transpile_fk sqldeep_version
""".split())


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
        token=re.compile(r"\b(?:pragma_)?(?:table_x?info|foreign_key_(?:check|list))\b|\btbl_name\b",
                         re.IGNORECASE),
        allowed={
            "dist/sqlpipe.cpp": ["table_columns", "foreign_keys", "foreign_key_violation",
                                 "get_adoptable_schema_sql", "SchemaMark::now"],
        },
        remedy="read columns through detail::table_columns and foreign keys through "
               "detail::foreign_keys or detail::foreign_key_violation, and compare the "
               "names they return with detail::same_name or a detail::NameSet",
    ),
    Rule(
        name="catalogue tables",
        token=re.compile(r"\b(?:FROM|JOIN)\s+pragma_\w+", re.IGNORECASE),
        allowed={},
        remedy="read the catalogue with a PRAGMA statement (detail::catalogue): an "
               "application table may have a pragma_ table's name",
    ),
    Rule(
        name="query names",
        token=re.compile(r"\b(?:from_table|column_ref|star)\s*\.\s*(?:name|alias|table|column)\b"
                         r"|\busing_columns\b"),
        allowed={
            "dist/sqlpipe.cpp": ["collect_expr_columns", "resolve_column",
                                 "extract_join_equalities", "extract_using_equalities",
                                 "extract_natural_equalities", "build_from",
                                 "extract_implicit_equijoins", "AccountedShape",
                                 "ClockScan"],
        },
        remedy="read a query's table and column names where they are turned into the "
               "catalogue's spelling (catalogue_table, catalogue_column, resolve_table), "
               "and key what is counted by name with a detail::NameMap",
    ),
    Rule(
        name="case folding",
        token=re.compile(r"\b(?:sqlite3_strn?icmp|strn?casecmp|_?strn?icmp|tow?lower|tow?upper"
                         r"|EqualFold|ToLower|ToUpper|lowercased|uppercased"
                         r"|caseInsensitiveCompare|toLowerCase|toUpperCase|localeCompare)\b"),
        allowed={
            "dist/sqlpipe.cpp": ["scan_query_shape"],
            "dist/sqlpipe_pg.cpp": ["pg_type_allowed", "pg_type_int", "value_from_text"],
        },
        remedy="compare names with detail::same_name, or look them up in a "
               "detail::NameSet or detail::NameMap",
    ),
    Rule(
        name="reserved names",
        token=re.compile(r"\bLIKE\b|[\"'`]_?sql(?:ite|pipe|ift)_[%\"'`]", re.IGNORECASE),
        allowed={
            "dist/sqlpipe.cpp": ["reserved_table", "hidden_before_literal_names"],
            "dist/sqlpipe_pg.cpp": ["pg_discover"],
            "go/sqlpipe/wrapper.go": ["reservedTable"],
        },
        remedy="ask detail::reserved_table whether a table is SQLite's or sqlpipe's own "
               "(reservedTable in the Go wrapper), and do not match names with LIKE: "
               "its `_` is any character, and PRAGMA case_sensitive_like changes what "
               "it matches",
    ),
    Rule(
        name="name patterns",
        token=re.compile(r"\bsqlite3_str(?:glob|like)\b"),
        allowed={
            "dist/sqlpipe.cpp": ["pattern_owns", "hidden_before_literal_names"],
        },
        remedy="match an ownership pattern with detail::pattern_owns",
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
    pass for a definition and lend its block the function's licence. A
    class or struct of that name, defined at the left margin, counts with
    all its members.
    """
    spans = []
    record = re.compile(r"^(?:class|struct)\s+" + re.escape(function) + r"\b[^;{}()]*\{",
                        re.MULTILINE)
    for match in record.finditer(code):
        body_end = matching(code, match.end() - 1, "{", "}")
        if body_end > 0:
            spans.append((match.end() - 1, body_end))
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


def blank_strings(code: str) -> str:
    """C++ with the inside of every string and character literal blanked."""
    out = []
    i, n = 0, len(code)
    while i < n:
        ch = code[i]
        if ch in "\"'" and not (ch == "'" and i > 0 and (code[i - 1].isalnum() or code[i - 1] == "_")):
            end = i + 1
            while end < n and code[end] != ch:
                end += 2 if code[end] == "\\" else 1
            end = min(n, end + 1)
            out.append(ch + re.sub(r"[^\n]", " ", code[i + 1:end - 1]) + ch)
            i = end
        else:
            out.append(ch)
            i += 1
    return "".join(out)


# Matched after blank_strings, which leaves the quotes of "C" around a space.
C_LINKAGE = re.compile(r'\bextern\s+"[C ]"')
LICENSED = re.compile(r"(?:(?:\bsqlpipe\s*::\s*)?\bdetail\s*::\s*)?\b(guard)\s*\(|\b(SQLPIPE_NOTHROW)\s*\(")
WORD = re.compile(r"(?<![\w.])[A-Za-z_]\w*")
ASSIGNED = re.compile(r"\b([A-Za-z_]\w*)\s*=(?!=)")
# What opens a block of declarations and not a function's body.
NOT_A_FUNCTION = re.compile(r"\s*(?:typedef\b|struct\b|class\b|union\b|enum\b|namespace\b|using\b)")
PREPROCESSOR = re.compile(r"[ \t]*#[^\n]*(?:\\\n[^\n]*)*")


def declarations(code: str, lo: int, hi: int):
    """Each declaration in code[lo:hi] as (start, head end, body end or -1).

    A declaration runs to its `;`, or to the `}` that closes its first
    brace. Where it starts in the line does not matter: an earlier version
    looked for definitions at the left margin and so never saw an indented
    one (Astra review, 2026-12-14).
    """
    i = lo
    while i < hi:
        while i < hi and code[i].isspace():
            i += 1
        if i >= hi:
            break
        if directive := PREPROCESSOR.match(code, i) if code[i] == "#" else None:
            i = directive.end()
            continue
        start = i
        depth = 0
        while i < hi:
            ch = code[i]
            if ch in "\"'":
                # blank_strings left the quotes; skip to the closing one.
                i = code.index(ch, i + 1) if ch in code[i + 1:hi] else hi
            elif ch in "([":
                depth += 1
            elif ch in ")]":
                depth -= 1
            elif depth == 0 and ch in ";{}":
                break
            i += 1
        if i >= hi:
            break
        if code[i] == "{":
            end = matching(code, i, "{", "}")
            if end < 0:
                break
            yield start, i, end - 1
            i = end
            # `} name;` after a struct or a brace initialiser.
            tail = re.compile(r"[^;{}()]*;").match(code, i)
            if tail and NOT_A_FUNCTION.match(code, start):
                i = tail.end()
        else:
            if code[i] == ";":
                yield start, i, -1
            i += 1


def c_functions(code: str) -> list:
    """(name, declaration, body start, body end) of each function with C linkage."""
    found = []

    def definition(start: int, head_end: int, body_end: int) -> None:
        head = code[start:head_end]
        if NOT_A_FUNCTION.match(C_LINKAGE.sub("", head, count=1)):
            return
        # The name is the word ahead of the first `(` outside any bracket.
        paren = head.find("(")
        name = re.search(r"(\w+)\s*$", head[:paren]) if paren > 0 else None
        if name and matching(head + "{", paren, "(", ")") > 0:
            found.append((name.group(1), code[start:head_end + 1], head_end + 1, body_end))

    def block(lo: int, hi: int) -> None:
        for start, head_end, body_end in declarations(code, lo, hi):
            head = code[start:head_end]
            if body_end < 0:
                continue  # a declaration, with or without `extern "C"`
            linkage = C_LINKAGE.match(code, start)
            if linkage and not head[linkage.end() - start:].strip():
                block(head_end + 1, body_end)  # extern "C" { ... } inside another
            elif re.match(r"\s*namespace\b", head):
                block(head_end + 1, body_end)
            else:
                definition(start, head_end, body_end)

    for match in C_LINKAGE.finditer(code):
        brace = re.compile(r"\s*\{").match(code, match.end())
        if brace:
            end = matching(code, brace.end() - 1, "{", "}")
            if end > 0:
                block(brace.end(), end - 1)
        else:
            for start, head_end, body_end in declarations(code, match.start(), len(code)):
                if body_end >= 0:
                    definition(start, head_end, body_end)
                break
    # A block inside a block is walked twice.
    return list(dict.fromkeys(found))


def unlicensed(body: str) -> str:
    """`body` with what the two licensed forms enclose blanked.

    SQLPIPE_NOTHROW(...) encloses its whole argument. guard(...) encloses
    the body of the lambda it is given and nothing else: a capture such as
    `[copy = std::string(sql)]` is evaluated by the caller, before guard
    is entered, and what it throws leaves the entry point (Astra review,
    2026-12-14). So captures and any other argument stay, to be judged as
    the entry point's own code.
    """
    at = 0
    while licence := LICENSED.search(body, at):
        end = matching(body, licence.end() - 1, "(", ")")
        if end < 0:
            break
        lo, hi = licence.start(), end
        if licence.group(1):
            brace = body.find("{", licence.end(), end)
            close = matching(body, brace, "{", "}") if brace >= 0 else -1
            if close < 0:
                at = licence.end()
                continue  # not given a lambda: nothing here is licensed
            lo, hi = brace, close
            # The call's own name is the licence, not a stranger.
            body = body[:licence.start()] + " " * (licence.end() - licence.start()) + body[licence.end():]
        body = body[:lo] + re.sub(r"[^\n]", " ", body[lo:hi]) + body[hi:]
        at = hi
    return body


# Where each binding lists the entry points it calls, written apart from
# their definitions: the Go shim's header, and Emscripten's export mark.
# check_tree holds c_functions to these lists, so a definition this script
# fails to see is reported and not passed unread.
EXPORT_MARK = re.compile(r"\bEMSCRIPTEN_KEEPALIVE\b[^;{}()]*?\b(\w+)\s*\(")
PROTOTYPE = re.compile(r"\b(sqlpipe_\w+)\s*\(")
INVENTORY_HEADERS = {"go/sqlpipe/sqlpipe_capi.h": ".h"}


def inventory(relative: str, text: str) -> set:
    """The entry points `relative` says exist, by a reading that is not c_functions'."""
    code = blank_strings(blank_comments(text, Path(relative).suffix))
    if relative in INVENTORY_HEADERS:
        return set(PROTOTYPE.findall(code))
    return set(EXPORT_MARK.findall(code))


def check_inventory(listed: dict, defined: set) -> list:
    """`listed`: file -> the entry points it lists. `defined`: those c_functions read."""
    return [f"{relative}: lists the entry point {name}, and no definition of it with C linkage "
            f"was read in {', '.join(BOUNDARY_FILES)}: the foreign boundary rule has not "
            f"checked it"
            for relative, names in sorted(listed.items())
            for name in sorted(names - defined)]


def check_boundary(relative: str, code: str) -> list:
    problems = []
    code = blank_strings(code)
    functions = c_functions(code)
    if not functions:
        problems.append(f"{relative}: no function with C linkage found, and the foreign "
                        f"boundary rule names this file")
    if relative != "dist/sqlpipe.cpp":
        # A file's own guard must be the library's, or the licence means nothing.
        for lo, hi in bodies(code, "guard"):
            if not re.search(r"\bsqlpipe\s*::\s*detail\s*::\s*guard\s*\(", code[lo:hi]):
                line = code.count("\n", 0, lo) + 1
                problems.append(f"{relative}:{line}: this file's guard does not run its body "
                                f"in sqlpipe::detail::guard")
    for name, declaration, lo, hi in functions:
        body = unlicensed(code[lo:hi])
        own = set(WORD.findall(declaration)) | set(ASSIGNED.findall(body))
        strangers = [word for word in WORD.finditer(body)
                     if not (word.group(0) in own or word.group(0) in BOUNDARY_WORDS
                             or word.group(0) in BOUNDARY_C)]
        if strangers:
            # One line for the entry point, at the first name it may not use.
            line = code.count("\n", 0, lo + strangers[0].start()) + 1
            names = ", ".join(dict.fromkeys(word.group(0) for word in strangers))
            problems.append(
                f"{relative}:{line}: {name} uses {names}: an exception that leaves a function "
                f"with C linkage ends the caller's process. Run what may throw inside "
                f"guard(...), or prove it cannot with SQLPIPE_NOTHROW(...)")
    return problems


def check_text(relative: str, text: str) -> list:
    suffix = Path(relative).suffix
    if relative == "dist/sqlpipe.cpp":
        text = text.split(BUNDLE_MARKER)[0]
    code = blank_comments(text, suffix)
    problems = []
    if relative in BOUNDARY_FILES:
        problems += check_boundary(relative, code)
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
    for relative in BOUNDARY_FILES:
        if relative not in seen:
            problems.append(f"{relative}: missing, and the foreign boundary rule names it")
    listed, defined = {}, set()
    for relative in BOUNDARY_FILES:
        path = root / relative
        if not path.exists():
            continue
        text = path.read_text(errors="replace")
        if relative == "dist/sqlpipe.cpp":
            text = text.split(BUNDLE_MARKER)[0]
        listed[relative] = inventory(relative, text)
        code = blank_strings(blank_comments(text, path.suffix))
        defined |= {name for name, *_ in c_functions(code)}
    for relative in INVENTORY_HEADERS:
        path = root / relative
        if not path.exists():
            problems.append(f"{relative}: missing, and it lists the Go shim's entry points")
            continue
        listed[relative] = inventory(relative, path.read_text(errors="replace"))
        if not listed[relative]:
            problems.append(f"{relative}: no entry point read from it")
    problems += check_inventory(listed, defined)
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
    auto stmt = catalogue(db, "table_xinfo", &table);
    return {};
}
std::vector<ForeignKeyColumn> foreign_keys(sqlite3* db, const std::string& table) {
    auto stmt = catalogue(db, "foreign_key_list", &table);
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
SchemaMark SchemaMark::now(sqlite3* db) {
    return prepare(db, "SELECT tbl_name FROM main.sqlite_master");
}
void collect_expr_columns(const LpNode* expr, const AliasMap& aliases) {
    auto table = resolve_table(aliases, expr->u.star.table);
}
class AccountedShape {
public:
    bool star(const LpNode* node) { return names_.contains(node->u.star.table); }
};
class ClockScan {
    static bool merged(const LpNode* node) { return node->u.join.using_columns.count > 0; }
};
inline bool hidden_before_literal_names(const std::string& name) {
    return sqlite3_strlike("sqlite_%", name.c_str(), 0) == 0;
}
bool resolve_column(const LpNode* node, const SchemaMap& schema, std::string& col_out) {
    col_out = catalogue_column(schema, "t", node->u.column_ref.column);
    return true;
}
void extract_join_equalities(const LpNode* lhs) { use(lhs->u.column_ref.table); }
void extract_using_equalities(const LpNode* from) { use(from->u.from_table.alias); }
void extract_natural_equalities(const LpNode* from) { use(from->u.from_table.name); }
RAPtr build_from(const LpNode* from, const SchemaMap& schema) {
    std::string table = catalogue_table(schema, from->u.from_table.name);
    use(from->u.join.using_columns);
    return nullptr;
}
void extract_implicit_equijoins(const LpNode* lhs) { use(lhs->u.column_ref.column); }
QueryShape scan_query_shape(const std::string& sql) {
    return {std::toupper(static_cast<unsigned char>(sql[0]))};
}
inline bool pattern_owns(const std::string& pattern, const std::string& table, bool exact) {
    return sqlite3_strglob(pattern.c_str(), table.c_str()) == 0;
}
inline bool reserved_table(std::string_view name) {
    static constexpr std::string_view kReserved[] = {"sqlite_", "_sqlpipe_", "_sqlift_"};
    return starts_with_any(name, kReserved);
}
extern "C" int sqlpipe_reconcile_schema_hash(sqlite3* db, char** err_msg) {
    auto failure = sqlpipe::detail::guard([&] {
        sqlpipe::detail::reconcile_schema_hash(db);
    });
    *err_msg = failure.msg;
    return failure.code;
}
"""

REFUSED = {
    "a pragma read as a table": """
void kinds(sqlite3* db) {
    auto stmt = prepare(db, "SELECT type FROM pragma_table_list WHERE name = ?1");
    while (step_row(stmt.get())) use(stmt);
}""",
    "a pragma joined as a table function": """
void keys(sqlite3* db) {
    auto stmt = prepare(db, "SELECT 1 FROM sqlite_master m JOIN pragma_index_list(m.name) i");
    while (step_row(stmt.get())) use(stmt);
}""",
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
    # SQL spelled as SQL allows (Astra review).
    "the pragma in capitals": """
void columns(sqlite3* db, const std::string& table) {
    auto stmt = prepare(db, ("PRAGMA TABLE_INFO(" + table + ")").c_str());
}""",
    "the foreign key check in capitals": """
void guard_rows(sqlite3* db) {
    auto check = prepare(db, "PRAGMA MAIN.FOREIGN_KEY_CHECK");
}""",
    "a trigger's table in capitals": """
void triggers(sqlite3* db) {
    auto stmt = prepare(db, "SELECT TBL_NAME FROM SQLITE_MASTER WHERE type = 'trigger'");
}""",
    "the table function in mixed case": """
void columns(sqlite3* db) {
    auto stmt = prepare(db, "SELECT name FROM Pragma_Table_XInfo(?1)");
}""",
    # A query's names counted as written.
    "a table's name taken from the parser elsewhere": """
void count_scans(const LpNode* from, std::map<std::string, int>& scans) {
    ++scans[from->u.from_table.name];
}""",
    "a column's table taken from the parser elsewhere": """
bool same_scan(const LpNode* a, const LpNode* b) {
    return std::string(a->u.column_ref.table) == b->u.column_ref.table;
}""",
    "case folded by hand": """
bool same_table(const std::string& a, const std::string& b) {
    return sqlite3_stricmp(a.c_str(), b.c_str()) == 0;
}""",
    "case folded a character at a time": """
std::string lowered(std::string s) {
    for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}""",
    "a pattern matched past the helper": """
bool owns(const std::string& pattern, const std::string& table) {
    return sqlite3_strglob(pattern.c_str(), table.c_str()) == 0;
}""",
    # Astra review, 2026-12-14: `_` is any character to LIKE.
    "a reserved prefix as a LIKE pattern": """
std::vector<std::string> get_tracked_tables(sqlite3* db) {
    auto stmt = prepare(db, "SELECT name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'");
    return {};
}""",
    "a reserved prefix compared its own way": """
bool own(const std::string& name) { return name.rfind("_sqlpipe_", 0) == 0; }
""",
    # The fault itself: an entry point that is a bare call (Astra review).
    "an entry point that calls C++ directly": """
extern "C" void sqlpipe_reconcile(sqlite3* db) {
    sqlpipe::detail::reconcile_schema_hash(db);
}""",
    "an entry point in a block, calling a method": """
extern "C" {
void sqlpipe_replica_reset(sqlpipe_replica* r) {
    r->impl.reset();
}
}""",
    "a throwing call beside a guarded one": """
extern "C" {
int sqlpipe_flush(sqlpipe_master* m, sqlpipe_buf* out, char** err_msg) {
    auto msgs = m->impl.flush();
    auto failure = sqlpipe::detail::guard([&] { *out = to_buf(msgs); });
    *err_msg = failure.msg;
    return failure.code;
}
}""",
    "an allocation outside the guard": """
extern "C" {
sqlpipe_query_watch* sqlpipe_query_watch_new(sqlite3* db) {
    return new sqlpipe_query_watch(db);
}
}""",
    # Astra review, 2026-12-14: neither was seen.
    "an indented entry point": """
namespace sqlpipe {
    extern "C" void sqlpipe_reconcile(sqlite3* db) {
        sqlpipe::detail::reconcile_schema_hash(db);
    }
}""",
    "an indented entry point in a block": """
extern "C" {
    void sqlpipe_replica_reset(sqlpipe_replica* r) {
        r->impl.reset();
    }
}""",
    "an entry point after an attribute and a return type on its own line": """
extern "C" {
__attribute__((used))
int
sqlpipe_replica_reset(sqlpipe_replica* r) { return r->impl.reset(); }
}""",
    "a capture that throws ahead of the guard": """
extern "C" {
int sqlpipe_exec(sqlite3* db, const char* sql, char** err_msg) {
    auto failure = sqlpipe::detail::guard([db, copy = std::string(sql)] {
        run(db, copy);
    });
    *err_msg = failure.msg;
    return failure.code;
}
}""",
    "a throwing argument beside the guarded lambda": """
extern "C" {
int sqlpipe_exec(sqlite3* db, const char* sql, char** err_msg) {
    auto failure = guard(describe(sql), [&] { run(db, sql); });
    *err_msg = failure.msg;
    return failure.code;
}
}""",
    "a guard given no lambda": """
extern "C" {
int sqlpipe_exec(sqlite3* db, const char* sql, char** err_msg) {
    auto failure = sqlpipe::detail::guard(make_runner(db, sql));
    *err_msg = failure.msg;
    return failure.code;
}
}""",
    "a C++ type built outside the guard": """
extern "C" {
int sqlpipe_exec(sqlite3* db, const char* sql) {
    std::string copy(sql);
    return sqlite3_exec(db, copy.c_str(), nullptr, nullptr, nullptr);
}
}""",
}

ALLOWED = {
    "the helpers alone": "",
    "the catalogue by PRAGMA statement": """
void kinds(sqlite3* db) {
    auto stmt = prepare(db, "PRAGMA main.table_list");
    while (step_row(stmt.get())) use(stmt);
}""",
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
    "entry points in each of the three forms": """
extern "C" {
int sqlpipe_flush(sqlpipe_master* m, sqlpipe_buf* out, char** err_msg) {
    *out = {nullptr, 0};
    auto failure = sqlpipe::detail::guard([&] {
        *out = to_buf(encode_messages(m->impl.flush()));
    });
    *err_msg = failure.msg;
    return failure.code;
}
int64_t sqlpipe_master_current_seq(sqlpipe_master* m) {
    return SQLPIPE_NOTHROW(m->impl.current_seq());
}
int sqlpipe_db_exec(sqlite3* db, const char* sql) {
    return sqlite3_exec(db, sql, nullptr, nullptr, nullptr);
}
void sqlpipe_free_strings(char** arr, size_t count) {
    for (size_t i = 0; i < count; ++i) std::free(arr[i]);
    std::free(arr);
}
void sqlpipe_master_free(sqlpipe_master* m) { delete m; }
void sqlpipe_declared_only(sqlpipe_master* m);
}""",
    "indented, and captured by name": """
extern "C" {
    int sqlpipe_exec(sqlite3* db, const char* sql, char** err_msg) {
        auto failure = sqlpipe::detail::guard([db, sql] { run(db, sql); });
        *err_msg = failure.msg;
        return failure.code;
    }
    typedef struct { int code; char* msg; } sqlpipe_error;
    struct sqlpipe_peer { sqlpipe::Peer impl; };
    static const int kTable[] = {1, 2, 3};
}""",
    "a name in a string, outside the guard": """
extern "C" const char* sqlpipe_hint(void) {
    return "call reconcile_schema_hash() first";
}""",
}

# A binding's own guard has to be the library's.
SHIM_GUARD_REFUSED = """\
namespace {
template <typename Body>
sqlpipe_error guard(Body&& body) noexcept {
    body();
    return {0, nullptr};
}
}
extern "C" {
sqlpipe_error sqlpipe_peer_reset(sqlpipe_peer* p) {
    return guard([&] { p->impl.reset(); });
}
}
"""

SHIM_GUARD_ALLOWED = """\
namespace {
template <typename Body>
sqlpipe_error guard(Body&& body) noexcept {
    auto failure = sqlpipe::detail::guard(std::forward<Body>(body));
    return {failure.code, failure.msg};
}
}
extern "C" {
sqlpipe_error sqlpipe_peer_reset(sqlpipe_peer* p) {
    return guard([&] { p->impl.reset(); });
}
}
"""

GO_REFUSED = """\
package sqlpipe
func reservedTable(name string) bool { return name[:7] == "sqlite_" }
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
    if not check_text("go/sqlpipe/sqlpipe_capi.cpp", SHIM_GUARD_REFUSED):
        failures.append("self-test: a binding's guard that catches nothing")
    if problems := check_text("go/sqlpipe/sqlpipe_capi.cpp", SHIM_GUARD_ALLOWED):
        failures.append(f"self-test: refused a binding's guard that is the library's: {problems}")
    # A helper is not SQLite's for being named like it.
    for helper in ("sqlite3_helper", "SQLITE_HELPER", "sqldeep_helper"):
        named = f'extern "C" {{\nint sqlpipe_named(void) {{ return {helper}(); }}\n}}\n'
        if not check_text("web/sqlpipe_wapi.cpp", named):
            failures.append(f"self-test: let through {helper}() at the foreign boundary")
    if check_text("web/sqlpipe_wapi.cpp",
                  'extern "C" {\nvoid sqlpipe_named(void* p) { sqlite3_free(p); }\n}\n'):
        failures.append("self-test: refused sqlite3_free at the foreign boundary")
    if not check_text("go/sqlpipe/wrapper.go",
                      'package sqlpipe\nfunc stepRow() {}\nfunc reservedTable() {}\n'
                      "func tables() string { return `name NOT LIKE '\\_sqlpipe\\_%' ESCAPE '\\'` }\n"):
        failures.append("self-test: an escaped LIKE on names in the Go wrapper")
    if not check_text("web/sqlpipe_wapi.cpp", "int helper() { return 1; }\n"):
        failures.append("self-test: a boundary file with no entry point")
    # The inventory: an export this script's walk does not reach.
    unseen = "EMSCRIPTEN_KEEPALIVE\nint sqlpipe_unseen(void) { return helper(); }\n"
    if not check_inventory({"web/sqlpipe_wapi.cpp": inventory("web/sqlpipe_wapi.cpp", unseen)},
                           {name for name, *_ in c_functions(unseen)}):
        failures.append("self-test: an exported function with no C linkage read")
    header = "int sqlpipe_declared(sqlpipe_master* m);\n// sqlpipe_in_a_comment(x)\n"
    if inventory("go/sqlpipe/sqlpipe_capi.h", header) != {"sqlpipe_declared"}:
        failures.append("self-test: the Go shim header's prototypes")
    seen = 'extern "C" {\nEMSCRIPTEN_KEEPALIVE\nint sqlpipe_seen(void) { return 1; }\n}\n'
    if check_inventory({"web/sqlpipe_wapi.cpp": inventory("web/sqlpipe_wapi.cpp", seen)},
                       {name for name, *_ in c_functions(seen)}):
        failures.append("self-test: refused an exported function that was read")
    if not check_text("go/sqlpipe/wrapper.go",
                      'package sqlpipe\nfunc same(a, b string) bool { return strings.EqualFold(a, b) }\n'
                      'func stepRow() {}\nfunc reservedTable() {}\n'):
        failures.append("self-test: case folded in the Go wrapper")
    if not check_text("go/sqlpipe/wrapper.go",
                      'package sqlpipe\nfunc stepRow() {}\nfunc reservedTable() {}\n'
                      "func tables() string { return `name NOT LIKE '_sqlpipe_%'` }\n"):
        failures.append("self-test: a reserved prefix as a LIKE pattern in the Go wrapper")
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
