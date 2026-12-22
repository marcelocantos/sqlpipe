#!/usr/bin/env python3
# Copyright 2026 The sqlpipe Authors
# SPDX-License-Identifier: Apache-2.0
"""Run the sanitized suite in parallel parts, losing no test case.

Under ASan and UBSan a few allocation-fault oracles take minutes each, and run
one after another they made the sanitized suite the gate's longest step. Each
runs here in a process of its own, with the rest of the suite in one more.

The parts are checked before anything runs: each named case must match exactly
one test, and the parts' counts must add up to the whole suite's, so a renamed
oracle fails loudly rather than being skipped, and a new test lands in the
rest. A part that fails prints its output; any failure fails the run.

    scripts/test-sanitize.py build/san/sqlpipe_tests
"""
import concurrent.futures
import os
import re
import subprocess
import sys

# The slow cases, each a doctest filter matching exactly one test. doctest
# splits filters at commas, so a comma in a name is matched by `*`.
SLOW = [
    "sixth review: a notify that fails loses nothing*at every step SQLite takes",
    "seventh oracle: notify and its retry withstand allocation failures",
    "sixth review: a notify that fails loses nothing*interrupted on files",
    "convergence: lossy runs over several seeds",
]

COUNT = re.compile(r"unskipped test cases passing the current filters: (\d+)")


def count(binary, args):
    out = subprocess.run([binary, "--count", *args], capture_output=True, text=True, check=True).stdout
    found = COUNT.search(out)
    if not found:
        sys.exit(f"test-sanitize: no count from {binary} {' '.join(args)}:\n{out}")
    return int(found.group(1))


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    binary = sys.argv[1]
    rest = ["--test-case-exclude=" + ",".join(SLOW)]
    parts = [[f"--test-case={name}"] for name in SLOW] + [rest]

    total = count(binary, [])
    for name, part in zip(SLOW, parts):
        if (n := count(binary, part)) != 1:
            sys.exit(f"test-sanitize: '{name}' matches {n} test cases, not 1")
    in_rest = count(binary, rest)
    if in_rest + len(SLOW) != total:
        sys.exit(f"test-sanitize: parts hold {in_rest + len(SLOW)} test cases, the suite {total}")

    env = dict(os.environ, ASAN_OPTIONS="allocator_may_return_null=1")

    def run(part):
        return part, subprocess.run([binary, *part], capture_output=True, text=True, env=env)

    failed = 0
    with concurrent.futures.ThreadPoolExecutor(len(parts)) as pool:
        for part, done in pool.map(run, parts):
            label = part[0].split("=", 1)[1] if part is not rest else f"the other {in_rest} test cases"
            if done.returncode:
                failed += 1
                print(f"✗ {label} (exit {done.returncode})\n{done.stdout}{done.stderr}", flush=True)
            else:
                print(f"✓ {label}", flush=True)
    if failed:
        sys.exit(f"test-sanitize: {failed} of {len(parts)} parts failed")
    print(f"test-sanitize: {total} test cases in {len(parts)} parts")


if __name__ == "__main__":
    main()
