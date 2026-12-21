#!/usr/bin/env python3
# Copyright 2026 The sqlpipe Authors
# SPDX-License-Identifier: Apache-2.0
"""scripts/tlc_exec.py reuses a TLC pass only when every input is unchanged.

Each test builds a throwaway repository with two tiny models and runs the
real tla2tools.jar over them (a second or so a run), changes one byte of one
kind of input, and checks which checks ran again and which were reused.
Needs formal/tla2tools.jar (scripts/run-tlc.sh fetches it) and Java.

    python3 scripts/tests/test_tlc_exec.py
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REAL_ROOT = os.path.dirname(os.path.dirname(HERE))
JAR = os.path.join(REAL_ROOT, "formal", "tla2tools.jar")

# Two independent models. Counter counts to 3 and must stay below 4; Flag
# toggles. Both are tiny. Counter extends Base, so Base is Counter's input
# and not Flag's.
BASE = """---- MODULE Base ----
EXTENDS Naturals
Limit == 3
====
"""
COUNTER = """---- MODULE Counter ----
EXTENDS Base
VARIABLE n
Init == n = 0
Next == n < Limit /\\ n' = n + 1
Spec == Init /\\ [][Next]_n
Safe == n <= Limit
====
"""
FLAG = """---- MODULE Flag ----
EXTENDS TLC
VARIABLE b
Init == b = FALSE
Next == b' = ~b
Spec == Init /\\ [][Next]_b
Typed == b \\in BOOLEAN
====
"""
COUNTER_CFG = "SPECIFICATION Spec\nINVARIANT Safe\n"
FLAG_CFG = "SPECIFICATION Spec\nINVARIANT Typed\n"
SEP = "\x1f"


def plan(*units):
    out = b""
    for u in units:
        out += b"".join(f.encode() + b"\0" for f in u)
    return out


def check_pass(name, model, config=None):
    return ["pass", name, config or name, model, "", "", "-deadlock", "0", "0", "0"]


def check_mutant(name, config, model, verdict, *edits):
    return (["mutant", name, config, model, verdict, "", "-deadlock", "0", str(len(edits) // 3), "0"]
            + list(edits))


@unittest.skipUnless(os.path.exists(JAR) and shutil.which("java"), "needs tla2tools.jar and java")
class TlcExec(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="tlc-exec-test-")
        self.addCleanup(shutil.rmtree, self.root, True)
        os.makedirs(os.path.join(self.root, "formal"))
        os.makedirs(os.path.join(self.root, "scripts"))
        os.makedirs(os.path.join(self.root, "build"))
        shutil.copy(JAR, os.path.join(self.root, "formal", "tla2tools.jar"))
        shutil.copy(os.path.join(REAL_ROOT, "scripts", "tlc_exec.py"),
                    os.path.join(self.root, "scripts", "tlc_exec.py"))
        subprocess.run(["git", "init", "-q", self.root], check=True)
        for name, text in [("Base.tla", BASE), ("Counter.tla", COUNTER), ("Flag.tla", FLAG),
                           ("Counter.cfg", COUNTER_CFG), ("Flag.cfg", FLAG_CFG)]:
            self.write("formal/" + name, text)
        self.cache = os.path.join(self.root, "cache")

    def write(self, rel, text):
        with open(os.path.join(self.root, rel), "w") as f:
            f.write(text)

    def read(self, rel):
        with open(os.path.join(self.root, rel)) as f:
            return f.read()

    def run_plan(self, *units, force=False, expect=0, env=None):
        path = os.path.join(self.root, "plan")
        with open(path, "wb") as f:
            f.write(plan(*units))
        logs = os.path.join(self.root, "build", "logs")
        os.makedirs(logs, exist_ok=True)
        cmd = [sys.executable, "-I", os.path.join(self.root, "scripts", "tlc_exec.py"),
               "--root", self.root, "--workers", "2", "--rule", "test", "--plan", path,
               "--logs", logs, "--cache", self.cache,
               "--summary", os.path.join(self.root, "build", "summary")]
        if force:
            cmd.append("--force")
        # The gate's own settings are not the test's: `make gate-full` runs
        # this with SQLPIPE_GATE_FORCE=1, which would force every run here.
        base = {k: v for k, v in os.environ.items() if not k.startswith("SQLPIPE_")}
        r = subprocess.run(cmd, capture_output=True, text=True, env={**base, **(env or {})})
        self.assertEqual(r.returncode, expect, r.stdout + r.stderr)
        return r.stdout + r.stderr

    @staticmethod
    def reused(out, name):
        return re.search(rf"^tlc: {re.escape(name)} reused", out, re.M) is not None

    @staticmethod
    def ran(out, name):
        return re.search(rf"^tlc: (mutant )?{re.escape(name)} (passed|fails as it must)", out, re.M) is not None

    def both(self):
        return (check_pass("Counter", "Counter"), check_pass("Flag", "Flag"))

    def test_unchanged_is_reused_and_force_runs_everything(self):
        out = self.run_plan(*self.both())
        self.assertTrue(self.ran(out, "Counter") and self.ran(out, "Flag"), out)
        out = self.run_plan(*self.both())
        self.assertTrue(self.reused(out, "Counter") and self.reused(out, "Flag"), out)
        self.assertIn("2 reused", out)
        self.assertIn("forced=0", self.read("build/summary"))
        out = self.run_plan(*self.both(), force=True)
        self.assertTrue(self.ran(out, "Counter") and self.ran(out, "Flag"), out)
        self.assertIn("forced=1", self.read("build/summary"))
        out = self.run_plan(*self.both(), env={"SQLPIPE_GATE_FORCE": "1"})
        self.assertFalse(self.reused(out, "Counter"), out)

    def test_a_byte_in_a_module_one_check_reads(self):
        self.run_plan(*self.both())
        # Base.tla is read by Counter alone.
        self.write("formal/Base.tla", BASE.replace("Limit == 3", "Limit == 3 "))
        out = self.run_plan(*self.both())
        self.assertTrue(self.ran(out, "Counter") and self.reused(out, "Flag"), out)
        # and Flag.tla by Flag alone.
        self.write("formal/Flag.tla", FLAG + "\n")
        out = self.run_plan(*self.both())
        self.assertTrue(self.reused(out, "Counter") and self.ran(out, "Flag"), out)

    def test_a_byte_in_a_configuration(self):
        self.run_plan(*self.both())
        self.write("formal/Counter.cfg", COUNTER_CFG + "\n")
        out = self.run_plan(*self.both())
        self.assertTrue(self.ran(out, "Counter") and self.reused(out, "Flag"), out)

    def test_a_file_no_check_reads_changes_nothing(self):
        self.run_plan(*self.both())
        self.write("formal/Unrelated.tla", "---- MODULE Unrelated ----\n====\n")
        out = self.run_plan(*self.both())
        self.assertTrue(self.reused(out, "Counter") and self.reused(out, "Flag"), out)

    def test_the_runner_itself(self):
        self.run_plan(*self.both())
        with open(os.path.join(self.root, "scripts", "tlc_exec.py"), "a") as f:
            f.write("\n# one byte of machinery\n")
        out = self.run_plan(*self.both())
        self.assertTrue(self.ran(out, "Counter") and self.ran(out, "Flag"), out)

    def test_the_jar(self):
        self.run_plan(*self.both())
        # A different file at the jar's path is a different tool; a zip with
        # trailing bytes is still a jar, and a different sha256.
        with open(os.path.join(self.root, "formal", "tla2tools.jar"), "ab") as f:
            f.write(b"\0")
        out = self.run_plan(*self.both())
        self.assertTrue(self.ran(out, "Counter") and self.ran(out, "Flag"), out)

    def test_the_java_environment_and_the_java_version(self):
        self.run_plan(*self.both())
        out = self.run_plan(*self.both(), env={"JAVA_TOOL_OPTIONS": "-Dsqlpipe.test=1"})
        self.assertTrue(self.ran(out, "Counter") and self.ran(out, "Flag"), out)
        # A java that reports another version is another tool.
        fake = os.path.join(self.root, "bin")
        os.makedirs(fake)
        real = shutil.which("java")
        with open(os.path.join(fake, "java"), "w") as f:
            f.write(f'#!/bin/sh\n[ "$1" = -version ] && {{ echo "openjdk version 99.0.0" >&2; exit 0; }}\n'
                    f'exec "{real}" "$@"\n')
        os.chmod(os.path.join(fake, "java"), 0o755)
        out = self.run_plan(*self.both(), env={"PATH": fake + os.pathsep + os.environ["PATH"]})
        self.assertTrue(self.ran(out, "Counter") and self.ran(out, "Flag"), out)

    def test_a_flag_that_can_change_a_verdict(self):
        self.run_plan(*self.both())
        c = check_pass("Counter", "Counter")
        c[6] = "-deadlock -nowarning"
        out = self.run_plan(c, check_pass("Flag", "Flag"))
        self.assertTrue(self.ran(out, "Counter") and self.reused(out, "Flag"), out)

    def test_a_mutant_is_keyed_by_its_edit_and_verdict(self):
        edit = ("Counter", "n < Limit /\\ ", "")
        verdict = "Invariant Safe is violated"
        m = check_mutant("overshoot", "Counter", "Counter", verdict, *edit)
        # Dropping the guard lets n pass Limit.
        m[8:] = ["1", "0", "Counter", "n < Limit /\\ ", "n < Limit + 5 /\\ "]
        out = self.run_plan(m, check_pass("Flag", "Flag"))
        self.assertTrue(self.ran(out, "overshoot"), out)
        out = self.run_plan(m, check_pass("Flag", "Flag"))
        self.assertTrue(self.reused(out, "overshoot") and self.reused(out, "Flag"), out)
        # A different edit, a different verdict: both are other checks.
        m2 = list(m)
        m2[-1] = "n < Limit + 6 /\\ "
        out = self.run_plan(m2, check_pass("Flag", "Flag"))
        self.assertTrue(self.ran(out, "overshoot"), out)
        m3 = list(m2)
        m3[4] = "Invariant Safe"
        out = self.run_plan(m3, check_pass("Flag", "Flag"))
        self.assertTrue(self.ran(out, "overshoot"), out)
        # The module the mutant edits changes under it.
        self.write("formal/Counter.tla", COUNTER + "\n")
        out = self.run_plan(m3, check_pass("Flag", "Flag"))
        self.assertTrue(self.ran(out, "overshoot") and self.reused(out, "Flag"), out)

    def test_a_mutant_that_is_not_caught_fails_and_is_not_kept(self):
        m = check_mutant("harmless", "Counter", "Counter", "Invariant Safe is violated",
                         "Counter", "n' = n + 1", "n' = n + 1")
        for _ in range(2):
            out = self.run_plan(m, expect=1)
            self.assertIn("cannot go red", out)
        self.assertEqual(os.listdir(os.path.join(self.cache, "results")), [])

    def test_a_site_that_is_not_there_fails_even_when_a_result_exists(self):
        m = check_mutant("m", "Counter", "Counter", "Invariant Safe is violated",
                         "Counter", "n < Limit /\\ ", "n < Limit + 5 /\\ ")
        self.run_plan(m)
        self.write("formal/Counter.tla", COUNTER.replace("n < Limit /\\ ", ""))
        out = self.run_plan(m, expect=1)
        self.assertIn("site not found", out)

    def test_a_failed_pass_is_not_kept(self):
        self.write("formal/Counter.tla", COUNTER.replace("n < Limit /\\ ", "n < Limit + 5 /\\ "))
        for _ in range(2):
            out = self.run_plan(check_pass("Counter", "Counter"), expect=1)
            self.assertIn("did not pass Counter", out)
        self.assertEqual(os.listdir(os.path.join(self.cache, "results")), [])
        # Repaired, it runs and passes.
        self.write("formal/Counter.tla", COUNTER)
        out = self.run_plan(check_pass("Counter", "Counter"))
        self.assertTrue(self.ran(out, "Counter"), out)

    def test_a_corrupt_record_is_run_again_not_trusted(self):
        self.run_plan(*self.both())
        results = os.path.join(self.cache, "results")
        for name in os.listdir(results):
            with open(os.path.join(results, name), "w") as f:
                f.write("{not json")
        out = self.run_plan(*self.both())
        self.assertTrue(self.ran(out, "Counter") and self.ran(out, "Flag"), out)

    def test_a_model_that_reads_the_world_is_refused(self):
        self.write("formal/Flag.tla", FLAG.replace("====", 'Probe == CSVRead("x", <<>>, " ")\n===='))
        out = self.run_plan(check_pass("Flag", "Flag"), expect=1)
        self.assertIn("reads the world", out)

    def test_a_missing_module_is_a_loud_failure(self):
        # A module the scan could not see is not in the scratch directory:
        # TLC cannot find it, and the check fails, never passes stale.
        self.write("formal/Flag.tla", FLAG.replace("EXTENDS TLC", "EXTENDS TLC, Base"))
        self.run_plan(check_pass("Flag", "Flag"))  # found: Base is in formal/
        self.write("formal/Flag.tla", FLAG.replace("EXTENDS TLC", "EXTENDS TLC, Nowhere"))
        out = self.run_plan(check_pass("Flag", "Flag"), expect=1)
        self.assertIn("Nowhere", out)


if __name__ == "__main__":
    unittest.main(verbosity=2)
