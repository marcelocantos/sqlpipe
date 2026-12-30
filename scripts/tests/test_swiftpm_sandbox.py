#!/usr/bin/env python3
# Copyright 2026 The sqlpipe Authors
# SPDX-License-Identifier: Apache-2.0
"""scripts/swiftpm-sandbox.sh against stand-in sandbox-exec probes."""
import platform
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "swiftpm-sandbox.sh"


@unittest.skipUnless(platform.system() == "Darwin", "SwiftPM sandboxes only on macOS")
class SwiftPMSandbox(unittest.TestCase):
    def answer(self, said, status):
        with tempfile.TemporaryDirectory() as tmp:
            probe = Path(tmp) / "sandbox-exec"
            probe.write_text(f"#!/bin/sh\necho '{said}' >&2\nexit {status}\n")
            probe.chmod(0o755)
            return subprocess.run(["/bin/bash", str(SCRIPT), str(probe)],
                                  check=True, text=True, capture_output=True)

    def test_a_working_probe_leaves_it_on(self):
        done = self.answer("", 0)
        self.assertEqual((done.stdout, done.stderr), ("on\n", ""))

    def test_refusal_inside_a_sandbox_turns_it_off_and_says_so(self):
        done = self.answer("sandbox-exec: sandbox_apply: Operation not permitted", 71)
        self.assertEqual(done.stdout, "off\n")
        self.assertIn("sandbox is OFF", done.stderr)

    def test_any_other_failure_leaves_it_on_and_shows_it(self):
        done = self.answer("sandbox-exec: profile is broken", 65)
        self.assertEqual(done.stdout, "on\n")
        self.assertIn("profile is broken", done.stderr)


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    unittest.main()
