#!/usr/bin/env python3
# Copyright 2026 The sqlpipe Authors
# SPDX-License-Identifier: Apache-2.0
"""scripts/tag-go-modules.py against a scratch repository and bare remote."""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "tag-go-modules.py"
CORE = "github.com/marcelocantos/sqlpipe/go/sqlpipe"
TAGS = ["go/sqlpipe/transport/ws/v1.2.0", "go/sqlpipe/v1.2.0"]


class TagGoModules(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.work = root / "work"
        self.remote = root / "remote.git"
        # No ambient git configuration: no hooks, signing or URL rewrites.
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        self.env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
                        GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
                        GIT_COMMITTER_NAME="t",
                        GIT_COMMITTER_EMAIL="t@example.invalid")
        self.git(root, "init", "--quiet", "--bare", str(self.remote))
        self.git(root, "init", "--quiet", str(self.work))
        self.git(self.work, "remote", "add", "origin", str(self.remote))

    def git(self, cwd, *args):
        return subprocess.run(["git", *args], cwd=cwd, env=self.env, check=True,
                              text=True, capture_output=True).stdout

    def commit(self, version="1.2.0", requires="v1.2.0", gomod=None):
        ws = self.work / "go/sqlpipe/transport/ws"
        ws.mkdir(parents=True, exist_ok=True)
        (ws / "go.mod").write_text(
            gomod or f"require (\n\t{CORE} {requires}\n)\n")
        (ws.parents[1] / "types.go").write_text(f'\tVersion      = "{version}"\n')
        self.git(self.work, "add", "-A")
        self.git(self.work, "commit", "--quiet", "--allow-empty", "-m", "c")
        return self.git(self.work, "rev-parse", "HEAD").strip()

    def release(self):
        self.git(self.work, "tag", "v1.2.0")
        self.git(self.work, "push", "--quiet", "origin", "v1.2.0")

    def run_script(self):
        return subprocess.run([sys.executable, str(SCRIPT), "1.2.0"],
                              cwd=self.work, env=self.env, text=True,
                              capture_output=True)

    def remote_tags(self):
        return dict(line.split()[::-1] for line in self.git(
            self.remote, "show-ref", "--tags").splitlines())

    def assert_refused(self, why):
        before = self.remote_tags()
        done = self.run_script()
        self.assertNotEqual(done.returncode, 0)
        self.assertIn(why, done.stderr)
        self.assertEqual(self.remote_tags(), before)

    def test_tags_both_modules_on_the_release_commit_and_reruns(self):
        released = self.commit()
        self.release()
        self.commit()  # HEAD has moved on; the tags must not follow it
        for _ in range(2):
            done = self.run_script()
            self.assertEqual(done.returncode, 0, done.stderr)
        tags = self.remote_tags()
        for tag in TAGS:
            self.assertEqual(tags[f"refs/tags/{tag}"], released)
        self.assertEqual(len(tags), 3)

    def test_refuses_without_the_release_tag(self):
        self.commit()
        self.git(self.work, "push", "--quiet", "origin", "HEAD:refs/heads/x")
        done = self.run_script()
        self.assertIn("create the release first", done.stderr)

    def test_refuses_a_stale_requirement(self):
        self.commit(requires="v1.1.0")
        self.release()
        self.assert_refused("does not require the core at v1.2.0")

    def test_refuses_a_stale_version_constant(self):
        self.commit(version="1.1.0")
        self.release()
        self.assert_refused("does not say 1.2.0")

    def test_one_tag_elsewhere_creates_neither(self):
        other = self.commit(version="1.1.0")
        self.commit()
        self.release()
        self.git(self.work, "push", "--quiet", "origin",
                 f"{other}:refs/tags/{TAGS[0]}")
        self.assert_refused("not on v1.2.0")

    def local_module_tags(self):
        return self.git(self.work, "tag", "--list", "go/*").split()

    def test_completes_a_release_with_one_annotated_tag_already_there(self):
        released = self.commit()
        self.release()
        self.git(self.work, "tag", "-a", "-m", "n", TAGS[1], released)
        self.git(self.work, "push", "--quiet", "origin", TAGS[1])
        self.git(self.work, "tag", "-d", TAGS[1])
        annotated = self.remote_tags()[f"refs/tags/{TAGS[1]}"]
        for _ in range(2):
            done = self.run_script()
            self.assertEqual(done.returncode, 0, done.stderr)
        tags = self.remote_tags()
        self.assertEqual(tags[f"refs/tags/{TAGS[1]}"], annotated)
        self.assertEqual(tags[f"refs/tags/{TAGS[0]}"], released)

    def test_a_refused_push_leaves_no_local_tags(self):
        self.commit()
        self.release()
        hook = self.remote / "hooks/pre-receive"
        hook.write_text("#!/bin/sh\nexit 1\n")
        hook.chmod(0o755)
        self.assert_refused("push")
        self.assertEqual(self.local_module_tags(), [])

    def test_only_a_require_line_counts_as_the_requirement(self):
        stale = f"require {CORE} v1.1.0\n"
        for decoy in (f"// {CORE} v1.2.0\n",
                      f"replace (\n\t{CORE} v1.2.0 => ../..\n)\n",
                      f"exclude (\n\t{CORE} v1.2.0\n)\n"):
            with self.subTest(decoy=decoy):
                self.setUp()
                self.commit(gomod=stale + decoy)
                self.release()
                self.assert_refused("does not require the core at v1.2.0")


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    unittest.main()
