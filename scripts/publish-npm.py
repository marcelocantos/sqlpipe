#!/usr/bin/env python3
# Copyright 2026 The sqlpipe Authors
# SPDX-License-Identifier: Apache-2.0
"""Publish the npm package for one release, or check that it could be.

    make publish-npm VERSION=0.40.0            # after the release is tagged
    make publish-npm-preflight VERSION=0.40.0  # before it is tagged

One rule: nothing ambient reaches the registry. The package is built in a
fresh checkout of the commit that origin's tag v<VERSION> names, by tools
that see only the environment variables in ALLOWED_ENV, with npm reading
only the configuration written here. So the environment, local tags, the
working tree and its ignored build output (web/dist, build/, node_modules)
cannot change what is published, where it goes, or whether it goes. A dirty
working tree neither blocks a publish nor leaks into one.

Trusted, because nothing here could work without them: PATH and the tools
on it (git, cv, em++, node, npm, security), HOME, this script, and the
`origin` remote of the checkout it is run from.

The token is the macOS keychain item sqlpipe-npm-publish (account
marcelocantos). It is read after the package has been built and checked,
handed to `npm publish` alone as NPM_TOKEN, and never written to a file,
an argument or the output.

Exit status: 0 when the registry has the version (already, or after this
run published it and read it back), non-zero otherwise.
"""
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

NAME = "@marcelocantos/sqlpipe"
REGISTRY = "https://registry.npmjs.org/"
KEYCHAIN_SERVICE = "sqlpipe-npm-publish"
KEYCHAIN_ACCOUNT = "marcelocantos"
ALLOWED_ENV = ("PATH", "HOME", "USER", "LOGNAME", "TMPDIR", "LANG", "SSH_AUTH_SOCK")
BUILD_TOOLS = ("git", "cv", "em++", "node", "npm", "security")
# The registry can take a while to list a version it has just accepted.
READ_BACK_ATTEMPTS = 24
READ_BACK_INTERVAL_SECONDS = 5

ROOT = Path(__file__).resolve().parent.parent


class Refused(Exception):
    """The publish cannot go ahead; the message says why."""


def run(argv, cwd, extra_env=None, capture=False):
    """Run a tool with the allowed environment, and nothing else."""
    env = dict(os.environ)
    if extra_env:
        env.update(extra_env)
    try:
        return subprocess.run(
            argv, cwd=cwd, env=env, text=True, check=False,
            stdout=subprocess.PIPE if capture else None,
            stderr=subprocess.PIPE if capture else None)
    except FileNotFoundError:
        raise Refused(f"{argv[0]} is not on PATH") from None


def must(argv, cwd, what):
    if run(argv, cwd).returncode != 0:
        raise Refused(f"{what} failed")


def npm_config(work, with_token=False):
    """Arguments that make npm read this configuration and no other.

    The scoped registry is pinned as well as the default one: for a scoped
    package npm prefers `@scope:registry` wherever it is set. Both are also
    given as arguments, which outrank every npmrc, a project's included.
    """
    npmrc = work / ("publish.npmrc" if with_token else "npmrc")
    pins = f"registry={REGISTRY}\n@marcelocantos:registry={REGISTRY}\n"
    if with_token:
        # Literal text: npm substitutes NPM_TOKEN from its environment,
        # which only `npm publish` is given.
        pins += "//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n"
    npmrc.write_text(pins)
    return ["--userconfig", str(npmrc), "--globalconfig", "/dev/null",
            f"--registry={REGISTRY}", f"--@marcelocantos:registry={REGISTRY}"]


def npm_directory(work):
    """Where npm runs when it is not building: a project of its own.

    npm takes the nearest directory above it that has a package.json or a
    node_modules as the project, and reads that project's .npmrc. Without
    this, that could be anything above the temporary directory.
    """
    project = work / "project"
    project.mkdir(exist_ok=True)
    (project / "package.json").write_text('{"private": true}\n')
    return project


def registry_has(version, work):
    """True if the registry lists NAME@version, False if it says it does not.

    Anything else (no network, an unexpected answer) is an error: guessing
    either way would skip a release or publish over one.
    """
    # A cache of its own, so the answer comes from the registry and not
    # from what an earlier call was told.
    cache = Path(tempfile.mkdtemp(prefix="view-cache-", dir=work))
    result = run(["npm", "view", f"{NAME}@{version}", "version",
                  "--cache", str(cache)] + npm_config(work),
                 cwd=npm_directory(work), capture=True)
    shutil.rmtree(cache, ignore_errors=True)
    reported = result.stdout.strip().strip("\"'")
    if result.returncode == 0 and reported == version:
        return True
    if result.returncode == 0 and reported == "":
        return False
    if result.returncode != 0 and "E404" in result.stderr:
        return False
    sys.stderr.write(result.stderr)
    raise Refused(f"cannot tell whether {NAME}@{version} is on the registry "
                  f"(npm view exited {result.returncode}, said '{reported}')")


def checkout(ref, work):
    """A fresh checkout of what origin has at `ref`; returns (dir, commit)."""
    remote = run(["git", "remote", "get-url", "origin"], cwd=ROOT, capture=True)
    url = remote.stdout.strip()
    if remote.returncode != 0 or not url:
        raise Refused(f"{ROOT} has no origin remote")
    if (ROOT / url).exists():  # a local path, possibly relative to ROOT
        url = str((ROOT / url).resolve())
    src = work / "src"
    src.mkdir()
    git = ["git", "-c", "core.hooksPath=/dev/null", "-c", "advice.detachedHead=false"]
    must(git + ["init", "--quiet", "."], src, "git init")
    if run(git + ["fetch", "--quiet", "--depth", "1", "--no-tags", url, ref],
           src).returncode != 0:
        raise Refused(f"could not fetch {ref} from origin ({url})")
    must(git + ["checkout", "--quiet", "--detach", "FETCH_HEAD"], src, "git checkout")
    commit = run(git + ["rev-parse", "HEAD"], src, capture=True).stdout.strip()
    return src, commit


def check_versions(src, version, where):
    """The checkout's version strings are all `version`."""
    package = json.loads((src / "web" / "package.json").read_text())
    if package.get("name") != NAME:
        raise Refused(f"web/package.json in {where} is named "
                      f"{package.get('name')!r}, not {NAME}")
    if package.get("version") != version:
        raise Refused(f"web/package.json in {where} is version "
                      f"{package.get('version')}, not {version}")
    header = (src / "dist" / "sqlpipe.h").read_text()
    found = re.search(r'^#define SQLPIPE_VERSION\s+"([^"]*)"', header, re.MULTILINE)
    if not found or found.group(1) != version:
        raise Refused(f"dist/sqlpipe.h in {where} has SQLPIPE_VERSION "
                      f"{found.group(1) if found else 'missing'}, not {version}")


def check_tools():
    missing = [tool for tool in BUILD_TOOLS if shutil.which(tool) is None]
    if missing:
        raise Refused("not on PATH: " + ", ".join(missing))
    present = run(["security", "find-generic-password", "-a", KEYCHAIN_ACCOUNT,
                   "-s", KEYCHAIN_SERVICE], cwd=ROOT, capture=True)
    if present.returncode != 0:
        raise Refused(f"keychain item {KEYCHAIN_SERVICE} "
                      f"(account {KEYCHAIN_ACCOUNT}) is missing")


def build(src, version, work):
    """Build and check the package in `src`; returns the tarball to publish."""
    web = src / "web"
    must(["cv", "wasm"], src, "cv wasm")
    must(["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"]
         + npm_config(work), web, "npm ci")
    must([str(web / "node_modules" / ".bin" / "tsc")], web, "tsc")
    packed = work / "packed"
    packed.mkdir()
    # Packs web/, installs the tarball in an empty project, runs it, and
    # leaves the tarball it tested in `packed`. That file is what is
    # published: npm does not pack a second time.
    must([str(src / "scripts" / "check-npm-package.sh"), str(packed)], src,
         "scripts/check-npm-package.sh")
    tarballs = sorted(packed.glob("*.tgz"))
    if len(tarballs) != 1:
        raise Refused(f"expected one checked tarball, found {len(tarballs)}")
    with tarfile.open(tarballs[0]) as archive:
        packed_json = json.load(archive.extractfile("package/package.json"))
    if (packed_json.get("name"), packed_json.get("version")) != (NAME, version):
        raise Refused(f"the tarball is {packed_json.get('name')}@"
                      f"{packed_json.get('version')}, not {NAME}@{version}")
    return tarballs[0]


def publish(tarball, version, work):
    secret = run(["security", "find-generic-password", "-a", KEYCHAIN_ACCOUNT,
                  "-s", KEYCHAIN_SERVICE, "-w"], cwd=ROOT, capture=True)
    token = secret.stdout.strip()
    if secret.returncode != 0 or not token:
        raise Refused(f"could not read keychain item {KEYCHAIN_SERVICE}")
    print(f"npm: publishing {NAME}@{version}")
    # --dry-run and --tag are stated because a default taken from anywhere
    # else could turn this into a publish of nothing, or under another tag.
    result = run(["npm", "publish", str(tarball), "--ignore-scripts",
                  "--dry-run=false", "--tag=latest", "--access", "public"]
                 + npm_config(work, with_token=True),
                 cwd=npm_directory(work), extra_env={"NPM_TOKEN": token})
    if result.returncode != 0:
        raise Refused(f"npm publish exited {result.returncode}")
    # Success is the registry listing the version, not npm's exit status.
    for attempt in range(READ_BACK_ATTEMPTS):
        if registry_has(version, work):
            print(f"npm: published {NAME}@{version}")
            return
        time.sleep(READ_BACK_INTERVAL_SECONDS)
    raise Refused(
        f"npm publish exited 0, but after "
        f"{READ_BACK_ATTEMPTS * READ_BACK_INTERVAL_SECONDS} seconds the "
        f"registry does not list {NAME}@{version}. Run this again: it exits "
        f"0 once the version is listed and publishes only if it is not")


def main(argv):
    preflight = argv[:1] == ["--preflight"]
    if preflight:
        argv = argv[1:]
    if len(argv) != 1 or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", argv[0]):
        raise Refused("VERSION is required and must look like 0.40.0 "
                      "(no leading v): make publish-npm VERSION=<x.y.z>")
    version = argv[0]
    tag = f"refs/tags/v{version}"

    with tempfile.TemporaryDirectory(prefix="sqlpipe-npm-") as tmp:
        work = Path(tmp)
        if registry_has(version, work):
            if preflight:
                raise Refused(f"{NAME}@{version} is already published; "
                              f"a new release needs a new version")
            print(f"npm: {NAME}@{version} is already published")
            return
        if preflight:
            # The release tag does not exist yet. `gh release create` will
            # put it on the tip of origin's default branch, so check that.
            src, commit = checkout("HEAD", work)
            check_versions(src, version, f"origin's default branch ({commit[:12]})")
            check_tools()
            print(f"npm: preflight ok for {NAME}@{version} at {commit[:12]}")
            return
        src, commit = checkout(tag, work)
        check_versions(src, version, f"origin's tag v{version}")
        check_tools()
        print(f"npm: building {NAME}@{version} from origin's tag v{version} "
              f"({commit[:12]})")
        tarball = build(src, version, work)
        publish(tarball, version, work)


def scrub():
    """Leave this process with the allowed environment, isolated from PYTHON*.

    Run directly, the interpreter may already have honoured PYTHONPATH and
    the like, so start again in isolated mode; the Makefile passes -I itself.
    """
    allowed = {name: os.environ[name] for name in ALLOWED_ENV if name in os.environ}
    if not sys.flags.isolated:
        os.execve(sys.executable,
                  [sys.executable, "-I", str(Path(__file__).resolve())] + sys.argv[1:],
                  allowed)
    os.environ.clear()
    os.environ.update(allowed)
    # Keep this script's lines in order with the tools' when output is a file.
    sys.stdout.reconfigure(line_buffering=True)


def on_sigterm(signum, frame):
    raise SystemExit(143)  # unwinds through TemporaryDirectory's cleanup


if __name__ == "__main__":
    scrub()
    signal.signal(signal.SIGTERM, on_sigterm)
    try:
        main(sys.argv[1:])
    except Refused as refusal:
        print(f"npm publish: {refusal}", file=sys.stderr)
        sys.exit(1)
