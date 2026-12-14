#!/usr/bin/env -S python3 -I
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

npm finds configuration on its own: in the environment, in an .npmrc
beside the nearest package.json or workspace root above where it runs, in
the user's and the machine's npmrc, in the one inside its own installation,
and, for a publish, in the package's publishConfig. The arguments here shut
out each of those that can be shut out. That is not taken on trust: before
every npm command that uses the network, confirm_npm() asks the installed
npm what it resolves these arguments to, in that directory, and refuses
anything but the configuration written here. A source this script does not
know about, in this npm or a later one, is refused rather than obeyed.

Trusted, because nothing here could work without them: PATH and the tools
on it (git, cv, em++, node, npm, security), HOME, this script, and the
`origin` remote of the checkout it is run from. TMPDIR is not trusted: it
says only where this run makes its own directory, and the tools are given
a temporary directory inside that one (npm, for one, keeps compiled code
in its temporary directory and runs what it finds there).

The token is the macOS keychain item sqlpipe-npm-publish (account
marcelocantos). It is read after the package has been built and checked,
handed to `npm publish` alone as NPM_TOKEN, and never written to a file,
an argument or the output.

Exit status: 0 when the registry has the version (already, or after this
run published it and read it back), non-zero otherwise.
"""
import os
import sys

ALLOWED_ENV = ("PATH", "HOME", "USER", "LOGNAME", "TMPDIR", "LANG", "SSH_AUTH_SOCK")

# Started without -I (`python3 scripts/publish-npm.py`), the interpreter has
# already honoured PYTHONPATH and the like. Start again, isolated and with
# the allowed environment, before importing anything else.
if not sys.flags.isolated:
    os.execve(sys.executable,
              [sys.executable, "-I", os.path.abspath(__file__)] + sys.argv[1:],
              {name: os.environ[name] for name in ALLOWED_ENV if name in os.environ})

import json  # noqa: E402
import re  # noqa: E402
import shutil  # noqa: E402
import signal  # noqa: E402
import subprocess  # noqa: E402
import tarfile  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
from pathlib import Path  # noqa: E402

NAME = "@marcelocantos/sqlpipe"
REGISTRY = "https://registry.npmjs.org/"
KEYCHAIN_SERVICE = "sqlpipe-npm-publish"
KEYCHAIN_ACCOUNT = "marcelocantos"
# What npm must resolve, wherever a value comes from. The proxy and
# certificate settings cannot be fixed by an argument, so they are checked.
# npm does not count as settings the proxy and certificate variables that
# it and node read straight from the environment. confirm_npm() catches the
# proxy ones, which npm lists; for the rest (NODE_EXTRA_CA_CERTS,
# NODE_OPTIONS and the like) ALLOWED_ENV, applied in run(), is the only bar.
NPM_RESOLVES = {"registry": REGISTRY, "@marcelocantos:registry": REGISTRY,
                "proxy": None, "https-proxy": None, "strict-ssl": True,
                "ca": None, "cafile": None, "update-notifier": False,
                "globalconfig": "/dev/null", "workspaces": False}
PUBLISH_FLAGS = ["--ignore-scripts", "--dry-run=false", "--tag=latest", "--access=public"]
PUBLISH_RESOLVES = {"ignore-scripts": True, "dry-run": False, "tag": "latest", "access": "public"}
BUILD_TOOLS = ("git", "cv", "em++", "node", "npm", "security")
# The registry can take a while to list a version it has just accepted.
READ_BACK_ATTEMPTS = 24
READ_BACK_INTERVAL_SECONDS = 5

ROOT = Path(__file__).resolve().parent.parent


class Refused(Exception):
    """The publish cannot go ahead; the message says why."""


def run(argv, cwd, extra_env=None, capture=False):
    """Run a tool with the allowed environment, and nothing else."""
    env = {name: os.environ[name] for name in ALLOWED_ENV if name in os.environ}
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


def npm_settings(work, with_token=False):
    """Where npm runs and the arguments that fix its configuration.

    Returns (directory, arguments). The directory is a project of its own
    whose .npmrc is the user configuration named in the arguments.
    --no-workspaces stops npm's search for a project at that directory
    instead of going on up to a workspace root, and npm does not read a
    project .npmrc that is also the user configuration. The registry, and
    the scoped registry npm prefers for a scoped package, are given as
    arguments too, which outrank every file. --no-update-notifier stops the
    request any npm command may make to ask whether npm itself is current.
    """
    home = work / ("npm-publish" if with_token else "npm")
    npmrc = home / ".npmrc"
    if not home.exists():
        home.mkdir()
        (home / "package.json").write_text('{"private": true}\n')
        pins = f"registry={REGISTRY}\n@marcelocantos:registry={REGISTRY}\n"
        if with_token:
            # Literal text: npm substitutes NPM_TOKEN from its environment,
            # which only `npm publish` is given.
            pins += "//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n"
        npmrc.write_text(pins)
    return home, ["--userconfig", str(npmrc), "--globalconfig", "/dev/null",
                  "--no-workspaces", "--no-update-notifier", "--strict-ssl=true",
                  f"--registry={REGISTRY}", f"--@marcelocantos:registry={REGISTRY}"]


confirmed = set()


def confirm_npm(options, cwd, resolves):
    """Refuse unless the installed npm resolves `options`, run in `cwd`, to
    the configuration written here and to nothing else.

    npm lists each place it took settings from. Only its own built-in file,
    the user configuration named in `options`, and the arguments may appear;
    a project, global or environment layer means npm found configuration
    that was not written here. Then the settings that decide where a request
    goes are compared, whichever layer set them.
    """
    key = (tuple(options), str(cwd), json.dumps(resolves, sort_keys=True))
    if key in confirmed:
        return
    # npm masks parts of a path that look like secrets (a UUID, say) when it
    # prints it, so compare the end of the path, which this script named:
    # the temporary directory's own random name onwards.
    userconfig = Path(options[options.index("--userconfig") + 1])
    ours = "/" + "/".join(userconfig.parts[-3:])
    listed = run(["npm", "config", "list"] + options, cwd, capture=True)
    layers = re.findall(r'^; "([^"]+)" config from (.*)$', listed.stdout, re.MULTILINE)
    if listed.returncode != 0 or ("cli", "command line options") not in layers:
        sys.stderr.write(listed.stderr)
        raise Refused(f"npm would not say what configuration it reads in {cwd}")
    for layer, source in layers:
        if layer not in ("builtin", "user", "cli") or (layer == "user" and not source.endswith(ours)):
            raise Refused(f"npm would read {layer} configuration from {source}, "
                          f"which this script did not write")
    if "user" not in dict(layers):
        raise Refused(f"npm did not read the configuration written for it in {cwd}")
    # npm lists the proxy variables it finds in its environment under this
    # heading; they are not settings, so the comparison below would miss them.
    if "; environment-related config" in listed.stdout:
        raise Refused("npm was started with proxy variables in its environment")
    values = run(["npm", "config", "list", "--json"] + options, cwd, capture=True)
    try:
        resolved = json.loads(values.stdout) if values.returncode == 0 else None
    except ValueError:
        resolved = None
    if not isinstance(resolved, dict):
        sys.stderr.write(values.stderr)
        raise Refused(f"npm would not say what its settings are in {cwd}")
    for name, wanted in resolves.items():
        # npm leaves a setting out of this answer when its value looks like
        # a secret (a proxy URL with a password, say). Absent is not unset.
        if name not in resolved:
            raise Refused(f"npm did not report {name}, so it cannot be confirmed as {wanted!r}")
        if resolved[name] != wanted:
            raise Refused(f"npm resolves {name} to {resolved[name]!r}, not {wanted!r}")
    confirmed.add(key)


def npm(command, options, cwd, resolves=NPM_RESOLVES, **how):
    """Run an npm command that uses the network, once npm has confirmed
    what `options` mean where it will run."""
    confirm_npm(options, cwd, resolves)
    return run(["npm"] + command + options, cwd, **how)


def registry_has(version, work):
    """True if the registry lists NAME@version, False if it says it does not.

    Anything else (no network, an unexpected answer) is an error: guessing
    either way would skip a release or publish over one.
    """
    home, settings = npm_settings(work)
    # An empty cache each time, so the answer comes from the registry and
    # not from what an earlier call was told.
    cache = work / "view-cache"
    shutil.rmtree(cache, ignore_errors=True)
    result = npm(["view", f"{NAME}@{version}", "version"],
                 ["--cache", str(cache)] + settings, home, capture=True)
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
    # As git reads it: a URL, or host:path with no slash before the colon,
    # is remote. Anything else is a path, which git takes relative to the
    # checkout; the fetch below runs somewhere else.
    if "://" not in url and not re.match(r"[^/]+:", url):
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


def check_publish_config(package, where):
    """npm applies a package's publishConfig to its publish, over everything
    but the arguments, and confirm_npm cannot see it. Only `access` may be
    set there; the arguments fix that one."""
    if "publishConfig" not in package:
        return
    config = package["publishConfig"]
    if not isinstance(config, dict):
        raise Refused(f"publishConfig in {where} is {json.dumps(config)}; "
                      f"it must be absent or set only access")
    unpinned = set(config) - {"access"}
    if unpinned:
        raise Refused(f"publishConfig in {where} sets " + ", ".join(sorted(unpinned))
                      + "; only access is allowed, and the arguments fix that")


def check_versions(src, version, where):
    """The checkout's version strings are all `version`, and its package
    does not configure its own publish."""
    package = json.loads((src / "web" / "package.json").read_text())
    if package.get("name") != NAME:
        raise Refused(f"web/package.json in {where} is named "
                      f"{package.get('name')!r}, not {NAME}")
    if package.get("version") != version:
        raise Refused(f"web/package.json in {where} is version "
                      f"{package.get('version')}, not {version}")
    check_publish_config(package, f"web/package.json in {where}")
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
    # web/ is the project here, so an .npmrc in the tagged web/ would be
    # read; confirm_npm refuses one.
    settings = npm_settings(work)[1]
    if npm(["ci"], ["--ignore-scripts", "--no-audit", "--no-fund"] + settings,
           web).returncode != 0:
        raise Refused("npm ci failed")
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
    # Checked in the tag already; this is the file npm will be handed.
    check_publish_config(packed_json, "the tarball's package.json")
    return tarballs[0]


def publish(tarball, version, work):
    home, settings = npm_settings(work, with_token=True)
    # A cache of its own, so the command that holds the token reads and
    # writes nothing under ~/.npm.
    options = PUBLISH_FLAGS + ["--cache", str(work / "publish-cache")] + settings
    resolves = {**NPM_RESOLVES, **PUBLISH_RESOLVES}
    # Before the token is read: is npm going to do what was written here?
    confirm_npm(options, home, resolves)
    secret = run(["security", "find-generic-password", "-a", KEYCHAIN_ACCOUNT,
                  "-s", KEYCHAIN_SERVICE, "-w"], cwd=ROOT, capture=True)
    token = secret.stdout.strip()
    if secret.returncode != 0 or not token:
        raise Refused(f"could not read keychain item {KEYCHAIN_SERVICE}")
    print(f"npm: publishing {NAME}@{version}")
    # PUBLISH_FLAGS are stated because a default taken from anywhere else
    # could turn this into a publish of nothing, or under another tag.
    result = npm(["publish", str(tarball)], options, home, resolves=resolves,
                 extra_env={"NPM_TOKEN": token})
    if result.returncode != 0:
        raise Refused(f"npm publish exited {result.returncode}")
    # Success is the registry listing the version, not npm's exit status.
    for attempt in range(READ_BACK_ATTEMPTS):
        if attempt:
            time.sleep(READ_BACK_INTERVAL_SECONDS)
        if registry_has(version, work):
            print(f"npm: published {NAME}@{version}")
            return
    raise Refused(
        f"npm publish exited 0, but after "
        f"{(READ_BACK_ATTEMPTS - 1) * READ_BACK_INTERVAL_SECONDS} seconds the "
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
        work = Path(tmp).resolve()
        # From here on the tools' temporary directory is one made by this
        # run, empty and private, whatever TMPDIR named.
        (work / "tmp").mkdir()
        os.environ["TMPDIR"] = str(work / "tmp")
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


def on_sigterm(signum, frame):
    raise SystemExit(143)  # unwinds through TemporaryDirectory's cleanup


def cli(argv):
    allowed = {name: os.environ[name] for name in ALLOWED_ENV if name in os.environ}
    os.environ.clear()
    os.environ.update(allowed)
    # Keep this script's lines in order with the tools' when output is a file.
    sys.stdout.reconfigure(line_buffering=True)
    signal.signal(signal.SIGTERM, on_sigterm)
    try:
        main(argv)
    except Refused as refusal:
        print(f"npm publish: {refusal}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    cli(sys.argv[1:])
