#!/usr/bin/env python3
# Copyright 2026 The sqlpipe Authors
# SPDX-License-Identifier: Apache-2.0
"""Stand-ins for npm, cv, node, security and sleep in test_publish_npm.py.

A shell wrapper named after the tool writes the environment it was given
to a file, then runs this as: fake_tool.py <env file> <tool> <args...>.
Every call is appended to state/calls.jsonl with that environment, so a
test can assert what each tool was and was not handed. Behaviour is chosen
by files in state/, because the publisher's environment is scrubbed and
could not carry a switch.

npm's registry is the file state/published, one version per line. With
state/real-build present, everything except `npm view` and `npm publish`
is passed to the real tool.
"""
import json
import os
import shutil
import sys
import tarfile
from pathlib import Path

TOKEN = "npm_CANARY0123456789TOKEN"
NPM_REGISTRY = "https://registry.npmjs.org/"

def finish(status=0):
    with open(state / "calls.jsonl", "a") as log:
        log.write(json.dumps(call) + "\n")
    sys.exit(status)


def real(name):
    """Run the real tool, found on PATH after the directory of fakes."""
    fakes = state.parent / "bin"
    rest = os.pathsep.join(p for p in os.environ["PATH"].split(os.pathsep)
                           if Path(p).resolve() != fakes)
    path = shutil.which(name, path=rest)
    if path is None:
        sys.exit(f"fake {name}: the real {name} is not on PATH")
    with open(state / "calls.jsonl", "a") as log:
        log.write(json.dumps(call) + "\n")
    os.execv(path, [path] + args)


def option(name):
    """The value of --name from the arguments, as `--name v` or `--name=v`."""
    for i, arg in enumerate(args):
        if arg == f"--{name}" and i + 1 < len(args):
            return args[i + 1]
        if arg.startswith(f"--{name}="):
            return arg.split("=", 1)[1]
    return None


def setting(name):
    """An npm setting as npm resolves it: arguments, environment, then the
    project, user and global npmrc files."""
    from_args = option(name)
    if from_args is not None:
        return from_args
    for key, value in given_env.items():
        if key.lower() == f"npm_config_{name}".lower().replace("-", "_"):
            return value
    here = Path.cwd()
    project = next((d for d in [here, *here.parents]
                    if (d / "package.json").exists() or (d / "node_modules").exists()), here)
    for which in ("project", "userconfig", "globalconfig"):
        file = str(project / ".npmrc") if which == "project" else option(which) or next(
            (v for k, v in given_env.items() if k.lower() == f"npm_config_{which}"), None)
        if which == "userconfig" and file is None:
            file = str(Path(given_env.get("HOME", "/nonexistent")) / ".npmrc")
        if file and Path(file).is_file():
            for line in Path(file).read_text().splitlines():
                if line.startswith(f"{name}="):
                    return line.split("=", 1)[1]
    return None


def npm_pack_dir(web, destination):
    """What `npm pack` makes of web/ for this package's `files` list."""
    package = json.loads((web / "package.json").read_text())
    tarball = destination / f"marcelocantos-sqlpipe-{package['version']}.tgz"
    with tarfile.open(tarball, "w:gz") as archive:
        for name in ("package.json", "LICENSE", "NOTICE"):
            if (web / name).exists():
                archive.add(web / name, f"package/{name}")
        for path in sorted((web / "dist").rglob("*")):
            relative = path.relative_to(web)
            if path.is_file() and relative.parts[1] != "test":
                archive.add(path, f"package/{relative}")
    return tarball


def npm():
    command = args[0] if args else ""
    userconfig = option("userconfig")
    call["userconfig"] = (Path(userconfig).read_text()
                          if userconfig and Path(userconfig).is_file() else None)
    if command == "view":
        version = args[1].rsplit("@", 1)[1]
        published = (state / "published").read_text().split()
        if (state / "registry-down").exists():
            sys.stderr.write("npm error code ENOTFOUND\n")
            finish(1)
        if version in published:
            print(version)
            finish(0)
        sys.stderr.write(f"npm error code E404\nnpm error 404 No match found for version {version}\n")
        finish(1)
    if command == "publish":
        target = next((a for a in args[1:] if a.endswith(".tgz")), None)
        if target is None:  # publishing the directory npm was run in
            target = str(npm_pack_dir(Path.cwd(), state))
        with tarfile.open(target) as archive:
            package = json.load(archive.extractfile("package/package.json"))
            call["shipped_files"] = sorted(archive.getnames())
        call["shipped_package"] = package
        call["sends_token_to"] = (setting("@marcelocantos:registry")
                                  or setting("registry") or NPM_REGISTRY)
        dry_run = (setting("dry-run") or "false").lower() in ("true", "1", "")
        if not dry_run and not (state / "publish-does-nothing").exists():
            with open(state / "published", "a") as registry:
                registry.write(package["version"] + "\n")
        finish(0)
    if (state / "real-build").exists():
        real("npm")
    if command == "ci":
        tsc = Path("node_modules/.bin/tsc")
        tsc.parent.mkdir(parents=True)
        tsc.write_text("#!/bin/sh\nmkdir -p dist\n: > dist/index.js\n: > dist/index.d.ts\n")
        tsc.chmod(0o755)
    elif command == "pack":
        print(npm_pack_dir(Path.cwd(), Path(option("pack-destination"))).name)
    elif command == "install":
        target = Path("node_modules/@marcelocantos/sqlpipe")
        target.mkdir(parents=True)
        with tarfile.open(args[-1]) as archive:
            for member in archive.getmembers():
                data = archive.extractfile(member).read()
                out = target / Path(member.name).relative_to("package")
                out.parent.mkdir(parents=True, exist_ok=True)
                out.write_bytes(data)
    finish(0)


if __name__ == "__main__":
    env_file, tool, args = Path(sys.argv[1]), sys.argv[2], sys.argv[3:]
    state = env_file.parent.resolve()
    given_env = dict(line.split("=", 1) for line in env_file.read_text().splitlines() if "=" in line)
    env_file.unlink()
    call = {"tool": tool, "argv": args, "cwd": os.getcwd(), "env": given_env}
    if tool == "npm":
        npm()
    if tool == "security":
        if (state / "no-keychain-item").exists():
            finish(44)
        if "-w" in args:
            print(TOKEN)
        finish(0)
    if tool == "sleep":
        finish(0)
    if (state / "real-build").exists() or (tool == "node" and args[:1] == ["-e"]):
        real(tool)
    if tool == "cv":
        for name in ("build/wasm/sqlpipe.js", "web/dist/sqlpipe.mjs", "web/dist/sqlpipe.wasm"):
            Path(name).parent.mkdir(parents=True, exist_ok=True)
            Path(name).write_text("built by the fake cv\n")
    if tool == "node":
        print("hello" if args[-1:] == ["quickstart.mjs"] else "ok")
    finish(0)
