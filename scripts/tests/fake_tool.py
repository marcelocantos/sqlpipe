#!/usr/bin/env python3
# Copyright 2026 The sqlpipe Authors
# SPDX-License-Identifier: Apache-2.0
"""Stand-ins for npm, cv, node and security in test_publish_npm.py.

A shell wrapper named after the tool writes the environment it was given
to a file, then runs this as: fake_tool.py <env file> <tool> <args...>.
Every call is appended to state/calls.jsonl with that environment, so a
test can assert what each tool was and was not handed. Behaviour is chosen
by files in state/, because the publisher's environment is scrubbed and
could not carry a switch.

What is stood in is the registry and the build, never npm's configuration.
A stand-in that modelled how npm finds its settings once hid a real hole
(a workspace root above the temporary directory), so there is no model:

- `npm config ...` goes to the real npm, which is what the publisher asks
  before it trusts its own arguments.
- Every other npm call records `resolved`: what the installed npm's own
  configuration loader makes of that call's arguments, directory and
  environment (RESOLVE below). Tests assert on that.

npm's registry is the file state/published, one version per line, and a
publish lands there only if npm resolved it to the real registry and not
to a dry run. With state/real-build present, everything except `npm view`,
`npm publish` and the keychain is passed to the real tool.
"""
import json
import os
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

TOKEN = "npm_CANARY0123456789TOKEN"
NPM_REGISTRY = "https://registry.npmjs.org/"
# Run by the real node: load npm's configuration as npm would for these
# arguments, here, and print where each setting came from.
RESOLVE = """
const [root, ...args] = process.argv.slice(2)
const Config = require(root + '/node_modules/@npmcli/config')
const { definitions, flatten, shorthands, nerfDarts } =
  require(root + '/node_modules/@npmcli/config/lib/definitions')
const config = new Config({ npmPath: root, definitions, flatten, shorthands, nerfDarts,
  argv: [process.execPath, 'npm', ...args], warn: false })
config.load().then(() => {
  const layers = {}
  for (const [layer, { source, data }] of config.data) {
    if (layer !== 'default' && Object.keys(data).length) layers[layer] = source
  }
  const keys = ['registry', '@marcelocantos:registry', 'proxy', 'https-proxy', 'strict-ssl',
    'ca', 'cafile', 'dry-run', 'tag', 'access', 'ignore-scripts', 'workspaces',
    'update-notifier', 'userconfig', 'globalconfig']
  const values = Object.fromEntries(keys.map(k => [k, config.get(k) ?? null]))
  console.log(JSON.stringify({ localPrefix: config.localPrefix, layers, values }))
}).catch(e => { console.log(JSON.stringify({ error: String(e) })) })
"""


def finish(status=0):
    with open(state / "calls.jsonl", "a") as log:
        log.write(json.dumps(call) + "\n")
    sys.exit(status)


def real_path():
    """PATH without the directory of stand-ins."""
    fakes = state.parent / "bin"
    return os.pathsep.join(p for p in os.environ["PATH"].split(os.pathsep)
                           if Path(p).resolve() != fakes)


def real(name):
    """Run the real tool, found on PATH after the directory of stand-ins."""
    path = shutil.which(name, path=real_path())
    if path is None:
        sys.exit(f"fake {name}: the real {name} is not on PATH")
    with open(state / "calls.jsonl", "a") as log:
        log.write(json.dumps(call) + "\n")
    if name == "npm":  # npm starts node by name; it must get the real one
        os.environ["PATH"] = real_path()
    os.execv(path, [path] + args)


def option(name):
    """The value of --name from the arguments, as `--name v` or `--name=v`."""
    for i, arg in enumerate(args):
        if arg == f"--{name}" and i + 1 < len(args):
            return args[i + 1]
        if arg.startswith(f"--{name}="):
            return arg.split("=", 1)[1]
    return None


def resolved_by_npm():
    """This call's configuration, as the installed npm's loader resolves it
    from the arguments, directory and environment the call was given."""
    npm_bin, node_bin = (shutil.which(name, path=real_path()) for name in ("npm", "node"))
    if npm_bin is None or node_bin is None:
        return {"error": "the real npm and node are not on PATH"}
    script = state / "resolve.js"
    script.write_text(RESOLVE)
    root = Path(npm_bin).resolve().parents[1]
    result = subprocess.run([node_bin, str(script), str(root)] + args, text=True,
                            env={**given_env, "PATH": real_path()},
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        return json.loads(result.stdout)
    except ValueError:
        return {"error": f"node exited {result.returncode}: {result.stderr.strip()}"}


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
    if command == "config":
        real("npm")
    userconfig = option("userconfig")
    call["userconfig"] = (Path(userconfig).read_text()
                          if userconfig and Path(userconfig).is_file() else None)
    call["resolved"] = resolved_by_npm()
    values = call["resolved"].get("values", {})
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
        goes_to = values.get("@marcelocantos:registry") or values.get("registry")
        lands = (goes_to == NPM_REGISTRY and values.get("dry-run") is False
                 and not (state / "publish-does-nothing").exists())
        if lands:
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
    if (state / "real-build").exists() or (tool == "node" and args[:1] == ["-e"]):
        real(tool)
    if tool == "cv":
        for name in ("build/wasm/sqlpipe.js", "web/dist/sqlpipe.mjs", "web/dist/sqlpipe.wasm"):
            Path(name).parent.mkdir(parents=True, exist_ok=True)
            Path(name).write_text("built by the fake cv\n")
    if tool == "node":
        print("hello" if args[-1:] == ["quickstart.mjs"] else "ok")
    finish(0)
