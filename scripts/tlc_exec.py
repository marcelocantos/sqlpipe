#!/usr/bin/env python3
# Copyright 2026 The sqlpipe Authors
# SPDX-License-Identifier: Apache-2.0
"""Run the TLC checks that scripts/run-tlc.sh declares, reusing a pass when
nothing TLC reads has changed.

Not run by hand: scripts/run-tlc.sh writes the plan (one check per record)
and calls this. See the header of that script for what a check is.

What a result depends on, and so what its key is made of
---------------------------------------------------------
TLC is run in a scratch directory that holds only the files hashed into the
key, so it cannot read anything the key does not cover:

  * the modules TLC reads: the main module and every module reachable from
    it through EXTENDS and INSTANCE that exists in formal/ (for a mutant, as
    mutated: the bytes TLC gets), and the configuration file. Nothing else
    in formal/ is in the key, so a change to Notify.tla re-runs only what
    reads Notify.tla. A module the scan misses is not in the scratch
    directory, and TLC then fails with "cannot find module": a loud
    failure, never a stale pass. The standard modules (Naturals, TLC, ...)
    come from the jar;
  * the sha256 of tla2tools.jar, `java -version`, the platform, and the
    JAVA_TOOL_OPTIONS family of environment variables;
  * the flags that can change a verdict (-deadlock, the module and the
    configuration). The flags that cannot are not in the key: the worker
    count, the heap size and the GC (a pass explored every reachable state
    whichever way it was scheduled; a heap too small is an
    OutOfMemoryError, a failure, never a pass);
  * this file, byte for byte (the command line, the checks of a log, the
    scan): any change to the machinery re-runs everything;
  * the check's own declaration in scripts/run-tlc.sh: its kind, name,
    configuration, model, verdict text and edits. Another check's
    declaration is not in the key.

A model that reads a file at run time (IOUtils, CSV, JSON, IOEnv, ...)
would have an input the key cannot see, so such a module is refused.

Only a completed pass (or a mutant that failed with its verdict) is kept. A
failure, a crash, a timeout and an interrupted run leave nothing behind.
Reuse is declared in the output with the time and commit of the run it
reuses. SQLPIPE_GATE_FORCE=1 (or --force) runs everything.
"""
import argparse
import datetime
import hashlib
import json
import os
import platform
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import zipfile

SCHEMA = 1
PASSED = "Model checking completed. No error has been found"
# TLA+ operators that read the world at model-checking time. The key cannot
# cover what they read, so a model that uses one is not reusable.
READS_THE_WORLD = re.compile(
    r"\b(IOUtils|IOEnv|IOExec|CSVRead|CSVWrite|JsonDeserialize|ndJsonDeserialize|"
    r"JsonSerialize|ndJsonSerialize|Deserialize|Serialize)\b|\bTLCGet\(\s*\"(?:config|spec)\"")
VERDICT_SEP = "\x1f"  # a mutant may name several verdicts, any of which will do
JAVA_ENV = ("JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS", "JAVA_HOME")


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def now_iso():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def die(msg):
    print(f"error: {msg}", file=sys.stderr)
    sys.exit(1)


class Unit:
    def __init__(self, kind, name, config, model, verdict, hint, flags, maxw, edits, extras):
        self.kind, self.name, self.config, self.model = kind, name, config, model
        self.verdict, self.hint, self.edits = verdict, hint, edits
        self.flags, self.maxw = flags, maxw
        self.extras = extras  # module or file name -> path of a file made for this run
        self.files = {}      # name -> bytes TLC will read, mutated for a mutant
        self.key = None
        self.est = None      # estimated core-seconds, from the last run
        self.workers = 1
        self.heap = "1g"


def read_plan(path):
    with open(path, "rb") as f:
        fields = f.read().split(b"\0")
    if fields and fields[-1] == b"":
        fields.pop()
    fields = [x.decode() for x in fields]
    units, i = [], 0
    while i < len(fields):
        kind, name, config, model, verdict, hint, flags, maxw, n, nx = fields[i:i + 10]
        n, nx = int(n), int(nx)
        raw = fields[i + 10:i + 10 + 3 * n + 2 * nx]
        if len(raw) != 3 * n + 2 * nx:
            die("truncated plan")
        edits = [tuple(raw[j:j + 3]) for j in range(0, 3 * n, 3)]
        extras = {raw[j]: raw[j + 1] for j in range(3 * n, len(raw), 2)}
        units.append(Unit(kind, name, config, model, verdict, hint, flags.split(), int(maxw), edits, extras))
        i += 10 + 3 * n + 2 * nx
    names = [u.name for u in units]
    dup = {x for x in names if names.count(x) > 1}
    if dup:
        die(f"check declared twice: {sorted(dup)}")
    return units


def scan_closure(formal, main, standard, extras):
    """Names of the user modules (files in formal/) TLC reads for `main`."""
    seen, stack = {}, [main]
    while stack:
        m = stack.pop()
        path = extras.get(m + ".tla") or os.path.join(formal, m + ".tla")
        if m in seen or m in standard and not os.path.exists(path):
            continue
        if not os.path.exists(path):
            die(f"module {m} is neither in formal/, nor made for this run, nor a standard module")
        with open(path, "rb") as f:
            seen[m] = f.read()
        text = seen[m].decode()
        refs = []
        for mt in re.finditer(r"\bEXTENDS\s+([A-Za-z0-9_]+(?:\s*,\s*[A-Za-z0-9_]+)*)", text):
            refs += re.split(r"\s*,\s*", mt.group(1))
        refs += re.findall(r"\bINSTANCE\s+([A-Za-z0-9_]+)", text)
        stack += refs
    return seen


def apply_edits(unit, files):
    for module, frm, to in unit.edits:
        name = module + ".tla"
        if name not in files:
            die(f"mutant {unit.name}: {module}.tla is not read by {unit.model}")
        text = files[name].decode()
        if frm not in text:
            die(f"mutant {unit.name}: site not found in {module}.tla: {frm}")
        # The awk this replaces rewrote every occurrence, line by line.
        files[name] = "".join(
            line.replace(frm, to) for line in text.splitlines(keepends=True)).encode()


def command_output(argv):
    r = subprocess.run(argv, capture_output=True, text=True)
    return (r.stdout + r.stderr).strip()


def main():
    # One line at a time, so a gate that waits on a long check says what it
    # is waiting for (python3 -I ignores PYTHONUNBUFFERED).
    sys.stdout.reconfigure(line_buffering=True)
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", required=True)
    ap.add_argument("--workers", type=int, required=True)
    ap.add_argument("--rule", required=True)
    ap.add_argument("--plan", required=True)
    ap.add_argument("--logs", required=True)
    ap.add_argument("--cache", default=os.environ.get("SQLPIPE_TLC_CACHE"))
    ap.add_argument("--summary", required=True)
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--dry-run", action="store_true",
                    help="say which checks would run and which be reused, and stop")
    ap.add_argument("--dump-mutants", help="write each mutant's files under DIR and stop")
    args = ap.parse_args()
    root, formal = args.root, os.path.join(args.root, "formal")
    if not args.cache:
        # Shared by every worktree of this repository: a result is keyed by
        # what it read, not by where it ran.
        common_dir = command_output(["git", "-C", root, "rev-parse", "--path-format=absolute",
                                     "--git-common-dir"])
        args.cache = os.path.join(common_dir, "gate-cache", "tlc")
    jar = os.path.join(formal, "tla2tools.jar")
    force = args.force or os.environ.get("SQLPIPE_GATE_FORCE", "") not in ("", "0")
    budget = max(1, args.workers)

    units = read_plan(args.plan)
    with zipfile.ZipFile(jar) as z:
        standard = {os.path.basename(n)[:-4] for n in z.namelist()
                    if n.startswith("tla2sany/StandardModules/") and n.endswith(".tla")}
    with open(jar, "rb") as f:
        jar_sha = sha256(f.read())
    with open(__file__, "rb") as f:
        runner_sha = sha256(f.read())
    env = {k: os.environ.get(k, "") for k in JAVA_ENV}
    common = {
        "schema": SCHEMA, "runner": runner_sha, "jar": jar_sha,
        "java": command_output(["java", "-version"]),
        "platform": platform.platform() + " " + platform.machine(),
        "java_env": env,
    }
    commit = command_output(["git", "-C", root, "rev-parse", "--short", "HEAD"])
    if command_output(["git", "-C", root, "status", "--porcelain", "--", "formal", "scripts"]):
        commit += "+uncommitted"

    # Work out, for each check, the bytes TLC would read, and its key.
    for u in units:
        mods = scan_closure(formal, u.model, standard, u.extras)
        u.files = {m + ".tla": b for m, b in mods.items()}
        cfg = u.extras.get(u.config + ".cfg") or os.path.join(formal, u.config + ".cfg")
        if not os.path.exists(cfg):
            die(f"{u.name}: {u.config}.cfg does not exist")
        with open(cfg, "rb") as f:
            u.files[u.config + ".cfg"] = f.read()
        apply_edits(u, u.files)
        for fname, data in u.files.items():
            if fname.endswith(".tla") and READS_THE_WORLD.search(data.decode()):
                die(f"{u.name}: {fname} reads the world at model-checking time; "
                    "its result cannot be keyed")
        decl = {"kind": u.kind, "name": u.name, "config": u.config, "model": u.model,
                "verdict": u.verdict, "edits": u.edits,
                "flags": u.flags}
        inputs = {n: sha256(b) for n, b in sorted(u.files.items())}
        u.key = sha256(json.dumps({**common, "unit": decl, "inputs": inputs},
                                  sort_keys=True).encode())
        u.inputs = inputs

    if args.dump_mutants:
        for u in units:
            if u.kind == "mutant":
                d = os.path.join(args.dump_mutants, u.name)
                os.makedirs(d, exist_ok=True)
                for fname, data in u.files.items():
                    with open(os.path.join(d, fname), "wb") as f:
                        f.write(data)
        return

    os.makedirs(os.path.join(args.cache, "results"), exist_ok=True)
    os.makedirs(os.path.join(args.cache, "times"), exist_ok=True)

    def record_path(u):
        return os.path.join(args.cache, "results", u.key + ".json")

    def times_path(u):
        return os.path.join(args.cache, "times", u.name)

    reused, todo = [], []
    for u in units:
        rec = None
        if not force:
            try:
                with open(record_path(u)) as f:
                    rec = json.load(f)
                if not isinstance(rec, dict) or rec.get("key") != u.key or \
                        rec.get("schema") != SCHEMA or rec.get("outcome") not in ("passed", "caught") \
                        or not all(k in rec for k in ("completed_at", "commit", "detail", "duration_s")):
                    print(f"tlc: ignoring a malformed cache record for {u.name}", file=sys.stderr)
                    rec = None
            except FileNotFoundError:
                pass
            except (OSError, ValueError) as e:
                print(f"tlc: ignoring an unreadable cache record for {u.name}: {e}", file=sys.stderr)
        if rec:
            reused.append((u, rec))
        else:
            todo.append(u)
        try:
            with open(times_path(u)) as f:
                u.est = float(f.read().split()[0])
        except (OSError, ValueError, IndexError):
            u.est = 600.0 if u.kind == "pass" else 30.0  # unknown: assume it matters

    for u, rec in reused:
        what = "passed" if u.kind == "pass" else "failed as it must"
        print(f"tlc: {u.name} reused: {what} at {rec['completed_at']} "
              f"on {rec['commit']} ({rec['detail']}; {rec['duration_s']:.0f}s then)")

    if args.dry_run:
        for u in todo:
            print(f"tlc: would run {u.kind} {u.name}")
        print(f"tlc: dry run: {len(todo)} would run, {len(reused)} would be reused")
        return

    start = time.time()
    failed = None
    ran = []
    if todo:
        failed, ran = run_all(args, todo, budget, jar, common, commit, record_path, times_path)
    elapsed = time.time() - start

    if failed:
        sys.exit(1)

    passes = [u for u in units if u.kind == "pass"]
    mutants = [u for u in units if u.kind == "mutant"]
    reused_names = {u.name for u, _ in reused}
    oldest = min((r["completed_at"] for _, r in reused), default="-")
    line = (f"tlc: {len(passes)} configurations passed; {len(mutants)} mutants failed as they must "
            f"({len(ran)} run in {elapsed:.0f}s, {len(reused)} reused"
            f"{', oldest from ' + oldest if reused else ''}"
            f"{'; forced' if force else ''})")
    print(line)
    saved = sum(r["duration_s"] for _, r in reused)
    if reused:
        print(f"tlc: reuse skipped about {saved:.0f}s of the runs it replaced")
    with open(args.summary, "w") as f:
        f.write(f"rule={args.rule} ran={len(ran)} reused={len(reused)} forced={int(force)} "
                f"oldest={oldest} elapsed={elapsed:.0f}s\n")
        for u in units:
            f.write(f"{'reused' if u.name in reused_names else 'ran'} {u.kind} {u.name} {u.key[:12]}\n")


HEARTBEAT = 120  # seconds between lines naming what is still running
HEAVY = 120.0  # core-seconds at or above which a check is run alone, on every worker


def is_heavy(u, budget):
    return budget > 1 and u.maxw != 1 and u.est >= HEAVY


def plan_workers(u, budget):
    """Workers and heap for a check, from what it cost last time.

    Measured: TLC's workers scale almost linearly here (one worker
    145 core-seconds, eight about 176) and the heavy configurations keep
    eight cores 98% busy, so running them side by side gains nothing over
    running them one after another on all the workers. What parallelism buys
    is the many small checks: each is mostly JVM start-up, so they run one
    worker apiece, `budget` at a time, before the heavy ones. A heap sized to
    the work rather than the JVM's default of a quarter of the machine's
    memory, which a 281k-state model grew to 9 GB resident.
    """
    heap = os.environ.get("SQLPIPE_TLC_HEAP")
    if u.maxw == 1:
        # A recorded-run check: TLC parses tens of megabytes of recorded
        # behaviour into its spec, and ran out of memory at 2 GB and at 4 GB
        # (5 minutes of collection, then Java's error); 12 GB passes (12.3 GB
        # resident, 100 s), where the JVM's default would allow 27 GB.
        return 1, heap or "12g"
    if not is_heavy(u, budget):
        return 1, heap or "2g"
    return budget, heap or "4g"


def run_all(args, todo, budget, jar, common, commit, record_path, times_path):
    budget_for_hint = budget
    work = tempfile.mkdtemp(prefix="tlc-")
    children = {}  # pid -> Popen

    def cleanup(*_):
        for p in list(children.values()):
            try:
                p.kill()
            except OSError:
                pass
        shutil.rmtree(work, ignore_errors=True)

    def on_signal(sig, _frame):
        cleanup()
        os._exit(128 + sig)

    for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(s, on_signal)

    # Small checks first, in parallel (a mutant that stopped being caught
    # shows within seconds); then the heavy ones, cheapest first, each alone.
    queue = sorted(todo, key=lambda u: (is_heavy(u, budget), u.est if is_heavy(u, budget) else -u.est))
    free = budget
    last_beat = time.time()
    running = []  # (unit, Popen, started, workers)
    ran, failed = [], None

    def launch(u):
        nonlocal free
        w, heap = plan_workers(u, budget)
        u.workers = w
        d = os.path.join(work, u.name)
        os.makedirs(os.path.join(d, "tmp"))
        for fname, data in u.files.items():
            with open(os.path.join(d, fname), "wb") as f:
                f.write(data)
        log = open(os.path.join(args.logs, u.name + ".log"), "wb")
        # TLC unpacks the standard modules into java.io.tmpdir and deletes
        # them when it exits: two runs sharing one directory tear each
        # other's Naturals.tla down mid-parse. Each gets its own.
        argv = ["java", "-XX:+UseParallelGC", *([f"-Xmx{heap}"] if heap else []),
                f"-XX:ActiveProcessorCount={w}",
                f"-Djava.io.tmpdir={os.path.join(d, 'tmp')}",
                "-cp", jar, "tlc2.TLC", *u.flags, "-workers", str(w),
                "-metadir", os.path.join(d, "states"),
                "-config", u.config + ".cfg", u.model + ".tla"]
        p = subprocess.Popen(argv, cwd=d, stdout=log, stderr=subprocess.STDOUT)
        log.close()
        children[p.pid] = p
        free -= w
        running.append((u, p, time.time(), w))

    def judge(u, p, started, w):
        """None if the run is good, else why not."""
        log_path = os.path.join(args.logs, u.name + ".log")
        with open(log_path, errors="replace") as f:
            log = f.read()
        if p.returncode != 0 and u.kind == "pass":
            log += "\nTLC exited non-zero"
        if "OutOfMemoryError" in log or "Java ran out of memory" in log:
            return (f"{u.name} ran out of heap (cap {plan_workers(u, budget_for_hint)[1] }): "
                    "set SQLPIPE_TLC_HEAP=8g, or raise the default in scripts/tlc_exec.py"), log, None
        dur = time.time() - started
        if u.kind == "pass":
            if PASSED not in log:
                return f"TLC did not pass {u.name}", log, None
            m = re.findall(r"([\d,]+) distinct states found", log)
            detail = (m[-1] if m else "?") + " distinct states"
            print(f"tlc: {u.name} passed ({detail}, {dur:.0f}s, {w} workers)")
            return None, log, (detail, dur)
        if not any(v in log for v in u.verdict.split(VERDICT_SEP)):
            return (f'{u.name} did not produce "{u.verdict}": the run cannot go red'), log, None
        print(f"tlc: mutant {u.name} fails as it must ({u.verdict}; {dur:.0f}s)")
        return None, log, (u.verdict, dur)

    try:
        while (queue or running) and not failed:
            while queue and free >= plan_workers(queue[0], budget)[0]:
                launch(queue.pop(0))
            time.sleep(0.2)
            if time.time() - last_beat >= HEARTBEAT and running:
                last_beat = time.time()
                print("tlc: still running: " + ", ".join(
                    f"{u.name} ({time.time() - t0:.0f}s, {w}w)" for u, _, t0, w in running), flush=True)
            for item in list(running):
                u, p, started, w = item
                if p.poll() is None:
                    continue
                running.remove(item)
                del children[p.pid]
                free += w
                why, log, ok = judge(u, p, started, w)
                if why:
                    failed = (u, why, log)
                    break
                detail, dur = ok
                rec = {"schema": SCHEMA, "key": u.key, "unit": u.name, "kind": u.kind,
                       "outcome": "passed" if u.kind == "pass" else "caught",
                       "completed_at": now_iso(), "commit": commit, "duration_s": dur,
                       "workers": w, "detail": detail, "inputs": u.inputs}
                tmp = record_path(u) + f".{os.getpid()}.tmp"
                with open(tmp, "w") as f:
                    json.dump(rec, f, indent=1, sort_keys=True)
                os.replace(tmp, record_path(u))
                with open(times_path(u), "w") as f:
                    f.write(f"{dur * w:.1f} {dur:.1f} {w}\n")
                ran.append(u)
    finally:
        cleanup()
    if failed:
        u, why, log = failed
        sys.stderr.write("".join(l[:2000] + "\n" for l in log.splitlines()
                                 if not l.startswith(("Parsing file", "Semantic processing"))))
        print(f"error: {why}", file=sys.stderr)
        if u.hint:
            print(u.hint, file=sys.stderr)
        return failed, ran
    return None, ran


if __name__ == "__main__":
    main()
