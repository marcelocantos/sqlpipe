#!/usr/bin/env python3
# Copyright 2026 Marcelo Cantos
# SPDX-License-Identifier: Apache-2.0
"""Check T53/T54 projections. Run with uv; all raw output stays in scratch-root.

Set TLA2TOOLS_JAR if the tool jar is installed elsewhere. This runner checks
expected success/counterexamples, not merely TLC's process termination.
"""
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile


def main():
    source = Path(__file__).resolve().parent
    scratch = Path(subprocess.check_output(["scratch-root"], text=True).strip())
    output = Path(tempfile.mkdtemp(prefix="sqlpipe-restart-options-", dir=scratch))
    jar = Path(os.environ.get("TLA2TOOLS_JAR", "~/.local/lib/tla2tools.jar")).expanduser()
    print(f"Evidence: {output}", flush=True)
    passes = {
        "RestartRecovery-dirty-safe", "RestartRecovery-compare",
        "LinkSequences-namespaced", "LinkSequences-refuse",
        "DuplicatePolicy-ignore-RetryHarmless",
        "DuplicatePolicy-raise-NoSilentAlias",
        "DuplicatePolicy-digest-ignore-unknown-RetryHarmless",
        "DuplicatePolicy-digest-reject-unknown-NoSilentAlias",
        "EpochRecovery-safe",
    }
    records = []
    for module in ("RestartRecovery", "LinkSequences", "DuplicatePolicy", "EpochRecovery"):
        for config in sorted(source.glob(f"{module}-*.cfg")):
            command = ["java", "-XX:+UseParallelGC", "-Xmx512m", "-cp", str(jar),
                       "tlc2.TLC", "-workers", "1", "-seed", "1", "-fp", "0",
                       "-metadir", str(output / config.stem),
                       "-config", str(config), str(source / f"{module}.tla")]
            with (output / f"{config.stem}.log").open("w") as log:
                run = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT,
                                     cwd=output, timeout=1800, check=False)
            text = (output / f"{config.stem}.log").read_text()
            success = run.returncode == 0 and "No error has been found" in text
            counterexample = "Invariant " in text and "is violated" in text
            counterexample |= "Temporal properties were violated" in text
            expected = "pass" if config.stem in passes else "counterexample"
            correct = success if expected == "pass" else counterexample
            counts = re.findall(r"(\d+) states generated, (\d+) distinct states found", text)
            record = {"case": config.stem, "expected": expected,
                      "matched": correct, "exit": run.returncode,
                      "generated": int(counts[-1][0]) if counts else None,
                      "distinct": int(counts[-1][1]) if counts else None}
            records.append(record)
            print(json.dumps(record), flush=True)
    (output / "results.json").write_text(json.dumps(records, indent=2) + "\n")
    raise SystemExit(0 if all(record["matched"] for record in records) else 1)


if __name__ == "__main__":
    main()
