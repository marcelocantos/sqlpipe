#!/usr/bin/env python3
# Copyright 2026 The sqlpipe Authors
# SPDX-License-Identifier: Apache-2.0
"""Print a TLC counterexample from a log as the action taken and the
variables it changed, one block per state. Usage: trace.py LOG [VAR ...]"""
import re
import sys


def main():
    text = open(sys.argv[1]).read()
    wanted = set(sys.argv[2:])
    start = text.find("Error:")
    if start < 0:
        print("no counterexample in", sys.argv[1])
        return 1
    print(text[start:text.find("\n", text.find("\n", start) + 1)])
    parts = re.split(r"\nState (\d+): ", text[start:])
    previous = {}
    for k in range(1, len(parts) - 1, 2):
        body = parts[k + 1]
        head = body.split("\n", 1)[0]
        values, key = {}, None
        for line in body.split("\n")[1:]:
            found = re.match(r"/\\ (\w+) = (.*)", line)
            if found:
                key = found.group(1)
                values[key] = found.group(2)
            elif key and line.startswith("   "):
                values[key] += " " + line.strip()
            elif line.strip() == "" or line.startswith("State") or "Back to state" in line:
                key = None
        action = re.sub(r" line \d+, col \d+ to line \d+, col \d+ of module \w+", "", head)
        print(f"{parts[k]:>3} {action}")
        for name, value in values.items():
            if previous.get(name) != value and (not wanted or name in wanted):
                print(f"      {name} = {re.sub(' +', ' ', value)[:400]}")
        previous = values
    tail = text[text.rfind("State"):]
    if "Back to state" in text:
        print(text[text.find("Back to state"):].split("\n")[0])
    return 0


if __name__ == "__main__":
    sys.exit(main())
