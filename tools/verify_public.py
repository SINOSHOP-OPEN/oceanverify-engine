# -*- coding: utf-8 -*-
"""Single public verification entry point for external engineers.

Runs the complete method-layer check set and prints one concise summary. It
never prints fixture text, private parameters or real engineering inputs.
"""
import os
import subprocess
import sys

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHECKS = [
    ("gate", None),
    ("contract", [sys.executable, "tools/contract_conformance.py", "--check-report"]),
    ("version", [sys.executable, "tools/verify_contract_version.py", "--offline"]),
    ("fixture-baseline", [sys.executable, "tools/verify_fixture_baseline.py"]),
    ("tool-integrity", [sys.executable, "tools/verify_tool_integrity.py"]),
    ("conformance", [sys.executable, "tools/verify_conformance.py"]),
    ("negative-tests", [sys.executable, "tools/contract_negative_tests.py"]),
]

if "--with-release" in sys.argv[1:]:
    CHECKS.append(("release-replay", [sys.executable, "tools/verify_release.py"]))


def gate_command():
    names = sorted(fn for fn in os.listdir(BASE)
                   if fn.startswith("gate_") and fn.endswith(".py"))
    if len(names) != 1:
        return None
    return [sys.executable, names[0]]


def main():
    rows = []
    for name, command in CHECKS:
        cmd = gate_command() if command is None else command
        if cmd is None:
            rows.append((name, "BLOCKED"))
            continue
        result = subprocess.run(cmd, cwd=BASE, capture_output=True, text=True)
        if result.returncode == 0:
            rows.append((name, "PASS"))
        elif result.returncode == 1:
            rows.append((name, "INDETERMINATE"))
        else:
            rows.append((name, "BLOCKED"))
    for name, status in rows:
        print("%-20s %s" % (name, status))
    if all(status == "PASS" for _, status in rows):
        print("PUBLIC_VERIFICATION=PASS")
        return 0
    print("PUBLIC_VERIFICATION=BLOCKED")
    return 2


if __name__ == "__main__":
    sys.exit(main())
