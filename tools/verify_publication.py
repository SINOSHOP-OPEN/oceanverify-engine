# -*- coding: utf-8 -*-
"""Single entry point for the five-layer publication gate (OVC-06).

Runs the render freshness check and the language layers in order. Layers that
depend on the network are reported but never turn an otherwise clean local
result into PASS unless they are MATCH. Exit 0 = all layers OK, 2 = blocked.
"""
import subprocess
import sys

CHECKS = [
    ("render", [sys.executable, "tools/render_readme.py", "--check", "--all"]),
    ("locale-L1L2", [sys.executable, "tools/verify_locale.py"]),
    ("structure-L3", [sys.executable, "tools/verify_translation.py"]),
    ("facts-L4", [sys.executable, "tools/verify_protected_facts.py"]),
    ("decision-structure", [sys.executable, "tools/verify_decision_structure.py"]),
]

if "--with-remote" in sys.argv[1:]:
    CHECKS.append(("remote-L5", [sys.executable, "tools/verify_remote_readme.py"]))


def main():
    rows = []
    for name, command in CHECKS:
        result = subprocess.run(command, capture_output=True, text=True)
        out = (result.stdout or "").strip()
        last = out.splitlines()[-1] if out else ""
        if result.returncode == 0:
            rows.append((name, "OK", last))
        else:
            rows.append((name, "BLOCKED", last))
    for name, status, last in rows:
        print("%-20s %-8s %s" % (name, status, last))
    if all(status == "OK" for _, status, _ in rows):
        print("PUBLICATION_GATE=PASS")
        return 0
    print("PUBLICATION_GATE=BLOCKED")
    return 2


if __name__ == "__main__":
    sys.exit(main())
