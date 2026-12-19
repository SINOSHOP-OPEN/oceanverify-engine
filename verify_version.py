# -*- coding: utf-8 -*-
"""OVE-06 (V1.2.4): single source of truth for the release version.

Checks that the package version, README headline, CHANGELOG top entry and
run-manifest schema version all agree with the VERSION file. The verification
RECORD schema version is intentionally decoupled (record-format compatibility,
not package release) and is reported separately, not forced to match.
Exit 0 = consistent, exit 2 = mismatch (BLOCKED).
"""
import re
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent
VERSION = (BASE / "VERSION").read_text(encoding="utf-8").strip()
results = []


def ck(name, ok, info=""):
    results.append((name, bool(ok), info))


def main():
    pyproject = (BASE / "pyproject.toml").read_text(encoding="utf-8")
    m = re.search(r'^version\s*=\s*"([^"]+)"', pyproject, re.M)
    ck("pyproject version == VERSION", bool(m and m.group(1) == VERSION),
       m.group(1) if m else "MISSING")

    readme = (BASE / "README.md").read_text(encoding="utf-8")
    ck("README declares V" + VERSION, ("V" + VERSION) in readme)

    changelog = (BASE / "standards/CHANGELOG.md").read_text(encoding="utf-8")
    top = re.search(r"^##\s+(\d+\.\d+\.\d+)", changelog, re.M)
    ck("CHANGELOG top entry == VERSION", bool(top and top.group(1) == VERSION),
       top.group(1) if top else "MISSING")

    engine = (BASE / "oceanverify/engine.py").read_text(encoding="utf-8")
    ck("run-manifest schema_version == VERSION",
       ('"schema_version": "' + VERSION + '"') in engine)

    # Record-format schema is decoupled; report it, do not force equality.
    rec_schema = (BASE / "schemas/verification.schema.json").read_text(encoding="utf-8")
    rm = re.search(r'"schema_version"\s*:\s*\{[^}]*?"const"\s*:\s*"([^"]+)"', rec_schema, re.S) \
         or re.search(r'"schema_version"\s*:\s*"([^"]+)"', rec_schema)
    print("RECORD_SCHEMA_VERSION=", rm.group(1) if rm else "UNKNOWN",
          "(decoupled from package release)")

    passed = sum(1 for _, ok, _ in results if ok)
    print("VERSION=", VERSION, "PASS=%d/%d" % (passed, len(results)))
    for name, ok, info in results:
        if not ok:
            print("  FAIL:", name, info)
    return 0 if passed == len(results) else 2


if __name__ == "__main__":
    sys.exit(main())
