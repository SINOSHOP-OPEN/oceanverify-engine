# -*- coding: utf-8 -*-
"""Required-check coverage check (identical in every applying repository).

The manifest names the checks that must be present in the workflow for every
relevant change path. This tool verifies the workflow text contains each
command; it does not infer pass from a green badge.
"""
import json
import os
import sys

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MANIFEST_REL = "standards/ci-required-checks.json"
WORKFLOWS = {
    "SINOSHOP-OPEN/oceanverify": ".github/workflows/validate.yml",
    "SINOSHOP-OPEN/oceanverify-engine": ".github/workflows/verification.yml",
}


def load(path):
    with open(path, encoding="utf-8") as fh:
        return json.loads(fh.read())


def main():
    mpath = os.path.join(BASE, MANIFEST_REL.replace("/", os.sep))
    if not os.path.isfile(mpath):
        print("CI_REQUIRED_MANIFEST_MISSING")
        return 1
    manifest = load(mpath)
    problems = []
    own = os.environ.get("OWNER_REPO")
    if not own:
        gates = sorted(fn for fn in os.listdir(BASE) if fn.startswith("gate_") and fn.endswith(".py"))
        own = ("SINOSHOP-OPEN/oceanverify-engine" if gates == ["gate_public.py"]
               else "SINOSHOP-OPEN/oceanverify" if gates == ["gate_v22.py"] else None)
    if not own or own not in manifest.get("required_commands", {}):
        print("OWNER_REPO_NOT_REGISTERED", own)
        return 2
    for repo, commands in manifest.get("required_commands", {}).items():
        if repo != own:
            continue
        rel = WORKFLOWS.get(repo)
        if not rel:
            problems.append("unknown repository: " + repo)
            continue
        path = os.path.join(BASE, rel.replace("/", os.sep))
        if not os.path.isfile(path):
            problems.append("workflow missing: " + rel)
            continue
        text = open(path, encoding="utf-8").read()
        for command in commands:
            if command not in text:
                problems.append("missing in %s: %s" % (rel, command))
    print("REQUIRED_COMMANDS=%d" % len(manifest["required_commands"][own]))
    if problems:
        print("ISSUES=%d" % len(problems))
        for p in problems:
            print("  FAIL:", p)
        print("CI_REQUIRED=BLOCKED")
        return 2
    print("CI_REQUIRED=OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
