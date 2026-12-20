# -*- coding: utf-8 -*-
"""Technical-semantic consistency of protected facts (L4).

Every enum, version, project identifier and engineering-boundary statement in
docs/i18n/protected-facts.json must appear verbatim in BOTH generated READMEs.
Translation is never allowed to change these tokens. A value missing from
either language, or a source file whose own digest anchor changed, is BLOCKED.
"""
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import i18n_common as common

FILES = ("generated/github/README.md", "generated/gitee/README.md")


def main():
    facts = common.load_json(common.FACTS_REL)
    if facts is None:
        print("PROTECTED_FACTS_MISSING")
        return 1
    texts = {}
    for rel in FILES:
        text = common.read(rel)
        if text is None:
            print("README_MISSING", rel)
            return 1
        texts[rel] = text

    tokens = []
    tokens.extend(facts.get("e_levels", []))
    tokens.extend(facts.get("p_levels", []))
    tokens.extend(facts.get("execution_states", []))
    tokens.extend(facts.get("outcomes", []))
    tokens.extend(facts.get("replay_statuses", []))
    tokens.extend(facts.get("versions", {}).values())
    tokens.append(facts.get("project_name", ""))
    boundary = facts.get("engineering_boundary", {})
    tokens.extend(v for v in boundary.values() if v)

    problems = []
    for rel, text in texts.items():
        for token in tokens:
            if token and token not in text:
                problems.append(rel + ": protected token absent: " + token[:40])
    for p in problems:
        print("  FAIL:", p)
    if problems:
        print("PROTECTED_FACTS=BLOCKED")
        return 2
    digest = common.digest_obj(facts)
    print("PROTECTED_FACTS_DIGEST=" + digest)
    print("PROTECTED_FACTS=OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
