# -*- coding: utf-8 -*-
"""Integrity check for the bilingual publication tooling manifest (OVC-07 R01).

The verification tools shall not be trusted on self-declaration. This tool
recomputes every file digest listed in docs/i18n/publication-tool-manifest.json
and checks the manifest self digest. A tool changed without updating the
manifest is BLOCKED.
"""
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import i18n_common as common

MANIFEST_REL = "docs/i18n/publication-tool-manifest.json"


def main():
    obj = common.load_json(MANIFEST_REL)
    if obj is None:
        print("PUBLICATION_MANIFEST_MISSING")
        return 1
    body = {k: v for k, v in obj.items() if k != "canonical_sha256"}
    calc = hashlib.sha256(json.dumps(body, ensure_ascii=False, sort_keys=True,
                                     separators=(",", ":")).encode("utf-8")).hexdigest()
    problems = []
    if obj.get("canonical_sha256") != calc:
        problems.append("manifest self digest mismatch")
    for rel, want in obj.get("files", {}).items():
        actual = common.file_digest(rel)
        if actual is None:
            problems.append("file missing: " + rel)
        elif actual != want:
            problems.append("tool/content digest mismatch: " + rel)
    for p in problems:
        print("  FAIL:", p)
    if problems:
        print("PUBLICATION_MANIFEST=BLOCKED")
        return 2
    print("PUBLICATION_MANIFEST=OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
