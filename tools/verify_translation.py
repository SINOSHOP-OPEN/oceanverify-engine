# -*- coding: utf-8 -*-
"""Structural consistency of the two generated READMEs (L3).

The two platform files are different languages, so their text is not compared.
What must be identical is the section skeleton: ordered section IDs, required
block coverage and locale declarations. A missing or reordered section fails.
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import i18n_common as common

EN_REL = "generated/github/README.md"
ZH_REL = "generated/gitee/README.md"
SECTION_RE = re.compile(r"<!--\s*section:([A-Za-z0-9_-]+)\s*-->")
REQUIRED = ["hero", "boundary", "documentation", "version_compatibility",
            "core_concepts", "registered_projects", "publication_integrity",
            "public_verification", "provenance"]


def sections(text):
    return SECTION_RE.findall(text)


def main():
    en = common.read(EN_REL)
    zh = common.read(ZH_REL)
    problems = []
    if en is None or zh is None:
        print("TRANSLATION_FILE_MISSING")
        return 1
    en_ids, zh_ids = sections(en), sections(zh)
    if en_ids != zh_ids:
        problems.append("section order or id differs")
    for sid in REQUIRED:
        if sid not in en_ids:
            problems.append("missing required section in English: " + sid)
        if sid not in zh_ids:
            problems.append("missing required section in Chinese: " + sid)
    if "<!-- locale: en -->" not in en:
        problems.append("English locale marker missing")
    if "<!-- locale: zh -->" not in zh:
        problems.append("Chinese locale marker missing")
    for rel, text in ((EN_REL, en), (ZH_REL, zh)):
        if "<!-- BEGIN PROTECTED FACTS" not in text or "<!-- END PROTECTED FACTS" not in text:
            problems.append(rel + ": protected facts block missing")
    for p in problems:
        print("  FAIL:", p)
    if problems:
        print("TRANSLATION_GATE=BLOCKED")
        return 2
    print("TRANSLATION_GATE=OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
