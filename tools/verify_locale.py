# -*- coding: utf-8 -*-
"""Language declaration and natural-language detection for both READMEs.

L1: the locale declaration in each generated README matches the platform.
L2: language identity is decided by a combination of an explicit declaration,
    a heading and function-word dictionary, and Chinese semantic fragments,
    not by character ratio alone. Code blocks, inline code, links, technical
    identifiers and quoted content are excluded before scoring. A Chinese
    project name inside an English README does not flip its verdict.
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import i18n_common as common

FILES = {
    "github": ("generated/github/README.md", "en"),
    "gitee": ("generated/gitee/README.md", "zh"),
}
DECL = {
    "en": re.compile(r"<!--\s*locale:\s*en\s*-->"),
    "zh": re.compile(r"<!--\s*locale:\s*zh\s*-->"),
}
EN_FUNCTION = ["the", "and", "of", "is", "are", "to", "in", "for", "not", "this"]
ZH_FUNCTION = ["的", "与", "是", "在", "为", "不", "该", "并", "由", "对"]
ZH_SEMANTIC = ["验证", "证据", "工程", "公开", "状态", "边界", "成熟度"]


def _clean(text):
    """Remove code, links, inline code, HTML comments and identifiers."""
    text = re.sub(r"```.*?```", " ", text, flags=re.S)
    text = re.sub(r"<!--\s*BEGIN PROTECTED FACTS.*?END PROTECTED FACTS\s*-->",
                  " ", text, flags=re.S)
    text = re.sub(r"`[^`]*`", " ", text)
    text = re.sub(r"\[[^\]]*\]\([^)]*\)", " ", text)
    text = re.sub(r"https?://\S+", " ", text)
    text = re.sub(r"<!--.*?-->", " ", text, flags=re.S)
    text = re.sub(r"\b(?:E[1-5]|P[1-5]|NOT_RUN|QUEUED|RUNNING|COMPLETED|"
                  r"PASS|FAIL|BLOCKED|REVIEW_REQUIRED|NOT_APPLICABLE|"
                  r"MATCH|MISMATCH|INDETERMINATE|NOT_REVIEWED)\b", " ", text)
    return text


def _score(text, locale):
    low = text.lower()
    if locale == "en":
        func = sum(1 for w in EN_FUNCTION if re.search(r"\b" + w + r"\b", low))
        cjk = len(re.findall(r"[\u4e00-\u9fff]", text))
        chinese_frag = sum(1 for w in ZH_SEMANTIC if w in text)
        return func, cjk, chinese_frag
    func = sum(1 for w in ZH_FUNCTION if w in text)
    latin_words = len(re.findall(r"\b[a-z]{3,}\b", low))
    chinese_frag = sum(1 for w in ZH_SEMANTIC if w in text)
    return func, latin_words, chinese_frag


def main():
    problems = []
    for pid, (rel, locale) in FILES.items():
        text = common.read(rel)
        if text is None:
            problems.append("missing: " + rel)
            continue
        # L1 declaration
        decl = DECL[locale].search(text)
        if not decl:
            problems.append(rel + ": locale declaration missing or wrong")
        else:
            other = "zh" if locale == "en" else "en"
            if DECL[other].search(text):
                problems.append(rel + ": conflicting locale declaration")
        # L2 natural language on cleaned prose
        prose = _clean(text)
        func, other_metric, semantic = _score(prose, locale)
        if locale == "en":
            if func < 8:
                problems.append(rel + ": English function words too few")
            if other_metric > 6:
                problems.append(rel + ": excessive Chinese characters in prose")
            if semantic >= 3:
                problems.append(rel + ": Chinese semantic fragments dominate")
        else:
            if func < 5:
                problems.append(rel + ": Chinese function words too few")
            if semantic < 3:
                problems.append(rel + ": Chinese semantic fragments missing")
    for p in problems:
        print("  FAIL:", p)
    if problems:
        print("LOCALE_GATE=BLOCKED")
        return 2
    print("LOCALE_GATE=OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
