# -*- coding: utf-8 -*-
"""Render the two platform READMEs from one bilingual content source.

docs/i18n/content.yaml is the single hand-maintained source. This tool emits
generated/github/README.md (English) and generated/gitee/README.md (Simplified
Chinese). Protected facts are copied verbatim from docs/i18n/protected-facts.json
and are never translated. Use --check --all to assert the committed files are
current; exit 2 means stale or invalid input, never a silent pass.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import i18n_common as common

BASE = common.BASE
OUT = {
    "github": ("generated/github/README.md", "en"),
    "gitee": ("generated/gitee/README.md", "zh"),
}


def language_banner(platform):
    if platform["id"] == "github":
        return ("<!-- locale: en -->\n"
                "> English is the reference version on GitHub. "
                "简体中文版本: " + platform["peer_url"] + "\n")
    return ("<!-- locale: zh -->\n"
            "> 简体中文为 Gitee 优先版本。English reference: " + platform["peer_url"] + "\n")


def render(platform, content, facts):
    locale = platform["locale"]
    meta = content["meta"]
    lines = [language_banner(platform), ""]
    for section in content.get("sections", []):
        level = int(section.get("level", 2))
        heading = section.get("heading_" + locale, "")
        body = section.get("body_" + locale, "")
        lines.append("<!-- section:" + section.get("id", "") + " -->")
        lines.append("#" * level + " " + heading)
        lines.append("")
        if body:
            lines.append(body)
            lines.append("")
    # Version line is required by the engine version gate and comes from meta.
    lines.append("## Version")
    lines.append("")
    lines.append("Engine release V" + meta["engine_version"]
                 + " - policy release " + meta["policy_version"]
                 + " - contract " + meta["contract_version"] + ".")
    lines.append("")
    # Protected facts are emitted verbatim from the structured source.
    lines.append("## Protected facts")
    lines.append("")
    lines.append("<!-- BEGIN PROTECTED FACTS - generated, do not edit -->")
    lines.append("E levels: " + ", ".join(facts["e_levels"]))
    lines.append("P levels: " + ", ".join(facts["p_levels"]))
    lines.append("Execution states: " + ", ".join(facts["execution_states"]))
    lines.append("Outcomes: " + ", ".join(facts["outcomes"]))
    lines.append("Replay statuses: " + ", ".join(facts["replay_statuses"]))
    for fact_name in ("no_physical_model", "pass_scope", "no_proof"):
        lines.append("Boundary: " + facts["engineering_boundary"][fact_name])
    lines.append("<!-- END PROTECTED FACTS -->")
    lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def main():
    argv = sys.argv[1:]
    check = "--check" in argv
    all_platforms = "--all" in argv or check
    content_text = common.read(common.CONTENT_REL)
    facts = common.load_json(common.FACTS_REL)
    if content_text is None or facts is None:
        print("SOURCE_MISSING")
        return 1
    try:
        content = common.parse_yaml(content_text)
    except Exception as exc:
        print("CONTENT_PARSE_ERROR", exc)
        return 1

    platforms = content.get("platforms", [])
    by_id = {p.get("id"): p for p in platforms}
    problems = []
    for pid, (rel, locale) in OUT.items():
        platform = by_id.get(pid)
        if platform is None or platform.get("locale") != locale:
            problems.append("platform locale mismatch: " + pid)
            continue
        text = render(platform, content, facts)
        path = os.path.join(BASE, rel.replace("/", os.sep))
        if check:
            if not os.path.isfile(path):
                problems.append("generated file missing: " + rel)
            else:
                with open(path, encoding="utf-8") as fh:
                    if fh.read() != text:
                        problems.append("generated file stale: " + rel)
        else:
            parent = os.path.dirname(path)
            if parent and not os.path.isdir(parent):
                os.makedirs(parent, exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)
            print("RENDERED=" + rel)
    if problems:
        for p in problems:
            print("  FAIL:", p)
        print("RENDER=BLOCKED")
        return 2
    print("RENDER=OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
