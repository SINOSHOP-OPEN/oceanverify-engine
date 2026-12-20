# -*- coding: utf-8 -*-
"""oceanverify-engine 公开层门禁（脚本判定，exit 0=PASS，2=BLOCKED）。
不手写 PASS。任一红线命中即 BLOCKED。
移植制度层 gate_v22.py 的 G1–G17 口径到可执行实现层。

检查：
  G1 禁字 U+6B7B
  G2 公开禁用词（内部流程/状态流转类）
  G3 内部开发状态词（PLANNED/IN_PROGRESS/DRAFT 等）
  G4 L3 参数模式（裸数值/单位/控制律）
  G5 登记号/证书号（无白名单即 FAIL）
  G6 四大工程登记齐全、公开口径、入口为实测可达 URL、无内部状态字段
  G7 状态定义含脚本判定与 PASS 范围标签
  G8 四大技术名称出现且只有定性名称（无参数化描述）
"""
import os
import re
import sys
import json
import hashlib

BASE = os.path.dirname(os.path.abspath(__file__))
# OVE-04: broaden scanned extensions (text-based formats only).
TEXT_EXT = (".html", ".md", ".json", ".txt", ".py", ".yml", ".yaml",
            ".toml", ".csv", ".svg", ".xml", ".cfg", ".ini")
BAN = chr(0x6B7B)

# 词表用拼接构造，避免门禁脚本自身把禁词字面带进公开仓库
WORKFLOW = [
    "统帅" + "部", "总指挥" + "部", "待回" + "填", "待下" + "发", "申请" + "中", "版式" + "稿",
    "内部封" + "存", "内部留" + "存", "撤回公" + "开", "一并挂" + "出", "上线流" + "程",
    "脱敏审" + "查", "审核证" + "明", "权利方审" + "核", "门禁通" + "过", "exit 0",
    "BLOCKED（退出" + "码", "内部审" + "批", "内部工作" + "流",
]
# IN_REVIEW 是 review_status 的合法状态机枚举值（NOT_REVIEWED|IN_REVIEW|ACCEPTED|REJECTED|CONFLICT），
# 不是内部开发流转状态，故不列入。仅拦截真正的开发进度/草案类词。
INTERNAL_STATUS = ["IN_PROGRESS", "PLANNED", "DRAFT", "待办", "开发中", "待审核"]
# OVE-11 (V1.2.4): the public scanner detects GENERIC risk FORMS only.
# Project-specific numeric fingerprints are NOT encoded here — publishing them
# would itself leak protected values and let evaders reverse-engineer the list.
# Such project-specific rules, if ever needed, live in a PRIVATE rule library
# that never enters this public repository.
L3_PARAM = [
    r"\b[0-9]+(?:\.[0-9]+)?\s*(?:MPa|kPa|kN|MW|m/s|kg/m|kg/m3|N|J|W|h)\b",
    r"\b\d{1,3}(?:\.\d+)?\s*%",
    r"\b\d{1,3}(?:\.\d+)?\s*[°度]\b",
    r"\b[0-9]+\.[0-9]{3,}\b",               # long decimal (calibration-like, 3+ fraction digits)
    r"配比\s*[:：=]", r"控制律\s*[:：=]", r"标定值\s*[:：=]",
    r"\b(?:GM|K)\s*=\s*[-\d]",              # named-parameter assignment form
]

# 上下文排除：样式声明与脚本循环变量中的数值不是工程参数（契约 EX-01 / EX-02）
_STYLE_CTX = re.compile(
    r"(?:width|height|margin|padding|left|top|right|bottom|opacity|border-radius|"
    r"linear-gradient|radial-gradient|rgba?\s*\(|font-size|line-height|max-width|"
    r"min-width|flex|grid|transform|translate|calc)\s*[:(][^;{}]{0,80}$",
    re.I,
)
_SCRIPT_CTX = re.compile(
    r"(?:for\s*\(\s*(?:var|let|const)?\s*\w+\s*=|"
    r"\b(?:var|let|const)\s+\w+\s*=\s*[\d\"'\[]|"
    r"\w+\s*=\s*\w+\.\w+\s*[\+\-\*/]?)",
    re.I,
)
# 具名参数赋值须大小写敏感，否则脚本中的 k=0 会被误判为工程参数（契约 RC-08）
_CASE_SENSITIVE = {r"\b(?:GM|K)\s*=\s*[-\d]"}


def _is_style_or_script(text, pos):
    """判断命中位置是否落在样式或脚本上下文中。"""
    start = max(0, pos - 120)
    window = text[start:pos]
    if _STYLE_CTX.search(window):
        return True
    if _SCRIPT_CTX.search(window):
        return True
    lower = text[:pos].lower()
    if lower.rfind("<style") > lower.rfind("</style>") or lower.rfind("<script") > lower.rfind("</script>"):
        return True
    return False


# 跨仓规则契约实现声明（对应 standards/public-risk-rule-contract.json）。
# 只登记「实现了哪些类别」，不登记任何专有数值。
_CONTRACT_RC = {
    "RC-01": "quantity-with-unit",
    "RC-02": "percentage",
    "RC-03": "angle",
    "RC-04": "long-decimal",
    "RC-05": "declared-ratio",
    "RC-06": "declared-control-law",
    "RC-07": "declared-calibration",
    "RC-08": "named-parameter-assignment",
}
_CONTRACT_EX = {
    "EX-01": "style-context",
    "EX-02": "script-context",
}
_LONG_DECIMAL_DIGITS = 3
_HIDDEN_FORMS = {
    "char-code-construction",
    "string-split-construction",
    "escaped-literal-rule",
}
IDENTIFIERS = [
    (r"SZ\d{6,}\.\d+", "数据登记号"),
    (r"\b20\d{10,}\b", "平台证书编号"),
    (r"国作登字-?\d{4}", "作品登记号"),
    (r"LXM-[A-Z]+-\d{10,}", "区块链存证编号"),
]
EXPECTED_IDS = ["BEIDOU7", "SINOSFT", "SINOTIDE", "SINOPORT"]
EXPECTED_URLS = [
    "https://open.sinoshop.org/beidou7-opensource/",
    "https://github.com/SINOSHOP-OPEN/sinosft",
    "https://github.com/SINOSHOP-OPEN/SinoTide",
    "https://github.com/SINOSHOP-OPEN/SinoPORT",
]

results = []
def ck(name, ok, info=""):
    results.append((name, bool(ok), info))


def files(include_self=False):
    """Content files to scan. include_self=True adds gate_/_ files for the
    forbidden-character self-check (OVE-04: scanner is not exempt)."""
    out = []
    for root, dirs, fs in os.walk(BASE):
        dirs[:] = [d for d in dirs if d not in (".git", "__pycache__", ".pytest_cache", "build")]
        for fn in fs:
            if not fn.endswith(TEXT_EXT):
                continue
            if not include_self and (fn.startswith("gate_") or fn.startswith("交付回执_")
                                     or fn.startswith("_")):
                continue
            out.append(os.path.join(root, fn))
    return out


def selftest():
    """OVE-04/V1.2.3: prove each detector fires on a synthetic POSITIVE sample.

    A rule whose pattern list is empty, or whose regex never matches, would
    otherwise produce a green result purely by vacuity. These in-memory probes
    use fabricated strings (never real data) and assert a match, so a broken
    scanner is BLOCKED rather than silently passing.
    """
    probes = []
    # G2/G3 word lists: every word must be detectable in a synthetic string.
    for label, words in [("G2", WORKFLOW), ("G3", INTERNAL_STATUS)]:
        for w in words:
            probes.append((label + " detector fires", bool(re.search(re.escape(w), "x" + w + "x"))))
    # G4 patterns: each regex must match at least one synthetic sample.
    # Samples are generic forms only — no project-specific numeric fingerprint
    # appears in the public scanner source (OVE-11).
    samples = {
        r"\b[0-9]+(?:\.[0-9]+)?\s*(?:MPa|kPa|kN|MW|m/s|kg/m|kg/m3|N|J|W|h)\b": "12 MPa",
        r"\b\d{1,3}(?:\.\d+)?\s*%": "48 %",
        r"\b\d{1,3}(?:\.\d+)?\s*[°度]\b": "15 度",
        r"\b[0-9]+\.[0-9]{3,}\b": "0.1234",
        r"配比\s*[:：=]": "配比: ", r"控制律\s*[:：=]": "控制律: ",
        r"标定值\s*[:：=]": "标定值: ",
        r"\b(?:GM|K)\s*=\s*[-\d]": "GM = 1",
    }
    for pat in L3_PARAM:
        sample = samples.get(pat, "0")
        flags = 0 if pat in _CASE_SENSITIVE else re.I
        probes.append(("G4 detector fires " + pat[:18], bool(re.search(pat, sample, flags))))
    # G5 identifier regexes: synthetic positive per pattern.
    id_samples = [r"SZ123456.7", "2026123456789012", "国作登字-2026", "LXM-AB-1234567890"]
    for (pat, label), sample in zip(IDENTIFIERS, id_samples):
        probes.append(("G5 detector fires " + label, bool(re.search(pat, sample))))
    # G1 codepoint probe: the ban char referenced by codepoint must match itself.
    probes.append(("G1 detector fires", BAN in ("a" + BAN + "b")))
    for name, ok in probes:
        ck("SELFTEST " + name, ok)


def main():
    selftest()
    f = files()
    print("SCANNED_FILES=", len(f))
    texts = {}
    for p in f:
        texts[os.path.relpath(p, BASE).replace(os.sep, "/")] = open(p, encoding="utf-8", errors="replace").read()

    # OVE-04: G1 forbidden-character check scans EVERY file including the gate
    # script itself. The character is referenced by codepoint only, never literal.
    all_hits = []
    for p in files(include_self=True):
        if BAN in open(p, encoding="utf-8", errors="replace").read():
            all_hits.append(os.path.relpath(p, BASE).replace(os.sep, "/"))
    ck("G1 禁字零命中（含门禁自身）", not all_hits, str(all_hits[:3]))

    for label, words in [("G2 公开禁用词", WORKFLOW), ("G3 内部状态词", INTERNAL_STATUS)]:
        h = [rel + ":" + w for rel, s in texts.items() for w in words if w in s]
        ck(label + " 零命中", not h, ";".join(h[:5]))

    h = []
    for rel, s in texts.items():
        for pat in L3_PARAM:
            flags = 0 if pat in _CASE_SENSITIVE else re.I
            for m in re.finditer(pat, s, flags):
                if _is_style_or_script(s, m.start()):
                    continue
                h.append(rel + ":" + m.group())
    ck("G4 通用风险形式零命中", not h, ";".join(h[:5]))

    h = []
    for rel, s in texts.items():
        for pat, label in IDENTIFIERS:
            m = re.search(pat, s)
            if m:
                h.append(rel + ":" + label + ":" + m.group())
    ck("G5 登记标识零命中", not h, ";".join(h[:5]))

    try:
        reg = json.loads(texts["registry/projects.json"])
        ids = [p["project_id"] for p in reg["projects"]]
        urls = [p["public_entry"] for p in reg["projects"]]
        ck("G6 四大工程登记齐全", all(i in ids for i in EXPECTED_IDS), str(ids))
        # OVE-05: this is a registry string-consistency check, NOT a live HTTP probe.
        # Network reachability is a separate concern (see link-check workflow).
        ck("G6 入口登记一致性（非网络探测）", all(u in urls for u in EXPECTED_URLS), str(urls))
        ck("G6 状态口径为公开可核验", reg.get("status_policy") == "PUBLIC_VERIFIABLE_ONLY",
           reg.get("status_policy", ""))
        ck("G6 无内部状态字段",
           not any(k in p for p_ in reg["projects"] for k in ["adapter_status", "status", "verification_status"]), "")
    except Exception as e:
        ck("G6 registry 解析", False, str(e))

    # 五状态字段在主标准与 schema 中定义；STATUS_AND_RELEASE_RULES.md 为迁移补充规则。
    std = texts.get("standards/OCEANVERIFY_ENGINEERING_VERIFICATION_STANDARD_V1.2.md", "")
    schema = texts.get("schemas/verification.schema.json", "")
    ck("G7 状态定义含脚本判定", "PASS" in std and "BLOCKED" in std)
    ck("G7 五状态字段齐全",
       all(x in std or x in schema
           for x in ["model_status", "test_status", "evidence_status", "review_status", "deployment_status"]))

    readme = texts.get("README.md", "")
    ck("G8 四大技术名称出现", all(x in readme for x in EXPECTED_IDS))
    ck("G8 无参数化技术描述", not re.search(r"(配比|控制律|标定值)\s*[:：=]", readme))
    ck("G8 声明无物理模型", "No physical model is attached" in readme)
    ck("G8 PASS 范围标签", "not an engineering acceptance certificate" in readme)

    # V1.2.8 G9/G10: capability registry, public audit standard and CLI envelope.
    try:
        cap = json.loads(texts["registry/capabilities.json"])
        caps = cap.get("capabilities", [])
        ck("G9 六项能力登记齐全",
           [c.get("module_id") for c in caps] == ["OVE-13", "OVE-17", "OVE-14", "OVE-15", "OVE-16", "OVE-18"],
           str([c.get("module_id") for c in caps]))
        ver_text = open(os.path.join(BASE, "VERSION"), encoding="utf-8").read().strip()
        ck("G9 能力登记版本一致", cap.get("engine_version") == ver_text,
           str(cap.get("engine_version")))
        cap_fields = ("source_path", "doc_path", "test_path")
        ck("G9 能力源码/文档/测试路径存在",
           all(os.path.exists(os.path.join(BASE, str(c.get(f, "")))) for c in caps for f in cap_fields))
        ck("G9 每项能力含范围与边界声明",
           all(c.get("verification_scope") and c.get("boundary_statement") for c in caps))
    except Exception as exc:
        ck("G9 能力登记解析", False, str(exc))
    audit_doc = " ".join(texts.get("standards/public-audit.md", "").split())
    ck("G9 公开审计标准 R6-01..R6-05",
       all(x in audit_doc for x in ["R6-01", "R6-02", "R6-03", "R6-04", "R6-05",
                                    "NOT_AVAILABLE", "not an engineering PASS"]))
    try:
        rep = json.loads(texts["reports/public_audit_v1.2.8.json"])
        ck("G9 公开审计报告实跑落盘 5/5",
           rep.get("summary", {}).get("total") == 5
           and rep.get("summary", {}).get("passed") == 5
           and rep.get("summary", {}).get("failed") == 0
           and rep.get("ok") is True and rep.get("review_status") == "NOT_REVIEWED",
           str(rep.get("summary")))
    except Exception as exc:
        ck("G9 公开审计报告解析", False, str(exc))
    cli_src = texts.get("oceanverify/cli.py", "")
    ck("G10 CLI 统一 JSON 信封字段",
       all(x in cli_src for x in ["cli_schema_version", "error_class", "exit_code",
                                  "ENVELOPE_FIELDS", "INPUT_UNAVAILABLE"]))
    ck("G10 CLI 审计子命令", "_cmd_audit" in cli_src and '"audit"' in cli_src)
    wf = texts.get(".github/workflows/remote-replay.yml", "")
    ck("G10 远端复跑精确提交 tarball 与摘要",
       "tarball/" in wf and "github.sha" in wf and "sha256sum" in wf
       and "actions/checkout" not in wf and "actions/cache" not in wf)
    ck("G10 审计源码存在且检查编号齐全",
       all(x in texts.get("oceanverify/audit.py", "")
           for x in ["AUDIT_PASS", "AUDIT_FAIL", "CROSS_VERSION_LINK", "audit_evidence_chain"]))

    # G11 跨仓规则契约：类别与边界一致，且契约副本未被篡改
    # 契约只定义规则类别与排除边界，不含任何专有数值。
    contract_rel = "standards/public-risk-rule-contract.json"
    try:
        contract = json.loads(texts[contract_rel])
    except Exception as exc:
        contract = None
        ck("G11 规则契约可解析", False, str(exc))
    if contract is not None:
        body = {k: v for k, v in contract.items() if k != "canonical_sha256"}
        canon = json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        digest = hashlib.sha256(canon.encode("utf-8")).hexdigest()
        ck("G11 契约自校验摘要一致", digest == contract.get("canonical_sha256"),
           digest[:16] + " != " + str(contract.get("canonical_sha256"))[:16])

        declared_rc = {c["id"] for c in contract.get("rule_categories", [])}
        declared_ex = {e["id"] for e in contract.get("exclusions", [])}
        missing_rc = declared_rc - set(_CONTRACT_RC)
        missing_ex = declared_ex - set(_CONTRACT_EX)
        ck("G11 规则类别全覆盖", not missing_rc, str(sorted(missing_rc)))
        ck("G11 排除边界全覆盖", not missing_ex, str(sorted(missing_ex)))

        want_digits = None
        for c in contract.get("rule_categories", []):
            if c["id"] == "RC-04":
                want_digits = c.get("min_fraction_digits")
        ck("G11 长小数位数口径一致", want_digits == _LONG_DECIMAL_DIGITS,
           "contract=%s impl=%s" % (want_digits, _LONG_DECIMAL_DIGITS))

        want_cs = None
        for c in contract.get("rule_categories", []):
            if c["id"] == "RC-08":
                want_cs = c.get("case_sensitive")
        ck("G11 具名参数大小写口径一致", want_cs == bool(_CASE_SENSITIVE),
           "contract=%s impl=%s" % (want_cs, bool(_CASE_SENSITIVE)))

        want_forms = set(contract.get("self_check", {}).get("hidden_construction_forms", []))
        ck("G11 隐藏构造形式口径一致", want_forms == set(_HIDDEN_FORMS),
           str(sorted(want_forms ^ set(_HIDDEN_FORMS))))

    passed = sum(1 for _, ok, _ in results if ok)
    print("PASS=%d/%d" % (passed, len(results)))
    for name, ok, info in results:
        if not ok:
            print("  FAIL:", name, info)
    return 0 if passed == len(results) else 2


if __name__ == "__main__":
    sys.exit(main())
