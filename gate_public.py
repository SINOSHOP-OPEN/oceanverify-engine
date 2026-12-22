# -*- coding: utf-8 -*-
"""oceanverify-engine 公开层门禁（脚本判定，exit 0=PASS，2=BLOCKED）。
不手写 PASS。任一红线命中即 BLOCKED。
与制度层 gate_v22.py 共享同一份跨仓规则契约与同一份共享语料。

检查：
  G1 禁字 U+6B7B（覆盖全树，含门禁自身与共享语料）
  G2 公开禁用词（内部流程/状态流转类）
  G3 内部开发状态词（PLANNED/IN_PROGRESS/DRAFT 等）
  G4 通用风险形式（裸数值加单位/百分比/角度/长小数/配比/控制律/标定值/具名参数赋值，
     覆盖门禁与工具源码，带自检样本标记的行除外）
  G5 登记号/证书号（无白名单即 FAIL）
  G6 四大工程登记齐全、公开口径、入口登记一致、无内部状态字段
  G7 状态定义含脚本判定与五状态字段
  G8 四大技术名称出现且只有定性名称（无参数化描述）
  G9 能力登记、公开审计标准与审计报告
  G10 CLI 统一信封、审计子命令、远端复跑与审计源码
  G11 跨仓规则契约（类别覆盖、边界覆盖、口径一致）
  G12 契约规范化口径与实现一致
  G13 契约摘要锚与语料路径口径
  G14 共享语料齐全且摘要锚一致
  G17 实现层参数与内部安排形式零命中（覆盖门禁与工具源码）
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

# 共享语料目录（跨仓一致）。语料内含正样本，故不参与内容扫描，只受禁字检查与摘要锚约束。
FIXTURE_DIR = "tests/contract-fixtures"
CORPUS_FILES = ("positive.json", "negative.json", "exclusions.json",
                "boundary.json", "coverage.json", "expected-results.json")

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
# 每条规则带契约类别号，供共享语料做行为覆盖核对。
_LONG_DECIMAL_PATTERN = r"\b[0-9]+\.[0-9]{3,}\b"
_RISK_RULES = [
    ("RC-01", r"\b[0-9]+(?:\.[0-9]+)?\s*(?:MPa|kPa|kN|MW|m/s|kg/m|kg/m3|N|J|W|h)\b"),
    ("RC-02", r"\b\d{1,3}(?:\.\d+)?\s*%"),
    ("RC-03", r"\b\d{1,3}(?:\.\d+)?\s*[°度]"),
    ("RC-04", _LONG_DECIMAL_PATTERN),
    ("RC-05", r"配比\s*[:：=]"),
    ("RC-06", r"控制律\s*[:：=]"),
    ("RC-07", r"标定值\s*[:：=]"),
    ("RC-08", r"\b(?:GM|K)\s*=\s*[-\d]"),
]
L3_PARAM = [pat for _, pat in _RISK_RULES]

# 上下文排除：样式声明与脚本循环变量中的数值不是工程参数（契约 EX-01 / EX-02）
_STYLE_CTX = re.compile(
    r"(?:width|height|margin|padding|left|top|right|bottom|opacity|border-radius|"
    r"linear-gradient|radial-gradient|rgba?\s*\(|font-size|line-height|max-width|"
    r"min-width|flex|grid|transform|translate|calc)\s*[:(][^;{}]{0,80}$",
    re.I,
)
_SCRIPT_CTX = re.compile(
    r"(?:for\s*\(\s*(?:var|let|const)?\s*\w+\s*=\s*|"
    r"\b(?:var|let|const)\s+\w+\s*=\s*|"
    r"\w+\s*=\s*\w+\.\w+\s*[\+\-\*/]?)",
    re.I,
)
_NAMED_ASSIGN = re.compile(r"\b(?:GM|K)\s*=\s*[-\d]", re.I)
# 具名参数赋值须大小写敏感，否则脚本中的 k=0 会被误判为工程参数（契约 RC-08）
_CASE_SENSITIVE = {r"\b(?:GM|K)\s*=\s*[-\d]"}
# 自检样本行标记：带此标记的行在自扫描时跳过（契约 self_check.scanner_not_exempt_scope）
_SELFTEST_MARK = "SELFTEST-SAMPLE"

# 实现层参数与内部安排形式（与制度层 G17 同口径，只登记通用形式）
FORBIDDEN_FORMS = [
    r"\bFE-\d{2}\b",
    r"\b[A-Z]\s*\(\s*t\s*\)",
    r"(?:残差|质量|水深|容积|配重|压载)\s*[:：=]\s*[\d.]",
    "下一项" + "验证",
]


def _is_style_or_script(text, pos):
    """判断命中位置是否落在样式或脚本上下文中。"""
    start = max(0, pos - 120)
    window = text[start:pos]
    if _STYLE_CTX.search(window):
        return True
    near = text[max(0, pos - 120):pos + 40]
    named = bool(_NAMED_ASSIGN.search(near))
    if _SCRIPT_CTX.search(window) and not named:
        return True
    lower = text[:pos].lower()
    if lower.rfind("<style") > lower.rfind("</style>") or lower.rfind("<script") > lower.rfind("</script>"):
        return True
    return False


def _is_doi_context(text, pos):
    """判断命中位置是否落在完整 DOI 标识符语境内（契约 EX-03）。

    只有形如 10.<registrant>/<suffix> 的完整标识符才豁免；裸长小数、
    片段或仅为数字的串都不豁免。语境由完整语法判定，不依赖任何拆分、
    编码或转义的字面量形式。
    """
    for match in _DOI_CTX.finditer(text):
        if match.start() <= pos < match.end():
            return True
    return False


def _scan_view(text):
    """自扫描视图：去掉带自检样本标记的行。"""
    if _SELFTEST_MARK not in text:
        return text
    return "\n".join(line for line in text.splitlines() if _SELFTEST_MARK not in line)


def detect_risk_categories(text):
    """返回文本命中的契约类别号列表（共享语料行为覆盖使用）。"""
    view = _scan_view(text)
    hits = set()
    for rc, pat in _RISK_RULES:
        flags = 0 if pat in _CASE_SENSITIVE else re.I
        for m in re.finditer(pat, view, flags):
            if _is_style_or_script(view, m.start()):
                continue
            if rc == "RC-04" and _is_doi_context(view, m.start()):
                continue
            hits.add(rc)
            break
    return sorted(hits)


def _no_dup_pairs(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("duplicate key: " + str(k))
        out[k] = v
    return out


def load_json_strict(text):
    """严格 JSON 解析：拒绝 BOM 与重复键（契约 canonicalization）。"""
    if text.startswith("\ufeff"):
        raise ValueError("byte order mark is not allowed")
    return json.loads(text, object_pairs_hook=_no_dup_pairs)


def canonical_digest(obj, excluded_keys=("canonical_sha256",)):
    """契约规范化摘要：排序键、紧凑分隔符、非 ASCII 原样、UTF-8、sha256 小写十六进制。"""
    body = {k: v for k, v in obj.items() if k not in excluded_keys}
    canon = json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


def corpus_digest(base):
    """共享语料摘要：路径到文件 sha256 的映射再规范化摘要。"""
    mapping = {}
    for name in CORPUS_FILES:
        rel = FIXTURE_DIR + "/" + name
        path = os.path.join(base, rel.replace("/", os.sep))
        if not os.path.isfile(path):
            return None, rel
        with open(path, "rb") as fh:
            mapping[rel] = hashlib.sha256(fh.read()).hexdigest()
    canon = json.dumps(mapping, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canon.encode("utf-8")).hexdigest(), ""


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
    "EX-03": "doi-identifier-context",
}
# EX-03: a complete DOI identifier of the form 10.<registrant>/<suffix> is a
# public identifier, not a calibration value. Only the complete form is
# exempt; a bare long decimal is still detected. The rule is expressed by
# semantic context, with no split, encoded or escaped literal construction.
_DOI_CTX = re.compile(r"10\.\d{4,9}/\S+")  # G18-RULE-DEF
_LONG_DECIMAL_DIGITS = 3
_HIDDEN_FORMS = {
    "char-code-construction",
    "string-split-construction",
    "escaped-literal-rule",
}
_CANON_SPEC = {
    "canonicalization_id": "OV-CANONICAL-JSON-1",
    "input_encoding": "utf-8",
    "byte_order_mark": "rejected",
    "duplicate_keys": "rejected",
    "key_order": "object keys sorted by Unicode code point",
    "string_escaping": "json.dumps default escaping with ensure_ascii=false",
    "number_types": "integers, strings, booleans, arrays and objects only; no floating point value is allowed",
    "unicode_normalization": "none; the input must already be in NFC",
    "serialization": "json.dumps with sort_keys=true, separators=(',',':'), ensure_ascii=false",
    "excluded_keys": ["canonical_sha256"],
    "digest_algorithm": "sha256",
    "digest_encoding": "lowercase-hex",
}
# 摘要锚：契约与共享语料的期望摘要。改动契约或语料必须同步改此处，
# 因而任何改动都会以门禁源码 diff 的形式出现，无法静默完成。
_CONTRACT_DIGEST_PIN = "6b91a3badd78ff4a387b005f70b204f35b14eb38cae5a7132626497ddc907e11"
_CORPUS_DIGEST_PIN = "338afe7f6d0e2820b545ba9253f8fa7af87cf02f8f774716ca663e26ab6343ba"
# 第十八轮固定锚：校验工具清单、可信基线锁、测试集可信锁、差分载荷。
_TOOL_MANIFEST_DIGEST_PIN = "7bda48ff286c480904681acb31dc10ff4a2746c43b547525ce0e6eca81f852d5"
_BASELINE_LOCK_DIGEST_PIN = "a0f26c69dc723643665c366b40fc28cf7f7c5f999d18f2a4c63a3802fff60d19"
_FIXTURE_LOCK_DIGEST_PIN = "e2cc2f620dddd45cf487bec65a25d81bafb507cdd4c4b5465c5949086bd21126"
_PAYLOAD_DIGEST_PIN = "3dd83c692083f2c2db81c130573b94db25987ab3b76eaa38f29cd5ab1ffb8e71"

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


def _is_fixture(rel):
    return rel.startswith(FIXTURE_DIR + "/")


def files(include_self=False):
    """Content files to scan. include_self=True adds gate_/_ files for the
    forbidden-character and self-coverage checks (OVE-04: scanner is not exempt).
    The shared fixture corpus is always excluded: it intentionally contains
    positive samples and is locked by a digest anchor instead."""
    out = []
    for root, dirs, fs in os.walk(BASE):
        dirs[:] = [d for d in dirs if d not in (".git", "__pycache__", ".pytest_cache", "build")]
        for fn in fs:
            if not fn.endswith(TEXT_EXT):
                continue
            path = os.path.join(root, fn)
            rel = os.path.relpath(path, BASE).replace(os.sep, "/")
            if _is_fixture(rel):
                continue
            if not include_self and (fn.startswith("gate_") or fn.startswith("交付回执_")
                                     or fn.startswith("_")):
                continue
            out.append(path)
    return out


def selftest():
    """OVE-04/V1.2.3: prove each detector fires on a synthetic POSITIVE sample.

    A rule whose pattern list is empty, or whose regex never matches, would
    otherwise produce a green result purely by vacuity. These in-memory probes
    use fabricated strings (never real data) and assert a match, so a broken
    scanner is BLOCKED rather than silently passing.
    Sample lines carry the self-test marker so the self-coverage scan skips them.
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
        r"\b[0-9]+(?:\.[0-9]+)?\s*(?:MPa|kPa|kN|MW|m/s|kg/m|kg/m3|N|J|W|h)\b": "12 MPa",  # SELFTEST-SAMPLE
        r"\b\d{1,3}(?:\.\d+)?\s*%": "48 %",  # SELFTEST-SAMPLE
        r"\b\d{1,3}(?:\.\d+)?\s*[°度]": "15 度",  # SELFTEST-SAMPLE
        r"\b[0-9]+\.[0-9]{3,}\b": "0.1234",  # SELFTEST-SAMPLE
        r"配比\s*[:：=]": "配比: ",  # SELFTEST-SAMPLE
        r"控制律\s*[:：=]": "控制律: ",  # SELFTEST-SAMPLE
        r"标定值\s*[:：=]": "标定值: ",  # SELFTEST-SAMPLE
        r"\b(?:GM|K)\s*=\s*[-\d]": "GM = 1",  # SELFTEST-SAMPLE
    }
    for pat in L3_PARAM:
        sample = samples.get(pat, "0")
        flags = 0 if pat in _CASE_SENSITIVE else re.I
        probes.append(("G4 detector fires " + pat[:18], bool(re.search(pat, sample, flags))))
    # G5 identifier regexes: synthetic positive per pattern.
    id_samples = [r"SZ123456.7", "2026123456789012", "国作登字-2026", "LXM-AB-1234567890"]
    for (pat, label), sample in zip(IDENTIFIERS, id_samples):
        probes.append(("G5 detector fires " + label, bool(re.search(pat, sample))))
    # G17 forbidden forms: synthetic positive per pattern.
    form_samples = ["FE-01", "R(t)", "残差: 1", "下一项" + "验证"]  # SELFTEST-SAMPLE
    for pat, sample in zip(FORBIDDEN_FORMS, form_samples):
        probes.append(("G17 detector fires " + pat[:18], bool(re.search(pat, sample))))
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
    # script itself and the shared corpus. The character is referenced by
    # codepoint only, never literal.
    all_hits = []
    for p in files(include_self=True):
        if BAN in open(p, encoding="utf-8", errors="replace").read():
            all_hits.append(os.path.relpath(p, BASE).replace(os.sep, "/"))
    for name in CORPUS_FILES:
        path = os.path.join(BASE, FIXTURE_DIR.replace("/", os.sep), name)
        if os.path.isfile(path):
            with open(path, encoding="utf-8", errors="replace") as fh:
                if BAN in fh.read():
                    all_hits.append(FIXTURE_DIR + "/" + name)
    ck("G1 禁字零命中（含门禁自身与共享语料）", not all_hits, str(all_hits[:3]))

    # 自覆盖扫描集：内容文件 + 门禁与工具源码（共享语料除外）
    scan_texts = {}
    for p in files(include_self=True):
        scan_texts[os.path.relpath(p, BASE).replace(os.sep, "/")] = open(
            p, encoding="utf-8", errors="replace").read()
    print("SCANNED_SELF_TEXT=", len(scan_texts))

    for label, words in [("G2 公开禁用词", WORKFLOW), ("G3 内部状态词", INTERNAL_STATUS)]:
        h = [rel + ":" + w for rel, s in texts.items() for w in words if w in s]
        ck(label + " 零命中", not h, ";".join(h[:5]))

    h = []
    for rel, s in scan_texts.items():
        view = _scan_view(s)
        for pat in L3_PARAM:
            flags = 0 if pat in _CASE_SENSITIVE else re.I
            for m in re.finditer(pat, view, flags):
                if _is_style_or_script(view, m.start()):
                    continue
                # EX-03: a complete DOI identifier is a public identifier,
                # not a calibration value. Only RC-04 long decimals can be
                # part of a DOI, so the context test is scoped to that rule.
                if pat == _LONG_DECIMAL_PATTERN and _is_doi_context(view, m.start()):
                    continue
                h.append(rel + ":" + m.group())
    ck("G4 通用风险形式零命中（含门禁源码）", not h, ";".join(h[:5]))

    h = []
    for rel, s in texts.items():
        for pat, label in IDENTIFIERS:
            m = re.search(pat, s)
            if m:
                h.append(rel + ":" + label + ":" + m.group())
    ck("G5 登记标识零命中", not h, ";".join(h[:5]))

    # G17 实现层参数与内部安排形式（覆盖门禁与工具源码）
    h = []
    for rel, s in scan_texts.items():
        view = _scan_view(s)
        for pat in FORBIDDEN_FORMS:
            for m in re.finditer(pat, view):
                if _is_style_or_script(view, m.start()):
                    continue
                h.append(rel + ":" + m.group())
    ck("G17 实现层参数/内部安排零命中（含门禁源码）", not h, ";".join(h[:5]))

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

    # G11 跨仓规则契约：类别覆盖、边界覆盖与口径一致
    # 契约只定义规则类别与排除边界，不含任何专有数值。
    contract_rel = "standards/public-risk-rule-contract.json"
    try:
        contract = load_json_strict(texts[contract_rel])
    except Exception as exc:
        contract = None
        ck("G11 规则契约可解析（拒绝重复键与 BOM）", False, str(exc))
    if contract is not None:
        digest = canonical_digest(contract)
        ck("G11 契约自校验摘要一致", digest == contract.get("canonical_sha256"),
           digest[:16] + " != " + str(contract.get("canonical_sha256"))[:16])

        declared_rc = {c["id"] for c in contract.get("rule_categories", [])}
        declared_ex = {e["id"] for e in contract.get("exclusions", [])}
        missing_rc = declared_rc - set(_CONTRACT_RC)
        missing_ex = declared_ex - set(_CONTRACT_EX)
        extra_rc = set(_CONTRACT_RC) - declared_rc
        extra_ex = set(_CONTRACT_EX) - declared_ex
        ck("G11 规则类别全覆盖", not missing_rc and not extra_rc,
           str(sorted(missing_rc | extra_rc)))
        ck("G11 排除边界全覆盖", not missing_ex and not extra_ex,
           str(sorted(missing_ex | extra_ex)))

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

        # G12 规范化口径：契约声明与实现逐项一致
        canon_decl = contract.get("canonicalization", {})
        ck("G12 契约规范化口径与实现一致", canon_decl == _CANON_SPEC,
           str([k for k in sorted(set(canon_decl) | set(_CANON_SPEC))
                if canon_decl.get(k) != _CANON_SPEC.get(k)]))

        # G13 契约摘要锚与语料路径口径
        ck("G13 契约摘要与门禁固定锚一致", digest == _CONTRACT_DIGEST_PIN,
           digest[:16] + " != " + _CONTRACT_DIGEST_PIN[:16])
        cov = contract.get("coverage_model", {})
        ck("G13 语料路径口径一致",
           cov.get("corpus_path") == FIXTURE_DIR
           and cov.get("expected_results_path") == FIXTURE_DIR + "/expected-results.json",
           str(cov.get("corpus_path")))

    # G14 共享语料齐全且摘要与门禁固定锚一致
    cdigest, missing = corpus_digest(BASE)
    ck("G14 共享语料齐全", cdigest is not None, missing)
    if cdigest is not None:
        ck("G14 语料摘要与门禁固定锚一致", cdigest == _CORPUS_DIGEST_PIN,
           cdigest[:16] + " != " + _CORPUS_DIGEST_PIN[:16])
        ck("G14 契约记录的语料摘要与实算一致",
           contract is not None and contract.get("test_corpus_sha256") == cdigest,
           str(contract.get("test_corpus_sha256"))[:16] if contract else "contract unavailable")


    # 第十八轮：工具完整性、可信基线、测试集锁与差分载荷的固定锚
    for rel, label, pin, excl in (
        ("standards/verification-tool-manifest.json", "校验工具清单",
         _TOOL_MANIFEST_DIGEST_PIN, ("canonical_sha256", "release_commit")),
        ("standards/contract-baseline.lock.json", "可信基线锁",
         _BASELINE_LOCK_DIGEST_PIN, ("canonical_sha256", "release_commit")),
        ("tests/contract-fixtures/fixture_baseline.lock.json", "测试集可信锁",
         _FIXTURE_LOCK_DIGEST_PIN, ("canonical_sha256", "release_commit")),
        ("reports/release/conformance-payload.json", "差分载荷",
         _PAYLOAD_DIGEST_PIN, ("conformance_payload_sha256",)),
    ):
        target = os.path.join(BASE, rel.replace("/", os.sep))
        if not os.path.isfile(target):
            ck(label + "存在", False, rel)
            continue
        try:
            obj = load_json_strict(open(target, encoding="utf-8").read())
            if rel == "standards/verification-tool-manifest.json":
                obj = {k: v for k, v in obj.items()
                       if k not in ("canonical_sha256", "release_commit", "repositories")}
                actual = canonical_digest(obj, ())
            else:
                actual = canonical_digest(obj, excl)
        except Exception as exc:
            ck(label + "可解析", False, str(exc))
            continue
        ck(label + "可解析", True)
        ck(label + "摘要与门禁固定锚一致", actual == pin,
           actual[:16] + " != " + pin[:16])

    passed = sum(1 for _, ok, _ in results if ok)
    print("PASS=%d/%d" % (passed, len(results)))
    for name, ok, info in results:
        if not ok:
            print("  FAIL:", name, info)
    return 0 if passed == len(results) else 2


if __name__ == "__main__":
    sys.exit(main())
