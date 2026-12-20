# -*- coding: utf-8 -*-
"""Contract version governance check (identical in every applying repository).

Four conditions stay independent: version monotonicity, lock digest, gate anchor
and cross-repository byte identity. This script adds an immutable trusted
baseline and a machine-checkable change class derived from both the contract
diff and the behaviour result digest.

Offline conditions include V1-V10 plus V13-V17. Online conditions V11-V12
verify the canonical source commit and that the local baseline copy is exactly
what the trusted baseline commit published. An unreachable source is
INDETERMINATE, never PASS.
"""
import hashlib
import json
import os
import re
import sys
import time
import unicodedata
import urllib.error
import urllib.request

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONTRACT_REL = "standards/public-risk-rule-contract.json"
LOCK_REL = "standards/public-risk-rule-contract.lock.json"
BASELINE_LOCK_REL = "standards/contract-baseline.lock.json"
BASELINE_CONTRACT_REL = "standards/baseline/public-risk-rule-contract.2.1.0.json"
CONFORMANCE_TOOL_REL = "tools/contract_conformance.py"
FIXTURE_DIR = "tests/contract-fixtures"
CORPUS_FILES = ("positive.json", "negative.json", "exclusions.json",
                "boundary.json", "coverage.json", "expected-results.json")
REGISTERED_CANON_IDS = {"OV-CANONICAL-JSON-1"}
SEMANTIC_KEYS = ("rule_categories", "exclusions", "self_check")
FORMAT_KEYS = ("canonicalization",)
DOC_KEYS = ("title", "statement", "changelog", "governance", "change_control",
            "source_anchor")

results = []


def ck(name, ok, info=""):
    results.append((name, bool(ok), info))


def _no_dup_pairs(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate key: " + str(key))
        out[key] = value
    return out


def load_json_strict(text):
    if text.startswith("\ufeff"):
        raise ValueError("byte order mark is not allowed")
    return json.loads(text, object_pairs_hook=_no_dup_pairs)


def canonical_digest(obj, excluded_keys=("canonical_sha256",)):
    body = {k: v for k, v in obj.items() if k not in excluded_keys}
    canon = json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


def corpus_digest(base):
    mapping = {}
    for name in CORPUS_FILES:
        rel = FIXTURE_DIR + "/" + name
        path = os.path.join(base, rel.replace("/", os.sep))
        if not os.path.isfile(path):
            return None
        with open(path, "rb") as fh:
            mapping[rel] = hashlib.sha256(fh.read()).hexdigest()
    return canonical_digest(mapping)


def has_float(obj):
    if isinstance(obj, float):
        return True
    if isinstance(obj, dict):
        return any(has_float(v) for v in obj.values())
    if isinstance(obj, list):
        return any(has_float(v) for v in obj)
    return False


def semver(text):
    parts = str(text).split(".")
    if len(parts) != 3 or not all(p.isdigit() for p in parts):
        return None
    return tuple(int(p) for p in parts)


def result_digest_anchor():
    path = os.path.join(BASE, CONFORMANCE_TOOL_REL.replace("/", os.sep))
    if not os.path.isfile(path):
        return None
    text = open(path, encoding="utf-8").read()
    m = re.search(r'_RESULT_DIGEST_PIN\s*=\s*"([0-9a-f]{64})"', text)
    return m.group(1) if m else None


def classify(baseline, current, baseline_result, current_result):
    if baseline == current:
        return "NO_CHANGE"
    if canonical_digest(baseline) == canonical_digest(current):
        return "NO_CHANGE"
    if set(baseline) != set(current) or baseline.get("schema_version") != current.get("schema_version"):
        return "SCHEMA_CHANGE"
    if baseline_result and current_result and baseline_result != current_result:
        return "RULE_SEMANTIC_CHANGE"
    if any(baseline.get(k) != current.get(k) for k in SEMANTIC_KEYS + FORMAT_KEYS):
        return "RULE_SEMANTIC_CHANGE"
    if baseline.get("test_corpus_sha256") != current.get("test_corpus_sha256"):
        return "COVERAGE_CHANGE"
    return "DOCUMENTATION_CHANGE"


def _get(url, headers, timeout=45):
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def _try(url, headers):
    try:
        return _get(url, headers)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None
        raise


def fetch_file(repo, ref, rel):
    headers = {"User-Agent": "oceanverify-contract-version"}
    token = os.environ.get("GITHUB_TOKEN")
    errors = []
    for attempt in range(2):
        try:
            return _try("https://raw.githubusercontent.com/%s/%s/%s" % (repo, ref, rel), headers)
        except Exception as exc:  # noqa: BLE001 - reported, never swallowed
            errors.append("raw: " + str(exc))
            time.sleep(1 + attempt)
    api_headers = dict(headers)
    api_headers["Accept"] = "application/vnd.github.raw"
    if token:
        api_headers["Authorization"] = "Bearer " + token
    try:
        return _try("https://api.github.com/repos/%s/contents/%s?ref=%s" % (repo, rel, ref), api_headers)
    except Exception as exc:  # noqa: BLE001 - reported, never swallowed
        errors.append("api: " + str(exc))
    raise RuntimeError("; ".join(errors[-2:]))


def main():
    offline = "--offline" in sys.argv[1:]
    cpath = os.path.join(BASE, CONTRACT_REL.replace("/", os.sep))
    lpath = os.path.join(BASE, LOCK_REL.replace("/", os.sep))
    if not os.path.isfile(cpath):
        print("CONTRACT_MISSING", CONTRACT_REL)
        return 1
    if not os.path.isfile(lpath):
        print("LOCK_MISSING", LOCK_REL)
        return 1
    with open(cpath, "rb") as fh:
        contract_bytes = fh.read()
    contract_text = contract_bytes.decode("utf-8")
    try:
        contract = load_json_strict(contract_text)
    except Exception as exc:  # noqa: BLE001 - reported, never swallowed
        print("CONTRACT_UNPARSEABLE", exc)
        return 2
    try:
        with open(lpath, encoding="utf-8") as fh:
            lock = load_json_strict(fh.read())
    except Exception as exc:  # noqa: BLE001 - reported, never swallowed
        ck("V1 版本锁可解析（拒绝重复键与 BOM）", False, str(exc))
        lock = None

    digest = canonical_digest(contract)
    if lock is not None:
        ck("V1 版本锁可解析（拒绝重复键与 BOM）", True)
        ck("V2 锁与契约同标识", lock.get("contract_id") == contract.get("contract_id"),
           str(lock.get("contract_id")))
        ck("V3 锁版本与契约版本一致", lock.get("contract_version") == contract.get("contract_version"),
           "lock=%s contract=%s" % (lock.get("contract_version"), contract.get("contract_version")))
        ck("V4 锁摘要等于重算摘要", lock.get("contract_sha256") == digest,
           str(lock.get("contract_sha256"))[:16] + " != " + digest[:16])
        cpath_rel = lock.get("canonical_path")
        local_canon = os.path.join(BASE, str(cpath_rel).replace("/", os.sep)) if cpath_rel else None
        same = bool(local_canon and os.path.isfile(local_canon)
                    and open(local_canon, "rb").read() == contract_bytes)
        ck("V10 锁声明的规范路径存在且字节一致", same, str(cpath_rel))

    ck("V5 契约摘要字段等于重算摘要", contract.get("canonical_sha256") == digest,
       str(contract.get("canonical_sha256"))[:16] + " != " + digest[:16])
    ck("V6 规范化标识已登记",
       contract.get("canonicalization", {}).get("canonicalization_id") in REGISTERED_CANON_IDS,
       str(contract.get("canonicalization", {}).get("canonicalization_id")))
    ck("V7 契约无浮点值", not has_float(contract))
    ck("V8 契约文本为 NFC", unicodedata.normalize("NFC", contract_text) == contract_text)
    cdigest = corpus_digest(BASE)
    ck("V9 契约记录的语料摘要等于重算值",
       cdigest is not None and contract.get("test_corpus_sha256") == cdigest,
       str(contract.get("test_corpus_sha256"))[:16])

    baseline_path = os.path.join(BASE, BASELINE_LOCK_REL.replace("/", os.sep))
    baseline_contract_path = os.path.join(BASE, BASELINE_CONTRACT_REL.replace("/", os.sep))
    baseline = None
    if not os.path.isfile(baseline_path) or not os.path.isfile(baseline_contract_path):
        ck("V13 可信基线文件齐全", False)
    else:
        with open(baseline_path, encoding="utf-8") as fh:
            baseline_lock = load_json_strict(fh.read())
        baseline_digest = canonical_digest(baseline_lock, ("canonical_sha256", "release_commit"))
        ck("V13 可信基线文件齐全且锁自洽",
           baseline_lock.get("canonical_sha256") == baseline_digest
           and re.fullmatch(r"[0-9a-f]{40}", str(baseline_lock.get("trusted_baseline_commit"))) is not None,
           str(baseline_lock.get("trusted_baseline_commit"))[:12])
        raw = open(baseline_contract_path, "rb").read()
        baseline = load_json_strict(raw.decode("utf-8"))
        ck("V14 基线契约副本摘要与锁一致",
           canonical_digest(baseline) == baseline_lock.get("baseline_contract_sha256"),
           str(baseline_lock.get("baseline_contract_sha256"))[:16])
        current_result = result_digest_anchor()
        change_class = classify(baseline, contract,
                                baseline_lock.get("baseline_result_digest"), current_result)
        print("CHANGE_CLASS=" + change_class)
        cur_v, base_v = semver(contract.get("contract_version")), semver(baseline.get("contract_version"))
        ck("V15 版本号可解析", cur_v is not None and base_v is not None,
           "%s / %s" % (contract.get("contract_version"), baseline.get("contract_version")))
        if cur_v and base_v:
            if change_class == "NO_CHANGE":
                ck("V16 无变化不得升版", cur_v == base_v)
            elif change_class == "RULE_SEMANTIC_CHANGE" or change_class == "INCOMPATIBLE_CHANGE":
                ck("V16 语义或行为变化必须升主版本", cur_v[0] > base_v[0],
                   "%s -> %s" % (base_v, cur_v))
            elif change_class == "SCHEMA_CHANGE":
                ck("V16 结构变化必须升 schema_version 且至少升次版本",
                   baseline.get("schema_version") != contract.get("schema_version") and cur_v >= base_v)
            elif change_class == "COVERAGE_CHANGE":
                ck("V16 覆盖变化必须升次版本", cur_v >= base_v and cur_v[1] > base_v[1],
                   "%s -> %s" % (base_v, cur_v))
            else:
                ck("V16 文档变化不得升主版本", cur_v[0] == base_v[0] and cur_v > base_v)
        ck("V17 行为摘要变化必须归类为语义变化",
           not (baseline_lock.get("baseline_result_digest") != current_result
                and change_class not in ("RULE_SEMANTIC_CHANGE", "INCOMPATIBLE_CHANGE")))

    review = False
    if not offline and lock is not None:
        src = lock.get("canonical_source")
        commit = lock.get("canonical_commit")
        rel = lock.get("canonical_path")
        try:
            remote = fetch_file(src, commit, rel)
        except Exception as exc:  # noqa: BLE001 - reported, never swallowed
            print("CANONICAL_SOURCE_UNREACHABLE", str(exc)[:200])
            return 1
        ck("V11 规范源提交发布的契约与本地字节一致",
           remote is not None and remote == contract_bytes, str(src) + "@" + str(commit)[:8])
        if baseline is not None:
            try:
                trusted = fetch_file(src, baseline_lock.get("trusted_baseline_commit"), rel)
            except Exception as exc:  # noqa: BLE001 - reported, never swallowed
                print("BASELINE_UNREACHABLE", str(exc)[:200])
                return 1
            ck("V12 可信基线提交发布的契约与本地副本一致",
               trusted is not None and trusted == open(baseline_contract_path, "rb").read())

    passed = sum(1 for _, ok, _ in results if ok)
    print("PASS=%d/%d" % (passed, len(results)))
    for name, ok, info in results:
        if not ok:
            print("  FAIL:", name, info)
    if review:
        print("VERSION_GOVERNANCE=REVIEW_REQUIRED")
        return 3
    if passed != len(results):
        print("VERSION_GOVERNANCE=BLOCKED")
        return 2
    print("VERSION_GOVERNANCE=OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
