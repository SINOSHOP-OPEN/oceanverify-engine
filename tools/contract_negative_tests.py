# -*- coding: utf-8 -*-
"""Contract negative tests (identical in every applying repository).

Each case copies the repository into a temporary directory, applies one
mutation and requires the corresponding check to refuse it. A mutation that
passes is a governance hole and makes this script fail.

Exit 0 = every mutation was refused, exit 2 = at least one mutation passed.
All checks run offline; no case depends on network reachability.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import hashlib
import tempfile

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONTRACT_REL = "standards/public-risk-rule-contract.json"
LOCK_REL = "standards/public-risk-rule-contract.lock.json"
FIXTURE_DIR = "tests/contract-fixtures"

# Injected sample strings carry the self-test marker so this file does not trip
# the gate's own self-coverage scan.
LEAK_UNIT = "the module carries 12 MPa"  # SELFTEST-SAMPLE
LEAK_FORM = "residual note: FE-07 pending"  # SELFTEST-SAMPLE

cases = []


def canon_digest(obj):
    body = {k: v for k, v in obj.items() if k != "canonical_sha256"}
    canon = json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


def write_json(path, obj):
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(obj, ensure_ascii=False, indent=2) + "\n")


def read_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def gate_name(root):
    names = sorted(fn for fn in os.listdir(root)
                   if re.fullmatch(r"gate[_a-zA-Z0-9]*\.py", fn))
    return names[0] if len(names) == 1 else None


def run(root, script, *args):
    r = subprocess.run([sys.executable, script] + list(args), cwd=root,
                       capture_output=True, text=True)
    return r.returncode, (r.stdout or "") + (r.stderr or "")


def case(name, mutate, script, args=()):
    cases.append((name, mutate, script, args))


def m_contract_rehash(root):
    p = os.path.join(root, CONTRACT_REL)
    obj = read_json(p)
    obj["title"] = "tampered title"
    obj["canonical_sha256"] = canon_digest(obj)
    write_json(p, obj)


def m_contract_dup_key(root):
    p = os.path.join(root, CONTRACT_REL)
    s = open(p, encoding="utf-8").read()
    s = s.replace('"schema_version": "1",', '"schema_version": "1",\n  "schema_version": "1",', 1)
    open(p, "w", encoding="utf-8").write(s)


def m_contract_bom(root):
    p = os.path.join(root, CONTRACT_REL)
    raw = open(p, "rb").read()
    open(p, "wb").write(b"\xef\xbb\xbf" + raw)


def m_contract_float(root):
    p = os.path.join(root, CONTRACT_REL)
    obj = read_json(p)
    obj["rule_categories"][0]["min_fraction_digits"] = 3.5
    obj["canonical_sha256"] = canon_digest(obj)
    write_json(p, obj)


def m_contract_non_nfc(root):
    p = os.path.join(root, CONTRACT_REL)
    obj = read_json(p)
    obj["title"] = "café"  # SELFTEST-SAMPLE
    obj["canonical_sha256"] = canon_digest(obj)
    write_json(p, obj)


def m_contract_bad_canon_id(root):
    p = os.path.join(root, CONTRACT_REL)
    obj = read_json(p)
    obj["canonicalization"]["canonicalization_id"] = "OV-CANONICAL-JSON-9"
    obj["canonical_sha256"] = canon_digest(obj)
    write_json(p, obj)


def m_contract_corpus_field(root):
    p = os.path.join(root, CONTRACT_REL)
    obj = read_json(p)
    obj["test_corpus_sha256"] = "0" * 64
    obj["canonical_sha256"] = canon_digest(obj)
    write_json(p, obj)


def m_lock_version(root):
    p = os.path.join(root, LOCK_REL)
    obj = read_json(p)
    obj["contract_version"] = "9.9.9"
    write_json(p, obj)


def m_lock_digest(root):
    p = os.path.join(root, LOCK_REL)
    obj = read_json(p)
    obj["contract_sha256"] = "0" * 64
    write_json(p, obj)


def m_contract_version_only(root):
    p = os.path.join(root, CONTRACT_REL)
    obj = read_json(p)
    obj["contract_version"] = "9.9.9"
    obj["canonical_sha256"] = canon_digest(obj)
    write_json(p, obj)


def m_corpus_added(root):
    p = os.path.join(root, FIXTURE_DIR, "positive.json")
    obj = read_json(p)
    obj["cases"].append({"id": "P99", "category": "RC-01", "text": "extra case"})
    write_json(p, obj)


def m_expected_changed(root):
    p = os.path.join(root, FIXTURE_DIR, "expected-results.json")
    obj = read_json(p)
    obj["results"]["P01"] = "ignore"
    write_json(p, obj)


def m_detector_weakened(root):
    g = gate_name(root)
    p = os.path.join(root, g)
    s = open(p, encoding="utf-8").read()
    s = s.replace(r'r"\b[0-9]+\.[0-9]{3,}\b"', r'r"\b[0-9]+\.[0-9]{4,}\b"')
    open(p, "w", encoding="utf-8").write(s)


def m_tool_leak(root):
    p = os.path.join(root, "tools", "verify_contract_mirror.py")
    s = open(p, encoding="utf-8").read()
    s = s.replace("SELF=", "LEAK = '" + LEAK_UNIT + "'\n    SELF=", 1)
    open(p, "w", encoding="utf-8").write(s)


def m_content_form(root):
    p = os.path.join(root, "README.md")
    s = open(p, encoding="utf-8").read()
    open(p, "w", encoding="utf-8").write(s + "\n\n" + LEAK_FORM + "\n")


def m_tool_changed(root):
    p = os.path.join(root, "tools", "verify_conformance.py")
    s = open(p, encoding="utf-8").read()
    open(p, "w", encoding="utf-8").write(s + "\n# tampered\n")


def m_baseline_short_commit(root):
    p = os.path.join(root, "standards", "contract-baseline.lock.json")
    obj = read_json(p)
    obj["trusted_baseline_commit"] = "abc123"
    write_json(p, obj)


def m_fixture_and_expected(root):
    p = os.path.join(root, FIXTURE_DIR, "positive.json")
    obj = read_json(p)
    obj["cases"].append({"id": "P98", "category": "RC-01", "text": "extra case"})
    write_json(p, obj)
    q = os.path.join(root, FIXTURE_DIR, "expected-results.json")
    exp = read_json(q)
    exp["results"]["P98"] = "detect"
    write_json(q, exp)


def m_history_removed(root):
    path = os.path.join(root, FIXTURE_DIR, "history")
    shutil.rmtree(path, ignore_errors=True)


def m_mutation_expected_changed(root):
    p = os.path.join(root, FIXTURE_DIR, "mutation-expected.json")
    obj = read_json(p)
    key = sorted(obj["results"])[0]
    obj["results"][key] = "detect" if obj["results"][key] == "ignore" else "ignore"
    write_json(p, obj)


def m_payload_result_changed(root):
    p = os.path.join(root, "reports", "release", "conformance-payload.json")
    obj = read_json(p)
    key = next(k for k in sorted(obj["fixture_results"])
               if obj["fixture_results"][k]["outcome"] == "ignore")
    obj["fixture_results"][key]["outcome"] = "detect"
    write_json(p, obj)


def m_version_rollback(root):
    p = os.path.join(root, CONTRACT_REL)
    obj = read_json(p)
    obj["contract_version"] = "2.1.0"
    obj["canonical_sha256"] = canon_digest(obj)
    write_json(p, obj)


def main():
    case("N01 契约被改且摘要同步重算", m_contract_rehash, "gate")
    case("N02 契约重复键", m_contract_dup_key, "gate")
    case("N03 契约带 BOM", m_contract_bom, "gate")
    case("N04 契约含浮点值", m_contract_float, "version")
    case("N05 契约非 NFC", m_contract_non_nfc, "version")
    case("N06 规范化标识未登记", m_contract_bad_canon_id, "version")
    case("N07 契约记录的语料摘要被改", m_contract_corpus_field, "version")
    case("N08 锁版本与契约不一致", m_lock_version, "version")
    case("N09 锁摘要与契约不一致", m_lock_digest, "version")
    case("N10 只提升版本不改内容", m_contract_version_only, "version")
    case("N11 共享语料被改", m_corpus_added, "gate")
    case("N12 期望结果被改", m_expected_changed, "gate")
    case("N13 检测器被削弱", m_detector_weakened, "conformance")
    case("N14 工具源码写入风险形式", m_tool_leak, "gate")
    case("N15 公开内容写入实现层编号", m_content_form, "gate")
    case("N16 校验工具源码被改", m_tool_changed, "tool-integrity")
    case("N17 可信基线提交不是完整 SHA", m_baseline_short_commit, "tool-integrity")
    case("N18 语料与期望结果同步篡改", m_fixture_and_expected, "fixture")
    case("N19 历史测试集被删除", m_history_removed, "fixture")
    case("N20 变异期望结果被改", m_mutation_expected_changed, "fixture")
    case("N21 差分载荷逐项结果被改", m_payload_result_changed, "payload")
    case("N22 契约版本回退且重算摘要", m_version_rollback, "version")

    failures = []
    with tempfile.TemporaryDirectory() as tmp:
        for name, mutate, target, args in cases:
            root = os.path.join(tmp, re.sub(r"\W+", "_", name))
            shutil.copytree(BASE, root, ignore=shutil.ignore_patterns(
                ".git", "__pycache__", ".pytest_cache", "build", "_backup_*"))
            mutate(root)
            if target == "gate":
                g = gate_name(root)
                if g is None:
                    failures.append(name + ": gate entry not unique")
                    continue
                code, out = run(root, g)
            elif target == "conformance":
                code, out = run(root, os.path.join("tools", "contract_conformance.py"))
            elif target == "tool-integrity":
                code, out = run(root, os.path.join("tools", "verify_tool_integrity.py"))
            elif target == "fixture":
                code, out = run(root, os.path.join("tools", "verify_fixture_baseline.py"))
            elif target == "payload":
                code, out = run(root, os.path.join("tools", "verify_conformance.py"))
            else:
                code, out = run(root, os.path.join("tools", "verify_contract_version.py"),
                                "--offline")
            refused = code != 0
            print("%-34s exit=%d %s" % (name, code, "REFUSED" if refused else "*** PASSED ***"))
            if not refused:
                failures.append(name)
                print(out[-800:])

    if failures:
        print("NEGATIVE_TESTS=BLOCKED " + ",".join(failures))
        return 2
    print("NEGATIVE_TESTS=OK cases=%d" % len(cases))
    return 0


if __name__ == "__main__":
    sys.exit(main())
