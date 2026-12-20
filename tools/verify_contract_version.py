# -*- coding: utf-8 -*-
"""Contract version governance check (identical in every applying repository).

Version monotonicity, digest agreement with the lock, digest agreement with the
gate anchor and byte identity across repositories are independent conditions.
This script verifies the version and lock conditions; the gate verifies the
anchor conditions and the mirror check verifies byte identity.

Offline conditions (always verified):
  V1  the version lock parses strictly (no duplicate key, no BOM)
  V2  lock contract id equals the contract id
  V3  lock contract version equals the contract version
  V4  lock digest equals the recomputed canonical digest
  V5  the contract's own digest field equals the recomputed canonical digest
  V6  the canonicalisation identifier is registered
  V7  the contract contains no floating point value
  V8  the contract text is already in NFC
  V9  the corpus digest recorded in the contract equals the recomputed one
  V10 the canonical path named by the lock exists and is byte-identical

Online conditions (skipped only with --offline):
  V11 the canonical source repository at the locked commit publishes exactly
      the local contract bytes
  V12 against the previous commit that touched the contract in the canonical
      source: content change requires a version bump, a semantic change
      requires a major bump, a metadata change must not bump major, a structure
      change requires a schema version change, and a version bump without any
      content change is reported as REVIEW_REQUIRED

Exit 0 = pass, exit 2 = fail, exit 3 = review required, exit 1 = indeterminate.
An unreachable canonical source is never reported as pass.
"""
import hashlib
import json
import os
import sys
import time
import unicodedata
import urllib.error
import urllib.request

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONTRACT_REL = "standards/public-risk-rule-contract.json"
LOCK_REL = "standards/public-risk-rule-contract.lock.json"
FIXTURE_DIR = "tests/contract-fixtures"
CORPUS_FILES = ("positive.json", "negative.json", "exclusions.json",
                "boundary.json", "expected-results.json")
REGISTERED_CANON_IDS = {"OV-CANONICAL-JSON-1"}
SEMANTIC_KEYS = ("rule_categories", "exclusions", "self_check")
FORMAT_KEYS = ("canonicalization",)

results = []


def ck(name, ok, info=""):
    results.append((name, bool(ok), info))


def _no_dup_pairs(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("duplicate key: " + str(k))
        out[k] = v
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
    canon = json.dumps(mapping, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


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


def fetch_commits(repo, rel):
    headers = {"User-Agent": "oceanverify-contract-version",
               "Accept": "application/vnd.github+json"}
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = "Bearer " + token
    url = "https://api.github.com/repos/%s/commits?path=%s&per_page=30" % (repo, rel)
    return json.loads(_get(url, headers).decode("utf-8"))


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

        try:
            commits = fetch_commits(src, rel)
        except Exception as exc:  # noqa: BLE001 - reported, never swallowed
            print("CANONICAL_HISTORY_UNREACHABLE", str(exc)[:200])
            return 1
        shas = [c["sha"] for c in commits]
        if commit not in shas:
            print("LOCK_COMMIT_NOT_IN_HISTORY", str(commit)[:12])
            return 1
        idx = shas.index(commit)
        if idx + 1 >= len(shas):
            print("BASELINE=none (first published version)")
        else:
            prev_sha = shas[idx + 1]
            try:
                prev_bytes = fetch_file(src, prev_sha, rel)
            except Exception as exc:  # noqa: BLE001 - reported, never swallowed
                print("BASELINE_UNREACHABLE", str(exc)[:200])
                return 1
            prev = load_json_strict(prev_bytes.decode("utf-8"))
            cur_v = semver(contract.get("contract_version"))
            prev_v = semver(prev.get("contract_version"))
            ck("V12 基线版本号可解析", cur_v is not None and prev_v is not None,
               "%s / %s" % (contract.get("contract_version"), prev.get("contract_version")))
            if cur_v and prev_v:
                if prev_bytes == contract_bytes:
                    if cur_v != prev_v:
                        review = True
                        ck("V12 版本升级但内容未变（需人工复核）", False,
                           "prev=%s cur=%s" % (prev_v, cur_v))
                    else:
                        ck("V12 内容与版本均未变", True)
                else:
                    ck("V12 内容变化必须提升版本", cur_v > prev_v,
                       "prev=%s cur=%s" % (prev_v, cur_v))
                    semantic_changed = any(prev.get(k) != contract.get(k) for k in SEMANTIC_KEYS)
                    format_changed = any(prev.get(k) != contract.get(k) for k in FORMAT_KEYS)
                    struct_changed = set(prev) != set(contract)
                    if semantic_changed:
                        ck("V12 语义变化必须提升主版本", cur_v[0] > prev_v[0],
                           "prev=%s cur=%s" % (prev_v, cur_v))
                    else:
                        ck("V12 非语义变化不得提升主版本", cur_v[0] == prev_v[0],
                           "prev=%s cur=%s" % (prev_v, cur_v))
                    if format_changed or struct_changed:
                        ck("V12 格式或结构变化必须提升 schema_version",
                           prev.get("schema_version") != contract.get("schema_version"),
                           "prev=%s cur=%s" % (prev.get("schema_version"),
                                               contract.get("schema_version")))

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
