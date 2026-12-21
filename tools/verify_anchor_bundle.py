# -*- coding: utf-8 -*-
"""OVC-11A: internal check of the offline anchor publication bundle.

The bundle of OVC-11A holds the whole evidence of one publication of the
external anchor. This check confirms that the bundle is intact and that it is
self consistent: every file agrees with the digest the manifest gives it, the
manifest agrees with the schema of the bundle, the formats the manifest names
are formats this verifier knows, and a consistency proof that the manifest
claims to be valid is recomputed rather than taken on trust.

The bytes of the anchor are not part of the bundle. They live outside the
archive that the anchor describes, and the reader supplies them. When they
are supplied, the binding of the bundle to the anchor is checked as well.

  python tools/verify_anchor_bundle.py
  python tools/verify_anchor_bundle.py --anchor /path/to/external-anchor.json

Status: MATCH / MISMATCH / INDETERMINATE / BLOCKED. Never PASS.
Software and evidence layer only. A MATCH states that the evidence agrees with
itself. It is not an audit opinion, not an engineering validity statement, not
a safety claim, not a regulatory statement and not a statement that the
publisher is trustworthy.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE / "verify"))
import anchor_bundle  # noqa: E402
import bundle_schema  # noqa: E402
import transparency_log as log  # noqa: E402

BUNDLE_REL = "reports/release/anchor-publication"
SCHEMA_REL = "verify/anchor-bundle.schema.json"
RECORD_REL = "reports/release/anchor-publication.json"
TRUST_ROOTS_REL = "reports/release/trust-roots.json"

# The formats this verifier knows how to read. A bundle that names anything
# else is refused, not read with a guess.
SUPPORTED_LOG_API = ("v1",)
SUPPORTED_ENTRY_FORMAT = ("hashedrekord/v0.0.1",)
SUPPORTED_CHECKPOINT_FORMAT = ("signed-note/v1",)
SUPPORTED_TIMESTAMP_MECHANISM = ("rfc3161",)
SUPPORTED_PROFILE = ("OV-ANCHOR-VERIFICATION-PROFILE-1",)
TRUST_ROOTS_SCHEMA = "OV-TRUST-ROOTS-1"

# The kinds of source this check knows how to read. A source of another kind
# is not read with a guess: it stays unread and the check stays undecided.
SOURCE_KINDS = ("sigstore-tuf-repository", "log-public-key-endpoint",
                 "authority-root-certificate", "authority-leaf-certificate")

# The files a bundle has to hold. A file that is missing cannot be digested
# and is not a bundle.
REQUIRED_FILES = (
    "anchor-digest.json",
    "published-tree-head.json",
    "rekor-entry.json",
    "inclusion-proof.json",
    "checkpoint.txt",
    "checkpoint-public-key",
    "publisher-certificate.pem",
    "publisher-signature",
    "consistency-proof.json",
    "timestamp-proof.json",
    "publisher-key-timestamp.json",
    "timestamp-authority-certificate.pem",
    "timestamp-authority-root.pem",
)


def _load(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8")), ""
    except Exception as exc:  # noqa: BLE001 - reported, never swallowed
        return None, type(exc).__name__


def check_integrity(bundle_dir: Path, schema_path: Path, record_path: Path) -> tuple:
    """The integrity of the bundle itself; return (status, findings)."""
    findings = []
    schema, error = _load(schema_path)
    if schema is None:
        return "BLOCKED", ["BUNDLE_SCHEMA_UNREADABLE:" + error]
    manifest, error = _load(bundle_dir / "bundle-manifest.json")
    if manifest is None:
        return "BLOCKED", ["BUNDLE_MANIFEST_UNREADABLE:" + error]

    try:
        failures = bundle_schema.validate(manifest, schema)
    except bundle_schema.SchemaError as exc:
        return "BLOCKED", ["BUNDLE_SCHEMA_UNSUPPORTED:" + str(exc)]
    for failure in failures:
        findings.append("BUNDLE_SCHEMA_VIOLATION:" + failure)

    unsupported = []
    if manifest.get("verification_profile_version") not in SUPPORTED_PROFILE:
        unsupported.append("verification_profile_version")
    if manifest.get("log_api_generation") not in SUPPORTED_LOG_API:
        unsupported.append("log_api_generation")
    if manifest.get("entry_format_version") not in SUPPORTED_ENTRY_FORMAT:
        unsupported.append("entry_format_version")
    if manifest.get("checkpoint_format_version") not in SUPPORTED_CHECKPOINT_FORMAT:
        unsupported.append("checkpoint_format_version")
    if manifest.get("timestamp_mechanism") not in SUPPORTED_TIMESTAMP_MECHANISM:
        unsupported.append("timestamp_mechanism")
    if unsupported:
        findings.append("BUNDLE_FORMAT_UNSUPPORTED:" + ",".join(sorted(unsupported)))
        return "BLOCKED", findings

    files = manifest.get("files") or {}
    for name in REQUIRED_FILES:
        if name not in files:
            findings.append("BUNDLE_FILE_NOT_DECLARED:" + name)
    for name in sorted(files):
        path = bundle_dir / name
        if not path.is_file():
            findings.append("BUNDLE_FILE_MISSING:" + name)
            continue
        raw = path.read_bytes()
        if hashlib.sha256(raw).hexdigest() != (files[name] or {}).get("sha256"):
            findings.append("BUNDLE_FILE_DIGEST_MISMATCH:" + name)
        elif len(raw) != (files[name] or {}).get("size_bytes"):
            findings.append("BUNDLE_FILE_SIZE_MISMATCH:" + name)

    # The state of the log at the moment of the publication is in the bundle
    # and in the publication record, and the two have to agree. A bundle that
    # carries another state would make its consistency proof prove something
    # else.
    head, error = _load(bundle_dir / "published-tree-head.json")
    record, error2 = _load(record_path)
    if head is not None and record is not None:
        published = record.get("tree_head_at_publication") or {}
        for field in ("tree_size", "root_hash"):
            if head.get(field) != published.get(field):
                findings.append("PUBLISHED_TREE_HEAD_DOES_NOT_MATCH_THE_RECORD:%s" % field)

    if findings:
        return "MISMATCH", findings
    return "MATCH", findings


def check_consistency(bundle_dir: Path) -> tuple:
    """Recompute the consistency proof the bundle carries; return (status, findings)."""
    findings = []
    consistency, error = _load(bundle_dir / "consistency-proof.json")
    inclusion, error2 = _load(bundle_dir / "inclusion-proof.json")
    published, error3 = _load(bundle_dir / "published-tree-head.json")
    if consistency is None or inclusion is None or published is None:
        return "INDETERMINATE", ["CONSISTENCY_INPUTS_UNREADABLE"]
    status = str(consistency.get("status"))
    if status != "VALID":
        # The bundle says the proof cannot be checked. That is an open state
        # and not a failure, but it is not a verified proof either.
        findings.append("CONSISTENCY_PROOF_NOT_VERIFIABLE:%s" % status)
        return "INDETERMINATE", findings
    try:
        hashes = [bytes.fromhex(item) for item in consistency.get("hashes") or []]
        old_size = int(published.get("tree_size"))
        old_root = bytes.fromhex(str(published.get("root_hash")))
        new_size = int(inclusion.get("tree_size"))
        new_root = bytes.fromhex(str(inclusion.get("root_hash")))
    except Exception as exc:  # noqa: BLE001
        return "MISMATCH", ["CONSISTENCY_ROOTS_UNREADABLE:" + type(exc).__name__]
    holds, reason = log.verify_consistency(old_size, new_size, hashes, old_root, new_root)
    if not holds:
        findings.append("CONSISTENCY_PROOF_DOES_NOT_HOLD:" + reason)
        return "MISMATCH", findings
    findings.append("CONSISTENCY_PROOF_RECOMPUTED")
    return "MATCH", findings


def check_trust_roots(bundle_dir: Path, trust_roots_path: Path) -> tuple:
    """Compare the trust roots of the bundle with the ones that were fixed.

    A file that travels with the bundle is not a trust root. The key of the
    log and the certificates of the time stamp authority are checked against
    digests that were fixed before the bundle arrived, and a bundle that
    carries another key or another root is refused.

    A trust root that was not fixed beforehand is not checked at all, and that
    is reported as an undecided state rather than as a match: the bundle may
    be self consistent, and that is all that can be said about it.
    """
    findings = []
    roots, error = _load(trust_roots_path)
    if roots is None:
        return "BLOCKED", ["TRUST_ROOTS_UNREADABLE:" + error]
    if roots.get("trust_roots_schema") != TRUST_ROOTS_SCHEMA:
        return "BLOCKED", ["TRUST_ROOTS_SCHEMA_UNEXPECTED:%s" % roots.get("trust_roots_schema")]

    states = []

    expected = str((roots.get("log_public_key") or {}).get("sha256") or "")
    key_path = bundle_dir / "checkpoint-public-key"
    if not expected:
        findings.append("TRUST_ROOT_LOG_KEY_NOT_PINNED")
        states.append("INDETERMINATE")
    elif not key_path.is_file():
        findings.append("LOG_PUBLIC_KEY_MISSING")
        states.append("INDETERMINATE")
    else:
        try:
            key = log.public_key_from_pem(key_path.read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001
            findings.append("LOG_PUBLIC_KEY_UNREADABLE:" + type(exc).__name__)
            states.append("INDETERMINATE")
        else:
            if key["fingerprint"] != expected:
                findings.append("LOG_PUBLIC_KEY_IS_NOT_THE_PINNED_KEY")
                states.append("MISMATCH")
            else:
                findings.append("LOG_PUBLIC_KEY_MATCHES_THE_PINNED_KEY")
                states.append("MATCH")

    pinned = set()
    for entry in roots.get("timestamp_roots") or []:
        for field in ("sha256", "root_certificate_sha256"):
            value = str(entry.get(field) or "")
            if value:
                pinned.add(value)
    root_path = bundle_dir / "timestamp-authority-root.pem"
    if not pinned:
        findings.append("TRUST_ROOT_TIMESTAMP_ROOT_NOT_PINNED")
        states.append("INDETERMINATE")
    elif not root_path.is_file():
        findings.append("TIME_STAMP_ROOT_MISSING")
        states.append("INDETERMINATE")
    else:
        try:
            der = log.pem_body(root_path.read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001
            findings.append("TIME_STAMP_ROOT_UNREADABLE:" + type(exc).__name__)
            states.append("INDETERMINATE")
        else:
            digest = hashlib.sha256(der).hexdigest()
            if digest not in pinned:
                findings.append("TIME_STAMP_ROOT_IS_NOT_A_PINNED_ROOT")
                states.append("MISMATCH")
            else:
                findings.append("TIME_STAMP_ROOT_MATCHES_A_PINNED_ROOT")
                states.append("MATCH")

    if "MISMATCH" in states:
        return "MISMATCH", findings
    if "INDETERMINATE" in states:
        return "INDETERMINATE", findings
    return "MATCH", findings


def _tuf_targets_metadata_url(repo_url: str) -> tuple:
    """Find the address of the signed targets metadata of a TUF repository.

    The repository names its own metadata in an index. The version that the
    index names last is the current one.
    """
    status, body = log.http_get(repo_url)
    if status != 200:
        return None, "REPOSITORY_UNREACHABLE:%d" % status
    text = body.decode("utf-8", "replace")
    names = sorted({int(item) for item in re.findall(r"(\d+)\.targets\.json", text)})
    if not names:
        return None, "TARGETS_METADATA_NOT_NAMED"
    return "%s/%d.targets.json" % (repo_url.rstrip("/"), names[-1]), ""


def _tuf_target_url(repo_url: str, target: str) -> tuple:
    """Find the address of one target in a TUF repository.

    The target is named, not addressed. The address carries the digest of the
    file and therefore changes when the file changes, so a reader who fixes an
    address fixes a digest, and a reader who fixes a digest has to look the
    address up.
    """
    metadata_url, error = _tuf_targets_metadata_url(repo_url)
    if metadata_url is None:
        return None, error
    status, body = log.http_get(metadata_url)
    if status != 200:
        return None, "TARGETS_METADATA_UNREACHABLE:%d" % status
    try:
        targets = json.loads(body.decode("utf-8"))["signed"]["targets"]
    except Exception as exc:  # noqa: BLE001
        return None, "TARGETS_METADATA_UNREADABLE:%s" % type(exc).__name__
    entry = targets.get(target)
    if not isinstance(entry, dict):
        return None, "TARGET_NOT_NAMED:%s" % target
    digest = str((entry.get("hashes") or {}).get("sha256") or "")
    if not digest:
        return None, "TARGET_DIGEST_NOT_DECLARED:%s" % target
    return "%s/targets/%s.%s" % (repo_url.rstrip("/"), digest, target), ""


def _check_log_key_source(source: dict, expected: str) -> tuple:
    """Read the key of the log from one declared source and compare it."""
    kind = str(source.get("kind") or "")
    url = str(source.get("url") or "")
    if kind == "sigstore-tuf-repository":
        target = str(source.get("target") or "")
        if not target:
            return "UNREADABLE", "TRUST_ROOT_SOURCE_TARGET_NOT_NAMED:%s" % url
        target_url, error = _tuf_target_url(url, target)
        if target_url is None:
            return "UNREADABLE", "TRUST_ROOT_SOURCE_UNREADABLE:%s:%s" % (url, error)
        url = target_url
    elif kind != "log-public-key-endpoint":
        return "UNREADABLE", "TRUST_ROOT_SOURCE_KIND_UNKNOWN:%s" % kind
    status, body = log.http_get(url)
    if status != 200:
        return "UNREACHABLE", "TRUST_ROOT_SOURCE_UNREACHABLE:%s:%d" % (url, status)
    text = body.decode("utf-8", "replace").strip()
    try:
        key = log.public_key_from_pem(text)
    except Exception as exc:  # noqa: BLE001
        return "UNREADABLE", "TRUST_ROOT_SOURCE_UNREADABLE:%s:%s" % (url, type(exc).__name__)
    if key["fingerprint"] != expected:
        return "MISMATCH", "TRUST_ROOT_SOURCE_SERVES_ANOTHER_KEY:%s" % url
    return "MATCH", "TRUST_ROOT_SOURCE_MATCHES_THE_PINNED_KEY:%s" % url


def _check_certificate_source(source: dict, pinned) -> tuple:
    """Read a certificate from one declared source and compare it."""
    url = str(source.get("url") or "")
    status, body = log.http_get(url)
    if status != 200:
        return "UNREACHABLE", "TRUST_ROOT_SOURCE_UNREACHABLE:%s:%d" % (url, status)
    try:
        der = log.pem_body(body.decode("utf-8", "replace"))
    except Exception as exc:  # noqa: BLE001
        return "UNREADABLE", "TRUST_ROOT_SOURCE_UNREADABLE:%s:%s" % (url, type(exc).__name__)
    digest = hashlib.sha256(der).hexdigest()
    if digest not in pinned:
        return "MISMATCH", "TRUST_ROOT_SOURCE_SERVES_ANOTHER_ROOT:%s" % url
    return "MATCH", "TRUST_ROOT_SOURCE_MATCHES_A_PINNED_ROOT:%s" % url


def check_trust_root_sources(trust_roots_path: Path) -> tuple:
    """Fetch the declared sources and compare their digests with the pinned ones.

    This check needs the network. It says two things: that the digest that was
    fixed still is the digest of the authority that serves it, and that a
    rotation of a key would be seen. It does not make the source independent:
    the source that serves the key of the log belongs to the operator of the
    log, and the record says so.

    Every source is read the way its kind says it has to be read. A source of
    a kind this check does not know is not read with a guess: it is left
    unread and the check stays undecided.
    """
    findings = []
    roots, error = _load(trust_roots_path)
    if roots is None:
        return "BLOCKED", ["TRUST_ROOTS_UNREADABLE:" + error]
    if roots.get("trust_roots_schema") != TRUST_ROOTS_SCHEMA:
        return "BLOCKED", ["TRUST_ROOTS_SCHEMA_UNEXPECTED:%s" % roots.get("trust_roots_schema")]

    checked = 0
    mismatched = False

    entry = roots.get("log_public_key") or {}
    expected = str(entry.get("sha256") or "")
    work = []
    for source in entry.get("out_of_band_sources") or []:
        work.append((str(source.get("kind") or ""), source, expected, None))
    for item in roots.get("timestamp_roots") or []:
        root_digests = set()
        leaf_digests = set()
        for field in ("sha256", "root_certificate_sha256"):
            value = str(item.get(field) or "")
            if value:
                root_digests.add(value)
        value = str(item.get("leaf_certificate_sha256") or "")
        if value:
            leaf_digests.add(value)
        for source in item.get("out_of_band_sources") or []:
            kind = str(source.get("kind") or "")
            pinned = leaf_digests if kind == "authority-leaf-certificate" else root_digests
            work.append((kind, source, "", pinned))

    for kind, source, expected_key, pinned in work:
        if kind not in SOURCE_KINDS:
            findings.append("TRUST_ROOT_SOURCE_KIND_UNKNOWN:%s" % kind)
            continue
        if kind in ("sigstore-tuf-repository", "log-public-key-endpoint"):
            if not expected_key:
                findings.append("TRUST_ROOT_LOG_KEY_NOT_PINNED")
                continue
            state, finding = _check_log_key_source(source, expected_key)
        else:
            if not pinned:
                findings.append("TRUST_ROOT_TIMESTAMP_ROOT_NOT_PINNED")
                continue
            state, finding = _check_certificate_source(source, pinned)
        findings.append(finding)
        if state == "MATCH":
            checked += 1
        elif state == "MISMATCH":
            mismatched = True

    if mismatched:
        return "MISMATCH", findings
    if not checked:
        findings.append("TRUST_ROOT_SOURCE_NOT_CHECKED")
        return "INDETERMINATE", findings
    return "MATCH", findings


def main() -> int:
    parser = argparse.ArgumentParser(
        description="OVC-11A internal check of the offline anchor publication bundle.")
    parser.add_argument("--bundle", help="directory of the bundle")
    parser.add_argument("--anchor", help="file of the anchor bytes, when the reader holds them")
    parser.add_argument("--schema", help="path of the schema of the manifest")
    parser.add_argument("--record", help="path of the publication record of OVC-10")
    parser.add_argument("--trust-roots", help="path of the record of the trust roots")
    parser.add_argument("--check-sources", action="store_true",
                        help="fetch the declared trust root sources and compare them")
    args = parser.parse_args()

    bundle_dir = Path(args.bundle) if args.bundle else (BASE / BUNDLE_REL)
    schema_path = Path(args.schema) if args.schema else (BASE / SCHEMA_REL)
    record_path = Path(args.record) if args.record else (BASE / RECORD_REL)
    trust_roots_path = Path(args.trust_roots) if args.trust_roots else (BASE / TRUST_ROOTS_REL)
    if not bundle_dir.is_dir():
        print("BUNDLE_INTEGRITY=BLOCKED")
        print("  BUNDLE_DIRECTORY_MISSING:%s" % bundle_dir)
        print("ANCHOR_BUNDLE=BLOCKED")
        return 3

    status, findings = check_integrity(bundle_dir, schema_path, record_path)
    print("BUNDLE_INTEGRITY=" + status)
    for finding in findings:
        print("  " + finding)

    consistency_status, consistency_findings = check_consistency(bundle_dir)
    print("BUNDLE_CONSISTENCY=" + consistency_status)
    for finding in consistency_findings:
        print("  " + finding)

    trust_status, trust_findings = check_trust_roots(bundle_dir, trust_roots_path)
    print("BUNDLE_TRUST_ROOTS=" + trust_status)
    for finding in trust_findings:
        print("  " + finding)

    if args.check_sources:
        source_status, source_findings = check_trust_root_sources(trust_roots_path)
        print("TRUST_ROOT_SOURCES=" + source_status)
        for finding in source_findings:
            print("  " + finding)
        if source_status == "MISMATCH":
            trust_status = "MISMATCH"

    binding_status = "INDETERMINATE"
    if args.anchor:
        report = anchor_bundle.verify(bundle_dir, Path(args.anchor).resolve(), trust_roots_path)
        binding_status = report["status"]
        print("BUNDLE_BINDING=" + binding_status)
        for name in sorted(report["dimensions"]):
            print("  DIMENSION %-34s %s" % (name, report["dimensions"][name]))
        for name in sorted(report["checks"]):
            value = report["checks"][name]
            print("  CHECK %-36s %s" % (name, {True: "YES", False: "NO", None: "OPEN"}[value]))
        for finding in report["findings"]:
            print("  FINDING=" + finding)
    else:
        print("BUNDLE_BINDING=INDETERMINATE")
        print("  ANCHOR_BYTES_NOT_SUPPLIED:The bytes of the anchor are outside the "
              "bundle by design, so the binding of the bundle to the anchor is "
              "not evaluated here.")

    order = {"MATCH": 0, "INDETERMINATE": 1, "MISMATCH": 2, "BLOCKED": 3}
    overall = max([status, consistency_status, trust_status, binding_status],
                  key=lambda item: order[item])
    print("ANCHOR_BUNDLE=%s" % overall)
    # The verdict of the material that travels with the bundle and the verdict
    # on the global view of the log are two different claims. A consistency
    # proof that recomputes says that two given checkpoints agree; it does not
    # say that no observer was shown another view. The second claim has no
    # evidence in the bundle, so it is reported as undecided and is never
    # folded into the first one.
    print("OBSERVED_CHECKPOINT_CONSISTENCY=%s" % consistency_status)
    print("GLOBAL_LOG_CONSISTENCY=INDETERMINATE")
    print("  NO_INDEPENDENT_WITNESS:The bundle carries no checkpoint of an "
          "observer outside the operating domain of the log, so the question "
          "whether the log was shown a different view to a different observer "
          "cannot be decided from the bundle.")
    print("VERIFICATION_STATUS=%s" % overall)
    code = {"MATCH": 0, "INDETERMINATE": 0, "MISMATCH": 2, "BLOCKED": 3}[overall]
    print("PROCESS_EXIT_CODE=%d" % code)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
