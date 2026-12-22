# -*- coding: utf-8 -*-
"""External release integrity anchor (OVC-07, R01/R02/R06/R07).

The release manifest, artifact list and replay report all live INSIDE the
archive they describe, so a single-repo edits all of them to stay internally
consistent. This anchor instead binds the shared, mirrored evidence in one
record that is byte-identical in both repositories and is cross-checked against
the counterpart repository by tools/verify_anchor_mirror.py:

  - full release commit (R02)
  - source archive SHA-256
  - release manifest SHA-256
  - conformance payload SHA-256 (shared, identical in both repositories)
  - contract and fixture baseline SHA-256
  - verification tool manifest canonical digest
  - artifact list SHA-256
  - publication tool manifest SHA-256
  - declared runtime identity (R07)

The anchor carries a self digest. A missing or unreachable counterpart is
INDETERMINATE, never PASS. Statuses describe software and evidence only.
"""
import json
import os
import platform
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import i18n_common as common
from atomic_write import atomic_write_bytes  # noqa: E402 - R28-03 atomic replace

ANCHOR_REL = "reports/release/release-anchor.json"
MANIFEST_REL = "reports/release/release-manifest.json"
PAYLOAD_REL = "reports/release/conformance-payload.json"
REPLAY_REL = "reports/release/replay-result.json"
ARTIFACT_REL = "reports/release/artifact-sha256.json"
PUB_MANIFEST_REL = "docs/i18n/publication-tool-manifest.json"
EXCLUDED = ("anchor_sha256", "checked_at")
# Declared runtime is a recorded fact about where the anchor was built; it is
# not re-derived during verification (CI uses a different Python/platform).
RECOMPARE_SKIP = EXCLUDED + ("declared_runtime",)


def raw_sha(rel):
    return common.file_digest(rel)


def canonical_excluding(rel, excluded):
    obj = common.load_json(rel)
    if obj is None:
        return None
    return common.digest_obj(obj, excluded)


def build():
    manifest = common.load_json(MANIFEST_REL)
    if manifest is None:
        return None, "release manifest missing"
    commit = str(manifest.get("release_commit", ""))
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        return None, "release commit must be a full 40-hex sha"
    values = {
        "anchor_schema": "OV-RELEASE-ANCHOR-1",
        "source_commit": commit,
        "source_archive_sha256": manifest.get("archive_sha256"),
        "release_manifest_sha256": raw_sha(MANIFEST_REL),
        "conformance_payload_sha256": canonical_excluding(
            PAYLOAD_REL, ("conformance_payload_sha256",)),
        "contract_sha256": canonical_excluding(
            "standards/public-risk-rule-contract.json", ("canonical_sha256",)),
        "fixture_baseline_sha256": canonical_excluding(
            "tests/contract-fixtures/fixture_baseline.lock.json",
            ("canonical_sha256", "release_commit")),
        "tool_manifest_canonical_sha256": canonical_excluding(
            "standards/verification-tool-manifest.json",
            ("canonical_sha256", "release_commit", "repositories")),
        "artifact_list_sha256": raw_sha(ARTIFACT_REL),
        "publication_manifest_sha256": raw_sha(PUB_MANIFEST_REL),
        "declared_runtime": {
            "python_major_minor": ".".join(platform.python_version().split(".")[:2]),
            "system": platform.system(),
        },
    }
    required = ("source_archive_sha256", "release_manifest_sha256",
                "conformance_payload_sha256", "contract_sha256",
                "fixture_baseline_sha256", "tool_manifest_canonical_sha256",
                "artifact_list_sha256", "publication_manifest_sha256")
    if any(not values[k] for k in required):
        return None, "one or more bound artifacts are missing"
    values["anchor_sha256"] = common.digest_obj(values, EXCLUDED)
    return values, ""


def main():
    argv = sys.argv[1:]
    if "--generate" in argv:
        obj, err = build()
        if err:
            print("ANCHOR_BUILD_ERROR", err)
            return 1
        path = os.path.join(common.BASE, ANCHOR_REL.replace("/", os.sep))
        parent = os.path.dirname(path)
        if parent and not os.path.isdir(parent):
            os.makedirs(parent, exist_ok=True)
        # R28-03: atomic replacement so a concurrent reader never sees a
        # half-written release anchor.
        atomic_write_bytes(
            path,
            (json.dumps(obj, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8"))
        print("ANCHOR_WRITTEN=" + ANCHOR_REL)
        print("ANCHOR_DIGEST=" + obj["anchor_sha256"])
        return 0

    anchor = common.load_json(ANCHOR_REL)
    if anchor is None:
        print("ANCHOR_MISSING")
        return 2
    problems = []
    if common.digest_obj(anchor, EXCLUDED) != anchor.get("anchor_sha256"):
        problems.append("anchor self digest mismatch")
    current, err = build()
    if err:
        problems.append(err)
    else:
        for key, value in current.items():
            if key in RECOMPARE_SKIP:
                continue
            if anchor.get(key) != value:
                problems.append("anchor field stale: " + key)
    # The artifact list names the files of the release and their digests. The
    # anchor binds the list, so the list is only meaningful when every file it
    # names still hashes to the published value.
    artifacts = common.load_json(ARTIFACT_REL)
    if artifacts is None:
        problems.append("artifact list missing")
    else:
        for rel, want in sorted(artifacts.get("files", {}).items()):
            actual = common.file_digest(rel)
            if actual is None:
                problems.append("artifact file missing: " + rel)
            elif actual != want:
                problems.append("artifact file digest mismatch: " + rel)
    for p in problems:
        print("  FAIL:", p)
    if problems:
        print("RELEASE_ANCHOR=BLOCKED")
        return 2
    print("RELEASE_ANCHOR=OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
