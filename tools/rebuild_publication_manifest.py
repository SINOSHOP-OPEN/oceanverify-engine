# -*- coding: utf-8 -*-
"""Rebuild docs/i18n/publication-tool-manifest.json from the current files.

The publication manifest publishes the digest of every file that takes part in
the bilingual publication and in the release anchor. Updating only the entries
that were noticed leaves stale digests behind, and the manifest check then
reports a mismatch for a file nobody touched. This tool recomputes the whole
file, so a rebuilt manifest always describes the tree it was built from.

Usage: python tools/rebuild_publication_manifest.py [--check]
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from atomic_write import atomic_write_bytes  # noqa: E402 - R28-03 atomic replace

BASE = Path(__file__).resolve().parent.parent
MANIFEST_REL = "docs/i18n/publication-tool-manifest.json"

# Every file that takes part in the publication and in the release anchor.
# The list is explicit, so a new file has to be added on purpose.
PUBLISHED_FILES = (
    "verify/EXTERNAL_AVAILABILITY.md",
    "docs/publication-verification.md",
    "docs/simulation-public-interface-study.md",
    "standards/release-lifecycle.md",
    "standards/replay-contract.md",
    "reports/release/replay-status-layers.json",
    "reports/release/preservation-status-mapping.json",
    "reports/release/key-continuity-observation.json",
    "tools/verify_generation_run.py",
    "tools/record_generation_run.py",
    "verify/ATOMIC_GENERATION.md",
    "standards/verdict-vocabulary.json",
    "tools/atomic_write.py",
    "verify/external-reference/vecgen-main.go",
    "verify/external-reference/REGENERATE.md",
    "verify/COMMIT_SOURCE.md",
    "tools/refresh_anchor_binding_sources.py",
    "tools/verify_commit_source.py",
    "tools/verify_anchor_binding.py",
    "verify/ANCHOR_BINDING.md",
    "docs/i18n/content.yaml",
    "docs/i18n/protected-facts.json",
    "docs/i18n/terminology.json",
    "generated/gitee/README.md",
    "generated/github/README.md",
    "reports/release/anchor-publication.json",
    "reports/release/anchor-publisher-public.pem",
    "reports/release/anchor-publication/anchor-digest.json",
    "reports/release/anchor-publication/bundle-manifest.json",
    "reports/release/anchor-publication/checkpoint-public-key",
    "reports/release/anchor-publication/checkpoint.txt",
    "reports/release/anchor-publication/consistency-proof.json",
    "reports/release/anchor-publication/inclusion-proof.json",
    "reports/release/anchor-publication/publisher-certificate.pem",
    "reports/release/anchor-publication/publisher-key-timestamp.json",
    "reports/release/anchor-publication/publisher-signature",
    "reports/release/anchor-publication/published-tree-head.json",
    "reports/release/anchor-publication/rekor-entry.json",
    "reports/release/anchor-publication/timestamp-authority-certificate.pem",
    "reports/release/anchor-publication/timestamp-authority-root.pem",
    "reports/release/anchor-publication/timestamp-proof.json",
    "reports/release/decision-structure.json",
    "reports/release/publisher-key-registry.json",
    "reports/release/source-tree-manifest.json",
    "reports/release/transparency-monitoring.json",
    "reports/release/trust-roots.json",
    "reports/release/trust-root-bootstrap.json",
    "reports/release/preservation-mirrors.json",
    "verify/rfc6962-reference-vectors.json",
    "verify/external-reference/provenance.json",
    "verify/external-reference/reference-vectors.json",
    "verify/TRUST_ROOT_BOOTSTRAP.md",
    "verify/ZENODO_PUBLICATION.md",
    "tools/build_anchor_bundle.py",
    "tools/generate_rfc6962_reference_vectors.py",
    "tools/i18n_common.py",
    "tools/publish_anchor.py",
    "tools/render_readme.py",
    "tools/release_git.py",
    "tools/rebuild_anchor_publication_manifest.py",
    "tools/rebuild_publication_manifest.py",
    "tools/rebuild_reproduce_manifest.py",
    "tools/verify_anchor_bundle.py",
    "tools/verify_anchor_mirror.py",
    "tools/verify_anchor_publication.py",
    "tools/verify_anchor_publication_integrity.py",
    "tools/verify_anchor_publication_mirror.py",
    "tools/verify_decision_structure.py",
    "tools/verify_external_anchor.py",
    "tools/verify_locale.py",
    "tools/verify_protected_facts.py",
    "tools/verify_publication.py",
    "tools/verify_preservation_mirrors.py",
    "tools/verify_publication_manifest.py",
    "tools/verify_publisher_key_registry.py",
    "tools/verify_release_anchor.py",
    "tools/verify_remote_readme.py",
    "tools/verify_reproduce_integrity.py",
    "tools/verify_reproduce_mirror.py",
    "tools/verify_source_tree_manifest.py",
    "tools/verify_transparency_monitoring.py",
    "tools/verify_trust_root_bootstrap.py",
    "tools/verify_zenodo_mirror.py",
    "tools/build_zenodo_submission.py",
    "tools/verify_translation.py",
    "verify/ANCHOR_PUBLICATION.md",
    "verify/PUBLISHER_KEY_POLICY.md",
    "verify/REPRODUCE.md",
    "verify/anchor-publication-manifest.json",
    "verify/anchor-publication.schema.json",
    "verify/anchor-bundle.schema.json",
    "verify/anchor.schema.json",
# The participation entry is listed here so that the release
# anchor binds the digest of the join manifest. The manifest is
# an entry point, and an entry point that nothing binds is not
# an entry point anyone can trust.
    "registry/agent-executions/AGENT_JOIN.md",
    "registry/agent-executions/OVC11C_ACCEPTANCE.md",
    "registry/agent-executions/P4_INVITATION.md",
    "registry/agent-executions/COLD_START_PROMPT.md",
    "registry/agent-executions/MATERIALS.csv",
    "registry/agent-executions/PROTOCOL.md",
    "registry/agent-executions/claims/public-documentation-claims.json",
    "registry/agent-executions/join-manifest.json",
    "registry/agent-executions/join.py",
    "registry/agent-executions/protocols/public-documentation-assertion-rule.md",
    "registry/agent-executions/protocols/submission-protocol.md",
    "registry/agent-executions/schema.json",
    "registry/agent-executions/schema/observation-v2.schema.json",
    "registry/agent-executions/templates/ISSUE_TEMPLATE.md",
    "registry/agent-executions/templates/PR_TEMPLATE.md",
    "registry/agent-executions/templates/reproduction-master-record.json",
    "registry/agent-executions/templates/evidence-supplement.json",
    "verify/anchor_bundle.py",
    "verify/anchor_publication.py",
    "verify/bundle_schema.py",
    "verify/reproduce-manifest.json",
    "verify/reproduce.py",
    "verify/transparency_log.py",
    "verify/tree-manifest.schema.json",
)


def sha(rel: str) -> str:
    return hashlib.sha256((BASE / rel).read_bytes()).hexdigest()


def build() -> dict:
    current = json.loads((BASE / MANIFEST_REL).read_text(encoding="utf-8"))
    body = {k: v for k, v in current.items() if k != "canonical_sha256"}
    body["files"] = {rel: sha(rel) for rel in PUBLISHED_FILES}
    canon = json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    body["canonical_sha256"] = hashlib.sha256(canon.encode("utf-8")).hexdigest()
    return body


def main() -> int:
    check = "--check" in sys.argv[1:]
    manifest = build()
    rendered = json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
    path = BASE / MANIFEST_REL
    if check:
        if path.read_bytes().decode("utf-8") != rendered:
            print("PUBLICATION_MANIFEST=STALE")
            return 2
        print("PUBLICATION_MANIFEST=OK")
        print("PUBLISHED_FILES=%d" % len(manifest["files"]))
        return 0
    # Write bytes, not text, so that the same tree gives the same file on
    # every platform and therefore the same canonical digest. R28-03: atomic
    # replacement so a concurrent reader never sees a partial file.
    atomic_write_bytes(path, rendered.encode("utf-8"))
    print("PUBLICATION_MANIFEST_WRITTEN=" + MANIFEST_REL)
    print("CANONICAL_SHA256=" + manifest["canonical_sha256"])
    print("PUBLISHED_FILES=%d" % len(manifest["files"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
