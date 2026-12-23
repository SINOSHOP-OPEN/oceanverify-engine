# -*- coding: utf-8 -*-
"""R33: mirror the participation files into the counter-repository.

The join manifest is the one address a remote participant is given. If it
lives in only one repository, then the release that binds it cannot name it,
and the manifest would have to be trusted on its own words. The files that
make up the participation entry are therefore mirrored into the counter
repository, where the publication manifest lists them and the release anchor
binds the digest of that manifest.

The mirror is a copy, not a move. The files stay where they are, and the
copy is byte-identical. A reader who takes either copy gets the same bytes.

This tool runs in the engine repository and writes the mirror. It checks
every file it copies, and it fails when a file that is expected to be
mirrored is missing from the source.
"""
import hashlib
import json
import shutil
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
SOURCE = Path(r"D:\workbudy\2026-12-20-08-34-58\work\oceanverify")
TARGET_REL = "registry/agent-executions"

# The files that make up the participation entry. Every one of them is
# named in the publication manifest, so the release anchor binds their
# digests.
MIRRORED = (
    "AGENT_JOIN.md",
    "COLD_START_PROMPT.md",
    "MATERIALS.csv",
    "OVC11C_ACCEPTANCE.md",
    "P4_INVITATION.md",
    "PROTOCOL.md",
    "join-manifest.json",
    "join.py",
    "schema.json",
    "schema/observation-v2.schema.json",
    "protocols/submission-protocol.md",
    "protocols/public-documentation-assertion-rule.md",
    "templates/ISSUE_TEMPLATE.md",
    "templates/PR_TEMPLATE.md",
    "templates/reproduction-master-record.json",
    "templates/evidence-supplement.json",
    "claims/public-documentation-claims.json",
)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def main() -> int:
    problems = []
    written = []
    for rel in MIRRORED:
        src = SOURCE / "registry/agent-executions" / rel
        if not src.is_file():
            problems.append("SOURCE_MISSING:%s" % rel)
            continue
        data = src.read_bytes()
        dst = BASE / TARGET_REL / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        if dst.is_file() and dst.read_bytes() == data:
            continue
        # atomic replacement: write beside the target, then replace.
        tmp = dst.with_suffix(dst.suffix + ".mirror-tmp")
        tmp.write_bytes(data)
        tmp.replace(dst)
        written.append(rel)
    for rel in MIRRORED:
        src = SOURCE / "registry/agent-executions" / rel
        dst = BASE / TARGET_REL / rel
        if not src.is_file() or not dst.is_file():
            continue
        if sha(src.read_bytes()) != sha(dst.read_bytes()):
            problems.append("MIRROR_BYTES_DIFFER:%s" % rel)
    if problems:
        print("MIRROR=BLOCKED")
        for item in problems:
            print("FAILURE=%s" % item)
        return 2
    print("MIRROR=OK")
    print("FILES_MIRRORED=%d" % len(MIRRORED))
    print("FILES_WRITTEN=%d" % len(written))
    for rel in written:
        print("WROTE=%s" % rel)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
