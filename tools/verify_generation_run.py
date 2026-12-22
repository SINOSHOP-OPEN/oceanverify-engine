# -*- coding: utf-8 -*-
"""OVC-11 round 30 (R30-02): read-only check of the generation-run record.

Verifies that the recorded execution facts are internally consistent and that
the recorded output digest still matches the public bytes on disk. It never
writes, fetches objects or claims to have observed concurrency.

Status: MATCH / MISMATCH / INDETERMINATE / BLOCKED. Never PASS.
Standard library only. No network, no credentials.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from record_generation_run import evaluate  # noqa: E402

BASE = Path(__file__).resolve().parent.parent


def main() -> int:
    status, findings = evaluate(BASE)
    print("GENERATION_RUN_VERIFY=%s" % status)
    for item in findings:
        print("  FINDING " + item)
    return 0 if status == "MATCH" else 2


if __name__ == "__main__":
    raise SystemExit(main())
