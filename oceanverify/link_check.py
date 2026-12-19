# -*- coding: utf-8 -*-
"""OVE-12: public-entry reachability probe with a real failure exit code.

Classifies each registry public entry: OK / DEAD (404,410) / TRANSIENT
(5xx, timeout, network error). Exits non-zero on real dead links only, so a
transient outage does not fail a health check. Kept as a standalone module so
the classification logic is unit-testable without network access.
"""
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]  # repository root (registry lives here)


def classify(code) -> str:
    """Pure classifier: map an HTTP result to OK/DEAD/TRANSIENT."""
    if code == 200:
        return "OK"
    if code in (404, 410):
        return "DEAD"
    if isinstance(code, int) and 500 <= code < 600:
        return "TRANSIENT"
    if isinstance(code, str) and code.startswith("ERR:"):
        return "TRANSIENT"
    return "DEAD"


def probe_one(url: str, timeout: int = 20):
    """Return (code, kind) for one URL. Network errors are captured, not raised."""
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "oceanverify-link-check"})
        code = urllib.request.urlopen(req, timeout=timeout).status
    except urllib.error.HTTPError as e:
        code = e.code
    except Exception as e:
        code = "ERR:" + type(e).__name__
    return code, classify(code)


def run(registry_path: str | Path) -> int:
    reg = json.loads(Path(registry_path).read_text(encoding="utf-8"))
    dead = 0
    transient = 0
    for p in reg["projects"]:
        url = p["public_entry"]
        code, kind = probe_one(url)
        dead += 1 if kind == "DEAD" else 0
        transient += 1 if kind == "TRANSIENT" else 0
        print(kind, code, p["project_id"], url)
    print("REACHABILITY_DEAD=", dead, "TRANSIENT=", transient)
    return 1 if dead else 0


if __name__ == "__main__":
    sys.exit(run(BASE / "registry/projects.json"))
