"""OVC-11 round 25: the fixed trust root is not a new self certificate.

A digest that the publisher writes is a convenience. The four questions of
integrity, availability, operator domain and independent observation must stay
apart, and the publisher must not write an observation on behalf of a reader.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import verify_trust_root_bootstrap as boot  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
BOOTSTRAP = ROOT / boot.BOOTSTRAP_REL
TRUST_ROOTS = ROOT / boot.TRUST_ROOTS_REL


def _check(record: dict):
    path = ROOT / "verify" / "_bootstrap_test_record.json"
    path.write_bytes((json.dumps(record, sort_keys=True, indent=2) + "\n").encode("utf-8"))
    try:
        return boot.check(path, TRUST_ROOTS)
    finally:
        path.unlink(missing_ok=True)


def _record() -> dict:
    return json.loads(BOOTSTRAP.read_text(encoding="utf-8"))


def test_the_published_record_stays_undecided_on_independence():
    status, findings, fields = boot.check(BOOTSTRAP, TRUST_ROOTS)
    assert findings == []
    assert status == "INDETERMINATE"
    for name in ("sigstore-rekor", "freetsa"):
        assert fields[name]["TRUST_ROOT_DIGEST_STATUS"] == "MATCH"
        assert fields[name]["TRUST_ROOT_SOURCE_AVAILABILITY"] == "INDETERMINATE"
        assert fields[name]["TRUST_ROOT_INDEPENDENCE_STATUS"] == "INDETERMINATE"
        assert fields[name]["TRUST_ROOT_AUTHENTICITY"] == "NOT_JUDGED"
    assert fields["sigstore-rekor"]["TRUST_ROOT_OPERATOR_DOMAIN"] == "sigstore"
    assert fields["freetsa"]["TRUST_ROOT_OPERATOR_DOMAIN"] == "freetsa"


def test_a_changed_fixed_digest_is_a_mismatch():
    record = _record()
    record["roots"][0]["fixed_digest_sha256"] = "0" * 64
    status, findings, fields = _check(record)
    assert status == "MISMATCH"
    assert fields["sigstore-rekor"]["TRUST_ROOT_DIGEST_STATUS"] == "MISMATCH"
    assert any("TRUST_ROOT_FIXED_DIGEST_DOES_NOT_MATCH_THE_RECORD" in item
               for item in findings)


def test_a_publisher_written_observation_is_rejected():
    record = _record()
    record["third_party_observations"] = [{
        "root_name": "sigstore-rekor",
        "observer": "sinoshop-open",
        "acquired_at": "2026-12-21T22:27:55+00:00",
        "source_url": "https://tuf-repo-cdn.sigstore.dev",
        "observed_sha256": record["roots"][0]["fixed_digest_sha256"],
    }]
    status, findings, fields = _check(record)
    assert status == "MISMATCH"
    assert fields["sigstore-rekor"]["TRUST_ROOT_INDEPENDENCE_STATUS"] == "INDETERMINATE"
    assert any("WRITTEN_BY_THE_PUBLISHER" in item for item in findings)


def test_an_independent_observation_raises_only_the_independence_field():
    record = _record()
    observation = {
        "root_name": "sigstore-rekor",
        "observer": "an-independent-reader",
        "acquired_at": "2026-12-21T22:27:55+00:00",
        "source_url": "https://tuf-repo-cdn.sigstore.dev",
        "observed_sha256": record["roots"][0]["fixed_digest_sha256"],
    }
    record["third_party_observations"] = [observation]
    status, findings, fields = _check(record)
    assert findings == []
    assert fields["sigstore-rekor"]["TRUST_ROOT_DIGEST_STATUS"] == "MATCH"
    assert fields["sigstore-rekor"]["TRUST_ROOT_INDEPENDENCE_STATUS"] == "MATCH"
    assert fields["sigstore-rekor"]["TRUST_ROOT_SOURCE_AVAILABILITY"] == "INDETERMINATE"
    assert fields["sigstore-rekor"]["TRUST_ROOT_AUTHENTICITY"] == "NOT_JUDGED"
    assert fields["freetsa"]["TRUST_ROOT_INDEPENDENCE_STATUS"] == "INDETERMINATE"
    assert status == "INDETERMINATE"


def test_the_four_questions_are_not_compressed_into_one_match():
    record = _record()
    record["third_party_observations"] = [{
        "root_name": name,
        "observer": "an-independent-reader",
        "acquired_at": "2026-12-21T22:27:55+00:00",
        "source_url": "https://example.invalid/root",
        "observed_sha256": item["fixed_digest_sha256"],
    } for name, item in (("sigstore-rekor", record["roots"][0]),
                         ("freetsa", record["roots"][1]))]
    status, findings, fields = _check(record)
    assert findings == []
    for item in fields.values():
        assert set(item) == set(boot.FIELDS)
        assert item["TRUST_ROOT_AUTHENTICITY"] == "NOT_JUDGED"
        assert item["TRUST_ROOT_SOURCE_AVAILABILITY"] == "INDETERMINATE"
    # Even with two independent observations, availability is still undecided
    # and authenticity is never judged, so the four fields are not a ROOTS=MATCH.
    assert status == "INDETERMINATE"
