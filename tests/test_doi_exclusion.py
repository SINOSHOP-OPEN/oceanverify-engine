"""OVC-11 round 26 (R26-02): DOI exclusion is semantic, not a literal trick.

A complete DOI identifier is a public identifier and must be exempt (EX-03).
A bare long decimal, a registrant without a suffix, or a decimal that merely
looks like a DOI prefix must still be detected. The rule recognises the whole
syntactic form, so the public gate needs no split, encoded or escaped literal
in its source.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import gate_public as gate  # noqa: E402


def _rc04(text: str) -> bool:
    return "RC-04" in gate.detect_risk_categories(text)


def test_a_complete_doi_is_exempt():
    assert not _rc04("publication DOI 10.5281/zenodo.12345 is public")
    assert not _rc04("10.12345/example.67890")
    assert not _rc04("see https://doi.org/10.5281/zenodo.99999 for the record")


def test_a_bare_long_decimal_is_still_detected():
    # These are deliberate risk-form samples. The self-check marker keeps the
    # public scanner from treating a negative fixture as published content.
    assert _rc04("calibration 0.1234 recorded")  # SELFTEST-SAMPLE
    assert _rc04("value 3.14159")  # SELFTEST-SAMPLE
    assert _rc04("tol 12.34567")  # SELFTEST-SAMPLE


def test_a_doi_prefix_without_suffix_is_still_detected():
    assert _rc04("the registrant 10.5281 alone")  # SELFTEST-SAMPLE
    assert _rc04("prefix 10.12345 at end")  # SELFTEST-SAMPLE


def test_the_rule_is_scoped_to_complete_syntax():
    # A suffix is required; a trailing slash with no suffix is not a DOI, so
    # the long decimal is still detected. A one-character suffix is enough.
    assert _rc04("registrant 10.5281/ with no suffix")  # SELFTEST-SAMPLE
    assert not _rc04("10.5281/zenodo.1")


def test_gate_source_has_no_split_or_escaped_doi_literal():
    text = (ROOT / "gate_public.py").read_bytes().decode("utf-8")
    # No string-split construction of a DOI prefix.
    assert not re.search(r'["\']10["\']\s*\+\s*["\']\.5281', text)
    # No escaped literal that hides the decimal from the detector.
    assert not re.search(r"10\\\.5281", text)
    # The rule is expressed by semantic context.
    assert "_DOI_CTX" in text and "_is_doi_context" in text
