# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""The label words vendor claims as claims, end to end and in the example labels.

The gold example label sat under a banner that says the artifact is
self-attested, yet printed "VERIFIED" next to its IEC 62443 score and
"Verified" next to the vendor's secure SDLC answer. Nobody verified either one.
It also counted "1 critical unpatched CVEs".

The example artifacts are signed with a throwaway key whose private half was
deleted, so nobody can regenerate them. Their labels get the generator's
wording by hand, and these tests catch a label left behind.
"""

import contextlib
import io
import json
import re
from pathlib import Path

import pytest

from techfacts.cli.commands.generate_cmd import extract_bom_paths_from_template
from techfacts.cli.workflows.generate import generate_artifact
from techfacts.reporting.label_generator import (
    _build_vendor_governance_section,
    generate_html_label,
)

_REPO_ROOT = Path(__file__).resolve().parents[3]
_GOLD = _REPO_ROOT / "examples" / "templates" / "gold-standard-full-coverage.json"
_EXAMPLE_LABELS = sorted((_REPO_ROOT / "examples" / "labels").glob("*.html"))

# SL-C confidence enum names as whole words, so "UNVERIFIED" and
# "SELF_ATTESTED" do not match.
_ENUM_NAME = re.compile(r"\b(?:VERIFIED|ATTESTED|NOT_ASSESSED)\b")
# Every example artifact is SELF_ATTESTED, so "Verified" has no place on its label.
_VERIFIED = re.compile(r"\bVerified\b")
_ONE_CVES = re.compile(r"\b1 critical unpatched CVEs\b")


@pytest.fixture(scope="module")
def gold(tmp_path_factory):
    """Generate the gold example's artifact and label with the IEC 62443 baseline."""
    template = json.loads(_GOLD.read_text(encoding="utf-8"))
    refs = extract_bom_paths_from_template(template, str(_GOLD))
    out = tmp_path_factory.mktemp("gold") / "label.html"
    with contextlib.redirect_stdout(io.StringIO()):
        artifact, results = generate_artifact(
            vendor_template=template,
            bom_files=tuple(refs["bom_files"]),
            sbom=refs["sbom"],
            vex=refs["vex"],
            baselines=("TF_CORE_V1", "TF_IEC62443_SL_V1"),
            interactive=False,
            sbom_summary=False,
        )
        label = generate_html_label(artifact, results, str(out))
    return artifact, label.read_text(encoding="utf-8")


def test_a_self_attested_label_does_not_call_its_sl_c_score_verified(gold):
    artifact, html = gold

    assert artifact.meta.assurance_level.value == "SELF_ATTESTED"
    assert artifact.iec62443_sl_capability.overall_confidence.value == "VERIFIED"
    assert "Checked against vendor data" in html
    assert _ENUM_NAME.findall(html) == []


def test_a_self_attested_label_does_not_call_anything_verified(gold):
    _, html = gold

    assert _VERIFIED.findall(html) == []


def test_the_secure_sdlc_row_says_the_vendor_attests_it(gold):
    artifact, _ = gold
    assert artifact.vendor_governance.sdlc_attestation is True

    html = _build_vendor_governance_section(artifact)

    assert '<span class="status-pass">✓ Attested</span>' in html


def test_the_secure_sdlc_row_without_an_attestation(gold):
    artifact, _ = gold
    governance = artifact.vendor_governance.model_copy(update={"sdlc_attestation": False})

    html = _build_vendor_governance_section(
        artifact.model_copy(update={"vendor_governance": governance})
    )

    assert '<span class="status-fail">✗ Not attested</span>' in html
    assert "Verified" not in html


def test_the_gold_label_counts_one_critical_cve_in_the_singular(gold):
    _, html = gold

    assert "1 critical unpatched CVE</span>" in html


@pytest.mark.parametrize(
    "pattern", [_ENUM_NAME, _VERIFIED, _ONE_CVES], ids=["enum-name", "verified", "1-cves"]
)
def test_no_example_label_keeps_the_old_wording(pattern):
    assert _EXAMPLE_LABELS
    flagged = [p.name for p in _EXAMPLE_LABELS if pattern.search(p.read_text(encoding="utf-8"))]

    assert flagged == []
