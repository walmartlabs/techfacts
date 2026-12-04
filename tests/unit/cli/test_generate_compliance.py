# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""tf-generate's checkers credit only the compliance values the artifact stores."""

import copy
import warnings
from pathlib import Path

import pytest

from techfacts.cli.workflows.generate import generate_artifact, normalize_compliance
from techfacts.validation.engine import CheckResult

_SBOM = (
    Path(__file__).resolve().parents[3] / "examples" / "bom" / "moxa-thingspro-gateway-sbom.json"
)
_IDENTITY = {
    "product_identity": {"vendor": "Acme", "product_name": "Gateway", "version": "1.0"},
    "vendor_governance": {"certifications": [], "sdlc_attestation": True},
}
_CONTACT = "psirt@acme.example.com"
_URL = "https://acme.example.com/security.txt"


def _normalized(compliance):
    template = {**_IDENTITY, "security_profiles": {"compliance": compliance}}
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        upgraded = normalize_compliance(template)
    return upgraded["security_profiles"]["compliance"], [str(w.message) for w in caught]


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("security_contact", [_CONTACT]),
        ("patch_sla_critical_hours", "TBD"),
        ("patch_sla_critical_hours", -1),
        ("cve_publication_process", {"nvd": True}),
        ("coordinated_disclosure_window_days", "N/A"),
        ("coordinated_disclosure_window_days", True),
        ("iso_29147_compliant", "Planned"),
    ],
)
def test_values_the_artifact_leaves_out_leave_the_template(field, value):
    compliance, _ = _normalized({"vulnerability_disclosure_policy_url": _URL, field: value})
    assert compliance == {"vulnerability_disclosure_policy_url": _URL}


def test_zero_day_window_becomes_the_number_zero():
    """The text "0" would count as a disclosure window in CR6.2; the number 0 does not."""
    compliance, _ = _normalized({"coordinated_disclosure_window_days": "0"})
    assert compliance == {"coordinated_disclosure_window_days": 0}


def test_values_the_artifact_keeps_are_stored_in_their_type():
    compliance, messages = _normalized(
        {
            "security_contact": _CONTACT,
            "iso_29147_compliant": "Yes - per ISO/IEC 29147:2018",
            "patch_sla_critical_hours": "48 hours",
            "coordinated_disclosure_window_days": "90",
            "security_standards_compliance": ["IEC 62443"],
        }
    )
    assert compliance == {
        "security_contact": _CONTACT,
        "iso_29147_compliant": True,
        "patch_sla_critical_hours": 48,
        "coordinated_disclosure_window_days": 90,
        "security_standards_compliance": ["iec_62443"],
    }, "defaults such as assurance_level stay out, so BOM data can still fill them"
    assert messages == []


def test_input_template_is_not_modified():
    lifecycle = {"update_mechanism": "automatic"}
    template = {
        **_IDENTITY,
        "security_profiles": {
            "compliance": {"security_contact": [_CONTACT]},
            "lifecycle": lifecycle,
        },
    }
    original = copy.deepcopy(template)

    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        upgraded = normalize_compliance(template)

    assert template == original
    assert upgraded["security_profiles"] == {"compliance": {}, "lifecycle": lifecycle}


def test_top_level_profiles_layout():
    template = {
        **_IDENTITY,
        "compliance": {"security_contact": _CONTACT, "patch_sla_high_hours": ""},
    }
    assert normalize_compliance(template)["compliance"] == {"security_contact": _CONTACT}


@pytest.mark.parametrize(
    "profiles", [{}, {"compliance": {}}, {"compliance": None}, {"compliance": "n/a"}]
)
def test_template_without_compliance_values_is_returned_unchanged(profiles):
    template = {**_IDENTITY, "security_profiles": profiles}
    assert normalize_compliance(template) is template


def _generate(compliance, baseline):
    template = {**_IDENTITY, "security_profiles": {"compliance": compliance}}
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        artifact, results = generate_artifact(
            vendor_template=template,
            bom_files=(),
            sbom=str(_SBOM),
            vex=None,
            baselines=(baseline,),
            interactive=False,
            sbom_summary=False,
        )
    checks = {r.control_id: r for r in results[baseline.upper()]["result"].check_results}
    return artifact.components[0].security_profiles.compliance, checks


def test_contact_the_artifact_drops_earns_no_disclosure_credit():
    compliance, checks = _generate(
        {"security_contact": [_CONTACT], "vulnerability_disclosure_policy_url": _URL},
        "tf_core_v1",
    )
    assert compliance.security_contact is None
    assert str(compliance.vulnerability_disclosure_policy_url) == _URL
    assert checks["TF-CORE-009"].status == CheckResult.FAIL


def test_patch_sla_the_artifact_drops_earns_no_sl2_credit():
    compliance, checks = _generate(
        {"security_contact": _CONTACT, "patch_sla_critical_hours": "TBD"}, "tf_iec62443_sl_v1"
    )
    assert compliance.patch_sla_critical_hours is None
    details = checks["TF-SL-FR6-CR6.2"].details
    assert details["sl_achieved"] == 1, details
    assert not any("TBD" in item for item in details["evidence"])
