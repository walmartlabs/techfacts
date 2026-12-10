# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""A vendor disclosure covers the controls that check its field, and no others."""

import pytest

from techfacts.baselines.registry import BaselineRegistry
from techfacts.cli.workflows.artifact_builder import _FIELD_TO_CONTROL, apply_disclosures_to_results
from techfacts.cli.workflows.validation_runner import ValidationRunner
from techfacts.validation import SystemInventory
from techfacts.validation.engine import CheckResult, ControlCheckResult

# A template the wizard could write: no default credential or secure boot
# answer, No for TLS Enforced and Authentication Required, and an outbound rule
# to any address with a short purpose
_TEMPLATE = {
    "product_identity": {"product_type": "iot", "vendor": "Acme", "product_name": "Box"},
    "security_profiles": {
        "security": {
            "mfa_supported": False,
            "tls_enforced": False,
            "authentication_required": False,
        },
        "connectivity": {
            "network_requirements": [
                {
                    "direction": "outbound",
                    "port_range": "443",
                    "protocol": "TCP",
                    "remote_endpoint": "*",
                    "purpose": "x",
                }
            ]
        },
    },
}


def _statuses(baseline_id: str, field: str) -> dict[str, CheckResult]:
    """Each control's status after a disclosure for one field, as md_parser names it."""
    results = ValidationRunner().run_validation(baseline_id, SystemInventory(), _TEMPLATE)
    disclosure = {"field": field, "reason": "Factory setup", "mitigation": None}
    return {
        r.control_id: r.status
        for r in apply_disclosures_to_results(results.check_results, [disclosure])
    }


def test_the_template_fails_the_controls_the_disclosures_cover():
    failed = {
        r.control_id
        for baseline_id in ("TF_IDENTITY_ACCESS_V1", "TF_NETWORK_INTENT_V1", "TF_IEC62443_SL_V1")
        for r in ValidationRunner()
        .run_validation(baseline_id, SystemInventory(), _TEMPLATE)
        .check_results
        if r.status == CheckResult.FAIL
    }

    assert {
        "TF-IAM-001",
        "TF-IAM-006",
        "TF-NET-003",
        "TF-NET-004",
        "TF-SL-FR1-CR1.1",
        "TF-SL-FR2-CR2.1",
        "TF-SL-FR3-CR3.1",
        "TF-SL-FR4-CR4.1",
    } <= failed


@pytest.mark.parametrize(
    ("field", "control_id"),
    [("default_credentials", "TF-IAM-001"), ("secure_boot", "TF-IAM-006")],
)
def test_a_wizard_disclosure_covers_its_identity_control(field, control_id):
    """The wizard's "Default Credentials" and "Secure Boot" questions give these fields."""
    assert _statuses("TF_IDENTITY_ACCESS_V1", field)[control_id] == CheckResult.DISCLOSED


def test_an_unrestricted_outbound_disclosure_covers_the_wildcard_egress_failure():
    statuses = _statuses("TF_NETWORK_INTENT_V1", "allows_unrestricted_outbound")

    assert statuses["TF-NET-003"] == CheckResult.DISCLOSED
    # A rule without a purpose is a separate failure the disclosure does not explain
    assert statuses["TF-NET-004"] == CheckResult.FAIL


@pytest.mark.parametrize(
    ("field", "control_ids"),
    [
        # CR 3.1 and CR 4.1 reach SL 1 only with TLS enforced
        ("tls_enforced", {"TF-SL-FR3-CR3.1", "TF-SL-FR4-CR4.1"}),
        # CR 1.1 and CR 2.1 fail only when the template gives no authentication
        ("authentication_required", {"TF-SL-FR1-CR1.1", "TF-SL-FR2-CR2.1"}),
    ],
)
def test_a_disclosure_covers_the_sl_checks_that_fail_on_its_field(field, control_ids):
    statuses = _statuses("TF_IEC62443_SL_V1", field)
    disclosed = {c for c, status in statuses.items() if status == CheckResult.DISCLOSED}

    assert disclosed == control_ids


@pytest.mark.parametrize("field", ["firewall_enabled", "debug_interfaces_disabled"])
def test_a_disclosure_for_a_field_no_control_checks_marks_nothing(field):
    registry = BaselineRegistry(BaselineRegistry.get_bundled_registry_path(), load_plugins=False)

    for baseline_id in registry.list_baselines():
        assert CheckResult.DISCLOSED not in _statuses(baseline_id, field).values()


def test_a_tls_disclosure_leaves_a_weak_cipher_failure():
    weak_ciphers = ControlCheckResult(
        control_id="TF-CRYPTO-001",
        status=CheckResult.FAIL,
        message="Found 1 weak or deprecated algorithm(s) in CBOM",
        details={"weak_algorithms": ["3DES"]},
    )
    disclosure = {"field": "tls_enforced", "reason": "Legacy clients", "mitigation": None}

    [result] = apply_disclosures_to_results([weak_ciphers], [disclosure])

    assert result.status == CheckResult.FAIL


def test_every_control_a_disclosure_field_maps_to_exists():
    registry = BaselineRegistry(BaselineRegistry.get_bundled_registry_path(), load_plugins=False)
    controls = {
        control_id
        for baseline_id in registry.list_baselines()
        for control_id in registry.get_baseline(baseline_id).get_all_controls()
    }

    mapped = {
        control_id for control_ids in _FIELD_TO_CONTROL.values() for control_id in control_ids
    }

    assert sorted(mapped - controls) == []
