# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""A vendor disclosure covers the control that checks its field, and no other."""

import pytest

from techfacts.baselines.registry import BaselineRegistry
from techfacts.cli.workflows.artifact_builder import _FIELD_TO_CONTROL, apply_disclosures_to_results
from techfacts.cli.workflows.validation_runner import ValidationRunner
from techfacts.validation import SystemInventory
from techfacts.validation.engine import CheckResult, ControlCheckResult

# A template the wizard could write: no default credential or secure boot
# answer, and an outbound rule to any address with a short purpose
_TEMPLATE = {
    "product_identity": {"product_type": "iot", "vendor": "Acme", "product_name": "Box"},
    "security_profiles": {
        "security": {"mfa_supported": False},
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
    iam = ValidationRunner().run_validation("TF_IDENTITY_ACCESS_V1", SystemInventory(), _TEMPLATE)
    net = ValidationRunner().run_validation("TF_NETWORK_INTENT_V1", SystemInventory(), _TEMPLATE)
    failed = {
        r.control_id
        for r in [*iam.check_results, *net.check_results]
        if r.status == CheckResult.FAIL
    }

    assert {"TF-IAM-001", "TF-IAM-006", "TF-NET-003", "TF-NET-004"} <= failed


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

    assert sorted(set(_FIELD_TO_CONTROL.values()) - controls) == []
