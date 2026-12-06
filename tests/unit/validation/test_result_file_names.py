# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""A check result names the BOM file it read, without the directory.

The inventory refs hold the path tf-generate resolved, such as one under the
vendor's home directory or a bundle's temporary directory, and checkers read
the files through them. Results reach the published label, so a result keeps
the file name only.
"""

import pytest

from techfacts.baselines.registry import BaselineRegistry
from techfacts.validation import SystemInventory
from techfacts.validation.checkers.core_bom_validators import (
    CBOMTransparencyChecker,
    VEXPublicationChecker,
)
from techfacts.validation.checkers.crypto_assurance import NoWeakCiphersChecker
from techfacts.validation.checkers.network_intent import ExplicitIngressDeclarationChecker
from techfacts.validation.checkers.vex_validation import NoKEVVulnerabilitiesChecker
from techfacts.validation.engine import CheckResult


def _control(baseline_id: str, control_id: str):
    return BaselineRegistry().get_baseline(baseline_id).get_control(control_id)


@pytest.mark.parametrize(
    "path",
    [
        "/home/alice/builds/gateway/boms/gateway-cbom.json",
        r"C:\Users\alice\builds\gateway\boms\gateway-cbom.json",
    ],
)
def test_cbom_without_crypto_assets(path):
    control = _control("TF_CORE_V1", "TF-CORE-015")

    result = CBOMTransparencyChecker(control).check(
        SystemInventory(cbom_ref=path, bom_types=["CBOM"])
    )

    assert result.status == CheckResult.FAIL
    assert result.details["cbom_ref"] == "gateway-cbom.json"


def test_unreadable_cbom(tmp_path):
    control = _control("TF_CRYPTO_ASSURANCE_V1", "TF-CRYPTO-001")
    path = tmp_path / "boms" / "gateway-cbom.json"

    result = NoWeakCiphersChecker(control).check(
        SystemInventory(cbom_ref=str(path), bom_types=["CBOM"])
    )

    assert result.status == CheckResult.MANUAL
    assert result.details["cbom_ref"] == "gateway-cbom.json"


def test_vex_without_statements(tmp_path):
    control = _control("TF_CORE_V1", "TF-CORE-014")
    inventory = SystemInventory(
        vex_ref=str(tmp_path / "boms" / "gateway-vex.json"),
        profile_data={"vulnerability_summary": {"total_vulnerabilities": 3}},
    )

    result = VEXPublicationChecker(control).check(inventory)

    assert result.status == CheckResult.FAIL
    assert result.details["vex_ref"] == "gateway-vex.json"


def test_sbom_without_port_data(tmp_path):
    control = _control("TF_NETWORK_INTENT_V1", "TF-NET-001")
    inventory = SystemInventory(
        sbom_ref=str(tmp_path / "boms" / "gateway-sbom.json"), sbom_format="cyclonedx"
    )

    result = ExplicitIngressDeclarationChecker(control).check(inventory)

    assert result.status == CheckResult.MANUAL
    assert result.details["sbom_ref"] == "gateway-sbom.json"


def test_other_details_keep_their_text():
    control = _control("TF_VEX_VALIDATION_V1", "TF-VEX-001")

    result = NoKEVVulnerabilitiesChecker(control).check(SystemInventory())

    assert result.status == CheckResult.MANUAL
    assert (
        result.details["cisa_kev_url"]
        == "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
    )
