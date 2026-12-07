# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""TF-CORE-014 needs a VEX before it can say anything about known vulnerabilities.

tf-generate counts vulnerabilities from the VEX only. Without one the
inventory holds no vulnerability summary, which says nothing about whether
the SBOM components carry known CVEs.
"""

import pytest

from techfacts.baselines.registry import BaselineRegistry
from techfacts.validation import SystemInventory
from techfacts.validation.checkers.core_bom_validators import VEXPublicationChecker
from techfacts.validation.engine import CheckResult


@pytest.fixture
def checker() -> VEXPublicationChecker:
    control = BaselineRegistry().get_baseline("TF_CORE_V1").get_control("TF-CORE-014")
    return VEXPublicationChecker(control)


def test_without_a_vex_the_control_needs_manual_review(checker):
    inventory = SystemInventory(
        sbom_ref="gateway-sbom.json", sbom_format="cyclonedx", bom_types=["SBOM"]
    )

    result = checker.check(inventory)

    assert result.status == CheckResult.MANUAL
    assert result.message == "No VEX supplied, so known vulnerabilities cannot be counted"


def test_a_vex_that_lists_no_vulnerabilities_passes(checker):
    inventory = SystemInventory(
        vex_ref="gateway-vex.json",
        bom_types=["SBOM", "VEX"],
        profile_data={"vulnerability_summary": {"total_vulnerabilities": 0}},
    )

    assert checker.check(inventory).status == CheckResult.PASS
