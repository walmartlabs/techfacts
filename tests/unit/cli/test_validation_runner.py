# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""
Unit tests for ValidationRunner workflow.

Tests baseline validation orchestration logic extracted
from generate.py during Phase 1 architecture refactoring.
"""

import copy

import pytest

from techfacts.cli.workflows import ValidationRunner
from techfacts.validation import SystemInventory, ValidationResult
from techfacts.validation.engine import CheckResult


class TestValidationRunner:
    """Test suite for ValidationRunner workflow."""

    @pytest.fixture
    def validation_runner(self):
        """Create ValidationRunner instance."""
        return ValidationRunner()

    @pytest.fixture
    def sample_inventory(self):
        """Create sample SystemInventory."""
        return SystemInventory(
            sbom_ref="test-sbom.json",
            sbom_format="cyclonedx",
            vex_ref="test-vex.json",
            vex_format="cyclonedx-vex",
            bom_types=["SBOM", "VEX"],
        )

    def test_initialization(self, validation_runner):
        """Test ValidationRunner initialization."""
        assert validation_runner is not None
        assert validation_runner.registry is not None
        assert validation_runner._baseline_cache == {}

    def test_get_baseline_info(self, validation_runner):
        """Test baseline info retrieval."""
        info = validation_runner.get_baseline_info("TF_CORE_V1")

        assert info["baseline_id"] == "TF_CORE_V1"
        assert "version" in info
        assert "name" in info
        assert "total_controls" in info
        assert "control_ids" in info
        assert isinstance(info["control_ids"], list)

    def test_baseline_caching(self, validation_runner):
        """Test that baselines are cached."""
        # First call - loads from registry
        info1 = validation_runner.get_baseline_info("TF_CORE_V1")

        # Second call - uses cache
        info2 = validation_runner.get_baseline_info("TF_CORE_V1")

        assert info1 == info2
        assert "TF_CORE_V1" in validation_runner._baseline_cache

    def test_run_validation(self, validation_runner, sample_inventory):
        """Test running validation."""
        result = validation_runner.run_validation(
            baseline_id="TF_CORE_V1", inventory=sample_inventory
        )

        assert isinstance(result, ValidationResult)
        assert hasattr(result, "passed")
        assert hasattr(result, "failed")
        assert hasattr(result, "manual")
        assert hasattr(result, "compliance_percentage")

    def test_run_validation_with_vendor_template(self, validation_runner, sample_inventory):
        """Test validation with vendor template."""
        vendor_template = {
            "security_profiles": {
                "compliance": {
                    "security_contact": "security@example.com",
                    "vulnerability_disclosure_policy_url": "https://example.com/security",
                }
            }
        }

        result = validation_runner.run_validation(
            baseline_id="TF_CORE_V1", inventory=sample_inventory, vendor_template=vendor_template
        )

        assert isinstance(result, ValidationResult)

    def test_calculate_aggregate_compliance_single_result(self, validation_runner):
        """Test aggregate compliance calculation with single result."""
        result1 = ValidationResult(
            baseline_id="TF_CORE_V1",
            target_info={"type": "test"},
            total_controls=10,
            passed=8,
            failed=2,
            manual=0,
            errors=0,
        )

        aggregate = validation_runner.calculate_aggregate_compliance([result1])

        assert aggregate == 80.0  # 8/10 = 80%

    def test_calculate_aggregate_compliance_multiple_results(self, validation_runner):
        """Test aggregate compliance with multiple results."""
        result1 = ValidationResult(
            baseline_id="TF_CORE_V1",
            target_info={"type": "test"},
            total_controls=10,
            passed=8,
            failed=2,
            manual=0,
            errors=0,
        )
        result2 = ValidationResult(
            baseline_id="TF_CRYPTO_ASSURANCE_V1",
            target_info={"type": "test"},
            total_controls=10,
            passed=6,
            failed=4,
            manual=0,
            errors=0,
        )

        aggregate = validation_runner.calculate_aggregate_compliance([result1, result2])

        assert aggregate == 70.0  # (8+6)/(10+10) = 70%

    def test_aggregate_compliance_uses_the_per_baseline_rule(self, validation_runner):
        """MANUAL leaves the denominator; INFO complies; ERROR and DISCLOSED count against."""
        result1 = ValidationResult(
            baseline_id="TF_CORE_V1",
            target_info={},
            total_controls=10,
            passed=5,
            failed=1,
            manual=2,
            errors=1,
            info=1,
            disclosed=0,
        )
        result2 = ValidationResult(
            baseline_id="TF_LIFECYCLE_V1",
            target_info={},
            total_controls=6,
            passed=4,
            failed=0,
            manual=0,
            errors=0,
            info=0,
            disclosed=2,
        )

        aggregate = validation_runner.calculate_aggregate_compliance([result1, result2])

        # (5 + 1 + 4) / ((10 - 2) + 6) = 10 / 14
        assert aggregate == pytest.approx(10 / 14 * 100)
        per_baseline = [r.compliance_percentage for r in (result1, result2)]
        assert per_baseline == [75.0, pytest.approx(4 / 6 * 100)]

    def test_calculate_aggregate_compliance_empty_list(self, validation_runner):
        """Test aggregate compliance with empty results list."""
        aggregate = validation_runner.calculate_aggregate_compliance([])

        assert aggregate == 0.0

    def test_invalid_baseline_raises_error(self, validation_runner, sample_inventory):
        """Test that invalid baseline ID raises error."""
        with pytest.raises((ValueError, KeyError, AttributeError)):
            validation_runner.run_validation(
                baseline_id="INVALID_BASELINE", inventory=sample_inventory
            )

    def test_unknown_baseline_raises_value_error_naming_it(self, validation_runner):
        """The docstring promises ValueError; this used to be AttributeError on None."""
        with pytest.raises(ValueError, match="INVALID_BASELINE"):
            validation_runner.get_baseline_info("INVALID_BASELINE")
        assert "INVALID_BASELINE" not in validation_runner._baseline_cache

    @pytest.mark.parametrize(
        "baseline_id",
        [
            "TF_CORE_V1",
            "TF_CRYPTO_ASSURANCE_V1",
            "TF_VEX_VALIDATION_V1",
        ],
    )
    def test_multiple_baselines(self, validation_runner, sample_inventory, baseline_id):
        """Test validation with multiple baselines."""
        result = validation_runner.run_validation(
            baseline_id=baseline_id, inventory=sample_inventory
        )

        assert isinstance(result, ValidationResult)
        assert result.passed + result.failed + result.manual > 0


_PROFILE_NAMES = (
    "connectivity",
    "security",
    "physical",
    "observability",
    "lifecycle",
    "cloud",
    "compliance",
    "network_infrastructure",
)


@pytest.mark.parametrize("value", [None, "n/a", ["x"]], ids=["null", "text", "list"])
@pytest.mark.parametrize(
    "baseline_id",
    [  # The baselines whose checkers read the template
        "TF_CORE_V1",
        "TF_NETWORK_INTENT_V1",
        "TF_NETWORK_INFRASTRUCTURE_V1",
        "TF_IEC62443_SL_V1",
        "TF_IDENTITY_ACCESS_V1",
        "TF_LIFECYCLE_V1",
    ],
)
def test_sections_that_are_not_objects_read_as_absent(baseline_id, value):
    """Such a section used to crash checker registration or fail checks with an error."""
    sections = dict.fromkeys(_PROFILE_NAMES, value)
    top = dict.fromkeys(("product_identity", "meta", "lifecycle", "network_infrastructure"), value)
    for template in (
        {**top, "security_profiles": sections},
        {**top, "security_profiles": {**sections, "connectivity": {"network_requirements": value}}},
        {**top, "security_profiles": value},
    ):
        result = ValidationRunner().run_validation(
            baseline_id, SystemInventory(vendor_declarations=template), template
        )

        assert result.errors == 0, [r.message for r in result.check_results if r.error]


_INFRA = {"network_infrastructure": {"ip_assignment_method": "dhcp"}}


@pytest.mark.parametrize(
    ("template", "expected"),
    [
        # Without a security_profiles object the template lists its profiles at the top level
        (_INFRA, CheckResult.PASS),
        ({"security_profiles": "n/a", **_INFRA}, CheckResult.PASS),
        # The artifact takes the profiles from security_profiles and leaves this one out
        ({"security_profiles": {"network_infrastructure": "n/a"}, **_INFRA}, CheckResult.FAIL),
    ],
    ids=["top-level-layout", "security-profiles-not-an-object", "beside-security-profiles"],
)
def test_infrastructure_reads_the_profile_the_artifact_holds(template, expected):
    result = ValidationRunner().run_validation(
        "TF_NETWORK_INFRASTRUCTURE_V1", SystemInventory(vendor_declarations=template), template
    )

    checks = {r.control_id: r for r in result.check_results}
    assert checks["TF-INFRA-001"].status == expected, checks["TF-INFRA-001"].message


_SECURITY = {
    "authentication_methods": [{"method": "local_password"}],
    "encryption_capabilities": [{"encryption_type": "at_rest"}],
    # The template name for the stored default_credentials_exist
    "default_credentials_present": "No",
    "mfa_supported": "Yes",
}


def _statuses(security: dict) -> dict:
    """Run the identity and lifecycle baselines on a template with this security profile."""
    template = {"security_profiles": {"security": security}}
    statuses = {}
    for baseline_id in ("TF_IDENTITY_ACCESS_V1", "TF_LIFECYCLE_V1"):
        result = ValidationRunner().run_validation(
            baseline_id, SystemInventory(vendor_declarations=template), template
        )
        statuses.update({r.control_id: r.status for r in result.check_results})
    return statuses


def test_declaration_checkers_credit_what_the_artifact_stores():
    template = {"security_profiles": {"security": copy.deepcopy(_SECURITY)}}
    statuses = _statuses(template["security_profiles"]["security"])

    assert statuses["TF-IAM-001"] == CheckResult.PASS
    assert statuses["TF-IAM-002"] == CheckResult.PASS
    assert statuses["TF-IAM-003"] == CheckResult.PASS
    assert statuses["TF-LIFE-006"] == CheckResult.PASS
    # The artifact build reads the template after validation
    assert template == {"security_profiles": {"security": _SECURITY}}


@pytest.mark.parametrize(
    "change",
    [
        {"authentication_methods": "local_password", "encryption_capabilities": "AES-256"},
        # The schema rejects it, and the artifact drops the whole security profile
        {"session_timeout_minutes": "TBD"},
    ],
    ids=["text-for-lists", "unrelated-bad-value"],
)
def test_declaration_checkers_find_nothing_in_a_dropped_profile(change):
    """The checkers used to credit the template where the artifact stores no profile."""
    statuses = _statuses({**_SECURITY, **change})

    assert statuses["TF-IAM-001"] == CheckResult.FAIL
    assert statuses["TF-IAM-003"] == CheckResult.FAIL
    assert statuses["TF-LIFE-006"] == CheckResult.FAIL


def test_unfilled_answer_is_no_declaration():
    """The artifact stores the model default for it, which the vendor did not declare."""
    statuses = _statuses({**_SECURITY, "mfa_supported": "TODO"})

    assert statuses["TF-IAM-002"] == CheckResult.FAIL
