# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Tests for the DISCLOSED CheckResult status in the validation engine."""

from techfacts.validation.engine import (
    CheckResult,
    ControlCheckResult,
    ValidationResult,
)


class TestDisclosedCheckResult:
    """Tests for DISCLOSED enum value."""

    def test_disclosed_exists(self):
        """DISCLOSED is a valid CheckResult value."""
        assert CheckResult.DISCLOSED == "DISCLOSED"
        assert CheckResult.DISCLOSED.value == "DISCLOSED"

    def test_disclosed_is_not_compliant(self):
        """DISCLOSED results are not compliant (vendor acknowledged the gap)."""
        result = ControlCheckResult(
            control_id="TF-CORE-003",
            status=CheckResult.DISCLOSED,
            message="Default credentials present (disclosed)",
        )
        assert result.is_compliant is False

    def test_disclosed_does_not_require_deviation(self):
        """A DISCLOSED result needs no prompt: collect_deviations builds its
        deviation from the disclosure (test_disclosed_deviation.py)."""
        result = ControlCheckResult(
            control_id="TF-CORE-003",
            status=CheckResult.DISCLOSED,
            message="Default credentials present (disclosed)",
        )
        assert result.requires_deviation is False

    def test_disclosed_has_own_property(self):
        """DISCLOSED results are identifiable via is_disclosed property."""
        result = ControlCheckResult(
            control_id="TF-CORE-003",
            status=CheckResult.DISCLOSED,
            message="Default credentials present (disclosed)",
        )
        assert result.is_disclosed is True

    def test_fail_is_not_disclosed(self):
        """FAIL results are not disclosed."""
        result = ControlCheckResult(
            control_id="TF-CORE-003",
            status=CheckResult.FAIL,
            message="Default credentials present",
        )
        assert result.is_disclosed is False


class TestValidationResultWithDisclosed:
    """Tests for ValidationResult aggregation with DISCLOSED."""

    def test_disclosed_counted_separately(self):
        """DISCLOSED controls get their own counter."""
        vr = ValidationResult(
            baseline_id="TF_CORE_V1",
            target_info={},
            total_controls=5,
            passed=3,
            failed=0,
            manual=0,
            errors=0,
            info=0,
            disclosed=2,
        )
        assert vr.disclosed == 2

    def test_disclosed_counts_against_compliance_percentage(self):
        """A disclosed failure still failed, so it stays in the denominator."""
        vr = ValidationResult(
            baseline_id="TF_CORE_V1",
            target_info={},
            total_controls=10,
            passed=7,
            failed=1,
            manual=0,
            errors=0,
            info=0,
            disclosed=2,
        )
        # Checkable = 10 - 0 (manual) = 10
        # Compliance = (7 + 0) / 10 * 100 = 70%
        assert vr.compliance_percentage == 70.0

    def test_manual_leaves_the_denominator(self):
        vr = ValidationResult(
            baseline_id="TF_CORE_V1",
            target_info={},
            total_controls=10,
            passed=7,
            failed=0,
            manual=2,
            errors=0,
            info=0,
            disclosed=1,
        )
        # Checkable = 10 - 2 (manual) = 8; compliance = 7 / 8 * 100
        assert vr.compliance_percentage == 87.5

    def test_disclosed_blocks_compliance(self):
        """A disclosed failure makes is_compliant False."""
        vr = ValidationResult(
            baseline_id="TF_CORE_V1",
            target_info={},
            total_controls=5,
            passed=3,
            failed=0,
            manual=0,
            errors=0,
            info=0,
            disclosed=2,
        )
        assert vr.is_compliant is False

    def test_get_disclosed(self):
        """get_disclosed() returns only DISCLOSED results."""
        results = [
            ControlCheckResult("TF-CORE-001", CheckResult.PASS, "OK"),
            ControlCheckResult("TF-CORE-003", CheckResult.DISCLOSED, "Disclosed"),
            ControlCheckResult("TF-CORE-004", CheckResult.FAIL, "Failed"),
        ]
        vr = ValidationResult(
            baseline_id="TF_CORE_V1",
            target_info={},
            total_controls=3,
            passed=1,
            failed=1,
            manual=0,
            errors=0,
            info=0,
            disclosed=1,
            check_results=results,
        )
        disclosed = vr.get_disclosed()
        assert len(disclosed) == 1
        assert disclosed[0].control_id == "TF-CORE-003"
