# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Tests for DISCLOSED finding rendering on the HTML label."""

from techfacts.reporting.label_generator import (
    _build_detailed_findings,
)
from techfacts.validation.engine import (
    CheckResult,
    ControlCheckResult,
    ValidationResult,
)


def _make_validation_result(check_results: list[ControlCheckResult]) -> ValidationResult:
    """Build a minimal ValidationResult for rendering tests."""
    passed = sum(1 for r in check_results if r.status == CheckResult.PASS)
    failed = sum(1 for r in check_results if r.status == CheckResult.FAIL)
    manual = sum(1 for r in check_results if r.status == CheckResult.MANUAL)
    disclosed = sum(1 for r in check_results if r.status == CheckResult.DISCLOSED)
    return ValidationResult(
        baseline_id="TF_IDENTITY_ACCESS_V1",
        target_info={},
        total_controls=len(check_results),
        passed=passed,
        failed=failed,
        manual=manual,
        errors=0,
        info=0,
        disclosed=disclosed,
        check_results=check_results,
    )


class TestDisclosedRendering:
    """Tests for DISCLOSED finding HTML output."""

    def test_disclosed_renders_with_amber_class(self):
        """DISCLOSED findings use the 'disclosed' CSS class."""
        results = [
            ControlCheckResult(
                control_id="TF-IAM-001",
                status=CheckResult.DISCLOSED,
                message="Default credentials present (disclosed by vendor)",
                details={
                    "reason": "Factory provisioning requires default account",
                    "mitigation": "Forced credential change on first boot",
                },
            ),
        ]
        vr = _make_validation_result(results)
        html = _build_detailed_findings(
            {"TF_IDENTITY_ACCESS_V1": {"result": vr}},
            None,
        )
        assert 'class="finding disclosed"' in html

    def test_disclosed_uses_warning_icon(self):
        """DISCLOSED findings use the warning triangle icon."""
        results = [
            ControlCheckResult(
                control_id="TF-IAM-001",
                status=CheckResult.DISCLOSED,
                message="Disclosed finding",
            ),
        ]
        vr = _make_validation_result(results)
        html = _build_detailed_findings(
            {"TF_IDENTITY_ACCESS_V1": {"result": vr}},
            None,
        )
        assert "\u26a0" in html

    def test_disclosed_renders_after_fail_before_manual(self):
        """Rendering order: FAIL first, then DISCLOSED, then MANUAL."""
        results = [
            ControlCheckResult("TF-IAM-002", CheckResult.MANUAL, "Manual check"),
            ControlCheckResult("TF-IAM-003", CheckResult.FAIL, "Failed"),
            ControlCheckResult("TF-IAM-001", CheckResult.DISCLOSED, "Disclosed"),
        ]
        vr = _make_validation_result(results)
        html = _build_detailed_findings(
            {"TF_IDENTITY_ACCESS_V1": {"result": vr}},
            None,
        )
        fail_pos = html.index("finding fail")
        disclosed_pos = html.index("finding disclosed")
        manual_pos = html.index("finding manual")
        assert fail_pos < disclosed_pos < manual_pos

    def test_disclosed_shows_control_id(self):
        """DISCLOSED findings display the control ID."""
        results = [
            ControlCheckResult(
                control_id="TF-IAM-001",
                status=CheckResult.DISCLOSED,
                message="Default creds disclosed",
            ),
        ]
        vr = _make_validation_result(results)
        html = _build_detailed_findings(
            {"TF_IDENTITY_ACCESS_V1": {"result": vr}},
            None,
        )
        assert "TF-IAM-001" in html

    def test_disclosed_renders_details(self):
        """DISCLOSED findings render the details dict (reason + mitigation)."""
        results = [
            ControlCheckResult(
                control_id="TF-IAM-001",
                status=CheckResult.DISCLOSED,
                message="Default credentials present",
                details={
                    "reason": "Factory provisioning",
                    "mitigation": "Forced password change",
                },
            ),
        ]
        vr = _make_validation_result(results)
        html = _build_detailed_findings(
            {"TF_IDENTITY_ACCESS_V1": {"result": vr}},
            None,
        )
        assert "Factory provisioning" in html
        assert "Forced password change" in html

    def test_no_disclosed_no_section(self):
        """When no DISCLOSED results exist, no disclosed HTML is rendered."""
        results = [
            ControlCheckResult("TF-IAM-002", CheckResult.PASS, "OK"),
        ]
        vr = _make_validation_result(results)
        html = _build_detailed_findings(
            {"TF_IDENTITY_ACCESS_V1": {"result": vr}},
            None,
        )
        assert "disclosed" not in html
