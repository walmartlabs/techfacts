# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Tests for interactive deviation collector."""

from unittest.mock import patch

import pytest

from techfacts.models.artifact import Deviation, DeviationStatus, RiskLevel
from techfacts.validation.engine import CheckResult, ControlCheckResult, ValidationResult
from techfacts.validation.interactive import InteractiveDeviationCollector


@pytest.fixture
def sample_validation_result():
    """Create a sample validation result with deviations."""
    check_results = [
        ControlCheckResult(
            control_id="TF-CORE-001",
            status=CheckResult.PASS,
            message="No default passwords",
        ),
        ControlCheckResult(
            control_id="TF-CORE-002",
            status=CheckResult.FAIL,
            message="Insecure protocols detected: Telnet, FTP",
            details={"violations": ["Telnet (port 23)", "FTP (port 21)"]},
        ),
        ControlCheckResult(
            control_id="TF-CORE-003",
            status=CheckResult.MANUAL,
            message="Manual verification required for listening ports",
            details={"listening_ports": [22, 80, 443]},
        ),
    ]

    return ValidationResult(
        baseline_id="TF_IOT_CORE_V1",
        target_info={"id": "test-container"},
        total_controls=3,
        passed=1,
        failed=1,
        manual=1,
        errors=0,
        check_results=check_results,
    )


def test_interactive_collector_initialization(sample_validation_result):
    """Test collector initialization."""
    collector = InteractiveDeviationCollector(sample_validation_result)

    assert collector.validation_result == sample_validation_result
    assert collector.deviations == []


def test_create_default_deviation(sample_validation_result):
    """Test creating default deviation without prompting."""
    collector = InteractiveDeviationCollector(sample_validation_result)

    result = ControlCheckResult(
        control_id="TF-TEST-001",
        status=CheckResult.FAIL,
        message="Test failure",
        details={"test": "data"},
    )

    deviation = collector._create_default_deviation(result)

    assert deviation.id == "TF-TEST-001"
    assert deviation.status.value == "NON_COMPLIANT"
    # Nobody rated it: neither a low risk nor an acceptance
    assert deviation.risk_level.value == "UNASSESSED"
    assert "Automated validation" in deviation.justification


def test_create_auto_accepted_deviation(sample_validation_result):
    """Test creating auto-accepted deviation for manual checks."""
    collector = InteractiveDeviationCollector(sample_validation_result)

    result = ControlCheckResult(
        control_id="TF-MANUAL-001",
        status=CheckResult.MANUAL,
        message="Manual verification required",
    )

    deviation = collector._create_auto_accepted_deviation(result)

    assert deviation.id == "TF-MANUAL-001"
    assert deviation.status.value == "UNVERIFIED"
    assert deviation.risk_level.value == "UNASSESSED"
    assert "Manual verification" in deviation.justification


def test_format_details():
    """Test details formatting."""
    collector = InteractiveDeviationCollector(
        ValidationResult(
            baseline_id="TEST",
            target_info={},
            total_controls=0,
            passed=0,
            failed=0,
            manual=0,
            errors=0,
            check_results=[],
        )
    )

    details = {
        "violations": ["item1", "item2"],
        "guidance": "Test guidance",
        "recommendation": "Fix this",
        "extra": "Not shown",
    }

    formatted = collector._format_details(details)

    assert "violations: item1, item2" in formatted
    assert "guidance: Test guidance" in formatted
    assert "recommendation: Fix this" in formatted


def test_deviation_statuses():
    """Test deviation status mapping."""
    assert InteractiveDeviationCollector.DEVIATION_STATUSES[CheckResult.FAIL] == "NON_COMPLIANT"
    # A check that needs a human or that raised confirmed nothing
    assert InteractiveDeviationCollector.DEVIATION_STATUSES[CheckResult.MANUAL] == "UNVERIFIED"
    assert InteractiveDeviationCollector.DEVIATION_STATUSES[CheckResult.ERROR] == "UNVERIFIED"
    for status in InteractiveDeviationCollector.DEVIATION_STATUSES.values():
        DeviationStatus(status)


def test_risk_levels_defined():
    """Test that all risk levels are defined."""
    risk_levels = InteractiveDeviationCollector.RISK_LEVELS

    assert "1" in risk_levels
    assert "2" in risk_levels
    assert "3" in risk_levels
    assert "4" in risk_levels

    assert risk_levels["1"][0] == "INFO"
    assert risk_levels["2"][0] == "ACCEPTED_LOW"
    assert risk_levels["3"][0] == "ACCEPTED_MEDIUM"
    assert risk_levels["4"][0] == "CRITICAL"


@patch("techfacts.validation.interactive.Confirm.ask")
def test_collect_deviations_with_skip(mock_confirm, sample_validation_result):
    """Test collecting deviations when user skips prompting."""
    # User says "no" to documenting deviation
    mock_confirm.return_value = False

    collector = InteractiveDeviationCollector(sample_validation_result)
    deviations = collector.collect_deviations()

    # Should still create default deviations
    assert len(deviations) == 2  # 1 FAIL + 1 MANUAL
    assert all(d.risk_level.value == "UNASSESSED" for d in deviations)
    assert sorted(d.status.value for d in deviations) == ["NON_COMPLIANT", "UNVERIFIED"]


@patch("techfacts.validation.interactive.console")
def test_collect_deviations_no_deviations(mock_console):
    """Test collecting when all controls pass."""
    result = ValidationResult(
        baseline_id="TEST",
        target_info={},
        total_controls=5,
        passed=5,
        failed=0,
        manual=0,
        errors=0,
        check_results=[
            ControlCheckResult(
                control_id=f"TEST-{i:03d}",
                status=CheckResult.PASS,
                message="Passed",
            )
            for i in range(1, 6)
        ],
    )

    collector = InteractiveDeviationCollector(result)
    deviations = collector.collect_deviations()

    assert len(deviations) == 0
    mock_console.print.assert_called()


@patch("techfacts.validation.interactive.Prompt.ask")
@patch("techfacts.validation.interactive.Confirm.ask")
@patch("techfacts.validation.interactive.console")
def test_collect_deviations_auto_accept_manual(
    mock_console, mock_confirm, mock_prompt, sample_validation_result
):
    """Test auto-accepting manual checks."""
    # User wants to document the FAIL deviation
    mock_confirm.return_value = True

    # Mock prompts for the FAIL deviation
    mock_prompt.side_effect = [
        "2",  # Risk level for FAIL
        "Valid justification for failed control",  # Justification
        "",  # No mitigation
        "",  # No notes
    ]

    collector = InteractiveDeviationCollector(sample_validation_result)
    deviations = collector.collect_deviations(auto_accept_manual=True)

    # Should have 2 deviations (1 FAIL prompted + 1 MANUAL auto-accepted)
    assert len(deviations) == 2

    # Find the manual deviation
    manual_dev = next(d for d in deviations if d.id == "TF-CORE-003")
    assert manual_dev.status.value == "UNVERIFIED"
    assert manual_dev.risk_level.value == "UNASSESSED"


@patch("techfacts.validation.interactive.Prompt.ask")
@patch("techfacts.validation.interactive.Confirm.ask")
def test_prompt_for_deviation_full(mock_confirm, mock_prompt, sample_validation_result):
    """Test full deviation prompting workflow."""
    # User wants to document
    mock_confirm.return_value = True

    # Mock prompt responses
    mock_prompt.side_effect = [
        "3",  # Risk level (ACCEPTED_MEDIUM)
        "This is a valid justification for the deviation",  # Justification
        "We have implemented compensating controls",  # Mitigation
        "Additional notes here",  # Notes
    ]

    collector = InteractiveDeviationCollector(sample_validation_result)

    result = ControlCheckResult(
        control_id="TF-TEST-001",
        status=CheckResult.FAIL,
        message="Test failure",
    )

    deviation = collector._prompt_for_deviation(result)

    assert deviation.id == "TF-TEST-001"
    assert deviation.status.value == "NON_COMPLIANT"
    assert deviation.risk_level.value == "ACCEPTED_MEDIUM"
    assert "valid justification" in deviation.justification
    assert "compensating controls" in deviation.mitigation
    assert "Additional notes" in deviation.notes


@patch("techfacts.validation.interactive.Prompt.ask")
def test_prompt_justification_validation(mock_prompt, sample_validation_result):
    """Test justification minimum length validation."""
    # First attempt too short, second valid
    mock_prompt.side_effect = [
        "short",  # Too short (< 10 chars)
        "This is a valid justification with enough characters",  # Valid
    ]

    collector = InteractiveDeviationCollector(sample_validation_result)

    result = ControlCheckResult(
        control_id="TF-TEST-001",
        status=CheckResult.FAIL,
        message="Test",
    )

    justification = collector._prompt_justification(result)

    assert len(justification) >= 10
    assert "valid justification" in justification


@patch("techfacts.validation.interactive.Prompt.ask")
def test_prompt_mitigation_for_critical(mock_prompt, sample_validation_result):
    """Test mitigation prompt for critical risks."""
    mock_prompt.return_value = "Emergency patch will be applied within 24 hours"

    collector = InteractiveDeviationCollector(sample_validation_result)

    mitigation = collector._prompt_mitigation("CRITICAL")

    assert mitigation is not None
    assert "Emergency patch" in mitigation


@patch("techfacts.validation.interactive.Prompt.ask")
def test_prompt_mitigation_skipped_for_low_risk(mock_prompt, sample_validation_result):
    """Test mitigation not prompted for low/info risks."""
    collector = InteractiveDeviationCollector(sample_validation_result)

    mitigation = collector._prompt_mitigation("INFO")
    assert mitigation is None

    mitigation = collector._prompt_mitigation("ACCEPTED_LOW")
    assert mitigation is None

    # Should not have called prompt
    mock_prompt.assert_not_called()


@patch("techfacts.validation.interactive.console")
def test_display_summary_with_deviations(mock_console):
    """Test displaying summary of collected deviations."""
    result = ValidationResult(
        baseline_id="TEST",
        target_info={},
        total_controls=3,
        passed=0,
        failed=2,
        manual=1,
        errors=0,
        check_results=[],
    )

    collector = InteractiveDeviationCollector(result)
    collector.deviations = [
        Deviation(
            id="TF-TEST-001",
            requirement="Test requirement 1",
            status=DeviationStatus.NON_COMPLIANT,
            risk_level=RiskLevel.CRITICAL,
            justification="Test critical deviation for compliance",
        ),
        Deviation(
            id="TF-TEST-002",
            requirement="Test requirement 2",
            status=DeviationStatus.NON_COMPLIANT,
            risk_level=RiskLevel.ACCEPTED_MEDIUM,
            justification="Test medium deviation for review",
        ),
        Deviation(
            id="TF-TEST-003",
            requirement="Test requirement 3",
            status=DeviationStatus.PARTIAL,
            risk_level=RiskLevel.INFO,
            justification="Test info deviation for tracking",
        ),
    ]

    collector.display_summary()

    # Should have printed summary
    assert mock_console.print.call_count > 0
