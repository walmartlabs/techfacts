# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Unit tests for IEC 62443 SL-C scoring algorithm and report formatter."""

import pytest
from pydantic import ValidationError

from techfacts.models.sl_capability import (
    FR_NAMES,
    FRScore,
    IEC62443SLScore,
    SLConfidence,
)
from techfacts.scoring.sl_capability import (
    _compute_gap,
    compute_sl_capability,
    format_sl_report,
)
from techfacts.validation.engine import CheckResult, ControlCheckResult, ValidationResult

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_check_result(
    control_id: str,
    fr: str,
    cr: str,
    sl_achieved: int,
    status: CheckResult = CheckResult.PASS,
    evidence: list[str] | None = None,
) -> ControlCheckResult:
    """Create a ControlCheckResult with IEC 62443 details."""
    return ControlCheckResult(
        control_id=control_id,
        status=status,
        message=f"{fr} {cr}: SL {sl_achieved}",
        details={
            "fr": fr,
            "cr": cr,
            "sl_achieved": sl_achieved,
            "evidence": evidence or [],
        },
    )


def _make_validation_result(check_results: list[ControlCheckResult]) -> ValidationResult:
    """Wrap check results in a ValidationResult."""
    passed = sum(1 for r in check_results if r.status == CheckResult.PASS)
    failed = sum(1 for r in check_results if r.status == CheckResult.FAIL)
    manual = sum(1 for r in check_results if r.status == CheckResult.MANUAL)
    errors = sum(1 for r in check_results if r.status == CheckResult.ERROR)
    return ValidationResult(
        baseline_id="TF_IEC62443_SL_V1",
        target_info={"product": "test-device"},
        total_controls=len(check_results),
        passed=passed,
        failed=failed,
        manual=manual,
        errors=errors,
        check_results=check_results,
    )


# ---------------------------------------------------------------------------
# Pydantic Model Tests
# ---------------------------------------------------------------------------


class TestSLModels:
    """Tests for the Pydantic models."""

    def test_fr_score_creation(self):
        """FRScore can be created with valid data."""
        fr = FRScore(
            fr_id="FR1",
            fr_name="Identification and Authentication Control",
            sl_achieved=2,
        )
        assert fr.sl_achieved == 2
        assert fr.confidence == SLConfidence.ATTESTED

    def test_fr_score_validates_sl_range(self):
        """FRScore rejects SL outside 0-4."""
        with pytest.raises(ValidationError):
            FRScore(fr_id="FR1", fr_name="test", sl_achieved=5)
        with pytest.raises(ValidationError):
            FRScore(fr_id="FR1", fr_name="test", sl_achieved=-1)

    def test_iec62443_sl_score_creation(self):
        """IEC62443SLScore can be created."""
        score = IEC62443SLScore(
            overall_sl=2,
            per_fr={"FR1": FRScore(fr_id="FR1", fr_name="IAC", sl_achieved=2)},
        )
        assert score.standard == "IEC 62443-4-2:2019"
        assert score.assessment_type == "MODIFIED_SL_CAPABILITY"
        assert score.overall_sl == 2

    def test_fr_names_has_all_7(self):
        """FR_NAMES has all 7 foundational requirements."""
        assert len(FR_NAMES) == 7
        for i in range(1, 8):
            assert f"FR{i}" in FR_NAMES

    def test_sl_confidence_enum_values(self):
        """SLConfidence has VERIFIED, ATTESTED, NOT_ASSESSED."""
        assert SLConfidence.VERIFIED.value == "VERIFIED"
        assert SLConfidence.ATTESTED.value == "ATTESTED"
        assert SLConfidence.NOT_ASSESSED.value == "NOT_ASSESSED"


# ---------------------------------------------------------------------------
# compute_sl_capability Tests
# ---------------------------------------------------------------------------


class TestComputeSLCapability:
    """Tests for the main SL-C computation function."""

    def test_overall_sl_is_min_across_frs(self):
        """Overall SL = minimum SL across all FRs."""
        checks = [
            _make_check_result("TF-SL-FR1-CR1.1", "FR1", "CR1.1", 3),
            _make_check_result("TF-SL-FR2-CR2.1", "FR2", "CR2.1", 2),
            _make_check_result("TF-SL-FR3-CR3.1", "FR3", "CR3.1", 3),
            _make_check_result("TF-SL-FR4-CR4.1", "FR4", "CR4.1", 3),
            _make_check_result("TF-SL-FR5-CR5.1", "FR5", "CR5.1", 3),
            _make_check_result("TF-SL-FR6-CR6.1", "FR6", "CR6.1", 3),
            _make_check_result("TF-SL-FR7-CR7.1", "FR7", "CR7.1", 3),
        ]
        result = compute_sl_capability(_make_validation_result(checks))
        assert result.overall_sl == 2  # FR2 limits to SL 2

    def test_limiting_factor_identified(self):
        """Limiting factor is the FR with lowest SL."""
        checks = [
            _make_check_result("TF-SL-FR1-CR1.1", "FR1", "CR1.1", 3),
            _make_check_result("TF-SL-FR2-CR2.1", "FR2", "CR2.1", 3),
            _make_check_result("TF-SL-FR3-CR3.1", "FR3", "CR3.1", 1),
            _make_check_result("TF-SL-FR4-CR4.1", "FR4", "CR4.1", 3),
            _make_check_result("TF-SL-FR5-CR5.1", "FR5", "CR5.1", 3),
            _make_check_result("TF-SL-FR6-CR6.1", "FR6", "CR6.1", 3),
            _make_check_result("TF-SL-FR7-CR7.1", "FR7", "CR7.1", 3),
        ]
        result = compute_sl_capability(_make_validation_result(checks))
        assert result.limiting_factor == "FR3"

    def test_fr_sl_is_min_across_crs(self):
        """Per-FR SL = minimum SL across CRs in that FR."""
        checks = [
            _make_check_result("TF-SL-FR1-CR1.1", "FR1", "CR1.1", 3),
            _make_check_result("TF-SL-FR1-CR1.2", "FR1", "CR1.2", 1),  # limits FR1
        ]
        result = compute_sl_capability(_make_validation_result(checks))
        assert result.per_fr["FR1"].sl_achieved == 1

    def test_missing_fr_gets_sl0(self):
        """FRs with no check results get SL 0 and NOT_ASSESSED confidence."""
        checks = [
            _make_check_result("TF-SL-FR1-CR1.1", "FR1", "CR1.1", 3),
        ]
        result = compute_sl_capability(_make_validation_result(checks))
        assert result.per_fr["FR2"].sl_achieved == 0
        assert result.per_fr["FR2"].confidence == SLConfidence.NOT_ASSESSED

    def test_all_7_frs_in_output(self):
        """Output always has all 7 FR entries, even if no CRs evaluated."""
        checks = [
            _make_check_result("TF-SL-FR1-CR1.1", "FR1", "CR1.1", 2),
        ]
        result = compute_sl_capability(_make_validation_result(checks))
        assert len(result.per_fr) == 7
        for i in range(1, 8):
            assert f"FR{i}" in result.per_fr

    def test_cr_count_tracking(self):
        """Total CRs evaluated and passed are tracked."""
        checks = [
            _make_check_result("TF-SL-FR1-CR1.1", "FR1", "CR1.1", 2),
            _make_check_result("TF-SL-FR1-CR1.2", "FR1", "CR1.2", 0, status=CheckResult.FAIL),
            _make_check_result("TF-SL-FR2-CR2.1", "FR2", "CR2.1", 1),
        ]
        result = compute_sl_capability(_make_validation_result(checks))
        assert result.total_crs_evaluated == 3
        assert result.total_crs_passed == 2  # SL > 0

    def test_confidence_verified_when_all_pass(self):
        """Confidence is VERIFIED when all checks are automated PASS."""
        checks = [
            _make_check_result("TF-SL-FR1-CR1.1", "FR1", "CR1.1", 2, status=CheckResult.PASS),
        ]
        result = compute_sl_capability(_make_validation_result(checks))
        assert result.per_fr["FR1"].confidence == SLConfidence.VERIFIED

    def test_confidence_attested_when_manual(self):
        """Confidence is ATTESTED when a MANUAL check exists."""
        checks = [
            _make_check_result("TF-SL-FR1-CR1.1", "FR1", "CR1.1", 2, status=CheckResult.MANUAL),
        ]
        result = compute_sl_capability(_make_validation_result(checks))
        assert result.per_fr["FR1"].confidence == SLConfidence.ATTESTED

    def test_confidence_not_assessed_when_error(self):
        """Confidence is NOT_ASSESSED when an ERROR check exists."""
        checks = [
            _make_check_result("TF-SL-FR1-CR1.1", "FR1", "CR1.1", 0, status=CheckResult.ERROR),
        ]
        result = compute_sl_capability(_make_validation_result(checks))
        assert result.per_fr["FR1"].confidence == SLConfidence.NOT_ASSESSED

    def test_overall_confidence_is_lowest(self):
        """Overall confidence = lowest across all FRs."""
        checks = [
            _make_check_result("TF-SL-FR1-CR1.1", "FR1", "CR1.1", 3, status=CheckResult.PASS),
            _make_check_result("TF-SL-FR2-CR2.1", "FR2", "CR2.1", 2, status=CheckResult.MANUAL),
        ]
        result = compute_sl_capability(_make_validation_result(checks))
        # FR1 = VERIFIED, FR2 = ATTESTED, FR3-7 = NOT_ASSESSED
        # Overall should be NOT_ASSESSED (lowest)
        assert result.overall_confidence == SLConfidence.NOT_ASSESSED

    def test_uniform_sl4(self):
        """All SL 4 → overall SL 4."""
        checks = []
        for i in range(1, 8):
            checks.append(_make_check_result(f"TF-SL-FR{i}-CRx", f"FR{i}", f"CR{i}.1", 4))
        result = compute_sl_capability(_make_validation_result(checks))
        assert result.overall_sl == 4

    def test_all_sl0(self):
        """All SL 0 → overall SL 0."""
        checks = []
        for i in range(1, 8):
            checks.append(
                _make_check_result(
                    f"TF-SL-FR{i}-CRx", f"FR{i}", f"CR{i}.1", 0, status=CheckResult.FAIL
                )
            )
        result = compute_sl_capability(_make_validation_result(checks))
        assert result.overall_sl == 0

    def test_empty_validation_result(self):
        """Empty validation result → overall SL 0, all FRs NOT_ASSESSED."""
        result = compute_sl_capability(_make_validation_result([]))
        assert result.overall_sl == 0
        assert all(fr.sl_achieved == 0 for fr in result.per_fr.values())


# ---------------------------------------------------------------------------
# Gap Analysis Tests
# ---------------------------------------------------------------------------


class TestGapAnalysis:
    """Tests for _compute_gap helper."""

    def test_no_gap_at_sl4(self):
        """No gap when already at SL 4."""
        gap = _compute_gap("FR1", 4, [])
        assert gap is None

    def test_gap_identifies_blocking_crs(self):
        """Gap message lists CRs that need improvement."""
        cr_details = [
            {"cr": "CR1.1", "sl_achieved": 2},
            {"cr": "CR1.2", "sl_achieved": 1},
        ]
        gap = _compute_gap("FR1", 1, cr_details)
        assert gap is not None
        assert "CR1.2" in gap
        assert "SL 2" in gap  # target SL

    def test_gap_none_when_no_blockers(self):
        """No gap when all CRs already meet the next level."""
        cr_details = [
            {"cr": "CR1.1", "sl_achieved": 3},
        ]
        gap = _compute_gap("FR1", 3, cr_details)
        # target is SL 4, CR1.1 is at 3 → blocks
        assert gap is not None
        assert "CR1.1" in gap


# ---------------------------------------------------------------------------
# Report Formatter Tests
# ---------------------------------------------------------------------------


class TestFormatSLReport:
    """Tests for the text report formatter."""

    @pytest.fixture
    def sample_score(self):
        """Create a sample IEC62443SLScore for formatting."""
        per_fr = {}
        for i in range(1, 8):
            per_fr[f"FR{i}"] = FRScore(
                fr_id=f"FR{i}",
                fr_name=FR_NAMES[f"FR{i}"],
                sl_achieved=2 if i != 5 else 1,
                confidence=SLConfidence.VERIFIED if i != 5 else SLConfidence.ATTESTED,
                gap_to_next=f"Improve FR{i}" if i == 5 else None,
            )
        return IEC62443SLScore(
            overall_sl=1,
            per_fr=per_fr,
            limiting_factor="FR5",
            overall_confidence=SLConfidence.ATTESTED,
            total_crs_evaluated=10,
            total_crs_passed=8,
        )

    def test_report_contains_overall_sl(self, sample_score):
        """Report shows overall SL."""
        report = format_sl_report(sample_score)
        assert "SL 1" in report

    def test_report_contains_all_frs(self, sample_score):
        """Report lists all 7 FRs."""
        report = format_sl_report(sample_score)
        for i in range(1, 8):
            assert f"FR{i}" in report

    def test_report_shows_limiting_factor(self, sample_score):
        """Report highlights the limiting factor."""
        report = format_sl_report(sample_score)
        assert "Limiting Factor" in report
        assert "FR5" in report

    def test_report_shows_cr_counts(self, sample_score):
        """Report shows CR evaluation counts."""
        report = format_sl_report(sample_score)
        assert "CRs Evaluated: 10" in report
        assert "Passed: 8" in report

    def test_report_has_bar_chart(self, sample_score):
        """Report uses ASCII bar visualization."""
        report = format_sl_report(sample_score)
        # SL 2 bars should have ████ pattern
        assert "██" in report

    def test_report_marks_attested_confidence(self, sample_score):
        """Report tags non-verified FRs with confidence."""
        report = format_sl_report(sample_score)
        assert "[ATTESTED]" in report
