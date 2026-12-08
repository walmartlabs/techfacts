# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Tests for IEC 62443 SL-C rendering in HTML label."""

import re
from datetime import UTC, datetime
from unittest.mock import MagicMock

import pytest

from techfacts.models.sl_capability import (
    FRScore,
    IEC62443SLScore,
    SLConfidence,
)


def _make_sl_score(overall_sl=2, limiting_factor="FR5", confidence=SLConfidence.ATTESTED):
    """Build a representative IEC62443SLScore for label tests."""
    fr_data = {
        "FR1": FRScore(
            fr_id="FR1",
            fr_name="Identification and Authentication Control",
            sl_achieved=3,
            confidence=SLConfidence.VERIFIED,
            cr_results=[
                {
                    "cr": "CR1.1",
                    "sl_achieved": 3,
                    "status": "PASS",
                    "evidence": ["Auth present: password, certificate", "No default credentials"],
                    "missing": ["Add hardware key storage (TPM) (SL 4)"],
                    "message": "Human user authentication at SL 3",
                },
                {
                    "cr": "CR1.2",
                    "sl_achieved": 3,
                    "status": "PASS",
                    "evidence": ["Signed firmware updates"],
                    "missing": ["Enable secure boot with hardware root of trust (SL 4)"],
                    "message": "Software process authentication at SL 3",
                },
            ],
            gap_to_next="To reach SL 4 for Identification and Authentication Control: CR1.1: Add hardware key storage (TPM) (SL 4)",
        ),
        "FR2": FRScore(
            fr_id="FR2",
            fr_name="Use Control",
            sl_achieved=2,
            confidence=confidence,
            cr_results=[
                {
                    "cr": "CR2.1",
                    "sl_achieved": 2,
                    "status": "PASS",
                    "evidence": ["RBAC supported"],
                    "missing": [
                        "Enable privileged access management (privileged_access_management: true) (SL 3)"
                    ],
                    "message": "Authorization at SL 2",
                },
            ],
            gap_to_next="To reach SL 3 for Use Control: CR2.1: Enable privileged access management (privileged_access_management: true) (SL 3)",
        ),
        "FR3": FRScore(
            fr_id="FR3",
            fr_name="System Integrity",
            sl_achieved=3,
            confidence=SLConfidence.VERIFIED,
            cr_results=[
                {
                    "cr": "CR3.1",
                    "sl_achieved": 4,
                    "status": "PASS",
                    "evidence": ["TLS enforced", "TLS 1.3 present"],
                    "message": "Communication integrity at SL 4",
                },
                {
                    "cr": "CR3.2",
                    "sl_achieved": 3,
                    "status": "PASS",
                    "evidence": ["Secure boot enabled"],
                    "message": "System integrity at SL 3",
                },
            ],
            gap_to_next="To reach SL 4 for System Integrity: improve CR3.2 (currently SL 3)",
        ),
        "FR4": FRScore(
            fr_id="FR4",
            fr_name="Data Confidentiality",
            sl_achieved=2,
            confidence=confidence,
            cr_results=[
                {
                    "cr": "CR4.1",
                    "sl_achieved": 2,
                    "status": "PASS",
                    "evidence": ["TLS enforced"],
                    "message": "Data confidentiality at SL 2",
                },
            ],
            gap_to_next="To reach SL 3 for Data Confidentiality: improve CR4.1 (currently SL 2)",
        ),
        "FR5": FRScore(
            fr_id="FR5",
            fr_name="Restricted Data Flow",
            sl_achieved=overall_sl,
            confidence=confidence,
            cr_results=[
                {
                    "cr": "CR5.1",
                    "sl_achieved": overall_sl,
                    "status": "PASS",
                    "evidence": ["Network rules documented"],
                    "message": f"Network segmentation at SL {overall_sl}",
                },
            ],
            gap_to_next="To reach SL 3: improve CR5.1 (currently SL 2)" if overall_sl < 4 else None,
        ),
        "FR6": FRScore(
            fr_id="FR6",
            fr_name="Timely Response to Events",
            sl_achieved=3,
            confidence=SLConfidence.VERIFIED,
            cr_results=[
                {
                    "cr": "CR6.1",
                    "sl_achieved": 4,
                    "status": "PASS",
                    "evidence": ["Remote syslog configured", "SIEM integration"],
                    "message": "Audit logging at SL 4",
                },
                {
                    "cr": "CR6.2",
                    "sl_achieved": 3,
                    "status": "MANUAL",
                    "evidence": ["VEX published"],
                    "message": "Continuous monitoring at SL 3",
                },
            ],
            gap_to_next="To reach SL 4 for Timely Response to Events: improve CR6.2 (currently SL 3)",
        ),
        "FR7": FRScore(
            fr_id="FR7",
            fr_name="Resource Availability",
            sl_achieved=3,
            confidence=SLConfidence.VERIFIED,
            cr_results=[
                {
                    "cr": "CR7.1",
                    "sl_achieved": 3,
                    "status": "PASS",
                    "evidence": ["EOL date: 2036-12-31", "Connection limits enabled"],
                    "message": "Resource availability at SL 3",
                },
            ],
            gap_to_next="To reach SL 4 for Resource Availability: improve CR7.1 (currently SL 3)",
        ),
    }
    return IEC62443SLScore(
        overall_sl=overall_sl,
        per_fr=fr_data,
        limiting_factor=limiting_factor,
        overall_confidence=confidence,
        total_crs_evaluated=10,
        total_crs_passed=8,
        assessed_at=datetime(2026, 5, 18, 12, 0, 0, tzinfo=UTC),
    )


def _make_mock_artifact(sl_score=None):
    """Build a mock artifact with optional SL-C data."""
    artifact = MagicMock()
    artifact.iec62443_sl_capability = sl_score
    return artifact


class TestExecutiveSummarySLLine:
    """Tests for the SL-C risk-indicator in the Security Posture Summary."""

    def test_sl_line_present_when_data_exists(self):
        """Executive summary includes SL-C line when iec62443_sl_capability is set."""
        from techfacts.reporting.label_generator import _build_executive_summary

        sl_score = _make_sl_score()
        artifact = _make_mock_artifact(sl_score)
        component = MagicMock()
        component.security_profiles = None
        metrics = {"passed": 30, "failed": 1, "manual": 0, "total": 31}

        html = _build_executive_summary(artifact, component, None, metrics, {})
        assert "IEC 62443 SL-C:" in html
        assert "Level 2" in html

    def test_sl_line_absent_when_no_data(self):
        """Executive summary omits SL-C line when iec62443_sl_capability is None."""
        from techfacts.reporting.label_generator import _build_executive_summary

        artifact = _make_mock_artifact(None)
        component = MagicMock()
        component.security_profiles = None
        metrics = {"passed": 30, "failed": 1, "manual": 0, "total": 31}

        html = _build_executive_summary(artifact, component, None, metrics, {})
        assert "IEC 62443" not in html
        assert "SL-C" not in html

    def test_sl_badge_color_sl0(self):
        """SL 0 renders with gray color (#6b7280)."""
        from techfacts.reporting.label_generator import _build_executive_summary

        sl_score = _make_sl_score(overall_sl=0)
        artifact = _make_mock_artifact(sl_score)
        component = MagicMock()
        component.security_profiles = None
        metrics = {"passed": 0, "failed": 10, "manual": 0, "total": 10}

        html = _build_executive_summary(artifact, component, None, metrics, {})
        assert "#6b7280" in html

    def test_sl_badge_color_sl3(self):
        """SL 3 renders with green color (#16a34a)."""
        from techfacts.reporting.label_generator import _build_executive_summary

        sl_score = _make_sl_score(overall_sl=3)
        artifact = _make_mock_artifact(sl_score)
        component = MagicMock()
        component.security_profiles = None
        metrics = {"passed": 30, "failed": 0, "manual": 0, "total": 30}

        html = _build_executive_summary(artifact, component, None, metrics, {})
        assert "#16a34a" in html

    @pytest.mark.parametrize(
        ("confidence", "wording"),
        [
            (SLConfidence.VERIFIED, "Checked against vendor data"),
            (SLConfidence.ATTESTED, "Needs manual review"),
            (SLConfidence.NOT_ASSESSED, "Not assessed"),
        ],
    )
    def test_confidence_shown_in_sl_line(self, confidence, wording):
        """The SL-C line says what the confidence means instead of printing the enum.

        VERIFIED only means every requirement had an automated check of the
        vendor's own declarations. Printed as "VERIFIED" next to the score, it
        contradicted the Self-Attested banner at the top of the label.
        """
        from techfacts.reporting.label_generator import _build_executive_summary

        sl_score = _make_sl_score(confidence=confidence)
        artifact = _make_mock_artifact(sl_score)
        component = MagicMock()
        component.security_profiles = None
        metrics = {"passed": 0, "failed": 0, "manual": 0, "total": 0}

        html = _build_executive_summary(artifact, component, None, metrics, {})
        assert wording in html
        assert not re.search(r"VERIFIED|ATTESTED|NOT_ASSESSED", html)


class TestSLCapabilityDetailSection:
    """Tests for the collapsible IEC 62443-4-2 FR breakdown section."""

    def test_section_present_when_data_exists(self):
        """Collapsible SL-C section renders when artifact has SL data."""
        from techfacts.reporting.label_generator import _build_sl_capability_section

        sl_score = _make_sl_score()
        html = _build_sl_capability_section(sl_score)
        assert "IEC 62443-4-2 Security Level Assessment" in html
        assert "<details" in html

    def test_section_empty_when_no_data(self):
        """Returns empty string when SL score is None."""
        from techfacts.reporting.label_generator import _build_sl_capability_section

        html = _build_sl_capability_section(None)
        assert html == ""

    def test_all_seven_frs_rendered(self):
        """All 7 Foundational Requirements appear in the section."""
        from techfacts.reporting.label_generator import _build_sl_capability_section

        sl_score = _make_sl_score()
        html = _build_sl_capability_section(sl_score)
        assert "FR1" in html
        assert "FR2" in html
        assert "FR3" in html
        assert "FR4" in html
        assert "FR5" in html
        assert "FR6" in html
        assert "FR7" in html

    def test_segment_indicators_present(self):
        """4-segment indicators rendered for each FR."""
        from techfacts.reporting.label_generator import _build_sl_capability_section

        sl_score = _make_sl_score()
        html = _build_sl_capability_section(sl_score)
        assert "sl-filled" in html
        assert "sl-empty" in html

    def test_limiting_fr_highlighted(self):
        """Limiting factor FR row has red left-border highlight."""
        from techfacts.reporting.label_generator import _build_sl_capability_section

        sl_score = _make_sl_score(limiting_factor="FR5")
        html = _build_sl_capability_section(sl_score)
        assert "sl-limiting" in html

    def test_gap_text_rendered_for_limiting_fr(self):
        """Gap-to-next description renders for the limiting FR."""
        from techfacts.reporting.label_generator import _build_sl_capability_section

        sl_score = _make_sl_score()
        html = _build_sl_capability_section(sl_score)
        assert "To reach SL 3" in html
        assert "CR5.1" in html

    def test_confidence_tag_hidden_for_verified(self):
        """Only FRs short of VERIFIED get a tag, and the tag uses words.

        FR2, FR4 and FR5 are ATTESTED in the fixture; the other four are VERIFIED.
        """
        from techfacts.reporting.label_generator import _build_sl_capability_section

        sl_score = _make_sl_score()
        html = _build_sl_capability_section(sl_score)
        assert html.count("Needs manual review") == 3
        assert not re.search(r"VERIFIED|ATTESTED|NOT_ASSESSED", html)

    def test_confidence_tag_for_not_assessed_frs(self):
        """NOT_ASSESSED FRs get a "Not assessed" tag."""
        from techfacts.reporting.label_generator import _build_sl_capability_section

        sl_score = _make_sl_score(confidence=SLConfidence.NOT_ASSESSED)
        html = _build_sl_capability_section(sl_score)
        assert html.count("Not assessed") == 3
        assert "NOT_ASSESSED" not in html

    def test_footer_shows_cr_counts(self):
        """Section footer shows CRs evaluated and passed counts."""
        from techfacts.reporting.label_generator import _build_sl_capability_section

        sl_score = _make_sl_score()
        html = _build_sl_capability_section(sl_score)
        assert "10" in html
        assert "8" in html

    def test_sl0_all_segments_empty(self):
        """SL 0 renders all 4 segments as empty."""
        from techfacts.reporting.label_generator import _build_sl_capability_section

        sl_score = _make_sl_score(overall_sl=0)
        sl_score.per_fr["FR5"].sl_achieved = 0
        html = _build_sl_capability_section(sl_score)
        assert "sl-empty" in html

    def test_summary_bar_shows_overall_sl(self):
        """Summary bar displays the overall SL-C level."""
        from techfacts.reporting.label_generator import _build_sl_capability_section

        sl_score = _make_sl_score(overall_sl=2)
        html = _build_sl_capability_section(sl_score)
        assert "Overall SL-C: Level 2" in html

    def test_fr_rows_are_expandable_details(self):
        """Each FR row is wrapped in a <details> element for expansion."""
        from techfacts.reporting.label_generator import _build_sl_capability_section

        sl_score = _make_sl_score()
        html = _build_sl_capability_section(sl_score)
        # Outer details for section + 7 inner details for FRs = at least 8 <details
        assert html.count("<details") >= 8

    def test_cr_rows_rendered_with_evidence(self):
        """Per-CR evidence rows appear inside expanded FR details."""
        from techfacts.reporting.label_generator import _build_sl_capability_section

        sl_score = _make_sl_score()
        html = _build_sl_capability_section(sl_score)
        assert "sl-cr-row" in html
        assert "CR1.1" in html
        assert "Auth present: password, certificate" in html

    def test_cr_evidence_list_uses_class(self):
        """Evidence bullet lists use the sl-evidence CSS class."""
        from techfacts.reporting.label_generator import _build_sl_capability_section

        sl_score = _make_sl_score()
        html = _build_sl_capability_section(sl_score)
        assert "sl-evidence" in html

    def test_pass_status_icon_rendered(self):
        """PASS status renders a checkmark icon (&#10003;)."""
        from techfacts.reporting.label_generator import _build_sl_capability_section

        sl_score = _make_sl_score()
        html = _build_sl_capability_section(sl_score)
        assert "&#10003;" in html
        assert "#16a34a" in html  # green color for PASS

    def test_manual_status_icon_rendered(self):
        """MANUAL status renders a warning icon (&#9888;)."""
        from techfacts.reporting.label_generator import _build_sl_capability_section

        sl_score = _make_sl_score()
        html = _build_sl_capability_section(sl_score)
        # FR6 CR6.2 has MANUAL status
        assert "&#9888;" in html

    def test_gap_shown_for_non_limiting_frs(self):
        """Gap-to-next text appears for FRs below SL 4 that are not the limiting FR."""
        from techfacts.reporting.label_generator import _build_sl_capability_section

        sl_score = _make_sl_score(limiting_factor="FR5")
        html = _build_sl_capability_section(sl_score)
        # FR1 (SL 3, not limiting) should show its gap
        assert "To reach SL 4 for Identification and Authentication Control" in html
        # FR7 (SL 3, not limiting) should show its gap
        assert "To reach SL 4 for Resource Availability" in html
        assert "sl-gap" in html

    def test_gap_styling_differs_for_limiting_vs_non_limiting(self):
        """Limiting FR gap has red border; non-limiting gaps have amber border."""
        from techfacts.reporting.label_generator import _build_sl_capability_section

        sl_score = _make_sl_score(limiting_factor="FR5")
        html = _build_sl_capability_section(sl_score)
        # Limiting FR5 gets red styling
        assert "#dc3545" in html
        # Non-limiting FRs get amber styling
        assert "#d97706" in html

    def test_improvement_path_label(self):
        """Gap text is prefixed with 'Improvement path:' label."""
        from techfacts.reporting.label_generator import _build_sl_capability_section

        sl_score = _make_sl_score()
        html = _build_sl_capability_section(sl_score)
        assert "Improvement path:" in html

    def test_reference_footer_present(self):
        """Section includes reference footer explaining SL levels."""
        from techfacts.reporting.label_generator import _build_sl_capability_section

        sl_score = _make_sl_score()
        html = _build_sl_capability_section(sl_score)
        assert "sl-reference" in html
        assert "About IEC 62443 Security Levels:" in html

    def test_reference_footer_explains_sl_scale(self):
        """Reference footer explains all 4 SL level meanings."""
        from techfacts.reporting.label_generator import _build_sl_capability_section

        sl_score = _make_sl_score()
        html = _build_sl_capability_section(sl_score)
        assert "SL 1 = protection against casual" in html
        assert "SL 2 = intentional violation" in html
        assert "SL 3 = sophisticated attack" in html
        assert "SL 4 = state-sponsored attack" in html

    def test_reference_footer_links_to_isa(self):
        """Reference footer includes a link to the ISA IEC 62443 standards page."""
        from techfacts.reporting.label_generator import _build_sl_capability_section

        sl_score = _make_sl_score()
        html = _build_sl_capability_section(sl_score)
        assert (
            'href="https://www.isa.org/standards-and-publications/isa-standards/'
            'isa-iec-62443-series-of-standards"'
        ) in html
        assert "ISA/IEC 62443 Series" in html

    def test_no_cr_results_shows_fallback_message(self):
        """FR with empty cr_results shows 'No component requirements evaluated'."""
        from techfacts.reporting.label_generator import _build_sl_capability_section

        sl_score = _make_sl_score()
        # Clear CR results for one FR
        sl_score.per_fr["FR7"].cr_results = []
        html = _build_sl_capability_section(sl_score)
        assert "No component requirements evaluated" in html

    def test_sl4_fr_has_no_gap(self):
        """FR at SL 4 does not render gap text or improvement path."""
        from techfacts.reporting.label_generator import _build_sl_capability_section

        sl_score = _make_sl_score(overall_sl=4)
        # Set all FRs to SL 4 with no gaps
        for fr in sl_score.per_fr.values():
            fr.sl_achieved = 4
            fr.gap_to_next = None
        html = _build_sl_capability_section(sl_score)
        assert "Improvement path:" not in html

    def test_missing_items_rendered_with_cross_icon(self):
        """Missing requirements render with &#10007; cross icon in red."""
        from techfacts.reporting.label_generator import _build_sl_capability_section

        sl_score = _make_sl_score()
        html = _build_sl_capability_section(sl_score)
        # FR2 CR2.1 has missing items
        assert "sl-missing" in html
        assert "&#10007;" in html
        assert "privileged_access_management" in html

    def test_missing_items_use_sl_missing_class(self):
        """Missing requirement lists use the sl-missing CSS class."""
        from techfacts.reporting.label_generator import _build_sl_capability_section

        sl_score = _make_sl_score()
        html = _build_sl_capability_section(sl_score)
        assert "sl-missing" in html

    def test_evidence_items_have_checkmark_prefix(self):
        """Evidence items are prefixed with &#10003; check icon inside the list."""
        from techfacts.reporting.label_generator import _build_sl_capability_section

        sl_score = _make_sl_score()
        html = _build_sl_capability_section(sl_score)
        # Evidence list items should contain checkmarks
        # The evidence list uses list-style: none with inline checkmarks
        assert html.count("&#10003;") > 1  # Multiple evidence items across FRs

    def test_no_missing_when_all_sl4(self):
        """No sl-missing class when all CRs are at SL 4 with no missing items."""
        from techfacts.reporting.label_generator import _build_sl_capability_section

        sl_score = _make_sl_score(overall_sl=4)
        for fr in sl_score.per_fr.values():
            fr.sl_achieved = 4
            fr.gap_to_next = None
            for cr in fr.cr_results:
                cr["sl_achieved"] = 4
                cr["missing"] = []
        html = _build_sl_capability_section(sl_score)
        assert "sl-missing" not in html

    def test_gap_text_includes_actionable_detail(self):
        """Gap text uses missing data for actionable guidance when available."""
        from techfacts.reporting.label_generator import _build_sl_capability_section

        sl_score = _make_sl_score()
        html = _build_sl_capability_section(sl_score)
        # FR2 gap should include the actual missing requirement text
        assert "privileged_access_management" in html
