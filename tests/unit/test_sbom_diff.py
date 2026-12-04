# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""

Unit tests for SBOM diff analysis engine.

Tests cover:
- DiffReport model validation
- Component change detection (added, removed, updated)
- Vulnerability change detection
- Risk assessment logic
- Recommendation generation
"""

from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from techfacts.analysis.sbom_diff import SBOMDiff
from techfacts.models.artifact import (
    Component,
    ComponentType,
    ObservabilityProfile,
    SecurityProfiles,
    TechFactsArtifact,
    VulnerabilityDetail,
    VulnerabilitySummary,
)
from techfacts.models.diff_report import (
    ComponentDiff,
    DiffReport,
    DiffSummary,
    DiffType,
    RiskLevel,
    VulnerabilityDiff,
)
from techfacts.version import SCHEMA_URL


class TestDiffReportModel:
    """Test DiffReport Pydantic model validation."""

    def test_diff_report_required_fields(self):
        """DiffReport requires baseline/updated artifacts and versions."""
        with pytest.raises(ValidationError) as exc_info:
            DiffReport()

        errors = str(exc_info.value)
        assert "baseline_artifact" in errors
        assert "updated_artifact" in errors
        assert "baseline_version" in errors
        assert "updated_version" in errors

    def test_diff_report_with_minimal_data(self):
        """DiffReport can be created with minimal required fields."""
        report = DiffReport(
            baseline_artifact="baseline.json",
            updated_artifact="updated.json",
            baseline_version="1.0.0",
            updated_version="1.1.0",
            summary=DiffSummary(
                total_components_baseline=100,
                total_components_updated=105,
                added_count=5,
                removed_count=0,
                updated_count=10,
                unchanged_count=90,
            ),
            risk_level=RiskLevel.LOW,
            risk_rationale="No new vulnerabilities",
        )

        assert report.baseline_version == "1.0.0"
        assert report.updated_version == "1.1.0"
        assert report.risk_level == RiskLevel.LOW
        assert len(report.added_components) == 0  # default empty list

    def test_component_diff_types(self):
        """ComponentDiff supports ADDED, REMOVED, UPDATED types."""
        added = ComponentDiff(
            name="newlib",
            diff_type=DiffType.ADDED,
            new_version="1.0.0",
            component_type="APPLICATION",
        )
        assert added.diff_type == DiffType.ADDED
        assert added.old_version is None

        removed = ComponentDiff(
            name="oldlib",
            diff_type=DiffType.REMOVED,
            old_version="0.9.0",
            component_type="APPLICATION",
        )
        assert removed.diff_type == DiffType.REMOVED
        assert removed.new_version is None

        updated = ComponentDiff(
            name="updatedlib",
            diff_type=DiffType.UPDATED,
            old_version="1.0.0",
            new_version="2.0.0",
            component_type="APPLICATION",
        )
        assert updated.diff_type == DiffType.UPDATED
        assert updated.old_version == "1.0.0"
        assert updated.new_version == "2.0.0"

    def test_vulnerability_diff_kev_flag(self):
        """VulnerabilityDiff tracks KEV (Known Exploited Vulnerability) status."""
        kev_vuln = VulnerabilityDiff(
            cve_id="CVE-2024-1234",
            component_name="openssl",
            diff_type=DiffType.ADDED,
            severity="CRITICAL",
            is_kev=True,
            cvss_score=9.8,
        )

        assert kev_vuln.is_kev is True
        assert kev_vuln.severity == "CRITICAL"


class TestSBOMDiffComponentDetection:
    """Test component change detection logic."""

    def create_test_artifact(self, version: str, components: list[dict]) -> TechFactsArtifact:
        """Helper to create minimal test artifact."""
        return TechFactsArtifact(
            schema_="https://github.com/walmartlabs/techfacts/blob/main/docs/schemas/v1.0/artifact.json",
            product_identity={
                "vendor": "TestCorp",
                "product_name": "TestProduct",
                "version": version,
                "model": "TP-1000",
                "release_date": "2024-01-01",
            },
            vendor_governance={
                "vendor_name": "TestCorp",
                "contact_email": "security@testcorp.com",
                "sdlc_attestation": True,
            },
            components=[
                Component(
                    # Component model doesn't have version field - embed in name
                    name=f"{c['name']}-{c['version']}",
                    type=ComponentType.APPLICATION,
                    inheritance=["TF_CORE_V1"],
                    security_profiles={},
                )
                for c in components
            ],
            meta={
                "assurance_level": "SELF_ATTESTED",
                "baseline_standards": ["TF_CORE_V1"],
                "generation_timestamp": datetime.now(UTC).isoformat(),
            },
        )

    def test_detect_added_components(self):
        """Diff engine detects newly added components."""
        baseline = self.create_test_artifact(
            "1.0.0",
            [
                {"name": "lib-a", "version": "1.0.0"},
                {"name": "lib-b", "version": "2.0.0"},
            ],
        )

        updated = self.create_test_artifact(
            "1.1.0",
            [
                {"name": "lib-a", "version": "1.0.0"},
                {"name": "lib-b", "version": "2.0.0"},
                {"name": "lib-c", "version": "3.0.0"},  # ADDED
            ],
        )

        diff_engine = SBOMDiff()
        report = diff_engine.compare_artifacts(baseline, updated)

        assert report.summary.added_count == 1
        assert len(report.added_components) == 1
        assert report.added_components[0].name == "lib-c-3.0.0"
        assert report.added_components[0].new_version == "3.0.0"
        assert report.added_components[0].diff_type == DiffType.ADDED

    def test_detect_removed_components(self):
        """Diff engine detects removed components."""
        baseline = self.create_test_artifact(
            "1.0.0",
            [
                {"name": "lib-a", "version": "1.0.0"},
                {"name": "lib-b", "version": "2.0.0"},
                {"name": "deprecated-lib", "version": "0.5.0"},
            ],
        )

        updated = self.create_test_artifact(
            "1.1.0",
            [
                {"name": "lib-a", "version": "1.0.0"},
                {"name": "lib-b", "version": "2.0.0"},
                # deprecated-lib REMOVED
            ],
        )

        diff_engine = SBOMDiff()
        report = diff_engine.compare_artifacts(baseline, updated)

        assert report.summary.removed_count == 1
        assert len(report.removed_components) == 1
        assert report.removed_components[0].name == "deprecated-lib-0.5.0"
        assert report.removed_components[0].old_version == "0.5.0"
        assert report.removed_components[0].diff_type == DiffType.REMOVED

    def test_detect_updated_components(self):
        """Diff engine detects version changes as REMOVED (old) + ADDED (new)."""
        baseline = self.create_test_artifact(
            "1.0.0",
            [
                {"name": "openssl", "version": "1.1.1k"},
                {"name": "curl", "version": "7.75.0"},
            ],
        )

        updated = self.create_test_artifact(
            "1.1.0",
            [
                {"name": "openssl", "version": "3.0.0"},  # Version change
                {"name": "curl", "version": "7.75.0"},  # unchanged
            ],
        )

        diff_engine = SBOMDiff()
        report = diff_engine.compare_artifacts(baseline, updated)

        # Version change shows as REMOVED (old) + ADDED (new) since names embed versions
        assert report.summary.removed_count == 1
        assert report.summary.added_count == 1
        assert report.summary.updated_count == 0  # No "in-place" updates

        # Old version removed
        assert any(c.name == "openssl-1.1.1k" for c in report.removed_components)
        # New version added
        assert any(c.name == "openssl-3.0.0" for c in report.added_components)

    def test_detect_unchanged_components(self):
        """Diff engine counts unchanged components."""
        baseline = self.create_test_artifact(
            "1.0.0",
            [
                {"name": "lib-a", "version": "1.0.0"},
                {"name": "lib-b", "version": "2.0.0"},
                {"name": "lib-c", "version": "3.0.0"},
            ],
        )

        updated = self.create_test_artifact(
            "1.1.0",
            [
                {"name": "lib-a", "version": "1.0.0"},  # unchanged
                {"name": "lib-b", "version": "2.0.0"},  # unchanged
                {"name": "lib-c", "version": "3.1.0"},  # version change
            ],
        )

        diff_engine = SBOMDiff()
        report = diff_engine.compare_artifacts(baseline, updated)

        # 2 unchanged, 1 version change (REMOVED old + ADDED new)
        assert report.summary.unchanged_count == 2
        assert report.summary.removed_count == 1  # lib-c-3.0.0
        assert report.summary.added_count == 1  # lib-c-3.1.0

    def test_complex_diff_scenario(self):
        """Diff engine handles mixed changes (add + remove + update)."""
        baseline = self.create_test_artifact(
            "1.0.0",
            [
                {"name": "openssl", "version": "1.1.1k"},
                {"name": "curl", "version": "7.75.0"},
                {"name": "deprecated-lib", "version": "0.5.0"},
            ],
        )

        updated = self.create_test_artifact(
            "1.1.0",
            [
                {"name": "openssl", "version": "3.0.0"},  # Version change
                {"name": "curl", "version": "7.75.0"},  # unchanged
                {"name": "new-crypto-lib", "version": "1.0.0"},  # ADDED
                # deprecated-lib REMOVED
            ],
        )

        diff_engine = SBOMDiff()
        report = diff_engine.compare_artifacts(baseline, updated)

        assert report.summary.total_components_baseline == 3
        assert report.summary.total_components_updated == 3
        # openssl version change: -1 (old) +1 (new), new-crypto-lib: +1, deprecated-lib: -1
        # Net: 2 added, 2 removed, 1 unchanged (curl)
        assert report.summary.added_count == 2  # openssl-3.0.0, new-crypto-lib-1.0.0
        assert report.summary.removed_count == 2  # openssl-1.1.1k, deprecated-lib-0.5.0
        assert report.summary.updated_count == 0  # No in-place updates
        assert report.summary.unchanged_count == 1  # curl-7.75.0


class TestRiskAssessment:
    """Test risk level assessment logic."""

    def create_minimal_artifact(self, version: str) -> TechFactsArtifact:
        """Helper to create minimal artifact."""
        return TechFactsArtifact(
            schema_="https://github.com/walmartlabs/techfacts/blob/main/docs/schemas/v1.0/artifact.json",
            product_identity={
                "vendor": "TestCorp",
                "product_name": "TestProduct",
                "version": version,
                "model": "TP-1000",
                "release_date": "2024-01-01",
            },
            vendor_governance={
                "vendor_name": "TestCorp",
                "contact_email": "security@testcorp.com",
                "sdlc_attestation": True,
            },
            components=[
                Component(
                    # Component model doesn't have version field - embed in name
                    name="test-component-1.0.0",
                    type=ComponentType.APPLICATION,
                    inheritance=["TF_CORE_V1"],
                    security_profiles={},
                )
            ],
            meta={
                "assurance_level": "SELF_ATTESTED",
                "baseline_standards": ["TF_CORE_V1"],
                "generation_timestamp": datetime.now(UTC).isoformat(),
            },
        )

    def test_risk_low_no_changes(self):
        """No changes = LOW risk."""
        baseline = self.create_minimal_artifact("1.0.0")
        updated = self.create_minimal_artifact("1.0.1")

        diff_engine = SBOMDiff()
        report = diff_engine.compare_artifacts(baseline, updated)

        assert report.risk_level == RiskLevel.LOW
        assert (
            "Minimal changes" in report.risk_rationale
            or "unchanged" in report.risk_rationale.lower()
        )

    def test_major_version_bump_detection(self):
        """Diff engine detects major version bumps (e.g., 1.x → 2.x)."""
        diff_engine = SBOMDiff()

        # Major version bump
        assert diff_engine._is_major_version_bump("1.5.0", "2.0.0") is True
        assert diff_engine._is_major_version_bump("1.9.9", "2.0.0") is True

        # Minor/patch version bump
        assert diff_engine._is_major_version_bump("1.5.0", "1.6.0") is False
        assert diff_engine._is_major_version_bump("1.5.0", "1.5.1") is False

        # Same version
        assert diff_engine._is_major_version_bump("1.5.0", "1.5.0") is False

        # Unparseable versions
        assert diff_engine._is_major_version_bump("invalid", "2.0.0") is False
        assert diff_engine._is_major_version_bump(None, "2.0.0") is False


class TestRecommendationGeneration:
    """Test recommendation generation for deployment decisions."""

    def test_recommendations_for_security_improvement(self):
        """Recommendations highlight security improvements."""
        summary = DiffSummary(
            total_components_baseline=100,
            total_components_updated=100,
            added_count=0,
            removed_count=0,
            updated_count=5,
            unchanged_count=95,
            new_vulnerabilities=0,
            fixed_vulnerabilities=10,
            new_kev_vulnerabilities=0,
        )

        diff_engine = SBOMDiff()
        recommendations = diff_engine._generate_recommendations(summary, [], [])

        # Should recommend deployment due to security improvements
        rec_text = " ".join(recommendations)
        assert "Security posture improved" in rec_text or "CVEs fixed" in rec_text
        assert "Safe to deploy" in rec_text

    def test_recommendations_include_testing(self):
        """Recommendations suggest testing when many components updated."""
        summary = DiffSummary(
            total_components_baseline=100,
            total_components_updated=100,
            added_count=0,
            removed_count=0,
            updated_count=15,  # Many updates
            unchanged_count=85,
            new_vulnerabilities=0,
            fixed_vulnerabilities=0,
            new_kev_vulnerabilities=0,
        )

        diff_engine = SBOMDiff()
        recommendations = diff_engine._generate_recommendations(summary, [], [])

        # Should recommend testing
        rec_text = " ".join(recommendations)
        assert "testing" in rec_text.lower() or "test" in rec_text.lower()


class TestEdgeCases:
    """Test edge cases and error handling."""

    def create_minimal_artifact(self, version: str, components: list[dict]) -> TechFactsArtifact:
        """Helper to create minimal artifact."""
        return TechFactsArtifact(
            schema_="https://github.com/walmartlabs/techfacts/blob/main/docs/schemas/v1.0/artifact.json",
            product_identity={
                "vendor": "TestCorp",
                "product_name": "TestProduct",
                "version": version,
                "model": "TP-1000",
                "release_date": "2024-01-01",
            },
            vendor_governance={
                "vendor_name": "TestCorp",
                "contact_email": "security@testcorp.com",
                "sdlc_attestation": True,
            },
            components=[
                Component(
                    # Component model doesn't have version field - embed in name
                    name=f"{c['name']}-{c['version']}",
                    type=ComponentType.APPLICATION,
                    inheritance=["TF_CORE_V1"],
                    security_profiles={},
                )
                for c in components
            ]
            if components
            else [],  # Allow empty component list
            meta={
                "assurance_level": "SELF_ATTESTED",
                "baseline_standards": ["TF_CORE_V1"],
                "generation_timestamp": datetime.now(UTC).isoformat(),
            },
        )

    def test_empty_baseline_artifact(self):
        """Diff engine handles minimal baseline (components added)."""
        # Baseline with minimal components
        baseline = self.create_minimal_artifact(
            "1.0.0",
            [
                {"name": "base-lib", "version": "1.0.0"},
            ],
        )
        updated = self.create_minimal_artifact(
            "1.1.0",
            [
                {"name": "base-lib", "version": "1.0.0"},  # unchanged
                {"name": "lib-a", "version": "1.0.0"},  # added
                {"name": "lib-b", "version": "2.0.0"},  # added
            ],
        )

        diff_engine = SBOMDiff()
        report = diff_engine.compare_artifacts(baseline, updated)

        assert report.summary.total_components_baseline == 1
        assert report.summary.total_components_updated == 3
        assert report.summary.added_count == 2
        assert report.summary.removed_count == 0

    def test_empty_updated_artifact(self):
        """Diff engine handles minimal updated artifact (components removed)."""
        baseline = self.create_minimal_artifact(
            "1.0.0",
            [
                {"name": "lib-a", "version": "1.0.0"},
                {"name": "lib-b", "version": "2.0.0"},
                {"name": "lib-c", "version": "3.0.0"},
            ],
        )
        updated = self.create_minimal_artifact(
            "1.1.0",
            [
                {"name": "lib-a", "version": "1.0.0"},  # only one remains
            ],
        )

        diff_engine = SBOMDiff()
        report = diff_engine.compare_artifacts(baseline, updated)

        assert report.summary.total_components_baseline == 3
        assert report.summary.total_components_updated == 1
        assert report.summary.added_count == 0
        assert report.summary.removed_count == 2  # lib-b and lib-c removed

    def test_identical_artifacts(self):
        """Diff engine handles identical artifacts (no changes)."""
        baseline = self.create_minimal_artifact(
            "1.0.0",
            [
                {"name": "lib-a", "version": "1.0.0"},
            ],
        )
        updated = self.create_minimal_artifact(
            "1.0.0",
            [
                {"name": "lib-a", "version": "1.0.0"},
            ],
        )

        diff_engine = SBOMDiff()
        report = diff_engine.compare_artifacts(baseline, updated)

        assert report.summary.added_count == 0
        assert report.summary.removed_count == 0
        assert report.summary.updated_count == 0
        assert report.summary.unchanged_count == 1
        assert report.risk_level == RiskLevel.LOW


class TestVulnerabilityChanges:
    """CVE changes come from each component's VEX summary."""

    @staticmethod
    def artifact(version: str, summary: VulnerabilitySummary) -> TechFactsArtifact:
        return TechFactsArtifact(
            schema_=SCHEMA_URL,
            product_identity={"vendor": "TestCorp", "product_name": "Gateway", "version": version},
            vendor_governance={"sdlc_attestation": True},
            components=[
                Component(
                    name="Gateway OS",
                    type=ComponentType.OPERATING_SYSTEM,
                    inheritance=["TF_CORE_V1"],
                    security_profiles=SecurityProfiles(
                        observability=ObservabilityProfile(vulnerability_summary=summary)
                    ),
                )
            ],
            meta={"assurance_level": "SELF_ATTESTED", "baseline_standards": ["TF_CORE_V1"]},
        )

    def test_new_and_fixed_cves(self):
        baseline = self.artifact(
            "1.0.0",
            VulnerabilitySummary(
                detailed_vulnerabilities=[
                    VulnerabilityDetail(cve_id="CVE-2024-0001", severity="high"),
                    VulnerabilityDetail(cve_id="CVE-2024-0002", severity="medium"),
                ]
            ),
        )
        updated = self.artifact(
            "1.1.0",
            VulnerabilitySummary(
                detailed_vulnerabilities=[
                    VulnerabilityDetail(cve_id="CVE-2024-0002", severity="medium"),
                    VulnerabilityDetail(cve_id="CVE-2025-0003", severity="critical"),
                ]
            ),
        )

        report = SBOMDiff().compare_artifacts(baseline, updated)

        changes = {(v.cve_id, v.diff_type, v.severity) for v in report.vulnerability_changes}
        assert changes == {
            ("CVE-2025-0003", DiffType.ADDED, "critical"),
            ("CVE-2024-0001", DiffType.REMOVED, "high"),
        }
        assert report.summary.new_vulnerabilities == 1
        assert report.summary.fixed_vulnerabilities == 1

    def test_sample_cves_without_details(self):
        baseline = self.artifact("1.0.0", VulnerabilitySummary(sample_cves=["CVE-2024-0001"]))
        updated = self.artifact("1.1.0", VulnerabilitySummary(sample_cves=[]))

        report = SBOMDiff().compare_artifacts(baseline, updated)

        assert [(v.cve_id, v.diff_type) for v in report.vulnerability_changes] == [
            ("CVE-2024-0001", DiffType.REMOVED)
        ]


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
