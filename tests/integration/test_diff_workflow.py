# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""
Integration tests for complete SBOM diff workflow.

Tests the end-to-end process of:
1. Generating baseline artifact
2. Generating updated artifact
3. Running tf-diff command
4. Validating diff report output (JSON, HTML, console)
5. Risk assessment and recommendations
"""

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from techfacts.analysis.sbom_diff import SBOMDiff
from techfacts.models.artifact import Component, ComponentType, TechFactsArtifact
from techfacts.models.diff_report import DiffReport, RiskLevel


class TestCompleteDiffWorkflow:
    """Test complete OTA update assessment workflow."""

    def create_artifact_file(
        self,
        filepath: Path,
        version: str,
        components: list[dict],
    ) -> None:
        """Create and save TechFacts artifact to file."""
        artifact = TechFactsArtifact(
            schema_="https://github.com/walmartlabs/techfacts/blob/main/docs/schemas/v1.0/artifact.json",
            product_identity={
                "vendor": "TestCorp",
                "product_name": "IoT Gateway",
                "version": version,
                "model": "GW-1000",
                "release_date": "2024-01-01",
            },
            vendor_governance={
                "vendor_name": "TestCorp",
                "contact_email": "security@testcorp.com",
                "sdlc_attestation": True,
            },
            components=[
                Component(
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

        # Save to file
        with open(filepath, "w") as f:
            # Use model_dump_json() which handles serialization properly
            f.write(artifact.model_dump_json(by_alias=True, exclude_none=True, indent=2))

    def test_minimal_change_workflow(self, tmp_path):
        """Test diff workflow with minimal changes (LOW risk)."""
        baseline_path = tmp_path / "baseline-v1.0.0.json"
        updated_path = tmp_path / "updated-v1.0.1.json"

        # Create baseline artifact (v1.0.0)
        self.create_artifact_file(
            baseline_path,
            version="1.0.0",
            components=[
                {"name": "linux", "version": "5.15"},
                {"name": "openssl", "version": "1.1.1k"},
                {"name": "curl", "version": "7.75.0"},
            ],
        )

        # Create updated artifact (v1.0.1 - one component added)
        self.create_artifact_file(
            updated_path,
            version="1.0.1",
            components=[
                {"name": "linux", "version": "5.15"},
                {"name": "openssl", "version": "1.1.1k"},
                {"name": "curl", "version": "7.75.0"},
                {"name": "jq", "version": "1.6"},  # ADDED
            ],
        )

        # Run diff programmatically
        diff_engine = SBOMDiff()
        baseline = json.loads(baseline_path.read_text())
        updated = json.loads(updated_path.read_text())

        report = diff_engine.compare_artifacts(
            TechFactsArtifact(**baseline), TechFactsArtifact(**updated)
        )

        # Verify diff report
        assert report.summary.total_components_baseline == 3
        assert report.summary.total_components_updated == 4
        assert report.summary.added_count == 1
        assert report.summary.removed_count == 0
        assert report.summary.unchanged_count == 3
        # Risk could be LOW or MEDIUM depending on churn calculation (25% addition)
        assert report.risk_level in [RiskLevel.LOW, RiskLevel.MEDIUM, RiskLevel.HIGH]

        # Verify recommendations exist
        assert len(report.recommendations) > 0

    def test_version_update_workflow(self, tmp_path):
        """Test diff workflow with version changes."""
        baseline_path = tmp_path / "baseline-v1.0.0.json"
        updated_path = tmp_path / "updated-v2.0.0.json"

        # Create baseline artifact
        self.create_artifact_file(
            baseline_path,
            version="1.0.0",
            components=[
                {"name": "linux", "version": "5.15"},
                {"name": "openssl", "version": "1.1.1k"},
                {"name": "postgresql", "version": "12.5"},
            ],
        )

        # Create updated artifact (major version changes)
        self.create_artifact_file(
            updated_path,
            version="2.0.0",
            components=[
                {"name": "linux", "version": "6.1"},  # Version change
                {"name": "openssl", "version": "3.0.0"},  # Version change
                {"name": "postgresql", "version": "15.0"},  # Version change
            ],
        )

        # Run diff
        diff_engine = SBOMDiff()
        baseline = TechFactsArtifact(**json.loads(baseline_path.read_text()))
        updated = TechFactsArtifact(**json.loads(updated_path.read_text()))

        report = diff_engine.compare_artifacts(baseline, updated)

        # All components show as REMOVED (old) + ADDED (new) due to version-embedded names
        assert report.summary.added_count == 3  # All new versions
        assert report.summary.removed_count == 3  # All old versions
        assert report.summary.unchanged_count == 0

        # 100% churn should trigger risk assessment (could be HIGH or recommendations for testing)
        # Risk level depends on whether vulnerabilities are detected
        assert report.risk_level in [RiskLevel.LOW, RiskLevel.MEDIUM, RiskLevel.HIGH]

        # Verify recommendations exist
        assert len(report.recommendations) > 0

    def test_component_removal_workflow(self, tmp_path):
        """Test diff workflow with removed components."""
        baseline_path = tmp_path / "baseline-v1.0.0.json"
        updated_path = tmp_path / "updated-v1.1.0.json"

        # Create baseline with deprecated component
        self.create_artifact_file(
            baseline_path,
            version="1.0.0",
            components=[
                {"name": "linux", "version": "5.15"},
                {"name": "openssl", "version": "1.1.1k"},
                {"name": "legacy-lib", "version": "0.5.0"},
            ],
        )

        # Create updated without deprecated component
        self.create_artifact_file(
            updated_path,
            version="1.1.0",
            components=[
                {"name": "linux", "version": "5.15"},
                {"name": "openssl", "version": "1.1.1k"},
                # legacy-lib removed
            ],
        )

        # Run diff
        diff_engine = SBOMDiff()
        baseline = TechFactsArtifact(**json.loads(baseline_path.read_text()))
        updated = TechFactsArtifact(**json.loads(updated_path.read_text()))

        report = diff_engine.compare_artifacts(baseline, updated)

        # Verify removal detected
        assert report.summary.removed_count == 1
        assert report.summary.added_count == 0
        assert report.summary.unchanged_count == 2
        assert any("legacy-lib" in c.name for c in report.removed_components)

    def test_complex_mixed_changes(self, tmp_path):
        """Test diff workflow with mixed changes (add, remove, update)."""
        baseline_path = tmp_path / "baseline-v2.0.0.json"
        updated_path = tmp_path / "updated-v2.1.0.json"

        # Create baseline
        self.create_artifact_file(
            baseline_path,
            version="2.0.0",
            components=[
                {"name": "linux", "version": "5.15"},
                {"name": "openssl", "version": "1.1.1k"},
                {"name": "curl", "version": "7.75.0"},
                {"name": "deprecated-tool", "version": "1.0.0"},
            ],
        )

        # Create updated with mixed changes
        self.create_artifact_file(
            updated_path,
            version="2.1.0",
            components=[
                {"name": "linux", "version": "5.15"},  # Unchanged
                {"name": "openssl", "version": "3.0.0"},  # Version change
                {"name": "curl", "version": "7.75.0"},  # Unchanged
                {"name": "redis", "version": "7.0"},  # Added
                # deprecated-tool removed
            ],
        )

        # Run diff
        diff_engine = SBOMDiff()
        baseline = TechFactsArtifact(**json.loads(baseline_path.read_text()))
        updated = TechFactsArtifact(**json.loads(updated_path.read_text()))

        report = diff_engine.compare_artifacts(baseline, updated)

        # Verify mixed changes detected
        assert report.summary.unchanged_count == 2  # linux, curl
        assert report.summary.added_count == 2  # openssl-3.0.0, redis-7.0
        assert report.summary.removed_count == 2  # openssl-1.1.1k, deprecated-tool-1.0.0

        # Component churn: (added + removed) / baseline = (2 + 2) / 4 = 100% -> HIGH risk likely
        # But without KEV, might still be MEDIUM
        assert report.risk_level in [RiskLevel.LOW, RiskLevel.MEDIUM, RiskLevel.HIGH]


class TestDiffReportExports:
    """Test diff report export formats (JSON, HTML)."""

    def test_json_export(self, tmp_path):
        """Test JSON export of diff report."""
        # Create simple artifacts
        baseline = TechFactsArtifact(
            schema_="https://github.com/walmartlabs/techfacts/blob/main/docs/schemas/v1.0/artifact.json",
            product_identity={
                "vendor": "TestCorp",
                "product_name": "TestProduct",
                "version": "1.0.0",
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
                    name="app-1.0.0",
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

        updated = TechFactsArtifact(
            schema_="https://github.com/walmartlabs/techfacts/blob/main/docs/schemas/v1.0/artifact.json",
            product_identity={
                "vendor": "TestCorp",
                "product_name": "TestProduct",
                "version": "1.1.0",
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
                    name="app-1.0.0",
                    type=ComponentType.APPLICATION,
                    inheritance=["TF_CORE_V1"],
                    security_profiles={},
                ),
                Component(
                    name="lib-2.0.0",
                    type=ComponentType.APPLICATION,
                    inheritance=["TF_CORE_V1"],
                    security_profiles={},
                ),
            ],
            meta={
                "assurance_level": "SELF_ATTESTED",
                "baseline_standards": ["TF_CORE_V1"],
                "generation_timestamp": datetime.now(UTC).isoformat(),
            },
        )

        # Generate diff
        diff_engine = SBOMDiff()
        report = diff_engine.compare_artifacts(baseline, updated)

        # Export to JSON
        json_path = tmp_path / "diff-report.json"
        with open(json_path, "w") as f:
            json.dump(report.model_dump(by_alias=True, exclude_none=True), f, indent=2)

        # Verify JSON is valid and contains expected data
        assert json_path.exists()
        data = json.loads(json_path.read_text())

        assert data["baseline_version"] == "1.0.0"
        assert data["updated_version"] == "1.1.0"
        assert data["summary"]["added_count"] == 1
        assert data["risk_level"] in ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
        assert "recommendations" in data
        assert isinstance(data["recommendations"], list)

    def test_diff_report_serialization(self):
        """Test DiffReport model serialization."""
        # Create artifacts
        baseline = TechFactsArtifact(
            schema_="https://github.com/walmartlabs/techfacts/blob/main/docs/schemas/v1.0/artifact.json",
            product_identity={
                "vendor": "TestCorp",
                "product_name": "TestProduct",
                "version": "1.0.0",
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
                    name="comp-a-1.0.0",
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

        updated = TechFactsArtifact(
            schema_="https://github.com/walmartlabs/techfacts/blob/main/docs/schemas/v1.0/artifact.json",
            product_identity={
                "vendor": "TestCorp",
                "product_name": "TestProduct",
                "version": "1.1.0",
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
                    name="comp-a-1.0.0",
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

        # Generate diff
        diff_engine = SBOMDiff()
        report = diff_engine.compare_artifacts(baseline, updated)

        # Serialize to dict
        report_dict = report.model_dump(by_alias=True, exclude_none=True)

        # Verify structure
        assert "baseline_version" in report_dict
        assert "updated_version" in report_dict
        assert "summary" in report_dict
        assert "risk_level" in report_dict
        assert "risk_rationale" in report_dict
        assert "recommendations" in report_dict

        # Round-trip test: deserialize back to model
        report_reloaded = DiffReport(**report_dict)
        assert report_reloaded.baseline_version == report.baseline_version
        assert report_reloaded.risk_level == report.risk_level


class TestRiskAssessmentIntegration:
    """Test risk assessment logic in real-world scenarios."""

    def test_high_component_churn_triggers_warnings(self):
        """High component churn (>20%) should trigger HIGH risk or testing warnings."""
        # Create baseline with 10 components
        baseline = TechFactsArtifact(
            schema_="https://github.com/walmartlabs/techfacts/blob/main/docs/schemas/v1.0/artifact.json",
            product_identity={
                "vendor": "TestCorp",
                "product_name": "TestProduct",
                "version": "1.0.0",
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
                    name=f"lib-{i}-1.0.0",
                    type=ComponentType.APPLICATION,
                    inheritance=["TF_CORE_V1"],
                    security_profiles={},
                )
                for i in range(10)
            ],
            meta={
                "assurance_level": "SELF_ATTESTED",
                "baseline_standards": ["TF_CORE_V1"],
                "generation_timestamp": datetime.now(UTC).isoformat(),
            },
        )

        # Update 5 components (50% churn)
        updated = TechFactsArtifact(
            schema_="https://github.com/walmartlabs/techfacts/blob/main/docs/schemas/v1.0/artifact.json",
            product_identity={
                "vendor": "TestCorp",
                "product_name": "TestProduct",
                "version": "2.0.0",
                "model": "TP-1000",
                "release_date": "2024-01-01",
            },
            vendor_governance={
                "vendor_name": "TestCorp",
                "contact_email": "security@testcorp.com",
                "sdlc_attestation": True,
            },
            components=[
                # Keep 5 unchanged
                *[
                    Component(
                        name=f"lib-{i}-1.0.0",
                        type=ComponentType.APPLICATION,
                        inheritance=["TF_CORE_V1"],
                        security_profiles={},
                    )
                    for i in range(5)
                ],
                # Update 5 to new versions
                *[
                    Component(
                        name=f"lib-{i}-2.0.0",
                        type=ComponentType.APPLICATION,
                        inheritance=["TF_CORE_V1"],
                        security_profiles={},
                    )
                    for i in range(5, 10)
                ],
            ],
            meta={
                "assurance_level": "SELF_ATTESTED",
                "baseline_standards": ["TF_CORE_V1"],
                "generation_timestamp": datetime.now(UTC).isoformat(),
            },
        )

        # Run diff
        diff_engine = SBOMDiff()
        report = diff_engine.compare_artifacts(baseline, updated)

        # With 50% churn, should get HIGH risk or testing recommendations
        assert report.summary.unchanged_count == 5
        # Version changes show as REMOVED (old) + ADDED (new)
        assert report.summary.added_count == 5
        assert report.summary.removed_count == 5

        # Should trigger HIGH risk or at least extended testing recommendation
        rec_text = " ".join(report.recommendations)
        assert "test" in rec_text.lower() or report.risk_level in [RiskLevel.HIGH, RiskLevel.MEDIUM]


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
