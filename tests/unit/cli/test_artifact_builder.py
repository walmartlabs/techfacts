# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Unit tests for ArtifactBuilder workflow.

Tests artifact and component construction logic extracted
from generate.py during Phase 1 architecture refactoring.
"""

import pytest

from techfacts.cli.workflows import ArtifactBuilder
from techfacts.models.artifact import (
    ComplianceStatus,
    Component,
    ComponentType,
)
from techfacts.validation import SystemInventory, ValidationResult


class TestArtifactBuilder:
    """Test suite for ArtifactBuilder workflow."""

    @pytest.fixture
    def artifact_builder(self):
        """Create ArtifactBuilder instance."""
        return ArtifactBuilder()

    @pytest.fixture
    def sample_inventory(self):
        """Create sample SystemInventory."""
        return SystemInventory(
            sbom_ref="test-sbom.json", sbom_format="cyclonedx", bom_types=["SBOM"]
        )

    @pytest.fixture
    def sample_validation_result(self):
        """Create sample ValidationResult."""
        return ValidationResult(
            baseline_id="TF_CORE_V1",
            target_info={"type": "test"},
            total_controls=11,
            passed=8,
            failed=2,
            manual=1,
            errors=0,
        )

    @pytest.fixture
    def sample_baseline_results(self, sample_validation_result):
        """Create sample baseline results dict."""
        return {"TF_CORE_V1": {"result": sample_validation_result, "deviations": []}}

    def test_initialization(self, artifact_builder):
        """Test ArtifactBuilder initialization."""
        assert artifact_builder is not None
        assert artifact_builder.profile_factory is not None

    def test_build_component(self, artifact_builder, sample_inventory, sample_baseline_results):
        """Test component building."""
        component = artifact_builder.build_component(
            name="Test Component",
            baseline_ids=["TF_CORE_V1"],
            baseline_results=sample_baseline_results,
            inventory=sample_inventory,
            vendor_context={"description": "Test component"},
        )

        assert isinstance(component, Component)
        assert component.name == "Test Component"
        assert component.inheritance == ["TF_CORE_V1"]
        assert "TF_CORE_V1" in component.baseline_compliance

    def test_build_component_multi_baseline(
        self, artifact_builder, sample_inventory, sample_validation_result
    ):
        """Test component building with multiple baselines."""
        baseline_results = {
            "TF_CORE_V1": {"result": sample_validation_result, "deviations": []},
            "TF_CRYPTO_ASSURANCE_V1": {"result": sample_validation_result, "deviations": []},
        }

        component = artifact_builder.build_component(
            name="Test Component",
            baseline_ids=["TF_CORE_V1", "TF_CRYPTO_ASSURANCE_V1"],
            baseline_results=baseline_results,
            inventory=sample_inventory,
        )

        assert component.inheritance == ["TF_CORE_V1", "TF_CRYPTO_ASSURANCE_V1"]
        assert len(component.baseline_compliance) == 2

    def test_calculate_compliance_percentage(self, artifact_builder):
        """Test compliance percentage calculation."""
        result = ValidationResult(
            baseline_id="TF_CORE_V1",
            target_info={"type": "test"},
            total_controls=10,
            passed=8,
            failed=2,
            manual=0,
            errors=0,
        )

        compliance = artifact_builder._calculate_compliance_percentage(result)

        assert compliance == 80.0

    def test_calculate_compliance_percentage_with_manual(self, artifact_builder):
        """Test compliance calculation with manual controls."""
        result = ValidationResult(
            baseline_id="TF_CORE_V1",
            target_info={"type": "test"},
            total_controls=10,
            passed=0,
            failed=0,
            manual=10,
            errors=0,
        )

        compliance = artifact_builder._calculate_compliance_percentage(result)

        assert compliance == 0.0

    def test_determine_compliance_status_compliant(self, artifact_builder):
        """Test compliance status determination - compliant."""
        baseline_compliance = {"TF_CORE_V1": 100.0}

        status = artifact_builder._determine_compliance_status(baseline_compliance)

        assert status == ComplianceStatus.COMPLIANT

    def test_determine_compliance_status_partial(self, artifact_builder):
        """Test compliance status determination - partial."""
        baseline_compliance = {"TF_CORE_V1": 75.0}

        status = artifact_builder._determine_compliance_status(baseline_compliance)

        assert status == ComplianceStatus.PARTIAL

    def test_determine_compliance_status_non_compliant(self, artifact_builder):
        """Test compliance status determination - non-compliant."""
        baseline_compliance = {"TF_CORE_V1": 30.0}

        status = artifact_builder._determine_compliance_status(baseline_compliance)

        assert status == ComplianceStatus.NON_COMPLIANT

    def test_determine_component_type_default(self, artifact_builder):
        """Test component type determination - default."""
        component_type = artifact_builder._determine_component_type(None)

        assert component_type == ComponentType.OPERATING_SYSTEM

    def test_determine_component_type_from_template(self, artifact_builder):
        """Test component type determination from template."""
        vendor_template = {"component_type": "application"}

        component_type = artifact_builder._determine_component_type(vendor_template)

        assert component_type == ComponentType.APPLICATION

    @pytest.mark.parametrize("name", ["Telemetry Service", "Fleet API"])
    def test_service_names_give_an_application(self, artifact_builder, name):
        """These names raised AttributeError: ComponentType has no SERVICE member."""
        vendor_template = {"product_identity": {"name": name}}

        component_type = artifact_builder._determine_component_type(vendor_template)

        assert component_type == ComponentType.APPLICATION


class TestDisclosureWiring:
    """Tests for template disclosure -> DISCLOSED status conversion."""

    def test_disclosure_maps_fail_to_disclosed(self):
        """A disclosure matching a failed control converts FAIL to DISCLOSED."""
        from techfacts.cli.workflows.artifact_builder import (
            apply_disclosures_to_results,
        )
        from techfacts.validation.engine import (
            CheckResult,
            ControlCheckResult,
        )

        results = [
            ControlCheckResult(
                control_id="TF-IAM-001",
                status=CheckResult.FAIL,
                message="Default credentials present",
                details={"field": "default_credentials_present"},
            ),
        ]
        disclosures = [
            {
                "field": "default_credentials_present",
                "reason": "Factory provisioning account",
                "mitigation": "Forced password change on first boot",
            },
        ]
        updated = apply_disclosures_to_results(results, disclosures)
        assert updated[0].status == CheckResult.DISCLOSED
        assert "Factory provisioning" in updated[0].details.get("reason", "")

    def test_unmatched_disclosure_leaves_fail(self):
        """A disclosure that does not match any control leaves FAIL unchanged."""
        from techfacts.cli.workflows.artifact_builder import (
            apply_disclosures_to_results,
        )
        from techfacts.validation.engine import (
            CheckResult,
            ControlCheckResult,
        )

        results = [
            ControlCheckResult(
                control_id="TF-IAM-001",
                status=CheckResult.FAIL,
                message="Default credentials present",
                details={"field": "default_credentials_present"},
            ),
        ]
        disclosures = [
            {
                "field": "tls_enforced",
                "reason": "Some other disclosure",
                "mitigation": None,
            },
        ]
        updated = apply_disclosures_to_results(results, disclosures)
        assert updated[0].status == CheckResult.FAIL

    def test_pass_result_unaffected_by_disclosure(self):
        """Disclosures do not change PASS results."""
        from techfacts.cli.workflows.artifact_builder import (
            apply_disclosures_to_results,
        )
        from techfacts.validation.engine import (
            CheckResult,
            ControlCheckResult,
        )

        results = [
            ControlCheckResult(
                control_id="TF-IAM-003",
                status=CheckResult.PASS,
                message="Authentication methods declared",
                details={"field": "authentication_methods"},
            ),
        ]
        disclosures = [
            {
                "field": "authentication_methods",
                "reason": "Unnecessary disclosure",
                "mitigation": None,
            },
        ]
        updated = apply_disclosures_to_results(results, disclosures)
        assert updated[0].status == CheckResult.PASS

    def test_empty_disclosures_returns_unchanged(self):
        """No disclosures -> results returned unchanged."""
        from techfacts.cli.workflows.artifact_builder import (
            apply_disclosures_to_results,
        )
        from techfacts.validation.engine import (
            CheckResult,
            ControlCheckResult,
        )

        results = [
            ControlCheckResult(
                control_id="TF-IAM-001",
                status=CheckResult.FAIL,
                message="Default credentials present",
            ),
        ]
        updated = apply_disclosures_to_results(results, [])
        assert updated[0].status == CheckResult.FAIL

    def test_control_id_matching(self):
        """Disclosures match by control_id when field name doesn't match directly."""
        from techfacts.cli.workflows.artifact_builder import (
            apply_disclosures_to_results,
        )
        from techfacts.validation.engine import (
            CheckResult,
            ControlCheckResult,
        )

        results = [
            ControlCheckResult(
                control_id="TF-IAM-001",
                status=CheckResult.FAIL,
                message="Default credentials present",
                details={},  # No field in details
            ),
        ]
        disclosures = [
            {
                "field": "default_credentials",  # Maps to TF-IAM-001 via _FIELD_TO_CONTROL
                "reason": "Factory provisioning",
                "mitigation": "Forced change",
            },
        ]
        updated = apply_disclosures_to_results(results, disclosures)
        assert updated[0].status == CheckResult.DISCLOSED
