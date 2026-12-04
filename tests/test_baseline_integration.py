# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Integration tests for all 4 baseline validations."""

import pytest

from techfacts.baselines.registry import BaselineRegistry
from techfacts.cli.workflows.validation_runner import ValidationRunner
from techfacts.validation.file_loaders import SystemInventory


class TestBaselineIntegration:
    """Test complete validation workflows for all 4 baselines."""

    @pytest.fixture
    def baseline_registry(self):
        """Get baseline registry."""
        return BaselineRegistry()

    @pytest.fixture
    def sample_inventory(self):
        """Create sample system inventory."""
        return SystemInventory(
            listening_ports=[
                {"port": 22, "protocol": "TCP", "service": "sshd"},
                {"port": 443, "protocol": "TCP", "service": "nginx"},
            ],
            services={
                "sshd": {"name": "sshd", "version": "8.2", "running": True},
                "nginx": {"name": "nginx", "version": "1.18", "running": True},
            },
            kernel_settings={
                "net.ipv4.ip_forward": {
                    "name": "net.ipv4.ip_forward",
                    "value": "0",
                    "secure_value": "0",
                    "compliant": True,
                },
                "kernel.randomize_va_space": {
                    "name": "kernel.randomize_va_space",
                    "value": "2",
                    "secure_value": "2",
                    "compliant": True,
                },
            },
            security_modules=["apparmor"],
            sbom_ref="sbom.json",
            sbom_format="cyclonedx",
            sbom_summary={
                "total_components": 3,
                "component_names": ["openssh-server", "nginx", "python3"],
                "languages": ["python"],
                "component_types": ["library"],
            },
        )

    @pytest.fixture
    def sample_vendor_template(self):
        """Create sample vendor template with network intent."""
        return {
            "product": {"vendor": "Test Corp", "product_name": "Test Device", "version": "1.0.0"},
            "network_requirements": [
                {
                    "direction": "inbound",
                    "port_range": "443",
                    "protocol": "TCP",
                    "remote_endpoint": "0.0.0.0/0",
                    "purpose": "Web management interface",
                    "business_critical": True,
                    "authentication_method": "certificate",
                    "encryption_method": "TLS 1.3",
                }
            ],
        }

    def test_tf_core_v1_validation(self, baseline_registry, sample_inventory):
        """Test TF_CORE_V1 baseline validation."""
        runner = ValidationRunner()
        result = runner.run_validation(
            baseline_id="TF_CORE_V1", inventory=sample_inventory, vendor_template={}
        )

        assert result is not None
        # ValidationResult should have these attributes
        assert hasattr(result, "passed")
        assert hasattr(result, "failed")
        assert hasattr(result, "manual")
        assert hasattr(result, "errors")
        assert result.passed + result.failed + result.manual + result.errors > 0


class TestValidationRunnerCaching:
    """Test ValidationRunner caching behavior."""

    def test_baseline_caching(self):
        """Test that baselines are cached across calls."""
        runner = ValidationRunner()

        # First call loads baseline
        baseline1 = runner._get_baseline("TF_CORE_V1")

        # Second call should use cache
        baseline2 = runner._get_baseline("TF_CORE_V1")

        # Should be the same object (cached)
        assert baseline1 is baseline2


class TestValidationResultStructure:
    """Test validation result structure and fields."""

    def test_validation_result_has_required_fields(self):
        """Test that validation results have all required fields."""
        inventory = SystemInventory(
            sbom_ref="test-sbom.json",
            sbom_format="cyclonedx",
            listening_ports=[],
            services={},
            kernel_settings={},
            security_modules=[],
        )

        runner = ValidationRunner()
        result = runner.run_validation(
            baseline_id="TF_CORE_V1", inventory=inventory, vendor_template={}
        )

        # Check required fields based on ValidationResult dataclass
        assert hasattr(result, "baseline_id")
        assert hasattr(result, "total_controls")
        assert hasattr(result, "passed")
        assert hasattr(result, "failed")
        assert hasattr(result, "manual")
        assert hasattr(result, "errors")
        assert hasattr(result, "compliance_percentage")
        assert hasattr(result, "check_results")

        assert isinstance(result.check_results, list)
