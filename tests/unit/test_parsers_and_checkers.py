# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Basic smoke tests for parsers and network intent checkers.

These tests provide basic coverage to improve overall test coverage metrics.
"""

import json
import tempfile
from pathlib import Path

import pytest


class TestParserSmoke:
    """Smoke tests for parser modules."""

    def test_sbom_parser_imports(self):
        """Test that SBOM parser can be imported."""
        from techfacts.parsers.sbom_parser import SbomParser

        assert SbomParser is not None

    def test_vex_parser_imports(self):
        """Test that VEX parser can be imported."""
        from techfacts.parsers.vex_parser import VexParser

        assert VexParser is not None

    def test_cbom_parser_imports(self):
        """Test that CBOM parser can be imported."""
        from techfacts.parsers.cbom_parser import CbomParser

        assert CbomParser is not None

    def test_format_detector_imports(self):
        """Test that format detector can be imported."""
        from techfacts.parsers.format_detector import BomFormatDetector

        assert BomFormatDetector is not None

    def test_sbom_parser_file_not_found(self):
        """Test SBOM parser handles missing files."""
        from techfacts.parsers.sbom_parser import SbomParser

        with pytest.raises(FileNotFoundError):
            SbomParser.parse_sbom_file("/nonexistent/file.json")

    def test_sbom_parser_invalid_format(self):
        """Test SBOM parser handles invalid format."""
        from techfacts.parsers.sbom_parser import SbomParser

        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            json.dump({"invalid": "data"}, f)
            temp_path = f.name

        try:
            with pytest.raises(ValueError, match="Unsupported SBOM format"):
                SbomParser.parse_sbom_file(temp_path)
        finally:
            Path(temp_path).unlink()

    def test_sbom_parser_cyclonedx_valid(self):
        """Test SBOM parser handles valid CycloneDX."""
        from techfacts.parsers.sbom_parser import SbomParser

        cyclonedx_sbom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "components": [{"type": "library", "name": "test-lib", "version": "1.0.0"}],
        }

        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            json.dump(cyclonedx_sbom, f)
            temp_path = f.name

        try:
            result = SbomParser.parse_sbom_file(temp_path)
            assert isinstance(result, list)
            assert len(result) > 0
        finally:
            Path(temp_path).unlink()


class TestNetworkIntentCheckersSmoke:
    """Smoke tests for network intent checkers."""

    def test_explicit_ingress_checker_imports(self):
        """Test that ExplicitIngressDeclarationChecker can be imported."""
        from techfacts.validation.checkers.network_intent import ExplicitIngressDeclarationChecker

        assert ExplicitIngressDeclarationChecker is not None

    def test_no_any_source_checker_imports(self):
        """Test that NoAnySourceManagementChecker can be imported."""
        from techfacts.validation.checkers.network_intent import NoAnySourceManagementChecker

        assert NoAnySourceManagementChecker is not None

    def test_no_wildcard_egress_checker_imports(self):
        """Test that NoWildcardEgressChecker can be imported."""
        from techfacts.validation.checkers.network_intent import NoWildcardEgressChecker

        assert NoWildcardEgressChecker is not None

    def test_documented_business_purpose_checker_imports(self):
        """Test that DocumentedBusinessPurposeChecker can be imported."""
        from techfacts.validation.checkers.network_intent import DocumentedBusinessPurposeChecker

        assert DocumentedBusinessPurposeChecker is not None

    def test_protocol_validity_checker_imports(self):
        """Test that ProtocolValidityChecker can be imported."""
        from techfacts.validation.checkers.network_intent import ProtocolValidityChecker

        assert ProtocolValidityChecker is not None

    def test_continuous_management_port_checker_imports(self):
        """Test that ContinuousManagementPortChecker can be imported."""
        from techfacts.validation.checkers.network_intent import ContinuousManagementPortChecker

        assert ContinuousManagementPortChecker is not None

    def test_behavior_type_validation_checker_imports(self):
        """Test that BehaviorTypeValidationChecker can be imported."""
        from techfacts.validation.checkers.network_intent import BehaviorTypeValidationChecker

        assert BehaviorTypeValidationChecker is not None

    def test_data_classification_encryption_checker_imports(self):
        """Test that DataClassificationEncryptionChecker can be imported."""
        from techfacts.validation.checkers.network_intent import DataClassificationEncryptionChecker

        assert DataClassificationEncryptionChecker is not None

    def test_connection_limit_reasonability_checker_imports(self):
        """Test that ConnectionLimitReasonabilityChecker can be imported."""
        from techfacts.validation.checkers.network_intent import ConnectionLimitReasonabilityChecker

        assert ConnectionLimitReasonabilityChecker is not None
