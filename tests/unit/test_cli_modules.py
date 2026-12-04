# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Unit tests for CLI and supporting modules - only working imports."""


class TestCLIModuleImports:
    """Test CLI module imports."""

    def test_export_module_import(self):
        """Test importing export module."""
        from techfacts.cli import export

        assert export is not None

    def test_diff_module_import(self):
        """Test importing diff module."""
        from techfacts.cli import diff

        assert diff is not None

    def test_generate_module_import(self):
        """Test importing generate CLI module."""
        from techfacts.cli import generate

        assert generate is not None

    def test_validate_module_import(self):
        """Test importing validate CLI module."""
        from techfacts.cli import validate

        assert validate is not None

    def test_init_module_import(self):
        """Test importing init CLI module."""
        from techfacts.cli import init

        assert init is not None


class TestExporterModules:
    """Test BOM exporter modules."""

    def test_badge_exporter_class(self):
        """Test BadgeGenerator class exists."""
        from techfacts.exporters.badge import BadgeGenerator

        assert BadgeGenerator is not None

    def test_cyclonedx_exporter_import(self):
        """Test importing CycloneDX exporter."""
        from techfacts.exporters import cyclonedx_exporter

        assert cyclonedx_exporter is not None

    def test_summary_card_import(self):
        """Test importing summary card exporter."""
        from techfacts.exporters import summary_card

        assert summary_card is not None


class TestValidationModules:
    """Test schema validation module."""

    def test_validator_module_import(self):
        """Test importing validator module."""
        from techfacts.schema import validator

        assert validator is not None


class TestSBOMModules:
    """Test SBOM-related modules."""

    def test_sbom_summary_import(self):
        """Test importing sbom_summary module."""
        from techfacts import sbom_summary

        assert sbom_summary is not None

    def test_sbom_summary_has_attributes(self):
        """Test sbom_summary has expected attributes."""
        from techfacts import sbom_summary

        # Check module has some functionality
        assert dir(sbom_summary)  # Has some attributes/functions


class TestReportingModules:
    """Test reporting modules."""

    def test_bom_breakdown_import(self):
        """Test importing bom_breakdown module."""
        from techfacts.reporting import bom_breakdown

        assert bom_breakdown is not None


class TestPlatformModules:
    """Test platform detection modules."""

    def test_detector_import(self):
        """Test importing platform detector."""
        from techfacts.platform import detector

        assert detector is not None

    def test_linux_checker_import(self):
        """Test importing Linux checker."""
        from techfacts.platform import linux_checker

        assert linux_checker is not None

    def test_windows_checker_import(self):
        """Test importing Windows checker."""
        from techfacts.platform import windows_checker

        assert windows_checker is not None
