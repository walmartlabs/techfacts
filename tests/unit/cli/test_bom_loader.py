# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""
Unit tests for BOMLoader workflow.

Tests BOM loading, classification, and aggregation logic extracted
from generate.py during Phase 1 architecture refactoring.
"""

import json

import pytest

from techfacts.cli.workflows import BOMLoader
from techfacts.validation import SystemInventory


class TestBOMLoader:
    """Test suite for BOMLoader workflow."""

    @pytest.fixture
    def bom_loader(self):
        """Create BOMLoader instance."""
        return BOMLoader()

    @pytest.fixture
    def sample_sbom_cyclonedx(self, tmp_path):
        """Create sample CycloneDX SBOM file."""
        sbom_data = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.4",
            "version": 1,
            "metadata": {"component": {"name": "test-component", "version": "1.0.0"}},
            "components": [
                {"name": "component1", "version": "1.0", "type": "library"},
                {"name": "component2", "version": "2.0", "type": "library"},
            ],
        }

        sbom_path = tmp_path / "sbom.json"
        with open(sbom_path, "w") as f:
            json.dump(sbom_data, f)

        return str(sbom_path)

    @pytest.fixture
    def sample_vex_cyclonedx(self, tmp_path):
        """Create sample CycloneDX VEX file."""
        vex_data = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.4",
            "version": 1,
            "vulnerabilities": [
                {
                    "id": "CVE-2023-1234",
                    "source": {"name": "NVD"},
                    "ratings": [{"severity": "high"}],
                }
            ],
        }

        vex_path = tmp_path / "vex.json"
        with open(vex_path, "w") as f:
            json.dump(vex_data, f)

        return str(vex_path)

    @pytest.fixture
    def sample_cbom(self, tmp_path):
        """Create sample CBOM file."""
        cbom_data = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.4",
            "version": 1,
            "components": [{"name": "AES-256", "type": "cryptographic-asset", "version": "1.0"}],
        }

        cbom_path = tmp_path / "cbom.json"
        with open(cbom_path, "w") as f:
            json.dump(cbom_data, f)

        return str(cbom_path)

    def test_load_single_sbom(self, bom_loader, sample_sbom_cyclonedx):
        """Test loading a single SBOM file."""
        inventory = bom_loader.load_boms([sample_sbom_cyclonedx])

        assert isinstance(inventory, SystemInventory)
        assert inventory.sbom_ref == sample_sbom_cyclonedx
        assert inventory.sbom_format == "cyclonedx"

    def test_load_multiple_boms(self, bom_loader, sample_sbom_cyclonedx, sample_vex_cyclonedx):
        """Test loading multiple BOM files."""
        inventory = bom_loader.load_boms([sample_sbom_cyclonedx, sample_vex_cyclonedx])

        assert isinstance(inventory, SystemInventory)
        assert "SBOM" in inventory.bom_types or "VEX" in inventory.bom_types

    def test_load_boms_with_vendor_template(self, bom_loader, sample_sbom_cyclonedx):
        """Test loading BOMs with vendor template."""
        vendor_template = {
            "product_identity": {
                "vendor": "Test Vendor",
                "product_name": "Test Product",
                "version": "1.0.0",
            }
        }

        inventory = bom_loader.load_boms([sample_sbom_cyclonedx], vendor_template=vendor_template)

        assert isinstance(inventory, SystemInventory)
        assert inventory.vendor_declarations == vendor_template

    def test_load_boms_no_files_raises_error(self, bom_loader):
        """Test that loading with no BOM files raises ValueError."""
        with pytest.raises(ValueError, match="At least one BOM file"):
            bom_loader.load_boms([])

    def test_load_boms_missing_file_raises_error(self, bom_loader):
        """Test that loading missing file raises FileNotFoundError."""
        with pytest.raises(FileNotFoundError):
            bom_loader.load_boms(["/nonexistent/file.json"])

    def test_classify_sbom_type(self, bom_loader, sample_sbom_cyclonedx):
        """Test SBOM type classification."""
        bom_type = bom_loader.classify_bom_type(sample_sbom_cyclonedx)
        assert bom_type == "SBOM"

    def test_classify_vex_type(self, bom_loader, sample_vex_cyclonedx):
        """Test VEX type classification."""
        bom_type = bom_loader.classify_bom_type(sample_vex_cyclonedx)
        assert bom_type == "VEX"

    def test_classify_cbom_type(self, bom_loader, sample_cbom):
        """Test CBOM type classification."""
        bom_type = bom_loader.classify_bom_type(sample_cbom)
        assert bom_type == "CBOM"

    def test_extract_bom_metadata(self, bom_loader, sample_sbom_cyclonedx):
        """Test BOM metadata extraction."""
        metadata = bom_loader.extract_bom_metadata(sample_sbom_cyclonedx)

        assert metadata["format"] == "CycloneDX"
        assert metadata["component_name"] == "test-component"
        assert metadata["component_version"] == "1.0.0"

    def test_get_bom_statistics(self, bom_loader, sample_sbom_cyclonedx):
        """Test BOM statistics generation."""
        inventory = bom_loader.load_boms([sample_sbom_cyclonedx])
        stats = bom_loader.get_bom_statistics(inventory)

        assert "total_boms" in stats
        assert "bom_types" in stats
        assert "total_components" in stats
        assert "total_vulnerabilities" in stats

    def test_get_bom_statistics_with_vex(
        self, bom_loader, sample_sbom_cyclonedx, sample_vex_cyclonedx
    ):
        """Test BOM statistics with VEX."""
        inventory = bom_loader.load_boms([sample_sbom_cyclonedx, sample_vex_cyclonedx])
        stats = bom_loader.get_bom_statistics(inventory)

        assert stats["total_vulnerabilities"] >= 0
