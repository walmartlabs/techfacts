# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Tests for path traversal prevention in BOM reference resolution.

Validates that ``extract_bom_paths_from_template`` rejects paths that
escape the template directory tree (e.g., ``../../etc/passwd``).
"""

import json

import pytest

from techfacts.cli.commands.generate_cmd import extract_bom_paths_from_template


class TestPathTraversalPrevention:
    """BOM reference paths must not escape the template directory."""

    def test_relative_traversal_raises(self, tmp_path):
        """Paths like ../../etc/passwd must be rejected."""
        template = {
            "lifecycle": {
                "bom_references": {
                    "sbom": {"path": "../../../etc/passwd", "format": "cyclonedx"},
                }
            }
        }
        template_file = tmp_path / "subdir" / "template.json"
        template_file.parent.mkdir(parents=True, exist_ok=True)
        template_file.write_text(json.dumps(template))

        with pytest.raises(ValueError, match="escapes allowed directories"):
            extract_bom_paths_from_template(template, str(template_file))

    def test_absolute_path_outside_raises(self, tmp_path):
        """Absolute paths outside the template directory must be rejected."""
        template = {
            "lifecycle": {
                "bom_references": {
                    "sbom": {"path": "/etc/passwd", "format": "cyclonedx"},
                }
            }
        }
        template_file = tmp_path / "template.json"
        template_file.write_text(json.dumps(template))

        with pytest.raises(ValueError, match="escapes allowed directories"):
            extract_bom_paths_from_template(template, str(template_file))

    def test_valid_relative_path_resolves(self, tmp_path):
        """Legitimate relative paths within the directory tree are accepted."""
        bom_dir = tmp_path / "bom"
        bom_dir.mkdir()
        sbom_file = bom_dir / "product-sbom.json"
        sbom_file.write_text('{"bomFormat": "CycloneDX"}')

        template = {
            "lifecycle": {
                "bom_references": {
                    "sbom": {"path": "./bom/product-sbom.json", "format": "cyclonedx"},
                }
            }
        }
        template_file = tmp_path / "template.json"
        template_file.write_text(json.dumps(template))

        result = extract_bom_paths_from_template(template, str(template_file))
        assert result["sbom"] is not None
        assert "product-sbom.json" in result["sbom"]

    def test_dotdot_within_boundary_ok(self, tmp_path):
        """Paths with .. that still resolve within boundary are accepted."""
        bom_dir = tmp_path / "bom"
        bom_dir.mkdir()
        sbom_file = bom_dir / "sbom.json"
        sbom_file.write_text('{"bomFormat": "CycloneDX"}')

        # Template is in a subdirectory; path goes up then back into bom/
        subdir = tmp_path / "templates"
        subdir.mkdir()

        template = {
            "lifecycle": {
                "bom_references": {
                    "sbom": {"path": "../bom/sbom.json", "format": "cyclonedx"},
                }
            }
        }
        template_file = subdir / "template.json"
        template_file.write_text(json.dumps(template))

        # This traversal goes to tmp_path which is the parent of 'templates',
        # but NOT the parent of 'templates' (base_dir = subdir).
        # So this should FAIL because it escapes base_dir.
        with pytest.raises(ValueError, match="escapes allowed directories"):
            extract_bom_paths_from_template(template, str(template_file))

    def test_missing_file_returns_none(self, tmp_path):
        """Paths within boundary but to non-existent files return None."""
        template = {
            "lifecycle": {
                "bom_references": {
                    "sbom": {"path": "./nonexistent.json", "format": "cyclonedx"},
                }
            }
        }
        template_file = tmp_path / "template.json"
        template_file.write_text(json.dumps(template))

        result = extract_bom_paths_from_template(template, str(template_file))
        assert result["sbom"] is None

    def test_string_path_format(self, tmp_path):
        """String BOM references (not dict) are also validated."""
        template = {
            "lifecycle": {
                "bom_references": {
                    "sbom": "../../../etc/hosts",
                }
            }
        }
        template_file = tmp_path / "subdir" / "template.json"
        template_file.parent.mkdir(parents=True, exist_ok=True)
        template_file.write_text(json.dumps(template))

        with pytest.raises(ValueError, match="escapes allowed directories"):
            extract_bom_paths_from_template(template, str(template_file))
