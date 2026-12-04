# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Unit tests for BOM path-confinement logic in extract_bom_paths_from_template.

Covers:
- Sibling-directory layout (``../boms/sbom.json``) is now accepted when
  template lives in a subdirectory and the resolved path is still within cwd.
- Absolute traversal (``../../etc/passwd``) still rejected.
- In-directory paths still work.
- No-template (cwd-relative) paths still work.
- String, dict, and list ref entry formats all honoured.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from techfacts.cli.commands.generate_cmd import extract_bom_paths_from_template

# ---------------------------------------------------------------------------
# Fixtures — project layout in tmp_path
# ---------------------------------------------------------------------------


@pytest.fixture()
def project_layout(tmp_path: Path):
    """Create a realistic project layout:

    tmp_path/
        templates/
            vendor-template.md   (template file location)
        boms/
            sbom.json
            hbom.json
    """
    (tmp_path / "templates").mkdir()
    (tmp_path / "boms").mkdir()

    template_file = tmp_path / "templates" / "vendor-template.md"
    template_file.write_text("# Vendor template")

    sbom_file = tmp_path / "boms" / "sbom.json"
    sbom_file.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.4"}))

    hbom_file = tmp_path / "boms" / "hbom.json"
    hbom_file.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.4"}))

    return {
        "root": tmp_path,
        "template": template_file,
        "sbom": sbom_file,
        "hbom": hbom_file,
    }


# ---------------------------------------------------------------------------
# Sibling-directory layout (the regression fix)
# ---------------------------------------------------------------------------


class TestSiblingDirectoryLayout:
    def test_sibling_sbom_resolves(self, project_layout, monkeypatch):
        """../boms/sbom.json from templates/ should resolve when cwd is project root."""
        monkeypatch.chdir(project_layout["root"])

        template = {"bom_references": {"sbom": "../boms/sbom.json"}}
        result = extract_bom_paths_from_template(template, str(project_layout["template"]))
        assert result["sbom"] == str(project_layout["sbom"])

    def test_sibling_hbom_resolves_into_bom_files(self, project_layout, monkeypatch):
        """Non-sbom sibling BOM goes into bom_files."""
        monkeypatch.chdir(project_layout["root"])

        template = {"bom_references": {"hbom": "../boms/hbom.json"}}
        result = extract_bom_paths_from_template(template, str(project_layout["template"]))
        assert str(project_layout["hbom"]) in result["bom_files"]

    def test_sibling_dict_ref_resolves(self, project_layout, monkeypatch):
        """Dict-style bom_reference entry with sibling path resolves correctly."""
        monkeypatch.chdir(project_layout["root"])

        template = {
            "bom_references": {"sbom": {"path": "../boms/sbom.json", "format": "cyclonedx"}}
        }
        result = extract_bom_paths_from_template(template, str(project_layout["template"]))
        assert result["sbom"] == str(project_layout["sbom"])

    def test_sibling_list_ref_resolves_first_valid(self, project_layout, monkeypatch):
        """List-style bom_reference resolves the first valid entry."""
        monkeypatch.chdir(project_layout["root"])

        template = {"bom_references": {"sbom": ["../boms/missing.json", "../boms/sbom.json"]}}
        result = extract_bom_paths_from_template(template, str(project_layout["template"]))
        assert result["sbom"] == str(project_layout["sbom"])


# ---------------------------------------------------------------------------
# In-directory paths still work
# ---------------------------------------------------------------------------


class TestInDirectoryPaths:
    def test_same_directory_sbom_resolves(self, tmp_path, monkeypatch):
        """BOM in the same directory as the template still works."""
        monkeypatch.chdir(tmp_path)

        sbom_file = tmp_path / "sbom.json"
        sbom_file.write_text("{}")
        template_file = tmp_path / "template.md"
        template_file.write_text("")

        template = {"bom_references": {"sbom": "sbom.json"}}
        result = extract_bom_paths_from_template(template, str(template_file))
        assert result["sbom"] == str(sbom_file)

    def test_cwd_relative_no_template_path(self, tmp_path, monkeypatch):
        """When no template_path provided, paths resolve relative to cwd."""
        monkeypatch.chdir(tmp_path)

        sbom_file = tmp_path / "sbom.json"
        sbom_file.write_text("{}")

        template = {"bom_references": {"sbom": "sbom.json"}}
        result = extract_bom_paths_from_template(template, None)
        assert result["sbom"] == str(sbom_file)


# ---------------------------------------------------------------------------
# Security: path traversal still rejected
# ---------------------------------------------------------------------------


class TestPathTraversalRejected:
    def test_deep_traversal_above_cwd_rejected(self, project_layout, monkeypatch):
        """../../etc/passwd-style traversal is rejected."""
        monkeypatch.chdir(project_layout["root"])

        template = {"bom_references": {"sbom": "../../etc/passwd"}}
        with pytest.raises(ValueError, match="escapes allowed directories"):
            extract_bom_paths_from_template(template, str(project_layout["template"]))

    def test_absolute_path_outside_roots_rejected(self, project_layout, monkeypatch, tmp_path):
        """An absolute path outside cwd and template.parent is rejected."""
        monkeypatch.chdir(project_layout["root"])

        # Write a real file outside the project tree
        outside = tmp_path.parent / "outside_file.json"
        outside.write_text("{}")

        template = {"bom_references": {"sbom": str(outside)}}
        with pytest.raises(ValueError, match="escapes allowed directories"):
            extract_bom_paths_from_template(template, str(project_layout["template"]))

    def test_traversal_without_template_path_rejected(self, tmp_path, monkeypatch):
        """Without template_path, traversal above cwd is rejected."""
        monkeypatch.chdir(tmp_path)

        template = {"bom_references": {"sbom": "../some-other-project/secrets.json"}}
        with pytest.raises(ValueError, match="escapes allowed directories"):
            extract_bom_paths_from_template(template, None)


# ---------------------------------------------------------------------------
# Empty / no bom_references
# ---------------------------------------------------------------------------


class TestNoBomReferences:
    def test_no_bom_references_returns_empty(self):
        template = {"product_identity": {"vendor": "Acme"}}
        result = extract_bom_paths_from_template(template, None)
        assert result == {"sbom": None, "vex": None, "bom_files": [], "missing": []}

    def test_empty_bom_references_returns_empty(self):
        template = {"bom_references": {}}
        result = extract_bom_paths_from_template(template, None)
        assert result == {"sbom": None, "vex": None, "bom_files": [], "missing": []}

    def test_nonexistent_path_returns_none_not_error(self, tmp_path, monkeypatch):
        """Missing files return None — not a ValueError."""
        monkeypatch.chdir(tmp_path)

        template = {"bom_references": {"sbom": "missing.json"}}
        result = extract_bom_paths_from_template(template, None)
        assert result["sbom"] is None
        assert result["missing"] == ["missing.json"]

    @pytest.mark.parametrize("value", [None, "n/a", ["sbom.json"]], ids=["null", "text", "list"])
    def test_section_that_is_not_an_object_returns_empty(self, value):
        """Each of these templates used to raise AttributeError."""
        for template in (
            {"lifecycle": value},
            {"lifecycle": {"bom_references": value}},
            {"security_profiles": value},
            {"security_profiles": {"lifecycle": value}},
            {"security_profiles": {"lifecycle": {"bom_references": value}}},
            {"bom_references": value},
        ):
            result = extract_bom_paths_from_template(template, None)
            assert result == {"sbom": None, "vex": None, "bom_files": [], "missing": []}, template

    def test_lookup_falls_through_a_section_that_is_not_an_object(self, tmp_path, monkeypatch):
        """A top-level lifecycle of the wrong type no longer hides the nested references."""
        monkeypatch.chdir(tmp_path)
        (tmp_path / "sbom.json").write_text("{}")
        template = {
            "lifecycle": "n/a",
            "security_profiles": {"lifecycle": {"bom_references": {"sbom": "sbom.json"}}},
        }

        result = extract_bom_paths_from_template(template, None)

        assert result["sbom"] == str((tmp_path / "sbom.json").resolve())


# ---------------------------------------------------------------------------
# Which lifecycle section gives the references
# ---------------------------------------------------------------------------


class TestLookupOrder:
    def test_nested_lifecycle_wins_over_a_top_level_one(self, tmp_path, monkeypatch):
        """The artifact holds the nested lifecycle, so its references load."""
        monkeypatch.chdir(tmp_path)
        for name in ("nested.json", "top.json"):
            (tmp_path / name).write_text("{}")
        template = {
            "lifecycle": {"bom_references": {"sbom": "top.json"}},
            "security_profiles": {"lifecycle": {"bom_references": {"sbom": "nested.json"}}},
        }

        result = extract_bom_paths_from_template(template, None)

        assert result["sbom"] == str((tmp_path / "nested.json").resolve())

    def test_top_level_lifecycle_next_to_security_profiles_still_loads(self, tmp_path, monkeypatch):
        """References in a top-level lifecycle load when the profiles sit under security_profiles."""
        monkeypatch.chdir(tmp_path)
        (tmp_path / "sbom.json").write_text("{}")
        template = {
            "security_profiles": {"connectivity": {"network_required": True}},
            "lifecycle": {"bom_references": {"sbom": "sbom.json"}},
        }

        result = extract_bom_paths_from_template(template, None)

        assert result["sbom"] == str((tmp_path / "sbom.json").resolve())

    def test_top_level_layout_lifecycle_loads(self, tmp_path, monkeypatch):
        """A template without security_profiles lists its lifecycle at the top level."""
        monkeypatch.chdir(tmp_path)
        (tmp_path / "sbom.json").write_text("{}")
        template = {
            "connectivity": {"network_required": True},
            "lifecycle": {"bom_references": {"sbom": "sbom.json"}},
        }

        result = extract_bom_paths_from_template(template, None)

        assert result["sbom"] == str((tmp_path / "sbom.json").resolve())

    def test_reference_path_that_is_not_text_is_skipped(self, tmp_path, monkeypatch):
        """A path of 5 or true in a template used to raise TypeError from Path()."""
        monkeypatch.chdir(tmp_path)
        (tmp_path / "vex.json").write_text("{}")
        template = {
            "lifecycle": {
                "bom_references": {
                    "sbom": {"path": 5},
                    "cbom": {"ref": True},
                    "vex": "vex.json",
                }
            }
        }

        result = extract_bom_paths_from_template(template, None)

        assert result["sbom"] is None
        assert result["bom_files"] == []
        assert result["vex"] == str((tmp_path / "vex.json").resolve())
