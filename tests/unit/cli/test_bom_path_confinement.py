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
import os
import shutil
import tempfile
from pathlib import Path

import pytest
from click.testing import CliRunner

from techfacts.cli.commands import generate_cmd
from techfacts.cli.commands.generate_cmd import extract_bom_paths_from_template, generate
from techfacts.exceptions import BomError

posix_only = pytest.mark.skipif(os.name != "posix", reason="POSIX symbolic links")

_EXAMPLE_SBOM = (
    Path(__file__).resolve().parents[3] / "examples" / "bom" / "acme-edgeguard-x9-sbom.json"
)
_SECRET = "SECRET-OUTSIDE-FILE"
_SECRET_SBOM = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "metadata": {"component": {"type": "application", "name": _SECRET, "version": "1"}},
    "components": [
        {"type": "library", "name": _SECRET, "version": "1", "purl": f"pkg:pypi/{_SECRET}@1"}
    ],
}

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


# ---------------------------------------------------------------------------
# Each BOM is read once, from a private copy of the file that passed the checks
# ---------------------------------------------------------------------------


@pytest.fixture()
def secret(tmp_path_factory) -> Path:
    """A BOM outside the working directory and the template's directory."""
    path = tmp_path_factory.mktemp("outside") / "secret.json"
    path.write_text(json.dumps(_SECRET_SBOM), encoding="utf-8")
    return path


def _vendor_template(bom_references: dict[str, object] | None = None) -> dict[str, object]:
    lifecycle = {"bom_references": bom_references} if bom_references else {}
    return {
        "product_identity": {"vendor": "Example", "product_name": "Gateway", "version": "1.0"},
        "vendor_governance": {"sdlc_attestation": True},
        "security_profiles": {
            "compliance": {"security_contact": "security@example.com"},
            "lifecycle": lifecycle,
        },
    }


_SOURCES = {
    "template": [],
    "auto-discover": ["--auto-discover"],
    "explicit": ["--sbom", "app-sbom.json"],
}


def _generate_from(source: str):
    """Run tf-generate in the cwd with app-sbom.json named the way source says."""
    refs = {"sbom": "app-sbom.json"} if source == "template" else None
    Path("vendor.json").write_text(json.dumps(_vendor_template(refs)), encoding="utf-8")
    return CliRunner().invoke(
        generate,
        [
            "--input",
            "vendor.json",
            "--baseline",
            "TF_CORE_V1",
            "--no-interactive",
            "--no-sign",
            "--output",
            "out.json",
            "--export-label",
            "label.html",
            *_SOURCES[source],
        ],
    )


def _bom_copy_dirs() -> set[Path]:
    return set(Path(tempfile.gettempdir()).glob("tf-boms-*"))


class TestTooLongLinkChain:
    def test_reference_through_a_too_long_link_chain_is_refused(
        self, tmp_path, secret, too_long_link
    ):
        """Non-strict resolve stops at PATH_MAX and called this link inside the cwd."""
        (tmp_path / "work").mkdir()
        too_long_link(tmp_path / "work" / "x-sbom.json", secret)
        template = {"bom_references": {"sbom": "x-sbom.json"}}

        with pytest.raises(BomError, match="x-sbom.json"):
            extract_bom_paths_from_template(template, None)


@posix_only
class TestSwapAfterCheck:
    @pytest.mark.parametrize("source", list(_SOURCES))
    def test_swapping_a_checked_bom_for_a_link_loads_nothing_outside(
        self, tmp_path, tmp_path_factory, secret, monkeypatch, source
    ):
        """The checked file becomes a link to another file before the pipeline reads it."""
        # A private temp root keeps copies made by other test runs out of the count
        monkeypatch.setattr(tempfile, "tempdir", str(tmp_path_factory.mktemp("bom-copies")))
        monkeypatch.chdir(tmp_path)
        shutil.copyfile(_EXAMPLE_SBOM, "app-sbom.json")
        real_generate_artifact = generate_cmd.generate_artifact

        def swap_then_generate(**kwargs):
            Path("app-sbom.json").unlink()
            Path("app-sbom.json").symlink_to(secret)
            return real_generate_artifact(**kwargs)

        monkeypatch.setattr(generate_cmd, "generate_artifact", swap_then_generate)
        copies_before = _bom_copy_dirs()

        result = _generate_from(source)

        assert result.exit_code == 0, result.output
        for output in ("out.json", "label.html"):
            text = Path(output).read_text(encoding="utf-8")
            assert _SECRET not in text, output
            assert "tf-boms-" not in text, output
        assert _bom_copy_dirs() == copies_before

    def test_file_swapped_between_open_and_resolve_is_refused(self, tmp_path, secret, monkeypatch):
        """The descriptor holds the outside file; the name now leads to an inside one."""
        from techfacts.cli.bom_copies import BomCopies, UnsafeBomFile

        root = tmp_path.resolve()
        link = tmp_path / "app-sbom.json"
        link.symlink_to(secret)
        real_resolve = Path.resolve

        def swap_then_resolve(self, strict=False):
            if self.name == link.name and self.is_symlink():
                self.unlink()
                self.write_text("{}", encoding="utf-8")
            return real_resolve(self, strict=strict)

        monkeypatch.setattr(Path, "resolve", swap_then_resolve)
        copies = BomCopies()
        try:
            with pytest.raises(UnsafeBomFile, match="changed"):
                copies.copy(link, [root])
        finally:
            copies.remove()

    def test_special_file_is_refused(self, tmp_path):
        from techfacts.cli.bom_copies import BomCopies, UnsafeBomFile

        fifo = tmp_path / "app-sbom.json"
        os.mkfifo(fifo)
        copies = BomCopies()
        try:
            with pytest.raises(UnsafeBomFile, match="not a regular file"):
                copies.copy(fifo)
        finally:
            copies.remove()

    def test_copy_keeps_the_file_name_and_remove_deletes_it(self, tmp_path):
        from techfacts.cli.bom_copies import BomCopies

        (tmp_path / "app-sbom.json").write_text('{"a": 1}', encoding="utf-8")
        copies = BomCopies()
        first = Path(copies.copy(tmp_path / "app-sbom.json", [tmp_path.resolve()]))
        second = Path(copies.copy(tmp_path / "app-sbom.json"))

        assert first.name == second.name == "app-sbom.json"
        assert first != second
        assert first.read_text(encoding="utf-8") == '{"a": 1}'
        assert first.parent.parent.name.startswith("tf-boms-")
        copies.remove()
        assert not first.parent.parent.exists()


@posix_only
class TestFileNamesInOutput:
    @pytest.mark.parametrize("source", list(_SOURCES))
    def test_artifact_and_check_results_name_the_bom_as_given(self, tmp_path, monkeypatch, source):
        monkeypatch.chdir(tmp_path)
        shutil.copyfile(_EXAMPLE_SBOM, "app-sbom.json")
        real_generate_artifact = generate_cmd.generate_artifact
        sbom_refs: set[str] = set()

        def record_refs(**kwargs):
            artifact, baseline_results = real_generate_artifact(**kwargs)
            for data in baseline_results.values():
                for check in data["result"].check_results:
                    if "sbom_ref" in check.details:
                        sbom_refs.add(check.details["sbom_ref"])
            return artifact, baseline_results

        monkeypatch.setattr(generate_cmd, "generate_artifact", record_refs)

        result = _generate_from(source)

        assert result.exit_code == 0, result.output
        artifact = json.loads(Path("out.json").read_text(encoding="utf-8"))
        sbom = artifact["components"][0]["security_profiles"]["lifecycle"]["bom_references"]["sbom"]
        # The template gives a string; tf-generate writes an object for a file it names
        assert (sbom if isinstance(sbom, str) else sbom["path"]) == "app-sbom.json"
        assert sbom_refs == {"app-sbom.json"}
        label = Path("label.html").read_text(encoding="utf-8")
        assert "tf-boms-" not in json.dumps(artifact) + label
