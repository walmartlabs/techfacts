# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""tf-generate --auto-discover: which BOM files it finds and which it loads."""

import json
import os
import shutil
from pathlib import Path

import pytest
from click.testing import CliRunner

from techfacts.cli.commands.generate_cmd import discover_bom_files, generate

posix_only = pytest.mark.skipif(os.name != "posix", reason="POSIX symbolic links")

_EXAMPLE_BOMS = Path(__file__).resolve().parents[3] / "examples" / "bom"
_OTHER_TYPES = {
    "cbom": "CBOM",
    "hbom": "HBOM",
    "mbom": "MBOM",
    "saasbom": "SaaSBOM",
    "obom": "OBOM",
}

SBOM = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "metadata": {"component": {"type": "application", "name": "app", "version": "1"}},
    "components": [{"type": "library", "name": "a", "version": "1", "purl": "pkg:pypi/a@1"}],
}

TEMPLATE = {
    "product_identity": {"vendor": "Test", "product_name": "Test", "version": "1.0.0"},
    "vendor_governance": {"sdlc_attestation": True},
    "security_profiles": {"compliance": {"security_contact": "test@example.com"}},
}


def _touch(directory: Path, *names: str) -> None:
    for name in names:
        (directory / name).write_text("{}", encoding="utf-8")


def test_flag_is_listed_in_help():
    result = CliRunner().invoke(generate, ["--help"])

    assert "--auto-discover" in result.output


def test_each_sbom_naming_pattern_is_found(tmp_path):
    _touch(tmp_path, "app-sbom.json", "app.sbom.json", "sbom.json", "sbom.txt", "notes.json")

    found = discover_bom_files(tmp_path)

    assert [Path(p).name for p in found["sbom"]] == ["app-sbom.json", "app.sbom.json", "sbom.json"]


@pytest.mark.parametrize("bom_type", ["vex", "cbom", "hbom", "mbom", "saasbom", "obom"])
def test_each_bom_type_is_found_under_its_own_type(tmp_path, bom_type):
    _touch(tmp_path, f"app-{bom_type}.json")

    found = discover_bom_files(tmp_path)

    assert [Path(p).name for p in found[bom_type]] == [f"app-{bom_type}.json"]
    assert all(not paths for kind, paths in found.items() if kind != bom_type)


def test_directories_and_subdirectories_are_not_searched(tmp_path):
    (tmp_path / "old-sbom.json").mkdir()
    (tmp_path / "nested").mkdir()
    _touch(tmp_path / "nested", "app-sbom.json")

    assert discover_bom_files(tmp_path)["sbom"] == []


@posix_only
def test_link_to_a_file_outside_the_directory_is_skipped(tmp_path):
    (tmp_path / "outside").mkdir()
    (tmp_path / "outside" / "private.json").write_text(json.dumps(SBOM), encoding="utf-8")
    (tmp_path / "work").mkdir()
    (tmp_path / "work" / "app-sbom.json").symlink_to(tmp_path / "outside" / "private.json")

    assert discover_bom_files(tmp_path / "work")["sbom"] == []


@posix_only
def test_link_to_a_file_inside_the_directory_is_found(tmp_path):
    (tmp_path / "boms").mkdir()
    (tmp_path / "boms" / "current.json").write_text(json.dumps(SBOM), encoding="utf-8")
    (tmp_path / "app-sbom.json").symlink_to(tmp_path / "boms" / "current.json")

    found = discover_bom_files(tmp_path)

    assert [Path(p).name for p in found["sbom"]] == ["app-sbom.json"]


SECRET = {
    **SBOM,
    "components": [{"type": "library", "name": "SECRET-OUTSIDE-FILE", "version": "1"}],
}


def test_link_chain_too_long_to_resolve_is_skipped(tmp_path, too_long_link, capsys):
    secret = tmp_path / "outside" / "secret.json"
    secret.parent.mkdir()
    secret.write_text(json.dumps(SECRET), encoding="utf-8")
    (tmp_path / "work").mkdir()
    too_long_link(tmp_path / "work" / "x-sbom.json", secret)

    found = discover_bom_files(Path("."))

    assert found["sbom"] == []
    assert "Skipped x-sbom.json" in " ".join(capsys.readouterr().out.split())


@pytest.fixture
def workdir(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    Path("vendor.json").write_text(json.dumps(TEMPLATE), encoding="utf-8")
    return tmp_path


def _generate(*extra: str):
    return CliRunner().invoke(
        generate,
        [
            "--auto-discover",
            "--baseline",
            "TF_CORE_V1",
            "--input",
            "vendor.json",
            "--no-interactive",
            "--no-sign",
            "--output",
            "out.json",
            *extra,
        ],
    )


def test_first_sbom_by_name_is_loaded_and_the_rest_are_named(workdir):
    Path("b-sbom.json").write_text(json.dumps(SBOM), encoding="utf-8")
    Path("a.sbom.json").write_text(json.dumps(SBOM), encoding="utf-8")

    result = _generate()

    assert result.exit_code == 0, result.output
    assert "Found SBOM: a.sbom.json" in result.output
    assert "Also found, not loaded (one SBOM per run): b-sbom.json" in result.output
    assert Path("out.json").is_file()


@pytest.mark.parametrize("bom_type", sorted(_OTHER_TYPES))
def test_first_file_of_each_other_type_is_loaded_and_the_rest_are_named(workdir, bom_type):
    Path("app-sbom.json").write_text(json.dumps(SBOM), encoding="utf-8")
    shutil.copyfile(_EXAMPLE_BOMS / f"acme-edgeguard-x9-{bom_type}.json", f"a-{bom_type}.json")
    shutil.copyfile(_EXAMPLE_BOMS / f"siemens-s7-1500-{bom_type}.json", f"b-{bom_type}.json")

    result = _generate()

    output = " ".join(result.output.split())
    label = _OTHER_TYPES[bom_type]
    assert result.exit_code == 0, result.output
    assert f"Found BOM: a-{bom_type}.json" in output
    assert f"Also found, not loaded (one {label} per run): b-{bom_type}.json" in output
    assert f"Found BOM: b-{bom_type}.json" not in output


def test_explicit_sbom_wins_over_discovery(workdir):
    Path("b-sbom.json").write_text(json.dumps(SBOM), encoding="utf-8")
    Path("a.sbom.json").write_text(json.dumps(SBOM), encoding="utf-8")

    result = _generate("--sbom", "b-sbom.json")

    assert result.exit_code == 0, result.output
    assert "Found SBOM" not in result.output


def test_no_bom_files_is_reported(workdir):
    result = _generate()

    assert "No BOM files found in current directory" in result.output


@posix_only
def test_link_out_of_the_directory_is_named_and_not_loaded(workdir, tmp_path_factory):
    private = tmp_path_factory.mktemp("outside") / "private.json"
    private.write_text(json.dumps(SBOM), encoding="utf-8")
    Path("app-sbom.json").symlink_to(private)

    result = _generate()

    output = " ".join(result.output.split())
    assert "Found SBOM" not in output
    assert "Skipped app-sbom.json: it links to a file outside" in output


def test_link_chain_too_long_to_resolve_never_loads(workdir, tmp_path_factory, too_long_link):
    secret = tmp_path_factory.mktemp("outside") / "secret.json"
    secret.write_text(json.dumps(SECRET), encoding="utf-8")
    too_long_link(workdir / "x-sbom.json", secret)

    result = _generate()

    output = " ".join(result.output.split())
    assert "Found SBOM" not in output
    assert "Skipped x-sbom.json" in output
    assert "SECRET-OUTSIDE-FILE" not in output
    if Path("out.json").exists():
        assert "SECRET-OUTSIDE-FILE" not in Path("out.json").read_text(encoding="utf-8")
