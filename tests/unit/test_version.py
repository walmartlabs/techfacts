# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Tests for the package version and format constants in techfacts.version."""

import json
import tomllib
from pathlib import Path

import pytest
from click.testing import CliRunner
from packaging.version import Version

import techfacts
from techfacts import version
from techfacts.exporters.cyclonedx_exporter import format_version_from_schema
from techfacts.models.artifact import TechFactsArtifact

_REPO_ROOT = Path(__file__).resolve().parents[2]
_SBOM_FIXTURE = _REPO_ROOT / "examples" / "bom" / "moxa-thingspro-gateway-sbom.json"


def test_package_exports_the_version_module_values():
    assert techfacts.__version__ == version.__version__
    assert techfacts.FORMAT_VERSION == version.FORMAT_VERSION
    assert techfacts.SCHEMA_URL == version.SCHEMA_URL


def test_package_version_is_pep440():
    assert str(Version(version.__version__)) == version.__version__


def test_pyproject_reads_version_from_version_module():
    pyproject = tomllib.loads((_REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert "version" not in pyproject["project"]
    assert "version" in pyproject["project"]["dynamic"]
    assert pyproject["tool"]["setuptools"]["dynamic"]["version"] == {
        "attr": "techfacts.version.__version__"
    }


def test_schema_url_names_the_format_version():
    assert version.SCHEMA_URL == (
        "https://github.com/walmartlabs/techfacts/blob/main/docs/schemas/"
        f"v{version.FORMAT_VERSION}/artifact.json"
    )
    assert version.SCHEMA_URL.startswith(version.REPO_URL)
    assert version.DOCS_URL.startswith(version.REPO_URL)


@pytest.mark.parametrize(
    ("schema_url", "expected"),
    [
        (version.SCHEMA_URL, version.FORMAT_VERSION),
        ("https://example.com/schemas/v2.3/artifact.json", "2.3"),
        ("https://example.com/schema/v4.1", "4.1"),
        ("https://example.com/artifact.json", version.FORMAT_VERSION),
    ],
)
def test_format_version_from_schema(schema_url, expected):
    assert format_version_from_schema(schema_url) == expected


def test_generated_artifact_declares_schema_url():
    from techfacts.cli.workflows.generate import generate_artifact

    artifact, _ = generate_artifact(
        vendor_template={
            "product_identity": {"vendor": "TestCo", "product_name": "Widget", "version": "1.0"},
            "vendor_governance": {"certifications": [], "sdlc_attestation": True},
        },
        bom_files=(),
        sbom=str(_SBOM_FIXTURE),
        vex=None,
        baselines=("tf_core_v1",),
        interactive=False,
        sbom_summary=False,
    )

    assert artifact.model_dump(by_alias=True)["$schema"] == version.SCHEMA_URL


def test_model_example_declares_schema_url():
    example = TechFactsArtifact.model_config["json_schema_extra"]["example"]
    assert example["$schema"] == version.SCHEMA_URL


def test_init_templates_declare_schema_url(tmp_path):
    from techfacts.cli.init import _create_templates

    _create_templates(tmp_path)

    written = sorted(tmp_path.glob("*.json"))
    assert [p.name for p in written] == ["full-example-artifact.json", "minimal-artifact.json"]
    for path in written:
        assert json.loads(path.read_text(encoding="utf-8"))["$schema"] == version.SCHEMA_URL


def test_tf_generate_reports_package_version():
    from techfacts.cli.commands.generate_cmd import generate

    result = CliRunner().invoke(generate, ["--version"])

    assert result.exit_code == 0
    assert version.__version__ in result.output
