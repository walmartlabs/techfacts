# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Outputs that show one component refuse an artifact with several.

Format 1.0 lets an artifact hold several components. The HTML label, the
executive dashboard, the CycloneDX attestation and tf-generate's network rule
and decision gate exports each show one component. They read the first and left
the others out without a word.
"""

import contextlib
import io
import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from techfacts.cli.commands import generate_cmd
from techfacts.cli.workflows.generate import generate_artifact
from techfacts.exceptions import ComponentCountError
from techfacts.exporters.cyclonedx_exporter import CycloneDXExporter
from techfacts.reporting.label_generator import generate_executive_dashboard, generate_html_label

_SBOM = Path(__file__).resolve().parents[2] / "examples" / "bom" / "acme-edgeguard-x9-sbom.json"

TEMPLATE = {
    "product_identity": {"vendor": "Test", "product_name": "Test", "version": "1.0.0"},
    "vendor_governance": {"sdlc_attestation": True},
}


@pytest.fixture(scope="module")
def built():
    """A tf-generate artifact, which has one component, and its baseline results."""
    with contextlib.redirect_stdout(io.StringIO()):
        return generate_artifact(
            vendor_template=TEMPLATE,
            bom_files=(),
            sbom=str(_SBOM),
            vex=None,
            baselines=("TF_CORE_V1",),
            interactive=False,
            sbom_summary=False,
        )


def _two_components(artifact):
    first = artifact.components[0]
    second = first.model_copy(update={"name": "Second Component"})
    return artifact.model_copy(update={"components": [first, second]})


def test_an_artifact_with_one_component_gives_that_component(built):
    artifact, _ = built

    assert artifact.single_component("the HTML label") is artifact.components[0]


def test_the_html_label_refuses_two_components(built, tmp_path):
    artifact, results = built
    label = tmp_path / "label.html"

    with pytest.raises(ComponentCountError, match="2 components, and the HTML label covers one"):
        generate_html_label(_two_components(artifact), results, str(label))

    assert not label.exists()


def test_the_executive_dashboard_refuses_two_components(built, tmp_path):
    artifact, results = built
    dashboard = tmp_path / "dashboard.html"

    with pytest.raises(ComponentCountError, match="the executive dashboard covers one"):
        generate_executive_dashboard(_two_components(artifact), results, str(dashboard))

    assert not dashboard.exists()


def test_the_cyclonedx_attestation_refuses_two_components(built):
    artifact, results = built

    with pytest.raises(ComponentCountError, match="the CycloneDX attestation covers one"):
        CycloneDXExporter().export_attestation(
            _two_components(artifact), {key: value["result"] for key, value in results.items()}
        )


def test_an_artifact_without_components_is_still_refused(built, tmp_path):
    artifact, results = built
    empty = artifact.model_copy(update={"components": []})

    with pytest.raises(ValueError, match="at least one component"):
        generate_html_label(empty, results, str(tmp_path / "label.html"))


@pytest.mark.parametrize(
    ("flag", "output"),
    [
        ("--export-network-rules", "the network rules export"),
        ("--export-decision-gate", "the decision gate export"),
    ],
)
def test_tf_generate_exports_refuse_two_components(tmp_path, monkeypatch, flag, output):
    def two_component_artifact(*args, **kwargs):
        artifact, results = generate_artifact(*args, **kwargs)
        return _two_components(artifact), results

    monkeypatch.setattr(generate_cmd, "generate_artifact", two_component_artifact)
    monkeypatch.chdir(tmp_path)
    Path("vendor.json").write_text(json.dumps(TEMPLATE), encoding="utf-8")

    result = CliRunner().invoke(
        generate_cmd.generate,
        [
            "--input",
            "vendor.json",
            "--sbom",
            str(_SBOM),
            "--baseline",
            "TF_CORE_V1",
            "--no-interactive",
            "--no-sign",
            "--output",
            "out.json",
            flag,
            "export.json",
        ],
    )

    output_text = " ".join(result.output.split())
    assert result.exit_code == 1, result.output
    assert f"Error: This artifact has 2 components, and {output} covers one" in output_text
    assert "Traceback" not in result.output
    assert not Path("export.json").exists()
