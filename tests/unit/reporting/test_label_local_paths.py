# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""The published label and artifact leave out the vendor's local paths.

tf-generate resolves each bom_references path against the template directory,
and a bundle extracts to a temporary directory. A label that printed those
paths would show every reader the vendor's user name and directory layout.
"""

import json
import shutil
from pathlib import Path

import pytest
from click.testing import CliRunner

from techfacts.cli.commands.generate_cmd import generate
from techfacts.reporting.label_generator import _format_finding_details

_EXAMPLE_BOMS = Path(__file__).resolve().parents[3] / "examples" / "bom"


@pytest.mark.parametrize(
    ("key", "path", "name"),
    [
        ("sbom_ref", "/home/alice/builds/gateway/gateway-sbom.json", "gateway-sbom.json"),
        ("vex_ref", r"C:\Users\alice\builds\gateway\gateway-vex.json", "gateway-vex.json"),
        ("cbom_ref", "/tmp/tfbundle-x1y2/boms/gateway-cbom.json", "gateway-cbom.json"),
    ],
)
def test_finding_details_name_the_file_only(key, path, name):
    html = _format_finding_details({key: path, "crypto_assets": 0})

    assert f"</strong> {name}</li>" in html
    assert "alice" not in html
    assert "tfbundle" not in html


def test_generated_label_and_artifact_leave_out_the_bom_directory(tmp_path):
    boms = tmp_path / "builds" / "gateway" / "boms"
    boms.mkdir(parents=True)
    references = {}
    for kind in ("sbom", "cbom", "vex"):
        shutil.copyfile(
            _EXAMPLE_BOMS / f"acme-edgeguard-x9-{kind}.json", boms / f"gateway-{kind}.json"
        )
        references[kind] = {"path": f"builds/gateway/boms/gateway-{kind}.json"}
    template = {
        "product_identity": {"vendor": "Example", "product_name": "Gateway", "version": "1.0"},
        "vendor_governance": {"sdlc_attestation": True},
        "security_profiles": {
            "compliance": {"security_contact": "security@example.com"},
            "lifecycle": {"bom_references": references},
        },
    }
    (tmp_path / "template.json").write_text(json.dumps(template), encoding="utf-8")

    result = CliRunner().invoke(
        generate,
        [
            "--input",
            str(tmp_path / "template.json"),
            "--all-baselines",
            "--no-interactive",
            "--no-sign",
            "--output",
            str(tmp_path / "artifact.json"),
            "--export-label",
            str(tmp_path / "label.html"),
        ],
    )

    assert result.exit_code == 0, result.output
    html = (tmp_path / "label.html").read_text(encoding="utf-8")
    artifact = (tmp_path / "artifact.json").read_text(encoding="utf-8")
    # The example SBOM lists no ports, so TF-NET-001 asks for a manual check and names it
    assert "</strong> gateway-sbom.json</li>" in html
    for local in {str(tmp_path), str(tmp_path.resolve())}:
        assert local not in html
        assert local not in artifact
