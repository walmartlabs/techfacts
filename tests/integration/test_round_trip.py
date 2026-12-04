# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Round trip: every example template generates an artifact that tf-validate accepts.

The CI templates in examples/ci run exactly this sequence (tf-generate
--all-baselines, then tf-validate), so a failure here means a vendor pipeline
built from those templates fails too.
"""

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from techfacts.cli.commands.generate_cmd import generate
from techfacts.cli.validate import main as validate_main

_REPO_ROOT = Path(__file__).resolve().parents[2]
_TEMPLATES_DIR = _REPO_ROOT / "examples" / "templates"

# minimal-template.md is a fill-in form: its values are TODO placeholders.
_TEMPLATES = sorted(
    p
    for p in _TEMPLATES_DIR.iterdir()
    if p.suffix in {".json", ".md"} and p.name != "minimal-template.md"
)


def test_templates_found():
    assert len(_TEMPLATES) >= 8


@pytest.mark.parametrize("template", _TEMPLATES, ids=lambda p: p.name)
def test_generated_artifact_passes_tf_validate(template, tmp_path, monkeypatch):
    # Templates reference BOMs as ../bom/...; BOM paths must resolve under the
    # working directory or the template directory, so run from the repo root
    # the way the CI templates do.
    monkeypatch.chdir(_REPO_ROOT)
    artifact_path = tmp_path / "artifact.json"
    runner = CliRunner()

    generated = runner.invoke(
        generate,
        [
            "--input",
            str(template),
            "--all-baselines",
            "--no-interactive",
            "--no-sign",
            "--output",
            str(artifact_path),
        ],
    )
    assert generated.exit_code == 0, generated.output

    validated = runner.invoke(validate_main, [str(artifact_path), "--no-strict", "--json"])
    report = json.loads(validated.output)
    failures = [check for check in report["checks"] if check["status"] == "fail"]
    assert failures == []
    assert validated.exit_code == 0
