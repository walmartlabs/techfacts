# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""The label spells the project name the way the README and the docs site do.

The label heading read "Tech Facts", so every generated label, and every image
of one, named the project differently from the rest of TechFacts.
"""

import contextlib
import io
import json
from pathlib import Path

from techfacts.cli.commands.generate_cmd import extract_bom_paths_from_template
from techfacts.cli.workflows.generate import generate_artifact
from techfacts.reporting.label_generator import generate_html_label

_REPO_ROOT = Path(__file__).resolve().parents[3]
_GOLD = _REPO_ROOT / "examples" / "templates" / "gold-standard-full-coverage.json"
_EXAMPLE_LABELS = sorted((_REPO_ROOT / "examples" / "labels").glob("*.html"))


def _label_html(tmp_path: Path) -> str:
    template = json.loads(_GOLD.read_text(encoding="utf-8"))
    refs = extract_bom_paths_from_template(template, str(_GOLD))
    with contextlib.redirect_stdout(io.StringIO()):
        artifact, results = generate_artifact(
            vendor_template=template,
            bom_files=tuple(refs["bom_files"]),
            sbom=refs["sbom"],
            vex=refs["vex"],
            baselines=("TF_CORE_V1",),
            interactive=False,
            sbom_summary=False,
        )
        label = generate_html_label(artifact, results, str(tmp_path / "label.html"))
    return label.read_text(encoding="utf-8")


def test_the_label_heading_spells_techfacts_as_one_word(tmp_path):
    html = _label_html(tmp_path)

    assert "<h1>TechFacts</h1>" in html
    assert "Tech Facts" not in html


def test_there_are_example_labels_to_check():
    assert len(_EXAMPLE_LABELS) >= 4


def test_the_example_labels_spell_techfacts_as_one_word():
    split_name = [p.name for p in _EXAMPLE_LABELS if "Tech Facts" in p.read_text(encoding="utf-8")]

    assert split_name == []
