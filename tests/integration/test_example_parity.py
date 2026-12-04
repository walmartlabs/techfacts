# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Each example ships as Markdown and JSON, and both give the same results.

A vendor picks either form. A key that one form maps and the other drops
changes the deviations and SL scores without a word, as "Log Retention"
in the OT Markdown files and auth_method in the Rockwell JSON once did.
"""

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from techfacts.cli.commands.generate_cmd import generate
from techfacts.schema import SchemaValidator

ROOT = Path(__file__).resolve().parents[2]
TEMPLATES = ROOT / "examples" / "templates"
PAIRS = sorted(p.stem for p in TEMPLATES.glob("*.json") if (TEMPLATES / f"{p.stem}.md").exists())


def _results(template: Path, out: Path) -> dict:
    artifact = out / f"{template.name}.artifact.json"
    result = CliRunner().invoke(
        generate,
        [
            "--input",
            str(template),
            "--all-baselines",
            "--no-interactive",
            "--no-sign",
            "--output",
            str(artifact),
        ],
    )
    assert result.exit_code == 0, result.output
    data = json.loads(artifact.read_text(encoding="utf-8"))
    # Each artifact tf-generate writes meets the published JSON Schema
    SchemaValidator().validate(data)
    sl = data.get("iec62443_sl_capability") or {}
    return {
        "deviations": sorted(
            (d["id"], d["status"]) for c in data["components"] for d in c.get("deviations", [])
        ),
        "overall_sl": sl.get("overall_sl"),
        "per_fr": {
            fr: [
                (cr["cr_id"] if "cr_id" in cr else i, cr["sl_achieved"])
                for i, cr in enumerate(v["cr_results"])
            ]
            for fr, v in (sl.get("per_fr") or {}).items()
        },
    }


def test_every_example_ships_in_both_forms():
    assert len(PAIRS) == 4


@pytest.mark.parametrize("stem", PAIRS)
def test_markdown_and_json_give_the_same_results(stem, tmp_path):
    from_json = _results(TEMPLATES / f"{stem}.json", tmp_path)
    from_markdown = _results(TEMPLATES / f"{stem}.md", tmp_path)
    assert from_markdown == from_json
