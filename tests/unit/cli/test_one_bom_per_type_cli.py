# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""tf-generate reads one BOM file of each type, however the files arrive.

Command-line flags, a template's bom_references (as a JSON list or as repeated
Markdown lines) and auto-discovery could each hand a run two SBOMs. The run then
dropped one file without a word, or merged both under a reference that named
only one. Each path now refuses the second file or names the one it skips.
"""

import json
import shutil
from pathlib import Path

import pytest
from click.testing import CliRunner

from techfacts.cli.commands.generate_cmd import extract_bom_paths_from_template, generate
from techfacts.cli.md_parser import parse_markdown_string
from techfacts.exceptions import BomError, TemplateError

_BOM_DIR = Path(__file__).resolve().parents[3] / "examples" / "bom"
_MOXA_SBOM = _BOM_DIR / "moxa-thingspro-gateway-sbom.json"
_ROCKWELL_SBOM = _BOM_DIR / "rockwell-factorytalk-view-se-sbom.json"

TEMPLATE = {
    "product_identity": {"vendor": "Test", "product_name": "Test", "version": "1.0.0"},
    "vendor_governance": {"sdlc_attestation": True},
}

MARKDOWN = """# TechFacts Vendor Template

## Product Identity

- **Vendor:** Test
- **Product Name:** Test
- **Version:** 1.0.0

## Governance

- **SDLC Attestation:** Yes

## Lifecycle

- **SBOM:** ./bom/linux-sbom.json
- **SBOM:** ./bom/windows-sbom.json
"""


@pytest.fixture
def workdir(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    return tmp_path


def _run(*args: str):
    return CliRunner().invoke(
        generate,
        [
            "--baseline",
            "TF_CORE_V1",
            "--no-interactive",
            "--no-sign",
            "--output",
            "out.json",
            *args,
        ],
    )


def _one_line(output: str) -> str:
    return " ".join(output.split())


def test_two_sbom_files_on_the_command_line_stop_the_run(workdir):
    Path("vendor.json").write_text(json.dumps(TEMPLATE), encoding="utf-8")

    result = _run(
        "--input", "vendor.json", "--bom-file", str(_MOXA_SBOM), "--bom-file", str(_ROCKWELL_SBOM)
    )

    output = _one_line(result.output)
    assert result.exit_code == 1, result.output
    assert "Error: Got 2 SBOM files" in output
    assert "moxa-thingspro-gateway-sbom.json" in output
    assert "rockwell-factorytalk-view-se-sbom.json" in output
    assert "Traceback" not in result.output
    assert not Path("out.json").exists()


def test_a_template_list_naming_two_existing_files_is_refused(workdir):
    shutil.copyfile(_MOXA_SBOM, "linux-sbom.json")
    shutil.copyfile(_ROCKWELL_SBOM, "windows-sbom.json")
    template = {"bom_references": {"sbom": ["linux-sbom.json", "windows-sbom.json"]}}

    with pytest.raises(BomError) as raised:
        extract_bom_paths_from_template(template, None)

    message = str(raised.value)
    assert "bom_references.sbom" in message
    assert "linux-sbom.json" in message
    assert "windows-sbom.json" in message


def test_a_template_list_with_one_existing_file_still_resolves(workdir):
    shutil.copyfile(_MOXA_SBOM, "linux-sbom.json")
    template = {"bom_references": {"sbom": ["linux-sbom.json"]}}

    result = extract_bom_paths_from_template(template, None)

    assert result["sbom"] == str(workdir / "linux-sbom.json")


def test_repeated_markdown_lines_for_one_bom_type_are_refused():
    with pytest.raises(TemplateError) as raised:
        parse_markdown_string(MARKDOWN)

    message = str(raised.value)
    assert "SBOM" in message
    assert "./bom/linux-sbom.json" in message
    assert "./bom/windows-sbom.json" in message


def test_repeated_lines_under_a_bom_references_heading_are_refused():
    markdown = MARKDOWN.replace("## Lifecycle", "## BOM References")

    with pytest.raises(TemplateError, match="SBOM"):
        parse_markdown_string(markdown)


def test_the_same_path_twice_is_no_conflict():
    markdown = MARKDOWN.replace("./bom/windows-sbom.json", "./bom/linux-sbom.json")

    data = parse_markdown_string(markdown)

    references = data["security_profiles"]["lifecycle"]["bom_references"]
    assert references["sbom"] == {"path": "./bom/linux-sbom.json"}


def test_a_second_file_of_one_type_under_the_other_heading_is_refused():
    markdown = MARKDOWN.replace(
        "- **SBOM:** ./bom/windows-sbom.json\n",
        "\n## BOM References\n\n- **SBOM:** ./bom/windows-sbom.json\n",
    )

    with pytest.raises(TemplateError) as raised:
        parse_markdown_string(markdown)

    message = str(raised.value)
    assert "Lifecycle and BOM References sections" in message
    assert "./bom/linux-sbom.json" in message
    assert "./bom/windows-sbom.json" in message


def test_a_repeated_lifecycle_heading_with_a_second_file_is_refused():
    markdown = MARKDOWN.replace(
        "- **SBOM:** ./bom/windows-sbom.json\n",
        "\n## Lifecycle\n\n- **SBOM:** ./bom/windows-sbom.json\n",
    )

    with pytest.raises(TemplateError, match="SBOM"):
        parse_markdown_string(markdown)


@pytest.mark.parametrize(
    ("first", "second"), [("Lifecycle", "BOM References"), ("BOM References", "Lifecycle")]
)
def test_files_of_different_types_under_both_headings_are_all_kept(first, second):
    markdown = (
        "## Product Identity\n\n- **Vendor:** Test\n\n"
        f"## {first}\n\n- **SBOM:** ./bom/a-sbom.json\n\n"
        f"## {second}\n\n- **CBOM:** ./bom/a-cbom.json\n- **HBOM:** ./bom/a-hbom.json\n"
    )

    data = parse_markdown_string(markdown)

    assert data["security_profiles"]["lifecycle"]["bom_references"] == {
        "sbom": {"path": "./bom/a-sbom.json"},
        "cbom": {"path": "./bom/a-cbom.json"},
        "hbom": {"path": "./bom/a-hbom.json"},
    }


def test_repeated_lines_in_a_markdown_template_stop_the_run(workdir):
    Path("template.md").write_text(MARKDOWN, encoding="utf-8")

    result = _run("--input", "template.md")

    output = _one_line(result.output)
    assert result.exit_code == 1, result.output
    assert "Error: Cannot read template template.md" in output
    assert "./bom/windows-sbom.json" in output
    assert "Traceback" not in result.output
