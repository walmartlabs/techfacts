# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""The CLI names TechFacts documents by an address that a PyPI install can open.

An install from PyPI has no docs/ folder and no SKILL.md, so help text,
messages and the files tf-init writes give each document's GitHub address.
"""

import ast
import json
import re
from pathlib import Path

from click.testing import CliRunner

from techfacts.cli.commands.generate_cmd import generate
from techfacts.cli.init import main as init
from techfacts.version import __version__

_CLI = Path(__file__).resolve().parents[3] / "src" / "techfacts" / "cli"
_BLOB = "https://github.com/walmartlabs/techfacts/blob/main/"
# A document named by its path in the repository, without the GitHub address.
_REPO_PATH = re.compile(r"(?<![\w/.-])(docs/[\w./-]+\.md|SKILL\.md)\b")


def _output(result) -> str:
    return " ".join(result.output.split())  # Rich and Click wrap long lines


def test_no_cli_string_names_a_document_by_its_repository_path():
    named = []
    for source in sorted(_CLI.rglob("*.py")):
        for node in ast.walk(ast.parse(source.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                named.extend(
                    f"{source.relative_to(_CLI)}:{node.lineno}: {path}"
                    for path in _REPO_PATH.findall(node.value)
                )

    assert named == []


def test_tf_init_help_gives_the_address_of_skill_md():
    result = CliRunner().invoke(init, ["--help"])

    assert result.exit_code == 0, result.output
    assert f"{_BLOB}SKILL.md" in _output(result)


def test_the_bom_readme_from_tf_init_gives_the_address_of_the_bom_quickstart(tmp_path):
    result = CliRunner().invoke(
        init, ["--path", str(tmp_path), "--no-generate-keys", "--no-create-template"]
    )

    assert result.exit_code == 0, result.output
    readme = (tmp_path / "bom" / "README.md").read_text(encoding="utf-8")
    assert f"{_BLOB}docs/BOM_QUICKSTART.md" in readme


def test_tf_generate_without_input_gives_the_address_of_the_cli_guide(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)  # An empty folder, so tf-generate finds no input

    result = CliRunner().invoke(generate, ["--no-interactive", "--no-sign"])

    assert result.exit_code == 1, result.output
    assert f"{_BLOB}docs/CLI_GUIDE.md" in _output(result)


def test_tf_generate_shows_the_package_version(tmp_path):
    template = tmp_path / "template.json"
    template.write_text(
        json.dumps({"product_identity": {"vendor": "Acme", "product_name": "Gateway"}})
    )

    result = CliRunner().invoke(
        generate,
        ["--input", str(template), "--no-interactive", "--no-sign", "-o", str(tmp_path / "a.json")],
    )

    assert f"TechFacts Generator {__version__}" in _output(result)
    assert "Generator v2.0" not in _output(result)
