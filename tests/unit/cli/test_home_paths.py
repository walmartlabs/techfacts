# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Every path a TechFacts command takes reads a leading ~ as the home folder.

A shell leaves ~ as typed in a quoted path ("~/boms/sbom.json") and after
= (--input=~/template.md). The commands expand it, as they do for the key
paths, so such a path names the file the vendor means and not a folder
named ~ in the current directory.
"""

import importlib
import json
import shutil
import tomllib
from pathlib import Path

import click
import pytest
from click.testing import CliRunner

from techfacts.cli.options import HomePath

_ROOT = Path(__file__).resolve().parents[3]
_SBOM = _ROOT / "examples" / "bom" / "moxa-thingspro-gateway-sbom.json"
# Entry points that run a click command they wrap
_WRAPPERS = {
    "techfacts.cli.generate:main": "techfacts.cli.commands.generate_cmd:generate",
    "techfacts.cli.baselines:main": "techfacts.cli.baselines:baselines_group",
}
# Commands that run with python -m, outside the console scripts
_MODULE_COMMANDS = ["techfacts.cli.diff:diff_cli", "techfacts.cli.plugin:plugin_cli"]


def _load(target: str) -> click.Command:
    module, name = _WRAPPERS.get(target, target).split(":")
    command = getattr(importlib.import_module(module), name)
    assert isinstance(command, click.Command), target
    return command


def _path_parameters() -> list[tuple[str, click.ParamType]]:
    pyproject = tomllib.loads((_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    pending = [
        (script, _load(target)) for script, target in pyproject["project"]["scripts"].items()
    ]
    pending += [(target, _load(target)) for target in _MODULE_COMMANDS]
    found = []
    while pending:
        name, command = pending.pop()
        if isinstance(command, click.Group):
            pending += [(f"{name} {sub}", child) for sub, child in command.commands.items()]
        found += [
            (f"{name} {parameter.name}", parameter.type)
            for parameter in command.params
            if isinstance(parameter.type, click.Path)
        ]
    return sorted(found, key=lambda item: item[0])


_PATHS = _path_parameters()


def test_the_commands_take_paths():
    assert len(_PATHS) > 20


@pytest.mark.parametrize(("where", "kind"), _PATHS, ids=[where for where, _ in _PATHS])
def test_each_path_parameter_expands_a_leading_tilde(where, kind):
    assert isinstance(kind, HomePath), f"{where} takes a click.Path: use HomePath"


@pytest.fixture
def home(tmp_path, monkeypatch) -> Path:
    """A home folder, and a current folder elsewhere for the commands to run in."""
    home, work = tmp_path / "home", tmp_path / "work"
    home.mkdir()
    work.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.chdir(work)
    return home


def test_tf_generate_reads_and_writes_quoted_home_paths(home):
    from techfacts.cli.commands.generate_cmd import generate

    template = {
        "product_identity": {"vendor": "Acme", "product_name": "Gateway", "version": "1.0"},
        "vendor_governance": {"sdlc_attestation": True},
    }
    (home / "template.json").write_text(json.dumps(template), encoding="utf-8")
    shutil.copy(_SBOM, home / "sbom.json")

    result = CliRunner().invoke(
        generate,
        [
            "--input=~/template.json",
            "--bom-file=~/sbom.json",
            "--output=~/artifact.json",
            "--export-label=~/label.html",
            "--no-interactive",
            "--no-sign",
        ],
    )

    assert result.exit_code == 0, result.output
    assert (home / "artifact.json").is_file()
    assert (home / "label.html").is_file()
    assert not (Path.cwd() / "~").exists()


def test_tf_init_writes_its_template_at_a_quoted_home_path(home):
    from techfacts.cli.init import main

    result = CliRunner().invoke(main, ["--type", "saas", "--output=~/saas.md"])

    assert result.exit_code == 0, result.output
    assert (home / "saas.md").is_file()
    assert not (Path.cwd() / "~").exists()


def test_tf_diff_reads_artifacts_at_quoted_home_paths(home):
    from techfacts.cli.diff import diff_cli
    from techfacts.cli.init import _create_templates

    _create_templates(home)
    shutil.copy(home / "full-example-artifact.json", home / "same.json")

    # The same artifact twice: no changes, so a low risk and exit 0
    result = CliRunner().invoke(
        diff_cli, ["artifacts", "~/full-example-artifact.json", "~/same.json"]
    )

    assert "not found" not in result.output
    assert "Loading updated: same.json" in result.output
    assert result.exit_code == 0, result.output
