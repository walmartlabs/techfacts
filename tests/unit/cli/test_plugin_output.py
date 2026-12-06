# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""The plugin commands and the registry print plugin file text as text.

A plugin file is not trusted until it validates, yet `validate` prints its id,
name and version, and the registry prints plugin ids as it loads them. An
escape sequence there could overwrite the failure line with a forged pass line.
"""

import json

from click.testing import CliRunner

from techfacts.baselines.registry import BaselineRegistry
from techfacts.cli.plugin import plugin_cli

_ESC = chr(0x1B)
_FORGED = f"{_ESC}[1A{_ESC}[2K[green]"


def _plugin(**fields: object) -> dict[str, object]:
    return {
        "id": "TF_CUSTOM_DEMO_V1",
        "name": "Demo",
        "version": "1.0.0",
        "controls": [{"id": "TF-CUSTOM-001", "title": "Title", "description": "Description"}],
        **fields,
    }


def test_validate_prints_plugin_fields_as_text(tmp_path):
    path = tmp_path / "plugin.json"
    path.write_text(json.dumps(_plugin(name="Name[green]X")), encoding="utf-8")

    result = CliRunner().invoke(plugin_cli, ["validate", str(path)])

    assert result.exit_code == 0, result.output
    assert "Name[green]X" in result.output


def test_validate_prints_a_rejected_id_as_text(tmp_path):
    path = tmp_path / "plugin.json"
    path.write_text(json.dumps(_plugin(id=f"TF_CUSTOM_{_FORGED}X_V1")), encoding="utf-8")

    result = CliRunner().invoke(plugin_cli, ["validate", str(path)])

    assert result.exit_code == 1
    assert _ESC not in result.output
    assert "[green]X_V1" in result.output.replace("\n", "")


def test_validate_prints_a_failure_as_text(tmp_path):
    path = tmp_path / "plugin.json"
    path.write_text(json.dumps(_plugin(version=f"1.0{_FORGED}")), encoding="utf-8")

    result = CliRunner().invoke(plugin_cli, ["validate", str(path)])

    assert result.exit_code == 1
    assert _ESC not in result.output
    assert "Validation failed" in result.output
    # Rich wraps lines at the console width
    assert "Invalid version format: 1.0" in " ".join(result.output.split())


def test_validate_keeps_a_line_break_in_a_field_inside_the_failure_line(tmp_path):
    forged = "1.0\n\N{CHECK MARK} Plugin validation passed: TF_CUSTOM_DEMO_V1"
    path = tmp_path / "plugin.json"
    path.write_text(json.dumps(_plugin(version=forged)), encoding="utf-8")

    result = CliRunner().invoke(plugin_cli, ["validate", str(path)])

    assert result.exit_code == 1
    assert "Validation failed" in result.output
    assert not [line for line in result.output.splitlines() if line.startswith("\N{CHECK MARK}")]


def test_registry_prints_plugin_ids_as_text(tmp_path, monkeypatch, capsys):
    plugin_dir = tmp_path / ".techfacts" / "baselines"
    plugin_dir.mkdir(parents=True)
    (plugin_dir / "plugin.json").write_text(
        json.dumps(_plugin(id=f"TF_CUSTOM_{_FORGED}X_V1")), encoding="utf-8"
    )
    monkeypatch.setenv("HOME", str(tmp_path))

    BaselineRegistry()

    out = capsys.readouterr().out
    # The ID fails validation, and the failure line quotes it as text
    assert "Failed to load plugin" in out
    assert _ESC not in out
