# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""tf export prints artifact text and errors as text, and writes SVG to stdout as it is.

An artifact can come from anyone. Its fields reach error messages, and a key
size such as "[/red]x" once broke the key-size sort and then the Rich error
line that printed the exception.
"""

import io
import json
import re
import sys
from pathlib import Path
from types import ModuleType

import pytest
from click.testing import CliRunner
from rich.console import Console

import techfacts.cli.export as export_cli
import techfacts.exporters.summary_card as summary_card
from techfacts.exporters.summary_card import SummaryCardGenerator

_ESC = chr(0x1B)
_HOSTILE = f"[bold green]Summary card saved OK[/bold green] {_ESC}[2J\nx"


@pytest.fixture
def console_output(monkeypatch):
    """Send the export and summary card consoles to one colour terminal buffer."""
    buffer = io.StringIO()
    terminal = Console(file=buffer, force_terminal=True, color_system="truecolor", width=200)
    monkeypatch.setattr(export_cli, "console", terminal)
    monkeypatch.setattr(summary_card, "console", terminal)
    return buffer


def _artifact(tmp_path: Path, key_size: object) -> Path:
    algorithms = [{"name": "AES", "keySize": key_size}, {"name": "RSA", "keySize": 2048}]
    artifact = {
        "components": [{"security_profiles": {"security": {"cryptoAlgorithms": algorithms}}}]
    }
    path = tmp_path / "artifact.json"
    path.write_text(json.dumps(artifact), encoding="utf-8")
    return path


def _text(output: str) -> str:
    """The output without colour codes; Rich's highlighter colours literal brackets."""
    return re.sub(f"{_ESC}\\[[0-9;]*m", "", output)


def _assert_no_live_markup(output: str) -> None:
    assert _ESC + "[2J" not in output
    # Live [bold green] would print bold green, which is SGR 1;32
    assert _ESC + "[1;32m" not in output
    assert "MarkupError" not in output


@pytest.mark.parametrize("key_size", [_HOSTILE, "[/red]x", "１２８", "128 "])
def test_key_size_that_is_not_a_number_is_skipped(tmp_path, key_size):
    generator = SummaryCardGenerator(_artifact(tmp_path, key_size))

    assert generator._get_crypto_summary()["key_sizes"] == ["2048-bit"]


@pytest.mark.parametrize("key_size", [_HOSTILE, "[/red]x"])
def test_summary_card_with_a_hostile_key_size(tmp_path, console_output, key_size):
    result = CliRunner().invoke(
        export_cli.export_group,
        ["summary-card", str(_artifact(tmp_path, key_size)), "-o", str(tmp_path / "card.html")],
    )

    assert result.exit_code == 0, result.output
    _assert_no_live_markup(console_output.getvalue())


def test_summary_card_error_prints_as_text(tmp_path, console_output, monkeypatch):
    def broken(self):
        raise ValueError(_HOSTILE)

    monkeypatch.setattr(SummaryCardGenerator, "generate_html_card", broken)

    result = CliRunner().invoke(
        export_cli.export_group,
        ["summary-card", str(_artifact(tmp_path, 128)), "-o", str(tmp_path / "card.html")],
    )

    output = console_output.getvalue()
    assert result.exit_code == 1
    _assert_no_live_markup(output)
    assert "[bold green]Summary card saved OK" in _text(output)


def test_png_error_prints_as_text(tmp_path, console_output, monkeypatch):
    selenium = ModuleType("selenium")
    webdriver = ModuleType("selenium.webdriver")
    options = ModuleType("selenium.webdriver.chrome.options")
    options.Options = object  # type: ignore[attr-defined]
    for name, module in [
        ("selenium", selenium),
        ("selenium.webdriver", webdriver),
        ("selenium.webdriver.chrome", ModuleType("selenium.webdriver.chrome")),
        ("selenium.webdriver.chrome.options", options),
    ]:
        monkeypatch.setitem(sys.modules, name, module)
    selenium.webdriver = webdriver  # type: ignore[attr-defined]

    def broken(self):
        raise ValueError(_HOSTILE)

    monkeypatch.setattr(SummaryCardGenerator, "generate_html_card", broken)

    SummaryCardGenerator(_artifact(tmp_path, 128)).generate_png_card(tmp_path / "card.png")

    output = console_output.getvalue()
    assert "Error generating PNG" in output
    _assert_no_live_markup(output)
    assert "[bold green]Summary card saved OK" in _text(output)


class _FakeBadges:
    """A BadgeGenerator whose badge text holds Rich markup, or that fails."""

    svg = "<svg><text>[bold]TF_CORE_V1[/bold] \\[x]</text></svg>"

    def __init__(self, artifact: Path) -> None:
        self.artifact = artifact

    def generate_compliance_badge(self, **kwargs: object) -> str:
        return self.svg


class _BrokenBadges(_FakeBadges):
    def generate_compliance_badge(self, **kwargs: object) -> str:
        raise ValueError(_HOSTILE)


def test_svg_badge_reaches_stdout_unchanged(tmp_path, console_output, monkeypatch):
    monkeypatch.setattr(export_cli, "BadgeGenerator", _FakeBadges)

    result = CliRunner().invoke(export_cli.export_group, ["badge", str(_artifact(tmp_path, 128))])

    assert result.exit_code == 0, result.output
    assert result.output == _FakeBadges.svg + "\n"


def test_badge_error_prints_as_text(tmp_path, console_output, monkeypatch):
    monkeypatch.setattr(export_cli, "BadgeGenerator", _BrokenBadges)

    result = CliRunner().invoke(export_cli.export_group, ["badge", str(_artifact(tmp_path, 128))])

    output = console_output.getvalue()
    assert result.exit_code == 1
    _assert_no_live_markup(output)
    assert "[bold green]Summary card saved OK" in _text(output)
