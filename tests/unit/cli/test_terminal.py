# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""safe_text: printing values from untrusted artifacts to the terminal."""

import logging
import warnings

import pytest
from rich.text import Text

from techfacts.cli.terminal import (
    install_safe_diagnostics,
    safe_block,
    safe_lines,
    safe_plain,
    safe_text,
)

_REPLACEMENT = chr(0xFFFD)
_ESC = chr(0x1B)


@pytest.mark.parametrize(
    "code",
    [0x00, 0x07, 0x09, 0x0A, 0x1B, 0x7F, 0x85, 0x9B, 0x061C, 0x200E, 0x200F]
    + [0x202A, 0x202E, 0x2066, 0x2069],
)
def test_control_and_bidi_characters_are_replaced(code):
    assert safe_text("a" + chr(code) + "b") == "a" + _REPLACEMENT + "b"


def test_rich_markup_is_escaped():
    assert safe_text("[red]x[/red]") == r"\[red]x\[/red]"


def test_printable_text_is_unchanged():
    text = "Soci" + chr(0xE9) + "t" + chr(0xE9) + " M" + chr(0xFC) + "nchen (a=b) " + chr(0x2603)

    assert safe_text(text) == text


def test_non_strings_are_converted():
    assert safe_text(42) == "42"


def test_safe_plain_replaces_control_characters_and_keeps_brackets():
    assert safe_plain("[red]a" + _ESC + "b") == "[red]a" + _REPLACEMENT + "b"


def test_safe_lines_keeps_line_breaks_only():
    assert safe_lines("a\n[red]b\r" + _ESC) == "a\n[red]b" + _REPLACEMENT + _REPLACEMENT


def test_safe_block_keeps_line_breaks_and_escapes_markup():
    assert safe_block("a\n[red]b" + _ESC) == "a\n" + r"\[red]b" + _REPLACEMENT


def _render(markup: str) -> Text:
    return Text.from_markup(markup)


@pytest.mark.parametrize(
    ("first", "second"),
    [
        ("Acme[bold red", "]Widget"),
        ("lib[link=https://example.invalid/", "]9.9"),
        ("lib[blink", "]1.0"),
        ("x\\", "[bold]y"),
        ("a\\[b", "]c"),
    ],
)
def test_concatenated_safe_text_cannot_form_a_tag(first, second):
    rendered = _render(f"[red]{safe_text(first)} {safe_text(second)}[/red]")

    assert all(span.style == "red" for span in rendered.spans)
    assert rendered.plain.replace("\\", "") == f"{first} {second}".replace("\\", "")


@pytest.mark.parametrize("value", ["C:\\", "x\\\\", "a\\\\\\"])
def test_trailing_backslashes_do_not_escape_the_closing_tag(value):
    rendered = _render(f"[red]{safe_text(value)}[/red]")

    assert rendered.plain == value
    assert [(span.start, span.end, span.style) for span in rendered.spans] == [
        (0, len(value), "red")
    ]


@pytest.mark.parametrize("value", ["[x]", "C:\\[bold]", "a[", "[ ]", "x [b", "a\\[b]"])
def test_bracketed_text_renders_as_plain_text(value):
    rendered = _render(safe_text(value))

    assert rendered.plain == value
    assert rendered.spans == []


def test_cli_log_records_reach_stderr_neutralized(capsys):
    install_safe_diagnostics()

    logging.getLogger("techfacts.cli.md_parser").warning(
        "JSON code block in '%s' failed to parse", "intro" + _ESC + "[2J"
    )
    logging.getLogger("techfacts.cli.md_parser").warning("key %s", "a\nFORGED")

    err = capsys.readouterr().err
    assert _ESC not in err
    assert "JSON code block in 'intro" + _REPLACEMENT + "[2J' failed to parse" in err
    assert "key a" + _REPLACEMENT + "FORGED\n" in err
    assert "\nFORGED" not in err


def test_cli_log_records_keep_traceback_lines(capsys):
    install_safe_diagnostics()

    try:
        raise ValueError("boom")
    except ValueError:
        logging.getLogger("techfacts.cli").exception("failed on %s", "a\nFORGED")

    err = capsys.readouterr().err
    assert "failed on a" + _REPLACEMENT + "FORGED\nTraceback (most recent call last):\n" in err
    assert "ValueError: boom" in err


def test_cli_warnings_are_formatted_neutralized():
    install_safe_diagnostics()

    text = warnings.formatwarning("key" + _ESC + "[2J", UserWarning, "profile_factory.py", 7)
    forged = warnings.formatwarning(UserWarning("a\nFORGED"), UserWarning, "profile_factory.py", 7)

    assert _ESC not in text
    assert "key" + _REPLACEMENT + "[2J" in text
    assert "a" + _REPLACEMENT + "FORGED" in forged
    assert "\nFORGED" not in forged
