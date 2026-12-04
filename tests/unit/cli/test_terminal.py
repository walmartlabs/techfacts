# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""safe_text: printing values from untrusted artifacts to the terminal."""

import pytest

from techfacts.cli.terminal import safe_text

_REPLACEMENT = chr(0xFFFD)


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
