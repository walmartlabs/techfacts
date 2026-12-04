# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""RFC 8785 (JSON Canonicalization Scheme) conformance for techfacts.crypto.canonical."""

import json

import pytest

from techfacts.crypto.canonical import CanonicalizationError, canonicalize, parse_json

# ECMAScript Number.prototype.toString output for IEEE 754 doubles (RFC 8785 Appendix B)
_NUMBER_VECTORS = [
    "5e-324",
    "-5e-324",
    "1.7976931348623157e+308",
    "-1.7976931348623157e+308",
    "9007199254740992",
    "-9007199254740992",
    "295147905179352830000",
    "9.999999999999997e+22",
    "1e+23",
    "1.0000000000000001e+23",
    "999999999999999700000",
    "999999999999999900000",
    "1e+21",
    "9.999999999999997e-7",
    "0.000001",
    "333333333.3333332",
    "333333333.33333325",
    "333333333.3333333",
    "333333333.3333334",
    "333333333.33333343",
    "-0.0000033333333333333333",
    "1424953923781206.2",
]


@pytest.mark.parametrize("expected", _NUMBER_VECTORS)
def test_numbers_use_ecmascript_form(expected):
    assert canonicalize(float(expected)) == expected.encode()


@pytest.mark.parametrize(
    ("value", "expected"),
    [(0.0, b"0"), (-0.0, b"0"), (80.0, b"80"), (4.5, b"4.5"), (2e-3, b"0.002"), (1e-27, b"1e-27")],
)
def test_integral_and_small_floats(value, expected):
    assert canonicalize(value) == expected


@pytest.mark.parametrize("value", [float("nan"), float("inf"), float("-inf"), 2**53, -(2**53)])
def test_numbers_without_a_canonical_form_are_rejected(value):
    with pytest.raises(CanonicalizationError):
        canonicalize(value)


def test_rfc8785_section_3_2_2_example():
    text = (
        '{"numbers": [333333333.33333329, 1E30, 4.50, 2e-3, 0.000000000000000000000000001],'
        ' "string": "\\u20ac$\\u000F\\u000aA\'\\u0042\\u0022\\u005c\\\\\\"\\/",'
        ' "literals": [null, true, false]}'
    )

    expected = (
        '{"literals":[null,true,false],'
        '"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],'
        '"string":"\u20ac$\\u000f\\nA\'B\\"\\\\\\\\\\"/"}'
    )
    assert canonicalize(json.loads(text)) == expected.encode("utf-8")


def test_members_sort_by_utf16_code_units():
    # RFC 8785 section 3.2.3: U+1F600 (surrogate pair D83D DE00) sorts before U+FB33
    names = ["\u20ac", "\r", "\ufb33", "1", "\U0001f600", "\u0080", "\u00f6"]

    canonical = json.loads(canonicalize(dict.fromkeys(names, 0)))

    assert list(canonical) == ["\r", "1", "\u0080", "\u00f6", "\u20ac", "\U0001f600", "\ufb33"]


def test_lone_surrogate_is_rejected():
    with pytest.raises(CanonicalizationError):
        canonicalize("\ud800")


def test_parse_json_rejects_duplicate_member_names():
    with pytest.raises(CanonicalizationError, match="Duplicate member name"):
        parse_json('{"version": "1.0", "version": "2.0"}')


@pytest.mark.parametrize("literal", ["NaN", "Infinity", "-Infinity"])
def test_parse_json_rejects_non_standard_numbers(literal):
    with pytest.raises(CanonicalizationError):
        parse_json(f'{{"score": {literal}}}')


def test_parse_json_accepts_nested_documents():
    assert parse_json('{"a": [{"b": 1}, {"b": 2}]}') == {"a": [{"b": 1}, {"b": 2}]}


_BACKSLASH = chr(92)


@pytest.mark.parametrize(
    ("code", "escape"),
    [
        (0x08, "b"),
        (0x09, "t"),
        (0x0A, "n"),
        (0x0C, "f"),
        (0x0D, "r"),
        (0x00, "u0000"),
        (0x1F, "u001f"),
        (0x22, '"'),
        (0x5C, _BACKSLASH),
    ],
)
def test_strings_use_rfc8785_escapes(code, escape):
    # RFC 8785 section 3.2.2.2: short escapes where JSON has them, else lowercase \u00xx
    assert canonicalize(chr(code)) == f'"{_BACKSLASH}{escape}"'.encode()


@pytest.mark.parametrize("code", [0x2F, 0x7F, 0xE9, 0x2028, 0x2029, 0x1F600])
def test_other_characters_are_written_as_utf8(code):
    assert canonicalize(chr(code)) == f'"{chr(code)}"'.encode()


def test_deep_nesting_is_rejected():
    value: list = []
    for _ in range(5_000):
        value = [value]

    with pytest.raises(CanonicalizationError, match="too deep"):
        canonicalize(value)


def test_parse_json_rejects_deep_nesting():
    with pytest.raises(CanonicalizationError, match="too deep"):
        parse_json("[" * 100_000 + "]" * 100_000)
