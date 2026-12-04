# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""RFC 8785 JSON Canonicalization Scheme (JCS).

TechFacts signatures cover the canonical form of the artifact, so any RFC 8785
implementation reproduces the signed bytes:

- object members sorted by the UTF-16 code units of their names
- no whitespace between tokens
- strings with minimal escaping, encoded as UTF-8
- numbers in ECMAScript ``Number.prototype.toString`` form (``80.0`` is ``80``)

``parse_json`` loads artifact text for signing and verification. It rejects
duplicate member names, which JSON parsers resolve in different ways, and the
NaN and Infinity literals, which JSON does not allow.
"""

import json
import math
from typing import Any

# RFC 7493 (I-JSON): integers beyond 2**53 - 1 lose precision as IEEE 754 doubles
_MAX_SAFE_INTEGER = 2**53 - 1


class CanonicalizationError(ValueError):
    """The value has no RFC 8785 canonical form."""


def canonicalize(value: Any) -> bytes:
    """Return the RFC 8785 canonical UTF-8 encoding of a parsed JSON value."""
    try:
        return _serialize(value).encode("utf-8")
    except UnicodeEncodeError as e:
        raise CanonicalizationError(f"String is not valid Unicode: {e.reason}") from e
    except RecursionError as e:
        raise CanonicalizationError("JSON nesting is too deep") from e


def parse_json(text: str | bytes) -> Any:
    """Parse JSON text, rejecting duplicate member names and NaN/Infinity."""
    try:
        return json.loads(text, object_pairs_hook=_unique_members, parse_constant=_reject_constant)
    except RecursionError as e:
        raise CanonicalizationError("JSON nesting is too deep") from e


def _unique_members(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    members: dict[str, Any] = {}
    for name, value in pairs:
        if name in members:
            raise CanonicalizationError(f"Duplicate member name: {name!r}")
        members[name] = value
    return members


def _reject_constant(literal: str) -> Any:
    raise CanonicalizationError(f"{literal} is not a valid JSON number")


def _serialize(value: Any) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, int):
        if abs(value) > _MAX_SAFE_INTEGER:
            raise CanonicalizationError(f"Integer {value} is outside the I-JSON safe range")
        return str(value)
    if isinstance(value, float):
        return _number(value)
    if isinstance(value, list | tuple):
        return "[" + ",".join(_serialize(item) for item in value) + "]"
    if isinstance(value, dict):
        members = sorted(value.items(), key=lambda member: _utf16_name(member[0]))
        return (
            "{" + ",".join(f"{_serialize(name)}:{_serialize(item)}" for name, item in members) + "}"
        )
    raise CanonicalizationError(f"{type(value).__name__} is not a JSON value")


def _utf16_name(name: Any) -> bytes:
    if not isinstance(name, str):
        raise CanonicalizationError(f"Member name {name!r} is not a string")
    # Big-endian byte order compares the same as the UTF-16 code units
    return name.encode("utf-16-be", errors="surrogatepass")


def _number(value: float) -> str:
    """Format a double the way ECMAScript Number.prototype.toString does."""
    if not math.isfinite(value):
        raise CanonicalizationError(f"{value} is not a valid JSON number")
    if value == 0:
        return "0"  # covers -0.0
    sign = "-" if value < 0 else ""
    digits, point = _shortest_digits(abs(value))
    count = len(digits)
    if count <= point <= 21:
        text = digits + "0" * (point - count)
    elif 0 < point <= 21:
        text = f"{digits[:point]}.{digits[point:]}"
    elif -6 < point <= 0:
        text = "0." + "0" * -point + digits
    else:
        exponent = point - 1
        mantissa = digits[0] + (f".{digits[1:]}" if count > 1 else "")
        text = f"{mantissa}e{'+' if exponent >= 0 else '-'}{abs(exponent)}"
    return sign + text


def _shortest_digits(value: float) -> tuple[str, int]:
    """Shortest round-trip digits of a positive double and the decimal point position.

    ``value == 0.<digits> * 10**point``. Python's repr already produces the
    shortest digit string that round-trips, as ECMAScript requires.
    """
    mantissa, _, exponent = repr(value).partition("e")
    whole, _, fraction = mantissa.partition(".")
    digits = whole + fraction
    point = len(whole) + (int(exponent) if exponent else 0)
    significant = digits.lstrip("0")
    point -= len(digits) - len(significant)
    return significant.rstrip("0"), point
