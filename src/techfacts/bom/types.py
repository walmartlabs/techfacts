# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""BOM type definitions, data structures, and encoding utilities."""

import json
from enum import Enum
from pathlib import Path
from typing import Any, TypedDict

from techfacts.exceptions import BomError


class BomType(str, Enum):
    """Supported BOM types."""

    SBOM = "SBOM"  # Software Bill of Materials
    HBOM = "HBOM"  # Hardware Bill of Materials
    CBOM = "CBOM"  # Cryptography Bill of Materials
    MBOM = "MBOM"  # Manufacturing Bill of Materials
    SAASBOM = "SaaSBOM"  # Software-as-a-Service Bill of Materials
    OBOM = "OBOM"  # Operations Bill of Materials
    VEX = "VEX"  # Vulnerability Exploitability eXchange
    UNKNOWN = "UNKNOWN"  # Unknown/undetected type


class BomFile(TypedDict):
    """BOM file input specification."""

    path: str  # Absolute path to BOM file
    type: str | None  # Optional explicit type override (SBOM, HBOM, etc.)


def load_json_with_encoding(file_path: str) -> dict[str, Any]:
    """Load a JSON file with automatic encoding detection.

    Some vendor tools (especially Windows-based) emit UTF-16 encoded JSON files
    with a Byte Order Mark (BOM). Standard open(path, 'r') defaults to UTF-8
    and will crash on these files.

    This function reads raw bytes first, detects encoding from the BOM header,
    decodes appropriately, and parses the JSON.

    Supported encodings:
    - UTF-32 LE/BE (BOM: FF FE 00 00 / 00 00 FE FF)
    - UTF-16 LE/BE (BOM: FF FE / FE FF)
    - UTF-8 with BOM (BOM: EF BB BF)
    - UTF-8 without BOM (default)

    Args:
        file_path: Path to JSON file

    Returns:
        Parsed JSON data as dictionary

    Raises:
        FileNotFoundError: File doesn't exist
        BomError: The file is not text in one of these encodings, is not
            JSON, or holds JSON other than an object, as in a file cut off
            in a download or edited by hand. BomError is a ValueError.
    """
    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"File not found: {file_path}")

    raw = path.read_bytes()
    try:
        data = json.loads(_decode(raw))
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        raise BomError(f"Cannot read {path.name} as a JSON object: {e}") from e
    if not isinstance(data, dict):
        raise BomError(
            f"Cannot read {path.name} as a JSON object: it holds a {type(data).__name__}"
        )
    return data


def _decode(raw: bytes) -> str:
    """The text of a JSON file, in the encoding its Byte Order Mark names (UTF-8 without one)."""
    # Check UTF-32 before UTF-16 since UTF-32 LE BOM (FF FE 00 00) starts
    # with the same bytes as UTF-16 LE BOM (FF FE).
    if raw[:4] in (b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff"):
        return raw.decode("utf-32").lstrip("\ufeff")
    if raw[:3] == b"\xef\xbb\xbf":
        return raw[3:].decode("utf-8")
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return raw.decode("utf-16").lstrip("\ufeff")
    return raw.decode("utf-8")
