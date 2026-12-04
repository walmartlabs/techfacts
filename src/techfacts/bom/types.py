# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""BOM type definitions, data structures, and encoding utilities."""

import json
from enum import Enum
from pathlib import Path
from typing import Any, TypedDict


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
        json.JSONDecodeError: Invalid JSON content
        UnicodeDecodeError: Unable to decode file
    """
    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"File not found: {file_path}")

    raw = path.read_bytes()

    # Detect encoding from BOM (Byte Order Mark).
    # Check UTF-32 before UTF-16 since UTF-32 LE BOM (FF FE 00 00) starts
    # with the same bytes as UTF-16 LE BOM (FF FE).
    if raw[:4] == b"\xff\xfe\x00\x00":
        text = raw.decode("utf-32")
        text = text.lstrip("\ufeff")
    elif raw[:4] == b"\x00\x00\xfe\xff":
        text = raw.decode("utf-32")
        text = text.lstrip("\ufeff")
    elif raw[:3] == b"\xef\xbb\xbf":
        text = raw[3:].decode("utf-8")
    elif raw[:2] == b"\xff\xfe":
        text = raw.decode("utf-16")
        text = text.lstrip("\ufeff")
    elif raw[:2] == b"\xfe\xff":
        text = raw.decode("utf-16")
        text = text.lstrip("\ufeff")
    else:
        text = raw.decode("utf-8")

    data: dict[str, Any] = json.loads(text)
    return data
