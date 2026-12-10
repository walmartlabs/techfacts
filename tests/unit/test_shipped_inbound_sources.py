# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""No template, example or guide we ship opens an inbound rule to any address.

Vendors copy these files. An inbound row with the source "*" shows them a port
open to every address, and TF-NET-002 fails that on a management port. Each
inbound row names the addresses that connect, or asks for them with a TODO.
"""

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from techfacts.models.artifact import covers_direction, is_any_address

_ROOT = Path(__file__).resolve().parents[2]

_MARKDOWN = sorted(
    {
        *_ROOT.glob("*.md"),
        *(_ROOT / "docs").rglob("*.md"),
        *(_ROOT / "examples").rglob("*.md"),
        *(_ROOT / "src" / "techfacts").rglob("*.md"),
    }
)
_JSON = sorted(
    {
        *_ROOT.glob("techfacts-*.json"),
        *(_ROOT / "examples" / "templates").glob("*.json"),
        *(_ROOT / "examples" / "artifacts").glob("*.json"),
        *(_ROOT / "docs" / "schemas").rglob("*.json"),
    }
)
# The rows the wizard puts in a table when the vendor picks a product type:
# its source file, the site page and the page tf-wizard serves
_WIZARD = [
    "wizard/wizard_extensions.json",
    "docs/wizard/index.html",
    "src/techfacts/cli/commands/wizard.html",
]
_SECTION_DATA = "const SECTION_DATA = "


def _name(path: Path) -> str:
    return path.relative_to(_ROOT).as_posix()


def _open_to_any(direction: Any, endpoint: Any) -> bool:
    """An inbound rule that accepts every address. A TODO asks for the source."""
    if isinstance(endpoint, str) and endpoint.strip().upper().startswith("TODO"):
        return False
    return covers_direction(direction, "inbound") and is_any_address(endpoint)


def _cells(line: str) -> list[str]:
    return [cell.strip() for cell in line.strip().strip("|").split("|")]


def _markdown_rows(text: str) -> Iterator[tuple[int, dict[str, str]]]:
    """(line number, row) for each table row under a header with these columns."""
    lines = text.splitlines()
    header: list[str] = []
    for number, line in enumerate(lines, start=1):
        if not line.lstrip().startswith("|"):
            header = []
            continue
        following = lines[number] if number < len(lines) else ""
        if set(following.replace("|", "").strip()) <= set("-: ") and "-" in following:
            header = [cell.lower() for cell in _cells(line)]
            continue
        cells = _cells(line)
        if header and not set("".join(cells)) <= set("-: "):
            yield number, dict(zip(header, cells, strict=False))


def _wizard_starter_rows(path: Path) -> list[tuple[str, dict[str, str]]]:
    """(product type, row) for each starter row in the wizard's tables."""
    text = path.read_text(encoding="utf-8")
    if path.suffix == ".json":
        return [
            (kind, row)
            for kind, tables in json.loads(text)["starter_templates"].items()
            for rows in tables.values()
            for row in rows
        ]
    start = text.index(_SECTION_DATA) + len(_SECTION_DATA)
    data = text[start : text.index("// === SECTION_DATA_END ===", start)]
    return [
        (kind, row)
        for section in json.loads(data.strip().removesuffix(";"))
        for kind, rows in (section.get("starter_templates") or {}).items()
        for row in rows
    ]


def _json_rules(value: Any) -> Iterator[dict[str, Any]]:
    if isinstance(value, dict):
        if isinstance(value.get("direction"), str) and "port_range" in value:
            yield value
        for item in value.values():
            yield from _json_rules(item)
    elif isinstance(value, list):
        for item in value:
            yield from _json_rules(item)


@pytest.mark.parametrize("path", _MARKDOWN, ids=_name)
def test_markdown_inbound_rows_name_their_sources(path):
    open_rows = [
        f"{_name(path)}:{number}: {row['endpoint']!r}"
        for number, row in _markdown_rows(path.read_text(encoding="utf-8"))
        if "direction" in row
        and "endpoint" in row
        and _open_to_any(row["direction"], row["endpoint"])
    ]
    assert open_rows == []


@pytest.mark.parametrize("path", _JSON, ids=_name)
def test_json_inbound_rules_name_their_sources(path):
    document = json.loads(path.read_text(encoding="utf-8"))
    open_rules = [
        f"{_name(path)}: port {rule['port_range']} from {rule.get('remote_endpoint')!r}"
        for rule in _json_rules(document)
        if _open_to_any(rule["direction"], rule.get("remote_endpoint"))
    ]
    assert open_rules == []


@pytest.mark.parametrize("name", _WIZARD)
def test_wizard_starter_rows_name_their_sources(name):
    rows = _wizard_starter_rows(_ROOT / name)
    open_rows = [
        f"{kind}: port {row.get('Port')} from {row.get('Endpoint')!r}"
        for kind, row in rows
        if "Direction" in row and _open_to_any(row["Direction"], row.get("Endpoint"))
    ]

    assert [kind for kind, row in rows if row.get("Direction") == "inbound"]
    assert open_rows == []


def test_the_scan_covers_the_shipped_templates_and_guides():
    names = {_name(path) for path in [*_MARKDOWN, *_JSON]}
    assert {
        "SKILL.md",
        "techfacts-template.md",
        "techfacts-template.json",
        "techfacts-minimal-template.json",
        "docs/WORKFLOW.md",
        "docs/schemas/v1.0/artifact.json",
        "examples/templates/ot-moxa-iot-gateway-intent-only.md",
        "examples/artifacts/moxa-gateway-techfacts.json",
    } <= names


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("| Direction | Endpoint |\n|---|---|\n| inbound | * |\n", ["'*'"]),
        ("| Direction | Endpoint |\n|---|---|\n| Inbound | Any |\n", ["'Any'"]),
        ("| Direction | Endpoint |\n|---|---|\n| both | 0.0.0.0/0 |\n", ["'0.0.0.0/0'"]),
        ("| Direction | Endpoint |\n|---|---|\n| inbound | |\n", ["''"]),
        ("| Direction | Endpoint |\n|---|---|\n| inbound | 10.0.0.0/8 |\n", []),
        ("| Direction | Endpoint |\n|---|---|\n| inbound | TODO: Source IP |\n", []),
        ("| Direction | Endpoint |\n|---|---|\n| outbound | * |\n", []),
    ],
)
def test_the_markdown_scan_finds_an_open_inbound_row(text, expected):
    found = [
        repr(row["endpoint"])
        for _, row in _markdown_rows(text)
        if _open_to_any(row["direction"], row["endpoint"])
    ]
    assert found == expected


def test_the_json_scan_finds_a_rule_without_a_source():
    document = {"rules": [{"direction": "inbound", "port_range": "443"}]}
    assert [rule["port_range"] for rule in _json_rules(document)] == ["443"]
    assert _open_to_any("inbound", None)
