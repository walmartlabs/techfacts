#!/usr/bin/env python3

# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Serialize template section metadata to JSON for the wizard HTML.

Reads ALL_SECTIONS from template_sections.py and outputs a JSON array
suitable for embedding in wizard/index.html.

Usage:
    python wizard/update_section_data.py          # Print JSON to stdout
    python wizard/update_section_data.py --update  # Update the HTML file in-place
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from functools import cache
from pathlib import Path

# Add project root to path so we can import from src/
_PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_PROJECT_ROOT / "src"))

# The wizard imports a Markdown template under every heading, label and
# column header that tf-generate reads, so it takes md_parser's lists
from techfacts.cli.md_parser import (  # noqa: E402
    _COLUMN_ALIASES,
    _KEY_MAP,
    _SECTION_MAP,
    _normalize_column,
    _normalize_key,
)

# The wizard reads and writes JSON templates with each field's key and
# json_type, so its JSON matches what tf-generate makes of its Markdown
from techfacts.cli.template_keys import json_field, parse_section, table_lines  # noqa: E402
from techfacts.cli.template_sections import ALL_SECTIONS, TemplateSection  # noqa: E402

_SECTIONS = {section.heading: section for section in ALL_SECTIONS}


def _field_reading(heading: str, label: str) -> object:
    """What tf-generate reads from one answer under this field label."""
    return parse_section(_SECTIONS[heading], [f"- **{label}:** a, b"])


def _column_reading(heading: str, index: int, header: str) -> object:
    """What tf-generate reads from one cell when column ``index`` has this header."""
    section = _SECTIONS[heading]
    headers = [col.label for col in section.table_columns or ()]
    headers[index] = header
    cells = ["a, b" if i == index else "" for i in range(len(headers))]
    return parse_section(section, table_lines(headers, [cells]))


@cache
def _aliases(heading: str, label: str, column: int | None = None) -> list[str]:
    """The other labels, in lower case, that tf-generate reads like this one.

    ``column`` is the column's position for a table header, None for a field.
    """
    if column is None:
        own = _field_reading(heading, label)
        same = [name for name in _KEY_MAP if _field_reading(heading, name) == own]
    else:
        own = _column_reading(heading, column, label)
        same = [name for name in _COLUMN_ALIASES if _column_reading(heading, column, name) == own]
    return sorted(name for name in same if name != label.lower())


def _heading_aliases(section: TemplateSection) -> list[str]:
    """The other headings, in lower case, that tf-generate reads into this section."""
    own = section.heading.lower()
    return sorted(h for h, path in _SECTION_MAP.items() if path == section.json_path and h != own)


def _serialize_section(section: TemplateSection) -> dict:
    """Convert a TemplateSection dataclass to a JSON-serializable dict."""
    fields = None
    if section.fields is not None:
        fields = []
        for field in section.fields:
            fd: dict = {"label": field.label, "field_type": field.field_type}
            fd.update(json_field(section, field.label, field.field_type, field.options))
            # md_parser's name for the label, so the wizard can match any
            # other label it gives the same name, such as "network_required"
            fd["md_key"] = _normalize_key(field.label)
            if aliases := _aliases(section.heading, field.label):
                fd["aliases"] = aliases
            if field.placeholder:
                fd["placeholder"] = field.placeholder
            if field.required:
                fd["required"] = True
            if field.options is not None:
                fd["options"] = list(field.options)
            if field.default is not None:
                fd["default"] = field.default
            if field.help_text is not None:
                fd["help_text"] = field.help_text
            if field.validation is not None:
                fd["validation"] = field.validation
            if field.min_value is not None:
                fd["min_value"] = field.min_value
            if field.max_value is not None:
                fd["max_value"] = field.max_value
            fields.append(fd)

    table_columns = None
    if section.table_columns is not None:
        table_columns = []
        for index, col in enumerate(section.table_columns):
            cd: dict = {"label": col.label, "col_type": col.col_type}
            cd.update(json_field(section, col.label, col.col_type, col.options, column=True))
            cd["md_key"] = _normalize_column(col.label)
            if aliases := _aliases(section.heading, col.label, index):
                cd["aliases"] = aliases
            if col.options is not None:
                cd["options"] = list(col.options)
            if col.help_text is not None:
                cd["help_text"] = col.help_text
            table_columns.append(cd)

    triggers = [
        {"field": field, "non_compliant_value": value}
        for field, value in section.disclosure_triggers
    ]

    serialized = {
        "heading": section.heading,
        "json_path": section.json_path,
        "helper_text": section.helper_text,
        "applies_to": sorted(pt.value for pt in section.applies_to),
        "fields": fields,
        "table_columns": table_columns,
        "disclosure_triggers": triggers,
    }
    if aliases := _heading_aliases(section):
        serialized["aliases"] = aliases
    return serialized


def serialize_all_sections() -> list[dict]:
    """Serialize ALL_SECTIONS to a list of JSON-serializable dicts."""
    return [_serialize_section(s) for s in ALL_SECTIONS]


def serialize_parser_names() -> dict[str, dict[str, str]]:
    """md_parser's maps from a lower-case label or header to its name.

    The wizard names a label or header it reads from a Markdown template the
    way md_parser does: the map's entry, else the text in snake_case.
    """
    return {"labels": dict(_KEY_MAP), "headers": dict(_COLUMN_ALIASES)}


# Markers in the HTML file where the JSON blocks live.
_JSON_START = "// === SECTION_DATA_START ==="
_JSON_END = "// === SECTION_DATA_END ==="
_NAMES_START = "// === MD_PARSER_NAMES_START ==="
_NAMES_END = "// === MD_PARSER_NAMES_END ==="


def _replace_block(content: str, start: str, end: str, declaration: str) -> str | None:
    """Put ``declaration`` between the ``start`` and ``end`` marker lines.

    Returns None when ``content`` lacks the markers.
    """
    pattern = re.compile(rf"({re.escape(start)}\n).*?(\n\s*{re.escape(end)})", re.DOTALL)
    match = pattern.search(content)
    if not match:
        return None
    new_block = f"{match.group(1)}    {declaration}{match.group(2)}"
    return content[: match.start()] + new_block + content[match.end() :]


def _load_extensions(extensions_path: Path | None = None) -> dict:
    """Load wizard_extensions.json if it exists."""
    if extensions_path is None:
        extensions_path = Path(__file__).resolve().parent / "wizard_extensions.json"
    if not extensions_path.exists():
        return {}
    return json.loads(extensions_path.read_text(encoding="utf-8"))


def merge_extensions(sections: list[dict], extensions: dict) -> list[dict]:
    """Merge wizard-specific extensions into serialized section data.

    Adds starter_templates, row_presets, and procurement_context from
    wizard_extensions.json into the appropriate section dicts.
    """
    starter_templates = extensions.get("starter_templates", {})
    row_presets = extensions.get("row_presets", {})
    procurement_context = extensions.get("procurement_context", {})

    for section in sections:
        heading = section["heading"]

        # Merge starter templates: find all product types that have data for this section
        section_starters = {}
        for product_type, type_data in starter_templates.items():
            if heading in type_data:
                section_starters[product_type] = type_data[heading]
        if section_starters:
            section["starter_templates"] = section_starters

        # Merge row presets
        if heading in row_presets:
            section["row_presets"] = row_presets[heading]

        # Merge procurement context into field definitions
        if section.get("fields"):
            for field in section["fields"]:
                if field["label"] in procurement_context:
                    field["procurement_context"] = procurement_context[field["label"]]

    return sections


def update_html(html_path: Path | None = None) -> None:
    """Replace the section data JSON block in the wizard HTML file."""
    if html_path is None:
        html_path = Path(__file__).resolve().parent.parent / "docs" / "wizard" / "index.html"

    if not html_path.exists():
        print(f"ERROR: {html_path} does not exist.", file=sys.stderr)
        sys.exit(1)

    content = html_path.read_text(encoding="utf-8")
    sections = serialize_all_sections()
    extensions = _load_extensions()
    if extensions:
        sections = merge_extensions(sections, extensions)
    names = json.dumps(serialize_parser_names(), indent=4)

    updated = content
    for start, end, declaration in (
        (_JSON_START, _JSON_END, f"const SECTION_DATA = {json.dumps(sections, indent=4)};"),
        (_NAMES_START, _NAMES_END, f"const MD_PARSER_NAMES = {names};"),
    ):
        replaced = _replace_block(updated, start, end, declaration)
        if replaced is None:
            print(f"ERROR: Could not find {start} / {end} markers in {html_path}.", file=sys.stderr)
            sys.exit(1)
        updated = replaced

    html_path.write_text(updated, encoding="utf-8")
    print(f"Updated section data in {html_path} ({len(sections)} sections).")


def main() -> None:
    parser = argparse.ArgumentParser(description="Serialize section data for wizard HTML.")
    parser.add_argument(
        "--update",
        action="store_true",
        help="Update wizard/index.html in-place.",
    )
    args = parser.parse_args()

    if args.update:
        update_html()
    else:
        sections = serialize_all_sections()
        extensions = _load_extensions()
        if extensions:
            sections = merge_extensions(sections, extensions)
        print(json.dumps(sections, indent=2))


if __name__ == "__main__":
    main()
