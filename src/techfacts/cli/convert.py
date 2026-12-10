# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""tf-convert: Convert vendor templates between Markdown and JSON formats.

Markdown is the default template format. Use this command to convert
existing JSON templates to Markdown, or to export Markdown templates
as JSON for tooling that requires it.
"""

import json
import sys
from functools import cache
from pathlib import Path
from typing import Any

import click
from rich.console import Console

from techfacts.cli.legacy_template import move_vulnerability_disclosure
from techfacts.cli.md_parser import markdown_to_json, parse_markdown_string
from techfacts.cli.options import HomePath
from techfacts.cli.template_keys import json_field, parse_section, table_lines
from techfacts.cli.template_sections import ALL_SECTIONS, TemplateSection
from techfacts.cli.terminal import install_safe_diagnostics, safe_text
from techfacts.validation.file_loaders import is_unfilled, template_profiles

console = Console()

# Top-level template keys other than the profiles
_TOP_LEVEL = frozenset(
    {"product_identity", "vendor_governance", "security_profiles", "disclosures"}
)
_MISSING = object()


@click.command()
@click.argument("input_file", type=HomePath(exists=True))
@click.option(
    "--output",
    "-o",
    type=HomePath(),
    help="Output file path. Defaults to input filename with the target extension.",
)
def main(input_file: str, output: str | None) -> None:
    """Convert a vendor template between Markdown and JSON.

    Detects the input format from the file extension and converts
    to the other format.

    \b
    Examples:
        tf-convert template.md                    # → template.json
        tf-convert template.json                  # → template.md
        tf-convert template.md -o out.json        # explicit output path
    """
    install_safe_diagnostics()
    path = Path(input_file)

    if path.suffix.lower() in (".md", ".markdown"):
        _md_to_json(path, output)
    elif path.suffix.lower() == ".json":
        _json_to_md(path, output)
    else:
        console.print(f"[red]Unknown file extension: {safe_text(path.suffix)}[/red]")
        console.print("[dim]Supported: .md, .markdown, .json[/dim]")
        sys.exit(1)


def _md_to_json(md_path: Path, output: str | None) -> None:
    """Convert Markdown template to JSON."""
    out_path = Path(output) if output else md_path.with_suffix(".json")

    try:
        data = markdown_to_json(md_path, out_path)
    except FileNotFoundError:
        console.print(f"[red]File not found:[/red] {safe_text(str(md_path))}")
        sys.exit(1)
    except ValueError as exc:
        console.print(f"[red]Failed to parse Markdown template:[/red] {safe_text(str(exc))}")
        console.print(
            "[dim]Verify the file contains ## section headings and - **Key:** Value entries.[/dim]"
        )
        sys.exit(1)
    except OSError as exc:
        console.print(f"[red]File I/O error:[/red] {safe_text(str(exc))}")
        sys.exit(1)

    field_count = _count_keys(data)

    console.print(
        f"[green]Converted:[/green] {safe_text(str(md_path))} → {safe_text(str(out_path))}"
    )
    console.print(f"[dim]{field_count} fields parsed[/dim]")


def _json_to_md(json_path: Path, output: str | None) -> None:
    """Convert JSON template to Markdown."""
    out_path = Path(output) if output else json_path.with_suffix(".md")
    shown = safe_text(str(json_path))

    try:
        with open(json_path, encoding="utf-8") as f:
            data = json.load(f)
    except FileNotFoundError:
        console.print(f"[red]File not found:[/red] {shown}")
        sys.exit(1)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        console.print(f"[red]Invalid JSON in {shown}:[/red] {safe_text(str(exc))}")
        console.print(
            f"[dim]Verify the file is valid JSON (try: python3 -m json.tool {shown}).[/dim]"
        )
        sys.exit(1)
    except OSError as exc:
        console.print(f"[red]Cannot read file:[/red] {safe_text(str(exc))}")
        sys.exit(1)
    if not isinstance(data, dict):
        console.print(f"[red]{shown} is not a template:[/red] the top level is not an object")
        sys.exit(1)

    move = move_vulnerability_disclosure(data)
    data = move.template
    if move.moved:
        console.print(
            "[yellow]The removed vulnerability_disclosure section moved into "
            f"Compliance: {', '.join(move.moved)}[/yellow]"
        )
    if move.ignored:
        console.print(
            "[yellow]tf-convert left out these keys of the removed vulnerability_disclosure "
            f"section (no Compliance field matches them): {safe_text(', '.join(move.ignored))}"
            "[/yellow]"
        )
    if move.conflicts:
        console.print(
            "[yellow]The removed vulnerability_disclosure section and Compliance give "
            f"different values for {', '.join(move.conflicts)}. tf-convert kept the "
            "Compliance values.[/yellow]"
        )
    if move.unreadable:
        console.print(
            "[yellow]tf-convert left out the removed vulnerability_disclosure section: "
            "it is not an object of fields.[/yellow]"
        )

    content, left_out = json_to_markdown(data, out_path.name)

    if left_out:
        console.print(
            "[yellow]tf-convert left out these keys: no Markdown section holds them, or "
            f"they are not objects of fields: {safe_text(', '.join(left_out))}[/yellow]"
        )

    try:
        out_path.write_text(content, encoding="utf-8")
    except OSError as exc:
        console.print(f"[red]Cannot write output file:[/red] {safe_text(str(exc))}")
        sys.exit(1)

    console.print(f"[green]Converted:[/green] {shown} → {safe_text(str(out_path))}")
    console.print(f"[dim]{content.count(chr(10))} lines generated[/dim]")


def json_to_markdown(data: dict[str, Any], out_name: str) -> tuple[str, list[str]]:
    """Write a JSON template as a Markdown template tf-generate reads the same way.

    Each section of the default template (template_sections) becomes a
    heading with its key-value list or table. A value that would read back
    differently from Markdown (a nested object, a list of objects, text
    md_parser would turn into a yes/no or a number) and a key with no
    Markdown label go in a ```json block under the same heading, which
    md_parser merges into the section. Blank, TODO and TBD answers are left
    out: they are not answers.

    Returns the Markdown and the keys it left out (no section holds them,
    or they are not objects where the template needs one).
    """
    data = _pruned(data)
    profiles = template_profiles(data)
    left_out: list[str] = []
    if "security_profiles" in data and profiles is data:
        left_out.append("security_profiles")

    product = data.get("product_identity")
    product = product if isinstance(product, dict) else {}
    title = " ".join(str(product.get(key, "")) for key in ("vendor", "product_name")).strip()
    lines = [
        f"# TechFacts Vendor Template: {' '.join(title.split()) or 'Converted'}",
        "",
        "> Converted from JSON. Review and adjust as needed.",
        f"> Run: tf-generate --input {out_name} --all-baselines --no-sign",
        "",
        "---",
        "",
    ]

    for section in ALL_SECTIONS:
        node = _container(data, profiles, section.json_path)
        if node is _MISSING:
            continue
        body = _section_body(section, node, left_out)
        if body:
            lines += [f"## {section.heading}", "", *body, ""]

    lines += _disclosure_lines(data.get("disclosures", _MISSING), left_out)

    profile_names = {
        s.json_path.split(".")[1]
        for s in ALL_SECTIONS
        if s.json_path.startswith("security_profiles.")
    }
    for name in profiles if profiles is not data else ():
        if not name.startswith("_") and name not in profile_names:
            left_out.append(f"security_profiles.{name}")
    for name in data:
        known = name in _TOP_LEVEL or (profiles is data and name in profile_names)
        if not name.startswith("_") and not known:
            left_out.append(name)

    return "\n".join(lines) + "\n", left_out


def _pruned(value: Any) -> Any:
    """The value without blank, TODO and TBD answers or the objects they empty."""
    if isinstance(value, dict):
        kept = {key: _pruned(item) for key, item in value.items()}
        return {key: item for key, item in kept.items() if not _empty(item)}
    if isinstance(value, list):
        return [item for item in (_pruned(v) for v in value) if not _empty(item)]
    return value


def _empty(value: Any) -> bool:
    return is_unfilled(value) or value == [] or value == {}


def _container(data: dict[str, Any], profiles: dict[str, Any], json_path: str) -> Any:
    """The template value at a section's json_path, or _MISSING."""
    parts = json_path.split(".")
    node: Any = data
    if parts[0] == "security_profiles":
        node, parts = profiles, parts[1:]
    for part in parts:
        if not isinstance(node, dict) or part not in node:
            return _MISSING
        node = node[part]
    return node


@cache
def _fields(heading: str) -> tuple[tuple[str, str, str], ...]:
    """(label, key, json_type) for each field of a section, from md_parser."""
    section = _section(heading)
    found = []
    for f in section.fields or ():
        where = json_field(section, f.label, f.field_type, f.options)
        found.append((f.label, where["key"], where["json_type"]))
    return tuple(found)


@cache
def _columns(heading: str) -> tuple[tuple[str, str, str], ...]:
    """(label, key, json_type) for each column of a table section, from md_parser."""
    section = _section(heading)
    found = []
    for c in section.table_columns or ():
        where = json_field(section, c.label, c.col_type, c.options, column=True)
        found.append((c.label, where["key"], where["json_type"]))
    return tuple(found)


def _section(heading: str) -> TemplateSection:
    return next(s for s in ALL_SECTIONS if s.heading == heading)


def _children(section: TemplateSection) -> set[str]:
    """Keys of a section object that other sections write."""
    prefix = section.json_path + "."
    return {
        s.json_path.removeprefix(prefix)
        for s in ALL_SECTIONS
        if s.json_path.startswith(prefix) and "." not in s.json_path.removeprefix(prefix)
    }


def _text(value: Any, json_type: str) -> str | None:
    """The Markdown answer for a JSON value, or None when it has no one-line form."""
    if json_type == "bom_ref" and isinstance(value, dict):
        value = value.get("path")
    if isinstance(value, bool):
        text = "Yes" if value else "No"
    elif isinstance(value, list):
        if any(isinstance(item, dict | list) for item in value):
            return None
        text = ", ".join(str(item) for item in value)
    elif isinstance(value, dict) or value is None:
        return None
    else:
        text = str(value)
    return None if "\n" in text or "\r" in text else text


def _json_block(value: Any) -> list[str]:
    return ["```json", json.dumps(value, indent=2, ensure_ascii=False), "```"]


def _section_body(section: TemplateSection, node: Any, left_out: list[str]) -> list[str]:
    """Markdown lines for one section's template value."""
    if section.table_columns:
        return _table_body(section, node, left_out)
    if not isinstance(node, dict):
        left_out.append(section.json_path)
        return []

    # Fields stored under one top-level key (time_sync_config, bom_references)
    # read back together, so they go to the list or the JSON block together
    groups: dict[str, list[tuple[str, str, str]]] = {}
    for label, key, json_type in _fields(section.heading):
        groups.setdefault(key.split(".")[0], []).append((label, key, json_type))

    body: list[str] = []
    block: dict[str, Any] = {}
    for group, fields in groups.items():
        if group not in node:
            continue
        group_lines: list[str] | None = []
        for label, key, json_type in fields:
            value = _value_at(node, key)
            if value is _MISSING:
                continue
            text = _text(value, json_type)
            if text is None or group_lines is None:
                group_lines = None
                continue
            group_lines.append(f"- **{label}:** {text}")
        if group_lines and parse_section(section, group_lines) == {group: node[group]}:
            body += group_lines
        else:
            block[group] = node[group]

    children = _children(section)
    for key, value in node.items():
        if key not in groups and key not in children:
            block[key] = value
    if block:
        body += _json_block(block)
    return body


def _table_body(section: TemplateSection, node: Any, left_out: list[str]) -> list[str]:
    """A pipe table for a section's rows, or a JSON block when one would not read back."""
    if isinstance(node, dict):
        # kernel_hardening_flags may also be an object of flag names
        return _json_block(node)
    if not isinstance(node, list):
        left_out.append(section.json_path)
        return []
    rows = [row for row in node if isinstance(row, dict)]
    if len(rows) < len(node):
        left_out.append(f"{section.json_path} (rows that are not objects)")
    if not rows:
        return []

    columns = _columns(section.heading)
    keys = {key for _, key, _ in columns}
    cells: list[list[str]] = []
    for row in rows:
        if not set(row) <= keys:
            return _json_block(rows)
        row_cells = []
        for _, key, json_type in columns:
            text = "" if key not in row else _text(row[key], json_type)
            if text is None or "|" in text:
                return _json_block(rows)
            row_cells.append(text)
        cells.append(row_cells)
    lines = table_lines([label for label, _, _ in columns], cells)
    return lines if parse_section(section, lines) == rows else _json_block(rows)


def _value_at(node: dict[str, Any], dotted: str) -> Any:
    value: Any = node
    for part in dotted.split("."):
        if not isinstance(value, dict) or part not in value:
            return _MISSING
        value = value[part]
    return value


def _disclosure_lines(disclosures: Any, left_out: list[str]) -> list[str]:
    """The Disclosures section: one "reason | mitigation" line per field."""
    if disclosures is _MISSING:
        return []
    if not isinstance(disclosures, list):
        left_out.append("disclosures")
        return []
    lines = []
    for item in disclosures:
        if not isinstance(item, dict):
            break
        texts = [item.get(key) for key in ("field", "reason", "mitigation")]
        if not texts[0] or not all(
            t is None or (isinstance(t, str) and "\n" not in t and "\r" not in t) for t in texts
        ):
            break
        field, reason, mitigation = (t or "" for t in texts)
        lines.append(f"- **{field}:** {reason} | {mitigation}")
    else:
        # A missing reason or mitigation reads back as null
        keys = ("field", "reason", "mitigation")
        wanted = [{key: item.get(key) for key in keys} for item in disclosures]
        text = "## Disclosures\n\n" + "\n".join(lines) + "\n"
        if (
            lines
            and all(set(item) <= set(keys) for item in disclosures)
            and parse_markdown_string(text).get("disclosures") == wanted
        ):
            return ["## Disclosures", "", *lines, ""]
    return ["## Disclosures", "", *_json_block(disclosures), ""]


def _count_keys(obj: Any, depth: int = 0) -> int:
    """Count leaf keys in a nested dict."""
    count = 0
    if isinstance(obj, dict):
        for v in obj.values():
            if isinstance(v, (dict, list)):
                count += _count_keys(v, depth + 1)
            else:
                count += 1
    elif isinstance(obj, list):
        for item in obj:
            count += _count_keys(item, depth + 1)
    return count
