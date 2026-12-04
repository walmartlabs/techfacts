# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Where each Markdown template field lands in the JSON template.

md_parser decides the JSON key for every label in a Markdown template.
The wizard and tf-convert ask it here instead of guessing a key from the
label, so JSON they read or write uses the names tf-generate reads.
"""

from __future__ import annotations

from typing import Any

from techfacts.cli.md_parser import parse_markdown_string
from techfacts.cli.template_sections import TemplateSection


def section_markdown(section: TemplateSection, lines: list[str]) -> str:
    """One template section: its heading and the given body lines."""
    return f"## {section.heading}\n\n" + "\n".join(lines) + "\n"


def table_lines(labels: list[str], rows: list[list[str]]) -> list[str]:
    """A pipe table with a header row, a separator row and the given rows."""
    lines = [f"| {' | '.join(labels)} |", f"| {' | '.join('---' for _ in labels)} |"]
    lines += [f"| {' | '.join(cells)} |" for cells in rows]
    return lines


def parse_section(section: TemplateSection, lines: list[str]) -> Any:
    """What tf-generate reads from a section with these body lines.

    Returns the value at the section's json_path: a dict for a field
    section, a list of rows for a table section, or None when md_parser
    finds nothing.
    """
    try:
        node: Any = parse_markdown_string(section_markdown(section, lines))
    except ValueError:  # No parseable sections
        return None
    for part in section.json_path.split("."):
        node = node.get(part) if isinstance(node, dict) else None
    return node


def _leaves(value: object, prefix: str = "") -> list[tuple[str, object]]:
    """(dotted path, value) for each leaf of a parsed template section."""
    if not isinstance(value, dict) or not value:
        return [(prefix, value)]
    found = []
    for key, item in value.items():
        found += _leaves(item, f"{prefix}.{key}" if prefix else key)
    return found


def _parse_answer(section: TemplateSection, label: str, answer: str, column: bool) -> object:
    """What tf-generate reads from one answer given under a section's label."""
    if column:
        labels = [col.label for col in section.table_columns or ()]
        cells = [answer if name == label else "" for name in labels]
        rows = parse_section(section, table_lines(labels, [cells]))
        if not isinstance(rows, list) or len(rows) != 1:
            raise ValueError(f"{section.heading} / {label}: md_parser read no table row")
        return rows[0]
    return parse_section(section, [f"- **{label}:** {answer}"])


def json_field(
    section: TemplateSection,
    label: str,
    field_type: str,
    options: tuple[str, ...] | None,
    column: bool = False,
) -> dict[str, str]:
    """Where tf-generate stores a field and what type it stores there.

    key is a dotted path below the section's json_path. json_type is bool,
    number, list, text or bom_ref (a BOM reference object holding the path).
    """
    leaves = _leaves(_parse_answer(section, label, "a, b", column))
    paths = [path for path, _ in leaves]
    if len(leaves) == 1 and paths[0].startswith("bom_references.") and paths[0].endswith(".path"):
        return {"key": paths[0].removesuffix(".path"), "json_type": "bom_ref"}
    if len(leaves) != 1 or not paths[0]:
        raise ValueError(f"{section.heading} / {label}: md_parser read {leaves!r}")
    key, value = leaves[0]
    if isinstance(value, list):
        json_type = "list"
    elif field_type in ("bool", "number"):
        json_type = field_type
    else:
        json_type = "text"
        answers = [o for o in options or () if o not in ("N/A", "None")]
        if answers:
            sample = _leaves(_parse_answer(section, label, answers[0], column))[0][1]
            if isinstance(sample, int | float) and not isinstance(sample, bool):
                json_type = "number"
    return {"key": key, "json_type": json_type}
