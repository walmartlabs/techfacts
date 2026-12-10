# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""examples/OT-SHOWCASE.md quotes the shipped OT artifacts in format 1.0.

Each JSON block in the walkthrough follows a line that names an artifact in
examples/artifacts/, and the block is an excerpt of that artifact: each key is
a field the artifact has at that place, and each value is the one tf-generate
wrote. Each field the text names in backticks is a field or a value of the
published schema. The walkthrough once quoted pre-1.0 fields such as
ingress_rules, with values from templates that no longer ship.
"""

import json
import re
from functools import cache
from pathlib import Path
from typing import Any

import pytest

from techfacts.schema import artifact_json_schema

_EXAMPLES = Path(__file__).resolve().parents[2] / "examples"
_SHOWCASE = _EXAMPLES / "OT-SHOWCASE.md"
_ARTIFACT = re.compile(r"artifacts/([\w-]+-techfacts\.json)")
_JSON_BLOCK = re.compile(r"^```json\n(.*?)^```", re.DOTALL | re.MULTILINE)
# A field name in backticks has an underscore or a dot: `rbac_supported`,
# `security_profiles.connectivity`, `ingress_rules[]`
_FIELD = re.compile(r"`([a-z][A-Za-z0-9]*(?:[_.][A-Za-z0-9]+)+)(?:\[\])?`")


def _within(part: Any, whole: Any) -> bool:
    """Whether part is whole with some keys and list items left out."""
    if isinstance(part, dict):
        return isinstance(whole, dict) and all(
            key in whole and _within(value, whole[key]) for key, value in part.items()
        )
    if isinstance(part, list):
        return isinstance(whole, list) and all(any(_within(p, w) for w in whole) for p in part)
    return part == whole and isinstance(part, bool) == isinstance(whole, bool)


def _found(part: Any, tree: Any) -> bool:
    """Whether part is an excerpt of tree or of a value inside it."""
    if _within(part, tree):
        return True
    children = tree.values() if isinstance(tree, dict) else tree if isinstance(tree, list) else ()
    return any(_found(part, child) for child in children)


def _excerpts() -> list[tuple[str, int, Any]]:
    """(artifact named on the line above, line number, parsed block) for each JSON block."""
    text = _SHOWCASE.read_text(encoding="utf-8")
    found = []
    for match in _JSON_BLOCK.finditer(text):
        before = text[: match.start()]
        lead_in = next((line for line in reversed(before.splitlines()) if line.strip()), "")
        named = _ARTIFACT.findall(lead_in)
        body = match.group(1).strip()
        if not body.startswith(("{", "[")):
            body = "{" + body + "}"  # A block that starts with a key quotes part of an object
        found.append((named[-1] if named else "", before.count("\n") + 2, json.loads(body)))
    return found


@cache
def _schema_names() -> frozenset[str]:
    """Each property name and each string value an enum allows, anywhere in the schema."""
    names: set[str] = set()

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            if isinstance(node.get("properties"), dict):
                names.update(node["properties"])
            if isinstance(node.get("enum"), list):
                names.update(value for value in node["enum"] if isinstance(value, str))
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    walk(artifact_json_schema())
    return frozenset(names)


def test_the_showcase_quotes_the_artifacts():
    assert _excerpts()


@pytest.mark.parametrize(("artifact", "line", "excerpt"), _excerpts())
def test_each_json_block_is_an_excerpt_of_the_artifact_it_follows(artifact, line, excerpt):
    assert artifact, f"OT-SHOWCASE.md:{line}: the line above the block names no artifact"
    data = json.loads((_EXAMPLES / "artifacts" / artifact).read_text(encoding="utf-8"))
    assert _found(excerpt, data), f"OT-SHOWCASE.md:{line} is not an excerpt of {artifact}"


def test_each_field_the_showcase_names_is_in_the_schema():
    names = _schema_names()
    unknown = [
        f"OT-SHOWCASE.md:{number}: {field}"
        for number, line in enumerate(_SHOWCASE.read_text(encoding="utf-8").splitlines(), 1)
        for field in _FIELD.findall(line)
        if not all(part in names for part in field.split("."))
    ]

    assert unknown == []


def test_an_excerpt_leaves_out_keys_and_items_but_keeps_values():
    data = {"a": {"b": [{"c": 1, "d": True}, {"c": 2}], "e": "x"}}

    assert _found({"b": [{"c": 2}]}, data)
    assert _found({"c": 1}, data)
    assert not _found({"b": [{"c": 3}]}, data)
    assert not _found({"d": 1}, data)  # true is not 1
    assert not _found({"a": {"f": "x"}}, data)
