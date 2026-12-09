# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""The site quotes the shipped example as it is.

The landing page and the schema page show an excerpt of the example artifact,
and the landing page shows a condensed copy of the label tf-generate rendered
from it. Each quote sits in an element whose data-excerpt-of attribute names
the file it quotes. When someone regenerates the examples, these tests name
the page that went stale.
"""

import json
import re
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

import pytest

_ROOT = Path(__file__).resolve().parents[2]
_DOCS = _ROOT / "docs"
_BLOB = "https://github.com/walmartlabs/techfacts/blob/main/"
_ARTIFACT = "examples/artifacts/gold-standard-techfacts.json"
_LABEL = "examples/labels/gold-standard-label.html"
_CUT = "…"  # ends a string that the excerpt cuts short
_VOID = {
    "area",
    "base",
    "br",
    "col",
    "embed",
    "hr",
    "img",
    "input",
    "link",
    "meta",
    "source",
    "wbr",
}


class _Quotes(HTMLParser):
    """The text nodes inside each element marked data-excerpt-of, with the file it names."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.quotes: list[tuple[str, list[str]]] = []
        self._texts: list[str] | None = None
        self._depth = 0

    def handle_starttag(self, tag, attrs):
        if tag in _VOID:
            return
        if self._texts is not None:
            self._depth += 1
        elif source := dict(attrs).get("data-excerpt-of"):
            self._texts = []
            self._depth = 1
            self.quotes.append((source, self._texts))

    def handle_endtag(self, tag):
        if tag in _VOID or self._texts is None:
            return
        self._depth -= 1
        if not self._depth:
            self._texts = None

    def handle_data(self, data):
        if self._texts is not None:
            self._texts.append(data)


class _Text(HTMLParser):
    """The text of a page outside script and style elements."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self._skip += 1

    def handle_endtag(self, tag):
        if tag in ("script", "style"):
            self._skip -= 1

    def handle_data(self, data):
        if not self._skip:
            self.parts.append(data)


def _quotes(page: Path, suffix: str) -> list[tuple[str, list[str]]]:
    parser = _Quotes()
    parser.feed(page.read_text(encoding="utf-8"))
    return [(source, texts) for source, texts in parser.quotes if source.endswith(suffix)]


def _text(path: Path) -> str:
    parser = _Text()
    parser.feed(path.read_text(encoding="utf-8"))
    return " ".join(" ".join(parser.parts).split())


def _differences(excerpt: Any, source: Any, where: str = "$") -> list[str]:
    """Where an excerpt departs from the file it quotes.

    An excerpt may leave out object members and the tail of a list, and may end a
    string with … to cut it short. Everything it keeps matches the file, in the
    file's order.
    """
    if isinstance(excerpt, dict) and isinstance(source, dict):
        extra = [key for key in excerpt if key not in source]
        if extra:
            return [f"{where}: the file has no {', '.join(extra)}"]
        if list(excerpt) != [key for key in source if key in excerpt]:
            return [f"{where}: the members are in another order than in the file"]
        return [
            difference
            for key, value in excerpt.items()
            for difference in _differences(value, source[key], f"{where}.{key}")
        ]
    if isinstance(excerpt, list) and isinstance(source, list):
        if len(excerpt) > len(source):
            return [f"{where}: {len(excerpt)} items, the file has {len(source)}"]
        return [
            difference
            for index, item in enumerate(excerpt)
            for difference in _differences(item, source[index], f"{where}[{index}]")
        ]
    if isinstance(excerpt, str) and isinstance(source, str) and excerpt.endswith(_CUT):
        kept = excerpt.removesuffix(_CUT)
        if source.startswith(kept) and source != kept:
            return []
        return [f"{where}: {source!r} does not start with {kept!r}"]
    if type(excerpt) is type(source) and excerpt == source:
        return []
    return [f"{where}: {excerpt!r} in the excerpt, {source!r} in the file"]


@pytest.mark.parametrize("name", ["index.html", "schema.html"])
def test_the_json_excerpt_matches_the_example_artifact(name):
    excerpts = _quotes(_DOCS / name, ".json")

    assert [source for source, _ in excerpts] == [_ARTIFACT]
    excerpt = json.loads("".join(excerpts[0][1]))
    artifact = json.loads((_ROOT / _ARTIFACT).read_text(encoding="utf-8"))
    assert _differences(excerpt, artifact) == []


@pytest.mark.parametrize("name", ["index.html", "schema.html"])
def test_the_page_links_the_whole_example_artifact(name):
    assert f'href="{_BLOB}{_ARTIFACT}"' in (_DOCS / name).read_text(encoding="utf-8")


def test_the_landing_page_label_shows_facts_from_the_example_label():
    quotes = _quotes(_DOCS / "index.html", ".html")

    assert [source for source, _ in quotes] == [_LABEL]
    facts = [" ".join(text.split()) for text in quotes[0][1] if re.search(r"\w", text)]
    label = _text(_ROOT / _LABEL)
    assert facts
    assert [fact for fact in facts if fact not in label] == []


def test_a_cut_string_must_start_the_value_in_the_file():
    assert _differences({"a": "abc…"}, {"a": "abcdef"}) == []
    assert _differences({"a": "abd…"}, {"a": "abcdef"}) == [
        "$.a: 'abcdef' does not start with 'abd'"
    ]


def test_an_excerpt_keeps_the_order_and_values_of_the_file():
    source = {"a": 1, "b": [1.0, 2.0], "c": True}

    assert _differences({"a": 1, "c": True}, source) == []
    assert _differences({"b": [1.0]}, source) == []
    assert _differences({"c": True, "a": 1}, source) == [
        "$: the members are in another order than in the file"
    ]
    assert _differences({"a": 2}, source) == ["$.a: 2 in the excerpt, 1 in the file"]
    assert _differences({"c": 1}, source) == ["$.c: 1 in the excerpt, True in the file"]
    assert _differences({"d": 1}, source) == ["$: the file has no d"]
    assert _differences({"b": [1.0, 2.0, 3.0]}, source) == ["$.b: 3 items, the file has 2"]
