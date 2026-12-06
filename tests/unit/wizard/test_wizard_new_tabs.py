# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Tabs the wizard opens get no handle on the wizard's tab.

A tab opened with target="_blank" or window.open() and no "noopener" gets
window.opener and can send the wizard to another address (reverse
tabnabbing). The wizard opens the generated label, which links to pages
the vendor chose.
"""

import re
from html.parser import HTMLParser
from pathlib import Path

import pytest

_WIZARD_HTML = Path(__file__).resolve().parents[3] / "docs" / "wizard" / "index.html"


class _NewTabCollector(HTMLParser):
    """Collects the attributes of every element with target="_blank"."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.new_tabs: list[dict[str, str]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {name: value or "" for name, value in attrs}
        if values.get("target", "").lower() == "_blank":
            self.new_tabs.append({"tag": tag, **values})


@pytest.fixture(scope="module")
def wizard_html() -> str:
    return _WIZARD_HTML.read_text(encoding="utf-8")


def _window_open_calls(html: str) -> list[tuple[str, str]]:
    """Each window.open call as (text before it on its line, its arguments)."""
    calls = []
    for match in re.finditer(r"window\.open\(", html):
        depth, end = 1, match.end()
        while depth:
            depth += {"(": 1, ")": -1}.get(html[end], 0)
            end += 1
        line_start = html.rfind("\n", 0, match.start()) + 1
        calls.append((html[line_start : match.start()], html[match.end() : end - 1]))
    return calls


def test_every_target_blank_element_drops_the_opener(wizard_html: str) -> None:
    collector = _NewTabCollector()
    collector.feed(wizard_html)
    collector.close()

    for element in collector.new_tabs:
        assert set(element.get("rel", "").split()) >= {"noopener", "noreferrer"}, element


def test_window_open_passes_noopener(wizard_html: str) -> None:
    calls = _window_open_calls(wizard_html)

    assert calls, "the wizard opens the generated label with window.open"
    for prefix, arguments in calls:
        assert '"noopener,noreferrer"' in arguments, arguments
        # window.open returns null with noopener, so nothing may use its result
        assert not prefix.strip(), f"{prefix}window.open({arguments})"
