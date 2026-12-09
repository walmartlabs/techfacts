# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""The site's pages keep words apart and follow the project's writing rules.

A heading that breaks a line with <br> needs a space beside it. Without one, the
heading's text joins the words on each side: "Procurement<br>in the Dark" reads
"Procurementin the Dark" to anything that takes the text instead of the layout.
"""

import html
import re
from html.parser import HTMLParser
from pathlib import Path

import pytest

_DOCS = Path(__file__).resolve().parents[2] / "docs"
_PAGES = [*sorted(_DOCS.glob("*.html")), _DOCS / "wizard" / "index.html"]
_IDS = [str(page.relative_to(_DOCS)) for page in _PAGES]
_HEADINGS = {"h1", "h2", "h3", "h4", "h5", "h6"}

# The vendor and procurement pages keep the wording their reviewers approved.
_EDITED_PAGES = ["index.html", "documentation.html", "schema.html"]


class _Headings(HTMLParser):
    """The text of each heading, with a newline for each <br>."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.headings: list[str] = []
        self._open: str | None = None

    def handle_starttag(self, tag, attrs):
        if tag in _HEADINGS:
            self._open = tag
            self.headings.append("")
        elif tag == "br" and self._open:
            self.headings[-1] += "\n"

    def handle_endtag(self, tag):
        if tag == self._open:
            self._open = None

    def handle_data(self, data):
        if self._open:
            self.headings[-1] += data


@pytest.mark.parametrize("page", _PAGES, ids=_IDS)
def test_a_line_break_in_a_heading_keeps_the_words_apart(page):
    parser = _Headings()
    parser.feed(page.read_text(encoding="utf-8"))

    assert parser.headings
    assert [heading for heading in parser.headings if re.search(r"\S\n\S", heading)] == []


@pytest.mark.parametrize("name", _EDITED_PAGES)
def test_the_page_has_no_em_dashes(name):
    text = html.unescape((_DOCS / name).read_text(encoding="utf-8"))

    assert [number for number, line in enumerate(text.splitlines(), 1) if "—" in line] == []
