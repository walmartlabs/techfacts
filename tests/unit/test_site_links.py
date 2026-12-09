# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Links between the site's pages name files and places that exist.

Opened from a file, a link to a folder shows the folder's listing in place of
its index.html, so each link names the page it opens. A link to a place on a
page names the id of an element on that page.
"""

import re
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urlsplit

import pytest

_DOCS = Path(__file__).resolve().parents[2] / "docs"
_PAGES = [*sorted(_DOCS.glob("*.html")), _DOCS / "wizard" / "index.html"]


def _addresses(page: Path, tag: str, attribute: str) -> list[str]:
    text = page.read_text(encoding="utf-8")
    pattern = rf"<{tag}\b[^>]*?\b{attribute}=(\"|')(.*?)\1"
    return [address for _, address in re.findall(pattern, text, re.DOTALL | re.IGNORECASE)]


def _links(page: Path) -> dict[str, Path]:
    """Each link on the page to another file of the site, with the path it opens."""
    links = {}
    for href in _addresses(page, "a", "href"):
        parts = urlsplit(href)
        if parts.scheme or parts.netloc or not parts.path:
            continue  # Another site, or a place on the same page
        links[href] = (page.parent / unquote(parts.path)).resolve()
    return links


class _Ids(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.ids: set[str] = set()

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        self.ids.update(value for key in ("id", "name") if (value := attrs.get(key)))


def _ids(page: Path) -> set[str]:
    parser = _Ids()
    parser.feed(page.read_text(encoding="utf-8"))
    return parser.ids


@pytest.mark.parametrize("page", _PAGES, ids=lambda page: str(page.relative_to(_DOCS)))
def test_each_link_between_pages_names_a_file(page):
    links = _links(page)

    assert links
    assert {href: str(path) for href, path in links.items() if not path.is_file()} == {}


@pytest.mark.parametrize("page", _PAGES, ids=lambda page: str(page.relative_to(_DOCS)))
def test_each_link_to_a_place_on_a_page_names_an_element_there(page):
    missing = {}
    for href in _addresses(page, "a", "href"):
        parts = urlsplit(href)
        if parts.scheme or parts.netloc or not parts.fragment:
            continue  # Another site, or the top of a page
        target = (page.parent / unquote(parts.path)).resolve() if parts.path else page
        if target.is_file() and unquote(parts.fragment) not in _ids(target):
            missing[href] = str(target)

    assert missing == {}


@pytest.mark.parametrize("page", _PAGES, ids=lambda page: str(page.relative_to(_DOCS)))
def test_each_image_on_the_page_names_a_file(page):
    images = {
        src: (page.parent / unquote(urlsplit(src).path)).resolve()
        for src in _addresses(page, "img", "src")
        if not (urlsplit(src).scheme or urlsplit(src).netloc)
    }

    assert {src: str(path) for src, path in images.items() if not path.is_file()} == {}
