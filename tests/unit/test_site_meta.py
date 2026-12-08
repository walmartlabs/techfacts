# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Each page of the site gives link previews a title, a description, an image and an icon.

Slack, Teams, LinkedIn and iMessage read the Open Graph tags of a shared link. They
fetch og:image by its absolute address, and most of them skip an SVG icon.
"""

import re
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin, urlsplit

import pytest

_DOCS = Path(__file__).resolve().parents[2] / "docs"
_SITE = "https://walmartlabs.github.io/techfacts/"
_PAGES = [*sorted(_DOCS.glob("*.html")), _DOCS / "wizard" / "index.html"]
_IMAGE = _SITE + "assets/social-preview.png"


class _Head(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.meta: dict[str, str] = {}
        self.links: list[dict[str, str]] = []
        self.title = ""
        self._in_title = False

    def handle_starttag(self, tag, attrs):
        attrs = {k: v or "" for k, v in attrs}
        if tag == "meta":
            key = attrs.get("property") or attrs.get("name")
            if key:
                self.meta[key] = attrs.get("content", "")
        elif tag == "link":
            self.links.append(attrs)
        elif tag == "title":
            self._in_title = True

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False

    def handle_data(self, data):
        if self._in_title:
            self.title += data


def _head(page: Path) -> _Head:
    text = page.read_text(encoding="utf-8")
    parser = _Head()
    parser.feed(text[: text.index("</head>")])
    return parser


def _url(page: Path) -> str:
    path = page.relative_to(_DOCS).as_posix()
    return _SITE + ("" if path == "index.html" else re.sub(r"index\.html$", "", path))


def _local(page: Path, href: str) -> Path:
    """The file in docs/ that an icon link opens on the published site."""
    address = urljoin(_url(page), href)
    assert address.startswith(_SITE), address
    return _DOCS / urlsplit(address).path.removeprefix(urlsplit(_SITE).path)


_IDS = [str(page.relative_to(_DOCS)) for page in _PAGES]


@pytest.mark.parametrize("page", _PAGES, ids=_IDS)
def test_a_link_preview_shows_the_page_title_and_description(page):
    head = _head(page)

    assert head.meta.get("og:title") == head.title.strip()
    assert head.meta.get("og:description")
    assert head.meta.get("description") == head.meta["og:description"]
    assert head.meta.get("og:site_name") == "TechFacts"
    assert head.meta.get("og:type") == "website"
    assert head.meta.get("og:url") == _url(page)


@pytest.mark.parametrize("page", _PAGES, ids=_IDS)
def test_a_link_preview_shows_the_social_preview_image(page):
    head = _head(page)

    assert head.meta.get("og:image") == _IMAGE
    assert (_DOCS / "assets" / "social-preview.png").is_file()
    assert head.meta.get("og:image:width") == "1280"
    assert head.meta.get("og:image:height") == "640"
    assert head.meta.get("og:image:alt")
    assert head.meta.get("twitter:card") == "summary_large_image"
    assert head.meta.get("twitter:image") == _IMAGE


@pytest.mark.parametrize("page", _PAGES, ids=_IDS)
def test_the_page_names_png_icons_that_exist(page):
    icons = {
        (link.get("rel", ""), link.get("type", ""), link.get("sizes", "")): link["href"]
        for link in _head(page).links
        if "icon" in link.get("rel", "")
    }

    png = icons.get(("icon", "image/png", "32x32"))
    touch = icons.get(("apple-touch-icon", "", "180x180"))
    assert png and _local(page, png).is_file(), icons
    assert touch and _local(page, touch).is_file(), icons
