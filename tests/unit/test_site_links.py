# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Links between the site's pages name files and places that exist.

Opened from a file, a link to a folder shows the folder's listing in place of
its index.html, so each link names the page it opens. A link to a place on a
page names the id of an element on that page.

A page that names a file in the repository, such as docs/CONTROL_AUDIT.md,
links the name to that file on GitHub, and each link into the repository names
a file or folder that main holds.
"""

import re
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urlsplit

import pytest

_REPO = Path(__file__).resolve().parents[2]
_DOCS = _REPO / "docs"
_PAGES = [*sorted(_DOCS.glob("*.html")), _DOCS / "wizard" / "index.html"]
_GITHUB = "https://github.com/walmartlabs/techfacts/"
# A path in the repository, starting at one of its top-level folders.
_REPO_PATH = re.compile(r"(?<![\w./-])((?:\.github|docs|examples|src|tests|wizard)/[\w./-]*[\w/])")
# Elements without an end tag
_VOID = set("area base br col embed hr img input link meta source wbr".split())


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


class _NamedPaths(HTMLParser):
    """Each repository path in the page's text, with the address of the link around it.

    The text of pre elements is left out: a code block shows commands and the
    files they read, not documents to open.
    """

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.paths: list[tuple[str, str | None]] = []
        self._open: list[tuple[str, str | None]] = []

    def handle_starttag(self, tag, attrs):
        if tag not in _VOID:
            self._open.append((tag, dict(attrs).get("href")))

    def handle_endtag(self, tag):
        for index in range(len(self._open) - 1, -1, -1):
            if self._open[index][0] == tag:
                del self._open[index:]
                break

    def handle_data(self, data):
        if {tag for tag, _ in self._open} & {"pre", "script", "style", "title"}:
            return
        href = next((href for tag, href in reversed(self._open) if tag == "a"), None)
        self.paths.extend((path, href) for path in _REPO_PATH.findall(data))


def _named_paths(page: Path) -> list[tuple[str, str | None]]:
    parser = _NamedPaths()
    parser.feed(page.read_text(encoding="utf-8"))
    return parser.paths


def _opens(href: str | None, path: str) -> bool:
    """Whether the link opens the repository path on GitHub."""
    target = (href or "").split("#")[0].rstrip("/")
    path = path.rstrip("/")
    return target in (f"{_GITHUB}blob/main/{path}", f"{_GITHUB}tree/main/{path}")


@pytest.mark.parametrize("page", _PAGES, ids=lambda page: str(page.relative_to(_DOCS)))
def test_each_repository_path_the_text_names_links_to_that_path(page):
    unlinked = [path for path, href in _named_paths(page) if not _opens(href, path)]

    assert unlinked == []


@pytest.mark.parametrize("page", _PAGES, ids=lambda page: str(page.relative_to(_DOCS)))
def test_each_link_into_the_repository_names_a_file_on_main(page):
    missing = {}
    for href in _addresses(page, "a", "href"):
        segments = urlsplit(href).path.split("/")
        if not href.startswith(_GITHUB) or segments[3:4] not in (["blob"], ["tree"]):
            continue  # Another site, or the repository's issues, releases and the like
        path = unquote("/".join(segments[5:]))
        if segments[4] != "main" or not (_REPO / path).exists():
            missing[href] = path

    assert missing == {}


@pytest.mark.parametrize("page", _PAGES, ids=lambda page: str(page.relative_to(_DOCS)))
def test_each_image_on_the_page_names_a_file(page):
    images = {
        src: (page.parent / unquote(urlsplit(src).path)).resolve()
        for src in _addresses(page, "img", "src")
        if not (urlsplit(src).scheme or urlsplit(src).netloc)
    }

    assert {src: str(path) for src, path in images.items() if not path.is_file()} == {}
