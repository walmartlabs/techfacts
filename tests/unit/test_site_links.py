# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Links between the site's pages name files.

Opened from a file, a link to a folder shows the folder's listing in place of
its index.html, so each link names the page it opens.
"""

import re
from pathlib import Path
from urllib.parse import unquote, urlsplit

import pytest

_DOCS = Path(__file__).resolve().parents[2] / "docs"
_PAGES = [*sorted(_DOCS.glob("*.html")), _DOCS / "wizard" / "index.html"]


def _links(page: Path) -> dict[str, Path]:
    """Each link on the page to another file of the site, with the path it opens."""
    text = page.read_text(encoding="utf-8")
    links = {}
    for _, href in re.findall(r"<a\b[^>]*?\bhref=(\"|')(.*?)\1", text, re.DOTALL | re.IGNORECASE):
        parts = urlsplit(href)
        if parts.scheme or parts.netloc or not parts.path:
            continue  # Another site, or a place on the same page
        links[href] = (page.parent / unquote(parts.path)).resolve()
    return links


@pytest.mark.parametrize("page", _PAGES, ids=lambda page: str(page.relative_to(_DOCS)))
def test_each_link_between_pages_names_a_file(page):
    links = _links(page)

    assert links
    assert {href: str(path) for href, path in links.items() if not path.is_file()} == {}
