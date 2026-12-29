# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""The SBOM intake guide shows the example files it links to, unchanged."""

import html
import json
import re
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[2]
_PAGE = (_ROOT / "docs" / "bom-intake.html").read_text(encoding="utf-8")


def _example_after(heading: str) -> dict:
    """The JSON in the first code block after an h3 heading of the page."""
    section = _PAGE.split(f"<h3>{heading}</h3>", 1)[1]
    block = re.search(r"<pre><code>(.*?)</code></pre>", section, re.DOTALL)
    assert block, f"no code block after {heading}"
    return json.loads(html.unescape(block.group(1)))


@pytest.mark.parametrize(
    ("heading", "fixture"),
    [
        ("CycloneDX 1.5", "minimal-cyclonedx-sbom.json"),
        ("SPDX 2.3", "minimal-spdx-sbom.json"),
    ],
)
def test_the_page_shows_the_fixture_file(heading, fixture):
    fixture_path = _ROOT / "examples" / "bom" / fixture

    assert _example_after(heading) == json.loads(fixture_path.read_text(encoding="utf-8"))


def test_every_contents_link_names_a_section_of_the_page():
    links = re.findall(r'<a href="#([\w-]+)" class="sidebar-link', _PAGE)
    sections = set(re.findall(r'<section id="([\w-]+)"', _PAGE))

    assert links
    assert set(links) <= sections
