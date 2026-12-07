# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""The PyPI project description is README.md with links that work off GitHub.

PyPI shows the long description on pypi.org, where README.md's relative links
and images lead nowhere. pyproject.toml publishes docs/pypi-description.md
instead, which techfacts.tools.pypi_readme writes from README.md.
"""

import re
import tomllib
from pathlib import Path

from techfacts.tools.pypi_readme import DESCRIPTION_PATH, README_PATH, description, rewrite
from techfacts.version import REPO_URL

ROOT = Path(__file__).resolve().parents[2]

_BLOB = f"{REPO_URL}/blob/main"
_RAW = f"{REPO_URL}/raw/main"

# Link and image targets in Markdown and in inline HTML
_TARGETS = re.compile(
    r'\b(?:href|src|srcset)="([^"]*)"|!?\[[^\]]*\]\(([^)\s]+)[^)]*\)|^\[[^\]]+\]:\s*(\S+)',
    re.MULTILINE,
)


def test_the_published_description_matches_the_readme():
    readme = (ROOT / README_PATH).read_text(encoding="utf-8")
    published = (ROOT / DESCRIPTION_PATH).read_text(encoding="utf-8")

    assert published == description(readme), (
        f"{DESCRIPTION_PATH} differs from {README_PATH}. Regenerate it with: "
        "python -m techfacts.tools.pypi_readme"
    )


def test_pyproject_publishes_the_generated_description():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]

    assert project["readme"] == {
        "file": DESCRIPTION_PATH.as_posix(),
        "content-type": "text/markdown",
    }


def test_no_relative_link_or_image_is_left_in_the_description():
    published = (ROOT / DESCRIPTION_PATH).read_text(encoding="utf-8")
    targets = [t for match in _TARGETS.finditer(published) for t in match.groups() if t]

    assert targets
    assert [t for t in targets if not re.match(r"(?:https|mailto):", t)] == []


def test_relative_links_open_the_file_on_the_default_branch():
    assert (
        rewrite("[Quick Start](docs/QUICKSTART.md)") == f"[Quick Start]({_BLOB}/docs/QUICKSTART.md)"
    )
    assert rewrite('<a href="LICENSE.txt">x</a>') == f'<a href="{_BLOB}/LICENSE.txt">x</a>'
    assert rewrite("[CI](./examples/ci/README.md)") == f"[CI]({_BLOB}/examples/ci/README.md)"


def test_relative_images_load_from_the_default_branch():
    assert rewrite('<img src="docs/assets/flow.png" alt="Flow">') == (
        f'<img src="{_RAW}/docs/assets/flow.png" alt="Flow">'
    )
    assert rewrite("![Flow](docs/assets/flow.png)") == f"![Flow]({_RAW}/docs/assets/flow.png)"


def test_in_page_anchors_open_the_readme_on_github():
    assert rewrite('<a href="#quick-start">Quick start</a>') == (
        f'<a href="{REPO_URL}#quick-start">Quick start</a>'
    )
    assert rewrite("[Outputs](#outputs)") == f"[Outputs]({REPO_URL}#outputs)"


def test_reference_definitions_are_rewritten():
    assert rewrite("[guide]: docs/CLI_GUIDE.md") == f"[guide]: {_BLOB}/docs/CLI_GUIDE.md"


def test_the_dark_theme_banner_source_is_dropped():
    """pypi.org has one light theme, so the description keeps only the light banner."""
    readme = (
        "<picture>\n"
        '  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/banner-dark.png">\n'
        '  <img src="docs/assets/banner-light.png" alt="TechFacts">\n'
        "</picture>\n"
    )

    assert rewrite(readme) == (
        "<picture>\n"
        f'  <img src="{_RAW}/docs/assets/banner-light.png" alt="TechFacts">\n'
        "</picture>\n"
    )


def test_absolute_urls_and_code_blocks_are_left_alone():
    readme = (
        '<img src="https://img.shields.io/badge/x-1-0071dc" alt="x">\n'
        "[mail](mailto:security@example.com)\n"
        "```bash\n"
        "[not a link](docs/QUICKSTART.md)\n"
        "```\n"
    )

    assert rewrite(readme) == readme
