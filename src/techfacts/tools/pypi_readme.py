# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Write the PyPI project description from README.md.

pypi.org shows the long description without the repository around it, so the
relative links and images in README.md lead nowhere there. This tool writes
docs/pypi-description.md, the readme pyproject.toml publishes, from README.md:

- relative links open the file on the default branch on GitHub
- relative images load from the default branch on GitHub
- in-page anchors open the README on GitHub
- the dark-theme image sources go, so pypi.org's white page shows the light
  images

Fenced code blocks pass through unchanged.

Usage::

    python -m techfacts.tools.pypi_readme

tests/unit/test_pypi_readme.py fails when docs/pypi-description.md differs
from the tool's output.
"""

import re
from pathlib import Path

from techfacts.version import REPO_URL

README_PATH = Path("README.md")
DESCRIPTION_PATH = Path("docs") / "pypi-description.md"

_BRANCH = "main"
_HEADER = (
    "<!-- python -m techfacts.tools.pypi_readme writes this file from README.md "
    "for pypi.org. Edit README.md instead. -->\n\n"
)

_HTML_URL = re.compile(r'\b(href|src|srcset)="([^"]*)"')
_MD_LINK = re.compile(r'(!?)\[([^\]]*)\]\(([^)\s]+)((?:\s+"[^"]*")?)\)')
_MD_REFERENCE = re.compile(r"^(\s*\[[^\]]+\]:\s*)(\S+)", re.MULTILINE)
_DARK_SOURCE = re.compile(r"\n[ \t]*<source\b[^>]*prefers-color-scheme:\s*dark[^>]*>")
_FENCE = re.compile(r"^\s*(```|~~~)")
_HAS_SCHEME = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:|^//")


def _absolute(target: str, *, image: bool) -> str:
    """Return a URL for ``target`` that works on pypi.org."""
    if target.startswith("#"):
        return f"{REPO_URL}{target}"
    if not target or _HAS_SCHEME.match(target):
        return target
    path = target.removeprefix("./").lstrip("/")
    return f"{REPO_URL}/{'raw' if image else 'blob'}/{_BRANCH}/{path}"


def _rewrite_html(match: re.Match[str]) -> str:
    attribute, value = match.groups()
    if attribute == "srcset":
        candidates = [part.strip().split(maxsplit=1) for part in value.split(",")]
        value = ", ".join(
            " ".join([_absolute(words[0], image=True), *words[1:]]) for words in candidates if words
        )
    else:
        value = _absolute(value, image=attribute == "src")
    return f'{attribute}="{value}"'


def _rewrite_markdown(match: re.Match[str]) -> str:
    bang, text, target, title = match.groups()
    return f"{bang}[{text}]({_absolute(target, image=bool(bang))}{title})"


def _rewrite_prose(text: str) -> str:
    text = _DARK_SOURCE.sub("", text)
    text = _HTML_URL.sub(_rewrite_html, text)
    text = _MD_LINK.sub(_rewrite_markdown, text)
    return _MD_REFERENCE.sub(lambda m: m.group(1) + _absolute(m.group(2), image=False), text)


def rewrite(markdown: str) -> str:
    """Point the links and images in ``markdown`` at GitHub, outside code blocks."""
    out: list[str] = []
    prose: list[str] = []
    fence: str | None = None
    for line in markdown.splitlines(keepends=True):
        opener = _FENCE.match(line)
        if fence is None and opener:
            out.append(_rewrite_prose("".join(prose)))
            prose = []
            fence = opener.group(1)
            out.append(line)
        elif fence is not None:
            out.append(line)
            if line.strip().startswith(fence):
                fence = None
        else:
            prose.append(line)
    out.append(_rewrite_prose("".join(prose)))
    return "".join(out)


def description(readme: str) -> str:
    """Return the PyPI description for the README text ``readme``."""
    return _HEADER + rewrite(readme)


def main() -> None:
    """Write docs/pypi-description.md from README.md in the current directory."""
    DESCRIPTION_PATH.write_text(
        description(README_PATH.read_text(encoding="utf-8")), encoding="utf-8"
    )
    print(f"Wrote {DESCRIPTION_PATH}")


if __name__ == "__main__":
    main()
