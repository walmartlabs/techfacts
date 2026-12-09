# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""The Markdown documents link the documents they send the reader to.

Each link names a file or folder in the repository, and each link to a heading
names a heading that the document has. A sentence that tells the reader to see,
read or open another document links it: GitHub shows a path in backticks as
code, not as a link.

A code block that shows another code block opens with a longer fence. GitHub
ends a block at the first fence like its own, so with equal fences the inner
block's closing fence ends the outer block and the rest of the example renders
as part of the document. Each block ends before the document does: after a
fence that nothing closes, GitHub shows the rest of the document as code.
"""

import posixpath
import re
import subprocess
from pathlib import Path
from typing import NamedTuple
from urllib.parse import unquote, urlsplit

import pytest

_REPO = Path(__file__).resolve().parents[2]
_GITHUB = "https://github.com/walmartlabs/techfacts/"
# Release notes quote the paths of their day, and techfacts.tools.pypi_readme
# writes the PyPI description from README.md.
_RECORDS = {"CHANGELOG.md", "docs/pypi-description.md"}

_FENCE = re.compile(r"\s*(`{3,}|~{3,})(.*)")  # A list item indents its code fences
_INLINE_CODE = re.compile(r"(`+)(?:(?!\1).)+?\1")
_LINK = re.compile(
    r"\[(?:[^\[\]]|\[[^\]]*\])*\]\(\s*<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)"  # [text](address)
    r"|^\s{0,3}\[[^\]]+\]:\s*<?(\S+?)>?\s*$"  # [label]: address
    r"|<a\s[^>]*?href=\"([^\"]+)\""  # <a href="address">
)
# "See `docs/X.md`", "Read `AGENTS.md`", "(reference `X.md`)"
_POINTER_IN_CODE = re.compile(
    r"\b(?:see|read|open|reference|described in|defined in)\b[^`\n]{0,40}?`([^`\s]+\.md)`",
    re.IGNORECASE,
)
# "see SKILL.md"
_POINTER_IN_TEXT = re.compile(r"\b(?:see|read)\s+((?:[\w.-]+/)*[\w-]+\.md)\b", re.IGNORECASE)


def _documents() -> list[str]:
    """The Markdown files git tracks, without test data and the vendored Pyodide runtime."""
    listed = subprocess.run(
        ["git", "ls-files", "*.md"], cwd=_REPO, capture_output=True, text=True, check=True
    ).stdout.splitlines()
    return [
        name
        for name in sorted(listed)
        if not name.startswith(("tests/", "docs/wizard/pyodide/")) and "node_modules/" not in name
    ]


_DOCUMENTS = _documents()


class _Scan(NamedTuple):
    text: list[tuple[int, str]]  # Lines outside code blocks
    code: list[tuple[int, str, str]]  # Lines in code blocks, each with the fence that opened it
    unclosed: int | None  # The line of a fence that nothing closes


def _scan(name: str) -> _Scan:
    """The document's lines, numbered from 1, sorted into text and code.

    As on GitHub, a block ends at a fence of the same character, at least as
    long as the one that opened it, with nothing after it.
    """
    text: list[tuple[int, str]] = []
    code: list[tuple[int, str, str]] = []
    fence = ""
    opened = 0
    for number, line in enumerate((_REPO / name).read_text(encoding="utf-8").splitlines(), 1):
        match = _FENCE.match(line)
        if not fence:
            if match:
                fence, opened = match.group(1), number
            else:
                text.append((number, line))
        elif match and _like(match.group(1), fence) and not match.group(2).strip():
            fence = ""
        else:
            code.append((number, line, fence))
    return _Scan(text, code, opened if fence else None)


def _like(marker: str, fence: str) -> bool:
    """Whether GitHub reads the marker as a fence that can end the fence's block."""
    return marker[0] == fence[0] and len(marker) >= len(fence)


def _lines(name: str) -> list[tuple[int, str]]:
    """The document's lines outside fenced code blocks, numbered from 1."""
    return _scan(name).text


def _addresses(name: str) -> list[tuple[int, str]]:
    """Each link address in the document, outside code."""
    found = []
    for number, line in _lines(name):
        for match in _LINK.finditer(_INLINE_CODE.sub("", line)):
            found.append((number, next(group for group in match.groups() if group)))
    return found


def _anchors(name: str) -> set[str]:
    """The ids GitHub gives the document's headings, and the anchors the document names."""
    anchors: set[str] = set()
    seen: dict[str, int] = {}
    for _, line in _lines(name):
        anchors.update(re.findall(r"<a\s+(?:name|id)=\"([^\"]+)\"", line))
        heading = re.match(r"\s{0,3}#{1,6}\s+(.+?)\s*#*\s*$", line)
        if not heading:
            continue
        text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", heading.group(1))  # A link keeps its text
        slug = re.sub(r"[^\w\- ]", "", re.sub(r"<[^>]+>", "", text).strip().lower())
        slug = slug.replace(" ", "-")
        count = seen.get(slug, 0)
        anchors.add(f"{slug}-{count}" if count else slug)
        seen[slug] = count + 1
    return anchors


def _opens(name: str, address: str) -> tuple[str | None, str]:
    """The repository path and the heading a link opens. The path is None for another site."""
    parts = urlsplit(address)
    if address.startswith(_GITHUB):
        segments = parts.path.split("/")
        if segments[3:4] not in (["blob"], ["tree"]):
            return None, ""  # Issues, releases and the like
        return unquote("/".join(segments[5:])), unquote(parts.fragment)
    if parts.scheme or parts.netloc:
        return None, ""
    if not parts.path:
        return name, unquote(parts.fragment)
    path = posixpath.normpath(posixpath.join(posixpath.dirname(name), unquote(parts.path)))
    return path, unquote(parts.fragment)


@pytest.mark.parametrize("name", _DOCUMENTS)
def test_each_link_names_a_file_in_the_repository(name):
    missing = []
    for number, address in _addresses(name):
        path, _ = _opens(name, address)
        if path is not None and (path.startswith("../") or not (_REPO / path).exists()):
            missing.append(f"line {number}: {address}")

    assert missing == []


@pytest.mark.parametrize("name", _DOCUMENTS)
def test_each_link_to_a_heading_names_a_heading_there(name):
    missing = []
    for number, address in _addresses(name):
        path, heading = _opens(name, address)
        if not (path and heading and path.endswith(".md") and (_REPO / path).is_file()):
            continue
        if heading.lower() not in _anchors(path):
            missing.append(f"line {number}: {address}")

    assert missing == []


@pytest.mark.parametrize("name", [name for name in _DOCUMENTS if name not in _RECORDS])
def test_a_sentence_that_sends_the_reader_to_a_document_links_it(name):
    named = []
    for number, line in _lines(name):
        text = _LINK.sub("", line)  # A path in a link's text is a link
        in_code = _POINTER_IN_CODE.findall(text)
        in_text = _POINTER_IN_TEXT.findall(_INLINE_CODE.sub("", text))
        named.extend(f"line {number}: {path}" for path in in_code + in_text)

    assert named == []


@pytest.mark.parametrize("name", _DOCUMENTS)
def test_a_code_block_that_shows_a_code_block_opens_with_a_longer_fence(name):
    # A fence followed by a language opens a block. Inside a block whose fence
    # it matches, it shows that the author meant to nest one block in another.
    nested = []
    for number, line, fence in _scan(name).code:
        match = _FENCE.match(line)
        if match and _like(match.group(1), fence):
            nested.append(f"line {number}: {line.strip()}")

    assert nested == []


@pytest.mark.parametrize("name", _DOCUMENTS)
def test_each_code_block_ends_before_the_document_does(name):
    unclosed = _scan(name).unclosed

    assert unclosed is None, f"No fence closes the block that line {unclosed} opens"
