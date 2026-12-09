# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""The README, SKILL.md and the docs say what tf-init creates.

Plain tf-init sets up keys, a bom/ folder and example artifacts. tf-init
--minimal sets up the same keys and bom/ folder with a starter template in
place of the examples, so the README's first artifact needs only that one
command: its later commands read the template, write into bom/ and sign with
the workspace key. tf-init --type writes a template and nothing else. The
Documentation page draws the workspace as a tree; the tree test runs tf-init
in an empty folder, answers yes to the RSA-4096 prompt so that each file in
the tree appears, and compares the folder with the tree. A line that sums up
plain tf-init, such as its row in the README's command table, promises a
starter template only next to --minimal or --type.
"""

import html
import re
import shlex
from pathlib import Path

from click.testing import CliRunner

from techfacts.cli.init import main

_ROOT = Path(__file__).resolve().parents[2]
_PAGE = _ROOT / "docs" / "documentation.html"
_README = _ROOT / "README.md"
# Plain tf-init, with no option after it, in Markdown or HTML inline code
_PLAIN_TF_INIT = re.compile(r"`tf-init`|<code>tf-init</code>")
# The Documentation page names tf-init on the line above a summary of it: in a command card
# and in the heading of the tf-init section
_NAMED_ABOVE = re.compile(r'<div class="cmd-name">tf-init</div>|<h2>tf-init</h2>')
_STARTER_TEMPLATE = re.compile(r"starter (?:vendor )?template", re.IGNORECASE)


def _documented_tree() -> set[str]:
    """The paths in the tree under the "What it creates" heading."""
    section = _PAGE.read_text(encoding="utf-8").split("<h3>What it creates</h3>", 1)[1]
    match = re.search(r"<pre>(.*?)</pre>", section, re.DOTALL)
    assert match, "No tree under the What it creates heading"
    paths: set[str] = set()
    folders: list[str] = []
    for line in html.unescape(re.sub(r"<[^>]+>", "", match.group(1))).splitlines():
        entry = re.match(r"((?:│   | {4})*)(├── |└── )?(\S+)", re.sub(r"\s+#.*", "", line))
        if not entry:
            continue
        depth = len(entry.group(1)) // 4 + (1 if entry.group(2) else 0)
        del folders[depth:]
        path = "".join(folders) + entry.group(3)
        paths.add(path)
        if path.endswith("/"):
            folders.append(entry.group(3))
    return paths


def _first_artifact_init_commands() -> list[list[str]]:
    """The tf-init commands in the first code block of the README's "Your first artifact"."""
    section = _README.read_text(encoding="utf-8").split("### Your first artifact", 1)[1]
    block = section.split("```bash", 1)[1].split("```", 1)[0]
    return [
        shlex.split(line, comments=True)[1:]
        for line in block.splitlines()
        if line.startswith("tf-init")
    ]


def test_the_tree_lists_each_file_tf_init_creates(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    result = CliRunner().invoke(main, [], input="y\n")

    assert result.exit_code == 0, result.output
    created = {
        path.relative_to(tmp_path).as_posix() + ("/" if path.is_dir() else "")
        for path in tmp_path.rglob("*")
    }
    assert _documented_tree() == created


def test_the_readme_first_artifact_starts_with_the_files_its_later_commands_read(
    tmp_path, monkeypatch
):
    monkeypatch.chdir(tmp_path)

    for arguments in _first_artifact_init_commands():
        result = CliRunner().invoke(main, arguments, input="\n")  # Enter skips RSA-4096
        assert result.exit_code == 0, result.output

    needed = [
        "techfacts-template.md",  # tf-validate-template, tf-generate --input
        "bom",  # syft ... > bom/product-sbom.json
        ".techfacts/keys/ed25519-private.pem",  # Sign a release: tf-generate --key-file
        ".techfacts/keys/ed25519-public.pem",  # Sign a release: tf-verify --public-key
    ]
    assert [path for path in needed if not (tmp_path / path).exists()] == []


def test_the_readme_first_artifact_sets_up_the_workspace_with_one_command():
    assert _first_artifact_init_commands() == [["--minimal"]]


def test_no_summary_of_plain_tf_init_promises_a_starter_template():
    docs = _ROOT / "docs"
    pages = [_README, _ROOT / "SKILL.md", *sorted(docs.glob("*.md")), *sorted(docs.glob("*.html"))]
    promises = []
    for page in pages:
        lines = page.read_text(encoding="utf-8").splitlines()
        for number, line in enumerate(lines, 1):
            above = number > 1 and _NAMED_ABOVE.search(lines[number - 2])
            if not (_PLAIN_TF_INIT.search(line) or above):
                continue
            if _STARTER_TEMPLATE.search(line) and not re.search(r"--minimal|--type", line):
                promises.append(f"{page.relative_to(_ROOT)}:{number}")

    assert promises == []
