# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""The documents name baselines and example files that ship.

A reader copies a command from a document and runs it. tf-generate stops on a
baseline ID that no baseline has and on an input file that is not there, so
each --baseline names a shipped baseline or a plugin one, and each path under
examples/ names a file or folder in the repository. examples/OT-SHOWCASE.md
once passed a baseline that never shipped and read templates that
examples/templates/ did not have.
"""

import re
import subprocess
from functools import cache
from pathlib import Path

from techfacts.baselines.registry import BaselineRegistry

_REPO = Path(__file__).resolve().parents[2]
# Release notes quote the commands and paths of their day
_RECORDS = {"CHANGELOG.md"}
# tf-generate loads a plugin baseline from ~/.techfacts/baselines/, and its ID starts with TF_CUSTOM_
_PLUGIN_PREFIX = "TF_CUSTOM_"
_BASELINE_OPTION = re.compile(r"(?<![\w-])(?:--baseline|-b)[ =]+([A-Z][A-Z0-9_]*)")
# A path under examples/, which may hold a * wildcard: examples/bom/siemens-s7-1500-*.json
_EXAMPLES_PATH = re.compile(r"(?<![\w/.-])examples/[\w./*-]*[\w*-]")


@cache
def _lines() -> tuple[tuple[str, str], ...]:
    """("file:line", text) for each line of the documents and scripts git tracks."""
    listed = subprocess.run(
        ["git", "ls-files", "*.md", "*.html", "*.sh", "*.yml"],
        cwd=_REPO,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.splitlines()
    documents = [
        name
        for name in sorted(listed)
        if name not in _RECORDS
        and not name.startswith(("tests/", "docs/wizard/pyodide/"))
        and "node_modules/" not in name
    ]
    return tuple(
        (f"{name}:{number}", line)
        for name in documents
        for number, line in enumerate((_REPO / name).read_text(encoding="utf-8").splitlines(), 1)
    )


def test_each_baseline_a_document_passes_to_a_command_ships():
    registry = BaselineRegistry(BaselineRegistry.get_bundled_registry_path(), load_plugins=False)
    shipped = set(registry.list_baselines())

    unknown = [
        f"{where}: {baseline}"
        for where, line in _lines()
        for baseline in _BASELINE_OPTION.findall(line)
        if baseline not in shipped and not baseline.startswith(_PLUGIN_PREFIX)
    ]

    assert unknown == []


def test_each_examples_path_a_document_names_is_in_the_repository():
    missing = [
        f"{where}: {path}"
        for where, line in _lines()
        for path in _EXAMPLES_PATH.findall(line)
        if not any(_REPO.glob(path))
    ]

    assert missing == []


def test_the_patterns_find_options_and_paths():
    line = "tf-generate -b TF_CORE_V1 --baseline=TF_LIFECYCLE_V1 --bom-file examples/bom/a-*.json."

    assert _BASELINE_OPTION.findall(line) == ["TF_CORE_V1", "TF_LIFECYCLE_V1"]
    assert _EXAMPLES_PATH.findall(line) == ["examples/bom/a-*.json"]
    assert _EXAMPLES_PATH.findall("see ../examples/x.md and https://x.invalid/examples/y") == []
