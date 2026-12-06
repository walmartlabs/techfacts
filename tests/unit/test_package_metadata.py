# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""The package declares its license as an SPDX expression (PEP 639).

setuptools has deprecated a TOML table for project.license and License
classifiers, and stops supporting builds that use them after 2027-02-18.
"""

import tomllib
from pathlib import Path

from packaging.requirements import Requirement

_REPO_ROOT = Path(__file__).resolve().parents[2]


def _pyproject() -> dict:
    return tomllib.loads((_REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))


def test_license_is_an_spdx_expression():
    project = _pyproject()["project"]

    assert project["license"] == "Apache-2.0"
    # The same files the wheel shipped before the change
    assert project["license-files"] == ["LICENSE.txt", "LICENSE-DOCS"]
    assert [c for c in project["classifiers"] if c.startswith("License ::")] == []


def test_builds_require_a_setuptools_that_reads_license_expressions():
    # setuptools 77.0 is the first release that reads a license expression
    release_tools = _REPO_ROOT / ".github" / "release-requirements.in"
    for requires in (
        _pyproject()["build-system"]["requires"],
        release_tools.read_text(encoding="utf-8").splitlines(),
    ):
        setuptools = next(Requirement(line) for line in requires if line.startswith("setuptools"))
        assert not setuptools.specifier.contains("76.1")
        assert setuptools.specifier.contains("77.0")
