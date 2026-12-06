# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""The package declares its license as an SPDX expression (PEP 639).

setuptools has deprecated a TOML table for project.license and License
classifiers, and stops supporting builds that use them after 2027-02-18.

The wheel and sdist ship the full license texts and the NOTICE file.
"""

import hashlib
import tomllib
from pathlib import Path

import pytest
from packaging.requirements import Requirement

_REPO_ROOT = Path(__file__).resolve().parents[2]

# SHA-256 of each license text as its steward publishes it: the Apache License
# 2.0 plain text from the ASF and the CC BY 4.0 legal code from Creative Commons.
_APACHE_2_0_SHA256 = "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30"
_CC_BY_4_0_SHA256 = "9ba9550ad48438d0836ddab3da480b3b69ffa0aac7b7878b5a0039e7ab429411"


def _pyproject() -> dict:
    return tomllib.loads((_REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))


def test_license_is_an_spdx_expression():
    project = _pyproject()["project"]

    assert project["license"] == "Apache-2.0"
    assert project["license-files"] == ["LICENSE.txt", "LICENSE-DOCS", "NOTICE"]
    assert [c for c in project["classifiers"] if c.startswith("License ::")] == []


@pytest.mark.parametrize(
    ("name", "digest"),
    [("LICENSE.txt", _APACHE_2_0_SHA256), ("LICENSE-DOCS", _CC_BY_4_0_SHA256)],
)
def test_license_files_hold_the_full_license_text(name, digest):
    # Apache-2.0 section 4(a) has redistributors give recipients a copy of the
    # License, so the files must hold the text, not a notice that points to it.
    # GitHub also detects a license only from its text.
    text = (_REPO_ROOT / name).read_bytes().replace(b"\r\n", b"\n")

    assert hashlib.sha256(text).hexdigest() == digest


def test_notice_names_the_copyright_holder():
    notice = (_REPO_ROOT / "NOTICE").read_text(encoding="utf-8").splitlines()

    assert "Copyright (c) 2026-present, Walmart Inc." in notice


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
