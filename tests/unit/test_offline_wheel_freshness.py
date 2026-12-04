# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Confirms the wheel vendored for the offline wizard matches src/techfacts/.

If this fails, someone changed source under src/techfacts/ (code or packaged
data such as registry/core/*.json) without re-running
wizard/build_techfacts_wheel.py, so the disconnected wizard would silently
serve stale logic or stale baseline data.
"""

import subprocess
import sys
import zipfile
from pathlib import Path

from techfacts.version import __version__

_REPO_ROOT = Path(__file__).resolve().parents[2]
_WHEEL_NAME = f"techfacts-{__version__}-py3-none-any.whl"


def _read_wheel_files(wheel_path: Path) -> dict[str, bytes]:
    """Return {path inside wheel: file bytes} for every packaged file,
    skipping *.dist-info metadata (RECORD, WHEEL, METADATA, etc. legitimately
    differ build-to-build and aren't meaningful to diff).

    Covers every file type the wheel bundles, not just .py: package-data
    such as registry/core/*.json (see pyproject.toml's
    [tool.setuptools.package-data]) ships in this wheel too, and drift there
    would silently diverge connected mode (reads from source) from
    disconnected mode (reads from this wheel) with nothing to catch it."""
    contents: dict[str, bytes] = {}
    with zipfile.ZipFile(wheel_path) as zf:
        for name in zf.namelist():
            if ".dist-info/" not in name:
                contents[name] = zf.read(name)
    return contents


def test_wizard_loads_the_vendored_wheel_for_this_version():
    """The wizard page must name the wheel built for the current package version."""
    wizard_html = (_REPO_ROOT / "docs" / "wizard" / "index.html").read_text(encoding="utf-8")
    assert f"./dist/{_WHEEL_NAME}" in wizard_html, (
        f"docs/wizard/index.html does not load ./dist/{_WHEEL_NAME}. Update the "
        "wheel filename after bumping techfacts.version.__version__."
    )


def test_vendored_wheel_holds_only_files_in_source():
    """Every file in the wheel exists under src/.

    A wheel built in place can pick up modules deleted from src/ that are
    still in the ignored build/lib directory.
    """
    committed_wheel = _REPO_ROOT / "docs" / "wizard" / "dist" / _WHEEL_NAME
    stale = [
        name
        for name in _read_wheel_files(committed_wheel)
        if not (_REPO_ROOT / "src" / name).is_file()
    ]
    assert stale == [], (
        f"The vendored wheel holds files that src/ does not: {stale}. Run "
        "`python wizard/build_techfacts_wheel.py` and commit the result."
    )


def test_vendored_wheel_matches_current_source(tmp_path):
    committed_wheel = _REPO_ROOT / "docs" / "wizard" / "dist" / _WHEEL_NAME

    assert committed_wheel.exists(), (
        f"{committed_wheel} not found. Run "
        "`python wizard/build_techfacts_wheel.py` and commit the result."
    )

    # Without --wheel, build makes an sdist and builds the wheel from it in a
    # clean directory, so the ignored build/lib cannot leak deleted modules in.
    subprocess.run(
        [sys.executable, "-m", "build", "--outdir", str(tmp_path)],
        cwd=_REPO_ROOT,
        check=True,
        capture_output=True,
    )
    fresh_wheels = list(tmp_path.glob("techfacts-*.whl"))
    assert len(fresh_wheels) == 1, f"expected exactly one fresh wheel, found {fresh_wheels}"

    committed_contents = _read_wheel_files(committed_wheel)
    fresh_contents = _read_wheel_files(fresh_wheels[0])

    assert committed_contents.keys() == fresh_contents.keys(), (
        "File set differs between the committed wheel and a fresh build. "
        "Run `python wizard/build_techfacts_wheel.py` and commit the result."
    )
    mismatched = [
        name for name in committed_contents if committed_contents[name] != fresh_contents[name]
    ]
    assert not mismatched, (
        f"{len(mismatched)} file(s) differ between the committed wheel and a fresh "
        f"build (first: {mismatched[0]}). Run `python wizard/build_techfacts_wheel.py` "
        "and commit the result."
    )
