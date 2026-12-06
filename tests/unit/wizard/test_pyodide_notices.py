# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""The vendored Pyodide runtime ships its license notices."""

import zipfile
from pathlib import Path

from wizard.vendor_pyodide_runtime import (
    CPYTHON_LICENSE_NAME,
    MPL_LICENSE_NAME,
    NOTICES_NAME,
    render_notices,
)

PYODIDE_DIR = Path(__file__).resolve().parents[3] / "docs" / "wizard" / "pyodide"
REGENERATE = "Run: python3.14 wizard/vendor_pyodide_runtime.py --notices-only"


def test_notices_match_the_vendored_files():
    committed = (PYODIDE_DIR / NOTICES_NAME).read_text(encoding="utf-8")

    assert committed == render_notices(PYODIDE_DIR), f"{NOTICES_NAME} is stale. {REGENERATE}"


def test_notices_say_the_page_loads_this_copy_from_its_own_origin():
    # The page has no CDN fallback; see test_pyodide_loads_only_from_the_page_origin
    notices = " ".join(render_notices(PYODIDE_DIR).split())

    assert "from its own origin and never from a CDN" in notices
    assert "cannot reach" not in notices


def test_every_wheel_is_listed():
    notices = (PYODIDE_DIR / NOTICES_NAME).read_text(encoding="utf-8")

    for wheel in PYODIDE_DIR.glob("*.whl"):
        name, version = wheel.name.split("-")[:2]
        assert f"| {version} |" in notices and name.replace("_", "") in notices.replace(
            "_", ""
        ).replace("-", "")


def test_mpl_text_is_the_full_license():
    with zipfile.ZipFile(PYODIDE_DIR / "micropip-0.11.1-py3-none-any.whl") as zf:
        expected = zf.read("micropip-0.11.1.dist-info/licenses/LICENSE")
    text = (PYODIDE_DIR / MPL_LICENSE_NAME).read_bytes()

    assert text == expected
    assert text.startswith(b"Mozilla Public License Version 2.0")


def test_cpython_license_is_present():
    text = (PYODIDE_DIR / CPYTHON_LICENSE_NAME).read_text(encoding="utf-8")

    assert text.startswith("A. HISTORY OF THE SOFTWARE")
    assert "PYTHON SOFTWARE FOUNDATION LICENSE VERSION 2" in text
