# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Opened from a file, the wizard says what Generate Label needs.

Chrome blocks the files the label generator loads on a page opened from a
file. These tests run the page's notice and Generate Label functions in Node
with a stand-in for the browser.
"""

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

_WIZARD_HTML = Path(__file__).resolve().parents[3] / "docs" / "wizard" / "index.html"
_NODE = shutil.which("node")

pytestmark = pytest.mark.skipif(_NODE is None, reason="Node.js is not installed")

_FUNCTIONS = (
    "fileNoticeText",
    "openedFromFile",
    "showFileNotice",
    "labelErrorText",
    "generateArtifactViaPyodideAndShow",
)

# Runs the functions with window.location.protocol set to INPUT.protocol.
# Prints the notice as showFileNotice() leaves it and the alert that Generate
# Label shows when the label generator fails to load, as it does in Chrome on
# a page opened from a file.
_HARNESS = r"""
const fs = require("fs");
const vm = require("vm");
const [code, input] = process.argv.slice(2).map((path) => fs.readFileSync(path, "utf8"));
const text = { textContent: "" };
const notice = { style: { display: "none" }, querySelector: (selector) => (selector === "p" ? text : null) };
const alerts = [];
const context = vm.createContext({
  window: { location: { protocol: JSON.parse(input).protocol } },
  document: { getElementById: (id) => (id === "file-notice" ? notice : null) },
  alert: (message) => alerts.push(message),
  ensurePyodideLoaded: () => Promise.reject(new Error("Failed to fetch dynamically imported module")),
});
vm.runInContext('"use strict";\n' + code, context);
context.showFileNotice();
context.generateArtifactViaPyodideAndShow().then(() => {
  process.stdout.write(JSON.stringify({ display: notice.style.display, notice: text.textContent, alerts }));
});
"""


def _page() -> str:
    return _WIZARD_HTML.read_text(encoding="utf-8")


def _function(html: str, name: str) -> str:
    match = re.search(rf"^(?:async )?function {name}\(.*?^}}\n", html, re.MULTILINE | re.DOTALL)
    assert match, f"function {name} not found in {_WIZARD_HTML.name}"
    return match.group(0)


def _run(tmp_path: Path, protocol: str) -> dict:
    html = _page()
    files = {
        "page.js": "\n".join(_function(html, name) for name in _FUNCTIONS),
        "input.json": json.dumps({"protocol": protocol}),
        "harness.js": _HARNESS,
    }
    for name, text in files.items():
        (tmp_path / name).write_text(text, encoding="utf-8")
    done = subprocess.run(
        [_NODE, *(str(tmp_path / name) for name in ("harness.js", "page.js", "input.json"))],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


def test_opened_from_a_file_the_wizard_says_what_generates_a_label(tmp_path):
    result = _run(tmp_path, "file:")

    assert result["display"] == "flex"
    assert "tf-wizard" in result["notice"]
    assert "python -m http.server --bind 127.0.0.1 --directory docs/wizard" in result["notice"]
    assert result["alerts"] == [
        "Could not generate the label: Failed to fetch dynamically imported module\n\n"
        + result["notice"]
    ]


@pytest.mark.parametrize("protocol", ["http:", "https:"])
def test_served_over_http_the_wizard_shows_no_file_notice(tmp_path, protocol):
    result = _run(tmp_path, protocol)

    assert result["display"] == "none"
    assert result["alerts"] == [
        "Could not generate the label: Failed to fetch dynamically imported module"
    ]


def test_the_page_shows_the_file_notice_once_it_loads():
    html = _page()
    loaded = re.search(
        r'^document\.addEventListener\("DOMContentLoaded", function\(\) \{\n(.*?)^\}\);',
        html,
        re.MULTILINE | re.DOTALL,
    )

    assert loaded, "no DOMContentLoaded handler"
    assert "    showFileNotice();\n" in loaded.group(1)
    assert re.search(r'<div class="resume-banner" id="file-notice" role="status">\s*<p>', html)
