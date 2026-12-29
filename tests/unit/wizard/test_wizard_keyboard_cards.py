# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""The product type cards work from a keyboard.

The cards and the import card are divs with a click handler. Without
makeKeyboardActivatable a keyboard user cannot reach them or choose one.
These tests run that function in Node with a stand-in for a DOM element.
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

# Builds an element that records its attributes, listeners and clicks, runs
# makeKeyboardActivatable on it, then sends each key in INPUT as a keydown.
# Prints the attributes and, for each key, whether the element was clicked
# and whether the default action was prevented.
_HARNESS = r"""
const fs = require("fs");
const vm = require("vm");
const [code, input] = process.argv.slice(2).map((path) => fs.readFileSync(path, "utf8"));
const listeners = {};
const element = {
  attributes: {},
  clicks: 0,
  setAttribute(name, value) { this.attributes[name] = value; },
  addEventListener(type, handler) { listeners[type] = handler; },
  click() { this.clicks += 1; },
};
const context = vm.createContext({ element });
vm.runInContext('"use strict";\n' + code + "\nmakeKeyboardActivatable(element);", context);
const keys = JSON.parse(input);
const presses = keys.map((key) => {
  const before = element.clicks;
  let prevented = false;
  listeners.keydown({ key, preventDefault: () => { prevented = true; } });
  return { key, clicked: element.clicks - before, prevented };
});
process.stdout.write(JSON.stringify({ attributes: element.attributes, presses }));
"""


def _press_keys(tmp_path: Path, keys: list[str]) -> dict:
    html = _WIZARD_HTML.read_text(encoding="utf-8")
    match = re.search(r"^function makeKeyboardActivatable\(.*?^}\n", html, re.MULTILINE | re.DOTALL)
    assert match, f"function makeKeyboardActivatable not found in {_WIZARD_HTML.name}"
    files = {"wizard.js": match.group(0), "input.json": json.dumps(keys), "harness.js": _HARNESS}
    for name, text in files.items():
        (tmp_path / name).write_text(text, encoding="utf-8")
    done = subprocess.run(
        [_NODE, *(str(tmp_path / name) for name in ("harness.js", "wizard.js", "input.json"))],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


def test_an_activatable_element_is_a_button_in_the_tab_order(tmp_path):
    result = _press_keys(tmp_path, [])

    assert result["attributes"] == {"role": "button", "tabindex": "0"}


@pytest.mark.parametrize("key", ["Enter", " "])
def test_enter_and_space_click_the_element_once(tmp_path, key):
    (press,) = _press_keys(tmp_path, [key])["presses"]

    assert press == {"key": key, "clicked": 1, "prevented": True}


@pytest.mark.parametrize("key", ["Tab", "Escape", "a", "ArrowDown"])
def test_other_keys_do_nothing(tmp_path, key):
    (press,) = _press_keys(tmp_path, [key])["presses"]

    assert press == {"key": key, "clicked": 0, "prevented": False}


def test_every_product_type_card_and_the_import_card_use_it():
    html = _WIZARD_HTML.read_text(encoding="utf-8")
    match = re.search(r"^function buildProductTypeCards\(.*?^}\n", html, re.MULTILINE | re.DOTALL)
    assert match, f"function buildProductTypeCards not found in {_WIZARD_HTML.name}"

    body = match.group(0)

    assert "makeKeyboardActivatable(card);" in body
    assert "makeKeyboardActivatable(importCard);" in body
