# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Bundled baseline files are plain JSON that any parser reads."""

import json
from pathlib import Path

import pytest

from techfacts.baselines import BaselineRegistry
from techfacts.exceptions import BaselineError

_CORE = Path(BaselineRegistry.get_bundled_registry_path())
_BASELINE_FILES = sorted(_CORE.glob("*.json"))


def test_registry_ships_eight_baseline_files():
    assert len(_BASELINE_FILES) == 8


@pytest.mark.parametrize("path", _BASELINE_FILES, ids=lambda p: p.name)
def test_bundled_baseline_is_strict_json(path):
    """A standard JSON parser reads the file, with no comment stripping."""
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["controls"]


@pytest.mark.parametrize("path", _BASELINE_FILES, ids=lambda p: p.name)
def test_bundled_baseline_maintainer(path):
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["maintainer"] == "Walmart Inc."


def test_registry_rejects_a_baseline_with_comments(tmp_path):
    baseline = {
        "id": "TEST_V1",
        "name": "Test",
        "version": "1.0.0",
        "description": "Test",
        "maintainer": "Test",
        "controls": {"TEST-001": {"title": "t", "description": "d", "severity": "LOW"}},
    }
    text = json.dumps(baseline, indent=2).replace(
        '"controls": {', '"controls": {\n    // --- SECTION ---', 1
    )
    (tmp_path / "test-v1.json").write_text(text, encoding="utf-8")

    with pytest.raises(BaselineError, match="Invalid JSON"):
        BaselineRegistry(tmp_path)
