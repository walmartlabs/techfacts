# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Fixtures shared by the CLI tests."""

import os
from collections.abc import Callable
from pathlib import Path

import pytest


def _path_max() -> int:
    try:
        return os.pathconf(".", "PC_PATH_MAX")
    except (AttributeError, ValueError, OSError):
        pytest.skip("this system does not report PATH_MAX")


@pytest.fixture
def too_long_link(monkeypatch) -> Callable[[Path, Path], None]:
    """Point a link at a target through short links whose expanded path exceeds PATH_MAX.

    Builds the long directories with relative chdir calls, because their
    absolute paths are too long to name. Leaves the cwd at the link's
    directory; monkeypatch restores the cwd after the test.
    """
    if os.name != "posix":
        pytest.skip("POSIX symbolic links")
    path_max = _path_max()

    def make(link: Path, target: Path) -> None:
        long_name = "d" * 250
        hops = []
        monkeypatch.chdir(link.parent)
        for i in range(path_max // (len(long_name) + 1) + 2):
            os.mkdir(long_name)
            os.symlink(long_name, f"s{i}")
            hops.append(f"s{i}")
            os.chdir(long_name)
        os.symlink(target, "end")
        os.chdir(link.parent)
        os.symlink("/".join([*hops, "end"]), link.name)

    return make
