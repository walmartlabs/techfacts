#!/usr/bin/env python3

# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Build the techfacts wheel vendored for the disconnected wizard.

First copies docs/wizard/index.html to src/techfacts/cli/commands/wizard.html,
the page tf-wizard serves from the installed package.

Run this whenever src/techfacts/ or docs/wizard/index.html changes, then
commit wizard.html and the wheel under docs/wizard/dist/.
tests/unit/test_offline_wheel_freshness.py and
tests/unit/cli/test_wizard_cmd.py fail if this is forgotten.

Usage:
    python wizard/build_techfacts_wheel.py
"""

import runpy
import shutil
import subprocess
import sys
from pathlib import Path

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
_DIST_DIR = _PROJECT_ROOT / "docs" / "wizard" / "dist"
_VERSION_FILE = _PROJECT_ROOT / "src" / "techfacts" / "version.py"
_WIZARD_PAGE = _PROJECT_ROOT / "docs" / "wizard" / "index.html"
_PACKAGED_PAGE = _PROJECT_ROOT / "src" / "techfacts" / "cli" / "commands" / "wizard.html"


def main() -> None:
    # pyproject.toml reads the package version from this module.
    version = runpy.run_path(str(_VERSION_FILE))["__version__"]

    shutil.copyfile(_WIZARD_PAGE, _PACKAGED_PAGE)
    print(f"Wrote {_PACKAGED_PAGE}")

    build_dir = _PROJECT_ROOT / "build_tmp_wheel"
    if build_dir.exists():
        shutil.rmtree(build_dir)
    build_dir.mkdir()

    try:
        # Without --wheel, build makes an sdist and builds the wheel from it in
        # a clean directory. An in-place wheel build reuses the ignored
        # build/lib and can ship modules that were deleted from src/.
        subprocess.run(
            [sys.executable, "-m", "build", "--outdir", str(build_dir)],
            cwd=_PROJECT_ROOT,
            check=True,
        )
        built = list(build_dir.glob("techfacts-*.whl"))
        if len(built) != 1:
            print(f"ERROR: expected exactly one wheel, found {built}", file=sys.stderr)
            sys.exit(1)

        _DIST_DIR.mkdir(parents=True, exist_ok=True)
        # Remove any stale versioned wheel before copying the new one in.
        for old in _DIST_DIR.glob("techfacts-*.whl"):
            old.unlink()

        target = _DIST_DIR / f"techfacts-{version}-py3-none-any.whl"
        shutil.copyfile(built[0], target)
        print(f"Wrote {target}")
    finally:
        shutil.rmtree(build_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
