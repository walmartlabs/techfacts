#!/usr/bin/env python3

# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Vendor a same-origin Pyodide runtime for the disconnected wizard's fallback path.

The disconnected wizard tries the public jsdelivr CDN for Pyodide first;
some networks block it even with general internet access, so this
provides a same-origin copy under docs/wizard/pyodide/ as a fallback.
Only needs re-running when bumping PYODIDE_VERSION below, not on every
techfacts source change (see wizard/build_techfacts_wheel.py for that).

The script also writes THIRD_PARTY_NOTICES.md and the license texts the
npm package does not ship: MPL-2.0 for Pyodide (copied from the micropip
wheel, another Pyodide project under MPL-2.0) and the CPython license
(copied from the running interpreter, which must match the CPython minor
version Pyodide embeds, or from --cpython-license).

Usage:
    python wizard/vendor_pyodide_runtime.py [--cpython-license PATH]
    python wizard/vendor_pyodide_runtime.py --notices-only [--cpython-license PATH]
"""

import argparse
import email.parser
import json
import shutil
import subprocess
import sys
import sysconfig
import tarfile
import urllib.request
import zipfile
from email.message import Message
from pathlib import Path

PYODIDE_VERSION = "314.0.6"
CDN_BASE = f"https://cdn.jsdelivr.net/pyodide/v{PYODIDE_VERSION}/full"

# Package wheels generate_artifact() and its dependencies need at runtime.
# See the plan's Global Constraints for why click/pygments are excluded.
EXTRA_WHEELS = [
    "pydantic-2.12.5-py3-none-any.whl",
    "pydantic_core-2.41.5-cp314-cp314-pyemscripten_2026_0_wasm32.whl",
    "annotated_types-0.7.0-py3-none-any.whl",
    "typing_extensions-4.15.0-py3-none-any.whl",
    "typing_inspection-0.4.2-py3-none-any.whl",
    "rich-14.3.3-py3-none-any.whl",
    "micropip-0.11.1-py3-none-any.whl",
]

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
_TARGET_DIR = _PROJECT_ROOT / "docs" / "wizard" / "pyodide"

# Exclude files that serve no purpose for the fallback runtime.
# Use an exclude list rather than an allowlist to avoid silently breaking
# the fallback if an allowlist misses something the runtime actually needs.
_EXCLUDED_NAMES = {"console.html", "console-v2.html"}

NOTICES_NAME = "THIRD_PARTY_NOTICES.md"
MPL_LICENSE_NAME = "LICENSE-MPL-2.0.txt"
CPYTHON_LICENSE_NAME = "LICENSE-CPython.txt"
_NOTICE_FILES = {NOTICES_NAME, MPL_LICENSE_NAME, CPYTHON_LICENSE_NAME}
_MPL_SOURCE_WHEEL = "micropip-0.11.1-py3-none-any.whl"

# Trove classifiers the vendored wheels use, as SPDX identifiers
_CLASSIFIER_LICENSES = {
    "License :: OSI Approved :: MIT License": "MIT",
    "License :: OSI Approved :: Mozilla Public License 2.0 (MPL 2.0)": "MPL-2.0",
}


def _should_vendor(item: Path) -> bool:
    """Return True if the file should be copied to the vendored directory."""
    if item.name in _EXCLUDED_NAMES:
        return False
    if item.suffix in (".map",):
        return False
    if item.name.endswith(".d.ts"):
        return False
    return True


def _npm_pack_core_runtime(tmp_dir: Path) -> Path:
    """Use npm to fetch the core Pyodide runtime (JS/WASM/lock file), the
    same files the `pyodide` npm package ships, pinned to PYODIDE_VERSION."""
    subprocess.run(
        ["npm", "pack", f"pyodide@{PYODIDE_VERSION}"],
        cwd=tmp_dir,
        check=True,
    )
    tarballs = list(tmp_dir.glob("pyodide-*.tgz"))
    if len(tarballs) != 1:
        print(f"ERROR: expected one npm tarball, found {tarballs}", file=sys.stderr)
        sys.exit(1)

    extract_dir = tmp_dir / "extracted"
    extract_dir.mkdir()
    with tarfile.open(tarballs[0]) as tf:
        tf.extractall(extract_dir)
    # npm pack wraps contents in a top-level "package/" directory.
    return extract_dir / "package"


def _runtime_info(target_dir: Path) -> dict[str, str]:
    """The Pyodide version and the CPython and Emscripten versions it embeds."""
    package = json.loads((target_dir / "package.json").read_text(encoding="utf-8"))
    lock = json.loads((target_dir / "pyodide-lock.json").read_text(encoding="utf-8"))
    info = lock["info"]
    return {
        "pyodide": package["version"],
        "pyodide_license": package["license"],
        "python": info["python"],
        "emscripten": info["platform"].removeprefix("emscripten_").replace("_", "."),
    }


def _license_name(wheel: str, meta: Message) -> str:
    """The SPDX license a wheel's METADATA declares."""
    if meta.get("License-Expression"):
        return str(meta["License-Expression"]).strip()
    declared = (meta.get("License") or "").strip()
    if declared and "\n" not in declared and len(declared) <= 40:
        return declared
    for classifier in meta.get_all("Classifier") or []:
        if classifier in _CLASSIFIER_LICENSES:
            return _CLASSIFIER_LICENSES[classifier]
    raise SystemExit(f"ERROR: {wheel} declares no license this script recognizes")


def _wheel_rows(target_dir: Path) -> list[tuple[str, str, str, str]]:
    """Name, version, license and in-wheel license files for each wheel."""
    rows = []
    for wheel in sorted(target_dir.glob("*.whl")):
        with zipfile.ZipFile(wheel) as zf:
            names = zf.namelist()
            meta_name = next(n for n in names if n.endswith(".dist-info/METADATA"))
            meta = email.parser.Parser().parsestr(
                zf.read(meta_name).decode("utf-8"), headersonly=True
            )
        # The wheel's own license, plus those of code it vendors (micropip vendors packaging)
        license_files = [
            n
            for n in names
            if not n.endswith(".py")
            and (
                ".dist-info/licenses/" in n
                or n.rsplit("/", 1)[-1].startswith(("LICENSE", "COPYING"))
            )
        ]
        if not license_files:
            raise SystemExit(f"ERROR: {wheel.name} ships no license file")
        rows.append(
            (
                str(meta["Name"]),
                str(meta["Version"]),
                _license_name(wheel.name, meta),
                ", ".join(f"`{n}`" for n in license_files),
            )
        )
    return rows


def render_notices(target_dir: Path = _TARGET_DIR) -> str:
    """The text of THIRD_PARTY_NOTICES.md for the runtime in ``target_dir``."""
    info = _runtime_info(target_dir)
    runtime_files = sorted(
        item.name
        for item in target_dir.iterdir()
        if item.suffix != ".whl" and item.name not in _NOTICE_FILES
    )
    lines = [
        "# Third-party notices: docs/wizard/pyodide",
        "",
        "The disconnected wizard loads this copy of the Pyodide runtime when it cannot reach the",
        "jsDelivr CDN. TechFacts redistributes these files without changes.",
        "`wizard/vendor_pyodide_runtime.py` writes this file; do not edit it by hand.",
        "",
        f"## Pyodide {info['pyodide']}",
        "",
        f"- Files: {', '.join(f'`{name}`' for name in runtime_files)}",
        f"- License: {info['pyodide_license']}. The text is in `{MPL_LICENSE_NAME}`.",
        "- Source: https://github.com/pyodide/pyodide",
        "",
        f"`pyodide.asm.wasm` and `python_stdlib.zip` contain CPython {info['python']}, compiled",
        f"with Emscripten {info['emscripten']}. For the other libraries Pyodide builds into the",
        "runtime and their licenses, see the Pyodide source for this version.",
        "",
        f"## CPython {info['python']}",
        "",
        f"- License: PSF-2.0. The text is in `{CPYTHON_LICENSE_NAME}`.",
        "- Source: https://github.com/python/cpython",
        "",
        f"## Emscripten {info['emscripten']}",
        "",
        "- License: MIT or University of Illinois/NCSA Open Source License.",
        "- Source: https://github.com/emscripten-core/emscripten",
        "",
        "## Python wheels",
        "",
        "Each wheel carries its own license text. The table names the file inside the wheel.",
        "",
        "| Package | Version | License | License file |",
        "|---|---|---|---|",
    ]
    lines += [f"| {n} | {v} | {lic} | {files} |" for n, v, lic, files in _wheel_rows(target_dir)]
    return "\n".join(lines) + "\n"


def _default_cpython_license(target_dir: Path) -> Path:
    """The running interpreter's LICENSE.txt, if its version matches Pyodide's."""
    wanted = ".".join(_runtime_info(target_dir)["python"].split(".")[:2])
    running = f"{sys.version_info.major}.{sys.version_info.minor}"
    if running != wanted:
        raise SystemExit(
            f"ERROR: Pyodide embeds CPython {wanted}; this is Python {running}. "
            f"Run with Python {wanted} or pass --cpython-license PATH."
        )
    return Path(sysconfig.get_paths()["stdlib"]) / "LICENSE.txt"


def write_notices(target_dir: Path, cpython_license: Path | None) -> None:
    """Write THIRD_PARTY_NOTICES.md and the two license texts into ``target_dir``."""
    source = cpython_license or _default_cpython_license(target_dir)
    if not source.is_file():
        raise SystemExit(f"ERROR: CPython license not found at {source}; pass --cpython-license")
    shutil.copyfile(source, target_dir / CPYTHON_LICENSE_NAME)
    with zipfile.ZipFile(target_dir / _MPL_SOURCE_WHEEL) as zf:
        mpl = zf.read("micropip-0.11.1.dist-info/licenses/LICENSE")
    (target_dir / MPL_LICENSE_NAME).write_bytes(mpl)
    (target_dir / NOTICES_NAME).write_text(
        render_notices(target_dir), encoding="utf-8", newline="\n"
    )
    print(f"Wrote {NOTICES_NAME}, {MPL_LICENSE_NAME} and {CPYTHON_LICENSE_NAME}")


def main(argv: list[str] | None = None) -> None:
    import tempfile

    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--cpython-license", type=Path, help="CPython LICENSE.txt to copy")
    parser.add_argument(
        "--notices-only",
        action="store_true",
        help="rewrite the notices for the runtime already in docs/wizard/pyodide",
    )
    args = parser.parse_args(argv)

    if args.notices_only:
        write_notices(_TARGET_DIR, args.cpython_license)
        return

    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        package_dir = _npm_pack_core_runtime(tmp_dir)

        if _TARGET_DIR.exists():
            shutil.rmtree(_TARGET_DIR)
        _TARGET_DIR.mkdir(parents=True)

        for item in package_dir.iterdir():
            if not _should_vendor(item):
                continue
            dest = _TARGET_DIR / item.name
            if item.is_dir():
                shutil.copytree(item, dest)
            else:
                shutil.copy2(item, dest)
        print(f"Copied core Pyodide {PYODIDE_VERSION} runtime to {_TARGET_DIR}")

        for wheel_name in EXTRA_WHEELS:
            url = f"{CDN_BASE}/{wheel_name}"
            dest = _TARGET_DIR / wheel_name
            print(f"Downloading {url}")
            urllib.request.urlretrieve(url, dest)

        write_notices(_TARGET_DIR, args.cpython_license)
        print(f"Done. {_TARGET_DIR} is ready to commit.")


if __name__ == "__main__":
    main()
