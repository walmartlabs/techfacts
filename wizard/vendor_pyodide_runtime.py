#!/usr/bin/env python3

# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Vendor the same-origin Pyodide runtime the disconnected wizard runs.

The disconnected wizard loads Pyodide only from docs/wizard/pyodide/, next to
the page, and never from a CDN. This script downloads that copy from the CDN
once. Only needs re-running when bumping PYODIDE_VERSION below, not on every
techfacts source change (see wizard/build_techfacts_wheel.py for that).

The script also writes THIRD_PARTY_NOTICES.md and the license texts the
npm package does not ship: MPL-2.0 for Pyodide (copied from the micropip
wheel, another Pyodide project under MPL-2.0) and the CPython license
(copied from the running interpreter, which must match the CPython minor
version Pyodide embeds, or from --cpython-license).

The script checks the npm tarball against the sha512 integrity value in
wizard/package-lock.json and each wheel against the sha256 in the tarball's
pyodide-lock.json. It extracts only regular files and directories inside the
package, and replaces docs/wizard/pyodide only after every check passes.

The Wizard runtime workflow (.github/workflows/wizard-runtime.yml) runs this
script every week and when its inputs change, and fails if the result differs
from the committed copy.

Usage:
    python wizard/vendor_pyodide_runtime.py [--cpython-license PATH]
    python wizard/vendor_pyodide_runtime.py --notices-only [--cpython-license PATH]
"""

import argparse
import base64
import email.parser
import hashlib
import json
import shutil
import subprocess
import sys
import sysconfig
import tarfile
import tempfile
import urllib.request
import zipfile
from email.message import Message
from pathlib import Path, PurePosixPath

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
# Pins the sha512 of the pyodide npm tarball that npm pack fetches
_LOCKFILE = _PROJECT_ROOT / "wizard" / "package-lock.json"

# Exclude files that serve no purpose for the vendored runtime.
# Use an exclude list rather than an allowlist to avoid silently breaking
# the runtime if an allowlist misses something it needs.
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


def _npm_pack(tmp_dir: Path) -> Path:
    """Use npm to fetch the `pyodide` npm tarball for PYODIDE_VERSION into ``tmp_dir``."""
    subprocess.run(
        ["npm", "pack", f"pyodide@{PYODIDE_VERSION}"],
        cwd=tmp_dir,
        check=True,
    )
    tarballs = list(tmp_dir.glob("pyodide-*.tgz"))
    if len(tarballs) != 1:
        print(f"ERROR: expected one npm tarball, found {tarballs}", file=sys.stderr)
        sys.exit(1)
    return tarballs[0]


def _download(url: str) -> bytes:
    """The bytes at ``url``."""
    print(f"Downloading {url}")
    with urllib.request.urlopen(url, timeout=120) as response:
        return bytes(response.read())


def _locked_integrity() -> str:
    """The sha512 integrity value package-lock.json pins for PYODIDE_VERSION."""
    entry = json.loads(_LOCKFILE.read_text(encoding="utf-8"))["packages"]["node_modules/pyodide"]
    if entry["version"] != PYODIDE_VERSION:
        raise SystemExit(
            f"ERROR: {_LOCKFILE.name} pins pyodide {entry['version']}, not {PYODIDE_VERSION}. "
            f"Run npm install pyodide@{PYODIDE_VERSION} in wizard/ first."
        )
    # An integrity value lists one or more space-separated algorithm-base64 hashes
    sha512 = [value for value in str(entry["integrity"]).split() if value.startswith("sha512-")]
    if len(sha512) != 1:
        raise SystemExit(f"ERROR: {_LOCKFILE.name} pins no single sha512 integrity for pyodide")
    return sha512[0]


def _check_tarball(tarball: Path) -> None:
    """Exit unless ``tarball`` matches the integrity value package-lock.json pins."""
    expected = _locked_integrity()
    digest = hashlib.sha512(tarball.read_bytes()).digest()
    actual = "sha512-" + base64.b64encode(digest).decode("ascii")
    if actual != expected:
        raise SystemExit(
            f"ERROR: {tarball.name} does not match {_LOCKFILE.name}: "
            f"expected {expected}, got {actual}"
        )


def _extract(tarball: Path, extract_dir: Path) -> None:
    """Extract ``tarball`` after checking that every member is a regular file or
    directory inside ``extract_dir``."""
    with tarfile.open(tarball) as tf:
        members = tf.getmembers()
        for member in members:
            if not (member.isfile() or member.isdir()):
                raise SystemExit(
                    f"ERROR: {tarball.name} member {member.name} is not a regular file or directory"
                )
            name = PurePosixPath(member.name)
            if name.is_absolute() or ".." in name.parts:
                raise SystemExit(
                    f"ERROR: {tarball.name} member {member.name} is outside the package"
                )
        tf.extractall(extract_dir, members=members, filter="data")


def _npm_pack_core_runtime(tmp_dir: Path) -> Path:
    """Fetch the core Pyodide runtime (JS/WASM/lock file), the same files the
    `pyodide` npm package ships, pinned to PYODIDE_VERSION, and check it against
    package-lock.json before extracting it."""
    tarball = _npm_pack(tmp_dir)
    _check_tarball(tarball)

    extract_dir = tmp_dir / "extracted"
    extract_dir.mkdir()
    _extract(tarball, extract_dir)
    # npm pack wraps contents in a top-level "package/" directory.
    package_dir = extract_dir / "package"
    if not package_dir.is_dir():
        raise SystemExit(f"ERROR: {tarball.name} has no package/ directory")
    return package_dir


def _checked_wheel(wheel_name: str, package_dir: Path) -> bytes:
    """Download ``wheel_name`` and return it if it matches pyodide-lock.json.

    The lock file comes from the npm tarball _npm_pack_core_runtime checked, so
    its digests are as trustworthy as that tarball.
    """
    lock = json.loads((package_dir / "pyodide-lock.json").read_text(encoding="utf-8"))
    locked = {package["file_name"]: package["sha256"] for package in lock["packages"].values()}
    if wheel_name not in locked:
        raise SystemExit(f"ERROR: pyodide-lock.json pins no {wheel_name}")
    data = _download(f"{CDN_BASE}/{wheel_name}")
    actual = hashlib.sha256(data).hexdigest()
    if actual != locked[wheel_name]:
        raise SystemExit(
            f"ERROR: {wheel_name} does not match pyodide-lock.json: "
            f"expected sha256 {locked[wheel_name]}, got {actual}"
        )
    return data


def _replace_dir(staged: Path, target_dir: Path) -> None:
    """Put a copy of ``staged`` in place of ``target_dir``.

    The copy goes next to ``target_dir`` first, so a failed copy leaves
    ``target_dir`` as it was, and the swap is two renames.
    """
    incoming = target_dir.with_name(f".{target_dir.name}.new")
    outgoing = target_dir.with_name(f".{target_dir.name}.old")
    for leftover in (incoming, outgoing):
        if leftover.exists():
            shutil.rmtree(leftover)
    target_dir.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(staged, incoming)
    if target_dir.exists():
        target_dir.rename(outgoing)
    incoming.rename(target_dir)
    if outgoing.exists():
        shutil.rmtree(outgoing)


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
        "The wizard page loads this copy of the Pyodide runtime from its own origin and never",
        "from a CDN. TechFacts redistributes these files without changes.",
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


def vendor(target_dir: Path, cpython_license: Path | None) -> None:
    """Download the runtime and the wheels and put them in ``target_dir``.

    Everything lands in a temporary directory first. ``target_dir`` changes
    only after every download matches its lock file and the notices are written.
    """
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        package_dir = _npm_pack_core_runtime(tmp_dir)
        staged = tmp_dir / "staged"
        staged.mkdir()

        for item in package_dir.iterdir():
            if not _should_vendor(item):
                continue
            dest = staged / item.name
            if item.is_dir():
                shutil.copytree(item, dest)
            else:
                shutil.copy2(item, dest)

        for wheel_name in EXTRA_WHEELS:
            (staged / wheel_name).write_bytes(_checked_wheel(wheel_name, package_dir))

        write_notices(staged, cpython_license)
        _replace_dir(staged, target_dir)
    print(f"Done. Pyodide {PYODIDE_VERSION} is in {target_dir}, ready to commit.")


def main(argv: list[str] | None = None) -> None:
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

    vendor(_TARGET_DIR, args.cpython_license)


if __name__ == "__main__":
    main()
