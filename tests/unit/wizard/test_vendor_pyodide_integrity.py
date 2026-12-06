# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""The vendoring script checks every download before it replaces the runtime.

wizard/package-lock.json pins the sha512 of the pyodide npm tarball, and the
pyodide-lock.json inside that tarball pins the sha256 of each wheel. The script
refuses a download that does not match, refuses tarball members that are not
plain files or directories inside the extraction directory, and leaves the
vendored runtime as it was until every check passes.
"""

import base64
import hashlib
import io
import json
import tarfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

import pytest

import wizard.vendor_pyodide_runtime as vendor

_REPO = Path(__file__).resolve().parents[3]


def _wheel(name: str) -> bytes:
    """A wheel with the metadata and license file the notices need."""
    dist_info = "-".join(name.split("-")[:2]) + ".dist-info"
    project, version = name.split("-")[:2]
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        zf.writestr(
            f"{dist_info}/METADATA",
            f"Metadata-Version: 2.4\nName: {project}\nVersion: {version}\n"
            "License-Expression: MIT\n\n",
        )
        zf.writestr(f"{dist_info}/licenses/LICENSE", f"License text for {name}\n")
    return buffer.getvalue()


def _tarball(members: list[tarfile.TarInfo], files: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tf:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
        for info in members:
            tf.addfile(info)
    return buffer.getvalue()


def _integrity(data: bytes) -> str:
    return "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode("ascii")


@dataclass
class Runtime:
    """What the fake npm registry and CDN serve, and what the lock files pin."""

    lockfile: Path
    files: dict[str, bytes]
    wheels: dict[str, bytes] = field(default_factory=dict)
    tarball: bytes = b""

    def pin(self, tarball: bytes) -> None:
        """Serve ``tarball`` and pin its digest in package-lock.json."""
        self.tarball = tarball
        lock = {
            "lockfileVersion": 3,
            "packages": {
                "node_modules/pyodide": {
                    "version": vendor.PYODIDE_VERSION,
                    "integrity": _integrity(tarball),
                }
            },
        }
        self.lockfile.write_text(json.dumps(lock), encoding="utf-8")


@pytest.fixture
def runtime(tmp_path, monkeypatch) -> Runtime:
    wheels = {name: _wheel(name) for name in vendor.EXTRA_WHEELS}
    pyodide_lock = {
        "info": {"python": "3.14.2", "platform": "emscripten_5_0_3"},
        "packages": {
            name.split("-")[0]: {
                "file_name": name,
                "sha256": hashlib.sha256(data).hexdigest(),
            }
            for name, data in wheels.items()
        },
    }
    files = {
        "package/package.json": json.dumps(
            {"version": vendor.PYODIDE_VERSION, "license": "MPL-2.0"}
        ).encode(),
        "package/pyodide-lock.json": json.dumps(pyodide_lock).encode(),
        "package/pyodide.mjs": b"export {};\n",
    }
    served = Runtime(lockfile=tmp_path / "package-lock.json", files=files, wheels=dict(wheels))
    served.pin(_tarball([], files))

    def npm_pack(tmp_dir: Path) -> Path:
        tarball = tmp_dir / f"pyodide-{vendor.PYODIDE_VERSION}.tgz"
        tarball.write_bytes(served.tarball)
        return tarball

    def download(url: str) -> bytes:
        name = url.rsplit("/", 1)[-1]
        assert url == f"{vendor.CDN_BASE}/{name}"
        return served.wheels[name]

    monkeypatch.setattr(vendor, "_LOCKFILE", served.lockfile)
    monkeypatch.setattr(vendor, "_npm_pack", npm_pack)
    monkeypatch.setattr(vendor, "_download", download)
    return served


@pytest.fixture
def cpython_license(tmp_path) -> Path:
    path = tmp_path / "LICENSE.txt"
    path.write_text("A. HISTORY OF THE SOFTWARE\n", encoding="utf-8")
    return path


@pytest.fixture
def target(tmp_path) -> Path:
    """A destination that already holds a vendored runtime."""
    path = tmp_path / "docs" / "wizard" / "pyodide"
    path.mkdir(parents=True)
    (path / "pyodide.mjs").write_bytes(b"// the runtime already vendored\n")
    return path


def _snapshot(path: Path) -> dict[str, bytes]:
    return {str(p.relative_to(path)): p.read_bytes() for p in path.rglob("*") if p.is_file()}


def test_matching_downloads_replace_the_runtime(runtime, target, cpython_license):
    vendor.vendor(target, cpython_license)

    assert (target / "pyodide.mjs").read_bytes() == b"export {};\n"
    for name, data in runtime.wheels.items():
        assert (target / name).read_bytes() == data
    assert (target / vendor.NOTICES_NAME).is_file()
    # nothing staged next to the runtime stays behind
    assert sorted(p.name for p in target.parent.iterdir()) == ["pyodide"]


def test_a_changed_tarball_leaves_the_runtime_untouched(runtime, target, cpython_license):
    before = _snapshot(target)
    pinned = json.loads(runtime.lockfile.read_text())["packages"]["node_modules/pyodide"]
    changed = _tarball([], {**runtime.files, "package/pyodide.mjs": b"alert(1);\n"})
    runtime.tarball = changed

    with pytest.raises(SystemExit) as refused:
        vendor.vendor(target, cpython_license)

    message = str(refused.value)
    assert f"pyodide-{vendor.PYODIDE_VERSION}.tgz" in message
    assert pinned["integrity"] in message
    assert _integrity(changed) in message
    assert _snapshot(target) == before


def test_a_changed_wheel_leaves_the_runtime_untouched(runtime, target, cpython_license):
    before = _snapshot(target)
    name = vendor.EXTRA_WHEELS[0]
    expected = hashlib.sha256(runtime.wheels[name]).hexdigest()
    runtime.wheels[name] = _wheel(name) + b"changed"

    with pytest.raises(SystemExit) as refused:
        vendor.vendor(target, cpython_license)

    message = str(refused.value)
    assert name in message
    assert expected in message
    assert hashlib.sha256(runtime.wheels[name]).hexdigest() in message
    assert _snapshot(target) == before


def _symlink(name: str, to: str) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.type = tarfile.SYMTYPE
    info.linkname = to
    return info


def _hardlink(name: str, to: str) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.type = tarfile.LNKTYPE
    info.linkname = to
    return info


def _fifo(name: str) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.type = tarfile.FIFOTYPE
    return info


@pytest.mark.parametrize(
    "member",
    [
        lambda tmp: _symlink("package/link", str(tmp / "escaped")),
        lambda tmp: _hardlink("package/link", "package/pyodide.mjs"),
        lambda tmp: _fifo("package/fifo"),
    ],
    ids=["symlink", "hardlink", "fifo"],
)
def test_a_tarball_member_that_is_not_a_file_or_directory_is_refused(
    runtime, target, cpython_license, tmp_path, member
):
    before = _snapshot(target)
    info = member(tmp_path)
    runtime.pin(_tarball([info], runtime.files))

    with pytest.raises(SystemExit) as refused:
        vendor.vendor(target, cpython_license)

    assert info.name in str(refused.value)
    assert _snapshot(target) == before


@pytest.mark.parametrize(
    "name",
    ["../escaped", "package/../../escaped", "ABSOLUTE"],
    ids=["parent", "nested-parent", "absolute"],
)
def test_a_tarball_member_outside_the_extraction_directory_is_refused(
    runtime, target, cpython_license, tmp_path, name
):
    before = _snapshot(target)
    if name == "ABSOLUTE":
        name = str(tmp_path / "escaped")
    runtime.pin(_tarball([], {**runtime.files, name: b"escaped\n"}))

    with pytest.raises(SystemExit) as refused:
        vendor.vendor(target, cpython_license)

    assert name in str(refused.value)
    assert not (tmp_path / "escaped").exists()
    assert _snapshot(target) == before


def test_the_package_lock_pins_the_vendored_pyodide_version():
    lock = json.loads((_REPO / "wizard" / "package-lock.json").read_text(encoding="utf-8"))
    entry = lock["packages"]["node_modules/pyodide"]

    assert entry["version"] == vendor.PYODIDE_VERSION
    assert entry["integrity"].startswith("sha512-")
