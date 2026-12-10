# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Unit tests for tf-generate bundle input (.zip / .tar.gz) extraction."""

import shutil
import stat
import tarfile
import tempfile
import zipfile
from io import BytesIO
from pathlib import Path

import pytest
from click.testing import CliRunner

from techfacts.cli.commands.generate_cmd import extract_bundle, generate

_EXAMPLE_SBOM = (
    Path(__file__).resolve().parents[3] / "examples" / "bom" / "acme-edgeguard-x9-sbom.json"
)

# What tf-wizard puts in template.md, with the SBOM it bundles under boms/
_TEMPLATE_MD = """\
## Product Identity

- **Vendor:** Example
- **Product Name:** Gateway
- **Version:** 1.0

## Governance

- **SDLC Attestation:** Yes

## Lifecycle

- **SBOM:** boms/app-sbom.json

## Compliance

- **Security Contact:** security@example.com
"""


def _make_zip(files: dict[str, str]) -> Path:
    """Write an in-memory ZIP to a temp file. Returns the Path."""
    tmp = tempfile.NamedTemporaryFile(suffix=".zip", delete=False)
    with zipfile.ZipFile(tmp, "w") as zf:
        for name, content in files.items():
            zf.writestr(name, content)
    tmp.close()
    return Path(tmp.name)


def _make_targz(files: dict[str, str]) -> Path:
    """Write a .tar.gz archive to a temp file. Returns the Path."""
    tmp = tempfile.NamedTemporaryFile(suffix=".tar.gz", delete=False)
    tmp.close()
    with tarfile.open(tmp.name, "w:gz") as tf:
        for name, content in files.items():
            data = content.encode()
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tf.addfile(info, BytesIO(data))
    return Path(tmp.name)


class TestExtractBundle:
    """Tests for extract_bundle()."""

    def test_zip_extracts_template_md(self, tmp_path):
        bundle = _make_zip(
            {
                "template.md": "# TechFacts Vendor Template\n",
                "commands.txt": "tf-generate --input template.md\n",
            }
        )
        try:
            template_path, tempdir = extract_bundle(str(bundle))
            assert Path(template_path).name == "template.md"
            assert Path(template_path).read_text().startswith("# TechFacts")
        finally:
            import shutil

            shutil.rmtree(tempdir, ignore_errors=True)
            bundle.unlink(missing_ok=True)

    def test_zip_with_boms_subdirectory(self, tmp_path):
        bundle = _make_zip(
            {
                "template.md": "# TechFacts Vendor Template\n- **SBOM:** boms/sbom.json\n",
                "boms/sbom.json": '{"bomFormat": "CycloneDX"}',
                "commands.txt": "tf-generate --input template.md\n",
            }
        )
        try:
            template_path, tempdir = extract_bundle(str(bundle))
            bom_path = Path(tempdir) / "boms" / "sbom.json"
            assert bom_path.exists(), "boms/ subdirectory not extracted"
            assert Path(template_path).exists()
        finally:
            import shutil

            shutil.rmtree(tempdir, ignore_errors=True)
            bundle.unlink(missing_ok=True)

    def test_targz_extracts_template_md(self, tmp_path):
        bundle = _make_targz(
            {
                "template.md": "# TechFacts Vendor Template\n",
                "commands.txt": "tf-generate --input template.md\n",
            }
        )
        try:
            template_path, tempdir = extract_bundle(str(bundle))
            assert Path(template_path).name == "template.md"
        finally:
            import shutil

            shutil.rmtree(tempdir, ignore_errors=True)
            bundle.unlink(missing_ok=True)

    def test_zip_fallback_to_any_md_when_no_template_md(self, tmp_path):
        bundle = _make_zip(
            {
                "my-template.md": "# TechFacts Vendor Template\n",
                "commands.txt": "tf-generate\n",
            }
        )
        try:
            template_path, tempdir = extract_bundle(str(bundle))
            assert Path(template_path).suffix == ".md"
        finally:
            import shutil

            shutil.rmtree(tempdir, ignore_errors=True)
            bundle.unlink(missing_ok=True)

    def test_zip_raises_when_no_md_file(self, tmp_path):
        bundle = _make_zip({"commands.txt": "tf-generate\n"})
        try:
            with pytest.raises(ValueError, match="no template.md"):
                extract_bundle(str(bundle))
        finally:
            bundle.unlink(missing_ok=True)

    def test_zip_rejects_path_traversal(self, tmp_path):
        bundle = _make_zip(
            {
                "../evil.sh": "rm -rf /",
                "template.md": "# ok\n",
            }
        )
        try:
            with pytest.raises(ValueError, match="unsafe path"):
                extract_bundle(str(bundle))
        finally:
            bundle.unlink(missing_ok=True)

    def test_zip_rejects_absolute_path_entry(self, tmp_path):
        bundle = _make_zip(
            {
                "/etc/passwd": "root:x:0:0",
                "template.md": "# ok\n",
            }
        )
        try:
            with pytest.raises(ValueError, match="unsafe path"):
                extract_bundle(str(bundle))
        finally:
            bundle.unlink(missing_ok=True)

    def test_tempdir_cleaned_up_on_failure(self, tmp_path):
        """extract_bundle cleans its tempdir when it raises."""
        bundle = _make_zip({"commands.txt": "tf-generate\n"})
        try:
            tempdirs_before = set(Path(tempfile.gettempdir()).glob("tf-bundle-*"))
            with pytest.raises(ValueError):
                extract_bundle(str(bundle))
            tempdirs_after = set(Path(tempfile.gettempdir()).glob("tf-bundle-*"))
            new_dirs = tempdirs_after - tempdirs_before
            assert not new_dirs, f"Leaked tempdirs: {new_dirs}"
        finally:
            bundle.unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# tf-generate checks every bundle member before it extracts any
# ---------------------------------------------------------------------------


def _member(name: str, kind: bytes = tarfile.REGTYPE, data: bytes = b"", link: str = "") -> dict:
    return {"name": name, "type": kind, "data": data, "link": link}


def _write_tar(path: Path, members: list[dict]) -> Path:
    """A .tar.gz holding members of any type, the way a hostile bundle can."""
    with tarfile.open(path, "w:gz") as archive:
        for member in members:
            info = tarfile.TarInfo(member["name"])
            info.type = member["type"]
            info.linkname = member["link"]
            info.mode = 0o755 if member["type"] == tarfile.DIRTYPE else 0o644
            regular = member["type"] == tarfile.REGTYPE
            info.size = len(member["data"]) if regular else 0
            archive.addfile(info, BytesIO(member["data"]) if regular else None)
    return path


def _wizard_members() -> list[dict]:
    return [
        _member("template.md", data=_TEMPLATE_MD.encode()),
        _member("commands.txt", data=b"tf-generate --input template.md\n"),
        _member("boms/app-sbom.json", data=_EXAMPLE_SBOM.read_bytes()),
    ]


def _generate_from(tmp_path: Path, bundle: Path):
    return CliRunner().invoke(
        generate,
        [
            "--input",
            str(bundle),
            "--baseline",
            "TF_CORE_V1",
            "--no-interactive",
            "--no-sign",
            "--output",
            str(tmp_path / "out.json"),
        ],
    )


def _bundle_dirs() -> set[Path]:
    return set(Path(tempfile.gettempdir()).glob("tf-bundle-*"))


_UNSAFE_TAR_MEMBERS = {
    "absolute": _member("/tmp/tf-bundle-test-absolute.txt", data=b"x"),
    "parent": _member("../tf-bundle-test-parent.txt", data=b"x"),
    "parent-inside": _member("boms/../../tf-bundle-test-parent.txt", data=b"x"),
    "backslash": _member("boms\\..\\x.json", data=b"x"),
    "drive": _member("C:/x.json", data=b"x"),
    "symlink": _member("boms/app-sbom.json", tarfile.SYMTYPE, link="../template.md"),
    "symlink-out": _member("boms/app-sbom.json", tarfile.SYMTYPE, link="/etc/passwd"),
    "hardlink": _member("boms/app-sbom.json", tarfile.LNKTYPE, link="template.md"),
    "fifo": _member("boms/fifo", tarfile.FIFOTYPE),
    "device": _member("boms/dev", tarfile.CHRTYPE),
}


class TestUnsafeBundleMembers:
    @pytest.mark.parametrize("kind", list(_UNSAFE_TAR_MEMBERS))
    def test_tar_member_is_refused(self, tmp_path, kind):
        members = [_member("template.md", data=_TEMPLATE_MD.encode()), _UNSAFE_TAR_MEMBERS[kind]]
        bundle = _write_tar(tmp_path / "bundle.tar.gz", members)
        dirs_before = _bundle_dirs()

        result = _generate_from(tmp_path, bundle)

        assert result.exit_code == 1, result.output
        assert "Bundle error" in result.output
        assert not (tmp_path / "out.json").exists()
        assert _bundle_dirs() == dirs_before

    @pytest.mark.parametrize("content", [b"not a gzip file", b""], ids=["not-gzip", "empty"])
    def test_unreadable_tar_is_a_bundle_error(self, tmp_path, content):
        bundle = tmp_path / "bundle.tar.gz"
        bundle.write_bytes(content)

        result = _generate_from(tmp_path, bundle)

        assert result.exit_code == 1, result.output
        assert "Bundle error" in result.output

    def test_unreadable_zip_is_a_bundle_error(self, tmp_path):
        bundle = tmp_path / "bundle.zip"
        bundle.write_bytes(b"not a zip file")

        result = _generate_from(tmp_path, bundle)

        assert result.exit_code == 1, result.output
        assert "Bundle error" in result.output

    def test_zip_symlink_entry_is_refused(self, tmp_path):
        bundle = tmp_path / "bundle.zip"
        with zipfile.ZipFile(bundle, "w") as archive:
            archive.writestr("template.md", _TEMPLATE_MD)
            link = zipfile.ZipInfo("boms/app-sbom.json")
            link.create_system = 3  # Unix: external_attr holds st_mode
            link.external_attr = (stat.S_IFLNK | 0o777) << 16
            archive.writestr(link, "../template.md")

        result = _generate_from(tmp_path, bundle)

        assert result.exit_code == 1, result.output
        assert "Bundle error" in result.output

    @pytest.mark.parametrize("name", ["boms\\..\\x.json", "C:/x.json", "a/../../x.json"])
    def test_zip_unsafe_name_is_refused(self, tmp_path, name):
        bundle = tmp_path / "bundle.zip"
        with zipfile.ZipFile(bundle, "w") as archive:
            archive.writestr("template.md", _TEMPLATE_MD)
            archive.writestr(name, "{}")

        with pytest.raises(ValueError, match="unsafe path"):
            extract_bundle(str(bundle))


def _damaged(path: Path, damage: str) -> Path:
    """The archive at ``path`` cut off halfway, or with one byte of its compressed data changed."""
    data = bytearray(path.read_bytes())
    if damage == "truncated":
        del data[len(data) // 2 :]
    else:
        data[len(data) // 2] ^= 0xFF
    path.write_bytes(bytes(data))
    return path


class TestDamagedBundles:
    """A bundle cut short in a download or changed on disk is a bundle error, not a crash."""

    @pytest.mark.parametrize("damage", ["truncated", "corrupt"])
    def test_damaged_tar_is_a_bundle_error(self, tmp_path, damage):
        bundle = _damaged(_write_tar(tmp_path / "bundle.tar.gz", _wizard_members()), damage)
        dirs_before = _bundle_dirs()

        result = _generate_from(tmp_path, bundle)

        assert result.exit_code == 1, result.output
        assert "Bundle error: Cannot extract bundle.tar.gz" in result.output
        assert "Unexpected error" not in result.output
        assert "Traceback" not in result.output
        assert not (tmp_path / "out.json").exists()
        assert _bundle_dirs() == dirs_before

    def test_damaged_zip_member_is_a_bundle_error(self, tmp_path):
        bundle = tmp_path / "bundle.zip"
        with zipfile.ZipFile(bundle, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for member in _wizard_members():
                archive.writestr(member["name"], member["data"])
        # The SBOM is the largest member, so the middle of the file is its compressed data
        _damaged(bundle, "corrupt")

        result = _generate_from(tmp_path, bundle)

        assert result.exit_code == 1, result.output
        assert "Bundle error: Cannot extract bundle.zip" in result.output
        assert "Unexpected error" not in result.output

    def test_a_damaged_bundle_does_not_ask_for_template_md(self, tmp_path):
        bundle = _damaged(_write_tar(tmp_path / "bundle.tar.gz", _wizard_members()), "truncated")

        result = _generate_from(tmp_path, bundle)

        assert "template.md" not in result.output

    def test_a_bundle_without_a_template_asks_for_template_md(self, tmp_path):
        bundle = tmp_path / "bundle.zip"
        with zipfile.ZipFile(bundle, "w") as archive:
            archive.writestr("commands.txt", "tf-generate\n")

        result = _generate_from(tmp_path, bundle)

        assert result.exit_code == 1, result.output
        assert "Bundles must contain template.md at the root level." in result.output


class TestSafeBundles:
    def test_zip_name_with_two_dots_inside_is_extracted(self, tmp_path):
        bundle = tmp_path / "bundle.zip"
        with zipfile.ZipFile(bundle, "w") as archive:
            archive.writestr("template.md", _TEMPLATE_MD)
            archive.writestr("boms/my..sbom.json", "{}")

        template, tempdir = extract_bundle(str(bundle))
        try:
            assert (Path(tempdir) / "boms" / "my..sbom.json").is_file()
        finally:
            shutil.rmtree(tempdir, ignore_errors=True)

    def test_wizard_zip_generates(self, tmp_path):
        bundle = tmp_path / "bundle.zip"
        with zipfile.ZipFile(bundle, "w") as archive:
            for member in _wizard_members():
                archive.writestr(member["name"], member["data"])

        result = _generate_from(tmp_path, bundle)

        assert result.exit_code == 0, result.output
        assert "SBOM:" in result.output
        assert (tmp_path / "out.json").is_file()

    def test_tar_with_directories_generates(self, tmp_path):
        members = [
            _member("./", tarfile.DIRTYPE),
            _member("./boms", tarfile.DIRTYPE),
            *[{**m, "name": f"./{m['name']}"} for m in _wizard_members()],
        ]
        bundle = _write_tar(tmp_path / "bundle.tar.gz", members)

        result = _generate_from(tmp_path, bundle)

        assert result.exit_code == 0, result.output
        assert "SBOM:" in result.output
        assert (tmp_path / "out.json").is_file()
