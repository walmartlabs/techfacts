# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Unit tests for tf-generate bundle input (.zip / .tar.gz) extraction."""

import tarfile
import tempfile
import zipfile
from io import BytesIO
from pathlib import Path

import pytest

from techfacts.cli.commands.generate_cmd import extract_bundle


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
