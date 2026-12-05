# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Artifact file writes shared by tf-generate and tf-sign (techfacts.cli.artifact_io)."""

import json
import os
import stat

import pytest

from techfacts.cli.artifact_io import key_readable_by_others, write_artifact_json

_VENDOR = "Soci" + chr(0xE9) + "t" + chr(0xE9) + " G" + chr(0xE9) + "n" + chr(0xE9) + "rale"
_DOCUMENT = {"meta": {"signatures": []}, "product_identity": {"vendor": _VENDOR}}

posix_only = pytest.mark.skipif(os.name != "posix", reason="POSIX file modes and symlinks")


def test_writes_utf8_json_with_a_trailing_newline(tmp_path):
    path = tmp_path / "artifact.json"

    write_artifact_json(_DOCUMENT, path)

    text = path.read_text(encoding="utf-8")
    assert json.loads(text) == _DOCUMENT
    assert text.endswith("}\n")
    assert _VENDOR in text  # written as UTF-8, not as \u escapes


@posix_only
def test_new_file_gets_the_default_mode_for_the_umask(tmp_path):
    path = tmp_path / "artifact.json"
    previous = os.umask(0o027)
    try:
        write_artifact_json(_DOCUMENT, path)
    finally:
        os.umask(previous)

    assert stat.S_IMODE(path.stat().st_mode) == 0o640


@posix_only
def test_existing_file_keeps_its_mode(tmp_path):
    path = tmp_path / "artifact.json"
    path.write_text("{}", encoding="utf-8")
    path.chmod(0o600)

    write_artifact_json(_DOCUMENT, path)

    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert json.loads(path.read_text(encoding="utf-8")) == _DOCUMENT


@posix_only
def test_mode_is_set_on_the_open_file(tmp_path, monkeypatch):
    path = tmp_path / "artifact.json"
    path.write_text("{}", encoding="utf-8")
    path.chmod(0o640)

    def chmod_by_path(*args, **kwargs):
        # A path can name a link swapped in for the temporary file after the write
        raise AssertionError(f"os.chmod called on {args[0]}")

    monkeypatch.setattr("techfacts.cli.artifact_io.os.chmod", chmod_by_path)

    write_artifact_json(_DOCUMENT, path)

    assert stat.S_IMODE(path.stat().st_mode) == 0o640
    assert json.loads(path.read_text(encoding="utf-8")) == _DOCUMENT


@posix_only
def test_symlink_is_written_through_to_its_target(tmp_path):
    target = tmp_path / "published" / "artifact.json"
    target.parent.mkdir()
    target.write_text("{}", encoding="utf-8")
    link = tmp_path / "artifact.json"
    link.symlink_to(target)

    write_artifact_json(_DOCUMENT, link)

    assert link.is_symlink()
    assert json.loads(target.read_text(encoding="utf-8")) == _DOCUMENT


def test_failed_write_leaves_the_original_file(tmp_path, monkeypatch):
    path = tmp_path / "artifact.json"
    path.write_text('{"original": true}', encoding="utf-8")

    def disk_full(source, target):
        raise OSError("No space left on device")

    monkeypatch.setattr("techfacts.cli.artifact_io.os.replace", disk_full)

    with pytest.raises(OSError, match="No space left"):
        write_artifact_json(_DOCUMENT, path)

    assert path.read_text(encoding="utf-8") == '{"original": true}'
    assert [p.name for p in tmp_path.iterdir()] == ["artifact.json"]


@posix_only
@pytest.mark.parametrize(("mode", "readable"), [(0o600, False), (0o640, True), (0o604, True)])
def test_key_readable_by_others(tmp_path, mode, readable):
    key = tmp_path / "key.pem"
    key.write_text("key", encoding="utf-8")
    key.chmod(mode)

    assert key_readable_by_others(key) is readable
