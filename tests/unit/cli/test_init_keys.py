# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""tf-init workspace keys: directory mode, reused keys and planted keys."""

import os
import stat

import pytest
from click.testing import CliRunner

from techfacts.cli.init import main
from techfacts.crypto.signer import CryptoSigner

posix_only = pytest.mark.skipif(os.name != "posix", reason="POSIX file modes and symlinks")


def _init(workspace):
    """Run tf-init without templates and decline the RSA-4096 key."""
    result = CliRunner().invoke(
        main, ["--path", str(workspace), "--no-create-template"], input="n\n"
    )
    return result, " ".join(result.output.split())


def _keys(workspace):
    return workspace / ".techfacts" / "keys"


def test_closed_input_declines_the_rsa_key(tmp_path):
    """A script or CI job gives tf-init no answer: it takes the default, No."""
    result = CliRunner().invoke(main, ["--path", str(tmp_path), "--no-create-template"])

    assert result.exit_code == 0, result.output
    assert sorted(p.name for p in _keys(tmp_path).glob("*.pem")) == [
        "ed25519-private.pem",
        "ed25519-public.pem",
    ]


@posix_only
def test_keys_directory_is_private_to_the_owner(tmp_path):
    result, _ = _init(tmp_path)

    assert result.exit_code == 0, result.output
    assert stat.S_IMODE(_keys(tmp_path).stat().st_mode) == 0o700


def test_reused_key_is_named_with_its_fingerprint(tmp_path):
    _init(tmp_path)
    private_pem = (_keys(tmp_path) / "ed25519-private.pem").read_bytes()
    fingerprint = CryptoSigner.get_key_fingerprint(private_pem, is_private=True)

    result, output = _init(tmp_path)

    assert result.exit_code == 0, result.output
    assert f"Reusing the Ed25519 key already in .techfacts/keys (sha256:{fingerprint[:16]}" in (
        output
    )
    assert "whoever wrote this file can sign as you" in output


@posix_only
def test_symlinked_key_stops_tf_init(tmp_path):
    planted = tmp_path / "planted.pem"
    planted.write_bytes(CryptoSigner.generate_keypair("Ed25519")[0])
    planted.chmod(0o600)
    (tmp_path / ".techfacts").mkdir(mode=0o755)
    _keys(tmp_path).mkdir(mode=0o700)
    (_keys(tmp_path) / "ed25519-private.pem").symlink_to(planted)

    result, output = _init(tmp_path)

    assert result.exit_code == 1
    assert "symbolic link" in output
    assert not (_keys(tmp_path) / "ed25519-public.pem").exists()


@posix_only
def test_key_other_users_could_read_is_reported(tmp_path):
    _init(tmp_path)
    private_path = _keys(tmp_path) / "ed25519-private.pem"
    private_path.chmod(0o644)

    result, output = _init(tmp_path)

    assert result.exit_code == 0, result.output
    assert "Other users could read ed25519-private.pem" in output
    assert stat.S_IMODE(private_path.stat().st_mode) == 0o600


@posix_only
def test_fresh_workspace_directories_get_their_modes(tmp_path):
    previous = os.umask(0)
    try:
        result, _ = _init(tmp_path)
    finally:
        os.umask(previous)

    assert result.exit_code == 0, result.output
    assert stat.S_IMODE((tmp_path / ".techfacts").stat().st_mode) == 0o755
    assert stat.S_IMODE(_keys(tmp_path).stat().st_mode) == 0o700


def _assert_refused(workspace, output, result, reason):
    assert result.exit_code == 1, result.output
    assert reason in output
    assert not list(workspace.parent.rglob("*-private.pem"))


@posix_only
@pytest.mark.parametrize("mode", [0o777, 0o750, 0o705])
def test_keys_directory_other_users_can_access_stops_tf_init(tmp_path, mode):
    workspace = tmp_path / "ws"
    _keys(workspace).mkdir(parents=True)
    _keys(workspace).chmod(mode)

    result, output = _init(workspace)

    _assert_refused(workspace, output, result, "other users can access it")


@posix_only
@pytest.mark.parametrize("mode", [0o777, 0o757, 0o703])
def test_techfacts_directory_other_users_can_write_stops_tf_init(tmp_path, mode):
    workspace = tmp_path / "ws"
    (workspace / ".techfacts").mkdir(parents=True)
    (workspace / ".techfacts").chmod(mode)

    result, output = _init(workspace)

    _assert_refused(workspace, output, result, "other users can write to it")


@posix_only
def test_group_writable_techfacts_directory_is_reported(tmp_path):
    # A umask of 002 creates .techfacts as 0775, and the group is often the user's own
    (tmp_path / ".techfacts").mkdir()
    (tmp_path / ".techfacts").chmod(0o775)

    with pytest.warns(UserWarning, match="group-writable"):
        result, _ = _init(tmp_path)

    assert result.exit_code == 0, result.output
    assert (_keys(tmp_path) / "ed25519-private.pem").exists()


@posix_only
@pytest.mark.parametrize("linked", [".techfacts", ".techfacts/keys"])
def test_linked_workspace_directory_stops_tf_init(tmp_path, linked):
    # The link stands in for a directory another user set up
    workspace = tmp_path / "ws"
    shared = tmp_path / "shared"
    shared.mkdir(mode=0o700)
    (workspace / linked).parent.mkdir(parents=True, exist_ok=True)
    (workspace / linked).symlink_to(shared)

    result, output = _init(workspace)

    _assert_refused(workspace, output, result, "symbolic link")
    assert list(shared.iterdir()) == []


@posix_only
def test_techfacts_directory_another_user_owns_stops_tf_init(tmp_path, monkeypatch):
    workspace = tmp_path / "ws"
    (workspace / ".techfacts").mkdir(parents=True)
    owner = (workspace / ".techfacts").stat().st_uid
    monkeypatch.setattr("techfacts.crypto.signer.os.geteuid", lambda: owner + 1)

    result, output = _init(workspace)

    _assert_refused(workspace, output, result, "another user owns it")
