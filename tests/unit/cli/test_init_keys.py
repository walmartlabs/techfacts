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
    _keys(tmp_path).mkdir(parents=True)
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
def test_keys_directory_other_users_can_write_is_reported(tmp_path):
    _keys(tmp_path).mkdir(parents=True)
    _keys(tmp_path).chmod(0o777)

    result, output = _init(tmp_path)

    assert result.exit_code == 0, result.output
    assert "Other users can write to .techfacts/keys" in output
