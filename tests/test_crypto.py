# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Key generation and publication helpers in techfacts.crypto.

Signing and verification tests live in tests/unit/crypto/test_signer.py.
"""

import pytest

from techfacts.crypto import CryptoSigner
from techfacts.exceptions import SignatureError


@pytest.fixture
def temp_keys_dir(tmp_path):
    """Create temporary directory for test keys."""
    keys_dir = tmp_path / "keys"
    keys_dir.mkdir()
    return keys_dir


def test_generate_ed25519_keypair(temp_keys_dir):
    """Test Ed25519 keypair generation."""
    private_pem, public_pem = CryptoSigner.generate_keypair(
        algorithm="Ed25519", output_dir=temp_keys_dir
    )

    assert b"BEGIN PRIVATE KEY" in private_pem
    assert b"BEGIN PUBLIC KEY" in public_pem

    # Verify files were created
    assert (temp_keys_dir / "private_key.pem").exists()
    assert (temp_keys_dir / "public_key.pem").exists()


def test_generate_rsa_keypair(temp_keys_dir):
    """Test RSA-4096 keypair generation."""
    private_pem, public_pem = CryptoSigner.generate_keypair(
        algorithm="RSA-4096", output_dir=temp_keys_dir
    )

    assert b"BEGIN PRIVATE KEY" in private_pem
    assert b"BEGIN PUBLIC KEY" in public_pem
    assert CryptoSigner.key_algorithm(private_pem) == "RSA-4096"


def test_unsupported_algorithm():
    """Test error handling for unsupported algorithm."""
    with pytest.raises(SignatureError, match="Unsupported algorithm"):
        CryptoSigner.generate_keypair(algorithm="SHA-1")


def test_export_public_key_for_wellknown(temp_keys_dir):
    """Test exporting public key for .well-known directory."""
    # Generate keypair
    CryptoSigner.generate_keypair(algorithm="Ed25519", output_dir=temp_keys_dir)
    public_key_path = temp_keys_dir / "public_key.pem"

    # Export for .well-known
    wellknown_dir = temp_keys_dir / "wellknown-test"
    exported_path = CryptoSigner.export_public_key_for_wellknown(
        public_key_path=public_key_path,
        vendor_name="Acme Corp",
        output_dir=wellknown_dir,
    )

    assert exported_path.exists()
    assert exported_path.name == "acme-corp-pubkey.pem"
    assert exported_path.read_bytes() == public_key_path.read_bytes()
