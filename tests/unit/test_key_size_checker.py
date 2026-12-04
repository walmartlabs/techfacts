# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""TF-CRYPTO-002 applies the RSA minimum to RSA keys and the EC minimum to EC keys.

"asymmetric" contains "symmetric": a substring test gave RSA keys the 128-bit
AES minimum, so an RSA-1024 key passed.
"""

import json
from types import SimpleNamespace

import pytest

from techfacts.baselines.registry import BaselineControl
from techfacts.validation.checkers.crypto_assurance import MinimumKeySizesChecker
from techfacts.validation.engine import CheckResult


def _check(tmp_path, *components: dict):
    path = tmp_path / "cbom.json"
    path.write_text(
        json.dumps({"bomFormat": "CycloneDX", "components": list(components)}), encoding="utf-8"
    )
    control = BaselineControl(
        control_id="TF-CRYPTO-002",
        category="CRYPTOGRAPHY",
        title="Minimum Key Sizes",
        description="RSA-2048, AES-128, ECC-256, SHA-256",
        severity="HIGH",
        check_logic="cbom_key_size_validation",
    )
    return MinimumKeySizesChecker(control).check(SimpleNamespace(cbom_ref=str(path)))


def _key(ref: str, name: str, **algorithm_properties) -> dict:
    return {
        "type": "cryptographic-asset",
        "bom-ref": ref,
        "name": name,
        "cryptoProperties": {
            "assetType": "private-key",
            "algorithmProperties": {"primitive": "asymmetric", **algorithm_properties},
        },
    }


def _certificate(subject: str, key_ref: str) -> dict:
    return {
        "type": "cryptographic-asset",
        "bom-ref": f"cert-{subject}",
        "name": subject,
        "cryptoProperties": {
            "assetType": "certificate",
            "certificateProperties": {"subjectName": subject, "subjectPublicKeyRef": key_ref},
        },
    }


def test_an_rsa_1024_key_fails(tmp_path):
    result = _check(tmp_path, _key("key-rsa", "RSA Private Key", parameterSetIdentifier="1024"))

    assert result.status == CheckResult.FAIL
    assert result.details["violations"][0]["minimum_required"] == 2048


def test_a_p256_key_and_its_certificate_pass(tmp_path):
    result = _check(
        tmp_path,
        _key("key-ec", "ECC P-256 Private Key", curve="secp256r1"),
        _certificate("CN=gateway", "key-ec"),
    )

    assert result.status == CheckResult.PASS
    assert result.details["validated_algorithms"] == 2


def test_a_p224_certificate_key_fails(tmp_path):
    result = _check(
        tmp_path,
        _key("key-ec", "ECC P-224 Private Key", curve="secp224r1"),
        _certificate("CN=gateway", "key-ec"),
    )

    assert result.status == CheckResult.FAIL
    assert {v["minimum_required"] for v in result.details["violations"]} == {256}


@pytest.mark.parametrize("ref", ["key-x25519", "key-rsa-1024"])
def test_certificate_key_size_never_comes_from_the_ref_text(tmp_path, ref):
    """A ref that resolves to nothing gives no key size to check."""
    result = _check(tmp_path, _certificate("CN=gateway", ref))

    assert result.status == CheckResult.MANUAL


def test_block_ciphers_get_the_symmetric_minimum(tmp_path):
    cipher = {
        "type": "cryptographic-asset",
        "bom-ref": "alg-aes",
        "name": "AES-64",
        "cryptoProperties": {
            "assetType": "algorithm",
            "algorithmProperties": {"primitive": "block-cipher", "parameterSetIdentifier": "64"},
        },
    }

    result = _check(tmp_path, cipher)

    assert result.status == CheckResult.FAIL
    assert result.details["violations"][0]["minimum_required"] == 128
