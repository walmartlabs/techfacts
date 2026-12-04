# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""TF-CRYPTO-004: Shor's algorithm breaks RSA and elliptic curve keys.

The rule read ``level == 0 and "RSA" in name or "ECDSA" in name``, so a CBOM
that gives RSA quantum level 1 (the example CBOMs do) made RSA quantum-resistant.
"""

import json

import pytest

from techfacts.parsers.cbom_parser import CbomParser


@pytest.mark.parametrize(
    ("name", "level", "properties", "vulnerable"),
    [
        ("RSA with SHA-256", 1, {}, True),
        ("sha256WithRSAEncryption", 0, {}, True),
        ("RSASSA-PSS", 1, {}, True),
        ("ECDSA with SHA-256", 1, {}, True),
        ("Device Identity Key", 1, {"curve": "secp256r1"}, True),
        ("AES-256-GCM", 5, {}, False),
        ("ML-KEM-768", 3, {}, False),
    ],
)
def test_public_key_families_are_quantum_vulnerable(tmp_path, name, level, properties, vulnerable):
    component = {
        "type": "cryptographic-asset",
        "name": name,
        "cryptoProperties": {
            "assetType": "algorithm",
            "algorithmProperties": {
                "primitive": "other",
                "nistQuantumSecurityLevel": level,
                **properties,
            },
        },
    }
    path = tmp_path / "cbom.json"
    path.write_text(json.dumps({"components": [component]}), encoding="utf-8")

    (entry,) = CbomParser.get_quantum_security_level(str(path))

    assert entry["quantum_vulnerable"] is vulnerable
    if vulnerable:
        assert entry["quantum_safe"] is False
