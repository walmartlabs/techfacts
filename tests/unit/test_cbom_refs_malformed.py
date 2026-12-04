# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""A malformed bom-ref in a CBOM is treated as an absent reference, not a crash."""

from techfacts.parsers.cbom_refs import describe_certificate, index_components, key_curve, key_size


def _component(bom_ref: str, crypto: dict) -> dict:
    return {
        "type": "cryptographic-asset",
        "bom-ref": bom_ref,
        "name": bom_ref,
        "cryptoProperties": crypto,
    }


def test_certificate_with_a_list_valued_ref_states_no_key_or_signature():
    certificate = _component(
        "cert",
        {
            "assetType": "certificate",
            "certificateProperties": {
                "subjectName": "CN=device",
                "subjectPublicKeyRef": ["key-1"],
                "signatureAlgorithmRef": {"ref": "alg-1"},
            },
        },
    )
    index = index_components({"components": [certificate]})

    described = describe_certificate(certificate, index)

    assert described["subject"] == "CN=device"
    assert described["keySize"] is None
    assert described["curve"] is None
    assert described["signatureAlgorithm"] is None


def test_key_with_a_list_valued_algorithm_ref_has_no_size_or_curve():
    key = _component(
        "key",
        {
            "assetType": "private-key",
            "relatedCryptoMaterialProperties": {"algorithmRef": ["alg-1"]},
        },
    )
    index = index_components({"components": [key]})

    assert key_size(key, index) is None
    assert key_curve(key, index) is None


def test_curve_that_is_not_text_names_no_curve():
    """A numeric curve crashed curve_size (AttributeError); it names no curve."""
    algorithm = _component("alg", {"assetType": "algorithm", "algorithmProperties": {"curve": 256}})
    key = _component(
        "key",
        {
            "assetType": "public-key",
            "algorithmProperties": {"curve": ["P-256"]},
            "relatedCryptoMaterialProperties": {"algorithmRef": "alg"},
        },
    )
    index = index_components({"components": [algorithm, key]})

    assert key_curve(key, index) is None
