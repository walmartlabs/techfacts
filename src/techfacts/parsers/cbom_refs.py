# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Read what a CycloneDX CBOM states about keys and certificates.

A certificate names its public key and its signature algorithm by bom-ref.
These helpers follow those refs inside one CBOM. Each returns None for a value
the CBOM does not state; none of them fills in a default.
"""

from typing import Any

# Key size in bits of named elliptic curves (NIST SP 800-186 and RFC 7748 names).
# Curve25519 and its variants count as 256, the size TF-CRYPTO-002 names for them.
CURVE_SIZES = {
    "secp192r1": 192,
    "prime192v1": 192,
    "p-192": 192,
    "secp224r1": 224,
    "p-224": 224,
    "secp256r1": 256,
    "prime256v1": 256,
    "p-256": 256,
    "secp256k1": 256,
    "brainpoolp256r1": 256,
    "secp384r1": 384,
    "p-384": 384,
    "brainpoolp384r1": 384,
    "secp521r1": 521,
    "p-521": 521,
    "brainpoolp512r1": 512,
    "curve25519": 256,
    "x25519": 256,
    "ed25519": 256,
    "curve448": 448,
    "x448": 448,
    "ed448": 448,
}

# Minimum sizes TF-CRYPTO-002 enforces: RSA/DH/DSA moduli and elliptic curves.
MINIMUM_RSA_BITS = 2048
MINIMUM_EC_BITS = 256

# Key types a certificate's subjectPublicKeyRef can name. CycloneDX 1.6 writes
# them as assetType "related-crypto-material" with relatedCryptoMaterialProperties.type;
# some CBOMs (the examples among them) put the type in assetType itself.
KEY_PAIR_TYPES = {"public-key", "private-key"}


def index_components(cbom: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """CBOM components by bom-ref."""
    return {
        component["bom-ref"]: component
        for component in cbom.get("components") or []
        if isinstance(component, dict) and component.get("bom-ref")
    }


def _crypto(component: dict[str, Any] | None) -> dict[str, Any]:
    return (component or {}).get("cryptoProperties") or {}


def _lookup(index: dict[str, dict[str, Any]], ref: Any) -> dict[str, Any] | None:
    """The component a ``bom-ref`` names, or None when the reference is absent or not a string."""
    if not isinstance(ref, str):
        return None
    return index.get(ref)


def _is_key_pair_member(component: dict[str, Any] | None) -> bool:
    """Whether a component is a public or private key (not a symmetric key)."""
    crypto = _crypto(component)
    asset_type = crypto.get("assetType")
    if asset_type in KEY_PAIR_TYPES:
        return True
    material_type = (crypto.get("relatedCryptoMaterialProperties") or {}).get("type")
    return asset_type == "related-crypto-material" and material_type in KEY_PAIR_TYPES


def _bits(value: Any) -> int | None:
    """A size the CBOM states as a number or a string of digits."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().isdigit():
        return int(value)
    return None


def curve_size(curve: str | None) -> int | None:
    """Key size of a named curve, or None for a curve this module does not know."""
    if not curve:
        return None
    return CURVE_SIZES.get(curve.strip().lower())


def key_curve(key: dict[str, Any] | None, index: dict[str, dict[str, Any]]) -> str | None:
    """The elliptic curve of a key component, from the key or its algorithm."""
    crypto = _crypto(key)
    curve = (crypto.get("algorithmProperties") or {}).get("curve")
    if isinstance(curve, str) and curve:
        return curve
    algorithm_ref = (crypto.get("relatedCryptoMaterialProperties") or {}).get("algorithmRef")
    algorithm = _crypto(_lookup(index, algorithm_ref))
    algorithm_curve = (algorithm.get("algorithmProperties") or {}).get("curve")
    # A curve that is not text names no curve
    return algorithm_curve if isinstance(algorithm_curve, str) and algorithm_curve else None


def key_size(key: dict[str, Any] | None, index: dict[str, dict[str, Any]]) -> int | None:
    """The size the CBOM states for a key component, in bits.

    Reads ``relatedCryptoMaterialProperties.size``, then a numeric
    ``parameterSetIdentifier`` on the key or on the algorithm it references.
    """
    crypto = _crypto(key)
    material = crypto.get("relatedCryptoMaterialProperties") or {}
    size = _bits(material.get("size"))
    if size is None:
        size = _bits((crypto.get("algorithmProperties") or {}).get("parameterSetIdentifier"))
    if size is None:
        algorithm = _crypto(_lookup(index, material.get("algorithmRef")))
        size = _bits((algorithm.get("algorithmProperties") or {}).get("parameterSetIdentifier"))
    return size


def key_is_weak(size: int | None, curve: str | None) -> bool | None:
    """Whether a key falls below the TF-CRYPTO-002 minimum.

    An elliptic curve key compares its curve size with 256 bits; any other key
    compares its size with 2048 bits. Returns None when the size is unknown.
    """
    if curve:
        bits = curve_size(curve)
        return None if bits is None else bits < MINIMUM_EC_BITS
    if size is None:
        return None
    return size < MINIMUM_RSA_BITS


def describe_certificate(
    component: dict[str, Any], index: dict[str, dict[str, Any]]
) -> dict[str, Any]:
    """A certificate component as artifact ``Certificate`` fields (JSON names).

    The signature algorithm is the name of the referenced algorithm component,
    and the key size and curve come from the referenced public key. A value the
    CBOM does not state is None.
    """
    crypto = _crypto(component)
    properties = crypto.get("certificateProperties") or {}
    key = _lookup(index, properties.get("subjectPublicKeyRef"))
    if not _is_key_pair_member(key):
        key = None  # a certificate's public key belongs to a key pair
    signature = _lookup(index, properties.get("signatureAlgorithmRef"))
    certificate = {
        "subject": properties.get("subjectName"),
        "issuer": properties.get("issuerName"),
        "notBefore": properties.get("notValidBefore"),
        "notAfter": properties.get("notValidAfter"),
        "signatureAlgorithm": signature.get("name") if signature else None,
        "keySize": key_size(key, index) if key else None,
        "curve": key_curve(key, index) if key else None,
    }
    if properties.get("certificateFormat"):
        certificate["certificateFormat"] = properties["certificateFormat"]
    return certificate
