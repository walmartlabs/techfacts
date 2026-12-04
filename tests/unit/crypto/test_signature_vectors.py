# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Known-answer vectors for the TechFacts signature format.

These pin the exact bytes a signature covers. A change to the signing input
or to canonicalization fails here before it breaks artifacts that are already
signed, and other implementations can check their output against them.

The Ed25519 vector uses the RFC 8032 section 7.1 TEST 1 key. Ed25519
signatures are deterministic, so the test pins the signature value. RSASSA-PSS
signatures are randomized, so the RSA-4096 vector holds one signature made
with a throwaway key and checks that it verifies.

The artifact text exercises RFC 8785: non-ASCII strings, member names that
sort differently by UTF-16 code unit than by code point, and numbers that
change form when canonicalized.
"""

import copy
import hashlib
from datetime import UTC, datetime

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from techfacts.crypto import CryptoSigner, parse_json

ARTIFACT_TEXT = r"""{
  "$schema": "https://github.com/walmartlabs/techfacts/blob/main/docs/schemas/v1.0/artifact.json",
  "meta": {
    "assurance_level": "SELF_ATTESTED",
    "baseline_standards": ["TF_CORE_V1"],
    "signatures": []
  },
  "product_identity": {
    "vendor": "Caf\u00e9 Syst\u00e8mes \u2603",
    "product_name": "Gateway \ud83d\ude00",
    "version": "1.0.0"
  },
  "numbers": [80.0, 1e21, 0.000001, -0.0, 333333333.33333329, 4.5e-7, 9007199254740991],
  "names": {"\ufb33": 1, "\ud83d\ude00": 2, "b": 3, "a": 4, "\u20ac": 5}
}"""

RFC8032_TEST1_SEED = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
SIGNED_AT = datetime(2026, 1, 1, tzinfo=UTC)

ED25519_ENTRY = {
    "algorithm": "Ed25519",
    "public_key_ref": "sha256:06e3fd8fda29bb60ab59557de61edb0aecdb231134be30e75b455f8e1b792fa9",
    "role": "vendor",
    "signer_identity": "vendor@example.com",
    "timestamp": "2026-01-01T00:00:00Z",
    "public_key_fingerprint": "06e3fd8fda29bb60ab59557de61edb0aecdb231134be30e75b455f8e1b792fa9",
    "value": "TruBYlvBErFEFAK+Xf+CvwJ87RQ9cqTKNcUVC1K/VwxwraHonZMOweIIRMaO0Jwihtc0FimaPkccvsCATmR0Ag==",
}

ED25519_SIGNING_INPUT = (
    b'{"artifact":{"$schema":"https://github.com/walmartlabs/techfacts'
    b'/blob/main/docs/schemas/v1.0/artifact.json","meta":{"assurance_l'
    b'evel":"SELF_ATTESTED","baseline_standards":["TF_CORE_V1"]},"name'
    b's":{"a":4,"b":3,"\xe2\x82\xac":5,"\xf0\x9f\x98\x80":2,"\xef\xac\xb3":1},"numbers":[80,1e+21,0.'
    b'000001,0,333333333.3333333,4.5e-7,9007199254740991],"product_ide'
    b'ntity":{"product_name":"Gateway \xf0\x9f\x98\x80","vendor":"Caf\xc3\xa9 Syst\xc3\xa8mes '
    b'\xe2\x98\x83","version":"1.0.0"}},"context":"techfacts-artifact-signature'
    b'-v1","signature":{"algorithm":"Ed25519","public_key_fingerprint"'
    b':"06e3fd8fda29bb60ab59557de61edb0aecdb231134be30e75b455f8e1b792f'
    b'a9","public_key_ref":"sha256:06e3fd8fda29bb60ab59557de61edb0aecd'
    b'b231134be30e75b455f8e1b792fa9","role":"vendor","signer_identity"'
    b':"vendor@example.com","timestamp":"2026-01-01T00:00:00Z"}}'
)

RSA_PUBLIC_PEM = (
    b"-----BEGIN PUBLIC KEY-----\n"
    b"MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEArJN9wFU1cGG31bq65utN\n"
    b"mCyepu0pzP4NS1L0VrHyowVx7yw6tTk0Gnv2qyfjIYLMqRZfr75vCtAFn59lHQ3P\n"
    b"vqLjN8qM45BpF9O0s4ovwYLoidxQAQrdXQr+nwi6UWp4P+iOafp/RDx0wtR/9vpB\n"
    b"Sqwsz3TZ60xk3DPNvknKD+VEfbiyMYF5FV3LmEll42EFlznEXakmGLVg8rPAbzeT\n"
    b"UwHasBXEgUg9ze3pfgCIVB8YcYceqzaz/u7nx06Ad7wG63wWbqr5e7tbIPGjJE/F\n"
    b"kxAbSS5jeMx1dlzii4smOHBAGh8N/pc8ehMdB9zxFN6mZdj2otP9vQT9ALU7bAGg\n"
    b"aPLnaxdT3724oQG3M0kwNDAmIP8VkA6879NvPRjkZ0PBSJGaYOoERIOzk7/8rIvB\n"
    b"/qSZKxBst+krOK6fO9ky19BxhsCQtn/UF/VkY50qpdf2fF8YawwF+X3Kv0BH/r/j\n"
    b"qTnMHfbPfUbuQNp6FEDSKpl6kNu7KhkaxK0D1KWKAjcca2hppxk4I+8NiB95n0PK\n"
    b"3E7us0AFzb60FVmDYtuyAEcv0gBGhh15AojhrkInWfO+QB5sUNJ3MTGcgoFkR4LF\n"
    b"duf1RFjR1iop2r0DBdgxkUnXCiCSKPA6o3hiQiFYk7a638Q+reNcHzfjf4q+Lj19\n"
    b"vEJcHaCmlPMf2B77ysZO4SUCAwEAAQ==\n"
    b"-----END PUBLIC KEY-----\n"
)

RSA_ENTRY = {
    "algorithm": "RSA-4096",
    "public_key_ref": "sha256:ac1adfa0d3750d6ec76f3b0247e01b0b0aa285616584850b49465b99d27e8e99",
    "role": "auditor",
    "signer_identity": "audit@example.com",
    "timestamp": "2026-01-01T00:00:00Z",
    "public_key_fingerprint": "ac1adfa0d3750d6ec76f3b0247e01b0b0aa285616584850b49465b99d27e8e99",
    "value": "ixTPmGVJNnTK0TvDrYFWvHukMDEVn6qaQRnCMc8wwsh7JdKYq1PZ1++0IFmsPK2htfBYFPRiiIH7SA8j0MyKBO2E0lq/OmXk2dUK9FmppY5ly7ZejEV1ux+d1f1bfswH2hDyaQIJOGP0K7166+0HOxDO3XFYhWypJ0kcyUKPQhGdKEmpTiTrIhPCiE1OCW1YOvWryNny21joMpuMETMXAZg1bz2lBPfH5wRJNkLZXH8iRc1Jrt+k4CX9ZjrLaZNAAvab2H9AqgkkmainntidmlqkQATY33u/iUkUWuRfZP6Ghk5thRd/fAEQreB8kGHb1mbn0ZT5VWvxi6bj4pg37EKVsSfqn7GW7v0m2rTYF6uJsxqC/DbHKNpyYIrX0MuvXz8jXC4NaW8Lfomok+Kr36d9sV98FVVd0zs1odhX6I9IrrK0v2irLOsbTYwz54FOf68aCGKOJ1ESZ7Q/BZeYrsyrOfp04sxNm1WRXicwGS/w+ZfCel17foRvGZODGxuXlMc+yRgJy0h3VQq17Fb5BSEnS8nelH851voFgQWFAq7J6j/HezVS7QafbMsX+lRm3pkhZ1ID94cQEFYgGvEOh6oXLB7tvkV8rZwDXHQFgnScgWAtRO05mY3mCWuXEofR5tyuOa+m4Mep9m+/31HOssY/PVZa/zHlEDsHXCvfjIw=",
}

RSA_SIGNING_INPUT_SHA256 = "88dabd0f563346e6561a34e6ab723651992b1a73389ddecc635d4d4afee3b4a7"


def _ed25519_key() -> ed25519.Ed25519PrivateKey:
    return ed25519.Ed25519PrivateKey.from_private_bytes(bytes.fromhex(RFC8032_TEST1_SEED))


def _ed25519_private_pem() -> bytes:
    return _ed25519_key().private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def _ed25519_public_pem() -> bytes:
    return (
        _ed25519_key()
        .public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    )


def _signed_by_both() -> dict:
    artifact = parse_json(ARTIFACT_TEXT)
    artifact["meta"]["signatures"] = [copy.deepcopy(ED25519_ENTRY), copy.deepcopy(RSA_ENTRY)]
    return artifact


def test_ed25519_signing_input_is_pinned():
    artifact = parse_json(ARTIFACT_TEXT)

    assert CryptoSigner.signing_input(artifact, ED25519_ENTRY) == ED25519_SIGNING_INPUT


def test_ed25519_signature_is_pinned():
    signed = CryptoSigner.sign_artifact(
        parse_json(ARTIFACT_TEXT),
        _ed25519_private_pem(),
        role="vendor",
        signer_identity="vendor@example.com",
        timestamp=SIGNED_AT,
    )

    assert signed["meta"]["signatures"] == [ED25519_ENTRY]


def test_rsa_signing_input_is_pinned():
    artifact = _signed_by_both()

    signing_input = CryptoSigner.signing_input(artifact, RSA_ENTRY)

    assert hashlib.sha256(signing_input).hexdigest() == RSA_SIGNING_INPUT_SHA256


def test_both_vectors_verify():
    results = CryptoSigner.verify_signatures(
        _signed_by_both(), [_ed25519_public_pem(), RSA_PUBLIC_PEM]
    )

    assert [(r.role, r.status) for r in results] == [("vendor", "valid"), ("auditor", "valid")]


def test_any_change_to_the_vector_breaks_both_signatures():
    artifact = _signed_by_both()
    artifact["numbers"][0] = 81

    results = CryptoSigner.verify_signatures(artifact, [_ed25519_public_pem(), RSA_PUBLIC_PEM])

    assert [r.status for r in results] == ["invalid", "invalid"]
