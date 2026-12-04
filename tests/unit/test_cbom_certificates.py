# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Certificates in the artifact carry what the CBOM states and nothing else.

A certificate names its public key and signature algorithm by bom-ref. The
artifact follows those refs; where the CBOM states no value the field stays
absent instead of taking a default (2048 bits, today's date, the bom-ref text).
"""

import json
from datetime import UTC, datetime, timedelta

from techfacts.bom.aggregator import BomAggregator
from techfacts.exporters.badge import BadgeGenerator
from techfacts.exporters.summary_card import SummaryCardGenerator
from techfacts.models.artifact import Certificate, SecurityProfile
from techfacts.parsers.cbom_refs import describe_certificate, index_components, key_is_weak
from techfacts.reporting.label_generator import _build_certificate_table_section


def _cbom(*certificates: dict) -> dict:
    """A CBOM with an EC key, an RSA key, two signature algorithms and the given certificates."""
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [
            {
                "type": "cryptographic-asset",
                "bom-ref": "key-ec",
                "name": "ECC P-256 Private Key",
                "cryptoProperties": {
                    "assetType": "private-key",
                    "algorithmProperties": {"primitive": "asymmetric", "curve": "secp256r1"},
                },
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "key-rsa",
                "name": "RSA Private Key",
                "cryptoProperties": {
                    "assetType": "related-crypto-material",
                    "relatedCryptoMaterialProperties": {"type": "public-key", "size": 4096},
                },
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "key-aes",
                "name": "Database Encryption Key",
                "cryptoProperties": {
                    "assetType": "symmetric-key",
                    "algorithmProperties": {
                        "primitive": "block-cipher",
                        "parameterSetIdentifier": "256",
                    },
                },
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "alg-ecdsa",
                "name": "ECDSA with SHA-256",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {"primitive": "signature", "curve": "secp256r1"},
                },
            },
            *certificates,
        ],
    }


def _certificate(**properties) -> dict:
    return {
        "type": "cryptographic-asset",
        "bom-ref": f"cert-{properties.get('subjectName', 'x')}",
        "name": "Certificate",
        "cryptoProperties": {"assetType": "certificate", "certificateProperties": properties},
    }


EC_CERT = _certificate(
    subjectName="CN=gateway.local",
    issuerName="CN=Acme CA",
    notValidBefore="2026-01-01T00:00:00Z",
    notValidAfter="2036-01-01T00:00:00Z",
    signatureAlgorithmRef="alg-ecdsa",
    subjectPublicKeyRef="key-ec",
)


class TestDescribeCertificate:
    def test_follows_the_key_and_algorithm_refs(self):
        cbom = _cbom(EC_CERT)
        cert = describe_certificate(EC_CERT, index_components(cbom))

        assert cert["signatureAlgorithm"] == "ECDSA with SHA-256"
        assert cert["curve"] == "secp256r1"
        assert cert["keySize"] is None  # the CBOM states a curve, not a size

    def test_rsa_key_size_from_related_crypto_material(self):
        rsa_cert = _certificate(subjectName="CN=rsa", subjectPublicKeyRef="key-rsa")
        cert = describe_certificate(rsa_cert, index_components(_cbom(rsa_cert)))

        assert cert["keySize"] == 4096
        assert cert["curve"] is None

    def test_a_symmetric_key_is_not_a_certificate_key(self):
        """A certificate cannot hold a symmetric key; its size is not the certificate's."""
        tde = _certificate(subjectName="CN=tde", subjectPublicKeyRef="key-aes")
        cert = describe_certificate(tde, index_components(_cbom(tde)))

        assert cert["keySize"] is None

    def test_unstated_values_stay_none(self):
        bare = _certificate(subjectName="CN=bare", subjectPublicKeyRef="key-x25519")
        cert = describe_certificate(bare, index_components(_cbom(bare)))

        assert cert["keySize"] is None  # "key-x25519" is a ref, not 25519 bits
        assert cert["issuer"] is None
        assert cert["notBefore"] is None
        assert cert["notAfter"] is None
        assert cert["signatureAlgorithm"] is None


def test_the_aggregator_writes_no_default_key_size_or_date(tmp_path):
    bare = _certificate(subjectName="CN=bare")
    path = tmp_path / "cbom.json"
    path.write_text(json.dumps(_cbom(EC_CERT, bare)), encoding="utf-8")

    certificates = BomAggregator().aggregate_boms([{"path": str(path), "type": None}])["security"][
        "certificates"
    ]

    by_subject = {cert["subject"]: cert for cert in certificates}
    assert by_subject["CN=gateway.local"]["keySize"] is None
    assert by_subject["CN=gateway.local"]["curve"] == "secp256r1"
    assert by_subject["CN=bare"]["notAfter"] is None
    assert by_subject["CN=bare"]["keySize"] is None


def test_the_model_needs_only_a_subject():
    cert = Certificate(subject="CN=bare")
    assert cert.model_dump(by_alias=True, exclude_none=True) == {
        "subject": "CN=bare",
        "certificateFormat": "X.509",
    }


class TestKeyIsWeak:
    def test_ec_keys_use_the_curve_size(self):
        assert key_is_weak(None, "secp256r1") is False
        assert key_is_weak(256, "secp256r1") is False
        assert key_is_weak(None, "secp224r1") is True

    def test_rsa_keys_use_2048(self):
        assert key_is_weak(1024, None) is True
        assert key_is_weak(2048, None) is False

    def test_unknown(self):
        assert key_is_weak(None, None) is None
        assert key_is_weak(None, "an-unknown-curve") is None


class TestLabel:
    def test_ec_certificate_shows_its_curve_and_is_not_weak(self):
        security = SecurityProfile(
            certificates=[
                Certificate(
                    subject="CN=gateway.local",
                    not_after=datetime.now(UTC) + timedelta(days=400),
                    curve="secp256r1",
                )
            ]
        )

        html = _build_certificate_table_section(security)

        assert "key-badge key-ok" in html
        assert ">secp256r1<" in html
        assert "key-weak" not in html

    def test_undated_certificate_is_not_shown_as_valid(self):
        html = _build_certificate_table_section(
            SecurityProfile(certificates=[Certificate(subject="CN=bare")])
        )

        assert '<tr class="cert-undated">' in html
        assert '<td class="cert-status">?</td>' in html
        assert "Not stated" in html


def _artifact_path(tmp_path, security: dict):
    document = {
        "meta": {"generated_at": "2026-11-02T10:00:00Z", "assurance_level": "SELF_ATTESTED"},
        "product_identity": {"vendor": "Acme", "product_name": "Gateway", "version": "2.4.1"},
        "components": [
            {
                "name": "Gateway OS",
                "type": "OPERATING_SYSTEM",
                "inheritance": ["TF_CORE_V1"],
                "security_profiles": {"security": security},
            }
        ],
    }
    path = tmp_path / "artifact.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


class TestBadgeAndCard:
    def test_undated_certificates_are_reported(self, tmp_path):
        path = _artifact_path(tmp_path, {"certificates": [{"subject": "CN=bare"}]})

        assert ">1 Undated<" in BadgeGenerator(path).generate_certificate_badge()
        assert "1 Undated" in SummaryCardGenerator(path).generate_html_card()

    def test_p256_certificate_is_not_a_weak_key(self, tmp_path):
        expiry = (datetime.now(UTC) + timedelta(days=400)).isoformat()
        security = {
            "certificates": [
                {
                    "subject": "CN=gateway.local",
                    "notAfter": expiry,
                    "signatureAlgorithm": "ECDSA with SHA-256",
                    "curve": "secp256r1",
                }
            ]
        }

        summary = SummaryCardGenerator(_artifact_path(tmp_path, security))._get_crypto_summary()

        assert summary["weak_found"] is False
        assert summary["key_sizes"] == ["256-bit"]
        assert "ECDSA with SHA-256" in summary["algorithms"]

    def test_tls_versions_written_as_tlsv(self, tmp_path):
        card = SummaryCardGenerator(_artifact_path(tmp_path, {"tls_versions": ["TLSv1.2"]}))
        summary = card._get_crypto_summary()
        assert summary["algorithms"] == ["TLS 1.2"]
        assert summary["weak_found"] is False

        card = SummaryCardGenerator(_artifact_path(tmp_path, {"tls_versions": ["TLSv1.0"]}))
        assert card._get_crypto_summary()["weak_found"] is True
