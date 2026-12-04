# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""

Unit tests for multi-signature support.

Tests cover:
- SignerRole enum validation
- Signature model with role, identity, timestamp
- Meta.signatures array functionality
- Multi-party signing workflow
- Signature verification
- Key fingerprint generation
"""

import json
from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from techfacts.crypto.signer import CryptoSigner
from techfacts.exceptions import SignatureError
from techfacts.models.artifact import (
    AssuranceLevel,
    Meta,
    Signature,
    SignatureAlgorithm,
    SignerRole,
    TechFactsArtifact,
)

_SIGNED_AT = datetime(2026, 11, 24, 12, 0, tzinfo=UTC)


class TestSignerRole:
    """Test SignerRole enum."""

    def test_signer_role_values(self):
        """Verify all 5 signer roles are available."""
        assert SignerRole.VENDOR.value == "vendor"
        assert SignerRole.AUDITOR.value == "auditor"
        assert SignerRole.BUYER.value == "buyer"
        assert SignerRole.INTEGRATOR.value == "integrator"
        assert SignerRole.THIRD_PARTY.value == "third_party"

    def test_signer_role_from_string(self):
        """SignerRole can be created from string."""
        role = SignerRole("vendor")
        assert role == SignerRole.VENDOR

    def test_invalid_signer_role_raises_error(self):
        """Invalid role string raises ValueError."""
        with pytest.raises(ValueError):
            SignerRole("invalid_role")


class TestSignatureModel:
    """Test enhanced Signature model with multi-signature fields."""

    def test_signature_requires_role(self):
        """Signature must have a role field."""
        with pytest.raises(ValidationError) as exc_info:
            Signature(
                algorithm=SignatureAlgorithm.ED25519,
                value="test_signature",
                public_key_ref="https://example.com/key.pem",
                signer_identity="test@example.com",
                # Missing role field
            )

        assert "role" in str(exc_info.value)

    def test_signature_requires_identity(self):
        """Signature must have signer_identity field."""
        with pytest.raises(ValidationError) as exc_info:
            Signature(
                algorithm=SignatureAlgorithm.ED25519,
                value="test_signature",
                public_key_ref="https://example.com/key.pem",
                role=SignerRole.VENDOR,
                # Missing signer_identity
            )

        assert "signer_identity" in str(exc_info.value)

    def test_signature_requires_timestamp(self):
        """A signature states when it was made; the model does not invent a time."""
        with pytest.raises(ValidationError, match="timestamp"):
            Signature(
                algorithm=SignatureAlgorithm.ED25519,
                value="test_signature",
                public_key_ref="https://example.com/key.pem",
                role=SignerRole.VENDOR,
                signer_identity="vendor@example.com",
            )

    def test_signature_with_all_fields(self):
        """Signature can be created with all optional fields."""
        now = datetime.now(UTC)
        fingerprint = "ab" * 32
        sig = Signature(
            algorithm=SignatureAlgorithm.RSA_4096,
            value="base64_signature_here",
            public_key_ref=f"sha256:{fingerprint}",
            role=SignerRole.AUDITOR,
            signer_identity="auditor@firm.com",
            timestamp=now,
            public_key_fingerprint=fingerprint,
        )

        assert sig.role == SignerRole.AUDITOR
        assert sig.signer_identity == "auditor@firm.com"
        assert sig.timestamp == now
        assert sig.public_key_fingerprint == fingerprint

    @pytest.mark.parametrize("fingerprint", ["abc123def456", "g" * 64, "ab" * 33])
    def test_fingerprint_must_be_a_sha256_hex_digest(self, fingerprint):
        """public_key_fingerprint holds exactly 64 hex digits."""
        with pytest.raises(ValidationError, match="public_key_fingerprint"):
            Signature(
                algorithm=SignatureAlgorithm.ED25519,
                value="sig",
                public_key_ref="https://example.com/key.pem",
                role=SignerRole.VENDOR,
                signer_identity="vendor@example.com",
                timestamp=_SIGNED_AT,
                public_key_fingerprint=fingerprint,
            )


class TestMetaSignaturesArray:
    """Test Meta model with signatures array."""

    def test_signatures_defaults_to_empty_list(self):
        """Meta.signatures defaults to empty list."""
        meta = Meta(
            assurance_level=AssuranceLevel.SELF_ATTESTED,
            baseline_standards=["TF_CORE_V1"],
        )

        assert isinstance(meta.signatures, list)
        assert len(meta.signatures) == 0

    def test_can_add_multiple_signatures(self):
        """Multiple signatures can be added to signatures array."""
        meta = Meta(
            assurance_level=AssuranceLevel.THIRD_PARTY_AUDITED,
            baseline_standards=["TF_CORE_V1"],
        )

        # Add vendor signature
        vendor_sig = Signature(
            algorithm=SignatureAlgorithm.ED25519,
            value="vendor_sig",
            public_key_ref="vendor_key",
            role=SignerRole.VENDOR,
            signer_identity="vendor@example.com",
            timestamp=_SIGNED_AT,
        )
        meta.signatures.append(vendor_sig)

        # Add auditor signature
        auditor_sig = Signature(
            algorithm=SignatureAlgorithm.ED25519,
            value="auditor_sig",
            public_key_ref="auditor_key",
            role=SignerRole.AUDITOR,
            signer_identity="auditor@firm.com",
            timestamp=_SIGNED_AT,
        )
        meta.signatures.append(auditor_sig)

        assert len(meta.signatures) == 2
        assert meta.signatures[0].role == SignerRole.VENDOR
        assert meta.signatures[1].role == SignerRole.AUDITOR

    def test_signatures_serialization(self):
        """Signatures array serializes correctly to JSON."""
        meta = Meta(
            assurance_level=AssuranceLevel.THIRD_PARTY_AUDITED,
            baseline_standards=["TF_CORE_V1"],
        )

        sig = Signature(
            algorithm=SignatureAlgorithm.ED25519,
            value="test_sig",
            public_key_ref="test_key",
            role=SignerRole.VENDOR,
            signer_identity="vendor@example.com",
            timestamp=_SIGNED_AT,
        )
        meta.signatures.append(sig)

        # Serialize to dict
        meta_dict = meta.model_dump(by_alias=True)

        assert "signatures" in meta_dict
        assert len(meta_dict["signatures"]) == 1
        assert meta_dict["signatures"][0]["role"] == "vendor"
        assert meta_dict["signatures"][0]["signer_identity"] == "vendor@example.com"


class TestCryptoSignerMultiSignature:
    """Test CryptoSigner methods for multi-signature workflows."""

    def test_get_key_fingerprint_from_private_key(self):
        """get_key_fingerprint() generates SHA-256 fingerprint from private key."""
        private_pem, _ = CryptoSigner.generate_keypair("Ed25519")

        fingerprint = CryptoSigner.get_key_fingerprint(private_pem, is_private=True)

        assert isinstance(fingerprint, str)
        assert len(fingerprint) == 64  # SHA-256 hex = 64 chars

    def test_get_key_fingerprint_from_public_key(self):
        """get_key_fingerprint() generates SHA-256 fingerprint from public key."""
        _, public_pem = CryptoSigner.generate_keypair("Ed25519")

        fingerprint = CryptoSigner.get_key_fingerprint(public_pem, is_private=False)

        assert isinstance(fingerprint, str)
        assert len(fingerprint) == 64

    def test_private_and_public_fingerprints_match(self):
        """Fingerprints from private and public keys match."""
        private_pem, public_pem = CryptoSigner.generate_keypair("Ed25519")

        private_fingerprint = CryptoSigner.get_key_fingerprint(private_pem, is_private=True)
        public_fingerprint = CryptoSigner.get_key_fingerprint(public_pem, is_private=False)

        assert private_fingerprint == public_fingerprint


class TestMultiSignatureWorkflow:
    """Test complete multi-signature workflows."""

    def test_sign_artifact_with_multiple_roles(self):
        """Multiple parties can sign the same artifact."""
        # Create minimal artifact
        artifact_dict = {
            "$schema": "https://github.com/walmartlabs/techfacts/blob/main/docs/schemas/v1.0/artifact.json",
            "product_identity": {
                "vendor": "Test Corp",
                "product_name": "Test Product",
                "version": "1.0.0",
                "model": "TP-1000",
                "release_date": "2024-01-01",
            },
            "vendor_governance": {
                "vendor_name": "Test Corp",
                "contact_email": "security@testcorp.com",
                "sdlc_attestation": True,
            },
            "components": [
                {
                    "name": "Operating System",
                    "type": "OPERATING_SYSTEM",
                    "version": "1.0",
                    "inheritance": ["TF_CORE_V1"],
                    "security_profiles": {},
                }
            ],
            "meta": {
                "assurance_level": "SELF_ATTESTED",
                "baseline_standards": ["TF_CORE_V1"],
                "generation_timestamp": datetime.now(UTC).isoformat(),
            },
        }

        document = TechFactsArtifact(**artifact_dict).model_dump(
            mode="json", by_alias=True, exclude_none=True
        )
        vendor_private, vendor_public = CryptoSigner.generate_keypair("Ed25519")
        auditor_private, auditor_public = CryptoSigner.generate_keypair("Ed25519")

        signed = CryptoSigner.sign_artifact(
            document, vendor_private, role="vendor", signer_identity="vendor@testcorp.com"
        )
        signed = CryptoSigner.sign_artifact(
            signed, auditor_private, role="auditor", signer_identity="auditor@securityfirm.com"
        )

        artifact = TechFactsArtifact.model_validate(signed)
        assert [s.role for s in artifact.meta.signatures] == [SignerRole.VENDOR, SignerRole.AUDITOR]
        results = CryptoSigner.verify_signatures(signed, [vendor_public, auditor_public])
        assert [r.status for r in results] == ["valid", "valid"]

    def test_artifact_serialization_with_signatures(self):
        """Artifact with multiple signatures serializes correctly."""
        artifact_dict = {
            "$schema": "https://github.com/walmartlabs/techfacts/blob/main/docs/schemas/v1.0/artifact.json",
            "product_identity": {
                "vendor": "Test Corp",
                "product_name": "Test Product",
                "version": "1.0.0",
                "model": "TP-1000",
                "release_date": "2024-01-01",
            },
            "vendor_governance": {
                "vendor_name": "Test Corp",
                "contact_email": "security@testcorp.com",
                "sdlc_attestation": True,
            },
            "components": [
                {
                    "name": "Operating System",
                    "type": "OPERATING_SYSTEM",
                    "version": "1.0",
                    "inheritance": ["TF_CORE_V1"],
                    "security_profiles": {},
                }
            ],
            "meta": {
                "assurance_level": "THIRD_PARTY_AUDITED",
                "baseline_standards": ["TF_CORE_V1"],
                "generation_timestamp": datetime.now(UTC).isoformat(),
                "signatures": [
                    {
                        "algorithm": "Ed25519",
                        "value": "vendor_signature_base64",
                        "public_key_ref": "sha256:vendor_fingerprint",
                        "role": "vendor",
                        "signer_identity": "vendor@corp.com",
                        "timestamp": datetime.now(UTC).isoformat(),
                    },
                    {
                        "algorithm": "Ed25519",
                        "value": "auditor_signature_base64",
                        "public_key_ref": "sha256:auditor_fingerprint",
                        "role": "auditor",
                        "signer_identity": "auditor@firm.com",
                        "timestamp": datetime.now(UTC).isoformat(),
                    },
                ],
            },
        }

        artifact = TechFactsArtifact(**artifact_dict)

        # Serialize to JSON
        artifact_json = artifact.model_dump_json(by_alias=True, exclude_none=True)

        # Parse back
        parsed = json.loads(artifact_json)

        assert "meta" in parsed
        assert "signatures" in parsed["meta"]
        assert len(parsed["meta"]["signatures"]) == 2
        assert parsed["meta"]["signatures"][0]["role"] == "vendor"
        assert parsed["meta"]["signatures"][1]["role"] == "auditor"

    def test_pre_1_0_single_signature_field_is_ignored(self):
        """Format 1.0 dropped meta.signature; such artifacts load as unsigned."""
        artifact_dict = {
            "$schema": "https://github.com/walmartlabs/techfacts/blob/main/docs/schemas/v1.0/artifact.json",
            "product_identity": {
                "vendor": "Test Corp",
                "product_name": "Test Product",
                "version": "1.0.0",
                "model": "TP-1000",
                "release_date": "2024-01-01",
            },
            "vendor_governance": {
                "vendor_name": "Test Corp",
                "contact_email": "security@testcorp.com",
                "sdlc_attestation": True,
            },
            "components": [
                {
                    "name": "Operating System",
                    "type": "OPERATING_SYSTEM",
                    "version": "1.0",
                    "inheritance": ["TF_CORE_V1"],
                    "security_profiles": {},
                }
            ],
            "meta": {
                "assurance_level": "SELF_ATTESTED",
                "baseline_standards": ["TF_CORE_V1"],
                "generation_timestamp": datetime.now(UTC).isoformat(),
                # Pre-1.0 single signature field
                "signature": {
                    "algorithm": "Ed25519",
                    "value": "legacy_signature_base64",
                    "public_key_ref": "https://example.com/key.pem",
                    "role": "vendor",
                    "signer_identity": "legacy@example.com",
                },
            },
        }

        artifact = TechFactsArtifact(**artifact_dict)

        assert not hasattr(artifact.meta, "signature")
        assert artifact.meta.signatures == []


class TestSignatureEdgeCases:
    """Test edge cases and error handling."""

    def test_generate_keypair_with_unsupported_algorithm(self):
        """generate_keypair() raises error for unsupported algorithm."""
        with pytest.raises(SignatureError) as exc_info:
            CryptoSigner.generate_keypair("UNSUPPORTED_ALGO")

        assert "Unsupported algorithm" in str(exc_info.value)

    def test_get_fingerprint_with_invalid_key(self):
        """get_key_fingerprint() raises error for invalid key."""
        with pytest.raises(SignatureError) as exc_info:
            CryptoSigner.get_key_fingerprint(b"not_a_real_key", is_private=True)

        assert "Failed to generate key fingerprint" in str(exc_info.value)

    def test_empty_signatures_array_serializes_correctly(self):
        """Empty signatures array serializes as []."""
        meta = Meta(
            assurance_level=AssuranceLevel.SELF_ATTESTED,
            baseline_standards=["TF_CORE_V1"],
        )

        meta_dict = meta.model_dump(by_alias=True)

        assert meta_dict["signatures"] == []

    def test_timestamp_parses_as_utc(self):
        """The Z suffix that tf-sign writes parses as an aware UTC time."""
        sig = Signature.model_validate(
            {
                "algorithm": "Ed25519",
                "value": "test",
                "public_key_ref": "test",
                "role": "vendor",
                "signer_identity": "test@example.com",
                "timestamp": "2026-11-24T12:00:00Z",
            }
        )

        assert sig.timestamp == _SIGNED_AT
        assert sig.timestamp.utcoffset() == timedelta(0)


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
