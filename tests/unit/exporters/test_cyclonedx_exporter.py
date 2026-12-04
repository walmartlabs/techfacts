# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Unit tests for the CycloneDX attestation exporter."""

import json
from datetime import UTC, datetime, timedelta

import pytest

from techfacts.baselines.registry import BaselineRegistry
from techfacts.crypto.signer import CryptoSigner
from techfacts.exporters.cyclonedx_exporter import CycloneDXExporter
from techfacts.models.artifact import (
    AssuranceLevel,
    Certificate,
    Component,
    ComponentType,
    LifecycleProfile,
    Meta,
    ObservabilityProfile,
    ProductIdentity,
    SecurityProfile,
    SecurityProfiles,
    TechFactsArtifact,
    VendorGovernance,
    VulnerabilitySummary,
)
from techfacts.validation import SystemInventory
from techfacts.validation.engine import ValidationEngine, ValidationResult
from techfacts.version import FORMAT_VERSION, SCHEMA_URL

# A BOM path on the vendor's build machine
_VENDOR_PATH = "/home/vendor-build/boms/device-sbom.json"


@pytest.fixture
def minimal_artifact():
    """Minimal TechFacts artifact for testing."""
    return TechFactsArtifact(
        schema_=SCHEMA_URL,
        meta=Meta(
            generated_at="2026-01-21T12:00:00Z",
            assurance_level=AssuranceLevel.SELF_ATTESTED,
            baseline_standards=["TF_CORE_V1"],
        ),
        product_identity=ProductIdentity(
            product_name="Test Device", version="1.0.0", vendor="Test Vendor"
        ),
        vendor_governance=VendorGovernance(certifications=["ISO-27001"], sdlc_attestation=True),
        components=[
            Component(
                type=ComponentType.OPERATING_SYSTEM,
                name="Test Device",
                inheritance=["TF_CORE_V1"],
                security_profiles=SecurityProfiles(),
            )
        ],
    )


@pytest.fixture
def sample_validation_results():
    """Sample validation results for baseline conversion."""
    return {
        "TF_CORE_V1": ValidationResult(
            baseline_id="TF_CORE_V1",
            target_info={"type": "container", "id": "test-device"},
            passed=9,
            failed=0,
            manual=0,
            total_controls=9,
            errors=0,
            check_results=[],
        )
    }


def _predicate(artifact, baseline_results=None):
    attestation = CycloneDXExporter().export_attestation(
        artifact=artifact, baseline_results=baseline_results or {}, output_format="json"
    )
    return json.loads(attestation)["predicate"]


def _result(**counts):
    """TF_CORE_V1 result with the given status counts; total_controls is their sum."""
    return ValidationResult(
        baseline_id="TF_CORE_V1",
        target_info={},
        total_controls=sum(counts.values()),
        **{"passed": 0, "failed": 0, "manual": 0, "errors": 0, **counts},
    )


def _certificate(not_after):
    return Certificate(
        subject="CN=device",
        issuer="CN=Test Vendor CA",
        not_before=datetime(2025, 1, 1, tzinfo=UTC),
        not_after=not_after,
        signature_algorithm="sha256WithRSAEncryption",
        key_size=2048,
    )


class TestCycloneDXExporter:
    """Test suite for CycloneDX attestation exporter."""

    def test_initialization(self):
        """Test exporter initialization with default version."""
        exporter = CycloneDXExporter()
        assert exporter.attestation_version == "v1"

    def test_initialization_custom_version(self):
        """Test exporter initialization with custom version."""
        exporter = CycloneDXExporter(attestation_version="v2")
        assert exporter.attestation_version == "v2"

    def test_export_minimal_artifact(self, minimal_artifact, sample_validation_results):
        """Export minimal artifact with single baseline."""
        exporter = CycloneDXExporter()

        attestation_json = exporter.export_attestation(
            artifact=minimal_artifact,
            baseline_results=sample_validation_results,
            output_format="json",
        )

        # Parse and validate structure
        attestation = json.loads(attestation_json)

        assert attestation["_type"] == "https://in-toto.io/Statement/v1"
        assert attestation["predicateType"] == "https://cyclonedx.org/attestation/v1"
        assert "subject" in attestation
        assert "predicate" in attestation

        # Verify predicate structure
        predicate = attestation["predicate"]
        assert predicate["attestationType"] == "techfacts-baseline-validation"
        # Accept both Z and +00:00 UTC format
        assert predicate["timestamp"] in ["2026-01-21T12:00:00Z", "2026-01-21T12:00:00+00:00"]
        assert predicate["techfacts_version"] == FORMAT_VERSION

        # Verify product info
        assert predicate["product"]["name"] == "Test Device"
        assert predicate["product"]["version"] == "1.0.0"
        assert predicate["product"]["vendor"] == "Test Vendor"

        # Verify baselines
        assert len(predicate["baselines"]) == 1
        baseline = predicate["baselines"][0]
        assert baseline["id"] == "TF_CORE_V1"
        assert baseline["compliance_status"] == "COMPLIANT"
        assert baseline["passed_controls"] == 9
        assert baseline["failed_controls"] == 0

    def test_subject_is_the_product_and_the_artifact_digest(self, minimal_artifact):
        exporter = CycloneDXExporter()

        assert exporter._build_subject(minimal_artifact) == [
            {
                "name": "Test Vendor/Test Device:1.0.0",
                "digest": exporter._calculate_artifact_digest(minimal_artifact),
            }
        ]

    def test_subject_does_not_name_the_sbom_file(self, minimal_artifact):
        """An SBOM path names a file on the vendor's machine, and the exporter has no digest of it."""
        minimal_artifact.components[0].security_profiles = SecurityProfiles(
            lifecycle=LifecycleProfile(bom_references={"sbom": {"path": _VENDOR_PATH}})
        )

        text = CycloneDXExporter().export_attestation(minimal_artifact, {}, "json")

        [subject] = json.loads(text)["subject"]
        assert subject["name"] == "Test Vendor/Test Device:1.0.0"
        assert _VENDOR_PATH not in text

    def test_subject_digest_calculation(self, minimal_artifact):
        """Calculate correct SHA256 digest of artifact."""
        exporter = CycloneDXExporter()
        digest = exporter._calculate_artifact_digest(minimal_artifact)

        assert "sha256" in digest
        assert len(digest["sha256"]) == 64

        # Verify digest is deterministic (calculate twice)
        digest2 = exporter._calculate_artifact_digest(minimal_artifact)
        assert digest["sha256"] == digest2["sha256"]

    def test_yaml_output_format(self, minimal_artifact, sample_validation_results):
        """Export as YAML instead of JSON."""
        exporter = CycloneDXExporter()

        attestation_yaml = exporter.export_attestation(
            artifact=minimal_artifact,
            baseline_results=sample_validation_results,
            output_format="yaml",
        )

        # Verify YAML structure (basic check)
        assert "_type: https://in-toto.io/Statement/v1" in attestation_yaml
        assert "predicateType: https://cyclonedx.org/attestation/v1" in attestation_yaml
        assert "attestationType: techfacts-baseline-validation" in attestation_yaml

    def test_invalid_output_format(self, minimal_artifact, sample_validation_results):
        """Raise error for unsupported output format."""
        exporter = CycloneDXExporter()

        with pytest.raises(ValueError, match="Unsupported output format"):
            exporter.export_attestation(
                artifact=minimal_artifact,
                baseline_results=sample_validation_results,
                output_format="xml",  # Not supported
            )

    def test_empty_baseline_results(self, minimal_artifact):
        """Handle empty baseline results gracefully."""
        exporter = CycloneDXExporter()

        attestation_json = exporter.export_attestation(
            artifact=minimal_artifact, baseline_results={}, output_format="json"
        )

        attestation = json.loads(attestation_json)
        predicate = attestation["predicate"]

        # Should have empty baselines array
        assert predicate["baselines"] == []

    def test_source_image_inclusion(self, minimal_artifact, sample_validation_results):
        """Include source_image in predicate if available."""
        minimal_artifact.meta.source_image = "docker.io/test-device:1.0.0"

        exporter = CycloneDXExporter()
        attestation_json = exporter.export_attestation(
            artifact=minimal_artifact,
            baseline_results=sample_validation_results,
            output_format="json",
        )

        attestation = json.loads(attestation_json)
        predicate = attestation["predicate"]

        assert predicate["source_image"] == "docker.io/test-device:1.0.0"

    def test_signed_artifact_lists_signature_metadata(
        self, minimal_artifact, sample_validation_results
    ):
        """Each meta.signatures entry appears in the predicate without its full value."""
        private_pem, public_pem = CryptoSigner.generate_keypair("Ed25519")
        document = minimal_artifact.model_dump(mode="json", by_alias=True, exclude_none=True)
        signed = CryptoSigner.sign_artifact(
            document, private_pem, role="vendor", signer_identity="Test Vendor"
        )

        attestation = json.loads(
            CycloneDXExporter().export_attestation(
                artifact=TechFactsArtifact.model_validate(signed),
                baseline_results=sample_validation_results,
                output_format="json",
            )
        )

        [entry] = attestation["predicate"]["signatures"]
        assert entry["role"] == "vendor"
        assert entry["signer"] == "Test Vendor"
        assert entry["algorithm"] == "Ed25519"
        assert entry["keyid"] == CryptoSigner.get_key_fingerprint(public_pem)
        assert entry["sig_preview"] == signed["meta"]["signatures"][0]["value"][:16] + "..."


class TestBaselineSummary:
    """Each baseline entry states what the engine found."""

    def test_version_is_the_baseline_version_the_engine_validated(self, minimal_artifact):
        baseline = BaselineRegistry().get_baseline("TF_CORE_V1")
        inventory = SystemInventory(sbom_ref="s.json", sbom_format="cyclonedx", bom_types=["SBOM"])
        result = ValidationEngine(baseline).validate(inventory)

        [entry] = _predicate(minimal_artifact, {"TF_CORE_V1": result})["baselines"]

        assert entry["version"] == baseline.version

    def test_a_result_without_a_version_states_none(self, minimal_artifact):
        [entry] = _predicate(minimal_artifact, {"TF_CORE_V1": _result(passed=9)})["baselines"]

        assert "version" not in entry

    def test_a_check_that_raised_counts_as_failed(self, minimal_artifact):
        """The artifact lists an ERROR as a deviation, so the attestation counts it as failed."""
        results = {"TF_CORE_V1": _result(passed=8, errors=1)}

        [entry] = _predicate(minimal_artifact, results)["baselines"]

        assert entry["compliance_status"] == "COMPLIANT_WITH_DEVIATIONS"
        assert entry["failed_controls"] == 1

    def test_control_counts_add_up_to_the_total(self, minimal_artifact):
        results = {
            "TF_CORE_V1": _result(passed=3, failed=1, errors=1, manual=2, info=2, disclosed=1)
        }

        [entry] = _predicate(minimal_artifact, results)["baselines"]

        counts = {key: value for key, value in entry.items() if key.endswith("_controls")}
        assert counts == {
            "passed_controls": 3,
            "failed_controls": 2,
            "manual_controls": 2,
            "info_controls": 2,
            "disclosed_controls": 1,
            "total_controls": 10,
        }


class TestBomMetadata:
    """bom_metadata reads the profiles the artifact holds and names no BOM path."""

    def test_bom_types_come_from_bom_references(self, minimal_artifact):
        minimal_artifact.components[0].security_profiles = SecurityProfiles(
            lifecycle=LifecycleProfile(
                bom_references={
                    "vex": "./device-vex.json",
                    "sbom": {"path": _VENDOR_PATH, "format": "cyclonedx"},
                },
                sbom_data={"component_count": 11},
            )
        )

        assert _predicate(minimal_artifact)["bom_metadata"] == {
            "total_boms": 2,
            "bom_types": [{"type": "SBOM", "count": 1}, {"type": "VEX", "count": 1}],
            "sbom_components": 11,
        }

    def test_vulnerability_counts_come_from_the_summary(self, minimal_artifact):
        minimal_artifact.components[0].security_profiles = SecurityProfiles(
            observability=ObservabilityProfile(
                vulnerability_summary=VulnerabilitySummary(
                    total_vulnerabilities=6, critical_count=1, high_count=2, medium_count=3
                )
            )
        )

        metadata = _predicate(minimal_artifact)["bom_metadata"]

        assert {key: value for key, value in metadata.items() if "vulnerabilities" in key} == {
            "total_vulnerabilities": 6,
            "critical_vulnerabilities": 1,
            "high_vulnerabilities": 2,
            "medium_vulnerabilities": 3,
            "low_vulnerabilities": 0,
        }

    def test_empty_profiles_give_zero_counts(self, minimal_artifact):
        predicate = _predicate(minimal_artifact)

        assert predicate["bom_metadata"] == {"total_boms": 0, "bom_types": []}
        assert predicate["cryptographic_assets"] == {
            "total_certificates": 0,
            "expired_certificates": 0,
        }


class TestCryptographicAssets:
    def test_expired_certificates_are_counted(self, minimal_artifact):
        now = datetime.now(UTC)
        minimal_artifact.components[0].security_profiles = SecurityProfiles(
            security=SecurityProfile(
                certificates=[
                    _certificate(now - timedelta(days=1)),
                    _certificate(now + timedelta(days=365)),
                    # A time without an offset reads as UTC
                    _certificate((now - timedelta(days=1)).replace(tzinfo=None)),
                ]
            )
        )

        assert _predicate(minimal_artifact)["cryptographic_assets"] == {
            "total_certificates": 3,
            "expired_certificates": 2,
        }
