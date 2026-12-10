# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""CycloneDX Attestation Exporter.

Converts TechFacts artifacts to CycloneDX 1.6 attestations using the in-toto
Statement format. Enables interoperability with SBOM analysis tools:
- Dependency-Track
- GUAC (Graph for Understanding Artifact Composition)
- Trivy/Grype
- Sigstore Rekor

Attestation Format:
- _type: https://in-toto.io/Statement/v1
- predicateType: https://cyclonedx.org/attestation/v1
- predicate: TechFacts validation results + BOM metadata

Example:
    >>> from techfacts.exporters import CycloneDXExporter
    >>> exporter = CycloneDXExporter()
    >>> attestation = exporter.export_attestation(artifact, baseline_results)
    >>> with open("attestation.json", "w") as f:
    ...     f.write(attestation)
"""

import hashlib
import json
import re
from datetime import UTC, datetime
from typing import Any, Literal

from techfacts.crypto.canonical import canonicalize
from techfacts.models.artifact import LifecycleProfile, TechFactsArtifact
from techfacts.validation.engine import ValidationResult
from techfacts.version import FORMAT_VERSION

# Matches the format version in a $schema URL such as .../schemas/v1.0/artifact.json
_SCHEMA_VERSION_RE = re.compile(r"/v(\d+(?:\.\d+)*)(?:/|$)")

# bom_references keys in the order the attestation lists them, with their BOM type names
_BOM_TYPES = {
    "sbom": "SBOM",
    "cbom": "CBOM",
    "hbom": "HBOM",
    "mbom": "MBOM",
    "obom": "OBOM",
    "saasbom": "SaaSBOM",
    "vex": "VEX",
}


def _as_utc(value: datetime) -> datetime:
    """Read a datetime without a UTC offset as UTC."""
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def format_version_from_schema(schema_url: str) -> str:
    """Return the format version an artifact's ``$schema`` URL names.

    Falls back to the format version this package writes when the URL
    names none.
    """
    match = _SCHEMA_VERSION_RE.search(schema_url)
    return match.group(1) if match else FORMAT_VERSION


class CycloneDXExporter:
    """
    Export TechFacts artifacts as CycloneDX attestations (in-toto format).

    Converts TechFacts validation results to industry-standard in-toto attestations
    with CycloneDX-specific predicates. Supports JSON and YAML output formats.

    Attributes:
        attestation_version: Version of CycloneDX attestation format (default: v1)
    """

    def __init__(self, attestation_version: str = "v1"):
        """
        Initialize CycloneDX exporter.

        Args:
            attestation_version: CycloneDX attestation format version (default: "v1")
        """
        self.attestation_version = attestation_version

    def export_attestation(
        self,
        artifact: TechFactsArtifact,
        baseline_results: dict[str, ValidationResult],
        output_format: Literal["json", "yaml"] = "json",
    ) -> str:
        """
        Convert TechFacts artifact to CycloneDX attestation bundle.

        Generates an in-toto Statement with CycloneDX predicate containing:
        - Baseline validation results
        - Compliance status and deviations
        - BOM metadata (SBOM, CBOM, VEX statistics)
        - Cryptographic asset summary
        - Multi-party signatures

        Args:
            artifact: TechFacts artifact to convert
            baseline_results: ValidationEngine result for each baseline ID
            output_format: Output format ("json" or "yaml")

        Returns:
            Serialized attestation (JSON or YAML string)

        Example:
            >>> exporter = CycloneDXExporter()
            >>> attestation = exporter.export_attestation(
            ...     artifact=my_artifact,
            ...     baseline_results={"TF_CORE_V1": result1, "TF_CRYPTO_ASSURANCE_V1": result2},
            ...     output_format="json"
            ... )
            >>> print(attestation)
            {
              "_type": "https://in-toto.io/Statement/v1",
              "predicateType": "https://cyclonedx.org/attestation/v1",
              ...
            }
        """
        # Build in-toto Statement structure
        statement = {
            "_type": "https://in-toto.io/Statement/v1",
            "subject": self._build_subject(artifact),
            "predicateType": f"https://cyclonedx.org/attestation/{self.attestation_version}",
            "predicate": self._build_predicate(artifact, baseline_results),
        }

        # Serialize based on output format
        if output_format == "json":
            return json.dumps(statement, indent=2, sort_keys=False)
        elif output_format == "yaml":
            import yaml

            return yaml.dump(statement, default_flow_style=False, sort_keys=False)
        else:
            raise ValueError(f"Unsupported output format: {output_format}")

    def _build_subject(self, artifact: TechFactsArtifact) -> list[dict[str, Any]]:
        """
        Name and digest of the artifact this attestation describes.

        The subject names the product and carries the digest of the artifact
        without meta.signatures, which anyone can recompute from the file
        tf-generate writes. It names no BOM file: a BOM path points to a file
        on the vendor's machine, and the exporter has no digest of that file.

        Args:
            artifact: TechFacts artifact

        Returns:
            List of subject descriptors (name + digest)

        Example:
            [
              {
                "name": "Acme Industrial Systems/EdgeGuard X9:5.4.2",
                "digest": {"sha256": "abc123..."}
              }
            ]
        """
        product = artifact.product_identity
        return [
            {
                "name": f"{product.vendor}/{product.product_name}:{product.version}",
                "digest": self._calculate_artifact_digest(artifact),
            }
        ]

    def _calculate_artifact_digest(self, artifact: TechFactsArtifact) -> dict[str, str]:
        """SHA-256 of the RFC 8785 canonical JSON of the artifact, without meta.signatures.

        tf-generate writes this same JSON, so for its artifacts anyone can
        reproduce the digest from the file with an RFC 8785 implementation.
        """
        document = artifact.model_dump(
            mode="json", by_alias=True, exclude_none=True, exclude={"meta": {"signatures"}}
        )
        return {"sha256": hashlib.sha256(canonicalize(document)).hexdigest()}

    def _build_predicate(
        self, artifact: TechFactsArtifact, baseline_results: dict[str, ValidationResult]
    ) -> dict[str, Any]:
        """
        Build CycloneDX attestation predicate.

        The predicate contains TechFacts-specific validation data:
        - Attestation type and timestamp
        - Product metadata
        - Baseline validation results (with deviations)
        - BOM metadata (SBOM, CBOM, VEX statistics)
        - Cryptographic asset summary
        - Multi-party signatures

        Args:
            artifact: TechFacts artifact
            baseline_results: Validation results for each baseline

        Returns:
            Predicate dictionary
        """
        predicate: dict[str, Any] = {
            "attestationType": "techfacts-baseline-validation",
            "timestamp": artifact.meta.generated_at.isoformat(),
            "techfacts_version": format_version_from_schema(artifact.schema_),
        }

        # Add product metadata
        if artifact.product_identity:
            predicate["product"] = {
                "name": artifact.product_identity.product_name,
                "version": artifact.product_identity.version or "unknown",
                "vendor": artifact.product_identity.vendor or "unknown",
            }

        # Add baseline validation results
        predicate["baselines"] = self._convert_baseline_results(baseline_results)

        # Add BOM metadata
        predicate["bom_metadata"] = self._extract_bom_metadata(artifact)

        # Add cryptographic assets summary
        predicate["cryptographic_assets"] = self._extract_crypto_assets(artifact)

        # Add signatures
        predicate["signatures"] = self._extract_signatures(artifact)

        # Add source image reference
        if artifact.meta.source_image:
            predicate["source_image"] = artifact.meta.source_image

        return predicate

    def _convert_baseline_results(
        self, baseline_results: dict[str, ValidationResult]
    ) -> list[dict[str, Any]]:
        """
        Summarize the validation result of each baseline.

        A check that raised (ERROR) verified nothing, and the artifact lists it
        as a deviation, so the summary counts it as a failed control. The
        control counts add up to total_controls.

        Args:
            baseline_results: Validation results per baseline

        Returns:
            List of baseline summaries with compliance status
        """
        baselines = []

        for baseline_id, result in baseline_results.items():
            entry: dict[str, Any] = {"id": baseline_id}
            if result.baseline_version:
                entry["version"] = result.baseline_version
            entry.update(
                {
                    "compliance_status": (
                        "COMPLIANT" if result.is_compliant else "COMPLIANT_WITH_DEVIATIONS"
                    ),
                    "passed_controls": result.passed,
                    "failed_controls": result.failed + result.errors,
                    "manual_controls": result.manual,
                    "info_controls": result.info,
                    "disclosed_controls": result.disclosed,
                    "total_controls": result.total_controls,
                }
            )
            baselines.append(entry)

        return baselines

    def _extract_bom_metadata(self, artifact: TechFactsArtifact) -> dict[str, Any]:
        """
        BOM types, SBOM component count and vulnerability counts of the product.

        Reads the profiles of the artifact's one component. Leaves out BOM
        paths: they point to files on the vendor's machine.

        Args:
            artifact: TechFacts artifact

        Returns:
            BOM metadata summary

        Raises:
            ComponentCountError: The artifact has more than one component.
        """
        profiles = artifact.single_component("the CycloneDX attestation").security_profiles
        metadata: dict[str, Any] = {"total_boms": 0, "bom_types": []}

        lifecycle = profiles.lifecycle
        if lifecycle:
            bom_types = self._bom_types(lifecycle)
            metadata["total_boms"] = len(bom_types)
            metadata["bom_types"] = [{"type": bom_type, "count": 1} for bom_type in bom_types]
            if lifecycle.sbom_data and "component_count" in lifecycle.sbom_data:
                metadata["sbom_components"] = lifecycle.sbom_data["component_count"]

        summary = profiles.observability.vulnerability_summary if profiles.observability else None
        if summary:
            metadata["total_vulnerabilities"] = summary.total_vulnerabilities
            metadata["critical_vulnerabilities"] = summary.critical_count
            metadata["high_vulnerabilities"] = summary.high_count
            metadata["medium_vulnerabilities"] = summary.medium_count
            metadata["low_vulnerabilities"] = summary.low_count

        return metadata

    @staticmethod
    def _bom_types(lifecycle: LifecycleProfile) -> list[str]:
        """BOM types named in bom_references."""
        references = lifecycle.bom_references or {}
        return [bom_type for key, bom_type in _BOM_TYPES.items() if references.get(key)]

    def _extract_crypto_assets(self, artifact: TechFactsArtifact) -> dict[str, Any]:
        """
        Count the product's certificates and the certificates already expired.

        Reads the security profile of the artifact's one component. A
        certificate time without a UTC offset reads as UTC.

        Args:
            artifact: TechFacts artifact

        Returns:
            Crypto asset summary

        Raises:
            ComponentCountError: The artifact has more than one component.
        """
        security = artifact.single_component("the CycloneDX attestation").security_profiles.security
        certificates = (security.certificates if security else None) or []
        now = datetime.now(UTC)
        return {
            "total_certificates": len(certificates),
            "expired_certificates": sum(
                c.not_after is not None and _as_utc(c.not_after) < now for c in certificates
            ),
        }

    def _extract_signatures(self, artifact: TechFactsArtifact) -> list[dict[str, str]]:
        """Metadata of each meta.signatures entry (the value is shortened to a preview)."""
        return [
            {
                "role": sig.role.value,
                "signer": sig.signer_identity,
                "algorithm": sig.algorithm.value,
                "timestamp": sig.timestamp.isoformat(),
                "keyid": sig.public_key_fingerprint or sig.public_key_ref,
                "sig_preview": sig.value[:16] + "...",
            }
            for sig in artifact.meta.signatures
        ]
