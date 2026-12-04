# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""tf-generate writes each export file, and each export agrees with the artifact."""

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from click.testing import CliRunner

from techfacts.baselines.registry import BaselineRegistry
from techfacts.cli.commands.generate_cmd import generate
from techfacts.crypto.canonical import canonicalize
from techfacts.parsers.timestamps import parse_timestamp

_REPO_ROOT = Path(__file__).resolve().parents[3]
_GOLD = _REPO_ROOT / "examples" / "templates" / "gold-standard-full-coverage.json"


@pytest.fixture(scope="module")
def gold_exports(tmp_path_factory):
    """Artifact and attestation tf-generate writes for the gold-standard template."""
    out = tmp_path_factory.mktemp("exports")
    result = CliRunner().invoke(
        generate,
        [
            "--input",
            str(_GOLD),
            "--all-baselines",
            "--no-interactive",
            "--no-sign",
            "--output",
            str(out / "artifact.json"),
            "--export-cyclonedx",
            str(out / "attestation.json"),
        ],
    )
    assert result.exit_code == 0, result.output
    return {
        "artifact": json.loads((out / "artifact.json").read_text()),
        "attestation_text": (out / "attestation.json").read_text(),
    }


class TestCycloneDXAttestation:
    def test_subject_is_the_artifact_file(self, gold_exports):
        """Anyone can recompute the subject digest from the artifact file."""
        artifact = gold_exports["artifact"]
        attestation = json.loads(gold_exports["attestation_text"])
        unsigned = {**artifact, "meta": {**artifact["meta"]}}
        unsigned["meta"].pop("signatures", None)
        product = artifact["product_identity"]

        [subject] = attestation["subject"]

        assert subject["name"] == (
            f"{product['vendor']}/{product['product_name']}:{product['version']}"
        )
        assert subject["digest"] == {"sha256": hashlib.sha256(canonicalize(unsigned)).hexdigest()}

    def test_baselines_carry_their_registry_versions(self, gold_exports):
        artifact = gold_exports["artifact"]
        baselines = json.loads(gold_exports["attestation_text"])["predicate"]["baselines"]
        registry = BaselineRegistry()

        assert [b["id"] for b in baselines] == artifact["meta"]["baseline_standards"]
        for entry in baselines:
            assert entry["version"] == registry.get_baseline(entry["id"]).version

    def test_baseline_status_matches_the_artifact(self, gold_exports):
        """A baseline under 100% in the artifact shows deviations in the attestation."""
        compliance = gold_exports["artifact"]["components"][0]["baseline_compliance"]
        baselines = json.loads(gold_exports["attestation_text"])["predicate"]["baselines"]

        assert {b["id"]: b["compliance_status"] for b in baselines} == {
            baseline_id: "COMPLIANT" if percent == 100.0 else "COMPLIANT_WITH_DEVIATIONS"
            for baseline_id, percent in compliance.items()
        }

    def test_bom_metadata_matches_the_artifact(self, gold_exports):
        profiles = gold_exports["artifact"]["components"][0]["security_profiles"]
        vulnerabilities = profiles["observability"]["vulnerability_summary"]
        metadata = json.loads(gold_exports["attestation_text"])["predicate"]["bom_metadata"]

        assert sorted(t["type"] for t in metadata["bom_types"]) == sorted(
            ["SBOM", "CBOM", "HBOM", "MBOM", "OBOM", "SaaSBOM", "VEX"]
        )
        assert metadata["total_boms"] == 7
        assert metadata["sbom_components"] == profiles["lifecycle"]["sbom_data"]["component_count"]
        assert metadata["total_vulnerabilities"] == vulnerabilities["total_vulnerabilities"]
        assert metadata["critical_vulnerabilities"] == vulnerabilities["critical_count"]
        assert metadata["high_vulnerabilities"] == vulnerabilities["high_count"]
        assert metadata["medium_vulnerabilities"] == vulnerabilities["medium_count"]
        assert metadata["low_vulnerabilities"] == vulnerabilities["low_count"]

    def test_certificate_counts_match_the_artifact(self, gold_exports):
        certificates = gold_exports["artifact"]["components"][0]["security_profiles"]["security"][
            "certificates"
        ]
        crypto = json.loads(gold_exports["attestation_text"])["predicate"]["cryptographic_assets"]
        now = datetime.now(UTC)
        expired = sum(parse_timestamp(c["notAfter"]) < now for c in certificates)

        assert crypto == {"total_certificates": len(certificates), "expired_certificates": expired}

    def test_attestation_names_no_local_path(self, gold_exports):
        """BOM paths are local to the vendor's machine; the attestation leaves them out."""
        text = gold_exports["attestation_text"]
        assert str(_REPO_ROOT) not in text
        assert "../bom/" not in text
