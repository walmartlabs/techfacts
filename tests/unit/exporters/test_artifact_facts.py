# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""The badge and summary card read vulnerabilities, certificates and BOMs from the artifact.

Where the artifact carries no data, they say so instead of showing a clean result.
"""

import json
from datetime import UTC, datetime, timedelta

from techfacts.exporters.badge import BadgeGenerator
from techfacts.exporters.summary_card import SummaryCardGenerator
from techfacts.version import FORMAT_VERSION

_VEX_SUMMARY = {
    "vulnerability_summary": {"total_vulnerabilities": 3, "critical_count": 1, "high_count": 2}
}


def _certificate(expires_in_days: int) -> dict:
    not_after = datetime.now(UTC) + timedelta(days=expires_in_days)
    return {
        "subject": "CN=gateway",
        "issuer": "CN=Acme CA",
        "notBefore": "2024-01-01T00:00:00Z",
        "notAfter": not_after.isoformat(),
        "signatureAlgorithm": "sha256WithRSAEncryption",
        "keySize": 2048,
    }


def _artifact_path(tmp_path, **profiles):
    """Write an artifact JSON whose one component carries the given security profiles."""
    document = {
        "meta": {"generated_at": "2026-11-02T10:00:00Z", "assurance_level": "SELF_ATTESTED"},
        "product_identity": {"vendor": "Acme", "product_name": "Gateway", "version": "2.4.1"},
        "components": [
            {
                "name": "Gateway OS",
                "type": "OPERATING_SYSTEM",
                "inheritance": ["TF_CORE_V1"],
                "security_profiles": profiles,
            }
        ],
    }
    path = tmp_path / "artifact.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


class TestBadge:
    def test_vulnerabilities_come_from_the_vex_summary(self, tmp_path):
        badge = BadgeGenerator(_artifact_path(tmp_path, observability=_VEX_SUMMARY))
        assert ">1 Critical<" in badge.generate_vulnerability_badge()

    def test_vulnerabilities_without_vex_are_not_reported(self, tmp_path):
        svg = BadgeGenerator(_artifact_path(tmp_path)).generate_vulnerability_badge()

        assert ">Not reported<" in svg
        assert "None Critical" not in svg

    def test_certificates_come_from_the_security_profile(self, tmp_path):
        security = {"certificates": [_certificate(-10), _certificate(400)]}
        badge = BadgeGenerator(_artifact_path(tmp_path, security=security))
        assert ">1 Expired<" in badge.generate_certificate_badge()

    def test_no_certificates_listed(self, tmp_path):
        svg = BadgeGenerator(_artifact_path(tmp_path)).generate_certificate_badge()
        assert ">None listed<" in svg


class TestSummaryCard:
    def test_bom_packages_come_from_the_sbom_summary(self, tmp_path):
        lifecycle = {
            "bom_references": {"sbom": "sbom.cdx.json", "vex": "vex.cdx.json"},
            "sbom_data": {
                "component_count": 1,
                "components": [{"name": "openssl", "version": "3.0.13"}],
            },
        }

        html = SummaryCardGenerator(
            _artifact_path(tmp_path, lifecycle=lifecycle)
        ).generate_html_card()

        assert "openssl" in html
        assert "v3.0.13" in html
        assert ">SBOM</span>" in html
        assert ">VEX</span>" in html

    def test_no_invented_package_counts(self, tmp_path):
        """An SBOM reference without an SBOM summary yields no package numbers."""
        lifecycle = {"bom_references": {"sbom": "sbom.cdx.json"}}

        html = SummaryCardGenerator(
            _artifact_path(tmp_path, lifecycle=lifecycle)
        ).generate_html_card()

        assert "total packages" not in html
        assert "direct dependencies" not in html

    def test_vulnerabilities_and_certificates_without_data(self, tmp_path):
        html = SummaryCardGenerator(_artifact_path(tmp_path)).generate_html_card()

        assert "Not reported" in html
        assert "None listed" in html

    def test_vulnerability_counts(self, tmp_path):
        html = SummaryCardGenerator(
            _artifact_path(tmp_path, observability=_VEX_SUMMARY)
        ).generate_html_card()

        assert "1 Critical" in html
        assert "2 High" in html

    def test_identity_and_footer(self, tmp_path):
        html = SummaryCardGenerator(_artifact_path(tmp_path)).generate_html_card()

        assert "Version 2.4.1" in html
        assert "Generated: 2026-11-02" in html
        assert f"format v{FORMAT_VERSION}" in html

    def test_industrial_protocols_get_no_guessed_port(self, tmp_path):
        """The artifact records no port per protocol, so the card shows none."""
        connectivity = {
            "industrial_protocols": [{"protocol": "PROFINET", "role": "server", "enabled": True}]
        }

        html = SummaryCardGenerator(
            _artifact_path(tmp_path, connectivity=connectivity)
        ).generate_html_card()

        assert "PROFINET" in html
        assert "Port 102" not in html
