# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""A reference's type comes from the host in its URL, not from text anywhere in the URL."""

import json

import pytest

from techfacts.bom.aggregator import BomAggregator
from techfacts.bom.types import BomType
from techfacts.parsers.urls import url_in_domain
from techfacts.parsers.vex_parser import VexParser

NVD = "https://nvd.nist.gov/vuln/detail/CVE-2024-0001"
NVD_LOOKALIKE = "https://nvd.nist.gov.example.net/vuln/detail/CVE-2024-0001"
NVD_IN_QUERY = "https://example.net/go?to=https://nvd.nist.gov/vuln/detail/CVE-2024-0001"
CISA = "https://www.cisa.gov/news-events/ics-advisories/icsa-24-001-01"
CISA_LOOKALIKE = "https://cisa.gov.example.net/news/1"
GHSA = "https://github.com/advisories/GHSA-1234-5678-9abc"
GHSA_IN_PATH = "https://example.net/github.com/advisories/GHSA-1234-5678-9abc"


@pytest.mark.parametrize(
    ("url", "domain", "expected"),
    [
        (NVD, "nvd.nist.gov", True),
        ("https://NVD.NIST.GOV/vuln/detail/CVE-2024-0001", "nvd.nist.gov", True),
        ("https://nvd.nist.gov:443/vuln/detail/CVE-2024-0001", "nvd.nist.gov", True),
        ("https://nvd.nist.gov./vuln/detail/CVE-2024-0001", "nvd.nist.gov", True),
        (CISA, "cisa.gov", True),
        (NVD_LOOKALIKE, "nvd.nist.gov", False),
        (NVD_IN_QUERY, "nvd.nist.gov", False),
        ("https://nvd.nist.gov@example.net/vuln", "nvd.nist.gov", False),
        (CISA_LOOKALIKE, "cisa.gov", False),
        ("https://notcisa.gov/news/1", "cisa.gov", False),
        ("nvd.nist.gov/vuln/detail/CVE-2024-0001", "nvd.nist.gov", False),
        ("https://[::1", "nvd.nist.gov", False),
        ("", "nvd.nist.gov", False),
        (None, "nvd.nist.gov", False),
    ],
)
def test_url_in_domain_compares_the_host(url, domain, expected):
    assert url_in_domain(url, domain) is expected


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        (GHSA, True),
        ("https://github.com/advisories", True),
        ("https://github.com/someone/advisories", False),
        ("https://github.com/advisoriesX/GHSA-1234-5678-9abc", False),
        (GHSA_IN_PATH, False),
    ],
)
def test_url_in_domain_checks_the_path_from_its_start(url, expected):
    assert url_in_domain(url, "github.com", path="/advisories") is expected


def _write(tmp_path, document) -> str:
    path = tmp_path / "vex.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return str(path)


def _csaf(references: list[dict]) -> dict:
    return {
        "document": {"category": "csaf_vex", "title": "Example advisory"},
        "vulnerabilities": [{"cve": "CVE-2024-0001", "references": references}],
    }


def _cyclonedx_vex(vulnerability: dict) -> dict:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "vulnerabilities": [{"id": "CVE-2024-0001", **vulnerability}],
    }


def _parsed_references(tmp_path, document) -> list[tuple[str, str]]:
    [vulnerability] = VexParser.parse_vex_file(_write(tmp_path, document))
    return [(ref.type, ref.url) for ref in vulnerability.references]


def _aggregated_references(tmp_path, document) -> list[tuple[str, str]]:
    bom_files = [{"path": _write(tmp_path, document), "type": BomType.VEX}]
    profile_data = BomAggregator().aggregate_boms(bom_files)
    [vulnerability] = profile_data["vulnerability_summary"]["detailed_vulnerabilities"]
    return [(ref["type"], ref["url"]) for ref in vulnerability["references"]]


def test_csaf_parser_types_references_by_host(tmp_path):
    document = _csaf(
        [
            {"url": CISA, "summary": "ICSA-24-001-01"},
            {"url": CISA_LOOKALIKE, "summary": "Mirror"},
        ]
    )

    assert _parsed_references(tmp_path, document) == [
        ("nvd", NVD),
        ("ics_cert", CISA),
        ("other", CISA_LOOKALIKE),
    ]


def test_csaf_parser_adds_the_nvd_link_when_a_reference_only_looks_like_nvd(tmp_path):
    document = _csaf([{"url": NVD_LOOKALIKE, "summary": "Mirror"}])

    assert _parsed_references(tmp_path, document) == [("nvd", NVD), ("other", NVD_LOOKALIKE)]


def test_cyclonedx_parser_types_source_and_advisories_by_host(tmp_path):
    document = _cyclonedx_vex(
        {
            "source": {"name": "Mirror", "url": NVD_LOOKALIKE},
            "advisories": [
                {"title": "ICSA-24-001-01", "url": CISA},
                {"title": "Mirror", "url": CISA_LOOKALIKE},
            ],
        }
    )

    assert _parsed_references(tmp_path, document) == [
        ("nvd", NVD),
        ("other", NVD_LOOKALIKE),
        ("ics_cert", CISA),
        ("other", CISA_LOOKALIKE),
    ]


def test_aggregator_types_csaf_references_by_host(tmp_path):
    document = _csaf(
        [
            {"url": NVD, "summary": "NVD"},
            {"url": NVD_LOOKALIKE, "summary": "Mirror"},
            {"url": CISA, "summary": "ICSA-24-001-01"},
            {"url": CISA_LOOKALIKE, "summary": "Mirror"},
        ]
    )

    assert _aggregated_references(tmp_path, document) == [
        ("nvd", NVD),
        ("other", NVD_LOOKALIKE),
        ("ics_cert", CISA),
        ("other", CISA_LOOKALIKE),
    ]


def test_aggregator_types_cyclonedx_advisories_by_host(tmp_path):
    document = _cyclonedx_vex(
        {
            "advisories": [
                {"title": "NVD", "url": NVD},
                {"title": "Mirror", "url": NVD_IN_QUERY},
                {"title": "GHSA", "url": GHSA},
                {"title": "Mirror", "url": GHSA_IN_PATH},
                {"title": "Mirror", "url": CISA_LOOKALIKE},
            ]
        }
    )

    assert _aggregated_references(tmp_path, document) == [
        ("nvd", NVD),
        ("other", NVD_IN_QUERY),
        ("github_advisory", GHSA),
        ("other", GHSA_IN_PATH),
        ("other", CISA_LOOKALIKE),
    ]


def test_aggregator_types_grype_data_sources_by_host(tmp_path):
    document = {
        "descriptor": {"name": "grype"},
        "matches": [
            {
                "vulnerability": {
                    "id": "CVE-2024-0001",
                    "severity": "High",
                    "relatedVulnerabilities": [
                        {"id": "GHSA-1234-5678-9abc", "dataSource": GHSA},
                        {"id": "GHSA-1234-5678-9abc", "dataSource": GHSA_IN_PATH},
                        {"id": "CVE-2024-0001", "dataSource": NVD_LOOKALIKE},
                    ],
                },
                "artifact": {"name": "openssl", "version": "3.0.0"},
            }
        ],
    }

    assert _aggregated_references(tmp_path, document) == [
        ("github_advisory", GHSA),
        ("other", GHSA_IN_PATH),
        ("other", NVD_LOOKALIKE),
    ]
