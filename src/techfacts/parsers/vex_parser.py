# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""
VEX Parser - Multi-Format Support (CSAF + CycloneDX VEX)

Parses Vulnerability Exploitability eXchange (VEX) documents in industry-standard formats:
- CSAF VEX (OASIS standard, common in OT/ICS) - https://docs.oasis-open.org/csaf/csaf/v2.0/csaf-v2.0.html
- CycloneDX VEX (SBOM extension format) - https://cyclonedx.org/capabilities/vex/

SPEC REFERENCES:
- CSAF 2.0 JSON Schema: https://docs.oasis-open.org/csaf/csaf/v2.0/json_schema/csaf_json_schema.json
- CycloneDX VEX Spec: https://cyclonedx.org/docs/1.6/json/#vulnerabilities

DESIGN PRINCIPLES:
1. Zero external dependencies (no lib4vex, no cyclonedx-python-lib)
2. Spec-driven parsing (follows official schemas)
3. Extract TechFacts-relevant fields (CVE, CVSS, severity, remediation, references)
4. Auto-detect format (CSAF vs CycloneDX VEX)

USAGE:
    from techfacts.parsers.vex_parser import VexParser

    vulnerabilities = VexParser.parse_vex_file("product.vex.json")
    for vuln in vulnerabilities:
        print(f"{vuln.cve_id}: {vuln.severity} (CVSS {vuln.cvss_score})")
"""

import json
from pathlib import Path
from typing import Any

from ..models.artifact import VulnerabilityDetail, VulnerabilityReference
from .timestamps import parse_timestamp
from .urls import url_in_domain


class VexParser:
    """Parse VEX files (CSAF and CycloneDX formats) to extract vulnerability details."""

    @staticmethod
    def parse_vex_file(vex_path: str) -> list[VulnerabilityDetail]:
        """
        Parse a VEX file and extract vulnerability details.

        Auto-detects format (CSAF vs CycloneDX VEX) and extracts:
        - cve_id: CVE identifier
        - severity: critical/high/medium/low/unknown
        - cvss_score: CVSS base score (0-10)
        - cvss_vector: CVSS vector string
        - threat_description: Vulnerability description
        - remediation_guidance: Mitigation/patch guidance
        - affected_versions: List of affected product versions
        - fixed_versions: List of versions with fix
        - references: External links (NVD, ICS-CERT, vendor advisories)

        Args:
            vex_path: Path to VEX JSON file (CSAF or CycloneDX format)

        Returns:
            List of VulnerabilityDetail models
        """
        vex_file = Path(vex_path)
        if not vex_file.exists():
            return []

        try:
            with open(vex_file) as f:
                vex_data = json.load(f)
        except (OSError, json.JSONDecodeError):
            return []

        # Auto-detect format
        if _is_csaf_format(vex_data):
            return _parse_csaf_vex(vex_data)
        elif _is_cyclonedx_vex_format(vex_data):
            return _parse_cyclonedx_vex(vex_data)
        else:
            # Unknown format - try both parsers
            return []

    # =========================================================================
    # PHASE 2: VEX Validation Methods (for TF_VEX_VALIDATION_V1)
    # =========================================================================

    @staticmethod
    def get_kev_vulnerabilities(vex_path: str) -> list[dict]:
        """
        Extract CVEs listed in CISA Known Exploited Vulnerabilities (KEV) catalog.

        Returns list of dicts with: {cve_id, severity, cvss_score, in_kev}
        Used by TF-VEX-001 (No Known Exploited Vulnerabilities)

        KEV indicators (heuristics - full KEV validation requires external API):
        - CSAF: product_status.known_affected or threats[].category == "exploit_status"
        - CycloneDX: analysis.state == "exploited"
        - References containing "cisa.gov/known-exploited-vulnerabilities"
        """
        vex_file = Path(vex_path)
        if not vex_file.exists():
            return []

        try:
            with open(vex_file) as f:
                vex_data = json.load(f)
        except (OSError, json.JSONDecodeError):
            return []

        kev_vulns = []

        # Parse vulnerabilities based on format
        if _is_csaf_format(vex_data):
            for vuln in vex_data.get("vulnerabilities", []):
                cve_id = vuln.get("cve")
                if not cve_id:
                    continue

                # Check for KEV indicators
                in_kev = False

                # Check threats for exploit_status
                for threat in vuln.get("threats", []):
                    category = threat.get("category", "").lower()
                    details = threat.get("details", "").lower()
                    if (
                        "exploit" in category
                        or "known exploit" in details
                        or "actively exploited" in details
                    ):
                        in_kev = True

                # Check references for CISA KEV catalog
                for ref in vuln.get("references", []):
                    url = ref.get("url", "").lower()
                    if "cisa.gov/known-exploited" in url:
                        in_kev = True

                # Check product_status for affected products
                product_status = vuln.get("product_status", {})
                if product_status.get("known_affected") or product_status.get("affected"):
                    # Only mark as KEV if we have explicit exploit evidence
                    pass  # Already checked threats/references

                if in_kev:
                    # Extract CVSS score
                    cvss_score = None
                    severity = "unknown"
                    scores = vuln.get("scores", [])
                    if scores:
                        cvss_v3 = scores[0].get("cvss_v3", {})
                        cvss_score = cvss_v3.get("baseScore")
                        severity = cvss_v3.get("baseSeverity", "unknown").lower()

                    kev_vulns.append(
                        {
                            "cve_id": cve_id,
                            "severity": severity,
                            "cvss_score": cvss_score,
                            "in_kev": True,
                            "exploit_evidence": "CSAF exploit indicators",
                        }
                    )

        elif _is_cyclonedx_vex_format(vex_data):
            for vuln in vex_data.get("vulnerabilities", []):
                cve_id = vuln.get("id")
                if not cve_id:
                    continue

                # Check analysis.state for exploited
                analysis = vuln.get("analysis", {})
                state = analysis.get("state", "").lower()

                in_kev = False
                if state == "exploited":
                    in_kev = True

                # Check advisories for CISA KEV
                for advisory in vuln.get("advisories", []):
                    url = advisory.get("url", "").lower()
                    if "cisa.gov/known-exploited" in url:
                        in_kev = True

                if in_kev:
                    # Extract CVSS score
                    cvss_score = None
                    severity = "unknown"
                    ratings = vuln.get("ratings", [])
                    if ratings:
                        cvss_score = ratings[0].get("score")
                        severity = ratings[0].get("severity", "unknown").lower()

                    kev_vulns.append(
                        {
                            "cve_id": cve_id,
                            "severity": severity,
                            "cvss_score": cvss_score,
                            "in_kev": True,
                            "exploit_evidence": "CycloneDX exploited state",
                        }
                    )

        return kev_vulns

    @staticmethod
    def get_critical_vulnerabilities(vex_path: str, min_cvss: float = 7.0) -> list[dict]:
        """
        Extract CRITICAL/HIGH severity *unpatched* vulnerabilities above CVSS threshold.

        Only returns vulnerabilities where the product is actively affected:
        - product_status == "known_affected" or "affected"
        Excludes resolved/non-applicable statuses:
        - "known_not_affected", "fixed", "not_affected", "first_fixed"

        Args:
            vex_path: Path to VEX file
            min_cvss: Minimum CVSS score threshold (default 7.0 = HIGH)

        Returns list of dicts with: {cve_id, severity, cvss_score, remediation}
        Used by TF-VEX-002 (No Critical Unpatched Vulnerabilities)
        """
        vex_file = Path(vex_path)
        if not vex_file.exists():
            return []

        try:
            with open(vex_file) as f:
                vex_data = json.load(f)
        except (OSError, json.JSONDecodeError):
            return []

        # Resolved statuses — these vulns should not be flagged
        RESOLVED_STATUSES = {"known_not_affected", "fixed", "not_affected", "first_fixed"}

        critical_vulns = []

        if _is_csaf_format(vex_data):
            for vuln in vex_data.get("vulnerabilities", []):
                cve_id = vuln.get("cve")
                if not cve_id:
                    continue

                # Check product_status — skip resolved vulnerabilities
                product_status = vuln.get("product_status", {})
                is_resolved = any(product_status.get(status) for status in RESOLVED_STATUSES)
                # Only flag if product is actively affected (or status is ambiguous)
                is_affected = bool(
                    product_status.get("known_affected")
                    or product_status.get("under_investigation")
                )

                # If explicitly resolved, skip regardless
                if is_resolved and not is_affected:
                    continue

                # Extract CVSS score (robust against ordering and string scores)
                cvss_score = None
                severity = "unknown"
                for s in vuln.get("scores", []) or []:
                    cvss_v3 = s.get("cvss_v3") or s.get("cvss_v31") or {}
                    if not cvss_v3:
                        continue
                    raw_score = cvss_v3.get("baseScore")
                    try:
                        cvss_score = float(raw_score) if raw_score is not None else None
                    except (TypeError, ValueError):
                        cvss_score = None
                    severity = str(cvss_v3.get("baseSeverity", "unknown")).lower()
                    break

                if cvss_score is not None and cvss_score >= min_cvss:
                    # Extract remediation guidance
                    remediation = None
                    for rem in vuln.get("remediations", []) or []:
                        remediation = rem.get("details")
                        break

                    critical_vulns.append(
                        {
                            "cve_id": cve_id,
                            "severity": severity,
                            "cvss_score": cvss_score,
                            "remediation": remediation,
                            "affected_versions": product_status.get("known_affected", []),
                            "fixed_versions": product_status.get("fixed", []),
                        }
                    )

        else:
            # CycloneDX VEX or unknown format — fall back to parse_vex_file
            vulnerabilities = VexParser.parse_vex_file(vex_path)
            for vuln in vulnerabilities:
                if vuln.cvss_score and vuln.cvss_score >= min_cvss:
                    critical_vulns.append(
                        {
                            "cve_id": vuln.cve_id,
                            "severity": vuln.severity,
                            "cvss_score": vuln.cvss_score,
                            "remediation": vuln.remediation_guidance,
                            "affected_versions": vuln.affected_versions,
                            "fixed_versions": vuln.fixed_versions,
                        }
                    )

        return critical_vulns

    @staticmethod
    def get_stale_investigations(vex_path: str, max_age_days: int = 90) -> list[dict]:
        """
        Find vulnerabilities marked "under investigation" for >N days.

        Args:
            vex_path: Path to VEX file
            max_age_days: Maximum acceptable investigation time (default 90 days)

        Returns list of dicts with: {cve_id, days_investigating, last_updated}
        Used by TF-VEX-003 (Timely Vulnerability Response)

        CSAF: vulnerabilities with product_status.under_investigation, aged
            from discovery_date (release_date when discovery_date is absent)
        CycloneDX: vulnerabilities with analysis.state "in_triage", aged from
            the vulnerability's updated field (created when updated is absent)

        Entries without a readable date are skipped.
        """
        vex_file = Path(vex_path)
        if not vex_file.exists():
            return []

        try:
            with open(vex_file) as f:
                vex_data = json.load(f)
        except (OSError, json.JSONDecodeError):
            return []

        from datetime import UTC, datetime, timedelta

        now = datetime.now(UTC)
        max_age = timedelta(days=max_age_days)

        stale_investigations = []

        if _is_csaf_format(vex_data):
            for vuln in vex_data.get("vulnerabilities", []):
                cve_id = vuln.get("cve")
                if not cve_id:
                    continue

                # CSAF marks open investigations in product_status. Remediations
                # (workaround, mitigation, no_fix_planned) are responses.
                if not (vuln.get("product_status") or {}).get("under_investigation"):
                    continue

                since_str = vuln.get("discovery_date") or vuln.get("release_date")
                if not since_str:
                    continue
                try:
                    since = parse_timestamp(since_str)
                except ValueError:
                    continue

                age = now - since
                if age > max_age:
                    stale_investigations.append(
                        {
                            "cve_id": cve_id,
                            "days_investigating": age.days,
                            "last_updated": since.isoformat(),
                            "status": "under_investigation",
                        }
                    )

        elif _is_cyclonedx_vex_format(vex_data):
            for vuln in vex_data.get("vulnerabilities", []):
                cve_id = vuln.get("id")
                if not cve_id:
                    continue

                analysis = vuln.get("analysis", {})
                state = analysis.get("state", "").lower()

                # in_triage is the only open state; not_affected, false_positive,
                # resolved and exploitable are conclusions.
                if state == "in_triage":
                    # Check last updated date
                    updated_str = vuln.get("updated") or vuln.get("created")
                    if updated_str:
                        try:
                            updated = parse_timestamp(updated_str)
                            age = now - updated

                            if age > max_age:
                                stale_investigations.append(
                                    {
                                        "cve_id": cve_id,
                                        "days_investigating": age.days,
                                        "last_updated": updated.isoformat(),
                                        "status": state,
                                    }
                                )
                        except ValueError:
                            pass

        return stale_investigations

    @staticmethod
    def validate_vex_freshness(vex_path: str, max_age_days: int = 180) -> dict:
        """
        Validate VEX document is not stale (last updated within threshold).

        Args:
            vex_path: Path to VEX file
            max_age_days: Maximum acceptable VEX age (default 180 days)

        Returns dict with: {fresh, age_days, last_updated, issues}
        Used by TF-VEX-004 (VEX Freshness)

        CSAF: Check document.tracking.current_release_date
        CycloneDX: Check metadata.timestamp
        """
        vex_file = Path(vex_path)
        if not vex_file.exists():
            return {
                "fresh": False,
                "age_days": None,
                "last_updated": None,
                "issues": ["VEX file not found"],
            }

        try:
            with open(vex_file) as f:
                vex_data = json.load(f)
        except (OSError, json.JSONDecodeError):
            return {
                "fresh": False,
                "age_days": None,
                "last_updated": None,
                "issues": ["Failed to parse VEX file"],
            }

        from datetime import UTC, datetime, timedelta

        now = datetime.now(UTC)
        max_age = timedelta(days=max_age_days)

        last_updated = None
        issues = []

        if _is_csaf_format(vex_data):
            # Extract document tracking date
            tracking = vex_data.get("document", {}).get("tracking", {})
            date_str = tracking.get("current_release_date")

            if not date_str:
                issues.append("No document.tracking.current_release_date found in CSAF VEX")
                return {"fresh": False, "age_days": None, "last_updated": None, "issues": issues}

            try:
                last_updated = parse_timestamp(date_str)
            except ValueError:
                issues.append(f"Invalid date format: {date_str}")
                return {"fresh": False, "age_days": None, "last_updated": None, "issues": issues}

        elif _is_cyclonedx_vex_format(vex_data):
            # Extract metadata timestamp
            metadata = vex_data.get("metadata", {})
            date_str = metadata.get("timestamp")

            if not date_str:
                issues.append("No metadata.timestamp found in CycloneDX VEX")
                return {"fresh": False, "age_days": None, "last_updated": None, "issues": issues}

            try:
                last_updated = parse_timestamp(date_str)
            except ValueError:
                issues.append(f"Invalid date format: {date_str}")
                return {"fresh": False, "age_days": None, "last_updated": None, "issues": issues}

        else:
            issues.append("Unknown VEX format (not CSAF or CycloneDX)")
            return {"fresh": False, "age_days": None, "last_updated": None, "issues": issues}

        # Calculate age
        age = now - last_updated
        age_days = age.days

        if age > max_age:
            issues.append(
                f"VEX document is stale ({age_days} days old, threshold {max_age_days} days)"
            )
            return {
                "fresh": False,
                "age_days": age_days,
                "last_updated": last_updated.isoformat(),
                "issues": issues,
            }

        return {
            "fresh": True,
            "age_days": age_days,
            "last_updated": last_updated.isoformat(),
            "issues": [],
        }


# ============================================================================
# Format Detection
# ============================================================================


def _is_csaf_format(data: dict[str, Any]) -> bool:
    """
    Detect CSAF VEX format by checking for required fields.

    CSAF Structure:
    {
      "document": {...},
      "vulnerabilities": [...]
    }
    """
    return "document" in data and "vulnerabilities" in data


def _is_cyclonedx_vex_format(data: dict[str, Any]) -> bool:
    """
    Detect CycloneDX VEX format by checking for required fields.

    CycloneDX VEX Structure (embedded in BOM):
    {
      "bomFormat": "CycloneDX",
      "specVersion": "1.5",
      "vulnerabilities": [...]
    }
    """
    return (
        data.get("bomFormat") == "CycloneDX" and "specVersion" in data and "vulnerabilities" in data
    )


# ============================================================================
# CSAF VEX Parser (Current Implementation)
# ============================================================================


def _parse_csaf_vex(vex_data: dict[str, Any]) -> list[VulnerabilityDetail]:
    """Parse CSAF format VEX document."""
    vulnerabilities = []

    for vuln in vex_data.get("vulnerabilities", []):
        vuln_detail = _parse_csaf_vulnerability(vuln)
        if vuln_detail:
            vulnerabilities.append(vuln_detail)

    return vulnerabilities


def _parse_csaf_vulnerability(vuln: dict) -> VulnerabilityDetail | None:
    """Parse a single CSAF vulnerability entry."""
    cve_id = vuln.get("cve")
    if not cve_id:
        return None

    # Extract CVSS data
    cvss_score = None
    cvss_vector = None
    severity = "unknown"

    scores = vuln.get("scores", [])
    if scores:
        score_data = scores[0]
        cvss_v3 = score_data.get("cvss_v3", {})
        cvss_score = cvss_v3.get("baseScore")
        cvss_vector = cvss_v3.get("vectorString")
        severity = cvss_v3.get("baseSeverity", "unknown").lower()

    # Extract threat description
    threat_description = None
    threats = vuln.get("threats", [])
    if threats:
        threat_description = threats[0].get("details")

    # Extract remediation guidance
    remediation_guidance = None
    remediations = vuln.get("remediations", [])
    if remediations:
        remediation_guidance = remediations[0].get("details")

    # Extract affected/fixed versions from product_status
    affected_versions = []
    fixed_versions = []
    product_status = vuln.get("product_status", {})

    # CSAF uses product IDs, we'll extract version info if available
    if "known_affected" in product_status:
        affected_versions = product_status["known_affected"]
    if "fixed" in product_status:
        fixed_versions = product_status["fixed"]

    # Extract references
    references = []
    for ref in vuln.get("references", []):
        ref_type = "other"
        summary = ref.get("summary", "Reference")
        url = ref.get("url", "")

        # Classify reference type
        if url_in_domain(url, "nvd.nist.gov"):
            ref_type = "nvd"
        elif url_in_domain(url, "cisa.gov") or "ics-cert" in url.lower():
            ref_type = "ics_cert"
        elif "cert" in summary.lower() or "advisory" in summary.lower():
            ref_type = "vendor_advisory"

        if url:
            references.append(VulnerabilityReference(type=ref_type, summary=summary, url=url))

    # Add NVD link if not present
    has_nvd = any(r.type == "nvd" for r in references)
    if not has_nvd and cve_id:
        references.insert(
            0,
            VulnerabilityReference(
                type="nvd", summary="NVD Database", url=f"https://nvd.nist.gov/vuln/detail/{cve_id}"
            ),
        )

    return VulnerabilityDetail(
        cve_id=cve_id,
        severity=severity,
        cvss_score=cvss_score,
        cvss_vector=cvss_vector,
        threat_description=threat_description,
        remediation_guidance=remediation_guidance,
        affected_versions=affected_versions if affected_versions else None,
        fixed_versions=fixed_versions if fixed_versions else None,
        references=references if references else None,
    )


# ============================================================================
# CycloneDX VEX Parser (NEW)
# ============================================================================


def _parse_cyclonedx_vex(vex_data: dict[str, Any]) -> list[VulnerabilityDetail]:
    """
    Parse CycloneDX VEX format document.

    SPEC: https://cyclonedx.org/docs/1.6/json/#vulnerabilities

    CycloneDX VEX Structure:
    {
      "bomFormat": "CycloneDX",
      "vulnerabilities": [
        {
          "id": "CVE-2024-1234",
          "source": {"name": "NVD", "url": "..."},
          "ratings": [{"score": 7.5, "severity": "high", "vector": "CVSS:3.1/..."}],
          "description": "Vulnerability description",
          "recommendation": "Update to version 1.2.3",
          "advisories": [{"url": "https://..."}],
          "affects": [{"ref": "pkg:...", "versions": [...]}]
        }
      ]
    }
    """
    vulnerabilities = []

    for vuln in vex_data.get("vulnerabilities", []):
        vuln_detail = _parse_cyclonedx_vulnerability(vuln)
        if vuln_detail:
            vulnerabilities.append(vuln_detail)

    return vulnerabilities


def _parse_cyclonedx_vulnerability(vuln: dict[str, Any]) -> VulnerabilityDetail | None:
    """Parse a single CycloneDX vulnerability entry."""
    # Extract CVE ID
    cve_id = vuln.get("id")
    if not cve_id:
        return None

    # Extract CVSS data from ratings array
    cvss_score = None
    cvss_vector = None
    severity = "unknown"

    ratings = vuln.get("ratings", [])
    if ratings:
        # Use first rating (typically highest severity)
        rating = ratings[0]
        cvss_score = rating.get("score")
        severity = rating.get("severity", "unknown").lower()
        cvss_vector = rating.get("vector")

    # Extract description
    threat_description = vuln.get("description")

    # Extract remediation (called "recommendation" in CycloneDX)
    remediation_guidance = vuln.get("recommendation")

    # Extract affected versions from "affects" array
    affected_versions = []
    fixed_versions = []

    for affect in vuln.get("affects", []):
        versions = affect.get("versions", [])
        for version_info in versions:
            version = version_info.get("version")
            status = version_info.get("status", "affected")

            if status == "affected":
                if version:
                    affected_versions.append(version)
            elif status == "unaffected":
                if version:
                    fixed_versions.append(version)

    # Extract references
    references = []

    # Add source reference (usually NVD)
    source = vuln.get("source", {})
    source_name = source.get("name", "")
    source_url = source.get("url", "")
    if source_url:
        ref_type = "nvd" if url_in_domain(source_url, "nvd.nist.gov") else "other"
        references.append(
            VulnerabilityReference(
                type=ref_type, summary=source_name or "Vulnerability Database", url=source_url
            )
        )

    # Add advisory references
    advisories = vuln.get("advisories", [])
    for advisory in advisories:
        url = advisory.get("url", "")
        title = advisory.get("title", "Advisory")

        if url:
            # Classify reference type
            ref_type = "other"
            if url_in_domain(url, "cisa.gov") or "ics-cert" in url.lower():
                ref_type = "ics_cert"
            elif "cert" in title.lower() or "advisory" in title.lower():
                ref_type = "vendor_advisory"

            references.append(VulnerabilityReference(type=ref_type, summary=title, url=url))

    # Ensure NVD link exists if we have a CVE
    has_nvd = any(r.type == "nvd" for r in references)
    if not has_nvd and cve_id and cve_id.startswith("CVE-"):
        references.insert(
            0,
            VulnerabilityReference(
                type="nvd", summary="NVD Database", url=f"https://nvd.nist.gov/vuln/detail/{cve_id}"
            ),
        )

    return VulnerabilityDetail(
        cve_id=cve_id,
        severity=severity,
        cvss_score=cvss_score,
        cvss_vector=cvss_vector,
        threat_description=threat_description,
        remediation_guidance=remediation_guidance,
        affected_versions=affected_versions if affected_versions else None,
        fixed_versions=fixed_versions if fixed_versions else None,
        references=references if references else None,
    )
