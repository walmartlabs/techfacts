# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Control checkers for TF_VEX_VALIDATION_V1 baseline.

This baseline validates vulnerability management from VEX data, enforcing:
- No Known Exploited Vulnerabilities (CISA KEV catalog)
- No critical unpatched vulnerabilities (CVSS >= 9.0)
- Timely vulnerability response (<90 days from disclosure)
- VEX freshness (<180 days old)

All checks are BOM-based (static validation) - no runtime access required.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from techfacts.parsers.vex_parser import VexParser
from techfacts.validation.engine import CheckResult, ControlChecker

if TYPE_CHECKING:
    from techfacts.validation.engine import ControlCheckResult
    from techfacts.validation.file_loaders import SystemInventory


class NoKEVVulnerabilitiesChecker(ControlChecker):
    """
    TF-VEX-001: No Known Exploited Vulnerabilities (KEV)

    Validates that device has ZERO vulnerabilities listed in CISA's
    Known Exploited Vulnerabilities (KEV) catalog.

    Rationale: KEV vulnerabilities have active exploits in the wild.
    Attackers prioritize these CVEs because exploitation code is public.

    Detection heuristics (from VEX data):
    - CSAF: threats[].category == "exploit_status" or references to CISA KEV
    - CycloneDX: analysis.state == "exploited"

    NOTE: Full KEV validation requires external CISA API lookup.
    This checker uses VEX metadata as proxy indicators.

    Data Source: VEX (CSAF or CycloneDX format)
    """

    def check(self, inventory: SystemInventory) -> ControlCheckResult:
        """Check for Known Exploited Vulnerabilities."""
        vex_path = inventory.vex_ref

        if not vex_path:
            return self._create_result(
                status=CheckResult.MANUAL,
                message="No VEX provided - cannot validate exploit status",
                details={
                    "guidance": "Provide VEX file with vulnerability exploit metadata",
                    "cisa_kev_url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                },
            )

        # Extract KEV vulnerabilities from VEX
        kev_vulns = VexParser.get_kev_vulnerabilities(vex_path)

        if not kev_vulns:
            return self._create_result(
                status=CheckResult.PASS,
                message="No Known Exploited Vulnerabilities detected",
                details={
                    "vex_ref": vex_path,
                    "validation_method": "VEX exploit indicators (threats, analysis.state)",
                },
            )

        # CRITICAL FAILURE - KEV vulnerabilities found
        return self._create_result(
            status=CheckResult.FAIL,
            message=f"Found {len(kev_vulns)} Known Exploited Vulnerability(ies)",
            details={
                "kev_vulnerabilities": kev_vulns,
                "severity": "CRITICAL - Active exploits exist for these CVEs",
                "remediation": "Patch immediately or implement compensating controls",
                "cisa_guidance": "CISA requires federal agencies to patch KEV CVEs within 14-21 days",
                "cisa_kev_url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            },
        )


class NoCriticalVulnerabilitiesChecker(ControlChecker):
    """
    TF-VEX-002: No Critical Unpatched Vulnerabilities

    Validates that device has no unpatched vulnerabilities with CVSS >= 9.0.

    CVSS Severity Levels (CVSS v3.1):
    - CRITICAL: 9.0-10.0 (remote code execution, privilege escalation)
    - HIGH: 7.0-8.9 (significant impact)
    - MEDIUM: 4.0-6.9 (moderate impact)
    - LOW: 0.1-3.9 (minimal impact)

    Rationale: CVSS 9.0+ vulnerabilities allow complete system compromise.
    These must be patched or documented with compensating controls.

    Data Source: VEX ratings[].score (CVSS base score)
    """

    CRITICAL_THRESHOLD = 9.0
    HIGH_THRESHOLD = 7.0

    def check(self, inventory: SystemInventory) -> ControlCheckResult:
        """Check for critical vulnerabilities."""
        vex_path = inventory.vex_ref

        if not vex_path:
            return self._create_result(
                status=CheckResult.MANUAL,
                message="No VEX provided - cannot validate vulnerability severity",
                details={"guidance": "Provide VEX file with CVSS scores"},
            )

        # Extract critical vulnerabilities (CVSS >= 9.0)
        critical_vulns = VexParser.get_critical_vulnerabilities(
            vex_path, min_cvss=self.CRITICAL_THRESHOLD
        )

        if not critical_vulns:
            # No critical vulnerabilities - check for HIGH severity
            high_vulns = VexParser.get_critical_vulnerabilities(
                vex_path, min_cvss=self.HIGH_THRESHOLD
            )

            if not high_vulns:
                return self._create_result(
                    status=CheckResult.PASS,
                    message="No critical or high severity vulnerabilities",
                    details={"vex_ref": vex_path, "cvss_threshold": self.CRITICAL_THRESHOLD},
                )

            # HIGH severity vulnerabilities - informational warning
            return self._create_result(
                status=CheckResult.INFO,
                message=f"Found {len(high_vulns)} HIGH severity vulnerability(ies) (CVSS 7.0-8.9)",
                details={
                    "high_vulnerabilities": high_vulns,
                    "guidance": "HIGH severity CVEs should be patched in next maintenance window",
                    "cvss_threshold": self.HIGH_THRESHOLD,
                },
            )

        # CRITICAL vulnerabilities found - FAIL
        return self._create_result(
            status=CheckResult.FAIL,
            message=f"Found {len(critical_vulns)} CRITICAL vulnerability(ies) (CVSS >= 9.0)",
            details={
                "critical_vulnerabilities": critical_vulns,
                "severity": "CRITICAL - Vulnerabilities allow complete system compromise",
                "remediation": "Patch immediately or document compensating controls",
                "compliance_impact": "May violate PCI-DSS, HIPAA, or NIS2 requirements",
                "cvss_reference": "CVSS v3.1 Specification Guide",
            },
        )


class TimelyVulnerabilityResponseChecker(ControlChecker):
    """
    TF-VEX-003: Timely Vulnerability Response

    Validates that vulnerabilities are not stuck "under investigation" for >90 days.

    VEX Status Lifecycle:
    1. Affected (disclosed) → 0-30 days acceptable
    2. Under Investigation → 30-90 days acceptable
    3. Workaround/Mitigation → 90+ days if patch unavailable
    4. Fixed → Patched

    Rationale: Stale vulnerability investigations indicate poor security hygiene.
    Organizations should respond to CVEs within 90 days (patch or mitigation).

    Detection:
    - CSAF: product_status.under_investigation + discovery_date (or
      release_date) > 90 days
    - CycloneDX: analysis.state == "in_triage" + updated (or created) > 90 days

    Data Source: VEX vulnerability dates
    """

    MAX_INVESTIGATION_DAYS = 90

    def check(self, inventory: SystemInventory) -> ControlCheckResult:
        """Check for stale vulnerability investigations."""
        vex_path = inventory.vex_ref

        if not vex_path:
            return self._create_result(
                status=CheckResult.MANUAL,
                message="No VEX provided - cannot validate response timeliness",
                details={"guidance": "Provide VEX with remediation timestamps"},
            )

        # Extract stale investigations
        stale_investigations = VexParser.get_stale_investigations(
            vex_path, max_age_days=self.MAX_INVESTIGATION_DAYS
        )

        if not stale_investigations:
            return self._create_result(
                status=CheckResult.PASS,
                message=f"All vulnerabilities responded to within {self.MAX_INVESTIGATION_DAYS} days",
                details={"vex_ref": vex_path, "max_age_threshold": self.MAX_INVESTIGATION_DAYS},
            )

        # Stale investigations found - FAIL
        return self._create_result(
            status=CheckResult.FAIL,
            message=f"Found {len(stale_investigations)} vulnerability(ies) under investigation >{self.MAX_INVESTIGATION_DAYS} days",
            details={
                "stale_investigations": stale_investigations,
                "severity": "MEDIUM - Poor vulnerability management hygiene",
                "remediation": "Resolve investigations: deploy patch, workaround, or risk acceptance",
                "compliance_impact": "May violate SLA requirements for vulnerability response",
                "max_age_threshold": self.MAX_INVESTIGATION_DAYS,
            },
        )


class VexFreshnessChecker(ControlChecker):
    """
    TF-VEX-004: VEX Document Freshness

    Validates that VEX document was updated within the last 180 days.

    Rationale: Stale VEX documents don't reflect current vulnerability posture.
    New CVEs are disclosed daily - VEX should be regenerated quarterly.

    Industry Standards:
    - NIST: Scan monthly, update SBOM/VEX quarterly
    - PCI-DSS: Scan quarterly minimum
    - CISA: Scan continuously for critical infrastructure

    Detection:
    - CSAF: document.tracking.current_release_date
    - CycloneDX: metadata.timestamp

    Data Source: VEX document metadata timestamps
    """

    MAX_VEX_AGE_DAYS = 180  # 6 months

    def check(self, inventory: SystemInventory) -> ControlCheckResult:
        """Check VEX document age."""
        vex_path = inventory.vex_ref

        if not vex_path:
            return self._create_result(
                status=CheckResult.MANUAL,
                message="No VEX provided - cannot validate freshness",
                details={"guidance": "Provide VEX file with document timestamp"},
            )

        # Validate VEX freshness
        freshness = VexParser.validate_vex_freshness(vex_path, max_age_days=self.MAX_VEX_AGE_DAYS)

        if freshness["fresh"]:
            return self._create_result(
                status=CheckResult.PASS,
                message=f"VEX document is fresh ({freshness['age_days']} days old)",
                details={
                    "last_updated": freshness["last_updated"],
                    "age_days": freshness["age_days"],
                    "max_age_threshold": self.MAX_VEX_AGE_DAYS,
                    "vex_ref": vex_path,
                },
            )

        # VEX is stale - FAIL
        return self._create_result(
            status=CheckResult.FAIL,
            message=f"VEX document is stale ({freshness['age_days']} days old, threshold {self.MAX_VEX_AGE_DAYS} days)",
            details={
                "last_updated": freshness["last_updated"],
                "age_days": freshness["age_days"],
                "issues": freshness["issues"],
                "severity": "MEDIUM - VEX does not reflect current vulnerability posture",
                "remediation": "Regenerate VEX with latest vulnerability scan data",
                "guidance": "Best practice: Update VEX quarterly or after major CVE disclosures",
                "max_age_threshold": self.MAX_VEX_AGE_DAYS,
            },
        )
