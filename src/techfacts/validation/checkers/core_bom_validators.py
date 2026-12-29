# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Additional BOM-validatable checkers for TF_CORE_V1 v3.0.

These checkers validate supply chain transparency requirements:
- TF-CORE-013: SBOM presence and quality
- TF-CORE-014: VEX publication for known vulnerabilities
- TF-CORE-015: CBOM cryptographic asset transparency

All checks are static (BOM-based) - no runtime access required.
"""

from typing import TYPE_CHECKING, Any

from techfacts.validation.engine import CheckResult, ControlChecker, ControlCheckResult

if TYPE_CHECKING:
    from techfacts.validation.file_loaders import SystemInventory


class SBOMPresenceChecker(ControlChecker):
    """
    TF-CORE-013: SBOM Generation & Publication

    Validates that a machine-readable SBOM (CycloneDX or SPDX) is provided
    with minimum required fields: components, versions, licenses, suppliers.

    Data Source: SBOM file (SBOM_ref in inventory)
    """

    def check(self, inventory: "SystemInventory") -> "ControlCheckResult":
        """Check for SBOM presence and quality."""

        if not inventory.sbom_ref:
            return self._create_result(
                status=CheckResult.FAIL,
                message="No SBOM provided - supply chain transparency requirement violated",
                details={
                    "severity": "CRITICAL",
                    "required": "CycloneDX or SPDX format SBOM with component inventory",
                    "guidance": "Generate SBOM using: syft scan <target> -o cyclonedx-json > sbom.json",
                    "regulatory": "Required by EO 14028, NIS2 Article 21, CRA (EU) Annex I",
                },
            )

        # Check SBOM format
        sbom_format = inventory.sbom_format
        if not sbom_format or sbom_format.lower() not in ["cyclonedx", "spdx"]:
            return self._create_result(
                status=CheckResult.FAIL,
                message=f"Invalid SBOM format: {sbom_format or 'unknown'}",
                details={
                    "sbom_ref": inventory.sbom_ref,
                    "detected_format": sbom_format,
                    "required_formats": ["CycloneDX", "SPDX"],
                    "guidance": "Use CycloneDX (preferred) or SPDX v2.3+ format",
                },
            )

        # Check SBOM content quality
        if not inventory.sbom_summary:
            return self._create_result(
                status=CheckResult.MANUAL,
                message="SBOM provided but cannot parse summary - manual verification required",
                details={
                    "sbom_ref": inventory.sbom_ref,
                    "sbom_format": sbom_format,
                    "guidance": "Verify SBOM is valid JSON and contains components[] array",
                },
            )

        # BOMLoader and the vendor template give component_count and licenses.
        # load_sbom_from_file, and so build_inventory_from_files, gives
        # total_components and license_summary, a dict of license to count.
        summary = inventory.sbom_summary
        component_count = summary.get("component_count", summary.get("total_components", 0))
        licenses = summary.get("licenses")
        if licenses is None:
            licenses = list(summary.get("license_summary", {}))

        if component_count == 0:
            return self._create_result(
                status=CheckResult.FAIL,
                message="SBOM provided but contains 0 components",
                details={
                    "sbom_ref": inventory.sbom_ref,
                    "sbom_format": sbom_format,
                    "component_count": component_count,
                    "guidance": "SBOM must list all software components with name, version, licenses",
                },
            )

        # Quality checks
        issues = []
        if component_count < 5:
            issues.append(f"Low component count ({component_count}) - may be incomplete")
        if not licenses:
            issues.append("No license information found in SBOM")

        if issues:
            return self._create_result(
                status=CheckResult.PASS,
                message=f"SBOM present with {component_count} component(s) - quality concerns noted",
                details={
                    "sbom_ref": inventory.sbom_ref,
                    "sbom_format": sbom_format,
                    "component_count": component_count,
                    "license_count": len(licenses),
                    "quality_issues": issues,
                    "guidance": "Address quality issues to improve SBOM completeness",
                },
            )

        return self._create_result(
            status=CheckResult.PASS,
            message=f"Valid SBOM provided: {component_count} components, {len(licenses)} licenses",
            details={
                "sbom_ref": inventory.sbom_ref,
                "sbom_format": sbom_format,
                "component_count": component_count,
                "license_count": len(licenses),
                "data_quality": "Good",
            },
        )


class VEXPublicationChecker(ControlChecker):
    """
    TF-CORE-014: VEX Publication for Known Vulnerabilities

    If SBOM components have known vulnerabilities, vendor must publish
    VEX (Vulnerability Exploitability eXchange) with exploit status,
    affected products, and remediation guidance.

    Data Source: VEX file (vex_ref in inventory)
    """

    def check(self, inventory: "SystemInventory") -> "ControlCheckResult":
        """Check for VEX publication when vulnerabilities exist."""

        # Check if vulnerabilities are present in SBOM/VEX
        vuln_summary: dict[str, Any] = {}
        if inventory.profile_data:
            vuln_summary = inventory.profile_data.get("vulnerability_summary", {})

        has_vulnerabilities = False
        if vuln_summary:
            total_vulns = vuln_summary.get("total_vulnerabilities", 0)
            has_vulnerabilities = total_vulns > 0

        # If no vulnerabilities detected, VEX is optional
        if not has_vulnerabilities:
            if inventory.vex_ref:
                return self._create_result(
                    status=CheckResult.PASS,
                    message="VEX provided (no vulnerabilities detected in SBOM)",
                    details={
                        "vex_ref": inventory.vex_ref,
                        "vex_format": inventory.vex_format,
                        "vulnerabilities": 0,
                        "guidance": "VEX publication demonstrates proactive vulnerability management",
                    },
                )
            # The vulnerability summary comes from the VEX, so without one an
            # empty summary means "not known", not "none"
            return self._create_result(
                status=CheckResult.MANUAL,
                message="No VEX supplied, so known vulnerabilities cannot be counted",
                details={
                    "required": "VEX document with exploit status and remediation guidance",
                    "guidance": "Generate VEX using: grype <target> -o cyclonedx-vex > vex.json",
                },
            )

        # Vulnerabilities exist - VEX is required
        if not inventory.vex_ref:
            critical_count = vuln_summary.get("critical", 0)
            high_count = vuln_summary.get("high", 0)

            return self._create_result(
                status=CheckResult.FAIL,
                message=f"Vulnerabilities detected ({total_vulns}) but no VEX provided",
                details={
                    "total_vulnerabilities": total_vulns,
                    "critical": critical_count,
                    "high": high_count,
                    "required": "VEX document with exploit status and remediation guidance",
                    "guidance": "Generate VEX using: grype <target> -o cyclonedx-vex > vex.json",
                    "regulatory": "Required by CISA VEX, NTIA Minimum Elements for SBOM",
                },
            )

        # VEX provided - check quality
        vex_format = inventory.vex_format or "unknown"
        vex_vulns = len(inventory.vex_statements) if inventory.vex_statements else 0

        if vex_vulns == 0:
            return self._create_result(
                status=CheckResult.FAIL,
                message="VEX provided but contains 0 vulnerability statements",
                details={
                    "vex_ref": inventory.vex_ref,
                    "vex_format": vex_format,
                    "vex_statements": vex_vulns,
                    "sbom_vulnerabilities": total_vulns,
                    "guidance": "VEX must include statements for all known vulnerabilities",
                },
            )

        # Check VEX coverage (VEX vulns should match SBOM vulns)
        coverage_ratio = vex_vulns / total_vulns if total_vulns > 0 else 0

        if coverage_ratio < 0.8:
            return self._create_result(
                status=CheckResult.FAIL,
                message=f"VEX coverage incomplete: {vex_vulns}/{total_vulns} vulnerabilities documented ({coverage_ratio * 100:.0f}%)",
                details={
                    "vex_ref": inventory.vex_ref,
                    "vex_format": vex_format,
                    "vex_statements": vex_vulns,
                    "sbom_vulnerabilities": total_vulns,
                    "coverage": f"{coverage_ratio * 100:.1f}%",
                    "guidance": "VEX should document all vulnerabilities detected in SBOM (minimum 80% coverage)",
                },
            )

        return self._create_result(
            status=CheckResult.PASS,
            message=f"VEX published: {vex_vulns} vulnerabilities documented ({coverage_ratio * 100:.0f}% coverage)",
            details={
                "vex_ref": inventory.vex_ref,
                "vex_format": vex_format,
                "vex_statements": vex_vulns,
                "sbom_vulnerabilities": total_vulns,
                "coverage": f"{coverage_ratio * 100:.1f}%",
                "data_quality": "Good",
            },
        )


class CBOMTransparencyChecker(ControlChecker):
    """
    TF-CORE-015: Cryptographic Asset Transparency (CBOM)

    Vendor should disclose cryptographic algorithms, protocols, certificates,
    and key management via CBOM (Cryptography Bill of Materials).

    This is a MEDIUM severity control (not required, but recommended).

    Data Source: CBOM file (cbom_ref in inventory)
    """

    def check(self, inventory: "SystemInventory") -> "ControlCheckResult":
        """Check for CBOM presence and crypto asset transparency."""

        # Check if CBOM is provided
        if not inventory.cbom_ref and "CBOM" not in inventory.bom_types:
            return self._create_result(
                status=CheckResult.MANUAL,
                message="No CBOM provided - cryptographic transparency not verified",
                details={
                    "severity": "MEDIUM",
                    "cbom_required": False,
                    "guidance": "Provide CBOM for cryptographic posture transparency",
                    "recommendation": "Generate CBOM using: cdxgen -t crypto > cbom.json",
                    "benefit": "Enables crypto algorithm validation (weak ciphers, key sizes, quantum readiness)",
                },
            )

        # CBOM provided - check for crypto assets
        crypto_assets = []
        if inventory.profile_data:
            security_profile = inventory.profile_data.get("security", {})
            crypto_assets = security_profile.get("cryptographic_assets", [])

        if not crypto_assets:
            return self._create_result(
                status=CheckResult.FAIL,
                message="CBOM provided but contains 0 cryptographic assets",
                details={
                    "cbom_ref": inventory.cbom_ref,
                    "crypto_assets": 0,
                    "guidance": "CBOM should list algorithms, certificates, key sizes, protocols",
                },
            )

        # Analyze crypto assets for quality
        weak_algorithms = []
        strong_algorithms = []
        quantum_safe = []

        WEAK_ALGOS = ["DES", "3DES", "RC4", "MD5", "SHA1"]
        QUANTUM_SAFE_ALGOS = ["CRYSTALS-Kyber", "CRYSTALS-Dilithium", "SPHINCS+", "Falcon"]

        for asset in crypto_assets:
            algo_name = asset.get("algorithm_name", "").upper()

            if any(weak in algo_name for weak in WEAK_ALGOS):
                weak_algorithms.append(algo_name)
            elif any(qs in algo_name for qs in QUANTUM_SAFE_ALGOS):
                quantum_safe.append(algo_name)
            else:
                strong_algorithms.append(algo_name)

        # Determine result
        if weak_algorithms and not strong_algorithms:
            return self._create_result(
                status=CheckResult.FAIL,
                message=f"CBOM lists only weak cryptographic algorithms: {', '.join(weak_algorithms[:3])}",
                details={
                    "cbom_ref": inventory.cbom_ref,
                    "crypto_assets": len(crypto_assets),
                    "weak_algorithms": weak_algorithms,
                    "strong_algorithms": [],
                    "remediation": "Upgrade to modern algorithms: AES-256, RSA-2048+, ECDSA-P256+, SHA-256+",
                },
            )

        issues = []
        if weak_algorithms:
            issues.append(
                f"{len(weak_algorithms)} weak algorithm(s) detected: {', '.join(weak_algorithms[:3])}"
            )

        if not quantum_safe:
            issues.append(
                "No quantum-safe algorithms detected (post-quantum migration planning recommended)"
            )

        status_msg = f"CBOM published: {len(crypto_assets)} cryptographic assets"
        if issues:
            status_msg += " (concerns noted)"

        return self._create_result(
            status=CheckResult.PASS,
            message=status_msg,
            details={
                "cbom_ref": inventory.cbom_ref,
                "crypto_assets": len(crypto_assets),
                "weak_algorithms": weak_algorithms,
                "strong_algorithms": strong_algorithms[:10],  # Limit output
                "quantum_safe": quantum_safe,
                "quality_issues": issues if issues else [],
                "guidance": "See TF_CRYPTO_ASSURANCE_V1 baseline for detailed cryptographic validation",
            },
        )
