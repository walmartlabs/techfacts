# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""

SBOM diff analysis engine for OTA update validation.

Compares two TechFacts artifacts to detect:
- Component additions, removals, version changes
- Vulnerability introductions and fixes
- Risk assessment for firmware updates
"""

import json
import re
from pathlib import Path

from techfacts.models.artifact import Component, TechFactsArtifact
from techfacts.models.diff_report import (
    ComponentDiff,
    DiffReport,
    DiffSummary,
    DiffType,
    RiskLevel,
    VulnerabilityDiff,
)


class SBOMDiff:
    """
    Engine for comparing two TechFacts artifacts and generating diff reports.

    Use cases:
    - OTA update risk assessment
    - Supply chain change detection
    - Regulatory compliance (documenting changes between firmware versions)
    """

    def __init__(self) -> None:
        """Initialize SBOM diff engine."""
        pass

    def compare_artifacts(
        self,
        baseline: TechFactsArtifact,
        updated: TechFactsArtifact,
        baseline_path: str = "baseline.json",
        updated_path: str = "updated.json",
    ) -> DiffReport:
        """
        Compare two TechFacts artifacts and generate comprehensive diff report.

        Args:
            baseline: Baseline artifact (old version)
            updated: Updated artifact (new version)
            baseline_path: Path to baseline artifact (for report metadata)
            updated_path: Path to updated artifact (for report metadata)

        Returns:
            DiffReport with added/removed/updated components and risk assessment
        """
        # Extract component lists
        baseline_components = self._flatten_components(baseline.components)
        updated_components = self._flatten_components(updated.components)

        # Detect component changes
        added, removed, updated_comps = self._detect_component_changes(
            baseline_components, updated_components
        )

        # Detect vulnerability changes (if VEX data present)
        vuln_changes = self._detect_vulnerability_changes(baseline, updated)

        # Calculate summary statistics
        summary = DiffSummary(
            total_components_baseline=len(baseline_components),
            total_components_updated=len(updated_components),
            added_count=len(added),
            removed_count=len(removed),
            updated_count=len(updated_comps),
            unchanged_count=len(updated_components) - len(added) - len(updated_comps),
            new_vulnerabilities=len([v for v in vuln_changes if v.diff_type == DiffType.ADDED]),
            fixed_vulnerabilities=len([v for v in vuln_changes if v.diff_type == DiffType.REMOVED]),
            new_kev_vulnerabilities=len(
                [v for v in vuln_changes if v.diff_type == DiffType.ADDED and v.is_kev]
            ),
        )

        # Assess risk level
        risk_level, risk_rationale = self._assess_risk(summary, vuln_changes)

        # Generate recommendations
        recommendations = self._generate_recommendations(summary, vuln_changes, updated_comps)

        return DiffReport(
            baseline_artifact=baseline_path,
            updated_artifact=updated_path,
            baseline_version=baseline.product_identity.version,
            updated_version=updated.product_identity.version,
            summary=summary,
            added_components=added,
            removed_components=removed,
            updated_components=updated_comps,
            vulnerability_changes=vuln_changes,
            risk_level=risk_level,
            risk_rationale=risk_rationale,
            recommendations=recommendations,
        )

    def _flatten_components(self, components: list[Component]) -> dict[str, Component]:
        """
        Convert component list into flat dict keyed by name.

        Note: Component model is FLAT (no recursive nesting), so this is a simple
        list-to-dict conversion.

        Args:
            components: Flat component list

        Returns:
            Dict mapping component name to Component object
        """
        result = {}
        for comp in components:
            # Use name as key (assume unique within artifact)
            result[comp.name] = comp
        return result

    def _extract_version_from_name(self, name: str) -> str | None:
        """
        Extract version from component name.

        Component model doesn't have a dedicated version field - versions are
        embedded in component names (e.g., "PostgreSQL 15", "Ubuntu 22.04 LTS").

        This uses regex patterns to extract version strings. Supports:
        - Semantic versions: "1.2.3", "10.5.1"
        - Major.minor: "1.2", "22.04"
        - Trailing version: "PostgreSQL 15", "Python 3.11"

        Args:
            name: Component name string

        Returns:
            Extracted version string, or None if no version found

        Examples:
            >>> _extract_version_from_name("PostgreSQL 15")
            "15"
            >>> _extract_version_from_name("Ubuntu 22.04 LTS")
            "22.04"
            >>> _extract_version_from_name("log4j-core-2.13.3")
            "2.13.3"
        """
        # Try patterns in order of specificity
        patterns = [
            r"(\d+\.\d+\.\d+)",  # Semantic version: 1.2.3
            r"(\d+\.\d+)",  # Major.minor: 1.2, 22.04
            r"[\s-](\d+)(?:\s|$)",  # Trailing number: "PostgreSQL 15"
        ]

        for pattern in patterns:
            match = re.search(pattern, name)
            if match:
                return match.group(1)

        return None

    def _detect_component_changes(
        self, baseline: dict[str, Component], updated: dict[str, Component]
    ) -> tuple[list[ComponentDiff], list[ComponentDiff], list[ComponentDiff]]:
        """
        Detect added, removed, and updated components.

        Args:
            baseline: Baseline components (name -> Component)
            updated: Updated components (name -> Component)

        Returns:
            Tuple of (added, removed, updated) ComponentDiff lists
        """
        baseline_names = set(baseline.keys())
        updated_names = set(updated.keys())

        # Detect additions
        added_names = updated_names - baseline_names
        added = []
        for name in sorted(added_names):
            comp = updated[name]
            version = self._extract_version_from_name(name)
            added.append(
                ComponentDiff(
                    name=name,
                    diff_type=DiffType.ADDED,
                    new_version=version,
                    component_type=comp.type.value,
                )
            )

        # Detect removals
        removed_names = baseline_names - updated_names
        removed = []
        for name in sorted(removed_names):
            comp = baseline[name]
            version = self._extract_version_from_name(name)
            removed.append(
                ComponentDiff(
                    name=name,
                    diff_type=DiffType.REMOVED,
                    old_version=version,
                    component_type=comp.type.value,
                )
            )

        # Detect version updates
        # Since Component doesn't have a version field, we compare names.
        # If names differ between baseline and updated, it's likely a version change.
        # But since names are keys, identical names mean same component.
        # Version changes would show up as REMOVED (old version) + ADDED (new version).
        # For components with SAME name, check for any meaningful differences.
        common_names = baseline_names & updated_names
        updated_comps = []
        for name in sorted(common_names):
            baseline_comp = baseline[name]
            updated_comp = updated[name]

            # Extract versions from component names
            baseline_version = self._extract_version_from_name(name)
            updated_version = self._extract_version_from_name(name)

            # Since names are identical (they're in common_names), versions will be the same
            # Only detect as "updated" if component type changed or other metadata differs
            # This is a limitation of not having explicit version fields
            if baseline_comp.type != updated_comp.type:
                updated_comps.append(
                    ComponentDiff(
                        name=name,
                        diff_type=DiffType.UPDATED,
                        old_version=baseline_version,
                        new_version=updated_version,
                        component_type=updated_comp.type.value,
                    )
                )

        return added, removed, updated_comps

    def _detect_vulnerability_changes(
        self, baseline: TechFactsArtifact, updated: TechFactsArtifact
    ) -> list[VulnerabilityDiff]:
        """
        Detect vulnerability changes between artifacts.

        Compares the CVEs in the components' VEX summaries.

        Args:
            baseline: Baseline artifact
            updated: Updated artifact

        Returns:
            List of VulnerabilityDiff objects
        """
        vuln_changes = []

        baseline_cves = self._extract_cves_from_components(baseline.components)
        updated_cves = self._extract_cves_from_components(updated.components)

        # Detect new vulnerabilities (added CVEs)
        new_cves = updated_cves - baseline_cves
        for cve_data in new_cves:
            vuln_changes.append(
                VulnerabilityDiff(
                    cve_id=cve_data[0],
                    component_name=cve_data[1],
                    diff_type=DiffType.ADDED,
                    severity=cve_data[2] if len(cve_data) > 2 else None,
                    is_kev=cve_data[3] if len(cve_data) > 3 else False,
                )
            )

        # Detect fixed vulnerabilities (removed CVEs)
        fixed_cves = baseline_cves - updated_cves
        for cve_data in fixed_cves:
            vuln_changes.append(
                VulnerabilityDiff(
                    cve_id=cve_data[0],
                    component_name=cve_data[1],
                    diff_type=DiffType.REMOVED,
                    severity=cve_data[2] if len(cve_data) > 2 else None,
                    is_kev=cve_data[3] if len(cve_data) > 3 else False,
                )
            )

        return vuln_changes

    def _extract_cves_from_components(
        self, components: list[Component]
    ) -> set[tuple[str, str, str | None, bool]]:
        """
        Extract the CVEs each component's VEX summary lists.

        Reads the detailed vulnerabilities, or the sample CVE IDs when the
        summary has no details. The artifact records no KEV status, so is_kev
        is False.

        Args:
            components: Flat component list

        Returns:
            Set of (cve_id, component_name, severity, is_kev) tuples
        """
        cves: set[tuple[str, str, str | None, bool]] = set()

        for comp in components:
            observability = comp.security_profiles.observability
            summary = observability.vulnerability_summary if observability else None
            if not summary:
                continue
            if summary.detailed_vulnerabilities:
                for vuln in summary.detailed_vulnerabilities:
                    cves.add((vuln.cve_id, comp.name, vuln.severity, False))
            else:
                for cve_id in summary.sample_cves:
                    cves.add((cve_id, comp.name, None, False))

        return cves

    def _assess_risk(
        self, summary: DiffSummary, vuln_changes: list[VulnerabilityDiff]
    ) -> tuple[RiskLevel, str]:
        """
        Assess overall risk level for OTA update.

        Risk logic, with the share of components counted by _churn:
        - CRITICAL: New KEV vulnerabilities introduced
        - HIGH: New CRITICAL/HIGH CVEs introduced, or >20% components changed
        - MEDIUM: Minor CVE increases, or 10-20% components changed
        - LOW: CVEs fixed, or <10% components changed

        Args:
            summary: Diff summary statistics
            vuln_changes: Vulnerability changes

        Returns:
            Tuple of (RiskLevel, rationale string)
        """
        # CRITICAL: New KEV vulnerabilities
        if summary.new_kev_vulnerabilities > 0:
            return (
                RiskLevel.CRITICAL,
                f"⚠️ {summary.new_kev_vulnerabilities} new KEV vulnerabilities introduced (CISA actively exploited)",
            )

        # HIGH: New high-severity CVEs
        new_high_severity = len(
            [
                v
                for v in vuln_changes
                if v.diff_type == DiffType.ADDED and v.severity in ["CRITICAL", "HIGH"]
            ]
        )
        if new_high_severity > 0:
            return (
                RiskLevel.HIGH,
                f"⚠️ {new_high_severity} new CRITICAL/HIGH severity CVEs introduced",
            )

        # HIGH: Major component churn (>20%)
        churn = self._churn(summary)
        if churn is not None and churn > 0.20:
            return (
                RiskLevel.HIGH,
                f"⚠️ {int(churn * 100)}% of components changed (high churn risk)",
            )

        # MEDIUM: Moderate changes
        if summary.new_vulnerabilities > summary.fixed_vulnerabilities:
            return (
                RiskLevel.MEDIUM,
                f"⚠️ {summary.new_vulnerabilities} new CVEs, {summary.fixed_vulnerabilities} fixed (net increase)",
            )

        if churn is not None and churn > 0.10:
            return (
                RiskLevel.MEDIUM,
                f"Moderate changes: {int(churn * 100)}% of components affected",
            )

        # LOW: Security improved or minimal changes
        if summary.fixed_vulnerabilities > 0:
            return (
                RiskLevel.LOW,
                f"✓ Security improved: {summary.fixed_vulnerabilities} CVEs fixed, {summary.new_vulnerabilities} new",
            )

        return (RiskLevel.LOW, f"✓ Minimal changes: {summary.updated_count} components updated")

    @staticmethod
    def _churn(summary: DiffSummary) -> float | None:
        """The share of components that changed, of the components in either artifact.

        A component in both artifacts is unchanged or updated. One in a single
        artifact was added or removed, and counts once: replacing the only
        component is 100%, not 200%. None when the baseline has no components.
        """
        if summary.total_components_baseline <= 0:
            return None
        changed = summary.added_count + summary.removed_count + summary.updated_count
        in_either = summary.total_components_updated + summary.removed_count
        return changed / in_either

    def _generate_recommendations(
        self,
        summary: DiffSummary,
        vuln_changes: list[VulnerabilityDiff],
        updated_comps: list[ComponentDiff],
    ) -> list[str]:
        """
        Generate actionable recommendations for OTA deployment.

        Args:
            summary: Diff summary statistics
            vuln_changes: Vulnerability changes
            updated_comps: Updated components

        Returns:
            List of recommendation strings
        """
        recommendations = []

        # KEV vulnerability warnings
        if summary.new_kev_vulnerabilities > 0:
            recommendations.append(
                "🚨 DO NOT DEPLOY: New KEV vulnerabilities detected. Investigate immediately."
            )

        # New CVE warnings
        new_critical = len(
            [v for v in vuln_changes if v.diff_type == DiffType.ADDED and v.severity == "CRITICAL"]
        )
        if new_critical > 0:
            recommendations.append(
                f"⚠️ CAUTION: {new_critical} new CRITICAL CVEs. Review before deployment."
            )

        # Fixed CVEs (positive signal)
        if summary.fixed_vulnerabilities > summary.new_vulnerabilities:
            recommendations.append(
                f"✓ Security posture improved: {summary.fixed_vulnerabilities} CVEs fixed."
            )

        # Major version bumps (compatibility risk)
        major_updates = [
            c for c in updated_comps if self._is_major_version_bump(c.old_version, c.new_version)
        ]
        if major_updates:
            recommendations.append(
                f"⚠️ Test compatibility: {len(major_updates)} major version upgrades detected:"
            )
            for comp in major_updates[:3]:  # Show first 3
                recommendations.append(f"  - {comp.name}: {comp.old_version} → {comp.new_version}")

        # Safe deployment
        if summary.new_kev_vulnerabilities == 0 and summary.new_vulnerabilities == 0:
            recommendations.append("✓ Safe to deploy: No new vulnerabilities introduced.")

        # Testing recommendations
        if summary.updated_count > 10:
            recommendations.append(
                f"🧪 Recommended: Extended testing ({summary.updated_count} components updated)."
            )
        elif summary.updated_count > 0:
            recommendations.append(
                f"🧪 Standard testing recommended ({summary.updated_count} components updated)."
            )

        return recommendations

    def _is_major_version_bump(self, old_version: str | None, new_version: str | None) -> bool:
        """
        Detect if version change is a major version bump (semantic versioning).

        Args:
            old_version: Old version string
            new_version: New version string

        Returns:
            True if major version changed (e.g., 1.x.x → 2.x.x)
        """
        if not old_version or not new_version:
            return False

        try:
            # Extract major version (first numeric component)
            old_major = int(old_version.split(".")[0].split("-")[0])
            new_major = int(new_version.split(".")[0].split("-")[0])
            return new_major > old_major
        except (ValueError, IndexError):
            return False  # Can't parse versions, assume not major bump


def load_artifact_from_file(filepath: Path) -> TechFactsArtifact:
    """
    Load TechFacts artifact from JSON file.

    Args:
        filepath: Path to artifact JSON file

    Returns:
        TechFactsArtifact parsed from JSON

    Raises:
        FileNotFoundError: If file doesn't exist
        json.JSONDecodeError: If file is not valid JSON
        ValidationError: If JSON doesn't match TechFactsArtifact schema
    """
    with open(filepath) as f:
        artifact_dict = json.load(f)

    return TechFactsArtifact(**artifact_dict)
