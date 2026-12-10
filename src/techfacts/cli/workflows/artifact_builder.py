# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Artifact Builder Workflow - TechFacts artifact construction.

Extracted from generate.py (Phase 1, Task 1.5) to enable:
- Reusable artifact construction
- Testable component building
- Clean Pydantic model construction

Responsibilities:
    1. Build Component objects from validation results
    2. Merge vendor-declared security profiles with discovered data
    3. Apply tier filtering (1=Core, 2=Extended, 3=All)
    4. Calculate multi-baseline compliance metrics
    5. Generate firewall recommendations

Usage:
    >>> builder = ArtifactBuilder()
    >>> component = builder.build_component(
    ...     name='IoT Gateway',
    ...     baseline_results=results,
    ...     inventory=inventory,
    ...     vendor_template={'network_intent': {...}}
    ... )

generate_artifact() in techfacts.cli.workflows.generate assembles the
TechFactsArtifact around the component.
"""

from typing import Any

from techfacts.cli.profile_factory import SecurityProfilesFactory
from techfacts.models.artifact import (
    ComplianceStatus,
    Component,
    ComponentType,
    IngressRule,
    Protocol,
    SecurityProfiles,
    TechFactsArtifact,
)
from techfacts.models.sl_capability import IEC62443SLScore
from techfacts.scoring.sl_capability import compute_sl_capability
from techfacts.validation import SystemInventory, ValidationResult
from techfacts.validation.file_loaders import template_profiles

# The controls a disclosure covers when the failing result names no field, or a
# different spelling of it. The keys are the fields md_parser reads from the
# disclosure lines, such as the wizard's "Default Credentials" question. A field
# that no control checks (Firewall Enabled, Debug Interfaces Disabled) has no
# entry: its disclosure must not mark an unrelated failure as disclosed.
_FIELD_TO_CONTROL: dict[str, tuple[str, ...]] = {
    "default_credentials_present": ("TF-IAM-001",),
    "default_credentials": ("TF-IAM-001",),
    "secure_boot_enabled": ("TF-IAM-006",),
    "secure_boot": ("TF-IAM-006",),
    # An outbound rule to any address fails TF-NET-003
    "allows_unrestricted_outbound": ("TF-NET-003",),
    # IEC 62443 CR 3.1 and CR 4.1 reach SL 1 only with TLS enforced
    "tls_enforced": ("TF-SL-FR3-CR3.1", "TF-SL-FR4-CR4.1"),
    # CR 1.1 and CR 2.1 fail only when the template gives no authentication
    "authentication_required": ("TF-SL-FR1-CR1.1", "TF-SL-FR2-CR2.1"),
}


def apply_disclosures_to_results(
    results: list,
    disclosures: list[dict[str, str | None]],
) -> list:
    """Convert FAIL results to DISCLOSED when a matching disclosure exists.

    Matches disclosures to check results by field name (via details dict)
    or by control_id. Only FAIL results are converted; PASS/MANUAL/INFO
    are left unchanged.

    Args:
        results: List of ControlCheckResult from validation engine.
        disclosures: List of disclosure dicts from template parser.

    Returns:
        Updated list of ControlCheckResult (new objects for converted ones).
    """
    from techfacts.validation.engine import CheckResult, ControlCheckResult

    if not disclosures:
        return results

    # Build lookup: field_name -> disclosure dict
    disclosure_by_field: dict[str, dict] = {}
    for d in disclosures:
        d_field = d.get("field")
        if isinstance(d_field, str):  # A row without a field matches no control
            disclosure_by_field[d_field] = d

    # Build lookup: control_id -> disclosure dict (via _FIELD_TO_CONTROL)
    disclosure_by_control: dict[str, dict] = {}
    for field_name, field_disclosure in disclosure_by_field.items():
        for control_id in _FIELD_TO_CONTROL.get(field_name, ()):
            disclosure_by_control[control_id] = field_disclosure

    updated: list = []
    for result in results:
        if result.status != CheckResult.FAIL:
            updated.append(result)
            continue

        # Try matching by field in details
        result_field = result.details.get("field", "")
        disclosure: dict | None = disclosure_by_field.get(result_field)

        # Try matching by control_id
        if not disclosure:
            disclosure = disclosure_by_control.get(result.control_id)

        if disclosure:
            new_details = dict(result.details)
            new_details["reason"] = disclosure.get("reason", "")
            new_details["mitigation"] = disclosure.get("mitigation")
            new_details["disclosure_source"] = "vendor_template"
            updated.append(
                ControlCheckResult(
                    control_id=result.control_id,
                    status=CheckResult.DISCLOSED,
                    message=result.message,
                    details=new_details,
                )
            )
        else:
            updated.append(result)

    return updated


class ArtifactBuilder:
    """
    TechFacts artifact construction workflow.

    This class provides a clean interface for building TechFactsArtifact
    objects from validation results and inventory data.

    Design:
        - Pydantic-first: All models constructed via Pydantic classes
        - No dict manipulation: Use model constructors and .model_copy()
        - Tier-aware: Apply tier filtering for SIG/CAIQ compliance
    """

    def __init__(self) -> None:
        """Initialize artifact builder."""
        self.profile_factory = SecurityProfilesFactory()

    def build_component(
        self,
        name: str,
        baseline_ids: list[str],
        baseline_results: dict[str, dict],
        inventory: SystemInventory,
        vendor_template: dict[str, Any] | None = None,
        vendor_context: dict[str, str] | None = None,
        tier_level: int = 2,
    ) -> Component:
        """
        Build Component from multi-baseline validation results.

        Args:
            name: Component name
            baseline_ids: List of baseline IDs (e.g., ['TF_CORE_V1', 'TF_CRYPTO_ASSURANCE_V1'])
            baseline_results: Dict mapping baseline_id -> {'result': ValidationResult, 'deviations': List[Deviation]}
            inventory: SystemInventory with discovered/declared data
            vendor_template: Optional vendor-provided metadata
            vendor_context: Optional component-level context (description, use_case)
            tier_level: SIG tier for field filtering

        Returns:
            Component object with merged security profiles

        Example:
            >>> builder = ArtifactBuilder()
            >>> component = builder.build_component(
            ...     name='IoT Gateway',
            ...     baseline_ids=['TF_CORE_V1'],
            ...     baseline_results={'TF_CORE_V1': {'result': result, 'deviations': []}},
            ...     inventory=inventory,
            ...     vendor_template={'network_intent': {...}}
            ... )
        """
        # Calculate per-baseline compliance
        baseline_compliance = {}
        for baseline_id, result_data in baseline_results.items():
            result = result_data["result"]
            compliance_pct = self._calculate_compliance_percentage(result)
            baseline_compliance[baseline_id] = round(compliance_pct, 1)

        # Determine overall compliance status
        _compliance = self._determine_compliance_status(baseline_compliance)

        # Build security profiles from inventory + vendor template
        security_profiles = self._build_security_profiles(inventory, vendor_template, tier_level)

        # Aggregate deviations from all baselines
        all_deviations = self._aggregate_deviations(baseline_results)

        # Determine component type
        component_type = self._determine_component_type(vendor_template)

        # Build component
        component = Component(
            name=name,
            type=component_type,
            inheritance=list(baseline_ids),
            baseline_compliance=baseline_compliance,
            security_profiles=security_profiles,
            deviations=all_deviations,
            description=vendor_context.get("description") if vendor_context else None,
            use_case=vendor_context.get("use_case") if vendor_context else None,
            deployment_environment=vendor_context.get("deployment_context")
            if vendor_context
            else None,
        )

        return component

    def _build_security_profiles(
        self, inventory: SystemInventory, vendor_template: dict[str, Any] | None, tier_level: int
    ) -> SecurityProfiles:
        """Build SecurityProfiles from inventory and vendor template."""
        # The checkers find profiles the same way (SystemInventory.declared_profile)
        vendor_profiles = template_profiles(vendor_template) if vendor_template else None

        # Use factory to merge vendor + discovered data
        security_profiles = self.profile_factory.build_from_inventory(
            inventory=inventory, vendor_template=vendor_profiles, tier_level=tier_level
        )

        return security_profiles

    def _calculate_compliance_percentage(self, result: ValidationResult) -> float:
        """Calculate compliance percentage from validation result.

        Delegates to ``ValidationResult.compliance_percentage`` for a
        single, consistent calculation that excludes MANUAL from the
        denominator and counts DISCLOSED as not compliant.
        """
        return result.compliance_percentage

    def compute_sl_capability_from_results(
        self,
        baseline_results: dict[str, dict],
    ) -> "IEC62443SLScore | None":
        """
        Compute IEC 62443 SL-C from baseline validation results.

        Args:
            baseline_results: Dict mapping baseline_id to {'result': ValidationResult, ...}

        Returns:
            IEC62443SLScore if TF_IEC62443_SL_V1 was validated, else None
        """
        if "TF_IEC62443_SL_V1" not in baseline_results:
            return None
        sl_result = baseline_results["TF_IEC62443_SL_V1"]["result"]
        return compute_sl_capability(sl_result)

    def _determine_compliance_status(
        self, baseline_compliance: dict[str, float]
    ) -> ComplianceStatus:
        """Determine overall compliance status from baseline compliance."""
        if not baseline_compliance:
            return ComplianceStatus.NON_COMPLIANT

        min_compliance = min(baseline_compliance.values())
        if min_compliance < 50:
            return ComplianceStatus.NON_COMPLIANT
        elif min_compliance < 100:
            return ComplianceStatus.PARTIAL
        else:
            return ComplianceStatus.COMPLIANT

    def _aggregate_deviations(self, baseline_results: dict[str, dict]) -> list:
        """Aggregate deviations from all baselines."""

        all_deviations = []
        for baseline_id, result_data in baseline_results.items():
            for dev in result_data.get("deviations", []):
                # Tag deviation with baseline ID if not already tagged
                if not dev.id.startswith(baseline_id):
                    modified_dev = dev.model_copy(update={"id": f"{baseline_id}-{dev.id}"})
                    all_deviations.append(modified_dev)
                else:
                    all_deviations.append(dev)

        return all_deviations

    def _determine_component_type(self, vendor_template: dict[str, Any] | None) -> ComponentType:
        """Determine component type from vendor template."""
        if not vendor_template:
            return ComponentType.OPERATING_SYSTEM

        # Check explicit component_type field
        if "component_type" in vendor_template:
            type_str = vendor_template["component_type"].upper()
            try:
                return ComponentType[type_str]
            except KeyError:
                pass

        # Infer from product_identity
        product_identity = vendor_template.get("product_identity", {})
        version = product_identity.get("version", "").lower()
        name = product_identity.get("name", "").lower()

        # Heuristics
        if "firmware" in version or "firmware" in name:
            return ComponentType.FIRMWARE
        elif any(word in name for word in ("application", "app", "service", "api")):
            # ComponentType has no service member; a service is application software
            return ComponentType.APPLICATION
        else:
            return ComponentType.OPERATING_SYSTEM

    def generate_firewall_recommendation(self, ingress_rules: list[IngressRule]) -> str | None:
        """
        Generate firewall configuration recommendation from ingress rules.

        Args:
            ingress_rules: List of IngressRule objects

        Returns:
            Firewall recommendation string (or None if no rules)

        Example:
            >>> builder = ArtifactBuilder()
            >>> rules = [IngressRule(port=443, proto=Protocol.TCP, purpose="HTTPS")]
            >>> recommendation = builder.generate_firewall_recommendation(rules)
            >>> print(recommendation)
            'Allow TCP/443 (HTTPS), Allow TCP/22 (SSH)'
        """
        if not ingress_rules:
            return None

        recommendations = []
        for rule in ingress_rules:
            proto_str = "TCP" if rule.proto == Protocol.TCP else "UDP"
            recommendations.append(f"Allow {proto_str}/{rule.port} ({rule.purpose})")

        return ", ".join(recommendations)

    def apply_tier_filtering(self, artifact: TechFactsArtifact, tier: int) -> TechFactsArtifact:
        """
        Apply tier filtering to artifact (for SIG/CAIQ compliance).

        Tier 1: Core fields only (product_identity, vendor_governance)
        Tier 2: Core + Extended (network, IAM, data, hardening)
        Tier 3: All fields (logging, lifecycle, AI transparency)

        Args:
            artifact: TechFactsArtifact to filter
            tier: SIG tier (1, 2, or 3)

        Returns:
            Filtered TechFactsArtifact

        Example:
            >>> builder = ArtifactBuilder()
            >>> filtered = builder.apply_tier_filtering(artifact, tier=1)
            >>> # Only core fields remain
        """
        # Tier filtering is handled by Pydantic model's exclude_none
        # and the profile_factory's tier_level parameter
        # No additional filtering needed here - already applied during construction
        return artifact
