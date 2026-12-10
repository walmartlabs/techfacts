# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""
Validation Runner Workflow - Baseline validation orchestration.

Extracted from generate.py (Phase 1, Task 1.3) to enable:
- Reusable validation logic
- Testable validation workflows
- Baseline caching for performance

Responsibilities:
    1. Load baseline from registry
    2. Register appropriate checkers for baseline
    3. Run validation against SystemInventory
    4. Calculate compliance metrics
    5. Collect deviations

Usage:
    >>> runner = ValidationRunner()
    >>> result = runner.run_validation(
    ...     baseline_id='TF_CORE_V1',
    ...     inventory=inventory,
    ...     vendor_template={'security_profiles': {'compliance': {...}}}
    ... )
    >>> print(f"Compliance: {result.compliance_percentage:.1f}%")
"""

from pathlib import Path
from typing import Any

from techfacts.baselines.registry import Baseline, BaselineRegistry
from techfacts.cli.profile_factory import stored_profiles
from techfacts.models.artifact import covers_direction
from techfacts.validation import SystemInventory, ValidationEngine, ValidationResult
from techfacts.validation.checkers.core_bom_validators import (
    CBOMTransparencyChecker,
    SBOMPresenceChecker,
    VEXPublicationChecker,
)
from techfacts.validation.checkers.crypto_assurance import (
    CertificateExpirationChecker,
    MinimumKeySizesChecker,
    NoWeakCiphersChecker,
    QuantumSafeCryptographyChecker,
    SecureKeyStorageChecker,
)
from techfacts.validation.checkers.identity_access import (
    AuthMethodPresenceChecker,
    DefaultCredentialDeclarationChecker,
    IncidentSLAChecker,
    MFADeclarationChecker,
    SecureBootDeclarationChecker,
    SessionTimeoutChecker,
)
from techfacts.validation.checkers.iot_core import (
    UpdateMechanismChecker,
    VulnerabilityDisclosureChecker,
)
from techfacts.validation.checkers.lifecycle_ops import (
    BackupEncryptionDeclarationChecker,
    CloudDependencyDeclarationChecker,
    EncryptionAtRestDeclarationChecker,
    EOLDateMinimumChecker,
    LogRetentionMinimumChecker,
    SupplierTransparencyChecker,
)
from techfacts.validation.checkers.vex_validation import (
    NoCriticalVulnerabilitiesChecker,
    NoKEVVulnerabilitiesChecker,
    TimelyVulnerabilityResponseChecker,
    VexFreshnessChecker,
)
from techfacts.validation.engine import ControlChecker
from techfacts.validation.file_loaders import template_items, template_profiles, template_section


def _profile(vendor_template: dict[str, Any], name: str) -> dict[str, Any]:
    """Return one profile of the template, found where ArtifactBuilder finds it.

    ``template_profiles`` gives the ``security_profiles`` object, or the top
    level of a template without one. Returns {} when the profile is absent
    or not an object.
    """
    return template_section(template_profiles(vendor_template), name)


class ValidationRunner:
    """
    Baseline validation workflow orchestration.

    This class provides a clean interface for running baseline validation
    against SystemInventory without CLI-specific concerns.

    Design:
        - Caching: Loaded baselines cached to avoid repeated parsing
        - Modular: Checker registration separated by baseline type
        - Performance: Validation can be parallelized in future
    """

    def __init__(self, registry_path: Path | None = None) -> None:
        """
        Initialize validation runner.

        Args:
            registry_path: Path to baseline registry (defaults to package registry/)
        """
        if registry_path is None:
            # Default: package registry/core directory
            registry_path = BaselineRegistry.get_bundled_registry_path()

        self.registry = BaselineRegistry(registry_path)
        self._baseline_cache: dict[str, Baseline] = {}

    def run_validation(
        self,
        baseline_id: str,
        inventory: SystemInventory,
        vendor_template: dict[str, Any] | None = None,
    ) -> ValidationResult:
        """
        Run baseline validation against SystemInventory.

        Args:
            baseline_id: Baseline identifier (e.g., 'TF_CORE_V1')
            inventory: SystemInventory with loaded BOM data
            vendor_template: Optional vendor-provided metadata

        Returns:
            ValidationResult with compliance metrics and check results

        Raises:
            ValueError: Baseline not found or invalid

        Example:
            >>> runner = ValidationRunner()
            >>> inventory = SystemInventory(sbom_ref='sbom.json', sbom_format='cyclonedx')
            >>> result = runner.run_validation('TF_CORE_V1', inventory)
            >>> print(f"Passed: {result.passed}, Failed: {result.failed}")
        """
        # Load baseline (with caching)
        baseline = self._get_baseline(baseline_id)

        # Create validation engine
        engine = ValidationEngine(baseline)

        # Register checkers
        self._register_checkers(engine, baseline, baseline_id, vendor_template, inventory)

        # Run validation
        result = engine.validate(inventory)

        return result

    def _get_baseline(self, baseline_id: str) -> Baseline:
        """
        Get baseline from registry with caching.

        Args:
            baseline_id: Baseline identifier

        Returns:
            Baseline object

        Raises:
            ValueError: Baseline not found
        """
        if baseline_id not in self._baseline_cache:
            baseline = self.registry.get_baseline(baseline_id)
            if baseline is None:
                raise ValueError(f"Baseline not found: {baseline_id}")
            self._baseline_cache[baseline_id] = baseline
        return self._baseline_cache[baseline_id]

    def _register_checkers(
        self,
        engine: ValidationEngine,
        baseline: Baseline,
        baseline_id: str,
        vendor_template: dict[str, Any] | None = None,
        inventory: SystemInventory | None = None,
    ) -> int:
        """
        Register appropriate checkers for baseline.

        Args:
            engine: ValidationEngine instance
            baseline: Baseline object
            baseline_id: Baseline identifier
            vendor_template: Optional vendor metadata
            inventory: The BOM data, from which the artifact's profiles are
                built for the identity and lifecycle checkers

        Returns:
            Number of checkers registered
        """
        controls = baseline.get_all_controls()

        # Core checkers - BOM-validatable controls only (v3.0)
        core_checkers: dict[str, type[ControlChecker]] = {
            "TF-CORE-007": UpdateMechanismChecker,
            "TF-CORE-009": VulnerabilityDisclosureChecker,
            "TF-CORE-013": SBOMPresenceChecker,
            "TF-CORE-014": VEXPublicationChecker,
            "TF-CORE-015": CBOMTransparencyChecker,
        }

        # VEX validation checkers
        vex_checkers: dict[str, type[ControlChecker]] = {
            "TF-VEX-001": NoKEVVulnerabilitiesChecker,
            "TF-VEX-002": NoCriticalVulnerabilitiesChecker,
            "TF-VEX-003": TimelyVulnerabilityResponseChecker,
            "TF-VEX-004": VexFreshnessChecker,
        }

        # Crypto assurance checkers
        crypto_checkers: dict[str, type[ControlChecker]] = {
            "TF-CRYPTO-001": NoWeakCiphersChecker,
            "TF-CRYPTO-002": MinimumKeySizesChecker,
            "TF-CRYPTO-003": CertificateExpirationChecker,
            "TF-CRYPTO-004": QuantumSafeCryptographyChecker,
            "TF-CRYPTO-005": SecureKeyStorageChecker,
        }

        all_checkers = {**core_checkers, **vex_checkers, **crypto_checkers}

        # Register automated checkers
        registered = 0
        for control_id, checker_class in all_checkers.items():
            if control_id in controls:
                engine.register_checker(control_id, checker_class(controls[control_id]))
                registered += 1

        # Register network intent checkers if vendor template provided and controls present
        # Check if any TF-NET controls exist in this baseline (not just baseline_id match)
        has_network_intent_controls = any(cid.startswith("TF-NET-") for cid in controls.keys())
        if has_network_intent_controls and vendor_template:
            registered += self._register_network_intent_checkers(engine, controls, vendor_template)

        # Register network infrastructure checkers if vendor template provided
        has_infrastructure_controls = any(cid.startswith("TF-INFRA-") for cid in controls.keys())
        if has_infrastructure_controls and vendor_template:
            registered += self._register_infrastructure_checkers(engine, controls, vendor_template)

        # Register identity & access and lifecycle & ops checkers if vendor
        # template provided. They read the profiles the artifact stores.
        has_iam_controls = any(cid.startswith("TF-IAM-") for cid in controls.keys())
        has_lifecycle_controls = any(cid.startswith("TF-LIFE-") for cid in controls.keys())
        if (has_iam_controls or has_lifecycle_controls) and vendor_template:
            stored = stored_profiles(inventory or SystemInventory(), vendor_template)
            if has_iam_controls:
                registered += self._register_identity_access_checkers(
                    engine, controls, vendor_template, stored
                )
            if has_lifecycle_controls:
                registered += self._register_lifecycle_ops_checkers(engine, controls, stored)

        # Register IEC 62443 SL capability checkers if baseline contains TF-SL controls
        has_sl_controls = any(cid.startswith("TF-SL-") for cid in controls.keys())
        if has_sl_controls:
            registered += self._register_iec62443_sl_checkers(engine, controls)

        return registered

    def _register_network_intent_checkers(
        self, engine: ValidationEngine, controls: dict, vendor_template: dict[str, Any]
    ) -> int:
        """Register network intent checkers with vendor template data."""
        from techfacts.validation.checkers.network_intent import (
            BehaviorTypeValidationChecker,
            ConnectionLimitReasonabilityChecker,
            ContinuousManagementPortChecker,
            DataClassificationEncryptionChecker,
            DocumentedBusinessPurposeChecker,
            ExplicitIngressDeclarationChecker,
            NoAnySourceManagementChecker,
            NoWildcardEgressChecker,
            ProtocolValidityChecker,
        )

        net_checker_classes: dict[str, type[ControlChecker]] = {
            "TF-NET-001": ExplicitIngressDeclarationChecker,
            "TF-NET-002": NoAnySourceManagementChecker,
            "TF-NET-003": NoWildcardEgressChecker,
            "TF-NET-004": DocumentedBusinessPurposeChecker,
            "TF-NET-005": ProtocolValidityChecker,
            "TF-NET-006": ContinuousManagementPortChecker,
            "TF-NET-007": BehaviorTypeValidationChecker,
            "TF-NET-008": DataClassificationEncryptionChecker,
            "TF-NET-009": ConnectionLimitReasonabilityChecker,
        }

        # Network intent comes from the connectivity profile's network_requirements,
        # so the template does not repeat it in a separate network_intent field
        rules = template_items(_profile(vendor_template, "connectivity"), "network_requirements")

        # Split the rules by direction, in any letter case; a "both" rule is in each list
        declared_ingress = [r for r in rules if covers_direction(r.get("direction"), "inbound")]
        declared_egress = [r for r in rules if covers_direction(r.get("direction"), "outbound")]

        registered = 0

        for control_id, checker_class in net_checker_classes.items():
            if control_id in controls:
                control = controls[control_id]
                # Inject network intent data from existing network_requirements structure
                control.params["declared_ingress_rules"] = declared_ingress
                control.params["declared_egress_rules"] = declared_egress
                engine.register_checker(control_id, checker_class(control))
                registered += 1

        return registered

    def _register_infrastructure_checkers(
        self, engine: ValidationEngine, controls: dict, vendor_template: dict[str, Any]
    ) -> int:
        """Register network infrastructure checkers with vendor template data."""
        from techfacts.validation.checkers.network_infrastructure import (
            DHCPOptionsDeclarationChecker,
            DNSRequirementsDeclarationChecker,
            IPAssignmentDeclarationChecker,
            MTUQoSDeclarationChecker,
            MulticastDeclarationChecker,
        )

        infra_checker_classes: dict[str, type[ControlChecker]] = {
            "TF-INFRA-001": IPAssignmentDeclarationChecker,
            "TF-INFRA-002": DHCPOptionsDeclarationChecker,
            "TF-INFRA-003": MTUQoSDeclarationChecker,
            "TF-INFRA-004": MulticastDeclarationChecker,
            "TF-INFRA-005": DNSRequirementsDeclarationChecker,
        }

        network_infrastructure = _profile(vendor_template, "network_infrastructure")

        registered = 0

        for control_id, checker_class in infra_checker_classes.items():
            if control_id in controls:
                control = controls[control_id]
                # Inject the full network_infrastructure dict for each checker
                control.params["network_infrastructure"] = network_infrastructure
                engine.register_checker(control_id, checker_class(control))
                registered += 1

        return registered

    def _register_identity_access_checkers(
        self,
        engine: ValidationEngine,
        controls: dict,
        vendor_template: dict[str, Any],
        stored: dict[str, Any],
    ) -> int:
        """Register identity & access checkers with the profiles the artifact stores."""
        iam_checker_classes: dict[str, type[ControlChecker]] = {
            "TF-IAM-001": DefaultCredentialDeclarationChecker,
            "TF-IAM-002": MFADeclarationChecker,
            "TF-IAM-003": AuthMethodPresenceChecker,
            "TF-IAM-004": SessionTimeoutChecker,
            "TF-IAM-005": IncidentSLAChecker,
            "TF-IAM-006": SecureBootDeclarationChecker,
        }

        security = stored.get("security", {})
        compliance = stored.get("compliance", {})
        product_type = template_section(vendor_template, "product_identity").get("product_type", "")

        registered = 0
        for control_id, checker_class in iam_checker_classes.items():
            if control_id in controls:
                control = controls[control_id]
                control.params["security_data"] = security
                control.params["compliance_data"] = compliance
                control.params["product_type"] = product_type
                engine.register_checker(control_id, checker_class(control))
                registered += 1

        return registered

    def _register_lifecycle_ops_checkers(
        self, engine: ValidationEngine, controls: dict, stored: dict[str, Any]
    ) -> int:
        """Register lifecycle & ops checkers with the profiles the artifact stores."""
        lifecycle_checker_classes: dict[str, type[ControlChecker]] = {
            "TF-LIFE-001": EOLDateMinimumChecker,
            "TF-LIFE-002": BackupEncryptionDeclarationChecker,
            "TF-LIFE-003": LogRetentionMinimumChecker,
            "TF-LIFE-004": CloudDependencyDeclarationChecker,
            "TF-LIFE-005": SupplierTransparencyChecker,
            "TF-LIFE-006": EncryptionAtRestDeclarationChecker,
        }

        security = stored.get("security", {})
        lifecycle = stored.get("lifecycle", {})
        observability = stored.get("observability", {})
        cloud = stored.get("cloud", {})

        registered = 0
        for control_id, checker_class in lifecycle_checker_classes.items():
            if control_id in controls:
                control = controls[control_id]
                control.params["security_data"] = security
                control.params["lifecycle_data"] = lifecycle
                control.params["observability_data"] = observability
                control.params["cloud_data"] = cloud
                engine.register_checker(control_id, checker_class(control))
                registered += 1

        return registered

    def _register_iec62443_sl_checkers(
        self,
        engine: ValidationEngine,
        controls: dict,
    ) -> int:
        """Register IEC 62443 SL capability checkers.

        These checkers evaluate security profile data against IEC 62443-4-2
        Component Requirements to compute a modified SL-C score.
        No vendor template injection needed - checkers read directly from
        inventory.vendor_declarations and inventory.profile_data.
        """
        from techfacts.validation.checkers.iec62443_sl import IEC62443_SL_CHECKERS

        registered = 0
        for control_id, checker_class in IEC62443_SL_CHECKERS.items():
            if control_id in controls:
                engine.register_checker(control_id, checker_class(controls[control_id]))
                registered += 1

        return registered

    def get_baseline_info(self, baseline_id: str) -> dict[str, Any]:
        """
        Get baseline metadata.

        Args:
            baseline_id: Baseline identifier

        Returns:
            Dictionary with baseline metadata

        Example:
            >>> runner = ValidationRunner()
            >>> info = runner.get_baseline_info('TF_CORE_V1')
            >>> print(f"Version: {info['version']}, Controls: {info['total_controls']}")
        """
        baseline = self._get_baseline(baseline_id)
        controls = baseline.get_all_controls()

        return {
            "baseline_id": baseline.baseline_id,
            "version": baseline.version,
            "name": baseline.name,
            "description": baseline.description,
            "total_controls": len(controls),
            "control_ids": list(controls.keys()),
        }

    def calculate_aggregate_compliance(self, results: list[ValidationResult]) -> float:
        """
        Calculate aggregate compliance across multiple baselines.

        Args:
            results: List of ValidationResult objects

        Returns:
            Aggregate compliance percentage (0-100)

        Example:
            >>> runner = ValidationRunner()
            >>> results = [
            ...     runner.run_validation('TF_CORE_V1', inventory1),
            ...     runner.run_validation('TF_CRYPTO_ASSURANCE_V1', inventory2)
            ... ]
            >>> aggregate = runner.calculate_aggregate_compliance(results)
            >>> print(f"Aggregate compliance: {aggregate:.1f}%")
        """
        if not results:
            return 0.0

        # The rule ValidationResult.compliance_percentage uses for one
        # baseline: PASS and INFO comply, MANUAL leaves the denominator, and
        # FAIL, DISCLOSED and ERROR count against
        total_checks = sum(r.total_controls - r.manual for r in results)
        total_passed = sum(r.passed + r.info for r in results)

        if total_checks == 0:
            return 0.0

        return (total_passed / total_checks) * 100
