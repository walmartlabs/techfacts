# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Core validation engine for TechFacts baseline evaluation.

Validation operates on SystemInventory objects loaded from pre-generated
SBOM/VEX files.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from pathlib import PurePath
from typing import TYPE_CHECKING, Any

from techfacts.baselines import Baseline, BaselineControl

if TYPE_CHECKING:
    from techfacts.validation.file_loaders import SystemInventory

# Result details that name a BOM file. A checker opens the file through the
# inventory ref, which holds the path as resolved on the vendor's machine. Results
# reach the published label, so a result keeps the file name only.
_BOM_FILE_KEYS = frozenset({"sbom_ref", "vex_ref", "cbom_ref"})


def _bom_file_names(details: dict[str, Any]) -> dict[str, Any]:
    """A copy of details with each BOM file path cut to its file name.

    Splits on both separators, so a Windows path names no directory either.
    """
    named = dict(details)
    for key in _BOM_FILE_KEYS & named.keys():
        if isinstance(named[key], str | PurePath):
            named[key] = str(named[key]).replace("\\", "/").rsplit("/", 1)[-1]
    return named


class CheckResult(str, Enum):
    """Result status for a control check."""

    PASS = "PASS"
    FAIL = "FAIL"
    MANUAL = "MANUAL"  # Requires manual attestation
    ERROR = "ERROR"  # Check failed to execute
    INFO = "INFO"  # Informational finding, no compliance impact
    DISCLOSED = "DISCLOSED"  # Non-compliant but vendor provided reason + mitigation


@dataclass
class ControlCheckResult:
    """Result of checking a single control."""

    control_id: str
    status: CheckResult
    message: str
    details: dict[str, Any] = field(default_factory=dict)
    error: Exception | None = None

    @property
    def is_compliant(self) -> bool:
        """Check if control is compliant (PASS and INFO are both compliant)."""
        return self.status in (CheckResult.PASS, CheckResult.INFO)

    @property
    def requires_deviation(self) -> bool:
        """Check if this result requires a deviation to be documented.

        An ERROR needs one too: without a deviation, the control reads as passed.
        """
        return self.status in (CheckResult.FAIL, CheckResult.MANUAL, CheckResult.ERROR)

    @property
    def error_summary(self) -> str:
        """Describe a check that raised (ERROR) for an artifact or label reader.

        Names the exception type but leaves out its text, which can hold local paths.
        """
        kind = type(self.error).__name__ if self.error else "unknown error"
        return (
            f"The automated check did not run ({kind}), so compliance with this "
            "control is unverified. Review required."
        )

    @property
    def is_disclosed(self) -> bool:
        """Check if this result is a vendor-acknowledged disclosure."""
        return self.status == CheckResult.DISCLOSED


class ControlChecker(ABC):
    """
    Abstract base class for control checkers.

    Each control checker implements the logic to evaluate a specific
    security control against a SystemInventory (file-based data).
    """

    def __init__(self, control: BaselineControl) -> None:
        self.control = control

    @abstractmethod
    def check(self, inventory: "SystemInventory") -> ControlCheckResult:
        """
        Execute the control check against the inventory.

        Args:
            inventory: SystemInventory loaded from SBOM/VEX/vendor files

        Returns:
            Result of the control check
        """
        pass

    def _create_result(
        self,
        status: CheckResult,
        message: str,
        details: dict[str, Any] | None = None,
        error: Exception | None = None,
    ) -> ControlCheckResult:
        """Helper to create standardized result objects.

        A BOM file reference in details (sbom_ref, vex_ref, cbom_ref) keeps its
        file name only.
        """
        return ControlCheckResult(
            control_id=self.control.control_id,
            status=status,
            message=message,
            details=_bom_file_names(details or {}),
            error=error,
        )


@dataclass
class ValidationResult:
    """Complete validation result for a baseline."""

    baseline_id: str
    target_info: dict[str, Any]
    total_controls: int
    passed: int
    failed: int
    manual: int
    errors: int
    info: int = 0
    disclosed: int = 0
    check_results: list[ControlCheckResult] = field(default_factory=list)
    # Version of the baseline the engine validated against (None if not known)
    baseline_version: str | None = None

    @property
    def compliance_percentage(self) -> float:
        """Calculate compliance percentage.

        Both PASS and INFO results count as compliant. MANUAL results
        leave the denominator, as no one has evaluated them yet. A
        DISCLOSED result stays in it: the vendor explained the failure,
        and the control still failed.
        """
        checkable = self.total_controls - self.manual
        if checkable == 0:
            return 0.0
        return ((self.passed + self.info) / checkable) * 100

    @property
    def is_compliant(self) -> bool:
        """Check if fully compliant (no failures, disclosed failures or errors)."""
        return self.failed == 0 and self.disclosed == 0 and self.errors == 0

    def get_deviations(self) -> list[ControlCheckResult]:
        """Get all controls that require deviation documentation."""
        return [r for r in self.check_results if r.requires_deviation]

    def get_disclosed(self) -> list[ControlCheckResult]:
        """Get all controls with vendor-acknowledged disclosures."""
        return [r for r in self.check_results if r.is_disclosed]


class ValidationEngine:
    """
    Core validation engine that orchestrates control checks against a target.

    The engine loads a baseline, executes all relevant control checkers,
    and aggregates results.
    """

    def __init__(self, baseline: Baseline) -> None:
        self.baseline = baseline
        self.checkers: dict[str, ControlChecker] = {}

    def register_checker(self, control_id: str, checker: ControlChecker) -> None:
        """
        Register a control checker for a specific control.

        Args:
            control_id: Control identifier (e.g., TF-CORE-001)
            checker: Control checker instance
        """
        self.checkers[control_id] = checker

    def validate(self, inventory: "SystemInventory") -> ValidationResult:
        """
        Execute all registered control checks against the inventory.

        Args:
            inventory: SystemInventory with SBOM/VEX/vendor data

        Returns:
            Complete validation result

        Raises:
            ValidationError: If validation cannot be completed
        """
        all_controls = self.baseline.get_all_controls()
        results: list[ControlCheckResult] = []

        # Get inventory information
        inventory_info = self._get_inventory_info(inventory)

        for control_id, control in all_controls.items():
            checker = self.checkers.get(control_id)

            if checker is None:
                # No checker registered - mark as manual
                results.append(
                    ControlCheckResult(
                        control_id=control_id,
                        status=CheckResult.MANUAL,
                        message=f"No automated checker available for {control_id}",
                        details={"title": control.title},
                    )
                )
                continue

            try:
                result = checker.check(inventory)
                results.append(result)
            except Exception as e:
                results.append(
                    ControlCheckResult(
                        control_id=control_id,
                        status=CheckResult.ERROR,
                        message=f"Check execution failed: {e}",
                        details={"title": control.title},
                        error=e,
                    )
                )

        # Aggregate results
        return self._aggregate_results(results, inventory_info)

    def _get_inventory_info(self, inventory: "SystemInventory") -> dict[str, Any]:
        """Extract metadata from SystemInventory for validation result."""
        info: dict[str, Any] = {"source": "file-based"}

        try:
            info["sbom_format"] = getattr(inventory, "sbom_format", "unknown")
            info["sbom_ref"] = getattr(inventory, "sbom_ref", "")

            if hasattr(inventory, "sbom_summary") and inventory.sbom_summary:
                info["total_components"] = inventory.sbom_summary.get("total_components", 0)

            if hasattr(inventory, "vex_ref") and inventory.vex_ref:
                info["vex_format"] = getattr(inventory, "vex_format", "unknown")
                info["vex_statements"] = len(getattr(inventory, "vex_statements", []))
        except Exception:
            # Inventory info is best-effort
            pass

        return info

    def _aggregate_results(
        self, results: list[ControlCheckResult], inventory_info: dict[str, Any]
    ) -> ValidationResult:
        """Aggregate individual check results into a validation result."""
        passed = sum(1 for r in results if r.status == CheckResult.PASS)
        failed = sum(1 for r in results if r.status == CheckResult.FAIL)
        manual = sum(1 for r in results if r.status == CheckResult.MANUAL)
        errors = sum(1 for r in results if r.status == CheckResult.ERROR)
        info = sum(1 for r in results if r.status == CheckResult.INFO)
        disclosed = sum(1 for r in results if r.status == CheckResult.DISCLOSED)

        return ValidationResult(
            baseline_id=self.baseline.baseline_id,
            target_info=inventory_info,
            total_controls=len(results),
            passed=passed,
            failed=failed,
            manual=manual,
            errors=errors,
            info=info,
            disclosed=disclosed,
            check_results=results,
            baseline_version=self.baseline.version,
        )


class DeviationCollector:
    """
    Collects and formats deviations for inclusion in TechFacts artifacts.

    This class bridges the validation engine output with the artifact generation,
    prompting for justifications and building deviation objects.
    """

    def __init__(self, validation_result: ValidationResult) -> None:
        self.validation_result = validation_result

    def collect_deviations(self, interactive: bool = True) -> list[dict[str, Any]]:
        """
        Collect deviation information for all non-compliant controls.

        Args:
            interactive: If True, prompt user for justifications

        Returns:
            List of deviation dictionaries ready for artifact inclusion
        """
        deviations = []
        non_compliant = self.validation_result.get_deviations()

        for result in non_compliant:
            if interactive:
                deviation = self._prompt_for_deviation(result)
            else:
                deviation = self._create_default_deviation(result)

            if deviation:
                deviations.append(deviation)

        return deviations

    def _prompt_for_deviation(self, result: ControlCheckResult) -> dict[str, Any] | None:
        """
        Prompt user for deviation justification.

        This is a placeholder - will be enhanced with rich CLI prompts in Phase 2.
        """
        # TODO: Implement interactive prompts using rich/questionary
        return self._create_default_deviation(result)

    def _create_default_deviation(self, result: ControlCheckResult) -> dict[str, Any]:
        """Create a basic deviation entry without user input."""
        if result.status == CheckResult.ERROR:
            return {
                "id": result.control_id,
                "requirement": result.details.get("title", result.control_id),
                "status": "UNVERIFIED",
                "justification": result.error_summary,
                "risk_level": "UNASSESSED",
                "details": result.details,
            }

        # MANUAL: nobody confirmed the control
        status = "NON_COMPLIANT" if result.status == CheckResult.FAIL else "UNVERIFIED"

        return {
            "id": result.control_id,
            "requirement": result.message,
            "status": status,
            "justification": f"Automated validation detected non-compliance: {result.message}",
            "risk_level": "UNASSESSED",
            "details": result.details,
        }
