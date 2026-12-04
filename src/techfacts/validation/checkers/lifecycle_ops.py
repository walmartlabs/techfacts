# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Control checkers for TF_LIFECYCLE_V1 baseline.

Validates lifecycle management, operational security, supply chain
transparency, and data protection declarations from vendor template data.

All checks validate vendor-declared fields -- no runtime inspection.
Data is injected via control.params by the ValidationRunner.
"""

from __future__ import annotations

import datetime
import re
from typing import TYPE_CHECKING

from techfacts.validation.engine import CheckResult, ControlChecker

if TYPE_CHECKING:
    from techfacts.validation.engine import ControlCheckResult
    from techfacts.validation.file_loaders import SystemInventory


def _is_explicitly_set(value: object) -> bool:
    """Return True if a value is explicitly set (not None or empty string)."""
    if value is None:
        return False
    if isinstance(value, str) and not value.strip():
        return False
    return True


def _parse_retention_days(value: str) -> int | None:
    """Parse a retention policy string into days.

    Supports formats: "90 days", "1 year", "365", "6 months".
    Returns None if the format cannot be parsed.
    """
    if not value or not isinstance(value, str):
        return None

    text = value.strip().lower()

    # Try bare number (treated as days)
    try:
        return int(text)
    except ValueError:
        pass

    # Try "N days" / "N day"
    m = re.match(r"(\d+)\s*days?", text)
    if m:
        return int(m.group(1))

    # Try "N months" / "N month"
    m = re.match(r"(\d+)\s*months?", text)
    if m:
        return int(m.group(1)) * 30

    # Try "N years" / "N year"
    m = re.match(r"(\d+)\s*years?", text)
    if m:
        return int(m.group(1)) * 365

    # Try "N weeks" / "N week"
    m = re.match(r"(\d+)\s*weeks?", text)
    if m:
        return int(m.group(1)) * 7

    return None


class EOLDateMinimumChecker(ControlChecker):
    """TF-LIFE-001: EOL date must be >= 18 months from today.

    Validates that ``lifecycle.eol_date`` is a valid ISO 8601 date
    at least 18 months in the future. Uses ``datetime.date.today()``
    (mockable in tests).
    """

    MIN_MONTHS = 18

    def check(self, inventory: SystemInventory) -> ControlCheckResult:
        lifecycle = self.control.params.get("lifecycle_data", {})
        eol_str = lifecycle.get("eol_date")

        if not eol_str or not isinstance(eol_str, str):
            return self._create_result(
                status=CheckResult.FAIL,
                message="EOL date not declared",
                details={
                    "field": "eol_date",
                    "remediation": "Set EOL Date to a YYYY-MM-DD date at least 18 months out",
                },
            )

        try:
            eol_date = datetime.date.fromisoformat(eol_str.strip())
        except ValueError:
            return self._create_result(
                status=CheckResult.FAIL,
                message=f"EOL date '{eol_str}' is not a valid ISO 8601 date",
                details={
                    "field": "eol_date",
                    "raw_value": eol_str,
                    "remediation": "Use YYYY-MM-DD format (e.g. 2028-12-31)",
                },
            )

        today = datetime.date.today()
        delta = eol_date - today
        months_remaining = delta.days / 30.44  # Average days per month

        if months_remaining < self.MIN_MONTHS:
            return self._create_result(
                status=CheckResult.FAIL,
                message=f"EOL date {eol_str} is {months_remaining:.0f} months away (minimum {self.MIN_MONTHS})",
                details={
                    "eol_date": eol_str,
                    "months_remaining": round(months_remaining, 1),
                    "minimum_months": self.MIN_MONTHS,
                    "remediation": f"EOL date must be at least {self.MIN_MONTHS} months from today",
                },
            )

        return self._create_result(
            status=CheckResult.PASS,
            message=f"EOL date {eol_str} is {months_remaining:.0f} months away (minimum {self.MIN_MONTHS})",
            details={
                "eol_date": eol_str,
                "months_remaining": round(months_remaining, 1),
            },
        )


class BackupEncryptionDeclarationChecker(ControlChecker):
    """TF-LIFE-002: Backup encryption must be explicitly declared.

    Validates that ``security.encrypted_backups`` is set to an
    explicit value (not None).
    """

    def check(self, inventory: SystemInventory) -> ControlCheckResult:
        security = self.control.params.get("security_data", {})
        value = security.get("encrypted_backups")

        if not _is_explicitly_set(value):
            return self._create_result(
                status=CheckResult.FAIL,
                message="Backup encryption status not declared",
                details={
                    "field": "encrypted_backups",
                    "value": value,
                    "remediation": "Set Encrypted Backups to Yes or No in the Security section",
                },
            )

        return self._create_result(
            status=CheckResult.PASS,
            message="Backup encryption status explicitly declared",
            details={"encrypted_backups": value},
        )


class LogRetentionMinimumChecker(ControlChecker):
    """TF-LIFE-003: Log retention must be >= 30 days.

    Parses freeform retention policy strings (e.g. "90 days",
    "1 year") into a day count. Returns MANUAL if the value
    cannot be parsed.
    """

    MIN_RETENTION_DAYS = 30

    def check(self, inventory: SystemInventory) -> ControlCheckResult:
        observability = self.control.params.get("observability_data", {})
        raw_value = observability.get("log_retention_policy")

        if not raw_value or not isinstance(raw_value, str) or not raw_value.strip():
            return self._create_result(
                status=CheckResult.FAIL,
                message="Log retention policy not declared",
                details={
                    "field": "log_retention_policy",
                    "remediation": "Set log retention policy (e.g. '90 days', '1 year')",
                },
            )

        days = _parse_retention_days(raw_value)

        if days is None:
            return self._create_result(
                status=CheckResult.MANUAL,
                message=f"Cannot parse log retention policy: '{raw_value}'",
                details={
                    "field": "log_retention_policy",
                    "raw_value": raw_value,
                    "guidance": "Manual review required. Expected format: '90 days', '1 year', etc.",
                },
            )

        if days < self.MIN_RETENTION_DAYS:
            return self._create_result(
                status=CheckResult.FAIL,
                message=f"Log retention {days} days is below {self.MIN_RETENTION_DAYS}-day minimum",
                details={
                    "retention_days": days,
                    "minimum_days": self.MIN_RETENTION_DAYS,
                    "raw_value": raw_value,
                    "remediation": f"Increase log retention to at least {self.MIN_RETENTION_DAYS} days",
                },
            )

        return self._create_result(
            status=CheckResult.PASS,
            message=f"Log retention {days} days meets {self.MIN_RETENTION_DAYS}-day minimum",
            details={"retention_days": days, "raw_value": raw_value},
        )


class CloudDependencyDeclarationChecker(ControlChecker):
    """TF-LIFE-004: Cloud connectivity requirement must be declared.

    Validates that ``cloud.requires_cloud_connectivity`` is set to
    an explicit value.
    """

    def check(self, inventory: SystemInventory) -> ControlCheckResult:
        cloud = self.control.params.get("cloud_data", {})
        value = cloud.get("requires_cloud_connectivity")

        if not _is_explicitly_set(value):
            return self._create_result(
                status=CheckResult.FAIL,
                message="Cloud dependency not declared",
                details={
                    "field": "requires_cloud_connectivity",
                    "value": value,
                    "remediation": "Set Cloud Required to Yes or No in the Cloud section",
                },
            )

        return self._create_result(
            status=CheckResult.PASS,
            message="Cloud dependency explicitly declared",
            details={"requires_cloud_connectivity": value},
        )


class SupplierTransparencyChecker(ControlChecker):
    """TF-LIFE-005: At least one supplier with a name must be declared.

    Entries with a name but no component pass with an info note.
    Empty list or None returns FAIL. Entries without a name return FAIL.
    """

    def check(self, inventory: SystemInventory) -> ControlCheckResult:
        lifecycle = self.control.params.get("lifecycle_data", {})
        # Primary: template-injected data. Fallback: MBOM/HBOM-aggregated profile data.
        # validation_runner injects raw template before BOM aggregation, so template
        # never has suppliers. Suppliers arrive via inventory.profile_data after loading.
        suppliers = lifecycle.get("suppliers") or (
            (inventory.profile_data or {}).get("lifecycle", {}).get("suppliers")
        )

        if not suppliers:
            return self._create_result(
                status=CheckResult.FAIL,
                message="No suppliers declared",
                details={
                    "field": "suppliers",
                    "count": 0,
                    "remediation": "Add at least one supplier with a name to the lifecycle section",
                },
            )

        # Check that at least one supplier has a name
        named = [s for s in suppliers if isinstance(s, dict) and s.get("name")]
        if not named:
            return self._create_result(
                status=CheckResult.FAIL,
                message="Supplier entries lack name attributes",
                details={
                    "total_entries": len(suppliers),
                    "named_entries": 0,
                    "remediation": "Each supplier entry must have a 'name' attribute",
                },
            )

        # Supplier.component_name, as the template, the model alias and the
        # BOM aggregator spell it
        missing_component = [
            s for s in named if not (s.get("component_name") or s.get("componentName"))
        ]
        return self._create_result(
            status=CheckResult.PASS,
            message=f"{len(named)} supplier(s) declared with names",
            details={
                "supplier_count": len(named),
                "missing_component_count": len(missing_component),
            },
        )


class EncryptionAtRestDeclarationChecker(ControlChecker):
    """TF-LIFE-006: At least one encryption capability must be declared.

    Validates that ``security.encryption_capabilities`` contains at
    least one entry covering encryption at rest, in transit, or
    for backups.
    """

    def check(self, inventory: SystemInventory) -> ControlCheckResult:
        security = self.control.params.get("security_data", {})
        # Primary: template-declared encryption_capabilities table.
        # Fallback: CBOM-aggregated cryptographic_assets from inventory.profile_data.
        # The wizard does not expose the encryption_capabilities table, so the template
        # value is always None for wizard-generated bundles. The CBOM provides the data.
        capabilities = security.get("encryption_capabilities") or (
            (inventory.profile_data or {}).get("security", {}).get("cryptographic_assets")
        )

        if not capabilities:
            return self._create_result(
                status=CheckResult.FAIL,
                message="No encryption capabilities declared",
                details={
                    "field": "encryption_capabilities",
                    "count": 0,
                    "remediation": "Add at least one row to the Encryption Capabilities table",
                },
            )

        return self._create_result(
            status=CheckResult.PASS,
            message=f"{len(capabilities)} encryption capability/ies declared",
            details={"count": len(capabilities)},
        )
