# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Control checkers for TF_IDENTITY_ACCESS_V1 baseline.

Validates access control, authentication, session management, and
incident response declarations from vendor template data.

All checks validate vendor-declared fields -- no runtime inspection.
Data is injected via control.params by the ValidationRunner.
"""

from __future__ import annotations

import math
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


def _parse_numeric(value: object) -> float | None:
    """Parse a number from a string, int or float.

    Returns None for anything else, including a boolean ("Yes" is not
    1 minute), NaN and infinity.
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        number = float(value)
    elif isinstance(value, str):
        try:
            number = float(value.strip())
        except ValueError:
            return None
    else:
        return None
    return number if math.isfinite(number) else None


class DefaultCredentialDeclarationChecker(ControlChecker):
    """TF-IAM-001: Default credentials must be explicitly declared.

    Validates that ``security.default_credentials_exist`` is set to
    an explicit value (True/False or Yes/No). A None or missing value
    fails because reviewers cannot distinguish "not answered" from
    "no defaults exist." The stored profile names the answer
    ``default_credentials_exist``. The result names the template field,
    ``default_credentials_present``, which a vendor disclosure matches.
    """

    def check(self, inventory: SystemInventory) -> ControlCheckResult:
        security = self.control.params.get("security_data", {})
        value = security.get("default_credentials_exist")

        if not _is_explicitly_set(value):
            return self._create_result(
                status=CheckResult.FAIL,
                message="Default credential status not declared",
                details={
                    "field": "default_credentials_present",
                    "value": value,
                    "remediation": "Set Default Credentials to Yes or No in the Security section",
                },
            )

        return self._create_result(
            status=CheckResult.PASS,
            message="Default credential status explicitly declared",
            details={"default_credentials_present": value},
        )


class MFADeclarationChecker(ControlChecker):
    """TF-IAM-002: MFA support must be explicitly declared.

    Validates that ``security.mfa_supported`` is set to an explicit
    value. Silent omission fails.
    """

    def check(self, inventory: SystemInventory) -> ControlCheckResult:
        security = self.control.params.get("security_data", {})
        value = security.get("mfa_supported")

        if not _is_explicitly_set(value):
            return self._create_result(
                status=CheckResult.FAIL,
                message="MFA support not declared",
                details={
                    "field": "mfa_supported",
                    "value": value,
                    "remediation": "Set MFA Supported to Yes or No in the Security section",
                },
            )

        return self._create_result(
            status=CheckResult.PASS,
            message="MFA support explicitly declared",
            details={"mfa_supported": value},
        )


class AuthMethodPresenceChecker(ControlChecker):
    """TF-IAM-003: At least one authentication method must be declared.

    Validates that ``security.authentication_methods`` contains at
    least one entry.
    """

    def check(self, inventory: SystemInventory) -> ControlCheckResult:
        security = self.control.params.get("security_data", {})
        methods = security.get("authentication_methods")

        if not methods:
            return self._create_result(
                status=CheckResult.FAIL,
                message="No authentication methods declared",
                details={
                    "field": "authentication_methods",
                    "count": 0,
                    "remediation": "Add at least one row to the Authentication Methods table",
                },
            )

        return self._create_result(
            status=CheckResult.PASS,
            message=f"{len(methods)} authentication method(s) declared",
            details={"count": len(methods)},
        )


class SessionTimeoutChecker(ControlChecker):
    """TF-IAM-004: Session timeout must be configured and <= 30 minutes.

    Validates that ``security.session_timeout_minutes`` is set to a
    numeric value above 0 and at most 30. A timeout of 0 means sessions
    never time out.
    """

    MAX_TIMEOUT_MINUTES = 30

    def check(self, inventory: SystemInventory) -> ControlCheckResult:
        security = self.control.params.get("security_data", {})
        raw_value = security.get("session_timeout_minutes")
        timeout = _parse_numeric(raw_value)

        if timeout is None:
            return self._create_result(
                status=CheckResult.FAIL,
                message="Session timeout not configured or not a valid number",
                details={
                    "field": "session_timeout_minutes",
                    "raw_value": raw_value,
                    "remediation": "Set Session Timeout (min) to a number <= 30",
                },
            )

        if timeout <= 0:
            return self._create_result(
                status=CheckResult.FAIL,
                message=f"Session timeout {timeout:.0f} min: sessions never time out",
                details={
                    "session_timeout_minutes": timeout,
                    "remediation": f"Set a session timeout of 1 to {self.MAX_TIMEOUT_MINUTES} minutes",
                },
            )

        if timeout > self.MAX_TIMEOUT_MINUTES:
            return self._create_result(
                status=CheckResult.FAIL,
                message=f"Session timeout {timeout:.0f} min exceeds {self.MAX_TIMEOUT_MINUTES} min maximum",
                details={
                    "session_timeout_minutes": timeout,
                    "maximum": self.MAX_TIMEOUT_MINUTES,
                    "remediation": f"Reduce session timeout to {self.MAX_TIMEOUT_MINUTES} minutes or less",
                },
            )

        return self._create_result(
            status=CheckResult.PASS,
            message=f"Session timeout {timeout:.0f} min is within {self.MAX_TIMEOUT_MINUTES} min limit",
            details={"session_timeout_minutes": timeout},
        )


class IncidentSLAChecker(ControlChecker):
    """TF-IAM-005: Incident notification SLA must be <= 72 hours.

    Validates that ``compliance.incident_notification_hours`` is set
    and does not exceed 72 hours (NIS2 Art.23, GDPR Art.33).
    """

    MAX_NOTIFICATION_HOURS = 72

    def check(self, inventory: SystemInventory) -> ControlCheckResult:
        compliance = self.control.params.get("compliance_data", {})
        raw_value = compliance.get("incident_notification_hours")
        hours = _parse_numeric(raw_value)

        if hours is None:
            return self._create_result(
                status=CheckResult.FAIL,
                message="Incident notification SLA not declared",
                details={
                    "field": "incident_notification_hours",
                    "raw_value": raw_value,
                    "remediation": "Set Incident Notification Hours to a value <= 72",
                },
            )

        if hours > self.MAX_NOTIFICATION_HOURS:
            return self._create_result(
                status=CheckResult.FAIL,
                message=f"Incident notification SLA {hours:.0f}h exceeds {self.MAX_NOTIFICATION_HOURS}h maximum",
                details={
                    "incident_notification_hours": hours,
                    "maximum": self.MAX_NOTIFICATION_HOURS,
                    "noncompliance": "NIS2 Art.23 requires notification within 72 hours",
                },
            )

        return self._create_result(
            status=CheckResult.PASS,
            message=f"Incident notification SLA {hours:.0f}h is within {self.MAX_NOTIFICATION_HOURS}h limit",
            details={"incident_notification_hours": hours},
        )


class SecureBootDeclarationChecker(ControlChecker):
    """TF-IAM-006: Secure boot must be declared for IoT/appliance products.

    For SaaS and software products, this control returns INFO (not
    applicable). For IoT and appliance products, the vendor must
    explicitly declare whether secure boot is enabled.
    """

    APPLICABLE_TYPES = {"iot", "appliance"}
    NON_APPLICABLE_TYPES = {"saas", "software"}

    def check(self, inventory: SystemInventory) -> ControlCheckResult:
        product_type = self.control.params.get("product_type", "").lower().strip()

        if product_type in self.NON_APPLICABLE_TYPES:
            return self._create_result(
                status=CheckResult.INFO,
                message=f"Secure boot not applicable for {product_type} products",
                details={"product_type": product_type},
            )

        security = self.control.params.get("security_data", {})
        value = security.get("secure_boot_enabled")

        if not _is_explicitly_set(value):
            return self._create_result(
                status=CheckResult.FAIL,
                message="Secure boot status not declared",
                details={
                    "field": "secure_boot_enabled",
                    "value": value,
                    "product_type": product_type or "unknown",
                    "remediation": "Set Secure Boot to Yes or No in the Security section",
                },
            )

        return self._create_result(
            status=CheckResult.PASS,
            message="Secure boot status explicitly declared",
            details={
                "secure_boot_enabled": value,
                "product_type": product_type or "unknown",
            },
        )
