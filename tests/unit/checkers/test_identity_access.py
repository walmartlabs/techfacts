# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Tests for TF_IDENTITY_ACCESS_V1 baseline checkers."""

import pytest

from techfacts.baselines.registry import BaselineControl
from techfacts.validation.checkers.identity_access import (
    AuthMethodPresenceChecker,
    DefaultCredentialDeclarationChecker,
    IncidentSLAChecker,
    MFADeclarationChecker,
    SecureBootDeclarationChecker,
    SessionTimeoutChecker,
)
from techfacts.validation.engine import CheckResult
from techfacts.validation.file_loaders import SystemInventory


def _make_control(control_id: str, params: dict | None = None) -> BaselineControl:
    """Create a minimal BaselineControl for testing."""
    return BaselineControl(
        control_id=control_id,
        category="ACCESS_CONTROL",
        title=f"Test {control_id}",
        description="Test control",
        severity="HIGH",
        params=params or {},
    )


def _make_inventory() -> SystemInventory:
    """Create a minimal SystemInventory."""
    return SystemInventory()


# --------------------------------------------------------------------------
# TF-IAM-001: DefaultCredentialDeclarationChecker
# --------------------------------------------------------------------------


class TestDefaultCredentialDeclarationChecker:
    """Tests for TF-IAM-001: default credentials must be explicitly declared."""

    def test_explicitly_true_passes(self):
        """default_credentials_exist=True (yes, defaults exist) -> PASS."""
        control = _make_control(
            "TF-IAM-001",
            params={
                "security_data": {"default_credentials_exist": True},
            },
        )
        result = DefaultCredentialDeclarationChecker(control).check(_make_inventory())
        assert result.status == CheckResult.PASS

    def test_explicitly_false_passes(self):
        """default_credentials_exist=False (no defaults) -> PASS."""
        control = _make_control(
            "TF-IAM-001",
            params={
                "security_data": {"default_credentials_exist": False},
            },
        )
        result = DefaultCredentialDeclarationChecker(control).check(_make_inventory())
        assert result.status == CheckResult.PASS

    def test_string_yes_passes(self):
        """String 'Yes' from Markdown template -> PASS."""
        control = _make_control(
            "TF-IAM-001",
            params={
                "security_data": {"default_credentials_exist": "Yes"},
            },
        )
        result = DefaultCredentialDeclarationChecker(control).check(_make_inventory())
        assert result.status == CheckResult.PASS

    def test_none_fails(self):
        """None (omitted) -> FAIL."""
        control = _make_control(
            "TF-IAM-001",
            params={
                "security_data": {"default_credentials_exist": None},
            },
        )
        result = DefaultCredentialDeclarationChecker(control).check(_make_inventory())
        assert result.status == CheckResult.FAIL

    def test_missing_key_fails(self):
        """Key not present in security_data -> FAIL."""
        control = _make_control(
            "TF-IAM-001",
            params={
                "security_data": {},
            },
        )
        result = DefaultCredentialDeclarationChecker(control).check(_make_inventory())
        assert result.status == CheckResult.FAIL

    def test_no_security_data_fails(self):
        """No security_data in params at all -> FAIL."""
        control = _make_control("TF-IAM-001", params={})
        result = DefaultCredentialDeclarationChecker(control).check(_make_inventory())
        assert result.status == CheckResult.FAIL


# --------------------------------------------------------------------------
# TF-IAM-002: MFADeclarationChecker
# --------------------------------------------------------------------------


class TestMFADeclarationChecker:
    """Tests for TF-IAM-002: MFA support must be explicitly declared."""

    def test_explicitly_true_passes(self):
        control = _make_control(
            "TF-IAM-002",
            params={
                "security_data": {"mfa_supported": True},
            },
        )
        result = MFADeclarationChecker(control).check(_make_inventory())
        assert result.status == CheckResult.PASS

    def test_explicitly_false_passes(self):
        control = _make_control(
            "TF-IAM-002",
            params={
                "security_data": {"mfa_supported": False},
            },
        )
        result = MFADeclarationChecker(control).check(_make_inventory())
        assert result.status == CheckResult.PASS

    def test_none_fails(self):
        control = _make_control(
            "TF-IAM-002",
            params={
                "security_data": {"mfa_supported": None},
            },
        )
        result = MFADeclarationChecker(control).check(_make_inventory())
        assert result.status == CheckResult.FAIL

    def test_missing_fails(self):
        control = _make_control("TF-IAM-002", params={"security_data": {}})
        result = MFADeclarationChecker(control).check(_make_inventory())
        assert result.status == CheckResult.FAIL


# --------------------------------------------------------------------------
# TF-IAM-003: AuthMethodPresenceChecker
# --------------------------------------------------------------------------


class TestAuthMethodPresenceChecker:
    """Tests for TF-IAM-003: at least one auth method must be declared."""

    def test_one_method_passes(self):
        control = _make_control(
            "TF-IAM-003",
            params={
                "security_data": {
                    "authentication_methods": [{"method": "Local", "protocol": "HTTPS"}],
                },
            },
        )
        result = AuthMethodPresenceChecker(control).check(_make_inventory())
        assert result.status == CheckResult.PASS

    def test_multiple_methods_passes(self):
        control = _make_control(
            "TF-IAM-003",
            params={
                "security_data": {
                    "authentication_methods": [
                        {"method": "Local", "protocol": "HTTPS"},
                        {"method": "LDAP", "protocol": "LDAPS"},
                    ],
                },
            },
        )
        result = AuthMethodPresenceChecker(control).check(_make_inventory())
        assert result.status == CheckResult.PASS
        assert "2" in result.message

    def test_empty_list_fails(self):
        control = _make_control(
            "TF-IAM-003",
            params={
                "security_data": {"authentication_methods": []},
            },
        )
        result = AuthMethodPresenceChecker(control).check(_make_inventory())
        assert result.status == CheckResult.FAIL

    def test_none_fails(self):
        control = _make_control(
            "TF-IAM-003",
            params={
                "security_data": {"authentication_methods": None},
            },
        )
        result = AuthMethodPresenceChecker(control).check(_make_inventory())
        assert result.status == CheckResult.FAIL

    def test_missing_key_fails(self):
        control = _make_control("TF-IAM-003", params={"security_data": {}})
        result = AuthMethodPresenceChecker(control).check(_make_inventory())
        assert result.status == CheckResult.FAIL


# --------------------------------------------------------------------------
# TF-IAM-004: SessionTimeoutChecker
# --------------------------------------------------------------------------


class TestSessionTimeoutChecker:
    """Tests for TF-IAM-004: session timeout must be <= 30 minutes."""

    def test_30_minutes_passes(self):
        control = _make_control(
            "TF-IAM-004",
            params={
                "security_data": {"session_timeout_minutes": 30},
            },
        )
        result = SessionTimeoutChecker(control).check(_make_inventory())
        assert result.status == CheckResult.PASS

    def test_15_minutes_passes(self):
        control = _make_control(
            "TF-IAM-004",
            params={
                "security_data": {"session_timeout_minutes": 15},
            },
        )
        result = SessionTimeoutChecker(control).check(_make_inventory())
        assert result.status == CheckResult.PASS

    def test_string_30_passes(self):
        """String '30' from Markdown template -> PASS."""
        control = _make_control(
            "TF-IAM-004",
            params={
                "security_data": {"session_timeout_minutes": "30"},
            },
        )
        result = SessionTimeoutChecker(control).check(_make_inventory())
        assert result.status == CheckResult.PASS

    def test_60_minutes_fails(self):
        control = _make_control(
            "TF-IAM-004",
            params={
                "security_data": {"session_timeout_minutes": 60},
            },
        )
        result = SessionTimeoutChecker(control).check(_make_inventory())
        assert result.status == CheckResult.FAIL

    def test_none_fails(self):
        control = _make_control(
            "TF-IAM-004",
            params={
                "security_data": {"session_timeout_minutes": None},
            },
        )
        result = SessionTimeoutChecker(control).check(_make_inventory())
        assert result.status == CheckResult.FAIL

    def test_non_numeric_returns_fail(self):
        control = _make_control(
            "TF-IAM-004",
            params={
                "security_data": {"session_timeout_minutes": "never"},
            },
        )
        result = SessionTimeoutChecker(control).check(_make_inventory())
        assert result.status == CheckResult.FAIL

    @pytest.mark.parametrize("value", [0, "0", -5])
    def test_timeout_that_never_expires_fails(self, value):
        """0 means sessions never time out (SecurityProfile.session_timeout_minutes)."""
        control = _make_control(
            "TF-IAM-004", params={"security_data": {"session_timeout_minutes": value}}
        )
        result = SessionTimeoutChecker(control).check(_make_inventory())
        assert result.status == CheckResult.FAIL
        assert "never" in result.message

    @pytest.mark.parametrize("value", [True, "nan", float("nan")])
    def test_value_that_is_not_a_number_of_minutes_fails(self, value):
        """True used to read as 1 minute and NaN passed every comparison."""
        control = _make_control(
            "TF-IAM-004", params={"security_data": {"session_timeout_minutes": value}}
        )
        result = SessionTimeoutChecker(control).check(_make_inventory())
        assert result.status == CheckResult.FAIL
        assert "not a valid number" in result.message


# --------------------------------------------------------------------------
# TF-IAM-005: IncidentSLAChecker
# --------------------------------------------------------------------------


class TestIncidentSLAChecker:
    """Tests for TF-IAM-005: incident notification <= 72 hours."""

    def test_72_hours_passes(self):
        control = _make_control(
            "TF-IAM-005",
            params={
                "compliance_data": {"incident_notification_hours": 72},
            },
        )
        result = IncidentSLAChecker(control).check(_make_inventory())
        assert result.status == CheckResult.PASS

    def test_24_hours_passes(self):
        control = _make_control(
            "TF-IAM-005",
            params={
                "compliance_data": {"incident_notification_hours": 24},
            },
        )
        result = IncidentSLAChecker(control).check(_make_inventory())
        assert result.status == CheckResult.PASS

    def test_string_72_passes(self):
        control = _make_control(
            "TF-IAM-005",
            params={
                "compliance_data": {"incident_notification_hours": "72"},
            },
        )
        result = IncidentSLAChecker(control).check(_make_inventory())
        assert result.status == CheckResult.PASS

    def test_168_hours_fails(self):
        """One week (168h) exceeds 72h SLA -> FAIL."""
        control = _make_control(
            "TF-IAM-005",
            params={
                "compliance_data": {"incident_notification_hours": 168},
            },
        )
        result = IncidentSLAChecker(control).check(_make_inventory())
        assert result.status == CheckResult.FAIL

    def test_none_fails(self):
        control = _make_control(
            "TF-IAM-005",
            params={
                "compliance_data": {"incident_notification_hours": None},
            },
        )
        result = IncidentSLAChecker(control).check(_make_inventory())
        assert result.status == CheckResult.FAIL

    def test_missing_compliance_data_fails(self):
        control = _make_control("TF-IAM-005", params={})
        result = IncidentSLAChecker(control).check(_make_inventory())
        assert result.status == CheckResult.FAIL


# --------------------------------------------------------------------------
# TF-IAM-006: SecureBootDeclarationChecker
# --------------------------------------------------------------------------


class TestSecureBootDeclarationChecker:
    """Tests for TF-IAM-006: secure boot declaration (IoT/appliance only)."""

    def test_iot_with_secure_boot_true_passes(self):
        control = _make_control(
            "TF-IAM-006",
            params={
                "security_data": {"secure_boot_enabled": True},
                "product_type": "iot",
            },
        )
        result = SecureBootDeclarationChecker(control).check(_make_inventory())
        assert result.status == CheckResult.PASS

    def test_appliance_with_secure_boot_false_passes(self):
        """Explicitly False is still a declaration -> PASS."""
        control = _make_control(
            "TF-IAM-006",
            params={
                "security_data": {"secure_boot_enabled": False},
                "product_type": "appliance",
            },
        )
        result = SecureBootDeclarationChecker(control).check(_make_inventory())
        assert result.status == CheckResult.PASS

    def test_iot_with_none_fails(self):
        control = _make_control(
            "TF-IAM-006",
            params={
                "security_data": {"secure_boot_enabled": None},
                "product_type": "iot",
            },
        )
        result = SecureBootDeclarationChecker(control).check(_make_inventory())
        assert result.status == CheckResult.FAIL

    def test_saas_returns_info(self):
        """SaaS product type -> INFO (not applicable)."""
        control = _make_control(
            "TF-IAM-006",
            params={
                "security_data": {},
                "product_type": "saas",
            },
        )
        result = SecureBootDeclarationChecker(control).check(_make_inventory())
        assert result.status == CheckResult.INFO

    def test_software_returns_info(self):
        """Software product type -> INFO (not applicable)."""
        control = _make_control(
            "TF-IAM-006",
            params={
                "security_data": {},
                "product_type": "software",
            },
        )
        result = SecureBootDeclarationChecker(control).check(_make_inventory())
        assert result.status == CheckResult.INFO

    def test_unknown_product_type_evaluates_normally(self):
        """Unknown/empty product type -> evaluate normally (conservative)."""
        control = _make_control(
            "TF-IAM-006",
            params={
                "security_data": {"secure_boot_enabled": None},
                "product_type": "",
            },
        )
        result = SecureBootDeclarationChecker(control).check(_make_inventory())
        assert result.status == CheckResult.FAIL
