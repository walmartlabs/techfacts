# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Tests for TF_LIFECYCLE_V1 baseline checkers."""

import datetime

from techfacts.baselines.registry import BaselineControl
from techfacts.validation.checkers.lifecycle_ops import (
    BackupEncryptionDeclarationChecker,
    CloudDependencyDeclarationChecker,
    EncryptionAtRestDeclarationChecker,
    EOLDateMinimumChecker,
    LogRetentionMinimumChecker,
    SupplierTransparencyChecker,
)
from techfacts.validation.engine import CheckResult
from techfacts.validation.file_loaders import SystemInventory


def _make_control(control_id: str, params: dict | None = None) -> BaselineControl:
    """Create a minimal BaselineControl for testing."""
    return BaselineControl(
        control_id=control_id,
        category="LIFECYCLE",
        title=f"Test {control_id}",
        description="Test control",
        severity="HIGH",
        params=params or {},
    )


def _make_inventory() -> SystemInventory:
    return SystemInventory()


def _future_date(months: int) -> str:
    """Return an ISO 8601 date string N months from today."""
    today = datetime.date.today()
    # Approximate: add months * 30 days
    future = today + datetime.timedelta(days=months * 30 + 15)
    return future.isoformat()


def _past_date(months: int) -> str:
    """Return an ISO 8601 date string N months in the past."""
    today = datetime.date.today()
    past = today - datetime.timedelta(days=months * 30)
    return past.isoformat()


# --------------------------------------------------------------------------
# TF-LIFE-001: EOLDateMinimumChecker
# --------------------------------------------------------------------------


class TestEOLDateMinimumChecker:
    """Tests for TF-LIFE-001: EOL date >= 18 months from today."""

    def test_24_months_out_passes(self):
        control = _make_control(
            "TF-LIFE-001",
            params={
                "lifecycle_data": {"eol_date": _future_date(24)},
            },
        )
        result = EOLDateMinimumChecker(control).check(_make_inventory())
        assert result.status == CheckResult.PASS

    def test_6_months_out_fails(self):
        control = _make_control(
            "TF-LIFE-001",
            params={
                "lifecycle_data": {"eol_date": _future_date(6)},
            },
        )
        result = EOLDateMinimumChecker(control).check(_make_inventory())
        assert result.status == CheckResult.FAIL

    def test_past_date_fails(self):
        control = _make_control(
            "TF-LIFE-001",
            params={
                "lifecycle_data": {"eol_date": _past_date(3)},
            },
        )
        result = EOLDateMinimumChecker(control).check(_make_inventory())
        assert result.status == CheckResult.FAIL

    def test_none_fails(self):
        control = _make_control(
            "TF-LIFE-001",
            params={
                "lifecycle_data": {"eol_date": None},
            },
        )
        result = EOLDateMinimumChecker(control).check(_make_inventory())
        assert result.status == CheckResult.FAIL

    def test_invalid_date_format_fails(self):
        control = _make_control(
            "TF-LIFE-001",
            params={
                "lifecycle_data": {"eol_date": "not-a-date"},
            },
        )
        result = EOLDateMinimumChecker(control).check(_make_inventory())
        assert result.status == CheckResult.FAIL

    def test_missing_lifecycle_data_fails(self):
        control = _make_control("TF-LIFE-001", params={})
        result = EOLDateMinimumChecker(control).check(_make_inventory())
        assert result.status == CheckResult.FAIL


# --------------------------------------------------------------------------
# TF-LIFE-002: BackupEncryptionDeclarationChecker
# --------------------------------------------------------------------------


class TestBackupEncryptionDeclarationChecker:
    """Tests for TF-LIFE-002: encrypted_backups must be declared."""

    def test_true_passes(self):
        control = _make_control(
            "TF-LIFE-002",
            params={
                "security_data": {"encrypted_backups": True},
            },
        )
        result = BackupEncryptionDeclarationChecker(control).check(_make_inventory())
        assert result.status == CheckResult.PASS

    def test_false_passes(self):
        """Explicitly False is still a declaration -> PASS."""
        control = _make_control(
            "TF-LIFE-002",
            params={
                "security_data": {"encrypted_backups": False},
            },
        )
        result = BackupEncryptionDeclarationChecker(control).check(_make_inventory())
        assert result.status == CheckResult.PASS

    def test_string_yes_passes(self):
        control = _make_control(
            "TF-LIFE-002",
            params={
                "security_data": {"encrypted_backups": "Yes"},
            },
        )
        result = BackupEncryptionDeclarationChecker(control).check(_make_inventory())
        assert result.status == CheckResult.PASS

    def test_none_fails(self):
        control = _make_control(
            "TF-LIFE-002",
            params={
                "security_data": {"encrypted_backups": None},
            },
        )
        result = BackupEncryptionDeclarationChecker(control).check(_make_inventory())
        assert result.status == CheckResult.FAIL

    def test_missing_fails(self):
        control = _make_control("TF-LIFE-002", params={"security_data": {}})
        result = BackupEncryptionDeclarationChecker(control).check(_make_inventory())
        assert result.status == CheckResult.FAIL


# --------------------------------------------------------------------------
# TF-LIFE-003: LogRetentionMinimumChecker
# --------------------------------------------------------------------------


class TestLogRetentionMinimumChecker:
    """Tests for TF-LIFE-003: log retention >= 30 days."""

    def test_90_days_passes(self):
        control = _make_control(
            "TF-LIFE-003",
            params={
                "observability_data": {"log_retention_policy": "90 days"},
            },
        )
        result = LogRetentionMinimumChecker(control).check(_make_inventory())
        assert result.status == CheckResult.PASS

    def test_1_year_passes(self):
        control = _make_control(
            "TF-LIFE-003",
            params={
                "observability_data": {"log_retention_policy": "1 year"},
            },
        )
        result = LogRetentionMinimumChecker(control).check(_make_inventory())
        assert result.status == CheckResult.PASS

    def test_365_days_passes(self):
        control = _make_control(
            "TF-LIFE-003",
            params={
                "observability_data": {"log_retention_policy": "365 days"},
            },
        )
        result = LogRetentionMinimumChecker(control).check(_make_inventory())
        assert result.status == CheckResult.PASS

    def test_7_days_fails(self):
        control = _make_control(
            "TF-LIFE-003",
            params={
                "observability_data": {"log_retention_policy": "7 days"},
            },
        )
        result = LogRetentionMinimumChecker(control).check(_make_inventory())
        assert result.status == CheckResult.FAIL

    def test_none_fails(self):
        control = _make_control(
            "TF-LIFE-003",
            params={
                "observability_data": {"log_retention_policy": None},
            },
        )
        result = LogRetentionMinimumChecker(control).check(_make_inventory())
        assert result.status == CheckResult.FAIL

    def test_unparseable_returns_manual(self):
        """Freeform text that cannot be parsed -> MANUAL."""
        control = _make_control(
            "TF-LIFE-003",
            params={
                "observability_data": {"log_retention_policy": "per corporate policy"},
            },
        )
        result = LogRetentionMinimumChecker(control).check(_make_inventory())
        assert result.status == CheckResult.MANUAL

    def test_numeric_only_treated_as_days(self):
        """Bare number (no unit) treated as days."""
        control = _make_control(
            "TF-LIFE-003",
            params={
                "observability_data": {"log_retention_policy": "90"},
            },
        )
        result = LogRetentionMinimumChecker(control).check(_make_inventory())
        assert result.status == CheckResult.PASS


# --------------------------------------------------------------------------
# TF-LIFE-004: CloudDependencyDeclarationChecker
# --------------------------------------------------------------------------


class TestCloudDependencyDeclarationChecker:
    """Tests for TF-LIFE-004: cloud connectivity must be declared."""

    def test_true_passes(self):
        control = _make_control(
            "TF-LIFE-004",
            params={
                "cloud_data": {"requires_cloud_connectivity": True},
            },
        )
        result = CloudDependencyDeclarationChecker(control).check(_make_inventory())
        assert result.status == CheckResult.PASS

    def test_false_passes(self):
        control = _make_control(
            "TF-LIFE-004",
            params={
                "cloud_data": {"requires_cloud_connectivity": False},
            },
        )
        result = CloudDependencyDeclarationChecker(control).check(_make_inventory())
        assert result.status == CheckResult.PASS

    def test_none_fails(self):
        control = _make_control(
            "TF-LIFE-004",
            params={
                "cloud_data": {"requires_cloud_connectivity": None},
            },
        )
        result = CloudDependencyDeclarationChecker(control).check(_make_inventory())
        assert result.status == CheckResult.FAIL

    def test_missing_fails(self):
        control = _make_control("TF-LIFE-004", params={"cloud_data": {}})
        result = CloudDependencyDeclarationChecker(control).check(_make_inventory())
        assert result.status == CheckResult.FAIL

    def test_no_cloud_data_fails(self):
        control = _make_control("TF-LIFE-004", params={})
        result = CloudDependencyDeclarationChecker(control).check(_make_inventory())
        assert result.status == CheckResult.FAIL


# --------------------------------------------------------------------------
# TF-LIFE-005: SupplierTransparencyChecker
# --------------------------------------------------------------------------


class TestSupplierTransparencyChecker:
    """Tests for TF-LIFE-005: at least one supplier with a name."""

    def test_one_supplier_with_name_and_component_passes(self):
        control = _make_control(
            "TF-LIFE-005",
            params={
                "lifecycle_data": {
                    "suppliers": [
                        {"name": "Acme Corp", "component_name": "TLS library"},
                        {"name": "Infineon", "componentName": "TPM 2.0 Module"},
                    ],
                },
            },
        )
        result = SupplierTransparencyChecker(control).check(_make_inventory())
        assert result.status == CheckResult.PASS
        assert result.details["missing_component_count"] == 0

    def test_supplier_with_name_only_passes_with_info(self):
        """Name present but no component -> PASS (with info note in details)."""
        control = _make_control(
            "TF-LIFE-005",
            params={
                "lifecycle_data": {
                    "suppliers": [{"name": "Acme Corp"}],
                },
            },
        )
        result = SupplierTransparencyChecker(control).check(_make_inventory())
        assert result.status == CheckResult.PASS
        assert result.details.get("missing_component_count", 0) > 0

    def test_empty_list_fails(self):
        control = _make_control(
            "TF-LIFE-005",
            params={
                "lifecycle_data": {"suppliers": []},
            },
        )
        result = SupplierTransparencyChecker(control).check(_make_inventory())
        assert result.status == CheckResult.FAIL

    def test_none_fails(self):
        control = _make_control(
            "TF-LIFE-005",
            params={
                "lifecycle_data": {"suppliers": None},
            },
        )
        result = SupplierTransparencyChecker(control).check(_make_inventory())
        assert result.status == CheckResult.FAIL

    def test_supplier_without_name_fails(self):
        """Entry with no name attribute -> FAIL."""
        control = _make_control(
            "TF-LIFE-005",
            params={
                "lifecycle_data": {
                    "suppliers": [{"component_name": "TLS library"}],
                },
            },
        )
        result = SupplierTransparencyChecker(control).check(_make_inventory())
        assert result.status == CheckResult.FAIL

    def test_missing_lifecycle_data_fails(self):
        control = _make_control("TF-LIFE-005", params={})
        result = SupplierTransparencyChecker(control).check(_make_inventory())
        assert result.status == CheckResult.FAIL

    def test_passes_when_suppliers_come_from_inventory_profile_data(self):
        """TF-LIFE-005 must PASS when suppliers come from MBOM via inventory.profile_data."""
        control = _make_control("TF-LIFE-005", params={"lifecycle_data": {}})
        inventory = _make_inventory()
        inventory.profile_data = {
            "lifecycle": {
                "suppliers": [
                    # The BOM aggregator's spelling
                    {"name": "Broadcom Inc.", "component_name": "ARM Cortex-A72"},
                    {"name": "Intel Corporation", "component_name": "Network Controller"},
                ]
            }
        }
        result = SupplierTransparencyChecker(control).check(inventory)
        assert result.status == CheckResult.PASS
        assert result.details["supplier_count"] == 2
        assert result.details["missing_component_count"] == 0

    def test_fails_when_no_suppliers_in_template_or_inventory(self):
        """TF-LIFE-005 must FAIL when suppliers are absent from both template and inventory."""
        control = _make_control("TF-LIFE-005", params={"lifecycle_data": {}})
        inventory = _make_inventory()
        inventory.profile_data = {"lifecycle": {}}
        result = SupplierTransparencyChecker(control).check(inventory)
        assert result.status == CheckResult.FAIL


# --------------------------------------------------------------------------
# TF-LIFE-006: EncryptionAtRestDeclarationChecker
# --------------------------------------------------------------------------


class TestEncryptionAtRestDeclarationChecker:
    """Tests for TF-LIFE-006: encryption capabilities must be declared."""

    def test_one_capability_passes(self):
        control = _make_control(
            "TF-LIFE-006",
            params={
                "security_data": {
                    "encryption_capabilities": [
                        {"type": "at-rest", "algorithm": "AES-256"},
                    ],
                },
            },
        )
        result = EncryptionAtRestDeclarationChecker(control).check(_make_inventory())
        assert result.status == CheckResult.PASS

    def test_multiple_capabilities_passes(self):
        control = _make_control(
            "TF-LIFE-006",
            params={
                "security_data": {
                    "encryption_capabilities": [
                        {"type": "at-rest", "algorithm": "AES-256"},
                        {"type": "in-transit", "algorithm": "TLS 1.3"},
                    ],
                },
            },
        )
        result = EncryptionAtRestDeclarationChecker(control).check(_make_inventory())
        assert result.status == CheckResult.PASS
        assert "2" in result.message

    def test_empty_list_fails(self):
        control = _make_control(
            "TF-LIFE-006",
            params={
                "security_data": {"encryption_capabilities": []},
            },
        )
        result = EncryptionAtRestDeclarationChecker(control).check(_make_inventory())
        assert result.status == CheckResult.FAIL

    def test_none_fails(self):
        control = _make_control(
            "TF-LIFE-006",
            params={
                "security_data": {"encryption_capabilities": None},
            },
        )
        result = EncryptionAtRestDeclarationChecker(control).check(_make_inventory())
        assert result.status == CheckResult.FAIL

    def test_missing_fails(self):
        control = _make_control("TF-LIFE-006", params={"security_data": {}})
        result = EncryptionAtRestDeclarationChecker(control).check(_make_inventory())
        assert result.status == CheckResult.FAIL

    def test_passes_when_cryptographic_assets_in_inventory_profile_data(self):
        """TF-LIFE-006 must PASS when encryption data comes from CBOM via profile_data."""
        control = _make_control("TF-LIFE-006", params={"security_data": {}})
        inventory = _make_inventory()
        # CBOM-aggregated data lands in profile_data['security']['cryptographic_assets']
        inventory.profile_data = {
            "security": {
                "cryptographic_assets": [
                    {"algorithm_name": "AES-256-GCM", "asset_type": "algorithm"},
                    {"algorithm_name": "TLS 1.3", "asset_type": "protocol"},
                ]
            }
        }
        result = EncryptionAtRestDeclarationChecker(control).check(inventory)
        assert result.status == CheckResult.PASS

    def test_fails_when_no_capabilities_in_template_or_inventory(self):
        """TF-LIFE-006 must FAIL when capabilities absent from both template and inventory."""
        control = _make_control("TF-LIFE-006", params={"security_data": {}})
        inventory = _make_inventory()
        inventory.profile_data = {"security": {"cryptographic_assets": []}}
        result = EncryptionAtRestDeclarationChecker(control).check(inventory)
        assert result.status == CheckResult.FAIL
