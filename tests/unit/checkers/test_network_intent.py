# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Tests for TF_NETWORK_INTENT_V1 baseline checkers.

Covers the 7 network intent controls (TF-NET-001 through TF-NET-007)
plus the 2 supplementary data-quality controls (TF-NET-008, TF-NET-009).
"""

from techfacts.baselines.registry import BaselineControl
from techfacts.validation.checkers.network_intent import (
    DataClassificationEncryptionChecker,
    DocumentedBusinessPurposeChecker,
    ExplicitIngressDeclarationChecker,
    NoAnySourceManagementChecker,
    NoWildcardEgressChecker,
    ProtocolValidityChecker,
)
from techfacts.validation.engine import CheckResult
from techfacts.validation.file_loaders import SystemInventory


def _make_control(control_id: str, params: dict | None = None) -> BaselineControl:
    """Create a minimal BaselineControl for testing."""
    return BaselineControl(
        control_id=control_id,
        category="NETWORK",
        title=f"Test {control_id}",
        description="Test control",
        severity="high",
        params=params or {},
    )


def _make_inventory(**kwargs) -> SystemInventory:
    """Create a SystemInventory with given overrides."""
    return SystemInventory(**kwargs)


# --------------------------------------------------------------------------
# TF-NET-001: ExplicitIngressDeclarationChecker
# --------------------------------------------------------------------------


class TestExplicitIngressDeclarationChecker:
    """Tests for TF-NET-001: every listening port must be declared."""

    def test_perfect_match_runtime_data(self):
        """Runtime ports exactly match declared ports -> PASS."""
        control = _make_control(
            "TF-NET-001",
            params={
                "declared_ingress_rules": [
                    {"port_range": "443", "protocol": "TCP"},
                    {"port_range": "8883", "protocol": "TCP"},
                ],
            },
        )
        inventory = _make_inventory(
            listening_ports=[
                {"port": 443, "protocol": "TCP", "service": "https"},
                {"port": 8883, "protocol": "TCP", "service": "mqtt-tls"},
            ]
        )
        checker = ExplicitIngressDeclarationChecker(control)
        result = checker.check(inventory)
        assert result.status == CheckResult.PASS
        assert "2" in result.message  # "All 2 discovered ports"

    def test_undeclared_port_fails(self):
        """A discovered port not in the template -> FAIL."""
        control = _make_control(
            "TF-NET-001",
            params={
                "declared_ingress_rules": [
                    {"port_range": "443", "protocol": "TCP"},
                ],
            },
        )
        inventory = _make_inventory(
            listening_ports=[
                {"port": 443, "protocol": "TCP", "service": "https"},
                {"port": 22, "protocol": "TCP", "service": "ssh"},
            ]
        )
        checker = ExplicitIngressDeclarationChecker(control)
        result = checker.check(inventory)
        assert result.status == CheckResult.FAIL
        assert "undeclared" in result.message.lower()

    def test_sbom_derived_detection(self):
        """Ports from SBOM (all service='unknown') should be detected as SBOM-derived."""
        control = _make_control(
            "TF-NET-001",
            params={
                "declared_ingress_rules": [
                    {"port_range": "443", "protocol": "TCP"},
                    {"port_range": "502", "protocol": "TCP"},
                ],
            },
        )
        inventory = _make_inventory(
            listening_ports=[
                {"port": 443, "protocol": "TCP", "service": "unknown"},
                {"port": 502, "protocol": "TCP", "service": "unknown"},
            ]
        )
        checker = ExplicitIngressDeclarationChecker(control)
        result = checker.check(inventory)
        assert result.status == CheckResult.PASS
        assert "SBOM" in result.details.get("data_source", "")

    def test_sbom_derived_missing_ports_pass(self):
        """SBOM-derived data with declared-but-not-listening ports -> PASS (not MANUAL)."""
        control = _make_control(
            "TF-NET-001",
            params={
                "declared_ingress_rules": [
                    {"port_range": "443", "protocol": "TCP"},
                    {"port_range": "502", "protocol": "TCP"},
                    {"port_range": "8883", "protocol": "TCP"},
                ],
            },
        )
        # SBOM only found 2 of 3 declared ports
        inventory = _make_inventory(
            listening_ports=[
                {"port": 443, "protocol": "TCP", "service": "unknown"},
                {"port": 502, "protocol": "TCP", "service": "unknown"},
            ]
        )
        checker = ExplicitIngressDeclarationChecker(control)
        result = checker.check(inventory)
        assert result.status == CheckResult.PASS
        assert (
            "not yet verified" in result.message.lower() or "additional" in result.message.lower()
        )

    def test_runtime_missing_ports_manual(self):
        """Runtime data with declared-but-not-listening ports -> MANUAL."""
        control = _make_control(
            "TF-NET-001",
            params={
                "declared_ingress_rules": [
                    {"port_range": "443", "protocol": "TCP"},
                    {"port_range": "502", "protocol": "TCP"},
                ],
            },
        )
        inventory = _make_inventory(
            listening_ports=[
                {"port": 443, "protocol": "TCP", "service": "nginx"},
            ]
        )
        checker = ExplicitIngressDeclarationChecker(control)
        result = checker.check(inventory)
        assert result.status == CheckResult.MANUAL
        assert "not listening" in result.message.lower()

    def test_intent_only_fallback(self):
        """No SBOM/runtime data, only template declarations -> PASS using intent-only."""
        control = _make_control(
            "TF-NET-001",
            params={
                "declared_ingress_rules": [
                    {"port_range": "443", "protocol": "TCP"},
                    {"port_range": "502", "protocol": "TCP"},
                ],
            },
        )
        inventory = _make_inventory()  # No ports at all
        checker = ExplicitIngressDeclarationChecker(control)
        result = checker.check(inventory)
        assert result.status == CheckResult.PASS
        assert "intent-only" in result.details.get("data_source", "").lower()

    def test_no_data_no_declarations_manual(self):
        """No port data and no declarations -> MANUAL."""
        control = _make_control("TF-NET-001", params={})
        inventory = _make_inventory()
        checker = ExplicitIngressDeclarationChecker(control)
        result = checker.check(inventory)
        assert result.status == CheckResult.MANUAL

    def test_exposed_ports_fallback(self):
        """Falls back to exposed_ports from SBOM when no listening_ports."""
        control = _make_control(
            "TF-NET-001",
            params={
                "declared_ingress_rules": [
                    {"port_range": "80", "protocol": "TCP"},
                ],
            },
        )
        inventory = _make_inventory(exposed_ports=[80])
        checker = ExplicitIngressDeclarationChecker(control)
        result = checker.check(inventory)
        assert result.status == CheckResult.PASS


# --------------------------------------------------------------------------
# TF-NET-002: NoAnySourceManagementChecker
# --------------------------------------------------------------------------


class TestNoAnySourceManagementChecker:
    """Tests for TF-NET-002: management ports must not use 0.0.0.0/0."""

    def test_restricted_management_passes(self):
        """Management port with specific remote_endpoint CIDR -> PASS."""
        control = _make_control(
            "TF-NET-002",
            params={
                "declared_ingress_rules": [
                    {
                        "port_range": "22",
                        "protocol": "TCP",
                        "purpose": "SSH management",
                        "remote_endpoint": "10.0.0.0/8",
                    },
                ],
            },
        )
        inventory = _make_inventory()
        checker = NoAnySourceManagementChecker(control)
        result = checker.check(inventory)
        assert result.status == CheckResult.PASS

    def test_any_source_management_fails(self):
        """Management port with 0.0.0.0/0 remote_endpoint -> FAIL."""
        control = _make_control(
            "TF-NET-002",
            params={
                "declared_ingress_rules": [
                    {
                        "port_range": "22",
                        "protocol": "TCP",
                        "purpose": "SSH management access",
                        "remote_endpoint": "0.0.0.0/0",
                    },
                ],
            },
        )
        inventory = _make_inventory()
        checker = NoAnySourceManagementChecker(control)
        result = checker.check(inventory)
        assert result.status == CheckResult.FAIL


# --------------------------------------------------------------------------
# TF-NET-003: NoWildcardEgressChecker
# --------------------------------------------------------------------------


class TestNoWildcardEgressChecker:
    """Tests for TF-NET-003: no wildcard egress destinations."""

    def test_specific_egress_passes(self):
        """Egress with specific destinations -> PASS."""
        control = _make_control(
            "TF-NET-003",
            params={
                "declared_egress_rules": [
                    {"remote_endpoint": "ntp.pool.org", "port_range": "123", "protocol": "UDP"},
                    {"remote_endpoint": "api.example.com", "port_range": "443", "protocol": "TCP"},
                ],
            },
        )
        inventory = _make_inventory()
        checker = NoWildcardEgressChecker(control)
        result = checker.check(inventory)
        assert result.status == CheckResult.PASS

    def test_wildcard_egress_fails(self):
        """Egress with '*' or '0.0.0.0/0' destination -> FAIL."""
        control = _make_control(
            "TF-NET-003",
            params={
                "declared_egress_rules": [
                    {"remote_endpoint": "*", "port_range": "443", "protocol": "TCP"},
                ],
            },
        )
        inventory = _make_inventory()
        checker = NoWildcardEgressChecker(control)
        result = checker.check(inventory)
        assert result.status == CheckResult.FAIL


# --------------------------------------------------------------------------
# TF-NET-004: DocumentedBusinessPurposeChecker
# --------------------------------------------------------------------------


class TestDocumentedBusinessPurposeChecker:
    """Tests for TF-NET-004: every port needs a business purpose."""

    def test_all_purposes_documented_passes(self):
        """Every network rule has a purpose -> PASS."""
        control = _make_control(
            "TF-NET-004",
            params={
                "declared_ingress_rules": [
                    {"port_range": "443", "protocol": "TCP", "purpose": "HTTPS web management"},
                ],
                "declared_egress_rules": [
                    {"port_range": "123", "protocol": "UDP", "purpose": "NTP time sync"},
                ],
            },
        )
        inventory = _make_inventory()
        checker = DocumentedBusinessPurposeChecker(control)
        result = checker.check(inventory)
        assert result.status == CheckResult.PASS

    def test_missing_purpose_fails(self):
        """A rule without purpose -> FAIL."""
        control = _make_control(
            "TF-NET-004",
            params={
                "declared_ingress_rules": [
                    {"port_range": "443", "protocol": "TCP"},  # No purpose
                ],
            },
        )
        inventory = _make_inventory()
        checker = DocumentedBusinessPurposeChecker(control)
        result = checker.check(inventory)
        assert result.status == CheckResult.FAIL


# --------------------------------------------------------------------------
# TF-NET-005: ProtocolValidityChecker
# --------------------------------------------------------------------------


class TestProtocolValidityChecker:
    """Tests for TF-NET-005: protocol fields must be valid."""

    def test_valid_protocols_info(self):
        """TCP/UDP protocols -> INFO (informational summary, no issues)."""
        control = _make_control(
            "TF-NET-005",
            params={
                "declared_ingress_rules": [
                    {"port_range": "443", "protocol": "TCP"},
                    {"port_range": "5353", "protocol": "UDP"},
                ],
            },
        )
        inventory = _make_inventory()
        checker = ProtocolValidityChecker(control)
        result = checker.check(inventory)
        assert result.status == CheckResult.INFO


# --------------------------------------------------------------------------
# TF-NET-008: DataClassificationEncryptionChecker
# --------------------------------------------------------------------------


class TestDataClassificationEncryptionChecker:
    """Tests for TF-NET-008: internal/confidential data requires encryption."""

    def test_encrypted_internal_data_passes(self):
        """Internal data with TLS encryption -> PASS."""
        control = _make_control(
            "TF-NET-008",
            params={
                "declared_ingress_rules": [
                    {
                        "port_range": "443",
                        "protocol": "TCP",
                        "data_classification": "internal",
                        "encryption_method": "TLS 1.2",
                    },
                ],
                "declared_egress_rules": [],
            },
        )
        inventory = _make_inventory()
        checker = DataClassificationEncryptionChecker(control)
        result = checker.check(inventory)
        assert result.status == CheckResult.PASS

    def test_unencrypted_internal_data_fails(self):
        """Internal data with encryption=none -> FAIL."""
        control = _make_control(
            "TF-NET-008",
            params={
                "declared_ingress_rules": [
                    {
                        "port_range": "502",
                        "protocol": "TCP",
                        "data_classification": "internal",
                        "encryption_method": "none",
                    },
                ],
                "declared_egress_rules": [],
            },
        )
        inventory = _make_inventory()
        checker = DataClassificationEncryptionChecker(control)
        result = checker.check(inventory)
        assert result.status == CheckResult.FAIL

    def test_public_data_no_encryption_passes(self):
        """Public data with no encryption -> PASS (no requirement)."""
        control = _make_control(
            "TF-NET-008",
            params={
                "declared_ingress_rules": [
                    {
                        "port_range": "80",
                        "protocol": "TCP",
                        "data_classification": "public",
                        "encryption_method": "none",
                    },
                ],
                "declared_egress_rules": [],
            },
        )
        inventory = _make_inventory()
        checker = DataClassificationEncryptionChecker(control)
        result = checker.check(inventory)
        assert result.status == CheckResult.PASS
