# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Tests for TF_NETWORK_INFRASTRUCTURE_V1 baseline checkers.

Covers the 5 network infrastructure controls (TF-INFRA-001 through TF-INFRA-005).
"""

from techfacts.baselines.registry import BaselineControl
from techfacts.validation.checkers.network_infrastructure import (
    DHCPOptionsDeclarationChecker,
    DNSRequirementsDeclarationChecker,
    IPAssignmentDeclarationChecker,
    MTUQoSDeclarationChecker,
    MulticastDeclarationChecker,
)
from techfacts.validation.engine import CheckResult
from techfacts.validation.file_loaders import SystemInventory


def _make_control(control_id: str, params: dict | None = None) -> BaselineControl:
    """Create a minimal BaselineControl for testing."""
    return BaselineControl(
        control_id=control_id,
        category="INFRASTRUCTURE",
        title=f"Test {control_id}",
        description="Test control",
        severity="medium",
        params=params or {},
    )


def _make_inventory(**kwargs) -> SystemInventory:
    """Create a SystemInventory with given overrides."""
    return SystemInventory(**kwargs)


# --------------------------------------------------------------------------
# TF-INFRA-001: IPAssignmentDeclarationChecker
# --------------------------------------------------------------------------


class TestIPAssignmentDeclarationChecker:
    """Tests for TF-INFRA-001: IP assignment method must be declared."""

    def test_dhcp_declared_passes(self):
        """DHCP declaration -> PASS."""
        control = _make_control(
            "TF-INFRA-001",
            params={
                "network_infrastructure": {
                    "ip_assignment_method": "DHCP",
                    "ip_protocol_support": "IPV4_ONLY",
                },
            },
        )
        inventory = _make_inventory()
        checker = IPAssignmentDeclarationChecker(control)
        result = checker.check(inventory)
        assert result.status == CheckResult.PASS
        assert "DHCP" in result.message

    def test_static_declared_passes(self):
        """Static IP declaration -> PASS."""
        control = _make_control(
            "TF-INFRA-001",
            params={
                "network_infrastructure": {
                    "ip_assignment_method": "STATIC_REQUIRED",
                },
            },
        )
        inventory = _make_inventory()
        checker = IPAssignmentDeclarationChecker(control)
        result = checker.check(inventory)
        assert result.status == CheckResult.PASS

    def test_no_ip_method_fails(self):
        """Missing IP assignment method -> FAIL."""
        control = _make_control(
            "TF-INFRA-001",
            params={
                "network_infrastructure": {},
            },
        )
        inventory = _make_inventory()
        checker = IPAssignmentDeclarationChecker(control)
        result = checker.check(inventory)
        assert result.status == CheckResult.FAIL

    def test_empty_infrastructure_fails(self):
        """No network_infrastructure at all -> FAIL."""
        control = _make_control("TF-INFRA-001", params={})
        inventory = _make_inventory()
        checker = IPAssignmentDeclarationChecker(control)
        result = checker.check(inventory)
        assert result.status == CheckResult.FAIL


# --------------------------------------------------------------------------
# TF-INFRA-002: DHCPOptionsDeclarationChecker
# --------------------------------------------------------------------------


class TestDHCPOptionsDeclarationChecker:
    """Tests for TF-INFRA-002: DHCP options must be declared if using DHCP."""

    def test_non_dhcp_passes(self):
        """Static IP -> PASS (DHCP options not needed)."""
        control = _make_control(
            "TF-INFRA-002",
            params={
                "network_infrastructure": {
                    "ip_assignment_method": "STATIC_REQUIRED",
                },
            },
        )
        inventory = _make_inventory()
        checker = DHCPOptionsDeclarationChecker(control)
        result = checker.check(inventory)
        assert result.status == CheckResult.PASS

    def test_dhcp_with_options_passes(self):
        """DHCP with declared options -> PASS."""
        control = _make_control(
            "TF-INFRA-002",
            params={
                "network_infrastructure": {
                    "ip_assignment_method": "DHCP",
                    "dhcp_options": {
                        "options_required": ["Option 42 (NTP Server)"],
                        "lease_time_preference": "24h",
                    },
                },
            },
        )
        inventory = _make_inventory()
        checker = DHCPOptionsDeclarationChecker(control)
        result = checker.check(inventory)
        assert result.status == CheckResult.PASS

    def test_dhcp_without_options_manual(self):
        """DHCP without declared options -> MANUAL (confirm none needed)."""
        control = _make_control(
            "TF-INFRA-002",
            params={
                "network_infrastructure": {
                    "ip_assignment_method": "DHCP",
                },
            },
        )
        inventory = _make_inventory()
        checker = DHCPOptionsDeclarationChecker(control)
        result = checker.check(inventory)
        assert result.status == CheckResult.MANUAL


# --------------------------------------------------------------------------
# TF-INFRA-003: MTUQoSDeclarationChecker
# --------------------------------------------------------------------------


class TestMTUQoSDeclarationChecker:
    """Tests for TF-INFRA-003: MTU and QoS requirements."""

    def test_mtu_declared_passes(self):
        """MTU requirement declared -> PASS."""
        control = _make_control(
            "TF-INFRA-003",
            params={
                "network_infrastructure": {
                    "mtu_requirement": 1500,
                },
            },
        )
        inventory = _make_inventory()
        checker = MTUQoSDeclarationChecker(control)
        result = checker.check(inventory)
        assert result.status == CheckResult.PASS

    def test_no_mtu_no_qos_fails(self):
        """Neither MTU nor QoS declared -> FAIL."""
        control = _make_control(
            "TF-INFRA-003",
            params={
                "network_infrastructure": {},
            },
        )
        inventory = _make_inventory()
        checker = MTUQoSDeclarationChecker(control)
        result = checker.check(inventory)
        assert result.status == CheckResult.FAIL


# --------------------------------------------------------------------------
# TF-INFRA-004: MulticastDeclarationChecker
# --------------------------------------------------------------------------


class TestMulticastDeclarationChecker:
    """Tests for TF-INFRA-004: multicast usage must be declared."""

    def test_multicast_declared_passes(self):
        """Multicast usage declared -> PASS."""
        control = _make_control(
            "TF-INFRA-004",
            params={
                "network_infrastructure": {
                    "multicast_groups": ["224.0.0.251"],
                    "multicast_requirement": "REQUIRED",
                },
            },
        )
        inventory = _make_inventory()
        checker = MulticastDeclarationChecker(control)
        result = checker.check(inventory)
        assert result.status == CheckResult.PASS

    def test_no_multicast_passes(self):
        """No multicast requirement -> PASS."""
        control = _make_control(
            "TF-INFRA-004",
            params={
                "network_infrastructure": {
                    "multicast_requirement": "NOT_USED",
                },
            },
        )
        inventory = _make_inventory()
        checker = MulticastDeclarationChecker(control)
        result = checker.check(inventory)
        assert result.status == CheckResult.PASS


# --------------------------------------------------------------------------
# TF-INFRA-005: DNSRequirementsDeclarationChecker
# --------------------------------------------------------------------------


class TestDNSRequirementsDeclarationChecker:
    """Tests for TF-INFRA-005: DNS requirements must be declared."""

    def test_dns_declared_passes(self):
        """DNS requirements declared -> PASS."""
        control = _make_control(
            "TF-INFRA-005",
            params={
                "network_infrastructure": {
                    "dns_requirements": {
                        "requires_dns": True,
                        "dns_servers": ["10.0.0.1"],
                    },
                },
            },
        )
        inventory = _make_inventory()
        checker = DNSRequirementsDeclarationChecker(control)
        result = checker.check(inventory)
        assert result.status == CheckResult.PASS

    def test_no_dns_declaration_manual(self):
        """No DNS requirements declared -> MANUAL or FAIL."""
        control = _make_control(
            "TF-INFRA-005",
            params={
                "network_infrastructure": {},
            },
        )
        inventory = _make_inventory()
        checker = DNSRequirementsDeclarationChecker(control)
        result = checker.check(inventory)
        assert result.status in {CheckResult.MANUAL, CheckResult.FAIL}
