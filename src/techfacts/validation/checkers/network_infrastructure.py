# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Control checkers for TF_NETWORK_INFRASTRUCTURE_V1 baseline.

Validates Day-0 network infrastructure declarations from vendor template:
- TF-INFRA-001: IP assignment method declaration
- TF-INFRA-002: DHCP options requirements
- TF-INFRA-003: MTU and QoS requirements
- TF-INFRA-004: Multicast usage declaration
- TF-INFRA-005: DNS requirements declaration

All checks are template-based — vendor declares infrastructure intent,
checkers validate completeness and correctness.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from techfacts.validation.engine import CheckResult, ControlChecker

if TYPE_CHECKING:
    from techfacts.validation.engine import ControlCheckResult
    from techfacts.validation.file_loaders import SystemInventory


class IPAssignmentDeclarationChecker(ControlChecker):
    """
    TF-INFRA-001: IP Assignment Method Declaration

    Device must declare how it obtains an IP address (DHCP, static, AUTOIP, etc.)
    to prevent deployment failures from network expectations mismatch.
    """

    VALID_METHODS = {
        "DHCP",
        "STATIC",
        "STATIC_REQUIRED",
        "BOOTP",
        "AUTOIP",
        "APIPA",
        "SLAAC",
        "LINK_LOCAL",
        "DHCP_WITH_STATIC_FALLBACK",
    }

    def check(self, inventory: SystemInventory) -> ControlCheckResult:
        """Check for IP assignment method declaration."""
        infra = self.control.params.get("network_infrastructure", {})

        ip_method = infra.get("ip_assignment_method")
        if not ip_method:
            return self._create_result(
                status=CheckResult.FAIL,
                message="No IP assignment method declared",
                details={
                    "guidance": "Add ip_assignment_method to security_profiles.network_infrastructure",
                    "valid_values": sorted(self.VALID_METHODS),
                },
            )

        normalized_method = str(ip_method).strip().upper()
        if normalized_method not in self.VALID_METHODS:
            return self._create_result(
                status=CheckResult.FAIL,
                message=f"Invalid IP assignment method declared: {ip_method}",
                details={
                    "ip_assignment_method": ip_method,
                    "guidance": "Use a supported ip_assignment_method value",
                    "valid_values": sorted(self.VALID_METHODS),
                },
            )

        ip_protocol = infra.get("ip_protocol_support", "IPV4_ONLY")

        return self._create_result(
            status=CheckResult.PASS,
            message=f"IP assignment method declared: {normalized_method}",
            details={
                "ip_assignment_method": normalized_method,
                "ip_protocol_support": ip_protocol,
                "static_ip_reason": infra.get("static_ip_required_reason"),
            },
        )


class DHCPOptionsDeclarationChecker(ControlChecker):
    """
    TF-INFRA-002: DHCP Options Requirements Declaration

    Device must declare any non-standard DHCP options it requires
    (Option 66/67 for boot, Option 42 for NTP, etc.).
    """

    def check(self, inventory: SystemInventory) -> ControlCheckResult:
        """Check for DHCP options declaration."""
        infra = self.control.params.get("network_infrastructure", {})

        ip_method = infra.get("ip_assignment_method", "")
        uses_dhcp = "DHCP" in ip_method.upper() if ip_method else False

        if not uses_dhcp:
            return self._create_result(
                status=CheckResult.PASS,
                message="Device does not use DHCP — DHCP options declaration not required",
                details={
                    "ip_assignment_method": ip_method,
                    "reason": "DHCP options only required when device uses DHCP",
                },
            )

        dhcp_options = infra.get("dhcp_options", {})
        if not dhcp_options:
            return self._create_result(
                status=CheckResult.MANUAL,
                message="Device uses DHCP but no DHCP options declared — confirm no special options required",
                details={
                    "ip_assignment_method": ip_method,
                    "guidance": "If device needs non-standard DHCP options (NTP, TFTP, vendor-specific), declare in dhcp_options",
                },
            )

        declared_options = {k: v for k, v in dhcp_options.items() if v is not None}
        return self._create_result(
            status=CheckResult.PASS,
            message=f"DHCP options declared: {len(declared_options)} option(s)",
            details={
                "dhcp_options": declared_options,
                "dhcp_client_identifier": infra.get("dhcp_client_identifier"),
            },
        )


class MTUQoSDeclarationChecker(ControlChecker):
    """
    TF-INFRA-003: MTU and QoS Requirements Declaration

    Device must declare non-standard MTU (jumbo frames) or QoS/DSCP marking requirements.
    """

    def check(self, inventory: SystemInventory) -> ControlCheckResult:
        """Check for MTU and QoS declaration."""
        infra = self.control.params.get("network_infrastructure", {})

        mtu = infra.get("mtu_requirement")
        jumbo = infra.get("requires_jumbo_frames", False)
        qos = infra.get("qos_requirements", {})

        if mtu is None and not qos:
            return self._create_result(
                status=CheckResult.FAIL,
                message="No MTU or QoS requirements declared",
                details={
                    "guidance": "Declare mtu_requirement (default 1500) and qos_requirements if device needs DSCP marking or latency guarantees",
                },
            )

        details: dict = {"mtu_requirement": mtu}
        if jumbo:
            details["requires_jumbo_frames"] = True
        if qos:
            details["qos_requirements"] = qos

        return self._create_result(
            status=CheckResult.PASS,
            message=f"MTU ({mtu}) and QoS requirements declared",
            details=details,
        )


class MulticastDeclarationChecker(ControlChecker):
    """
    TF-INFRA-004: Multicast Usage Declaration

    Device must declare if it uses multicast for service discovery (mDNS, SSDP)
    or application traffic (IGMP).
    """

    def check(self, inventory: SystemInventory) -> ControlCheckResult:
        """Check for multicast usage declaration."""
        infra = self.control.params.get("network_infrastructure", {})

        multicast_req = infra.get("multicast_requirement")
        multicast_groups = infra.get("multicast_groups", [])

        if multicast_req is None:
            return self._create_result(
                status=CheckResult.FAIL,
                message="No multicast requirement declared",
                details={
                    "guidance": "Declare multicast_requirement (NOT_REQUIRED, MDNS, SSDP, IGMP_GENERAL, BROADCAST_REQUIRED)",
                },
            )

        details: dict = {"multicast_requirement": multicast_req}
        if multicast_groups:
            details["multicast_groups"] = multicast_groups

        return self._create_result(
            status=CheckResult.PASS,
            message=f"Multicast requirement declared: {multicast_req}",
            details=details,
        )


class DNSRequirementsDeclarationChecker(ControlChecker):
    """
    TF-INFRA-005: DNS Requirements Declaration

    Device must declare DNS dependencies: forward DNS, reverse DNS,
    split-horizon DNS, DNSSEC, or no DNS requirement.
    """

    def check(self, inventory: SystemInventory) -> ControlCheckResult:
        """Check for DNS requirements declaration."""
        infra = self.control.params.get("network_infrastructure", {})

        dns_reqs = infra.get("dns_requirements", {})

        if not dns_reqs:
            return self._create_result(
                status=CheckResult.FAIL,
                message="No DNS requirements declared",
                details={
                    "guidance": "Declare dns_requirements with at minimum requires_dns (bool). Include dns_search_domains and dnssec_required if applicable.",
                },
            )

        return self._create_result(
            status=CheckResult.PASS,
            message="DNS requirements declared",
            details={
                "requires_dns": dns_reqs.get("requires_dns", True),
                "requires_reverse_dns": dns_reqs.get("requires_reverse_dns", False),
                "dnssec_required": dns_reqs.get("dnssec_required", False),
                "dns_search_domains": dns_reqs.get("dns_search_domains"),
            },
        )
