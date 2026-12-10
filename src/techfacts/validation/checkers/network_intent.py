# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Control checkers for TF_NETWORK_INTENT_V1 baseline.

This baseline validates that devices explicitly declare all network requirements,
enforcing a 'Silence is Deny' philosophy for network transparency.

Static file-based validation using SystemInventory.
Reads network data from SBOM metadata or optional runtime data file.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from techfacts.models.artifact import is_any_address
from techfacts.validation.engine import CheckResult, ControlChecker

if TYPE_CHECKING:
    from techfacts.validation.engine import ControlCheckResult
    from techfacts.validation.file_loaders import SystemInventory


class ExplicitIngressDeclarationChecker(ControlChecker):
    """
    TF-NET-001: Explicit Ingress Declaration

    Every listening port (TCP/UDP) found on the device MUST be listed in the
    network_requirements array with direction='inbound'. This is the core "Silence is Deny" validation.

    Reads listening_ports from SystemInventory (SBOM metadata or runtime data)
    and compares against security_profiles.connectivity.network_requirements from vendor template.
    """

    def check(self, inventory: SystemInventory) -> ControlCheckResult:
        """Compare discovered ports against declared network intent."""
        # Extract listening ports from inventory
        listening_ports_data = inventory.listening_ports

        # Convert to set of (port, protocol) tuples
        discovered_ports: set[tuple[int, str]] = set()
        data_source = "Runtime network data"
        if listening_ports_data:
            # Detect if listening_ports are SBOM-derived (synthetic) vs true runtime data
            # SBOM-synthesized ports have service="unknown" from file_loaders.py
            is_sbom_derived = all(p.get("service") == "unknown" for p in listening_ports_data)
            if is_sbom_derived:
                data_source = "SBOM metadata (synthesized)"

            for port_info in listening_ports_data:
                port = port_info.get("port")
                proto = port_info.get("protocol", "TCP").upper()
                if port:
                    discovered_ports.add((port, proto))
        elif inventory.exposed_ports:
            # Fallback to exposed_ports from SBOM (assume TCP if not specified)
            data_source = "SBOM metadata"
            for port in inventory.exposed_ports:
                discovered_ports.add((port, "TCP"))
        else:
            # Intent-only fallback: use template-declared ingress rules as "discovered" ports.
            # For intent-only templates (no runtime scanning, no SBOM port metadata),
            # the vendor template IS the source of truth for what ports will be exposed.
            declared_ingress = self.control.params.get("declared_ingress_rules", [])
            if declared_ingress:
                data_source = "Vendor template declaration (intent-only)"
                for rule in declared_ingress:
                    port_range = rule.get("port_range")
                    protocol = str(rule.get("protocol", "TCP")).upper()

                    if not port_range:
                        continue

                    pr = str(port_range).strip().lower()
                    if pr in {"any", "*"}:
                        continue

                    try:
                        if "-" in pr:
                            start_s, end_s = pr.split("-", 1)
                            start, end = int(start_s), int(end_s)
                            if start <= end:
                                # Safety cap to prevent pathological expansions
                                if (end - start) > 1000:
                                    continue
                                for p in range(start, end + 1):
                                    discovered_ports.add((p, protocol))
                        else:
                            discovered_ports.add((int(pr), protocol))
                    except (ValueError, TypeError):
                        continue

            if not discovered_ports:
                return self._create_result(
                    status=CheckResult.MANUAL,
                    message="No listening port data available - manual verification required",
                    details={
                        "guidance": "Provide --network-data file, ensure SBOM includes exposed ports metadata, or declare ports in network_requirements",
                        "sbom_ref": inventory.sbom_ref,
                    },
                )

        # Get declared network requirements from control params (injected during checker registration)
        declared_ingress = self.control.params.get("declared_ingress_rules", [])

        # If no declaration provided, this is a MANUAL check
        if not declared_ingress:
            return self._create_result(
                status=CheckResult.MANUAL,
                message=f"Found {len(discovered_ports)} listening ports - vendor must declare all ports in network_requirements",
                details={
                    "discovered_ports": sorted([f"{p}/{pr}" for p, pr in discovered_ports]),
                    "guidance": "Add all ports to security_profiles.connectivity.network_requirements with direction='inbound'",
                },
            )

        # Build set of declared ports
        declared_ports: set[tuple[int, str]] = set()
        for rule in declared_ingress:
            port_range = rule.get("port_range")
            protocol = rule.get("protocol", "TCP").upper()

            # Skip if no port or if it's a range (handle ranges in Phase 2)
            if not port_range or "-" in str(port_range) or port_range == "any":
                continue

            try:
                port = int(port_range)
                declared_ports.add((port, protocol))
            except (ValueError, TypeError):
                continue

        # Find undeclared ports (discovered but not in template)
        undeclared = []
        for port, proto in discovered_ports:
            if (port, proto.upper()) not in declared_ports:
                undeclared.append(f"Port {port}/{proto} (discovered but not declared)")

        # Find missing ports (declared but not discovered)
        missing = []
        for port, proto in declared_ports:
            if (port, proto) not in discovered_ports:
                missing.append(f"Port {port}/{proto} (declared but not listening)")

        # Determine result
        if undeclared:
            return self._create_result(
                status=CheckResult.FAIL,
                message=f"Found {len(undeclared)} undeclared listening port(s)",
                details={
                    "undeclared_ports": undeclared,
                    "declared_ports": sorted([f"{p}/{pr}" for p, pr in declared_ports]),
                    "discovered_ports": sorted([f"{p}/{pr}" for p, pr in discovered_ports]),
                    "missing_ports": missing if missing else None,
                    "severity": "CRITICAL - Undeclared network exposure",
                    "remediation": "Add all discovered ports to security_profiles.connectivity.network_requirements with direction='inbound' or disable unnecessary services",
                    "data_source": data_source,
                },
            )

        if missing:
            # Declared but not listening — severity depends on data source.
            # Runtime network data (full port scan) → MANUAL (investigate why declared ports aren't open)
            # SBOM metadata or intent-only → PASS (SBOM endpoint extraction is inherently incomplete)
            if data_source == "Runtime network data":
                return self._create_result(
                    status=CheckResult.MANUAL,
                    message=f"All discovered ports declared, but {len(missing)} declared port(s) not listening",
                    details={
                        "missing_ports": missing,
                        "guidance": "Verify if services should be running or remove from network_requirements",
                    },
                )
            else:
                # SBOM/intent-only: partial discovery is expected — all discovered ports ARE declared
                return self._create_result(
                    status=CheckResult.PASS,
                    message=f"All {len(discovered_ports)} discovered ports are explicitly declared ({len(missing)} additional port(s) declared but not yet verified via runtime scan)",
                    details={
                        "declared_ports": sorted([f"{p}/{pr}" for p, pr in declared_ports]),
                        "discovered_ports": sorted([f"{p}/{pr}" for p, pr in discovered_ports]),
                        "unverified_declared_ports": missing,
                        "data_source": data_source,
                        "note": "SBOM/intent-only discovery may not detect all running services. Use --network-data for complete port verification.",
                    },
                )

        # Perfect match
        return self._create_result(
            status=CheckResult.PASS,
            message=f"All {len(discovered_ports)} discovered ports are explicitly declared",
            details={
                "declared_ports": sorted([f"{p}/{pr}" for p, pr in declared_ports]),
                "discovered_ports": sorted([f"{p}/{pr}" for p, pr in discovered_ports]),
                "data_source": data_source,
            },
        )


class NoAnySourceManagementChecker(ControlChecker):
    """
    TF-NET-002: No 'Any' Source for Management

    Management ports (22, 443, 80) must not allow Source: 0.0.0.0/0 (Any).
    They must be scoped to specific subnets or interfaces.

    Phase 3 Enhancement: Also validates authentication_method is not 'none' for exposed management ports.
    """

    MANAGEMENT_PORTS = [22, 80, 443, 3389, 5900]  # SSH, HTTP, HTTPS, RDP, VNC

    def check(self, inventory: SystemInventory) -> ControlCheckResult:
        """Check management port source restrictions and authentication."""
        # Check declared ingress rules for source restrictions
        declared_ingress = self.control.params.get("declared_ingress_rules", [])

        if not declared_ingress:
            return self._create_result(
                status=CheckResult.MANUAL,
                message="No ingress rules declared - cannot validate management port restrictions",
                details={
                    "guidance": "Add management ports to security_profiles.connectivity.network_requirements"
                },
            )

        # Check for management ports with unrestricted sources
        violations = []
        mgmt_ports_found = []
        auth_warnings = []

        for rule in declared_ingress:
            port_range = rule.get("port_range")
            remote_endpoint = rule.get("remote_endpoint", "*")
            authentication_method = rule.get("authentication_method")

            # Skip ranges for now (Phase 2)
            if "-" in str(port_range) or port_range == "any":
                continue

            try:
                port = int(port_range)
            except (ValueError, TypeError):
                continue

            if port in self.MANAGEMENT_PORTS:
                mgmt_ports_found.append(port)

                # Check for unrestricted source, in any letter case
                open_to_any = is_any_address(remote_endpoint)
                if open_to_any:
                    violations.append(f"Port {port} allows remote_endpoint '{remote_endpoint}'")

                # Phase 3: Check authentication method
                if authentication_method == "none":
                    auth_warnings.append(
                        f"Port {port} has authentication_method='none' (no authentication)"
                    )
                elif not authentication_method and open_to_any:
                    auth_warnings.append(
                        f"Port {port} exposed to Any without declared authentication_method"
                    )

        if violations:
            details = {
                "violations": violations,
                "severity": "HIGH - Unrestricted management access",
                "remediation": "Restrict management ports to specific subnets (e.g., 10.0.0.0/8)",
            }
            if auth_warnings:
                details["authentication_warnings"] = auth_warnings
                details["auth_remediation"] = (
                    "Ensure authentication_method is set to 'certificate', 'token', or 'password'"
                )

            return self._create_result(
                status=CheckResult.FAIL,
                message="Management ports exposed to 'Any' source",
                details=details,
            )

        if auth_warnings:
            return self._create_result(
                status=CheckResult.MANUAL,
                message=f"Found {len(auth_warnings)} authentication concern(s) for management ports",
                details={
                    "authentication_warnings": auth_warnings,
                    "management_ports": sorted(mgmt_ports_found),
                    "guidance": "Verify authentication methods are properly configured",
                },
            )

        if not mgmt_ports_found:
            return self._create_result(
                status=CheckResult.PASS,
                message="No management ports declared in network_requirements",
            )

        # All management ports have restricted (non-wildcard) source endpoints
        return self._create_result(
            status=CheckResult.PASS,
            message=f"All {len(mgmt_ports_found)} management port(s) are restricted to specific source subnets",
            details={
                "management_ports": sorted(mgmt_ports_found),
                "note": "Runtime firewall verification recommended to confirm declared restrictions are enforced",
            },
        )


class NoWildcardEgressChecker(ControlChecker):
    """
    TF-NET-003: No Wildcard Egress Destinations

    Outbound rules cannot use '*' or '0.0.0.0/0' as a destination.
    Specific FQDNs or IP ranges must be provided.

    This validates the vendor template declaration only (cannot discover egress at runtime).
    """

    def check(self, inventory: SystemInventory) -> ControlCheckResult:
        """Check egress rules for wildcard destinations."""
        declared_egress = self.control.params.get("declared_egress_rules", [])

        if not declared_egress:
            return self._create_result(
                status=CheckResult.MANUAL,
                message="No egress rules declared - vendor must document outbound connectivity",
                details={
                    "guidance": "Add all required egress destinations to security_profiles.connectivity.network_requirements with direction='outbound'"
                },
            )

        # Check for wildcard destinations
        violations = []
        for rule in declared_egress:
            # The artifact records "*" for a rule without a destination
            remote_endpoint = rule.get("remote_endpoint") or "*"
            port_range = rule.get("port_range")

            # Check for wildcards, in any letter case
            if is_any_address(remote_endpoint):
                violations.append(f"Port {port_range} → {remote_endpoint} (wildcard not allowed)")

        if violations:
            return self._create_result(
                status=CheckResult.FAIL,
                message=f"Found {len(violations)} egress rule(s) with wildcard destinations",
                details={
                    "violations": violations,
                    "severity": "CRITICAL - Prevents data exfiltration detection",
                    "remediation": "Replace wildcards with specific FQDNs (e.g., api.example.com) or IP ranges",
                },
            )

        return self._create_result(
            status=CheckResult.PASS,
            message=f"All {len(declared_egress)} egress rules have specific destinations",
            details={
                "egress_rules": [
                    f"{r.get('remote_endpoint')}:{r.get('port_range')}" for r in declared_egress
                ]
            },
        )


class DocumentedBusinessPurposeChecker(ControlChecker):
    """
    TF-NET-004: Documented Business Purpose

    Every declared firewall rule must include a non-empty 'purpose' string
    explaining why it is needed.
    """

    def check(self, inventory: SystemInventory) -> ControlCheckResult:
        """Check that all rules have documented purposes."""
        declared_ingress = self.control.params.get("declared_ingress_rules", [])
        declared_egress = self.control.params.get("declared_egress_rules", [])

        if not declared_ingress and not declared_egress:
            return self._create_result(
                status=CheckResult.MANUAL,
                message="No network rules declared",
            )

        # Check for missing purposes
        violations = []

        for rule in declared_ingress:
            purpose = rule.get("purpose", "").strip()
            port_range = rule.get("port_range")
            if not purpose or len(purpose) < 5:
                violations.append(f"Ingress port {port_range} missing purpose")

        for rule in declared_egress:
            purpose = rule.get("purpose", "").strip()
            remote_endpoint = rule.get("remote_endpoint")
            port_range = rule.get("port_range")
            if not purpose or len(purpose) < 5:
                violations.append(f"Egress {remote_endpoint}:{port_range} missing purpose")

        if violations:
            return self._create_result(
                status=CheckResult.FAIL,
                message=f"Found {len(violations)} rule(s) without documented business purpose",
                details={
                    "violations": violations,
                    "severity": "MEDIUM - Documentation incomplete",
                    "remediation": "Add clear 'purpose' field to all network_requirements entries (min 5 chars)",
                },
            )

        total_rules = len(declared_ingress) + len(declared_egress)
        return self._create_result(
            status=CheckResult.PASS,
            message=f"All {total_rules} network rules have documented business purposes",
        )


class ProtocolValidityChecker(ControlChecker):
    """
    TF-NET-005: Protocol Validity Check

    Declared protocols must match standard IANA assignments.
    Cannot declare non-standard protocols without justification.

    NOTE: This is an INFORMATIONAL check only (downgraded from LOW).
    Rarely catches real issues - vendors don't declare wrong protocols.
    """

    STANDARD_PORTS = {
        20: "FTP-DATA",
        21: "FTP",
        22: "SSH",
        23: "Telnet",
        25: "SMTP",
        53: "DNS",
        80: "HTTP",
        110: "POP3",
        123: "NTP",
        143: "IMAP",
        443: "HTTPS",
        445: "SMB",
        502: "Modbus",
        587: "SMTP-TLS",
        993: "IMAPS",
        995: "POP3S",
        1883: "MQTT",
        3306: "MySQL",
        3389: "RDP",
        4840: "OPC-UA",
        5432: "PostgreSQL",
        5900: "VNC",
        6379: "Redis",
        8080: "HTTP-Alt",
        8443: "HTTPS-Alt",
        8883: "MQTT-TLS",
        9090: "Prometheus",
        27017: "MongoDB",
    }

    def check(self, inventory: SystemInventory) -> ControlCheckResult:
        """Check protocol assignments match IANA standards (informational only)."""
        declared_ingress = self.control.params.get("declared_ingress_rules", [])

        if not declared_ingress:
            return self._create_result(
                status=CheckResult.INFO,
                message="No ingress rules to validate",
            )

        # Check for protocol mismatches
        warnings = []

        for rule in declared_ingress:
            port_range = rule.get("port_range")
            purpose = rule.get("purpose", "").lower()
            _protocol = rule.get("protocol", "TCP").upper()

            # Skip ranges
            if "-" in str(port_range) or port_range == "any":
                continue

            try:
                port = int(port_range)
            except (ValueError, TypeError):
                continue

            # Check if port has standard assignment
            if port in self.STANDARD_PORTS:
                standard = self.STANDARD_PORTS[port]

                # Heuristic: check if purpose mentions different protocol
                if "http" in purpose and port not in [80, 443, 8080, 8443]:
                    warnings.append(f"Port {port} purpose mentions HTTP but standard is {standard}")
                elif "mqtt" in purpose and port not in [1883, 8883]:
                    warnings.append(f"Port {port} purpose mentions MQTT but standard is {standard}")
                elif "ssh" in purpose and port != 22:
                    warnings.append(f"Port {port} purpose mentions SSH but standard port is 22")

        if warnings:
            return self._create_result(
                status=CheckResult.INFO,
                message=f"Found {len(warnings)} potential protocol assignment mismatch(es) (informational only)",
                details={
                    "warnings": warnings,
                    "guidance": "Verify non-standard port assignments are intentional",
                },
            )

        return self._create_result(
            status=CheckResult.INFO,
            message=f"All {len(declared_ingress)} port assignments appear valid",
        )


class ContinuousManagementPortChecker(ControlChecker):
    """
    TF-NET-006: Continuous Management Port Exposure (Phase 3)

    Inbound management ports (22, 443, 3389) with frequency='CONTINUOUS'
    must justify 24/7 availability (increases attack surface).

    Validates that always-on management ports have business justification.
    """

    MANAGEMENT_PORTS = [22, 80, 443, 3389, 5900]  # SSH, HTTP, HTTPS, RDP, VNC

    def check(self, inventory: SystemInventory) -> ControlCheckResult:
        """Check for continuously exposed management ports."""
        declared_ingress = self.control.params.get("declared_ingress_rules", [])

        if not declared_ingress:
            return self._create_result(
                status=CheckResult.PASS,
                message="No ingress rules declared",
            )

        # Find management ports with CONTINUOUS frequency
        continuous_mgmt_ports = []

        for rule in declared_ingress:
            port_range = rule.get("port_range")
            frequency = rule.get("frequency", "").upper()
            purpose = rule.get("purpose", "")

            # Skip ranges
            if "-" in str(port_range) or port_range == "any":
                continue

            try:
                port = int(port_range)
            except (ValueError, TypeError):
                continue

            if port in self.MANAGEMENT_PORTS and frequency == "CONTINUOUS":
                # Check if purpose justifies 24/7 availability
                justification_keywords = [
                    "monitoring",
                    "24/7",
                    "always-on",
                    "production",
                    "critical",
                ]
                has_justification = any(
                    keyword in purpose.lower() for keyword in justification_keywords
                )

                continuous_mgmt_ports.append(
                    {"port": port, "purpose": purpose, "justified": has_justification}
                )

        if not continuous_mgmt_ports:
            return self._create_result(
                status=CheckResult.PASS,
                message="No management ports with CONTINUOUS frequency",
            )

        # Check for unjustified continuous exposure
        unjustified = [p for p in continuous_mgmt_ports if not p["justified"]]

        if unjustified:
            return self._create_result(
                status=CheckResult.MANUAL,
                message=f"Found {len(unjustified)} management port(s) with CONTINUOUS frequency requiring justification",
                details={
                    "unjustified_ports": [
                        f"Port {p['port']}: {p['purpose'][:60]}" for p in unjustified
                    ],
                    "severity": "MEDIUM - Increased attack surface",
                    "guidance": "Justify 24/7 availability in purpose field or change frequency to ON_DEMAND/PERIODIC",
                    "justification_keywords": "Include words like: monitoring, 24/7, always-on, production-critical",
                },
            )

        return self._create_result(
            status=CheckResult.PASS,
            message=f"All {len(continuous_mgmt_ports)} continuous management port(s) have justification",
        )


class BehaviorTypeValidationChecker(ControlChecker):
    """
    TF-NET-007: Behavior Type Validation (Phase 3)

    Network behavior_type must semantically match the port/protocol.
    E.g., port 502 should be INDUSTRIAL_PROTOCOL, not WEB_SERVICE.

    This is an informational heuristic check to catch data entry errors.
    """

    PORT_BEHAVIOR_EXPECTATIONS = {
        # Web Services
        80: "WEB_SERVICE",
        443: "WEB_SERVICE",
        8080: "WEB_SERVICE",
        8443: "WEB_SERVICE",
        # Industrial Protocols
        502: "INDUSTRIAL_PROTOCOL",  # Modbus TCP
        4840: "INDUSTRIAL_PROTOCOL",  # OPC UA
        44818: "INDUSTRIAL_PROTOCOL",  # EtherNet/IP
        2222: "INDUSTRIAL_PROTOCOL",  # EtherNet/IP (explicit)
        47808: "INDUSTRIAL_PROTOCOL",  # BACnet/IP
        20000: "INDUSTRIAL_PROTOCOL",  # DNP3
        # Time Sync
        123: "TIME_SYNC",  # NTP
        # Remote Management
        22: "REMOTE_MANAGEMENT",  # SSH
        3389: "REMOTE_MANAGEMENT",  # RDP
        5900: "REMOTE_MANAGEMENT",  # VNC
        # Database
        3306: "DATABASE",  # MySQL
        5432: "DATABASE",  # PostgreSQL
        27017: "DATABASE",  # MongoDB
        6379: "DATABASE",  # Redis
        # Monitoring
        161: "MONITORING",  # SNMP
        514: "LOG_SHIPPING",  # Syslog
        9090: "MONITORING",  # Prometheus
        # IoT/Telemetry
        1883: "TELEMETRY",  # MQTT
        8883: "TELEMETRY",  # MQTT-TLS
    }

    def check(self, inventory: SystemInventory) -> ControlCheckResult:
        """Check behavior_type matches port semantics (informational)."""
        declared_ingress = self.control.params.get("declared_ingress_rules", [])
        declared_egress = self.control.params.get("declared_egress_rules", [])

        all_rules = declared_ingress + declared_egress

        if not all_rules:
            return self._create_result(
                status=CheckResult.INFO,
                message="No network rules to validate",
            )

        # Check for behavior type mismatches
        mismatches = []
        rules_with_behavior_type = 0

        for rule in all_rules:
            port_range = rule.get("port_range")
            behavior_type = rule.get("behavior_type")
            purpose = rule.get("purpose", "")

            if not behavior_type:
                continue

            rules_with_behavior_type += 1

            # Skip ranges
            if "-" in str(port_range) or port_range == "any":
                continue

            try:
                port = int(port_range)
            except (ValueError, TypeError):
                continue

            # Check if port has expected behavior type
            if port in self.PORT_BEHAVIOR_EXPECTATIONS:
                expected = self.PORT_BEHAVIOR_EXPECTATIONS[port]
                if behavior_type != expected and behavior_type != "OTHER":
                    mismatches.append(
                        f"Port {port} has behavior_type='{behavior_type}' but expected '{expected}' - {purpose[:40]}"
                    )

        if not rules_with_behavior_type:
            return self._create_result(
                status=CheckResult.INFO,
                message="No rules with behavior_type field to validate",
            )

        if mismatches:
            return self._create_result(
                status=CheckResult.INFO,
                message=f"Found {len(mismatches)} potential behavior_type mismatch(es) (informational only)",
                details={
                    "mismatches": mismatches,
                    "guidance": "Verify behavior_type accurately describes the port's function or use 'OTHER'",
                    "severity": "LOW - Data quality issue",
                },
            )

        return self._create_result(
            status=CheckResult.INFO,
            message=f"All {rules_with_behavior_type} rules with behavior_type appear valid",
        )


class DataClassificationEncryptionChecker(ControlChecker):
    """
    TF-NET-008: Data Classification Encryption Match (Phase 4)

    Connections carrying confidential/restricted data must use strong encryption
    (TLS 1.2+, IPsec). Public data may use weaker encryption or none.

    Validates that encryption_method matches data_classification sensitivity.
    """

    STRONG_ENCRYPTION = ["TLS 1.3", "TLS 1.2", "IPsec", "AES-256", "AES-128-GCM"]
    WEAK_ENCRYPTION = ["TLS 1.0", "TLS 1.1", "SSL", "RC4", "DES", "3DES"]

    def check(self, inventory: SystemInventory) -> ControlCheckResult:
        """Check encryption matches data classification."""
        declared_ingress = self.control.params.get("declared_ingress_rules", [])
        declared_egress = self.control.params.get("declared_egress_rules", [])

        all_rules = declared_ingress + declared_egress

        if not all_rules:
            return self._create_result(
                status=CheckResult.PASS,
                message="No network rules declared",
            )

        # Find rules with data classification but inadequate encryption
        violations = []
        rules_with_classification = 0

        for rule in all_rules:
            data_classification = rule.get("data_classification", "").lower()
            encryption_method = rule.get("encryption_method", "none").lower()
            port_range = rule.get("port_range")
            direction = rule.get("direction", "unknown")

            if not data_classification:
                continue

            rules_with_classification += 1

            # Check if sensitive data lacks strong encryption
            if data_classification in ["confidential", "restricted"]:
                # Must have strong encryption
                if encryption_method == "none":
                    violations.append(
                        f"{direction.title()} port {port_range}: '{data_classification}' data with NO encryption"
                    )
                elif not any(
                    strong.lower() in encryption_method for strong in self.STRONG_ENCRYPTION
                ):
                    violations.append(
                        f"{direction.title()} port {port_range}: '{data_classification}' data with weak encryption '{encryption_method}'"
                    )

            elif data_classification == "internal":
                # Should have at least some encryption (warn if none)
                if encryption_method == "none":
                    violations.append(
                        f"{direction.title()} port {port_range}: 'internal' data with NO encryption (consider TLS)"
                    )

        if not rules_with_classification:
            return self._create_result(
                status=CheckResult.INFO,
                message="No rules with data_classification field to validate",
            )

        if violations:
            return self._create_result(
                status=CheckResult.FAIL,
                message=f"Found {len(violations)} encryption/classification mismatch(es)",
                details={
                    "violations": violations,
                    "severity": "HIGH - Data exposure risk",
                    "remediation": "Use TLS 1.2+ or IPsec for confidential/restricted data",
                    "strong_encryption_methods": self.STRONG_ENCRYPTION,
                },
            )

        return self._create_result(
            status=CheckResult.PASS,
            message=f"All {rules_with_classification} rules with data_classification have appropriate encryption",
        )


class ConnectionLimitReasonabilityChecker(ControlChecker):
    """
    TF-NET-009: Connection Limit Reasonability (Phase 4)

    Declared max_connections must be reasonable for the port/protocol.
    E.g., SSH with max_connections=10000 is suspicious (potential DDoS amplification).

    This is an informational heuristic check to catch data entry errors or misconfigurations.
    """

    TYPICAL_CONNECTION_LIMITS = {
        # Management/Admin Protocols (low concurrency expected)
        22: 50,  # SSH - typically admin access only
        3389: 100,  # RDP - remote desktop
        5900: 50,  # VNC - remote desktop
        # Web Services (high concurrency expected)
        80: 10000,  # HTTP
        443: 10000,  # HTTPS
        8080: 10000,  # HTTP-Alt
        8443: 10000,  # HTTPS-Alt
        # Industrial Protocols (moderate concurrency)
        502: 100,  # Modbus TCP - typically few controllers
        4840: 500,  # OPC UA - moderate client count
        47808: 200,  # BACnet/IP
        20000: 100,  # DNP3
        # IoT/Telemetry (high concurrency)
        1883: 5000,  # MQTT - many IoT devices
        8883: 5000,  # MQTT-TLS
        # Database (moderate to high)
        3306: 1000,  # MySQL
        5432: 1000,  # PostgreSQL
        6379: 5000,  # Redis (high throughput)
        27017: 1000,  # MongoDB
    }

    def check(self, inventory: SystemInventory) -> ControlCheckResult:
        """Check max_connections are reasonable for port types."""
        declared_ingress = self.control.params.get("declared_ingress_rules", [])

        if not declared_ingress:
            return self._create_result(
                status=CheckResult.INFO,
                message="No ingress rules to validate",
            )

        # Find rules with unreasonable connection limits
        warnings = []
        rules_with_limits = 0

        for rule in declared_ingress:
            port_range = rule.get("port_range")
            max_connections = rule.get("max_connections")
            purpose = rule.get("purpose", "")

            if not max_connections:
                continue

            rules_with_limits += 1

            # Skip ranges
            if "-" in str(port_range) or port_range == "any":
                continue

            try:
                port = int(port_range)
                max_conn = int(max_connections)
            except (ValueError, TypeError):
                continue

            # Check against typical limits
            if port in self.TYPICAL_CONNECTION_LIMITS:
                typical = self.TYPICAL_CONNECTION_LIMITS[port]

                # Warn if >3x typical limit
                if max_conn > typical * 3:
                    warnings.append(
                        f"Port {port}: max_connections={max_conn} exceeds typical limit {typical} by {max_conn / typical:.1f}x - {purpose[:40]}"
                    )

                # Warn if management port has very high limit
                if port in [22, 3389, 5900] and max_conn > 500:
                    warnings.append(
                        f"Port {port}: Management port with high max_connections={max_conn} (potential security risk)"
                    )

        if not rules_with_limits:
            return self._create_result(
                status=CheckResult.INFO,
                message="No rules with max_connections field to validate",
            )

        if warnings:
            return self._create_result(
                status=CheckResult.MANUAL,
                message=f"Found {len(warnings)} potentially unreasonable connection limit(s)",
                details={
                    "warnings": warnings,
                    "severity": "MEDIUM - Capacity planning or security concern",
                    "guidance": "Verify connection limits match expected usage patterns",
                    "typical_limits": "SSH: 50, HTTPS: 10000, Modbus: 100, MQTT: 5000",
                },
            )

        return self._create_result(
            status=CheckResult.PASS,
            message=f"All {rules_with_limits} connection limits appear reasonable",
        )
