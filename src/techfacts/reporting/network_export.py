# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Network rules JSON export for firewall orchestration.

Extracts structured firewall rules, DNS requirements, and outbound
allowlists from TechFacts artifact data into a machine-readable JSON
format suitable for ingestion by network automation tools.
"""

from __future__ import annotations

from typing import Any

from techfacts.models.artifact import covers_direction, is_any_address


def extract_network_rules(
    requirements: list[Any],
    product_name: str,
    dns_info: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Extract network rules into a structured JSON-exportable dict.

    Args:
        requirements: List of NetworkRequirement objects (or mocks with
            direction, port_range, protocol, remote_endpoint, purpose,
            encryption_method, authentication_method attributes).
        product_name: Product identifier string for the export header.
        dns_info: Optional DNS requirements dict with keys like
            requires_dns, dnssec, reverse_dns.

    Returns:
        Dict with firewall_rules, outbound_allowlist, and dns keys.
    """
    firewall_rules = []
    outbound_allowlist = []

    for req in requirements:
        direction = getattr(req, "direction", "unknown")
        port = getattr(req, "port_range", "")
        protocol = getattr(req, "protocol", "TCP")
        endpoint = getattr(req, "remote_endpoint", "*")
        purpose = getattr(req, "purpose", "")
        encryption = getattr(req, "encryption_method", "") or ""
        auth = getattr(req, "authentication_method", "") or ""

        rule: dict[str, str] = {
            "direction": direction,
            "port": port,
            "protocol": protocol,
            "endpoint": endpoint,
            "purpose": purpose,
        }
        if encryption:
            rule["encryption"] = encryption
        if auth:
            rule["auth"] = auth

        firewall_rules.append(rule)

        # Add to outbound allowlist (skip endpoints open to every address)
        if covers_direction(direction, "outbound") and not is_any_address(endpoint):
            outbound_allowlist.append(f"{endpoint}:{port}/{protocol}")

    result: dict[str, Any] = {
        "product": product_name,
        "firewall_rules": firewall_rules,
        "outbound_allowlist": sorted(set(outbound_allowlist)),
    }

    if dns_info:
        result["dns"] = dns_info

    return result
