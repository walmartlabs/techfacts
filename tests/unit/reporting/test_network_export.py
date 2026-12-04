# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Tests for network rules JSON export."""

from techfacts.models.artifact import NetworkRequirement


def _make_network_requirement(
    direction, port, protocol, endpoint, purpose, encryption=None, auth=None
):
    """Create a NetworkRequirement."""
    return NetworkRequirement(
        direction=direction,
        port_range=port,
        protocol=protocol,
        remote_endpoint=endpoint,
        purpose=purpose,
        encryption_method=encryption,
        authentication_method=auth,
    )


def test_export_produces_valid_structure():
    """Export produces the expected JSON structure."""
    from techfacts.reporting.network_export import extract_network_rules

    requirements = [
        _make_network_requirement("inbound", "443", "TCP", "*", "HTTPS", "TLS 1.3", "certificate"),
    ]
    result = extract_network_rules(requirements, "TestCo Widget v1.0")

    assert "product" in result
    assert "firewall_rules" in result
    assert "outbound_allowlist" in result
    assert result["product"] == "TestCo Widget v1.0"


def test_rule_names_its_encryption_and_authentication():
    from techfacts.reporting.network_export import extract_network_rules

    requirements = [
        _make_network_requirement("inbound", "443", "TCP", "*", "HTTPS", "TLS 1.3", "certificate"),
    ]
    [rule] = extract_network_rules(requirements, "Test")["firewall_rules"]

    assert rule["encryption"] == "TLS 1.3"
    assert rule["auth"] == "certificate"


def test_firewall_rules_extracted():
    """Each requirement becomes a firewall rule."""
    from techfacts.reporting.network_export import extract_network_rules

    requirements = [
        _make_network_requirement("inbound", "443", "TCP", "*", "HTTPS"),
        _make_network_requirement("outbound", "123", "UDP", "pool.ntp.org", "NTP"),
    ]
    result = extract_network_rules(requirements, "Test")

    assert len(result["firewall_rules"]) == 2
    assert result["firewall_rules"][0]["direction"] == "inbound"
    assert result["firewall_rules"][0]["port"] == "443"
    assert result["firewall_rules"][1]["endpoint"] == "pool.ntp.org"


def test_outbound_allowlist():
    """Outbound rules appear in allowlist."""
    from techfacts.reporting.network_export import extract_network_rules

    requirements = [
        _make_network_requirement("inbound", "443", "TCP", "*", "HTTPS"),
        _make_network_requirement("outbound", "123", "UDP", "pool.ntp.org", "NTP"),
        _make_network_requirement("outbound", "443", "TCP", "updates.example.com", "Updates"),
    ]
    result = extract_network_rules(requirements, "Test")

    assert len(result["outbound_allowlist"]) == 2
    assert "pool.ntp.org:123/UDP" in result["outbound_allowlist"]
    assert "updates.example.com:443/TCP" in result["outbound_allowlist"]


def test_empty_requirements():
    """Empty requirements produce empty lists."""
    from techfacts.reporting.network_export import extract_network_rules

    result = extract_network_rules([], "Test")
    assert result["firewall_rules"] == []
    assert result["outbound_allowlist"] == []


def test_wildcard_outbound_excluded_from_allowlist():
    """Outbound rules with '*' endpoint are excluded from allowlist."""
    from techfacts.reporting.network_export import extract_network_rules

    requirements = [
        _make_network_requirement("outbound", "443", "TCP", "*", "Any outbound"),
    ]
    result = extract_network_rules(requirements, "Test")

    assert len(result["outbound_allowlist"]) == 0
    assert len(result["firewall_rules"]) == 1
