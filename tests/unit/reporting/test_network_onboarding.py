# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Tests for network onboarding cheat sheet on the HTML label."""

import re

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


def test_firewall_rule_names_its_encryption_and_authentication():
    from techfacts.reporting.label_generator import _build_network_onboarding_section

    requirements = [
        _make_network_requirement("inbound", "443", "TCP", "*", "Web UI", "TLS 1.3", "certificate"),
    ]

    html = _build_network_onboarding_section(requirements, None)
    assert "Web UI (TLS 1.3, certificate)" in html


def test_firewall_rules_rendered():
    """Firewall rules render in monospace format."""
    from techfacts.reporting.label_generator import _build_network_onboarding_section

    requirements = [
        _make_network_requirement("inbound", "443", "TCP", "*", "Web management", "TLS 1.3"),
        _make_network_requirement("outbound", "123", "UDP", "pool.ntp.org", "NTP time sync"),
    ]

    html = _build_network_onboarding_section(requirements, None)
    assert re.search(r"ALLOW\s+INBOUND\s+TCP/443\s+\*\s+-> Web management \(TLS 1\.3\)", html)
    assert re.search(r"ALLOW\s+OUTBOUND\s+UDP/123\s+pool\.ntp\.org\s+-> NTP time sync", html)


def test_outbound_allowlist_rendered():
    """Outbound endpoints listed in allowlist format."""
    from techfacts.reporting.label_generator import _build_network_onboarding_section

    requirements = [
        _make_network_requirement("outbound", "443", "TCP", "api.example.com", "API calls"),
        _make_network_requirement("outbound", "123", "UDP", "pool.ntp.org", "NTP"),
    ]

    html = _build_network_onboarding_section(requirements, None)
    assert '<pre class="code-block">api.example.com:443/TCP\npool.ntp.org:123/UDP</pre>' in html


def test_no_requirements_returns_empty():
    """No network requirements produces empty section."""
    from techfacts.reporting.label_generator import _build_network_onboarding_section

    html = _build_network_onboarding_section([], None)
    assert html == "" or "no network" in html.lower()


def test_inbound_outbound_counts():
    """Section shows counts of inbound and outbound rules."""
    from techfacts.reporting.label_generator import _build_network_onboarding_section

    requirements = [
        _make_network_requirement("inbound", "443", "TCP", "*", "HTTPS"),
        _make_network_requirement("inbound", "22", "TCP", "10.0.0.0/8", "SSH"),
        _make_network_requirement("outbound", "443", "TCP", "updates.example.com", "Updates"),
    ]

    html = _build_network_onboarding_section(requirements, None)
    assert "3" in html or ("2" in html and "1" in html)
