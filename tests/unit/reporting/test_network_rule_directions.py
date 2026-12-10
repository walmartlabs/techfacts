# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Reports count a "both" rule as inbound and outbound and keep any-address endpoints out of allowlists.

The tests build real artifact models: a mock answers any attribute name, so it
cannot catch a read of a name the artifact lacks.
"""

from techfacts.models.artifact import (
    AssuranceLevel,
    Component,
    ComponentType,
    ConnectivityProfile,
    Meta,
    NetworkRequirement,
    ProductIdentity,
    SecurityProfile,
    SecurityProfiles,
    TechFactsArtifact,
    VendorGovernance,
)
from techfacts.reporting.decision_gate import extract_decision_gate
from techfacts.reporting.label_generator import (
    _build_connectivity_card_section,
    _build_executive_summary,
    _build_network_onboarding_section,
    _render_connectivity_profile,
)
from techfacts.reporting.network_export import extract_network_rules
from techfacts.version import SCHEMA_URL


def _rule(direction: str, endpoint: str, port: str = "8883") -> NetworkRequirement:
    return NetworkRequirement(
        direction=direction,
        port_range=port,
        protocol="TCP",
        remote_endpoint=endpoint,
        purpose="MQTT telemetry",
    )


# One rule each way, one "both" rule, and two outbound rules open to every address
_RULES = [
    _rule("inbound", "10.0.0.0/8", "443"),
    _rule("outbound", "updates.example.com", "443"),
    _rule("both", "broker.example.com"),
    _rule("outbound", "Any", "53"),
    _rule("outbound", "::/0", "123"),
]


def _artifact():
    component = Component(
        type=ComponentType.OPERATING_SYSTEM,
        name="Gateway",
        inheritance=["TF_CORE_V1"],
        security_profiles=SecurityProfiles(
            connectivity=ConnectivityProfile(network_requirements=_RULES),
            security=SecurityProfile(),
        ),
    )
    artifact = TechFactsArtifact(
        schema_=SCHEMA_URL,
        meta=Meta(assurance_level=AssuranceLevel.SELF_ATTESTED, baseline_standards=["TF_CORE_V1"]),
        product_identity=ProductIdentity(vendor="Acme", product_name="Gateway", version="1.0"),
        vendor_governance=VendorGovernance(sdlc_attestation=True),
        components=[component],
    )
    return artifact, component


def test_the_executive_summary_counts_a_both_rule_each_way():
    artifact, component = _artifact()

    html = _build_executive_summary(
        artifact, component, component.security_profiles.security, {"total": 0}, {}
    )

    assert "2 inbound ports, 4 outbound endpoints" in html


def test_the_connectivity_sections_count_a_both_rule_each_way():
    connectivity = _artifact()[1].security_profiles.connectivity

    assert "(2 inbound, 4 outbound)" in _render_connectivity_profile(connectivity)
    assert "2 inbound rules, 4 outbound rules" in _build_connectivity_card_section(connectivity)


def test_the_connectivity_sections_mark_a_both_rule_with_a_two_way_arrow():
    connectivity = _artifact()[1].security_profiles.connectivity

    for html in (
        _render_connectivity_profile(connectivity),
        _build_connectivity_card_section(connectivity),
    ):
        assert html.count("↕") == 1
        assert html.count("↓") == 1
        assert html.count("↑") == 3


def test_the_decision_gate_counts_a_both_rule_each_way():
    gate = extract_decision_gate(*_artifact())

    assert gate["inbound_port_count"] == 2
    assert [c["endpoint"] for c in gate["outbound_connections"]] == [
        "updates.example.com",
        "broker.example.com",
        "Any",
        "::/0",
    ]


def test_the_export_allowlist_holds_a_both_rule_and_no_any_address():
    allowlist = extract_network_rules(_RULES, "Acme Gateway v1.0")["outbound_allowlist"]

    assert allowlist == ["broker.example.com:8883/TCP", "updates.example.com:443/TCP"]


def test_the_label_allowlist_holds_a_both_rule_and_no_any_address():
    html = _build_network_onboarding_section(_RULES, None)
    _, allowlist = html.split("Required Outbound Allowlist", 1)

    assert "broker.example.com:8883/TCP" in allowlist
    assert "updates.example.com:443/TCP" in allowlist
    assert "Any:53" not in allowlist
    assert "::/0:123" not in allowlist
