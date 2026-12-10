# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Network checks read a rule's direction and remote endpoint in any letter case.

A vendor who writes "Inbound" or "Any" means "inbound" and "any". A rule
with direction "both" is an inbound rule and an outbound rule, so every
inbound check and every outbound check reads it.
"""

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from techfacts.baselines.registry import BaselineControl
from techfacts.cli.commands.generate_cmd import generate
from techfacts.models.artifact import NetworkRequirement, covers_direction, is_any_address
from techfacts.validation.checkers.network_intent import (
    NoAnySourceManagementChecker,
    NoWildcardEgressChecker,
)
from techfacts.validation.engine import CheckResult
from techfacts.validation.file_loaders import SystemInventory

_SBOM = (
    Path(__file__).resolve().parents[3] / "examples" / "bom" / "moxa-thingspro-gateway-sbom.json"
)
_IDENTITY = {
    "product_identity": {"vendor": "Acme", "product_name": "Gateway", "version": "1.0"},
    "vendor_governance": {"sdlc_attestation": True},
}


def _control(control_id: str, ingress=(), egress=()) -> BaselineControl:
    return BaselineControl(
        control_id=control_id,
        category="NETWORK",
        title=f"Test {control_id}",
        description="Test control",
        severity="high",
        params={"declared_ingress_rules": list(ingress), "declared_egress_rules": list(egress)},
    )


@pytest.mark.parametrize(
    "endpoint",
    ["*", "any", "Any", "ANY", " any ", "0.0.0.0/0", " 0.0.0.0/0", "::/0", "Internet", None, ""],
)
def test_an_endpoint_open_to_every_address(endpoint):
    """A rule without an endpoint counts: the artifact records "*" for it."""
    assert is_any_address(endpoint)


@pytest.mark.parametrize(
    "endpoint", ["10.0.0.0/8", "192.168.1.10", "api.example.com", "anyhost.example.com"]
)
def test_a_scoped_endpoint(endpoint):
    assert not is_any_address(endpoint)


@pytest.mark.parametrize(
    ("direction", "inbound", "outbound"),
    [
        ("inbound", True, False),
        ("Inbound", True, False),
        (" INBOUND ", True, False),
        ("outbound", False, True),
        ("Outbound", False, True),
        ("both", True, True),
        ("Both", True, True),
        ("sideways", False, False),
        (None, False, False),
    ],
)
def test_the_directions_a_rule_covers(direction, inbound, outbound):
    assert covers_direction(direction, "inbound") is inbound
    assert covers_direction(direction, "outbound") is outbound


def test_the_artifact_records_the_direction_in_lower_case():
    rule = NetworkRequirement(direction=" Inbound ", port_range="22", purpose="SSH administration")

    assert rule.direction == "inbound"


@pytest.mark.parametrize("endpoint", ["Any", "ANY", " any", "0.0.0.0/0 ", "Internet"])
def test_tf_net_002_fails_ssh_open_to_any_address_in_any_case(endpoint):
    rule = {"port_range": "22", "remote_endpoint": endpoint, "purpose": "SSH administration"}

    result = NoAnySourceManagementChecker(_control("TF-NET-002", ingress=[rule])).check(
        SystemInventory()
    )

    assert result.status == CheckResult.FAIL


@pytest.mark.parametrize(
    "endpoint",
    [{"remote_endpoint": "Any"}, {"remote_endpoint": " * "}, {}],
    ids=["Any", "spaced-star", "no-destination"],
)
def test_tf_net_003_fails_egress_to_every_address(endpoint):
    rule = {"port_range": "443", "purpose": "Firmware updates", **endpoint}

    result = NoWildcardEgressChecker(_control("TF-NET-003", egress=[rule])).check(SystemInventory())

    assert result.status == CheckResult.FAIL


def _generate(tmp_path, *rules):
    template = {**_IDENTITY, "security_profiles": {"connectivity": {"network_requirements": rules}}}
    path = tmp_path / "template.json"
    path.write_text(json.dumps(template))
    output = tmp_path / "out.json"
    result = CliRunner().invoke(
        generate,
        [
            "--input",
            str(path),
            "--sbom",
            str(_SBOM),
            "--baseline",
            "TF_NETWORK_INTENT_V1",
            "--no-interactive",
            "--no-sign",
            "--output",
            str(output),
        ],
    )
    assert result.exit_code == 0, result.output
    return json.loads(output.read_text())


def _failed(artifact) -> set[str]:
    return {
        deviation["id"].removeprefix("TF_NETWORK_INTENT_V1-")
        for deviation in artifact["components"][0]["deviations"]
        if deviation["status"] == "NON_COMPLIANT"
    }


@pytest.mark.parametrize("direction", ["Inbound", "INBOUND", "both"])
def test_tf_generate_checks_an_inbound_rule_in_any_case(tmp_path, direction):
    ssh = {
        "direction": direction,
        "port_range": "22",
        "protocol": "TCP",
        "remote_endpoint": "*",
        "purpose": "SSH administration",
    }

    artifact = _generate(tmp_path, ssh)

    assert "TF-NET-002" in _failed(artifact)
    rules = artifact["components"][0]["security_profiles"]["connectivity"]["network_requirements"]
    assert rules[0]["direction"] == direction.lower()


def test_tf_generate_checks_the_outbound_half_of_a_both_rule(tmp_path):
    mqtt = {
        "direction": "both",
        "port_range": "8883",
        "protocol": "TCP",
        "remote_endpoint": "Any",
        "purpose": "MQTT telemetry",
    }

    assert "TF-NET-003" in _failed(_generate(tmp_path, mqtt))
