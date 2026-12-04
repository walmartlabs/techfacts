# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""SaaSBOM endpoints are services the product calls, not ports it listens on (issue #10)."""

import json

from techfacts.bom.aggregator import BomAggregator
from techfacts.bom.types import BomType
from techfacts.validation.file_loaders import build_inventory_from_multiple_boms

ENDPOINTS = [
    "https://cloud.example.com/api/v1",
    "http://wsus.example.local:8530",
    "mqtts://broker.example.com:8883",
    "mqtt://broker.example.com",
    "pool.ntp.org:123",
]


def _saasbom(tmp_path, endpoints=ENDPOINTS):
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "services": [{"name": "Cloud", "endpoints": endpoints}],
    }
    path = tmp_path / "saasbom.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def test_saasbom_endpoints_are_not_exposed_ports(tmp_path):
    profile_data = BomAggregator().aggregate_boms(
        [{"path": str(_saasbom(tmp_path)), "type": BomType.SAASBOM}]
    )

    assert profile_data["connectivity"]["exposed_ports"] == []


def test_protocols_come_from_the_url_scheme(tmp_path):
    endpoints = [*ENDPOINTS, "https://mqtt-dashboard.example.com"]
    profile_data = BomAggregator().aggregate_boms(
        [{"path": str(_saasbom(tmp_path, endpoints)), "type": BomType.SAASBOM}]
    )

    assert profile_data["connectivity"]["network_protocols"] == ["HTTPS", "HTTP", "MQTT"]


def test_a_saasbom_adds_no_listening_ports_for_tf_net_001(tmp_path):
    inventory = build_inventory_from_multiple_boms(
        [{"path": str(_saasbom(tmp_path)), "type": "SaaSBOM"}]
    )

    assert inventory.exposed_ports == []
    assert inventory.listening_ports == []
