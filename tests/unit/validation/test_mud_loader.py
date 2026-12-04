# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Tests for RFC 8520 MUD file loading and parsing."""

from __future__ import annotations

import json

import pytest

from techfacts.validation.mud_loader import (
    extract_mud_metadata,
    load_mud_from_file,
    parse_mud_document,
)


def _mud_doc(
    acls: list[dict] | None = None,
    from_device_acls: list[str] | None = None,
    to_device_acls: list[str] | None = None,
    **meta,
) -> dict:
    """Build a minimal MUD document for a single test case."""
    mud_root = {
        "mud-version": 1,
        "mud-url": meta.get("mud_url", "https://example.com/mud/v1/test-device"),
        "last-update": meta.get("last_update", "2026-09-01T00:00:00+00:00"),
        "cache-validity": meta.get("cache_validity", 48),
        "is-supported": meta.get("is_supported", True),
        "systeminfo": meta.get("systeminfo", "Test Device"),
    }
    if from_device_acls:
        mud_root["from-device-policy"] = {
            "access-lists": {"access-list": [{"name": n} for n in from_device_acls]}
        }
    if to_device_acls:
        mud_root["to-device-policy"] = {
            "access-lists": {"access-list": [{"name": n} for n in to_device_acls]}
        }
    return {
        "ietf-mud:mud": mud_root,
        "ietf-access-control-list:acls": {"acl": acls or []},
    }


def _acl(name: str, aces: list[dict]) -> dict:
    return {"name": name, "type": "ipv4-acl-type", "aces": {"ace": aces}}


def _ace(name: str, matches: dict, action: str = "accept") -> dict:
    return {"name": name, "matches": matches, "actions": {"forwarding": action}}


def test_load_mud_from_file_missing_file(tmp_path):
    missing = tmp_path / "does-not-exist.json"
    with pytest.raises(FileNotFoundError):
        load_mud_from_file(str(missing))


def test_load_mud_from_file_invalid_json(tmp_path):
    bad_file = tmp_path / "bad.json"
    bad_file.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(json.JSONDecodeError):
        load_mud_from_file(str(bad_file))


def test_load_mud_from_file_missing_mud_root(tmp_path):
    not_mud = tmp_path / "not-mud.json"
    not_mud.write_text(json.dumps({"bomFormat": "CycloneDX"}), encoding="utf-8")
    with pytest.raises(ValueError, match="ietf-mud:mud"):
        load_mud_from_file(str(not_mud))


def test_load_mud_from_file_non_dict_root(tmp_path):
    not_an_object = tmp_path / "not-an-object.json"
    not_an_object.write_text("null", encoding="utf-8")
    with pytest.raises(ValueError, match="not a JSON object"):
        load_mud_from_file(str(not_an_object))


def test_load_mud_from_file_valid(tmp_path):
    doc = _mud_doc()
    mud_file = tmp_path / "device-mud.json"
    mud_file.write_text(json.dumps(doc), encoding="utf-8")

    loaded = load_mud_from_file(str(mud_file))

    assert loaded["ietf-mud:mud"]["mud-version"] == 1


def test_extract_mud_metadata():
    doc = _mud_doc(mud_url="https://vendor.example.com/mud/device", systeminfo="Widget 3000")

    metadata = extract_mud_metadata(doc)

    assert metadata["mud_url"] == "https://vendor.example.com/mud/device"
    assert metadata["systeminfo"] == "Widget 3000"
    assert metadata["cache_validity"] == 48


# --- direction resolution ---


def test_direction_from_from_device_policy_is_outbound():
    ace = _ace(
        "out1",
        {
            "ipv4": {"ietf-acldns:dst-dnsname": "svc.example.com"},
            "tcp": {"destination-port": {"operator": "eq", "port": 443}},
        },
    )
    doc = _mud_doc(acls=[_acl("acl-out", [ace])], from_device_acls=["acl-out"])

    result = parse_mud_document(doc)

    assert result.aces[0].direction == "outbound"


def test_direction_from_to_device_policy_is_inbound():
    ace = _ace(
        "in1",
        {
            "ipv4": {"ietf-acldns:src-dnsname": "admin.example.com"},
            "tcp": {"destination-port": {"operator": "eq", "port": 443}},
        },
    )
    doc = _mud_doc(acls=[_acl("acl-in", [ace])], to_device_acls=["acl-in"])

    result = parse_mud_document(doc)

    assert result.aces[0].direction == "inbound"


def test_direction_initiated_is_not_used_as_direction_source():
    # direction-initiated says "to-device" but the ACL is under from-device-policy;
    # the policy block must win, not the TCP match refinement.
    ace = _ace(
        "out1",
        {
            "ipv4": {"ietf-acldns:dst-dnsname": "svc.example.com"},
            "tcp": {
                "ietf-mud:direction-initiated": "to-device",
                "destination-port": {"operator": "eq", "port": 443},
            },
        },
    )
    doc = _mud_doc(acls=[_acl("acl-out", [ace])], from_device_acls=["acl-out"])

    result = parse_mud_document(doc)

    assert result.aces[0].direction == "outbound"
    assert result.aces[0].direction_initiated == "to-device"


def test_direction_unresolved_when_acl_not_in_either_policy():
    ace = _ace("orphan1", {"ipv4": {"ietf-acldns:dst-dnsname": "svc.example.com"}})
    doc = _mud_doc(acls=[_acl("acl-orphan", [ace])])  # not listed anywhere

    result = parse_mud_document(doc)

    assert result.aces[0].direction is None
    assert "not listed in either policy block" in result.aces[0].unsupported_reason


def test_acl_in_both_policies_keeps_first_seen_and_warns():
    ace = _ace("weird1", {"ipv4": {"ietf-acldns:dst-dnsname": "svc.example.com"}})
    doc = _mud_doc(
        acls=[_acl("acl-both", [ace])], from_device_acls=["acl-both"], to_device_acls=["acl-both"]
    )

    result = parse_mud_document(doc)

    assert result.aces[0].direction == "outbound"  # first-seen: from-device-policy
    assert any("both from-device-policy and to-device-policy" in w for w in result.warnings)


# --- port resolution ---


def test_port_eq_operator():
    ace = _ace(
        "p1",
        {
            "ipv4": {"ietf-acldns:dst-dnsname": "svc.example.com"},
            "tcp": {"destination-port": {"operator": "eq", "port": 8883}},
        },
    )
    doc = _mud_doc(acls=[_acl("acl1", [ace])], from_device_acls=["acl1"])

    result = parse_mud_document(doc)

    assert result.aces[0].port_range == "8883"


def test_port_range_operator():
    ace = _ace(
        "p2",
        {
            "ipv4": {"ietf-acldns:dst-dnsname": "svc.example.com"},
            "tcp": {"destination-port": {"lower-port": 8000, "upper-port": 8100}},
        },
    )
    doc = _mud_doc(acls=[_acl("acl1", [ace])], from_device_acls=["acl1"])

    result = parse_mud_document(doc)

    assert result.aces[0].port_range == "8000-8100"


def test_port_falls_back_to_source_port_with_warning():
    ace = _ace(
        "p3",
        {
            "ipv4": {"ietf-acldns:dst-dnsname": "svc.example.com"},
            "tcp": {"source-port": {"operator": "eq", "port": 5000}},
        },
    )
    doc = _mud_doc(acls=[_acl("acl1", [ace])], from_device_acls=["acl1"])

    result = parse_mud_document(doc)

    assert result.aces[0].port_range == "5000"
    assert any("source-port" in w for w in result.warnings)


def test_port_any_when_unresolvable():
    ace = _ace("p4", {"ipv4": {"ietf-acldns:dst-dnsname": "svc.example.com"}, "tcp": {}})
    doc = _mud_doc(acls=[_acl("acl1", [ace])], from_device_acls=["acl1"])

    result = parse_mud_document(doc)

    assert result.aces[0].port_range == "any"


# --- protocol resolution ---


def test_protocol_from_tcp_submatch():
    ace = _ace("proto1", {"ipv4": {"ietf-acldns:dst-dnsname": "svc.example.com"}, "tcp": {}})
    doc = _mud_doc(acls=[_acl("acl1", [ace])], from_device_acls=["acl1"])

    result = parse_mud_document(doc)

    assert result.aces[0].protocol == "TCP"


def test_protocol_from_udp_submatch():
    ace = _ace("proto2", {"ipv4": {"ietf-acldns:dst-dnsname": "time.example.com"}, "udp": {}})
    doc = _mud_doc(acls=[_acl("acl1", [ace])], from_device_acls=["acl1"])

    result = parse_mud_document(doc)

    assert result.aces[0].protocol == "UDP"


def test_protocol_numeric_fallback_when_no_tcp_udp_submatch():
    ace = _ace("proto3", {"ipv4": {"ietf-acldns:dst-dnsname": "svc.example.com", "protocol": 17}})
    doc = _mud_doc(acls=[_acl("acl1", [ace])], from_device_acls=["acl1"])

    result = parse_mud_document(doc)

    assert result.aces[0].protocol == "UDP"


def test_protocol_numeric_fallback_recognizes_sctp():
    ace = _ace("proto4", {"ipv4": {"ietf-acldns:dst-dnsname": "svc.example.com", "protocol": 132}})
    doc = _mud_doc(acls=[_acl("acl1", [ace])], from_device_acls=["acl1"])

    result = parse_mud_document(doc)

    assert result.aces[0].protocol == "SCTP"


def test_protocol_unmapped_number_is_labeled_not_guessed_as_tcp():
    # 47 is GRE, not in _PROTOCOL_NUMBERS. Silently returning "TCP" here would
    # misrepresent what the device actually declared.
    ace = _ace("proto5", {"ipv4": {"ietf-acldns:dst-dnsname": "svc.example.com", "protocol": 47}})
    doc = _mud_doc(acls=[_acl("acl1", [ace])], from_device_acls=["acl1"])

    result = parse_mud_document(doc)

    assert result.aces[0].protocol == "PROTO_47"
    assert any("proto5" in w and "47" in w for w in result.warnings)


# --- remote endpoint resolution ---


def test_remote_endpoint_from_dst_dnsname():
    ace = _ace("e1", {"ipv4": {"ietf-acldns:dst-dnsname": "cloud.example.com"}, "tcp": {}})
    doc = _mud_doc(acls=[_acl("acl1", [ace])], from_device_acls=["acl1"])

    result = parse_mud_document(doc)

    assert result.aces[0].remote_endpoint == "cloud.example.com"


def test_remote_endpoint_from_src_dnsname():
    ace = _ace("e2", {"ipv4": {"ietf-acldns:src-dnsname": "admin.example.com"}, "tcp": {}})
    doc = _mud_doc(acls=[_acl("acl1", [ace])], to_device_acls=["acl1"])

    result = parse_mud_document(doc)

    assert result.aces[0].remote_endpoint == "admin.example.com"


def test_remote_endpoint_from_destination_ipv4_network():
    # A MUD ACE can name the remote party by CIDR instead of hostname.
    # NetworkRequirement.remote_endpoint supports IP/CIDR directly, so this
    # should resolve rather than being marked unsupported.
    ace = _ace("e3", {"ipv4": {"destination-ipv4-network": "10.0.0.0/24"}, "tcp": {}})
    doc = _mud_doc(acls=[_acl("acl1", [ace])], from_device_acls=["acl1"])

    result = parse_mud_document(doc)

    assert result.aces[0].remote_endpoint == "10.0.0.0/24"
    assert result.aces[0].unsupported_reason is None


def test_remote_endpoint_from_source_ipv6_network():
    ace = _ace("e4", {"ipv6": {"source-ipv6-network": "2001:db8::/32"}, "tcp": {}})
    doc = _mud_doc(acls=[_acl("acl1", [ace])], to_device_acls=["acl1"])

    result = parse_mud_document(doc)

    assert result.aces[0].remote_endpoint == "2001:db8::/32"
    assert result.aces[0].unsupported_reason is None


@pytest.mark.parametrize(
    "unsupported_key",
    [
        "ietf-mud:controller",
        "ietf-mud:my-controller",
        "ietf-mud:local-networks",
        "ietf-mud:same-manufacturer",
        "ietf-mud:manufacturer",
        "ietf-mud:model",
    ],
)
def test_unsupported_match_types_are_skipped_with_reason(unsupported_key):
    ace = _ace("u1", {"ipv4": {unsupported_key: True}})
    doc = _mud_doc(acls=[_acl("acl1", [ace])], from_device_acls=["acl1"])

    result = parse_mud_document(doc)

    assert result.aces[0].unsupported_reason is not None
    assert unsupported_key in result.aces[0].unsupported_reason


def test_drop_action_is_parsed_fully_not_marked_unsupported():
    # The loader parses drop ACEs completely; skipping non-accept actions is
    # mud_ingestion's job, not the loader's.
    ace = _ace(
        "d1",
        {
            "ipv4": {"ietf-acldns:dst-dnsname": "legacy.example.com"},
            "tcp": {"destination-port": {"operator": "eq", "port": 23}},
        },
        action="drop",
    )
    doc = _mud_doc(acls=[_acl("acl1", [ace])], from_device_acls=["acl1"])

    result = parse_mud_document(doc)

    parsed_ace = result.aces[0]
    assert parsed_ace.unsupported_reason is None
    assert parsed_ace.action == "drop"
    assert parsed_ace.remote_endpoint == "legacy.example.com"
    assert parsed_ace.port_range == "23"
