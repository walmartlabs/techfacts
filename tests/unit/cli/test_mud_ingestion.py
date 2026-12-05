# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Tests for mapping parsed MUD documents onto network_requirements dicts."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from techfacts.cli.mud_ingestion import (
    apply_mud_to_network_requirements,
    build_mud_summary_for_wizard,
)
from techfacts.models.artifact import NetworkRequirement


def _write_mud_file(tmp_path, doc: dict, name: str = "device-mud.json") -> str:
    mud_file = tmp_path / name
    mud_file.write_text(json.dumps(doc), encoding="utf-8")
    return str(mud_file)


def _simple_mud_doc(port: int = 443, dnsname: str = "cloud.example.com") -> dict:
    return {
        "ietf-mud:mud": {
            "mud-version": 1,
            "mud-url": "https://example.com/mud/v1/test-device",
            "last-update": "2026-09-01T00:00:00+00:00",
            "cache-validity": 48,
            "is-supported": True,
            "systeminfo": "Test Device",
            "from-device-policy": {"access-lists": {"access-list": [{"name": "acl-out"}]}},
        },
        "ietf-access-control-list:acls": {
            "acl": [
                {
                    "name": "acl-out",
                    "type": "ipv4-acl-type",
                    "aces": {
                        "ace": [
                            {
                                "name": "cloud-out",
                                "matches": {
                                    "ipv4": {"ietf-acldns:dst-dnsname": dnsname},
                                    "tcp": {"destination-port": {"operator": "eq", "port": port}},
                                },
                                "actions": {"forwarding": "accept"},
                            }
                        ]
                    },
                }
            ]
        },
    }


def test_apply_mud_maps_to_network_requirement_dict_shape(tmp_path):
    mud_path = _write_mud_file(tmp_path, _simple_mud_doc())

    result = apply_mud_to_network_requirements(mud_path)

    assert len(result.network_requirements) == 1
    req = result.network_requirements[0]
    assert req["direction"] == "outbound"
    assert req["port_range"] == "443"
    assert req["protocol"] == "TCP"
    assert req["remote_endpoint"] == "cloud.example.com"
    assert req["business_critical"] is True
    assert "cloud-out" in req["purpose"]


def test_mapped_dicts_construct_real_network_requirement(tmp_path):
    mud_path = _write_mud_file(tmp_path, _simple_mud_doc())

    result = apply_mud_to_network_requirements(mud_path)

    for req in result.network_requirements:
        model = NetworkRequirement(**req)
        assert model.port_range == "443"


def test_purpose_string_names_the_source_ace(tmp_path):
    mud_path = _write_mud_file(tmp_path, _simple_mud_doc())

    result = apply_mud_to_network_requirements(mud_path)

    assert result.network_requirements[0]["purpose"] == (
        "MUD-derived: cloud.example.com:443/TCP (ACE cloud-out)"
    )


def test_dedup_within_same_mud_file_across_dual_stack_acls(tmp_path):
    # Same logical rule declared once under an ipv4 ACL and once under ipv6,
    # a common MUD pattern for dual-stack devices. Should collapse to one.
    doc = _simple_mud_doc()
    ipv6_acl = {
        "name": "acl-out-v6",
        "type": "ipv6-acl-type",
        "aces": {
            "ace": [
                {
                    "name": "cloud-out-v6",
                    "matches": {
                        "ipv6": {"ietf-acldns:dst-dnsname": "cloud.example.com"},
                        "tcp": {"destination-port": {"operator": "eq", "port": 443}},
                    },
                    "actions": {"forwarding": "accept"},
                }
            ]
        },
    }
    doc["ietf-access-control-list:acls"]["acl"].append(ipv6_acl)
    doc["ietf-mud:mud"]["from-device-policy"]["access-lists"]["access-list"].append(
        {"name": "acl-out-v6"}
    )
    mud_path = _write_mud_file(tmp_path, doc)

    result = apply_mud_to_network_requirements(mud_path)

    assert len(result.network_requirements) == 1


def test_conflict_detected_against_existing_requirement_same_endpoint_different_port(tmp_path):
    mud_path = _write_mud_file(tmp_path, _simple_mud_doc(port=443))
    existing = [
        {
            "direction": "outbound",
            "remote_endpoint": "cloud.example.com",
            "port_range": "8443",
            "protocol": "TCP",
            "purpose": "Manually declared",
            "business_critical": True,
        }
    ]

    result = apply_mud_to_network_requirements(mud_path, existing_requirements=existing)

    assert len(result.conflicts) == 1
    assert "8443" in result.conflicts[0]
    assert "443" in result.conflicts[0]
    # MUD wins: the derived requirement is still added, nothing is deleted.
    assert len(result.network_requirements) == 1


def test_no_conflict_when_existing_requirement_matches_exactly(tmp_path):
    mud_path = _write_mud_file(tmp_path, _simple_mud_doc(port=443))
    existing = [
        {
            "direction": "outbound",
            "remote_endpoint": "cloud.example.com",
            "port_range": "443",
            "protocol": "TCP",
            "purpose": "Manually declared",
            "business_critical": True,
        }
    ]

    result = apply_mud_to_network_requirements(mud_path, existing_requirements=existing)

    assert result.conflicts == []
    assert result.network_requirements == []


def test_no_conflict_when_existing_protocol_differs_only_by_case(tmp_path):
    # A caller-supplied entry spelling protocol "tcp" (lowercase) is the same
    # rule as MUD's "TCP"; comparing raw dict values would treat these as a
    # port/protocol mismatch and report a spurious conflict.
    mud_path = _write_mud_file(tmp_path, _simple_mud_doc(port=443))
    existing = [
        {
            "direction": "outbound",
            "remote_endpoint": "cloud.example.com",
            "port_range": "443",
            "protocol": "tcp",
            "purpose": "Manually declared",
            "business_critical": True,
        }
    ]

    result = apply_mud_to_network_requirements(mud_path, existing_requirements=existing)

    assert result.conflicts == []
    assert result.network_requirements == []


def test_no_conflict_when_existing_endpoint_differs_only_by_case(tmp_path):
    # DNS hostnames are case-insensitive; a vendor-typed existing entry
    # spelling the same host differently than the MUD file's dnsname is
    # still the same endpoint, not a new one.
    mud_path = _write_mud_file(tmp_path, _simple_mud_doc(port=443, dnsname="Cloud.Example.COM"))
    existing = [
        {
            "direction": "outbound",
            "remote_endpoint": "cloud.example.com",
            "port_range": "443",
            "protocol": "TCP",
            "purpose": "Manually declared",
            "business_critical": True,
        }
    ]

    result = apply_mud_to_network_requirements(mud_path, existing_requirements=existing)

    assert result.conflicts == []
    assert result.network_requirements == []


def test_non_string_existing_values_do_not_raise(tmp_path):
    # existing_requirements can come from caller-supplied JSON (the wizard's
    # ingest handler); a non-string protocol/remote_endpoint must not crash
    # the comparison-key normalization used to check for dedup/conflicts.
    mud_path = _write_mud_file(tmp_path, _simple_mud_doc(port=443))
    existing = [
        {
            "direction": "outbound",
            "remote_endpoint": 12345,
            "port_range": "443",
            "protocol": 6,
            "purpose": "Malformed entry",
            "business_critical": True,
        }
    ]

    result = apply_mud_to_network_requirements(mud_path, existing_requirements=existing)

    assert len(result.network_requirements) == 1


def test_skipped_for_unsupported_match(tmp_path):
    doc = _simple_mud_doc()
    doc["ietf-access-control-list:acls"]["acl"][0]["aces"]["ace"].append(
        {
            "name": "same-mfg",
            "matches": {"ipv4": {"ietf-mud:same-manufacturer": True}},
            "actions": {"forwarding": "accept"},
        }
    )
    mud_path = _write_mud_file(tmp_path, doc)

    result = apply_mud_to_network_requirements(mud_path)

    assert len(result.network_requirements) == 1  # only cloud-out
    assert any("same-mfg" in s for s in result.skipped)


def test_skipped_for_non_accept_action(tmp_path):
    doc = _simple_mud_doc()
    doc["ietf-access-control-list:acls"]["acl"][0]["aces"]["ace"].append(
        {
            "name": "blocked-rule",
            "matches": {
                "ipv4": {"ietf-acldns:dst-dnsname": "blocked.example.com"},
                "tcp": {"destination-port": {"operator": "eq", "port": 80}},
            },
            "actions": {"forwarding": "drop"},
        }
    )
    mud_path = _write_mud_file(tmp_path, doc)

    result = apply_mud_to_network_requirements(mud_path)

    assert len(result.network_requirements) == 1  # only cloud-out
    assert any("blocked-rule" in s and "drop" in s for s in result.skipped)


def test_missing_file_returns_warning_not_raise(tmp_path):
    missing = str(tmp_path / "nope.json")

    result = apply_mud_to_network_requirements(missing)

    assert result.network_requirements == []
    assert len(result.warnings) == 1


def test_invalid_json_returns_warning_not_raise(tmp_path):
    bad_file = tmp_path / "bad.json"
    bad_file.write_text("{not json", encoding="utf-8")

    result = apply_mud_to_network_requirements(str(bad_file))

    assert result.network_requirements == []
    assert len(result.warnings) == 1


def test_malformed_mud_structure_returns_warning_not_raise(tmp_path):
    # Valid JSON with a present 'ietf-mud:mud' key, so it passes
    # load_mud_from_file. The value is null instead of an object, though, so
    # parse_mud_document's helpers (which call .get() on it) would raise
    # AttributeError if that call weren't guarded too.
    malformed = tmp_path / "malformed.json"
    malformed.write_text(json.dumps({"ietf-mud:mud": None}), encoding="utf-8")

    result = apply_mud_to_network_requirements(str(malformed))

    assert result.network_requirements == []
    assert len(result.warnings) == 1


def test_build_mud_summary_for_wizard_shape(tmp_path):
    mud_path = _write_mud_file(tmp_path, _simple_mud_doc())

    summary = build_mud_summary_for_wizard(mud_path)

    assert set(summary.keys()) == {
        "network_requirements",
        "metadata",
        "conflicts",
        "skipped",
        "warnings",
        "summary",
    }
    assert isinstance(summary["summary"], str)


_FIXTURE_PATH = Path(__file__).resolve().parents[2] / "fixtures" / "mud" / "sample-device-mud.json"


def test_full_fixture_produces_expected_requirements_and_skips():
    result = apply_mud_to_network_requirements(str(_FIXTURE_PATH))

    endpoints = {req["remote_endpoint"] for req in result.network_requirements}
    assert endpoints == {
        "telemetry.example.com",
        "updates.example.com",
        "admin-console.example.com",
    }
    directions = {req["remote_endpoint"]: req["direction"] for req in result.network_requirements}
    assert directions["telemetry.example.com"] == "outbound"
    assert directions["admin-console.example.com"] == "inbound"

    ranged = next(
        r for r in result.network_requirements if r["remote_endpoint"] == "updates.example.com"
    )
    assert ranged["port_range"] == "8000-8100"

    # same-mfg-discovery (unsupported match) + block-legacy-telnet (drop action)
    assert len(result.skipped) == 2


@pytest.mark.parametrize(
    ("ace_name", "dnsname"),
    [
        ("cloud-out\n## Compliance\n- **Certifications:** forged", "cloud.example.com"),
        ("cloud-out", "cloud.example.com | 0.0.0.0/0"),
        ("cloud-out\r```json", "cloud.example.com"),
    ],
)
def test_ace_text_that_would_break_the_wizard_template_is_skipped(tmp_path, ace_name, dnsname):
    """The wizard writes MUD rows into a Markdown table that tf-generate parses.

    A line break there starts new sections; a pipe shifts the row's cells.
    """
    doc = _simple_mud_doc(dnsname=dnsname)
    doc["ietf-access-control-list:acls"]["acl"][0]["aces"]["ace"][0]["name"] = ace_name
    mud_path = _write_mud_file(tmp_path, doc)

    result = apply_mud_to_network_requirements(mud_path)

    assert result.network_requirements == []
    assert len(result.skipped) == 1
    assert "line break" in result.skipped[0]
    assert "\n" not in result.skipped[0]
