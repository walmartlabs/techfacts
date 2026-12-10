# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""One rule for unanswered template fields: blank, TODO..., TBD, TBA or unknown."""

import contextlib
import copy
import io
import json
from pathlib import Path

import pytest

from techfacts.cli.md_parser import parse_markdown_string
from techfacts.cli.workflows.generate import (
    _template_section_model,
    generate_artifact,
    missing_required_fields,
    normalize_compliance,
)
from techfacts.exceptions import TemplateError
from techfacts.models.artifact import ProductIdentity
from techfacts.validation.file_loaders import is_unfilled

_SBOM = (
    Path(__file__).resolve().parents[3] / "examples" / "bom" / "moxa-thingspro-gateway-sbom.json"
)


@pytest.mark.parametrize(
    "value",
    [
        None,
        "",
        "  ",
        "TODO",
        "TODO: Your company name",
        "todo acme",
        "TBD",
        "tba",
        "Unknown",
        "To be determined",
    ],
)
def test_unanswered_values(value):
    assert is_unfilled(value)


@pytest.mark.parametrize(
    "value", ["Acme", "No", "N/A", False, 0, [], "Todd Corp", "unknown-vendor"]
)
def test_answered_values(value):
    assert not is_unfilled(value)


@pytest.mark.parametrize(
    "contact", ["TBD", "TODO: security@example.com", "No", "None", "N/A", "unknown"]
)
def test_a_placeholder_or_no_is_no_security_contact(contact):
    template = {
        "compliance": {
            "security_contact": contact,
            "cve_publication_process": "TBD",
            "vulnerability_disclosure_policy_url": "https://acme.example/security",
        }
    }

    compliance = normalize_compliance(template)["compliance"]

    assert "security_contact" not in compliance
    assert "cve_publication_process" not in compliance
    assert compliance["vulnerability_disclosure_policy_url"] == "https://acme.example/security"


def test_a_real_security_contact_stays():
    template = {"compliance": {"security_contact": "psirt@acme.example"}}

    assert normalize_compliance(template)["compliance"]["security_contact"] == "psirt@acme.example"


def test_a_todo_vendor_name_is_missing_not_a_name():
    template = {
        "product_identity": {
            "vendor": "TODO: Your company name",
            "product_name": "Gateway",
            "version": "1.0",
        }
    }

    with pytest.raises(TemplateError, match="vendor: Field required"):
        _template_section_model(ProductIdentity, template, "product_identity")
    assert ("Product Identity", "Vendor") in missing_required_fields(template)


def _network_outcome(template: dict) -> tuple[dict[str, str], list[dict]]:
    """The TF-NET check results and the artifact's network rules tf-generate gives."""
    with contextlib.redirect_stdout(io.StringIO()):
        artifact, results = generate_artifact(
            vendor_template=template,
            bom_files=(),
            sbom=str(_SBOM),
            vex=None,
            baselines=("TF_NETWORK_INTENT_V1",),
            interactive=False,
            sbom_summary=False,
        )
    checks = {
        r.control_id: r.status.value
        for r in results["TF_NETWORK_INTENT_V1"]["result"].check_results
    }
    connectivity = artifact.components[0].security_profiles.connectivity
    rules = connectivity.network_requirements if connectivity else []
    return checks, [rule.model_dump(mode="json", exclude_none=True) for rule in rules]


@pytest.mark.parametrize(
    ("endpoint", "purpose", "failed"),
    [
        ("TODO: Source IP, CIDR or hostname", "HTTPS management UI", "TF-NET-002"),
        ("10.20.0.0/24", "TODO: What this port does", "TF-NET-004"),
    ],
    ids=["todo-source", "todo-purpose"],
)
def test_a_todo_in_a_json_network_rule_reads_as_it_does_in_markdown(endpoint, purpose, failed):
    """md_parser leaves a TODO cell out of a table row; tf-generate reads a JSON rule the same way.

    A TODO source then reads as any source, as a missing one does, and a TODO
    purpose as no purpose. Neither passes a check or reaches the artifact.
    """
    from_markdown = parse_markdown_string(
        "## Product Identity\n\n"
        "- **Vendor:** Acme\n- **Product Name:** Gateway\n- **Version:** 1.0\n\n"
        "## Governance\n\n- **SDLC Attestation:** Yes\n\n"
        "## Network Rules\n\n"
        "| Direction | Port | Protocol | Endpoint | Purpose | Type |\n"
        "|---|---|---|---|---|---|\n"
        f"| inbound | 443 | TCP | {endpoint} | {purpose} | WEB_SERVICE |\n"
    )
    from_json = copy.deepcopy(from_markdown)
    from_json["security_profiles"]["connectivity"]["network_requirements"] = [
        {
            "direction": "inbound",
            "port_range": "443",
            "protocol": "TCP",
            "remote_endpoint": endpoint,
            "purpose": purpose,
            "behavior_type": "WEB_SERVICE",
        }
    ]
    as_written = copy.deepcopy(from_json)

    checks, rules = _network_outcome(from_json)

    assert checks[failed] == "FAIL"
    assert "TODO" not in json.dumps(rules)
    assert (checks, rules) == _network_outcome(from_markdown)
    assert from_json == as_written  # tf-generate leaves the caller's template as it was


_IDENTITY_MD = (
    "## Product Identity\n\n"
    "- **Vendor:** Acme\n- **Product Name:** Gateway\n- **Version:** 1.0\n\n"
    "## Governance\n\n"
)


def _artifact_from(template: dict):
    with contextlib.redirect_stdout(io.StringIO()):
        artifact, _ = generate_artifact(
            vendor_template=template,
            bom_files=(),
            sbom=str(_SBOM),
            vex=None,
            baselines=("TF_CORE_V1",),
            interactive=False,
            sbom_summary=False,
        )
    return artifact


@pytest.mark.parametrize(
    ("written", "items"),
    [
        (
            "ISO 27001, TODO: e.g., SOC 2, IEC 62443-4-1",
            ["ISO 27001", "TODO: e.g., SOC 2, IEC 62443-4-1"],
        ),
        ("ISO 27001, TBD", ["ISO 27001", "TBD"]),
    ],
    ids=["todo-hint", "tbd"],
)
def test_an_unanswered_certification_is_no_certification(written, items):
    """tf-init --minimal --format json writes a TODO hint as the only certification.

    The hint names examples after commas. They are not the vendor's answers,
    in a Markdown list or a JSON one.
    """
    from_markdown = parse_markdown_string(
        f"{_IDENTITY_MD}- **Certifications:** {written}\n- **SDLC Attestation:** Yes\n"
    )
    from_json = copy.deepcopy(from_markdown)
    from_json["vendor_governance"]["certifications"] = items

    assert _artifact_from(from_markdown).vendor_governance.certifications == ["ISO 27001"]
    assert _artifact_from(from_json).vendor_governance.certifications == ["ISO 27001"]


def test_every_certification_unanswered_leaves_none():
    template = parse_markdown_string(f"{_IDENTITY_MD}- **SDLC Attestation:** Yes\n")
    template["vendor_governance"]["certifications"] = ["TODO: e.g., ISO 27001, SOC 2"]

    assert _artifact_from(template).vendor_governance.certifications == []


def _connectivity(template: dict) -> dict:
    connectivity = _artifact_from(template).components[0].security_profiles.connectivity
    return connectivity.model_dump(mode="json", exclude_none=True) if connectivity else {}


def test_a_todo_in_a_json_radio_or_protocol_row_reads_as_it_does_in_markdown():
    """md_parser leaves a TODO cell out of every table, not only the network rules."""
    from_markdown = parse_markdown_string(
        f"{_IDENTITY_MD}- **SDLC Attestation:** Yes\n\n"
        "## Wireless Capabilities\n\n"
        "| Technology | Enabled | Bands | Security Modes | Notes |\n"
        "|---|---|---|---|---|\n"
        "| bluetooth_le | Yes | TODO: e.g., 2.4GHz | wpa3_sae | TODO: pairing notes |\n\n"
        "## Industrial Protocols\n\n"
        "| Protocol | Enabled | Role | Security | Auth Required | Notes |\n"
        "|---|---|---|---|---|---|\n"
        "| Modbus TCP | Yes | server | No | No | TODO: describe |\n"
    )
    from_json = copy.deepcopy(from_markdown)
    connectivity = from_json["security_profiles"]["connectivity"]
    connectivity["wireless_capabilities"] = [
        {
            "technology": "bluetooth_le",
            "enabled": True,
            "frequency_bands": ["TODO: e.g., 2.4GHz"],
            "security_modes": ["wpa3_sae"],
            "notes": "TODO: pairing notes",
        }
    ]
    connectivity["industrial_protocols"] = [
        {
            "protocol": "Modbus TCP",
            "enabled": True,
            "role": "server",
            "security_enabled": False,
            "authentication_required": False,
            "notes": "TODO: describe",
        }
    ]

    stored = _connectivity(from_json)

    assert "TODO" not in json.dumps(stored)
    assert stored["wireless_capabilities"][0]["security_modes"] == ["wpa3_sae"]
    assert stored == _connectivity(from_markdown)


def test_a_rule_without_a_purpose_stays_in_the_artifact():
    """A purpose left as TODO: the artifact keeps every rule, and TF-NET-004 fails.

    The schema requires a purpose. Without one the connectivity profile
    used to fail as a whole, and the artifact showed no network rules.
    """
    template = {
        "product_identity": {"vendor": "Acme", "product_name": "Gateway", "version": "1.0"},
        "vendor_governance": {"sdlc_attestation": True},
        "security_profiles": {
            "connectivity": {
                "network_requirements": [
                    {
                        "direction": "inbound",
                        "port_range": "443",
                        "protocol": "TCP",
                        "remote_endpoint": "10.20.0.0/24",
                        "purpose": "TODO: What this port does",
                    },
                    {
                        "direction": "outbound",
                        "port_range": "123",
                        "protocol": "UDP",
                        "remote_endpoint": "pool.ntp.org",
                        "purpose": "NTP time synchronization",
                    },
                ]
            }
        },
    }

    checks, rules = _network_outcome(template)

    assert checks["TF-NET-004"] == "FAIL"
    assert [rule["purpose"] for rule in rules] == ["", "NTP time synchronization"]


def test_a_protocol_row_without_a_role_keeps_the_profile():
    template = parse_markdown_string(
        f"{_IDENTITY_MD}- **SDLC Attestation:** Yes\n\n"
        "## Industrial Protocols\n\n"
        "| Protocol | Enabled | Role | Security | Auth Required | Notes |\n"
        "|---|---|---|---|---|---|\n"
        "| Modbus TCP | Yes | TODO: server or client | No | No | |\n"
    )

    [protocol] = _connectivity(template)["industrial_protocols"]

    assert protocol["protocol"] == "Modbus TCP"
    assert protocol["role"] == ""


def test_a_radio_without_a_version_keeps_a_blank_version():
    """tf-generate writes no version the vendor did not give, such as "N/A".

    "N/A" reads as the vendor saying no version applies. The schema requires
    a version, so a row without one keeps a blank, as a rule without a purpose
    does, and the label leaves the version out.
    """
    template = {
        "product_identity": {"vendor": "Acme", "product_name": "Gateway", "version": "1.0"},
        "vendor_governance": {"sdlc_attestation": True},
        "security_profiles": {
            "connectivity": {
                "wireless_capabilities": [
                    {"technology": "cellular_4g_lte", "enabled": True},
                    {"technology": "wifi", "enabled": True, "version": "WiFi 6 (802.11ax)"},
                ]
            }
        },
    }

    radios = _connectivity(template)["wireless_capabilities"]

    assert [radio["version"] for radio in radios] == ["", "WiFi 6 (802.11ax)"]


def test_the_json_starter_keeps_its_rules_when_only_the_product_is_filled_in():
    from techfacts.cli.init import _build_blank_minimal_template

    template = _build_blank_minimal_template()
    template["product_identity"] = {"vendor": "Acme", "product_name": "Gateway", "version": "1.0"}

    checks, rules = _network_outcome(template)

    assert [rule["port_range"] for rule in rules] == ["443", "123"]
    assert "TODO" not in json.dumps(rules)
    # The inbound source and purpose are still TODO: any source, and no purpose
    assert checks["TF-NET-002"] == "FAIL"
    assert checks["TF-NET-004"] == "FAIL"
